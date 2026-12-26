// vtswap — подмена портов в «волну» Meta (YOTA, 26.12.2026): оператор минут на пять перестаёт пропускать новые соединения к Instagram,
// Facebook и WhatsApp (рукопожатие TCP проходит, дальше тишина), но пропускает соединения с портов, с которых к этому же адресу недавно
// уже было живое. Стенд и замеры — measurements/2026-12-25-instagram-wave.
//
// В покое держит запас: соединения TLS к адресам Meta (начальный список + те, что использует телефон, из conntrack) со своих портов.
// Волна (три адреса молчат после рукопожатия TCP, Google отвечает, обход работает давно): запас закрывается обычным FIN, новые TCP 443
// телефона к этим адресам получают SNAT на его порты, новый QUIC — отказ, соединения к серверам картинок вне запаса vtswap принимает и ведёт сам (wave.go); молчащие соединения приложений рвутся (ss -K). Конец — три
// пробы подряд без подмены: правила снимаются, запас набирается с других портов. Экран погашен дольше 5 мин — запас закрыт, первый
// час раз в ~3 мин освежаются 24 порта (rest.go), чтобы было чем открыть приложение, если экран включили посреди волны.
//
// vtswap ИНТЕРФЕЙС CONNTRACK ФАЙЛ_СОСТОЯНИЯ [ФАЙЛ_ИМИТАЦИИ]; строки в stdout: «время событие». Правила — цепочки VPN_MSWAP*;
// снимает их сам и демон (lib/meta.sh).
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	base      = 12000 // порты запаса: два банка по 512 (в следующую волну — другой), по 32 на адрес
	slot      = 32
	most      = 16
	probe     = 17000 // порты проб 17000–17899
	bigN      = 16    // соединений на адрес: первым семи
	smallN    = 10    // остальным
	hold      = 2     // из них в волну остаются открытыми
	idleOff   = 5 * time.Minute
	keepEvery = 38 * time.Second
	waveMax   = 20 * time.Minute
	bypassOK  = 40 // с: моложе — «волна» это перезапуск обхода
)

var (
	wan, ctBin, stateFile, simFile string
	mu                             sync.Mutex
	nets                           []netip.Prefix
)

// начальный список: Instagram, WhatsApp (57.144.75.32, 57.144.223.32), Facebook (157.240.205.11, 57.144.244.141 и дальше)
var seed = strings.Fields("57.144.74.192 157.240.205.63 31.13.72.53 57.144.75.32 57.144.223.32 157.240.205.11 57.144.244.141 " +
	"57.144.74.141 57.145.8.5 57.144.74.1 57.144.74.128 31.13.72.12")

func say(f string, a ...any) {
	mu.Lock()
	fmt.Printf("%d %s\n", time.Now().Unix(), fmt.Sprintf(f, a...))
	mu.Unlock()
}

func state(s string) {
	if os.WriteFile(stateFile+".tmp", []byte(s+"\n"), 0644) == nil {
		os.Rename(stateFile+".tmp", stateFile)
	}
}

func reuse(fd uintptr) {
	syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
}

// имя для адреса: серверы Facebook с чужим именем отвечают 404 и закрывают
func nameOf(a string) string {
	switch a {
	case "157.240.205.11":
		return "scontent-hel3-1.xx.fbcdn.net"
	case "31.13.72.12":
		return "static.xx.fbcdn.net"
	}
	return "scontent-hel3-1.cdninstagram.com"
}

type conn struct {
	c    *tls.Conn
	r    *bufio.Reader
	last time.Time
}

var errTCP, errTLS = fmt.Errorf("TCP"), fmt.Errorf("TLS")

func open(a, n string, lport int, cache tls.ClientSessionCache) (*conn, error) {
	d := net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1, LocalAddr: &net.TCPAddr{Port: lport}}
	d.Control = func(_, _ string, rc syscall.RawConn) error { return rc.Control(reuse) }
	t, err := d.Dial("tcp4", net.JoinHostPort(a, "443"))
	if err != nil {
		return nil, errTCP
	}
	// сертификат не важен: по соединению ничего не передаём, а адреса и имена подобраны вручную
	c := tls.Client(t, &tls.Config{ServerName: n, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}, ClientSessionCache: cache})
	ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
	defer stop()
	if c.HandshakeContext(ctx) != nil {
		t.(*net.TCPConn).SetLinger(0)
		t.Close()
		return nil, errTLS
	}
	return &conn{c: c, r: bufio.NewReaderSize(c, 2048), last: time.Now()}, nil
}

// поддержать без запроса: пустая строка перед запросом разрешена (RFC 9112, 2.2) и сбрасывает срок сервера (50–80 с) — 26.12 все 13
// адресов запаса держат соединение и через 86 с; ~100 байт вместо 1–2 КБ у запроса, и серверы WhatsApp не закрывают после ответа
func (k *conn) keep() error {
	k.c.SetReadDeadline(time.Now().Add(time.Millisecond))
	if _, err := k.r.Peek(1); err != nil {
		if e, ok := err.(net.Error); !ok || !e.Timeout() {
			return err
		}
	}
	k.c.SetDeadline(time.Now().Add(5 * time.Second))
	_, err := k.c.Write([]byte("\r\n"))
	k.last = time.Now()
	return err
}

// запрос по открытому соединению (пробы)
func (k *conn) head(n string) error {
	k.c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(k.c, "HEAD /favicon.ico HTTP/1.1\r\nHost: %s\r\n\r\n", n); err != nil {
		return err
	}
	started := false
	for {
		l, err := k.r.ReadString('\n')
		if err != nil {
			return err
		}
		if !started {
			started = strings.HasPrefix(l, "HTTP/")
			continue
		}
		if l == "\r\n" {
			return nil
		}
	}
}

// проба новым соединением; сеанс TLS — прежний, без сертификата ответ в разы меньше
var sessions = tls.NewLRUClientSessionCache(32)

func fresh(a, n string, lport int) error {
	k, err := open(a, n, lport, sessions)
	if err != nil {
		return err
	}
	err = k.head(n)
	k.c.Close()
	return err
}

func run(name string, a ...string) (string, error) {
	ctx, stop := context.WithTimeout(context.Background(), 15*time.Second)
	defer stop()
	o, err := exec.CommandContext(ctx, name, a...).Output()
	return string(o), err
}

func ipt(quiet bool, a string) bool {
	_, err := run("iptables", append([]string{"-w", "5"}, strings.Fields(a)...)...)
	if err != nil && !quiet {
		say("ERR iptables %s", a)
	}
	return err == nil
}

func hook() string  { return "POSTROUTING -o " + wan + " -p tcp --dport 443 -j VPN_MSWAP" }
func hookq() string { return "OUTPUT -o " + wan + " -p udp --dport 443 -j VPN_MSWAPQ" }

func rulesOff() {
	for _, r := range []string{"-t nat -D " + hook(), "-t nat -F VPN_MSWAP", "-t nat -X VPN_MSWAP", "-t nat -D " + hookd(), "-t nat -F VPN_MSWAPD", "-t nat -X VPN_MSWAPD", "-D " + hookq(), "-F VPN_MSWAPQ", "-X VPN_MSWAPQ"} {
		ipt(true, r)
	}
}

// обход работает дольше bypassOK секунд
func bypassOld() bool {
	_, err := run("sh", "-c", `read u _ < /proc/uptime; for p in $(pgrep -f "nfqws2.*--qnum=200"); do cat /proc/$p/stat 2>/dev/null; done | awk -v u=$u -v m=`+
		strconv.Itoa(bypassOK)+` '{sub(/.*\) /, ""); if (u - $20 / 100 > m) f = 1} END{exit !f}'`)
	return err == nil
}

// экран: свойство системы (Android 12+), иначе dumpsys
func screenOn() bool {
	if o, _ := run("getprop", "debug.tracing.screen_state"); strings.TrimSpace(o) != "" && strings.TrimSpace(o) != "0" {
		return strings.TrimSpace(o) == "2" && !simIs("sleep")
	}
	o, err := run("dumpsys", "power")
	return err != nil || !strings.Contains(o, "mWakefulness=") || strings.Contains(o, "mWakefulness=Awake")
}

func sim() bool {
	if simFile == "" {
		return false
	}
	_, err := os.Stat(simFile)
	return err == nil && !simIs("sleep")
}

// в файле имитации «sleep» — как будто экран давно погашен
func simIs(s string) bool {
	b, _ := os.ReadFile(simFile)
	return strings.TrimSpace(string(b)) == s
}

type target struct {
	addr  string
	idx   int
	ks    []*conn
	pt    map[int]int       // место запаса → порт, если свой не открылся
	bad   map[int]time.Time // порт не открылся: 30 с не пробовать (только tend)
	seen  time.Time
	empty int // кругов подряд без единого соединения
	hits  int // сколько раз адрес видели у приложений (rest.go)
}

type pool struct {
	sync.Mutex
	bank int
	ts   []*target
	busy bool // волна или экран погашен: запас не трогать
	dead map[string]time.Time
	rest map[string]map[int]time.Time // экран погашен: адрес → порт → когда закрыт после удачного рукопожатия (rest.go)
	gen  int
	idle bool
}

func count(t *target) int {
	if t.idx < 7 {
		return bigN
	}
	return smallN
}

func (t *target) live() (n int) {
	for _, k := range t.ks {
		if k != nil {
			n++
		}
	}
	return
}

func (p *pool) port(t *target, i int) int {
	if q, ok := t.pt[i]; ok {
		return q
	}
	return base + p.bank*512 + t.idx*slot + i
}

// порт не открылся: месту i — свободный из того же диапазона, давно не пробованный
func (p *pool) swapPort(t *target, i int) {
	busy := map[int]bool{}
	for j := 0; j < count(t); j++ {
		busy[p.port(t, j)] = true
	}
	lo := base + p.bank*512 + t.idx*slot
	for q := lo; q < lo+slot-restN; q++ { // последние — rest.go
		if !busy[q] && time.Since(t.bad[q]) > 5*time.Minute {
			t.pt[i] = q
			return
		}
	}
}

// проверенные порты подряд: [от, до]
func runs(ps []int) (o [][2]int) {
	sort.Ints(ps)
	for _, q := range ps {
		if n := len(o); n > 0 && o[n-1][1] == q-1 {
			o[n-1][1] = q
		} else {
			o = append(o, [2]int{q, q})
		}
	}
	return
}

func (p *pool) add(a string) {
	p.Lock()
	defer p.Unlock()
	used := map[int]bool{}
	var old *target
	for _, t := range p.ts {
		if t.addr == a {
			t.seen = time.Now()
			t.hits++
			return
		}
		used[t.idx] = true
		if t.idx > 6 && (old == nil || t.seen.Before(old.seen)) {
			old = t
		}
	}
	if p.busy || time.Since(p.dead[a]) < time.Hour {
		return
	}
	if len(p.ts) >= most { // вытеснить давно не встречавшийся
		if old == nil || time.Since(old.seen) < time.Hour {
			return
		}
		used[old.idx] = false
		p.drop(old)
	}
	for i := 0; i < most; i++ {
		if !used[i] {
			p.ts = append(p.ts, &target{addr: a, idx: i, seen: time.Now(), pt: map[int]int{}, bad: map[int]time.Time{}})
			sort.Slice(p.ts, func(x, y int) bool { return p.ts[x].idx < p.ts[y].idx })
			return
		}
	}
}

func (p *pool) drop(t *target) { // под замком
	t.closeAll()
	for i, x := range p.ts {
		if x == t {
			p.ts = append(p.ts[:i:i], p.ts[i+1:]...)
			return
		}
	}
}

func (t *target) closeAll() {
	for _, k := range t.ks {
		if k != nil {
			k.c.Close()
		}
	}
	t.ks, t.pt = nil, map[int]int{}
}

// один круг по адресу: пустые места открыть, остальные поддержать
func (p *pool) fill(t *target) {
	fail := 0
	for i := 0; i < count(t); i++ {
		p.Lock()
		if p.busy {
			p.Unlock()
			return
		}
		for len(t.ks) < count(t) {
			t.ks = append(t.ks, nil)
		}
		k, port := t.ks[i], p.port(t, i)
		p.Unlock()
		if k != nil && time.Since(k.last) < keepEvery {
			continue
		}
		if k == nil {
			if time.Since(t.bad[port]) < 30*time.Second {
				continue
			}
			x, err := open(t.addr, nameOf(t.addr), port, nil)
			if err != nil {
				t.bad[port] = time.Now()
				p.Lock()
				if !p.busy && i < len(t.ks) { // короче — запас тем временем закрыли (экран, вытеснение адреса)
					t.ks[i] = nil
					p.swapPort(t, i)
				}
				p.Unlock()
				if fail++; fail > 2 {
					return // адрес молчит — в следующий круг
				}
				continue
			}
			k = x
		} else if k.keep() != nil {
			k.c.Close()
			k = nil
		}
		p.Lock()
		if p.busy || i >= len(t.ks) {
			if k != nil {
				k.c.Close()
			}
			p.Unlock()
			return
		}
		t.ks[i] = k
		p.Unlock()
	}
}

func (p *pool) tend() {
	for {
		p.Lock()
		ts, busy := append([]*target(nil), p.ts...), p.busy
		p.Unlock()
		if !busy {
			var wg sync.WaitGroup
			for _, t := range ts {
				wg.Add(1)
				go func(t *target) { defer wg.Done(); p.fill(t) }(t)
			}
			wg.Wait()
			p.Lock()
			if !p.busy {
				n, m, alive := 0, 0, 0
				for _, t := range ts {
					if t.live() > 0 {
						alive++
					}
				}
				for _, t := range ts {
					l := t.live()
					n, m = n+l, m+count(t)
					if l > 0 {
						t.empty = 0
					} else if alive*2 < len(ts) { // молчит большинство — волна или нет связи, адрес ни при чём
						t.empty = 0
					} else if t.empty++; t.empty >= 5 { // закрыт по IP или вовсе не открывается — не стучать час
						p.dead[t.addr] = time.Now()
						p.drop(t)
					}
				}
				state(fmt.Sprintf("on %d %d %d", n, m, len(p.ts)))
			}
			p.Unlock()
		}
		time.Sleep(3 * time.Second)
	}
}

// адреса Meta, которыми пользуются приложения
func (p *pool) learn() {
	b, _ := os.ReadFile("/proc/net/nf_conntrack")
	for _, l := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(l, "ipv4") || !strings.Contains(l, " dport=443 ") {
			continue
		}
		var dst, by, sp []string
		for _, w := range strings.Fields(l) {
			switch k, v, _ := strings.Cut(w, "="); k {
			case "dst":
				dst = append(dst, v)
			case "bytes":
				by = append(by, v)
			case "sport":
				sp = append(sp, v)
			}
		}
		if len(dst) < 2 || len(by) < 2 || len(sp) < 1 {
			continue
		}
		q, _ := strconv.Atoi(sp[0])
		if n, _ := strconv.Atoi(by[1]); n > 3000 && !own(q) && meta(dst[0]) {
			p.add(dst[0])
		}
	}
}

func own(q int) bool { return q >= base && q < base+1024 || q >= probe && q < probe+1000 }

func meta(a string) bool {
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func wanIP() string {
	i, err := net.InterfaceByName(wan)
	if err != nil {
		return ""
	}
	as, _ := i.Addrs()
	for _, a := range as {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil {
			return n.IP.String()
		}
	}
	return ""
}

var pmu sync.Mutex
var pn = int(time.Now().Unix() % 900)

func probePort() int {
	pmu.Lock()
	defer pmu.Unlock()
	pn = (pn + 1) % 900
	return probe + pn
}

// адреса для проверки: первые три, где запас полон хотя бы наполовину
func (p *pool) witness() (w []string) {
	p.Lock()
	defer p.Unlock()
	for _, t := range p.ts {
		if len(w) < 3 && t.live()*2 >= count(t) {
			w = append(w, t.addr)
		}
	}
	return
}

// все три молчат после рукопожатия TCP: в настоящие волны так всегда, короткие срывы 13:15 были без ответа на SYN
func silent(w []string) bool {
	es := make([]error, len(w))
	var wg sync.WaitGroup
	for i, a := range w {
		wg.Add(1)
		go func(i int, a string) { defer wg.Done(); es[i] = fresh(a, nameOf(a), probePort()) }(i, a)
	}
	wg.Wait()
	for _, e := range es {
		if e != errTLS {
			return false
		}
	}
	return true
}

// чем пользуемся в волну: адрес, порты, когда каждый закрыт
type used struct {
	a  string
	ps []int
	at map[int]time.Time
}

var fresher, staler atomic.Int32

func (p *pool) wave(w []string) {
	t0 := time.Now()
	ip := wanIP()
	p.Lock()
	p.busy = true
	var us []*used
	for _, t := range p.ts {
		var ps []int
		at := map[int]time.Time{}
		for i := len(t.ks) - 1; i >= hold; i-- {
			if t.ks[i] != nil {
				t.ks[i].c.Close()
				ps = append(ps, p.port(t, i))
				at[p.port(t, i)] = t0
			}
		}
		if len(ps) >= 3 {
			us = append(us, &used{t.addr, ps, at})
		} else if ps = p.rested(t.addr); len(ps) > 0 {
			for _, q := range ps {
				at[q] = t0.Add(-wall().Sub(p.rest[t.addr][q]))
			}
			us = append(us, &used{t.addr, ps, at})
		}
	}
	p.Unlock()
	time.Sleep(700 * time.Millisecond) // FIN сервера
	sem := make(chan bool, 24)
	var wg sync.WaitGroup
	for _, u := range us {
		for _, q := range u.ps {
			wg.Add(1)
			go func(a string, q int) {
				defer wg.Done()
				sem <- true
				run(ctBin, "-D", "-p", "tcp", "-d", a, "--sport", strconv.Itoa(q), "--dport", "443")
				<-sem
			}(u.a, q)
		}
	}
	wg.Wait()
	rulesOff()
	// только соединения самого телефона (у раздачи сокета нет), кроме групп модуля: его проверки должны видеть сеть как есть.
	// На старых ядрах, где owner здесь совпадает со всем, не подменяется ничего
	ok := ipt(false, "-t nat -N VPN_MSWAP") && ipt(false, "-t nat -A VPN_MSWAP -m owner --gid-owner 3981-3999 -j RETURN") && ipt(false, "-N VPN_MSWAPQ")
	for _, u := range us {
		if !ok {
			break
		}
		// куски портов подряд, между ними — случайно, по длине куска
		rs, left := runs(u.ps), len(u.ps)
		for i, r := range rs {
			k, m := r[1]-r[0]+1, ""
			if i < len(rs)-1 {
				m = fmt.Sprintf("-m statistic --mode random --probability %.4f ", float64(k)/float64(left))
			}
			left -= k
			ok = ok && ipt(false, fmt.Sprintf("-t nat -A VPN_MSWAP -p tcp -d %s -m owner --socket-exists %s-j SNAT --to-source %s:%d-%d", u.a, m, ip, r[0], r[1]))
		}
		ok = ok && ipt(false, fmt.Sprintf("-A VPN_MSWAPQ -p udp -d %s -m conntrack --ctstate NEW -m owner --uid-owner 10000-19999 -j REJECT", u.a))
	}
	ok = ok && len(us) > 0 && relayOn(us) && ipt(false, "-t nat -I "+strings.Replace(hook(), "POSTROUTING", "POSTROUTING 1", 1)) &&
		ipt(false, "-I "+strings.Replace(hookq(), "OUTPUT", "OUTPUT 1", 1))
	if !ok {
		rulesOff()
		say("ERR правила не встали")
	}
	say("волна: подмена к %d адресам", len(us))
	state(fmt.Sprintf("wave %d %d", t0.Unix(), len(us)))

	umu.Lock()
	now = us
	umu.Unlock()
	relayed.Store(0)
	relayBad.Store(0)
	stop := make(chan bool)
	fresher.Store(0)
	staler.Store(0)
	renew(us, stop)
	good, killed := 0, 0
	lastProbe := time.Now()
	for i := 0; good < 3 && time.Since(t0) < waveMax; {
		time.Sleep(2 * time.Second)
		killed += killStuck()
		if time.Since(lastProbe) < 3*time.Second {
			continue
		}
		lastProbe = time.Now()
		a := w[i%len(w)]
		i++
		if !sim() && fresh(a, nameOf(a), probePort()) == nil {
			good++
		} else {
			good = 0
		}
	}
	close(stop)
	rulesOff()
	umu.Lock()
	now = nil
	umu.Unlock()
	say("конец волны, %d с, порвано молчащих %d, освежено портов %d (молчали %d), принято к чужим серверам %d (молчали %d)", int(time.Since(t0).Seconds()), killed, fresher.Load(), staler.Load(),
		relayed.Load(), relayBad.Load())
	p.Lock()
	for _, t := range p.ts {
		t.closeAll()
	}
	p.bank = 1 - p.bank
	p.busy = false
	p.Unlock()
}

// соединения приложений к Meta, где отправленное не подтверждено: 3 повтора подряд и тишина дольше 6 с. Приложение держалось бы за них до
// конца волны (13:07 — видео Facebook), а новое пойдёт через порты запаса
func killStuck() (n int) {
	o, _ := run("ss", "-tnie", "state", "established")
	head := ""
	for _, l := range strings.Split(o, "\n") {
		if l != "" && l[0] != ' ' && l[0] != '\t' {
			head = l
			continue
		}
		h, f := strings.Fields(head), strings.Fields(l)
		if len(h) < 5 || !strings.HasSuffix(h[3], ":443") {
			continue
		}
		uid := 0
		for _, w := range append(h, f...) {
			if s, ok := strings.CutPrefix(w, "uid:"); ok {
				uid, _ = strconv.Atoi(s)
			}
		}
		v := map[string]int{}
		for _, w := range f {
			k, x, _ := strings.Cut(w, ":")
			v[k], _ = strconv.Atoi(x)
		}
		// сокет IPv6 к адресу IPv4 — «[::ffff:1.2.3.4]:443» (на 13T 8 из 29 у приложений); фильтр ss понимает и короткий вид
		d := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSuffix(h[3], ":443"), "[::ffff:"), "]")
		if uid < 10000 || v["unacked"] == 0 || v["backoff"] < 3 || v["lastack"] <= 6000 || !meta(d) {
			continue
		}
		run("ss", "-K", "-tn", "dst", d, "dport", "=", ":443", "sport", "=", ":"+h[2][strings.LastIndex(h[2], ":")+1:])
		n++
	}
	return
}

func main() {
	if len(os.Args) < 4 {
		fmt.Println("vtswap интерфейс conntrack файл_состояния [файл_имитации]")
		os.Exit(2)
	}
	wan, ctBin, stateFile = os.Args[1], os.Args[2], os.Args[3]
	if len(os.Args) > 4 {
		simFile = os.Args[4]
	}
	debug.SetGCPercent(50)
	for _, s := range strings.Fields("57.141.0.0/16 57.142.0.0/15 57.144.0.0/14 31.13.24.0/21 31.13.64.0/18 157.240.0.0/16 163.70.128.0/17 179.60.192.0/22 185.60.216.0/22 102.132.96.0/20 129.134.0.0/16") {
		nets = append(nets, netip.MustParsePrefix(s))
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() { <-sig; rulesOff(); os.Exit(0) }()
	rulesOff()
	ip := wanIP()
	say("старт, %s", wan)
	p := &pool{dead: map[string]time.Time{}, rest: map[string]map[int]time.Time{}}
	for _, a := range seed {
		p.add(a)
	}
	state("on 0 0 0")
	relay()
	go p.tend()
	lit := time.Now()
	scr, asleep := true, false
	for n := 0; ; n++ {
		if asleep { // включили экран — узнать быстрее; во сне процессора цикл и так стоит
			time.Sleep(2 * time.Second)
		} else {
			time.Sleep(5 * time.Second)
		}
		if n%2 == 0 || asleep {
			scr = screenOn()
		}
		if x := wanIP(); x != ip { // порты держатся за адресом: демон запустит заново
			rulesOff()
			say("сменился адрес")
			os.Exit(0)
		}
		if scr || sim() {
			lit = time.Now()
			if asleep {
				asleep = false
				p.Lock()
				p.idle = false
				p.Unlock()
				if p.wokeInWave() {
					p.wave(p.restAddrs())
					continue
				}
				p.Lock()
				p.busy = false
				p.Unlock()
			}
		} else if !asleep && (time.Since(lit) > idleOff || simIs("sleep")) {
			asleep = true
			p.Lock()
			p.busy, p.idle = true, true
			for _, t := range p.ts {
				t.closeAll()
			}
			p.Unlock()
			state("sleep")
			go p.refresh()
		}
		if asleep {
			continue
		}
		if n%3 == 0 {
			p.learn()
		}
		w := p.witness()
		if len(w) < 3 {
			continue
		}
		if !sim() {
			a := w[n%3]
			if fresh(a, nameOf(a), probePort()) != errTLS || !silent(w) {
				continue
			}
			time.Sleep(time.Second)
			if fresh("142.251.150.4", "www.google.com", probePort()) != nil || !silent(w) || !bypassOld() {
				continue
			}
		}
		p.wave(w)
	}
}
