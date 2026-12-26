// swap — стенд: в волну Meta подставляет новым соединениям приложений порты, с которых недавно было живое соединение к тому же адресу.
//
// В покое держит по -per соединений к каждому адресу Meta, которыми пользуется телефон (учит их из conntrack), с подряд идущих портов.
// Волна (три адреса молчат, Google жив): запас, кроме двух соединений на адрес, закрывается обычным образом (FIN), записи conntrack о нём снимаются,
// и новые TCP 443 телефона к этому адресу получают SNAT на порты запаса; новый QUIC к нему — отказ (в волну он мёртв). После волны правила снимаются.
// В волну каждые ~6 с: «подмена» — своя проба через те же правила, «без» — рядом без подмены; соединения приложений считаются по conntrack.
// swap -t секунд -w интерфейс [-sim файл — есть файл: считать волной] ; правила — цепочки PSWAP, PSWAP2, PSWAPQ
package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	name   = flag.String("n", "scontent-hel3-1.cdninstagram.com", "имя")
	list   = flag.String("a", "57.144.74.192,157.240.205.63,31.13.72.53,57.144.75.32,57.144.223.32,157.240.205.11,57.144.244.141,57.144.74.141,57.145.8.5,57.144.74.1,57.144.74.128,31.13.72.12", "адреса на старте; 57.144.75.32 и 57.144.223.32 — WhatsApp по TLS, 157.240.205.11 — видео и картинки Facebook")
	ctl    = flag.String("ctl", "142.251.150.4:www.google.com", "посторонняя точка")
	wan    = flag.String("w", "rmnet_data1", "интерфейс")
	ctb    = flag.String("ct", "conntrack", "путь к conntrack")
	dur    = flag.Int("t", 3600, "секунд")
	per    = flag.Int("per", 14, "соединений на адрес; первым семи — 24")
	bareOn = flag.Bool("bare", false, "нечётные адреса — только TCP, без TLS (26.12 12:35: не хватает)")
	most   = flag.Int("max", 16, "адресов")
	sim    = flag.String("sim", "", "файл имитации")
	zone   = flag.Int("z", 0, "часовой пояс")
	mu     sync.Mutex
	nets   []netip.Prefix
)

// порты: запас 12000–13023 (два банка по 512: в следующую волну — другой), пробы с подменой 16000–16999, пробы без неё 17000–17999.
// Нечётные адреса запаса — «голые»: только рукопожатие TCP, без TLS и запросов, переоткрываются раз в 45 с (проверка: хватает ли фильтру этого)
const base, slot = 12000, 32

func say(f string, a ...any) {
	mu.Lock()
	fmt.Printf("%s %s\n", time.Now().In(time.FixedZone("", *zone*3600)).Format("15:04:05"), fmt.Sprintf(f, a...))
	mu.Unlock()
}

type conn struct {
	raw  net.Conn // голое
	c    *tls.Conn
	r    *bufio.Reader
	born time.Time
	last time.Time // последний обмен
	port int
	gone bool // сервер закрывает после ответа: закрыто сразу и обычно, порт открыть заново через 90 с
}

// имя для адреса: серверы Facebook с чужим именем отвечают 404 и закрывают
func nameOf(a string) string {
	switch a {
	case "157.240.205.11":
		return "scontent-hel3-1.xx.fbcdn.net"
	case "31.13.72.12":
		return "static.xx.fbcdn.net"
	}
	return *name
}

func open(a, n string, ka time.Duration, lport int) (*conn, error) {
	d := net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1}
	if ka > 0 {
		d.KeepAliveConfig = net.KeepAliveConfig{Enable: true, Idle: ka, Interval: ka, Count: 20}
	}
	if lport > 0 {
		d.LocalAddr = &net.TCPAddr{Port: lport}
	}
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) { reuse(fd) })
	}
	t, err := d.Dial("tcp4", net.JoinHostPort(a, "443"))
	if err != nil {
		return nil, fmt.Errorf("TCP")
	}
	c := tls.Client(t, &tls.Config{ServerName: n, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
	defer stop()
	if err := c.HandshakeContext(ctx); err != nil {
		t.(*net.TCPConn).SetLinger(0)
		t.Close()
		return nil, fmt.Errorf("TLS")
	}
	now := time.Now()
	return &conn{c: c, r: bufio.NewReader(c), born: now, last: now, port: t.LocalAddr().(*net.TCPAddr).Port}, nil
}

// запрос по открытому соединению; ошибка: молчит / закрыто
func (k *conn) get(n string) error {
	k.c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(k.c, "GET /favicon.ico HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.9\r\nAccept: */*\r\n\r\n", n)
	resp, err := http.ReadResponse(k.r, nil)
	if err != nil {
		if e, ok := err.(net.Error); ok && e.Timeout() {
			return fmt.Errorf("молчит")
		}
		return fmt.Errorf("закрыто")
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	k.last = time.Now()
	if err != nil {
		return fmt.Errorf("тело")
	}
	if resp.Close {
		k.gone = true
		k.c.Close()
	}
	return nil
}

// закрыть: rst — сбросом (порт сразу свободен)
func (k *conn) close(rst bool) {
	if k.raw != nil {
		k.raw.Close()
		return
	}
	if rst {
		k.c.NetConn().(*net.TCPConn).SetLinger(0)
		k.c.NetConn().Close()
		return
	}
	k.c.Close()
}

// обход модуля работает дольше 40 с: иначе «волна» — это перезапуск модуля
func bypassOld() bool {
	return exec.Command("sh", "-c", `read u _ < /proc/uptime; for p in $(pgrep -f "nfqws2.*--qnum=200"); do cat /proc/$p/stat 2>/dev/null; done | awk -v u=$u '{sub(/.*\) /, ""); if (u - $20 / 100 > 40) f = 1} END{exit !f}'`).Run() == nil
}

// идёт имитация волны
func busySim() bool {
	if *sim == "" {
		return false
	}
	_, e := os.Stat(*sim)
	return e == nil
}

func secs(t time.Time) int { return int(time.Since(t).Seconds() + 0.5) }

func fresh(a, n string, lport int) error {
	k, err := open(a, n, 0, lport)
	if err != nil {
		return err
	}
	err = k.get(n)
	k.close(false)
	return err
}

func ipt(quiet bool, a string) bool {
	o, err := exec.Command("iptables", append([]string{"-w", "5"}, strings.Fields(a)...)...).CombinedOutput()
	if err != nil && !quiet {
		say("ERR iptables %s: %s", a, strings.TrimSpace(string(o)))
	}
	return err == nil
}

func rulesOff() {
	for _, r := range []string{"-t nat -D POSTROUTING -o " + *wan + " -p tcp --dport 443 -j PSWAP", "-t nat -F PSWAP", "-t nat -X PSWAP", "-t nat -F PSWAP2", "-t nat -X PSWAP2",
		"-D OUTPUT -o " + *wan + " -p udp --dport 443 -j PSWAPQ", "-F PSWAPQ", "-X PSWAPQ"} {
		ipt(true, r)
	}
}

type target struct {
	addr string
	idx  int
	ks   []*conn
	pt   map[int]int       // место запаса → порт, если свой не открылся
	bad  map[int]time.Time // порт не открылся: 30 с не пробовать, чтобы не держал остальные (только tend)
	seen time.Time
}

type pool struct {
	sync.Mutex
	bank int
	ts   []*target
	busy bool // волна: запас не трогать
}

func count(t *target) int {
	if t.idx < 7 {
		return 24
	}
	return *per
}

// голое соединение: только TCP
func bare(a string, lport int) (*conn, error) {
	d := net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1, LocalAddr: &net.TCPAddr{Port: lport}}
	d.Control = func(_, _ string, rc syscall.RawConn) error { return rc.Control(func(fd uintptr) { reuse(fd) }) }
	t, err := d.Dial("tcp4", net.JoinHostPort(a, "443"))
	if err != nil {
		return nil, err
	}
	return &conn{raw: t, last: time.Now(), port: lport}, nil
}

func (p *pool) port(t *target, i int) int {
	if q, ok := t.pt[i]; ok {
		return q
	}
	return base + p.bank*512 + t.idx*slot + i
}

// порт не открылся: месту i — свободный запасной из того же диапазона, давно не пробованный
func (p *pool) swapPort(t *target, i int) {
	busy := map[int]bool{}
	for j := 0; j < count(t); j++ {
		busy[p.port(t, j)] = true
	}
	lo := base + p.bank*512 + t.idx*slot
	for q := lo; q < lo+slot; q++ {
		if !busy[q] && time.Since(t.bad[q]) > 5*time.Minute {
			if t.pt == nil {
				t.pt = map[int]int{}
			}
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
	for _, t := range p.ts {
		if t.addr == a {
			t.seen = time.Now()
			return
		}
	}
	if len(p.ts) < *most {
		p.ts = append(p.ts, &target{addr: a, idx: len(p.ts), seen: time.Now()})
		say("адрес %s в запас (%d)", a, len(p.ts))
		return
	}
	// вытеснить давно не встречавшийся
	old := p.ts[0]
	for _, t := range p.ts {
		if t.seen.Before(old.seen) {
			old = t
		}
	}
	if !p.busy && old.idx > 6 && time.Since(old.seen) > time.Hour {
		for _, k := range old.ks {
			if k != nil {
				k.close(false)
			}
		}
		say("адрес %s вместо %s", a, old.addr)
		old.addr, old.ks, old.seen = a, nil, time.Now()
	}
}

// держать запас: пустые места открыть, остальным — запрос раз в 45 с
func (p *pool) tend() {
	for {
		p.Lock()
		ts := append([]*target(nil), p.ts...)
		p.Unlock()
		var wg sync.WaitGroup
		for _, t := range ts {
			wg.Add(1)
			go func(t *target) {
				defer wg.Done()
				fail := 0
				if t.bad == nil {
					t.bad = map[int]time.Time{}
				}
				for i := 0; i < count(t); i++ {
					p.Lock()
					if p.busy {
						p.Unlock()
						return
					}
					for len(t.ks) < count(t) {
						t.ks = append(t.ks, nil)
					}
					k, a, port := t.ks[i], t.addr, p.port(t, i)
					p.Unlock()
					if k != nil && (time.Since(k.last) < 45*time.Second || k.gone && time.Since(k.last) < 90*time.Second) {
						continue
					}
					if k != nil && k.gone {
						k = nil
					}
					if *bareOn && t.idx%2 == 1 {
						if k != nil {
							k.close(false)
							time.Sleep(50 * time.Millisecond)
						}
						x, err := bare(a, port)
						p.Lock()
						if p.busy {
							if err == nil {
								x.close(false)
							}
							p.Unlock()
							return
						}
						if t.ks[i] = nil; err == nil {
							t.ks[i] = x
						}
						p.Unlock()
						continue
					}
					if k == nil && time.Since(t.bad[port]) < 30*time.Second {
						continue
					}
					if k == nil {
						x, err := open(a, nameOf(a), 10*time.Second, port)
						if err != nil {
							t.bad[port] = time.Now()
							p.Lock()
							if !p.busy {
								p.swapPort(t, i)
							}
							p.Unlock()
							if fail++; fail > 2 {
								return // адрес молчит — в следующий круг
							}
							continue // занят один порт — остальные открыть
						}
						k = x
					}
					bad := k.get(nameOf(a)) != nil
					p.Lock()
					if p.busy || t.addr != a || i >= len(t.ks) {
						p.Unlock()
						return
					}
					if bad {
						k.close(false)
						t.ks[i] = nil
					} else {
						t.ks[i] = k
					}
					p.Unlock()
				}
			}(t)
		}
		wg.Wait()
		p.Lock()
		o := time.Now().In(time.FixedZone("", *zone*3600)).Format("15:04:05") + fmt.Sprintf(" набор %d:", p.bank+1)
		for _, t := range p.ts {
			n := 0
			for _, k := range t.ks {
				if k != nil {
					n++
				}
			}
			o += fmt.Sprintf(" %s %d/%d", t.addr, n, count(t))
		}
		p.Unlock()
		os.WriteFile("swap.stock", []byte(o+"\n"), 0644)
		time.Sleep(3 * time.Second)
	}
}

// строка conntrack: протокол, адрес, порт отправителя, порт после подмены, принято байт
type flow struct {
	proto, dst       string
	sport, nat, recv int
}

func flows() []flow {
	b, _ := os.ReadFile("/proc/net/nf_conntrack")
	var out []flow
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) < 8 || f[0] != "ipv4" {
			continue
		}
		x := flow{proto: f[2]}
		var sp, dp, by, dst []string
		for _, w := range f {
			k, v, _ := strings.Cut(w, "=")
			switch k {
			case "sport":
				sp = append(sp, v)
			case "dport":
				dp = append(dp, v)
			case "bytes":
				by = append(by, v)
			case "dst":
				dst = append(dst, v)
			}
		}
		if len(dst) < 2 || len(sp) < 2 || len(dp) < 2 || dp[0] != "443" {
			continue
		}
		ip, err := netip.ParseAddr(dst[0])
		if err != nil {
			continue
		}
		meta := false
		for _, n := range nets {
			if n.Contains(ip) {
				meta = true
			}
		}
		if !meta {
			continue
		}
		x.dst = dst[0]
		x.sport, _ = strconv.Atoi(sp[0])
		x.nat, _ = strconv.Atoi(dp[1])
		if len(by) > 1 {
			x.recv, _ = strconv.Atoi(by[1])
		}
		out = append(out, x)
	}
	return out
}

// порты самого стенда и ports.sh
func own(p int) bool { return p >= 12000 && p < 18000 || p >= 20000 && p < 30000 }

func wanIP() string {
	i, err := net.InterfaceByName(*wan)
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

func (p *pool) wave(t0 time.Time, over func() bool) {
	p.Lock()
	p.busy = true
	ip := wanIP()
	type used struct {
		a  string
		ps []int
	}
	var us []used
	for _, t := range p.ts {
		n := 0
		var ps []int
		for i := len(t.ks) - 1; i >= 2; i-- {
			if t.ks[i] != nil {
				t.ks[i].close(false)
				ps = append(ps, p.port(t, i))
				n++
			}
		}
		if n >= 3 {
			us = append(us, used{t.addr, ps})
		}
		say("запас %s: закрыто %d%s", t.addr, n, map[bool]string{true: ", голые"}[*bareOn && t.idx%2 == 1])
	}
	p.Unlock()
	base0 := map[int]bool{}
	for _, f := range flows() {
		base0[f.sport] = true
	}
	time.Sleep(700 * time.Millisecond)
	for _, u := range us {
		var wg sync.WaitGroup
		for _, q := range u.ps {
			wg.Add(1)
			go func(q int) {
				defer wg.Done()
				exec.Command(*ctb, "-D", "-p", "tcp", "-d", u.a, "--sport", strconv.Itoa(q), "--dport", "443").Run()
			}(q)
		}
		wg.Wait()
	}
	rulesOff()
	for _, r := range []string{"-t nat -N PSWAP2", "-t nat -N PSWAP", "-N PSWAPQ",
		"-t nat -A PSWAP -p tcp --sport 16000:16999 -j PSWAP2", "-t nat -A PSWAP -p tcp --sport 12000:13023 -j RETURN",
		"-t nat -A PSWAP -m owner --gid-owner 3961-3985 -j RETURN", "-t nat -A PSWAP -j PSWAP2"} {
		ipt(false, r)
	}
	for _, u := range us {
		// только проверенные порты: куски подряд, между ними — случайно по длине куска (13:21: в диапазон попадали неоткрывшиеся, 57.144.244.141 — 7 из 32)
		rs, left := runs(u.ps), len(u.ps)
		for i, r := range rs {
			k, m := r[1]-r[0]+1, ""
			if i < len(rs)-1 {
				m = fmt.Sprintf("-m statistic --mode random --probability %.4f ", float64(k)/float64(left))
			}
			left -= k
			ipt(false, fmt.Sprintf("-t nat -A PSWAP2 -p tcp -d %s %s-j SNAT --to-source %s:%d-%d", u.a, m, ip, r[0], r[1]))
		}
		ipt(false, fmt.Sprintf("-A PSWAPQ -p udp -d %s -m conntrack --ctstate NEW -m owner --uid-owner 10000-19999 -j REJECT", u.a))
	}
	ipt(false, "-t nat -I POSTROUTING 1 -o "+*wan+" -p tcp --dport 443 -j PSWAP")
	ipt(false, "-I OUTPUT 1 -o "+*wan+" -p udp --dport 443 -j PSWAPQ")
	say("правила стоят на +%d с, адресов %d", secs(t0), len(us))

	type app struct{ big, mid, small int }
	best := map[string]flow{} // соединения приложений за волну
	stop := make(chan bool)
	var fm sync.Mutex
	var fw sync.WaitGroup
	fw.Add(1)
	go func() {
		defer fw.Done()
		for {
			for _, f := range flows() {
				if own(f.sport) || base0[f.sport] {
					continue
				}
				key := fmt.Sprint(f.proto, f.dst, f.sport)
				fm.Lock()
				if b, ok := best[key]; !ok || f.recv > b.recv {
					best[key] = f
				}
				fm.Unlock()
			}
			select {
			case <-stop:
				return
			case <-time.After(time.Second):
			}
		}
	}()
	res := map[string][2]int{}
	tp, cp := 16000+int(time.Now().Unix()%400), 17000+int(time.Now().Unix()%400)
	open2 := 0 // кругов подряд, где без подмены проходит почти всё: волны нет (13:15 ложная держалась на коротких срывах)
	for !over() && open2 < 2 && time.Since(t0) < 20*time.Minute {
		b0 := res["без"]
		var wg sync.WaitGroup
		var rm sync.Mutex
		var line []string
		for _, u := range us {
			for _, m := range []string{"подмена", "без"} {
				q := &tp
				if m == "без" {
					q = &cp
				}
				*q++
				wg.Add(1)
				go func(a, m string, port int) {
					defer wg.Done()
					s := time.Now()
					err := fresh(a, nameOf(a), port)
					rm.Lock()
					defer rm.Unlock()
					r := res[m]
					r[1]++
					if err == nil {
						r[0]++
						line = append(line, fmt.Sprintf("%s %s да %.1f", m, a, time.Since(s).Seconds()))
					} else {
						line = append(line, m+" "+a+" "+err.Error())
					}
					res[m] = r
				}(u.a, m, *q)
			}
		}
		wg.Wait()
		if b := res["без"]; !busySim() && (b[0]-b0[0])*10 >= (b[1]-b0[1])*8 {
			open2++
		} else {
			open2 = 0
		}
		sort.Strings(line)
		say("+%d %s", secs(t0), strings.Join(line, "; "))
		for i := 0; i < 5 && !over(); i++ {
			time.Sleep(time.Second)
		}
	}
	rulesOff()
	close(stop)
	fw.Wait()
	sum := map[string]*app{}
	for _, f := range best {
		k := f.proto + " " + f.dst + " мимо запаса"
		if f.nat >= 12000 && f.nat < 13024 {
			k = f.proto + " " + f.dst + " С ПОДМЕНОЙ"
		}
		if sum[k] == nil {
			sum[k] = &app{}
		}
		s := sum[k]
		switch {
		case f.recv > 3000:
			s.big++
		case f.recv > 0:
			s.mid++
		default:
			s.small++
		}
	}
	say("ИТОГ волны %d с: подмена %d из %d, без подмены %d из %d", secs(t0), res["подмена"][0], res["подмена"][1], res["без"][0], res["без"][1])
	for k, s := range sum {
		say("ИТОГ приложения %s: получили данные %d, меньше 3 КБ %d, ничего %d", k, s.big, s.mid, s.small)
	}
	p.Lock()
	for _, t := range p.ts {
		for _, k := range t.ks {
			if k != nil {
				k.close(false)
			}
		}
		t.ks, t.pt = nil, nil
	}
	p.bank = 1 - p.bank
	p.busy = false
	p.Unlock()
}

func main() {
	flag.Parse()
	for _, s := range strings.Fields("57.141.0.0/16 57.142.0.0/15 57.144.0.0/14 31.13.24.0/21 31.13.64.0/18 157.240.0.0/16 163.70.128.0/17 179.60.192.0/22 185.60.216.0/22 102.132.96.0/20 129.134.0.0/16") {
		nets = append(nets, netip.MustParsePrefix(s))
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT, syscall.SIGHUP)
	go func() { <-sig; rulesOff(); say("СТОП по сигналу"); os.Exit(1) }()
	rulesOff()
	say("СТАРТ %s", wanIP())
	p := &pool{}
	for _, a := range strings.Split(*list, ",") {
		p.add(a)
	}
	go p.tend()
	go func() {
		for {
			for _, f := range flows() {
				if !own(f.sport) && f.recv > 3000 {
					p.add(f.dst)
				}
			}
			time.Sleep(15 * time.Second)
		}
	}()
	ca, cn, _ := strings.Cut(*ctl, ":")
	forced := func() bool {
		if *sim == "" {
			return false
		}
		_, e := os.Stat(*sim)
		return e == nil
	}
	port := 17500
	try := func(i int) bool {
		p.Lock()
		a := p.ts[i%3].addr // волну видно по трём проверенным адресам
		p.Unlock()
		port++
		if port > 17970 {
			port = 17500
		}
		return fresh(a, nameOf(a), port) == nil
	}
	end := time.Now().Add(time.Duration(*dur) * time.Second)
	last := time.Now()
	for n := 0; time.Now().Before(end); n++ {
		if !forced() && try(n) {
			if time.Since(last) > 30*time.Minute {
				last = time.Now()
				p.Lock()
				live := 0
				for _, t := range p.ts {
					for _, k := range t.ks {
						if k != nil {
							live++
						}
					}
				}
				say("жив: адресов %d, в запасе соединений %d", len(p.ts), live)
				p.Unlock()
			}
			time.Sleep(5 * time.Second)
			continue
		}
		t0 := time.Now()
		if !forced() {
			ok := make([]bool, 3)
			var wg sync.WaitGroup
			for i := range ok {
				wg.Add(1)
				pp := 17990 - i
				p.Lock()
				a := p.ts[i].addr
				p.Unlock()
				go func(i int) { defer wg.Done(); ok[i] = fresh(a, nameOf(a), pp) == nil }(i)
			}
			g := fresh(ca, cn, 0) == nil
			wg.Wait()
			if !ok[0] && !ok[1] && !ok[2] && g { // ещё раз: волна — это надолго
				for r := 0; r < 2 && !ok[0] && !ok[1] && !ok[2]; r++ {
					for i := range ok {
						ok[i] = try(i)
					}
				}
			}
			if !bypassOld() {
				say("обход модуля перезапускается, не волна")
				time.Sleep(10 * time.Second)
				continue
			}
			if ok[0] || ok[1] || ok[2] || !g {
				say("срыв, не волна: %v, Google %v", ok, g)
				time.Sleep(3 * time.Second)
				continue
			}
		}
		say("ВОЛНА НАЧАЛО")
		var lm sync.Mutex
		good := 0
		done := make(chan bool)
		go func() {
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				case <-time.After(3 * time.Second):
				}
				r := !forced() && try(i)
				lm.Lock()
				if r {
					good++
				} else {
					good = 0
				}
				lm.Unlock()
			}
		}()
		p.wave(t0, func() bool { lm.Lock(); defer lm.Unlock(); return good >= 3 })
		close(done)
		say("ВОЛНА КОНЕЦ, длилась %d с", secs(t0))
	}
	rulesOff()
	say("СТОП")
}
