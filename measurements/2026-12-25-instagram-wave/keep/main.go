// keep — что в волну Meta живёт: заранее держит открытые соединения и испытывает их, когда новые перестают открываться.
//
//	молчит N  — запрос, потом N с полной тишины, и так по кругу (N = 5, 15, 30, 50; дольше ~60–110 с тишины Meta закрывает сама);
//	держим N  — то же, но TCP keepalive раз в 3 с (пустой ACK, как bin/vtpoke).
//
// Волна — два провала новых соединений подряд при живой посторонней точке (-ctl). В волну оборванное не переоткрывается: видно, что дожило.
// Ещё «порт» — новое соединение с порта, на котором только что сбросили живое, и «новое» рядом для сравнения.
// keep -a адрес -n имя -ctl адрес:имя -t секунд [-sim файл — есть файл: считать волной (проверка самого стенда)]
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
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	addr = flag.String("a", "57.144.74.192", "адрес")
	name = flag.String("n", "scontent-hel3-1.cdninstagram.com", "имя")
	ctl  = flag.String("ctl", "142.251.150.4:www.google.com", "посторонняя точка: адрес:имя")
	dur  = flag.Int("t", 14400, "секунд")
	sim  = flag.String("sim", "", "файл имитации волны")
	np   = flag.Int("np", 16, "живых соединений для пробы порта")
	only = flag.Bool("only", false, "только пробы порта, без «молчит» и «держим»")
	zone = flag.Int("z", 0, "часовой пояс, часов")
	mu   sync.Mutex
)

func say(f string, a ...any) {
	mu.Lock()
	fmt.Printf("%s %s\n", time.Now().In(time.FixedZone("", *zone*3600)).Format("15:04:05"), fmt.Sprintf(f, a...))
	mu.Unlock()
}

type conn struct {
	c    *tls.Conn
	r    *bufio.Reader
	born time.Time
	last time.Time // последний обмен
	port int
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
	return &conn{c, bufio.NewReader(c), now, now, t.LocalAddr().(*net.TCPAddr).Port}, nil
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
	return nil
}

// закрыть: rst — сбросом (порт сразу свободен)
func (k *conn) close(rst bool) {
	if rst {
		k.c.NetConn().(*net.TCPConn).SetLinger(0)
		k.c.NetConn().Close()
		return
	}
	k.c.Close()
}

func word(err error) string {
	if err == nil {
		return "ОТВЕТИЛО"
	}
	return err.Error()
}
func secs(t time.Time) int { return int(time.Since(t).Seconds() + 0.5) }

func fresh(a, n string) error {
	k, err := open(a, n, 0, 0)
	if err != nil {
		return err
	}
	err = k.get(n)
	k.close(false)
	return err
}

func main() {
	flag.Parse()
	ca, cn, _ := strings.Cut(*ctl, ":")
	var wave struct {
		sync.Mutex
		on    bool
		since time.Time
	}
	inWave := func() (bool, time.Time) { wave.Lock(); defer wave.Unlock(); return wave.on, wave.since }
	say("СТАРТ %s %s", *addr, *name)
	end := time.Now().Add(time.Duration(*dur) * time.Second)

	var ws []*worker
	gaps := []int{5, 15, 30, 50}
	if *only {
		gaps = nil
	}
	for _, gap := range gaps {
		for i := 0; i < 2; i++ {
			ws = append(ws, &worker{name: "молчит", gap: gap}, &worker{name: "держим", gap: gap, ka: 3 * time.Second})
		}
	}
	for i := 0; i < *np; i++ {
		ws = append(ws, &worker{name: "порт", gap: 45, ka: 3 * time.Second})
	}
	for i, w := range ws {
		go w.run(time.Duration(i)*700*time.Millisecond, inWave)
	}

	bad := 0
	for time.Now().Before(end) {
		err := fresh(*addr, *name)
		simulated := false
		if *sim != "" {
			_, e := os.Stat(*sim)
			simulated = e == nil
		}
		if simulated {
			err = fmt.Errorf("имитация")
		}
		w, since := inWave()
		if err != nil && !w {
			if e := fresh(ca, cn); e != nil {
				bad = 0
				time.Sleep(3 * time.Second)
				continue
			}
			bad++
			if bad == 1 {
				say("ПРОВАЛ нового: %s", word(err))
				time.Sleep(time.Second)
				continue
			}
			wave.Lock()
			wave.on, wave.since = true, time.Now()
			wave.Unlock()
			say("ВОЛНА НАЧАЛО: открытых %d", report(ws, false))
			go stage(inWave, ws)
			continue
		}
		if err == nil {
			bad = 0
			if w {
				say("ВОЛНА КОНЕЦ, длилась %d с", secs(since))
				report(ws, true)
				wave.Lock()
				wave.on = false
				wave.Unlock()
			}
		}
		time.Sleep(4 * time.Second)
	}
	say("СТОП")
}

type worker struct {
	name string
	gap  int
	ka   time.Duration
	sync.Mutex
	k       *conn
	ok, okW int // ответов: всего на этом соединении, в волну
}

func (w *worker) run(delay time.Duration, inWave func() (bool, time.Time)) {
	time.Sleep(delay)
	for {
		on, since := inWave()
		w.Lock()
		if w.k == nil && !on {
			if x, err := open(*addr, *name, w.ka, 0); err == nil {
				w.k, w.ok, w.okW = x, 0, 0
			}
		}
		if w.k != nil {
			idle := secs(w.k.last)
			if err := w.k.get(*name); err != nil {
				tag := "ПОКОЙ"
				if on {
					tag = fmt.Sprintf("ВОЛНА +%d", secs(since))
				}
				say("%s %s %d с: тишины=%d возраст=%d ответов=%d %s", tag, w.name, w.gap, idle, secs(w.k.born), w.ok, word(err))
				w.k.close(true)
				w.k = nil
			} else {
				w.ok++
				if on {
					w.okW++
				}
			}
		}
		w.Unlock()
		time.Sleep(time.Duration(w.gap) * time.Second)
	}
}

// сколько соединений открыто; full — строка по каждому виду: живо, ответов за волну
func report(ws []*worker, full bool) int {
	live := 0
	type sum struct{ n, live, ok int }
	m := map[string]*sum{}
	var order []string
	for _, w := range ws {
		w.Lock()
		key := fmt.Sprintf("%s %d с", w.name, w.gap)
		x := m[key]
		if x == nil {
			x = &sum{}
			m[key] = x
			order = append(order, key)
		}
		x.n++
		x.ok += w.okW
		if w.k != nil {
			x.live++
			live++
		}
		if full {
			w.okW = 0
		}
		w.Unlock()
	}
	if full {
		for _, key := range order {
			say("ИТОГ %s: живы %d/%d, ответов за волну %d", key, m[key].live, m[key].n, m[key].ok)
		}
	}
	return live
}

// закрыть без единого пакета в сеть (TCP_REPAIR): фильтр и сервер считают соединение живым
func (k *conn) vanish() bool {
	rc, err := k.c.NetConn().(*net.TCPConn).SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	rc.Control(func(fd uintptr) { ok = repair(fd) == nil })
	k.c.NetConn().Close()
	return ok
}

// волна: просто новое по расписанию, а на портах живых соединений — новое через d секунд после закрытия: сбросом или молча.
// Сработало — тот же порт ещё до 4 раз подряд («цепочка»)
func stage(inWave func() (bool, time.Time), ws []*worker) {
	_, t0 := inWave()
	go func() {
		for _, at := range []int{0, 5, 10, 15, 20, 30, 45, 60, 90, 120, 180, 240, 300} {
			for secs(t0) < at {
				time.Sleep(300 * time.Millisecond)
			}
			if w, _ := inWave(); !w {
				return
			}
			say("ВОЛНА +%d новое: %s", secs(t0), word(fresh(*addr, *name)))
		}
	}()
	type probe struct {
		how string
		d   float64
	}
	ps := []probe{{"сброс", 0.2}, {"молча", 0.2}, {"сброс", 3}, {"молча", 3}, {"сброс", 10}, {"молча", 10}, {"сброс", 25}, {"молча", 25}, {"молча", 60}, {"сброс", 60}, {"молча", 120}, {"молча", 200}, {"сброс", 0.2}, {"молча", 0.2}, {"сброс", 1}, {"молча", 25}}
	n := 0
	for _, w := range ws {
		if w.name != "порт" || n >= len(ps) {
			continue
		}
		p := ps[n]
		n++
		go func(w *worker, p probe, i int) {
			time.Sleep(time.Duration(i) * 250 * time.Millisecond)
			w.Lock()
			k := w.k
			w.k = nil
			w.Unlock()
			if k == nil {
				return
			}
			tag := func() string { return fmt.Sprintf("ВОЛНА +%d порт %s %.1f с", secs(t0), p.how, p.d) }
			if err := k.get(*name); err != nil {
				say("%s: старое уже %s", tag(), word(err))
				k.close(true)
				return
			}
			if p.how == "сброс" {
				k.close(true)
			} else if !k.vanish() {
				say("%s: TCP_REPAIR не вышел", tag())
				return
			}
			time.Sleep(time.Duration(p.d * float64(time.Second)))
			for c := 0; c < 5; c++ {
				if on, _ := inWave(); !on {
					say("%s: волна кончилась раньше", tag())
					return
				}
				x, err := open(*addr, *name, 0, k.port)
				if err == nil {
					err = x.get(*name)
					x.close(true)
				}
				say("%s, раз %d: %s", tag(), c+1, word(err))
				if err != nil {
					return
				}
				time.Sleep(time.Second)
			}
		}(w, p, n)
	}
}
