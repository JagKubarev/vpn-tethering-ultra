// portgo — помнит ли фильтр удачный порт на стойках gvt1 (Play). Стандартный ввод — строки «адрес ссылка». На каждую стойку -l линий:
// соединение со случайного порта, закрыть (сбросом либо молча — TCP_REPAIR), через -d секунд ещё раз с того же порта и рядом — с нового.
// portgo -t секунд -d секунд [-quiet]
// -watch: раз в минуту по одному соединению на стойку; молчат два и больше — полоса молчания: 45 с подряд сравнение «запрос сразу» с паузой 0,3 и 1 с
// перед ним (рукопожатие без малого окна проходит примерно в половине случаев — непрошедшие не в счёт).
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
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	dur   = flag.Int("t", 40, "секунд")
	delay = flag.Float64("d", 0.3, "пауза перед повтором порта, с")
	lines = flag.Int("l", 3, "линий на стойку")
	quiet = flag.Bool("quiet", false, "закрывать молча")
	size  = flag.Int("b", 150000, "байт")
	watch = flag.Bool("watch", false, "ждать полосу молчания")
	force = flag.Bool("force", false, "сравнить сразу — проверка")
	zone  = flag.Int("z", 0, "часовой пояс, часов")
	mu    sync.Mutex
	pairs = map[string]int{}
	speed = map[string][]float64{}
)

func sock(f func(fd uintptr)) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error { return rc.Control(f) }
}

func try(a, link string, lport, off int, pause float64) (int, string, float64) {
	u, _ := url.Parse(link)
	d := net.Dialer{Timeout: 3 * time.Second, KeepAlive: -1, Control: sock(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) })}
	if lport > 0 {
		d.LocalAddr = &net.TCPAddr{Port: lport}
	}
	t, err := d.Dial("tcp4", net.JoinHostPort(a, "443"))
	if err != nil {
		if strings.Contains(err.Error(), "assign") || strings.Contains(err.Error(), "in use") {
			return lport, "занят", 0
		}
		return lport, "нетTCP", 0
	}
	port := t.LocalAddr().(*net.TCPAddr).Port
	defer func() {
		if *quiet {
			if rc, e := t.(*net.TCPConn).SyscallConn(); e == nil {
				rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, 19, 1) })
			}
		} else {
			t.(*net.TCPConn).SetLinger(0)
		}
		t.Close()
	}()
	c := tls.Client(t, &tls.Config{ServerName: u.Hostname(), InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	if c.HandshakeContext(ctx) != nil {
		return port, "нетTLS", 0
	}
	time.Sleep(time.Duration(pause * float64(time.Second)))
	c.SetDeadline(time.Now().Add(6 * time.Second))
	t0 := time.Now()
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.9\r\nAccept: */*\r\nRange: bytes=%d-%d\r\n\r\n", u.RequestURI(), u.Hostname(), off, off+*size-1)
	r, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return port, "молчит", 0
	}
	defer r.Body.Close()
	if r.StatusCode != 206 {
		return port, fmt.Sprint("код", r.StatusCode), 0
	}
	n, _ := io.Copy(io.Discard, r.Body)
	if n < int64(*size) {
		return port, "замер", 0
	}
	return port, "да", float64(n) / 1024 / time.Since(t0).Seconds()
}

func say(f string, a ...any) {
	fmt.Printf("%s %s\n", time.Now().In(time.FixedZone("", *zone*3600)).Format("15:04:05"), fmt.Sprintf(f, a...))
}

// сторож полосы молчания
func band(links [][2]string) {
	end := time.Now().Add(time.Duration(*dur) * time.Second)
	ps := []float64{0, 0.3, 1}
	n, bands := 0, 0
	say("СТАРТ, стоек %d", len(links))
	for time.Now().Before(end) {
		n++
		var wg sync.WaitGroup
		var m sync.Mutex
		quietN, ok := 0, 0
		for _, l := range links {
			for i := 0; i < 2; i++ {
				wg.Add(1)
				go func(a, u string, i int) {
					defer wg.Done()
					_, x, _ := try(a, u, 0, ((n+i*7)%80+1)*1000000, 0)
					m.Lock()
					defer m.Unlock()
					if x == "молчит" {
						quietN++
					}
					if x == "да" {
						ok++
					}
				}(l[0], l[1], i)
			}
		}
		wg.Wait()
		if n%30 == 0 {
			say("жив: кругов %d, полос %d, сейчас ответили %d, молчат %d", n, bands, ok, quietN)
		}
		if quietN < 2 && !*force {
			time.Sleep(60 * time.Second)
			continue
		}
		bands++
		say("ПОЛОСА: ответили %d, молчат %d", ok, quietN)
		res := map[string]int{}
		stop := time.Now().Add(45 * time.Second)
		for k := 0; time.Now().Before(stop); k++ {
			for _, l := range links {
				for _, p := range ps {
					wg.Add(1)
					go func(a, u string, p float64, k int) {
						defer wg.Done()
						_, x, _ := try(a, u, 0, (k%80+1)*1000000, p)
						m.Lock()
						res[fmt.Sprintf("пауза %.1f %s", p, x)]++
						m.Unlock()
					}(l[0], l[1], p, k)
				}
			}
			wg.Wait()
		}
		for _, p := range ps {
			q := fmt.Sprintf("пауза %.1f ", p)
			say("ИТОГ %s: молчит %d из %d, замер %d, без рукопожатия %d", q, res[q+"молчит"], res[q+"молчит"]+res[q+"да"]+res[q+"замер"], res[q+"замер"], res[q+"нетTLS"]+res[q+"нетTCP"])
		}
		if *force {
			break
		}
		time.Sleep(60 * time.Second)
	}
	say("СТОП")
}

func main() {
	flag.Parse()
	end := time.Now().Add(time.Duration(*dur) * time.Second)
	var wg sync.WaitGroup
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	k := 0
	var links [][2]string
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) < 2 {
			continue
		}
		if *watch {
			links = append(links, [2]string{f[0], f[1]})
			continue
		}
		for l := 0; l < *lines; l++ {
			k++
			wg.Add(1)
			go func(a, link string, k int) {
				defer wg.Done()
				time.Sleep(time.Duration(k) * 90 * time.Millisecond)
				for i := k; time.Now().Before(end); i++ {
					off := (i%80 + 1) * 1000000
					p, x, _ := try(a, link, 0, off, 0)
					time.Sleep(time.Duration(*delay * float64(time.Second)))
					var y, z string
					var vy, vz float64
					var w sync.WaitGroup
					w.Add(2)
					go func() { defer w.Done(); _, y, vy = try(a, link, p, off, 0) }()
					go func() { defer w.Done(); _, z, vz = try(a, link, 0, off, 0) }()
					w.Wait()
					mu.Lock()
					pairs["после «"+x+"» тот же порт: "+y]++
					pairs["после «"+x+"» новый порт: "+z]++
					if y == "да" {
						speed["тот же"] = append(speed["тот же"], vy)
					}
					if z == "да" {
						speed["новый"] = append(speed["новый"], vz)
					}
					mu.Unlock()
				}
			}(f[0], f[1], k)
		}
	}
	if *watch {
		band(links)
		return
	}
	wg.Wait()
	var ks []string
	for q := range pairs {
		ks = append(ks, q)
	}
	sort.Strings(ks)
	for _, q := range ks {
		fmt.Println(q, pairs[q])
	}
	for q, v := range speed {
		sort.Float64s(v)
		fmt.Printf("скорость, %s порт: медиана %.0f КБ/с из %d\n", q, v[len(v)/2], len(v))
	}
}
