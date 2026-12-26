// warm — чем должно быть соединение запаса, чтобы его порт прошёл в волну Meta. Пять вариантов по 8 портов к трём адресам; начало волны —
// по файлу состояния vtswap («wave»): всё закрывается FIN, через 1 с половина портов, через 60 с вторая открывается заново (TLS и запрос).
// A: рукопожатие и пустая строка раз в 38 с; B: GET раз в 45 с (как стенд swap); C: HEAD раз в 45 с; D: пустая строка раз в 10 с;
// E: HEAD, соединение переоткрывается раз в 40 с (всегда молодое). warm секунд файл_состояния
package main

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

const name = "scontent-hel3-1.cdninstagram.com"

var addrs = []string{"57.144.74.192", "157.240.205.63", "31.13.72.53"}

type kon struct {
	c          *tls.Conn
	r          *bufio.Reader
	born, last time.Time
}

func open(a string, port int) *kon {
	d := net.Dialer{Timeout: 4 * time.Second, KeepAlive: -1, LocalAddr: &net.TCPAddr{Port: port}}
	d.Control = func(_, _ string, rc syscall.RawConn) error {
		return rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) })
	}
	t, err := d.Dial("tcp4", a+":443")
	if err != nil {
		return nil
	}
	c := tls.Client(t, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	c.SetDeadline(time.Now().Add(4 * time.Second))
	if c.Handshake() != nil {
		t.Close()
		return nil
	}
	return &kon{c, bufio.NewReader(c), time.Now(), time.Now()}
}

func (k *kon) req(m string) bool {
	k.c.SetDeadline(time.Now().Add(5 * time.Second))
	k.last = time.Now()
	if m == "" {
		_, err := k.c.Write([]byte("\r\n"))
		return err == nil
	}
	fmt.Fprintf(k.c, "%s /favicon.ico HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.9\r\nAccept: */*\r\n\r\n", m, name)
	q, _ := http.NewRequest(m, "https://"+name, nil)
	p, err := http.ReadResponse(k.r, q)
	if err != nil {
		return false
	}
	_, err = io.Copy(io.Discard, p.Body)
	return err == nil && !p.Close
}

func wave(f string) bool { b, _ := os.ReadFile(f); return strings.HasPrefix(string(b), "wave") }

func main() {
	s, _ := strconv.Atoi(os.Args[1])
	end := time.Now().Add(time.Duration(s) * time.Second)
	say := func(f string, a ...any) {
		fmt.Println(time.Now().In(time.FixedZone("", 8*3600)).Format("15:04:05"), fmt.Sprintf(f, a...))
	}
	for bank := 0; time.Now().Before(end); bank++ {
		for wave(os.Args[2]) {
			time.Sleep(2 * time.Second)
		}
		var ks [5][3][8]*kon
		port := func(v, a, i int) int { return 13100 + (bank%4)*128 + v*24 + a*8 + i }
		stop := make(chan bool)
		var wg sync.WaitGroup
		for v := range ks {
			for a := range addrs {
				wg.Add(1)
				go func(v, a int) {
					defer wg.Done()
					m := []string{"", "GET", "HEAD", "", "HEAD"}[v]
					ev := []time.Duration{38, 45, 45, 10, 45}[v] * time.Second
					for {
						for i := range ks[v][a] {
							select {
							case <-stop:
								return
							default:
							}
							k := ks[v][a][i]
							if k != nil && v == 4 && time.Since(k.born) > 40*time.Second {
								k.c.Close()
								time.Sleep(300 * time.Millisecond)
								k = nil
							}
							if k == nil {
								if k = open(addrs[a], port(v, a, i)); k != nil && m != "" && !k.req(m) {
									k.c.Close()
									k = nil
								}
							} else if time.Since(k.last) > ev && !k.req(m) {
								k.c.Close()
								k = nil
							}
							ks[v][a][i] = k
						}
						select {
						case <-stop:
							return
						case <-time.After(2 * time.Second):
						}
					}
				}(v, a)
			}
		}
		t0 := time.Now()
		for !wave(os.Args[2]) && time.Now().Before(end) {
			time.Sleep(500 * time.Millisecond)
		}
		close(stop)
		wg.Wait()
		say("волна, запасу %.0f с", time.Since(t0).Seconds())
		for v := range ks {
			for a := range ks[v] {
				for _, k := range ks[v][a] {
					if k != nil {
						k.c.Close()
					}
				}
			}
		}
		time.Sleep(time.Second)
		for half := 0; half < 2; half++ {
			var res, tot [5]int
			var ages [5]float64
			var mu sync.Mutex
			for v := range ks {
				for a := range ks[v] {
					for i := half; i < 8; i += 2 {
						if k := ks[v][a][i]; k != nil {
							tot[v]++
							ages[v] += time.Since(k.born).Seconds()
							wg.Add(1)
							go func(v, a, i int) {
								defer wg.Done()
								if x := open(addrs[a], port(v, a, i)); x != nil {
									if x.req("HEAD") {
										mu.Lock()
										res[v]++
										mu.Unlock()
									}
									x.c.Close()
								}
							}(v, a, i)
						}
					}
				}
			}
			wg.Wait()
			o := ""
			for v := range res {
				o += fmt.Sprintf("  %c %d/%d (возраст %.0f)", 'A'+v, res[v], tot[v], ages[v]/float64(max(tot[v], 1)))
			}
			say("через %d с после закрытия:%s", 1+half*60, o)
			if half == 0 {
				time.Sleep(55 * time.Second)
			}
		}
	}
}
