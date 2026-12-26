// Сколько живёт одно соединение через подмену портов в волну: запросы /favicon.ico по одному TLS-соединению, пока отвечает.
// Порты отправителя 16900–16999 — правило стенда swap подменяет их на порты запаса. life СЕК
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
	"sync"
	"syscall"
	"time"
)

func main() {
	sec, _ := strconv.Atoi(os.Args[1])
	end := time.Now().Add(time.Duration(sec) * time.Second)
	var wg sync.WaitGroup
	port := 16900 + int(time.Now().Unix())%50
	for _, a := range [][2]string{{"57.144.74.192", "scontent-hel3-1.cdninstagram.com"}, {"157.240.205.11", "scontent-hel3-1.xx.fbcdn.net"}} {
		for _, gap := range []time.Duration{50 * time.Millisecond, time.Second, 8 * time.Second, 20 * time.Second} {
			wg.Add(1)
			port++
			go func(ip, name string, gap time.Duration, p int) {
				defer wg.Done()
				for try := 1; time.Now().Before(end); try++ {
					say := func(f string, v ...any) {
						fmt.Printf("%s %s пауза %v №%d: %s\n", time.Now().UTC().Add(8*time.Hour).Format("15:04:05"), ip, gap, try, fmt.Sprintf(f, v...))
					}
					d := net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{Port: p}, Control: func(_, _ string, c syscall.RawConn) error {
						return c.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1) })
					}}
					t, err := d.Dial("tcp4", ip+":443")
					if err != nil {
						say("TCP %v", err)
						time.Sleep(2 * time.Second)
						continue
					}
					c := tls.Client(t, &tls.Config{ServerName: name, InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
					c.SetDeadline(time.Now().Add(5 * time.Second))
					if c.Handshake() != nil {
						say("TLS молчит")
						t.Close()
						continue
					}
					born, r, n, by := time.Now(), bufio.NewReader(c), 0, int64(0)
					var why string
					for time.Now().Before(end) {
						c.SetDeadline(time.Now().Add(6 * time.Second))
						fmt.Fprintf(c, "GET /favicon.ico HTTP/1.1\r\nHost: %s\r\nUser-Agent: curl/8.9\r\n\r\n", name)
						q, err := http.ReadResponse(r, nil)
						if err != nil {
							why = err.Error()
							break
						}
						k, _ := io.Copy(io.Discard, q.Body)
						q.Body.Close()
						n++
						by += k
						if q.Close {
							why = "сервер закрыл"
							break
						}
						time.Sleep(gap)
					}
					if why == "" {
						why = "живо до конца"
					}
					say("жило %.0f с, ответов %d, %d КБ — %s", time.Since(born).Seconds(), n, by/1024, why)
					c.SetDeadline(time.Now().Add(time.Second))
					c.Close()
				}
			}(a[0], a[1], gap, port)
		}
	}
	wg.Wait()
}
