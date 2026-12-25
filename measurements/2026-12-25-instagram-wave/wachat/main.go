// wachat — отвечает ли сервер сообщений WhatsApp: первое сообщение протокола (WA 06 03 + ClientHello Noise со случайным ключом), аккаунт не нужен.
// wachat [-n повторов] вид адрес:порт…   вид: wa, split (wa двумя кусками), ed (впереди ED и маршрут — так начинает приложение, где уже вошли), edsplit, w1pМС («W», пауза МС, остальное), app (4 байта, потом остальное — как само приложение 26.12), chat (POST /chat — запасной путь на 80), rnd, zero, http. Строка: вид цель ответов/повторов подробности
package main

import (
	"crypto/rand"
	"flag"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

func main() {
	n := flag.Int("n", 3, "повторов")
	flag.Parse()
	var g sync.WaitGroup
	for _, kind := range strings.Split(flag.Arg(0), ",") {
		for _, dst := range flag.Args()[1:] {
			g.Add(1)
			go func() {
				defer g.Done()
				res := make([]string, *n)
				var h sync.WaitGroup
				for i := range res {
					h.Add(1)
					go func() { defer h.Done(); time.Sleep(time.Duration(i) * 500 * time.Millisecond); res[i] = one(kind, dst) }()
				}
				h.Wait()
				ok := 0
				for _, r := range res {
					if strings.HasSuffix(r, "Б") {
						ok++
					}
				}
				fmt.Printf("%s %s ответили %d/%d  %s\n", kind, dst, ok, *n, strings.Join(res, " "))
			}()
		}
	}
	g.Wait()
}

func one(kind, dst string) string {
	c, err := net.DialTimeout("tcp4", dst, 4*time.Second)
	if err != nil {
		return "нет_TCP"
	}
	defer c.Close()
	b := make([]byte, 43)
	k0 := kind
	if strings.HasPrefix(kind, "w1p") {
		k0 = "wa"
	}
	switch k0 {
	case "chat":
		b = append([]byte("POST /chat HTTP/1.1\r\nHost: g.whatsapp.net\r\nContent-Type: application/octet-stream\r\nContent-Length: 43\r\n\r\nWA\x06\x03\x00\x00\x24\x12\x22\x0a\x20"), make([]byte, 32)...)
	case "wa", "split", "app":
		rand.Read(b)
		copy(b, "WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20")
	case "ed", "edsplit":
		w := append([]byte(nil), "WA\x06\x03\x00\x00\x24\x12\x22\x0a\x20"...)
		k := make([]byte, 32)
		rand.Read(k)
		b = append([]byte("ED\x00\x01\x00\x00\x04\x08\x02\x08\x05"), append(w, k...)...)
	case "rnd":
		rand.Read(b)
	case "http":
		b = []byte("GET / HTTP/1.1\r\nHost: a.ru\r\n\r\n")
	}
	if strings.HasSuffix(kind, "split") {
		c.Write(b[:1])
		time.Sleep(300 * time.Millisecond)
		b = b[1:]
	}
	if strings.HasPrefix(kind, "w1p") { // w1pМС — «W», пауза МС, остальное
		ms, _ := strconv.Atoi(kind[3:])
		c.Write(b[:1])
		time.Sleep(time.Duration(ms) * time.Millisecond)
		b = b[1:]
	}
	if kind == "app" {
		c.Write(b[:4])
		time.Sleep(3 * time.Millisecond)
		b = b[4:]
	}
	c.Write(b)
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	r := make([]byte, 2048)
	k, err := c.Read(r)
	if k > 0 {
		return fmt.Sprintf("%dБ", k)
	}
	if e, ok := err.(net.Error); ok && e.Timeout() {
		return "тишина"
	}
	return "закрыл"
}
