package main

// vn — чем закрыт UDP-порт: содержимым или целиком. vn IP порт...
// vn = длинный заголовок QUIC с незнакомой версией (сервер отвечает списком версий); мусор+vn = сначала 10 случайных пакетов с того же порта;
// ttlN = случайные байты с TTL N — ICMP time exceeded показывает, докуда пакет дошёл (читать tcpdump рядом)
import ("crypto/rand"; "fmt"; "net"; "os"; "time")

func pkt(ver []byte) []byte { b := make([]byte, 1200); rand.Read(b); b[0] = 0xc0; copy(b[1:], ver); b[5] = 8; b[14] = 8; return b }
func main() {
	for _, port := range os.Args[2:] {
		for _, m := range []string{"vn", "vn-без-бита", "мусор+vn"} {
			ok := 0
			for i := 0; i < 4; i++ {
				c, e := net.Dial("udp4", net.JoinHostPort(os.Args[1], port)); if e != nil { fmt.Println(e); continue }
				p := pkt([]byte{0x1a, 0x2a, 0x3a, 0x4a})
				if m == "vn-без-бита" { p[0] = 0x80 }
				if m == "мусор+vn" { for k := 0; k < 10; k++ { g := make([]byte, 60+k*20); rand.Read(g); g[0] &= 0x3f; c.Write(g); time.Sleep(5 * time.Millisecond) } }
				c.Write(p); c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond)); r := make([]byte, 1500)
				if n, e := c.Read(r); e == nil && n > 6 { ok++ }
				c.Close()
			}
			fmt.Printf("%s:%s %s %d/4\n", os.Args[1], port, m, ok)
		}
	}
}
