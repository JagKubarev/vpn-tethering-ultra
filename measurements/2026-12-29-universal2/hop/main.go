package main

// hop IP файл_quic порт... — докуда доходят UDP-пакеты: TTL 2..16, по 3 копии, три вида содержимого; ответы ICMP time exceeded ловим сырым сокетом
import ("crypto/rand"; "fmt"; "net"; "os"; "strconv"; "sync"; "syscall"; "time")

func main() {
	q, _ := os.ReadFile(os.Args[2]); ic, e := net.ListenPacket("ip4:icmp", "0.0.0.0"); if e != nil { fmt.Println(e); return }
	var mu sync.Mutex; got := map[int]string{}
	go func() { b := make([]byte, 1500); for { n, a, e := ic.ReadFrom(b); if e != nil { return }
		if n >= 32 && (b[0] == 11 || b[0] == 3) { h := int(b[8]&15) * 4; if n >= 8+h+2 { mu.Lock(); got[int(b[8+h])<<8|int(b[9+h])] = fmt.Sprintf("%d %s", b[0], a); mu.Unlock() } } } }()
	stun := append([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42}, make([]byte, 12)...); rand.Read(stun[8:])
	noise := make([]byte, 300); rand.Read(noise); noise[0] = 0x2a
	kinds := map[string][]byte{"шум": noise, "stun": stun, "quic": q}
	type key struct{ port, kind string; ttl int }
	ports := map[key][]int{}; var conns []net.Conn
	for ttl := 2; ttl <= 16; ttl++ { for k, p := range kinds { for _, port := range os.Args[3:] { for r := 0; r < 3; r++ {
		c, e := net.Dial("udp4", net.JoinHostPort(os.Args[1], port)); if e != nil { continue }
		rc, _ := c.(*net.UDPConn).SyscallConn(); rc.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TTL, ttl) })
		_, l, _ := net.SplitHostPort(c.LocalAddr().String()); n, _ := strconv.Atoi(l); kk := key{port, k, ttl}; ports[kk] = append(ports[kk], n); c.Write(p); conns = append(conns, c); time.Sleep(12 * time.Millisecond) } } } }
	time.Sleep(2 * time.Second); mu.Lock()
	ids := map[string]int{}
	for _, k := range []string{"шум", "stun", "quic"} { for _, port := range os.Args[3:] { s := ""
		for ttl := 2; ttl <= 16; ttl++ { n, who := 0, ""; for _, l := range ports[key{port, k, ttl}] { if g, ok := got[l]; ok { n++; who = g } }
			if n == 0 { s += "  .  "; continue }; if ids[who] == 0 { ids[who] = len(ids) + 1 }; s += fmt.Sprintf(" %d:%c ", n, 'A'+ids[who]-1) }
		fmt.Printf("%-5s %-5s%s\n", k, port, s) } }
}
