package main

import ("context";"crypto/tls";"encoding/binary";"fmt";"io";"net";"net/http";"os";"strconv";"strings";"sync";"sync/atomic";"syscall";"time";"unsafe")

func unacked(c *net.TCPConn) uint32 {
	var v uint32
	r, e := c.SyscallConn(); if e != nil { return 0 }
	r.Control(func(fd uintptr) { b := make([]byte, 104); l := uint32(104)
		if _, _, x := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 6, 11, uintptr(unsafe.Pointer(&b[0])), uintptr(unsafe.Pointer(&l)), 0); x == 0 { v = binary.LittleEndian.Uint32(b[24:]) } })
	return v
}

// gx get ИМЯ IP ПУТЬ ПОРТ — три запроса по одному соединению с паузой 1 с; gx socks СЛУШАТЬ БАЗА ЖУРНАЛ — SOCKS5 с портами источника БАЗА..+199
func main() {
	if os.Args[1] == "socks" { socks(); return }
	h, ip, path := os.Args[2], os.Args[3], os.Args[4]
	p, _ := strconv.Atoi(os.Args[5]); d := &net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{Port: p}}
	n := 0
	t := &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 4 * time.Second, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: h},
		DialContext: func(c context.Context, _, _ string) (net.Conn, error) { n++; if n > 1 { return nil, fmt.Errorf("второе соединение") }; return d.DialContext(c, "tcp4", ip+":443") }}
	c := &http.Client{Transport: t, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ok := 0; info := ""
	for i := 0; i < 3; i++ {
		if i > 0 { time.Sleep(time.Second) }
		r, e := c.Get("https://" + h + path)
		if e != nil { info += " нет-ответа"; if strings.Contains(e.Error(), "handshake") { info = " TLS" }; break }
		b, e := io.ReadAll(r.Body); r.Body.Close()
		if e != nil { info += fmt.Sprintf(" нет-конца(%d,%dБ)", r.StatusCode, len(b)); break }
		ok++; info += fmt.Sprintf(" %s/%d/%d", r.Proto[5:], r.StatusCode, len(b))
	}
	fmt.Printf("%d/3%s\n", ok, info)
}

func socks() {
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(c context.Context, _, _ string) (net.Conn, error) { return (&net.Dialer{}).DialContext(c, "udp4", "1.1.1.1:53") }}
	base, _ := strconv.Atoi(os.Args[3]); f, _ := os.OpenFile(os.Args[4], os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0666)
	l, e := net.Listen("tcp", "127.0.0.1:"+os.Args[2]); if e != nil { fmt.Println(e); return }
	var k int64; var mu sync.Mutex
	for { c, e := l.Accept(); if e != nil { return }
		go func() { defer c.Close()
			b := make([]byte, 300); if _, e := io.ReadFull(c, b[:2]); e != nil { return }; io.ReadFull(c, b[2:2+int(b[1])]); c.Write([]byte{5, 0})
			if _, e := io.ReadFull(c, b[:5]); e != nil || b[3] != 3 { return }
			n := int(b[4]); io.ReadFull(c, b[5:5+n+2]); h := string(b[5 : 5+n]); port := binary.BigEndian.Uint16(b[5+n:])
			d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{Port: base + int(atomic.AddInt64(&k, 1)-1)%200}}
			host := h; if m := os.Getenv("MAP_" + strings.ReplaceAll(strings.ReplaceAll(h, ".", "_"), "-", "_")); m != "" { host = m }
			s, e := d.Dial("tcp4", net.JoinHostPort(host, strconv.Itoa(int(port))))
			if e != nil { c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0}); return }
			defer s.Close(); c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); st := time.Now(); var up, dn int64; var stall int32
			stop := make(chan bool)
			go func() { t0 := time.Time{}; for { select { case <-stop: return; case <-time.After(200 * time.Millisecond): }
				if unacked(s.(*net.TCPConn)) > 0 { if t0.IsZero() { t0 = time.Now() } else if time.Since(t0) > 2500*time.Millisecond { atomic.StoreInt32(&stall, 1) } } else { t0 = time.Time{} } } }()
			go func() { b := make([]byte, 32768); for { n, e := c.Read(b); if n > 0 { s.Write(b[:n]); atomic.AddInt64(&up, int64(n)) }; if e != nil { s.(*net.TCPConn).CloseWrite(); return } } }()
			q := make([]byte, 32768); for { n, e := s.Read(q); if n > 0 { c.Write(q[:n]); atomic.AddInt64(&dn, int64(n)) }; if e != nil { break } }
			close(stop); mu.Lock(); fmt.Fprintf(f, "%s заглохло=%d вверх=%d вниз=%d %.1fс\n", h, stall, up, dn, time.Since(st).Seconds()); mu.Unlock()
		}() }
}
