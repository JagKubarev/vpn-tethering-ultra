package main

import (
	"net"
	"strings"
	"testing"
	"time"
)

func echoUDP(t *testing.T, tag string) *net.UDPConn {
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 2000)
		for {
			n, a, err := c.ReadFromUDP(b)
			if err != nil {
				return
			}
			_, _ = c.WriteToUDP(append([]byte(tag+a.String()+" "), b[:n]...), a)
		}
	}()
	return c
}

func TestRelayMovesToDirect(t *testing.T) {
	fox, cf := echoUDP(t, "fox "), echoUDP(t, "cf ")
	r, err := newRelay("127.0.0.1:0", fox.LocalAddr().String(), cf.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer r.in.Close()
	go r.serve()
	dial := func() *net.UDPConn {
		c, err := net.DialUDP("udp4", nil, r.in.LocalAddr().(*net.UDPAddr))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { c.Close() })
		return c
	}
	ask := func(c *net.UDPConn, first byte) string {
		_, _ = c.Write([]byte{first})
		b := make([]byte, 2000)
		_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, _ := c.Read(b)
		return string(b[:n])
	}
	usque, other := dial(), dial()
	if s := ask(usque, 0xc0); len(s) < 4 || s[:4] != "fox " {
		t.Fatalf("до переноса: %q", s)
	}
	if s := ask(other, 0x40); s != "" {
		t.Fatalf("чужой порт с коротким заголовком прошёл: %q", s)
	}
	r.fake = []byte("FAKE")
	if err := r.goDirect(); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 2000) // подделка — первой с нового сокета; эхо возвращает её usque
	_ = usque.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if n, _ := usque.Read(b); !strings.HasPrefix(string(b[:n]), "cf ") || !strings.HasSuffix(string(b[:n]), " FAKE") {
		t.Fatalf("подделка перед переносом: %q", b[:n])
	}
	a := ask(usque, 0x40)
	if len(a) < 3 || a[:3] != "cf " {
		t.Fatalf("после переноса: %q", a)
	}
	if s := ask(other, 0xc0); len(s) < 3 || s[:3] != "cf " {
		t.Fatalf("переподключение usque: %q", s)
	}
}
