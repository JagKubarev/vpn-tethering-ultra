package main

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

func TestDatagramRoundTrip(t *testing.T) {
	var b []byte
	sizes := []int{0, 1, 62, 63, 64, 1280, 16382, 16383, 40000}
	for i, n := range sizes {
		b = appendDatagram(b, bytes.Repeat([]byte{byte(i + 1)}, n))
		b = append(b, 0x21, 3, 1, 2, 3) // чужая капсула
		b = append(b, 0, 3, 2, 9, 9)    // чужой контекст
	}
	r, buf := bufio.NewReader(bytes.NewReader(b)), make([]byte, udpMax)
	for i, n := range sizes {
		p, err := readDatagram(r, buf)
		if err != nil || !bytes.Equal(p, bytes.Repeat([]byte{byte(i + 1)}, n)) {
			t.Fatalf("пакет %d: %d байт, %v", n, len(p), err)
		}
	}
	if _, err := readDatagram(r, buf); err != io.EOF {
		t.Fatal(err)
	}
	for _, bad := range [][]byte{{0, 1, 0x40}, {0, 1, 0x40, 0}, {0, 5, 0, 1}, {1, 0xff, 255, 255, 255, 255, 255, 255, 255}} {
		if p, err := readDatagram(bufio.NewReader(bytes.NewReader(bad)), buf); err == nil {
			t.Fatalf("%v принят: %v", bad, p)
		}
	}
}

func TestParseUDP(t *testing.T) {
	if l, d, err := parseUDP("127.0.0.1:18081=192.0.2.1:51820"); err != nil || l != "127.0.0.1:18081" || d != "192.0.2.1:51820" {
		t.Fatal(l, d, err)
	}
	for _, s := range []string{"", "127.0.0.1:1", "0.0.0.0:1=192.0.2.1:2", "127.0.0.1:1=host:2", "127.0.0.1:1=[2001:db8::1]:2"} {
		if _, _, err := parseUDP(s); err == nil {
			t.Fatal(s)
		}
	}
}

// Эхо; поток оборвался или сменился порт отправителя — новый поток, первый пакет с нового порта не теряется
func TestUDPServe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var opened atomic.Int64
	last := make(chan net.Conn, 10)
	open := func(context.Context) (io.ReadWriteCloser, error) {
		opened.Add(1)
		a, b := net.Pipe()
		go func() {
			r, buf := bufio.NewReader(b), make([]byte, udpMax)
			for {
				p, err := readDatagram(r, buf)
				if err != nil {
					return
				}
				_, _ = b.Write(appendDatagram(nil, p))
			}
		}()
		last <- b
		return a, nil
	}
	end := make(chan struct{})
	go func() { udpServe(ctx, pc, "192.0.2.1:51820", open); close(end) }()
	echo := func(c net.Conn, s string, tries int) {
		t.Helper()
		b := make([]byte, 2000)
		for range tries {
			_, _ = c.Write([]byte(s))
			_ = c.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
			if n, err := c.Read(b); err == nil && string(b[:n]) == s {
				return
			}
		}
		t.Fatal("нет ответа:", s)
	}
	c1, _ := net.Dial("udp4", pc.LocalAddr().String())
	c2, _ := net.Dial("udp4", pc.LocalAddr().String())
	echo(c1, "раз", 1)
	echo(c1, "два", 1)
	if opened.Load() != 1 {
		t.Fatal("лишний поток")
	}
	echo(c2, "новый порт", 1)
	if opened.Load() != 2 {
		t.Fatal("поток не сменился")
	}
	<-last
	(<-last).Close() // сервер оборвал
	echo(c2, "после обрыва", 5)
	if n := opened.Load(); n != 3 {
		t.Fatal("потоков", n)
	}
	cancel()
	select {
	case <-end:
	case <-time.After(3 * time.Second):
		t.Fatal("не остановился")
	}
}
