package main

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
)

// сервер HTTP/3 без TCP на том же порту: эхо на CONNECT, без пропуска — 407
func testQuic(t *testing.T) node {
	t.Helper()
	cert := httptest.NewUnstartedServer(nil)
	cert.StartTLS()
	t.Cleanup(cert.Close)
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http3.Server{TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: cert.TLS.Certificates}),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Proxy-Authorization") == "" {
				w.WriteHeader(407)
				return
			}
			w.WriteHeader(200)
			w.(http.Flusher).Flush()
			b := make([]byte, 100)
			for {
				n, err := r.Body.Read(b)
				if n > 0 {
					_, _ = w.Write(b[:n])
					w.(http.Flusher).Flush()
				}
				if err != nil {
					return
				}
			}
		})}
	go func() { _ = srv.Serve(pc) }()
	was := quicTLS
	quicTLS = func(name string) *tls.Config {
		return &tls.Config{ServerName: name, NextProtos: []string{http3.NextProtoH3}, InsecureSkipVerify: true}
	}
	t.Cleanup(func() {
		quicTLS = was
		srv.Close()
		pc.Close()
		quicFirst.Store(0)
		splitOff.Store(0)
		quicDirty.Store(0)
	})
	return node{host: "x.test", port: pc.LocalAddr().(*net.UDPAddr).Port}
}

// TCP закрыт — тот же сервер по QUIC; поток возит, ping живой, место в соединении освобождается
func TestQuicFallback(t *testing.T) {
	n := testQuic(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := connect(ctx, target{node: n, ip: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if s.h3 == nil || quicFirst.Load() == 0 {
		t.Fatal("не QUIC или не запомнен")
	}
	if err = s.ping(ctx); err != nil {
		t.Fatal("ping:", err)
	}
	for _, udp := range []bool{false, true} {
		c, err := s.open(ctx, "192.0.2.1:443", "x", udp)
		if err != nil {
			t.Fatal(udp, err)
		}
		_ = c.LocalAddr().String()
		b := make([]byte, 6)
		if _, err = c.Write([]byte("привет"[:6])); err != nil {
			t.Fatal(err)
		}
		if _, err = io.ReadFull(c, b); err != nil || string(b) != "привет"[:6] {
			t.Fatal(string(b), err)
		}
		if s.h3.n.Load() != 1 || s.streams.Load() != 1 {
			t.Fatal("поток не посчитан")
		}
		c.Close()
		c.Close()
		if s.h3.n.Load() != 0 || s.streams.Load() != 0 {
			t.Fatal("поток числится открытым")
		}
	}
	s.h3.n.Store(quicStreams)
	if !s.busy() {
		t.Fatal("полное соединение не отходит")
	}
	s.close()
	if s.alive() {
		t.Fatal("закрытое соединение живо")
	}
}

// кто замолчал сразу после рукопожатия, полчаса первым не идёт
func TestLostOrder(t *testing.T) {
	defer func() {
		quicFirst.Store(0)
		splitOff.Store(0)
		quicDirty.Store(0)
		tcpFirst.Store(0)
		quicAlways = false
	}()
	n := testQuic(t)
	now := time.Now().Unix()
	tun := &tunnel{}
	a := testSess(t)
	a.born = now
	a.last.Store(now)
	tun.lost(a)
	if splitOff.Load() == 0 || quicFirst.Load() != 0 {
		t.Fatal("после разорванного имени — обычное")
	}
	b := testSess(t)
	b.born, b.plain = now, true
	b.last.Store(now)
	tun.lost(b)
	if quicFirst.Load() == 0 {
		t.Fatal("после обычного — QUIC")
	}
	q, err := connectQuic(context.Background(), target{node: n, ip: "127.0.0.1"}, false)
	if err != nil {
		t.Fatal(err)
	}
	tun.lost(q)
	if quicFirst.Load() != 0 || tcpFirst.Load() == 0 || q.alive() {
		t.Fatal("QUIC замолчал — снова TCP")
	}
}

// Чистый QUIC молчит — помогает подделка: сперва она, с того же порта
func TestQuicFake(t *testing.T) {
	n := testQuic(t)
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer front.Close()
	quicFake = []byte("подделка")
	defer func() { quicFake = nil }()
	go func() { // «ТСПУ»: пускает только порты, с которых первой пришла подделка
		b := make([]byte, 2000)
		up := map[string]*net.UDPConn{}
		for {
			k, from, err := front.ReadFromUDP(b)
			if err != nil {
				return
			}
			a := from.String()
			if _, seen := up[a]; !seen {
				up[a] = nil
				if string(b[:k]) == string(quicFake) {
					c, _ := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: n.port})
					up[a] = c
					go func() {
						r := make([]byte, 2000)
						for {
							k, err := c.Read(r)
							if err != nil {
								return
							}
							_, _ = front.WriteToUDP(r[:k], from)
						}
					}()
				}
			}
			if c := up[a]; c != nil {
				_, _ = c.Write(b[:k])
			}
		}
	}()
	x := target{node: node{host: "x.test", port: front.LocalAddr().(*net.UDPAddr).Port}, ip: "127.0.0.1"}
	for i, limit := range []time.Duration{6 * time.Second, time.Second} { // второй раз — сразу с подделкой
		t0 := time.Now()
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		s, err := connect(ctx, x)
		cancel()
		if err != nil || s.h3 == nil || !s.h3.fake || time.Since(t0) > limit {
			t.Fatal(i, err, time.Since(t0))
		}
		s.close()
	}
}

// -quic: QUIC первым, без ожидания TCP; замолчал сразу — первым TCP
func TestQuicAlways(t *testing.T) {
	n := testQuic(t)
	quicAlways = true
	t0 := time.Now()
	s, err := connect(context.Background(), target{node: n, ip: "127.0.0.1"})
	if err != nil || s.h3 == nil || time.Since(t0) > time.Second {
		t.Fatal(err, time.Since(t0))
	}
	(&tunnel{}).lost(s)
	if tcpFirst.Load() == 0 {
		t.Fatal("после молчания QUIC — TCP")
	}
}
