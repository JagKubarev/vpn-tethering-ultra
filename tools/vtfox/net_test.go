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

	"golang.org/x/net/http2"
)

// сервер CONNECT на 10 потоков: соединяет со всем и молчит, пока клиент не закроет поток
func testSess(t *testing.T) *h2sess {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	if err := http2.ConfigureServer(srv.Config, &http2.Server{MaxConcurrentStreams: 10}); err != nil {
		t.Fatal(err)
	}
	srv.TLS = srv.Config.TLSConfig
	srv.StartTLS()
	conn, err := tls.Dial("tcp", srv.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	if err != nil {
		t.Fatal(err)
	}
	cc, err := (&http2.Transport{}).NewClientConn(conn)
	if err != nil {
		t.Fatal(err)
	}
	s := &h2sess{conn: conn, cc: cc}
	t.Cleanup(func() { s.close(); srv.CloseClientConnections(); srv.Close() })
	return s
}

func wait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for range 100 {
		if f() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(what)
}

func TestBusySessionStepsAside(t *testing.T) {
	a := testSess(t)
	tun := &tunnel{sess: a}
	var open []net.Conn
	for i := range 9 {
		if tun.live() != a {
			t.Fatalf("соединение отошло уже при %d потоках", i)
		}
		c, err := a.open(context.Background(), "192.0.2.1:443", "x")
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	if tun.live() != nil || len(tun.full) != 1 || len(tun.all()) != 1 {
		t.Fatal("занятое соединение не отошло")
	}
	b := testSess(t)
	tun.sess = b
	if tun.live() != b || len(tun.all()) != 2 {
		t.Fatal("новое соединение не принято")
	}
	for _, c := range open {
		c.Close()
	}
	wait(t, "потоки не освободились", func() bool { return !a.busy() })
	tun.drop(b)
	tun.sess = testSess(t)
	tun.drop(a)
	if len(tun.full) != 0 || a.alive() {
		t.Fatal("прежнее соединение не закрыто")
	}
}

func TestHalfClosedStreamEnds(t *testing.T) {
	halfIdle = 100 * time.Millisecond
	s := testSess(t)
	up, err := s.open(context.Background(), "192.0.2.1:443", "x")
	if err != nil {
		t.Fatal(err)
	}
	app, c := net.Pipe()
	end := make(chan struct{})
	go func() { relay(c, up.(*stream)); close(end) }()
	_, _ = io.WriteString(app, "запрос")
	app.Close()
	select {
	case <-end:
	case <-time.After(5 * time.Second):
		t.Fatal("поток остался висеть")
	}
	if s.streams.Load() != 0 {
		t.Fatal("поток числится открытым")
	}
}
