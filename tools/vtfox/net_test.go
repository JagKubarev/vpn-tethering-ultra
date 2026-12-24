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

// Свой адрес молчит — берём соседний и помним его; свой ожил — возвращаемся
func TestSpareAddress(t *testing.T) {
	n := node{host: "muc139.m1.fastly-masque.net", port: 2499, country: "DE"}
	res := newResolver()
	res.cache[n.host] = dnsEntry{[]string{"23.235.42.8"}, time.Now().Add(time.Hour)}
	dead := true
	tun := &tunnel{res: res, nodes: []node{n}, link: func(c context.Context, x target) (*h2sess, error) {
		if x.ip == "23.235.42.8" && dead {
			<-c.Done()
			return nil, c.Err()
		}
		s := testSess(t)
		s.ip, s.spare, s.node = x.ip, x.spare, x.node
		return s, nil
	}}
	step := func(spare bool, limit time.Duration) string {
		t.Helper()
		t0 := time.Now()
		s, err := tun.get(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if s.spare != spare || time.Since(t0) > limit {
			t.Fatalf("запасной %v за %v, ждали %v до %v", s.spare, time.Since(t0), spare, limit)
		}
		tun.drop(s)
		return s.ip
	}
	a := step(true, ownWait+time.Second)
	if b := step(true, 2*time.Second); a != b {
		t.Fatalf("запасной не запомнен: %s, потом %s", a, b)
	}
	dead = false
	step(false, time.Second)
}

func TestSparesOnlyNearMozilla(t *testing.T) {
	x := target{node{host: "p.m1.fastly-masque.net"}, "23.235.42.77", false}
	for range 200 {
		seen := map[string]bool{}
		for _, s := range spares(x, 4) {
			b := net.ParseIP(s.ip).To4()
			if b[2] != 42 || b[3] < 42 || b[3] == 77 || b[3] == 255 || seen[s.ip] || !s.spare {
				t.Fatal(s.ip)
			}
			seen[s.ip] = true
		}
		if len(seen) != 4 {
			t.Fatal(len(seen))
		}
	}
	x.node.host = "vpn.example.org"
	if spares(x, 4) != nil {
		t.Fatal("чужой сервер")
	}
}

// запись для старых версий Firefox не должна подменять США общим сервером; «рекомендуемая» — отдельным кодом
func TestParseServersVersion(t *testing.T) {
	raw := `{"data":[
{"code":"US","locked":false,"filter_expression":"env.version|versionCompare(\"151.0a1\") >= 0","cities":[{"code":"US","servers":[{"port":2499,"hostname":"us.m1.fastly-masque.net"}]}]},
{"code":"US","locked":false,"filter_expression":"env.version|versionCompare(\"151.0a1\") < 0","cities":[{"code":"Q30","servers":[{"port":2499,"hostname":"p.m1.fastly-masque.net"}]}]},
{"code":"REC","locked":false,"cities":[{"code":"REC","servers":[{"port":2499,"hostname":"p.m1.fastly-masque.net"}]}]}]}`
	all, err := parseServers([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if us := pick(all, "US"); len(us) != 1 || us[0].host != "us.m1.fastly-masque.net" {
		t.Fatalf("США: %v", us)
	}
	if rec := pick(all, "REC"); len(rec) != 1 || rec[0].host != "p.m1.fastly-masque.net" {
		t.Fatalf("рекомендуемая: %v", rec)
	}
}
