package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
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
		c, err := a.open(context.Background(), "192.0.2.1:443", "x", false)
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
	up, err := s.open(context.Background(), "192.0.2.1:443", "x", false)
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

// свои молчат: США — сперва другие адреса США, общий запас закрыт — Мюнхен; Гонконг — адрес не из DNS
func TestFixedExits(t *testing.T) {
	for _, x := range []struct{ host, ip, country, want string }{
		{"us.m1.fastly-masque.net", "23.235.42.1", "US", "23.235.42.4"},
		{"p.m1.fastly-masque.net", "23.235.42.11", "REC", "23.235.42.8"},
		{"p.m1.fastly-masque.net", "23.235.42.11", "HK", "23.235.42.41"},
	} {
		t.Run(x.country, func(t *testing.T) {
			t.Parallel()
			list := []node{{host: x.host, port: 2499, country: x.country}}
			if x.country == "HK" {
				list = pick([]node{{host: x.host, port: 2499, country: "REC"}}, "HK")
			}
			res := newResolver()
			res.cache[x.host] = dnsEntry{[]string{x.ip}, time.Now().Add(time.Hour)}
			tun := &tunnel{res: res, nodes: list, link: func(c context.Context, y target) (*h2sess, error) {
				if y.ip != x.want {
					<-c.Done()
					return nil, c.Err()
				}
				s := testSess(t)
				s.ip, s.spare, s.node = y.ip, y.spare, y.node
				return s, nil
			}}
			s, err := tun.get(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if s.spare != (x.country != "HK") {
				t.Fatal("запасной:", s.spare)
			}
		})
	}
	if exits(target{node{host: "vpn.example.org"}, "1.2.3.4", false}, usExits) != nil {
		t.Fatal("чужой сервер")
	}
}

// запись для старых версий Firefox не должна подменять США общим сервером; «рекомендуемая» — отдельным кодом
func TestParseServersVersion(t *testing.T) {
	raw := `{"data":[
{"code":"US","locked":false,"filter_expression":"env.version|versionCompare(\"151.0a1\") >= 0","cities":[{"code":"US","servers":[{"port":2499,"hostname":"us.m1.fastly-masque.net"}]}]},
{"code":"US","locked":false,"filter_expression":"env.version|versionCompare(\"151.0a1\") < 0","cities":[{"code":"Q30","servers":[{"port":2499,"hostname":"p.m1.fastly-masque.net"}]}]},
{"code":"FI","locked":true,"cities":[{"code":"HEL","servers":[{"port":2499,"hostname":"hel141.m1.fastly-masque.net"}]}]},
{"code":"MY","locked":true,"cities":[{"code":"KUL","servers":[{"port":2499,"quarantined":true,"hostname":"kul98.m1.fastly-masque.net"}]}]},
{"code":"REC","locked":false,"cities":[{"code":"REC","servers":[{"port":2499,"hostname":"p.m1.fastly-masque.net"}]}]}]}`
	all, err := parseServers([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if us := pick(all, "US"); len(us) != 1 || us[0].host != "us.m1.fastly-masque.net" {
		t.Fatalf("США: %v", us)
	}
	if len(pick(all, "FI")) != 1 || len(pick(all, "MY")) != 0 {
		t.Fatal("бонусная страна или карантин")
	}
	if rec := pick(all, "REC"); len(rec) != 1 || rec[0].host != "p.m1.fastly-masque.net" {
		t.Fatalf("рекомендуемая: %v", rec)
	}
}

type wrote struct {
	net.Conn
	w [][]byte
}

func (c *wrote) Write(p []byte) (int, error) {
	c.w = append(c.w, bytes.Clone(p))
	return c.Conn.Write(p)
}

// Имя разорвано между записями, а сервер TLS видит его целым
func TestSplitName(t *testing.T) {
	const name = "p.m1.fastly-masque.net"
	for _, split := range []bool{true, false} {
		seen := make(chan string, 2)
		srv := httptest.NewUnstartedServer(nil)
		srv.EnableHTTP2 = true
		// P-256 сервер попросит вторым ClientHello — его рвём тоже
		srv.TLS = &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}, GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) {
			seen <- h.ServerName
			return nil, nil
		}}
		srv.StartTLS()
		raw, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		w := &wrote{Conn: raw}
		ctx := context.Background()
		if split {
			ctx = context.WithValue(ctx, splitKey{}, true)
		}
		var ua x509.UnknownAuthorityError
		if _, err = handshake(ctx, w, name, "h2"); !errors.As(err, &ua) {
			t.Fatalf("ждали отказ по сертификату: %v", err)
		}
		if got := <-seen; got != name {
			t.Fatalf("сервер увидел имя %q", got)
		}
		if whole := bytes.Contains(bytes.Join(w.w, nil), []byte(name)); whole == split {
			t.Fatalf("разрыв %v, имя подряд %v", split, whole)
		}
		srv.Close()
	}
}

// Замолчало новое соединение с разорванным именем — дальше прежний вид; старое или уже прежнего вида — ничего не меняет
func TestLostSplit(t *testing.T) {
	defer splitOff.Store(0)
	for _, c := range []struct {
		plain bool
		lived int64
		want  bool
	}{{false, 0, true}, {false, 29, true}, {false, 300, false}, {true, 0, false}} {
		splitOff.Store(0)
		s := testSess(t)
		s.plain, s.born = c.plain, time.Now().Unix()
		s.last.Store(s.born + c.lived)
		tun := &tunnel{sess: s}
		tun.lost(s)
		if got := splitOff.Load() > time.Now().Unix(); got != c.want || tun.sess != nil {
			t.Fatalf("%+v: прежний вид %v", c, got)
		}
	}
}

// Списка серверов ещё нет — ошибка, а не пустое соединение без неё
func TestNoNodesYet(t *testing.T) {
	if s, err := (&tunnel{res: newResolver()}).get(context.Background()); s != nil || err == nil {
		t.Fatal(s, err)
	}
}
