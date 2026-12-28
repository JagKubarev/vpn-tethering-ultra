package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/http2"
)

const serverListURL = "https://firefox.settings.services.mozilla.com/v1/buckets/main/collections/vpn-serverlist/records"

// ---- имена: DoH по адресу (на Android нет resolv.conf, а DNS оператора может врать)

var dohServers = []string{"1.1.1.1", "8.8.8.8", "9.9.9.9", "77.88.8.8"}

type resolver struct {
	client *http.Client
	mu     sync.Mutex
	cache  map[string]dnsEntry
}
type dnsEntry struct {
	ips   []string
	until time.Time
}

func newResolver() *resolver {
	d := &net.Dialer{Timeout: 4 * time.Second}
	return &resolver{cache: map[string]dnsEntry{}, client: &http.Client{Timeout: 6 * time.Second,
		Transport: &http.Transport{DialContext: d.DialContext, IdleConnTimeout: 10 * time.Second, ForceAttemptHTTP2: true}}}
}

func (r *resolver) lookup(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	r.mu.Lock()
	old := r.cache[host]
	r.mu.Unlock()
	if time.Now().Before(old.until) {
		return old.ips, nil
	}
	c, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	var tries []func(context.Context) ([]string, error)
	for _, s := range dohServers {
		tries = append(tries, func(c context.Context) ([]string, error) { return r.ask(c, s, host) })
	}
	ips, err := race(c, 400*time.Millisecond, tries, nil)
	if err != nil {
		if len(old.ips) > 0 {
			return old.ips, nil // лучше прежний адрес, чем никакого
		}
		return nil, fmt.Errorf("DNS %s: %w", host, err)
	}
	r.mu.Lock()
	r.cache[host] = dnsEntry{ips, time.Now().Add(10 * time.Minute)}
	r.mu.Unlock()
	return ips, nil
}

func (r *resolver) ask(ctx context.Context, server, host string) ([]string, error) {
	name, err := dnsmessage.NewName(host + ".")
	if err != nil {
		return nil, err
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{RecursionDesired: true},
		Questions: []dnsmessage.Question{{Name: name, Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}}}
	q, err := m.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, "POST", "https://"+server+"/dns-query", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 || m.Unpack(b) != nil {
		return nil, fmt.Errorf("DoH %s: HTTP %d", server, resp.StatusCode)
	}
	var ips []string
	for _, a := range m.Answers {
		if v, ok := a.Body.(*dnsmessage.AResource); ok {
			ips = append(ips, net.IP(v.A[:]).String())
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("нет адресов")
	}
	return ips, nil
}

// race запускает попытки по очереди с шагом step, не дожидаясь прежних; первая удачная выигрывает.
// Так молчащий после рукопожатия адрес стоит step, а не весь тайм-аут. drop закрывает опоздавших
func race[T any](ctx context.Context, step time.Duration, tries []func(context.Context) (T, error), drop func(T)) (T, error) {
	type res struct {
		v   T
		err error
	}
	var zero T
	ctx, cancel := context.WithCancel(ctx)
	ch := make(chan res, len(tries))
	started, done := 0, 0
	start := func() {
		f := tries[started]
		started++
		go func() { v, err := f(ctx); ch <- res{v, err} }()
	}
	finish := func() {
		cancel()
		if n := started - done; n > 0 && drop != nil {
			go func() {
				for range n {
					if r := <-ch; r.err == nil {
						drop(r.v)
					}
				}
			}()
		}
	}
	err := errors.New("нет адресов")
	if len(tries) == 0 {
		cancel()
		return zero, err
	}
	start()
	tick := time.NewTicker(step)
	defer tick.Stop()
	for {
		select {
		case r := <-ch:
			done++
			if r.err == nil {
				finish()
				return r.v, nil
			}
			err = r.err
			if done == len(tries) {
				cancel()
				return zero, err
			}
			if started < len(tries) {
				start()
			}
		case <-tick.C:
			if started < len(tries) {
				start()
			}
		case <-ctx.Done():
			finish()
			return zero, ctx.Err()
		}
	}
}

func dialTLS(ctx context.Context, addr, name string, protos ...string) (*tls.Conn, error) {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{KeepAlive: 60 * time.Second}).DialContext(c, "tcp4", addr)
	if err != nil {
		return nil, err
	}
	return handshake(c, raw, name, protos...)
}

func handshake(ctx context.Context, raw net.Conn, name string, protos ...string) (*tls.Conn, error) {
	if ctx.Value(splitKey{}) != nil {
		raw = &splitConn{raw, []byte(name)}
	}
	t := tls.Client(raw, &tls.Config{ServerName: name, NextProtos: protos, MinVersion: tls.VersionTLS12})
	if err := t.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return t, nil
}

// ---- серверы

type node struct {
	host    string
	port    int
	country string
	city    string
	at      byte // последний байт адреса, если он не из DNS (Гонконг)
}

var oldOnly = regexp.MustCompile(`versionCompare\([^)]*\)\s*<`)

// parseServers берёт из списка Mozilla открытые серверы с CONNECT
func parseServers(raw []byte) ([]node, error) {
	var e struct {
		Data []struct {
			Code   string `json:"code"`
			Filter string `json:"filter_expression"`
			Cities []struct {
				Code    string `json:"code"`
				Locked  bool   `json:"locked"`
				Servers []struct {
					Hostname    string `json:"hostname"`
					Port        int    `json:"port"`
					Locked      bool   `json:"locked"`
					Quarantined bool   `json:"quarantined"`
					Protocols   []struct {
						Name     string `json:"name"`
						Protocol string `json:"protocol"`
						Scheme   string `json:"scheme"`
						Host     string `json:"host"`
						Hostname string `json:"hostname"`
						Port     int    `json:"port"`
					} `json:"protocols"`
				} `json:"servers"`
			} `json:"cities"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &e); err != nil {
		return nil, err
	}
	var out []node
	for _, r := range e.Data {
		// условия по стране клиента не разбираем: запись не для нас. По версии — считаем себя новым Firefox: для старых
		// («< 0») под кодом US лежит общий сервер p.m1, и «США» выходили в Амстердаме (24.12)
		// locked у страны — бонус: Firefox показывает её, когда он браузер по умолчанию, или с подпиской Mozilla VPN; бесплатно,
		// сервер пропуск принимает (28.12: 26 из 27). Молчащий сервер помечен quarantined
		if strings.Contains(r.Filter, "env.country") || oldOnly.MatchString(r.Filter) {
			continue
		}
		for _, c := range r.Cities {
			for _, s := range c.Servers {
				if c.Locked || s.Locked || s.Quarantined {
					continue
				}
				n := node{host: s.Hostname, port: s.Port, country: strings.ToUpper(r.Code), city: c.Code}
				ok := len(s.Protocols) == 0
				for _, p := range s.Protocols {
					if ok || !strings.EqualFold(first(p.Name, p.Protocol), "connect") || !strings.EqualFold(first(p.Scheme, "https"), "https") {
						continue
					}
					n.host, ok = first(p.Host, p.Hostname, s.Hostname), true
					if p.Port != 0 {
						n.port = p.Port
					}
				}
				if n.port == 0 {
					n.port = 443
				}
				if ok && n.host != "" && n.port > 0 && n.port < 65536 {
					n.host = strings.ToLower(n.host)
					out = append(out, n)
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("в списке нет открытых серверов")
	}
	return out, nil
}

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// servers — список из файла, если ему меньше суток, иначе от Mozilla; не ответила — старый файл
func servers(ctx context.Context, root string, c *http.Client) ([]node, error) {
	path := filepath.Join(root, "servers.json")
	old, _ := os.ReadFile(path)
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < 24*time.Hour {
		if n, err := parseServers(old); err == nil {
			return n, nil
		}
	}
	raw, err := func() ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, "GET", serverListURL, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", userAgent)
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, &httpError{status: resp.StatusCode}
		}
		return io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	}()
	if err == nil {
		var n []node
		if n, err = parseServers(raw); err == nil {
			_ = writeFile(path, raw)
			return n, nil
		}
	}
	if n, e := parseServers(old); e == nil {
		return n, nil
	}
	return nil, fmt.Errorf("список серверов: %w", err)
}

// ---- туннель: соединение HTTP/2 с сервером, на каждый поток — CONNECT. Сервер ограничивает число потоков в
// соединении, а библиотека сверх него молча ждёт: занятое отходит в full и доживает, новым потокам — новое

type tunnel struct {
	tok   *tokens
	res   *resolver
	nodes []node

	mu   sync.Mutex
	sess *h2sess
	full []*h2sess
	dial sync.Mutex
	used atomic.Int64

	spare *target // сработавший запасной адрес; под dial
	link  func(context.Context, target) (*h2sess, error)
}

// target — сервер и адрес, по которому к нему идём; spare — адрес не его, а соседний (см. spares)
type target struct {
	node  node
	ip    string
	spare bool
}

type h2sess struct {
	conn    net.Conn
	cc      *http2.ClientConn
	h3      *h3link // вместо cc: соединение по QUIC
	node    node
	ip      string
	spare   bool
	plain   bool // имя шло подряд: с разорванным не ответил
	born    int64
	streams atomic.Int64
	last    atomic.Int64 // когда сервер последний раз ответил
}

func (s *h2sess) alive() bool {
	if s.h3 != nil {
		return s.h3.conn.Context().Err() == nil
	}
	st := s.cc.State()
	return !st.Closed && !st.Closing
}

func (s *h2sess) close() {
	if s.h3 != nil {
		s.h3.close()
		return
	}
	s.cc.Close()
	s.conn.Close()
}

func (s *h2sess) ping(ctx context.Context) error {
	if s.h3 != nil {
		return s.h3.ping(ctx)
	}
	return s.cc.Ping(ctx)
}

// busy: свободных потоков почти нет (запас — на открываемые одновременно)
func (s *h2sess) busy() bool {
	if s.h3 != nil {
		return s.h3.n.Load() >= quicStreams
	}
	st := s.cc.State()
	n, limit := st.StreamsActive+st.StreamsReserved+st.StreamsPending, int(st.MaxConcurrentStreams)
	return n > 0 && n >= limit-limit/10
}

func (t *tunnel) live() *h2sess {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.sess != nil && !t.sess.alive() {
		t.sess.close()
		t.sess = nil
	}
	if t.sess != nil && t.sess.busy() {
		t.full = append(t.full, t.sess)
		t.sess = nil
		// в прежних занятых потоки могли освободиться
		for i, s := range t.full {
			if s.alive() && !s.busy() {
				t.full = append(t.full[:i], t.full[i+1:]...)
				t.sess = s
				break
			}
		}
	}
	return t.sess
}

func (t *tunnel) all() []*h2sess {
	s := t.live()
	t.mu.Lock()
	defer t.mu.Unlock()
	out := append([]*h2sess(nil), t.full...)
	if s != nil {
		out = append(out, s)
	}
	return out
}

func (t *tunnel) drop(s *h2sess) {
	t.mu.Lock()
	if t.sess == s {
		t.sess = nil
	}
	t.full = slices.DeleteFunc(t.full, func(x *h2sess) bool { return x == s })
	t.mu.Unlock()
	s.close()
}

// splitOff — до этого времени первым идёт прежний вид имени (unix)
var splitOff atomic.Int64

// lost — сервер замолчал или оборвал соединение. С разорванным именем и в первые 30 с жизни — возможно, глушат именно
// такое: рукопожатие при этом проходит, и connect сам этого не увидит. Полчаса начинаем с прежнего вида, а замолчал
// и он — с QUIC
func (t *tunnel) lost(s *h2sess) {
	if s.last.Load()-s.born < 30 {
		switch {
		case s.h3 != nil:
			quicFirst.Store(0)
			if s.h3.fake || len(quicFake) == 0 {
				tcpFirst.Store(time.Now().Unix() + 1800)
			} else {
				quicDirty.Store(time.Now().Unix() + 1800)
			}
		case s.plain:
			quicFirst.Store(time.Now().Unix() + 1800)
		default:
			splitOff.Store(time.Now().Unix() + 1800)
		}
	}
	t.drop(s)
}

func (t *tunnel) get(ctx context.Context) (*h2sess, error) {
	if s := t.live(); s != nil {
		return s, nil
	}
	t.dial.Lock()
	defer t.dial.Unlock()
	if s := t.live(); s != nil {
		return s, nil
	}
	c, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	var own, near []target
	err := errors.New("список серверов ещё не получен") // через туннель идёт и запрос за самим списком
	for _, n := range t.nodes {
		ips, e := t.res.lookup(c, n.host)
		if e != nil {
			err = e
			continue
		}
		for _, ip := range ips {
			if n.at != 0 {
				if ip = beside(n, ip, n.at); ip == "" {
					err = errors.New("адреса серверов переехали")
					continue
				}
			}
			if len(own) < 5 {
				own = append(own, target{n, ip, false})
			}
		}
	}
	if len(own) == 0 {
		return nil, err
	}
	for _, o := range own {
		near = append(near, spares(o, max(1, 4/len(own)))...)
	}
	near = append(near, exits(own[0], []byte{euroExits[rand.IntN(len(euroExits))]})...)
	near = append(near, exits(own[0], lastExits)...)
	// прежний запасной — сразу за своими: пока свой закрыт, переподключение стоит 1,2 с, а не ownWait; ожил — выиграет он
	first := own
	if t.spare != nil {
		first = append(own[:len(own):len(own)], *t.spare)
	}
	// у США есть ещё адреса — пробуем до соседей: страна остаётся
	if own[0].node.country == "US" {
		first = append(first[:len(first):len(first)], exits(own[0], usExits)...)
	}
	o, stop := context.WithTimeout(c, ownWait)
	s, err := t.try(o, first)
	stop()
	if err != nil && c.Err() == nil && len(near) > 0 {
		t.spare = nil
		s, err = t.try(c, near)
	}
	if err != nil {
		return nil, fmt.Errorf("серверы VPN не отвечают: %w", err)
	}
	t.spare = nil
	proto := ""
	if s.h3 != nil {
		proto = " QUIC"
	}
	if s.spare {
		t.spare = &target{s.node, s.ip, true}
		// страна не из списка: её решает адрес, демон узнаёт её по самому выходу
		logf("SERVER %s:%d запасной адрес, свой у %s молчит%s", s.ip, s.node.port, s.node.country, proto)
	} else {
		logf("SERVER %s:%d %s %s%s", s.ip, s.node.port, s.node.country, s.node.city, proto)
	}
	t.mu.Lock()
	t.sess = s
	t.mu.Unlock()
	return s, nil
}

const ownWait = 6 * time.Second // столько ждём свои адреса сервера, потом — запасные

func (t *tunnel) try(ctx context.Context, list []target) (*h2sess, error) {
	link := t.link
	if link == nil {
		link = connect
	}
	var tries []func(context.Context) (*h2sess, error)
	for _, x := range list {
		tries = append(tries, func(c context.Context) (*h2sess, error) { return link(c, x) })
	}
	return race(ctx, 1200*time.Millisecond, tries, func(s *h2sess) { s.close() })
}

// Адреса с постоянным выходом, которых нет в DNS (28.12, 13T на YOTA, выход проверен у каждого:
// measurements/2026-12-28-fox-addresses)
var (
	usExits = []byte{4, 7, 6} // Нью-Йорк, Лос-Анджелес, Чикаго
	// Европа помимо Мюнхена: берём один наугад — непопулярный адрес закроют позже
	euroExits = []byte{9, 10, 14, 15, 16, 17, 18, 19, 22, 23, 25, 26, 30, 31}
	lastExits = []byte{8, 1} // Мюнхен, Нью-Йорк: не общий запас .42–.254 — на случай, если закроют его
)

const hkExit = 41

// beside — адрес с последним байтом b в той же /24, что ip; пусто — сервер не Fastly
func beside(n node, ip string, b byte) string {
	v := net.ParseIP(ip).To4()
	if v == nil || !strings.HasSuffix(n.host, ".fastly-masque.net") {
		return ""
	}
	return net.IPv4(v[0], v[1], v[2], b).String()
}

func exits(o target, list []byte) []target {
	var out []target
	for _, b := range list {
		if ip := beside(o.node, o.ip, b); ip != "" && ip != o.ip {
			out = append(out, target{o.node, ip, true})
		}
	}
	return out
}

// spares — k случайных соседей сервера по /24. Все серверы Mozilla — в одной /24 Fastly, и имя любого из них принимают
// на том же порту и адреса не из её списка (24.12: .41 .77 .200 .254, сертификат верный; вне /24 — 0 из 11). От адреса
// зависит страна: до .41 — города, выше — обычно ближайшая площадка, поэтому берём с .42
func spares(o target, k int) []target {
	ip := net.ParseIP(o.ip).To4()
	if ip == nil || !strings.HasSuffix(o.node.host, ".fastly-masque.net") {
		return nil
	}
	var out []target
	for _, i := range rand.Perm(254 - 42 + 1) {
		if b := byte(42 + i); b != ip[3] && len(out) < k {
			out = append(out, target{o.node, net.IPv4(ip[0], ip[1], ip[2], b).String(), true})
		}
	}
	return out
}

type splitKey struct{}

// splitConn рвёт ClientHello посреди имени на две TLS-записи: имя не идёт подряд ни в пакете, ни в собранном потоке TCP
type splitConn struct {
	net.Conn
	name []byte
}

func (c *splitConn) Write(p []byte) (int, error) {
	if len(p) < 5 || p[0] != 22 || len(p) != 5+int(p[3])<<8+int(p[4]) {
		return c.Conn.Write(p)
	}
	i := bytes.Index(p, c.name)
	if i < 5 {
		return c.Conn.Write(p)
	}
	k := i + len(c.name)/2
	for _, b := range [][]byte{p[5:k], p[k:]} {
		if _, err := c.Conn.Write(append([]byte{22, p[1], p[2], byte(len(b) >> 8), byte(len(b))}, b...)); err != nil {
			return 0, err
		}
	}
	return len(p), nil
}

// connect — с разорванным именем; молчит 1,2 с или отказ — тот же адрес с именем подряд, его прячет только обход.
// Совсем без имени нельзя: рукопожатие проходит, но на CONNECT сервер отвечает 400 (24.12: REC, DE, US).
// Молчит по TCP и так, и так — тот же адрес по QUIC (quic.go), и полчаса начинаем с него
func connect(ctx context.Context, x target) (*h2sess, error) {
	tries := []func(context.Context) (*h2sess, error){
		func(c context.Context) (*h2sess, error) {
			return connectOnce(context.WithValue(c, splitKey{}, true), x)
		},
		func(c context.Context) (*h2sess, error) {
			s, err := connectOnce(c, x)
			if err == nil {
				s.plain = true
			}
			return s, err
		},
	}
	if time.Now().Unix() < splitOff.Load() {
		slices.Reverse(tries)
	}
	now := time.Now().Unix()
	fake := len(quicFake) > 0
	dirty := fake && now < quicDirty.Load()
	q1 := func(c context.Context) (*h2sess, error) { return connectQuic(c, x, dirty) }
	first := now < quicFirst.Load() || quicAlways && now >= tcpFirst.Load()
	if first {
		tries = append([]func(context.Context) (*h2sess, error){q1}, tries...)
	} else {
		tries = append(tries, q1)
	}
	if fake {
		tries = append(tries, func(c context.Context) (*h2sess, error) { return connectQuic(c, x, !dirty) })
	}
	s, err := race(ctx, 1200*time.Millisecond, tries, func(s *h2sess) { s.close() })
	if err == nil && s.plain {
		logf("PLAIN %s: имя подряд, с разорванным не отвечает", x.ip)
	}
	if err == nil && s.h3 != nil {
		if !first {
			quicFirst.Store(time.Now().Unix() + 1800)
		}
		if s.h3.fake && !dirty {
			quicDirty.Store(time.Now().Unix() + 1800)
		}
		if !quicAlways {
			logf("QUIC %s: по TCP не отвечает", x.ip)
		}
		if s.h3.fake {
			logf("QUIC %s: с подделкой, без неё не отвечает", x.ip)
		}
	}
	return s, err
}

func connectOnce(ctx context.Context, x target) (*h2sess, error) {
	n, ip := x.node, x.ip
	conn, err := dialTLS(ctx, net.JoinHostPort(ip, strconv.Itoa(n.port)), n.host, "h2")
	if err != nil {
		return nil, err
	}
	if conn.ConnectionState().NegotiatedProtocol != "h2" {
		conn.Close()
		return nil, errors.New("сервер без HTTP/2")
	}
	cc, err := (&http2.Transport{DisableCompression: true}).NewClientConn(conn)
	if err != nil {
		conn.Close()
		return nil, err
	}
	s := &h2sess{conn: conn, cc: cc, node: n, ip: ip, spare: x.spare, born: time.Now().Unix()}
	s.last.Store(s.born)
	return s, nil
}

type statusError int

func (e statusError) Error() string { return "HTTP " + strconv.Itoa(int(e)) }

// open — поток к адресу. Ошибка statusError — сервер жив, но к адресу не соединился
func (t *tunnel) open(ctx context.Context, dest string, udp bool) (net.Conn, error) {
	t.used.Store(time.Now().Unix())
	stale := -1
	var last error
	for range 3 {
		pass, gen, err := t.tok.get(ctx, stale)
		if err != nil {
			return nil, err
		}
		s, err := t.get(ctx)
		if err != nil {
			return nil, err
		}
		c, err := s.open(ctx, dest, pass, udp)
		if err == nil {
			return c, nil
		}
		last = err
		var se statusError
		if errors.As(err, &se) {
			if se == 401 || se == 403 || se == 407 {
				stale = gen // пропуск отвергнут: взять новый
				continue
			}
			return nil, err
		}
		if ctx.Err() != nil {
			// молчит адрес или умерло само соединение (сменилась сеть)? Живой сервер на ping ответит
			p, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			if s.ping(p) != nil {
				t.lost(s)
			}
			cancel()
			return nil, err
		}
		t.lost(s)
	}
	return nil, last
}

func (s *h2sess) open(ctx context.Context, dest, pass string, udp bool) (net.Conn, error) {
	pr, pw := io.Pipe()
	sc, cancel := context.WithCancel(context.Background())
	if s.h3 != nil {
		s.h3.n.Add(1)
	}
	fail := func(err error) (net.Conn, error) { cancel(); pr.Close(); pw.Close(); s.freed(); return nil, err }
	to, url := dest, "https://"+dest
	if udp {
		ip, port, _ := net.SplitHostPort(dest)
		to = net.JoinHostPort(s.node.host, strconv.Itoa(s.node.port))
		url = "https://" + to + "/.well-known/masque/udp/" + ip + "/" + port + "/"
	}
	req, err := http.NewRequestWithContext(sc, "CONNECT", url, pr)
	if err != nil {
		return fail(err)
	}
	req.Host = to
	if udp {
		if s.h3 != nil {
			req.Proto = "connect-udp"
		} else {
			req.Header[":protocol"] = []string{"connect-udp"}
		}
		req.Header.Set("Capsule-Protocol", "?1")
	}
	req.Header.Set("Proxy-Authorization", "Bearer "+pass)
	req.Header.Set("User-Agent", userAgent)
	stop := context.AfterFunc(ctx, cancel) // тайм-аут — только на открытие, не на сам поток
	trip := http.RoundTripper(s.cc)
	if s.h3 != nil {
		trip = s.h3.cc
	}
	resp, err := trip.RoundTrip(req)
	if !stop() && err == nil {
		resp.Body.Close()
		err = ctx.Err()
	}
	if err != nil {
		return fail(err)
	}
	s.last.Store(time.Now().Unix())
	if resp.StatusCode != 200 {
		resp.Body.Close()
		return fail(statusError(resp.StatusCode))
	}
	s.streams.Add(1)
	return &stream{Conn: s.conn, r: resp.Body, w: pw, pr: pr, cancel: cancel, s: s}, nil
}

func (s *h2sess) freed() {
	if s.h3 != nil {
		s.h3.n.Add(-1)
	}
}

type stream struct {
	net.Conn // только адреса
	r        io.ReadCloser
	w        *io.PipeWriter
	pr       *io.PipeReader
	cancel   context.CancelFunc
	s        *h2sess
	got      atomic.Int64 // принято байт
	once     sync.Once
}

func (c *stream) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.s.last.Store(time.Now().Unix())
		c.got.Add(int64(n))
	}
	return n, err
}
func (c *stream) Write(p []byte) (int, error)      { return c.w.Write(p) }
func (c *stream) CloseWrite() error                { return c.w.Close() }
func (c *stream) SetDeadline(time.Time) error      { return nil }
func (c *stream) SetReadDeadline(time.Time) error  { return nil }
func (c *stream) SetWriteDeadline(time.Time) error { return nil }
func (c *stream) Close() error {
	c.once.Do(func() {
		c.w.Close()
		c.pr.Close()
		c.cancel()
		c.r.Close()
		c.s.streams.Add(-1)
		c.s.freed()
	})
	return nil
}

// watch: с открытыми потоками и тишиной 40 с — ping; без потоков 2 мин — закрыть, радио не будить
func (t *tunnel) watch(ctx context.Context) {
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		for _, s := range t.all() {
			now := time.Now().Unix()
			if !s.alive() {
				t.drop(s)
				continue
			}
			if s.streams.Load() == 0 {
				if now-t.used.Load() > 120 {
					t.drop(s)
				}
				continue
			}
			if now-s.last.Load() < 40 {
				continue
			}
			c, cancel := context.WithTimeout(ctx, 8*time.Second)
			if err := s.ping(c); err != nil && ctx.Err() == nil {
				logf("WARN server silent, reconnect")
				t.lost(s)
			} else {
				s.last.Store(time.Now().Unix())
			}
			cancel()
		}
	}
}

// apiClient — запросы к Mozilla: напрямую по всем её адресам, а молчат — через свой же туннель
func apiClient(res *resolver, tun *tunnel) *http.Client {
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		var tries []func(context.Context) (*tls.Conn, error)
		ips, dnsErr := res.lookup(ctx, host)
		if dnsErr == nil {
			for _, ip := range ips[:min(len(ips), 4)] {
				tries = append(tries, func(c context.Context) (*tls.Conn, error) {
					return dialTLS(c, net.JoinHostPort(ip, port), host, "h2", "http/1.1")
				})
			}
		}
		if p, _, left := tun.tok.current(); p != "" && left > 5*time.Second {
			via := func(c context.Context) (*tls.Conn, error) {
				s, err := tun.get(c)
				if err != nil {
					return nil, err
				}
				raw, err := s.open(c, addr, p, false)
				if err != nil {
					return nil, err
				}
				return handshake(c, raw, host, "h2", "http/1.1")
			}
			// вторым: первый прямой адрес не ответил за секунду — уже пробуем туннель
			tries = append(tries, nil)
			at := min(1, len(tries)-1)
			copy(tries[at+1:], tries[at:])
			tries[at] = via
		}
		if len(tries) == 0 {
			return nil, dnsErr
		}
		return race(ctx, time.Second, tries, func(c *tls.Conn) { c.Close() })
	}
	return &http.Client{Timeout: 25 * time.Second, Transport: &http.Transport{
		DialTLSContext: dial, ForceAttemptHTTP2: true, IdleConnTimeout: 20 * time.Second, MaxIdleConnsPerHost: 1,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func pick(all []node, country string) []node {
	var out []node
	for _, n := range all {
		if n.country == country {
			out = append(out, n)
		}
	}
	// Гонконга в списке Mozilla нет, а адрес работает: имя и порт — от «рекомендуемой»
	if country == "HK" && len(out) == 0 {
		if rec := pick(all, "REC"); len(rec) > 0 {
			n := rec[0]
			n.country, n.city, n.at = "HK", "HKG", hkExit
			return []node{n}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].host < out[j].host })
	return out
}
