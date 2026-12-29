package main

import ("bytes";"context";"crypto/tls";"fmt";"io";"net";"net/http";"os";"strconv";"sync";"time")

// mz ИМЯ IP ПОРТ [short] : как страница входа — одно HTTP/2: запрос, 5 рядом, POST 2 КБ (в никуда, 404), пауза 12 с, ещё 2 и POST
func main() {
	h, ip := os.Args[1], os.Args[2]; p, _ := strconv.Atoi(os.Args[3]); n := 0
	d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{Port: p}}
	cfg := &tls.Config{InsecureSkipVerify: true, ServerName: h}; if len(os.Args) > 4 { cfg.CurvePreferences = []tls.CurveID{tls.X25519} }
	t := &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second, TLSClientConfig: cfg, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		n++; if n > 1 { return nil, fmt.Errorf("соединение оборвалось") }; return d.DialContext(c, "tcp4", ip+":443") }}
	c := &http.Client{Transport: t, Timeout: 7 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	s := time.Now(); pr := ""
	do := func(post bool) error {
		var r *http.Response; var e error
		if post { r, e = c.Post("https://"+h+"/vt-test-404", "text/plain", bytes.NewReader(bytes.Repeat([]byte("a"), 2048))) } else { r, e = c.Get("https://" + h + "/") }
		if e != nil { return e }; pr = r.Proto; _, e = io.Copy(io.Discard, r.Body); r.Body.Close(); return e }
	die := func(w string, e error) { x := e.Error(); if len(x) > 60 { x = x[len(x)-60:] }; fmt.Println("СРЫВ", w, time.Since(s).Milliseconds(), "мс", x); os.Exit(0) }
	if e := do(false); e != nil { die("старт", e) }; f := time.Since(s).Milliseconds()
	if os.Getenv("MZ_ONE") != "" { fmt.Println("ok", pr, f, "мс"); return }
	var w sync.WaitGroup; var mu sync.Mutex; var er error
	for i := 0; i < 5; i++ { w.Add(1); go func() { defer w.Done(); if e := do(false); e != nil { mu.Lock(); er = e; mu.Unlock() } }() }; w.Wait()
	if er != nil { die("пачка", er) }; if e := do(true); e != nil { die("отправка", e) }
	time.Sleep(12 * time.Second)
	for i := 0; i < 3; i++ { if e := do(i == 2); e != nil { die("после паузы", e) } }
	fmt.Println("ok", pr, f, "мс")
}
