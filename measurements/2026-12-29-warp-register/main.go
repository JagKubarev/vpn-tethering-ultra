package main

import ("bytes";"context";"crypto/tls";"fmt";"io";"net";"net/http";"os";"strconv";"time")

// gh ИМЯ IP РЕЖИМ(get|post|big) : большой POST — 700 Б непригодного тела (ответ 400)
func main() {
	h, ip, m := os.Args[1], os.Args[2], os.Args[3]
	d := &net.Dialer{Timeout: 5 * time.Second}
	if len(os.Args) > 4 { p, _ := strconv.Atoi(os.Args[4]); d.LocalAddr = &net.TCPAddr{Port: p} }
	t := &http.Transport{ForceAttemptHTTP2: true, TLSHandshakeTimeout: 4 * time.Second, TLSClientConfig: &tls.Config{InsecureSkipVerify: true, ServerName: h},
		DialContext: func(c context.Context, n, a string) (net.Conn, error) { return d.DialContext(c, "tcp4", ip+":443") }}
	if len(os.Args) > 5 { t.TLSClientConfig.CurvePreferences = []tls.CurveID{tls.X25519} }
	c := &http.Client{Transport: t, Timeout: 5 * time.Second}
	s := time.Now()
	var r *http.Response
	var e error
	if m == "get" { r, e = c.Get("https://" + h + "/v0a4471/client_config") } else {
		b := []byte("{}"); if m == "big" { b = append([]byte("{\"x\":\""), append(bytes.Repeat([]byte("a"), 700), []byte("\"}")...)...) }
		r, e = c.Post("https://"+h+"/v0a4471/reg", "application/json", bytes.NewReader(b)) }
	if e != nil { fmt.Println("СРЫВ заголовки", time.Since(s).Milliseconds(), "мс", e); return }
	hd := time.Since(s).Milliseconds()
	b, e := io.ReadAll(r.Body)
	if e != nil { fmt.Println("СРЫВ тело", r.StatusCode, len(b), "Б,", hd, "/", time.Since(s).Milliseconds(), "мс", e); return }
	fmt.Println("ok", r.Proto, r.StatusCode, len(b), "Б", hd, "/", time.Since(s).Milliseconds(), "мс")
}
