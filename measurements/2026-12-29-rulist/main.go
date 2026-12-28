package main

// gy РЕЖИМ СПИСОК ВЫВОД ПОТОКОВ ТЕМП(в секунду) ПОПЫТОК [интерфейс]
// режимы: dns (host -> host ip ech), tcp, quic, tcpech, quicech, stun. Страницы не качает: только /robots.txt, содержимое не хранит
import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/dns/dnsmessage"
)

var iface string

func ctl(_, _ string, c syscall.RawConn) error {
	if iface == "" {
		return nil
	}
	var e error
	c.Control(func(fd uintptr) { e = syscall.SetsockoptString(int(fd), syscall.SOL_SOCKET, 25, iface) })
	return e
}

func query(h string, t dnsmessage.Type) ([]dnsmessage.Resource, error) {
	n, e := dnsmessage.NewName(h + ".")
	if e != nil {
		return nil, e
	}
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: uint16(time.Now().UnixNano()), RecursionDesired: true}, Questions: []dnsmessage.Question{{Name: n, Type: t, Class: dnsmessage.ClassINET}}}
	q, _ := m.Pack()
	for i := 0; i < 2; i++ {
		c, e := net.Dial("udp4", "1.1.1.1:53")
		if e != nil {
			return nil, e
		}
		c.SetDeadline(time.Now().Add(4 * time.Second))
		c.Write(q)
		b := make([]byte, 4096)
		k, e := c.Read(b)
		c.Close()
		if e != nil {
			continue
		}
		var r dnsmessage.Message
		if e := r.Unpack(b[:k]); e != nil {
			return nil, e
		}
		return r.Answers, nil
	}
	return nil, errors.New("тайм-аут")
}

func dns(h string) string {
	r, e := query(h, dnsmessage.TypeA)
	if e != nil {
		return "- -"
	}
	ip, ec := "-", "-"
	for _, a := range r {
		if x, ok := a.Body.(*dnsmessage.AResource); ok {
			p := net.IP(x.A[:])
			if !p.IsLoopback() && !p.IsUnspecified() && !p.IsPrivate() {
				ip = p.String()
				break
			}
		}
	}
	if ip != "-" {
		r, _ = query(h, dnsmessage.Type(65))
		for _, a := range r {
			if x, ok := a.Body.(*dnsmessage.HTTPSResource); ok {
				if v, ok := x.GetParam(5); ok {
					ec = base64.StdEncoding.EncodeToString(v)
				}
			}
		}
	}
	return ip + " " + ec
}

func conf(h, ec string) *tls.Config {
	c := &tls.Config{ServerName: h, InsecureSkipVerify: true}
	if ec != "" {
		b, _ := base64.StdEncoding.DecodeString(ec)
		c.EncryptedClientHelloConfigList = b
		c.MinVersion = tls.VersionTLS13
		c.EncryptedClientHelloRejectionVerify = func(tls.ConnectionState) error {
			return nil
		}
	}
	return c
}

// три запроса по одному соединению с паузой: видно и замирание после ответа
func ask(rt http.RoundTripper, h string) (string, bool) {
	c := &http.Client{Transport: rt, Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	o, alt, pr := "", "", ""
	ok := 0
	for i := 0; i < 3; i++ {
		if i > 0 {
			time.Sleep(700 * time.Millisecond)
		}
		rq, _ := http.NewRequest("GET", "https://"+h+"/robots.txt", nil)
		rq.Header.Set("User-Agent", "Mozilla/5.0 (Linux; Android 15) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Mobile Safari/537.36")
		r, e := c.Do(rq)
		if e != nil {
			if strings.Contains(e.Error(), "второе") {
				o += " закрыл"
				ok++
				break
			}
			o += " нет-ответа"
			break
		}
		n, e := io.Copy(io.Discard, io.LimitReader(r.Body, 65536))
		r.Body.Close()
		if strings.Contains(r.Header.Get("Alt-Svc"), "h3") {
			alt = " h3"
		}
		pr = r.Proto
		if e != nil {
			o += fmt.Sprintf(" обрыв(%d,%d)", r.StatusCode, n)
			break
		}
		ok++
		o += fmt.Sprintf(" %d/%d", r.StatusCode, n)
	}
	w := "ОК"
	if ok == 0 {
		w = "НЕТ-ОТВЕТА"
	} else if strings.Contains(o, "нет-ответа") || strings.Contains(o, "обрыв") {
		w = "ЗАМЕР"
	}
	return w + "|" + pr + o + alt, w == "ОК"
}

func tcp(h, ip, ec string) (string, bool) {
	t0 := time.Now()
	c, e := (&net.Dialer{Timeout: 5 * time.Second, Control: ctl}).Dial("tcp4", ip+":443")
	if e != nil {
		if strings.Contains(e.Error(), "refused") {
			return "TCP-отказ|", false
		}
		return "TCP|", false
	}
	defer c.Close()
	cf := conf(h, ec)
	cf.NextProtos = []string{"h2", "http/1.1"}
	tc := tls.Client(c, cf)
	x, f := context.WithTimeout(context.Background(), 7*time.Second)
	defer f()
	if e = tc.HandshakeContext(x); e != nil {
		s := e.Error()
		var re *tls.ECHRejectionError
		if errors.As(e, &re) {
			return fmt.Sprintf("ECH-отвергнут|новый ключ %d Б, тот же=%v", len(re.RetryConfigList), base64.StdEncoding.EncodeToString(re.RetryConfigList) == ec), false
		}
		if strings.Contains(s, "deadline") || strings.Contains(s, "timeout") {
			return "TLS-молчит|", false
		}
		if strings.Contains(s, "reset") {
			return "TLS-сброс|", false
		}
		return "TLS-ошибка|" + s, false
	}
	hs := time.Since(t0).Milliseconds()
	used := false
	tr := &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		if used {
			return nil, errors.New("второе")
		}
		used = true
		return tc, nil
	}}
	s, ok := ask(tr, h)
	tr.CloseIdleConnections()
	return fmt.Sprintf("%s %dмс ech=%v", s, hs, tc.ConnectionState().ECHAccepted), ok
}

func quicGet(h, ip, ec string) (string, bool) {
	t0 := time.Now()
	lc := net.ListenConfig{Control: ctl}
	u, e := lc.ListenPacket(context.Background(), "udp4", ":0")
	if e != nil {
		return "UDP|" + e.Error(), false
	}
	defer u.Close()
	cf := conf(h, ec)
	cf.NextProtos = []string{"h3"}
	x, f := context.WithTimeout(context.Background(), 7*time.Second)
	defer f()
	qc, e := quic.Dial(x, u, &net.UDPAddr{IP: net.ParseIP(ip), Port: 443}, cf, &quic.Config{HandshakeIdleTimeout: 6 * time.Second, InitialPacketSize: 1200})
	if e != nil {
		var re *tls.ECHRejectionError
		if errors.As(e, &re) {
			return fmt.Sprintf("ECH-отвергнут|новый ключ %d Б, тот же=%v", len(re.RetryConfigList), base64.StdEncoding.EncodeToString(re.RetryConfigList) == ec), false
		}
		if strings.Contains(e.Error(), "deadline") || strings.Contains(e.Error(), "timeout") {
			return "QUIC-молчит|", false
		}
		return "QUIC-ошибка|" + e.Error(), false
	}
	hs := time.Since(t0).Milliseconds()
	acc := qc.ConnectionState().TLS.ECHAccepted
	used := false
	tr := &http3.Transport{Dial: func(context.Context, string, *tls.Config, *quic.Config) (*quic.Conn, error) {
		if used {
			return nil, errors.New("второе")
		}
		used = true
		return qc, nil
	}}
	s, ok := ask(tr, h)
	qc.CloseWithError(0, "")
	return fmt.Sprintf("%s %dмс ech=%v", s, hs, acc), ok
}

func stun(hp string) (string, bool) { // три запроса Binding с паузой 0,5 с
	h, p, _ := net.SplitHostPort(hp)
	r, e := query(h, dnsmessage.TypeA)
	ip := ""
	for _, a := range r {
		if x, ok := a.Body.(*dnsmessage.AResource); ok {
			ip = net.IP(x.A[:]).String()
		}
	}
	if e != nil || ip == "" {
		return "DNS|", false
	}
	c, e := (&net.Dialer{Control: ctl}).Dial("udp4", ip+":"+p)
	if e != nil {
		return "UDP|" + e.Error(), false
	}
	defer c.Close()
	n := 0
	for i := 0; i < 3; i++ {
		c.SetDeadline(time.Now().Add(1500 * time.Millisecond))
		c.Write([]byte{0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, byte(i)})
		b := make([]byte, 600)
		if k, e := c.Read(b); e == nil && k >= 20 && b[0] == 1 {
			n++
		}
		time.Sleep(500 * time.Millisecond)
	}
	return fmt.Sprintf("%d/3|%s", n, ip), n > 0
}

func main() {
	a := os.Args
	w, _ := strconv.Atoi(a[4])
	rate, _ := strconv.ParseFloat(a[5], 64)
	tries, _ := strconv.Atoi(a[6])
	if len(a) > 7 {
		iface = a[7]
	}
	f, e := os.Open(a[2])
	if e != nil {
		panic(e)
	}
	o, _ := os.Create(a[3])
	defer o.Close()
	in := make(chan string)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for i := 0; i < w; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for l := range in {
				p := strings.Fields(l)
				s := ""
				switch a[1] {
				case "dns":
					s = p[0] + " " + dns(p[0])
				case "stun":
					x, _ := stun(p[0])
					s = p[0] + "|1|" + x
				default:
					ec := ""
					if strings.HasSuffix(a[1], "ech") {
						ec = p[2]
					}
					for t := 1; t <= tries; t++ {
						var x string
						var ok bool
						if strings.HasPrefix(a[1], "quic") {
							x, ok = quicGet(p[0], p[1], ec)
						} else {
							x, ok = tcp(p[0], p[1], ec)
						}
						s += fmt.Sprintf("%s|%d|%s\n", p[0], t, x)
						if ok || strings.HasPrefix(x, "TCP-отказ") {
							break
						}
						time.Sleep(time.Second)
					}
					s = strings.TrimSpace(s)
				}
				mu.Lock()
				fmt.Fprintln(o, s)
				mu.Unlock()
			}
		}()
	}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if len(sc.Text()) > 0 {
			in <- sc.Text()
			time.Sleep(time.Duration(float64(time.Second) / rate))
		}
	}
	close(in)
	wg.Wait()
}
