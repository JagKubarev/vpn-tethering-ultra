package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// ---- те же серверы по QUIC (HTTP/3, UDP на том же порту 2499; других портов с VPN у них нет: 28.12 проверены все UDP).
// Запас на случай, когда TCP к ним молчит: measurements/2026-12-28-fox-ports

func init() { _ = os.Setenv("QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING", "true") } // иначе пишет в журнал

// quicFirst — до этого времени QUIC идёт первым: TCP не ответил или замолчал сразу после рукопожатия (unix)
var quicFirst atomic.Int64

// quicAlways — так выбрал человек (-quic): TCP замедляют, а не закрывают, и сам он этого не заметит. tcpFirst — но если
// QUIC замолкает сразу после рукопожатия и с подделкой, до этого времени первым всё же TCP (unix)
var (
	quicAlways bool
	tcpFirst   atomic.Int64
)

// quicFake — чужой QUIC Initial, уходит первым с того же порта: ТСПУ судит поток по началу. 28.12 на UDP 2499 YOTA не режет
// и без неё, серверу она не мешает (24/24); нужна, когда чистый QUIC молчит. quicDirty — до этого времени она первая (unix)
var (
	quicFake  []byte
	quicDirty atomic.Int64
)

const quicStreams = 90 // сервер разрешает 1000 (28.12, 4 адреса); дальше — ещё одно соединение, как и по TCP

type h3link struct {
	conn *quic.Conn
	cc   *http3.ClientConn
	fake bool         // соединение с подделкой
	n    atomic.Int64 // потоки, считая открываемые
}

// quicAddr — от net.Conn нужны только адреса
type quicAddr struct {
	net.Conn
	q *quic.Conn
}

func (a quicAddr) LocalAddr() net.Addr  { return a.q.LocalAddr() }
func (a quicAddr) RemoteAddr() net.Addr { return a.q.RemoteAddr() }

func (l *h3link) close() {
	_ = l.conn.CloseWithError(quic.ApplicationErrorCode(http3.ErrCodeNoError), "")
}

// ping: своего вызова у библиотеки нет — запрос без пропуска. Ответил хоть отказом — живой
func (l *h3link) ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, "CONNECT", "https://192.0.2.1:443", nil)
	if err != nil {
		return err
	}
	req.Host = "192.0.2.1:443"
	req.Header.Set("User-Agent", userAgent)
	resp, err := l.cc.RoundTrip(req)
	if err != nil {
		return err
	}
	return resp.Body.Close()
}

// quicTLS — в тестах другой: у их сервера свой сертификат
var quicTLS = func(name string) *tls.Config {
	return &tls.Config{ServerName: name, NextProtos: []string{http3.NextProtoH3}}
}

func connectQuic(ctx context.Context, x target, fake bool) (*h2sess, error) {
	dst := &net.UDPAddr{IP: net.ParseIP(x.ip), Port: x.node.port}
	u, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	if fake {
		if _, err = u.WriteToUDP(quicFake, dst); err != nil {
			u.Close()
			return nil, err
		}
	}
	tr := &quic.Transport{Conn: u}
	c, err := tr.Dial(ctx, dst, quicTLS(x.node.host),
		// NAT оператора забывает UDP быстрее, чем TCP: поток молчит — напоминаем о себе раз в 20 с
		&quic.Config{MaxIdleTimeout: time.Minute, KeepAlivePeriod: 20 * time.Second})
	if err != nil {
		tr.Close()
		u.Close()
		return nil, err
	}
	context.AfterFunc(c.Context(), func() { // сокет свой — и закрывать самим; секунда — серверу на прощальный пакет
		time.Sleep(time.Second)
		tr.Close()
		u.Close()
	})
	l := &h3link{conn: c, fake: fake, cc: (&http3.Transport{DisableCompression: true}).NewClientConn(c)}
	// рукопожатие есть, а настроек HTTP/3 нет — дальше пакеты не идут, такое соединение не годится
	select {
	case <-l.cc.ReceivedSettings():
	case <-c.Context().Done():
		return nil, errors.New("сервер закрыл QUIC")
	case <-ctx.Done():
		l.close()
		return nil, ctx.Err()
	}
	s := &h2sess{conn: quicAddr{q: c}, h3: l, node: x.node, ip: x.ip, spare: x.spare, born: time.Now().Unix()}
	s.last.Store(s.born)
	return s, nil
}
