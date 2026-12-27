package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"time"
)

// ---- UDP через туннель: connect-udp (RFC 9298) потоком HTTP/2, пакеты — капсулами DATAGRAM (RFC 9297).
// Для туннеля AmneziaWG к своему серверу: он шлёт на локальный порт, мы — на один адрес. Fastly пускает не на все порты:
// 27.12 — 80, 443, 3478, 8443, 50000, 51820 да; 53, 123, 500, 1194, 4500 — 502.

const udpMax = 65535

func appendVar(b []byte, n int) []byte {
	switch {
	case n < 1<<6:
		return append(b, byte(n))
	case n < 1<<14:
		return append(b, byte(n>>8)|0x40, byte(n))
	default:
		return binary.BigEndian.AppendUint32(b, uint32(n)|0x80000000)
	}
}

// readVar — число и сколько байт оно заняло
func readVar(r io.ByteReader) (v, size uint64, err error) {
	c, err := r.ReadByte()
	if err != nil {
		return 0, 0, err
	}
	v, size = uint64(c&0x3f), 1<<(c>>6)
	for range size - 1 {
		if c, err = r.ReadByte(); err != nil {
			return 0, 0, err
		}
		v = v<<8 | uint64(c)
	}
	return v, size, nil
}

// appendDatagram — капсула: тип 0, длина, контекст 0, пакет
func appendDatagram(b, p []byte) []byte {
	return append(append(appendVar(append(b, 0), len(p)+1), 0), p...)
}

// readDatagram — следующий пакет в buf; чужие капсулы и контексты пропускает
func readDatagram(r *bufio.Reader, buf []byte) ([]byte, error) {
	for {
		kind, _, err := readVar(r)
		if err != nil {
			return nil, err
		}
		n, _, err := readVar(r)
		if err != nil {
			return nil, err
		}
		if kind == 0 && n > 0 {
			id, size, err := readVar(r)
			if err != nil {
				return nil, err
			}
			if size > n {
				return nil, errors.New("битая капсула")
			}
			n -= size
			if id == 0 && n <= uint64(len(buf)) {
				_, err = io.ReadFull(r, buf[:n])
				return buf[:n], err
			}
		}
		if n > 1<<20 {
			return nil, errors.New("слишком длинная капсула")
		}
		if _, err = r.Discard(int(n)); err != nil {
			return nil, err
		}
	}
}

// parseUDP — «127.0.0.1:18081=1.2.3.4:51820»
func parseUDP(s string) (local, dest string, err error) {
	local, dest, ok := strings.Cut(s, "=")
	h, _, e1 := net.SplitHostPort(local)
	d, _, e2 := net.SplitHostPort(dest)
	if ip := net.ParseIP(h); !ok || e1 != nil || e2 != nil || ip == nil || !ip.IsLoopback() || net.ParseIP(d).To4() == nil {
		return "", "", errors.New("-udp: нужно 127.0.0.1:порт=IPv4:порт")
	}
	return local, dest, nil
}

// udpServe держит поток к dest, пока есть что слать. Поток порвался — новый с первым же пакетом; что пришло, пока его нет,
// ждёт в очереди, лишнее теряется: потери WireGuard переживает, а задержку — хуже
func udpServe(ctx context.Context, pc net.PacketConn, dest string, open func(context.Context) (io.ReadWriteCloser, error)) {
	type pkt struct {
		b    []byte
		from net.Addr
	}
	q := make(chan pkt, 256)
	stop := context.AfterFunc(ctx, func() { pc.Close() })
	defer stop()
	go func() {
		defer close(q)
		buf := make([]byte, udpMax)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				continue
			}
			select {
			case q <- pkt{append([]byte(nil), buf[:n]...), from}:
			default:
			}
		}
	}()
	wait := time.Second
	pause := func() bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
		}
		wait = min(wait*2, 30*time.Second)
		for len(q) > 0 { // старое не нужно
			<-q
		}
		return true
	}
	var next *pkt // первый пакет с нового порта отправителя
	for {
		var first pkt
		if next != nil {
			first, next = *next, nil
		} else if p, ok := <-q; ok {
			first = p
		} else {
			return
		}
		oc, cancel := context.WithTimeout(ctx, 12*time.Second)
		up, err := open(oc)
		cancel()
		if err != nil {
			var se statusError
			if errors.As(err, &se) {
				logf("NOCONN udp:%s %d", dest, int(se))
			} else {
				logf("WARN udp:%s: %v", dest, err)
			}
			if !pause() {
				return
			}
			continue
		}
		logf("UDP %s", dest)
		born := time.Now()
		peer := first.from
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer up.Close()
			r, buf := bufio.NewReaderSize(up, 32<<10), make([]byte, udpMax)
			for {
				p, err := readDatagram(r, buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(p, peer)
			}
		}()
		out := appendDatagram(nil, first.b)
		for alive := true; alive; {
			// всё, что накопилось, — одной записью: меньше кадров и записей TLS
			for more := true; more && len(out) < 14<<10; {
				select {
				case p, ok := <-q:
					if more = ok; ok && p.from.String() != peer.String() {
						next, more = &p, false
					} else if ok {
						out = appendDatagram(out, p.b)
					}
				default:
					more = false
				}
			}
			if _, err := up.Write(out); err != nil {
				break
			}
			out = out[:0]
			if next != nil {
				break
			}
			select {
			case <-done:
				alive = false
			case p, ok := <-q:
				// сменился порт отправителя (туннель перезапущен) — поток заново
				if alive = ok && p.from.String() == peer.String(); alive {
					out = appendDatagram(out, p.b)
				} else if ok {
					next = &p
				}
			}
		}
		up.Close()
		<-done
		if ctx.Err() != nil {
			return
		}
		if next != nil || time.Since(born) > 5*time.Second {
			wait = time.Second
		} else if !pause() { // сервер рвёт поток сразу — не долбим
			return
		}
	}
}
