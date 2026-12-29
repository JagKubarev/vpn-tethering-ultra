package main

import (
	"errors"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// udpRelay — ретранслятор UDP для страны выхода WARP (lib/warp.sh, warp_ct_*). QUIC-соединение usque открывается через
// Firefox VPN (via — vtfox run -udp), а после SIGUSR1 те же пакеты уходят на dest сами, от своего адреса: Cloudflare
// принимает смену адреса и держит страну, где соединение открыто. Переезд один: ещё одну смену порта соединение не пережило (28.12, 13T).
// fake уходит первой с нового сокета: для ТСПУ это новый поток, и без подделки он гибнет там же, где MASQUE без неё.
// Ни ключей, ни содержимого ретранслятор не видит.
type udpRelay struct {
	in     *net.UDPConn
	via    *net.UDPConn
	dest   netip.AddrPort
	fake   []byte
	direct atomic.Pointer[net.UDPConn] // nil — ещё через Firefox VPN
	peer   atomic.Pointer[netip.AddrPort]
}

func newRelay(local, via, dest string) (*udpRelay, error) {
	d, err := netip.ParseAddrPort(dest)
	if err != nil {
		return nil, err
	}
	la, err := net.ResolveUDPAddr("udp4", local)
	if err != nil {
		return nil, err
	}
	va, err := net.ResolveUDPAddr("udp4", via)
	if err != nil {
		return nil, err
	}
	r := &udpRelay{dest: d}
	if r.in, err = net.ListenUDP("udp4", la); err != nil {
		return nil, err
	}
	if r.via, err = net.DialUDP("udp4", nil, va); err != nil {
		r.in.Close()
		return nil, err
	}
	for _, c := range []*net.UDPConn{r.in, r.via} {
		bigBuf(c)
	}
	return r, nil
}

func bigBuf(c *net.UDPConn) { _ = c.SetReadBuffer(2 << 20); _ = c.SetWriteBuffer(2 << 20) }

// goDirect — прямой путь. Сокет без connect: адрес телефона берётся на каждый пакет, смену сети переживает
func (r *udpRelay) goDirect() error {
	c, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return err
	}
	bigBuf(c)
	if rc, err := c.SyscallConn(); err == nil {
		_ = rc.Control(noFragment)
	}
	if len(r.fake) > 0 {
		if _, err := c.WriteToUDPAddrPort(r.fake, r.dest); err != nil {
			logf("WARN relay fake: %v", err)
		}
	}
	go r.back(c, true)
	r.direct.Store(c)
	return nil
}

func (r *udpRelay) back(c *net.UDPConn, check bool) {
	b := make([]byte, udpMax)
	for {
		n, from, err := c.ReadFromUDPAddrPort(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond) // ICMP «порт закрыт», сеть пропала
			continue
		}
		if check && (from.Port() != r.dest.Port() || from.Addr().Unmap() != r.dest.Addr()) {
			continue
		}
		if p := r.peer.Load(); p != nil {
			_, _ = r.in.WriteToUDPAddrPort(b[:n], *p)
		}
	}
}

// ownPort — порт UDP на этом телефоне открыт нашим uid (usque и ретранслятор — uid 1000). Не прочитать — «нет»
var ownPort = func(port uint16) bool {
	own := false
	for _, f := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		b, _ := os.ReadFile(f)
		mine, other := portOwner(string(b), port, os.Getuid())
		if other {
			return false
		}
		own = own || mine
	}
	return own
}

// portOwner ищет порт в таблице /proc/net/udp: 2-е поле — адрес:порт (hex), 8-е — uid
func portOwner(table string, port uint16, uid int) (mine, other bool) {
	for _, l := range strings.Split(table, "\n") {
		f := strings.Fields(l)
		if len(f) < 8 {
			continue
		}
		_, h, ok := strings.Cut(f[1], ":")
		if p, err := strconv.ParseUint(h, 16, 16); !ok || err != nil || uint16(p) != port {
			continue
		}
		if f[7] == strconv.Itoa(uid) {
			mine = true
		} else {
			other = true
		}
	}
	return
}

func (r *udpRelay) serve() {
	go r.back(r.via, false)
	b := make([]byte, udpMax)
	var asked time.Time // когда последний раз смотрели, чей порт
	for {
		n, from, err := r.in.ReadFromUDPAddrPort(b)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			time.Sleep(5 * time.Millisecond)
			continue
		}
		if p := r.peer.Load(); p == nil || *p != from {
			// другой порт — только новое соединение QUIC (длинный заголовок): usque переподключился. После перехода на прямой путь — ещё и
			// только от нашего uid: чужое приложение таким пакетом обрывало туннель. Страна у нового соединения может быть другой — увидит демон
			if n == 0 || b[0]&0x80 == 0 {
				continue
			}
			if p != nil && r.direct.Load() != nil {
				if time.Since(asked) < 100*time.Millisecond { // чужой поток пакетов не должен занимать процессор
					continue
				}
				asked = time.Now()
				if !ownPort(from.Port()) {
					continue
				}
			}
			a := from // копия здесь, чтобы адрес каждого пакета не уходил в кучу
			r.peer.Store(&a)
		}
		if c := r.direct.Load(); c != nil {
			_, _ = c.WriteToUDPAddrPort(b[:n], r.dest)
		} else {
			_, _ = r.via.Write(b[:n])
		}
	}
}

func cmdRelay(spec, dest, fake string) int {
	local, via, err := parseUDP(spec)
	if err == nil {
		_, _, err = parseUDP(local + "=" + dest)
	}
	if err != nil {
		logf("ERROR usage: %v", err)
		return 2
	}
	s := make(chan os.Signal, 4)
	signal.Notify(s, syscall.SIGUSR1)
	r, err := newRelay(local, via, dest)
	if err != nil {
		logf("ERROR relay: %v", err)
		return 1
	}
	if fake != "" {
		if r.fake, err = os.ReadFile(fake); err != nil {
			logf("WARN relay fake: %v", err)
		}
	}
	go r.serve()
	logf("RELAY %s", local)
	for range s {
		if r.direct.Load() != nil {
			continue
		}
		if err := r.goDirect(); err != nil {
			logf("WARN relay: %v", err)
			continue
		}
		logf("DIRECT %s", r.direct.Load().LocalAddr())
	}
	return 0
}
