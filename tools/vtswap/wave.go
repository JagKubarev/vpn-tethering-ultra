// В саму волну: свежесть портов и адреса вне запаса. 26.12 16:14, четвёртая минута волны, Instagram открыли заново: порты, закрытые больше
// 200 с назад, местами уже молчали (2 из 9), а к серверам картинок, которых нет в запасе, — ни одно (0 из 5).
package main

import (
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const renewAge = 140 * time.Second // порт в волну освежать, если он закрыт столько назад: проходит до ~200 с, круг — секунд 25

// серверы картинок Instagram: адреса на .63 и .192 (31.13.72.53 — такой же). На любое имя scontent-* отвечают одинаково
var picNets = []string{"57.144.0.192/255.252.0.255", "157.240.0.63/255.255.0.255", "31.13.64.63/255.255.192.255"}

func pic(a string) bool {
	return strings.HasSuffix(a, ".63") || strings.HasSuffix(a, ".192") || a == "31.13.72.53"
}

func hookd() string { return "OUTPUT -o " + wan + " -p tcp --dport 443 -j VPN_MSWAPD" }

// Соединения приложений к серверам картинок вне запаса принимает relay и ведёт со своего порта к серверу, для которого порты есть. DNAT не
// годится: пакеты nfqws2 идут мимо него с прежним адресом клиента, и соединение рвётся (26.12, 0 из 9 и без волны)
func relayOn(us []*used) bool {
	n := 0
	for _, u := range us {
		if pic(u.a) {
			n++
		}
	}
	if n == 0 || relayPort == 0 {
		return true
	}
	// 0x24000000 — метки WARP и Firefox VPN: эти соединения идут не напрямую
	ok := ipt(false, "-t nat -N VPN_MSWAPD") && ipt(false, "-t nat -A VPN_MSWAPD -m owner --gid-owner 3981-3999 -j RETURN") &&
		ipt(false, "-t nat -A VPN_MSWAPD -m mark ! --mark 0x0/0x24000000 -j RETURN")
	for _, u := range us {
		if pic(u.a) {
			ok = ok && ipt(false, "-t nat -A VPN_MSWAPD -d "+u.a+" -j RETURN")
		}
	}
	for _, n := range picNets {
		ok = ok && ipt(false, fmt.Sprintf("-t nat -A VPN_MSWAPD -p tcp -d %s -j REDIRECT --to-ports %d", n, relayPort)) &&
			// их QUIC — отказ: приложение перейдёт на TCP
			ipt(false, "-A VPN_MSWAPQ -p udp -d "+n+" -m conntrack --ctstate NEW -m owner --uid-owner 10000-19999 -j REJECT")
	}
	return ok && ipt(false, "-t nat -I "+strings.Replace(hookd(), "OUTPUT", "OUTPUT 1", 1))
}

var (
	relayPort int
	umu       sync.Mutex // now, claim и времена портов (used.at)
	now       []*used    // пусто — волны нет
	claim     = map[int]bool{}
	relayed   atomic.Int32
	relayBad  atomic.Int32
)

func relay() {
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		say("ERR приём соединений: %v", err)
		return
	}
	relayPort = l.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				time.Sleep(time.Second)
				continue
			}
			go carry(c.(*net.TCPConn))
		}
	}()
}

// свободный порт к серверу картинок; из всех — закрытый последним
func pick() (a string, q int) {
	busy := portsBusy()
	umu.Lock()
	defer umu.Unlock()
	var best time.Time
	for _, i := range rand.Perm(len(now)) {
		u := now[i]
		if !pic(u.a) {
			continue
		}
		for _, x := range u.ps {
			if !busy[x] && !claim[x] && u.at[x].After(best.Add(5*time.Second)) { // разница меньше 5 с — не разница: берём случайный сервер
				a, q, best = u.a, x, u.at[x]
			}
		}
	}
	if q != 0 {
		claim[q] = true
	}
	return
}

func carry(c *net.TCPConn) {
	defer c.Close()
	a, q := pick()
	if q == 0 {
		c.SetLinger(0)
		return
	}
	defer func() { umu.Lock(); delete(claim, q); umu.Unlock() }()
	relayed.Add(1)
	d := net.Dialer{Timeout: 4 * time.Second, LocalAddr: &net.TCPAddr{Port: q}}
	d.Control = func(_, _ string, rc syscall.RawConn) error { return rc.Control(reuse) }
	t, err := d.Dial("tcp4", net.JoinHostPort(a, "443"))
	if err != nil {
		relayBad.Add(1)
		c.SetLinger(0)
		return
	}
	s := t.(*net.TCPConn)
	defer s.Close()
	// сервер молчит на ClientHello — оборвать: приложение попробует ещё раз, а само молчания не увидит
	go func() {
		io.Copy(s, c)
		s.CloseWrite()
	}()
	b := make([]byte, 4096)
	s.SetReadDeadline(time.Now().Add(6 * time.Second))
	n, err := s.Read(b)
	if err != nil {
		relayBad.Add(1)
		s.SetLinger(0)
		c.SetLinger(0)
		return
	}
	s.SetReadDeadline(time.Time{})
	if _, err = c.Write(b[:n]); err == nil {
		_, err = io.Copy(c, s)
	}
	if err != nil {
		c.SetLinger(0)
	}
}

// порты запаса, которые сейчас есть в conntrack (у приложений — порт после подмены, он в ответном направлении)
func portsBusy() map[int]bool {
	o := map[int]bool{}
	b, _ := os.ReadFile("/proc/net/nf_conntrack")
	for _, w := range strings.Fields(string(b)) {
		if v, ok := strings.CutPrefix(w, "dport="); ok {
			if q, _ := strconv.Atoi(v); q >= base && q < base+1024 {
				o[q] = true
			}
		}
	}
	return o
}

// освежать свободные порты, пока идёт волна: по одному на адрес за раз, остальные в это время доступны приложениям
func renew(us []*used, stop chan bool) {
	for _, u := range us {
		go func(u *used) {
			for {
				for _, q := range u.ps {
					select {
					case <-stop:
						return
					default:
					}
					umu.Lock()
					skip := claim[q] || time.Since(u.at[q]) < renewAge
					if !skip {
						claim[q] = true
					}
					umu.Unlock()
					if skip {
						continue
					}
					if !portsBusy()[q] { // занят приложением — и так свежий
						k, err := open(u.a, nameOf(u.a), q, nil)
						if err == nil {
							k.c.Close()
							time.Sleep(700 * time.Millisecond) // FIN сервера; запись conntrack не пустила бы на порт приложение
						} else {
							staler.Add(1)
						}
						run(ctBin, "-D", "-p", "tcp", "-d", u.a, "--sport", strconv.Itoa(q), "--dport", "443")
						fresher.Add(1)
					}
					umu.Lock()
					u.at[q] = time.Now()
					delete(claim, q)
					umu.Unlock()
				}
				select {
				case <-stop:
					return
				case <-time.After(5 * time.Second):
				}
			}
		}(u)
	}
}
