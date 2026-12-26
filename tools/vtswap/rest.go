// Экран погашен: соединений не держим, но первый час раз в restEvery открываем и сразу закрываем по restN портов к адресам restMust и к двум,
// которыми приложения пользовались чаще всего. Закрытый порт проходит в волну ещё 200 с (26.12: 11 из 11, на 200–400 с 11 из 20), а освежать его
// можно и в саму волну — он проходит сам. Экран включили посреди волны — этих портов хватит открыть приложение: набрать новые уже нельзя.
package main

import (
	"os"
	"sort"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	restN     = 4 // портов на адрес: последние в его диапазоне
	restA     = 6 // адресов
	restEvery = 170 * time.Second
	restFor   = time.Hour
	restGood  = 200 * time.Second
)

// без них приложения не откроются: запросы Instagram и Facebook, картинки Instagram, видео и картинки Facebook, фото WhatsApp
var restMust = map[string]int{"57.144.244.141": 1 << 30, "57.144.74.192": 1 << 30, "157.240.205.11": 1 << 30, "57.144.223.32": 1 << 30}

// часы на стене: монотонные во сне процессора стоят
func wall() time.Time { return time.Now().Round(0) }

// порты адреса, закрытые не раньше restGood назад (под замком)
func (p *pool) rested(a string) (ps []int) {
	for q, t := range p.rest[a] {
		if wall().Sub(t) < restGood {
			ps = append(ps, q)
		}
	}
	return
}

func (p *pool) restAddrs() (as []string) {
	p.Lock()
	defer p.Unlock()
	for a := range p.rest {
		if len(p.rested(a)) > 0 {
			as = append(as, a)
		}
	}
	sort.Strings(as)
	return
}

// экран только что включили: волна ли сейчас. Соединений запаса нет, поэтому сразу пробы новыми портами
func (p *pool) wokeInWave() bool {
	w := p.restAddrs()
	if len(w) < 3 || sim() {
		return len(w) >= 3
	}
	return silent(w) && fresh("142.251.150.4", "www.google.com", probePort()) == nil && silent(w) && bypassOld()
}

// сон с будильником: обычный таймер во сне процессора стоит (CLOCK_BOOTTIME_ALARM)
func alarm(d time.Duration) {
	fd, _, e := syscall.Syscall(syscall.SYS_TIMERFD_CREATE, 9, 0, 0)
	if e != 0 {
		time.Sleep(d)
		return
	}
	defer syscall.Close(int(fd))
	var its struct{ every, first syscall.Timespec }
	its.first = syscall.NsecToTimespec(int64(d))
	if _, _, e = syscall.Syscall6(syscall.SYS_TIMERFD_SETTIME, fd, 0, uintptr(unsafe.Pointer(&its)), 0, 0, 0); e != 0 {
		time.Sleep(d)
		return
	}
	var b [8]byte
	for {
		if _, err := syscall.Read(int(fd), b[:]); err != syscall.EINTR {
			return
		}
	}
}

func (p *pool) refresh() {
	p.Lock()
	ts := append([]*target(nil), p.ts...)
	sort.SliceStable(ts, func(i, j int) bool { return ts[i].hits+restMust[ts[i].addr] > ts[j].hits+restMust[ts[j].addr] })
	if len(ts) > restA {
		ts = ts[:restA]
	}
	p.rest = map[string]map[int]time.Time{}
	for _, t := range ts {
		p.rest[t.addr] = map[int]time.Time{}
	}
	p.gen++
	gen := p.gen
	p.Unlock()
	for t0 := wall(); wall().Sub(t0) < restFor; alarm(restEvery) {
		p.Lock()
		over := p.gen != gen || !p.idle
		p.Unlock()
		if over {
			return
		}
		// процессор не засыпает, пока идут рукопожатия; срок — на случай, если нас убьют
		os.WriteFile("/sys/power/wake_lock", []byte("vtswap 15000000000"), 0)
		var wg sync.WaitGroup
		for _, t := range ts {
			for i := 1; i <= restN; i++ {
				wg.Add(1)
				go func(a string, q int) {
					defer wg.Done()
					k, err := open(a, nameOf(a), q, nil)
					if err != nil {
						return
					}
					k.c.Close()
					p.Lock()
					if p.gen == gen {
						p.rest[a][q] = wall()
					}
					p.Unlock()
				}(t.addr, base+p.bank*512+t.idx*slot+slot-i)
			}
		}
		wg.Wait()
		os.WriteFile("/sys/power/wake_unlock", []byte("vtswap"), 0)
		n := 0
		for _, a := range p.restAddrs() {
			p.Lock()
			n += len(p.rested(a))
			p.Unlock()
		}
		say("экран погашен, свежих портов %d", n)
	}
	say("экран погашен больше часа — сон")
}
