package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Строки журнала читает демон (lib/opera.sh):
//
//	SERVER адрес:порт СТРАНА город [QUIC] — соединился с сервером
//	NOCONN адрес:порт 502            — сервер к адресу не соединяется (закрытый порт или мёртвый узел)
//	ERROR причина: текст             — дальше нужен человек; код выхода 3
func logf(f string, a ...any) { fmt.Printf(time.Now().Format("15:04:05 ")+f+"\n", a...) }

func main() {
	if len(os.Args) < 2 {
		fmt.Println("vtfox run|import|countries -root ПАПКА [-socks 127.0.0.1:18080] [-country DE] [-udp 127.0.0.1:18081=IP:порт]")
		fmt.Println("vtfox relay -udp 127.0.0.1:порт=127.0.0.1:порт -to IP:порт [-fake файл]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ExitOnError)
	root := fs.String("root", "", "папка сессии (0700)")
	socks := fs.String("socks", "127.0.0.1:18080", "адрес SOCKS5")
	country := fs.String("country", "DE", "страна выхода")
	udp := fs.String("udp", "", "UDP на один адрес: 127.0.0.1:порт=IPv4:порт")
	to := fs.String("to", "", "relay: адрес прямого пути, IPv4:порт")
	fake := fs.String("fake", "", "пакет-подделка: relay — перед первым прямым, run — перед QUIC, если без неё молчит")
	fs.DurationVar(&refreshAhead, "ahead", refreshAhead, "за сколько до конца продлевать пропуск")
	fs.BoolVar(&quicAlways, "quic", false, "run: сначала QUIC, потом TCP")
	zone := fs.String("tz", "", "пояс для журнала, как у date +%z: Go на Android его не знает")
	_ = fs.Parse(os.Args[2:])
	if t, err := time.Parse("-0700", *zone); err == nil {
		time.Local = t.Location()
	}
	if os.Args[1] == "relay" {
		os.Exit(cmdRelay(*udp, *to, *fake))
	}
	if *root == "" {
		fmt.Println("ERROR usage: нужен -root")
		os.Exit(2)
	}
	quicFake, _ = os.ReadFile(*fake) // нет файла — без подделки
	switch os.Args[1] {
	case "import":
		os.Exit(cmdImport(*root))
	case "run":
		os.Exit(cmdRun(*root, *socks, strings.ToUpper(*country), *udp))
	case "countries":
		res := newResolver()
		t := &tunnel{res: res, tok: &tokens{}}
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		all, err := servers(ctx, *root, apiClient(res, t))
		if err != nil {
			fmt.Println("ERROR net:", err)
			os.Exit(1)
		}
		n := map[string]int{}
		for _, s := range all {
			n[s.country]++
		}
		var k []string
		for c := range n {
			k = append(k, c)
		}
		sort.Strings(k)
		for _, c := range k {
			fmt.Println(c, n[c])
		}
	default:
		fmt.Println("ERROR usage: команда", os.Args[1])
		os.Exit(2)
	}
}

func cmdImport(root string) int {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 1<<20))
	if err == nil {
		var s session
		if s, err = parseSession(b); err == nil {
			if err = os.MkdirAll(root, 0o700); err == nil {
				err = writeFile(filepath.Join(root, "session.json"),
					fmt.Appendf(nil, `{"schema":1,"uid":%q,"session_token":%q}`+"\n", s.UID, s.Token))
			}
		}
	}
	if err != nil {
		fmt.Println("ERR", err)
		return 1
	}
	_ = os.Remove(filepath.Join(root, "pass.jwt")) // пропуск и квота прежнего аккаунта
	_ = os.Remove(filepath.Join(root, "quota"))
	fmt.Println("OK")
	return 0
}

func cmdRun(root, socks, country, udp string) int {
	debug.SetGCPercent(50) // память телефона дороже процессора
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	// HUP от демона: сменилась сеть, прежнее соединение с сервером мертво. Ловим с начала: до READY он убивал процесс посреди подключения
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	fatal := func(err error) int {
		var fe *fatalError
		switch {
		case errors.Is(err, errNoSession):
			logf("ERROR nosession: нет входа в аккаунт Mozilla")
			return 3
		case errors.As(err, &fe):
			logf("ERROR %s: %s", fe.code, fe.text)
			return 3
		}
		logf("ERROR net: %v", err)
		return 1
	}
	res := newResolver()
	tun := &tunnel{res: res}
	client := apiClient(res, tun)
	tok, err := newTokens(root, client)
	if err != nil {
		return fatal(err)
	}
	tun.tok = tok
	sc, stop := context.WithTimeout(ctx, 60*time.Second)
	defer stop()
	all, err := servers(sc, root, client)
	if err != nil {
		return fatal(err)
	}
	if tun.nodes = pick(all, country); len(tun.nodes) == 0 {
		return fatal(&fatalError{"country", "в списке Mozilla нет открытых серверов: " + country})
	}
	if _, _, err = tok.get(sc, -1); err != nil {
		return fatal(err)
	}
	tun.used.Store(time.Now().Unix())
	if _, err = tun.get(sc); err != nil {
		return fatal(err)
	}
	if udp != "" {
		local, dest, err := parseUDP(udp)
		if err != nil {
			return fatal(err)
		}
		pc, err := net.ListenPacket("udp4", local)
		if err != nil {
			return fatal(err)
		}
		go udpServe(ctx, pc, dest, func(c context.Context) (io.ReadWriteCloser, error) { return tun.open(c, dest, true) })
	}
	// порт открываем последним: демон по нему судит, что прокси готов
	l, err := net.Listen("tcp4", socks)
	if err != nil {
		return fatal(err)
	}
	logf("READY")
	stopped := make(chan error, 1)
	go func() { stopped <- tok.keep(ctx) }()
	go tun.watch(ctx)
	go func() {
		for range hup {
			for _, s := range tun.all() {
				tun.drop(s)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			if udp != "" { // нужен только UDP, порт — знак готовности: без пароля через него ходило бы любое приложение
				c.Close()
				continue
			}
			go serve(ctx, tun, c)
		}
	}()
	err = <-stopped
	l.Close()
	tok.forget()
	if err != nil {
		return fatal(err)
	}
	return 0
}

// serve — SOCKS5 без пароля (слушаем только 127.0.0.1), только CONNECT
func serve(ctx context.Context, tun *tunnel, c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	b := make([]byte, 262)
	read := func(n int) bool { _, err := io.ReadFull(c, b[:n]); return err == nil }
	reply := func(code byte) { _, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0}) }
	if !read(2) || b[0] != 5 || !read(int(b[1])) {
		return
	}
	_, _ = c.Write([]byte{5, 0})
	if !read(4) || b[0] != 5 {
		return
	}
	if b[1] != 1 {
		reply(7)
		return
	}
	var host string
	switch b[3] {
	case 1:
		if !read(4) {
			return
		}
		host = net.IP(b[:4]).String()
	case 4:
		if !read(16) {
			return
		}
		host = net.IP(b[:16]).String()
	case 3:
		if !read(1) {
			return
		}
		n := int(b[0])
		if n == 0 || !read(n) {
			return
		}
		host = string(b[:n])
	default:
		reply(8)
		return
	}
	p := make([]byte, 2)
	if _, err := io.ReadFull(c, p); err != nil {
		return
	}
	dest := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(p))))
	oc, cancel := context.WithTimeout(ctx, 12*time.Second)
	up, err := tun.open(oc, dest, false)
	cancel()
	if err != nil {
		var se statusError
		if errors.As(err, &se) {
			logf("NOCONN %s %d", dest, int(se))
			reply(5)
		} else {
			logf("WARN %s: %v", dest, err)
			reply(1)
		}
		return
	}
	defer up.Close()
	reply(0)
	_ = c.SetDeadline(time.Time{})
	stop := context.AfterFunc(ctx, func() { c.Close(); up.Close() })
	defer stop()
	relay(c, up.(*stream))
}

// сколько ждать молчащий сервер, когда приложение отправку закончило
var halfIdle = time.Minute

// relay: приложение закончило отправку — ждём остаток ответа; закончил сервер — закрываем всё
func relay(c net.Conn, up *stream) {
	var wg sync.WaitGroup
	done := make(chan struct{})
	wg.Go(func() {
		copyBuf(up, c)
		_ = up.CloseWrite()
		// закрытие целиком от «закончил отправку» здесь не отличить: сервер минуту молчит — потока больше нет,
		// иначе он занимал бы место в соединении вечно
		for {
			n := up.got.Load()
			select {
			case <-done:
				return
			case <-time.After(halfIdle):
			}
			if up.got.Load() == n {
				up.Close()
				return
			}
		}
	})
	copyBuf(c, up)
	close(done)
	// сервер закончил или поток порван: телефону больше ждать нечего
	c.Close()
	up.Close()
	wg.Wait()
}

var bufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func copyBuf(dst io.Writer, src io.Reader) {
	b := bufs.Get().(*[]byte)
	defer bufs.Put(b)
	_, _ = io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, *b)
}
