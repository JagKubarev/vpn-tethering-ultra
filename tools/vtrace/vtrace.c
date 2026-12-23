// vtrace — «гонка» соединений к молчащим видеостойкам YouTube (YT_RACE). Приложение попадает сюда правилом REDIRECT; его
// ClientHello уходит в несколько TCP-соединений к тому же адресу, остаётся то, что ответило первым, прочие — RST.
// Ответ стойки — случай ~50% на соединение (YOTA 22.12, measurements/2026-12-22-rack-coin), поэтому из шести хоть одно
// отвечает почти всегда, и окно приёма занижать не нужно.
//   vtrace ИНТЕРФЕЙС ПОРТ СРАЗУ ШАГ_МС ВСЕГО
// Слушает 127.0.0.1:ПОРТ, адрес сервера — SO_ORIGINAL_DST. Свои соединения модуль узнаёт по группе процесса (YT_RACE_GID).
// GPL-3.0, часть VPN Tethering Ultra.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#ifndef SO_ORIGINAL_DST
#define SO_ORIGINAL_DST 80
#endif
#define MAXA 8
#define CHMAX 16640             // одна TLS-запись с заголовком
#define BUF 65536
#define MAXCONN 256
#define HELLO_MS 60000          // приложение открыло соединение заранее и ещё молчит
#define RACE_MS 3000            // никто не ответил — RST приложению, оно откроет новое (как YT_DEAD_AFTER)
#define IDLE_MS 900000          // простой: соединение в пуле плеера живёт минутами
#define HALF_MS 30000           // одна сторона закрылась, другая молчит

static const char *ifn;
static int lport, K0, STEP, KMAX;
static atomic_int nconn;

static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000; }
static void rstclose(int fd) {
    struct linger l = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l);
    close(fd);
}
static int again(void) { return errno == EAGAIN || errno == EINTR; }

// соединение к серверу — через свой интерфейс (root иначе мог бы уйти в VPN, хотя приложение идёт мимо него)
static int dial(const struct sockaddr_in *to) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1;
    if (s < 0) return -1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    if (!setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifn, strlen(ifn) + 1) &&
        (!connect(s, (const void *)to, sizeof *to) || errno == EINPROGRESS)) return s;
    close(s);
    return -1;
}

// журнал — свой stdout (файл с O_APPEND): строка на гонку, не больше ~128 КБ
static void note(struct in_addr ip, int opened, int win, long ms) {
    struct stat st;
    char b[96], a[INET_ADDRSTRLEN];
    if (!fstat(1, &st) && S_ISREG(st.st_mode) && st.st_size > 131072 && ftruncate(1, 0)) return;
    int n = snprintf(b, sizeof b, "%ld %s открыто %d ответило %d за %ld мс\n", (long)time(NULL), inet_ntop(AF_INET, &ip, a, sizeof a), opened, win, ms);
    if (write(1, b, n) < 0) return;
}

struct half { int from, to; char *b; size_t off, len; int eof, shut; };

// 1 — направление закончено, 0 — ещё идёт, -1 — ошибка
static int pump(struct half *h) {
    if (h->len == h->off && !h->eof) {
        ssize_t r = recv(h->from, h->b, BUF, 0);
        if (r > 0) { h->off = 0; h->len = r; }
        else if (r == 0) h->eof = 1;
        else if (!again()) return -1;
    }
    if (h->len > h->off) {
        ssize_t w = send(h->to, h->b + h->off, h->len - h->off, MSG_NOSIGNAL);
        if (w > 0) h->off += w; else if (w < 0 && !again()) return -1;
    }
    if (h->eof && h->len == h->off && !h->shut) { shutdown(h->to, SHUT_WR); h->shut = 1; }
    return h->shut;
}

static void relay(int c, int u, char *down, size_t got, char *up) {
    struct half h[2] = {{c, u, up, 0, 0, 0, 0}, {u, c, down, 0, got, 0, 0}};
    for (;;) {
        struct pollfd p[2] = {{c, 0, 0}, {u, 0, 0}};
        for (int i = 0; i < 2; i++) {
            if (h[i].len > h[i].off) p[!i].events |= POLLOUT;
            else if (!h[i].eof) p[i].events |= POLLIN;
        }
        // сторона, от которой ничего не ждём, иначе крутила бы poll на POLLHUP
        for (int i = 0; i < 2; i++) if (!p[i].events) p[i].fd = -1;
        int r = poll(p, 2, h[0].shut || h[1].shut ? HALF_MS : IDLE_MS);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        int a = pump(&h[0]), b = pump(&h[1]);
        if (a < 0 || b < 0) break;
        if (a && b) { close(u); close(c); return; }
    }
    rstclose(u); rstclose(c);
}

static void serve(int c) {
    struct sockaddr_in to; socklen_t tl = sizeof to;
    int s[MAXA], sent[MAXA] = {0}, k = 0, win = -1, live = 0, one = 1;
    size_t n = 0, need = 5;
    ssize_t got = 0;
    char *up = malloc(BUF), *down = malloc(BUF);
    if (!up || !down) goto out;
    // не через REDIRECT (кто-то постучался в порт сам) — адрес наш собственный: было бы кольцо
    if (getsockopt(c, IPPROTO_IP, SO_ORIGINAL_DST, &to, &tl) || to.sin_family != AF_INET || (ntohl(to.sin_addr.s_addr) >> 24) == 127) goto out;
    setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    fcntl(c, F_SETFL, O_NONBLOCK);
    // ClientHello целиком (запись TLS); не TLS или больше записи — как есть, одним соединением
    int kmax = KMAX, k0 = K0;
    long t0 = now();
    while (n < need) {
        struct pollfd p = {c, POLLIN, 0};
        long left = (n ? 5000 : HELLO_MS) - (now() - t0);
        if (left <= 0 || poll(&p, 1, left) <= 0) goto out;
        ssize_t r = recv(c, up + n, CHMAX - n, 0);
        if (r < 0 && again()) continue;
        if (r <= 0) goto out;
        if (!n) t0 = now();
        n += r;
        if (up[0] != 0x16) { kmax = k0 = 1; break; }
        if (n >= 5) need = 5 + ((unsigned char)up[3] << 8 | (unsigned char)up[4]);
        if (need > CHMAX) { kmax = k0 = 1; break; }
    }
    t0 = now();
    while (win < 0) {
        long t = now() - t0;
        int want = k0 + (STEP ? t / STEP : 0);
        if (t >= RACE_MS) break;
        if (want > kmax) want = kmax;
        for (; k < want; k++) s[k] = dial(&to);
        struct pollfd p[MAXA + 1];
        live = 0;
        for (int i = 0; i < k; i++) { p[i] = (struct pollfd){s[i], sent[i] ? POLLIN : POLLOUT, 0}; live += s[i] >= 0; }
        if (!live && k == kmax) break;
        p[k] = (struct pollfd){c, 0, 0};        // приложение бросило попытку
        long w = k < kmax && STEP ? (long)(k - k0 + 1) * STEP - t : RACE_MS - t;
        poll(p, k + 1, w < 1 ? 1 : w);
        if (p[k].revents & (POLLHUP | POLLERR)) break;
        for (int i = 0; i < k && win < 0; i++) {
            if (s[i] < 0 || !p[i].revents) continue;
            if (!sent[i]) {
                // ClientHello (до 16 КБ) в пустой буфер сокета входит целиком; не вошёл — попытка не годится
                if (send(s[i], up, n, MSG_NOSIGNAL) == (ssize_t)n) { sent[i] = 1; continue; }
            } else {
                got = recv(s[i], down, BUF, 0);
                if (got > 0) { win = i; continue; }
                if (got < 0 && again()) continue;
            }
            close(s[i]); s[i] = -1;
        }
    }
    for (int i = 0; i < k; i++) if (i != win && s[i] >= 0) rstclose(s[i]);
    note(to.sin_addr, k, win + 1, now() - t0);
    if (win >= 0) { relay(c, s[win], down, got, up); c = -1; }
out:
    if (c >= 0) rstclose(c);
    free(up); free(down);
}
static void *thr(void *v) { serve((int)(long)v); atomic_fetch_sub(&nconn, 1); return NULL; }

int main(int ac, char **av) {
    if (ac != 6) { fprintf(stderr, "vtrace IFACE PORT FIRST STEP_MS MAX\n"); return 2; }
    signal(SIGPIPE, SIG_IGN);
    ifn = av[1]; lport = atoi(av[2]); K0 = atoi(av[3]); STEP = atoi(av[4]); KMAX = atoi(av[5]);
    if (KMAX < 1 || KMAX > MAXA || K0 < 1 || K0 > KMAX || STEP < 0 || lport < 1 || lport > 65535) return 2;
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(lport), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(l, (void *)&a, sizeof a) || listen(l, 128)) { perror("bind"); return 1; }
    pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 65536);
    for (;;) {
        int c = accept4(l, NULL, NULL, SOCK_CLOEXEC);
        if (c < 0) { if (errno == EMFILE || errno == ENFILE || errno == ENOMEM) usleep(100000); continue; }
        pthread_t th;
        if (atomic_fetch_add(&nconn, 1) >= MAXCONN || pthread_create(&th, &at, thr, (void *)(long)c)) { atomic_fetch_sub(&nconn, 1); rstclose(c); }
    }
}
