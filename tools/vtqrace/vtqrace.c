// vtqrace — гонка QUIC к видеостойкам YouTube (YT_QRACE). Датаграммы приложения (REDIRECT на 127.0.0.1:ПОРТ) до первого ответа
// уходят с нескольких портов, дальше — только с того, что ответил первым. Содержимое не меняется.
//   vtqrace ИНТЕРФЕЙС ПОРТ СРАЗУ ШАГ_МС ВСЕГО [1]
// С «1» в конце — разведка: с портов уходят свои пробные Initial (qprobe.h), датаграммы приложения ждут и идут только через
// ответивший порт; нет ответа ШАГ_МС — ещё СРАЗУ портов, до ВСЕГО. Ответы пробному соединению приложению не отдаём.
// Адрес сервера — из /proc/net/nf_conntrack (SO_ORIGINAL_DST для UDP нет). Модуль запускает с «1». GPL-3.0, часть VPN Tethering Ultra.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include "qprobe.h"
#ifndef SO_RCVBUFFORCE
#define SO_RCVBUFFORCE 33
#endif
#define MAXS 64
#define MAXP 16
#define KEEP 8                  // первые датаграммы приложения (ClientHello занимает 1–2)
#define RACE_MS 4000
#define IDLE_MS 180000
struct ses { int used, k, win, nd, logged, app; long t0, last; struct sockaddr_in cl, to; int s[MAXP]; int dl[KEEP]; char d[KEEP][1600]; unsigned long down; };
static struct ses S[MAXS];
static const char *ifn; static int L, E, port, K0, STEP, KMAX, PROBE;
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000L + t.tv_nsec / 1000000; }

static int orig(const struct sockaddr_in *c, struct sockaddr_in *to) {
    char want[64], me[24], l[512], a[INET_ADDRSTRLEN]; int ok = 0;
    snprintf(want, sizeof want, " src=%s ", inet_ntop(AF_INET, &c->sin_addr, a, sizeof a));
    snprintf(me, sizeof me, " sport=%d ", port);
    FILE *f = fopen("/proc/net/nf_conntrack", "re");
    if (!f) return 0;
    while (!ok && fgets(l, sizeof l, f)) {
        char *p, d[32]; int sp, dp;
        if (!strstr(l, " udp ") || !(p = strstr(l, want))) continue;
        if (sscanf(p + strlen(want), "dst=%31s sport=%d dport=%d", d, &sp, &dp) != 3 || sp != ntohs(c->sin_port) || dp != 443) continue;
        if (!strstr(p, me)) continue;           // не перенаправленное сюда
        to->sin_family = AF_INET; to->sin_port = htons(443);
        ok = inet_pton(AF_INET, d, &to->sin_addr) == 1 && (ntohl(to->sin_addr.s_addr) >> 24) != 127;
    }
    fclose(f);
    return ok;
}
// журнал — свой stdout (файл с O_APPEND), не больше ~128 КБ
static void trim(void) { struct stat st; if (!fstat(1, &st) && S_ISREG(st.st_mode) && st.st_size > 131072 && ftruncate(1, 0)) return; }
static void fin(struct ses *x) {
    char a[INET_ADDRSTRLEN];
    if (x->win >= 0) printf("%ld %s:%d конец, принято %lu КБ\n", (long)time(NULL), inet_ntop(AF_INET, &x->to.sin_addr, a, sizeof a), ntohs(x->cl.sin_port), x->down >> 10);
    for (int i = 0; i < x->k; i++) if (x->s[i] >= 0) close(x->s[i]);
    memset(x, 0, sizeof *x);
}
static void opn(struct ses *x) {
    int i = x->k++, v = IP_PMTUDISC_PROBE, b = 4 << 20;
    int s = x->s[i] = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0) return;
    setsockopt(s, IPPROTO_IP, IP_MTU_DISCOVER, &v, sizeof v);
    setsockopt(s, SOL_SOCKET, SO_RCVBUFFORCE, &b, sizeof b);
    struct epoll_event e = {.events = EPOLLIN, .data.u32 = (x - S) * MAXP + i};
    if (setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifn, strlen(ifn) + 1) || connect(s, (void *)&x->to, sizeof x->to) || epoll_ctl(E, EPOLL_CTL_ADD, s, &e)) { close(s); x->s[i] = -1; return; }
    if (PROBE) { u8 b[PROBE_LEN]; probe(b); send(s, b, sizeof b, 0); return; }
    for (int j = 0; j < x->nd; j++) send(s, x->d[j], x->dl[j], 0);
}
static void fromapp(void) {
    char b[2048]; struct sockaddr_in c; socklen_t cl;
    for (int q = 0; q < 256; q++) {
        cl = sizeof c;
        ssize_t n = recvfrom(L, b, sizeof b, 0, (void *)&c, &cl);
        if (n < 0) return;
        struct ses *x = NULL, *fr = NULL;
        for (int i = 0; i < MAXS; i++) {
            if (!S[i].used) { if (!fr) fr = &S[i]; }
            else if (S[i].cl.sin_port == c.sin_port && S[i].cl.sin_addr.s_addr == c.sin_addr.s_addr) { x = &S[i]; break; }
        }
        // порт приложения достался новому соединению к другой стойке: длинный заголовок после давней тишины
        if (x && (b[0] & 0x80) && now() - x->last > 5000) {
            struct sockaddr_in t;
            if (orig(&c, &t) && t.sin_addr.s_addr != x->to.sin_addr.s_addr) { fin(x); fr = x; x = NULL; }
        }
        if (!x) {
            struct sockaddr_in t = {0};
            if (!orig(&c, &t)) continue;
            // мест нет — вместо того, кто дольше всех молчит
            if (!fr) { fr = &S[0]; for (int i = 1; i < MAXS; i++) if (S[i].last - fr->last < 0) fr = &S[i]; fin(fr); }
            x = fr; x->to = t; x->used = 1; x->win = -1; x->cl = c; x->t0 = now();
        }
        x->last = now();
        if (x->win >= 0) { send(x->s[x->win], b, n, 0); continue; }
        if (x->nd < KEEP && n <= 1600) { memcpy(x->d[x->nd], b, n); x->dl[x->nd++] = n; }
        if (!x->k) while (x->k < K0) opn(x);
        else if (!PROBE) for (int i = 0; i < x->k; i++) if (x->s[i] >= 0) send(x->s[i], b, n, 0);
    }
}
static void note(struct ses *x, int w) {
    char a[INET_ADDRSTRLEN]; x->logged = 1; trim();
    printf("%ld %s:%d портов %d ответил %d за %ld мс\n", (long)time(NULL), inet_ntop(AF_INET, &x->to.sin_addr, a, sizeof a), ntohs(x->cl.sin_port), x->k, w, now() - x->t0);
}
// когда открывать следующий порт, мс от начала
static long due(struct ses *x) { return PROBE ? (long)(x->k / K0) * STEP : (long)(x->k - K0 + 1) * STEP; }
int main(int ac, char **av) {
    if (ac == 2 && !strcmp(av[1], "probe")) { u8 b[PROBE_LEN]; probe(b); return write(1, b, sizeof b) != sizeof b; }   // проверка сборки
    if (ac != 6 && ac != 7) return 2;
    PROBE = ac == 7 && av[6][0] == '1';
    ifn = av[1]; port = atoi(av[2]); K0 = atoi(av[3]); STEP = atoi(av[4]); KMAX = atoi(av[5]);
    if (K0 < 1 || KMAX > MAXP || K0 > KMAX || STEP < 1) return 2;
    setvbuf(stdout, NULL, _IOLBF, 0); signal(SIGPIPE, SIG_IGN);
    L = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0); E = epoll_create1(EPOLL_CLOEXEC);
    int b = 4 << 20; setsockopt(L, SOL_SOCKET, SO_RCVBUFFORCE, &b, sizeof b);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(L, (void *)&a, sizeof a)) { perror("bind"); return 1; }
    struct epoll_event e = {.events = EPOLLIN, .data.u32 = ~0u}, ev[64]; epoll_ctl(E, EPOLL_CTL_ADD, L, &e);
    for (;;) {
        int wait = -1; long t = now();        // без соединений — не просыпаться
        for (int i = 0; i < MAXS; i++) {
            struct ses *x = &S[i]; if (!x->used) continue;
            if (t - x->last > IDLE_MS) { fin(x); continue; }
            if (wait < 0 || wait > 5000) wait = 5000;
            if (x->win >= 0) continue;
            while (x->k < KMAX && t - x->t0 >= due(x)) opn(x);
            if (t - x->t0 > RACE_MS && !x->logged) note(x, 0);
            if (t - x->t0 > 3 * RACE_MS) { fin(x); continue; }
            int w = x->k < KMAX ? (int)(due(x) - (t - x->t0)) : 200;
            if (w < 1) w = 1;
            if (w < wait) wait = w;
        }
        int n = epoll_wait(E, ev, 64, wait);
        for (int i = 0; i < n; i++) {
            if (ev[i].data.u32 == ~0u) { fromapp(); continue; }
            struct ses *x = &S[ev[i].data.u32 / MAXP]; int p = ev[i].data.u32 % MAXP; char d[2048]; ssize_t r;
            if (!x->used || p >= x->k || x->s[p] < 0) continue;
            for (int q = 0; q < 128; q++) {
                r = recv(x->s[p], d, sizeof d, 0);
                if (r < 0) break;
                if (x->win < 0) {
                    x->win = p; note(x, p + 1);
                    for (int j = 0; j < x->k; j++) if (j != p && x->s[j] >= 0) { close(x->s[j]); x->s[j] = -1; }
                    if (PROBE) for (int j = 0; j < x->nd; j++) send(x->s[p], x->d[j], x->dl[j], 0);
                }
                if (PROBE && probe_own((u8 *)d, r)) continue;
                if (PROBE && !x->app) {
                    char a[INET_ADDRSTRLEN]; x->app = 1;
                    printf("%ld %s:%d приложению ответ за %ld мс\n", (long)time(NULL), inet_ntop(AF_INET, &x->to.sin_addr, a, sizeof a), ntohs(x->cl.sin_port), now() - x->t0);
                }
                x->down += r; x->last = now();
                sendto(L, d, r, 0, (void *)&x->cl, sizeof x->cl);
            }
        }
    }
}
