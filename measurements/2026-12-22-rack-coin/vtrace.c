// vtrace — стенд 22.12: «гонка» соединений к стойке. Один ClientHello клиента уходит в несколько TCP-соединений, остаётся
// то, что ответило первым. vtrace <iface> <порт> <сразу> <шаг_мс> <всего> <ip>... : порт+i слушает 127.0.0.1 для i-го адреса.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#define MAXA 8
#define CHMAX 16640
static const char *ifn; static int K0, STEP, KMAX;
struct job { int c; struct in_addr ip; };
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void rstclose(int fd) { struct linger l = {1, 0}; setsockopt(fd, SOL_SOCKET, SO_LINGER, &l, sizeof l); close(fd); }
static int wrall(int fd, const char *b, size_t n) {
    while (n) { ssize_t w = send(fd, b, n, MSG_NOSIGNAL);
        if (w < 0 && errno == EAGAIN) { struct pollfd p = {fd, POLLOUT, 0}; if (poll(&p, 1, 15000) <= 0) return -1; continue; }
        if (w <= 0) return -1; b += w; n -= w; }
    return 0;
}
static int dial(struct in_addr ip) {
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0), one = 1; if (s < 0) return -1;
    setsockopt(s, SOL_SOCKET, SO_BINDTODEVICE, ifn, strlen(ifn) + 1); setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(443), .sin_addr = ip};
    if (connect(s, (void *)&a, sizeof a) && errno != EINPROGRESS) { close(s); return -1; }
    return s;
}
static void *serve(void *v) {
    struct job j = *(struct job *)v; free(v);
    char ch[CHMAX], *buf = NULL; size_t n = 0, need = 5; int s[MAXA], sent[MAXA] = {0}, k = 0, win = -1;
    struct timeval tv = {5, 0}; setsockopt(j.c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    while (n < need) { ssize_t r = recv(j.c, ch + n, sizeof ch - n, 0); if (r <= 0) goto out; n += r;
        if (n >= 5) { need = 5 + ((unsigned char)ch[3] << 8 | (unsigned char)ch[4]); if (need > sizeof ch) goto out; } }
    long t0 = now(); fcntl(j.c, F_SETFL, O_NONBLOCK); buf = malloc(65536);
    ssize_t got = 0;
    while (win < 0 && now() - t0 < 6000) {
        long t = now() - t0; int want = K0 + (STEP ? t / STEP : 0); if (want > KMAX) want = KMAX;
        while (k < want) { s[k] = dial(j.ip); k++; }
        struct pollfd p[MAXA + 1]; int live = 0;
        for (int i = 0; i < k; i++) { p[i].fd = s[i]; p[i].events = sent[i] ? POLLIN : POLLOUT; p[i].revents = 0; live += s[i] >= 0; }
        p[k] = (struct pollfd){j.c, 0, 0};
        if (!live && k == KMAX) break;
        int to = k < KMAX && STEP ? (int)((k - K0 + 1) * STEP - t) : 200; poll(p, k + 1, to < 1 ? 1 : to);
        if (p[k].revents & (POLLHUP | POLLERR)) break;
        for (int i = 0; i < k && win < 0; i++) { if (s[i] < 0 || !p[i].revents) continue;
            if (!sent[i]) { int e = 0; socklen_t l = sizeof e; getsockopt(s[i], SOL_SOCKET, SO_ERROR, &e, &l);
                if (e || wrall(s[i], ch, n)) { close(s[i]); s[i] = -1; } else sent[i] = 1; }
            else { got = recv(s[i], buf, 65536, 0); if (got > 0) win = i; else if (got == 0 || errno != EAGAIN) { close(s[i]); s[i] = -1; } } }
    }
    for (int i = 0; i < k; i++) if (i != win && s[i] >= 0) rstclose(s[i]);
    printf("%s открыто %d ответило %d за %ld мс\n", inet_ntoa(j.ip), k, win + 1, now() - t0); fflush(stdout);
    if (win < 0) goto out;
    int u = s[win]; if (wrall(j.c, buf, got)) { close(u); goto out; }
    int open2 = 3;
    while (open2) {
        struct pollfd p[2] = {{j.c, open2 & 1 ? POLLIN : 0, 0}, {u, open2 & 2 ? POLLIN : 0, 0}};
        if (poll(p, 2, 60000) <= 0) break; int bad = 0;
        for (int i = 0; i < 2; i++) { if (!p[i].revents) continue; if (!(open2 & (1 << i))) { bad = 1; break; }
            ssize_t r = recv(p[i].fd, buf, 65536, 0);
            if (r > 0) { if (wrall(p[!i].fd, buf, r)) bad = 1; }
            else if (r == 0) { shutdown(p[!i].fd, SHUT_WR); open2 &= ~(1 << i); } else if (errno != EAGAIN) bad = 1; }
        if (bad) break;
    }
    close(u);
out:
    free(buf); rstclose(j.c); return NULL;
}
int main(int ac, char **av) {
    if (ac < 7) return 2; signal(SIGPIPE, SIG_IGN);
    ifn = av[1]; int port = atoi(av[2]); K0 = atoi(av[3]); STEP = atoi(av[4]); KMAX = atoi(av[5]); if (KMAX > MAXA) KMAX = MAXA;
    int m = ac - 6; struct pollfd l[64]; struct in_addr ip[64]; if (m > 64) return 2;
    for (int i = 0; i < m; i++) { inet_aton(av[6 + i], &ip[i]); int s = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), one = 1;
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port + i), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
        if (bind(s, (void *)&a, sizeof a) || listen(s, 64)) { perror("bind"); return 1; } l[i] = (struct pollfd){s, POLLIN, 0}; }
    pthread_attr_t at; pthread_attr_init(&at); pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    for (;;) { if (poll(l, m, -1) <= 0) continue;
        for (int i = 0; i < m; i++) if (l[i].revents & POLLIN) { struct job *j = malloc(sizeof *j); j->ip = ip[i];
            j->c = accept4(l[i].fd, 0, 0, SOCK_CLOEXEC); pthread_t th; if (j->c < 0 || pthread_create(&th, &at, serve, j)) free(j); } }
}
