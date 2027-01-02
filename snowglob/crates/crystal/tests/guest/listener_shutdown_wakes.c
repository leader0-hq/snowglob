// shutdown of a TCP listener while a thread waits in epoll_wait, edge-triggered, for news that it has heard already. Issue #354.
// And whether the owner of an O_ASYNC listener gets SIGIO: not for SHUT_WR, which only wakes.
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
static int ep, l;
static char said[64];
static const char *r(int x) { return x < 0 ? strerrorname_np(errno) : "ok"; }
static void *waits(void *x) {
    struct epoll_event v = {0};
    int n = epoll_wait(ep, &v, 1, 1000);
    snprintf(said, sizeof said, "%d, events %x", n, n > 0 ? v.events : 0);
    return x;
}
static void *accepts(void *x) { int s = accept(l, 0, 0); snprintf(said, sizeof said, "%s", r(s)); return x; }
static volatile sig_atomic_t sigio;
static void on(int sig) { (void)sig; sigio = 1; }
int main(void) {
    static const char *hows[] = {"SHUT_RD", "SHUT_WR", "SHUT_RDWR"};
    for (int queued = 0; queued < 2; queued++) for (int how = 0; how < 3; how++) {
        struct sockaddr_in a = {.sin_family = AF_INET}; socklen_t n = sizeof a;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        l = socket(AF_INET, SOCK_STREAM, 0);
        if (bind(l, (void *)&a, n) || listen(l, 5) || getsockname(l, (void *)&a, &n)) return 1;
        int c = socket(AF_INET, SOCK_STREAM, 0);
        if (queued && connect(c, (void *)&a, sizeof a)) return 2;
        struct epoll_event e = {.events = EPOLLIN | EPOLLET}, v;
        ep = epoll_create1(0); epoll_ctl(ep, EPOLL_CTL_ADD, l, &e);
        int first = epoll_wait(ep, &v, 1, 0);
        pthread_t t; pthread_create(&t, 0, waits, 0); usleep(100000);
        int s = shutdown(l, how); pthread_join(t, 0);
        printf("%s, %s: first %d, shutdown %s, then %s\n", queued ? "one queued" : "none queued", hows[how], first, r(s), said);
        close(c); close(l); close(ep);
    }
    // An accept that sleeps there is woken too, finds nothing, and sleeps on until its time is over.
    struct sockaddr_in a = {.sin_family = AF_INET}; struct timeval tv = {0, 400000}, x, y; pthread_t t;
    l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (void *)&a, sizeof a); listen(l, 5);
    setsockopt(l, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    gettimeofday(&x, 0); pthread_create(&t, 0, accepts, 0); usleep(100000);
    shutdown(l, SHUT_WR); pthread_join(t, 0); gettimeofday(&y, 0);
    long ms = (y.tv_sec - x.tv_sec) * 1000 + (y.tv_usec - x.tv_usec) / 1000;
    printf("accept: %s, %s\n", said, ms >= 300 ? "at its time" : "early");
    signal(SIGIO, on);
    for (int how = 0; how < 3; how++) {
        l = socket(AF_INET, SOCK_STREAM, 0); listen(l, 5);
        if (fcntl(l, F_SETOWN, getpid()) || fcntl(l, F_SETFL, O_ASYNC)) return 3;
        sigio = 0; int s = shutdown(l, how); usleep(1000);
        printf("O_ASYNC, %s: shutdown %s, %s\n", hows[how], r(s), sigio ? "SIGIO" : "no signal");
        close(l);
    }
    return 0;
}
