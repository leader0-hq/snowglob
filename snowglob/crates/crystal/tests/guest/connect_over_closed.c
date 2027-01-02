// A TCP connect between two addresses that had a connection, one end of which is closed and the other still open (CLOSE_WAIT).
// Linux refuses it with EADDRNOTAVAIL only while the end at the caller's own address is open. Once that one is closed the call goes
// out: its SYN meets the old end, which is reset, and the SYN that is sent again some milliseconds later finds a listener or nobody.
// snowglob refused it for as long as the other end was open (the random sequences of tests/native/sockets, seed 46301744).
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static const char *r(int x) { return x < 0 ? strerrorname_np(errno) : "ok"; }
static struct sockaddr_in lo(int port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static int port(int f) {
    struct sockaddr_in a; socklen_t l = sizeof a;
    return getsockname(f, (void *)&a, &l) ? -1 : ntohs(a.sin_port);
}
static int bound(int p) {
    int f = socket(AF_INET, SOCK_STREAM, 0), one = 1; struct sockaddr_in a = lo(p);
    setsockopt(f, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    if (bind(f, (void *)&a, sizeof a)) printf("bind: %s ", r(-1));
    return f;
}
static int mask(int f) {
    struct pollfd p = {f, POLLIN | POLLOUT | POLLRDHUP}; poll(&p, 1, 0);
    return p.revents;
}
static int dial(int f, int to, int nb) {
    struct sockaddr_in a = lo(to);
    if (nb) fcntl(f, F_SETFL, O_NONBLOCK);
    int c = connect(f, (void *)&a, sizeof a), e = errno;
    if (c && e == EINPROGRESS) {
        struct pollfd p = {f, POLLOUT}; poll(&p, 1, 5000);
        printf("under way, ");
        c = connect(f, (void *)&a, sizeof a); e = errno;
    }
    fcntl(f, F_SETFL, 0); errno = e;
    return c;
}
static void old(int f) {
    char b; int e = 0; socklen_t l = sizeof e;
    printf("; the old end: poll %x", mask(f));
    getsockopt(f, SOL_SOCKET, SO_ERROR, &e, &l);
    printf(", error %s", e ? strerrorname_np(e) : "none"); printf(", recv %s", r(recv(f, &b, 1, MSG_DONTWAIT)));
    printf(", send %s\n", r(send(f, "x", 1, MSG_NOSIGNAL)));
}
enum { CLOSED, SHUT, OPEN };
static const char *ends[] = {"closed", "shut", "open"};
int main(void) {
    for (int nb = 0; nb < 2; nb++) for (int end = 0; end < 3; end++) for (int who = 0; who < 3; who++) {
        if (end != CLOSED && who) continue; // nobody else can be bound to the port of an open socket
        int l = bound(0), at = port(l); close(l);
        l = bound(at); listen(l, 5); // a port that the program names is kept after listening
        int c = bound(0), from = port(c); struct sockaddr_in a = lo(at);
        if (connect(c, (void *)&a, sizeof a)) return 1;
        int s = accept(l, 0, 0), f, mine = who < 2 ? s : c, other = who < 2 ? c : s;
        if (end == CLOSED) close(mine); else if (end == SHUT) shutdown(mine, SHUT_RDWR);
        usleep(200000); // until the end of the stream is acknowledged, the closed end still stands on Linux
        printf("%s, the end here %s, ", nb ? "non-blocking" : "blocking", ends[end]);
        if (who == 0) { printf("the former listener: "); shutdown(l, SHUT_RD); f = l; }
        else if (who == 1) { printf("another socket at the listener's port: "); close(l); f = bound(at); }
        else { printf("another socket at the client's port: "); f = bound(from); }
        int x = dial(f, who < 2 ? from : at, nb); printf("connect %s", r(x));
        if (!x && who == 2) { int n = accept(l, 0, 0); char b = 0; send(f, "y", 1, 0); recv(n, &b, 1, 0); printf(", a new connection %s", b == 'y' ? "talks" : "is mute"); close(n); }
        old(other);
        close(f); if (who == 2) close(l); close(other); if (end != CLOSED) close(mine);
    }
    return 0;
}
