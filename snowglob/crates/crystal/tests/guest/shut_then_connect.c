// A TCP socket that `shutdown` ended before it had a connection keeps that on Linux when it connects, and so does a listener for the
// sockets it makes. Such a connection is still one: each end has to hear when the other goes, and nothing of it may be left that
// touches a later connection. Every way to end before, every way to end after, and then a new connection beside the old end.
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
static const char *r(long x) { return x < 0 ? strerrorname_np(errno) : "ok"; }
static struct sockaddr_in at;
static int listener(int how) {
    int l = socket(AF_INET, SOCK_STREAM, 0); socklen_t n = sizeof at;
    at = (struct sockaddr_in){.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (bind(l, (void *)&at, sizeof at)) printf("bind: %s ", r(-1));
    if (how >= 0) shutdown(l, how);
    if (listen(l, 5) || getsockname(l, (void *)&at, &n)) printf("listen: %s ", r(-1));
    return l;
}
static void end(const char *who, int f) {
    char b[8]; int e = 0; socklen_t n = sizeof e, m = sizeof(struct sockaddr_in); struct sockaddr_in a;
    struct pollfd p = {f, POLLIN | POLLOUT | POLLRDHUP, 0};
    poll(&p, 1, 0);
    printf("  %s: poll %x", who, p.revents);
    getsockopt(f, SOL_SOCKET, SO_ERROR, &e, &n);
    printf(", error %s", e ? strerrorname_np(e) : "none");
    printf(", partner %s", r(getpeername(f, (void *)&a, &m)));
    long k = recv(f, b, sizeof b, MSG_DONTWAIT);
    printf(", recv %s\n", k > 0 ? "data" : k ? r(k) : "end");
    // No send: the other side might answer it with a reset, and the look would change what it looks at.
}
static const char *ways[] = {"nothing", "reading", "writing", "both"}, *acts[] = {"close", "let go", "shut writing", "shut both"};
int main(void) {
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    for (int nb = 0; nb < 2; nb++) for (int lh = -1; lh < 3; lh++) for (int ch = -1; ch < 3; ch++) for (int act = 0; act < 4; act++) {
        int l2 = listener(-1); struct sockaddr_in at2 = at;
        int l = listener(lh), c = socket(AF_INET, SOCK_STREAM | (nb ? SOCK_NONBLOCK : 0), 0);
        if (ch >= 0) shutdown(c, ch);
        printf("%s, listener ended %s, client ended %s:", nb ? "non-blocking" : "blocking", ways[lh + 1], ways[ch + 1]);
        int x = connect(c, (void *)&at, sizeof at);
        printf(" connect %s", r(x));
        int s = accept(l, 0, 0);
        usleep(3000);
        if (nb) { x = connect(c, (void *)&at, sizeof at); printf(", again %s", r(x)); x = connect(c, (void *)&at, sizeof at); printf(", again %s", r(x)); }
        printf(", accept %s\n", r(s));
        end("client", c); end("server", s);
        printf(" the client: %s", acts[act]);
        struct sockaddr none = {.sa_family = AF_UNSPEC};
        if (act == 0) printf(" %s\n", r(close(c))); else if (act == 1) printf(" %s\n", r(connect(c, &none, sizeof none)));
        else printf(" %s\n", r(shutdown(c, act - 1)));
        usleep(3000);
        if (act) end("client", c);
        end("server", s);
        if (act > 1) { close(c); usleep(3000); end("server, the client closed", s); }
        // New connections, which may get the number of the client in the kernel; then the old end goes.
        int a[3], b[3], bad = 0;
        for (int i = 0; i < 3; i++) { a[i] = socket(AF_INET, SOCK_STREAM, 0); connect(a[i], (void *)&at2, sizeof at2); b[i] = accept(l2, 0, 0); }
        send(s, "old", 3, MSG_NOSIGNAL); close(s); usleep(3000);
        for (int i = 0; i < 3; i++) for (int k = 0; k < 2; k++) {
            int from = k ? a[i] : b[i], to = k ? b[i] : a[i]; char t[8] = "";
            struct pollfd p = {to, POLLIN, 0};
            long w = send(from, "new", 3, MSG_NOSIGNAL); poll(&p, 1, 1000);
            long g = recv(to, t, sizeof t, MSG_DONTWAIT);
            if (w != 3 || g != 3 || memcmp(t, "new", 3)) { printf(" new connection %d.%d: send %ld, recv %ld %s\n", i, k, w, g, r(g)); bad++; }
        }
        printf(" the new connections: %s\n", bad ? "disturbed" : "ok");
        for (int i = 0; i < 3; i++) { close(a[i]); close(b[i]); }
        if (act == 1) close(c);
        close(l); close(l2);
    }
    return 0;
}
