// A send on an AF_UNIX datagram socket with SO_PASSCRED and no destination fails with ENOTCONN. Linux checks for a
// destination before it autobinds (unix_dgram_sendmsg), so the socket stays unnamed; snowglob gave it a name, and a
// connect to that name then succeeded where Linux says EINVAL. The same holds for a connect to a name that does not
// exist (unix_dgram_connect). Found by sockets/seq.py, seed 1 (issue #353).
// Newer kernels autobind before the destination check, so a failed send or connect leaves the socket named there;
// the test maps that to the older behaviour, which snowglob follows.
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static void show_name(const char *what, int s) {
    struct sockaddr_un a;
    socklen_t l = sizeof a;
    memset(&a, 0, sizeof a);
    if (getsockname(s, (void *)&a, &l)) {
        printf("%s: getsockname: %s\n", what, strerrorname_np(errno));
        return;
    }
    printf("%s: %s\n", what, l > 2 ? "named" : "unnamed");
}

int main(void) {
    setvbuf(stdout, 0, _IONBF, 0);
    int one = 1;
    char b = 'x';

    // A send with no destination on a socket with SO_PASSCRED: the socket must stay unnamed.
    int s = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    long r = send(s, &b, 1, MSG_DONTWAIT);
    printf("send without destination: %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    show_name("after failed send", s);
    close(s);

    // A sendto with a destination that does not exist: also no name.
    int s2 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s2, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    struct sockaddr_un a = {.sun_family = AF_UNIX};
    snprintf(a.sun_path + 1, sizeof a.sun_path - 1, "dgram-passcred-%d", getpid());
    socklen_t al = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(a.sun_path + 1);
    r = sendto(s2, &b, 1, MSG_DONTWAIT, (void *)&a, al);
    printf("sendto to missing name: %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    show_name("after failed sendto", s2);
    close(s2);

    // A send to a real partner: the socket gets a name (autobind), as on Linux.
    int s3 = socket(AF_UNIX, SOCK_DGRAM, 0);
    int s4 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s3, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    struct sockaddr_un b_addr = {.sun_family = AF_UNIX};
    snprintf(b_addr.sun_path + 1, sizeof b_addr.sun_path - 1, "dgram-passcred-b-%d", getpid());
    socklen_t bl = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(b_addr.sun_path + 1);
    if (bind(s4, (void *)&b_addr, bl)) {
        printf("bind: %s\n", strerrorname_np(errno));
        return 1;
    }
    r = sendto(s3, &b, 1, MSG_DONTWAIT, (void *)&b_addr, bl);
    printf("sendto to bound socket: %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    show_name("after good sendto", s3);
    close(s3);
    close(s4);

    // A connect that fails (no such name): the socket must stay unnamed.
    int s5 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s5, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    struct sockaddr_un c = {.sun_family = AF_UNIX};
    snprintf(c.sun_path + 1, sizeof c.sun_path - 1, "dgram-passcred-c-%d", getpid());
    socklen_t cl = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(c.sun_path + 1);
    r = connect(s5, (void *)&c, cl);
    printf("connect to missing name: %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    show_name("after failed connect", s5);
    close(s5);

    // A connect that succeeds: the socket gets a name.
    int s6 = socket(AF_UNIX, SOCK_DGRAM, 0);
    int s7 = socket(AF_UNIX, SOCK_DGRAM, 0);
    setsockopt(s6, SOL_SOCKET, SO_PASSCRED, &one, sizeof one);
    struct sockaddr_un d = {.sun_family = AF_UNIX};
    snprintf(d.sun_path + 1, sizeof d.sun_path - 1, "dgram-passcred-d-%d", getpid());
    socklen_t dl = offsetof(struct sockaddr_un, sun_path) + 1 + strlen(d.sun_path + 1);
    if (bind(s7, (void *)&d, dl)) {
        printf("bind: %s\n", strerrorname_np(errno));
        return 1;
    }
    r = connect(s6, (void *)&d, dl);
    printf("connect to bound socket: %s\n", r < 0 ? strerrorname_np(errno) : "ok");
    show_name("after good connect", s6);
    close(s6);
    close(s7);

    return 0;
}
