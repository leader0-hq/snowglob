// Who may change links and addresses by route netlink: on Linux whoever sends the request, and also whoever opened the socket, as he
// was then, unless the message names an address (`netlink_net_capable`). Asking needs no rights.
#include "nl.h"
#include <arpa/inet.h>
#include <linux/capability.h>
#include <sys/syscall.h>
// CAP_NET_ADMIN in effect or not; it stays permitted.
static void rights(int on) {
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct d[2];
    if (syscall(SYS_capget, &h, d)) printf("capget: %d\n", errno);
    d[0].effective = on ? d[0].effective | 1 << CAP_NET_ADMIN : d[0].effective & ~(1 << CAP_NET_ADMIN);
    if (syscall(SYS_capset, &h, d)) printf("capset: %d\n", errno);
}
static int opened(void) { return socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE); }
enum { SEND, SENDTO, SENDMSG, NAMED, WRITE, CONNECTED, HOWS };
static const char *hows[] = {"send", "sendto", "sendmsg", "sendmsg to an address", "write", "send, connected"};
static void put(int how) {
    struct sockaddr_nl k = {.nl_family = AF_NETLINK};
    struct iovec v = {out, filled};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1};
    if (how == NAMED) { m.msg_name = &k; m.msg_namelen = sizeof k; }
    if (how == CONNECTED && connect(s, (void *)&k, sizeof k)) printf(" connect %d", errno);
    long r = how == SENDTO ? sendto(s, out, filled, 0, (void *)&k, sizeof k) : how == SENDMSG || how == NAMED ? sendmsg(s, &m, 0)
           : how == WRITE ? write(s, out, filled) : send(s, out, filled, 0);
    printf(" sent %ld %d", r, r < 0 ? errno : 0);
    filled = 0;
}
static void up(int on, int how) {
    struct ifinfomsg m = {.ifi_index = 1, .ifi_flags = on ? IFF_UP : 0, .ifi_change = IFF_UP};
    printf("  %s, lo %s:", hows[how], on ? "up" : "down");
    add(RTM_NEWLINK, NLM_F_REQUEST | NLM_F_ACK, &m, 32);
    put(how);
    all(0);
    printf("   "); lo_is();
}
static void round_of(const char *who) {
    printf("%s\n", who);
    for (int how = 0; how < HOWS; how++) { up(1, how); up(0, how); }
    struct ifinfomsg m = {.ifi_index = 1};
    printf("  what is refused to all: ");
    one(RTM_DELLINK, NLM_F_REQUEST | NLM_F_ACK, &m, 32);
    struct { struct ifaddrmsg a; struct rtattr r; unsigned ip; } a = {{AF_INET, 8, 0, 0, 7}, {8, IFA_LOCAL}, htonl(0x7f000001)};
    printf("  an address for no device: ");
    one(RTM_NEWADDR, NLM_F_REQUEST | NLM_F_ACK, &a, 16 + sizeof a);
    printf("  a question: ");
    one(RTM_GETLINK, NLM_F_REQUEST, &m, 32);
}
// A child opens the socket, with the right or without it, and hands it over.
static int handed(int on) {
    int p[2], f = -1; char c[CMSG_SPACE(sizeof f)] = {0}, b = 0;
    struct iovec v = {&b, 1};
    struct msghdr m = {.msg_iov = &v, .msg_iovlen = 1, .msg_control = c, .msg_controllen = sizeof c};
    fflush(stdout);
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, p)) return -1;
    int pid = fork();
    if (!pid) {
        rights(on);
        struct cmsghdr *h = CMSG_FIRSTHDR(&m);
        *h = (struct cmsghdr){.cmsg_len = CMSG_LEN(sizeof f), .cmsg_level = SOL_SOCKET, .cmsg_type = SCM_RIGHTS};
        f = opened(); memcpy(CMSG_DATA(h), &f, sizeof f);
        _exit(sendmsg(p[0], &m, 0) != 1);
    }
    if (recvmsg(p[1], &m, MSG_CMSG_CLOEXEC) == 1 && CMSG_FIRSTHDR(&m)) memcpy(&f, CMSG_DATA(CMSG_FIRSTHDR(&m)), sizeof f);
    waitpid(pid, 0, 0); close(p[0]); close(p[1]);
    return f;
}
int main(void) {
    begin();
    for (int by = 0; by < 2; by++) for (int now = 0; now < 2; now++) {
        char who[100]; close(s);
        rights(by); s = opened(); rights(now);
        snprintf(who, sizeof who, "opened %s the right, sent %s", by ? "with" : "without", now ? "with" : "without");
        round_of(who);
    }
    rights(1);
    for (int by = 0; by < 2; by++) { close(s); s = handed(by); round_of(by ? "handed over by one with the right" : "handed over by one without"); }
    // In a user namespace below the one that the network belongs to, all rights are none there.
    close(s); s = opened();
    int old = s;
    if (unshare(CLONE_NEWUSER)) printf("unshare: %d\n", errno);
    round_of("opened with the right, sent from a namespace below");
    s = opened(); round_of("opened and sent from a namespace below"); close(old);
    return 0;
}
