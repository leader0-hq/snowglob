// An open() of a FIFO that waits for the other side has found its file: whatever becomes of the path meanwhile, it stays with that
// one, as on Linux, and is counted there until it ends. Only a call that is made again (SA_RESTART, or a stop) looks its path up anew.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
static const char *r(long x) { return x < 0 ? strerrorname_np(errno) : "ok"; }
static int tell[2];
static void ready(int *p) { if (pipe(p)) exit(9); }
// Is there a reader at the FIFO `path`? ENXIO if not.
static const char *read_by(const char *path) {
    int f = open(path, O_WRONLY | O_NONBLOCK);
    const char *s = r(f);
    if (f >= 0) close(f);
    return s;
}
static void handler(int s) { (void)s; }
static void asleep(int pid) {
    char p[64], b[256], c = 0;
    for (int i = 0; i < 2000 && c != 'S'; i++) {
        usleep(1000);
        snprintf(p, sizeof p, "/proc/%d/stat", pid);
        int f = open(p, O_RDONLY); long n = read(f, b, sizeof b - 1); close(f);
        b[n > 0 ? n : 0] = 0;
        char *e = strrchr(b, ')');
        c = e ? e[2] : 0;
    }
    usleep(20000);
}
// A process that opens `path` and then says how that went, and passes one byte through what it got.
static int waiter(const char *path, int flags, int restart, int uid) {
    fflush(stdout);
    int pid = fork();
    if (pid) return pid;
    struct sigaction a = {.sa_handler = handler, .sa_flags = restart ? SA_RESTART : 0};
    sigaction(SIGUSR1, &a, 0);
    int d = open(".", O_RDONLY | O_DIRECTORY);
    if (uid && setuid(uid)) _exit(8);
    char o[200], b = 0; struct stat s;
    int f = openat(d, path, flags, 0600), e = errno;
    if (f >= 0 && !fstat(f, &s)) {
        long n = (flags & O_ACCMODE) == O_WRONLY ? write(f, "w", 1) : read(f, &b, 1);
        snprintf(o, sizeof o, "opened a %s of mode %o, %ld byte%s%c", S_ISFIFO(s.st_mode) ? "FIFO" : "file", s.st_mode & 0777, n, b ? " " : "", b ? b : '.');
    } else snprintf(o, sizeof o, "open %s", strerrorname_np(e));
    if (write(tell[1], o, strlen(o)) < 0) _exit(7);
    _exit(0);
}
static void heard(int ms) {
    struct pollfd p = {tell[0], POLLIN, 0}; char b[200];
    if (!poll(&p, 1, ms)) { printf("; it waits"); return; }
    long n = read(tell[0], b, sizeof b - 1); b[n] = 0;
    printf("; it %s", b);
}
static void begin(void) {
    const char *all[] = {"f", "first", "second", "to"};
    for (int i = 0; i < 4; i++) unlink(all[i]);
    mkfifo("first", 0); chmod("first", 0644); link("first", "f");
    mkfifo("second", 0); chmod("second", 0666);
}
enum { NOTHING, UNLINKED, RENAMED, FILED, CHMOD, WAYS };
static const char *ways[] = {"untouched", "unlinked", "another FIFO", "a file", "without rights"};
static void change(int how) {
    if (how == UNLINKED) unlink("f");
    if (how == RENAMED) { link("second", "to"); rename("to", "f"); }
    if (how == FILED) { unlink("f"); close(open("f", O_CREAT | O_WRONLY, 0640)); }
    if (how == CHMOD) chmod("first", 0);
}
static void done(int pid) {
    int st = 0;
    kill(pid, SIGKILL); waitpid(pid, &st, 0);
    printf("; afterwards first %s, second %s\n", read_by("first"), read_by("second"));
}
static void meets(int wr, int create, int how, int uid) {
    begin();
    printf("%s%s, then the path is %s", wr ? "writer" : "reader", create ? " that would create" : "", ways[how]);
    int pid = waiter("f", (wr ? O_WRONLY : O_RDONLY) | (create ? O_CREAT : 0), 0, uid);
    asleep(pid);
    change(how);
    char b = 0;
    int f = open("first", wr ? O_RDONLY | O_NONBLOCK : O_WRONLY | O_NONBLOCK);
    printf(": partner %s", r(f));
    if (!wr && f >= 0) printf(" %s", r(write(f, "x", 1)));
    heard(1000);
    if (wr && f >= 0) { long n = read(f, &b, 1); printf("; read %ld%c", n, b ? b : '.'); }
    if (f >= 0) close(f);
    done(pid);
}
// What ends the wait or begins it again. At which FIFO does it wait then?
static void signalled(const char *what, int restart, int sig, int then) {
    begin();
    printf("%s", what);
    int pid = waiter("f", O_RDONLY, restart, 0);
    asleep(pid);
    change(RENAMED);
    kill(pid, sig);
    usleep(50000);
    if (then) { kill(pid, then); usleep(50000); }
    if (sig == SIGKILL) { waitpid(pid, 0, 0); printf(": first %s, second %s\n", read_by("first"), read_by("second")); return; }
    int f = open("first", O_WRONLY | O_NONBLOCK); printf(": first %s", r(f));
    int g = open("second", O_WRONLY | O_NONBLOCK); printf(", second %s", r(g));
    if (f >= 0 && write(f, "1", 1) < 0) printf(" %s", r(-1));
    if (g >= 0 && write(g, "2", 1) < 0) printf(" %s", r(-1));
    heard(1000);
    if (f >= 0) close(f);
    if (g >= 0) close(g);
    done(pid);
}
static void *opens(void *p) { open(p, O_RDONLY); return 0; }
int main(void) {
    char dir[] = "/tmp/fifoXXXXXX";
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    mkdir("/tmp", 01777);
    if (!mkdtemp(dir) || chdir(dir) || chmod(dir, 0777)) { printf("no folder: %s\n", r(-1)); return 1; }
    umask(0); ready(tell);
    for (int wr = 0; wr < 2; wr++) for (int c = 0; c < 2; c++) for (int how = 0; how < WAYS; how++) meets(wr, c, how, 0);
    meets(0, 0, CHMOD, 1000);
    signalled("a handler", 0, SIGUSR1, 0);
    signalled("a handler that restarts", 1, SIGUSR1, 0);
    signalled("stopped and continued", 0, SIGSTOP, SIGCONT);
    signalled("killed", 0, SIGKILL, 0);
    // A process that ends while another of its threads waits.
    begin(); fflush(stdout);
    int pid = fork();
    if (!pid) { pthread_t t; pthread_create(&t, 0, opens, "f"); usleep(50000); _exit(0); }
    waitpid(pid, 0, 0);
    printf("exit beside a thread that waits: first %s\n", read_by("first"));
    begin(); unlink("f"); unlink("first"); unlink("second");
    if (chdir("/") || rmdir(dir)) printf("left behind: %s\n", r(-1));
    return 0;
}
