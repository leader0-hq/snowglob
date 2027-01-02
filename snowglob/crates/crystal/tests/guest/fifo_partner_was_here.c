// An open() of a FIFO that waits has succeeded as soon as the other side has come, as on Linux, whatever happens before its thread has
// its next turn: the partner may have written and closed by then, and nobody else would bring that byte again. The waiting thread and the
// partner share one CPU, so that the thread has no turn while the partner keeps it; the first thread of its process has another.
#define _GNU_SOURCE
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/ptrace.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
enum { ROUNDS = 25 };
static int out, wr;
static volatile int tid;
static void handler(int s) { (void)s; }
static void on(int cpu) { cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s); sched_setaffinity(0, sizeof s, &s); }
static long ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void *waits(void *p) {
    char b = '-';
    on(0);
    tid = syscall(SYS_gettid);
    int f = open("f", wr ? O_WRONLY : O_RDONLY);
    if (f >= 0 && !wr && read(f, &b, 1) != 1) b = '0';
    if (f < 0) b = 'E';
    if (write(out, &b, 1) < 0) _exit(7);
    return p;
}
// The other side comes, leaves its byte and goes. Was there somebody?
static int partner(void) {
    int f = open("f", (wr ? O_RDONLY : O_WRONLY) | O_NONBLOCK);
    if (f < 0) return 0;
    int ok = wr || write(f, "x", 1) == 1;
    close(f);
    return ok;
}
enum { STOP, AFTER, BEFORE, TOLD };
static void row(const char *what, int writer, int how, int flags) {
    int met = 0, lost = 0, wrong = 0;
    wr = writer;
    for (int i = 0; i < ROUNDS; i++) {
        int p[2], q[2], st, t = 0;
        unlink("f");
        if (mkfifo("f", 0600) || pipe(p) || pipe(q)) exit(9);
        fflush(stdout);
        int pid = fork();
        if (!pid) {
            pthread_t h;
            struct sigaction a = {.sa_handler = handler, .sa_flags = flags};
            sigaction(SIGUSR1, &a, 0);
            out = p[1];
            on(1);
            pthread_create(&h, 0, waits, 0);
            while (!tid) sched_yield();
            int id = tid;
            if (write(q[1], &id, sizeof id) < 0) _exit(7);
            for (;;) if (how != STOP) pause(); // else it runs, and takes the stop at once
        }
        close(p[1]);
        if (read(q[0], &t, sizeof t) != sizeof t) exit(9);
        usleep(10000);
        if (how == BEFORE) { syscall(SYS_tgkill, pid, t, SIGUSR1); sched_yield(); }
        // Its tracer hears of the signal first, and is the partner before it lets the signal through.
        if (how == TOLD) {
            if (ptrace(PTRACE_SEIZE, t, 0, 0)) exit(9);
            syscall(SYS_tgkill, pid, t, SIGUSR1);
            if (waitpid(t, &st, __WALL) != t || !WIFSTOPPED(st) || WSTOPSIG(st) != SIGUSR1) exit(8);
        }
        int there = partner();
        if (how == TOLD && ptrace(PTRACE_CONT, t, 0, SIGUSR1)) exit(9);
        if (how == AFTER) syscall(SYS_tgkill, pid, t, SIGUSR1);
        if (how == STOP) {
            syscall(SYS_tgkill, pid, pid, SIGSTOP);
            for (long end = ms() + 2000; waitpid(pid, &st, WUNTRACED | WNOHANG) == 0 && ms() < end;) {}
            kill(pid, SIGCONT);
        }
        if (there) {
            struct pollfd w = {p[0], POLLIN, 0};
            char b = 0;
            met++;
            if (poll(&w, 1, 500) != 1) lost++;
            else if (read(p[0], &b, 1) != 1 || b != (wr ? '-' : 'x')) wrong++;
        }
        kill(pid, SIGKILL);
        if (how == TOLD) while (waitpid(t, &st, __WALL) == t && WIFSTOPPED(st)) {}
        waitpid(pid, 0, 0);
        close(p[0]); close(q[0]); close(q[1]);
    }
    printf("%s: ", what);
    // Who had its signal first may have left before the partner came; then that one finds nobody.
    if (how < BEFORE) printf("met %d, ", met);
    printf("waits for ever %d, got something else %d\n", lost, wrong);
}
int main(void) {
    char dir[] = "/tmp/fifoXXXXXX";
    setvbuf(stdout, 0, _IOFBF, 1 << 16);
    mkdir("/tmp", 01777);
    if (!mkdtemp(dir) || chdir(dir)) return 1;
    on(0);
    row("a reader, stopped and continued", 0, STOP, 0);
    row("a writer, stopped and continued", 1, STOP, 0);
    row("a reader, then a handler", 0, AFTER, 0);
    row("a reader, then a handler that restarts", 0, AFTER, SA_RESTART);
    row("a reader, a handler on its way", 0, BEFORE, 0);
    row("a reader, a handler that restarts on its way", 0, BEFORE, SA_RESTART);
    row("a reader, a handler that its tracer lets through", 0, TOLD, 0);
    row("a reader, a handler that restarts and its tracer lets through", 0, TOLD, SA_RESTART);
    unlink("f");
    return chdir("/") || rmdir(dir);
}
