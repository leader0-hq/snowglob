// Two forms of clone that Linux accepts and snowglob refused with EINVAL (issue #344):
// 1. A process that shares its parent's table of descriptors (CLONE_FILES without CLONE_VM | CLONE_UNTRACED),
//    e.g. clone(CLONE_FILES | SIGCHLD). Some runtimes and shells use it.
// 2. A thread with a table of its own (CLONE_THREAD without CLONE_FILES).
// Compared with Linux: each form makes its child, then both sides open, close and dup descriptors and check who sees
// what. One side is killed while the other still uses the table. Output has no numbers that differ between runs.
//
// With a shared table (form 1) no descriptor can serve to synchronise: a close in one side closes it in the other.
// Pipes made before the clone stay open in both; the sides signal through them and detect each other's end with
// waitpid and getppid. With a table of its own (form 2) the thread's closes do not reach the parent, and pipes work
// as usual.
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef CLONE_FILES
#define CLONE_FILES 0x400
#endif
#ifndef CLONE_VM
#define CLONE_VM 0x100
#endif
#ifndef CLONE_FS
#define CLONE_FS 0x200
#endif
#ifndef CLONE_SIGHAND
#define CLONE_SIGHAND 0x800
#endif
#ifndef CLONE_THREAD
#define CLONE_THREAD 0x10000
#endif

static void put(const char *f, const char *s) {
    int d = open(f, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (d < 0) { printf("setup: open %s: %s\n", f, strerror(errno)); _exit(3); }
    if (write(d, s, strlen(s)) != (ssize_t)strlen(s)) { printf("setup: write %s\n", f); _exit(3); }
    close(d);
}

static int is_open(int d) { return fcntl(d, F_GETFD) >= 0; }

static int peek(int d, char *b, int n) {
    memset(b, 0, n + 1);
    return pread(d, b, n, 0);
}

// ---- Form 1: a process that shares its parent's descriptor table (CLONE_FILES, no CLONE_THREAD) ----

// Part A: both sides live, open, close and dup; each checks who sees what.
// The pipes were made before the clone; both sides keep every end open, for a close would reach the other.
static void form1_shared(void) {
    int to_child[2], to_parent[2];
    if (pipe(to_child) || pipe(to_parent)) { printf("form1 shared: pipe\n"); return; }
    put("/tmp/cf_parent", "parent");
    put("/tmp/cf_child", "child.");
    int shared = open("/tmp/cf_parent", O_RDONLY);
    dup2(shared, 50);
    if (shared != 50) close(shared);
    long r = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (r == 0) {
        // Child. All pipe ends stay open: the table is shared with the parent.
        printf("child sees parent's fd 50: %s\n", is_open(50) ? "open" : "CLOSED");
        int mine = open("/tmp/cf_child", O_RDONLY);
        dup2(mine, 60);
        if (mine != 60) close(mine);
        char c = 'O';
        if (write(to_parent[1], &c, 1) != 1) _exit(2);
        if (read(to_child[0], &c, 1) != 1) _exit(2);
        printf("child sees parent's fd 100: %s\n", is_open(100) ? "open" : "CLOSED");
        close(50);
        c = 'C';
        if (write(to_parent[1], &c, 1) != 1) _exit(2);
        if (read(to_child[0], &c, 1) != 1) _exit(2);
        printf("child sees parent's fd 101: %s\n", is_open(101) ? "open" : "CLOSED");
        char b[16];
        peek(60, b, 6);
        printf("child reads own fd 60: %s\n", b);
        _exit(0);
    }
    if (r < 0) {
        printf("clone CLONE_FILES process: %s\n", strerror(errno));
        return;
    }
    // Parent. All pipe ends stay open too.
    char c;
    if (read(to_parent[0], &c, 1) != 1) { printf("form1: sync\n"); kill(r, SIGKILL); waitpid(r, 0, 0); return; }
    printf("parent sees child's fd 60: %s\n", is_open(60) ? "open" : "CLOSED");
    int d = open("/tmp/cf_parent", O_RDONLY);
    dup2(d, 100);
    if (d != 100) close(d);
    if (write(to_child[1], &c, 1) != 1) return;
    if (read(to_parent[0], &c, 1) != 1) return;
    printf("parent sees fd 50 closed: %s\n", is_open(50) ? "OPEN" : "closed");
    dup2(100, 101);
    if (write(to_child[1], &c, 1) != 1) return;
    int st;
    waitpid(r, &st, 0);
    printf("parent after child exit, fd 100: %s\n", is_open(100) ? "open" : "CLOSED");
    printf("parent after child exit, fd 101: %s\n", is_open(101) ? "open" : "CLOSED");
    // Close everything, now that the child is gone.
    for (int i = 0; i < 2; i++) { close(to_child[i]); close(to_parent[i]); }
    close(50); close(60); close(100); close(101);
}

// Part B: the child is killed; the parent still uses the table.
static void form1_child_killed(void) {
    int to_parent[2];
    if (pipe(to_parent)) return;
    put("/tmp/cf_parent", "parent");
    long r = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
    if (r == 0) {
        int d = open("/tmp/cf_parent", O_RDONLY);
        dup2(d, 70);
        if (d != 70) close(d);
        char c = 'R';
        if (write(to_parent[1], &c, 1) != 1) _exit(2);
        for (;;) pause();
    }
    if (r < 0) { printf("clone CLONE_FILES (kill child): %s\n", strerror(errno)); return; }
    char c;
    if (read(to_parent[0], &c, 1) != 1) return;
    printf("parent sees child's fd 70: %s\n", is_open(70) ? "open" : "CLOSED");
    kill(r, SIGKILL);
    int st;
    waitpid(r, &st, 0);
    printf("parent after killing child, fd 70: %s\n", is_open(70) ? "open" : "CLOSED");
    char b[16];
    peek(70, b, 6);
    printf("parent reads fd 70: %s\n", b);
    for (int i = 0; i < 2; i++) close(to_parent[i]);
    close(70);
}

// Part C: the parent exits at once; the child still uses the table. In a fork so the main program goes on.
// The child detects the parent's end by getppid changing, and prints to a file the outer parent reads back.
// The output file stays open in the parent: with a shared table its close would reach the child too.
static void form1_parent_killed(void) {
    pid_t outer = fork();
    if (outer == 0) {
        put("/tmp/cf_parent", "parent");
        int out = open("/tmp/cf_orphan_out", O_CREAT | O_TRUNC | O_WRONLY, 0600);
        if (out < 0) _exit(3);
        pid_t my_parent = getpid();
        long r = syscall(SYS_clone, CLONE_FILES | SIGCHLD, 0, 0, 0, 0);
        if (r == 0) {
            // Child: wait for the parent to exit; getppid changes to the reaper.
            for (int i = 0; i < 500 && getppid() == my_parent; i++) usleep(2000);
            int d = open("/tmp/cf_parent", O_RDONLY);
            dprintf(out, "child after parent death, open: %s\n", d >= 0 ? "ok" : strerror(errno));
            char b[16];
            int n = peek(d, b, 6);
            dprintf(out, "child after parent death, reads: %d %s\n", n, n > 0 ? b : "");
            _exit(d < 0 ? 1 : 0);
        }
        if (r < 0) { dprintf(out, "clone CLONE_FILES (kill parent): %s\n", strerror(errno)); _exit(3); }
        // Do not close out: the table is shared, and the child still writes to it.
        _exit(0);
    }
    int st;
    waitpid(outer, &st, 0);
    for (int i = 0; i < 100; i++) {
        usleep(20000);
        int d = open("/tmp/cf_orphan_out", O_RDONLY);
        if (d < 0) continue;
        char b[256];
        int n = read(d, b, sizeof b - 1);
        close(d);
        if (n <= 0) continue;
        b[n] = 0;
        if (strstr(b, "reads:")) { printf("%s", b); break; }
    }
    unlink("/tmp/cf_orphan_out");
}

// ---- Form 2: a thread with a descriptor table of its own (CLONE_THREAD, no CLONE_FILES) ----

struct form2_args {
    int parent_fd;
    int to_thread[2];
    int to_parent[2];
};

static int form2_thread_fn(void *p) {
    struct form2_args *a = p;
    // The thread has its own table: its closes do not reach the parent.
    close(a->to_thread[1]);
    close(a->to_parent[0]);
    char b[16];
    printf("thread sees parent's fd 90: %s\n", is_open(a->parent_fd) ? "open" : "CLOSED");
    close(a->parent_fd);
    int mine = open("/tmp/cf_thread", O_RDONLY);
    dup2(mine, 80);
    if (mine != 80) close(mine);
    char c = 'T';
    if (write(a->to_parent[1], &c, 1) != 1) return 1;
    if (read(a->to_thread[0], &c, 1) != 1) return 1;
    printf("thread sees parent's fd 200: %s\n", is_open(200) ? "OPEN" : "closed");
    printf("thread still has own fd 80: %s\n", is_open(80) ? "open" : "CLOSED");
    peek(80, b, 6);
    printf("thread reads own fd 80: %s\n", b);
    close(80);
    return 0;
}

static void form2_own_table(void) {
    put("/tmp/cf_thread", "thread");
    put("/tmp/cf_parent", "parent");
    static struct form2_args a;
    if (pipe(a.to_thread) || pipe(a.to_parent)) { printf("form2: pipe\n"); return; }
    a.parent_fd = open("/tmp/cf_parent", O_RDONLY);
    dup2(a.parent_fd, 90);
    if (a.parent_fd != 90) close(a.parent_fd);
    a.parent_fd = 90;
    void *stk = mmap(0, 256 * 1024, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
    if (stk == MAP_FAILED) { printf("form2: no stack\n"); return; }
    // glibc's clone wrapper sets up the stack and ends the thread with SYS_exit when the function returns.
    long r = clone(form2_thread_fn, (char *)stk + 256 * 1024,
                   CLONE_VM | CLONE_FS | CLONE_SIGHAND | CLONE_THREAD | SIGCHLD, &a);
    if (r < 0) {
        printf("clone thread without CLONE_FILES: %s\n", strerror(errno));
        return;
    }
    close(a.to_thread[0]);
    close(a.to_parent[1]);
    char c;
    if (read(a.to_parent[0], &c, 1) != 1) { printf("form2: sync\n"); return; }
    printf("parent still has fd 90: %s\n", is_open(90) ? "open" : "CLOSED");
    printf("parent sees thread's fd 80: %s\n", is_open(80) ? "OPEN" : "closed");
    int d = open("/tmp/cf_parent", O_RDONLY);
    dup2(d, 200);
    if (d != 200) close(d);
    if (write(a.to_thread[1], &c, 1) != 1) return;
    usleep(50000);
    printf("parent's fd 200: %s\n", is_open(200) ? "open" : "CLOSED");
    close(90);
    close(200);
    close(a.to_thread[1]);
    close(a.to_parent[0]);
}

int main(void) {
    setbuf(stdout, 0);
    mkdir("/tmp", 0777);
    form1_shared();
    form1_child_killed();
    form1_parent_killed();
    form2_own_table();
    return 0;
}
