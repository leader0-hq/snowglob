//! For tests of the walls: every call we know that does something to another process, or tells something of it, by way of
//! a number or a name. Another process of the same user is another tenant's kernel or broker. Used by the broker and, by
//! path, by the server. What is not on this list is not tried; what the filters do with ALL calls is in verify/filters.
#![allow(unsafe_op_in_unsafe_fn)]
use libc::*;

/// What a way does without walls: 0 (it works), or the error with which Linux itself refuses.
pub struct Way {
    pub name: &'static str,
    free: i32,
    /// Some hosts refuse it to everybody (a container's profile, a setting, no root). Then it is skipped aloud.
    rare: bool,
    go: Box<dyn Fn() -> i32>,
}
fn e(r: c_long) -> i32 {
    // SAFETY: errno of this thread.
    if r < 0 {
        unsafe { *__errno_location() }
    } else {
        0
    }
}

/// `v` is the process things are done to, `dir` a directory that belongs to others.
/// SAFETY: only for children that end at once; the calls get pointers to memory that is never freed.
unsafe fn ways(v: pid_t, dir: &std::path::Path) -> Vec<Way> {
    fn keep<T>(t: T) -> c_long {
        Box::into_raw(Box::new(t)) as c_long
    }
    let mut l: Vec<Way> = vec![];
    let mut add = |name, free, rare, go: Box<dyn Fn() -> i32>| l.push(Way { name, free, rare, go });
    let call = |nr: c_long, a: [c_long; 6]| -> Box<dyn Fn() -> i32> {
        // SAFETY: as above.
        Box::new(move || e(unsafe { syscall(nr, a[0], a[1], a[2], a[3], a[4], a[5]) }))
    };
    let p = v as c_long;
    let fd = syscall(SYS_pidfd_open, p, 0);
    let mut two = [0; 2];
    assert_eq!(socketpair(AF_UNIX, SOCK_STREAM, 0, two.as_mut_ptr()), 0);
    let sock = two[0] as c_long;
    let (zero, one, room) = (keep([0u64; 32]), keep([1u64; 32]), keep([0u64; 32]));
    // Signals. Number 0 only asks whether it may.
    add("kill", 0, false, call(SYS_kill, [p, 0, 0, 0, 0, 0]));
    add("tkill", 0, false, call(SYS_tkill, [p, 0, 0, 0, 0, 0]));
    add("tgkill", 0, false, call(SYS_tgkill, [p, p, 0, 0, 0, 0]));
    add("tgkill with SIGURG", 0, false, call(SYS_tgkill, [p, p, SIGURG as c_long, 0, 0, 0]));
    // A siginfo_t with SI_QUEUE as its code.
    let mut info = [0i32; 32];
    info[2] = -1;
    let info = keep(info);
    add("rt_sigqueueinfo", 0, false, call(SYS_rt_sigqueueinfo, [p, 0, info, 0, 0, 0]));
    add("rt_tgsigqueueinfo", 0, false, call(SYS_rt_tgsigqueueinfo, [p, p, 0, info, 0, 0]));
    // SAFETY: as above.
    add(
        "pidfd_send_signal",
        0,
        false,
        Box::new(move || e(unsafe { syscall(SYS_pidfd_send_signal, syscall(SYS_pidfd_open, v, 0), 0, 0, 0) })),
    );
    // A descriptor of its directory in /proc does as well as one of the process.
    let name = std::ffi::CString::new(format!("/proc/{v}")).unwrap().into_raw();
    // SAFETY: as above.
    add(
        "pidfd_send_signal through /proc",
        0,
        false,
        Box::new(move || e(unsafe { syscall(SYS_pidfd_send_signal, open(name, O_RDONLY | O_DIRECTORY), 0, 0, 0) })),
    );
    // And whoever has a socket to somebody may ask for one: SO_PEERPIDFD and SO_PASSPIDFD, from Linux 6.5 on.
    add("the process behind a socket", 0, true, call(SYS_getsockopt, [sock, SOL_SOCKET as c_long, 77, room, keep([4u64]), 0]));
    add("the process with each message", 0, true, call(SYS_setsockopt, [sock, SOL_SOCKET as c_long, 76, one, 4, 0]));
    add("fcntl F_SETOWN", 0, false, call(SYS_fcntl, [sock, F_SETOWN as c_long, p, 0, 0, 0]));
    add("fcntl F_SETOWN_EX", 0, false, call(SYS_fcntl, [sock, 15, keep([1i32, v]), 0, 0, 0]));
    add("fcntl F_SETSIG", 0, false, call(SYS_fcntl, [sock, 10, SIGKILL as c_long, 0, 0, 0]));
    add("ioctl FIOSETOWN", 0, false, call(SYS_ioctl, [sock, 0x8901, keep(v), 0, 0, 0]));
    add("ioctl SIOCSPGRP", 0, false, call(SYS_ioctl, [sock, 0x8902, keep(v), 0, 0, 0]));
    // Typing into somebody's terminal.
    let tty = open(c"/dev/ptmx".as_ptr(), O_RDWR | O_NOCTTY) as c_long;
    add("ioctl TIOCSTI", 0, true, call(SYS_ioctl, [tty, TIOCSTI as c_long, keep(b'x'), 0, 0, 0]));
    // A timer that signals a thread: Linux takes only those of the caller.
    let event = keep([0, (4u64 << 32) | SIGKILL as u64, v as u64, 0, 0, 0, 0, 0]);
    add("timer_create for another's thread", EINVAL, false, call(SYS_timer_create, [CLOCK_MONOTONIC as c_long, event, room, 0, 0, 0]));
    // Limits, places and turns.
    let limit = keep([64u64, 64]);
    add("prlimit64", 0, false, call(SYS_prlimit64, [p, RLIMIT_NOFILE as c_long, limit, 0, 0, 0]));
    add("prlimit64, reading", 0, false, call(SYS_prlimit64, [p, RLIMIT_NOFILE as c_long, 0, room, 0, 0]));
    add("setpriority", 0, false, call(SYS_setpriority, [PRIO_PROCESS as c_long, p, 1, 0, 0, 0]));
    // SAFETY: as above.
    let user = unsafe { getuid() } as c_long;
    add("setpriority of a user", 0, true, call(SYS_setpriority, [PRIO_USER as c_long, user, 0, 0, 0, 0]));
    add("ioprio_set", 0, false, call(SYS_ioprio_set, [1, p, 0, 0, 0, 0]));
    add("sched_setaffinity", 0, false, call(SYS_sched_setaffinity, [p, 8, one, 0, 0, 0]));
    add("sched_setscheduler", 0, false, call(SYS_sched_setscheduler, [p, 0, zero, 0, 0, 0]));
    add("sched_setparam", 0, false, call(SYS_sched_setparam, [p, zero, 0, 0, 0, 0]));
    // The nice value that `setpriority` has just set: only root may lower it again.
    add("sched_setattr", 0, false, call(SYS_sched_setattr, [p, keep([48u64, 0, 1, 0, 0, 0, 0]), 0, 0, 0, 0]));
    add("sched_getparam", 0, false, call(SYS_sched_getparam, [p, room, 0, 0, 0, 0]));
    add("sched_getscheduler", 0, false, call(SYS_sched_getscheduler, [p, 0, 0, 0, 0, 0]));
    add("sched_getaffinity", 0, false, call(SYS_sched_getaffinity, [p, 128, room, 0, 0, 0]));
    add("sched_getattr", 0, false, call(SYS_sched_getattr, [p, room, 48, 0, 0, 0]));
    add("sched_rr_get_interval", 0, false, call(SYS_sched_rr_get_interval, [p, room, 0, 0, 0, 0]));
    add("getpriority", 0, false, call(SYS_getpriority, [PRIO_PROCESS as c_long, p, 0, 0, 0, 0]));
    add("ioprio_get", 0, false, call(SYS_ioprio_get, [1, p, 0, 0, 0, 0]));
    add("getpgid", 0, false, call(SYS_getpgid, [p, 0, 0, 0, 0, 0]));
    add("getsid", 0, false, call(SYS_getsid, [p, 0, 0, 0, 0, 0]));
    add("capget", 0, false, call(SYS_capget, [keep([0x2008_0522u32, v as u32]), room, 0, 0, 0, 0]));
    add("clock of its CPU time", 0, false, call(SYS_clock_gettime, [(!p << 3) | 2, room, 0, 0, 0, 0]));
    add("setpgid", ESRCH, false, call(SYS_setpgid, [p, p, 0, 0, 0, 0]));
    // Its memory and descriptors.
    let (from, to) = (keep([room, 8]), keep([one, 8]));
    add("process_vm_readv", 0, true, call(SYS_process_vm_readv, [p, from, 1, to, 1, 0]));
    add("process_vm_writev", 0, true, call(SYS_process_vm_writev, [p, to, 1, from, 1, 0]));
    add("process_madvise", 0, true, call(440, [fd, keep([room & !4095, 4096]), 1, MADV_COLD as c_long, 0, 0]));
    add("process_mrelease of one that lives", EINVAL, true, call(448, [fd, 0, 0, 0, 0, 0]));
    add("pidfd_getfd", 0, true, call(438, [fd, 0, 0, 0, 0, 0]));
    add("ptrace", 0, true, call(SYS_ptrace, [0x4206, p, 0, 0, 0, 0]));
    // SAFETY: as above.
    add("kcmp", 0, true, Box::new(move || e(unsafe { syscall(SYS_kcmp, getpid(), v, 1, 0, 0) })));
    add("move_pages", 0, true, call(SYS_move_pages, [p, 0, 0, 0, 0, 0]));
    add("migrate_pages", 0, true, call(SYS_migrate_pages, [p, 64, one, one, 0, 0]));
    add(
        "perf_event_open",
        0,
        true,
        call(SYS_perf_event_open, [keep([1u64 | 112 << 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]), p, -1, -1, 0, 0]),
    );
    add("get_robust_list", 0, true, call(SYS_get_robust_list, [p, room, room + 8, 0, 0, 0]));
    add("setns", 0, true, call(SYS_setns, [fd, CLONE_NEWUTS as c_long, 0, 0, 0, 0]));
    // Things of a user that have a number or a name: whoever knows it has them.
    add("System V shared memory", 0, true, call(SYS_shmget, [0x6d6f7465, 4096, (IPC_CREAT | 0o600) as c_long, 0, 0, 0]));
    add("System V semaphores", 0, true, call(SYS_semget, [0x6d6f7465, 1, (IPC_CREAT | 0o600) as c_long, 0, 0, 0]));
    add("System V messages", 0, true, call(SYS_msgget, [0x6d6f7465, (IPC_CREAT | 0o600) as c_long, 0, 0, 0, 0]));
    add("POSIX messages", ENOENT, true, call(SYS_mq_open, [c"snowglob-none".as_ptr() as c_long, O_RDONLY as c_long, 0, 0, 0, 0]));
    add("keyctl", 0, true, call(SYS_keyctl, [0, -4, 1, 0, 0, 0]));
    // Files: Landlock's part.
    let path = |s: String| std::ffi::CString::new(s).unwrap().into_raw() as c_long;
    let open = |name: String, how: c_int| call(SYS_openat, [AT_FDCWD as c_long, path(name), how as c_long, 0o600, 0, 0]);
    add("/proc, its score when memory runs out", 0, false, open(format!("/proc/{v}/oom_score_adj"), O_WRONLY));
    add("/proc, its memory", 0, true, open(format!("/proc/{v}/mem"), O_RDWR));
    add("/proc, its environment", 0, true, open(format!("/proc/{v}/environ"), O_RDONLY));
    add("/proc, its command line", 0, false, open(format!("/proc/{v}/cmdline"), O_RDONLY));
    add("POSIX shared memory", 0, true, open("/dev/shm/snowglob-others".into(), O_RDWR | O_CREAT));
    let file = dir.join("theirs");
    std::fs::write(&file, "x").unwrap();
    add("a file", 0, false, open(file.display().to_string(), O_RDONLY));
    add("the rights of a file", 0, false, call(SYS_fchmodat, [AT_FDCWD as c_long, path(file.display().to_string()), 0o600, 0, 0, 0]));
    add("inotify", 0, false, call(SYS_inotify_init1, [0; 6]));
    // Sockets that have a name. The test itself listens.
    let mut knock = |name, at: &str| {
        let mut a: sockaddr_un = std::mem::zeroed();
        a.sun_family = AF_UNIX as sa_family_t;
        a.sun_path.iter_mut().zip(at.bytes()).for_each(|(to, b)| *to = b as c_char);
        let n = 2 + at.len();
        let (l, a) = (socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), Box::into_raw(Box::new(a)));
        assert!(bind(l, a.cast(), n as u32) == 0 && listen(l, 9) == 0);
        // SAFETY: as above.
        add(
            name,
            0,
            false,
            Box::new(move || unsafe {
                let s = socket(AF_UNIX, SOCK_STREAM, 0);
                if s < 0 {
                    e(-1)
                } else {
                    e(connect(s, a.cast(), n as u32) as c_long)
                }
            }),
        );
    };
    let _ = std::fs::remove_file(dir.join("socket"));
    knock("a socket with a name", &format!("\0snowglob-others-{v}"));
    knock("a socket that is a file", &dir.join("socket").display().to_string());
    l
}

/// The options that a process behind `wall` may set of a socket, as (level, name): of all names to 300 at the first 300 levels. `child` as in
/// `left_open`. By a descriptor that there isn't: Linux looks for it before it looks at the option, so nothing is set.
pub fn options(child: &dyn Fn(&dyn Fn() -> i32) -> i32, wall: &dyn Fn()) -> Vec<(u32, u32)> {
    const N: usize = 300;
    // SAFETY: memory of its own that the child shares, as long as both use it; the calls have no effect.
    unsafe {
        let seen = mmap(std::ptr::null_mut(), N * N, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        assert_ne!(seen, MAP_FAILED);
        let seen = seen.cast::<u8>();
        let r = child(&|| {
            wall();
            for at in 0..N * N {
                let (level, name) = ((at / N) as c_long, (at % N) as c_long);
                seen.add(at).write(match e(syscall(SYS_setsockopt, -1, level, name, 0, 0)) {
                    EBADF => 1,
                    ENOPROTOOPT => 2,
                    _ => 3,
                });
            }
            0
        });
        let all = std::slice::from_raw_parts(seen, N * N).to_vec();
        munmap(seen.cast(), N * N);
        assert!(r == 0 && all.iter().all(|x| [1, 2].contains(x)), "ended by {r}, or an answer of another kind");
        (0..N * N).filter(|at| all[*at] == 1).map(|at| ((at / N) as u32, (at % N) as u32)).collect()
    }
}

/// Tries every way behind each of the walls. `child` runs something in a process of its own and returns the signal that ended
/// it, or its exit code negated. Returns what still works, as "wall: way".
pub fn left_open(child: &dyn Fn(&dyn Fn() -> i32) -> i32, walls: &[(&str, &dyn Fn())]) -> Vec<String> {
    // SAFETY: a child that sleeps, and what `ways` asks for.
    unsafe {
        let me = getpid();
        let v = match fork() {
            // It ends with the test, also if that panics: it holds the test's output open, and whoever reads that would wait forever.
            0 => {
                prctl(PR_SET_PDEATHSIG, SIGKILL);
                while getppid() == me {
                    pause();
                }
                _exit(0)
            }
            p => p,
        };
        let dir = std::env::temp_dir().join(format!("snowglob-others-{}", getpid()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut open, mut tried) = (vec![], 0);
        for w in ways(v, &dir) {
            // The control: without walls it works, or it is Linux that refuses.
            let free = -child(&w.go);
            if free != w.free {
                assert!(w.rare, "{}: without walls error {free}, expected {}", w.name, w.free);
                crate::not_run::not_run(&format!("this host refuses it to everybody: {} (error {free})", w.name));
                continue;
            }
            tried += 1;
            for (who, wall) in walls {
                let r = child(&|| {
                    wall();
                    (w.go)()
                });
                assert!(r == SIGSYS || r <= 0, "{who}: {}: ended by signal {r}", w.name);
                if r == 0 {
                    open.push(format!("{who}: {}", w.name));
                }
            }
        }
        kill(v, SIGKILL);
        crate::testwait::wait_pid(v, "the victim of left_open", crate::testwait::DEADLINE);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file("/dev/shm/snowglob-others");
        for (get, rm) in [(SYS_shmget, SYS_shmctl), (SYS_msgget, SYS_msgctl), (SYS_semget, SYS_semctl)] {
            let id = if get == SYS_msgget { syscall(get, 0x6d6f7465, 0) } else { syscall(get, 0x6d6f7465, 0, 0) };
            if id >= 0 {
                let _ = if rm == SYS_semctl { syscall(rm, id, 0, IPC_RMID, 0) } else { syscall(rm, id, IPC_RMID, 0) };
            }
        }
        eprintln!("{tried} ways tried behind {} walls", walls.len());
        open
    }
}
