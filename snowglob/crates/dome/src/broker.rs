//! Confines the broker's process. It parses what guests, servers and name servers send, and holds the
//! secrets, so what a bug in it could reach is kept small: no other programs, no other processes, no
//! files but its state directory and what name resolution reads, no listening sockets.
use std::io;
use std::path::Path;

use crate::walls::*;
use libc::*;

const ALLOWED: &[c_long] = &[
    // Bytes, clocks, memory, threads.
    SYS_read,
    SYS_write,
    SYS_readv,
    SYS_writev,
    SYS_close,
    SYS_shutdown,
    SYS_sendto,
    SYS_recvfrom,
    SYS_sendmsg,
    SYS_recvmsg,
    SYS_sendmmsg,
    SYS_ppoll,
    SYS_futex,
    SYS_munmap,
    SYS_madvise,
    SYS_mremap,
    SYS_brk,
    SYS_gettimeofday,
    SYS_nanosleep,
    SYS_sched_yield,
    SYS_getrandom,
    SYS_exit,
    SYS_exit_group,
    SYS_rt_sigreturn,
    SYS_rt_sigprocmask,
    SYS_rt_sigaction,
    SYS_sigaltstack,
    SYS_set_robust_list,
    SYS_rseq,
    SYS_restart_syscall,
    SYS_gettid,
    SYS_getpid,
    SYS_uname,
    SYS_sysinfo,
    // Sockets that connect. `bind` is for netlink, which lists our own addresses.
    SYS_connect,
    SYS_bind,
    SYS_getsockname,
    SYS_getpeername,
    // The log, the counters, and the files of name resolution.
    SYS_openat,
    SYS_newfstatat,
    SYS_fstat,
    SYS_statx,
    SYS_lseek,
    SYS_pread64,
    SYS_getdents64,
    SYS_fsync,
    SYS_fdatasync,
    SYS_fstatfs,
    SYS_renameat,
    SYS_renameat2,
    SYS_unlinkat,
    SYS_readlinkat,
    SYS_faccessat,
    SYS_faccessat2,
    SYS_getuid,
    SYS_geteuid,
    SYS_getgid,
    SYS_getegid,
];
#[cfg(target_arch = "x86_64")]
const ALLOWED_ARCH: &[c_long] = &[SYS_poll, SYS_open, SYS_stat, SYS_lstat, SYS_access, SYS_rename, SYS_unlink, SYS_readlink];
#[cfg(target_arch = "aarch64")]
const ALLOWED_ARCH: &[c_long] = &[];

fn filter() -> Filter {
    let mut f = Filter::default();
    f.allow(ALLOWED);
    f.allow(ALLOWED_ARCH);
    // No Unix sockets by name: other daemons listen there. The C library then asks DNS itself.
    // Netlink only to ask for our own addresses and ways (NETLINK_ROUTE), which the C library does. Of the internet only streams
    // and datagrams, whatever their flags: a raw socket sees and sends what it likes, and one that holds a capability would get it.
    // Refused as for a process without it.
    // A stream is TCP and a datagram UDP, by 0 or by its number: SCTP, MPTCP, ping and UDP-Lite are more of the kernel to reach,
    // and are refused as Linux refuses a protocol it doesn't have.
    socket_rules(&mut f, true, EPERM);
    // A pair of streams stays connected to each other. One of datagrams could be connected anew, to a name.
    // Of Unix only, by protocol 0: another family is more of the kernel (TIPC makes pairs where its module loads).
    socketpair_rules(&mut f);
    let mut on = |nr, body: &[sock_filter]| f.on(nr, body);
    // Threads, not processes. The flags of clone3 cannot be seen from here; without it libraries use clone.
    on(SYS_clone3, &[ret(errno(ENOSYS))]);
    on(SYS_clone, &[load(arg(0)), has(CLONE_THREAD as u32, 0, 1), ret(ALLOW), ret(KILL)]);
    // SO_PEERPIDFD: a descriptor of the process at the other end, which is our kernel. Refused as by a host before 6.5, and so is
    // SO_PASSPIDFD, which is not among the options (below).
    on(SYS_getsockopt, &[load(arg(2)), is(77, 0, 1), ret(errno(ENOPROTOOPT)), ret(ALLOW)]);
    // No new code, neither in memory nor from files: `libraries` has loaded what name resolution needs.
    on(SYS_mprotect, &[load(arg(2)), has(PROT_EXEC as u32, 0, 1), ret(errno(EACCES)), ret(ALLOW)]);
    on(SYS_mmap, &[load(arg(2)), has(PROT_EXEC as u32, 0, 1), ret(errno(EACCES)), ret(ALLOW)]);
    // Signals: to ourselves only. The brokers of other tenants run as the same user, and so may their kernels.
    // SAFETY: a plain call.
    on(SYS_tgkill, &[load(arg(0)), is(unsafe { getpid() } as u32, 0, 1), ret(ALLOW), ret(KILL)]);
    // Nor questions about others. The clock of a process' CPU time has its number turned round for a name; the C library asks for the
    // processors of a thread by a number, and does without if there is no such call.
    for nr in [SYS_clock_gettime, SYS_clock_getres, SYS_clock_nanosleep] {
        on(nr, &[load(arg(0)), op(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 16), ret(errno(EINVAL)), ret(ALLOW)]);
    }
    on(SYS_sched_getaffinity, &[load(arg(0)), is(0, 1, 0), ret(errno(ENOSYS)), ret(ALLOW)]);
    // musl asks for it with its first thread, and does without.
    on(SYS_membarrier, &[ret(errno(ENOSYS))]);
    // SO_LINGER for a connection that is to end with a reset.
    option_rules(&mut f, &[WAITS, NAMES, &[(SOL_SOCKET, SO_LINGER)]]);
    // F_SETOWN and F_SETSIG would make a descriptor send any signal to anybody.
    f.only(SYS_fcntl, 1, [F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC].map(|c| c as u32), KILL);
    f.only(SYS_prctl, 0, [PR_SET_NAME as u32], errno(EINVAL));
    f.only(SYS_ioctl, 1, [FIONBIO as u32, FIONREAD as u32], errno(ENOTTY));
    // Reading our own limits is fine; the C library does when it makes a thread.
    let own = [load(arg(0)), is(0, 0, 5), load(arg(2)), is(0, 0, 3), load(arg(2) + 4), is(0, 0, 1), ret(ALLOW), ret(errno(EPERM))];
    f.on(SYS_prlimit64, &own);
    f
}

/// Become another user for good. For a broker that was started by root.
pub fn become_user(uid: u32, gid: u32) -> io::Result<()> {
    // SAFETY: plain system calls; an empty group list needs no pointer.
    unsafe {
        if setgroups(0, std::ptr::null()) != 0 || setresgid(gid, gid, gid) != 0 || setresuid(uid, uid, uid) != 0 {
            return Err(io::Error::last_os_error());
        }
        if setresuid(0, 0, 0) == 0 || geteuid() == 0 {
            return Err(io::Error::other("could still become root again"));
        }
    }
    Ok(())
}

/// Confine this process for good. Call it while there is one thread. Files can then be written only below
/// `state`. Returns whether the kernel has Landlock, without which file permissions are all there is.
pub fn enter(state: &Path) -> io::Result<bool> {
    // SAFETY: plain prctl and setrlimit calls.
    unsafe {
        let none = rlimit { rlim_cur: 0, rlim_max: 0 };
        // The secrets are in memory: no core dumps, and no debugger or /proc/PID/mem for other processes
        // of the same user, such as the worker.
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 || setrlimit(RLIMIT_CORE, &none) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    // Whatever it was started with (a program with file capabilities, root of a container): it needs none.
    crate::sandbox::no_capabilities()?;
    libraries();
    let read = ["/etc", "/run/systemd/resolve", "/run/resolvconf", "/run/NetworkManager", "/lib", "/lib64", "/usr/lib", "/usr/lib64"];
    // Our own files are written, removed and created, and nothing else is.
    let mut files = vec![(state, READ | WRITE_FILE | REMOVE_FILE | MAKE_FILE | TRUNCATE)];
    files.extend(read.map(|p| (Path::new(p), READ)));
    std::fs::metadata(state)?;
    let version = Lock { files: Some(&files), listen: true, others: true, ..Lock::default() }.close()?;
    filter().install()?;
    Ok(version > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `f` in a forked child after `enter`; the signal that ended it, or its exit code negated.
    fn child(dir: &Path, f: impl FnOnce() -> i32) -> i32 {
        forked(|| if enter(dir).is_ok() { f() } else { 99 })
    }
    /// The broker tests fork without the alone run of the sandbox tests: they take the lock of testwait::Serial instead, so no
    /// two of them run at once and a copy made by `fork` never waits for a lock that another test's thread holds.
    fn forked(f: impl FnOnce() -> i32) -> i32 {
        let _serial = crate::testwait::Serial::take("dome-forks", crate::testwait::LOCK_DEADLINE);
        // SAFETY: the child has one thread and ends without returning to the test harness.
        unsafe {
            let pid = fork();
            if pid == 0 {
                // One that hangs ends with SIGALRM, and the parent's wait below has its own deadline.
                alarm(300);
                _exit(f());
            }
            let st = crate::testwait::wait_pid(pid, "the child of a broker test", crate::testwait::DEADLINE);
            if WIFSIGNALED(st) {
                WTERMSIG(st)
            } else {
                -WEXITSTATUS(st)
            }
        }
    }
    fn e(r: c_long) -> i32 {
        if r < 0 {
            io::Error::last_os_error().raw_os_error().unwrap()
        } else {
            0
        }
    }
    #[test]
    fn forbidden_calls() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-sandbox-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let run = |f: fn() -> i32| child(&dir, f);
        // SAFETY: each closure runs alone in a child and passes valid or null pointers.
        unsafe {
            assert_eq!(run(|| 7), -7);
            assert_eq!(run(|| execve(c"/bin/true".as_ptr(), std::ptr::null(), std::ptr::null())), SIGSYS);
            assert_eq!(run(|| fork()), SIGSYS);
            assert_eq!(run(|| ptrace(PTRACE_TRACEME, 0, 0, 0) as i32), SIGSYS);
            assert_eq!(run(|| listen(0, 1)), SIGSYS);
            assert_eq!(run(|| setuid(0)), SIGSYS);
            // Our pid from outside: a confined child that asks for its parent ends at that call already, whatever the next may do.
            let we = getpid();
            assert_eq!(child(&dir, || kill(we, 0)), SIGSYS);
            // The same by way of a thread: abort() signals its own, nobody signals another process.
            assert_eq!(child(&dir, || e(syscall(SYS_tgkill, we, we, 0))), SIGSYS);
            assert_eq!(run(|| syscall(SYS_tgkill, getpid(), getpid(), 0) as i32), 0);
            // And by way of a descriptor, which sends its owner any signal when something arrives. 10 is F_SETSIG.
            assert_eq!(child(&dir, || e(fcntl(0, F_SETOWN, we).into())), SIGSYS);
            assert_eq!(child(&dir, || e(fcntl(0, 10, SIGKILL).into())), SIGSYS);
            assert_eq!(run(|| (fcntl(0, F_SETFL, fcntl(0, F_GETFL)) | fcntl(0, F_GETFD) < 0) as i32), 0);
            // The other ways to reach another process by its number or memory: none is in the broker's list, so each ends it.
            assert_eq!(child(&dir, || e(syscall(SYS_tkill, we, 0))), SIGSYS);
            assert_eq!(child(&dir, || e(syscall(SYS_rt_tgsigqueueinfo, we, we, 0, &[0u8; 128]))), SIGSYS);
            assert_eq!(child(&dir, || e(syscall(SYS_process_vm_readv, we, &0u64, 1usize, &0u64, 1usize, 0usize))), SIGSYS);
            assert_eq!(child(&dir, || e(syscall(SYS_pidfd_getfd, 0, 0, 0))), SIGSYS);
            assert_eq!(child(&dir, || e(syscall(SYS_sched_setscheduler, we, 0, &[0u8; 8]))), SIGSYS);
            assert_eq!(child(&dir, || e(syscall(SYS_setpriority, PRIO_PROCESS, we, 1))), SIGSYS);
            assert_eq!(run(|| e(socket(AF_UNIX, SOCK_STREAM, 0).into())), -EAFNOSUPPORT);
            assert_eq!(run(|| e(socket(AF_PACKET, SOCK_RAW, 0).into())), -EAFNOSUPPORT);
            assert_eq!(run(|| e(socket(AF_INET, SOCK_STREAM, 0).into())), 0);
            assert_eq!(run(|| e(socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE).into())), 0);
            assert_eq!(run(|| e(socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER).into())), -EAFNOSUPPORT);
            // One of a pair of datagram sockets can be connected anew, to the name of another daemon.
            let pair = |kind| {
                let mut p = [0; 2];
                e(socketpair(AF_UNIX, kind, 0, p.as_mut_ptr()).into())
            };
            assert_eq!(child(&dir, || pair(SOCK_STREAM | SOCK_CLOEXEC)), 0);
            assert_eq!(child(&dir, || pair(SOCK_DGRAM)), SIGSYS);
            assert_eq!(run(|| e(ioctl(0, TIOCSTI as _, 0).into())), -ENOTTY);
            let map = |prot| mmap(std::ptr::null_mut(), 4096, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            assert_eq!(child(&dir, || (map(PROT_READ | PROT_WRITE) == MAP_FAILED) as i32), 0);
            assert_eq!(child(&dir, || (map(PROT_READ | PROT_EXEC) == MAP_FAILED) as i32), -1);
            assert_eq!(child(&dir, || e(mprotect(map(PROT_READ), 4096, PROT_READ | PROT_EXEC).into())), -EACCES);
            // Nor code from a file: it can write files, and what name resolution needs is there already.
            let code = || {
                let f = open(c"/etc/passwd".as_ptr(), O_RDONLY);
                assert!(f >= 0 && mmap(std::ptr::null_mut(), 4096, PROT_READ, MAP_PRIVATE, f, 0) != MAP_FAILED);
                e((mmap(std::ptr::null_mut(), 4096, PROT_READ | PROT_EXEC, MAP_PRIVATE, f, 0) as isize).min(0) as c_long)
            };
            assert_eq!(child(&dir, code), -EACCES);
            assert_eq!(child(&dir, || std::net::ToSocketAddrs::to_socket_addrs("localhost:80").is_err() as i32), 0);
        }
        assert_eq!(run(|| std::thread::spawn(|| 5).join().unwrap()), -5);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A pair of sockets is one of Unix streams: any other family is more of the kernel (TIPC makes pairs where its module loads),
    /// and is refused as a family the broker doesn't have; another protocol as Linux refuses one. One of datagrams ends it, as before.
    #[test]
    fn a_pair_is_one_of_unix_streams() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-pairs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        const TIPC: i32 = 30;
        let pair = |family: i32, kind: i32, proto: i32| {
            move || {
                let mut p = [0; 2];
                // SAFETY: the call fills in two numbers.
                e(unsafe { socketpair(family, kind, proto, p.as_mut_ptr()) }.into())
            }
        };
        let mut wrong = vec![];
        for (what, f, want) in [
            ("TIPC", pair(TIPC, SOCK_STREAM, 0), -EAFNOSUPPORT),
            ("TIPC of messages", pair(TIPC, SOCK_SEQPACKET, 0), -EAFNOSUPPORT),
            ("the internet", pair(AF_INET, SOCK_STREAM, 0), -EAFNOSUPPORT),
            ("netlink", pair(AF_NETLINK, SOCK_STREAM, 0), -EAFNOSUPPORT),
            ("Unix with a protocol", pair(AF_UNIX, SOCK_STREAM, 1), -EPROTONOSUPPORT),
            ("Unix streams", pair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0), 0),
        ] {
            let got = child(&dir, f);
            if got != want {
                wrong.push((what, got, want, forked(f)));
            }
        }
        assert!(wrong.is_empty(), "(what, behind the walls, wanted, outside): {wrong:?}");
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A broker started with capabilities (by root without `--user`, from a program with file capabilities, as root of a container)
    /// keeps none once confined, and gets no socket of a kind that only they allow: a raw one sees and sends what it likes.
    #[test]
    fn a_confined_broker_has_no_capability_and_no_raw_socket() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-caps-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let effective = || {
            let s = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let l = s.lines().find_map(|l| l.strip_prefix("CapEff:")).unwrap().trim().to_string();
            u64::from_str_radix(&l, 16).unwrap()
        };
        if effective() & (1 << CAP_NET_RAW) == 0 {
            return crate::not_run::not_run("this test needs CAP_NET_RAW to start with");
        }
        // SAFETY: each closure runs alone in a child.
        unsafe {
            // Read from outside: once confined it can't read the file in /proc itself, nor ask with capget, and a panic in the child
            // ended it with 0, as if nothing were left.
            let mut p = [0; 2];
            assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
            let pid = fork();
            if pid == 0 {
                let ok = enter(&dir).is_ok();
                libc::write(p[1], [ok as u8].as_ptr().cast(), 1);
                libc::sleep(10);
                _exit(0);
            }
            let mut b = [0u8];
            assert_eq!(libc::read(p[0], b.as_mut_ptr().cast(), 1), 1);
            let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
            kill(pid, SIGKILL);
            waitpid(pid, std::ptr::null_mut(), 0);
            libc::close(p[0]);
            libc::close(p[1]);
            assert_eq!(b[0], 1, "it was confined");
            let left = u64::from_str_radix(s.lines().find_map(|l| l.strip_prefix("CapEff:")).unwrap().trim(), 16).unwrap();
            assert_eq!(left, 0, "a capability is left");
            assert_eq!(child(&dir, || e(socket(AF_INET, SOCK_RAW, IPPROTO_ICMP).into())), -EPERM);
            assert_eq!(child(&dir, || e(socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6).into())), -EPERM);
            // SOCK_PACKET (10), the old kind of AF_PACKET, which also needs the capability.
            assert_eq!(child(&dir, || e(socket(AF_INET, 10, 0).into())), -EPERM);
            // What it needs is there: streams and datagrams, which may come with flags.
            assert_eq!(child(&dir, || e(socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0).into())), 0);
            // As the host answers outside: some have no IPv6.
            let v6 = || e(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0).into());
            assert_eq!(child(&dir, v6), forked(v6));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Of the internet a stream is TCP and a datagram UDP: the protocol 0 or the one of its kind. SCTP, MPTCP, ping (ICMP of
    /// datagrams, where `ping_group_range` lets it in) and UDP-Lite are more of the kernel to reach; each is refused as Linux refuses a
    /// protocol it doesn't have. A row proves something only where the host gives it outside: those are named.
    #[test]
    fn of_the_internet_only_tcp_and_udp() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-protocols-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        const MPTCP: i32 = 262;
        let refused = [
            ("SCTP", AF_INET, SOCK_STREAM, IPPROTO_SCTP),
            ("SCTP of IPv6", AF_INET6, SOCK_STREAM, IPPROTO_SCTP),
            ("MPTCP", AF_INET, SOCK_STREAM, MPTCP),
            ("MPTCP of IPv6", AF_INET6, SOCK_STREAM, MPTCP),
            ("ping", AF_INET, SOCK_DGRAM, IPPROTO_ICMP),
            ("ping of IPv6", AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6),
            ("UDP-Lite", AF_INET, SOCK_DGRAM, IPPROTO_UDPLITE),
            ("SCTP of datagrams", AF_INET, SOCK_DGRAM, IPPROTO_SCTP),
        ];
        let (mut given, mut wrong) = (vec![], vec![]);
        for (what, family, kind, proto) in refused {
            let make = move || {
                // SAFETY: a plain call.
                let s = unsafe { socket(family, kind | SOCK_CLOEXEC, proto) };
                e(s.into())
            };
            if forked(make) == 0 {
                given.push(what);
            }
            let got = child(&dir, make);
            if got != -EPROTONOSUPPORT {
                wrong.push((what, got));
            }
        }
        eprintln!("given by this host outside: {given:?}");
        assert!(wrong.is_empty(), "not refused as a protocol Linux doesn't have (-{EPROTONOSUPPORT}): {wrong:?}");
        // What it needs: 0, or the protocol of the kind.
        for (family, kind, proto) in
            [(AF_INET, SOCK_STREAM, 0), (AF_INET, SOCK_STREAM, IPPROTO_TCP), (AF_INET, SOCK_DGRAM, 0), (AF_INET, SOCK_DGRAM, IPPROTO_UDP)]
        {
            // SAFETY: a plain call.
            let make = move || e(unsafe { socket(family, kind | SOCK_CLOEXEC, proto) }.into());
            assert_eq!(child(&dir, make), 0, "{family} {kind} {proto}");
        }
        for (kind, proto) in [(SOCK_STREAM, IPPROTO_TCP), (SOCK_DGRAM, IPPROTO_UDP)] {
            // SAFETY: a plain call.
            let make = move || e(unsafe { socket(AF_INET6, kind | SOCK_CLOEXEC, proto) }.into());
            assert_eq!(child(&dir, make), forked(make), "IPv6 {kind} {proto}, as the host answers outside");
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// It needs `bind` for netlink. A port, even one where it can't listen, would be taken from a neighbour.
    #[test]
    fn no_port_is_taken() {
        // SAFETY: a version query without pointers.
        if unsafe { syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) } < 4 {
            return crate::not_run::not_run("Landlock knows ports from Linux 6.7 on");
        }
        let dir = std::env::temp_dir().join(format!("snowglob-net-ports-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: the address lives across the call and has the length given.
        let take = || unsafe {
            let mut a: sockaddr_in = std::mem::zeroed();
            a.sin_family = AF_INET as u16;
            e(bind(socket(AF_INET, SOCK_STREAM, 0), (&raw const a).cast(), size_of_val(&a) as u32) as c_long)
        };
        assert_eq!(forked(take), 0, "nothing is shown if it can't be done without the wall either");
        assert_eq!(child(&dir, take), -EACCES);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// What a broker that was taken over may still do to others of its user, and nothing more.
    #[test]
    fn others_are_left_alone() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-others-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let walls = || _ = enter(&dir).unwrap();
        let left = crate::others::left_open(&|f| forked(f), &[("broker", &walls)]);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(left, [""; 0]);
    }
    /// Those that it sets itself, and those that the C library sets when it looks for a name.
    #[test]
    fn a_socket_has_the_options_that_we_set_and_no_others() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-options-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let got = crate::others::options(&|f| forked(f), &|| _ = enter(&dir).unwrap());
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(got, [(0, 11), (1, 13), (1, 20), (1, 21), (6, 1), (41, 25), (41, 26)]);
    }
    #[test]
    fn files() {
        let dir = std::env::temp_dir().join(format!("snowglob-net-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.with_extension("other"), "x").unwrap();
        let inside = |d: &Path| {
            std::fs::write(d.join("a"), "1").is_ok()
                && std::fs::rename(d.join("a"), d.join("b")).is_ok()
                && std::fs::read(d.join("b")).is_ok()
                && std::fs::remove_file(d.join("b")).is_ok()
        };
        assert_eq!(child(&dir, || inside(&dir) as i32), -1);
        assert_eq!(child(&dir, || std::fs::read("/etc/hosts").is_ok() as i32), -1);
        // SAFETY: a version query without pointers.
        if unsafe { syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) } >= 1 {
            assert_eq!(child(&dir, || std::fs::read(dir.with_extension("other")).is_ok() as i32), 0);
            assert_eq!(child(&dir, || std::fs::write(dir.with_extension("other"), "y").is_ok() as i32), 0);
            assert_eq!(child(&dir, || std::fs::read_dir("/proc").is_ok() as i32), 0);
        } else {
            crate::not_run::not_run("this kernel has no Landlock");
        }
        std::fs::remove_file(dir.with_extension("other")).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
