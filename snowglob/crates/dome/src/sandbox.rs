//! Confines our own process, in case a bug lets a guest reach beyond its machine.
//!
//! Before any thread starts, the process gives up new privileges, restricts file access to its
//! data directory (Landlock, where the kernel has it) and installs a system call allowlist without
//! execve, ptrace, mount, bpf or io_uring. Threads that run guests then drop to a much smaller
//! list: memory management, futexes, clocks and I/O on descriptors they already have. They can
//! neither open files nor create sockets, nor map code or files. What only an attacker would try
//! kills the process; what a library may try by itself gets an error (`REFUSED`).
//! No thread can make memory that is writable and executable at once.
use std::cell::Cell;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::*};

use crate::walls::*;
use libc::*;

static ON: AtomicBool = AtomicBool::new(false);
thread_local!(static STRICT: Cell<bool> = const { Cell::new(false) });

const GUEST: &[c_long] = &[
    SYS_read,
    SYS_write,
    SYS_readv,
    SYS_writev,
    SYS_close,
    SYS_shutdown,
    SYS_sendto,
    SYS_recvfrom,
    SYS_accept4,
    SYS_getsockname,
    SYS_getpeername,
    SYS_epoll_ctl,
    SYS_epoll_pwait,
    SYS_futex,
    SYS_munmap,
    SYS_madvise,
    SYS_mremap,
    SYS_brk,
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
    SYS_ppoll,
    SYS_gettimeofday,
    SYS_getcpu,
    SYS_sysinfo,
];
/// For pages of large images, which are read when somebody first looks at them (`image::disk`): from files that are open already, and
/// `read` is allowed on those anyway.
#[cfg(feature = "native")]
const COLD: &[c_long] = &[SYS_pread64];
#[cfg(not(feature = "native"))]
const COLD: &[c_long] = &[];
const PROCESS: &[c_long] = &[
    SYS_openat,
    SYS_mkdirat,
    SYS_unlinkat,
    SYS_renameat,
    SYS_renameat2,
    SYS_linkat,
    SYS_fsync,
    SYS_fdatasync,
    SYS_fallocate,
    SYS_ftruncate,
    SYS_getdents64,
    SYS_fstat,
    SYS_newfstatat,
    SYS_statx,
    SYS_lseek,
    SYS_pread64,
    SYS_pwrite64,
    SYS_readlinkat,
    SYS_faccessat,
    SYS_faccessat2,
    SYS_getcwd,
    SYS_flock,
    SYS_statfs,
    SYS_fstatfs,
    SYS_accept,
    SYS_sendmsg,
    SYS_sendmmsg,
    SYS_recvmsg,
    SYS_eventfd2,
    SYS_epoll_create1,
    SYS_pipe2,
    SYS_dup,
    SYS_dup3,
    SYS_uname,
    SYS_sysinfo,
    SYS_seccomp,
    SYS_getuid,
    SYS_geteuid,
    SYS_getgid,
    SYS_getegid,
    SYS_getppid,
    SYS_set_tid_address,
    SYS_copy_file_range,
    SYS_fadvise64,
    SYS_rt_sigtimedwait,
    SYS_memfd_create,
    SYS_getrusage,
    SYS_setitimer,
];
/// A server makes connections, to get images, and listens at the ports of guests that are to be reached. The front does neither: it has its
/// listener from before.
const SERVER: &[c_long] = &[SYS_bind, SYS_listen, SYS_connect];
/// Calls that the C or Rust library may make by itself, with the error they get where they are not allowed.
/// They want to know something, and do without it: malloc and the thread library look at files in /proc
/// and /sys, a backtrace looks for the program's own file and directory, a thread names itself or its memory.
/// Refusing is as safe as killing here, since none of them has an effect outside the calling thread. What no
/// library does on such a thread (start programs or threads, make sockets or code, signal others) still kills.
const REFUSED: &[(c_long, i32)] = &[
    (SYS_openat, EACCES),
    (SYS_readlinkat, EACCES),
    (SYS_newfstatat, EACCES),
    (SYS_statx, EACCES),
    (SYS_faccessat, EACCES),
    (SYS_faccessat2, EACCES),
    (SYS_getcwd, EACCES),
    (SYS_fstat, EACCES),
    (SYS_lseek, ESPIPE),
    (SYS_getdents64, EACCES),
    (SYS_statfs, EACCES),
    (SYS_prctl, EINVAL),
    (SYS_prlimit64, EPERM),
    (SYS_uname, EPERM),
    (SYS_mincore, ENOMEM),
    (SYS_msync, EPERM),
    (SYS_getrusage, EPERM),
    (SYS_sched_getparam, EPERM),
    (SYS_sched_getscheduler, EPERM),
];
#[cfg(target_arch = "x86_64")]
const REFUSED_ARCH: &[(c_long, i32)] =
    &[(SYS_open, EACCES), (SYS_readlink, EACCES), (SYS_stat, EACCES), (SYS_lstat, EACCES), (SYS_access, EACCES)];
#[cfg(target_arch = "aarch64")]
const REFUSED_ARCH: &[(c_long, i32)] = &[];
/// What the front's threads that read from clients need beyond the list for guests: find a key in the
/// key files, get the link to a new worker, and pass a connection on.
const ROUTE: &[c_long] = &[SYS_openat, SYS_getdents64, SYS_fstat, SYS_newfstatat, SYS_statx, SYS_lseek, SYS_sendmsg, SYS_recvmsg];
#[cfg(target_arch = "x86_64")]
const GUEST_ARCH: &[c_long] = &[SYS_poll, SYS_epoll_wait, SYS_time];
/// The older names of calls in `ROUTE`, which musl uses: without them the static build knew no key of any tenant.
#[cfg(target_arch = "x86_64")]
const ROUTE_ARCH: &[c_long] = &[SYS_open, SYS_stat, SYS_lstat];
#[cfg(target_arch = "aarch64")]
const ROUTE_ARCH: &[c_long] = &[];
#[cfg(target_arch = "x86_64")]
const PROCESS_ARCH: &[c_long] =
    &[SYS_open, SYS_stat, SYS_lstat, SYS_access, SYS_mkdir, SYS_unlink, SYS_rmdir, SYS_rename, SYS_readlink, SYS_dup2, SYS_arch_prctl];
#[cfg(target_arch = "aarch64")]
const GUEST_ARCH: &[c_long] = &[];
#[cfg(target_arch = "aarch64")]
const PROCESS_ARCH: &[c_long] = &[];
/// What the C library's loader and a process of ours do before their own filter is up: map libraries, set limits, give up capabilities
/// (neither of the two calls for those can give any), put up Landlock and then the filter. Plain, without the conditions on arguments that
/// the filters of these processes put on the same calls: the inner filter decides there, and filters only ever narrow.
const BEFORE: &[c_long] = &[
    SYS_mmap,
    SYS_mprotect,
    SYS_prctl,
    SYS_prlimit64,
    SYS_landlock_create_ruleset,
    SYS_landlock_add_rule,
    SYS_landlock_restrict_self,
    SYS_socket,
    SYS_socketpair,
    SYS_fcntl,
    SYS_ioctl,
    SYS_getsockopt,
    SYS_setsockopt,
    SYS_tgkill,
    SYS_clock_gettime,
    SYS_clock_getres,
    SYS_clock_nanosleep,
    SYS_sched_getaffinity,
    SYS_setpriority,
    SYS_sched_getparam,
    SYS_sched_getscheduler,
    SYS_mincore,
    SYS_msync,
    SYS_capget,
    SYS_capset,
];
/// Starting a program: a copy of this process, a group of its own, the program, and the end of it. `clone` and `kill` have rules.
const START: &[c_long] = &[SYS_setpgid, SYS_execve, SYS_wait4, SYS_waitid];
/// What a broker does as root, before it becomes its own user: give that one its directory, go there, and change.
const BROKER: &[c_long] = &[SYS_fchownat, SYS_chdir, SYS_setgroups, SYS_setresgid, SYS_setresuid];
/// What else a server does before its filter is up, and its parent of confined processes for good (dome/stub/stub.c, `fence`).
const SERVERS: &[c_long] = &[SYS_fchmod, SYS_fchmodat, SYS_close_range, SYS_execveat, SYS_pidfd_send_signal];
#[cfg(target_arch = "x86_64")]
const START_ARCH: &[c_long] = &[SYS_fork];
#[cfg(target_arch = "x86_64")]
const BROKER_ARCH: &[c_long] = &[SYS_chown, SYS_lchown];
/// By `getpgrp`, `getuid` and `getppid`, which the lists above have, a confined process stops for its kernel (dome/stub/abi.h). An error
/// here would win over that.
#[cfg(target_arch = "x86_64")]
const SERVERS_ARCH: &[c_long] = &[SYS_chmod, SYS_getpgrp];
#[cfg(target_arch = "aarch64")]
const START_ARCH: &[c_long] = &[];
#[cfg(target_arch = "aarch64")]
const BROKER_ARCH: &[c_long] = &[];
#[cfg(target_arch = "aarch64")]
const SERVERS_ARCH: &[c_long] = &[];
/// What `clone` is asked for in a namespace of its own, where a process would have every capability.
const NAMESPACES: u32 = (CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET) as u32;
/// Processes and threads, and none in a namespace of its own.
const CLONES: [sock_filter; 4] = [load(arg(0)), has(NAMESPACES, 0, 1), ret(errno(EPERM)), ret(ALLOW)];
/// Threads alone, and of a namespace as above: a thread can ask for one of some kinds as well.
pub(crate) const THREADS: [sock_filter; 6] =
    [load(arg(0)), has(CLONE_THREAD as u32, 1, 0), ret(KILL), has(NAMESPACES, 0, 1), ret(errno(EPERM)), ret(ALLOW)];
/// Of the processes that start others: what all calls are that one of theirs needs until its own filter is up.
fn starts() -> impl Iterator<Item = c_long> {
    let lists = [START, START_ARCH, BEFORE, GUEST, GUEST_ARCH, PROCESS, PROCESS_ARCH, SERVER, NATIVE].into_iter().flatten().copied();
    lists.chain(REFUSED.iter().chain(REFUSED_ARCH).map(|(nr, _)| *nr))
}
/// The filter of the launcher of the broker, which lives under it with a narrower one of its own. What is not named ends the process.
fn launcher_filter() -> io::Result<()> {
    let mut f = Filter::default();
    f.on(SYS_clone, &CLONES);
    f.only(SYS_kill, 1, [SIGKILL as u32], KILL);
    f.refuse(&[(SYS_membarrier, ENOSYS), (SYS_clone3, ENOSYS)]);
    let mut lists = [BROKER, BROKER_ARCH, crate::broker::ALLOWED, crate::broker::ALLOWED_ARCH].into_iter().flatten().copied();
    once(starts().chain(&mut lists)).for_each(|nr| f.allow(&[nr]));
    f.install()
}
fn once(calls: impl Iterator<Item = c_long>) -> impl Iterator<Item = c_long> {
    calls.collect::<std::collections::BTreeSet<_>>().into_iter()
}
/// The filter of the starter of servers. All that serves a tenant lives under it, from a server before its own walls to the guests' code,
/// so what is not named gets an error and ends nobody: of what the confined processes ask, their own filter makes a signal, which wins.
fn servers_filter() -> io::Result<()> {
    let mut f = Outer::default();
    f.on(SYS_clone, &CLONES);
    f.on(SYS_kill, &[load(arg(1)), is(SIGKILL as u32, 1, 0), is(SIGTERM as u32, 0, 1), ret(ALLOW), ret(errno(EPERM))]);
    f.on(SYS_membarrier, &[ret(errno(ENOSYS))]);
    // At its start a server has a thread on each processor to compare their clocks, and gives guests that of the processor if they agree:
    // without this it works, and a guest stops for every look at the clock. Of the calling thread only.
    f.only(SYS_sched_setaffinity, 0, [0], errno(ENOSYS));
    starts().chain([BROKER, BROKER_ARCH, SERVERS, SERVERS_ARCH].into_iter().flatten().copied()).for_each(|nr| f.allow(&[nr]));
    [crate::broker::ALLOWED, crate::broker::ALLOWED_ARCH].iter().for_each(|l| f.allow(l));
    f.install(errno(ENOSYS))
}
/// What threads that run guests need for the native engine: to start confined processes through their parent. They let
/// them go on with the calls in `NATIVE_IOCTL`, and interrupt and end them by writing to pipes.
const NATIVE: &[c_long] = &[SYS_recvmsg];
/// SECCOMP_IOCTL_NOTIF_RECV, _SEND and _SET_FLAGS.
const NATIVE_IOCTL: &[u32] = &[0xc050_2100, 0xc018_2101, 0x4008_2104];

#[derive(Clone, Copy, PartialEq)]
enum Maps {
    /// Files too, but no code: `libraries` has loaded what we need.
    Files,
    /// Plain memory only.
    Plain,
}
/// What a descriptor may be asked for. F_SETOWN and F_SETSIG are not here: they make it send any signal to anybody.
const FCNTL: [i32; 6] = [F_DUPFD, F_GETFD, F_SETFD, F_GETFL, F_SETFL, F_DUPFD_CLOEXEC];
/// `own`: of a server, which may do what the native engine needs.
fn install(lists: &[&[c_long]], maps: Maps, own: bool) -> io::Result<()> {
    let mut f = Filter::default();
    let (w, x) = (PROT_WRITE as u32, PROT_EXEC as u32);
    #[cfg(target_arch = "x86_64")]
    let opens = [(SYS_openat, 2), (SYS_open, 1)];
    #[cfg(not(target_arch = "x86_64"))]
    let opens = [(SYS_openat, 2)];
    for (nr, flags) in opens {
        let flags = load(arg(flags));
        if lists.contains(&ROUTE) {
            // They look keys up, and somebody else writes them.
            f.on(nr, &[flags, has((O_ACCMODE | O_TRUNC | O_CREAT) as u32, 0, 1), ret(errno(EACCES)), ret(ALLOW)]);
        } else if lists.contains(&PROCESS) {
            // Opening may empty a file only together with the right to write, which Landlock then asks for. Before Linux 6.2 it does
            // not look at O_TRUNC. An access mode of 3 is neither, so it is refused as well.
            let writes = [and(O_ACCMODE as u32), is(O_WRONLY as u32, 2, 0), is(O_RDWR as u32, 1, 0)];
            let [a, b, c] = writes;
            f.on(nr, &[flags, has(O_TRUNC as u32, 0, 4), a, b, c, ret(errno(EACCES)), ret(ALLOW)]);
        }
    }
    lists.iter().for_each(|l| f.allow(l));
    if own {
        f.allow(NATIVE);
    }
    // musl asks for it with its first thread, and does without.
    f.refuse(&[(SYS_membarrier, ENOSYS)]);
    f.on(SYS_mprotect, &[load(arg(2)), has(x, 0, 1), ret(KILL), ret(ALLOW)]);
    f.on(
        SYS_mmap,
        &match maps {
            // An error for whoever loads a library late.
            Maps::Files => [load(arg(2)), has(x, 0, 3), has(w, 0, 1), ret(KILL), ret(errno(EACCES)), ret(ALLOW)],
            Maps::Plain => [load(arg(2)), has(x, 2, 0), load(arg(3)), has(MAP_ANONYMOUS as u32, 1, 0), ret(KILL), ret(ALLOW)],
        },
    );
    // SO_PEERPIDFD and SO_PASSPIDFD (Linux 6.5) give a descriptor of the process at the other end: for a server that is the front. No
    // call here uses one, but nobody needs it. The error is that of older kernels.
    for (nr, option) in [(SYS_getsockopt, 77), (SYS_setsockopt, 76)] {
        f.on(nr, &[load(arg(2)), is(option, 0, 1), ret(errno(ENOPROTOOPT)), ret(ALLOW)]);
    }
    // SAFETY: a plain call.
    f.only(SYS_tgkill, 0, [unsafe { getpid() } as u32], KILL);
    // Other processes of our user are other tenants' kernels, so what names a process names this one. That holds for questions too: the
    // clock of a process' CPU time, whose number is that of the process turned round, tells when a neighbour works. The C library asks
    // for the processors of a thread by its number, which we can't tell from others', and does without if there is no such call.
    for nr in [SYS_clock_gettime, SYS_clock_getres, SYS_clock_nanosleep] {
        f.on(nr, &[load(arg(0)), op(BPF_JMP | BPF_JGE | BPF_K, 0, 1, 16), ret(errno(EINVAL)), ret(ALLOW)]);
    }
    f.only(SYS_sched_getaffinity, 0, [0], errno(ENOSYS));
    let fcntls = FCNTL.map(|c| c as u32);
    if maps == Maps::Files {
        [SYS_sched_getparam, SYS_sched_getscheduler].iter().for_each(|nr| f.only(*nr, 0, [0], errno(EPERM)));
        // Of no use to the process; but its threads are to get an error for the first two (`REFUSED`), and the stricter filter wins.
        // Threads, not processes, and no namespaces. The flags of clone3 cannot be seen from here; without it libraries use clone.
        f.refuse(&[(SYS_mincore, ENOMEM), (SYS_msync, EPERM), (SYS_clone3, ENOSYS)]);
        f.on(SYS_clone, &THREADS);
        // No Unix sockets that could be connected to a name: other daemons listen there, and one of them may start containers. A
        // pair of streams stays connected to each other. Nothing here changes the rights of files either; Landlock sees neither.
        // The C library does without netlink, by which it would ask for our addresses, and through which much else can be asked.
        // Connections, and datagrams to ask for names; nothing raw.
        if own {
            socket_rules(&mut f, false, EAFNOSUPPORT);
        } else {
            f.refuse(&[(SYS_socket, EAFNOSUPPORT)]);
        }
        socketpair_rules(&mut f);
        // Names of threads, and what the next filter needs. Nothing takes back what was given up at the start, such as being seen by
        // others of our user; asking about that does no harm.
        let prctls = [PR_SET_NAME, PR_SET_NO_NEW_PRIVS, PR_GET_DUMPABLE, PR_GET_SECUREBITS];
        f.only(SYS_prctl, 0, prctls.map(|c| c as u32), errno(EINVAL));
        // Reading our own limits, and making our own threads slower.
        let own_limits = [load(arg(0)), is(0, 0, 5), load(arg(2)), is(0, 0, 3), load(arg(2) + 4), is(0, 0, 1), ret(ALLOW), ret(KILL)];
        f.on(SYS_prlimit64, &own_limits);
        // PRIO_PROCESS, a signed number in one C library and not in the other.
        let which = 0;
        f.on(SYS_setpriority, &[load(arg(0)), is(which, 0, 3), load(arg(1)), is(0, 0, 1), ret(ALLOW), ret(KILL)]);
        f.only(SYS_fcntl, 1, fcntls, KILL);
    } else if lists.contains(&ROUTE) {
        f.only(SYS_fcntl, 1, fcntls, KILL);
    } else {
        // Guest threads need only the validity check that debug builds of the standard library do before closing one.
        f.only(SYS_fcntl, 1, [F_GETFD as u32], KILL);
    }
    // Probes such as isatty get an error.
    f.only(SYS_ioctl, 1, [FIONBIO as u32].into_iter().chain(if own { NATIVE_IOCTL } else { &[] }.iter().copied()), errno(ENOTTY));
    if maps == Maps::Plain {
        f.refuse(REFUSED);
        f.refuse(REFUSED_ARCH);
    }
    f.install()
}

/// Shows that this thread has the filter for those who read what others send, if the process opted in. It can't go to another thread.
#[derive(Clone, Copy)]
pub struct Strict(std::marker::PhantomData<*const ()>);

/// Called by a thread before it runs its first guest or reads from its first client. Installs nothing unless the process opted in.
pub fn guest_thread() -> Strict {
    if ON.load(Relaxed) && !STRICT.replace(true) {
        install(&[GUEST, GUEST_ARCH, COLD], Maps::Plain, true).expect("cannot confine a guest thread");
    }
    Strict(std::marker::PhantomData)
}
/// The same for the front's threads that read from clients.
pub fn route_thread() -> Strict {
    if ON.load(Relaxed) && !STRICT.replace(true) {
        install(&[GUEST, GUEST_ARCH, ROUTE, ROUTE_ARCH], Maps::Plain, false).expect("cannot confine a thread");
    }
    Strict(std::marker::PhantomData)
}
/// Filters and file rules hold for the calling thread and what it starts, so there must be no other.
fn alone() -> io::Result<()> {
    let t = std::time::Instant::now();
    loop {
        // A list read only in part would say "alone" of threads it never saw.
        let names: Vec<String> = std::fs::read_dir("/proc/self/task")
            .and_then(|d| d.map(|t| t.map(|t| t.path())).collect::<io::Result<Vec<_>>>())
            .map_err(|e| io::Error::new(e.kind(), format!("/proc is needed to see that no thread stays unconfined: {e}")))?
            .into_iter()
            // A thread that ended after the list has no name any more.
            .map(|t| std::fs::read_to_string(t.join("comm")).unwrap_or_default().trim().to_string())
            .collect();
        if names.len() <= 1 {
            return Ok(());
        }
        // One that has just been joined may take a moment to disappear.
        if t.elapsed().as_millis() > 500 {
            return Err(io::Error::other(format!("threads already run and would stay unconfined: {}", names.join(", "))));
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
}

/// The first time the C library shrinks the heap of a thread other than the main one, it reads
/// /proc/sys/vm/overcommit_memory and remembers the answer. Make it do so while it still may.
#[cfg(target_env = "gnu")]
fn settle_malloc() -> io::Result<()> {
    let t = std::thread::Builder::new().name("heap".into()).spawn(|| {
        // Many blocks too small for a mapping of their own, together well above the trim threshold.
        let v: Vec<Vec<u8>> = (0..64).map(|_| Vec::with_capacity(64 << 10)).collect();
        drop(std::hint::black_box(v));
    })?;
    let _ = t.join();
    Ok(())
}

#[derive(Clone, Copy, PartialEq)]
pub enum Role {
    Server,
    /// Hands connections to servers.
    Front,
    /// Starts servers, which inherit what it has. So its filter is what all of them need, and refuses the rest with an error: confined
    /// processes of the native engine cannot live under a filter that kills. It reads from the front only, and keeps its capabilities:
    /// servers need them to give their broker a user of its own.
    Starter,
    /// Starts the broker, and another one if that ends; `user`: as a user of its own, which only root can give it.
    Launcher {
        user: bool,
    },
    /// Starts image helpers (`pull`). File rules here, and no capability; it installs a filter of its own afterwards, which is
    /// what its helpers need until theirs is up, and starting them.
    Helpers,
}
/// Of a server that root started. It is still the owner of root's files, but the filter knows no call that changes their rights, and
/// Landlock keeps it from opening them.
pub(crate) fn no_capabilities() -> io::Result<()> {
    only_capabilities(0, 0)
}
/// Of the launcher of a broker that gets a user of its own: to give that one its directory (CAP_CHOWN), to read the operator's rules and
/// keys, whoever's they are, and what the broker before wrote (CAP_DAC_READ_SEARCH), to become that user (CAP_SETGID, CAP_SETUID), and to
/// end a process of that user (CAP_KILL), which is all that the launcher does with them itself.
const LAUNCHER_KEEPS: u64 = 1 | 1 << 2 | LAUNCHER_USES | 1 << 6 | 1 << 7;
const LAUNCHER_USES: u64 = 1 << 5;
/// Give up every capability but `kept`, for good and for what is started, and of those have only `used` at work here. A program that root
/// starts has all of `kept` at work.
fn only_capabilities(kept: u64, used: u64) -> io::Result<()> {
    // The structures of version 3: a header of version and process, and twice 32 bits of effective, permitted and inheritable.
    let (head, mut data) = ([0x2008_0522u32, 0], [0u32; 6]);
    // SAFETY: both live across the calls and have the size of this version.
    unsafe {
        if syscall(SYS_capget, head.as_ptr(), data.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        // Where there is nothing to give up the calls may be forbidden, as under systemd's SystemCallFilter.
        if data == [0; 6] {
            return Ok(());
        }
        // Nothing comes back by starting a program, although the filter allows none: being root means nothing any more, and the set
        // that bounds what could come is empty. Only who may change these can; for others `no_new_privs` has to do.
        const SETPCAP: u32 = 1 << 8;
        if data[0] & SETPCAP != 0 {
            // NOROOT, NO_SETUID_FIXUP, no KEEP_CAPS, NO_CAP_AMBIENT_RAISE, each locked. Who starts something that is to have capabilities
            // as root and to lose them with that user goes without the first two.
            let bits: c_ulong = if kept == 0 { 0b1110_1111 } else { 0b1110_1010 };
            let bound = (0..64).take_while(|c| prctl(PR_CAPBSET_READ, *c as c_ulong, 0, 0, 0) >= 0).filter(|c| kept >> c & 1 == 0);
            if bound.map(|c| prctl(PR_CAPBSET_DROP, c as c_ulong, 0, 0, 0)).any(|r| r != 0) || prctl(PR_SET_SECUREBITS, bits, 0, 0, 0) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        let may = (data[1] as u64 | (data[4] as u64) << 32) & kept;
        let data = [(may & used) as u32, may as u32, 0, ((may & used) >> 32) as u32, (may >> 32) as u32, 0];
        if syscall(SYS_capset, head.as_ptr(), data.as_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
/// Confine the whole process. Fails if other threads exist. Returns whether Landlock is active.
/// What `shut_strays` did, for the start-up log.
#[derive(Default, Debug)]
pub struct Strays {
    /// Regular-file descriptors, inherited from before us and pointing outside our data, that we closed.
    pub closed: usize,
    /// Standard streams (0,1,2) that were a writable regular file outside our data (an operator's `snowglob serve > log`)
    /// and that we reopened append-only so a bug cannot overwrite earlier bytes. `ftruncate` still works on them (the
    /// allowlist keeps it for our own files), so this narrows, not closes, that one surface.
    pub appended: Vec<i32>,
    /// Standard streams we meant to reopen append-only but could not (the path was gone, or the open was refused); left
    /// as they were, and named so the operator can see it.
    pub left: Vec<i32>,
}
/// Before the lock: shut every descriptor we did not open ourselves, so one inherited across our start cannot be used to
/// reach a file the lock means to deny. Landlock governs only opens made *after* `restrict_self`, and our own allowlist
/// keeps `ftruncate`/`pwrite`/`fallocate` for our data, so a writable descriptor to a file outside the data directory,
/// handed to us by whoever started us, would otherwise stay fully writable under both walls. We keep 0, 1 and 2, the
/// descriptors of systemd socket activation (`LISTEN_FDS`), and anything that is not a plain file or that already points
/// inside a directory the lock will allow (sockets, pipes, the data directory's own files). Everything else that is a
/// regular file outside those directories we close; and a writable such file *on* 0, 1 or 2 — the ordinary
/// `snowglob serve > log` — we reopen append-only rather than refuse, because an operator's log is not an attack.
///
/// Only what the process was started with counts as inherited (`Started`, which the server takes from `Started::at_start`):
/// what it opened itself before the walls (the memory of its guests, a look at the host's memory) is its own, which Rust closes
/// when it is done with it. Closed here, the number is somebody else's after the next open, or a double close ends the process.
///
/// Call it once, in the real server's start, right before `process`. It is separate from `process` on purpose: a test
/// may hold an inherited descriptor deliberately, and `process` must leave it be.
pub fn shut_strays(keep: &[&Path], started: &Started) -> io::Result<Strays> {
    use std::os::unix::ffi::OsStrExt;
    let under = |p: &Path| keep.iter().any(|k| k.canonicalize().map(|k| p.starts_with(k)).unwrap_or(false));
    // The descriptors systemd's socket activation passed us: 3 .. 3+LISTEN_FDS, but only if LISTEN_PID is our own.
    let listen = (std::env::var("LISTEN_PID").ok().and_then(|v| v.parse::<i32>().ok()) == Some(std::process::id() as i32))
        .then(|| std::env::var("LISTEN_FDS").ok().and_then(|v| v.parse::<i32>().ok()))
        .flatten()
        .unwrap_or(0);
    let mut out = Strays::default();
    // The directory handle we read must not be closed under us, so gather first, act after.
    let mut fds = own_descriptors()?;
    fds.sort_unstable();
    for fd in fds {
        if (3..3 + listen).contains(&fd) {
            continue; // Passed to us by systemd's socket activation.
        }
        // Its kind and, for a regular file, where it points. SAFETY: a valid descriptor number from /proc/self/fd.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(fd, &mut st) } != 0 || st.st_mode & S_IFMT != S_IFREG {
            continue; // Gone, or not a plain file: sockets, pipes, directories and devices are left as they are.
        }
        if fd >= 3 && !started.had(fd, &st) {
            continue; // Opened by us, after the start: ours.
        }
        let link = std::fs::read_link(format!("/proc/self/fd/{fd}")).unwrap_or_default();
        if under(&link) {
            continue; // Our data directory's own files stay.
        }
        if fd >= 3 {
            // SAFETY: closing a descriptor we are about to stop using.
            unsafe { libc::close(fd) };
            out.closed += 1;
            continue;
        }
        // 0, 1 or 2 and a regular file outside our data. Read-only (a redirected stdin) is no danger; a writable one we
        // reopen append-only so a bug cannot seek back over what is already there.
        // SAFETY: a plain fcntl on an open descriptor.
        let fl = unsafe { libc::fcntl(fd, F_GETFL) };
        if fl < 0 || fl & O_ACCMODE == O_RDONLY {
            continue;
        }
        let c = std::ffi::CString::new(link.as_os_str().as_bytes()).ok();
        // SAFETY: a valid path, and dup2 onto a standard-stream number we own.
        let ok = c.as_ref().is_some_and(|c| unsafe {
            let n = libc::open(c.as_ptr(), O_WRONLY | O_APPEND);
            if n < 0 {
                return false;
            }
            let r = libc::dup2(n, fd);
            libc::close(n);
            r >= 0
        });
        if ok {
            out.appended.push(fd);
        } else {
            out.left.push(fd);
        }
    }
    Ok(out)
}
/// The numbers in /proc/self/fd, the directory's own among them. An error of any read is an error: a list read in part would leave
/// what it didn't see open behind the walls.
fn own_descriptors() -> io::Result<Vec<i32>> {
    let mut fds = vec![];
    for e in std::fs::read_dir("/proc/self/fd")? {
        if let Some(fd) = e?.file_name().to_str().and_then(|n| n.parse().ok()) {
            fds.push(fd);
        }
    }
    Ok(fds)
}
/// The regular files that a process had open at one moment: each by its number and by the file it was then, so that a number that
/// was closed and taken again by another file doesn't count.
#[derive(Debug, Default)]
pub struct Started(Vec<(i32, u64, u64)>);
impl Started {
    /// What is open now.
    pub fn now() -> io::Result<Started> {
        let mut out = vec![];
        for fd in own_descriptors()? {
            // SAFETY: fstat of a number into a buffer of ours; one that is gone (the directory just read) fails.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            if unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_mode & S_IFMT == S_IFREG {
                out.push((fd, st.st_dev, st.st_ino));
            }
        }
        Ok(Started(out))
    }
    /// What this process was started with: noted before `main` (`NOTE_START`), before anything of ours is open, in every program
    /// that links this, so none can forget it.
    pub fn at_start() -> io::Result<&'static Started> {
        match AT_START.get() {
            Some(Ok(s)) => Ok(s),
            Some(Err(e)) => Err(io::Error::new(e.kind(), format!("the descriptors at the start: {e}"))),
            None => Err(io::Error::other("the descriptors at the start were not noted")),
        }
    }
    fn had(&self, fd: i32, st: &libc::stat) -> bool {
        self.0.contains(&(fd, st.st_dev, st.st_ino))
    }
}
static AT_START: std::sync::OnceLock<io::Result<Started>> = std::sync::OnceLock::new();
extern "C" fn note_start() {
    // The control of a test (PK_NOSTARTNOTE=1): no note, as in a program that this doesn't run in.
    if snowglob_flake::switch("PK_NOSTARTNOTE").is_ok() {
        return;
    }
    let _ = AT_START.set(Started::now());
}
/// Run by the loader before `main`, as the C library's constructors are.
#[used]
#[link_section = ".init_array"]
static NOTE_START: extern "C" fn() = note_start;
/// What name resolution, TLS roots, the C library and we read of the host. Of /proc nothing about other processes. The starter hands its rules on to servers, and each of those closes the rest.
pub fn host_files(role: Role) -> Vec<&'static Path> {
    let of_proc: &[&str] = match role {
        // A rule for `/proc/self` would be one for the starter's own number, and what it starts has others.
        Role::Starter | Role::Launcher { .. } | Role::Helpers => &["/proc"],
        _ => &["/proc/self", "/proc/sys", "/proc/meminfo", "/proc/stat", "/proc/cpuinfo", "/proc/loadavg"],
    };
    let rest: &[&str] = &["/etc", "/usr", "/lib", "/lib64", "/sys", "/dev/null", "/run/systemd/resolve"];
    rest.iter().chain(of_proc).map(Path::new).collect()
}
pub fn process(role: Role, writable: &[&Path], readable: &[&Path]) -> io::Result<bool> {
    process_and(role, writable, readable, &[])
}
fn setup_call(r: c_int) -> io::Result<()> {
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}
/// `run` are programs that may be started as well; what is started may not start others.
pub fn process_and(role: Role, writable: &[&Path], readable: &[&Path], run: &[&Path]) -> io::Result<bool> {
    // SAFETY: plain prctl calls.
    unsafe {
        setup_call(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
        // No core dumps with guest data and no ptrace by same-user processes.
        setup_call(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))?;
        // Some C library versions read the number of processors from /sys to size this when a thread
        // first allocates, which guest threads may not do.
        #[cfg(target_env = "gnu")]
        mallopt(M_ARENA_MAX, 32);
    }
    #[cfg(target_env = "gnu")]
    settle_malloc()?;
    if role == Role::Server {
        libraries();
    }
    alone()?;
    // Everything except executing.
    let mut files: Vec<_> = writable.iter().map(|p| (*p, CHANGE)).collect();
    files.extend(readable.iter().map(|p| (*p, READ)));
    files.extend(run.iter().map(|p| (*p, READ | EXECUTE)));
    // Servers listen at ports and reach some, for services and images. Who only hands on connections that come to it does neither.
    let front = role == Role::Front;
    // Who starts others has their signals, and its own, for them alone (from Landlock 6 on; its filter knows `kill`). A server and the front
    // have that from `only_our_own`, which the parent of the confined processes needs as well.
    let starter = matches!(role, Role::Starter | Role::Launcher { .. } | Role::Helpers);
    let ll = Lock { files: Some(&files), listen: front, connect: front, others: starter }.close()? > 0;
    // The starter of image helpers gives up root after its rules, which it can open only as root where the data directory lies
    // in one that others may not enter (`pull::starter`).
    match role {
        Role::Starter | Role::Helpers => {}
        // SAFETY: a plain query.
        Role::Launcher { user: true } if unsafe { geteuid() } == 0 => only_capabilities(LAUNCHER_KEEPS, LAUNCHER_USES)?,
        _ => no_capabilities()?,
    }
    match role {
        Role::Server => install(&[GUEST, PROCESS, SERVER, GUEST_ARCH, PROCESS_ARCH], Maps::Files, true)?,
        Role::Front => install(&[GUEST, PROCESS, GUEST_ARCH, PROCESS_ARCH], Maps::Files, false)?,
        Role::Starter => servers_filter()?,
        Role::Launcher { .. } => launcher_filter()?,
        Role::Helpers => {}
    }
    ON.store(true, Relaxed);
    Ok(ll)
}

/// Keep the signals of this process, and its connections to sockets that have a name but no file, to itself and what it starts
/// from now on. The filter allows no call that names another process; this is the wall behind it, for the other tenants' kernels run
/// as the same user. Landlock can do this from version 6 (Linux 6.12); before, `snowglob check` says so, and
/// so does `serve --multi` when it starts. Call it before the parent of the confined processes starts: Landlock takes older ones for strangers.
/// It takes nothing else away, files included. `Ok(false)` is the documented host-before-ABI-6 limitation; `Err` is a failed policy.
pub fn only_our_own() -> io::Result<bool> {
    if version()? < 6 {
        return Ok(false);
    }
    Ok(Lock { others: true, ..Lock::default() }.close()? >= 6)
}

pub mod pull {
    //! The walls of image helpers and of the process that starts them; crates/base-server/src/pull.rs starts them and talks to them.
    //!
    //! A server that has confined itself cannot start a program: `execve` is not in its allowlist
    //! and ends the process. So one more process is forked before that, as the front forks its
    //! starter, and it may do one thing: start `/proc/self/exe pull-helper` for one image, with no
    //! arguments and no environment, and answer with the link to it (`spawn_one`).
    //!
    //! No new hole is opened by it: the program, its argument and its environment are constants, so
    //! no text a client can influence ever becomes a command. What the server gains is "start this
    //! one program", which is what the front's starter already is for its workers.
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::os::unix::process::CommandExt;
    use std::path::PathBuf;

    /// Making a directory: `snowglob_net::walls` has no name for this right, and the blob cache makes
    /// the directory of each algorithm by itself.
    const MAKE_DIR: u64 = 1 << 7;

    /// The argument that makes this program the helper. It takes no other.
    pub const COMMAND: &str = "pull-helper";

    /// Who the starter and its helpers are when the server is root: the user and the group that the kernel calls overflow, which
    /// own nothing. Root without capabilities still owns root's files, and the helper may read in `/etc` (a review of pull request
    /// 101, A). Another service of the host that runs as this user can reach what the helper writes.
    pub const NOBODY: u32 = 65534;

    /// Make the directories a helper writes in its own as well as the server's. A server that is not root and its helpers are one
    /// user, and nobody else may look in (0700). For root they belong to root and the group [`NOBODY`], with the group's files
    /// (02770): the helper runs as [`NOBODY`], and the server, root without capabilities, is their owner. The directory of each
    /// algorithm of the cache is made here, so that the server may empty it. Call it while this process may still change owners.
    pub fn share(dirs: &[&Path]) -> io::Result<()> {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: a plain query.
        let root = unsafe { libc::geteuid() } == 0;
        for d in dirs {
            std::fs::create_dir_all(d)?;
            if root {
                std::os::unix::fs::chown(d, Some(0), Some(NOBODY))?;
            }
            std::fs::set_permissions(d, std::fs::Permissions::from_mode(if root { 0o2770 } else { 0o700 }))?;
        }
        Ok(())
    }

    /// Give up root for good: the set that bounds what could come back, every group, and the user, which takes the capabilities
    /// with it. Nothing happens for a process that is not root; `no_capabilities` takes what such a one may hold.
    fn lose_root() -> io::Result<()> {
        // SAFETY: plain calls on this process' own credentials.
        unsafe {
            if libc::geteuid() != 0 {
                return Ok(());
            }
            let bound = (0..64).take_while(|c| prctl(PR_CAPBSET_READ, *c as c_ulong, 0, 0, 0) >= 0);
            if bound.map(|c| prctl(PR_CAPBSET_DROP, c as c_ulong, 0, 0, 0)).any(|r| r != 0) {
                return Err(io::Error::last_os_error());
            }
            if prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL as c_ulong, 0, 0, 0) != 0
                || setgroups(0, std::ptr::null()) != 0
                || setresgid(NOBODY, NOBODY, NOBODY) != 0
                || setresuid(NOBODY, NOBODY, NOBODY) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if getuid() != NOBODY || geteuid() != NOBODY || getgid() != NOBODY || getegid() != NOBODY {
                return Err(io::Error::other("root could not be given up"));
            }
        }
        Ok(())
    }

    /// End with the process that started us: the signal is sent when it is gone, and if it is gone already we end now.
    fn die_with(parent: i32) -> io::Result<()> {
        // SAFETY: plain calls.
        unsafe {
            setup_call(prctl(PR_SET_PDEATHSIG, SIGKILL as c_ulong, 0, 0, 0))?;
            if getppid() != parent {
                libc::_exit(0);
            }
        }
        Ok(())
    }

    /// The rest of the walls of the process that starts image helpers, after `process(Role::Helpers, ..)` (crates/base-server/src/pull.rs
    /// `starter`). What it returns is what `spawn_one` needs, and nothing else makes one: no helper is started by a starter whose
    /// walls are not all up.
    pub fn confine_starter(unpack: &Path, program: &Path, server: i32) -> io::Result<Places> {
        let data = unpack.parent();
        let (blobs, images) = (data.map(|d| d.join("blobs")), data.map(|d| d.join("images")));
        // The places of a pull and the program, held open while this may still reach them: a data directory of root lies in
        // /root, which the user that we become may not enter. A helper is given them as descriptors and the program is started
        // through its own (`spawn_one`); a path through /proc/self/fd asks nothing of the directories above.
        let places = Places {
            dirs: [Some(unpack), blobs.as_deref(), images.as_deref()].map(|d| d.and_then(|d| held(d, true))),
            program: held(program, false).ok_or_else(|| io::Error::other(format!("cannot open {}", program.display())))?,
        };
        // Its rights are what starting helpers needs and no more (issue 96, F13, for this starter; a review of pull request
        // 101, A): no capability, not root, and a filter.
        lose_root()?;
        no_capabilities()?;
        die_with(server)?;
        starter_filter()?;
        Ok(places)
    }

    /// What the starter may do: what a helper does until its own filter is up (that of a confined server, below), and start and
    /// end helpers. Plain, without the conditions on arguments that the helper's own filter puts on the same calls: the inner
    /// filter decides there, and filters only ever narrow. What is not named ends the process.
    fn starter_filter() -> io::Result<()> {
        let mut f = Filter::default();
        // Starting one is a copy of this process, a group of its own, the signal for when we end, the link on 3, the program; and ending it.
        f.on(SYS_clone, &CLONES);
        f.only(SYS_kill, 1, [SIGKILL as u32], KILL);
        f.refuse(&[(SYS_membarrier, ENOSYS), (SYS_clone3, ENOSYS)]);
        once(starts()).for_each(|nr| f.allow(&[nr]));
        f.install()
    }

    /// One helper: this program, with no arguments and an empty environment, and the link on
    /// descriptor 3, as the front gives its workers.
    pub fn spawn_one(places: &Places) -> io::Result<(UnixStream, i32)> {
        let (ours, theirs) = UnixStream::pair()?;
        // Above the numbers it goes to, so that putting one in place takes no other away.
        let theirs = high(theirs.into())?;
        let fd = theirs.as_raw_fd();
        let dirs = places.dirs.each_ref().map(|d| d.as_ref().map_or(-1, |d| d.as_raw_fd()));
        // SAFETY: a plain call; the link must not be inherited by what we start.
        unsafe { setup_call(libc::fcntl(ours.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC))? };
        let mut c = std::process::Command::new(format!("/proc/self/fd/{}", places.program.as_raw_fd()));
        c.arg(COMMAND);
        // The environment of the server may hold keys of a registry or of the server itself.
        c.env_clear();
        // A group of its own, which `end` ends whole; it may neither leave it nor start another process (its filter).
        c.process_group(0);
        // SAFETY: a plain query.
        let me = unsafe { libc::getpid() };
        // SAFETY: only async-signal-safe calls between fork and exec.
        unsafe {
            c.pre_exec(move || {
                // It ends when we do, and we when the server does.
                setup_call(libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong, 0, 0, 0))?;
                if libc::getppid() != me {
                    return Err(io::Error::other("the starter is gone"));
                }
                // The places on 4, 5 and 6, which the helper uses in place of their paths (`helper_main`).
                let mut r = libc::dup2(fd, 3);
                for (f, t) in dirs.iter().zip(PLACES) {
                    if *f >= 0 && r >= 0 {
                        r = libc::dup2(*f, t);
                    }
                }
                if r < 0 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let child = c.stdin(std::process::Stdio::null()).spawn()?;
        drop(theirs);
        Ok((ours, child.id() as i32))
    }

    /// Where a helper finds the unpack directory, the blob cache and the loaded images, if the starter could open them.
    const PLACES: [RawFd; 3] = [4, 5, 6];

    /// What the starter holds open for its helpers.
    pub struct Places {
        dirs: [Option<std::os::fd::OwnedFd>; 3],
        program: std::os::fd::OwnedFd,
    }

    /// A directory or the program, as a descriptor that names it and reads nothing, above the numbers a helper is given.
    fn held(p: &Path, dir: bool) -> Option<std::os::fd::OwnedFd> {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = libc::O_PATH | libc::O_CLOEXEC | if dir { libc::O_DIRECTORY } else { 0 };
        let f = std::fs::OpenOptions::new().read(true).custom_flags(flags).open(p).ok()?;
        high(f.into()).ok()
    }

    fn high(fd: std::os::fd::OwnedFd) -> io::Result<std::os::fd::OwnedFd> {
        // SAFETY: a valid descriptor; the copy is new and ours.
        let n = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: as above.
        Ok(unsafe { std::os::fd::OwnedFd::from_raw_fd(n) })
    }

    /// The places the starter gave this helper, to use in place of the paths of the request: the unpack directory, the blob cache
    /// and the loaded images, each reached without the directories above it, or nothing where the starter could not open one.
    pub fn given() -> [Option<PathBuf>; 3] {
        PLACES.map(|fd| {
            // SAFETY: a plain query on a number that may be no descriptor at all.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            (unsafe { libc::fstat(fd, &mut st) } == 0 && st.st_mode & libc::S_IFMT == libc::S_IFDIR)
                .then(|| PathBuf::from(format!("/proc/self/fd/{fd}")))
        })
    }

    /// End a helper and everything of it: its group first, then itself, then wait for it. Returns how it ended. Call it only for a
    /// child that has not been waited for, so that its number and that of its group are still its own.
    pub fn end(pid: i32) -> i32 {
        // SAFETY: our own child, which we have not waited for: its number is still its own, and so is its group.
        unsafe {
            if snowglob_flake::switch("SNOWGLOB_PULL_OUTLIVE").is_err() {
                libc::kill(-pid, libc::SIGKILL);
            }
            libc::kill(pid, libc::SIGKILL);
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            st
        }
    }

    /// Close every descriptor but these. Landlock and the filter of the server hold for files that
    /// are opened later; what a process inherited is not touched by either, so a helper must not
    /// start from a copy of the server's own.
    pub fn close_all_but(keep: &[RawFd]) -> io::Result<()> {
        let dir = unsafe { libc::opendir(c"/proc/self/fd".as_ptr()) };
        if dir.is_null() {
            return Err(io::Error::last_os_error());
        }
        let directory = unsafe { libc::dirfd(dir) };
        if directory < 0 {
            let e = io::Error::last_os_error();
            unsafe { libc::closedir(dir) };
            return Err(e);
        }
        let mut fds = Vec::new();
        let read_error = loop {
            unsafe { *libc::__errno_location() = 0 };
            let entry = unsafe { libc::readdir(dir) };
            if entry.is_null() {
                let e = io::Error::last_os_error();
                break (e.raw_os_error() != Some(0)).then_some(e);
            }
            let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
            let Ok(name) = std::str::from_utf8(name) else { continue };
            let Ok(fd) = name.parse::<RawFd>() else { continue };
            fds.push(fd);
        };
        if let Some(e) = read_error {
            unsafe { libc::closedir(dir) };
            return Err(e);
        }
        let close_error = if unsafe { libc::closedir(dir) } != 0 { Some(io::Error::last_os_error()) } else { None };
        for fd in fds {
            if fd != directory && !keep.contains(&fd) {
                // SAFETY: a descriptor of this process that we do not use again.
                unsafe { libc::close(fd) };
            }
        }
        if let Some(e) = close_error {
            Err(e)
        } else {
            Ok(())
        }
    }

    /// What a helper is limited to, besides the walls: processor time and the bytes it may write.
    /// Backstops of the limits that the pull itself checks, so that a bug cannot take the machine;
    /// each shows in the server's message as the limit whose backstop it was.
    ///
    /// Neither memory nor bytes on disk are bounded here, though a helper should be bounded in
    /// both. The frames of `snowglob_flake` reserve 512 GiB: an `RLIMIT_AS` below that makes the arena
    /// smaller and says so on every pull, one above it takes the second reservation away and the
    /// helper panics; and the same arena truncates a memfd to 512 GiB, so an `RLIMIT_FSIZE` kills the
    /// helper with SIGXFSZ before it writes a byte of the image (measured, both). What bounds the
    /// memory and the disk of one image is the code that uses them: `max_unpacked_bytes`,
    /// `max_entries`, `max_bytes` and the free space that the sink asks for before it writes, each
    /// with an error that names it.
    pub struct Limits {
        pub cpu_seconds: u64,
    }

    /// Confine the helper, in its own process, before it opens a file or reaches a registry. Returns
    /// whether the kernel has Landlock. Fails if other threads run, which would stay unconfined.
    ///
    /// The walls: no capability and, for a server that is root, not root (`lose_root`); no program (no
    /// `EXECUTE` right anywhere, and no `execve` in the filter); no file of the server or of another
    /// tenant (only these paths); no listening (Landlock ABI 4); no signals to others (ABI 6); and the
    /// filter of a confined server, under which servers pulled images in their own process before:
    /// threads but no other process, so that nothing of a helper outlives it (a review of pull request
    /// 101, A and B1).
    pub fn confine_helper(unpack: &Path, cache: Option<&Path>, images: Option<&Path>, limits: &Limits) -> io::Result<bool> {
        lose_root()?;
        no_capabilities()?;
        // SAFETY: plain prctl and setrlimit calls; each structure is valid for its call.
        unsafe {
            setup_call(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0))?;
            // No core dump of a process that holds a login, and no ptrace by others of our user. After
            // the change of user, which sets it back.
            setup_call(prctl(PR_SET_DUMPABLE, 0, 0, 0, 0))?;
            let core = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            setup_call(libc::setrlimit(libc::RLIMIT_CORE, &core))?;
            let cpu = libc::rlimit { rlim_cur: limits.cpu_seconds, rlim_max: limits.cpu_seconds };
            setup_call(libc::setrlimit(libc::RLIMIT_CPU, &cpu))?;
        }
        // The C library loads a library for each way of finding a name when it first goes that way,
        // and the walls let no code in.
        libraries();
        // `READ` is not here for reading anybody's pages: the kernel asks for `READ_FILE` as well
        // when a file is made with `O_EXCL`, and without it the helper cannot make its own file at
        // all (measured, Linux 6.18). `READ_DIR` comes with it and shows it nothing new.
        let mut files: Vec<(&Path, u64)> = vec![(unpack, READ | WRITE_FILE | MAKE_FILE)];
        // The cache is written, emptied and renamed into, by name, and it makes the directory of
        // each algorithm by itself.
        if let Some(c) = cache {
            files.push((c, READ | WRITE_FILE | MAKE_FILE | MAKE_DIR | REMOVE_FILE | TRUNCATE));
        }
        if let Some(i) = images {
            files.push((i, READ));
        }
        let host: Vec<&Path> = host_files(Role::Server).into_iter().map(Path::new).collect();
        files.extend(host.into_iter().map(|p| (p, READ)));
        std::fs::metadata(unpack)?;
        // What it gives up: listening at a port (ABI 4), signals and sockets of others (ABI 6). What
        // it keeps: reaching the registry, which is the one thing a pull needs. `Lock` names the
        // rights that are taken away, so `listen` and `others` are true and `connect` is not.
        let version = Lock { files: Some(&files), listen: true, connect: false, others: true }.close()?;
        alone()?;
        // The control of review4_outlives takes this away, in a build for tests only.
        if snowglob_flake::switch("SNOWGLOB_PULL_OUTLIVE").is_err() {
            install(&[GUEST, PROCESS, SERVER, GUEST_ARCH, PROCESS_ARCH], Maps::Files, true)?;
        }
        Ok(version > 0)
    }
}

#[cfg(test)]
use crate::others;
#[cfg(test)]
mod tests {
    use super::*;
    /// Run the calling test again in a process where no other test runs; true there. A copy made by `fork` has only the thread that
    /// made it, but the locks as they were: if another test is just starting a thread, the copy waits for the standard library's lock forever.
    /// The C library, too, remembers per process what it read, and other tests make it read.
    fn alone_here(name: &str) -> bool {
        const ALONE: &str = "SNOWGLOB_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("sandbox::tests::{name}"), "--nocapture", "--test-threads=1"]);
        c.env(ALONE, "1");
        let what = format!("the alone run of sandbox::tests::{name}");
        let o = crate::testwait::run_with_deadline(&mut c, &what, crate::testwait::DEADLINE);
        assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stdout).contains("1 passed"));
        false
    }
    /// The one other thread that may exist is the harness's own, once it sleeps until the test is over.
    fn nobody_else_works() {
        // SAFETY: a plain call.
        let me = unsafe { gettid() }.to_string();
        let others = || std::fs::read_dir("/proc/self/task").unwrap().flatten().filter(|t| *t.file_name() != *me).collect::<Vec<_>>();
        let t = std::time::Instant::now();
        loop {
            let all = others();
            assert!(all.len() < 2, "a copy of this process may wait forever for a lock: {} other threads", all.len());
            let state = |t: &std::fs::DirEntry| std::fs::read_to_string(t.path().join("stat"));
            let asleep = |t: &std::fs::DirEntry| state(t).is_ok_and(|s| s.rsplit(") ").next().unwrap().starts_with('S'));
            if all.iter().all(asleep) {
                return;
            }
            assert!(t.elapsed().as_secs() < 60, "the harness does not come to rest");
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }
    const PANICKED: i32 = 99;
    /// Runs `f` in a forked child; returns the signal that ended it, or its exit code negated.
    fn child(f: impl FnOnce() -> i32) -> i32 {
        nobody_else_works();
        // SAFETY: there is no thread at work whose locks the child could need.
        unsafe {
            let pid = fork();
            if pid == 0 {
                // One that hangs ends with SIGALRM; one that panics must not go on as a second test program that ends well.
                alarm(300);
                _exit(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(PANICKED));
            }
            let st = crate::testwait::wait_pid(pid, "the child of a sandbox test", crate::testwait::DEADLINE);
            if WIFSIGNALED(st) {
                WTERMSIG(st)
            } else {
                -WEXITSTATUS(st)
            }
        }
    }
    #[test]
    fn a_panic_in_a_child_is_seen() {
        if alone_here("a_panic_in_a_child_is_seen") {
            assert_eq!(child(|| panic!("on purpose")), -PANICKED);
        }
    }
    /// A thread that may do little is also under the filter of its process, and of the two the stricter wins. So whatever is to get an
    /// error there must not be a violation here.
    #[test]
    fn what_is_refused_ends_nobody() {
        if !alone_here("what_is_refused_ends_nobody") {
            return;
        }
        let guest = || {
            process(Role::Server, &[], &[]).unwrap();
            guest_thread();
        };
        let front = || {
            process(Role::Front, &[], &[]).unwrap();
            route_thread();
        };
        let mut ended = vec![];
        for &(nr, e) in REFUSED.iter().chain(REFUSED_ARCH) {
            // SAFETY: nothing is done: they are refused, or there is nothing at address 0.
            let call = || unsafe { (syscall(nr, 0, 0, 0, 0, 0, 0) != -1 || *__errno_location() != e) as i32 };
            // The front's threads may make some of them.
            let (g, f) = (
                child(|| {
                    guest();
                    call()
                }),
                child(|| {
                    front();
                    call();
                    0
                }),
            );
            if (g, f) != (0, 0) {
                ended.push((nr, g, f));
            }
        }
        assert!(ended.is_empty(), "call, how a thread that runs guests ended (31: SIGSYS), and one of the front: {ended:?}");
        assert_eq!(
            child(|| {
                guest();
                unsafe { syscall(SYS_mkdirat, 0, 0, 0) as i32 }
            }),
            SIGSYS,
            "the control: others do end it"
        );
    }

    /// What an image helper may do once it has confined itself, in one line each: write the page
    /// file it was told to write, reach the registry, and nothing else — no other file of the server
    /// or of another tenant, no program, no port, no signal, no socket of another process.
    ///
    /// Every line is also the control of the next: without the walls the same call works, so what is
    /// shown is that the wall does it, and not a call that fails on its own.
    #[test]
    fn the_image_helper_keeps_to_its_own() {
        // Alone: it forks children, and no other test of the process may hold a lock they need.
        if !alone_here("the_image_helper_keeps_to_its_own") {
            return;
        }
        // Under /tmp directly, not `temp_dir()`: the helper runs as NOBODY and must traverse every parent. A TMPDIR under
        // a directory only root may enter (mode 0700) would keep it out before any wall is tested.
        let dir = Path::new("/tmp").join(format!("snowglob-helper-walls-{}", std::process::id()));
        let unpack = dir.join("unpack");
        let other = dir.join("other");
        std::fs::create_dir_all(&unpack).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("x"), b"another tenant's").unwrap();
        // As the starter makes it: where this is root, the helper is not, and may write here all the same.
        super::pull::share(&[&unpack]).unwrap();
        // A port that somebody else holds: a helper may not take one and may reach one.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = held.local_addr().unwrap().port();

        // SAFETY: each closure runs alone in a child, and ends without returning to the harness.
        let walled = |u: std::path::PathBuf, o: std::path::PathBuf, f: fn(&Path, &Path, u16) -> i32| child(move || f(&u, &o, port));
        let free = |f: fn(&Path, &Path, u16) -> i32| {
            let (u, o) = (unpack.clone(), other.clone());
            child(move || f(&u, &o, port))
        };

        // Its own page file: the one thing it writes.
        let page = |u: &Path, _: &Path, _: u16| -> i32 {
            _ = super::pull::confine_helper(u, None, None, &super::pull::Limits { cpu_seconds: 60 });
            (std::fs::File::options().read(true).write(true).create_new(true).open(u.join("a")).is_err()) as i32
        };
        assert_eq!(walled(unpack.clone(), other.clone(), page), -0, "the page file");
        // A file of another tenant, and of the server: out of reach.
        let theirs = |u: &Path, o: &Path, _: u16| -> i32 {
            _ = super::pull::confine_helper(u, None, None, &super::pull::Limits { cpu_seconds: 60 });
            (std::fs::read(o.join("x")).is_ok() || std::fs::read("/etc/hostname").is_err()) as i32
        };
        assert_eq!(walled(unpack.clone(), other.clone(), theirs), 0, "another tenant's file is reached");
        // What the helper may do before its own walls, which is the window in which it reads the
        // request — text from the server, but a place where a fault would be least noticed. The
        // starter is given the three places a pull works in and not the data directory, and a
        // session of another tenant beside them in it is out of reach. With the whole data directory
        // as the starter wrote it first, the same read succeeds, which is the control.
        let sessions = dir.join("sessions");
        std::fs::create_dir_all(&sessions).unwrap();
        std::fs::write(sessions.join("x"), b"a session of another tenant").unwrap();
        let before_its_walls = |wide: bool| -> i32 {
            let (d, u) = (dir.clone(), unpack.clone());
            child(move || {
                let blobs = d.join("blobs");
                let _ = std::fs::create_dir_all(&blobs);
                // The file rules that the server's restrict gives the starter: its places written, the host's files read.
                let host = host_files(Role::Helpers);
                let r = match wide {
                    true => process_and(Role::Helpers, &[&d], &host, &[]),
                    false => process_and(Role::Helpers, &[&u, &blobs], &host, &[]),
                };
                assert!(matches!(r, Ok(true)), "{r:?}");
                std::fs::read(d.join("sessions/x")).is_ok() as i32
            })
        };
        assert_eq!(before_its_walls(false), -0, "a session under the data directory is reached before its own walls");
        assert_eq!(before_its_walls(true), -1, "the control: with the whole data directory it is reached");
        // No program, however it is started: Landlock refuses it, or the filter ends the helper.
        let program = |u: &Path, _: &Path, _: u16| -> i32 {
            _ = super::pull::confine_helper(u, None, None, &super::pull::Limits { cpu_seconds: 60 });
            // SAFETY: a valid path and empty argument lists.
            let e = unsafe { execve(c"/bin/true".as_ptr(), [c"true".as_ptr(), std::ptr::null()].as_ptr(), [std::ptr::null()].as_ptr()) };
            // SAFETY: the C library's own errno, right after the call that set it.
            if e < 0 && unsafe { *__errno_location() } == EACCES {
                0
            } else {
                1
            }
        };
        assert!(matches!(free(program), 0 | SIGSYS), "a program is started");
        // No port; and no signal to anybody but itself: Landlock refuses it, or the filter ends the helper.
        let port_and_signal = |u: &Path, _: &Path, port: u16| -> i32 {
            _ = super::pull::confine_helper(u, None, None, &super::pull::Limits { cpu_seconds: 60 });
            let taken = std::net::TcpListener::bind("127.0.0.1:0").is_ok();
            let reached = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
            if taken || !reached {
                return 1;
            }
            // SAFETY: a plain call; the parent is another process of this user.
            (unsafe { kill(getppid(), 0) } == 0) as i32
        };
        let r = walled(unpack.clone(), other.clone(), port_and_signal);
        assert!(matches!(r, 0 | SIGSYS), "a port is taken, or a neighbour signalled ({r})");
        // Nor another process, which could outlive it: the filter ends it at the first try.
        let fork_one = |u: &Path, _: &Path, _: u16| -> i32 {
            _ = super::pull::confine_helper(u, None, None, &super::pull::Limits { cpu_seconds: 60 });
            // SAFETY: the copy ends at once.
            match unsafe { fork() } {
                0 => unsafe { _exit(0) },
                _ => 1,
            }
        };
        assert_eq!(walled(unpack.clone(), other.clone(), fork_one), SIGSYS, "a helper started a process");
        // The control: the same calls, with no walls, may all be made.
        let anything = |u: &Path, o: &Path, port_number: u16| -> i32 {
            let page = std::fs::File::options().read(true).write(true).create_new(true).open(u.join("b")).is_ok();
            let theirs = std::fs::read(o.join("x")).is_ok();
            let port = std::net::TcpListener::bind("127.0.0.1:0").is_ok();
            let reached = std::net::TcpStream::connect(("127.0.0.1", port_number)).is_ok();
            // SAFETY: as above.
            let signal = unsafe { kill(getppid(), 0) } == 0;
            (!(page && theirs && port && reached && signal)) as i32
        };
        assert_eq!(free(anything), -0, "the control: without walls these are refused, so nothing was shown");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// What libraries do without being asked must not kill anybody.
    #[test]
    fn libraries_get_along() {
        if !alone_here("libraries_get_along") {
            return;
        }
        let work = || {
            process(Role::Server, &[], &[]).unwrap();
            std::env::set_var("RUST_BACKTRACE", "full");
            let guest = |f: fn(usize)| {
                let all: Vec<_> = (0..8)
                    .map(|i| {
                        std::thread::spawn(move || {
                            install(&[GUEST, GUEST_ARCH], Maps::Plain, true).unwrap();
                            f(i)
                        })
                    })
                    .collect();
                all.into_iter().map(|t| t.join().is_err() as i32).sum::<i32>()
            };
            // Large buffers, below and above where malloc uses mappings of their own.
            let large = |i: usize| {
                for round in 0..20 {
                    let v: Vec<Vec<u8>> = (0..6).map(|k| vec![k as u8; (100_000 << ((i + round) % 8)) + k]).collect();
                    drop(std::hint::black_box(v));
                }
            };
            // Many small ones, given to another thread to free.
            let small = |_| {
                let v: Vec<Box<[u8; 48]>> = (0..200_000).map(|_| Box::new([1; 48])).collect();
                drop(std::hint::black_box(v));
            };
            let print = |i| {
                let _ = writeln!(io::stderr(), "{i}");
                let _ = (std::env::current_dir(), std::thread::available_parallelism(), std::fs::metadata("/etc/passwd"));
                std::thread::sleep(std::time::Duration::from_micros(10));
            };
            let mut bad = 0;
            for _ in 0..10 {
                bad += guest(large) + guest(small) + guest(print);
            }
            bad + guest(|_| panic!("on purpose, with a backtrace")) - 8
        };
        use std::io::Write;
        assert_eq!(child(work), 0);
        // Without the preparation in `process` malloc opens a file. That gets an error; without the list
        // of refusals (which `Maps::Files` leaves out) it is what used to kill the server.
        // Several threads at once: one may get the main heap, which is not shrunk in this way.
        let shrink = |maps| {
            let ready = std::sync::Arc::new(std::sync::Barrier::new(4));
            let all: Vec<_> = (0..4)
                .map(|_| {
                    let ready = ready.clone();
                    std::thread::spawn(move || {
                        // First, so that nothing it leaves lies behind the blocks and keeps the heap from shrinking.
                        install(&[GUEST, GUEST_ARCH], maps, true).unwrap();
                        let v: Vec<_> = (0..64).map(|_| vec![1u8; 64 << 10]).collect();
                        ready.wait();
                        drop(std::hint::black_box(v));
                    })
                })
                .collect();
            all.into_iter().map(|t| t.join().is_err() as i32).sum()
        };
        assert_eq!(child(|| shrink(Maps::Plain)), 0);
        #[cfg(target_env = "gnu")]
        assert_eq!(child(|| shrink(Maps::Files)), SIGSYS);
    }
    #[test]
    fn filters_kill() {
        if !alone_here("filters_kill") {
            return;
        }
        let dir = std::env::temp_dir();
        let start = |strict: bool| {
            process(Role::Server, &[&std::env::temp_dir()], &[]).unwrap();
            if strict {
                install(&[GUEST, GUEST_ARCH], Maps::Plain, true).unwrap();
            }
        };
        let path = c"/etc/passwd".as_ptr();
        unsafe {
            assert_eq!(
                child(|| {
                    start(false);
                    0
                }),
                0
            );
            assert_eq!(
                child(|| {
                    start(false);
                    execve(c"/bin/true".as_ptr(), std::ptr::null(), std::ptr::null())
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    start(false);
                    ptrace(PTRACE_TRACEME, 0, 0, 0) as i32
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    start(true);
                    7
                }),
                -7
            );
            assert_eq!(
                child(|| {
                    start(true);
                    (open(path, O_RDONLY) >= 0 || *__errno_location() != EACCES) as i32
                }),
                0
            );
            assert_eq!(
                child(|| {
                    start(true);
                    socket(AF_INET, SOCK_STREAM, 0)
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    start(true);
                    isatty(0)
                }),
                0
            );
            assert_eq!(
                child(|| {
                    start(true);
                    (fcntl(2, F_GETFD) < 0) as i32
                }),
                0
            );
            assert_eq!(
                child(|| {
                    start(true);
                    fcntl(2, F_DUPFD, 0)
                }),
                SIGSYS
            );
            // No thread gets memory that is writable and executable, guest threads get no code at all.
            let map = |prot, flags| (mmap(std::ptr::null_mut(), 4096, prot, flags, -1, 0) == MAP_FAILED) as i32;
            let plain = MAP_PRIVATE | MAP_ANONYMOUS;
            let turn = |prot| {
                let p = mmap(std::ptr::null_mut(), 4096, PROT_READ, plain, -1, 0);
                mprotect(p, 4096, prot)
            };
            for strict in [false, true] {
                assert_eq!(
                    child(|| {
                        start(strict);
                        map(PROT_READ | PROT_WRITE, plain)
                    }),
                    0
                );
                assert_eq!(
                    child(|| {
                        start(strict);
                        map(PROT_READ | PROT_WRITE | PROT_EXEC, plain)
                    }),
                    SIGSYS
                );
                assert_eq!(
                    child(|| {
                        start(strict);
                        turn(PROT_READ | PROT_WRITE)
                    }),
                    0
                );
                assert_eq!(
                    child(|| {
                        start(strict);
                        turn(PROT_READ | PROT_EXEC)
                    }),
                    SIGSYS
                );
                // Signals stay inside the process.
                assert_eq!(
                    child(|| {
                        start(strict);
                        (syscall(SYS_tgkill, getpid(), gettid(), 0) != 0) as i32
                    }),
                    0
                );
                assert_eq!(
                    child(|| {
                        let up = getppid();
                        start(strict);
                        syscall(SYS_tgkill, up, up, 0) as i32
                    }),
                    SIGSYS
                );
                assert_eq!(
                    child(|| {
                        let up = getppid();
                        start(strict);
                        kill(up, 0)
                    }),
                    SIGSYS
                );
            }
            // Nor does the process, from files neither: a file in memory, mapped a second time, would be the way around the line above.
            // A library that somebody loads late gets an error.
            let code = || {
                let fd = memfd_create(c"code".as_ptr(), 0);
                assert!(
                    ftruncate(fd, 4096) == 0 && mmap(std::ptr::null_mut(), 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) != MAP_FAILED
                );
                if mmap(std::ptr::null_mut(), 4096, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0) == MAP_FAILED {
                    *__errno_location()
                } else {
                    0
                }
            };
            assert_eq!(child(code), 0, "the control: without walls it works");
            assert_eq!(
                child(|| {
                    start(false);
                    code()
                }),
                -EACCES
            );
            for strict in [false, true] {
                // The C library asks for this one when it starts its first thread, and does without.
                let barrier = || if syscall(SYS_membarrier, 0, 0) < 0 { *__errno_location() } else { 0 };
                assert_eq!(
                    child(|| {
                        start(strict);
                        barrier()
                    }),
                    -ENOSYS
                );
            }
            assert_eq!(
                child(|| {
                    start(true);
                    map(PROT_READ | PROT_EXEC, plain)
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    let fd = open(path, O_RDONLY);
                    start(true);
                    (mmap(std::ptr::null_mut(), 4096, PROT_READ, MAP_SHARED, fd, 0) == MAP_FAILED) as i32
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    start(true);
                    memfd_create(c"x".as_ptr(), 0)
                }),
                SIGSYS
            );
            // The calls that would step around a filter or around Landlock if ever a list let them in: io_uring runs a call of its
            // own from a kernel thread, open_by_handle_at opens a file with no path for Landlock to see, bpf and the mount family
            // reach far. None is on a list, so the default ends each; this stands guard over that, under the server and the guest.
            for strict in [false, true] {
                for nr in [
                    SYS_io_uring_setup,
                    SYS_open_by_handle_at,
                    SYS_name_to_handle_at,
                    SYS_bpf,
                    SYS_fanotify_init,
                    SYS_add_key,
                    SYS_open_tree,
                    SYS_fsopen,
                    SYS_move_mount,
                ] {
                    assert_eq!(
                        child(|| {
                            start(strict);
                            syscall(nr, 0, 0, 0, 0, 0, 0) as i32
                        }),
                        SIGSYS,
                        "a call off every list was not stopped: {nr}"
                    );
                }
            }
            // The front's filter.
            let front = |thread: bool| {
                process(Role::Front, &[], &[Path::new("/")]).unwrap();
                if thread {
                    route_thread();
                }
            };
            let run = || {
                execve(c"/bin/true".as_ptr(), [c"true".as_ptr(), std::ptr::null()].as_ptr(), [std::ptr::null()].as_ptr());
                9
            };
            assert_eq!(
                child(|| {
                    front(false);
                    run()
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    process_and(Role::Starter, &[], &[], &[Path::new("/")]).unwrap();
                    run()
                }),
                0
            );
            assert!(
                version().unwrap() == 0
                    || child(|| {
                        process(Role::Starter, &[], &[Path::new("/")]).unwrap();
                        run()
                    }) == -9
            );
            assert_eq!(
                child(|| {
                    front(true);
                    run()
                }),
                SIGSYS
            );
            // It has its listener, and what else it gets are connections: it makes none, not even to look somebody up.
            let to = |call: c_long| {
                let mut a: sockaddr_in = std::mem::zeroed();
                a.sin_family = AF_INET as sa_family_t;
                let s = socket(AF_INET, SOCK_STREAM, 0);
                front(false);
                syscall(call, s, &a, size_of::<sockaddr_in>()) as i32
            };
            for call in [SYS_connect, SYS_bind, SYS_listen] {
                assert_eq!(child(|| to(call)), SIGSYS, "call {call}");
            }
            assert_eq!(
                child(|| {
                    front(false);
                    if socket(AF_INET, SOCK_STREAM, 0) < 0 {
                        *__errno_location()
                    } else {
                        0
                    }
                }),
                -EAFNOSUPPORT
            );
            assert_eq!(
                child(|| {
                    front(true);
                    socket(AF_INET, SOCK_STREAM, 0)
                }),
                SIGSYS
            );
            assert_eq!(
                child(|| {
                    front(true);
                    (open(path, O_RDONLY) < 0) as i32
                }),
                0
            );
            // A thread that is older than the filters would escape them.
            let late = || {
                std::thread::spawn(|| std::thread::sleep(std::time::Duration::from_secs(60)));
                process(Role::Server, &[], &[]).is_ok() as i32
            };
            assert_eq!(child(late), 0);
            // Replacing a full code cache is something guest threads do.
            // Giving heap memory back is ordinary work for a guest thread.
            let shrink = || {
                process(Role::Server, &[&std::env::temp_dir()], &[]).unwrap();
                let t = std::thread::spawn(|| {
                    install(&[GUEST, GUEST_ARCH], Maps::Plain, true).unwrap();
                    drop(std::hint::black_box((0..64).map(|_| Vec::<u8>::with_capacity(64 << 10)).collect::<Vec<_>>()));
                });
                t.join().is_err() as i32
            };
            assert_eq!(child(shrink), 0);
        }
        // Landlock is optional; where it exists, files outside the list are out of reach.
        let r = child(|| {
            let on = process(Role::Server, &[&dir], &[]).unwrap();
            // SAFETY: constant path.
            let fd = unsafe { open(path, O_RDONLY) };
            (on != (fd < 0)) as i32
        });
        assert_eq!(r, 0);
    }
    /// Landlock restricts O_TRUNC only since version 3 (Linux 6.2). Before, a server that somebody took over could empty
    /// every file of its user below the directories it may only read, /etc and /usr among them.
    #[test]
    fn what_may_only_be_read_cannot_be_emptied() {
        if !alone_here("what_may_only_be_read_cannot_be_emptied") {
            return;
        }
        let p = std::env::temp_dir().join(format!("snowglob-read-only-{}", std::process::id()));
        let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
        let after = |f: &dyn Fn()| {
            std::fs::write(&p, "precious").unwrap();
            child(|| {
                f();
                0
            });
            std::fs::read_to_string(&p).unwrap()
        };
        // SAFETY: a valid path.
        let empty = |how: i32| unsafe { _ = open(c.as_ptr(), how | O_TRUNC) };
        // 3 is neither reading nor writing.
        let mut lost = vec![];
        for how in [O_RDONLY, 3] {
            assert_eq!(after(&|| empty(how)), "", "the control: without walls it can be emptied");
            for readable in [&[&*p][..], &[]] {
                let server = after(&|| {
                    process(Role::Server, &[], readable).unwrap();
                    empty(how)
                });
                let front = after(&|| {
                    process(Role::Front, &[], readable).unwrap();
                    route_thread();
                    empty(how)
                });
                lost.extend(
                    [(server, "server"), (front, "front")].into_iter().filter(|l| l.0 != "precious").map(|l| (l.1, how, readable.len())),
                );
            }
        }
        assert!(lost.is_empty(), "emptied by (who, access mode, readable directories): {lost:?}");
        // Who may write may empty.
        if version().unwrap() > 0 {
            assert_eq!(
                after(&|| {
                    process(Role::Server, &[&p], &[]).unwrap();
                    empty(O_WRONLY)
                }),
                ""
            );
        }
        std::fs::remove_file(&p).unwrap();
    }
    /// Everything we know that reaches another process of the same user, such as another tenant's kernel, by a number or a
    /// name. Each works without the walls, so it is the walls that hold.
    #[test]
    fn nothing_is_done_to_others_by_the_back_door() {
        if !alone_here("nothing_is_done_to_others_by_the_back_door") {
            return;
        }
        // Without `only_our_own`: hosts before Linux 6.12 don't have it, and the walls that all have must do.
        let server = || _ = process(Role::Server, &[], &host_files(Role::Server)).unwrap();
        let front = || _ = process(Role::Front, &[], &host_files(Role::Front)).unwrap();
        let walls: [(&str, &dyn Fn()); 4] = [
            ("server", &server),
            ("guest", &|| {
                server();
                guest_thread();
            }),
            ("front", &front),
            ("route", &|| {
                front();
                route_thread();
            }),
        ];
        let left = others::left_open(&|f| child(f), &walls);
        assert_eq!(left, [""; 0]);
        // As root the rest would mean little otherwise: every file of the host is ours, and Landlock knows neither rights nor sockets.
        let may = || {
            let text = std::fs::read_to_string("/proc/self/status").unwrap();
            let caps = |k: &str| u64::from_str_radix(text.lines().find_map(|l| l.strip_prefix(k)).unwrap().trim(), 16).unwrap();
            // SAFETY: plain calls.
            let (dump, root) = unsafe { (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0), geteuid() == 0) };
            let back = root && (caps("CapBnd:") != 0 || unsafe { prctl(PR_GET_SECUREBITS, 0, 0, 0, 0) } != 0xef);
            (caps("CapEff:") | caps("CapPrm:") | caps("CapInh:") | caps("CapAmb:") != 0) as i32 + 2 * (dump != 0) as i32 + 4 * back as i32
        };
        assert_eq!(
            child(|| {
                server();
                may()
            }),
            0,
            "a server keeps capabilities"
        );
        assert_eq!(
            child(|| {
                front();
                may()
            }),
            0,
            "a front keeps capabilities"
        );
        // Kinds of sockets that reach the host's network or other daemons.
        for (family, kind, back) in [
            (AF_UNIX, SOCK_STREAM, EAFNOSUPPORT),
            (AF_PACKET, SOCK_RAW, EAFNOSUPPORT),
            (AF_VSOCK, SOCK_STREAM, EAFNOSUPPORT),
            (AF_NETLINK, SOCK_RAW, EAFNOSUPPORT),
            (AF_INET, SOCK_STREAM, 0),
            (AF_INET6, SOCK_DGRAM, 0),
        ] {
            // SAFETY: plain calls.
            let make = || unsafe {
                if socket(family, kind, 0) < 0 {
                    *__errno_location()
                } else {
                    0
                }
            };
            // A host without IPv6 says so itself.
            let back = if back == 0 { child(make) } else { -back };
            assert_eq!(
                child(|| {
                    server();
                    make()
                }),
                back,
                "family {family}"
            );
        }
        // Names are found without a socket to the kernel or to a daemon of the host.
        assert_eq!(
            child(|| {
                server();
                std::net::ToSocketAddrs::to_socket_addrs("localhost:80").is_err() as i32
            }),
            0
        );
        // One of a pair of datagram sockets can be connected anew, to a name.
        assert_eq!(
            child(|| {
                server();
                let mut p = [0; 2];
                (unsafe { socketpair(AF_UNIX, SOCK_DGRAM, 0, p.as_mut_ptr()) } == 0) as i32
            }),
            SIGSYS
        );
        // SAFETY: plain calls.
        unsafe {
            // What we and the libraries do with them goes on.
            let ours = || {
                process(Role::Server, &[], &[]).unwrap();
                let mut l = rlimit { rlim_cur: 0, rlim_max: 0 };
                let r = getrlimit(RLIMIT_NOFILE, &mut l) | setpriority(PRIO_PROCESS as _, 0, 10) | fcntl(0, F_SETFL, fcntl(0, F_GETFL));
                let copy = fcntl(0, F_DUPFD_CLOEXEC, 0);
                (r != 0 || copy < 0 || std::thread::spawn(|| 5).join().unwrap() != 5) as i32
            };
            assert_eq!(child(ours), 0);
            // Threads only: another process would be one that nobody counts, and with a namespace it would be root in it.
            for flags in [SIGCHLD, CLONE_NEWUSER | SIGCHLD] {
                assert_eq!(
                    child(|| {
                        process(Role::Server, &[], &[]).unwrap();
                        (syscall(SYS_clone, flags, 0, 0, 0, 0) == 0) as i32
                    }),
                    SIGSYS
                );
            }
        }
    }
    trait IntoIoResult {
        fn into_io_result(self) -> io::Result<()>;
    }
    impl IntoIoResult for () {
        fn into_io_result(self) -> io::Result<()> {
            Ok(())
        }
    }
    impl IntoIoResult for io::Result<()> {
        fn into_io_result(self) -> io::Result<()> {
            self
        }
    }
    fn fault_install(program: &mut [sock_filter]) {
        unsafe {
            assert_eq!(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            let p = sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
            assert_eq!(syscall(SYS_seccomp, 1, 0, &p), 0, "seccomp: {}", io::Error::last_os_error());
        }
    }
    fn fault_call(nr: c_long, at: u32, value: u32) {
        let mut p = [load(0), is(nr as u32, 0, 3), load(at), is(value, 0, 1), ret(errno(EPERM)), ret(ALLOW)];
        fault_install(&mut p);
    }
    fn fault_every(nr: c_long, error: i32) {
        let mut p = [load(0), is(nr as u32, 0, 1), ret(errno(error)), ret(ALLOW)];
        fault_install(&mut p);
    }
    #[test]
    fn descriptor_directory_errors_are_reported() {
        if !alone_here("descriptor_directory_errors_are_reported") {
            return;
        }
        for nr in [SYS_getdents64, SYS_openat] {
            assert_eq!(
                child(|| {
                    fault_every(nr, EPERM);
                    match super::pull::close_all_but(&[0, 1, 2]).into_io_result() {
                        Ok(()) => 0,
                        Err(e) => e.raw_os_error().unwrap_or(0),
                    }
                }),
                -EPERM,
                "an unreadable descriptor directory, call {nr}"
            );
        }
        assert_eq!(
            child(|| match super::pull::close_all_but(&[0, 1, 2]).into_io_result() {
                Ok(()) => 0,
                Err(e) => e.raw_os_error().unwrap_or(0),
            }),
            0,
            "the readable control"
        );
    }

    /// A list of descriptors or threads that could not be read to its end is no list: what was not seen would stay open, or
    /// unconfined. Planted: `getdents64` refused, which `read_dir` meets at its first entry, after the directory opened.
    #[test]
    fn unread_descriptor_and_thread_lists_stop_the_start() {
        if !alone_here("unread_descriptor_and_thread_lists_stop_the_start") {
            return;
        }
        let code = |r: io::Result<()>| r.is_err() as i32;
        let tries: [(&str, fn() -> io::Result<()>); 3] = [
            ("Started::now", || Started::now().map(drop)),
            ("shut_strays", || shut_strays(&[], &Started::default()).map(drop)),
            ("alone", alone),
        ];
        let mut wrong = vec![];
        for (name, f) in tries {
            let refused = child(|| {
                fault_every(SYS_getdents64, EPERM);
                code(f())
            });
            if refused != -1 {
                wrong.push(format!("{name} took an unread list for a whole one"));
            }
            if child(|| code(f())) != 0 {
                wrong.push(format!("{name} failed where the list could be read (the control)"));
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    #[test]
    fn scope_queries_do_not_call_errors_absence() {
        if !alone_here("scope_queries_do_not_call_errors_absence") {
            return;
        }
        assert_eq!(
            child(|| {
                fault_every(444, EPERM);
                match version() {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            }),
            -EPERM,
            "a refused version query"
        );
        for error in [ENOSYS, EOPNOTSUPP] {
            assert_eq!(
                child(|| {
                    fault_every(444, error);
                    match only_our_own() {
                        Ok(false) => 0,
                        Ok(true) => 1,
                        Err(e) => e.raw_os_error().unwrap_or(0),
                    }
                }),
                0,
                "genuine absence {error}"
            );
        }
        if version().unwrap() >= 6 {
            assert_eq!(
                child(|| {
                    fault_every(446, EPERM);
                    match only_our_own() {
                        Ok(_) => 0,
                        Err(e) => e.raw_os_error().unwrap_or(0),
                    }
                }),
                -EPERM,
                "a refused scope policy"
            );
        } else {
            eprintln!("NOT RUN: the refused scope policy needs Landlock ABI 6");
        }
    }

    #[test]
    fn setup_calls_report_their_errors() {
        if !alone_here("setup_calls_report_their_errors") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("snowglob-setup-errors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let hidden = || fault_every(444, ENOSYS);
        let server = |nr, at, value| {
            child(|| {
                hidden();
                fault_call(nr, at, value);
                match process_and(Role::Helpers, &[&dir], &[], &[]) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            })
        };
        for (name, option) in [("no new privileges", PR_SET_NO_NEW_PRIVS), ("dumpable", PR_SET_DUMPABLE)] {
            assert_eq!(server(SYS_prctl, arg(0), option as u32), -EPERM, "server {name}");
        }
        let helper_prctl = |option| {
            child(|| {
                std::env::set_var("SNOWGLOB_PULL_OUTLIVE", "1");
                hidden();
                fault_call(SYS_prctl, arg(0), option as u32);
                match super::pull::confine_helper(&dir, None, None, &super::pull::Limits { cpu_seconds: 60 }) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            })
        };
        for (name, option) in [("no new privileges", PR_SET_NO_NEW_PRIVS), ("dumpable", PR_SET_DUMPABLE)] {
            assert_eq!(helper_prctl(option), -EPERM, "helper {name}");
        }
        let helper_limit = |resource| {
            child(|| {
                std::env::set_var("SNOWGLOB_PULL_OUTLIVE", "1");
                hidden();
                fault_call(SYS_setrlimit, arg(0), resource);
                fault_call(SYS_prlimit64, arg(1), resource);
                match super::pull::confine_helper(&dir, None, None, &super::pull::Limits { cpu_seconds: 60 }) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            })
        };
        for (name, resource) in [("core", libc::RLIMIT_CORE), ("cpu", libc::RLIMIT_CPU)] {
            assert_eq!(helper_limit(resource), -EPERM, "helper {name} limit");
        }
        assert_eq!(
            child(|| {
                hidden();
                match process_and(Role::Helpers, &[&dir], &[], &[]) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            }),
            0,
            "the server control"
        );
        assert_eq!(
            child(|| {
                std::env::set_var("SNOWGLOB_PULL_OUTLIVE", "1");
                hidden();
                match super::pull::confine_helper(&dir, None, None, &super::pull::Limits { cpu_seconds: 60 }) {
                    Ok(_) => 0,
                    Err(e) => e.raw_os_error().unwrap_or(0),
                }
            }),
            0,
            "the helper control"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn server_and_helper_use_the_brokers_socket_rules() {
        if !alone_here("server_and_helper_use_the_brokers_socket_rules") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("snowglob-socket-rules-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        fn call(family: i32, kind: i32, proto: i32, pair: bool) -> i32 {
            let r = if pair {
                let mut fds = [0; 2];
                unsafe { socketpair(family, kind, proto, fds.as_mut_ptr()) }
            } else {
                unsafe { socket(family, kind, proto) }
            };
            if r < 0 {
                unsafe { *__errno_location() }
            } else {
                0
            }
        }
        let (mut given, mut wrong) = (vec![], vec![]);
        for (name, family, kind, proto, pair, want) in [
            ("SCTP", AF_INET, SOCK_STREAM, IPPROTO_SCTP, false, -EPROTONOSUPPORT),
            ("UDP-Lite", AF_INET, SOCK_DGRAM, IPPROTO_UDPLITE, false, -EPROTONOSUPPORT),
            ("internet pair", AF_INET, SOCK_STREAM, 0, true, -EAFNOSUPPORT),
            ("Unix pair protocol", AF_UNIX, SOCK_STREAM, 1, true, -EPROTONOSUPPORT),
        ] {
            if child(|| call(family, kind, proto, pair)) == 0 {
                given.push(name);
            }
            let server = child(|| {
                process(Role::Server, &[&dir], &[]).unwrap();
                call(family, kind, proto, pair)
            });
            let helper = child(|| {
                super::pull::confine_helper(&dir, None, None, &super::pull::Limits { cpu_seconds: 60 }).unwrap();
                call(family, kind, proto, pair)
            });
            if server != want || helper != want {
                wrong.push((name, server, helper, want));
            }
        }
        for (name, family, kind, proto, pair) in [
            ("TCP", AF_INET, SOCK_STREAM, IPPROTO_TCP, false),
            ("UDP", AF_INET, SOCK_DGRAM, IPPROTO_UDP, false),
            ("Unix pair", AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, true),
        ] {
            let server = child(|| {
                process(Role::Server, &[&dir], &[]).unwrap();
                call(family, kind, proto, pair)
            });
            let helper = child(|| {
                super::pull::confine_helper(&dir, None, None, &super::pull::Limits { cpu_seconds: 60 }).unwrap();
                call(family, kind, proto, pair)
            });
            if server != 0 || helper != 0 {
                wrong.push((name, server, helper, 0));
            }
        }
        eprintln!("given by this host outside: {given:?}");
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(wrong.is_empty(), "(call, server, helper, wanted): {wrong:?}");
    }

    /// Each is no way out by itself. They are there for a process that somebody has taken over already.
    #[test]
    fn nobody_asks_for_more_than_it_needs() {
        if !alone_here("nobody_asks_for_more_than_it_needs") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("snowglob-needs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("keys.json"), "{}").unwrap();
        let path = std::ffi::CString::new(dir.join("keys.json").to_str().unwrap()).unwrap();
        let wall = |role| process(role, &[&dir], &[]).unwrap();
        // SAFETY: plain calls with valid paths.
        unsafe {
            let errno = |r: i64| if r < 0 { *__errno_location() } else { 0 };
            let mut wrong = vec![];
            for (who, role) in [("server", Role::Server), ("front", Role::Front)] {
                // It made itself invisible for others of its user, and nothing in it needs to take that back.
                let seen = child(|| {
                    wall(role);
                    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
                    (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) != 0) as i32
                });
                let raw = child(|| {
                    wall(role);
                    errno(socket(AF_INET, SOCK_RAW, 1).into())
                });
                wrong.extend([(who, "dumpable", seen), (who, "raw socket", raw + EAFNOSUPPORT)].into_iter().filter(|w| w.2 != 0));
                assert_eq!(
                    child(|| {
                        wall(role);
                        errno(prctl(PR_SET_NAME, c"x".as_ptr(), 0, 0, 0).into())
                    }),
                    0
                );
                // Only the server makes connections: to get images.
                let back = if role == Role::Server { 0 } else { -EAFNOSUPPORT };
                assert_eq!(
                    child(|| {
                        wall(role);
                        errno(socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0).into())
                    }),
                    back
                );
            }
            // The front's threads look keys up, and somebody else writes them.
            for (what, how) in [("write", O_WRONLY), ("both", O_RDWR), ("empty", O_WRONLY | O_TRUNC), ("make", O_RDONLY | O_CREAT)] {
                let r = child(|| {
                    wall(Role::Front);
                    route_thread();
                    errno(open(path.as_ptr(), how, 0o600).into())
                });
                wrong.extend((r != -EACCES).then_some(("route", what, r)));
                assert_eq!(
                    child(|| {
                        wall(Role::Front);
                        errno(open(path.as_ptr(), how, 0o600).into())
                    }),
                    0,
                    "the control: the process may"
                );
            }
            assert_eq!(
                child(|| {
                    wall(Role::Front);
                    route_thread();
                    errno(open(path.as_ptr(), O_RDONLY | O_CLOEXEC).into())
                }),
                0
            );
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(wrong.is_empty(), "who, what, how it ended: {wrong:?}");
        }
    }
    /// What the process opened itself after its start is its own, a regular file outside the data directory too: `shut_strays`
    /// leaves it, and a new file on the number of an inherited one that was closed. Closed, the number is the next open's, and
    /// Rust's own close ends the process ("owned file descriptor already closed").
    #[test]
    fn what_was_opened_after_the_start_is_kept() {
        if !alone_here("what_was_opened_after_the_start_is_kept") {
            return;
        }
        let out = std::env::temp_dir().join(format!("snowglob-own-out-{}", std::process::id()));
        let other = out.with_extension("other");
        std::fs::write(&out, "ours").unwrap();
        std::fs::write(&other, "ours too").unwrap();
        let co = std::ffi::CString::new(out.to_str().unwrap()).unwrap();
        let cother = std::ffi::CString::new(other.to_str().unwrap()).unwrap();
        // SAFETY: plain system calls on descriptors this process owns, in a child with no other thread.
        unsafe {
            let kept = child(|| {
                let inherited = libc::open(co.as_ptr(), O_RDWR);
                let start = Started::now().unwrap();
                let own = libc::open(co.as_ptr(), O_RDWR);
                libc::close(inherited);
                let again = libc::open(cother.as_ptr(), O_RDWR);
                assert_eq!(again, inherited, "the number is taken again");
                let s = shut_strays(&[], &start).unwrap();
                (s.closed == 0 && libc::fcntl(own, F_GETFD) >= 0 && libc::fcntl(again, F_GETFD) >= 0) as i32
            });
            assert_eq!(kept, -1, "shut_strays closed what the process opened after its start");
        }
        let _ = std::fs::remove_file(&out);
        let _ = std::fs::remove_file(&other);
    }
    /// Landlock governs opens made after it, not descriptors inherited across our start, and the allowlist keeps
    /// ftruncate/pwrite/fallocate for our own files; so a writable descriptor to a file outside the data directory, handed
    /// to us by whoever started us, would stay fully writable under both walls. `shut_strays` closes it first. The control
    /// in each row is the same test with the fault put back: the descriptor left open, where the write then lands.
    #[test]
    fn inherited_writable_descriptors_are_shut() {
        if !alone_here("inherited_writable_descriptors_are_shut") {
            return;
        }
        let dir = std::env::temp_dir();
        let out = dir.join(format!("snowglob-stray-out-{}", std::process::id()));
        let data = dir.join(format!("snowglob-data-{}", std::process::id()));
        std::fs::create_dir_all(&data).unwrap();
        let inside = data.join("own");
        std::fs::write(&out, "precious").unwrap();
        std::fs::write(&inside, "mine").unwrap();
        let co = std::ffi::CString::new(out.to_str().unwrap()).unwrap();
        let ci = std::ffi::CString::new(inside.to_str().unwrap()).unwrap();
        // SAFETY: plain system calls on descriptors this process owns, in a child with no other thread.
        unsafe {
            // 1) A writable descriptor (>=3) to a file OUTSIDE the data directory: closed, so a later ftruncate cannot reach
            //    it. Control: without shut_strays the same ftruncate succeeds -- the hole.
            let trunc = |shut: bool| {
                child(|| {
                    let fd = libc::open(co.as_ptr(), O_RDWR);
                    assert!(fd >= 3);
                    if shut {
                        shut_strays(&[&data], &Started::now().unwrap()).unwrap();
                    }
                    (libc::ftruncate(fd, 0) == 0) as i32
                })
            };
            assert_eq!(trunc(false), -1, "control: without shut_strays the inherited descriptor stays truncatable");
            assert_eq!(trunc(true), 0, "shut_strays left a writable descriptor outside the data directory open");
            // 2) A writable descriptor UNDER the data directory is kept: we must still write our own files.
            assert_eq!(
                child(|| {
                    let fd = libc::open(ci.as_ptr(), O_RDWR);
                    shut_strays(&[&data], &Started::now().unwrap()).unwrap();
                    (libc::ftruncate(fd, 0) == 0) as i32
                }),
                -1,
                "shut_strays closed a descriptor under the data directory"
            );
            // 3) A socket is not a regular file, so it is kept whatever it is (a listener, the engine's link).
            assert_eq!(
                child(|| {
                    let s = libc::socket(AF_INET, SOCK_STREAM, 0);
                    shut_strays(&[&data], &Started::now().unwrap()).unwrap();
                    (libc::fcntl(s, F_GETFD) >= 0) as i32
                }),
                -1,
                "shut_strays closed a socket"
            );
            // 4) `snowglob serve > log`: a writable regular file on stdout, outside the data directory, is reopened append-only
            //    (not closed), so a bug cannot seek back over the operator's log. ftruncate still works -- see the doc comment.
            assert_eq!(
                child(|| {
                    let fd = libc::open(co.as_ptr(), O_RDWR);
                    libc::dup2(fd, 1);
                    libc::close(fd);
                    let r = shut_strays(&[&data], &Started::now().unwrap()).unwrap();
                    let fl = libc::fcntl(1, F_GETFL);
                    (fl >= 0 && fl & O_APPEND != 0 && r.appended.contains(&1)) as i32
                }),
                -1,
                "stdout to a file outside the data directory was not reopened append-only"
            );
        }
        std::fs::remove_file(&out).ok();
        std::fs::remove_dir_all(&data).ok();
    }
    /// See `only_our_own`. In the order of the server: a parent of processes, then the walls; what that parent starts later is ours.
    #[test]
    fn others_of_the_same_user_are_out_of_reach() {
        if !alone_here("others_of_the_same_user_are_out_of_reach") {
            return;
        }
        // SAFETY: plain calls on descriptors of this test and of its children.
        unsafe {
            // Not `fork`: musl makes it with a call that our filter kills.
            let sleeper = || match syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) as pid_t {
                0 => {
                    // Whoever made it may be gone first, and then nobody else ends it.
                    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
                    loop {
                        pause();
                    }
                }
                p => p,
            };
            // The filter allows neither of these calls (`nothing_is_done_to_others_by_the_back_door`). This is about the wall behind it.
            let handle = |p: pid_t| syscall(SYS_pidfd_open, p, 0);
            let reach = |fd: c_long| syscall(SYS_pidfd_send_signal, fd, SIGKILL, 0, 0) as i32;
            // A socket of somebody else, named without a file.
            let l = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            let mut a: sockaddr_un = std::mem::zeroed();
            a.sun_family = AF_UNIX as u16;
            let name = format!("\0snowglob-{}", getpid());
            a.sun_path.iter_mut().zip(name.bytes()).for_each(|(to, b)| *to = b as c_char);
            let n = (2 + name.len()) as u32;
            assert!(bind(l, (&a as *const sockaddr_un).cast(), n) == 0 && listen(l, 1) == 0);
            let knock = || connect(socket(AF_UNIX, SOCK_STREAM, 0), (&a as *const sockaddr_un).cast(), n);
            let tried = |confine: bool| {
                let other = sleeper();
                let r = child(|| {
                    if confine {
                        let _ = only_our_own().unwrap();
                    }
                    let (own, other) = (handle(sleeper()), handle(other));
                    (reach(other) == 0) as i32 + 2 * (knock() == 0) as i32 + 4 * (reach(own) != 0) as i32
                });
                kill(other, SIGKILL);
                crate::testwait::wait_pid(other, "the sleeper of others_of_the_same_user_are_out_of_reach", crate::testwait::DEADLINE);
                r
            };
            let (free, confined) = (tried(false), tried(true));
            // `child` turns the sign of what it is told.
            assert_eq!(free, -3, "the control: without walls both can be reached, and our own child");
            if version().unwrap() < 6 {
                return crate::not_run::not_run("this host has no scope for signals, the filter alone has to do");
            }
            assert_eq!(confined, 0, "1: another process, 2: its socket, 4: not even our own child");
        }
    }
    /// Who starts others starts them and ends them, and has no other way to a process that isn't its own. The starter of servers answers with
    /// an error, since what it starts lives under its filter; the other two are ended.
    #[test]
    fn who_starts_others_does_nothing_else() {
        if !alone_here("who_starts_others_does_nothing_else") {
            return;
        }
        let dir = std::env::temp_dir().join(format!("snowglob-starters-{}", std::process::id()));
        let unpack = dir.join("unpack");
        std::fs::create_dir_all(&unpack).unwrap();
        // SAFETY: a plain query.
        let (me, root) = (unsafe { getpid() }, unsafe { geteuid() } == 0);
        let all = [Path::new("/")];
        let image = || {
            process_and(Role::Helpers, &[&unpack], &[], &all).unwrap();
            _ = pull::confine_starter(&unpack, Path::new("/bin/true"), me).unwrap();
        };
        let (start, launch) = (
            || _ = process_and(Role::Starter, &[], &[], &all).unwrap(),
            || _ = process_and(Role::Launcher { user: false }, &[], &[], &all).unwrap(),
        );
        let walls: [(&str, i32, &dyn Fn()); 3] =
            [("starter", -ENOSYS, &start), ("launcher", SIGSYS, &launch), ("image starter", SIGSYS, &image)];
        // SAFETY: plain calls, on children of this test; what would change something gets arguments that are none.
        unsafe {
            // Not `fork`: musl makes it with a call that a filter may not know.
            let sleeper = || {
                let parent = getpid();
                match syscall(SYS_clone, SIGCHLD, 0, 0, 0, 0) as pid_t {
                    0 => {
                        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
                        // Its parent may have been gone before that.
                        while getppid() == parent {
                            sleep(1);
                        }
                        _exit(0)
                    }
                    p => p,
                }
            };
            let said = |r: c_long| if r < 0 { *__errno_location() } else { 0 };
            let other_calls: [(&str, c_long, [c_long; 5]); 12] = [
                ("ptrace", SYS_ptrace, [PTRACE_TRACEME as c_long, 0, 0, 0, 0]),
                ("process_vm_readv", SYS_process_vm_readv, [me as c_long, 0, 0, 0, 0]),
                ("pidfd_open", SYS_pidfd_open, [me as c_long, 0, 0, 0, 0]),
                ("unshare", SYS_unshare, [0; 5]),
                ("setns", SYS_setns, [-1, 0, 0, 0, 0]),
                ("mount", SYS_mount, [0; 5]),
                ("bpf", SYS_bpf, [-1, 0, 0, 0, 0]),
                ("io_uring_setup", SYS_io_uring_setup, [0; 5]),
                ("perf_event_open", SYS_perf_event_open, [0; 5]),
                ("userfaultfd", SYS_userfaultfd, [-1, 0, 0, 0, 0]),
                ("keyctl", SYS_keyctl, [-1, 0, 0, 0, 0]),
                ("init_module", SYS_init_module, [0; 5]),
            ];
            let mut wrong = vec![];
            for (who, refused, wall) in walls {
                let mut try_ = |what: &str, right: &[i32], f: &dyn Fn() -> i32| {
                    let got = child(|| {
                        wall();
                        f()
                    });
                    if !right.contains(&got) {
                        wrong.push(format!("the {who}: {what}: {got}, not {right:?}"));
                    }
                };
                for (what, nr, a) in other_calls {
                    try_(what, &[refused], &|| said(syscall(nr, a[0], a[1], a[2], a[3], a[4])));
                }
                // Where the calling thread runs, for servers, and nobody else's.
                let mut all: cpu_set_t = std::mem::zeroed();
                assert_eq!(sched_getaffinity(0, size_of_val(&all), &mut all), 0);
                let place = |of: pid_t| said(sched_setaffinity(of, size_of_val(&all), &all) as c_long);
                try_("chooses its own processor", &[if who == "starter" { 0 } else { refused }], &|| place(0));
                try_("chooses another's processor", &[refused], &|| place(me));
                // A process of another namespace would have every right in it.
                for (what, flags) in
                    [("a user namespace", CLONE_NEWUSER), ("a network of its own", CLONE_NEWNET), ("a mount namespace", CLONE_NEWNS)]
                {
                    try_(what, &[-EPERM], &|| match syscall(SYS_clone, flags | SIGCHLD, 0, 0, 0, 0) {
                        0 => _exit(0),
                        r => said(r),
                    });
                }
                try_("ends a process of its own", &[0], &|| said(kill(sleeper(), SIGKILL) as c_long));
                try_("sends one of its own another signal", &[refused, -EPERM], &|| said(kill(sleeper(), SIGUSR1) as c_long));
                // Somebody else's, of the same user as this starter is then.
                let other = match fork() {
                    0 => {
                        prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
                        if root && who == "image starter" {
                            setresuid(pull::NOBODY, pull::NOBODY, pull::NOBODY);
                        }
                        loop {
                            pause();
                        }
                    }
                    p => p,
                };
                if version().unwrap() >= 6 {
                    try_("ends a process of somebody else", &[-EPERM], &|| said(kill(other, SIGKILL) as c_long));
                }
                kill(other, SIGKILL);
                crate::testwait::wait_pid(other, "the neighbour of who_starts_others_does_nothing_else", crate::testwait::DEADLINE);
            }
            std::fs::remove_dir_all(&dir).unwrap();
            assert!(wrong.is_empty(), "{wrong:#?}");
            if version().unwrap() < 6 {
                crate::not_run::not_run("this host has no scope for signals: that of somebody else's process was not tried");
            }
        }
    }
    /// The launcher of a server of root has to make a broker another user's, and to end it then. It keeps the capabilities for that, and
    /// uses only the last of them itself. Without such a user it keeps none.
    #[test]
    fn a_launcher_keeps_what_a_broker_of_its_own_user_needs() {
        if !alone_here("a_launcher_keeps_what_a_broker_of_its_own_user_needs") {
            return;
        }
        // SAFETY: a plain query.
        if unsafe { geteuid() } != 0 {
            return crate::not_run::not_run("only root has capabilities to keep");
        }
        let caps = || {
            let text = std::fs::read_to_string("/proc/self/status").unwrap();
            ["CapPrm:", "CapBnd:", "CapEff:", "CapInh:", "CapAmb:"]
                .map(|k| u64::from_str_radix(text.lines().find_map(|l| l.strip_prefix(k)).unwrap().trim(), 16).unwrap())
        };
        // To be right, each of the two would need a number of its own in an exit status; so they are compared there.
        let has = |user: bool, want: [u64; 5]| {
            child(|| {
                process_and(Role::Launcher { user }, &[], &[Path::new("/")], &[]).unwrap();
                let got = caps();
                if got != want {
                    eprintln!("user {user}: permitted, bounding, effective, inheritable, ambient: {got:x?}, not {want:x?}");
                }
                (got != want) as i32
            })
        };
        // CHOWN, DAC_READ_SEARCH, KILL, SETGID and SETUID, as far as this process has them; of those KILL.
        let (may, bound) = (caps()[0], caps()[1]);
        let (kept, used) = (0b1110_0101, 1 << 5);
        assert_eq!(has(true, [may & kept, bound & kept, may & used, 0, 0]), 0, "with a user for brokers");
        assert_eq!(has(false, [0; 5]), 0, "without");
    }
    /// The other calls that act on a process by its number or memory -- the ones NOT in the back-door test's list and not
    /// a signal that `only_our_own` scopes. None is in any allowlist, so the filter's default (kill) must end a confined
    /// server or front that tries them against a neighbour. `process_vm_readv` is shown reading a neighbour's memory for
    /// real without the walls, so the control is not hollow: it is the filter that stops the read, not a failing call.
    #[test]
    fn no_other_by_number_call_reaches_a_neighbour() {
        if !alone_here("no_other_by_number_call_reaches_a_neighbour") {
            return;
        }
        let front = |thread: bool| {
            process(Role::Front, &[], &[]).unwrap();
            if thread {
                route_thread();
            }
        };
        // A value the neighbour inherits at the same address (copy-on-write), so a cross-process read has a known answer.
        let sentinel: u64 = 0x0123_4567_89ab_cdef;
        // SAFETY: plain calls on a child of this test; the iovecs live across process_vm_readv.
        unsafe {
            // The neighbour ends with this test, also when it panics: a child that outlived the test would hold the
            // output pipes open, and the alone run's caller would wait for them forever.
            let other = match fork() {
                0 => {
                    prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0);
                    loop {
                        pause();
                    }
                }
                p => p,
            };
            let end_other = || {
                kill(other, SIGKILL);
                crate::testwait::wait_pid(other, "the neighbour of no_other_by_number_call_reaches_a_neighbour", crate::testwait::DEADLINE);
            };
            let read_mem = || {
                let mut got = 0u64;
                let local = iovec { iov_base: &mut got as *mut u64 as *mut c_void, iov_len: 8 };
                let remote = iovec { iov_base: &sentinel as *const u64 as *mut c_void, iov_len: 8 };
                let n = syscall(SYS_process_vm_readv, other, &local, 1usize, &remote, 1usize, 0usize);
                // 0 only when the neighbour's memory was actually read and held the sentinel.
                (n != 8 || got != sentinel) as i32
            };
            let write_mem = || syscall(SYS_process_vm_writev, other, &sentinel, 1usize, &sentinel, 1usize, 0usize) as i32;
            let tkill = || syscall(SYS_tkill, other, 0) as i32;
            let sigqueue = || syscall(SYS_rt_sigqueueinfo, other, 0, &[0u8; 128]) as i32;
            let tgsigqueue = || syscall(SYS_rt_tgsigqueueinfo, other, other, 0, &[0u8; 128]) as i32;
            let madvise = || syscall(SYS_process_madvise, 0, &sentinel, 1usize, MADV_DONTNEED, 0usize) as i32;
            let steal_fd = || syscall(SYS_pidfd_getfd, 0, 0, 0) as i32;
            let scheduler = || syscall(SYS_sched_setscheduler, other, SCHED_IDLE, &[0u8; 8]) as i32;
            let schedparam = || syscall(SYS_sched_setparam, other, &[0u8; 8]) as i32;
            let ioprio = || syscall(SYS_ioprio_set, 1, other, 0) as i32; // IOPRIO_WHO_PROCESS
            let move_p = || syscall(SYS_move_pages, other, 0, 0, 0, 0, 0) as i32;
            let migrate = || syscall(SYS_migrate_pages, other, 0, 0, 0) as i32;
            let perf = || syscall(SYS_perf_event_open, &[0u8; 128], other, -1, -1, 0) as i32;
            let compare = || syscall(SYS_kcmp, getpid(), other, 0, 0, 0) as i32;
            let ways: [(&str, &dyn Fn() -> i32); 14] = [
                ("read a neighbour's memory", &read_mem),
                ("write a neighbour's memory", &write_mem),
                ("tkill", &tkill),
                ("rt_sigqueueinfo", &sigqueue),
                ("rt_tgsigqueueinfo", &tgsigqueue),
                ("process_madvise", &madvise),
                ("pidfd_getfd", &steal_fd),
                ("sched_setscheduler", &scheduler),
                ("sched_setparam", &schedparam),
                ("ioprio_set", &ioprio),
                ("move_pages", &move_p),
                ("migrate_pages", &migrate),
                ("perf_event_open", &perf),
                ("kcmp", &compare),
            ];
            let mut open = vec![];
            // The read must actually work with no walls: otherwise the control proves nothing. A host that refuses
            // the call to everybody has nothing to test here; that is said aloud, not failed.
            let read_control = child(read_mem);
            if read_control != 0 {
                end_other();
                crate::not_run::not_run(&format!("this host refuses process_vm_readv to everybody (the control returned {read_control})"));
                return;
            }
            for (name, way) in ways {
                // The control: without walls the way is not killed; behind the walls the filter ends it at the call,
                // whatever the host would answer, so the answer of the host is not what is tested here.
                assert_ne!(child(way), SIGSYS, "the control: {name} is not killed on its own, without walls");
                for (who, walls) in [
                    ("server", &(|| _ = process(Role::Server, &[], &[]).unwrap()) as &dyn Fn()),
                    ("front", &|| front(false)),
                    ("its threads", &|| front(true)),
                ] {
                    if child(|| {
                        walls();
                        way()
                    }) != SIGSYS
                    {
                        open.push(format!("{who}: {name}"));
                    }
                }
            }
            end_other();
            assert!(open.is_empty(), "reached a neighbour through: {open:?}");
        }
    }
}
