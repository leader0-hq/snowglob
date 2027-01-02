//! How a confined thread stops and hands over to the kernel process, and goes on. Nothing else knows that it is seccomp.
//! The other side is stub/enter.h. To swap it: `Door::new`, `wait`, `resume` here, `stop` and the filters there.
use snowglob_glint::say;
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};

#[repr(C)]
#[derive(Default, Clone, Copy)]
pub(crate) struct Notif {
    id: u64,
    pid: u32,
    flags: u32,
    pub(crate) nr: i32,
    arch: u32,
    ip: u64,
    pub(crate) args: [u64; 6],
}
#[repr(C)]
struct Resp {
    id: u64,
    val: i64,
    error: i32,
    flags: u32,
}
const RECV: u32 = 0xc050_2100;
/// Whether `wait` has to ask first if anybody is left. Until `learn` knows better: yes, which is right everywhere.
static ASK: AtomicBool = AtomicBool::new(true);
/// Before Linux 6.11 or so, waiting for a message does not end when the last thread that could send one is gone. A guest whose
/// process had to be ended took a thread of the server with it, for ever. poll does report it (since 5.9), but costs a call
/// for each stop, so find out whether we need it: wait for a process that has ended already, with a time limit.
/// Call it before there are guests. PK_ASK=1: always ask, to test and measure that here. PK_ASK=0, the control: never.
pub(crate) fn learn() {
    if let Ok(v) = snowglob_flake::switch("PK_ASK") {
        return ASK.store(v != "0", Relaxed);
    }
    // PK_CARELESS=1, the control of a test: the child allocates.
    let careless = snowglob_flake::switch("PK_CARELESS").is_ok();
    // SAFETY: between fork and _exit only plain system calls; the page is shared with nobody else.
    let ends = unsafe {
        let page = libc::mmap(std::ptr::null_mut(), 4096, 3, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0).cast::<i32>();
        if page == libc::MAP_FAILED.cast() {
            return;
        }
        let pid = libc::fork();
        if pid == 0 {
            if careless {
                drop(std::hint::black_box(Box::new(0u8)));
            }
            // It shares our descriptors, not our memory, and is the only one under the filter.
            let user = libc::syscall(libc::SYS_clone, libc::CLONE_FILES | libc::SIGCHLD, 0, 0, 0, 0);
            if user == 0 {
                let mut p = [libc::sock_filter { code: 6, jt: 0, jf: 0, k: 0x7fff_0000 }];
                let g = libc::sock_fprog { len: 1, filter: p.as_mut_ptr() };
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                page.write_volatile(libc::syscall(libc::SYS_seccomp, 1, 8, &g) as i32);
                libc::_exit(0);
            }
            if user < 0 || libc::waitpid(user as i32, std::ptr::null_mut(), 0) != user as i32 || page.read_volatile() <= 0 {
                libc::_exit(1);
            }
            // Where it does not end by itself, this signal ends us.
            let t = libc::timeval { tv_sec: 0, tv_usec: 50_000 };
            libc::signal(libc::SIGALRM, libc::SIG_DFL);
            let mut s = std::mem::zeroed();
            libc::sigemptyset(&mut s);
            libc::sigprocmask(libc::SIG_SETMASK, &s, std::ptr::null_mut());
            libc::setitimer(libc::ITIMER_REAL, &libc::itimerval { it_interval: std::mem::zeroed(), it_value: t }, std::ptr::null_mut());
            let mut n = Notif::default();
            // ENOENT says that all are gone. Any other answer tells us nothing, and then we ask.
            let r = libc::ioctl(page.read_volatile(), RECV as _, &mut n);
            libc::_exit(if r < 0 && *libc::__errno_location() == libc::ENOENT { 0 } else { 1 });
        }
        let mut st = 1;
        while pid > 0 && libc::waitpid(pid, &mut st, 0) < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {}
        libc::munmap(page.cast(), 4096);
        st == 0
    };
    ASK.store(!ends, Relaxed);
}
/// Whether each stop costs a call more, because of what `learn` found.
pub fn asks() -> bool {
    ASK.load(Relaxed)
}
/// The controls of `pk pause`. PK_ONCE=1: a call that the host makes again counts as the end of the process, as it once did.
/// PK_ONCE=2: it is waited for, but if our answer had gone out already, it counts as a new one.
pub(crate) fn once() -> u8 {
    static ON: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *ON.get_or_init(|| snowglob_flake::switch("PK_ONCE").ok().and_then(|v| v.parse().ok()).unwrap_or(0))
}
fn again() -> bool {
    once() != 1
}
/// How often the host made a call again after our answer.
pub(crate) static REPEATED: AtomicU64 = AtomicU64::new(0);
/// One seccomp listener: the thread behind it is blocked in the host kernel from `wait` until `resume`.
pub(crate) struct Door {
    fd: OwnedFd,
    id: u64,
    /// The only instruction this call may come from: that of the first one.
    ip: u64,
    /// A second call that may come from elsewhere.
    also: Option<i32>,
    /// The number of the last call that got its answer: its thread counts them, in the third argument.
    answered: Option<u64>,
    /// The number of the one that waits.
    count: u64,
    /// For a test: take a call that was made again for a new one, as we once did.
    fooled: bool,
}
impl Door {
    pub fn new(fd: OwnedFd, also: Option<i32>) -> Door {
        Door { fd, id: 0, ip: 0, also, answered: None, count: 0, fooled: once() == 2 }
    }
    /// Whether somebody is there who stops or may do so later. Returns when he stops or is gone.
    fn anybody(&self) -> bool {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid entry.
        while unsafe { libc::poll(&mut p, 1, -1) } < 0 {
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
                return false;
            }
        }
        p.revents & libc::POLLIN != 0
    }
    /// Until the thread stops. `None`: it is gone, or stopped where it must not.
    pub(crate) fn wait(&mut self) -> Option<Notif> {
        let mut n = Notif::default();
        loop {
            // Gone between the two calls: then there is a message, and taking it fails.
            if asks() && !self.anybody() {
                return None;
            }
            // SAFETY: `n` is the 80-byte structure this ioctl fills.
            if unsafe { libc::ioctl(self.fd.as_raw_fd(), RECV as _, &mut n) } == 0 {
                self.id = n.id;
                self.count = n.args[2];
                // A signal of the host's came in the moment of our answer: we were told that it arrived, but the call is made again. To
                // take it for the next one would be to believe that work is done which has not begun, such as taking memory away. A
                // guest that counts wrong gets answers without end, and the watchdog ends it when its time is up.
                if self.answered == Some(self.count) && !self.fooled {
                    REPEATED.fetch_add(1, Relaxed);
                    if self.answer() || std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOENT) {
                        n = Notif::default();
                        continue;
                    }
                    return None;
                }
                if self.ip == 0 && Some(n.nr) != self.also {
                    self.ip = n.ip;
                }
                if self.ip != n.ip && Some(n.nr) != self.also {
                    say!("", "worker", "native: stop call from {:#x}", n.ip);
                    return None;
                }
                return Some(n);
            }
            match std::io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => {}
                // Its message was taken back: a signal of the host's interrupted the call, and it is made again; or it is gone.
                Some(libc::ENOENT) if again() && !self.gone() => {}
                _ => return None,
            }
            n = Notif::default();
        }
    }
    /// Nobody is left who could send a message.
    fn gone(&self) -> bool {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: one valid entry.
        unsafe { libc::poll(&mut p, 1, 0) != 0 }
    }
    fn answer(&self) -> bool {
        let r = Resp { id: self.id, val: 0, error: 0, flags: 0 };
        // SAFETY: `r` is the 24-byte structure this ioctl reads.
        unsafe { libc::ioctl(self.fd.as_raw_fd(), 0xc018_2101u32 as _, &r) == 0 }
    }
    /// Let it go on. It sees everything written before.
    ///
    /// Whoever stops us and lets us go on (Ctrl-Z, `docker pause`, a laptop that sleeps) interrupts the call that the thread waits in. The
    /// host makes it again, from the same place with the same registers, but as a new message: the answer to the old one reaches nobody.
    /// The thread ran nothing in between, so the new message gets the answer.
    pub(crate) fn resume(&mut self) -> bool {
        loop {
            if self.answer() {
                self.answered = Some(self.count);
                return true;
            }
            if std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) || !again() || self.wait().is_none() {
                return false;
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::super::abi;
    use super::*;
    use std::os::fd::FromRawFd;
    /// A process that does nothing but stop, and another that stops and continues it all the time as Ctrl-Z and `fg` do. Every one of its
    /// calls must reach us once, in order. The number of the last one and the work it stands for are in a shared page.
    /// `go` says whether to go on after so many stops, with so many calls made again for them. Returns both numbers, or what was wrong.
    fn storm(fooled: bool, go: impl Fn(u64, u64) -> bool) -> Result<(u64, u64), String> {
        // SAFETY: the children make plain system calls only and share one page with us.
        unsafe {
            let page = libc::mmap(std::ptr::null_mut(), 4096, 3, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0).cast::<u64>();
            assert!(page != libc::MAP_FAILED.cast());
            let stops = page.add(1);
            let mut sv = [0i32; 2];
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, sv.as_mut_ptr()), 0);
            let user = libc::fork();
            if user == 0 {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                let load = |k| libc::sock_filter { code: 0x20, jt: 0, jf: 0, k };
                let ret = |k| libc::sock_filter { code: 6, jt: 0, jf: 0, k };
                let mut p =
                    [load(0), libc::sock_filter { code: 0x15, jt: 1, jf: 0, k: abi::NR_STOP as u32 }, ret(0x7fff_0000), ret(0x7fc0_0000)];
                let g = libc::sock_fprog { len: 4, filter: p.as_mut_ptr() };
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                let l = libc::syscall(libc::SYS_seccomp, 1, 8, &g) as i32;
                // Shares its descriptors with nobody, so it sends the number, and we open it through its pidfd.
                libc::write(sv[1], (&l as *const i32).cast(), 4);
                let mut i = 0u64;
                loop {
                    i += 1;
                    page.write_volatile(i);
                    libc::syscall(abi::NR_STOP as i64, 0, 0, i);
                }
            }
            let mut l = -1i32;
            assert_eq!(libc::read(sv[0], (&mut l as *mut i32).cast(), 4), 4);
            let pidfd = libc::syscall(libc::SYS_pidfd_open, user, 0) as i32;
            let fd = libc::syscall(libc::SYS_pidfd_getfd, pidfd, l, 0) as i32;
            assert!(l >= 0 && fd >= 0, "no listener: {l} {fd}");
            // The caller, we and the pest on a CPU each: how often it happens depends on that, and the host would choose anew each time.
            let mut all: libc::cpu_set_t = std::mem::zeroed();
            let size = std::mem::size_of_val(&all);
            assert_eq!(libc::sched_getaffinity(0, size, &mut all), 0);
            let ours: Vec<usize> = (0..libc::CPU_SETSIZE as usize).filter(|c| libc::CPU_ISSET(*c, &all)).collect();
            let on = |pid: i32, nth: usize| {
                let mut one: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(ours[nth % ours.len()], &mut one);
                assert_eq!(libc::sched_setaffinity(pid, size, &one), 0);
            };
            on(user, 0);
            on(0, 1);
            let me = libc::getpid();
            let pest = libc::fork();
            if pest == 0 {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                on(0, 2);
                while libc::getppid() == me && libc::kill(user, libc::SIGSTOP) == 0 {
                    libc::kill(user, libc::SIGCONT);
                    stops.write_volatile(stops.read_volatile() + 1);
                    libc::usleep(20);
                }
                libc::_exit(0);
            }
            let before = REPEATED.load(Relaxed);
            let again = || REPEATED.load(Relaxed) - before;
            let mut d = Door::new(OwnedFd::from_raw_fd(fd), None);
            d.fooled = fooled;
            let (mut want, mut r) = (0, Ok(0));
            while r.is_ok() && go(stops.read_volatile(), again()) {
                want += 1;
                let n = d.wait().map(|n| (n.args[2], page.read_volatile()));
                if n != Some((want, want)) {
                    r = Err(format!("call {want}: got {n:?}"));
                } else if !d.resume() {
                    r = Err(format!("call {want}: gone"));
                }
            }
            for p in [pest, user] {
                libc::kill(p, libc::SIGKILL);
                libc::waitpid(p, std::ptr::null_mut(), 0);
            }
            sv.iter().chain([&pidfd]).for_each(|f| _ = libc::close(*f));
            let seen = (stops.read_volatile(), again());
            libc::sched_setaffinity(0, size, &all);
            libc::munmap(page.cast(), 4096);
            println!("{want} calls, {} stops, {} made again after our answer", seen.0, seen.1);
            r.map(|_: i32| seen)
        }
    }
    #[test]
    fn a_call_that_the_host_makes_again_is_not_a_new_one() {
        // 6 s, and until it has happened ten times: on a host with much to do it is rare. A minute without shows nothing.
        let began = std::time::Instant::now();
        let secs = || began.elapsed().as_secs();
        let (stops, n) = storm(false, |_, n| secs() < 6 || n < 10 && secs() < 60).unwrap();
        if n == 0 {
            return println!("not enough samples: no call was made again");
        }
        // The control, and proof that this host does it at all. In so many stops it would have happened 100 times, whatever the clock says.
        let c = storm(true, |s, _| s < 100 * stops.div_ceil(n));
        assert!(c.is_err(), "{n} seen in {stops} stops, but the control found nothing: {c:?}");
    }
}
#[cfg(test)]
mod ends {
    use super::*;
    use std::os::fd::FromRawFd;
    use std::sync::atomic::AtomicI32;
    use std::time::{Duration, Instant};

    /// Starts a process that shares our descriptors and stops at every call, `spin` turns apart, for ever.
    /// Returns its door and its pid.
    unsafe fn caller(page: *mut i32, spin: u32) -> (Door, i32) {
        page.write_volatile(0);
        let pid = libc::syscall(libc::SYS_clone, libc::CLONE_FILES | libc::SIGCHLD, 0, 0, 0, 0) as i32;
        if pid == 0 {
            // Not to wait for ever for a test that has ended, with its output held open.
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            // getppid stops, everything else goes on.
            let f = |code: u16, jt, jf, k| libc::sock_filter { code, jt, jf, k };
            let mut p = [f(0x20, 0, 0, 0), f(0x15, 0, 1, libc::SYS_getppid as u32), f(6, 0, 0, 0x7fc0_0000), f(6, 0, 0, 0x7fff_0000)];
            let g = libc::sock_fprog { len: 4, filter: p.as_mut_ptr() };
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            page.write_volatile(libc::syscall(libc::SYS_seccomp, 1, 8, &g) as i32);
            let mut calls = 0u64;
            loop {
                calls += 1;
                libc::syscall(libc::SYS_getppid, 0, 0, calls);
                (0..spin).for_each(|i| {
                    std::hint::black_box(i);
                });
            }
        }
        while page.read_volatile() == 0 {
            std::hint::spin_loop();
        }
        let fd = page.read_volatile();
        assert!(pid > 0 && fd > 0, "{pid} {fd}");
        (Door::new(OwnedFd::from_raw_fd(fd), None), pid)
    }
    extern "C" fn nothing(_: i32) {}

    /// The process behind a door is ended at any moment: before the poll, between it and the receive, after either, while
    /// signals interrupt us. The wait must end each time, soon, and never before the process does.
    #[test]
    fn a_wait_ends_with_the_process_at_any_moment() {
        // SAFETY: plain system calls on memory and processes of this test.
        unsafe {
            let page = libc::mmap(std::ptr::null_mut(), 4096, 3, libc::MAP_SHARED | libc::MAP_ANONYMOUS, -1, 0).cast::<i32>();
            let mut a: libc::sigaction = std::mem::zeroed();
            a.sa_sigaction = nothing as extern "C" fn(i32) as usize;
            libc::sigaction(libc::SIGUSR2, &a, std::ptr::null_mut());
            let me = libc::pthread_self() as usize;
            learn();
            let learnt = asks();
            // Always asking is right everywhere; not asking only where the host was found to need no question.
            for ask in [true, false] {
                if learnt && !ask {
                    continue;
                }
                ASK.store(ask, Relaxed);
                let (mut stops, mut slowest) = (0u64, Duration::ZERO);
                for round in 0..2000u32 {
                    let (mut door, pid) = caller(page, round % 7 * 200);
                    let (killed, back) = (AtomicI32::new(0), AtomicBool::new(false));
                    std::thread::scope(|s| {
                        s.spawn(|| {
                            let t = Instant::now();
                            while t.elapsed() < Duration::from_nanos((round as u64 * 7919) % 150_000) {
                                if round % 3 == 0 {
                                    libc::pthread_kill(me as _, libc::SIGUSR2);
                                }
                            }
                            killed.store(1, Relaxed);
                            libc::kill(pid, libc::SIGKILL);
                            // Before Linux 6.11 or so nobody hears that it is gone until somebody has taken note of its end. For
                            // the confined processes the kernel does that at once, as their parent ignores SIGCHLD (stub.c).
                            assert_eq!(libc::waitpid(pid, std::ptr::null_mut(), 0), pid);
                            let t = Instant::now();
                            while !back.load(Relaxed) {
                                // No way out of a wait that never ends but to end the test.
                                if t.elapsed() > Duration::from_secs(20) {
                                    eprintln!("the wait of round {round} never ends, asking: {ask}");
                                    libc::_exit(101);
                                }
                                std::thread::yield_now();
                            }
                            slowest = slowest.max(t.elapsed());
                        });
                        while door.wait().is_some() {
                            stops += 1;
                            door.resume();
                        }
                        assert_eq!(killed.load(Relaxed), 1, "round {round}: given up while the process lives");
                        back.store(true, Relaxed);
                    });
                }
                println!("asking: {ask}, {stops} stops, slowest end {slowest:?}");
                assert!(stops > 2000, "it hardly ever stopped, so nothing was raced: {stops}");
            }
            ASK.store(learnt, Relaxed);
            libc::munmap(page.cast(), 4096);
        }
    }
    /// Only the one answer that means "all are gone" counts as good news. Any other error, and we ask.
    #[test]
    fn learning_takes_no_other_error_for_good_news() {
        // SAFETY: a child that makes plain calls. It has one thread, as `learn` wants.
        let st = unsafe {
            let pid = libc::fork();
            if pid == 0 {
                // From here on ioctl fails.
                let f = |code: u16, jt, jf, k| libc::sock_filter { code, jt, jf, k };
                let mut p = [
                    f(0x20, 0, 0, 0),
                    f(0x15, 0, 1, libc::SYS_ioctl as u32),
                    f(6, 0, 0, 0x0005_0000 | libc::EPERM as u32),
                    f(6, 0, 0, 0x7fff_0000),
                ];
                let g = libc::sock_fprog { len: 4, filter: p.as_mut_ptr() };
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                if libc::syscall(libc::SYS_seccomp, 1, 0, &g) != 0 {
                    libc::_exit(3);
                }
                ASK.store(false, Relaxed);
                learn();
                libc::_exit(if asks() { 0 } else { 1 });
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            st
        };
        assert_eq!(st, 0, "a refused call was taken for a host that needs no question");
    }
}

/// What a child does between `fork` and the program that it becomes, while other threads of ours may hold any lock.
#[cfg(test)]
mod after_fork_tests {
    use super::*;
    use crate::after_fork;
    const NAME: &str = "native::enter::after_fork_tests::a_new_process_allocates_nothing_before_its_program";

    #[test]
    fn a_new_process_allocates_nothing_before_its_program() {
        if !after_fork::here() {
            let (ok, said) = after_fork::passed(&mut after_fork::again(NAME));
            return assert!(ok, "{said}");
        }
        let n = after_fork::calls(learn);
        assert_eq!(n, 0, "calls of the allocator between fork and exec");
    }
    /// The control: the child allocates once.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_new_process_that_allocates_is_noticed() {
        let (ok, said) = after_fork::passed(after_fork::again(NAME).env("PK_CARELESS", "1"));
        assert!(!ok && said.contains("calls of the allocator between fork and exec"), "{said}");
    }
}
