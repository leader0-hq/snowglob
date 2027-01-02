//! How the parent of the confined processes, the zygote (stub/stub.c), is started: from the program in a memory file, with the
//! descriptors it is given and nothing else of ours, and a link to us that carries who sent each message. What it then says is the
//! engine's to check (crates/flurry/src/procs.rs `open_host`).
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// A host call's answer, or its error: a host that refuses one (no memory, no more processes under pids.max) refuses the start of
/// the zygote, and never ends the process that asked (issue 100, 7.7).
fn cvt(r: i64) -> std::io::Result<i64> {
    if r < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(r)
    }
}
/// A memory file that may hold a program: the host can be set to refuse that unless it is asked for (vm.memfd_noexec=1).
/// With 2 it refuses always. The error is the host's.
pub fn memory_file() -> Result<RawFd, i32> {
    const EXEC: u32 = 0x10;
    let err = || std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    // SAFETY: a constant name.
    match unsafe { libc::memfd_create(c"stub".as_ptr(), libc::MFD_CLOEXEC | EXEC) } {
        // Before Linux 6.3 the flag is unknown and every memory file may hold one.
        -1 if err() == libc::EINVAL => match unsafe { libc::memfd_create(c"stub".as_ptr(), libc::MFD_CLOEXEC) } {
            -1 => Err(err()),
            fd => Ok(fd),
        },
        -1 => Err(err()),
        fd => Ok(fd),
    }
}
/// Start the zygote. It gets `given` on 3, 4 and 5 (the arena, the control pages and the pages of commands) and its end of the link on 6;
/// every other descriptor of ours is closed before it runs, or it doesn't run. Returns our end of the link and its number. Call it while this process may
/// still start a program: before it confines itself.
pub fn spawn(given: [RawFd; 3]) -> std::io::Result<(OwnedFd, i32)> {
    let exe = crate::stub::ELF;
    let bin = memory_file().map_err(std::io::Error::from_raw_os_error)?;
    // SAFETY: a new descriptor.
    let bin = unsafe { OwnedFd::from_raw_fd(bin) };
    // SAFETY: the bytes live across the call.
    let n = cvt(unsafe { libc::pwrite(bin.as_raw_fd(), exe.as_ptr().cast(), exe.len(), 0) } as i64)?;
    if n as usize != exe.len() {
        return Err(std::io::Error::other("the program was written in part"));
    }
    let mut sv = [0; 2];
    // SAFETY: the call fills in two numbers.
    cvt(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) } as i64)?;
    // SAFETY: two new descriptors, ours from now on: on every way out below they are closed.
    let (ours, theirs) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
    // Every message carries the kernel's own word for who sent it, so a worker's pid is the kernel's to know at the
    // handover and a forged one in the body cannot make us signal another process. The word is put on when a message is
    // sent, not when it is read, so this comes before there is anybody who could send.
    let on = 1i32;
    // SAFETY: the option is read from `on`.
    cvt(unsafe { libc::setsockopt(ours.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PASSCRED, (&on as *const i32).cast(), 4) } as i64)?;
    let fds = [given[0], given[1], given[2], theirs.as_raw_fd()];
    let (argv, envp) = ([c"stub".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
    // PK_CARELESS=1, the control of a test: the child allocates.
    let careless = snowglob_flake::switch("PK_CARELESS").is_ok();
    // SAFETY: only async-signal-safe calls between fork and exec.
    let started = cvt(unsafe { libc::fork() } as i64)? as i32;
    if started == 0 {
        // SAFETY: as above; the child ends here, in the program or in `_exit`.
        unsafe {
            // Each step is checked: the program runs with what it is given and nothing else of ours, or not at all. A host that has no
            // close_range (before Linux 5.9) or a filter that refuses it would otherwise give it every descriptor without CLOEXEC.
            let fail = || libc::_exit(98);
            if careless {
                drop(std::hint::black_box(Box::new(0u8)));
            }
            let mut hi = [0; 5];
            for (i, f) in fds.iter().chain([&bin.as_raw_fd()]).enumerate() {
                hi[i] = libc::fcntl(*f, libc::F_DUPFD, 100);
                if hi[i] < 0 {
                    fail();
                }
            }
            for (i, &h) in hi[..4].iter().enumerate() {
                if libc::dup2(h, 3 + i as i32) < 0 {
                    fail();
                }
            }
            if libc::fcntl(hi[4], libc::F_SETFD, libc::FD_CLOEXEC) < 0
                || libc::syscall(libc::SYS_close_range, 7, hi[4] - 1, 0) != 0
                || libc::syscall(libc::SYS_close_range, hi[4] + 1, u32::MAX, 0) != 0
            {
                fail();
            }
            libc::syscall(libc::SYS_execveat, hi[4], c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
            libc::_exit(99);
        }
    }
    drop(theirs);
    Ok((ours, started))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// From now on every new process of this one fails as when the host's pids.max is reached (EAGAIN); threads still start.
    /// The fault that the tests plant, in a process of their own: a filter that answers in place of the host.
    pub fn no_more_processes() {
        // clone3 is refused as by an older host: the C library then starts threads with clone, whose flags a filter can see.
        let (enosys, eagain, ok) = (0x0005_0000 | libc::ENOSYS as u32, 0x0005_0000 | libc::EAGAIN as u32, 0x7fff_0000);
        let at = |k| libc::sock_filter { code: 0x20, jt: 0, jf: 0, k };
        let ret = |k| libc::sock_filter { code: 0x06, jt: 0, jf: 0, k };
        let jeq = |k, jt, jf| libc::sock_filter { code: 0x15, jt, jf, k };
        let prog = [
            at(0),
            jeq(libc::SYS_fork as u32, 6, 0),
            jeq(libc::SYS_vfork as u32, 5, 0),
            jeq(libc::SYS_clone3 as u32, 3, 0),
            jeq(libc::SYS_clone as u32, 0, 4),
            at(16),
            libc::sock_filter { code: 0x45, jt: 2, jf: 1, k: libc::CLONE_THREAD as u32 },
            ret(enosys),
            ret(eagain),
            ret(ok),
        ];
        let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr().cast_mut() };
        // SAFETY: the program lives across the call, which copies it.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, 2, &fp as *const _ as libc::c_ulong, 0, 0), 0);
        }
    }

    /// What the planted filter answers for `close_range`: as a host before Linux 5.9.
    fn no_close_range() {
        let (enosys, ok) = (0x0005_0000 | libc::ENOSYS as u32, 0x7fff_0000);
        let prog = [
            libc::sock_filter { code: 0x20, jt: 0, jf: 0, k: 0 },
            libc::sock_filter { code: 0x15, jt: 0, jf: 1, k: libc::SYS_close_range as u32 },
            libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: enosys },
            libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: ok },
        ];
        let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr().cast_mut() };
        // SAFETY: the program lives across the call, which copies it.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, 2, &fp as *const _ as libc::c_ulong, 0, 0), 0);
        }
    }
    /// The zygote gets the descriptors it is given and none else of ours, or doesn't run: on a host where a call that closes the
    /// others fails, a descriptor of ours without CLOEXEC (a tenant's file, a key) would be the zygote's, and its children's.
    /// In a process of its own, as the fault stays. Without the fault the same descriptor is not the zygote's either.
    #[test]
    fn the_zygote_gets_nothing_else_of_ours_or_does_not_run() {
        const ALONE: &str = "SNOWGLOB_TEST_NO_CLOSE_RANGE";
        let planted = std::env::var_os(ALONE).is_some();
        if !planted {
            let me = std::env::current_exe().unwrap();
            let o = std::process::Command::new(me)
                .args(["--exact", "zygote::tests::the_zygote_gets_nothing_else_of_ours_or_does_not_run", "--test-threads=1", "--nocapture"])
                .env(ALONE, "1")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && out.contains("1 passed"), "with the fault:\n{out}");
        }
        // A descriptor of ours that a program we start would keep: no CLOEXEC, and above those that the zygote's take the place of.
        let mut p = [0; 2];
        // SAFETY: the call fills in two numbers, which are ours; F_DUPFD makes one more without CLOEXEC.
        let high = unsafe {
            assert_eq!(libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC), 0);
            libc::fcntl(p[1], libc::F_DUPFD, 40)
        };
        assert!(high >= 40);
        let ours = std::fs::read_link(format!("/proc/self/fd/{high}")).unwrap();
        let fds = ["/dev/null"; 3].map(|p| std::fs::File::open(p).unwrap());
        if planted {
            no_close_range();
        }
        let (link, pid) = spawn(fds.each_ref().map(|f| f.as_raw_fd())).unwrap();
        // Until it runs the program, or ends.
        let t = std::time::Instant::now();
        let (mut held, mut st) = (vec![], 0);
        while t.elapsed() < std::time::Duration::from_secs(5) {
            // SAFETY: our own child.
            if unsafe { libc::waitpid(pid, &mut st, libc::WNOHANG) } == pid {
                break;
            }
            let exe = std::fs::read_link(format!("/proc/{pid}/exe")).unwrap_or_default();
            let fd = std::fs::read_dir(format!("/proc/{pid}/fd")).map(|d| d.flatten().collect::<Vec<_>>()).unwrap_or_default();
            // The program closes 0, 1 and 2, ours until then, first in its loop (stub.c): what it holds counts from there on. Until
            // the time is up, which leaves them in `held`.
            let streams = fd.iter().any(|e| e.file_name().to_str().is_some_and(|n| matches!(n, "0" | "1" | "2")));
            if exe.to_string_lossy().contains("memfd:stub") {
                held = fd.iter().filter_map(|e| std::fs::read_link(e.path()).ok()).collect();
                if !streams {
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        drop(link);
        // SAFETY: our own child.
        unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
        assert!(!held.contains(&ours), "the zygote has a descriptor of ours: {held:?}");
        // Nor its own twice.
        assert!(held.len() <= 4, "the zygote has more than it was given: {held:?} (status {st})");
    }
    /// A host that gives no more processes refuses the zygote with the error, and the process that asked goes on (issue 100, 7.7:
    /// a fork that failed under a low pids.max ended servers). In a process of its own, as the fault stays. The control is the same
    /// start without the fault, which works: it is the planted fault that is answered, and not another.
    #[test]
    fn a_host_without_processes_refuses_the_zygote() {
        const ALONE: &str = "SNOWGLOB_TEST_NO_PROCESSES";
        let given = || ["/dev/null"; 3].map(|p| std::fs::File::open(p).unwrap());
        let start = |fds: &[std::fs::File; 3]| spawn(fds.each_ref().map(|f| f.as_raw_fd()));
        if std::env::var_os(ALONE).is_none() {
            let fds = given();
            let (link, pid) = start(&fds).expect("the control: without the fault the zygote starts");
            drop(link);
            // SAFETY: our own child, not yet waited for.
            unsafe {
                crate::testwait::wait_pid(
                    pid,
                    "the control zygote of a_host_without_processes_refuses_the_zygote",
                    crate::testwait::DEADLINE,
                );
            }
            let me = std::env::current_exe().unwrap();
            let mut c = std::process::Command::new(me);
            c.args(["--exact", "zygote::tests::a_host_without_processes_refuses_the_zygote", "--test-threads=1", "--nocapture"])
                .env(ALONE, "1");
            let o = crate::testwait::run_with_deadline(
                &mut c,
                "the fault run of a_host_without_processes_refuses_the_zygote",
                crate::testwait::DEADLINE,
            );
            let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && out.contains("1 passed"), "with the fault:\n{out}");
            return;
        }
        let fds = given();
        no_more_processes();
        let r = std::panic::catch_unwind(|| start(&fds).map(|(_, pid)| pid));
        let Ok(r) = r else { panic!("the start panicked: the process that asked would end") };
        assert_eq!(r.map_err(|e| e.raw_os_error()), Err(Some(libc::EAGAIN)), "the host's error, as it is");
    }
}

/// What a child does between `fork` and the program that it becomes, while other threads of ours may hold any lock.
#[cfg(test)]
mod after_fork_tests {
    use super::*;
    use crate::after_fork;
    const NAME: &str = "zygote::after_fork_tests::a_new_process_allocates_nothing_before_its_program";

    #[test]
    fn a_new_process_allocates_nothing_before_its_program() {
        if !after_fork::here() {
            let (ok, said) = after_fork::passed(&mut after_fork::again(NAME));
            return assert!(ok, "{said}");
        }
        let n = after_fork::calls(|| {
            let fd = memory_file().unwrap();
            let (_link, pid) = spawn([fd; 3]).unwrap();
            // Not before it is the program: ended earlier, it would have done nothing that could be seen.
            let (exe, t) = (|p: i32| std::fs::read_link(format!("/proc/{p}/exe")), std::time::Instant::now());
            // SAFETY: a plain query.
            let mine = exe(unsafe { libc::getpid() }).unwrap();
            while exe(pid).is_ok_and(|e| e == mine) {
                assert!(t.elapsed().as_secs() < 10, "it never was the program");
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            // SAFETY: our own child.
            unsafe {
                libc::kill(pid, libc::SIGKILL);
                let mut st = 0;
                assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
                assert!(!libc::WIFEXITED(st) || ![98, 99].contains(&libc::WEXITSTATUS(st)), "it never was the program");
            }
        });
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
