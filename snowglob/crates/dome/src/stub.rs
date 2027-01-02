//! The program of the confined processes, stub/stub.c: the zygote, which puts up the second and the third lock (`wall`, `fence`) and
//! starts the workers, and the workers, whose threads run guest code under the filter that traps every call of the guest. build.rs
//! makes it from stub/; the engine reads the numbers that both share (stub/abi.h) itself (crates/flurry/build.rs).

/// The program, from which the zygote is started.
pub static ELF: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/stub.elf"));

#[cfg(test)]
mod tests {
    use std::os::fd::{FromRawFd, OwnedFd, RawFd};

    fn cvt(r: i64, what: &str) -> i64 {
        if r < 0 {
            panic!("{what}: {}", std::io::Error::last_os_error());
        }
        r
    }
    fn memfd(name: &str, len: usize) -> OwnedFd {
        let n = std::ffi::CString::new(name).unwrap();
        // SAFETY: a valid name; the descriptor is new and ours.
        unsafe {
            let fd = cvt(libc::memfd_create(n.as_ptr(), libc::MFD_CLOEXEC) as i64, "memfd") as RawFd;
            cvt(libc::ftruncate(fd, len as i64) as i64, "ftruncate");
            OwnedFd::from_raw_fd(fd)
        }
    }

    /// The stub tests fork without the alone run of the sandbox tests: they take the lock of testwait::Serial instead, so no
    /// two of them run at once and a copy made by `fork` never waits for a lock that another test's thread holds.
    fn serial() -> crate::testwait::Serial {
        crate::testwait::Serial::take("dome-forks", crate::testwait::LOCK_DEADLINE)
    }

    /// The compiler has nothing to say about any build of the stub, with the warnings that build.sh asks for: a build script's output isn't shown
    /// to anybody, so they are errors here. Each build has a control, a copy of the sources with a function that nobody calls.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_stub_builds_without_a_warning() {
        const BUILDS: &[(&str, &str)] = &include!("../stub/builds.rs");
        let from = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("stub");
        if !from.join("build.sh").exists() || std::process::Command::new("gcc").arg("--version").output().is_err() {
            return crate::not_run::not_run("the sources of the stub or gcc are not here");
        }
        let all = std::env::temp_dir().join(format!("snowglob-stub-warnings-{}", std::process::id()));
        for planted in [false, true] {
            let dir = all.join(planted.to_string());
            std::fs::create_dir_all(&dir).unwrap();
            for f in std::fs::read_dir(&from).unwrap() {
                let f = f.unwrap();
                std::fs::copy(f.path(), dir.join(f.file_name())).unwrap();
            }
            if planted {
                let text = std::fs::read_to_string(dir.join("stub.c")).unwrap();
                std::fs::write(dir.join("stub.c"), text + "static int nobody_calls_this(void){return 1;}\n").unwrap();
            }
            for (name, flags) in BUILDS {
                let mut c = std::process::Command::new(dir.join("build.sh"));
                // What a run under a sanitizer adds is not what ships.
                c.env_remove("SNOWGLOB_STUB_CFLAGS");
                let o = c.arg(dir.join(name)).arg(format!("{flags} -Werror")).output().unwrap();
                let said = String::from_utf8_lossy(&o.stderr).into_owned();
                if planted {
                    assert!(
                        !o.status.success() && said.contains("nobody_calls_this"),
                        "{name}: the planted function was not noticed: {said}"
                    );
                } else {
                    assert!(o.status.success() && said.is_empty(), "{name}: {said}");
                }
            }
        }
        std::fs::remove_dir_all(&all).unwrap();
    }

    /// The worker's second lock besides seccomp (stub/stub.c `wall`): a confined process can open no file, reach no
    /// network, connect to no abstract unix socket outside its domain and signal nothing outside it, with every
    /// capability stripped. The probe build of the stub runs exactly the `wall` the real zygote applies and then tries
    /// each of these from a process not yet under the tight guest filter; the control build (`_nowall`) leaves the lock
    /// out, so each thing it can reach succeeds. Without the lock a worker that escaped its machine would face only
    /// seccomp; with it, even a hole in that filter reaches a kernel that forbids the file, the socket and the signal.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn a_worker_cannot_reach_the_host_or_another_tenant() {
        let _s = serial();
        use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
        // An abstract unix listener outside the worker's Landlock domain, so the abstract-unix scope has a real target to
        // deny (with none listening, a connect fails with ECONNREFUSED before the scope is consulted).
        let listener = {
            use std::os::linux::net::SocketAddrExt;
            std::os::unix::net::SocketAddr::from_abstract_name(b"moteprb").and_then(|a| std::os::unix::net::UnixListener::bind_addr(&a))
        };
        // A PATHNAME unix listener the probe tries to reach: Landlock does not gate connecting to one, so under the wall
        // alone the connect succeeds. It documents that the wall is not what stops it: the filters are, the guest's and the zygote's.
        let _ = std::fs::remove_file("/tmp/moteprb.sock");
        let path_listener = std::os::unix::net::UnixListener::bind("/tmp/moteprb.sock");
        // Run one probe ELF and return the seven errnos it reports (0 means the call succeeded).
        let run = |elf: &[u8]| -> [i64; 7] {
            // SAFETY: between fork and execve only async-signal-safe calls; the parent reaps the one child it forked.
            unsafe {
                let bin = memfd("probe", elf.len());
                cvt(libc::pwrite(bin.as_raw_fd(), elf.as_ptr().cast(), elf.len(), 0) as i64, "write probe");
                let mut fds = [0; 2];
                cvt(libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0, fds.as_mut_ptr()) as i64, "socketpair");
                let (rd, wr) = (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]));
                // The child puts its socket on 1 and 6. What it still needs may have these numbers, when a test beside us holds others.
                let above =
                    |f: OwnedFd| OwnedFd::from_raw_fd(cvt(libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 10) as i64, "dup") as i32);
                let (bin, wr) = (above(bin), above(wr));
                let (argv, envp) = ([c"probe".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
                let pid = cvt(libc::fork() as i64, "fork") as i32;
                if pid == 0 {
                    // One that hangs ends with SIGALRM; the alarm stays across the exec.
                    libc::alarm(300);
                    libc::dup2(wr.as_raw_fd(), 1);
                    libc::dup2(wr.as_raw_fd(), 6);
                    libc::syscall(libc::SYS_execveat, bin.as_raw_fd(), c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    libc::_exit(99);
                }
                drop(wr);
                let mut buf = [0u8; 56];
                crate::testwait::read_with_deadline(
                    rd.as_raw_fd(),
                    &mut buf,
                    "the seven errnos of the stub probe",
                    crate::testwait::DEADLINE,
                );
                crate::testwait::wait_pid(pid, "the stub probe", crate::testwait::DEADLINE);
                std::array::from_fn(|i| i64::from_le_bytes(buf[i * 8..i * 8 + 8].try_into().unwrap()))
            }
        };
        // SAFETY: a plain query of the Landlock ABI (landlock_create_ruleset(NULL, 0, VERSION)).
        let abi = unsafe { libc::syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) };
        let wall = run(include_bytes!(concat!(env!("OUT_DIR"), "/stub_probe.elf")));
        let bare = run(include_bytes!(concat!(env!("OUT_DIR"), "/stub_probe_nowall.elf")));
        // Control: with the lock left out, a worker opens the host file and signals the test process.
        assert_eq!(bare[0], 0, "control: a host file opened without the lock");
        assert_eq!(bare[3], 0, "control: a signal was allowed without the lock");
        // With the lock a host file is refused on every Landlock ABI.
        assert_eq!(wall[0], libc::EACCES as i64, "a worker opened a host file ({wall:?})");
        // TCP bind/connect is handled from ABI 4, the abstract-unix and signal scopes from ABI 6.
        if abi >= 4 {
            assert_eq!(wall[1], libc::EACCES as i64, "a worker reached TCP ({wall:?})");
            assert_ne!(bare[1], libc::EACCES as i64, "control: TCP was not refused by Landlock");
        }
        if abi >= 6 && listener.is_ok() {
            assert_eq!(wall[2], libc::EPERM as i64, "a worker connected to an abstract socket outside its domain ({wall:?})");
            assert_eq!(wall[3], libc::EPERM as i64, "a worker signalled outside its domain ({wall:?})");
            assert_eq!(bare[2], 0, "control: the abstract socket connected");
        }
        // The boundary of the wall: Landlock gates only the ABSTRACT unix namespace and covers neither io_uring nor
        // unshare, so for a pathname-unix connect (res[4]), io_uring_setup (res[5]) and unshare of a user namespace
        // (res[6]) the wall must add nothing — the guest seccomp filter (the first lock) is what denies them. We assert
        // the walled and control builds agree on all three, so that a change which made the *wall* start covering them,
        // or a widening that let one through differently, is noticed and the two locks' division of labour stays honest.
        for i in 4..7 {
            assert_eq!(wall[i], bare[i], "the wall changed a call Landlock does not cover (res[{i}]: wall {wall:?} vs control {bare:?})");
        }
        // And, where the test could listen on the pathname socket, show the connect actually succeeds under the wall
        // alone — Landlock is not what stops a worker reaching a pathname unix socket.
        if path_listener.is_ok() {
            assert_eq!(wall[4], 0, "a pathname unix socket was not reachable under the wall alone ({wall:?})");
        }
        // The process that starts the others has a filter as well, and what it starts has it before its own: nothing of this is even tried,
        // whether Landlock knows the call or not.
        assert_eq!(
            run(include_bytes!(concat!(env!("OUT_DIR"), "/stub_probe_fence.elf"))),
            [1000; 7],
            "the zygote could make a call that it has no use for"
        );
        drop(listener);
        drop(path_listener);
        let _ = std::fs::remove_file("/tmp/moteprb.sock");
    }

    /// A filter around the worker that answers EPERM (not ENOSYS/EOPNOTSUPP) to a step of the second lock must not leave
    /// the worker weakened: `wall()` must DIE rather than run on, because "the server already checked" is another process
    /// at another moment. Two steps are attacked: `landlock_create_ruleset` (DIE 35) and `PR_SET_NO_NEW_PRIVS` (DIE 37) —
    /// the latter matters because, as uid 0 with CAP_SYS_ADMIN, the guest seccomp filter installs even when no_new_privs
    /// failed, so a silently-unchecked failure would leave the guest able to gain privileges. The control is the same
    /// probe with no filter: it reaches the end and exits 0.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn wall_dies_when_landlock_is_refused() {
        let _s = serial();
        use std::os::fd::AsRawFd;
        // Run the probe ELF (whose cmain calls wall() first), optionally behind a seccomp filter that answers `errno`
        // to syscall `nr` (and, when `arg0` is set, only when the call's first argument equals it — so one prctl option
        // can be failed while another is let through) and allows everything else. Returns the probe process's exit code.
        let run = |errno: u32, nr: u32, arg0: Option<u32>| -> i32 {
            // SAFETY: between fork and execve only async-signal-safe calls; the parent reaps its one child.
            unsafe {
                let elf = include_bytes!(concat!(env!("OUT_DIR"), "/stub_probe.elf"));
                let bin = memfd("probe", elf.len());
                cvt(libc::pwrite(bin.as_raw_fd(), elf.as_ptr().cast(), elf.len(), 0) as i64, "write probe");
                let (argv, envp) = ([c"probe".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
                let pid = cvt(libc::fork() as i64, "fork") as i32;
                if pid == 0 {
                    // One that hangs ends with SIGALRM; the alarm stays across the exec.
                    libc::alarm(300);
                    let null = libc::open(c"/dev/null".as_ptr(), libc::O_WRONLY);
                    libc::dup2(null, 1);
                    if errno != 0 {
                        // seccomp_data: nr at offset 0, args[0] low 32 bits at offset 16. The RET_ERRNO and RET_ALLOW are
                        // the last two cells; each JEQ's jf jumps to RET_ALLOW. Without arg0 the filter is the first four.
                        let deny = libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0x0005_0000 | errno };
                        let allow = libc::sock_filter { code: 0x06, jt: 0, jf: 0, k: 0x7fff_0000 };
                        let prog: Vec<libc::sock_filter> = if let Some(a) = arg0 {
                            vec![
                                libc::sock_filter { code: 0x20, jt: 0, jf: 0, k: 0 },  // A = nr
                                libc::sock_filter { code: 0x15, jt: 0, jf: 3, k: nr }, // nr == target ? next : allow
                                libc::sock_filter { code: 0x20, jt: 0, jf: 0, k: 16 }, // A = args[0] low
                                libc::sock_filter { code: 0x15, jt: 0, jf: 1, k: a },  // args[0] == a ? deny : allow
                                deny,
                                allow,
                            ]
                        } else {
                            vec![
                                libc::sock_filter { code: 0x20, jt: 0, jf: 0, k: 0 },  // A = nr
                                libc::sock_filter { code: 0x15, jt: 0, jf: 1, k: nr }, // nr == target ? deny : allow
                                deny,
                                allow,
                            ]
                        };
                        let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr() as *mut _ };
                        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                        libc::prctl(libc::PR_SET_SECCOMP, 2 /* FILTER */, &fp as *const _ as libc::c_ulong, 0, 0);
                    }
                    libc::syscall(libc::SYS_execveat, bin.as_raw_fd(), c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    libc::_exit(99);
                }
                let st = crate::testwait::wait_pid(pid, "the stub probe of wall_dies_when_landlock_is_refused", crate::testwait::DEADLINE);
                libc::WEXITSTATUS(st)
            }
        };
        // Attack: EPERM answered to landlock_create_ruleset (444). wall() must DIE(35), never run on unlocked.
        assert_eq!(run(libc::EPERM as u32, 444, None), 35, "wall() ran past an EPERM answer to landlock_create_ruleset");
        // Attack: EPERM answered to prctl, so PR_SET_NO_NEW_PRIVS (wall()'s first prctl) fails. As uid 0 the guest seccomp
        // filter would still install, leaving the guest able to gain privileges, so wall() must DIE(37) rather than run on.
        assert_eq!(run(libc::EPERM as u32, libc::SYS_prctl as u32, None), 37, "wall() ran past a failed PR_SET_NO_NEW_PRIVS");
        // Attack: EPERM answered to prctl only for PR_SET_DUMPABLE (option 4), so no_new_privs is let through and the next
        // prctl — PR_SET_DUMPABLE(0) — fails. wall() must DIE(38) rather than run on with a dumpable worker a same-uid
        // neighbour could ptrace or read /proc/<pid>/mem of. This is DUMPABLE's own control, distinct from the NNP one above.
        assert_eq!(
            run(libc::EPERM as u32, libc::SYS_prctl as u32, Some(libc::PR_SET_DUMPABLE as u32)),
            38,
            "wall() ran past a failed PR_SET_DUMPABLE"
        );
        // Control: no filter, so the probe applies the lock and reaches its own exit(0).
        assert_eq!(run(0, 0, None), 0, "control: the probe did not complete without a filter");
    }

    /// The process that starts the others goes on as a new one where its clone answers 0. That is the host's word, and here it says so without
    /// a new process (a filter answers in its place). It must end then, before it sends a descriptor: as a worker it would run guest code
    /// without being the child of anybody who can end it, and nobody would be left to start others. The controls: with an honest host a
    /// worker sends its descriptors, and with the look at the parent left out (`_any_parent`) the one that is no worker does.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_parent_never_goes_on_as_one_of_its_children() {
        let _s = serial();
        use std::os::fd::AsRawFd;
        // Whether descriptors came for an order to start one, whether they came from the process that got the order, and its exit code.
        let order = |elf: &[u8], lies: bool| -> (bool, bool, i32) {
            // SAFETY: between fork and execve only async-signal-safe calls; the parent reaps its one child.
            unsafe {
                let bin = memfd("zygote", elf.len());
                cvt(libc::pwrite(bin.as_raw_fd(), elf.as_ptr().cast(), elf.len(), 0) as i64, "write the program");
                let (frames, ctl, cmd) = (memfd("frames", 4096), memfd("ctl", 8 * 0x8000), memfd("cmd", 0x10000));
                let mut sv = [0; 2];
                cvt(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) as i64, "socketpair");
                let (ours, theirs) = (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]));
                let f = |code: u16, jt, jf, k| libc::sock_filter { code, jt, jf, k };
                // The clone for a process, and not the one for a thread, is answered with 0.
                let prog = [
                    f(0x20, 0, 0, 0),
                    f(0x15, 0, 3, libc::SYS_clone as u32),
                    f(0x20, 0, 0, 16),
                    f(0x15, 0, 1, (libc::SIGCHLD | libc::CLONE_PIDFD) as u32),
                    f(0x06, 0, 0, 0x0005_0000),
                    f(0x06, 0, 0, 0x7fff_0000),
                ];
                let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr().cast_mut() };
                let (argv, envp) = ([c"zygote".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
                let pid = cvt(libc::fork() as i64, "fork") as i32;
                if pid == 0 {
                    libc::alarm(60);
                    let hi = [&frames, &ctl, &cmd, &theirs, &bin].map(|f| libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100));
                    (0..4).for_each(|i| _ = libc::dup2(hi[i], 3 + i as i32));
                    if lies
                        && (libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                            || libc::prctl(libc::PR_SET_SECCOMP, 2, &fp as *const _ as libc::c_ulong, 0, 0) != 0)
                    {
                        libc::_exit(98);
                    }
                    libc::syscall(libc::SYS_execveat, hi[4], c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    libc::_exit(99);
                }
                drop(theirs);
                // A worker that has started waits for us, so this is how long we do. Most ends come before, with the end of the link.
                let t = libc::timeval { tv_sec: 20, tv_usec: 0 };
                libc::setsockopt(ours.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&t as *const libc::timeval).cast(), 16);
                let mut m = [0i64; 3];
                let mut hear = || (libc::recv(ours.as_raw_fd(), m.as_mut_ptr().cast(), 24, 0), m);
                let hello = hear();
                assert_eq!((hello.0, hello.1[0]), (16, 0x6d6f_7465_6c6f_636b), "the program did not start");
                // The first place, one thread for guests.
                assert_eq!(libc::send(ours.as_raw_fd(), [0i64, 1].as_ptr().cast(), 16, libc::MSG_NOSIGNAL), 16);
                let (mut came, mut own) = (false, false);
                // {start, what, who}: 0 and 1 come with descriptors, -2 names the new process, and -1 says that there is none.
                while let (24, [_, what, who]) = hear() {
                    if what == 0 || what == 1 {
                        (came, own) = (true, who == pid as i64);
                        break;
                    }
                }
                drop(ours);
                // It reads the end of the link, if it isn't a worker by now that never looks at it.
                if own {
                    libc::kill(pid, libc::SIGKILL);
                }
                let what = "the parent in the_parent_never_goes_on_as_one_of_its_children";
                let st = crate::testwait::wait_pid(pid, what, crate::testwait::DEADLINE);
                (came, own, if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { -1 })
            }
        };
        let any = include_bytes!(concat!(env!("OUT_DIR"), "/stub_any_parent.elf"));
        assert_eq!(order(super::ELF, false), (true, false, 0), "the control: with an honest host a worker sends its descriptors");
        assert_eq!(order(super::ELF, true), (false, false, 31), "the parent went on as a worker");
        assert_eq!(order(any, true), (true, true, -1), "the control: without the look at the parent it goes on");
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn memset_returns_the_original_destination() {
        let _s = serial();
        use std::os::fd::AsRawFd;
        let run = |elf: &[u8]| -> i32 {
            unsafe {
                let bin = memfd("memset probe", elf.len());
                cvt(libc::pwrite(bin.as_raw_fd(), elf.as_ptr().cast(), elf.len(), 0) as i64, "write memset probe");
                let (argv, envp) = ([c"probe".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
                let pid = cvt(libc::fork() as i64, "fork") as i32;
                if pid == 0 {
                    libc::alarm(300);
                    libc::syscall(libc::SYS_execveat, bin.as_raw_fd(), c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    libc::_exit(99);
                }
                let st = crate::testwait::wait_pid(pid, "the memset probe", crate::testwait::DEADLINE);
                libc::WEXITSTATUS(st)
            }
        };
        assert_eq!(
            run(include_bytes!(concat!(env!("OUT_DIR"), "/stub_memset_probe_control.elf"))),
            42,
            "the control did not plant the bad return"
        );
        assert_eq!(run(include_bytes!(concat!(env!("OUT_DIR"), "/stub_memset_probe.elf"))), 0, "memset returned the advanced pointer");
    }
}
