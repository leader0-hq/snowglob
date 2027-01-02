//! Runs C programs here and on the host's Linux and compares what they print. Also checks that stopping a machine anywhere,
//! saving and restoring it changes nothing for its programs, and that damaged machines and random calls do no harm.
mod common;
use common::*;
use snowglob_crystal::*;
use snowglob_fs::{Cred, Fs};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::AtomicBool;

const PATIENCE: std::time::Duration = std::time::Duration::from_secs(60);
/// For tests that create many kernel objects until a memory limit: on a loaded host they take minutes, and the timeout
/// catches a hang in snowglob, not a slow host. The assertions are unchanged; only the wait is longer.
const PATIENCE_LOADED: std::time::Duration = std::time::Duration::from_secs(300);
/// What Linux says: the same program run by the host.
fn reference(name: &str, bin: &Path) -> std::process::Output {
    use std::os::unix::process::CommandExt;
    for attempt in 1..=2 {
        let files = [1, 2].map(|i| bin.with_extension(format!("out{i}")));
        let [out, err] = files.each_ref().map(|f| std::fs::File::create(f).unwrap());
        let mut c = Command::new(bin);
        // As in our machine: no groups beside the first. `sudo` gives root one more.
        // Nor what the program that starts the tests passes on: a guest starts with no signal ignored or blocked and with
        // score 0, while a CI runner starts its steps with SIGQUIT ignored and an oom_score_adj of its own (seen on GitHub's
        // ubuntu-latest, 29 December 2026), which Linux shows in /proc/PID/stat and oom_score.
        // SAFETY: plain libc calls, allowed between fork and exec; the path is a constant that ends in a 0.
        unsafe {
            c.pre_exec(|| {
                for s in 1..=libc::SIGRTMAX() {
                    if s != libc::SIGKILL && s != libc::SIGSTOP {
                        libc::signal(s, libc::SIG_DFL);
                    }
                }
                let none: libc::sigset_t = std::mem::zeroed();
                libc::sigprocmask(libc::SIG_SETMASK, &none, std::ptr::null_mut());
                // Lowering it needs root; where that fails, the difference stays to be seen in the comparison.
                let f = libc::open(c"/proc/self/oom_score_adj".as_ptr(), libc::O_WRONLY);
                if f >= 0 {
                    libc::write(f, b"0".as_ptr().cast(), 1);
                    libc::close(f);
                }
                if libc::geteuid() != 0 || libc::setgroups(0, std::ptr::null()) == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error())
                }
            })
        };
        #[allow(clippy::zombie_processes)] // `try_wait` until it ended, or `wait` below.
        let mut c = c.stdin(std::process::Stdio::null()).stdout(out).stderr(err).process_group(0).spawn().unwrap();
        let t = std::time::Instant::now();
        let mut status = None;
        while status.is_none() && t.elapsed() < PATIENCE {
            std::thread::sleep(std::time::Duration::from_millis(5));
            status = c.try_wait().unwrap();
        }
        if status.is_none() {
            // SAFETY: plain libc call; the group is the child's own, and the child is not reaped yet.
            unsafe { libc::kill(-(c.id() as i32), libc::SIGKILL) };
            c.wait().unwrap();
        }
        let [stdout, stderr] = files.map(|f| {
            let b = std::fs::read(&f).unwrap();
            let _ = std::fs::remove_file(f);
            b
        });
        if let Some(status) = status {
            return std::process::Output { status, stdout, stderr };
        }
        eprintln!("{name}: the host hung, not snowglob; attempt {attempt} of 2; output so far:\n{}", String::from_utf8_lossy(&stdout));
    }
    panic!("{name}: the host hung twice; snowglob was not run");
}
fn against_linux(name: &str) {
    against_linux_but(name, &[])
}
/// Where some kernels, by their version or how they were built, say `new`, we keep to `old`, which the others say. Ours may only say `old`.
fn against_linux_but(name: &str, new_old: &[(&str, &str)]) {
    let Some(bin) = build(name) else { return };
    let q = reference(name, &bin);
    let mut vm = Vm::new(machine(&bin));
    let st = vm.exec(spawn(&["/t"]));
    let (want, got) = (String::from_utf8_lossy(&q.stdout), String::from_utf8_lossy(&vm.out));
    let want: Vec<_> = want.lines().map(|l| new_old.iter().find(|(new, _)| *new == l).map_or(l, |(_, old)| old)).collect();
    let wrong: Vec<_> = want.iter().zip(got.lines()).enumerate().filter(|(_, (w, g))| *w != g).collect();
    assert!(wrong.is_empty(), "{name}: line, Linux, snowglob: {wrong:#?}");
    assert_eq!(want.len(), got.lines().count(), "{name}\n{got}");
    assert_eq!(q.status.code(), Some(st));
    let u = vm.m.usage();
    assert_eq!((u.procs, u.threads, u.mem_frames, u.open_files), (0, 0, 0, 0), "{name} leaked");
}
#[test]
fn files() {
    against_linux("files")
}
#[test]
fn list_access() {
    against_linux("list_access")
}
#[test]
fn leftovers() {
    against_linux("leftovers")
}
#[test]
fn leftovers2() {
    // Linux 7.3 refuses a write across the end of a file sealed against growing; 6.18 writes the part that fits.
    #[rustfmt::skip]
    let new_old = [
        ("sealed 4096: 1 1024 2048 4096 -1 1 1024 2048 -1 -1 1 1024 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1", "sealed 4096: 1 1024 2048 4096 4096 1 1024 2048 2048 2048 1 1024 1096 1096 1096 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1"),
        ("sealed 4097: 1 1024 2048 4096 -1 1 1024 2048 -1 -1 1 1024 -1 -1 -1 1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1", "sealed 4097: 1 1024 2048 4096 4096 1 1024 2048 2048 2048 1 1024 1096 1096 1096 1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1 -1"),
        ("sealed 9000: 1 1024 2048 4096 8192 1 1024 2048 4096 -1 1 1024 2048 4096 -1 1 1024 2048 4096 -1 1 1024 2048 -1 -1 1 -1 -1 -1 -1 1 -1 -1 -1 -1 -1 -1 -1 -1 -1", "sealed 9000: 1 1024 2048 4096 8192 1 1024 2048 4096 6144 1 1024 2048 4096 5192 1 1024 2048 4096 4096 1 1024 2048 3192 3192 1 -1 -1 -1 -1 1 -1 -1 -1 -1 -1 -1 -1 -1 -1"),
    ];
    against_linux_but("leftovers2", &new_old)
}
/// F_SETOWN_EX and F_GETOWN_EX, and so glibc's F_GETOWN, which asks with the latter. Found by running snowglob's tests in snowglob.
#[test]
fn the_owner_of_a_file_is_asked_and_set_with_ex() {
    against_linux("ownex")
}
/// Signal-driven I/O (issue #221): SIGIO to the owner when a pipe or a socket becomes readable or writable, plain or with the
/// descriptor and the reason, to a process, a group or a thread; and the flag as Linux keeps it, also where nobody is told.
#[test]
fn signal_driven_io_is_as_in_linux() {
    against_linux("sigio")
}
/// The same, saved and read back at many moments: who has signal-driven I/O on, through which descriptor, and who set the owner.
#[test]
fn signal_driven_io_is_stored() {
    same_when_stored("sigio")
}
/// What a program prints is the same when its machine is saved and read back at many moments.
fn same_when_stored(name: &str) {
    let Some(bin) = build(name) else { return };
    let mut plain = Vm::new(machine(&bin));
    plain.exec(spawn(&["/t"]));
    // The program computes little: on a fast host it is over in 8 or 9 turns of 3 ms. Shorter turns until it was saved often
    // enough. Not short ones at once: a turn shorter than what a restore costs gets nowhere.
    let mut saved = 0;
    for turn in (0..7).map(|i| 3_000_000 >> i) {
        let (mut cpu, mut m, mut out) = (cpus(), machine(&bin), Vec::new());
        saved = 0;
        m.spawn(spawn(&["/t"])).unwrap();
        while !m.processes().is_empty() && saved < 3000 {
            out.extend(run_for(&mut cpu, &mut m, turn));
            if let Run::Idle { wake_at: Some(t) } = cpu.run(&mut m, 1, &AtomicBool::new(false)) {
                m.advance_to(t);
            }
            (m, saved) = (reload(&m), saved + 1);
        }
        out.extend(text(m.events()));
        assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "after {saved} saves, turns of {turn} ns");
        if saved > 10 {
            println!("saved {saved} times, turns of {turn} ns");
            return;
        }
    }
    panic!("saved only {saved} times");
}
/// Whom SIGIO may reach: who set the owner must be root, or share a user with the process, as Linux's sigio_perm says. Else a
/// user's process could have another user's process killed by SIGIO. Run as root, compared with what Linux said as root.
#[test]
fn whom_sigio_may_reach_is_as_in_linux() {
    let Some(bin) = build("sigio_perm") else { return };
    let mut vm = Vm::new(machine(&bin));
    let st = vm.exec(spawn(&["/t"]));
    let got = String::from_utf8_lossy(&vm.out);
    let want = include_str!("guest/sigio_perm.txt");
    for (w, g) in want.lines().zip(got.lines()) {
        assert_eq!(w, g, "Linux left, snowglob right");
    }
    assert_eq!((got.lines().count(), st), (want.lines().count(), 0), "{got}");
}
/// The control of the test above: with any process told (PK_SIGIOANYONE=1), it notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_anyone_told_by_sigio_it_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_SIGIOANYONE", "1");
        }
        let out = c.args(["--exact", "whom_sigio_may_reach_is_as_in_linux"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("Linux left, snowglob right"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// What of it is refused here, openly, where Linux has it: F_SETSIG with another signal than SIGIO, and turning it on for a
/// terminal, its master or inotify. Not compared with Linux, which accepts all of these.
#[test]
fn what_signal_driven_io_has_not_is_refused() {
    let Some(bin) = build("sigio_refused") else { return };
    let mut vm = Vm::new(machine(&bin));
    let st = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out);
    assert_eq!(st, 0, "{out}");
    let want = "\
F_SETSIG SIGUSR1: -1 EINVAL
F_SETSIG SIGRTMIN: -1 EINVAL
F_SETSIG 65: -1 EINVAL
F_SETSIG SIGIO: 0 ok
F_GETSIG: 29
F_SETSIG 0: 0 ok
F_GETSIG: 0
pty master F_SETFL O_ASYNC: -1 EINVAL
pty master FIOASYNC on: -1 EINVAL
pty master FIOASYNC off: 0 ok
pty master F_GETFL O_ASYNC: 0
pty opened O_ASYNC: F_GETFL O_ASYNC 1
pty F_SETFL without O_ASYNC: 0 ok
pty FIOASYNC off: 0 ok
pty F_SETFL O_ASYNC: 0 ok
pty FIOASYNC on, the flag set: 0 ok
inotify F_SETFL O_ASYNC: -1 EINVAL
inotify FIOASYNC on: -1 EINVAL
inotify F_GETFL O_ASYNC: 0
";
    assert_eq!(out, want);
    let u = vm.m.usage();
    assert_eq!((u.procs, u.threads, u.mem_frames, u.open_files), (0, 0, 0, 0), "leaked");
}
/// One thread of several takes cwd, root and umask of its own, or descriptors. Found by running snowglob's tests in snowglob.
#[test]
fn a_thread_unshares_what_is_its_own() {
    against_linux("unshare_thread")
}
/// Threads see each other's descriptors until one of them takes a table of its own.
#[test]
fn threads_share_their_descriptors() {
    against_linux("thr_share")
}
#[test]
fn a_thread_that_ends_closes_nothing_of_the_others() {
    against_linux("thr_exit")
}
#[test]
fn exec_by_a_thread_that_is_not_the_leader_closes_what_is_marked() {
    against_linux("thr_exec")
}
#[test]
fn record_locks_belong_to_a_table_of_descriptors() {
    against_linux("thr_locks")
}
#[test]
fn the_others_keep_what_is_open_when_the_leader_ends() {
    against_linux("thr_leader")
}
#[test]
fn what_shares_a_table_of_descriptors_and_what_takes_a_copy() {
    against_linux("thr_range")
}
#[test]
fn a_thread_sees_what_is_its_own_in_proc() {
    against_linux("thr_proc")
}
#[test]
fn a_thread_opens_again_its_own_descriptor_through_proc() {
    against_linux("thr_reopen")
}
#[test]
fn proc_is_seen_from_the_root_of_the_thread_that_reads() {
    against_linux("thr_chroot")
}
#[test]
fn a_record_lock_that_joins_keeps_who_made_it() {
    against_linux("thr_lockpid")
}
/// A machine whose threads share tables, or have their own, is saved and read back at many moments.
#[test]
fn tables_of_descriptors_are_stored_as_they_are_shared() {
    for name in ["unshare_thread", "thr_share", "thr_locks", "thr_range", "thr_reopen"] {
        let Some(bin) = build(name) else { return };
        let mut plain = Vm::new(machine(&bin));
        plain.exec(spawn(&["/t"]));
        let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), Vec::new(), 0);
        m.spawn(spawn(&["/t"])).unwrap();
        while !m.processes().is_empty() && saved < 3000 {
            out.extend(run_for(&mut cpu, &mut m, 3_000_000));
            if let Run::Idle { wake_at: Some(t) } = cpu.run(&mut m, 1, &AtomicBool::new(false)) {
                m.advance_to(t);
            }
            (m, saved) = (reload(&m), saved + 1);
        }
        out.extend(text(m.events()));
        assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "{name} after {saved} saves");
    }
}
/// An address of its own on lo, in a network of its own. Found by running snowglob's tests in snowglob.
#[test]
fn an_address_of_its_own_on_lo() {
    against_linux("ifaddr")
}
/// What the addresses of lo are, and do, is what a program finds out from Linux: netmask, scope and order by the class, one of a
/// subnet after another, what goes with the first, where a connection comes from, and what goes when an address is taken away.
#[test]
fn the_addresses_of_lo_are_as_in_linux() {
    against_linux("ifaddrs")
}
/// readv and preadv say what a descriptor can't do before they read their list of places, as on Linux, and no places read
/// nothing. A timerfd's count goes across places as Linux 6.10 and later give it; 6.8 and 6.9 read it place by place.
#[test]
fn readv_says_what_a_descriptor_cant_do_first() {
    let new_old = [("readv(t, v, 2): -1 22", "readv(t, v, 2): 8 0"), ("readv(t, eight, 2): 8 0", "readv(t, eight, 2): -1 11")];
    against_linux_but("readv_order", &new_old)
}
/// Descriptors received into a control buffer that can't be written, or only in part, are the receiver's only where their number
/// was written; the message is received all the same, as on Linux.
#[test]
fn descriptors_without_room_for_their_numbers_are_not_given() {
    against_linux("rights_no_room")
}
/// A message sent to an AF_UNIX stream or seqpacket socket before it is accepted carries its sender, as Linux's `maybe_add_creds`
/// adds it while the receiver has no socket of its own: SO_PASSCRED set after accept tells who sent it (issue 315, found by
/// sockets/seq.py with seed 24367111).
#[test]
fn a_message_sent_before_accept_says_who_sent_it() {
    against_linux("creds_before_accept")
}
/// One read of an AF_UNIX stream ends behind a message that passed descriptors, with MSG_PEEK as without, and with SO_PASSCRED
/// never joins messages of different senders, as Linux's `unix_stream_read_generic` (issue 336, found by sockets/seq.py with
/// seed 75383950: descriptors sent before accept and 10 bytes behind them were read as one).
#[test]
fn a_read_of_a_stream_ends_where_linux_ends_it() {
    against_linux("stream_joins")
}
/// A filter given to all threads by one with no_new_privs gives them no_new_privs too.
#[test]
fn a_filter_for_all_threads_gives_them_no_new_privs() {
    against_linux("tsync_nnp")
}
/// A filter program shifts by the X register as Linux does, the count taken modulo 32, for every count a guest can put there;
/// a shift by a constant of 32 or more is refused when the program is loaded.
#[test]
fn filter_shifts_by_x_are_as_in_linux() {
    against_linux("filter_shift")
}
/// Strict mode leaves a thread the four calls by amd64's numbers, as Linux does, with the high half of the number ignored; none by
/// the x32 numbers or by i386's with `syscall`. We have no 32-bit calls, as a Linux built without IA32_EMULATION (or started with
/// ia32_emulation=off) has none: there `int $0x80` faults as `int $0x81` does, before any call, in strict mode or not. Where the
/// host has them, they run, and strict mode leaves i386's four.
#[test]
fn strict_mode_leaves_the_calls_linux_leaves() {
    #[rustfmt::skip]
    let new_old = [
        ("int $0x80: returned the pid", "int $0x80: SIGSEGV, code 128, trap 13, error 0x402, 0 bytes from the instruction"),
        ("i386's getpid with int 0x80: no answer, signal 9", "i386's getpid with int 0x80: no answer, signal 11"),
        ("amd64's read number with int 0x80: no answer, signal 9", "amd64's read number with int 0x80: no answer, signal 11"),
        ("amd64's exit number with int 0x80: no answer, signal 9", "amd64's exit number with int 0x80: no answer, signal 11"),
        ("i386's write with int 0x80: returned 0, exit 7", "i386's write with int 0x80: no answer, signal 11"),
        ("i386's read with int 0x80: returned 0, exit 7", "i386's read with int 0x80: no answer, signal 11"),
        ("i386's exit with int 0x80: no answer, exit 3", "i386's exit with int 0x80: no answer, signal 11"),
    ];
    against_linux_but("strict_numbers", &new_old)
}
/// A terminal that is another session's is taken away only with the right to, and a descriptor open only for writing can't make
/// one the caller's without it.
#[test]
fn a_terminal_of_another_session_is_taken_only_with_the_right() {
    against_linux("ctty_taken")
}
/// A route netlink request of a header alone, a list asked for or not: Linux does nothing with it but acknowledge it where that is
/// asked for, and the engine goes on too.
#[test]
fn a_netlink_request_of_a_header_alone_is_answered_as_in_linux() {
    against_linux("nl_header_only")
}
/// Route netlink messages without NLM_F_REQUEST ask for nothing (issue #298): a program that sends one by mistake must not change
/// its network here where it doesn't on Linux.
#[test]
fn a_netlink_message_that_is_no_request_does_nothing() {
    against_linux("nl_no_request")
}
/// Types above the last one that route netlink has are refused, also as a header alone: who waits for the answer gets one.
#[test]
fn a_netlink_type_beyond_the_last_is_refused() {
    against_linux("nl_beyond")
}
/// Programs tell by the error number whether they asked wrongly, for what isn't there, or for what the kernel can't do; and walk
/// over an error by its length, which counts the padding.
#[test]
fn errors_of_route_netlink_are_as_in_linux() {
    against_linux("nl_errors")
}
/// A change by netlink needs the rights of who opened the socket, too, as on Linux, unless the message names an address.
/// Ours looked at the sender alone.
#[test]
fn a_change_by_netlink_needs_the_rights_of_the_opener() {
    against_linux("nl_opener")
}
/// A change of a link that names nothing to change must not take lo down under the programs that use it.
#[test]
fn a_change_of_no_flag_by_netlink_leaves_lo_up() {
    against_linux("nl_flags")
}
/// An answer and its acknowledgement are two datagrams: who reads one and stops would leave the other for the next request. And a
/// second list asked for before the first is read gets EBUSY.
#[test]
fn route_netlink_answers_come_in_the_datagrams_of_linux() {
    against_linux("nl_datagrams")
}
/// The same, saved and read back at many moments: a copy made while a list is under way still gets its end, and last.
#[test]
fn a_list_of_route_netlink_under_way_is_stored() {
    same_when_stored("nl_datagrams")
}
/// One send takes what the send buffer holds, as Linux does, not 64 KiB.
#[test]
fn a_long_send_to_route_netlink_is_taken() {
    against_linux("nl_long")
}
/// The work for a message of route netlink that needs no look at the addresses doesn't grow with them: 128 long sends in one call
/// are over in a moment, also in a network with 62 addresses. With a list of them made for every message, they took
/// more than ten times this bound.
#[test]
fn many_netlink_messages_take_little_work() {
    let Some(bin) = build("nl_many") else { return };
    for kind in ["0", "1", "2", "3"] {
        let mut vm = Vm::new(machine(&bin));
        let begun = std::time::Instant::now();
        assert_eq!(vm.exec(spawn(&["/t", kind])), 0);
        let took = begun.elapsed();
        println!("kind {kind}: {took:?}");
        assert_eq!(String::from_utf8_lossy(&vm.out), "addresses 62 sends 128\n", "kind {kind}");
        assert!(took < std::time::Duration::from_secs(3), "kind {kind} took {took:?}");
    }
}
/// A network of one's own has lo alone, also for who holds the address that the first network's other device has. What goes to
/// a group there comes from the first address that isn't loopback's.
#[test]
fn a_group_in_a_network_of_its_own_is_heard_as_in_linux() {
    against_linux("ifgroup")
}
#[test]
fn threadnice() {
    against_linux("threadnice")
}
#[test]
fn creds_random() {
    against_linux("creds_random")
}
#[test]
fn threadcreds() {
    against_linux("threadcreds")
}
#[test]
fn threadcreds_random() {
    against_linux("threadcreds_random")
}
#[test]
fn pipes() {
    against_linux("pipes")
}
#[test]
fn pipe_partial() {
    against_linux("pipe_partial")
}
/// A descriptor closed and given out again while a thread sleeps on it: the sleeper stays with the old open file, as on Linux.
#[test]
fn fdreused() {
    against_linux("fdreused")
}
/// `fdreused` many times: the new connection often takes the old file's place in our kernel's table of files as well as its number, the
/// place freed last being given out first, and a check by number and place then takes it for the old one.
#[test]
fn fdreused_often() {
    let Some(bin) = build("fdreused") else { return };
    for run in 0..30 {
        let mut vm = Vm::new(machine(&bin));
        vm.exec(spawn(&["/t"]));
        let out = String::from_utf8_lossy(&vm.out);
        assert!(
            out.contains("recv = 3") && out.contains("data = OLD"),
            "run {run}: the sleeper did not get the old connection's data:\n{out}"
        );
    }
}
#[test]
fn fd_poll_and_select_relook_at_the_descriptor() {
    against_linux("fdpoll")
}
#[test]
fn fd_splice_keeps_both_files() {
    against_linux("fdsplice")
}
#[test]
fn fd_lock_wait_rechecks_the_descriptor() {
    against_linux("fdlock")
}
#[test]
fn fd_ofd_lock_wait_keeps_the_old_file() {
    against_linux("fdlockofd")
}
#[test]
fn fd_pipe_read_wakes_on_the_old_file() {
    against_linux("fdpipe")
}
#[test]
fn fd_exit_releases_a_sleepers_files() {
    against_linux("fdexit")
}
/// A send that waits for room in a queue, and a connect that waits for a listener, go on with the socket they began with.
#[test]
fn fd_unix_send_and_connect_keep_their_socket() {
    against_linux("fdsockq")
}
/// A sendmsg that waits for room sends the files that its control message named when it began, as Linux.
#[test]
fn fd_sendmsg_reads_its_control_message_once() {
    against_linux("fdscm")
}
/// Rewriting the control message of a sleeping sendmsg doesn't make it hold ever more files.
#[test]
fn fd_sendmsg_holds_no_more_files_at_each_wakeup() {
    against_linux("fdscmgrow")
}
/// A stop ends the sleep: the files held for it are let go, and after SIGCONT the call begins again, as Linux.
#[test]
fn fd_stop_and_continue_looks_the_number_up_again() {
    against_linux("fdstop")
}
#[test]
fn fd_signal_ends_or_restarts_the_old_call() {
    against_linux("fdsignal")
}
#[test]
fn fd_recvmmsg_keeps_linux_message_boundaries() {
    against_linux("fdmmsg")
}
/// sendmmsg and recvmmsg where a message waits: on a full stream and a full datagram socket with a reader that comes late, each
/// message of the call waits as a call of its own and arrives whole, the file passed in the second one included. A time limit,
/// a signal or a fault after a part reports what went and sends nothing more; recvmmsg's second message begins afresh.
#[test]
fn every_message_of_sendmmsg_that_waits_arrives_as_in_linux() {
    against_linux("mmsgwait")
}
/// The same, saved and read back after every slice and whenever all of it waits: also while a later message of the call waits.
#[test]
fn every_message_of_sendmmsg_that_waits_arrives_after_a_restore() {
    let Some(bin) = build("mmsgwait") else { return };
    let mut plain = Vm::new(machine(&bin));
    plain.exec(spawn(&["/t"]));
    let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), Vec::new(), 0);
    m.spawn(spawn(&["/t"])).unwrap();
    while !m.processes().is_empty() && saved < 20_000 {
        let r = cpu.run(&mut m, 2_000_000, &AtomicBool::new(false));
        out.extend(text(m.events()));
        if let Run::Idle { wake_at: Some(t) } = r {
            m.advance_to(t);
        }
        (m, saved) = (reload(&m), saved + 1);
    }
    out.extend(text(m.events()));
    assert!(saved > 20 && m.processes().is_empty(), "saved {saved} times\n{}", String::from_utf8_lossy(&out));
    assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "after {saved} saves");
}
/// Pages punched out of a shared file read as zeroes through every mapping of it, also in a child, while the rest of the file stays
/// mapped. Our kernel names the pages of such a hole, as runs, since a hole that took the whole file from everybody who mapped it made
/// a slab that gives cells back by MADV_REMOVE 88 times slower than on Linux.
#[test]
fn holes_are_seen_through_every_mapping() {
    against_linux("holes")
}
/// The control of the test above: with the last page of each run of a hole left out of the note (PK_HOLEQUIET=1), whoever maps that
/// page goes on reading what was there.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_hole_left_mapped_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_HOLEQUIET", "1");
        }
        let out = c.args(["--exact", "holes_are_seen_through_every_mapping"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        out.status.success() && text.contains("1 passed")
    };
    assert!(run(false), "without the fault");
    assert!(!run(true), "with it");
}
/// A file read into and written from a mapping of itself, whole pages and pieces, at the offset they come from and at another,
/// through a shared, a private and a child's mapping. Our kernel stages the bytes of a file that the address space maps in a buffer,
/// as the page at the guest's address may be the file's own, and the copy would read what it has just written.
#[test]
fn reads_and_writes_through_the_files_own_mapping() {
    against_linux("selfmap")
}
/// Only written from a mapping of itself: the same for `write`.
#[test]
fn writes_from_the_files_own_mapping() {
    against_linux("selfwrite")
}
/// The control of the two tests above: with the buffer left out (PK_ALIASDIRECT=1), a read of a page into itself, or a write of it
/// from itself, goes straight between the file's page and the same page, and the check of fs's `read_raw` and `write_raw` stops it.
/// The guest's output alone would not tell: a copy of a page onto itself gives the same bytes.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_buffer_left_out_a_copy_onto_the_files_own_page_is_noticed() {
    let run = |test: &str, fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.env("RUST_BACKTRACE", "1");
        if fault {
            c.env("PK_ALIASDIRECT", "1");
        }
        let out = c.args(["--exact", test]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{test} {fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        (out.status.success() && text.contains("1 passed"), text)
    };
    for (test, call) in [("reads_and_writes_through_the_files_own_mapping", "read_raw"), ("writes_from_the_files_own_mapping", "write_raw")]
    {
        let (passed, said) = run(test, false);
        assert!(passed, "{test} without the fault: {said}");
        let (passed, said) = run(test, true);
        // Stopped by the check, in the call that the test makes first.
        assert!(!passed && said.contains("overlaps the page of the file") && said.contains(call), "{test} with it: {said}");
    }
}
/// A descriptor on its way over a socket is one holder of the file: handed out twice, a close frees the file under a
/// process that still has it, and the next open reads through that descriptor.
#[test]
fn rights_are_handed_out_once() {
    against_linux("rights")
}
/// A control message too short for its number is refused as on Linux (K1 of the first outside review).
#[test]
fn a_control_message_with_nothing_in_it() {
    against_linux("shortcmsg")
}
/// The control of the test above: with the length not looked at (PK_SHORTCMSG=1), as before the repair, our kernel reads past the
/// message and the test fails.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_length_unchecked_a_short_control_message_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_SHORTCMSG", "1");
        }
        let out = c.args(["--exact", "a_control_message_with_nothing_in_it"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        out.status.success() && text.contains("1 passed")
    };
    assert!(run(false), "without the fault");
    assert!(!run(true), "with it");
}
/// Every way in which `clone` can fail as the first call in a new pid namespace: no child runs, no descriptor and no memory
/// stays behind (K6 of the first outside review).
#[test]
fn a_clone_that_fails_leaves_nothing() {
    against_linux("clonefail")
}
/// `clone3` takes its arguments in a struct, as Linux gives them, and `CLONE_PARENT` makes the child the maker's brother,
/// but not from process 1 of a nested pid namespace (gVisor's CloneTest.Clone3* and CloneParent*, tests/upstream).
#[test]
fn clone3_and_clone_parent() {
    // Linux 6.9 gives a thread a pidfd; older kernels refuse it, as we do.
    against_linux_but("clone3", &[("clone3 thread with pidfd: ok", "clone3 thread with pidfd: EINVAL")])
}
/// Flags, sizes, pointers and stacks that clone3 must refuse, and a vfork parent that must not read its arguments again.
#[test]
fn clone3_attacks() {
    // CLONE_INTO_CGROUP is not supported (docs/KNOWN_ISSUES.md): Linux looks the descriptor up, we refuse the flag.
    against_linux_but("clone3attack", &[("into_cgroup bad fd: EBADF", "into_cgroup bad fd: EINVAL")])
}
#[test]
fn clone3_threads_and_namespaces() {
    against_linux("clone3more")
}
/// Two forms of `clone` that Linux accepts: a process that shares its parent's table of descriptors (`CLONE_FILES`
/// without `CLONE_VM | CLONE_UNTRACED`), and a thread with a table of its own (`CLONE_THREAD` without `CLONE_FILES`).
/// Both sides open, close and dup descriptors and check who sees what; one side is killed while the other still uses
/// the table (issue #344).
#[test]
fn clone_files_shared_and_own_tables() {
    against_linux("clone_files")
}
/// The same, saved and read back at many moments: a table shared between processes and a thread's own table survive
/// store and restore with the same users and the same descriptors.
#[test]
fn clone_files_tables_survive_store() {
    same_when_stored("clone_files")
}
/// A thread made with `CLONE_THREAD|CLONE_VFORK` makes its maker wait until the thread ends or execs, as on Linux.
/// A process child of vfork that execs lets its maker go at the exec, though its number still names a live thread.
#[test]
fn a_thread_with_vfork_makes_its_maker_wait() {
    against_linux("vforkthread")
}
/// A machine saved while a vfork parent is blocked resumes with the wait in place: the child ends, the maker reads the flag it wrote.
#[test]
fn a_stored_machine_resumes_a_vfork_wait() {
    let Some(bin) = build("vforkthread") else { return };
    let mut plain = Vm::new(machine(&bin));
    plain.exec(spawn(&["/t"]));
    let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), Vec::new(), 0);
    m.spawn(spawn(&["/t"])).unwrap();
    while !m.processes().is_empty() && saved < 3000 {
        out.extend(run_for(&mut cpu, &mut m, 3_000_000));
        if let Run::Idle { wake_at: Some(t) } = cpu.run(&mut m, 1, &AtomicBool::new(false)) {
            m.advance_to(t);
        }
        (m, saved) = (reload(&m), saved + 1);
    }
    out.extend(text(m.events()));
    assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "vforkthread after {saved} saves");
}
/// At the limit of mappings a split is refused as on Linux, and a copy that loses its marked areas still comes to be: half made,
/// its memory went back, so nothing could show that it leaked (K6 of the first outside review), and the copy failed.
#[test]
fn at_the_limit_of_mappings() {
    if host_is_set("vm/max_map_count", "65530") {
        against_linux("maplimit")
    }
}
/// Near the limit `mremap` refuses to move before anything moved, as Linux; it lost what it moved when the old place couldn't
/// be unmapped after it (found in the review of the repair of the limit).
#[test]
fn a_move_near_the_limit_of_mappings() {
    // Linux 7.0 moves the middle with three or four mappings to spare, as ubuntu-latest showed (29 December 2026); 6.18 refuses
    // it before anything moved, and so do we.
    let new_old = [3, 4].map(|n| {
        (
            format!("{n} given back, mremap of the middle: moved , the byte came along: 1, mappings +2"),
            format!("{n} given back, mremap of the middle: -1 ENOMEM, the middle still has its byte: 1, mappings +0"),
        )
    });
    if host_is_set("vm/max_map_count", "65530") {
        against_linux_but("mremaplimit", &new_old.each_ref().map(|(n, o)| (n.as_str(), o.as_str())))
    }
}
/// The control of the test above: with a move allowed whatever is left (PK_MOVEFULL=1), as in the repair before, a byte is lost.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_move_without_room_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_MOVEFULL", "1");
        }
        let out = c.args(["--exact", "a_move_near_the_limit_of_mappings"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("still has its byte: 0"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// The control of the test above: with nothing split or unmapped at the limit (PK_SPLITFULL=1), as before, the copy fails.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_nothing_unmapped_at_the_limit_it_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_SPLITFULL", "1");
        }
        let out = c.args(["--exact", "at_the_limit_of_mappings"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("fork: -1 ENOMEM"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// The control of the test above: with a failed CLONE_PIDFD taken for done (PK_CLONEPIDFD=1), as K6 found it, the child runs and
/// the test fails.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_a_failed_pidfd_taken_for_done_it_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_CLONEPIDFD", "1");
        }
        let out = c.args(["--exact", "a_clone_that_fails_leaves_nothing"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        (out.status.success() && text.contains("1 passed"), text.contains("pidfd, address"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// The same for datagrams: looked at, read into memory that can't be written, and with too little room for the descriptors.
#[test]
fn rights_in_datagrams() {
    against_linux("rights_datagram")
}
/// Whoever writes past RLIMIT_FSIZE, by whatever call, gets the signal once and never more bytes than allowed.
#[test]
fn file_size_limit() {
    // Linux 7.3 answers copy_file_range at the limit with 0, as sendfile, and sends no signal; 6.18 refuses it. Nothing is written in either.
    against_linux_but("fsize", &[("cfr2 n=0 efbig=0 xfsz=0", "cfr2 n=-1 efbig=1 xfsz=1")])
}
/// How long to wait: an address that nobody has is one, whatever its highest bits are, and each call takes the microseconds that Linux takes.
#[test]
fn time_limits() {
    // Linux 7.3 takes no microseconds below 0 and no second below 0. 6.18 adds them up first, and so do we.
    let new_old =
        [("  select 1 -1000000 = -1 EINVAL", "  select 1 -1000000 = 0 "), ("  select -1 1000000 = -1 EINVAL", "  select -1 1000000 = 0 ")];
    against_linux_but("timeouts", &new_old)
}
/// An event of inotify that a read could not deliver is lost, and only that one; and nobody is woken for one that was dropped.
#[test]
fn inotify_events() {
    against_linux("notes")
}
/// The control of the test above: an event that a full queue didn't take still counts as new and wakes (PK_NOTEWAKE=1), as K5 of the
/// second outside review found it; then the program sees what Linux doesn't show.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_dropped_events_counted_the_difference_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_NOTEWAKE", "1");
        }
        let out = c.args(["--exact", "inotify_events"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("notes: line, Linux, snowglob"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// A file in a watched directory that is unlinked while open: the deletion, then its close under the old name, also with two
/// descriptors of which the second closes last (K5 of the second outside review).
#[test]
fn unlinked_close() {
    against_linux("unlinked_close")
}
/// Arguments at the edge: mlockall(0), utimes with a million microseconds or -1, ioprio, FUTEX_WAKE with 0 (K8).
#[test]
fn odd_arguments() {
    against_linux("odd_args")
}
/// The set-id bits of a file after calls that fail, change nothing, or write (K9). Beside the root path, the owner who is not
/// root and has no CAP_FSETID: modes 6755, 2755 (group-execute set) and 2745 (group-execute clear), the writer in the file's
/// group and not in it. The not-in-group lines need root to give the file a group the writer is not in; on a host without root
/// they are NOT RUN, and the machine, which starts as root, answers with the modes Linux gives there.
#[test]
fn set_id_bits_after_calls() {
    let is_root = unsafe { libc::geteuid() } == 0;
    if !is_root {
        not_run("owner 2745 not-in-group: needs root to set up a file owned by the writer with a group the writer is not in");
    }
    let new_old = [
        ("owner 2745 not-in-group write of 1 byte: NOT RUN", "owner 2745 not-in-group write of 1 byte: 1 , mode 745"),
        ("owner 2745 not-in-group pwrite of 1 byte: NOT RUN", "owner 2745 not-in-group pwrite of 1 byte: 1 , mode 745"),
        ("owner 2745 not-in-group truncate to 5: NOT RUN", "owner 2745 not-in-group truncate to 5: 0 , mode 745"),
        ("owner 2745 not-in-group ftruncate to 5: NOT RUN", "owner 2745 not-in-group ftruncate to 5: 0 , mode 745"),
        ("owner 2745 not-in-group fallocate: NOT RUN", "owner 2745 not-in-group fallocate: 0 , mode 745"),
        ("owner 2745 not-in-group write of 0 bytes: NOT RUN", "owner 2745 not-in-group write of 0 bytes: 0 , mode 2745"),
        (
            "owner 2745 not-in-group write from a bad address: NOT RUN",
            "owner 2745 not-in-group write from a bad address: -1 EFAULT, mode 745",
        ),
        ("owner 2745 not-in-group chown to same owner: NOT RUN", "owner 2745 not-in-group chown to same owner: 0 , mode 745"),
    ];
    against_linux_but("setid_bits", if is_root { &[] } else { &new_old })
}
/// Mounts on the folder of a process in /proc and on its files come off when it is reaped, as in Linux: a process that gets the number
/// later must find its own folder, not what somebody mounted on that of another.
#[test]
fn mounts_on_the_folder_of_a_process_go_with_it() {
    against_linux("proc_mounts")
}
/// The device numbers of mounts: major 0 and one minor in stat, statx and mountinfo, above 255 too, and numbers that unmounts gave
/// back come again, as in Linux, so that mounting and unmounting over and over never wraps a number round to that of a mount in use.
#[test]
fn devices_of_mounts_are_numbered_as_in_linux() {
    against_linux("mount_devs")
}
/// A read-only remount refused with EBUSY while a mapping holds a file that was opened for writing through that mount, as in Linux:
/// else a program could go on writing through its mapping into a mount that says it is read-only.
#[test]
fn a_read_only_remount_waits_for_mappings_of_files_open_for_writing() {
    against_linux("remount_mapped")
}
/// The same, saved and read back at many moments: which mount a mapping holds is stored with it.
#[test]
fn a_read_only_remount_waits_for_mappings_when_stored() {
    same_when_stored("remount_mapped")
}
/// TIOCGPTPEER and the numbers of terminals of a devpts of its own, as in Linux: each instance counts from 0, and the peer is the file of
/// that instance, not one of the same number elsewhere.
#[test]
fn the_peer_of_a_terminal_of_a_devpts_of_its_own() {
    against_linux("pty_peer")
}
/// /proc/sys/kernel/random/boot_id and uuid, compared with Linux.
#[test]
fn the_boot_id_is_as_in_linux() {
    against_linux("boot_id")
}
/// boot_id in copies of a machine (`instantiate`, as fork, undo and checkout make them) and in one saved and read back: a copy goes on
/// with the machine it came from, with its processes, files and time, and no boot happened in between, so it keeps that machine's boot_id,
/// as Linux keeps it in a virtual machine restored from a snapshot. It learns that it is a copy from `/dev/sysgenid`
/// (SECRETS_IN_COPIES.md). What it draws is its own: uuid is another in each copy. A machine made anew, from another seed, has another
/// boot_id, so that the number says nothing of another machine but that it came from the same one.
#[test]
fn a_copy_keeps_the_boot_id_of_its_machine() {
    let Some(bin) = build("boot_id") else { return };
    // boot_id and one uuid, as the machine's program reads them.
    let ids = |vm: &mut Vm| {
        vm.out.clear();
        assert_eq!(vm.exec(spawn(&["/t", "ids"])), 0);
        let s = String::from_utf8(vm.out.clone()).unwrap();
        let (b, u) = s.split_once('\n').unwrap();
        (b.to_string(), u.trim_end().to_string())
    };
    let mut first = Vm::new(machine(&bin));
    let (boot, uuid) = ids(&mut first);
    let mut seen = vec![uuid];
    for seed in 1..=3u8 {
        let (b, u) = ids(&mut Vm::new(rest(|| first.m.instantiate([seed; 32]))));
        assert_eq!(b, boot, "a copy has another boot_id than its machine");
        assert!(!seen.contains(&u), "a copy drew a uuid that another machine drew: {u}");
        seen.push(u);
    }
    let (b, _) = ids(&mut Vm::new(reload(&first.m)));
    assert_eq!(b, boot, "saved and read back, the machine has another boot_id");
    let (b, _) = ids(&mut first);
    assert_eq!(b, boot, "the machine that was copied has another boot_id");
    let mut fs = Fs::new();
    put_file(&mut fs, "/t", &std::fs::read(&bin).unwrap(), 0o755);
    let (b, _) = ids(&mut Vm::new(Machine::new(fs, Config { seed: [8; 32], ..config() })));
    assert_ne!(b, boot, "a machine made anew from another seed has the boot_id of another");
}
/// The control of the test above: with the copies keeping the random numbers of their machine (PK_SAMEID=all), the test says that a copy
/// drew what another drew.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_random_numbers_kept_in_copies_a_uuid_drawn_twice_is_noticed() {
    let run = |fault: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        let out = c.args(["--exact", "a_copy_keeps_the_boot_id_of_its_machine", "--include-ignored"]).env(fault, "all").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("drew a uuid that another machine drew"))
    };
    assert_eq!(run("NOTHING"), (true, false), "without the fault");
    assert_eq!(run("PK_SAMEID"), (false, true), "with it");
}
/// A terminal of the host is the console, 5:1, in stat and in /proc/PID/stat, as on Linux, beside the first terminal of /dev/pts, 136:0:
/// the two never have one number. Not compared with Linux: the host's side of a terminal has no counterpart there.
#[test]
fn a_terminal_of_the_host_is_the_console() {
    let Some(bin) = build("console_dev") else { return };
    let mut vm = Vm::new(machine(&bin));
    assert_eq!(vm.exec(Spawn { tty: true, ..spawn(&["/t"]) }), 0);
    let out = String::from_utf8_lossy(&vm.out).replace('\r', "");
    assert_eq!(out, "a terminal: 1, of the host: 5:1, its tty_nr 1281, of /dev/pts: 136:0\n");
}
/// arch_prctl with bases that are no program's, and ARCH_GET_FS to an address that isn't mapped (N5). A host with five levels of page
/// tables takes bases up to 1 << 56, so 1 << 47 and the last page below it too (a runner of CI, 30 December 2026); ours has four, as the
/// machines it runs, and refuses them.
#[test]
fn arch_prctl_with_bad_addresses() {
    let mut new_old = vec![];
    for reg in ["gs", "fs"] {
        for v in ["0x800000000000", "0x7ffffffff000"] {
            new_old.push((format!("set {reg} {v}: 0 , base changed"), format!("set {reg} {v}: -1 EPERM, base kept")));
        }
    }
    let new_old: Vec<(&str, &str)> = new_old.iter().map(|(n, o)| (n.as_str(), o.as_str())).collect();
    against_linux_but("arch_prctl_bad", &new_old)
}
/// The controls of the four tests above, each with a fault of its own planted: the comparison with Linux notices it.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn the_edges_that_linux_answers_are_noticed() {
    let run = |test: &str, fault: Option<&str>| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env(f, "1");
        }
        let out = c.args(["--exact", test]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text)
    };
    for (test, fault) in [
        ("unlinked_close", "PK_NAMELESSQUIET"),
        ("odd_arguments", "PK_WAKEZERO"),
        ("set_id_bits_after_calls", "PK_SETIDKEPT"),
        ("arch_prctl_with_bad_addresses", "PK_ANYBASE"),
    ] {
        // What the test said, so that a host that answers otherwise shows how.
        let (passed, said) = run(test, None);
        assert!(passed, "{test} without the fault: {said}");
        let (passed, said) = run(test, Some(fault));
        assert!(!passed, "{test} with {fault}: {said}");
    }
}
/// `writev` to an eventfd adds one number for each place, and refuses a number in two pieces.
#[test]
fn eventfd_places() {
    against_linux("events")
}
/// A shared segment is no way around RLIMIT_AS.
#[test]
fn shared_segments_have_the_limit() {
    against_linux("shm_limit")
}
/// Only a round-robin task has an interval.
#[test]
fn an_ordinary_task_has_no_round_robin_interval() {
    against_linux("rrint")
}
/// `/proc/PID/stat` says which signals are blocked, ignored and caught, and not "none" when there are some.
#[test]
fn stat_says_which_signals_are_blocked() {
    against_linux("statmasks")
}
/// A read moves atime under relatime, as Linux does; the mounts say relatime.
#[test]
fn a_read_moves_atime_under_relatime() {
    against_linux("atime")
}
/// The speed cost of the atime check: times 100,000 reads or sendfiles of one byte and prints p50 and p99: reads of a file
/// and of a memfd (strict atime), sendfiles into a file and into a pipe. `ATIME_MODES=memfd,pipe` runs only those, for
/// `perf stat` (instructions don't depend on what else runs).
/// Not a gate; run with `--nocapture` to see the numbers.
#[test]
fn atime_check_cost() {
    let Some(bin) = build("atime_bench") else { return };
    let only = std::env::var("ATIME_MODES").ok();
    for mode in ["read", "sendfile", "pipe", "memfd"] {
        if only.as_ref().is_some_and(|o| !o.split(',').any(|m| m == mode)) {
            continue;
        }
        let mut times = Vec::new();
        for _ in 0..5 {
            let mut vm = Vm::new(machine(&bin));
            let start = std::time::Instant::now();
            let st = vm.exec(spawn(&["/t", mode]));
            times.push(start.elapsed());
            assert_eq!(st, 0);
        }
        times.sort();
        let (p50, p99) = (times[2], times[4]);
        eprintln!(
            "atime_check_cost {mode}: p50 {:?} ({:?}/op), p99 {:?} ({:?}/op), 5 rounds of 100000 operations",
            p50,
            p50 / 100_000,
            p99,
            p99 / 100_000
        );
    }
}
/// What writing to a pipe and reading from it costs: p50 and p99 of 5 runs for each kind in `pipe_bench.c`, which checks the bytes.
/// Not a gate; run with `--nocapture` to see the numbers, and in turn with another commit's to compare. `PIPE_MODES=byte,full`
/// runs only those.
#[test]
fn pipe_cost() {
    let Some(bin) = build("pipe_bench") else { return };
    let only = std::env::var("PIPE_MODES").ok();
    let wanted = |m: &&str| only.as_ref().is_none_or(|o| o.split(',').any(|o| o == *m));
    for mode in ["byte", "page", "full", "many"].into_iter().filter(wanted) {
        let mut times: Vec<_> = (0..5)
            .map(|_| {
                let mut vm = Vm::new(machine(&bin));
                let start = std::time::Instant::now();
                assert_eq!(vm.exec(spawn(&["/t", mode])), 0, "{mode}");
                start.elapsed()
            })
            .collect();
        times.sort();
        eprintln!("pipe_cost {mode}: p50 {:?}, p99 {:?}, 5 runs", times[2], times[4]);
    }
}
/// `statx` gives the mount id and says so in its mask, as Linux does.
#[test]
fn statx_gives_the_mount_id() {
    against_linux("statx_mnt")
}
/// `fallocate` reserves blocks, so `st_blocks` counts them before anything is written, as on Linux's tmpfs.
#[test]
fn fallocate_reserves_blocks() {
    against_linux("fallocate_blocks")
}
/// atime stays with `O_NOATIME` and on read-only and `noatime` mounts, and moves on a read that gets nothing; the same for
/// mmap (private and shared), sendfile, splice and copy_file_range. Into a pipe, sendfile and splice look for room before they
/// read, as Linux does: a full pipe gives `EAGAIN` and leaves atime, also for a call past the end. `strictatime` mounts and
/// memfds (on Linux's internal mount, which has no relatime) move an atime that is ahead.
#[test]
fn atime_moves_only_where_linux_moves_it() {
    against_linux("atime_flags")
}
/// The cgroup mount at /sys/fs/cgroup is read-only, as a container runtime mounts it: nothing there can be written, made,
/// renamed or removed, also by root in the machine's first namespace, where paths are followed without a look at the mounts. A
/// program that writes a limit there learns that it didn't take. As on Linux with the same mount, in the namespace that has it and
/// in a user and mount namespace of its own (guest/cgroupmount.c).
#[test]
fn the_cgroup_mount_is_read_only_as_in_linux() {
    against_linux("cgroupmount")
}
/// An image with `/etc/x` linked in as `/sys/fs/cgroup/y`, and `/sys/fs/cgroup/z` linked out as `/etc/z` (the newest link of
/// each is the other one), and symlinks to both across the line: a file is read-only by the path that reaches it, on the
/// cgroup mount or not, as on Linux. Where only the initial mounts are, paths are followed without the mounts, and the folder a
/// file was last linked into must not decide, also once that name is gone.
#[test]
fn a_linked_file_is_read_only_by_the_path_taken() {
    let Some(bin) = build("cgrouplinks") else { return };
    let mut fs = Fs::new();
    put_file(&mut fs, "/t", &std::fs::read(&bin).unwrap(), 0o755);
    put_file(&mut fs, "/etc/x", b"x", 0o644);
    put_file(&mut fs, "/sys/fs/cgroup/z", b"z", 0o644);
    let c = Cred::root();
    let at = |fs: &Fs, p: &[u8]| fs.resolve(snowglob_fs::ROOT, p, true, &c).unwrap();
    let (x, z, cg, etc) = (at(&fs, b"/etc/x"), at(&fs, b"/sys/fs/cgroup/z"), at(&fs, b"/sys/fs/cgroup"), at(&fs, b"/etc"));
    fs.link(x, cg, b"y", &c).unwrap();
    fs.link(z, etc, b"z", &c).unwrap();
    // And symlinks to each across the line: the path goes on where they lead.
    fs.symlink(etc, b"sz", b"/sys/fs/cgroup/z", &c).unwrap();
    fs.symlink(cg, b"sx", b"/etc/x", &c).unwrap();
    // Relative ones, and one to another one.
    fs.symlink(etc, b"rz", b"../sys/fs/cgroup/z", &c).unwrap();
    fs.symlink(etc, b"chain", b"sz", &c).unwrap();
    fs.symlink(cg, b"rx", b"../../../etc/x", &c).unwrap();
    let mut vm = Vm::new(Machine::new(fs, config()));
    assert_eq!(vm.exec(spawn(&["/t"])), 0, "{}", String::from_utf8_lossy(&vm.out));
    let each = |outside: &str| {
        format!(
            "/etc/x: open for writing 0, read-only 0
/sys/fs/cgroup/y: open for writing EROFS, read-only 1
/sys/fs/cgroup/z: open for writing EROFS, read-only 1
{outside}/etc/sz: open for writing EROFS, read-only 1
/sys/fs/cgroup/sx: open for writing 0, read-only 0
/etc/rz: open for writing EROFS, read-only 1
/etc/chain: open for writing EROFS, read-only 1
/sys/fs/cgroup/rx: open for writing 0, read-only 0
"
        )
    };
    let (with, gone) = (each("/etc/z: open for writing 0, read-only 0\n"), each(""));
    let unlinked = "unlink /etc/z: 0\n/sys/fs/cgroup/z: open for writing EROFS, read-only 1\n";
    assert_eq!(String::from_utf8_lossy(&vm.out), format!("first namespace\n{with}{unlinked}its own\n{gone}"));
}
/// Issue #280: `fcntl(F_SETFL, O_NOATIME)` is for the owner alone, as `open` with it is, and a refused call changes nothing.
#[test]
fn only_the_owner_sets_noatime_later() {
    against_linux("setfl_noatime")
}
/// Issue #280: a pipe has room for 16 pages, however little lies in each: for write, poll, epoll, splice, sendfile and tee, with
/// packets, after F_SETPIPE_SZ, and for calls that wait for room.
#[test]
fn a_pipe_counts_its_room_in_pages() {
    against_linux("pipe_slots")
}
/// Issue #280: another size wakes those who wait for room in a pipe, but sends no SIGIO, whose default ends the program; nor does a
/// splice that leaves a part of the page.
#[test]
fn a_pipe_of_another_size_sends_no_sigio() {
    against_linux("pipe_sigio")
}
/// Issue #280: the pipes of a user who has very many are small, but a few bytes that go round in one never fill it.
#[test]
fn a_small_pipe_never_fills_with_few_bytes() {
    against_linux("pipe_tokens")
}
/// Issue #280, in a machine stored and read back between the steps: how full each page is, where a page that was read in part ends,
/// which pages are packets and which are written to further, and a writer that waits for a page.
#[test]
fn a_stored_pipe_keeps_its_pages() {
    let Some(bin) = build("pipe_slots_stored") else { return };
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut cpu = cpus();
    let mut out = run_for(&mut cpu, &mut m, 10_000_000_000);
    for _ in 0..3 {
        m = reload(&m);
        m.write_stdin(pid, b"x");
        out.extend(run_for(&mut cpu, &mut m, 10_000_000_000));
    }
    let mut linux = Command::new(&bin).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(&mut linux.stdin.take().unwrap(), b"xxx").unwrap();
    let want = linux.wait_with_output().unwrap();
    assert!(want.status.success());
    let (want, got) = (String::from_utf8_lossy(&want.stdout), String::from_utf8_lossy(&out));
    assert!(want.ends_with("end\n"), "{want}");
    assert_eq!(got, want);
}
/// Pipes, sockets and memfds are on no mount of the guest, and get no mount id of one.
#[test]
fn statx_gives_no_mount_id_that_is_not_the_files() {
    against_linux("statx_no_mnt")
}
/// A mapped hole that `fallocate` fills shows what is written there later.
#[test]
fn a_mapping_sees_what_is_written_after_fallocate() {
    against_linux("fallocate_mapped")
}
/// A mapped hole that was cut off shows what is written there once the file is long again.
#[test]
fn a_mapping_sees_what_is_written_after_a_cut() {
    against_linux("fallocate_cut")
}
/// A private page copied before its file was cut is beyond the new end: Linux sends SIGBUS for it, also in a child after fork and
/// after a neighbour within the end was read, and throws the copy away: when the file grows again, the page reads the file.
#[test]
fn a_private_page_copied_before_a_cut_is_bus() {
    against_linux("trunc_cow")
}
/// The same after a store and restore at every step: the cut and the copied page survive them, and SIGBUS comes as before.
#[test]
fn a_private_page_copied_before_a_cut_is_bus_after_store() {
    let Some(bin) = build("trunc_cow") else { return };
    let mut plain = Vm::new(machine(&bin));
    plain.exec(spawn(&["/t"]));
    let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), Vec::new(), 0);
    m.spawn(spawn(&["/t"])).unwrap();
    while !m.processes().is_empty() && saved < 3000 {
        out.extend(run_for(&mut cpu, &mut m, 3_000_000));
        if let Run::Idle { wake_at: Some(t) } = cpu.run(&mut m, 1, &AtomicBool::new(false)) {
            m.advance_to(t);
        }
        (m, saved) = (reload(&m), saved + 1);
    }
    out.extend(text(m.events()));
    assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "trunc_cow after {saved} saves");
}
/// A cut takes the copies past the new end from every address space that maps the file privately: a thread and a process that
/// run meanwhile, a file of two names also mapped shared, ends within a page, mappings at an offset or moved, a long run.
#[test]
fn a_cut_takes_the_copies_from_every_mapping() {
    against_linux("trunc_more")
}
/// What a cut of a file that nobody maps costs while 9 address spaces hold many mappings: SNOWGLOB_HOLES (300) holes in each,
/// SNOWGLOB_PAIRS (20,000) pairs of ftruncate up and down; SNOWGLOB_MIX=1: a private mapping of another file is made and removed
/// before each pair. A measurement, so ignored; it prints the time of one pair.
#[test]
#[ignore]
fn what_a_cut_costs_beside_many_mappings() {
    let Some(bin) = build("trunc_cost") else { return };
    let arg = |k: &str, d: &str| std::env::var(k).unwrap_or(d.into());
    let (holes, pairs, mix) = (arg("SNOWGLOB_HOLES", "300"), arg("SNOWGLOB_PAIRS", "20000"), arg("SNOWGLOB_MIX", "0"));
    let mut vm = Vm::new(machine(&bin));
    assert_eq!(vm.exec(spawn(&["/t", &holes, &pairs, &mix])), 0);
    assert_eq!(vm.out, b"done\n");
    eprint!("{}", String::from_utf8_lossy(&vm.err));
}
/// A clone of the machine made before a cut keeps its copies when the original cuts (rule 2), and cuts by itself as well.
#[test]
fn a_clone_keeps_its_copies_when_the_original_cuts() {
    let Some(bin) = build("trunc_clone") else { return };
    let (mut cpu, mut m, mut out) = (cpus(), machine(&bin), Vec::new());
    m.spawn(spawn(&["/t"])).unwrap();
    // Until it sleeps after its copies are made.
    loop {
        let r = cpu.run(&mut m, 1_000_000, &AtomicBool::new(false));
        out.extend(text(m.events()));
        if out.ends_with(b"ready\n") && matches!(r, Run::Idle { .. }) {
            break;
        }
    }
    // SAFETY: copied between turns of `Cpus::run`, which park every CPU of the machine.
    let mut c = unsafe { snowglob_flake::at_rest(|| m.clone()) };
    let mut rest = |m: &mut Machine| {
        let mut o = Vec::new();
        while !m.processes().is_empty() {
            o.extend(run_for(&mut cpu, m, 100_000_000));
        }
        String::from_utf8_lossy(&o).into_owned()
    };
    let want = "before: A B C D\nafter: bus\nregrow: 0 0 A\n";
    assert_eq!(rest(&mut m), want, "the original");
    assert_eq!(rest(&mut c), want, "the clone");
}
/// `fallocate` keeps to `RLIMIT_FSIZE`, and blocks past the end can be given back.
#[test]
fn fallocate_keeps_to_the_limit_and_gives_back() {
    against_linux("fallocate_limits")
}
/// A reservation beyond the room is refused before its pages are looked at.
#[test]
fn a_reservation_beyond_the_room_is_refused_at_once() {
    against_linux("fallocate_refuses")
}
/// The options about how the kernel counts time are answered, as Linux answers them.
#[test]
fn the_options_about_time_are_answered() {
    against_linux("prtctime")
}
/// `PR_SET_MM` is refused with the error Linux uses, not with "no such option".
#[test]
fn set_mm_is_refused_as_linux_refuses_it() {
    // Without CONFIG_CHECKPOINT_RESTORE a kernel has no PR_SET_MM_MAP, and asks for the right as with all others.
    let new_old = [("set mm 14: -1 1, more -1 1, too much -1 22", "set mm 14: -1 22, more -1 22, too much -1 22")];
    against_linux_but("prtcmem", &new_old)
}
/// A name under `security.` or `trusted.` is refused as the kernel's own, before the file system is asked.
#[test]
fn the_kernels_own_attributes_are_refused_as_linux_does() {
    against_linux("xaterrno")
}
/// The state of the clock can be read, as time keepers do; changing it needs the right that Linux asks for.
#[test]
fn the_state_of_the_clock_can_be_read() {
    // Nobody keeps our clock, whoever keeps that of the host.
    against_linux_but("adjtime", &[("synchronized 1", "synchronized 0")])
}
/// What a guest makes us hold for its tables comes out of its own memory, not out of the host's.
#[test]
fn large_tables_are_memory() {
    let Some(bin) = build("tables") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 64 << 8, max_procs: 512, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    let made: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    // A table of 65,536 and as many groups are 768 KiB: fewer than 90 fit into 64 MiB.
    assert!((20..90).contains(&made) && out.contains("Cannot allocate memory"), "{out}");
    assert!(out.ends_with("afterwards 100 of 100 children\na list again: set\n"), "{out}");
}
#[test]
fn arguments_are_memory() {
    let Some(bin) = build("bigargs") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 64 << 8, max_procs: 512, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    let made: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    // 1.9 MB of arguments each: at most 33 copies fit into 64 MiB.
    assert!((10..34).contains(&made) && out.contains("then ENOMEM"), "{out}");
    assert!(out.ends_with("after they ended: one more\nforks of one copy: 100\n"), "{out}");
}
#[test]
fn semaphore_undo_is_memory() {
    let Some(bin) = build("semundo") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 32 << 8, max_procs: 512, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    let made: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    // 50,000 entries of 12 bytes each: at most 55 processes fit into 32 MiB.
    assert!((10..56).contains(&made) && out.contains("then ENOMEM"), "{out}");
    assert!(out.ends_with("after they ended: 0, value 1\n"), "{out}");
}
/// POSIX message queues: open, send, receive, attributes, unlink; a queue survives fork.
#[test]
fn posix_message_queues() {
    against_linux("posixmq")
}
#[test]
fn empty_lines_take_room() {
    against_linux("empty_lines")
}
/// At its memory limit a machine ends the process Linux would end: the largest by size and score, never one at -1000; before,
/// it ended whoever needed the page. Linux 6.18 in a memory group of 64 MiB said this (the command is in `oomvictim.c`).
#[test]
fn out_of_memory_ends_the_one_linux_chooses() {
    let linux = "A is larger: B exit 0, A ended by signal 9\n\
                 A has the higher score: B exit 0, A ended by signal 9\n\
                 B is larger: B ended by signal 9, A ended by signal 15\n\
                 B is larger by its score: B ended by signal 9, A ended by signal 15\n\
                 B alone: B ended by signal 9\n";
    // A container may not lower a score, so Linux's answer at -1000 is by reading: `oom_badness` (mm/oom_kill.c) gives
    // LONG_MIN for OOM_SCORE_ADJ_MIN, and such a process is never chosen.
    let protected = "B at -1000 needs more than is left: B exit 0, A ended by signal 9\n";
    for (args, want) in [(&["/t"][..], linux), (&["/t", "-1000"][..], protected)] {
        let Some(bin) = build("oomvictim") else { return };
        let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
        fs.set_time(0);
        let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 64 << 8, ..config() }));
        let status = vm.exec(spawn(args));
        assert_eq!((status, String::from_utf8_lossy(&vm.out).into_owned()), (0, want.to_string()));
    }
}
/// The choice at the memory limit is the same on one CPU and on four: the test above in a process of its own for each,
/// because the number of CPUs is fixed before the first machine starts.
#[test]
fn out_of_memory_choice_on_one_and_four_cpus() {
    for cpus in ["1", "4"] {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.env("CPUS", cpus);
        let out = c.args(["--exact", "out_of_memory_ends_the_one_linux_chooses"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains("1 passed"), "CPUS={cpus}: {text}");
    }
}
/// Calls answered yes must have their effect, as on Linux: limits of processes, CPU time, locked memory and queued signals,
/// MADV_DONTFORK, our own setgroups and uid_map, a socket filter. Before, only a prototype script compared them.
#[test]
fn what_is_answered_yes_happens() {
    against_linux("promises")
}
/// The calls agents, shells and test runners make most, in their corners: files, processes, signals, poll and epoll, exec.
#[test]
fn the_calls_agents_make_most() {
    against_linux("agentcalls")
}
/// What build tools, version control and runtimes reach for beside reads and writes: anonymous files, copies between files,
/// space, timestamps, what /proc says of descriptors, event and timer descriptors, inotify.
#[test]
fn the_calls_tools_make() {
    against_linux("toolcalls")
}
/// The edges of calls that build tools, package managers and test runners meet: locks, renameat2, FIFOs, pipe sizes,
/// tee, the errno of path mistakes, O_APPEND, signals that reset or reap themselves, queued values, exec's signals.
///
/// A pipe past `pipe-max-size` is for whoever has CAP_SYS_RESOURCE, and for 1 GiB Linux then runs out of memory (ENOMEM). Our root has
/// the right; a host's root may not (a container's often hasn't), and is refused with EPERM. Only there is Linux's line taken as ours.
#[test]
fn the_edges_tools_meet() {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let eff = status.lines().find_map(|l| l.strip_prefix("CapEff:")).map(|v| u64::from_str_radix(v.trim(), 16).unwrap()).unwrap();
    let pipes = |e: &str| {
        format!("pipe sizes: size ok 65536; set 5000 ok 8192; set 1 ok 4096; size ok 4096; past the max {e} -1; of a file EBADF -1; holds 4096 EAGAIN; shrink below what it holds ok 4096; ")
    };
    let (without, with) = (pipes("EPERM"), pipes("ENOMEM"));
    let mapped = [(without.as_str(), with.as_str())];
    against_linux_but("edgecalls", if eff & 1 << 24 == 0 { &mapped } else { &[] })
}
/// Process and descriptor edges of supervisors and runners: pidfd, close_range, execveat of a memfd, NOFILE, half-closed
/// sockets, ppoll and select.
#[test]
fn the_calls_supervisors_make() {
    against_linux("proccalls")
}
/// `pidfd_getfd`: a descriptor of another process duplicated into one's own, with the ptrace permission rules.
#[test]
fn pidfd_getfd_duplicates_a_descriptor() {
    against_linux("pidfdgetfd")
}
/// What Linux 6.18 printed for `pidfdreused.c` and `pidfdreusedns.c`, as root with a pid_max of 32768. Not asked of the host here:
/// with a larger pid_max the number doesn't come again, and with others starting programs it may go to one of them.
const PIDFD_OF_THE_REAPED: &str = "a pidfd of a process that runs: ok
fdinfo Pid:\t-1
pidfd_getfd of a reaped process: ESRCH
signal 0: ESRCH
SIGKILL with siginfo: ESRCH
SIGKILL: ESRCH
signal through the folder of /proc: ESRCH
status through the folder: gone
waitid: ECHILD
poll: 1, readable 1
fdinfo Pid:\t-1
same inode: 1
the new process is running: 1
";
/// Runs one of them, stored and restored at every sleep if `restored`.
fn pidfd_of_the_reaped(name: &str, restored: bool) {
    let Some(bin) = build(name) else { return };
    let (mut cpu, mut m, mut out, mut restores) = (cpus(), machine(&bin), vec![], 0);
    m.spawn(spawn(&["/t"])).unwrap();
    let end = std::time::Instant::now() + 2 * PATIENCE;
    while !m.processes().is_empty() {
        assert!(std::time::Instant::now() < end, "hung:\n{}", String::from_utf8_lossy(&out));
        let r = cpu.run(&mut m, 100_000_000, &AtomicBool::new(false));
        out.extend(text(m.events()));
        match r {
            Run::Idle { wake_at: Some(t) } => {
                if restored {
                    let n = reload(&m);
                    assert!(image(&n) == image(&m), "re-encoding differs");
                    (m, restores) = (n, restores + 1);
                }
                m.advance_to(t)
            }
            Run::Idle { wake_at: None } => break,
            _ => {}
        }
    }
    assert_eq!(String::from_utf8_lossy(&out), PIDFD_OF_THE_REAPED);
    assert!(!restored || restores >= 3, "stored {restores} times");
    let u = m.usage();
    assert_eq!((u.procs, u.threads, u.mem_frames, u.open_files), (0, 0, 0, 0), "{name} leaked");
}
/// A pidfd of a process that was reaped, whose number another process has now: nothing of that one can be reached through it.
#[test]
fn pidfd_of_a_reaped_process() {
    pidfd_of_the_reaped("pidfdreused", false)
}
/// With more than one pid namespace a number that a pidfd named was kept back, unlike on Linux.
#[test]
fn pidfd_of_a_reaped_process_with_a_pid_namespace() {
    pidfd_of_the_reaped("pidfdreusedns", false)
}
/// A restored pidfd stays that of the process that is gone.
#[test]
fn pidfd_of_a_reaped_process_after_a_restore() {
    pidfd_of_the_reaped("pidfdreused", true)
}
/// The control of the test above: with a memfd's own descriptor counted as a writer (PK_MEMFDWRITER=1), as before, it can't run.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_memfd_that_cannot_run_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_MEMFDWRITER", "1");
        }
        let out = c.args(["--exact", "the_calls_supervisors_make"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("execveat of a memfd: exec ETXTBSY"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// A memfd's own descriptor may run it, also after a store: the mark that says so is stored with the machine. The machine is stored
/// at the program's sleep, its first wait for time.
#[test]
fn a_memfd_made_before_a_store() {
    let Some(bin) = build("memfdstore") else { return };
    let run = |store: bool| {
        let (mut cpu, mut m, mut out) = (cpus(), machine(&bin), vec![]);
        m.spawn(spawn(&["/t"])).unwrap();
        let mut stored = false;
        while !m.processes().is_empty() {
            let r = cpu.run(&mut m, 2_000_000_000, &AtomicBool::new(false));
            out.extend(text(m.events()));
            match r {
                Run::Idle { wake_at: Some(t) } => {
                    if store && !stored {
                        let n = reload(&m);
                        assert!(image(&n) == image(&m), "re-encoding differs");
                        (m, stored) = (n, true);
                    }
                    m.advance_to(t)
                }
                Run::Idle { wake_at: None } => break,
                _ => {}
            }
        }
        out.extend(text(m.events()));
        assert!(stored == store, "the program never slept");
        String::from_utf8_lossy(&out).into_owned()
    };
    assert_eq!(run(false), "F_GETFL 100002; exit 3\n", "not stored");
    assert_eq!(run(true), "F_GETFL 100002; exit 3\n", "stored at the sleep");
}
/// At the limit of queued signals one that is only thrown away is accepted, as Linux, which drops it before it counts.
#[test]
fn an_ignored_signal_at_the_limit_is_accepted() {
    against_linux("sigignored")
}
/// The control of the test above: each switch takes one effect away, which the test must notice on its own line.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn an_answer_without_its_effect_is_noticed() {
    let run = |fault: Option<&str>| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env(f, "1");
        }
        let out = c.args(["--exact", "what_is_answered_yes_happens"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text)
    };
    assert!(run(None).0, "without a fault");
    for (fault, seen) in [
        ("PK_NPROC", "RLIMIT_NPROC as a user: yes; fork: yes"),
        ("PK_CPULIMIT", "RLIMIT_CPU 1 s: yes; still running"),
        ("PK_MEMLOCK", "RLIMIT_MEMLOCK as a user: yes; mlock: yes"),
        ("PK_SIGPENDING", "RLIMIT_SIGPENDING: yes; sigqueue: yes"),
        ("PK_DONTFORK", "madvise DONTFORK: yes; child killed: 0"),
    ] {
        let (ok, text) = run(Some(fault));
        assert!(!ok && text.contains(seen), "{fault}: {text}");
    }
}
/// `/proc/PID/oom_score` is what Linux computes from the memory a process holds and its score; it read 0.
#[test]
fn the_score_of_a_process_is_shown() {
    against_linux("oomscore")
}
/// The control of the test above: with nobody chosen (PK_OOMSELF=1), the process that needs the page goes, as before.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn ending_the_one_that_needs_the_page_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_OOMSELF", "1");
        }
        let out = c.args(["--exact", "out_of_memory_ends_the_one_linux_chooses"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("A is larger: B ended by signal 9"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// A machine of `mb` MiB for the program `name`; what it printed.
fn small(name: &str, mb: usize) -> Option<String> {
    let bin = build(name)?;
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: mb << 8, max_procs: 512, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    Some(out)
}
#[test]
fn waits_are_memory() {
    let Some(out) = small("waits", 32) else { return };
    let made: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    // 16,000 files of 12 bytes for each thread: fewer than 175 threads fit into 32 MiB.
    assert!((50..175).contains(&made) && out.contains("then ENOMEM 0\none more wait: 0\n"), "{out}");
}
#[test]
fn terminals_are_memory() {
    let Some(out) = small("ttys", 16) else { return };
    let mut w = out.split_whitespace();
    let (n, mb): (usize, usize) = (w.next().unwrap().parse().unwrap(), w.next().unwrap().parse().unwrap());
    // The machine's size and 8 KiB of each terminal at most; 25 MiB when nobody counted.
    assert!(n == 200 && (1..18).contains(&mb), "{out}");
    assert!(out.ends_with("a new one: 3 3\n"), "{out}");
}
/// What the host notes of random draws while it watches has a share of the machine, however many a program makes.
#[test]
fn noted_draws_are_bounded_by_the_machine() {
    let Some(bin) = build("draws") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 32 << 8, ..config() }));
    vm.m.watch_random();
    assert_eq!(vm.exec(spawn(&["/t"])), 0);
    let noted = vm.m.drawn();
    let bytes: usize = noted.iter().map(|d| d.callers.len() * 8).sum();
    assert!(!noted.is_empty() && bytes <= 2 << 20, "{} draws, {bytes} bytes", noted.len());
}
#[test]
fn epoll_items_are_memory() {
    let Some(bin) = build("tables") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 8 << 8, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t", "epoll"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    // About 40 bytes an item: 262,144 of them, Linux's limit, don't fit into 8 MiB.
    let n: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!((20_000..200_000).contains(&n) && out.contains("Cannot allocate memory"), "{n}: {out}");
}
/// The same for many small sets: each item is our kernel's memory, also in a set of few.
#[test]
fn epoll_items_of_small_sets_are_memory() {
    let Some(bin) = build("tables") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 8 << 8, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let status = vm.exec(spawn(&["/t", "small"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    // 1,008,000 items of about 56 bytes, some 54 MiB, went into 8 MiB when the first 127 of each set cost nothing.
    let n: usize = out.split(' ').next().and_then(|n| n.parse().ok()).unwrap_or(0);
    assert!((20_000..200_000).contains(&n) && out.contains("Cannot allocate memory"), "{n}: {out}");
}
#[test]
fn signals() {
    against_linux("signals")
}
#[test]
fn pdeath_thread() {
    against_linux("pdeath_thread")
}
#[test]
fn procs() {
    against_linux("procs")
}
#[test]
fn clock() {
    against_linux("clock")
}
#[test]
fn net() {
    against_linux("net")
}
/// An AF_INET6 UDP socket connected to an IPv4 address shows a v4-mapped source, and connect(AF_UNSPEC) resets it.
/// python3 -m http.server aborts in getaddrinfo without this. Issue #172.
#[test]
fn udp_v4mapped() {
    // Without IPv6 the host's Linux has no AF_INET6 socket, so there is nothing to compare with.
    if std::net::UdpSocket::bind("[::]:0").is_err() {
        return not_run("the host has no IPv6");
    }
    against_linux("udp_v4mapped")
}
/// A TCP socket never bound, after a refused connect: Linux lets listen succeed and getsockname
/// keeps the ephemeral port of the attempt. snowglob refused listen (EINVAL) because the CALLED
/// flag was set even for a refused blocking connect. Issue #229.
#[test]
fn refused_connect_port() {
    against_linux("refused_connect_port")
}
/// A server that stops listening and calls out with the same socket, or the other way round (issue #278). `listen_then_connect.txt`
/// is what Linux 6.8.0 and 7.0.0 (Ubuntu's kernels) said, the same in both. Some hosts run a kernel that was changed to refuse both turns
/// with EINVAL (seen with 6.18.44; the source of that version has no such check): there we keep to what the others say.
#[test]
fn listen_then_connect() {
    let said = include_str!("guest/listen_then_connect.txt");
    let refused = |l: &str| match l.split_once("listen: ") {
        Some((turn, _)) if l.starts_with("connected") => format!("{turn}listen: EINVAL"),
        _ => format!("{}: EINVAL", l.split(": ").next().unwrap()),
    };
    let new_old: Vec<_> = said.lines().filter(|l| !l.contains("; bind: ")).map(|l| (refused(l), l)).collect();
    against_linux_but("listen_then_connect", &new_old.iter().map(|(n, o)| (n.as_str(), *o)).collect::<Vec<_>>())
}
/// A connect between two addresses that had a connection is refused only while the end at the caller's own address is there. Once it is
/// closed, the call resets the other end, which may still be open, and goes on (issue #366). A program that restarts at a fixed port
/// and calls the same partner would otherwise hear EADDRNOTAVAIL until that one closes. Where the host refuses to connect a former
/// listener with EINVAL (`listen_then_connect`), we keep to what Linux says to another socket at the same port.
#[test]
fn connect_over_closed() {
    let new_old = ["blocking", "non-blocking"].map(|b| {
        let of = |end: &str, rest: &str| format!("{b}, the end here {end}, the former listener: {rest}");
        let way = if b == "blocking" { "" } else { "under way, " };
        [
            (
                of("closed", "connect EINVAL; the old end: poll 2005, error none, recv ok, send ok"),
                of("closed", &format!("{way}connect ECONNREFUSED; the old end: poll 201d, error EPIPE, recv ok, send EPIPE")),
            ),
            (
                of("shut", "connect EINVAL; the old end: poll 2005, error none, recv ok, send ok"),
                of("shut", "connect EADDRNOTAVAIL; the old end: poll 2005, error none, recv ok, send ok"),
            ),
            (
                of("open", "connect EINVAL; the old end: poll 4, error none, recv EAGAIN, send ok"),
                of("open", "connect EADDRNOTAVAIL; the old end: poll 4, error none, recv EAGAIN, send ok"),
            ),
        ]
    });
    against_linux_but("connect_over_closed", &new_old.iter().flatten().map(|(n, o)| (n.as_str(), o.as_str())).collect::<Vec<_>>())
}
/// An open of a FIFO that waits for the other side stays with the file that it found, whatever becomes of the path, and is counted
/// there for as long as it waits. We looked the path up again when the other side came: the open failed, waited at another FIFO, or
/// made a file (O_CREAT), and the first FIFO went on counting it.
#[test]
fn a_waiting_open_of_a_fifo_stays_with_its_file() {
    against_linux("fifo_open_waits")
}
/// Once the other side has come, a waiting open of a FIFO has succeeded, also if its process is stopped or a handler is due before its
/// thread has a turn. We began the call again then, or ended it: the byte of a partner that had closed already was lost, and the open
/// waited for ever.
#[test]
fn an_open_of_a_fifo_whose_partner_came_has_succeeded() {
    against_linux("fifo_partner_was_here")
}
/// Shutting down a TCP listener for writing ends nothing, but wakes who waits for news of it, as on Linux: an edge-triggered
/// epoll_wait tells of the connection that is still queued once more (issue #354). Nobody was woken. The owner of an O_ASYNC listener gets no SIGIO for it.
#[test]
fn listener_shutdown_wakes() {
    against_linux("listener_shutdown_wakes")
}
/// A TCP socket that was shut down before `connect`, at a listener that was shut down before `listen`: still a connection, as on Linux.
/// Each end hears of the other's close, disconnect or shutdown, and the connections that are made afterwards go on when the old end is
/// closed. We took it for one that is over, so the accepted end was told nothing and kept the number of a socket that was gone.
#[test]
fn shut_then_connect() {
    against_linux("shut_then_connect")
}

/// A client that waits in connect for room at an AF_UNIX listener goes on waiting when the listener is shut down, as on Linux, and
/// is refused only when it is closed; who polls the listener is woken.
#[test]
fn unix_listener_shutdown() {
    against_linux("unix_listener_shutdown")
}

/// A blocking TCP connect to a listener whose queue is full stands as Linux's in SYN_SENT until it ends: poll says nothing, and each
/// way the wait ends (room, the listener closed, SO_SNDTIMEO, a signal with and without SA_RESTART, shutdown, the end of a process
/// that waited there) answers as Linux does. Before #332 the socket polled as a fresh one meanwhile, POLLOUT|POLLHUP; before #334 a
/// process that died while it waited left the socket waiting for good. A first fix of that gave the listener a connection from a
/// process whose socket was its own alone, which Linux never makes.
#[test]
fn tcp_connect_full() {
    against_linux("tcp_connect_full")
}

/// Giving up rights has its full effect: capabilities, set-id programs, dumpable.
#[test]
fn caps() {
    if host_is_set("fs/suid_dumpable", "0") {
        against_linux("caps")
    }
}
/// The same with exec, in which the program takes the place of files of the host: so `caps.txt` is what Linux 6.18 said to it
/// (`gcc -w -static caps.c && ./a.out all`, as root).
#[test]
fn caps_and_exec() {
    let Some(bin) = build("caps") else { return };
    let mut vm = Vm::new(machine(&bin));
    let mut s = spawn(&["/t", "all"]);
    s.env.clear();
    let st = vm.exec(s);
    let got = String::from_utf8_lossy(&vm.out);
    for (w, g) in include_str!("guest/caps.txt").lines().zip(got.lines()) {
        assert_eq!(w, g, "Linux left, snowglob right");
    }
    assert_eq!((got.lines().count(), st), (include_str!("guest/caps.txt").lines().count(), 0), "{got}");
}
/// The control of the test above: with capabilities that a program drops kept in force (PK_CAPSKEPT=1), as before, it notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn capabilities_kept_after_a_drop_are_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_CAPSKEPT", "1");
        }
        let out = c.args(["--exact", "caps_and_exec"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("Linux left, snowglob right"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// What /proc/sys/fs/protected_hardlinks says is what is done (a review): others' files can't be linked by a user, as with 1 on Linux.
#[test]
fn hardlinks() {
    against_linux("hardlinks")
}
/// The control of the test above: with the file saying 0 (PK_HARDLINKS0=1), as before, the comparison with Linux notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_wrong_word_on_hardlinks_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_HARDLINKS0", "1");
        }
        let out = c.args(["--exact", "hardlinks"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("\"protected_hardlinks: 0\""))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// RLIMIT_NICE is a promise: a process without CAP_SYS_NICE may lower its nice value as far as the limit says (a review, 28 December:
/// it was accepted and then ignored). Spelled out, by Linux's rule, since the host's root can't raise the limit to run it there.
#[test]
fn nice_limit() {
    let Some(bin) = build("nicelimit") else { return };
    let mut vm = Vm::new(machine(&bin));
    let st = vm.exec(spawn(&["/t"]));
    let want = "limit 30: yes\nuser: yes\nnice -5: yes; now -5\nnice -11: EACCES; now -5\nnice -10: yes; now -10\nnice 5: yes; now 5\n\
                limit 10: yes\nnice 11: yes; now 11\nnice 9: EACCES; now 11\nnice 10: yes; now 10\nlimit 20: EPERM\nlimit above the hard one: EPERM\n";
    assert_eq!((String::from_utf8_lossy(&vm.out).as_ref(), st), (want, 0));
}
/// The control of the test above: with the limit ignored (PK_NICEIGNORED=1), as before, it notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn an_ignored_nice_limit_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_NICEIGNORED", "1");
        }
        let out = c.args(["--exact", "nice_limit"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("nice -5: EACCES"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// The program runs itself as /exec, which the host doesn't have, so the expected output is spelled out.
#[test]
fn exec() {
    let Some(bin) = build("exec") else { return };
    let mut fs = Fs::new();
    put_file(&mut fs, "/exec", &std::fs::read(&bin).unwrap(), 0o755);
    let mut vm = Vm::new(Machine::new(fs, config()));
    let st = vm.exec(spawn(&["/exec"]));
    let tail = "fcntl(f, F_GETFD) = 0 \nfcntl(f + 1, F_GETFD) = -1 EBADF\na.sa_handler == SIG_IGN = 1 \na.sa_handler == SIG_DFL = 1 \n";
    let want = format!("exec zero 40 yes\n{tail}WEXITSTATUS(st) = 5 \nexecve(\"/tmp/s\", av, e) = -1 ETXTBSY\nexec /exec 40 yes\n{tail}");
    assert_eq!(String::from_utf8_lossy(&vm.out), want);
    assert_eq!(st, 5);
}

/// Events, as what was written.
fn text(ev: Vec<Event>) -> Vec<u8> {
    ev.into_iter().flat_map(|e| if let Event::Output { data, .. } = e { data } else { vec![] }).collect()
}
/// Run for `ns`, or until all has ended; what was written.
fn run_for(cpu: &mut Cpus, m: &mut Machine, ns: u64) -> Vec<u8> {
    let (end, mut out) = (std::time::Instant::now() + std::time::Duration::from_nanos(ns), vec![]);
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now()).as_nanos() as u64;
        if left == 0 {
            return out;
        }
        let r = cpu.run(m, left, &AtomicBool::new(false));
        out.extend(text(m.events()));
        match r {
            Run::Idle { wake_at: Some(t) } => m.advance_to(t),
            Run::Idle { wake_at: None } => return out,
            _ => {}
        }
    }
}
struct Rnd(u64);
impl Rnd {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}
fn seed() -> u64 {
    let s = std::env::var("SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos() as u64 | 1);
    println!("SEED={s}");
    s
}

/// Small mappings that the pool of the native engine gave out (crates/dome/stub/pool.h), taken away or replaced in every way a
/// program can: one, a piece of one, two at once, from below the lowest, in a child, beside threads. What is left is what Linux leaves.
#[test]
fn small_mappings_are_taken_away_as_in_linux() {
    use std::sync::atomic::Ordering::Relaxed;
    let before = snowglob_flurry::host::STATS.pools.load(Relaxed);
    against_linux("poolunmap");
    // Each step takes a pool away; without one the program would show nothing of it.
    let pools = snowglob_flurry::host::STATS.pools.load(Relaxed) - before;
    assert!(pools >= 10, "only {pools} pools were taken away");
}
/// A program doesn't notice that its machine is stopped, saved and read back again and again, at any moment.
#[test]
fn save_and_restore_anywhere() {
    let mut rnd = Rnd(seed());
    for name in ["signals", "procs", "pipes", "poolunmap"] {
        let Some(bin) = build(name) else { return };
        let mut plain = Vm::new(machine(&bin));
        plain.exec(spawn(&["/t"]));
        let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), vec![], 0);
        m.spawn(spawn(&["/t"])).unwrap();
        // On a busy host 1.5 ms can pass without the program having run at all, and what a CPU had prepared for it is lost with each
        // save. So the turns get longer while nothing is written. That doesn't help a machine that has lost a wakeup: it still hangs.
        let (begun, mut wrote) = (std::time::Instant::now(), std::time::Instant::now());
        while !m.processes().is_empty() {
            if begun.elapsed() > 2 * PATIENCE {
                let (had, was) = (out.len(), m.processes());
                out.extend(run_for(&mut cpu, &mut m, 5_000_000_000));
                let (left, more) = (m.processes(), String::from_utf8_lossy(&out[had..]).into_owned());
                panic!(
                    "{name} hangs after {saved} times: {was:?}; 5 s later, not saved any more: {left:?}, wrote {more:?} after {:?}",
                    String::from_utf8_lossy(&out[..had])
                );
            }
            let most = 1_500_000 << (wrote.elapsed().as_secs() / 5).min(8);
            let new = run_for(&mut cpu, &mut m, 20_000 + rnd.next() % most);
            if !new.is_empty() {
                wrote = std::time::Instant::now();
            }
            out.extend(new);
            let n = reload(&m);
            assert!(image(&n) == image(&m), "{name}: re-encoding differs");
            (m, saved) = (n, saved + 1);
        }
        out.extend(text(m.events()));
        println!("{name}: saved {saved} times");
        assert!(saved > 5, "{name} was over too soon to say anything");
        assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "{name}");
    }
}
/// A signal wakes who sleeps in a socket call, wherever between the two the machine is saved and read back. The program signals
/// only who is asleep in the call already: one that comes earlier runs its handler first, and the call then waits for ever, on
/// Linux too. That looks the same from outside, and a slow start after many saves makes it likely.
#[test]
fn a_signal_wakes_from_a_socket_call_after_a_restore() {
    let Some(bin) = build("sockwoken") else { return };
    let want = reference("sockwoken", &bin);
    let want = String::from_utf8_lossy(&want.stdout);
    assert_eq!(want.lines().count(), 24, "{want}");
    let mut rnd = Rnd(seed());
    let (mut cpu, mut saved) = (cpus(), 0);
    for run in 0..3 {
        let (mut m, mut out) = (machine(&bin), vec![]);
        m.spawn(spawn(&["/t"])).unwrap();
        let begun = std::time::Instant::now();
        while !m.processes().is_empty() {
            // Longer each time, so that a slow host gets to the end. Short ones first: they end between the signal and the wake.
            let most = 300_000 << (begun.elapsed().as_secs() / 2).min(10);
            let r = cpu.run(&mut m, 20_000 + rnd.next() % most, &AtomicBool::new(false));
            out.extend(text(m.events()));
            let asleep = matches!(r, Run::Idle { wake_at: None }) && !m.processes().is_empty();
            assert!(!asleep, "a wake was lost in run {run}, after {saved} saves:\n{}", String::from_utf8_lossy(&out));
            assert!(begun.elapsed() < PATIENCE, "run {run} hangs after {saved} saves:\n{}", String::from_utf8_lossy(&out));
            (m, saved) = (reload(&m), saved + 1);
            if let Run::Idle { wake_at: Some(t) } = r {
                m.advance_to(t);
            }
        }
        out.extend(text(m.events()));
        assert_eq!(want, String::from_utf8_lossy(&out), "run {run}, after {saved} saves");
    }
    println!("saved {saved} times");
}
/// The control of the test above: with the reason of a wake forgotten by the load (PK_LOSTSIGNAL=1), it notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_reason_of_a_wake_forgotten_it_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_LOSTSIGNAL", "1");
        }
        let out = c.args(["--exact", "a_signal_wakes_from_a_socket_call_after_a_restore"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("a wake was lost in run"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// Stopped and continued while its threads compute, call the kernel (`stopstorm`) or wait for each other, for time and for signals
/// (`stopwake`), or one that is not the leader calls execve (`stopexec`): each stored machine is read back, and debug builds look at
/// the run queue after every call.
#[test]
fn save_and_restore_during_quick_stops() {
    let mut rnd = Rnd(seed());
    for name in ["stopstorm", "stopwake", "stopexec"] {
        let Some(bin) = build(name) else { return };
        // The guests go on until /stop is there: here from the start, below once saved often enough, whatever the speed of the host.
        let mut plain = machine(&bin);
        put_file(plain.fs_mut(), "/stop", b"", 0o644);
        let mut plain = Vm::new(plain);
        assert_eq!(plain.exec(spawn(&["/t"])), 0, "{name}");
        let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), vec![], 0);
        m.spawn(spawn(&["/t"])).unwrap();
        let begun = std::time::Instant::now();
        while !m.processes().is_empty() {
            assert!(begun.elapsed() < 2 * PATIENCE, "{name} hangs after {saved} saves");
            let ns = if saved < 3000 { 20_000 + rnd.next() % 1_500_000 } else { 50_000_000 };
            out.extend(run_for(&mut cpu, &mut m, ns));
            if saved < 3000 {
                let n = reload(&m);
                assert!(image(&n) == image(&m), "{name}: re-encoding differs after {saved} saves");
                m = n;
                saved += 1;
                if saved == 3000 {
                    put_file(m.fs_mut(), "/stop", b"", 0o644);
                }
            }
        }
        out.extend(text(m.events()));
        println!("{name}: saved {saved} times");
        assert_eq!(saved, 3000, "{name}");
        assert_eq!(String::from_utf8_lossy(&plain.out), String::from_utf8_lossy(&out), "{name}");
    }
}

#[test]
fn delta_encoding_and_forks() {
    let Some(bin) = build("procs") else { return };
    let mut m = machine(&bin);
    m.spawn(spawn(&["/t"])).unwrap();
    let mut cpu = cpus();
    run_for(&mut cpu, &mut m, 3_000_000);
    assert!(!m.processes().is_empty());
    rest(|| m.seal());
    let base = unsafe { snowglob_flake::at_rest(|| m.clone()) };
    let (mut v, mut p) = (vec![], Pages::default());
    rest(|| m.encode(Some(&base), &mut v, &mut p));
    assert!(p.0.is_empty(), "unchanged pages were written: {}", p.0.len());
    run_for(&mut cpu, &mut m, 3_000_000);
    let (mut v, mut p) = (vec![], Pages::default());
    rest(|| m.encode(Some(&base), &mut v, &mut p));
    let full = {
        let mut p = Pages::default();
        rest(|| m.encode(None, &mut vec![], &mut p));
        p.0.len()
    };
    assert!(p.0.len() < full, "{} of {full}", p.0.len());
    let mut n = unsafe { snowglob_flake::at_rest(|| Machine::decode(Some(&base), &v, &mut p)) }.unwrap();
    assert!(image(&n) == image(&m));
    // Running a clone leaves its siblings alone.
    let before = image(&base);
    run_for(&mut cpu, &mut n, 200_000_000);
    assert!(before == image(&base));
    assert!(Machine::decode(None, &v, &mut p).is_none());
}

/// Where the files end in a snapshot. Before them: the format's name, one byte, and their length, as numbers in groups of 7 bits.
fn files_end(v: &[u8]) -> usize {
    let mut at = 0;
    let mut number = || {
        let mut n = 0;
        for shift in (0..).step_by(7) {
            n |= (v[at] as u64 & 127) << shift;
            at += 1;
            if v[at - 1] < 128 {
                break;
            }
        }
        n as usize
    };
    let (_, _, len) = (number(), number(), number());
    assert!(at + len < v.len());
    at + len
}
/// Ends the program, aloud, when one step takes longer than `PATIENCE`: a loop inside the kernel can't be stopped from outside, but must
/// not go unnoticed.
fn heart() -> impl Fn(&str) {
    let beat = std::sync::Arc::new(std::sync::Mutex::new((std::time::Instant::now(), String::new())));
    let b = beat.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
        let b = b.lock().unwrap();
        if b.0.elapsed() > PATIENCE && !b.1.is_empty() {
            eprintln!("HUNG: {}", b.1);
            std::thread::sleep(std::time::Duration::from_secs(std::env::var("LINGER").ok().and_then(|s| s.parse().ok()).unwrap_or(0)));
            std::process::exit(101);
        }
    });
    move |what: &str| *beat.lock().unwrap() = (std::time::Instant::now(), what.into())
}
/// The checks on what is read refuse no machine that ran: with one of everything, saved after every step from its first call to its last.
#[test]
fn a_machine_that_ran_is_never_refused() {
    let Some(bin) = build("everything") else { return };
    let (mut cpu, mut rnd, mut saved) = (cpus(), Rnd(seed()), 0);
    for _ in 0..std::env::var("FUZZ").ok().and_then(|s| s.parse().ok()).unwrap_or(20) {
        let mut m = machine(&bin);
        let tty = rnd.next() % 3 == 0;
        let pid = m.spawn(Spawn { stdin: Io::Pipe, tty, ..spawn(&["/t"]) }).unwrap();
        m.fs_mut().mkdir(snowglob_fs::ROOT, b"tmp", 0o1777, &Cred::root()).ok();
        let (mut said, mut told, before) = (vec![], false, saved);
        let end = std::time::Instant::now() + PATIENCE;
        while !m.processes().is_empty() {
            assert!(
                std::time::Instant::now() < end,
                "after {saved} times, told {told}, {:?}: {}",
                m.usage(),
                String::from_utf8_lossy(&said)
            );
            // On a busy host little of a short time is left once the pages of a machine that was just read are back, so it gets longer
            // if there is no end: 60 s of short times were seen that brought it nowhere, and 59 ms in one piece that did.
            let most = 300_000 << (rnd.next() % 7) << ((saved - before) / 100).min(8);
            said.extend(run_for(&mut cpu, &mut m, 1000 + rnd.next() % most));
            if !told && String::from_utf8_lossy(&said).contains("ready") {
                told = true;
                m.write_stdin(pid, b"x\n");
            }
            (m, saved) = (reload(&m), saved + 1);
        }
        said.extend(text(m.events()));
        assert!(String::from_utf8_lossy(&said).contains("used"), "{}", String::from_utf8_lossy(&said));
    }
    println!("saved and read {saved} times");
    assert!(saved > 100, "{saved}");
}
/// A thread asleep in every kind of call that waits for something, and what each says when that has come.
#[test]
fn every_call_that_waits_ends() {
    against_linux("asleep_in_all")
}
/// The same, saved and read at many moments, most of them with all of them asleep: each one's wait is taken for that of its call
/// (issue 282), and is still there when what it waits for comes.
#[test]
fn a_thread_asleep_in_any_call_is_never_refused() {
    never_refused("asleep_in_all", "end\n");
}
/// Killed while its threads stand still for a tracer, after some of their waits for a futex have ended: as on Linux, and never refused.
#[test]
fn killed_while_held_after_a_futex_wait() {
    against_linux("killed_while_held");
    never_refused("killed_while_held", "11: tracer 0, end 0\n");
}
/// Save and read a program after every turn: what it writes, to `last`, is what it writes without that.
fn never_refused(name: &str, last: &str) {
    let Some(bin) = build(name) else { return };
    let mut plain = Vm::new(machine(&bin));
    plain.exec(spawn(&["/t"]));
    let want = String::from_utf8_lossy(&plain.out);
    assert!(want.ends_with(last), "{want}");
    let (mut cpu, mut rnd, mut saved, mut asleep) = (cpus(), Rnd(seed()), 0, 0);
    for run in 0..3 {
        let (mut m, mut out, mut idle) = (machine(&bin), vec![], 0);
        m.spawn(spawn(&["/t"])).unwrap();
        let begun = std::time::Instant::now();
        while !m.processes().is_empty() {
            assert!(begun.elapsed() < PATIENCE, "run {run} hangs after {saved} saves:\n{}", String::from_utf8_lossy(&out));
            // Longer each time, so that a slow host gets to the end.
            let most = 300_000 << (begun.elapsed().as_secs() / 2).min(10);
            let r = cpu.run(&mut m, 20_000 + rnd.next() % most, &AtomicBool::new(false));
            out.extend(text(m.events()));
            (m, saved) = (reload(&m), saved + 1);
            match r {
                Run::Idle { wake_at: Some(t) } => {
                    idle += 1;
                    m.advance_to(t);
                }
                Run::Idle { wake_at: None } => {
                    assert!(m.processes().is_empty(), "all asleep for ever in run {run}:\n{}", String::from_utf8_lossy(&out));
                }
                _ => {}
            }
        }
        out.extend(text(m.events()));
        assert_eq!(want, String::from_utf8_lossy(&out), "run {run}, after {saved} saves");
        asleep += idle;
    }
    println!("saved {saved} times, {asleep} of them with every thread asleep");
    assert!(asleep >= 6, "{asleep} of {saved}");
}
/// One number of a snapshot replaced by one that is likely to hurt, of whatever length. The machine has one of everything that our kernel
/// keeps in tables, and uses it all once it goes on. FUZZ=0: every number and every replacement, PART=k/n of them.
#[test]
fn no_number_in_a_snapshot_is_trusted() {
    let Some(bin) = build("everything") else { return };
    let (mut cpu, mut m) = (cpus(), machine(&bin));
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let c = Cred::root();
    m.fs_mut().mkdir(snowglob_fs::ROOT, b"tmp", 0o1777, &c).ok();
    let mut said = vec![];
    while !said.ends_with(b"ready\n") {
        said.extend(run_for(&mut cpu, &mut m, 10_000_000));
        assert!(!m.processes().is_empty(), "{}", String::from_utf8_lossy(&said));
    }
    run_for(&mut cpu, &mut m, 20_000_000);
    let (mut v, mut p) = (vec![], Pages::default());
    rest(|| m.encode(None, &mut v, &mut p));
    // As it is, it gets to its end.
    let mut whole = Machine::decode(None, &v, &mut p).expect("the intact snapshot was refused");
    whole.write_stdin(pid, b"x");
    assert_eq!(String::from_utf8_lossy(&run_for(&mut cpu, &mut whole, 5_000_000_000)), "used\n");
    // Where numbers begin: after a byte that ends one. In between lie strings, in which this does no harm.
    let at: Vec<usize> = (files_end(&v)..v.len()).filter(|&i| v[i - 1] < 128).collect();
    let bad = |old: u64, k: usize, r: u64| match k {
        0..=3 => k as u64,
        4..=6 => 1 << [15, 31, 32][k - 4],
        7..=9 => (1 << [15, 32, 47][k - 7]) - 1,
        10 => 1 << 47,
        11 => (1 << 47) - 4096,
        12 => i64::MAX as u64 - 4095,
        13 => u64::MAX,
        14 => u64::MAX - 4095,
        15 => old.wrapping_add(1),
        16 => old.wrapping_sub(1),
        17 => old.wrapping_add(4096),
        18 => r % 40,
        _ => r % 256,
    };
    let (mut rnd, beat) = (Rnd(seed()), heart());
    let rounds = std::env::var("FUZZ").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(20) * 50;
    let part = std::env::var("PART").unwrap_or("0/1".into());
    let (part, parts) = part.split_once('/').map(|(a, b)| (a.parse::<usize>().unwrap(), b.parse::<usize>().unwrap())).unwrap();
    let all: Vec<usize> = if rounds == 0 {
        (0..at.len() * 20).filter(|i| i % parts == part).collect()
    } else {
        (0..rounds).map(|_| rnd.next() as usize % (at.len() * 20)).collect()
    };
    static PLACE: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
    let (me, usual) = (std::thread::current().id(), std::panic::take_hook());
    std::panic::set_hook(Box::new(move |i| {
        let mut p = PLACE.lock().unwrap_or_else(|e| e.into_inner());
        if p.is_empty() {
            *p = format!("{}: {}", i.location().unwrap(), i.payload_as_str().unwrap_or("?").lines().next().unwrap_or(""));
        }
        drop(p);
        // The hook is that of the whole process: other tests that run beside this one say what went wrong.
        if std::thread::current().id() != me {
            usual(i);
        }
    }));
    let mut found = std::collections::BTreeMap::<String, (u32, String)>::new();
    let mut ok = 0;
    for &n in &all {
        let i = at[n / 20];
        let len = v[i..].iter().position(|b| *b < 128).unwrap_or(0) + 1;
        let old = v[i..i + len].iter().rev().fold(0u64, |a, b| a << 7 | *b as u64 & 127);
        let mut new = bad(old, n % 20, rnd.next());
        let what = format!("byte {i}, {old} became {new}");
        beat(&what);
        let mut w = v[..i].to_vec();
        while new > 127 {
            w.push(new as u8 | 128);
            new >>= 7;
        }
        w.push(new as u8);
        w.extend(&v[i + len..]);
        PLACE.lock().unwrap_or_else(|e| e.into_inner()).clear();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let Some(mut m) = Machine::decode(None, &w, &mut p) else { return false };
            m.write_stdin(pid, b"x");
            run_for(&mut cpu, &mut m, 5_000_000 + rnd.next() % 30_000_000);
            m.usage();
            // What was accepted must also be accepted when saved again.
            reload(&m);
            m.processes().iter().for_each(|p| _ = m.kill(p.0 as i32, 9));
            run_for(&mut cpu, &mut m, 1_000_000);
            true
        }));
        match r {
            Ok(r) => ok += r as u32,
            Err(_) => {
                let place = std::mem::take(&mut *PLACE.lock().unwrap_or_else(|e| e.into_inner()));
                found.entry(place).or_insert((0, what)).0 += 1;
                cpu = cpus();
            }
        }
    }
    beat("");
    let _ = std::panic::take_hook();
    println!("{} numbers; {} damaged snapshots, {ok} accepted and harmless", at.len(), all.len());
    let text: Vec<String> = found.iter().map(|(p, (n, w))| format!("{n} times {p} ({w})")).collect();
    assert!(text.is_empty(), "\n{}", text.join("\n"));
}

/// A damaged number may name something that only comes into being later. The parent of process 1 was such a one: when the program
/// had started the process of that number, following parents went round in a circle, and the machine could not be read again.
#[test]
fn a_damaged_number_does_harm_neither_now_nor_later() {
    let Some(bin) = build("signals") else { return };
    let (mut cpu, mut m) = (cpus(), machine(&bin));
    m.spawn(spawn(&["/t"])).unwrap();
    run_for(&mut cpu, &mut m, 3_000_000);
    let has = |m: &Machine, pid| m.processes().iter().any(|p| p.0 == pid);
    // The next process that the program will start.
    let (mut c, mut next) = (unsafe { snowglob_flake::at_rest(|| m.clone()) }, None);
    for _ in 0..1000 {
        run_for(&mut cpu, &mut c, 100_000);
        next = c.processes().iter().map(|p| p.0).find(|&p| !has(&m, p));
        if next.is_some() {
            break;
        }
    }
    let next = next.expect("the program starts no process");
    let (mut v, mut p) = (vec![], Pages::default());
    rest(|| m.encode(None, &mut v, &mut p));
    let (mut ok, mut came) = (0, 0);
    for i in files_end(&v)..v.len() {
        let mut w = unsafe { snowglob_flake::at_rest(|| v.clone()) };
        w[i] = next as u8;
        let Some(mut m) = Machine::decode(None, &w, &mut p) else { continue };
        ok += 1;
        for _ in 0..15 {
            run_for(&mut cpu, &mut m, 300_000);
            if has(&m, next) {
                came += 1;
                break;
            }
        }
        let (mut saved, mut p) = (vec![], Pages::default());
        rest(|| m.encode(None, &mut saved, &mut p));
        if Machine::decode(None, &saved, &mut p).is_none() {
            // It happened once in some hundred runs, and what was left of it was a number. With both states the cause can be found.
            let to = std::env::temp_dir().join(format!("refused-{}", std::process::id()));
            let kept = std::fs::write(to.with_extension("before"), &w).and_then(|_| std::fs::write(to.with_extension("after"), &saved));
            panic!("byte {i} of {} is {next}; state before and after in {}.*: {kept:?}\n{:?}", v.len(), to.display(), m.processes());
        }
    }
    println!("{ok} of {} accepted, in {came} the process {next} came", v.len());
    assert!(came > 100);
}

/// Damaged snapshots of machines with processes, pipes, sockets, semaphores and code pages, taken in
/// the middle of their work: refused, or a machine that runs, copies, saves and ends without a panic.
#[test]
fn corrupt_input_is_rejected_or_harmless() {
    let rounds = std::env::var("FUZZ").ok().and_then(|s| s.parse::<usize>().ok()).unwrap_or(20) * 50;
    let beat = heart();
    let mut g = Rnd(seed());
    let mut rnd = || g.next();
    let mut cpu = cpus();
    for (name, args, at) in [
        ("procs", &[][..], 3_000_000),
        ("pipes", &[], 3_000_000),
        ("net", &[], 3_000_000),
        ("signals", &[], 3_000_000),
        ("codepaths", &["fork, parent", "1"], 1_000_000),
        ("bomb", &["msgs"], 300_000),
        ("bomb", &["rights"], 400_000),
        ("bomb", &["epolls"], 300_000),
    ] {
        let Some(bin) = build(name) else { return };
        let mut m = machine(&bin);
        let mut argv = vec!["/t"];
        argv.extend(args);
        let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&argv) }).unwrap();
        run_for(&mut cpu, &mut m, at);
        assert!(!m.processes().is_empty(), "{name} was over too soon");
        let (mut v, mut p) = (vec![], Pages::default());
        rest(|| m.encode(None, &mut v, &mut p));
        assert!(Machine::decode(None, &v, &mut p).is_some(), "{name}: the intact snapshot was refused");
        for n in (0..v.len()).step_by(1 + v.len() / 300) {
            assert!(Machine::decode(None, &v[..n], &mut p).is_none());
        }
        // Files are most of it, and tested in their own crate: aim mostly at the rest.
        let files = files_end(&v);
        let mut ok = 0;
        for round in 0..rounds {
            let mut w = unsafe { snowglob_flake::at_rest(|| v.clone()) };
            for _ in 0..1 + rnd() % 3 {
                let i = if rnd() % 8 == 0 { rnd() as usize % w.len() } else { files + rnd() as usize % (w.len() - files) };
                match rnd() % 4 {
                    0 => w[i] ^= 1 << (rnd() % 8),
                    1 => w[i] = [0, 1, 0x7f, 0x80, 0xff][rnd() as usize % 5],
                    // Another number from the same snapshot: a plausible but wrong reference.
                    2 => {
                        let j = files + rnd() as usize % (w.len() - files);
                        let n = 4.min(w.len() - i).min(w.len() - j);
                        w.copy_within(j..j + n, i);
                    }
                    _ => w[i] = rnd() as u8,
                }
            }
            let what = format!("{name}, round {round}");
            beat(&what);
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let Some(mut m) = Machine::decode(None, &w, &mut p) else { return false };
                // `codepaths` waits for it.
                m.write_stdin(pid, &[7]);
                for i in 0..4 {
                    run_for(&mut cpu, &mut m, 200_000);
                    if i == 1 {
                        let mut c = unsafe { snowglob_flake::at_rest(|| m.clone()) };
                        rest(|| c.seal());
                        run_for(&mut cpu, &mut unsafe { snowglob_flake::at_rest(|| c.instantiate([1; 32])) }, 100_000);
                        // What was accepted must also be accepted when saved again.
                        reload(&m);
                    }
                }
                m.usage();
                m.processes().iter().for_each(|p| _ = m.kill(p.0 as i32, 9));
                run_for(&mut cpu, &mut m, 200_000);
                true
            }));
            ok += r.unwrap_or_else(|_| panic!("{what}")) as usize;
        }
        beat("");
        eprintln!("{name}: {} bytes, {ok} of {rounds} damaged snapshots still decode", v.len());
    }
}

/// Code changed through every route, as on Linux.
#[test]
fn changing_code() {
    against_linux("alias")
}

#[test]
fn hostile_system_calls() {
    let Some(bin) = build("fuzz") else { return };
    let seeds: u64 = std::env::var("FUZZ").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
    let mut cpu = cpus();
    let (first, mut calls) = (self::seed() % (1 << 40), 0);
    for seed in first..first + seeds {
        let mut fs = Fs::new();
        put_file(&mut fs, "/t", &std::fs::read(&bin).unwrap(), 0o755);
        let mut m = Machine::new(fs, Config { mem_limit_frames: 8192, max_procs: 40, ..config() });
        let uid = if seed % 2 == 0 { 1000 } else { 0 };
        m.spawn(Spawn { uid, gid: uid, tty: seed % 3 == 0, ..spawn(&["/t", &seed.to_string(), "3000"]) }).unwrap();
        let t = std::time::Instant::now();
        while t.elapsed().as_secs() < 2 {
            let r = cpu.run(&mut m, 200_000 + seed % 7 * 1_000_000, &AtomicBool::new(false));
            m.events();
            let u = m.usage();
            assert!(u.mem_frames <= 8192 + 512 && u.procs <= 40, "{u:?}");
            // Whatever a guest does, its machine can be stored and read again.
            reload(&m);
            match r {
                Run::Idle { wake_at: Some(t) } => m.advance_to(t),
                Run::Idle { wake_at: None } => break,
                _ => {}
            }
        }
        assert!(t.elapsed().as_secs() < 20, "seed {seed} took {:?}", t.elapsed());
        calls += m.usage().syscalls;
        eprintln!("seed {seed}: {:?} {:?}", t.elapsed(), m.usage());
        let n = reload(&m);
        assert!(image(&n) == image(&m), "seed {seed}: state does not survive a round trip");
    }
    assert!(calls > 1000 * seeds, "{calls} calls say nothing");
}

/// Machines that share pages must not see each other's writes, although processes keep what they have mapped from one run to
/// the next. One case per way of sharing or replacing pages between two runs.
#[test]
fn kept_mappings_do_not_leak() {
    let Some(bin) = build("cross") else { return };
    type Op = fn(&mut Machine) -> Option<Machine>;
    let ops: [(&str, Op); 8] = [
        ("nothing", |_| None),
        ("clone", |m| Some(unsafe { snowglob_flake::at_rest(|| m.clone()) })),
        ("clone of a clone", |m| Some(unsafe { snowglob_flake::at_rest(|| m.clone().clone()) })),
        ("encode", |m| Some(reload(m))),
        ("seal", |m| {
            rest(|| m.seal());
            Some(unsafe { snowglob_flake::at_rest(|| m.clone()) })
        }),
        ("fs_mut", |m| {
            put_file(m.fs_mut(), "/tmp/y", b"y", 0o600);
            None
        }),
        ("set_wall", |m| {
            m.set_wall(1_800_000_000_000_000_000);
            Some(unsafe { snowglob_flake::at_rest(|| m.clone()) })
        }),
        ("kill", |m| {
            m.kill(1, 0).unwrap();
            None
        }),
    ];
    let mut rnd = Rnd(seed());
    let mut under_way = 0;
    for (name, op) in ops {
        let (mut cpu, mut other) = (cpus(), cpus());
        let mut m = machine(&bin);
        let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
        assert_eq!(run_for(&mut cpu, &mut m, 5_000_000_000), b"r");
        for step in 0..24u64 {
            // Leave the original in the middle of its writes.
            m.write_stdin(pid, &[b'a' + step as u8]);
            let mut said = run_for(&mut cpu, &mut m, 1 + rnd.next() % 600_000);
            under_way += said.is_empty() as u32;
            let (mut v, mut saved) = (vec![], Pages::default());
            rest(|| m.encode(None, &mut v, &mut saved));
            let sums: Vec<Vec<u8>> = saved.0.iter().map(|f| unsafe { f.bytes() }.to_vec()).collect();
            said.extend(run_for(if step % 5 == 0 { &mut other } else { &mut cpu }, &mut m, 20_000));
            let (copy, mut told) = (op(&mut m), said.clone());
            said.extend(run_for(&mut cpu, &mut m, 20_000));
            if let Some(mut c) = copy {
                c.write_stdin(pid, b"Z");
                // With the processes that the original has, and with others; the two machines take turns.
                let cpu2 = if step % 2 == 0 { &mut cpu } else { &mut other };
                for _ in 0..step % 3 * 4 {
                    told.extend(run_for(cpu2, &mut c, 50_000));
                    said.extend(run_for(cpu2, &mut m, 10_000));
                }
                told.extend(run_for(&mut cpus(), &mut c, 5_000_000_000));
                assert_eq!(told, [b'a' + step as u8, b'Z'], "{name}: the copy");
            }
            said.extend(run_for(&mut cpu, &mut m, 5_000_000_000));
            assert_eq!(said, [b'a' + step as u8], "{name}: the original");
            assert!(saved.0.iter().zip(&sums).all(|(f, s)| unsafe { f.bytes() }[..] == s[..]), "{name}: a saved page changed");
        }
    }
    assert!(under_way > 60, "only {under_way} of 192 copies were made in the middle of the work");
}
/// A template's instances differ in every random number the kernel gives out, and only by the seed;
/// clones do not differ. The seed is part of the state.
#[test]
fn instances_have_their_own_randomness() {
    let Some(bin) = build("random") else { return };
    let mut t = machine(&bin);
    rest(|| t.seal());
    let go = |mut m: Machine| {
        m.spawn(spawn(&["/t"])).unwrap();
        let mut vm = Vm::new(m);
        while !vm.m.processes().is_empty() {
            vm.until(|e| matches!(e, Event::Exit { .. }));
        }
        assert_eq!(vm.out.len(), 3 * 16 + 1, "{:?}", vm.out);
        vm.out
    };
    let (a, b) = (
        go(unsafe { snowglob_flake::at_rest(|| t.instantiate([1; 32])) }),
        go(unsafe { snowglob_flake::at_rest(|| t.instantiate([2; 32])) }),
    );
    for k in 0..3 {
        assert_ne!(a[k * 16..][..16], b[k * 16..][..16]);
    }
    assert_eq!(a, go(unsafe { snowglob_flake::at_rest(|| t.instantiate([1; 32])) }));
    assert_eq!(go(unsafe { snowglob_flake::at_rest(|| t.clone()) }), go(unsafe { snowglob_flake::at_rest(|| t.clone()) }));
    let m = reload(&unsafe { snowglob_flake::at_rest(|| t.instantiate([1; 32])) });
    assert_eq!(m.seed(), [1; 32]);
    assert_eq!(a, go(m));
}

/// The host may leave a machine without clients asleep far past its timers.
#[test]
fn time_can_jump() {
    let Some(bin) = build("jump") else { return };
    let mut m = machine(&bin);
    m.spawn(spawn(&["/t"])).unwrap();
    let (mut cpu, stop) = (cpus(), AtomicBool::new(false));
    while !matches!(cpu.run(&mut m, 1 << 30, &stop), Run::Idle { wake_at: Some(_) }) {}
    assert_eq!(m.clients(), 0);
    m.advance_to(m.now() + 36_000_000_000_000);
    let out = run_for(&mut cpu, &mut m, 5_000_000_000);
    assert_eq!(String::from_utf8_lossy(&out), "signals 1, overruns yes, ticks yes, slept yes\n");
}

/// A blocking write takes everything, whoever reads.
#[test]
fn large_writes() {
    let Some(bin) = build("bigio") else { return };
    let q = reference("bigio", &bin);
    let n = 3 * 1024 * 1024 + 123;
    let want: Vec<u8> = (0..n as u32).map(|i| i.wrapping_mul(7).wrapping_add(i >> 11) as u8).collect();
    for budget in [1 << 40, 77_777] {
        let mut vm = Vm::new(machine(&bin));
        vm.budget = budget;
        assert_eq!(vm.exec(spawn(&["/t"])), 0);
        assert_eq!(String::from_utf8_lossy(&vm.err), String::from_utf8_lossy(&q.stderr));
        vm.err.clear();
        assert_eq!(vm.exec(spawn(&["/t", "host"])), 0);
        assert_eq!(String::from_utf8_lossy(&vm.err), format!("file {n}\nwrite {n}\nwritev {n}\nsendfile {n}\n"));
        assert!(vm.out == want.repeat(3), "{} bytes", vm.out.len());
    }
}

/// /dev/shm, memfd, shared and System V memory are part of the memory limit; files elsewhere are not.
#[test]
fn files_in_memory_are_memory() {
    let Some(bin) = build("shared") else { return };
    {
        let mut fs = Fs::new();
        put_file(&mut fs, "/t", &std::fs::read(&bin).unwrap(), 0o755);
        // An image may have something there.
        put_file(&mut fs, "/dev/shm/old/file", b"hidden", 0o644);
        let c = Cred::root();
        let mut d = fs.resolve(snowglob_fs::ROOT, b"/dev/shm/old", true, &c).unwrap();
        (0..20_000).for_each(|_| d = fs.mkdir(d, b"d", 0o755, &c).unwrap());
        fs.set_limits(snowglob_fs::Limits { bytes: 256 << 20, ..Default::default() });
        let m = Machine::new(fs, Config { mem_limit_frames: 64 << 8, ..config() });
        let mut vm = Vm::new(m);
        vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
        assert_eq!(vm.exec(spawn(&["/t", "64"])), 0, "{}", String::from_utf8_lossy(&vm.err));
        assert_eq!(String::from_utf8_lossy(&vm.out), "done\n");
        let u = vm.m.usage();
        assert_eq!(vm.m.fs().resolve(snowglob_fs::ROOT, b"/dev/shm/old", true, &c), Err(Errno::ENOENT));
        assert!(u.mem_frames < 100 && u.fs_bytes > 64 << 20, "{u:?}");
        vm.out.clear();
        assert_eq!(vm.exec(spawn(&["/t", "64", "mappings"])), 0);
        assert_eq!(String::from_utf8_lossy(&vm.out), "");
        assert_eq!(vm.m.fs().usage(), reload(&vm.m).fs().usage());
    }
}

/// /proc has no cycles that a recursive walk would follow.
#[test]
fn proc_is_finite() {
    let Some(bin) = build("walk") else { return };
    {
        let mut vm = Vm::new(machine(&bin));
        assert_eq!(vm.exec(spawn(&["/t"])), 0, "{}", String::from_utf8_lossy(&vm.out));
        let out = String::from_utf8_lossy(&vm.out).into_owned();
        assert!(out.lines().any(|l| l == "/proc/1/task/1/status"), "{out}");
        assert!(!out.contains("/task/1/task"), "{out}");
    }
}

/// Programs that change code while they run it, in copies that two workers pass back and forth: each runs what it wrote.
#[test]
fn code_pages_across_workers() {
    let Some(bin) = build("codeslots") else { return };
    let mut rnd = Rnd(seed());
    let mut w = [cpus(), cpus()];
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    assert_eq!(run_for(&mut w[0], &mut m, 5_000_000_000), b"r");
    let mut under_way = 0;
    for step in 0..60 {
        let c = b'a' + step as u8 % 26;
        m.write_stdin(pid, &[c]);
        // Stop in the middle of patching, copy, and let all go on by turns.
        let early = run_for(&mut w[0], &mut m, 1 + rnd.next() % 1_500_000);
        under_way += early.is_empty() as u32;
        let mut all = [
            (unsafe { snowglob_flake::at_rest(|| m.clone()) }, early.clone()),
            (unsafe { snowglob_flake::at_rest(|| m.clone()) }, early.clone()),
            (m, early),
        ];
        for turn in 0..30 {
            let i = turn % 3;
            let more = run_for(&mut w[(turn / 5 + i) % 2], &mut all[i].0, 1 + rnd.next() % 200_000);
            all[i].1.extend(more);
        }
        for (m, out) in &mut all {
            out.extend(run_for(&mut w[step % 2], m, 5_000_000_000));
            assert_eq!(out, &[c], "step {step}");
        }
        let [a, b, c] = all;
        m = [a, b, c].into_iter().nth(step % 3).unwrap().0;
    }
    assert!(under_way > 20, "only {under_way} of 60 copies were made in the middle of the work");
}

/// Every way in which the code at an address can change, in clones that each change it to something else, or not at all, while
/// two workers run them. Each has to run its own.
#[test]
fn clones_run_their_own_code() {
    let Some(bin) = build("codepaths") else { return };
    let mut vm = Vm::new(machine(&bin));
    vm.exec(spawn(&["/t"]));
    let ways = String::from_utf8(std::mem::take(&mut vm.out)).unwrap();
    type Op = fn(Machine) -> Machine;
    let ops: [(&str, Op); 4] = [
        ("clone", |m| m),
        ("sealed", |mut m| {
            rest(|| m.seal());
            m
        }),
        ("restored", |m| reload(&m)),
        ("instance", |mut m| {
            rest(|| m.seal());
            unsafe { snowglob_flake::at_rest(|| m.instantiate([9; 32])) }
        }),
    ];
    let finish = |vm: &mut Vm, base: &Machine, pid: Pid, seed: u8, host: bool| {
        vm.m = unsafe { snowglob_flake::at_rest(|| base.clone()) };
        vm.out.clear();
        vm.log.clear();
        vm.end = Some(std::time::Instant::now() + PATIENCE);
        if host && seed < 100 {
            // The host may write files too, here the first instruction of the page: mov $seed, %eax.
            let i = vm.m.fs().resolve(snowglob_fs::ROOT, b"/tmp/code", true, &Cred::root()).unwrap();
            vm.m.fs_mut().write_at(i, 0, &(0xb8u32 | (seed as u32) << 8).to_le_bytes()).unwrap();
        }
        vm.m.write_stdin(pid, &[seed]);
        vm.until(|e| matches!(e, Event::Exit { pid: p, .. } if *p == pid));
        let out = String::from_utf8_lossy(&vm.out).into_owned();
        assert!(
            vm.log.iter().any(|e| matches!(e, Event::Exit { pid: p, status: 0, .. } if *p == pid)),
            "number {seed}: {:?} {out}",
            vm.log
        );
        out
    };
    const SEEDS: [u8; 7] = [7, 100, 9, 100, 11, 7, 101];
    for way in ways.lines() {
        for ran in ["0", "1"] {
            for (op_name, op) in ops {
                let what = format!("{way:?}, ran before: {ran}, {op_name}");
                let host = way == "by the host";
                // The worker that made the template keeps its processes.
                let mut vm = Vm::new(machine(&bin));
                let pid = vm.m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t", way, ran]) }).unwrap();
                vm.until(|_| false);
                assert!(String::from_utf8_lossy(&vm.out).ends_with("ready\n"), "{what}: {}", String::from_utf8_lossy(&vm.out));
                let base = op(std::mem::replace(&mut vm.m, Machine::new(Fs::new(), config())));
                let check = |vm: &mut Vm, k: usize, who: &str| {
                    let out = finish(vm, &base, pid, SEEDS[k], host);
                    let last = if SEEDS[k] < 100 { SEEDS[k] } else { 1 };
                    let right = out.ends_with(&format!("after {last}\n")) && !out.contains("stale") && !out.contains("WRONG");
                    assert!(right, "{what}, number {}, {who}: {out}", SEEDS[k]);
                };
                std::thread::scope(|s| {
                    s.spawn(|| {
                        let mut vm = Vm::new(Machine::new(Fs::new(), config()));
                        (0..SEEDS.len()).for_each(|k| check(&mut vm, (k + 3) % SEEDS.len(), "another worker"));
                    });
                    (0..SEEDS.len()).for_each(|k| check(&mut vm, k, "first worker"));
                });
            }
        }
    }
}
/// `/dev/sysgenid` says in each copy that it is one, on a full disk too: AWS-LC and s2n throw their random numbers away
/// when it changes. A sealed machine kept its page of zeros as a hole, and writing into it needed room.
#[test]
fn a_copy_learns_that_it_is_one_with_a_full_disk() {
    let mut m = Machine::new(snowglob_fs::Fs::new(), config());
    let read = |m: &Machine| {
        let ino = m.fs().resolve(snowglob_fs::ROOT, b"/dev/sysgenid", false, &snowglob_fs::Cred::root()).unwrap();
        let mut b = [0; 4];
        assert_eq!(m.fs().read_at(ino, 0, &mut b), Ok(4));
        b
    };
    let full = m.fs().usage().bytes;
    m.fs_mut().set_limits(snowglob_fs::Limits { bytes: full, inodes: u64::MAX });
    rest(|| m.seal());
    let used = m.fs().usage().bytes;
    m.fs_mut().set_limits(snowglob_fs::Limits { bytes: used, inodes: u64::MAX });
    let before = read(&m);
    m.reseed([9; 32]);
    assert_ne!(read(&m), before, "the copy reads the number of what it was copied from");
}
/// Also after the machine was saved and read back (a template from disk, a restart), and on a disk whose inodes are full rather than
/// its bytes; each way the number changes in a copy. Written by a review, whose run with PK_NOTICEHOLE=1 fails in "read back, bytes full".
#[test]
fn a_copy_learns_it_after_a_reload_and_with_inodes_full() {
    let read = |m: &Machine| {
        let ino = m.fs().resolve(snowglob_fs::ROOT, b"/dev/sysgenid", false, &snowglob_fs::Cred::root()).unwrap();
        let mut b = [0; 4];
        assert_eq!(m.fs().read_at(ino, 0, &mut b), Ok(4));
        b
    };
    for (reload_first, inodes) in [(false, true), (true, false), (true, true)] {
        let mut m = Machine::new(snowglob_fs::Fs::new(), config());
        rest(|| m.seal());
        let mut m = if reload_first { reload(&m) } else { m };
        let u = m.fs().usage();
        let lim = if inodes {
            snowglob_fs::Limits { bytes: u64::MAX, inodes: u.inodes }
        } else {
            snowglob_fs::Limits { bytes: u.bytes, inodes: u64::MAX }
        };
        m.fs_mut().set_limits(lim);
        let before = read(&m);
        m.reseed([9; 32]);
        assert_ne!(read(&m), before, "reloaded {reload_first}, inodes full {inodes}: the copy reads the number of what it was copied from");
    }
}
/// The control of the test above: with the page of the number left a hole when sealed (PK_NOTICEHOLE=1), as it once was, the copy on a
/// full disk reads the old number, and the test says so.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_page_a_hole_a_copy_on_a_full_disk_is_noticed() {
    let run = |fault: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        let out =
            c.args(["--exact", "a_copy_learns_that_it_is_one_with_a_full_disk", "--include-ignored"]).env(fault, "1").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("reads the number of what it was copied from"))
    };
    assert_eq!(run("NOTHING"), (true, false), "without the fault");
    assert_eq!(run("PK_NOTICEHOLE"), (false, true), "with it");
}
/// Nothing a guest can make may leave a machine that can't be stored.
#[test]
fn a_mapping_cannot_grow_past_the_last_offset() {
    let Some(bin) = build("mremapoff") else { return };
    let (mut cpu, mut m) = (cpus(), machine(&bin));
    m.fs_mut().mkdir(snowglob_fs::ROOT, b"tmp", 0o1777, &Cred::root()).ok();
    m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut said = vec![];
    while !said.ends_with(b"ready\n") {
        said.extend(run_for(&mut cpu, &mut m, 10_000_000));
        assert!(!m.processes().is_empty(), "{}", String::from_utf8_lossy(&said));
    }
    reload(&m);
    assert_eq!(String::from_utf8_lossy(&said), "grow to the last offset: ok\ngrow past it: Invalid argument\nmove and grow: ok\nready\n");
}
/// The control of the test above: without the checks in `mremap` and in `insert` (PK_MREMAPPAST=1), as before they were there, the
/// test fails. With only the first taken away, the second still refuses.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn without_the_check_a_mapping_past_the_last_offset_is_noticed() {
    let run = |fault: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        let out = c.args(["--exact", "a_mapping_cannot_grow_past_the_last_offset", "--nocapture"]).env(fault, "1").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        (out.status.success() && text.contains("1 passed"), text.contains("grow past it: ok"))
    };
    assert_eq!(run("NOTHING"), (true, false), "without the fault");
    assert_eq!(run("PK_MREMAPPAST"), (false, true), "with it");
}
#[test]
fn unwatched() {
    against_linux("unwatched")
}
#[test]
fn sender_wakes() {
    against_linux("sender_wakes")
}
#[test]
fn room_in_a_queue_wakes_other_senders() {
    // `net.unix.max_dgram_qlen` is 10 in the kernel and here, but systemd sets 512 (GitHub's runners): there 11 messages fill nothing.
    let room = |how: &str, end: &str, after: &str| format!("{how}: queued 11, before {end}, after one read {after} 0");
    let new_old = [("sendto", "1 back"), ("poll", "1 back"), ("epoll", "1 asleep")]
        .map(|(how, end)| (room(how, end, "asleep"), room(how, "0 asleep", "back")));
    against_linux_but("queue_room", &new_old.each_ref().map(|(new, old)| (new.as_str(), old.as_str())))
}
/// A send that is refused for the partner's full queue is news for who waits for room of the socket since before it had that partner.
#[test]
fn a_refused_send_wakes_who_waited_before_the_socket_had_a_partner() {
    against_linux("lostroom")
}
/// A send that is refused is news of the sender's own buffer, not of its queue: who waits for room there sleeps on.
#[test]
fn a_refused_send_leaves_who_waits_for_the_refused_sockets_queue_asleep() {
    against_linux("refused_asleep")
}
#[test]
fn maps_text() {
    against_linux("maps_text")
}
/// Linux keeps the memory of the time of the open; we ask again at each read whether the reader may look.
#[test]
fn maps_are_shown_to_who_may_look() {
    let Some(bin) = build("maps_closed") else { return };
    let mut vm = Vm::new(machine(&bin));
    let status = vm.exec(Spawn { uid: 1000, gid: 1000, ..spawn(&["/t"]) });
    assert_eq!((status, String::from_utf8_lossy(&vm.out).as_ref()), (0, "before: 1\nopened anew: 0\nafter: 0\n"));
}
/// What upstream suites found different from Linux (tests/upstream), reduced: the errno of mmap when every bit is set, the count of
/// getdents64 above an int, and getdents64 on O_PATH.
#[test]
fn upstream_suites_differences_are_gone() {
    against_linux("abi_upstream")
}
/// Issue #168: epoll nesting one level early, chdir into /proc/self/fd of a deleted directory, getdents into a short buffer.
#[test]
fn issue168_differences() {
    against_linux("issue168")
}
/// Issue #168: `/proc/sys/fs/nr_open` is writable by the root of the machine, takes what Linux takes up to what we support, bounds
/// `setrlimit`, and a copy that was read back keeps it. Runs in the machine alone: the host's own setting is not touched.
#[test]
fn issue168_nr_open_is_writable() {
    let Some(bin) = build("issue168_nr_open") else { return };
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut cpu = cpus();
    let mut out = run_for(&mut cpu, &mut m, 10_000_000_000);
    let mut m = reload(&m);
    m.write_stdin(pid, b"x");
    out.extend(run_for(&mut cpu, &mut m, 10_000_000_000));
    assert_eq!(
        String::from_utf8_lossy(&out),
        "nr_open reads: 65536\nwrite 63: EINVAL\nwrite 65537: EINVAL\nwrite 100000: EINVAL\nwrite 64: ok\nwrite 65536: ok\n\
         write 4096: ok\nnr_open reads: 4096\nsetrlimit 100 8192: EPERM\nsetrlimit 100 4097: EPERM\nsetrlimit 4096 4096: ok\n\
         nr_open reads: 4096\nsetrlimit 100 4097: EPERM\n"
    );
}
/// Issue #168: chdir through `..` from `/proc/self/fd/N` of a deleted directory whose parent was deleted too, across a
/// store and read-back of the machine: the way up stays open while the descriptor holds the directory, and closing it
/// lets the deleted folders go. Runs in the machine alone; the answers are those the same calls take on the host's Linux.
#[test]
fn issue168_chdir_survives_a_store() {
    let Some(bin) = build("issue168_chdir_stored") else { return };
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut cpu = cpus();
    let mut out = run_for(&mut cpu, &mut m, 10_000_000_000);
    assert_eq!(String::from_utf8_lossy(&out), "start\n");
    let before: std::collections::BTreeSet<_> = m.fs().all_inodes().into_iter().collect();
    m.write_stdin(pid, b"x");
    out.extend(run_for(&mut cpu, &mut m, 10_000_000_000));
    assert_eq!(String::from_utf8_lossy(&out), "start\nheld\n");
    let folders: Vec<_> = m.fs().all_inodes().into_iter().filter(|i| !before.contains(i)).collect();
    assert_eq!(folders.len(), 2, "the two deleted folders are held: {folders:?}");
    let held = m.fs().usage().inodes;
    let mut m = reload(&m);
    assert_eq!(m.fs().usage().inodes, held, "the store keeps them");
    assert_eq!(m.fs().all_inodes().into_iter().filter(|i| !before.contains(i)).count(), 2, "the store keeps them");
    m.write_stdin(pid, b"x");
    out.extend(run_for(&mut cpu, &mut m, 10_000_000_000));
    assert_eq!(
        String::from_utf8_lossy(&out),
        "start\nheld\nchdir fd/.. after store: ok 0\ngetcwd: ENOENT\nchdir .. after store: ok 0\ngetcwd again: /tmp\nclosed\n"
    );
    let after: std::collections::BTreeSet<_> = m.fs().all_inodes().into_iter().collect();
    assert!(folders.iter().all(|i| !after.contains(i)), "closing the descriptor lets the deleted folders go: {folders:?}");
}
/// Sets in sets as Linux has them: ready through the full depth, and the ways from a file to the outermost sets limited.
#[test]
fn epoll_nested() {
    against_linux("epoll_nested")
}
/// Issue #218: an outer set watching an inner one with EPOLLET is told of each new event on the inner set, as on Linux,
/// for pipes, UNIX sockets and eventfd, also in a set restored from a stored machine.
#[test]
fn epoll_et_nested() {
    against_linux("epoll_et_nested")
}
/// Issue #218: what is news to the outer set, as on Linux, also through one and two sets between: an event on an item of the
/// inner set that its interest takes, not a read, nor another ready item in place of the first.
#[test]
fn epoll_et_nested_news() {
    against_linux("epoll_et_nested_news")
}
/// Issue #218, in a machine stored and read back between the writes: the outer set still reports each new event.
#[test]
fn epoll_et_nested_restored() {
    let Some(bin) = build("epoll_et_nested_stored") else { return };
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut cpu = cpus();
    let mut out = run_for(&mut cpu, &mut m, 10_000_000_000);
    for _ in 0..3 {
        m = reload(&m);
        m.write_stdin(pid, b"x");
        out.extend(run_for(&mut cpu, &mut m, 10_000_000_000));
    }
    // The same program on the host's Linux, with the three bytes at once.
    let mut linux = Command::new(&bin).stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
    std::io::Write::write_all(&mut linux.stdin.take().unwrap(), b"xxx").unwrap();
    let want = linux.wait_with_output().unwrap();
    assert!(want.status.success());
    let (want, got) = (String::from_utf8_lossy(&want.stdout), String::from_utf8_lossy(&out));
    assert_eq!(want.lines().count(), 4, "{want}");
    assert_eq!(got, want, "epoll_et_nested restored");
}
/// A guest builds K^4 ways through five sets. No call may walk them one by one, nor may reading the machine back: it would take
/// the host's time and memory for minutes. In a process of its own, so that the peak of its memory is its own.
#[test]
fn epoll_ways_are_not_walked_one_by_one() {
    if std::env::var_os("EPOLL_WAYS").is_none() {
        let me = std::env::current_exe().unwrap();
        let q = Command::new(me)
            .args(["epoll_ways_are_not_walked_one_by_one", "--exact", "--nocapture"])
            .env("EPOLL_WAYS", "1")
            .output()
            .unwrap();
        assert!(q.status.success(), "{}{}", String::from_utf8_lossy(&q.stdout), String::from_utf8_lossy(&q.stderr));
        return;
    }
    let Some(bin) = build("epoll_wide") else { return };
    let mut m = machine(&bin);
    let pid = m.spawn(Spawn { stdin: Io::Pipe, ..spawn(&["/t"]) }).unwrap();
    let mut cpu = cpus();
    let start = std::time::Instant::now();
    let mut out = run_for(&mut cpu, &mut m, 2_000_000_000);
    let mut m = reload(&m);
    m.write_stdin(pid, b"x");
    out.extend(run_for(&mut cpu, &mut m, 2_000_000_000));
    let took = start.elapsed();
    assert_eq!(
        String::from_utf8_lossy(&out),
        "built\npoll 0\nwait 0\npipe below: EINVAL\ninput: 0\nwoken 1\npipe below, read back: EINVAL\n"
    );
    assert!(took.as_secs() < 4, "{took:?}");
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let peak: u64 = status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap();
    assert!(peak < 512 << 10, "{peak} kB at the peak");
}
/// SO_SNDBUF and SO_RCVBUF as on Linux: what getsockopt says after a size is set, on an AF_UNIX stream and on TCP (Linux doubles it,
/// up to twice net.core.wmem_max or rmem_max), and that a larger send buffer lets more through on a full stream (tests/upstream:
/// gVisor's IncreasedSocketSendBufUnblocksWrites). A set size of the default and above was told and given as 65536 (issue #223).
/// What is told is also given: a stream takes at least half of it before EAGAIN, as on Linux.
///
/// Our limits are Linux's defaults, 212992 for both, whatever the host's. The host's are a setting (GitHub's runner has 4194304 and
/// 1048576): where one of them isn't 212992, only the sizes from 0 to 212992 are compared with Linux for that option, and those above
/// and below must be told as twice 212992 here.
#[test]
fn a_send_buffer_is_told_as_it_is_given() {
    const LIMIT: i64 = 212_992;
    let Some(bin) = build("sndbuf") else { return };
    let linux = String::from_utf8_lossy(&reference("sndbuf", &bin).stdout).into_owned();
    let mut vm = Vm::new(machine(&bin));
    let status = vm.exec(spawn(&["/t"]));
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    assert_eq!(status, 0, "{out}");
    let host = |f: &str| std::fs::read_to_string(format!("/proc/sys/net/core/{f}")).ok().and_then(|v| v.trim().parse::<i64>().ok());
    let default = [("SO_SNDBUF", host("wmem_max")), ("SO_RCVBUF", host("rmem_max"))].map(|(o, v)| (o, v == Some(LIMIT)));
    // "set unix SO_SNDBUF 4194304: 0, told 425984": the option and the size; None for "room" lines, which are always compared.
    let size = |l: &str| -> Option<(String, i64)> {
        let w: Vec<&str> = l.strip_prefix("set ")?.split(' ').collect();
        Some((w[1].to_string(), w[2].trim_end_matches(':').parse().unwrap()))
    };
    let compared = |l: &&str| match size(l) {
        Some((o, n)) => default.iter().any(|&(d, same)| d == o && same) || (0..=LIMIT).contains(&n),
        None => l.starts_with("room "),
    };
    let same = |t: &str| {
        t.lines().filter(|l| l.starts_with("set ") || l.starts_with("room ")).filter(compared).map(String::from).collect::<Vec<_>>()
    };
    let (want, got) = (same(&linux), same(&out));
    let wrong: Vec<_> = want.iter().zip(&got).filter(|(w, g)| w != g).collect();
    let all = default.iter().all(|d| d.1);
    println!("host's limits are 212992: {default:?}; {} lines compared with Linux", want.len());
    assert!(
        wrong.is_empty() && want.len() == got.len() && (want.len() == 66 || !all && want.len() >= 46),
        "Linux, snowglob: {wrong:#?}\n{out}"
    );
    for line in out.lines().filter(|l| size(l).is_some_and(|(_, n)| !(0..=LIMIT).contains(&n))) {
        assert!(line.ends_with(&format!(": 0, told {}", 2 * LIMIT)), "not held to twice {LIMIT}: {line}");
    }
    for line in out.lines().filter(|l| l.starts_with("took ")) {
        let n: Vec<u64> = line.split(|c: char| !c.is_ascii_digit()).filter_map(|w| w.parse().ok()).collect();
        let (told, took) = (n[n.len() - 2], n[n.len() - 1]);
        assert!(told <= 2 * took + 4096, "a buffer told larger than it is given: {line}");
    }
}
/// A socket buffer set larger holds more of the host's memory for the guest: what the queues hold is counted against the machine,
/// and they get no more than their share of it (`queue_room`). 96 streams with buffers as large as may be would hold 52 MB, more
/// than the machine of 16 MiB. The control: `with_queues_uncounted_large_socket_buffers_are_noticed`.
#[test]
fn large_socket_buffers_are_memory() {
    let Some(bin) = build("bigbufs") else { return };
    // SAFETY: a machine that no CPU runs: nothing changes its pages while they are copied.
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 16 << 8, ..config() }));
    vm.end = Some(std::time::Instant::now() + PATIENCE_LOADED);
    let pid = vm.m.spawn(spawn(&["/t"])).unwrap();
    assert!(vm.until(|e| matches!(e, Event::Output { data, .. } if data.ends_with(b"\n"))), "no output");
    let out = String::from_utf8_lossy(&vm.out).into_owned();
    let held: usize = out.strip_prefix("full ").and_then(|n| n.trim().parse().ok()).unwrap_or_else(|| panic!("{out}"));
    let counted = vm.m.usage().mem_frames * 4;
    println!("{held} kB held in queues, {counted} kB counted for the machine of 16384 kB");
    // All of it is counted, and the queues hold no more than half of the machine (their share is a quarter).
    assert!(held > 1024 && held < 8 << 10 && counted >= held && counted <= 16 << 10, "{held} kB held, {counted} kB counted");
    let mut st = None;
    vm.until(|e| matches!(e, Event::Exit { pid: p, status, .. } if *p == pid && { st = Some(*status); true }));
    assert_eq!(st, Some(0), "{}", String::from_utf8_lossy(&vm.out));
}
/// The control of the test above: with queues counted as nothing (PK_UNCOUNTED=1, in the engine), the same streams hold more
/// than the whole machine, and the test must notice.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_queues_uncounted_large_socket_buffers_are_noticed() {
    let run = |fault: Option<&str>| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env(f, "1");
        }
        let out = c.args(["--exact", "large_socket_buffers_are_memory", "--nocapture"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        let held = text.lines().find_map(|l| l.split(" kB held").next()?.trim().parse::<usize>().ok()).unwrap_or(0);
        (out.status.success() && text.contains("1 passed"), held, text)
    };
    let (ok, _, text) = run(None);
    assert!(ok, "without the fault: {text}");
    let (ok, held, text) = run(Some("PK_UNCOUNTED"));
    println!("with PK_UNCOUNTED: {held} kB held");
    assert!(!ok && held > 16 << 10, "with PK_UNCOUNTED: {held} kB held: {text}");
}

/// The page that all processes of a machine share for their clock (vdso/amd64.c) is held by their mappings. A copy that was read back
/// finds it in a process that maps it, else makes another; one that nobody maps any more is gone, and nothing else is ever taken for it.
/// From the reviews of #149: it was held by the machine as well, so each copy read back without a process that mapped it kept one more.
#[test]
fn a_copy_finds_its_clock_page_or_makes_one_and_keeps_none_more() {
    let Some(bin) = build("clockpage") else { return };
    let (mut m, mut cpu) = (machine(&bin), cpus());
    m.spawn(spawn(&["/t", "hold"])).unwrap();
    let mut out = run_for(&mut cpu, &mut m, 100_000_000);
    let mut n = reload(&m);
    out.extend(run_for(&mut cpu, &mut n, 5_000_000_000));
    assert!(n.processes().is_empty(), "{}", String::from_utf8_lossy(&out));
    let mut files = vec![];
    for _ in 0..4 {
        n.spawn(spawn(&["/t"])).unwrap();
        out.extend(run_for(&mut cpu, &mut n, 5_000_000_000));
        n = reload(&n);
        files.push(n.usage().fs_inodes);
    }
    let out = String::from_utf8_lossy(&out);
    assert_eq!(out.matches("ok clockpage").count(), 5, "{out}");
    assert!(files.windows(2).all(|w| w[1] <= w[0]), "files after each program and copy: {files:?}");
}
/// Taking the host's reference to the clock page does not say that every file was copied.
#[test]
fn taking_the_clock_frame_does_not_copy_the_files() {
    let Some(bin) = build("clockpage") else { return };
    let (mut m, mut cpu) = (machine(&bin), cpus());
    m.spawn(spawn(&["/t", "hold"])).unwrap();
    let mut clock = None;
    for _ in 0..1000 {
        cpu.run(&mut m, 10_000, &AtomicBool::new(false));
        m.events();
        clock = m.clock_word();
        if clock.is_some() {
            break;
        }
        assert!(!m.processes().is_empty(), "the program ended before it mapped its clock page");
    }
    let _ = clock.expect("the running program maps its clock page");
    let copies = m.fs().log().1;
    let _ = m.clock_word().expect("the program still maps its clock page");
    assert_eq!(m.fs().log().1, copies, "taking the clock frame marked every file as copied");
}
/// A copy made while a program holds the clock page stays as it was, however the original goes on: neither the original's processes nor
/// the host, which writes the word where the host's CPUs differ (`native::mode` 2), write into a page that the copy has too. Rule 2, for
/// time. From the review of #250: the host's reference to the page was taken without making it the machine's own.
#[test]
fn a_copy_keeps_its_clock_page_while_the_original_goes_on() {
    let Some(bin) = build("clockpage") else { return };
    let (mut m, mut cpu) = (machine(&bin), cpus());
    m.spawn(spawn(&["/t", "hold"])).unwrap();
    for _ in 0..1000 {
        cpu.run(&mut m, 10_000, &AtomicBool::new(false));
        m.events();
        if m.clock_word().is_some() {
            break;
        }
        assert!(!m.processes().is_empty(), "the program ended before it mapped its clock page");
    }
    let copy = rest(|| m.clone());
    let was = image(&copy);
    let out = run_for(&mut cpu, &mut m, 5_000_000_000);
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("ok clockpage") && m.processes().is_empty(), "{out}");
    assert!(image(&copy) == was, "the copy changed while the original went on");
}
/// The control of the test above, and the test again where the host writes the word: PK_CLAMP=1 takes the host's CPUs for ones whose
/// counters differ (`native::mode` 2), as on such a host. There, with the page taken as it is (PK_CLOCKSHARED=1), shared with the copy
/// or not, as #250 once had it, the host writes the original's clock into the copy, and the test says so.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_the_clock_page_shared_a_changed_copy_is_noticed() {
    let run = |fault: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "a_copy_keeps_its_clock_page_while_the_original_goes_on"]).env("PK_CLAMP", "1").env(fault, "1");
        let out = c.output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("the copy changed while the original went on"))
    };
    assert_eq!(run("NOTHING"), (true, false), "without the fault");
    assert_eq!(run("PK_CLOCKSHARED"), (false, true), "with it");
}
/// With the memory for files used up, a program still has the clock page and may write it: it took its memory when it was made.
#[test]
fn the_clock_page_needs_no_memory_once_files_have_all() {
    let Some(bin) = build("clockpage") else { return };
    let mut fs = Fs::new();
    put_file(&mut fs, "/t", &std::fs::read(&bin).unwrap(), 0o755);
    let (mut m, mut cpu) = (Machine::new(fs, Config { mem_limit_frames: 8192, ..config() }), cpus());
    m.spawn(spawn(&["/t", "fill"])).unwrap();
    let out = run_for(&mut cpu, &mut m, 20_000_000_000);
    let out = String::from_utf8_lossy(&out);
    assert!(out.contains("filled") && out.contains("ok clockpage") && !out.contains("ended with"), "{out}");
}
/// Message queues against Linux: rights, limits, notification, errnos.
#[test]
fn mqreview() {
    against_linux("mqreview")
}
/// A descriptor whose IPC namespace ended never leads to another one's queue.
#[test]
fn mqspace() {
    against_linux("mqspace")
}
/// A notification asked for by one user is not a signal to a setuid program that its process becomes.
#[test]
fn mqkill() {
    against_linux("mqkill")
}
#[test]
fn mqmore() {
    against_linux("mqmore")
}
/// mq_notify with SIGEV_THREAD, which glibc builds on a netlink socket, and /proc/sys/fs/mqueue.
#[test]
fn mqnotify() {
    against_linux("mqnotify")
}
/// A namespace of one's own gives no right over another's queue: not by opening it again through /proc, not by changing its
/// mode or owner. The two descriptors of a queue are one inode.
#[test]
fn mqattack2() {
    // SAFETY: plain libc call.
    if unsafe { libc::geteuid() } != 0 {
        return not_run("mqattack2: needs root to become another user on the host");
    }
    against_linux("mqattack2")
}
/// Queues of all namespaces together are memory of the machine: their number ends before a message in each fills it. Not
/// compared with Linux, as `mqzero`.
#[test]
fn mqspaces() {
    let Some(bin) = build("mqspaces") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 32 << 8, ..config() }));
    assert_eq!(vm.exec(spawn(&["/t"])), 0);
    let out = String::from_utf8_lossy(&vm.out);
    let accepted: u64 = out.lines().last().and_then(|l| l.split(' ').next()).and_then(|n| n.parse().ok()).expect("a count");
    // With one message of 4 KiB in each, at most half of the machine.
    assert!(out.contains("ended by ENFILE") && accepted > 1000 && accepted * 4096 <= 16 << 20, "{out}");
}
/// A call that sleeps on a queue keeps it, although its descriptor is closed and the number given out again.
#[test]
fn fd_mq_calls_keep_their_queue() {
    against_linux("fdmq")
}
/// Messages without bytes count against the memory of the machine, so that their number ends. Not compared with Linux: the
/// limits of the user have to be raised first, which needs a right that the host may not give.
#[test]
fn mqzero() {
    let Some(bin) = build("mqzero") else { return };
    let mut fs = unsafe { snowglob_flake::at_rest(|| machine(&bin).fs().clone()) };
    fs.set_time(0);
    let mut vm = Vm::new(Machine::new(fs, Config { mem_limit_frames: 32 << 8, ..config() }));
    assert_eq!(vm.exec(spawn(&["/t"])), 0);
    let out = String::from_utf8_lossy(&vm.out);
    assert!(out.starts_with("mq_open(\"/z\", O_CREAT | O_RDWR, 0600, &a) = -1 EMFILE\n"), "{out}");
    let n: u64 = out.rsplit(' ').nth(1).and_then(|n| n.parse().ok()).expect("a count");
    // A quarter of the machine is for queues, and a message costs more than 64 bytes of it.
    assert!(out.contains("ended with ENOMEM after") && n > 1000 && n < (32 << 20) / 4 / 64, "{out}");
}
/// The files that a sleeping call holds, and those it is about to send, go into a saved machine and come out of it.
#[test]
fn fd_saved_asleep_with_files_in_hand() {
    for name in ["fdscm", "fdscmgrow", "fdstop", "fdreused", "fdsockq", "fdmq"] {
        let Some(bin) = build(name) else { return };
        // A name of its own: the other tests of these programs keep Linux's output in files named after the program.
        let own = bin.with_file_name(format!("snowglob-saved-{name}-{}", std::process::id()));
        std::fs::rename(&bin, &own).unwrap();
        let bin = own;
        let q = reference(name, &bin);
        let mut rnd = Rnd(seed());
        let (mut cpu, mut m, mut out, mut saved) = (cpus(), machine(&bin), vec![], 0);
        m.spawn(spawn(&["/t"])).unwrap();
        let begun = std::time::Instant::now();
        while !m.processes().is_empty() {
            assert!(begun.elapsed() < PATIENCE, "{name} hangs after {saved} saves: {}", String::from_utf8_lossy(&out));
            // Longer each time, so that a slow host gets to the end.
            let slice = 1_500_000 << (begun.elapsed().as_secs() / 5).min(8);
            out.extend(run_for(&mut cpu, &mut m, 20_000 + rnd.next() % slice));
            m = reload(&m);
            saved += 1;
        }
        out.extend(text(m.events()));
        assert_eq!(String::from_utf8_lossy(&q.stdout), String::from_utf8_lossy(&out), "{name} after {saved} saves");
        assert_eq!(m.usage().open_files, 0, "{name} leaked");
    }
}
