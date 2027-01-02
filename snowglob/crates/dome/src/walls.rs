//! How a program of ours confines itself: a list of system calls (seccomp) and rules for files, ports and other programs (Landlock).
//! The broker and the server use it, each with rules of its own. What the filters allow in the end is proven against a table for
//! people (`verify/filters`), read back from the host and not from here.
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use libc::*;

// ---- system calls ----

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xC000_003E;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xC000_00B7;

pub const ALLOW: u32 = 0x7fff_0000;
/// The whole process ends.
pub const KILL: u32 = 0x8000_0000;
pub const fn errno(e: i32) -> u32 {
    0x0005_0000 | e as u32
}

pub const fn op(code: u32, jt: u8, jf: u8, k: u32) -> sock_filter {
    sock_filter { code: code as u16, jt, jf, k }
}
/// The low half of an argument of the call, on little-endian machines; for the upper half load `arg(n) + 4`.
pub const fn arg(n: u32) -> u32 {
    16 + 8 * n
}
pub const fn load(at: u32) -> sock_filter {
    op(BPF_LD | BPF_W | BPF_ABS, 0, 0, at)
}
pub const fn ret(v: u32) -> sock_filter {
    op(BPF_RET | BPF_K, 0, 0, v)
}
/// Go on after `jt` more steps if what was loaded is `k`, and after `jf` if it isn't.
pub const fn is(k: u32, jt: u8, jf: u8) -> sock_filter {
    op(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, k)
}
/// The same if it has any of these bits.
pub const fn has(bits: u32, jt: u8, jf: u8) -> sock_filter {
    op(BPF_JMP | BPF_JSET | BPF_K, jt, jf, bits)
}
pub const fn and(bits: u32) -> sock_filter {
    op(BPF_ALU | BPF_AND | BPF_K, 0, 0, bits)
}

/// The first rule for a call decides. What no rule names ends the process, as does every call of another architecture.
pub struct Filter(Vec<sock_filter>);
impl Default for Filter {
    fn default() -> Filter {
        Filter(vec![load(4), is(AUDIT_ARCH, 1, 0), ret(KILL), load(0)])
    }
}
impl Filter {
    pub fn allow(&mut self, calls: &[c_long]) {
        calls.iter().for_each(|nr| self.on(*nr, &[ret(ALLOW)]));
    }
    pub fn refuse(&mut self, calls: &[(c_long, i32)]) {
        calls.iter().for_each(|(nr, e)| self.on(*nr, &[ret(errno(*e))]));
    }
    /// `body` decides about one call, and always returns.
    pub fn on(&mut self, nr: c_long, body: &[sock_filter]) {
        self.0.push(is(nr as u32, 0, u8::try_from(body.len()).expect("a jump reaches 255 steps")));
        self.0.extend_from_slice(body);
    }
    /// Only these values of argument `n`, else `other`.
    pub fn only(&mut self, nr: c_long, n: u32, values: impl IntoIterator<Item = u32>, other: u32) {
        self.on(nr, &only(n, values, other));
    }
    /// For this thread, and what it starts, for good.
    pub fn install(mut self) -> io::Result<()> {
        self.0.push(ret(KILL));
        put_up(self.0)
    }
}
fn put_up(mut program: Vec<sock_filter>) -> io::Result<()> {
    let prog = sock_fprog { len: program.len() as u16, filter: program.as_mut_ptr() };
    // SAFETY: the program outlives the call and its length is right.
    unsafe {
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || syscall(SYS_seccomp, 1 as c_long, 0 as c_long, &prog) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}
/// A filter for a process under whose filter others live that have stricter ones: every call of theirs comes by here, too, so a call is
/// found by halving the numbers and not by asking for one after the other. `body` decides about one call, as in [`Filter::on`], and what
/// isn't named gets `otherwise`, as do the calls of another architecture. Of several answers to one call Linux takes the strictest, so an
/// `otherwise` that ends the process would hold for what a stricter filter only answers with a signal or an error.
#[derive(Default)]
pub struct Outer(std::collections::BTreeMap<u32, Vec<sock_filter>>);
impl Outer {
    pub fn allow(&mut self, calls: &[c_long]) {
        calls.iter().for_each(|nr| self.on(*nr, &[ret(ALLOW)]));
    }
    /// The first rule for a call decides.
    pub fn on(&mut self, nr: c_long, body: &[sock_filter]) {
        self.0.entry(nr as u32).or_insert_with(|| body.to_vec());
    }
    /// Only these values of argument `n`, else `other`.
    pub fn only(&mut self, nr: c_long, n: u32, values: impl IntoIterator<Item = u32>, other: u32) {
        self.on(nr, &only(n, values, other));
    }
    /// For this thread, and what it starts, for good.
    pub fn install(self, otherwise: u32) -> io::Result<()> {
        let same = |a: &[sock_filter], b: &[sock_filter]| {
            a.iter().map(|i| (i.code, i.jt, i.jf, i.k)).eq(b.iter().map(|i| (i.code, i.jt, i.jf, i.k)))
        };
        // From which number on which body decides, up to the next one's. Neighbours with the same one are one.
        let mut from: Vec<(u32, Vec<sock_filter>)> = vec![];
        let mut next = 0;
        for (nr, body) in self.0.into_iter().chain([(u32::MAX, vec![ret(otherwise)])]) {
            let gap = (nr > next).then(|| (next, vec![ret(otherwise)]));
            for (at, body) in gap.into_iter().chain([(nr, body)]) {
                if !from.last().is_some_and(|(_, last)| same(last, &body)) {
                    from.push((at, body));
                }
            }
            next = nr.saturating_add(1);
        }
        let mut program = vec![load(4), is(AUDIT_ARCH, 1, 0), ret(otherwise), load(0)];
        halve(&from, &mut program);
        put_up(program)
    }
}
fn only(n: u32, values: impl IntoIterator<Item = u32>, other: u32) -> Vec<sock_filter> {
    let mut b = vec![load(arg(n))];
    values.into_iter().for_each(|v| b.extend([is(v, 0, 1), ret(ALLOW)]));
    b.push(ret(other));
    b
}
fn halve(from: &[(u32, Vec<sock_filter>)], to: &mut Vec<sock_filter>) {
    if let [(_, body)] = from {
        return to.extend_from_slice(body);
    }
    let (low, high) = from.split_at(from.len() / 2);
    let at = to.len();
    to.push(ret(KILL)); // Its place is taken below, when the length of the lower half is known.
    halve(low, to);
    let lower = u8::try_from(to.len() - at - 1).expect("a jump reaches 255 steps");
    to[at] = op(BPF_JMP | BPF_JGE | BPF_K, lower, 0, high[0].0);
    halve(high, to);
}

pub(crate) fn socket_rules(f: &mut Filter, netlink: bool, kind_error: i32) {
    let family = if netlink { is(AF_NETLINK as u32, 12, 15) } else { ret(errno(EAFNOSUPPORT)) };
    let rules = [
        load(arg(0)),
        is(AF_INET as u32, 2, 0),
        is(AF_INET6 as u32, 1, 0),
        family,
        load(arg(1)),
        and(0xf),
        is(SOCK_STREAM as u32, 0, 3),
        load(arg(2)),
        is(0, 9, 0),
        is(IPPROTO_TCP as u32, 8, 5),
        is(SOCK_DGRAM as u32, 0, 3),
        load(arg(2)),
        is(0, 5, 0),
        is(IPPROTO_UDP as u32, 4, 1),
        ret(errno(kind_error)),
        ret(errno(EPROTONOSUPPORT)),
        load(arg(2)),
        is(NETLINK_ROUTE as u32, 0, 1),
        ret(ALLOW),
        ret(errno(EAFNOSUPPORT)),
    ];
    f.on(SYS_socket, &rules);
}

pub(crate) fn socketpair_rules(f: &mut Filter) {
    let rules = [
        load(arg(0)),
        is(AF_UNIX as u32, 0, 8),
        load(arg(1)),
        and(0xf),
        is(SOCK_STREAM as u32, 0, 4),
        load(arg(2)),
        is(0, 0, 1),
        ret(ALLOW),
        ret(errno(EPROTONOSUPPORT)),
        ret(KILL),
        ret(errno(EAFNOSUPPORT)),
    ];
    f.on(SYS_socketpair, &rules);
}

// ---- files, ports, others ----

pub const EXECUTE: u64 = 1;
pub const WRITE_FILE: u64 = 1 << 1;
/// Files and the names in directories.
pub const READ: u64 = 1 << 2 | 1 << 3;
pub const REMOVE_FILE: u64 = 1 << 5;
pub const MAKE_FILE: u64 = 1 << 8;
/// Known from version 3 on; before, emptying a file is not seen.
pub const TRUNCATE: u64 = 1 << 14;
/// Asking a device for something. From version 5 on.
const DEVICE: u64 = 1 << 15;
/// All that can be done to files, directories and their names. Nothing we need asks a device.
pub const CHANGE: u64 = DEVICE - 1 - EXECUTE;
/// Rights that make sense for something that isn't a directory. The host refuses a rule with others.
const OF_A_FILE: u64 = EXECUTE | WRITE_FILE | 1 << 2 | TRUNCATE | DEVICE;

/// What the rules that this process made so far take from it: `HANDLED_*`, the union of all of them, since rules only ever add up.
static HANDLED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub const HANDLED_FILES: u32 = 1;
pub const HANDLED_EMPTYING: u32 = 2;
pub const HANDLED_LISTEN: u32 = 4;
pub const HANDLED_CONNECT: u32 = 8;
pub const HANDLED_OTHERS: u32 = 16;
/// What the rules made by this process handle: what they say, and not what the host's version could.
pub fn handled() -> u32 {
    HANDLED.load(std::sync::atomic::Ordering::Relaxed)
}
/// The same in words, for the operator.
pub fn handled_words(h: u32) -> String {
    let files = match (h & HANDLED_FILES != 0, h & HANDLED_EMPTYING != 0) {
        (false, _) => "files not guarded",
        (true, true) => "files guarded, emptying them too",
        (true, false) => "files guarded, but not emptying them",
    };
    let ports = match (h & HANDLED_LISTEN != 0, h & HANDLED_CONNECT != 0) {
        (true, true) => "no port",
        (false, false) => "any port",
        (true, false) => "no port to listen at, but any to connect to",
        (false, true) => "any port to listen at, but none to connect to",
    };
    let others = if h & HANDLED_OTHERS != 0 {
        "no signals or sockets of other processes"
    } else {
        "signals and sockets of other processes left to the filter"
    };
    format!("{files}; {ports}; {others}")
}
/// What a program gives up for good, with what it starts.
#[derive(Default)]
pub struct Lock<'a> {
    /// All files but these, with what may be done to each. One that isn't there is left out.
    pub files: Option<&'a [(&'a Path, u64)]>,
    /// To listen at a port, from version 4 (Linux 6.7) on.
    pub listen: bool,
    /// To connect to one.
    pub connect: bool,
    /// To send signals to others, or to connect to a socket of theirs that has a name but no file. From version 6 (Linux 6.12) on.
    pub others: bool,
}
impl Lock<'_> {
    /// Returns the host's version of Landlock: what it doesn't know stays possible. 0: it has none, and nothing was done.
    pub fn close(&self) -> io::Result<i32> {
        const CREATE: c_long = 444;
        const ADD: c_long = 445;
        const RESTRICT: c_long = 446;
        #[repr(C, packed)]
        struct PathRule {
            access: u64,
            fd: i32,
        }
        // The control of a test (PK_LANDLOCK3=1): what the host knows past version 3 is left unused, as S11 of the first outside
        // review found the server's walls.
        let detected = version()?;
        let version = if snowglob_flake::switch("PK_LANDLOCK3").is_ok() { detected.min(3) } else { detected };
        // What is named here is forbidden, unless a rule allows it.
        let known: u64 = match version {
            0 => return Ok(0),
            1 => (1 << 13) - 1,
            2 => (1 << 14) - 1,
            3 | 4 => (1 << 15) - 1,
            _ => (1 << 16) - 1,
        };
        let files = if self.files.is_some() { known } else { 0 };
        let ports = if version >= 4 { u64::from(self.listen) | u64::from(self.connect) << 1 } else { 0 };
        let rights = [files, ports, if version >= 6 && self.others { 3 } else { 0 }];
        // An older host refuses a longer structure.
        let size = 8 * match version {
            1..=3 => 1usize,
            4 | 5 => 2,
            _ => 3,
        };
        let done = |r: c_long| if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) };
        // SAFETY: the structures match the kernel's ABI and live across the calls; the descriptor is a new one of ours.
        unsafe {
            let rules = done(syscall(CREATE, rights.as_ptr(), size, 0u32))? as i32;
            let rules = <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(rules);
            for (p, access) in self.files.unwrap_or(&[]) {
                let Ok(f) = std::fs::File::options().read(true).custom_flags(O_PATH).open(p) else { continue };
                let access = if f.metadata()?.is_dir() { *access } else { access & OF_A_FILE };
                let r = PathRule { access: access & known, fd: f.as_raw_fd() };
                done(syscall(ADD, rules.as_raw_fd(), 1u32, &raw const r, 0u32))?;
            }
            done(prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) as c_long)?;
            done(syscall(RESTRICT, rules.as_raw_fd(), 0u32))?;
        }
        let bit = |on: bool, b: u32| if on { b } else { 0 };
        // The control of a test (PK_HANDLEDHOST=1): what the host's version could handle is said, not what these rules do, as before.
        let host = snowglob_flake::switch("PK_HANDLEDHOST").is_ok();
        let (files, ports, rights) =
            if host { (known, if version >= 4 { 3 } else { 0 }, [0, 0, if version >= 6 { 3 } else { 0 }]) } else { (files, ports, rights) };
        let h = bit(files != 0, HANDLED_FILES)
            | bit(files & TRUNCATE != 0, HANDLED_EMPTYING)
            | bit(ports & 1 != 0, HANDLED_LISTEN)
            | bit(ports & 2 != 0, HANDLED_CONNECT)
            | bit(rights[2] != 0, HANDLED_OTHERS);
        HANDLED.fetch_or(h, std::sync::atomic::Ordering::Relaxed);
        Ok(version)
    }
}
/// What the kernel's Landlock can do; 0 if it is missing or switched off. Other errors are not absence.
pub fn version() -> io::Result<i32> {
    // SAFETY: asks for the version, no pointers.
    let r = unsafe { syscall(444, std::ptr::null::<u8>(), 0usize, 1u32) as i32 };
    if r >= 0 {
        return Ok(r);
    }
    let e = io::Error::last_os_error();
    match e.raw_os_error() {
        Some(ENOSYS | EOPNOTSUPP) => Ok(0),
        _ => Err(e),
    }
}

/// The C library loads a library for each way to find a name, when it first goes that way. The filter lets no code in, so they are
/// loaded here: those that the host's configuration names, and the two that every host has. One that isn't there is skipped, as later.
/// The server and the image helper do the same: they ask for names when they get images.
pub fn libraries() {
    #[cfg(target_env = "gnu")]
    {
        let conf = std::fs::read_to_string("/etc/nsswitch.conf").unwrap_or_default();
        let hosts = conf.lines().filter_map(|l| l.trim_start().strip_prefix("hosts:")).flat_map(str::split_whitespace);
        for name in hosts.chain(["files", "dns"]).filter(|n| n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')) {
            let Ok(file) = std::ffi::CString::new(format!("libnss_{name}.so.2")) else { continue };
            // SAFETY: a valid string; these are the libraries that the C library would load by itself. They stay.
            unsafe { dlopen(file.as_ptr(), RTLD_NOW) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixListener, UnixStream};

    /// The walls tests fork without the alone run of the sandbox tests: they take the lock of testwait::Serial instead, so no
    /// two of them run at once and a copy made by `fork` never waits for a lock that another test's thread holds.
    /// The lock is shared with the broker tests, which fork in the same process.
    fn serial() -> crate::testwait::Serial {
        crate::testwait::Serial::take("dome-forks", crate::testwait::LOCK_DEADLINE)
    }

    /// The start line says what the rules that were made handle (`handled_words`), not what the host's version could: rules for files
    /// alone leave every port open, and the line must say so, or an operator believes in walls that aren't there (a review of 6c0e5b46).
    /// The control: rules for files and both kinds of port say "no port", from version 4 on.
    #[test]
    fn the_line_says_what_the_rules_handle() {
        let _s = serial();
        if version().unwrap() == 0 {
            return crate::not_run::not_run("this kernel has no Landlock");
        }
        let dir = std::env::temp_dir();
        let said = |listen: bool, connect: bool| {
            let (mut p, files) = ([0i32; 2], [(dir.as_path(), CHANGE)]);
            // SAFETY: a pipe, and a child that writes to it and ends without returning to the harness.
            unsafe {
                assert_eq!(libc::pipe(p.as_mut_ptr()), 0);
                let pid = fork();
                if pid == 0 {
                    alarm(300);
                    let lock = Lock { files: Some(&files), listen, connect, others: false };
                    let w = if lock.close().is_ok() { handled_words(handled()) } else { "failed".into() };
                    libc::write(p[1], w.as_ptr().cast(), w.len());
                    _exit(0);
                }
                libc::close(p[1]);
                let mut b = vec![0u8; 4096];
                let n = libc::read(p[0], b.as_mut_ptr().cast(), b.len()).max(0) as usize;
                libc::close(p[0]);
                crate::testwait::wait_pid(pid, "the child of the_line_says_what_the_rules_handle", crate::testwait::DEADLINE);
                String::from_utf8_lossy(&b[..n]).into_owned()
            }
        };
        let files = said(false, false);
        assert!(files.contains("files guarded") && files.contains("any port"), "rules for files alone: {files}");
        if version().unwrap() >= 4 {
            let all = said(true, true);
            assert!(all.contains("no port"), "the control, rules for both kinds of port: {all}");
        }
    }
    /// The control of the test above: with what the host's version could handle said (PK_HANDLEDHOST=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_line_that_claims_walls_is_noticed() {
        let _s = serial();
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_HANDLEDHOST", "1");
            }
            c.args(["--exact", "walls::tests::the_line_says_what_the_rules_handle"]);
            let out = crate::testwait::run_with_deadline(
                &mut c,
                "the control run of a_line_that_claims_walls_is_noticed",
                crate::testwait::DEADLINE,
            );
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("rules for files alone"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// What a child under `lock` gets for each: a file outside and one inside, a port to take and one to reach, a signal to its
    /// parent, a socket of its parent that has a name but no file, a question to a device. As bits; 1 is refused.
    fn tried(lock: &Lock, inside: &Path) -> i32 {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Another test's child may still hold the last one.
        let name = format!("snowglob-dome-{}-{}", std::process::id(), port.local_addr().unwrap().port());
        let name = SocketAddr::from_abstract_name(name).unwrap();
        let _named = UnixListener::bind_addr(&name).unwrap();
        let outside = c"/etc/hosts";
        // SAFETY: plain calls with valid strings; the child ends without returning to the harness.
        unsafe {
            let me = getpid();
            let pid = fork();
            if pid == 0 {
                alarm(300);
                if lock.close().is_err() {
                    _exit(99);
                }
                let device = open(c"/dev/null".as_ptr(), O_RDONLY);
                let mut n = 0u32;
                let refused = [
                    open(outside.as_ptr(), O_RDONLY) < 0,
                    std::fs::write(inside.join("a"), "1").is_err() || std::fs::remove_file(inside.join("a")).is_err(),
                    std::net::TcpListener::bind("127.0.0.1:0").is_err(),
                    std::net::TcpStream::connect(port.local_addr().unwrap()).is_err(),
                    kill(me, 0) != 0,
                    UnixStream::connect_addr(&name).is_err(),
                    // Nobody knows the question; who may not ask hears something else.
                    device < 0 || ioctl(device, 0x7777, &mut n) == 0 || *__errno_location() == EACCES,
                ];
                _exit(refused.iter().enumerate().map(|(i, r)| (*r as i32) << i).sum());
            }
            let st = crate::testwait::wait_pid(pid, "the child of walls::tests::tried", crate::testwait::DEADLINE);
            assert!(WIFEXITED(st), "{st}");
            WEXITSTATUS(st)
        }
    }
    /// Each part of a lock takes away its own and nothing else, as far as the host knows it.
    #[test]
    fn each_part_takes_its_own() {
        let _s = serial();
        let v = version().unwrap();
        if v < 6 {
            crate::not_run::not_run("Landlock knows all of this from Linux 6.12 on; what is older is shown as far as it goes");
        }
        let dir = std::env::temp_dir().join(format!("snowglob-net-walls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let from = |version, bits| if v >= version { bits } else { 0 };
        let files = [(&*dir, READ | CHANGE), (Path::new("/dev/null"), READ), (Path::new("/not/there"), READ)];
        let none = Lock::default;
        for (lock, want) in [
            (Lock { files: Some(&files), ..none() }, from(1, 0b1) | from(5, 0b100_0000)),
            (Lock { listen: true, ..none() }, from(4, 0b100)),
            (Lock { connect: true, ..none() }, from(4, 0b1000)),
            (Lock { others: true, ..none() }, from(6, 0b11_0000)),
            (Lock { files: Some(&files), listen: true, connect: true, others: true }, {
                from(1, 0b1) | from(4, 0b1100) | from(5, 0b100_0000) | from(6, 0b11_0000)
            }),
        ] {
            if want != 0 {
                assert_eq!(tried(&lock, &dir), want, "a lock took less than the host knows: {want:b}");
            }
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The control of the test above: with what the host knows past version 3 left unused (PK_LANDLOCK3=1), as S11 of the first
    /// outside review found the walls, the ports and the processes of others are reached, and the test notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_lock_that_stops_at_version_3_is_noticed() {
        let _s = serial();
        if version().unwrap() < 4 {
            return crate::not_run::not_run("this host's Landlock is version 3 or older, so nothing past it can be left unused");
        }
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_LANDLOCK3", "1");
            }
            c.args(["--exact", "walls::tests::each_part_takes_its_own"]);
            let out = crate::testwait::run_with_deadline(
                &mut c,
                "the control run of a_lock_that_stops_at_version_3_is_noticed",
                crate::testwait::DEADLINE,
            );
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("a lock took less than the host knows"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// A file outside the walls can't be emptied either. `truncate` asks for TRUNCATE alone (from version 3), not to write
    /// (found in review: a lock without TRUNCATE passed every other test).
    #[test]
    fn a_file_outside_is_not_emptied() {
        let _s = serial();
        if version().unwrap() < 3 {
            return crate::not_run::not_run("Landlock knows emptying a file from version 3 on");
        }
        let dir = std::env::temp_dir().join(format!("snowglob-walls-empty-{}", std::process::id()));
        let out = std::env::temp_dir().join(format!("snowglob-walls-outside-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(&out, "keep").unwrap();
        let files = [(&*dir, READ | CHANGE)];
        let lock = Lock { files: Some(&files), ..Lock::default() };
        let path = std::ffi::CString::new(out.to_str().unwrap()).unwrap();
        // SAFETY: plain calls with a valid string; the child ends without returning to the harness.
        let st = unsafe {
            let pid = fork();
            if pid == 0 {
                alarm(300);
                if lock.close().is_err() {
                    _exit(99);
                }
                _exit(i32::from(truncate(path.as_ptr(), 0) == 0));
            }
            crate::testwait::wait_pid(pid, "the child of a_file_outside_is_not_emptied", crate::testwait::DEADLINE)
        };
        let kept = std::fs::read_to_string(&out).unwrap();
        let _ = (std::fs::remove_dir_all(dir), std::fs::remove_file(out));
        assert!(WIFEXITED(st) && WEXITSTATUS(st) == 0 && kept == "keep", "a file outside was emptied: {st} {kept:?}");
    }
    /// A server and a broker may live under several locks; the host allows 16 one in another and says so then.
    #[test]
    fn a_lock_that_cannot_be_closed_is_an_error() {
        let _s = serial();
        if version().unwrap() == 0 {
            return crate::not_run::not_run("this kernel has no Landlock");
        }
        let dir = std::env::temp_dir();
        let files = [(&*dir, READ)];
        // SAFETY: as above.
        let st = unsafe {
            let pid = fork();
            if pid == 0 {
                alarm(300);
                let lock = Lock { files: Some(&files), ..Lock::default() };
                let n = (0..20).take_while(|_| lock.close().is_ok()).count();
                _exit(n as i32);
            }
            crate::testwait::wait_pid(pid, "the child of a_lock_that_cannot_be_closed_is_an_error", crate::testwait::DEADLINE)
        };
        assert!(WIFEXITED(st) && (1..=16).contains(&WEXITSTATUS(st)), "{st}");
    }
}
