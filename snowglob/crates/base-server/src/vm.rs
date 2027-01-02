//! The machine as the server sees it, with every host-to-guest interaction expressed as an `Input`.
//! `Real` wraps `snowglob_crystal::Machine`; `Fake` is a tiny scripted
//! guest that lets the server be tested (including crash recovery) without a kernel.
use snowglob_flurry::host::Layout;
use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;

pub use snowglob_crystal::{ConnId, Event, Pid, Run};
pub use snowglob_fs::{PageSink, PageSource};

/// Per-thread execution resources: caches only, never machine state.
pub struct Slot {
    pub cpus: snowglob_crystal::Cpus,
}

impl Slot {
    pub fn plain() -> Slot {
        Slot { cpus: snowglob_crystal::Cpus::new(|| _ = crate::sandbox::guest_thread()) }
    }
}
/// Call it on the main thread before there are others and before the process confines itself.
pub fn prepare() -> std::io::Result<()> {
    // Where the host can't do it, `snowglob check` and `serve --multi` say so.
    let _ = crate::sandbox::only_our_own()?;
    {
        // PK_PLAN=1, for measurements: children of a fork without a copy of what their parent last wrote (docs/perf/stops.md).
        let plan = snowglob_flurry::mem::switch("PK_PLAN").ok().and_then(|v| v.parse().ok()).unwrap_or(2);
        snowglob_flurry::host::PLAN_FORK.store(plan, std::sync::atomic::Ordering::Relaxed);
        snowglob_flurry::host::start();
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// Process with argv, env, cwd, uid/gid, and piped output. stdin is a pipe if the flag is set.
    Spawn {
        argv: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        user: (u32, u32, Vec<u32>),
        stdin: bool,
    },
    Stdin {
        pid: Pid,
        data: Vec<u8>,
    },
    Kill {
        target: i32,
        sig: i32,
    },
    Connect {
        port: u16,
        peer: SocketAddr,
    },
    Send {
        conn: ConnId,
        data: Vec<u8>,
    },
    Shutdown {
        conn: ConnId,
    },
    Close {
        conn: ConnId,
    },
    /// Guest monotonic time catches up with the host.
    Advance(u64),
    /// Realtime clock and random seed, given to every fresh clone of a template.
    Identity {
        wall: u64,
        seed: [u8; 32],
    },
    /// Host write to `/work`; parents are created.
    Put {
        path: String,
        data: Vec<u8>,
    },
    /// Whether the guest may ask for connections to the outside.
    Network(bool),
    /// What became of one: 0 or an errno.
    Dialed {
        conn: ConnId,
        errno: i32,
    },
    /// The answer to a query for a name.
    Reply {
        id: u64,
        data: Vec<u8>,
    },
    /// A connection is over as if the other side had sent RST.
    Reset {
        conn: ConnId,
    },
    /// The time of day now. The machine's own clock stays where it is.
    Wall(u64),
}
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Usage {
    pub procs: usize,
    pub ram_kib: u64,
    pub disk_kib: u64,
    pub files: u64,
}

/// Pages of a machine that are in a file.
#[cfg(feature = "native")]
pub use snowglob_flurry::host::Away;
#[cfg(not(feature = "native"))]
pub enum Away {}
#[cfg(not(feature = "native"))]
impl Away {
    pub fn pages(&self) -> usize {
        match *self {}
    }
}

/// Host-only access to a machine.
pub trait Vm: Send + Sync {
    /// Copy the machine.
    ///
    /// # Safety
    /// No guest of this machine may run or begin while the copy is made.
    unsafe fn dup(&self) -> Box<dyn Vm>;
    /// Apply one input. Pid, connection id or accepted bytes; negative errno on failure.
    fn apply(&mut self, i: &Input) -> i64;
    /// Whether `Input::Connect` has to wait until the guest accepts: nothing is refused, and nothing changes.
    fn connect_waits(&self, _port: u16, _peer: std::net::SocketAddr) -> bool {
        false
    }
    /// The same for everybody who wants this port.
    fn port_full(&self, _port: u16) -> bool {
        false
    }
    fn run(&mut self, s: &mut Slot, budget: u64, stop: &AtomicBool) -> Run;
    fn events(&mut self) -> Vec<Event>;
    /// Open connections from outside.
    fn clients(&self) -> usize;
    /// Live processes with their parents.
    fn processes(&self) -> Vec<(Pid, Pid)>;
    /// Processes known to hand out the same random numbers in every copy of the machine, with their programs' names. One that
    /// isn't in here may do so too.
    fn repeats(&self) -> Vec<(Pid, &'static str)> {
        vec![]
    }
    fn icount(&self) -> u64;
    /// What a limit on processor time counts: of all CPUs together.
    fn cpu_ns(&self) -> u64 {
        self.icount()
    }
    fn now(&self) -> u64;
    /// Contents of a regular file, or an errno (also EFBIG above `max`).
    fn read_file(&self, path: &str, max: usize) -> Result<Vec<u8>, i32>;
    /// A new regular file of the host's in a machine that hasn't run yet, instead of whatever has the name, which isn't followed or
    /// written to. Directories above it are made. No input: who makes the machine again does this again.
    fn place(&mut self, path: &str, data: &[u8]) -> Result<(), i32>;
    /// Whether a link on the way to this path below /work leads out of it.
    fn leads_out(&self, _: &str) -> bool {
        false
    }
    fn usage(&self) -> Usage;
    /// Fold the machine into shared base layers.
    ///
    /// # Safety
    /// No guest of this machine may run or begin while its pages are read.
    unsafe fn seal(&mut self);
    /// Can `seal_lightly` take the place of `seal`? Only if few files differ from the base: whatever is stored of a copy looks through them.
    fn is_light(&self) -> bool {
        false
    }
    /// `seal`, but files stay what differs from the base, so the cost doesn't follow the size of the image. Snapshots of copies refer to one or
    /// to the other: who loads a machine has to do the same as who stored it.
    ///
    /// # Safety
    /// No guest of this machine may run or begin while its pages are read.
    unsafe fn seal_lightly(&mut self) {
        // SAFETY: the caller upholds this method's identical rest contract.
        unsafe { self.seal() }
    }
    /// What it takes itself, written files included, in KiB.
    fn own_kib(&self) -> u64 {
        self.usage().ram_kib
    }
    /// KiB that the host spends on page tables for it.
    fn tables_kib(&self) -> u64 {
        0
    }
    /// Its own pages to a file in `dir` until somebody looks at them, or until what this gives is given to `fetch_back`. `None`: it has no way to.
    /// `held`: see `snowglob_crystal::Machine::send_away`.
    ///
    /// # Safety
    /// No guest may run or begin, and the caller holds every listed frame and keeps other users away from them.
    unsafe fn send_away(&mut self, _dir: &std::path::Path, _held: &[u32]) -> Option<(Away, std::io::Result<()>)> {
        None
    }
    /// Bring pages back from `send_away`.
    ///
    /// # Safety
    /// No guest may run or begin, and the caller holds every listed frame and keeps other users away from them.
    unsafe fn fetch_back(&mut self, _: Away, _held: &[u32]) {}
    /// `seal`, for a machine that many will start from.
    ///
    /// # Safety
    /// No guest of this machine may run or begin while its pages are read.
    unsafe fn seal_template(&mut self) {
        // SAFETY: the caller upholds this method's identical rest contract.
        unsafe { self.seal() }
    }
    /// A machine will probably start from this one, a snapshot, soon (`false`: or not after all).
    ///
    /// # Safety
    /// No guest of this machine may run or begin while the copy is prepared.
    unsafe fn expect_return(&mut self, _yes: bool) {}
    /// Encode the machine and its pages.
    ///
    /// # Safety
    /// No guest of this machine or `base` may run or begin while their pages are read.
    unsafe fn encode(&self, base: Option<&dyn Vm>, out: &mut Vec<u8>, sink: &mut dyn PageSink);
    /// `self` is any machine of the same kind; `base` as given to `encode`.
    ///
    /// # Safety
    /// No guest of `base` may run or begin while its pages are read; the decoded machine has not run.
    unsafe fn decode(&self, base: Option<&dyn Vm>, inp: &[u8], src: &mut dyn PageSource) -> Option<Box<dyn Vm>>;
    fn any(&self) -> &dyn std::any::Any;
}

// ---- snowglob-crystal ----

pub struct Real(pub snowglob_crystal::Machine);

fn errno<T>(r: Result<T, snowglob_fs::Errno>, f: impl Fn(T) -> i64) -> i64 {
    r.map_or_else(|e| -(e.0 as i64), f)
}
/// Create a directory and its parents.
pub fn mkdirs(fs: &mut snowglob_fs::Fs, path: &str) -> Result<(), snowglob_fs::Errno> {
    let cred = snowglob_fs::Cred::root();
    if path.is_empty() {
        return Ok(());
    }
    let ends = path.match_indices('/').map(|(i, _)| i).filter(|i| *i > 0).chain([path.len()]);
    for dir in ends.map(|i| &path.as_bytes()[..i]) {
        if fs.resolve(1, dir, true, &cred) == Err(snowglob_fs::Errno::ENOENT) {
            let (p, name) = fs.resolve_parent(1, dir, &cred)?;
            fs.mkdir(p, &name, 0o755, &cred)?;
        }
    }
    Ok(())
}
/// Make a file anew, and its directories if needed. A link that has its name is replaced, not followed.
fn place(fs: &mut snowglob_fs::Fs, path: &str, data: &[u8]) -> Result<(), snowglob_fs::Errno> {
    let cred = snowglob_fs::Cred::root();
    mkdirs(fs, path.rsplit_once('/').map_or("", |p| p.0))?;
    let (dir, name) = fs.resolve_parent(1, path.as_bytes(), &cred)?;
    match fs.unlink(dir, &name, &cred) {
        Ok(()) | Err(snowglob_fs::Errno::ENOENT) => {}
        Err(e) => return Err(e),
    }
    put(fs, path, data)
}
/// Put a file of ours into an image, for everybody to read and only root to change, whatever the image had in its place: that may belong to
/// somebody else, be open to all, or be another name of a file of the image's. A symlink on the way is refused.
pub fn install(fs: &mut snowglob_fs::Fs, path: &str, data: &[u8]) -> Result<(), snowglob_fs::Errno> {
    use snowglob_fs::{Errno, Kind};
    let cred = snowglob_fs::Cred::root();
    let (dir, name) = path.rsplit_once('/').ok_or(Errno::EINVAL)?;
    let mut at = 1;
    for part in dir.split('/').filter(|p| !p.is_empty()) {
        at = match fs.resolve(at, part.as_bytes(), false, &cred) {
            Err(Errno::ENOENT) => fs.mkdir(at, part.as_bytes(), 0o755, &cred)?,
            r => r?,
        };
        if fs.stat(at)?.kind != Kind::Dir {
            return Err(Errno::ENOTDIR);
        }
    }
    // Whoever may write to the directory could replace the file.
    fs.chown(at, Some(0), Some(0), &cred)?;
    fs.chmod(at, 0o755, &cred)?;
    match fs.unlink(at, name.as_bytes(), &cred) {
        Err(Errno::ENOENT) => {}
        r => r?,
    }
    put(fs, path, data)
}
/// Write a file, creating it and its directories if needed.
pub fn put(fs: &mut snowglob_fs::Fs, path: &str, data: &[u8]) -> Result<(), snowglob_fs::Errno> {
    use snowglob_fs::{Errno, Kind};
    let cred = snowglob_fs::Cred::root();
    mkdirs(fs, path.rsplit_once('/').map_or("", |p| p.0))?;
    let t = fs.resolve_create(1, path.as_bytes(), &cred)?;
    let ino = match t.ino {
        Some(i) => i,
        None => fs.create(t.dir, &t.name, 0o644, &cred)?,
    };
    match fs.stat(ino)?.kind {
        Kind::File => {}
        Kind::Dir => return Err(Errno::EISDIR),
        _ => return Err(Errno::EINVAL),
    }
    fs.truncate(ino, 0)?;
    let mut off = 0;
    while off < data.len() {
        let n = fs.write_at(ino, off as u64, &data[off..])?;
        if n == 0 {
            return Err(Errno::ENOSPC);
        }
        off += n;
    }
    Ok(())
}
impl Vm for Real {
    unsafe fn dup(&self) -> Box<dyn Vm> {
        // SAFETY: the caller upholds this method's rest contract.
        Box::new(Real(unsafe { snowglob_flake::at_rest(|| self.0.clone()) }))
    }
    fn connect_waits(&self, port: u16, peer: std::net::SocketAddr) -> bool {
        self.0.connect_waits(port, peer)
    }
    fn port_full(&self, port: u16) -> bool {
        self.0.port_full(port)
    }
    fn apply(&mut self, i: &Input) -> i64 {
        use snowglob_crystal::Io;
        let m = &mut self.0;
        let r = match i {
            Input::Spawn { argv, env, cwd, user, stdin } => errno(
                m.spawn(snowglob_crystal::Spawn {
                    argv: argv.iter().map(|a| a.as_bytes().into()).collect(),
                    env: env.iter().map(|(k, v)| format!("{k}={v}").into_bytes()).collect(),
                    cwd: cwd.as_bytes().into(),
                    uid: user.0,
                    gid: user.1,
                    groups: user.2.clone(),
                    stdin: if *stdin { Io::Pipe } else { Io::Null },
                    stdout: Io::Pipe,
                    stderr: Io::Pipe,
                    tty: false,
                }),
                |p| p as i64,
            ),
            Input::Stdin { pid, data } => m.write_stdin(*pid, data) as i64,
            Input::Kill { target, sig } => errno(m.kill(*target, *sig), |_| 0),
            Input::Connect { port, peer } => errno(m.connect(*port, *peer), |c| c as i64),
            Input::Send { conn, data } => m.conn_send(*conn, data) as i64,
            Input::Shutdown { conn } => {
                m.conn_shutdown(*conn);
                0
            }
            Input::Close { conn } => {
                m.conn_close(*conn);
                0
            }
            Input::Advance(t) => {
                m.advance_to(*t);
                0
            }
            // On a fresh clone this is `Machine::instantiate`, plus the time of day.
            Input::Identity { wall, seed } => {
                m.set_wall(*wall);
                m.reseed(*seed);
                0
            }
            Input::Wall(t) => {
                m.set_wall(*t);
                0
            }
            Input::Put { path, data } => errno(put(m.fs_mut(), path, data), |_| 0),
            Input::Network(on) => {
                m.set_outbound(*on);
                0
            }
            Input::Dialed { conn, errno } => {
                m.dialed(*conn, *errno);
                0
            }
            Input::Reply { id, data } => {
                m.reply(*id, data);
                0
            }
            Input::Reset { conn } => {
                m.conn_reset(*conn);
                0
            }
        };
        // Whoever runs it would end it too, but the caller goes on with it before that.
        assert!(!self.0.is_unread(), "a page of the machine could not be read");
        r
    }
    fn run(&mut self, s: &mut Slot, budget: u64, stop: &AtomicBool) -> Run {
        s.cpus.run(&mut self.0, budget, stop)
    }
    fn events(&mut self) -> Vec<Event> {
        self.0.events()
    }
    fn clients(&self) -> usize {
        self.0.clients()
    }
    fn processes(&self) -> Vec<(Pid, Pid)> {
        self.0.processes().into_iter().map(|p| (p.0, p.1)).collect()
    }
    fn repeats(&self) -> Vec<(Pid, &'static str)> {
        self.0.programs().filter_map(|(pid, exe, env)| Some((pid, crate::tmpl::repeats(exe, env)?))).collect()
    }
    fn icount(&self) -> u64 {
        self.0.icount()
    }
    fn cpu_ns(&self) -> u64 {
        self.0.busy()
    }
    fn now(&self) -> u64 {
        self.0.now()
    }
    fn place(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
        place(self.0.fs_mut(), path, data).map_err(|e| e.0)
    }
    fn read_file(&self, path: &str, max: usize) -> Result<Vec<u8>, i32> {
        let fs = self.0.fs();
        let ino = fs.resolve(1, path.as_bytes(), true, &snowglob_fs::Cred::root()).map_err(|e| e.0)?;
        let st = fs.stat(ino).map_err(|e| e.0)?;
        match st.kind {
            snowglob_fs::Kind::File if st.size > max as u64 => Err(libc::EFBIG),
            snowglob_fs::Kind::File => {
                let mut b = vec![0; st.size as usize];
                let n = fs.read_at(ino, 0, &mut b).expect("a page of the machine could not be read");
                b.truncate(n);
                Ok(b)
            }
            snowglob_fs::Kind::Dir => Err(libc::EISDIR),
            _ => Err(libc::EINVAL),
        }
    }
    fn leads_out(&self, path: &str) -> bool {
        let (fs, cred) = (self.0.fs(), snowglob_fs::Cred::root());
        let Ok(work) = fs.resolve(1, b"/work", false, &cred) else { return false };
        if fs.stat(work).is_ok_and(|s| s.kind == snowglob_fs::Kind::Symlink) {
            return true;
        }
        let inside = |ino| ino == work || fs.path_under(ino, work).is_ok_and(|p| p.1);
        // Each directory on the way, since missing ones are made. A file may have several names; what counts is where this one is.
        let ends = path.match_indices('/').map(|(i, _)| i).chain([path.len()]).filter(|i| *i > "/work".len());
        for i in ends {
            let Ok(t) = fs.resolve_create(1, &path.as_bytes()[..i], &cred) else { return false };
            let dir = t.ino.filter(|i| fs.stat(*i).is_ok_and(|s| s.kind == snowglob_fs::Kind::Dir));
            if !inside(dir.unwrap_or(t.dir)) {
                return true;
            }
        }
        false
    }
    fn usage(&self) -> Usage {
        let u = self.0.usage();
        Usage { procs: u.procs, ram_kib: u.mem_frames as u64 * 4, disk_kib: u.fs_bytes / 1024, files: u.fs_inodes }
    }
    unsafe fn seal(&mut self) {
        // SAFETY: the caller upholds this method's rest contract.
        unsafe { snowglob_flake::at_rest(|| self.0.seal()) }
    }
    fn is_light(&self) -> bool {
        self.0.fs().changed() <= 4096
    }
    unsafe fn seal_lightly(&mut self) {
        // SAFETY: the caller upholds this method's rest contract.
        unsafe { snowglob_flake::at_rest(|| self.0.branch_point()) }
    }
    #[cfg(feature = "native")]
    fn tables_kib(&self) -> u64 {
        self.0.tables() >> 10
    }
    #[cfg(feature = "native")]
    fn own_kib(&self) -> u64 {
        self.0.own_pages() as u64 * 4
    }
    #[cfg(feature = "native")]
    unsafe fn send_away(&mut self, dir: &std::path::Path, held: &[u32]) -> Option<(Away, std::io::Result<()>)> {
        self.0.check_rest();
        // SAFETY: the caller upholds the rest contract; `only_mine` selects frames no other machine holds.
        Some(unsafe { snowglob_flake::at_rest(|| self.0.send_away(dir, held)) })
    }
    #[cfg(feature = "native")]
    unsafe fn fetch_back(&mut self, a: Away, held: &[u32]) {
        self.0.check_rest();
        // SAFETY: the caller upholds the rest contract and holds the listed frames.
        unsafe { snowglob_flake::at_rest(|| self.0.fetch_back(a, held)) }
    }
    unsafe fn seal_template(&mut self) {
        self.0.check_rest();
        // SAFETY: the caller upholds this method's rest contract.
        unsafe { snowglob_flake::at_rest(|| self.0.lay_out()) };
        // Whoever runs it would end it too, but the caller goes on with it before that.
        assert!(!self.0.is_unread(), "a page of the machine could not be read");
    }
    unsafe fn expect_return(&mut self, yes: bool) {
        self.0.check_rest();
        if yes {
            // It is planned on a copy.
            // SAFETY: the caller upholds this method's rest contract.
            unsafe { snowglob_flake::at_rest(|| self.0.expect_return()) }
        } else {
            self.0.forget_return()
        }
    }
    unsafe fn encode(&self, base: Option<&dyn Vm>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
        // SAFETY: the caller keeps both machines at rest while their pages are read.
        unsafe { snowglob_flake::at_rest(|| self.0.encode(base.and_then(real), out, sink)) }
    }
    unsafe fn decode(&self, base: Option<&dyn Vm>, inp: &[u8], src: &mut dyn PageSource) -> Option<Box<dyn Vm>> {
        // What it has in common with `base` is copied from there.
        // SAFETY: the caller keeps the base at rest; the decoded machine has not run.
        Some(Box::new(Real(unsafe { snowglob_flake::at_rest(|| snowglob_crystal::Machine::decode(base.and_then(real), inp, src)) }?)))
    }
    fn any(&self) -> &dyn std::any::Any {
        self
    }
}
fn real(v: &dyn Vm) -> Option<&snowglob_crystal::Machine> {
    v.any().downcast_ref::<Real>().map(|r| &r.0)
}

// ---- scripted guest ----

pub mod fake {
    use super::*;
    use crate::wal::{Dec, Enc};
    use std::collections::BTreeMap;

    fn page_bytes(f: &snowglob_flake::Frame) -> [u8; snowglob_flake::PAGE_SIZE] {
        let mut p = [0; snowglob_flake::PAGE_SIZE];
        assert!(f.peek(&mut p), "a page of an image could not be read");
        p
    }

    thread_local! {
        /// How many machines this thread has copied.
        pub static COPIES: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    #[derive(Clone, Default)]
    pub struct Fake {
        icount: u64,
        now: u64,
        next: u64,
        rng: u64,
        files: BTreeMap<String, Vec<u8>>,
        procs: BTreeMap<Pid, Proc>,
        listen: BTreeMap<u16, Pid>,
        conns: BTreeMap<ConnId, Vec<u8>>,
        ev: Vec<Event>,
        /// None: each state is all new pages.
        frames: Option<Frames>,
        /// Pages that `hold KIB` took, which a copy shares with where it came from, as a real machine's; and how many of them a copy
        /// has from there. Not stored: a machine that comes back from the disk holds nothing.
        held: std::sync::Arc<Vec<snowglob_flake::Frame>>,
        shared: usize,
    }
    /// The pages of its files as they were stored last. What is the same stays the same frame, as in a real machine: otherwise
    /// nothing would test how a store writes only what differs.
    #[derive(Default)]
    struct Frames(std::sync::Mutex<BTreeMap<String, Vec<snowglob_flake::Frame>>>);
    impl Clone for Frames {
        fn clone(&self) -> Frames {
            Frames(std::sync::Mutex::new(crate::util::lock(&self.0).clone()))
        }
    }
    #[derive(Clone, Default)]
    struct Proc {
        /// Remaining `;`-separated commands.
        script: Vec<String>,
        env: Vec<(String, String)>,
        cwd: String,
        until: u64,
        stdin: Vec<u8>,
        /// Blocks forever: a server or the RPC worker.
        daemon: bool,
        rpc: bool,
    }

    impl Fake {
        /// One that hands over only the pages that changed. Most tests count on all of them.
        pub fn that_keeps_pages() -> Fake {
            Fake { frames: Some(Frames::default()), ..Fake::default() }
        }
        fn exit(&mut self, pid: Pid, status: i32) {
            let p = self.procs.remove(&pid).unwrap_or_default();
            let dump: String = p.env.iter().map(|(k, v)| format!("export {k}='{v}'\n")).collect();
            if !p.rpc {
                self.files.insert(crate::session::ENV_FILE.into(), dump.into());
            }
            self.ev.push(Event::Exit { pid, status, cwd: p.cwd.into() });
        }
        fn out(&mut self, pid: Pid, s: String) {
            self.ev.push(Event::Output { pid, fd: 1, data: s.into() });
        }
        fn step(&mut self, pid: Pid) {
            self.icount += 100;
            let p = self.procs.get_mut(&pid).unwrap();
            if p.rpc {
                let end = p.stdin.iter().position(|b| *b == b'\n').unwrap();
                let line: Vec<u8> = p.stdin.drain(..=end).collect();
                let q = crate::util::J::parse(&line).unwrap();
                let (cwd, code) = (q.get("cwd").str().unwrap_or("/").to_string(), q.get("code").str().unwrap_or(""));
                self.out(pid, format!("ran {code}\n"));
                let t = format!("\0{} 0 {cwd}\n", q.get("n").str().unwrap_or(""));
                return self.ev.push(Event::Output { pid, fd: 2, data: t.into() });
            }
            if p.script.is_empty() {
                return self.exit(pid, 0);
            }
            let cmd = p.script.remove(0);
            let w: Vec<&str> = cmd.split_whitespace().collect();
            match w[..] {
                ["echo", ref r @ ..] => {
                    let text = r
                        .iter()
                        .map(|t| match t.strip_prefix('$') {
                            Some(k) => p.env.iter().find(|(n, _)| n == k).map_or("", |(_, v)| v),
                            None => t,
                        })
                        .collect::<Vec<_>>()
                        .join(" ");
                    self.out(pid, text + "\n")
                }
                ["exit", n] => self.exit(pid, n.parse().unwrap()),
                ["cd", d] => p.cwd = d.into(),
                ["export", k, v] => {
                    p.env.retain(|(n, _)| n != k);
                    p.env.push((k.into(), v.into()));
                }
                ["sleep", ms] => p.until = self.now + ms.parse::<u64>().unwrap() * 1_000_000,
                ["append", f, s] => {
                    self.files.entry(f.into()).or_default().extend_from_slice(s.as_bytes());
                    self.ev.push(Event::Sync);
                }
                // Without a sync.
                ["write", f, s] => self.files.entry(f.into()).or_default().extend_from_slice(s.as_bytes()),
                ["rm", f] => _ = self.files.remove(f),
                ["cat", f] => {
                    let s = String::from_utf8_lossy(self.files.get(f).map_or(b"", |v| v)).into_owned();
                    self.out(pid, s)
                }
                ["rand"] => {
                    self.rng = self.rng.wrapping_mul(6364136223846793005).wrapping_add(self.icount);
                    let r = self.rng;
                    self.out(pid, format!("{r}\n"))
                }
                ["spin"] => p.script.insert(0, "spin".into()),
                ["hold", kib] => {
                    let more = (0..kib.parse::<usize>().unwrap() / 4).map(|_| snowglob_flake::Frame::from_slice(&[1]));
                    self.held = std::sync::Arc::new(self.held.iter().cloned().chain(more).collect());
                }
                // So many milliseconds of a CPU, by the clock of the host, as the native engine counts them.
                ["work", ms] => {
                    self.icount += 1_000_000;
                    std::thread::sleep(std::time::Duration::from_millis(1));
                    let left = ms.parse::<u64>().unwrap() - 1;
                    if left > 0 {
                        p.script.insert(0, format!("work {left}"));
                    }
                }
                ["panic"] => panic!("guest asked for it"),
                // The command ends, and what it left in the background listens in the same slice: Exit, then Listen.
                ["exit-serve", port] => {
                    let port = port.parse().unwrap();
                    self.exit(pid, 0);
                    self.listen.insert(port, pid);
                    self.ev.push(Event::Listen { port });
                }
                ["serve", port] => {
                    // Continues in the background as its own process, like `server &`.
                    let port = port.parse().unwrap();
                    self.next += 1;
                    let d = Proc { daemon: true, ..Default::default() };
                    self.procs.insert(self.next as Pid + 1000, d);
                    self.listen.insert(port, pid);
                    self.ev.push(Event::Listen { port });
                }
                _ => {
                    self.ev.push(Event::Output { pid, fd: 2, data: format!("{cmd}: not found\n").into() });
                    self.exit(pid, 127)
                }
            }
        }
    }
    impl Vm for Fake {
        unsafe fn dup(&self) -> Box<dyn Vm> {
            COPIES.set(COPIES.get() + 1);
            Box::new(Fake { shared: self.held.len(), ..self.clone() })
        }
        fn apply(&mut self, i: &Input) -> i64 {
            self.next += 1;
            match i {
                Input::Spawn { argv, env, cwd, stdin, .. } => {
                    let script = argv.last().unwrap().split(';').map(|s| s.trim().to_string()).collect();
                    let p = Proc { script, env: env.clone(), cwd: cwd.clone(), rpc: *stdin, ..Default::default() };
                    self.procs.insert(self.next as Pid, p);
                    return self.next as i64;
                }
                Input::Stdin { pid, data } => {
                    if let Some(p) = self.procs.get_mut(pid) {
                        p.stdin.extend_from_slice(data);
                        return data.len() as i64;
                    }
                }
                Input::Kill { target, sig } => {
                    let pid = target.unsigned_abs();
                    self.listen.retain(|port, p| {
                        let keep = *p != pid;
                        if !keep {
                            self.ev.push(Event::Unlisten { port: *port });
                        }
                        keep
                    });
                    if self.procs.contains_key(&pid) {
                        self.exit(pid, 128 + sig);
                    }
                }
                Input::Connect { port, .. } => {
                    if !self.listen.contains_key(port) {
                        return -(libc::ECONNREFUSED as i64);
                    }
                    self.conns.insert(self.next, vec![]);
                    self.ev.push(Event::Accepted { conn: self.next });
                    return self.next as i64;
                }
                Input::Send { conn, data } => {
                    let Some(c) = self.conns.get_mut(conn) else { return 0 };
                    c.extend_from_slice(data);
                    return data.len() as i64;
                }
                Input::Shutdown { conn } | Input::Close { conn } => {
                    if self.conns.remove(conn).is_some() {
                        self.ev.push(Event::ConnClosed { conn: *conn });
                    }
                }
                Input::Advance(t) => self.now = self.now.max(*t),
                Input::Identity { seed, .. } => self.rng = u64::from_le_bytes(seed[..8].try_into().unwrap()),
                Input::Put { path, data } => {
                    self.files.insert(path.clone(), data.clone());
                }
                // It asks for nothing outside.
                Input::Network(_) | Input::Dialed { .. } | Input::Reply { .. } | Input::Reset { .. } | Input::Wall(_) => {}
            }
            0
        }
        fn run(&mut self, _: &mut Slot, budget: u64, stop: &AtomicBool) -> Run {
            let end = self.icount + budget;
            loop {
                let echo = self.conns.iter_mut().find(|c| c.1.contains(&b'\n'));
                if let Some((conn, b)) = echo {
                    self.icount += 50;
                    let data = std::mem::take(b);
                    // A crash in the background, when no command runs that could be undone.
                    assert!(!data.starts_with(b"panic"), "a client asked for it");
                    // `stall MS` holds this slice for MS ms of the host's time, as a call that hangs in the host or a read from a slow disk.
                    let stall = data.strip_prefix(b"stall ").and_then(|r| std::str::from_utf8(r).ok()?.trim().parse().ok());
                    if let Some(ms) = stall {
                        std::thread::sleep(std::time::Duration::from_millis(ms));
                    }
                    // The log file makes every echoed line durable state that tests can check.
                    self.files.entry("/work/log".into()).or_default().extend_from_slice(&data);
                    // What a client says to a service without a sync starts with this.
                    if !data.starts_with(b"unsynced") {
                        self.ev.push(Event::Sync);
                    }
                    self.ev.push(Event::ConnData { conn: *conn, data });
                }
                let ready = |p: &Proc| !p.daemon && if p.rpc { p.stdin.contains(&b'\n') } else { p.until <= self.now };
                let next = self.procs.iter().find(|(_, p)| ready(p)).map(|(k, _)| *k);
                match next {
                    Some(pid) => self.step(pid),
                    None => {
                        let waits = self.procs.values().filter(|p| !p.daemon && !p.rpc).map(|p| p.until);
                        return Run::Idle { wake_at: waits.min() };
                    }
                }
                if self.icount >= end {
                    return Run::Budget;
                }
                if stop.load(std::sync::atomic::Ordering::Relaxed) {
                    return Run::Stopped;
                }
            }
        }
        fn events(&mut self) -> Vec<Event> {
            std::mem::take(&mut self.ev)
        }
        fn clients(&self) -> usize {
            self.conns.len()
        }
        fn processes(&self) -> Vec<(Pid, Pid)> {
            self.procs.keys().map(|p| (*p, 0)).collect()
        }
        /// A file of this name stands for the program.
        fn repeats(&self) -> Vec<(Pid, &'static str)> {
            self.files.keys().filter(|f| *f == "deno").map(|_| (7, "deno")).collect()
        }
        fn icount(&self) -> u64 {
            self.icount
        }
        fn now(&self) -> u64 {
            self.now
        }
        fn place(&mut self, path: &str, data: &[u8]) -> Result<(), i32> {
            self.files.insert(path.into(), data.into());
            Ok(())
        }
        fn read_file(&self, path: &str, max: usize) -> Result<Vec<u8>, i32> {
            let f = self.files.get(path).ok_or(libc::ENOENT)?;
            if f.len() > max {
                Err(libc::EFBIG)
            } else {
                Ok(f.clone())
            }
        }
        fn usage(&self) -> Usage {
            let kib = self.files.values().map(|f| f.len() as u64).sum::<u64>() / 1024;
            Usage { procs: self.procs.len(), ram_kib: 4 + self.held.len() as u64 * 4, disk_kib: kib, files: self.files.len() as u64 }
        }
        /// As a real machine's: what another one has as well is nobody's own, the parent's after a copy included.
        fn own_kib(&self) -> u64 {
            let alone = if std::sync::Arc::strong_count(&self.held) > 1 { 0 } else { self.held.len() - self.shared };
            4 + alone as u64 * 4
        }
        unsafe fn seal(&mut self) {}
        unsafe fn encode(&self, _: Option<&dyn Vm>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
            assert!(!self.files.contains_key("/work/poison-encode"), "an encoder with a bug");
            let mut e = Enc(std::mem::take(out));
            e.u(self.icount).u(self.now).u(self.next).u(self.rng).u(self.files.len() as u64);
            let none = Frames::default();
            let mut kept = crate::util::lock(&self.frames.as_ref().unwrap_or(&none).0);
            kept.retain(|k, _| self.files.contains_key(k));
            for (k, v) in &self.files {
                e.s(k).u(v.len() as u64);
                let old = kept.entry(k.clone()).or_default();
                let same = |f: &snowglob_flake::Frame, c: &[u8]| {
                    let p = page_bytes(f);
                    p[..c.len()] == *c && p[c.len()..].iter().all(|b| *b == 0)
                };
                let new = |(i, c)| old.get(i).filter(|f| same(f, c)).cloned().unwrap_or_else(|| snowglob_flake::Frame::from_slice(c));
                let l: Vec<_> = v.chunks(4096).enumerate().map(new).collect();
                l.iter().for_each(|f| _ = e.u(sink.page(f)));
                *old = l;
            }
            drop(kept);
            e.u(self.procs.len() as u64);
            for (pid, p) in &self.procs {
                e.u(*pid as u64).s(&p.script.join(";")).pairs(&p.env).s(&p.cwd).u(p.until).b(&p.stdin);
                e.u(p.script.is_empty() as u64).u(p.daemon as u64).u(p.rpc as u64);
            }
            e.u(self.listen.len() as u64);
            for (p, pid) in &self.listen {
                e.u(*p as u64).u(*pid as u64);
            }
            e.u(self.conns.len() as u64);
            for (c, b) in &self.conns {
                e.u(*c).b(b);
            }
            *out = e.0;
        }
        unsafe fn decode(&self, _: Option<&dyn Vm>, inp: &[u8], src: &mut dyn PageSource) -> Option<Box<dyn Vm>> {
            let mut d = Dec(inp);
            let mut f = Fake {
                icount: d.u()?,
                now: d.u()?,
                next: d.u()?,
                rng: d.u()?,
                frames: self.frames.as_ref().map(|_| Frames::default()),
                ..Default::default()
            };
            for _ in 0..d.u()? {
                let (k, n) = (d.s()?, d.u()? as usize);
                let mut v = Vec::new();
                let mut l = vec![];
                for _ in 0..n.div_ceil(4096) {
                    l.push(src.page(d.u()?)?);
                    // Brought in, as a real machine's decoder does: a page of a session read back counts on its key, and one that the
                    // disk doesn't give ends the decoder (`load_session`).
                    // Of a file with this name they stay on the disk, as most pages of a real machine do that nobody looks at.
                    if k.ends_with("/unread") {
                        v.extend_from_slice(&page_bytes(l.last()?));
                        continue;
                    }
                    // SAFETY: a page of the source that only this decoder holds; nobody writes it meanwhile.
                    v.extend_from_slice(unsafe { l.last()?.bytes() });
                }
                v.truncate(n);
                assert!(k != "/work/poison", "a decoder with a bug");
                f.frames.iter().for_each(|x| _ = crate::util::lock(&x.0).insert(k.clone(), l.clone()));
                f.files.insert(k, v);
            }
            for _ in 0..d.u()? {
                let pid = d.u()? as Pid;
                let script = d.s()?;
                let mut p = Proc { env: d.pairs()?, cwd: d.s()?, until: d.u()?, stdin: d.b()?.into(), ..Default::default() };
                if d.u()? == 0 {
                    p.script = script.split(';').map(Into::into).collect();
                }
                (p.daemon, p.rpc) = (d.u()? != 0, d.u()? != 0);
                f.procs.insert(pid, p);
            }
            for _ in 0..d.u()? {
                f.listen.insert(d.u()? as u16, d.u()? as Pid);
            }
            for _ in 0..d.u()? {
                f.conns.insert(d.u()?, d.b()?.into());
            }
            Some(Box::new(f))
        }
        fn any(&self) -> &dyn std::any::Any {
            self
        }
    }
}

#[cfg(all(test, feature = "native"))]
mod tests {
    use snowglob_crystal::{Config, Io, Machine, Spawn};

    #[test]
    fn work_may_not_be_a_link() {
        use super::Vm;
        let machine = |fs| {
            super::Real(Machine::new(fs, Config { hostname: "x".into(), mem_limit_frames: 1000, max_procs: 9, seed: [1; 32], wall_ns: 0 }))
        };
        let (mut fs, cred) = (snowglob_fs::Fs::new(), snowglob_fs::Cred::root());
        fs.mkdir(1, b"work", 0o755, &cred).unwrap();
        super::put(&mut fs, "/work/f", b"x").unwrap();
        let m = machine(fs);
        assert!(!m.leads_out("/work"));
        assert!(!m.leads_out("/work/f"));

        let (mut fs, cred) = (snowglob_fs::Fs::new(), snowglob_fs::Cred::root());
        fs.mkdir(1, b"outside", 0o755, &cred).unwrap();
        fs.mkdir(1, b"work", 0o755, &cred).unwrap();
        let work = fs.resolve(1, b"/work", false, &cred).unwrap();
        fs.symlink(work, b"link", b"/outside", &cred).unwrap();
        super::put(&mut fs, "/outside/f", b"x").unwrap();
        let m = machine(fs);
        assert!(m.leads_out("/work/link/f"), "the control: a link below /work");

        let (mut fs, cred) = (snowglob_fs::Fs::new(), snowglob_fs::Cred::root());
        fs.mkdir(1, b"outside", 0o755, &cred).unwrap();
        fs.symlink(1, b"work", b"/outside", &cred).unwrap();
        super::put(&mut fs, "/outside/f", b"x").unwrap();
        let m = machine(fs);
        assert!(m.leads_out("/work"));
        assert!(m.leads_out("/work/f"));
    }

    /// A machine gets the time before every slice. If that counted as copying it, everything it may write would be protected again each time: with
    /// 20 jobs of a CI runner more than half of the processor time went there, 59,000 mprotect a second.
    #[test]
    fn telling_the_time_is_no_copy() {
        use super::{Input, Vm};
        let m = Machine::new(
            snowglob_fs::Fs::new(),
            Config { hostname: "x".into(), mem_limit_frames: 1000, max_procs: 9, seed: [1; 32], wall_ns: 0 },
        );
        let mut m = super::Real(m);
        let (mut s, stop) = (super::Slot::plain(), std::sync::atomic::AtomicBool::new(false));
        let _ = m.0.fs();
        assert!(m.0.is_shared(), "the control: whoever sees the files can copy them");
        m.run(&mut s, 1000, &stop);
        assert!(!m.0.is_shared(), "a slice protects it");
        m.apply(&Input::Advance(1 << 20));
        assert!(!m.0.is_shared(), "the time was taken for a copy");
    }
    /// A client that closes or resets its connection changes no memory of the machine. If that counted as copying it, everything it may
    /// write would be protected again for each client: a new connection to a Python service took 2.2 ms instead of 0.5, 51 faults each.
    #[test]
    fn a_client_that_goes_is_no_copy() {
        use super::{Input, Vm};
        for i in [Input::Close { conn: 7 }, Input::Reset { conn: 7 }] {
            let m = Machine::new(
                snowglob_fs::Fs::new(),
                Config { hostname: "x".into(), mem_limit_frames: 1000, max_procs: 9, seed: [1; 32], wall_ns: 0 },
            );
            let mut m = super::Real(m);
            let (mut s, stop) = (super::Slot::plain(), std::sync::atomic::AtomicBool::new(false));
            m.run(&mut s, 1000, &stop);
            assert!(!m.0.is_shared(), "a slice protects it");
            m.apply(&i);
            assert!(!m.0.is_shared(), "{i:?} was taken for a copy");
        }
    }
    struct Keep<'a>(&'a mut crate::image::Pages);
    impl snowglob_fs::PageSink for Keep<'_> {
        fn page(&mut self, f: &snowglob_flake::Frame) -> u64 {
            let id = f.index() as u64;
            self.0 .0.insert(id, f.clone());
            id
        }
    }
    /// A machine that has one process and hasn't run yet.
    fn small() -> Machine {
        let (mut fs, cred) = (snowglob_fs::Fs::new(), snowglob_fs::Cred::root());
        super::put(&mut fs, "/x", &crate::tmpl::init_program()).unwrap();
        let ino = fs.resolve(1, b"/x", false, &cred).unwrap();
        fs.chmod(ino, 0o755, &cred).unwrap();
        let mut m = Machine::new(fs, Config { hostname: "x".into(), mem_limit_frames: 1000, max_procs: 9, seed: [1; 32], wall_ns: 0 });
        let io = || Io::Null;
        let s = Spawn {
            argv: vec![b"/x".into()],
            env: vec![],
            cwd: b"/".into(),
            uid: 0,
            gid: 0,
            groups: vec![],
            stdin: io(),
            stdout: io(),
            stderr: io(),
            tty: false,
        };
        m.spawn(s).unwrap();
        m
    }
    /// A copy is refused unless the host says that the machine is at rest: it has to say so wherever this door makes one, also deep in the
    /// engine. On 27 December 2026 `expect_return`, and with it each branch of a session, would have ended the server.
    #[test]
    fn nothing_the_server_does_with_a_machine_at_rest_is_refused_as_a_copy() {
        // SAFETY: `small` has never run and this test starts no CPUs, so no guest can write these machines. No `at_rest` around it: each
        // method has to say so by itself, and one around all of them would hide a method that doesn't.
        unsafe {
            let mut m: Box<dyn super::Vm> = Box::new(super::Real(small()));
            m.seal_template();
            let mut copy = m.dup();
            for yes in [true, false, true] {
                copy.expect_return(yes);
            }
            copy.seal();
            copy.seal_lightly();
            assert_eq!((copy.repeats().len(), copy.processes().len()), (0, 1));
            copy.place("/new", b"x").unwrap();
            for base in [None, Some(&*m)] {
                let (mut out, mut pages) = (vec![], crate::image::Pages::default());
                copy.encode(base, &mut out, &mut Keep(&mut pages));
                let mut back = m.decode(base, &out, &mut pages).unwrap();
                assert_eq!(back.read_file("/new", 9).unwrap(), b"x");
                back.expect_return(true);
                back.dup().expect_return(true);
            }
            assert!(m.read_file("/new", 9).is_err());
        }
    }
    /// Each door of `Real` asks the machine's own mark (`check_rest`) before it copies, stores or moves pages, whatever the thread was told:
    /// here every door is told that the machine rests (`at_rest`), and the mark says otherwise. The state is made by calling `System::begin`
    /// directly, which no path of the server can reach: during a real run the engine holds the machine and `Real` a stand-in. So this shows
    /// only that no door forgets to ask; that the mark catches a real copy inside a run is the control `PK_COPYRUN` (tests/copies.rs).
    #[test]
    fn each_door_of_the_server_refuses_a_machine_inside_a_run() {
        use super::Vm;
        use snowglob_flurry::smp::System;
        use std::panic::{catch_unwind, AssertUnwindSafe};
        let refused = |what: &str, f: &mut dyn FnMut()| {
            let e = catch_unwind(AssertUnwindSafe(f)).err().unwrap_or_else(|| panic!("{what} let a machine inside a run through"));
            let said = e.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| e.downcast_ref::<String>().cloned()).unwrap_or_default();
            assert!(said.contains("runs"), "{what}: {said}");
        };
        let dir = std::env::temp_dir().join(format!("snowglob-vm-doors-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // SAFETY: no CPU runs these machines: `begin` only says that a run has begun, which is what each door must refuse.
        unsafe {
            let mut base = super::Real(small());
            base.seal_template();
            let mut m = super::Real(small());
            let away = m.send_away(&dir, &[]).map(|a| a.0);
            System::begin(&mut m.0);
            refused("dup", &mut || drop(m.dup()));
            refused("seal", &mut || m.seal());
            refused("seal_lightly", &mut || m.seal_lightly());
            refused("seal_template", &mut || m.seal_template());
            refused("expect_return", &mut || m.expect_return(true));
            refused("forget_return", &mut || m.expect_return(false));
            refused("encode", &mut || m.encode(None, &mut vec![], &mut Keep(&mut Default::default())));
            refused("send_away", &mut || drop(m.send_away(&dir, &[])));
            let mut away = away;
            refused("fetch_back", &mut || away.take().into_iter().for_each(|a| m.fetch_back(a, &[])));
            assert!(away.is_none(), "nothing was sent away");
            System::end(&mut m.0);
            // As a base, beside another that rests.
            let other = base.dup();
            let (mut out, mut pages) = (vec![], crate::image::Pages::default());
            other.encode(Some(&base), &mut out, &mut Keep(&mut pages));
            System::begin(&mut base.0);
            refused("encode on a base", &mut || other.encode(Some(&base), &mut vec![], &mut Keep(&mut Default::default())));
            refused("decode on a base", &mut || drop(other.decode(Some(&base), &out, &mut pages)));
            System::end(&mut base.0);
            other.encode(Some(&base), &mut vec![], &mut Keep(&mut Default::default()));
            assert!(other.decode(Some(&base), &out, &mut pages).is_some(), "after the end of the run");
            m.seal();
        }
        std::fs::remove_dir_all(dir).ok();
    }
    /// The registers go to and from the shared pages in the length that the machine carries with it, to a place that was checked for the
    /// length of this host. A stored machine is the only way by which another one could come in.
    #[test]
    fn registers_of_another_length_are_refused() {
        let m = small();
        let mut pages = crate::image::Pages::default();
        let mut good = vec![];
        m.encode(None, &mut good, &mut Keep(&mut pages));
        let number = |mut v: u64| {
            let mut b = vec![];
            while v >= 0x80 {
                b.push(v as u8 | 0x80);
                v >>= 7;
            }
            b.push(v as u8);
            b
        };
        // As fresh registers are stored: control words and zeros, the program counter, and then the length.
        let head: Vec<u8> = snowglob_flurry::Regs::default().f.iter().flat_map(|w| number(*w)).collect();
        let n = snowglob_flurry::host::fp_size();
        let at: Vec<usize> = (0..good.len()).filter(|i| good[*i..].starts_with(&head)).collect();
        assert_eq!(at.len(), 1, "one task");
        let pc = at[0] + head.len();
        let at = pc + good[pc..].iter().position(|b| *b < 0x80).unwrap() + 1;
        let mut with = |v: u64| {
            let b = [&good[..at], &number(v), &good[at + number(n).len()..]].concat();
            Machine::decode(None, &b, &mut pages).is_some()
        };
        assert!(good[at..].starts_with(&number(n)) && with(n), "the control: as it is, it can be read");
        for other in [0, 512, n - 8, n + 8, n + 64, u64::MAX, 1 << 63 | n] {
            assert!(other == n || !with(other), "{other} bytes on a host with {n}");
        }
    }
}

#[cfg(test)]
mod install_tests {
    use snowglob_fs::{Cred, Fs};

    /// What the image had there, a guest's user could change, and with it what every Node of root loads.
    #[test]
    fn our_files_replace_what_the_image_had() {
        const AT: &str = "/etc/snowglob/node.js";
        let root = Cred::root();
        let mut fs = Fs::new();
        super::put(&mut fs, "/bin/sh", b"shell").unwrap();
        let sh = fs.resolve(1, b"/bin/sh", false, &root).unwrap();
        super::mkdirs(&mut fs, "/etc/snowglob").unwrap();
        let dir = fs.resolve(1, b"/etc/snowglob", false, &root).unwrap();
        fs.chown(dir, Some(1000), Some(1000), &root).unwrap();
        fs.chmod(dir, 0o777, &root).unwrap();
        // Another name of a file of the image's, open to everybody.
        fs.link(sh, dir, b"node.js", &root).unwrap();
        fs.chmod(sh, 0o666, &root).unwrap();
        super::install(&mut fs, AT, b"ours").unwrap();
        let read = |fs: &Fs, ino| {
            let mut b = vec![0; 100];
            let n = fs.read_at(ino, 0, &mut b).unwrap();
            b.truncate(n);
            b
        };
        let ino = fs.resolve(1, AT.as_bytes(), false, &root).unwrap();
        let s = *fs.stat(ino).unwrap();
        assert_eq!((s.uid, s.gid, s.mode & 0o7777, read(&fs, ino)), (0, 0, 0o644, b"ours".to_vec()));
        assert_eq!(read(&fs, sh), b"shell", "a file of the image has changed");
        let d = *fs.stat(dir).unwrap();
        assert_eq!((d.uid, d.gid, d.mode & 0o7777), (0, 0, 0o755), "somebody else may replace the file");
        // In the place of the file a symlink is replaced; on the way there it is refused.
        fs.unlink(dir, b"node.js", &root).unwrap();
        fs.symlink(dir, b"node.js", b"/bin/sh", &root).unwrap();
        super::install(&mut fs, AT, b"ours").unwrap();
        assert_eq!(read(&fs, sh), b"shell");
        let mut fs = Fs::new();
        super::mkdirs(&mut fs, "/etc").unwrap();
        super::mkdirs(&mut fs, "/tmp").unwrap();
        let etc = fs.resolve(1, b"/etc", false, &root).unwrap();
        fs.symlink(etc, b"snowglob", b"/tmp", &root).unwrap();
        assert!(super::install(&mut fs, AT, b"ours").is_err());
        assert!(fs.resolve(1, b"/tmp/node.js", false, &root).is_err());
    }
}
