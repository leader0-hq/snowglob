//! The front process of a server with several tenants.
//!
//! Every tenant has a directory, a key file and a worker process, so that neither a memory error
//! nor speculative execution in one tenant's process can reveal another tenant's data. Which tenant a connection is for is found
//! in crates/base-edge (`snowglob_base_edge::front`, where the tags of cookies are explained too); here the front hands the connection itself
//! to that tenant's worker. Later requests on the connection never pass through here.
//!
//! Workers are started by a small process of its own, the starter, which has no other task. So the front, which
//! listens to anybody, has no right to start programs, and workers do not inherit its filter: with the native engine
//! they could not live under one. The starter hears nothing but names of tenants.
//!
//! The front alone sees all workers, so it splits the host's memory and limit for tasks among them (crates/base-sched/src/split.rs):
//! each says what it holds and needs, 24 bytes, every `ROUND`, and each gets limits back. A worker starts only if there is room for
//! what one holds and needs at least. Workers also say who signs in to the console and out (`SIGNED_IN`), so that a cookie that is over reaches
//! none of them; before the front believes a cookie it reads what came until then. Whatever a worker writes is hostile: it is clamped there, read once a round and no more than `HEARD` of it, without
//! waiting, and a descriptor that comes with it is never taken (`recv` without a place for one). Besides, the front reads what Linux
//! shows of each worker in /proc/PID/status, which the starter opens for it, since the front may read no /proc but its own: a worker
//! is taken to hold no less than that, and no more than it was given last (`split::worth`).
use snowglob_glint::say;
use std::collections::HashMap;
use std::io::{self, Write};
use std::net::TcpStream;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::foreign::Foreign;
use crate::http::Pool;
use crate::util::{lock, random, sha256};
pub use snowglob_base_edge::front::{tag, tenant_dir, Tenants, TAG};

struct Worker {
    /// None once a split found it gone and gave its descriptors back; when it started and its row stay for `give`'s pause.
    link: Option<UnixStream>,
    started: Instant,
    /// How many before this one ended soon after their start, one after the other.
    row: u32,
}
/// What the front knows of a tenant's worker, the one that runs now, without waiting for whoever hands it a connection.
#[derive(Default)]
struct Slot {
    w: Mutex<Option<Worker>>,
    view: Mutex<Option<View>>,
}
#[derive(Clone)]
struct View {
    /// What it says it holds, KiB, clamped; 0 once it is gone.
    said: Arc<AtomicU64>,
    tell: Arc<UnixStream>,
    since: Instant,
    /// Its /proc/PID/status, if the starter could open it.
    status: Option<Arc<std::fs::File>>,
    /// The limit it was given last, and what it was taken to hold then (`worth`), KiB: for the threads that route, which may not read.
    given: Arc<AtomicU64>,
    held: Arc<AtomicU64>,
    /// Tasks its confined processes need, and the share it has; the number of the last share it answered, and of the last one sent to it;
    /// the last share it took, and a sent share not answered yet.
    task_needed: Arc<AtomicU64>,
    task_ack: Arc<AtomicU64>,
    task_heard: Arc<AtomicU64>,
    task_sent: Arc<AtomicU64>,
    task_given: Arc<AtomicU64>,
    task_pending: Arc<AtomicU64>,
    /// Who is signed in to its console. Whoever reads the link holds it, so that what was sent counts in its order.
    logins: Arc<Mutex<Logins>>,
    /// Its link is closed: it holds nothing any more. Not what it says, which may be 0 while it holds much.
    gone: Arc<AtomicBool>,
}
impl View {
    /// What it is taken to hold, KiB. Reads its status: only for the thread that may read files.
    fn worth(&self, cap: u64) -> u64 {
        use std::os::unix::fs::FileExt;
        let mut b = [0u8; 4096];
        let n = self.status.as_ref().and_then(|f| f.read_at(&mut b, 0).ok()).unwrap_or(0);
        let measured = snowglob_base_sched::split::measured(&String::from_utf8_lossy(&b[..n])).unwrap_or(0);
        snowglob_base_sched::split::worth(self.said.load(Relaxed), self.given.load(Relaxed), measured, cap)
    }
}
struct Front {
    tenants: Tenants,
    workers: Mutex<HashMap<String, Arc<Slot>>>,
    /// One question and its answer at a time.
    starter: Mutex<UnixStream>,
    room: snowglob_base_sched::room::Room,
    /// The limit for all of one worker, KiB: --tenant-mib, or half of the host.
    cap: u64,
    /// The service's limit for tasks, and the lock that keeps shares and their acknowledgements in step with a worker start.
    tasks: u64,
    task_lock: Mutex<()>,
}

/// How often workers say what they hold, and get their limits.
pub const ROUND: Duration = Duration::from_millis(20);
/// How much more than it holds a worker may ask for at each round, KiB.
const GROW: u64 = 64 << 10;
/// What a worker holds at least before it said anything, KiB: its spare frames and some.
const FLOOR: u64 = snowglob_base_sched::room::SPARE + (64 << 10);
/// Tasks of share a worker always keeps, and the most spare share asked for in one round.
pub(crate) const TASK_FLOOR: u64 = 128;
const TASK_GROW: u64 = 128;
/// What the front sends a worker is always this long, so that none is read in parts: a kind, a number, and which share of tasks it is.
pub const FRAME: usize = 17;
/// What the starter says with the status of a worker whose tenant has rules for the outside, instead of `s`.
const OUTSIDE: &[u8] = b"sn";
/// A connection, which comes as the descriptor.
pub const CONNECTION: u8 = 1;
/// The limit for all, KiB.
pub const LIMIT: u8 = 2;
/// The share of the service's limit for tasks, numbered: the worker's reports name the last one it answered.
pub const TASKS: u8 = 3;
/// PK_NOSPLIT=1, the control: each worker judges by itself and counts all spare frames and tasks that may be, and any may start, as before.
pub(crate) fn no_split() -> bool {
    static OFF: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OFF.get_or_init(|| snowglob_flake::switch("PK_NOSPLIT").is_ok())
}
/// PK_LATESTART=1, the control of a test: whether one more worker fits is asked before its start may begin, as before.
fn late_start() -> bool {
    static LATE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *LATE.get_or_init(|| snowglob_flake::switch("PK_LATESTART").is_ok())
}
fn frame(kind: u8, n: u64) -> [u8; FRAME] {
    numbered(kind, n, 0)
}
fn numbered(kind: u8, n: u64, seq: u64) -> [u8; FRAME] {
    let mut f = [kind; FRAME];
    f[1..9].copy_from_slice(&n.to_le_bytes());
    f[9..].copy_from_slice(&seq.to_le_bytes());
    f
}
/// What a worker says each round: the memory it holds, KiB, the tasks its confined processes need, the number of the last share it took
/// or refused, and the share it has since then.
pub struct Report {
    pub memory: u64,
    pub needed: u64,
    pub seq: u64,
    pub share: u64,
}
/// What a worker sends is always this long: a kind, and two times 32 bytes.
const REPORT: usize = 72;
/// The numbers of a `Report`, in the first 32 bytes.
const HOLDS: u64 = 0;
/// A sign-in to the console: the SHA-256 of the cookie, and of the key it was made with.
const SIGNED_IN: u64 = 1;
/// The cookie with this SHA-256 is over.
const SIGNED_OUT: u64 = 2;
fn word_frame(kind: u64, a: &[u8; 32], b: &[u8; 32]) -> [u8; REPORT] {
    let mut f = [0; REPORT];
    f[..8].copy_from_slice(&kind.to_le_bytes());
    f[8..40].copy_from_slice(a);
    f[40..].copy_from_slice(b);
    f
}
fn report_frame(r: &Report) -> [u8; REPORT] {
    let mut b = [0; 32];
    for (to, n) in b.chunks_exact_mut(8).zip([r.memory, r.needed, r.seq, r.share]) {
        to.copy_from_slice(&n.to_le_bytes());
    }
    word_frame(HOLDS, &b, &[0; 32])
}
/// Sign-ins of one tenant that count at a time. A worker signs the oldest out for a newer one; of one that doesn't, the front remembers no more.
pub const SIGNED_IN_MAX: usize = 4096;
/// The console's sign-ins of one tenant, by the word of its worker: SHA-256 of a cookie -> that of its key.
type Logins = HashMap<[u8; 32], [u8; 32]>;
/// Of each link, so many times `HEARD` are read at most before a cookie is looked up. More than one worker's socket holds of whole messages.
const CATCH_UP: usize = 16;
/// How much of what a worker said since the last round is read at most, bytes. A worker writes one whole message at a time, which
/// the kernel keeps together, so this being a multiple of `REPORT` keeps the order; one that writes otherwise only confuses itself.
const HEARD: usize = REPORT * 128;
/// The last of what a worker said since the last round, clamped to `cap`: 0 once it is gone, its last word if it said nothing.
/// Whether it is gone: a worker that is there may say 0 as well, and is still taken at what Linux shows of it.
fn hear(v: &View, cap: u64) -> bool {
    hear_some(v, &mut lock(&v.logins), cap).0
}
/// The same for who holds `logins` already, and whether there may be more to read.
fn hear_some(v: &View, logins: &mut Logins, cap: u64) -> (bool, bool) {
    let (from, said, needed, seq, ack) = (&v.tell, &v.said, &v.task_needed, &v.task_heard, &v.task_ack);
    let mut b = [0u8; HEARD];
    // SAFETY: a valid descriptor and buffer. Without a place for them, descriptors that come along are closed by the kernel.
    let n = unsafe { libc::recv(from.as_raw_fd(), b.as_mut_ptr().cast(), HEARD, libc::MSG_DONTWAIT) };
    // Ended before it read all that was sent to it, it is gone with ECONNRESET rather than 0.
    let lost = n < 0 && !matches!(io::Error::last_os_error().raw_os_error(), Some(libc::EAGAIN | libc::EINTR));
    match n {
        0 => {
            said.store(0, Relaxed);
            needed.store(0, Relaxed);
            seq.store(0, Relaxed);
            ack.store(0, Relaxed);
            logins.clear();
            return (true, false);
        }
        _ if lost => {
            said.store(0, Relaxed);
            needed.store(0, Relaxed);
            seq.store(0, Relaxed);
            ack.store(0, Relaxed);
            logins.clear();
            return (true, false);
        }
        n if n > 0 => {
            let mut last = None;
            for m in b[..n as usize].chunks_exact(REPORT) {
                let word = |at: usize| u64::from_le_bytes(m[at..at + 8].try_into().unwrap());
                let (cookie, key): ([u8; 32], [u8; 32]) = (m[8..40].try_into().unwrap(), m[40..].try_into().unwrap());
                match word(0) {
                    HOLDS => last = Some([word(8), word(16), word(24), word(32)]),
                    SIGNED_IN if logins.len() < SIGNED_IN_MAX => _ = logins.insert(cookie, key),
                    SIGNED_OUT => _ = logins.remove(&cookie),
                    _ => {}
                }
            }
            if let Some([memory, tasks, share, had]) = last {
                said.store(memory.min(cap), Relaxed);
                needed.store(tasks, Relaxed);
                seq.store(share, Relaxed);
                ack.store(had, Relaxed);
            }
        }
        _ => {}
    }
    (false, n == HEARD as isize)
}

/// Start a worker. Returns our end of the link to it.
fn spawn(root: &Path, args: &[String], seal: &[u8; 32], tenant: &str) -> io::Result<(Child, UnixStream)> {
    let (link, theirs) = UnixStream::pair()?;
    link.set_write_timeout(Some(Duration::from_secs(10)))?;
    // Not an argument: those can be read in /proc.
    (&link).write_all(tag(seal, tenant).as_bytes())?;
    let mut c = Command::new("/proc/self/exe");
    c.arg("serve").arg("--worker").arg(tenant).arg("--data").arg(tenant_dir(root, tenant)).args(args);
    let fd = theirs.as_raw_fd();
    // PK_CARELESS=1, the control of a test: the child allocates.
    let careless = snowglob_flake::switch("PK_CARELESS").is_ok();
    // SAFETY: only async-signal-safe calls between fork and exec.
    unsafe {
        c.pre_exec(move || {
            if careless {
                drop(std::hint::black_box(Box::new(0u8)));
            }
            let r = if fd == 3 { libc::fcntl(3, libc::F_SETFD, 0) } else { libc::dup2(fd, 3) };
            if r < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    Ok((c.spawn()?, link))
}
/// The starter: answer each name of a tenant with the link to a new worker, until the front is gone.
/// `network`: the rules for the outside, of which the front is told which tenant has any.
fn starter(front: UnixStream, root: &Path, args: &[String], seal: &[u8; 32], network: Option<&Path>) {
    let mut all: HashMap<String, Child> = HashMap::new();
    let mut b = [0; 256];
    while let Some((n, _)) = recv(&front, &mut b) {
        let Some(tenant) = std::str::from_utf8(&b[..n]).ok().filter(|t| crate::auth::valid_name(t)) else { break };
        // Its directory is free again only when the old one is gone.
        if let Some(mut c) = all.remove(tenant) {
            let _ = c.kill();
            let _ = c.wait();
        }
        let sent = match spawn(root, args, seal, tenant) {
            Ok((c, link)) => {
                // What Linux shows of it, for the front, which may read no /proc but its own. What it reads there is Linux's.
                let status = std::fs::File::open(format!("/proc/{}/status", c.id())).ok();
                all.insert(tenant.into(), c);
                let word = if network.and_then(|n| crate::serve::rules_of(n, tenant)).is_some() { OUTSIDE } else { b"s" };
                send(&front, b"+", Some(link.as_raw_fd())).and_then(|()| send(&front, word, status.as_ref().map(|f| f.as_raw_fd())))
            }
            Err(e) => send(&front, e.to_string().as_bytes(), None),
        };
        if sent.is_err() {
            break;
        }
    }
    for c in all.values() {
        // SAFETY: a child we have not waited for, so its id is still its own.
        unsafe { libc::kill(c.id() as i32, libc::SIGTERM) };
    }
    all.values_mut().for_each(|c| _ = c.wait());
}

fn task_budget(total: u64, workers: usize) -> u64 {
    let with_next = (workers as u64).saturating_add(1).saturating_mul(TASK_FLOOR);
    if total >= with_next {
        total - TASK_FLOOR
    } else {
        total
    }
}

/// The share a worker has, or may have once it reads what was sent to it.
fn task_reserved(v: &View) -> u64 {
    v.task_given.load(Relaxed).max(v.task_pending.load(Relaxed))
}
/// What a worker is taken to need: what it says, but no more than its share, as `split::worth` has it for memory. Its processes stay
/// within three quarters of the share, and it grows by `TASK_GROW` beyond this at each round.
fn task_need(v: &View) -> u64 {
    v.task_needed.load(Relaxed).min(task_reserved(v))
}

fn send_frame(v: &View, f: &[u8; FRAME]) -> bool {
    // SAFETY: a valid descriptor and buffer.
    let sent = unsafe { libc::send(v.tell.as_raw_fd(), f.as_ptr().cast(), FRAME, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
    if sent > 0 && sent < FRAME as isize {
        // SAFETY: a valid descriptor.
        unsafe { libc::shutdown(v.tell.as_raw_fd(), libc::SHUT_RDWR) };
    }
    sent == FRAME as isize
}

impl Front {
    fn task_left(&self, tenant: &str) -> u64 {
        let reserved = self.views(Some(tenant)).iter().map(task_reserved).fold(0, u64::saturating_add);
        self.tasks.saturating_sub(reserved)
    }

    /// Start a worker with the starter `s`, which is let go once the worker is counted: whoever asks next whether one more fits
    /// counts this one.
    fn start(&self, s: std::sync::MutexGuard<UnixStream>, tenant: &str, slot: &Slot) -> io::Result<Worker> {
        if !no_split() {
            let _guard = lock(&self.task_lock);
            let left = self.task_left(tenant);
            if left < TASK_FLOOR {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("the server is short of threads for another tenant: {left} tasks left, which needs {TASK_FLOOR}"),
                ));
            }
        }
        send(&s, tenant.as_bytes(), None)?;
        let mut b = [0; 256];
        let link: UnixStream = match recv(&s, &mut b) {
            Some((_, Some(link))) => link.into(),
            Some((n, None)) => return Err(io::Error::other(String::from_utf8_lossy(&b[..n]).into_owned())),
            None => return Err(io::Error::other("no more workers are started")),
        };
        let (status, outside) = match recv(&s, &mut b) {
            Some((n, fd)) => (fd.map(|fd| Arc::new(std::fs::File::from(fd))), &b[..n] == OUTSIDE),
            None => return Err(io::Error::other("no more workers are started")),
        };
        let tasks = if no_split() {
            0
        } else {
            let _guard = lock(&self.task_lock);
            let left = self.task_left(tenant);
            if left < TASK_FLOOR {
                return Err(io::Error::new(
                    io::ErrorKind::OutOfMemory,
                    format!("the server is short of threads for another tenant: {left} tasks left, which needs {TASK_FLOOR}"),
                ));
            }
            let given = left.min(TASK_FLOOR + TASK_GROW);
            send(&link, &numbered(TASKS, given, 1), None)?;
            given
        };
        // Until it says what it holds, it holds what one does at least; with rules for the outside also the buffers for its connections,
        // which it counts from its start: given less, it has no room to build its template.
        let floor = if outside { self.floor().max(FLOOR + crate::hub::SOCKETS) } else { self.floor() };
        let (said, held, tell) = (Arc::new(AtomicU64::new(floor)), Arc::new(AtomicU64::new(floor)), Arc::new(link.try_clone()?));
        let given = Arc::new(AtomicU64::new(u64::MAX));
        let task_needed = Arc::new(AtomicU64::new(TASK_FLOOR.min(tasks)));
        let task_ack = Arc::new(AtomicU64::new(0));
        let (task_heard, task_sent) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(1)));
        let task_given = Arc::new(AtomicU64::new(0));
        let task_pending = Arc::new(AtomicU64::new(tasks));
        *lock(&slot.view) = Some(View {
            said,
            tell,
            since: Instant::now(),
            status,
            given,
            held,
            task_needed,
            task_ack,
            task_heard,
            task_sent,
            task_given,
            task_pending,
            logins: Arc::default(),
            gone: Arc::default(),
        });
        drop(s);
        Ok(Worker { link: Some(link), started: Instant::now(), row: 0 })
    }
    /// All workers that are there now, but `but`.
    fn views(&self, but: Option<&str>) -> Vec<View> {
        let slots: Vec<Arc<Slot>> = lock(&self.workers).iter().filter(|(t, _)| Some(t.as_str()) != but).map(|x| x.1.clone()).collect();
        slots.iter().filter_map(|s| lock(&s.view).clone()).filter(|v| !v.gone.load(Relaxed)).collect()
    }
    /// What one worker holds at least: the least that one that is there for a while says, of whatever kind of tenant.
    fn floor(&self) -> u64 {
        let old = self.views(None).into_iter().filter(|v| v.since.elapsed() > Duration::from_secs(5));
        old.map(|v| v.held.load(Relaxed)).filter(|&s| s > 0).min().unwrap_or(FLOOR).max(FLOOR)
    }
    /// The budget of all workers who hold `held`, by the last look at the host: threads that route connections may not read files,
    /// so only `split` looks.
    fn budget(&self, held: &[u64]) -> u64 {
        let (beyond, _, heap) = self.room.now(0);
        let total = self.room.total.unwrap_or(u64::MAX);
        snowglob_base_sched::split::budget(total, self.room.reserve, heap, beyond, held, self.cap)
    }
    fn split_tasks(&self, views: &[View]) {
        let _guard = lock(&self.task_lock);
        for v in views {
            let pending = v.task_pending.load(Relaxed);
            // Both of one report: threads that route read the link too, and whoever stores what it says holds the sign-ins.
            let (heard, ack) = {
                let _whole = lock(&v.logins);
                (v.task_heard.load(Relaxed), v.task_ack.load(Relaxed))
            };
            // A report from before the worker read the share names an older one, and says nothing about this one.
            if pending == 0 || heard != v.task_sent.load(Relaxed) {
                continue;
            }
            // Taken, or refused: then it has what it had.
            if ack == pending {
                v.task_given.store(pending, Relaxed);
            }
            v.task_pending.store(0, Relaxed);
        }
        let budget = task_budget(self.tasks, views.len());
        let needed: Vec<u64> = views.iter().map(|v| task_need(v).max(TASK_FLOOR).min(budget)).collect();
        let wanted = snowglob_base_sched::split::reserving(budget, &needed, budget, TASK_GROW);
        let mut reserved = views.iter().map(task_reserved).fold(0, u64::saturating_add);
        for (v, &wanted) in views.iter().zip(&wanted) {
            if v.task_pending.load(Relaxed) != 0 {
                continue;
            }
            let given = v.task_given.load(Relaxed);
            let mut target = wanted;
            if target > given {
                target = given.saturating_add(budget.saturating_sub(reserved)).min(target);
            }
            let seq = v.task_sent.load(Relaxed) + 1;
            if target == given || !send_frame(v, &numbered(TASKS, target, seq)) {
                continue;
            }
            v.task_sent.store(seq, Relaxed);
            v.task_pending.store(target, Relaxed);
            if target > given {
                reserved = reserved.saturating_add(target - given);
            }
        }
    }

    /// Give each worker its part of the host.
    fn split(&self) {
        if no_split() {
            return;
        }
        self.room.look_host();
        // Look at every worker on its own slot, and clear the slot of one that is gone: the link and
        // the status file stay open otherwise until the tenant comes back, which may never happen.
        // Every dead worker keeps three descriptors that everybody else needs. The locks are taken
        // in the order of `give` (the worker before the view), one slot at a time. A slot whose worker `give` holds (it may wait
        // for a start for seconds) is left for the next split, and only the link is dropped: when the worker started and how
        // many ended so stay, for `give`'s pause.
        {
            let slots: Vec<Arc<Slot>> = lock(&self.workers).values().cloned().collect();
            for slot in slots {
                let mut w = match slot.w.try_lock() {
                    Ok(w) => w,
                    Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
                    Err(std::sync::TryLockError::WouldBlock) => continue,
                };
                let mut view = lock(&slot.view);
                let Some(v) = view.as_ref() else { continue };
                if !v.gone.load(Relaxed) && !hear(v, self.cap) {
                    continue;
                }
                v.gone.store(true, Relaxed);
                *view = None;
                if let Some(x) = &mut *w {
                    x.link = None;
                }
            }
        }
        let views = self.views(None);
        let held: Vec<u64> = views.iter().map(|v| v.worth(self.cap)).collect();
        views.iter().zip(&held).for_each(|(v, &h)| v.held.store(h, Relaxed));
        let (budget, floor) = (self.budget(&held), self.floor());
        for (v, l) in views.iter().zip(snowglob_base_sched::split::limits(budget, &held, self.cap, GROW, floor)) {
            v.given.store(l, Relaxed);
            send_frame(v, &frame(LIMIT, l));
        }
        self.split_tasks(&views);
    }
    /// Hand a connection to the tenant's worker. `start` one if there is none; otherwise the answer is whether there was one.
    fn give(&self, tenant: &str, s: &TcpStream, start: bool) -> io::Result<bool> {
        let slot = lock(&self.workers).entry(tenant.into()).or_default().clone();
        let mut w = lock(&slot.w);
        let mut row = 0;
        if let Some(x) = &mut *w {
            // Fails once the worker is gone: nobody else has the other end.
            if x.link.as_ref().is_some_and(|l| send(l, &frame(CONNECTION, 0), Some(s.as_raw_fd())).is_ok()) {
                return Ok(true);
            }
        }
        if !start {
            return Ok(false);
        }
        if let Some(x) = &mut *w {
            // Each start costs a recovery and lines in the log, and a guest may be the reason.
            let pause = Duration::from_secs(1 << x.row.min(5));
            if x.started.elapsed() < pause {
                return Err(io::Error::other("the worker keeps failing"));
            }
            row = if x.started.elapsed() < Duration::from_secs(120) { x.row + 1 } else { 0 };
            say!(tenant, "worker", "snowglob: worker of tenant {tenant} ended; starting another");
        }
        *w = None;
        // Whether one more fits is asked with its start, one at a time: else two tenants that come at once both fit in room for one.
        // The control of a test (PK_LATESTART=1): asked first, as before.
        let starter = (!late_start()).then(|| lock(&self.starter));
        // What the last one held is free once it is gone, and the reader of its link says so.
        let views = self.views(Some(tenant));
        let held: Vec<u64> = views.iter().map(|v| v.held.load(Relaxed)).collect();
        let (budget, floor) = (self.budget(&held), self.floor());
        if !no_split() && !snowglob_base_sched::split::admits(budget, views.len(), floor) {
            let n = views.len();
            return Err(io::Error::new(
                io::ErrorKind::OutOfMemory,
                format!(
                    "the server is short of memory for another tenant: {} MiB for {n} and this one, which needs {} MiB",
                    budget >> 10,
                    floor >> 10
                ),
            ));
        }
        let starter = starter.unwrap_or_else(|| lock(&self.starter));
        let x = w.insert(Worker { row, ..self.start(starter, tenant, &slot)? });
        let link = x.link.as_ref().expect("a worker just started has its link");
        send(link, &frame(CONNECTION, 0), Some(s.as_raw_fd())).map(|()| true)
    }
    /// The key that this cookie was made with, if it counts by the word of the tenant's worker, one that runs. A worker says so before it
    /// gives the cookie out, and that it is over before it answers the sign-out: so what it has sent until now is read first.
    fn signed_in(&self, tenant: &str, cookie: &str) -> Option<[u8; 32]> {
        let slot = lock(&self.workers).get(tenant)?.clone();
        let v = lock(&slot.view).clone()?;
        let mut logins = lock(&v.logins);
        for _ in 0..CATCH_UP {
            if !hear_some(&v, &mut logins, self.cap).1 {
                break;
            }
        }
        logins.get(&sha256(cookie.as_bytes())).copied()
    }
    fn route(&self, s: TcpStream) {
        self.tenants.route(s, |t, c| self.signed_in(t, c), |t, s, start| self.give(t, s, start));
    }
}

#[repr(C, align(8))]
struct Control([u8; 32]);

pub(crate) fn send(to: &UnixStream, bytes: &[u8], fd: Option<i32>) -> io::Result<()> {
    let mut c = Control([0; 32]);
    let mut iov = libc::iovec { iov_base: bytes.as_ptr().cast_mut().cast(), iov_len: bytes.len() };
    // SAFETY: the message only refers to locals, and the control buffer holds one descriptor.
    unsafe {
        let mut m: libc::msghdr = std::mem::zeroed();
        (m.msg_iov, m.msg_iovlen) = (&mut iov, 1);
        if let Some(fd) = fd {
            (m.msg_control, m.msg_controllen) = (c.0.as_mut_ptr().cast(), libc::CMSG_SPACE(4) as _);
            let h = libc::CMSG_FIRSTHDR(&m);
            ((*h).cmsg_level, (*h).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
            (*h).cmsg_len = libc::CMSG_LEN(4) as _;
            libc::CMSG_DATA(h).cast::<i32>().write_unaligned(fd);
        }
        // A link with a time limit is not taken up again after a signal, which says nothing of the other side. Nothing was sent then.
        loop {
            match libc::sendmsg(to.as_raw_fd(), &m, libc::MSG_NOSIGNAL) {
                n if n == bytes.len() as isize => return Ok(()),
                n if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) => continue,
                n if n < 0 => return Err(io::Error::last_os_error()),
                _ => return Err(io::Error::other("a message was sent in part")),
            }
        }
    }
}
/// The next message and the descriptor that came with it, if it was one; `None` when the other side is gone.
pub(crate) fn recv(from: &UnixStream, b: &mut [u8]) -> Option<(usize, Option<OwnedFd>)> {
    loop {
        let mut c = Control([0; 32]);
        let mut iov = libc::iovec { iov_base: b.as_mut_ptr().cast(), iov_len: b.len() };
        // SAFETY: as in `send`; a received descriptor is new and owned by us.
        unsafe {
            let mut m: libc::msghdr = std::mem::zeroed();
            (m.msg_iov, m.msg_iovlen) = (&mut iov, 1);
            (m.msg_control, m.msg_controllen) = (c.0.as_mut_ptr().cast(), 32);
            let n = libc::recvmsg(from.as_raw_fd(), &mut m, libc::MSG_CMSG_CLOEXEC);
            if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if n <= 0 {
                return None;
            }
            let mut all = vec![];
            let mut h = libc::CMSG_FIRSTHDR(&m);
            while !h.is_null() {
                if ((*h).cmsg_level, (*h).cmsg_type) == (libc::SOL_SOCKET, libc::SCM_RIGHTS) {
                    let n = ((*h).cmsg_len as usize - libc::CMSG_LEN(0) as usize) / 4;
                    let at = libc::CMSG_DATA(h).cast::<i32>();
                    all.extend((0..n).map(|i| OwnedFd::from_raw_fd(at.add(i).read_unaligned())));
                }
                h = libc::CMSG_NXTHDR(&m, h);
            }
            // Nobody who keeps to what was agreed sends two. What has no room here, the kernel closes, and then none is taken.
            let cut = m.msg_flags & libc::MSG_CTRUNC != 0;
            let fd = all.pop().filter(|_| all.is_empty() && !cut);
            return Some((n as usize, fd));
        }
    }
}
/// What comes from the front.
pub enum FromFront {
    Connection(Foreign<TcpStream>),
    Limit(u64),
    /// A share, and its number.
    Tasks(u64, u64),
}
/// The next message from the front; `None` when the front is gone. What is not whole yet waits in `part`.
pub fn recv_link(link: &UnixStream, part: &mut (Vec<u8>, Option<OwnedFd>)) -> Option<FromFront> {
    loop {
        let mut b = [0; FRAME];
        let (n, fd) = recv(link, &mut b[..FRAME - part.0.len()])?;
        part.0.extend_from_slice(&b[..n]);
        part.1 = fd.or(part.1.take());
        if part.0.len() < FRAME {
            continue;
        }
        let (f, fd) = (std::mem::take(&mut part.0), part.1.take());
        let (n, seq) = (u64::from_le_bytes(f[1..9].try_into().unwrap()), u64::from_le_bytes(f[9..].try_into().unwrap()));
        match (f[0], fd) {
            (CONNECTION, Some(fd)) => return Some(FromFront::Connection(Foreign::new(fd.into()))),
            (LIMIT, None) => return Some(FromFront::Limit(n)),
            (TASKS, None) => return Some(FromFront::Tasks(n, seq)),
            _ => {}
        }
    }
}
/// In a worker: where it tells the front who signs in and out.
pub struct ToFront(UnixStream);
impl ToFront {
    /// The front reads every `ROUND`, so that the link is full for no longer. If it is, nobody waits for more than a second.
    pub fn new(link: &UnixStream) -> io::Result<ToFront> {
        link.set_write_timeout(Some(Duration::from_secs(1)))?;
        Ok(ToFront(link.try_clone()?))
    }
    /// Whether the front will know of this cookie, by its SHA-256, and the key it was made with, by that of the key.
    pub fn signed_in(&self, cookie: &[u8; 32], key: &[u8; 32]) -> bool {
        say_word(&self.0, &word_frame(SIGNED_IN, cookie, key), 0) == REPORT as isize
    }
    pub fn signed_out(&self, cookie: &[u8; 32]) -> bool {
        say_word(&self.0, &word_frame(SIGNED_OUT, cookie, &[0; 32]), 0) == REPORT as isize
    }
}
/// One message to the front, whole or not at all: the kernel keeps so few bytes together.
fn say_word(link: &UnixStream, b: &[u8; REPORT], flags: i32) -> isize {
    loop {
        // SAFETY: a valid descriptor and buffer.
        let n = unsafe { libc::send(link.as_raw_fd(), b.as_ptr().cast(), REPORT, flags | libc::MSG_NOSIGNAL) };
        if n >= 0 || io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return n;
        }
    }
}
/// Tell the front what this worker holds, every round, until it is gone.
pub fn tell(link: UnixStream, report: impl Fn() -> Report) {
    loop {
        // Not to wait for the front: it reads the next.
        let n = say_word(&link, &report_frame(&report()), libc::MSG_DONTWAIT);
        if n > 0 && n != REPORT as isize || n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EPIPE) {
            return;
        }
        std::thread::sleep(ROUND);
    }
}

pub(crate) fn confine_starter(root: &Path, network: Option<&Path>, lax: bool) -> io::Result<()> {
    let run = ourselves();
    let run: Vec<&Path> = run.iter().map(|p| &**p).collect();
    // Brokers read their rules under what the starter may do.
    let more: Vec<&Path> = network.into_iter().collect();
    crate::serve::restrict(crate::sandbox::Role::Starter, &[root], &more, &run, lax)
}
/// What is needed to start this program again.
pub(crate) fn ourselves() -> Vec<PathBuf> {
    // Servers, their helpers and brokers are all this program. The kernel starts it with the help of the C library's loader.
    // Either file may have been replaced since we started. The loader is found by its name, so the new one counts, which the kernel
    // shows as the name of the old with a remark. We ourselves are started as /proc/self/exe, which is the old one, whatever has its name.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap_or_default();
    let loader = maps.lines().filter_map(|l| l.find('/').map(|i| Path::new(l[i..].trim_end_matches(" (deleted)"))));
    let loader = loader.filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("ld-") || n.starts_with("ld.")));
    [Path::new("/proc/self/exe")].into_iter().chain(loader).map(PathBuf::from).collect()
}
pub(crate) fn confine_front(root: &Path, lax: bool) -> io::Result<()> {
    // Its servers are older, so it can't end them: it has no call for that anyway.
    let _ = crate::sandbox::only_our_own()?;
    // It looks for keys there and writes nothing. Only there: a tenant's keys are apart from its data (`keys_of`).
    // The control of a test (PK_FRONTDATA=1): the whole of the tenants' directories, data and all, as before.
    let keys = match snowglob_flake::switch("PK_FRONTDATA").is_ok() {
        true => root.join("tenants"),
        false => snowglob_base_edge::front::keys_dir(root),
    };
    crate::serve::restrict(crate::sandbox::Role::Front, &[], &[&keys], &[], lax)
}

/// The number after `name` among the arguments for workers.
fn memory_arg(args: &[String], name: &str) -> Option<u64> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)?.parse().ok())
}
/// The proxies of `--proxy` among the arguments for workers, as main.rs reads them for each worker: it has refused a list that isn't one.
fn proxies(args: &[String]) -> Vec<std::net::IpAddr> {
    let list = args.iter().position(|a| a == "--proxy").and_then(|i| args.get(i + 1));
    list.map_or(vec![], |l| l.split(',').filter_map(|a| a.trim().parse().ok()).collect())
}
/// Accept connections and distribute them until a termination signal. `args` go to every worker.
/// `network` is where the rules for the outside are. `sandbox` says whether to go on without Landlock; `None` turns the whole sandbox off.
pub fn run(
    root: PathBuf,
    listen: std::net::SocketAddr,
    max_conns: usize,
    mut args: Vec<String>,
    sandbox: Option<bool>,
    network: Option<PathBuf>,
) -> io::Result<()> {
    crate::serve::prepare();
    // The real confinement below reports a policy error; this probe only chooses the older-kernel warning.
    if sandbox.is_some() && !crate::check::signals_stay_at_home().unwrap_or(false) {
        eprintln!("snowglob: {}", crate::check::NO_SCOPE);
    }
    std::fs::create_dir_all(root.join("tenants"))?;
    // Keys that an older version kept beside a tenant's data go apart from it, while we may still read and write both.
    std::fs::create_dir_all(snowglob_base_edge::front::keys_dir(&root))?;
    // The keys of a tenant that was taken away go with it, before anybody may make one of the same name.
    snowglob_base_edge::front::sweep_keys(&root);
    for e in std::fs::read_dir(root.join("tenants"))?.flatten() {
        if let Some(t) = e.file_name().to_str().filter(|t| snowglob_base_edge::api::valid_name(t)) {
            // One tenant's files keep nobody else from being served.
            if let Err(e) = snowglob_base_edge::front::move_keys(&tenant_dir(&root, t), t) {
                say!(t, "keys", "snowglob: tenant {t}: its key file stays where it was: {e}");
            }
        }
    }
    // Workers must know the port, so that no rule opens it to guests.
    let l = crate::serve::listen(listen)?;
    args.extend(["--listen".into(), l.local_addr()?.to_string()]);
    let (ours, theirs) = UnixStream::pair()?;
    let seal = random::<32>();
    snowglob_dome::sandbox::before_fork()?;
    // SAFETY: no other thread runs yet, so the child may do anything that we may.
    match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            drop((ours, l));
            // If the host runs out of memory in spite of all limits, Linux ends the largest process of a tenant, not the front, without
            // which nobody is served. All that we start inherits this. Without /proc it is as it was.
            let _ = std::fs::write("/proc/self/oom_score_adj", "500");
            let ok = sandbox.is_none_or(|lax| confine_starter(&root, network.as_deref(), lax).is_ok());
            if ok {
                starter(theirs, &root, &args, &seal, network.as_deref());
            }
            std::process::exit(!ok as i32);
        }
        _ => drop(theirs),
    }
    // What it reads of the host is opened before it may open nothing.
    let room = snowglob_base_sched::room::Room::new(memory_arg(&args, "--memory-reserve-mib"));
    let tasks = snowglob_flurry::host::task_limit()
        .map(|(n, _)| n.max(1))
        .ok_or_else(|| io::Error::other("the limit of threads can't be read, so --multi can't split it among tenants"))?;
    // As main.rs gives each worker.
    let cap = memory_arg(&args, "--tenant-mib").map_or(room.total.map_or(u64::MAX, |t| t / 2).min(8 << 20), |m| m.saturating_mul(1 << 10));
    if let Some(lax) = sandbox {
        // Resolve backtrace symbols before the walls go up: after them, opening /proc/self/exe is refused,
        // and a panic would print no frames. The control of a test (SNOWGLOB_NO_PRIME=1) skips this.
        if snowglob_flake::switch("SNOWGLOB_NO_PRIME").is_err() {
            snowglob_glint::prime_backtrace();
        }
        confine_front(&root, lax)?;
    } else {
        crate::serve::reap_children();
    }
    snowglob_glint::hook();
    let watched = ours.try_clone()?;
    // Whoever comes first shouldn't wait for this, nor be told that a good key is none because somebody else is at it.
    // Behind the proxies of `--proxy` the client is who they say.
    let tenants = Tenants::new(root, seal).trusting(proxies(&args));
    tenants.sweep();
    let f = Arc::new(Front { tenants, workers: Mutex::default(), starter: Mutex::new(ours), room, cap, tasks, task_lock: Mutex::new(()) });
    let h = f.clone();
    std::thread::Builder::new().name("split".into()).spawn(move || loop {
        h.split();
        std::thread::sleep(ROUND);
    })?;
    static ENDING: AtomicBool = AtomicBool::new(false);
    std::thread::Builder::new().name("starter".into()).spawn(move || {
        let mut p = libc::pollfd { fd: watched.as_raw_fd(), events: 0, revents: 0 };
        // SAFETY: one valid entry. Without events it reports only that the other side is gone.
        while unsafe { libc::poll(&mut p, 1, -1) } < 1 {}
        if !ENDING.load(SeqCst) {
            // We cannot start another. Whoever started us can.
            eprintln!("snowglob: the process that starts workers is gone; ending");
            std::process::exit(70);
        }
    })?;
    // The first tenant's worker prints the first-run keys and answers requests without a key.
    let local = Arc::new(Slot::default());
    *lock(&local.w) = Some(f.start(lock(&f.starter), "local", &local)?);
    lock(&f.workers).insert("local".into(), local);
    println!("listening on http://{}", l.local_addr()?);
    let g = f.clone();
    // The rest is for links to workers, key files and accepting itself.
    let files = crate::serve::files();
    let pool = Pool::new(max_conns.min(files / 4).max(1), files / 2, crate::sandbox::route_thread, move |c, strict| {
        g.route(c.s.open(strict));
        None
    })?;
    std::thread::Builder::new().name("accept".into()).spawn(move || pool.accept(l))?;
    while !crate::serve::terminated(Duration::from_secs(5)) {
        snowglob_glint::tick();
    }
    snowglob_glint::flush();
    ENDING.store(true, SeqCst);
    let s = lock(&f.starter);
    s.shutdown(std::net::Shutdown::Write)?;
    // It ends when all workers have.
    while recv(&s, &mut [0; 256]).is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn words(memory: u64, needed: u64, seq: u64, share: u64) -> [u8; REPORT] {
        report_frame(&Report { memory, needed, seq, share })
    }
    use std::io::Read;
    /// The front takes the word of the same proxies on the client's address as each worker does.
    #[test]
    fn the_front_trusts_the_proxies_of_the_workers() {
        let args = |a: &[&str]| a.iter().map(|a| a.to_string()).collect::<Vec<_>>();
        assert_eq!(proxies(&args(&["--rps", "5"])), Vec::<std::net::IpAddr>::new());
        let p = proxies(&args(&["--console", "--proxy", "10.0.0.1, ::1", "--public-url", "https://x"]));
        assert_eq!(p, ["10.0.0.1".parse::<std::net::IpAddr>().unwrap(), "::1".parse().unwrap()]);
    }
    /// Who sends more than agreed may be taken over, and each one kept is one less for everybody.
    #[test]
    fn of_several_descriptors_none_is_kept() {
        let (a, b) = UnixStream::pair().unwrap();
        // One end each of pairs of their own: the other end sees when the last copy is closed.
        let pairs: Vec<_> = (0..4).map(|_| UnixStream::pair().unwrap()).collect();
        let fds: Vec<i32> = pairs.iter().map(|p| p.0.as_raw_fd()).collect();
        for n in 1..=4u32 {
            let mut c = Control([0; 32]);
            let mut byte = [7u8];
            let mut iov = libc::iovec { iov_base: byte.as_mut_ptr().cast(), iov_len: 1 };
            // SAFETY: the message only refers to locals, and the control buffer has room for four descriptors.
            unsafe {
                let mut m: libc::msghdr = std::mem::zeroed();
                (m.msg_iov, m.msg_iovlen) = (&mut iov, 1);
                (m.msg_control, m.msg_controllen) = (c.0.as_mut_ptr().cast(), libc::CMSG_SPACE(4 * n) as _);
                let h = libc::CMSG_FIRSTHDR(&m);
                ((*h).cmsg_level, (*h).cmsg_type) = (libc::SOL_SOCKET, libc::SCM_RIGHTS);
                (*h).cmsg_len = libc::CMSG_LEN(4 * n) as _;
                std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(h).cast(), n as usize);
                assert_eq!(libc::sendmsg(a.as_raw_fd(), &m, 0), 1);
            }
            let (got, fd) = recv(&b, &mut [0; 8]).unwrap();
            assert_eq!((got, fd.is_some()), (1, n == 1), "{n} descriptors");
        }
        for (ours, theirs) in pairs {
            drop(ours);
            theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            assert_eq!((&theirs).read(&mut [0]).unwrap(), 0, "somebody still has it");
        }
    }
    /// What a worker writes to the front is hostile: a number beyond its limit is clamped, a descriptor that comes with it is never
    /// taken, a flood is read no further than `HEARD` a round and costs one call, and once it is gone it holds nothing.
    #[test]
    fn what_a_worker_says_is_clamped_and_takes_nothing_of_the_front() {
        let (v, worker) = task_view(0, 0);
        (&worker).write_all(&words(u64::MAX, 77, 888, 999)).unwrap();
        hear(&v, 1000);
        assert_eq!(four(&v).map(|n| n.load(Relaxed)), [1000, 77, 888, 999]);
        // A report that brings a descriptor along: the numbers count, the descriptor is closed by the kernel, so that the other end
        // of its pair sees that nobody has it any more.
        let (ours, theirs) = UnixStream::pair().unwrap();
        send(&worker, &words(7, 8, 9, 10), Some(ours.as_raw_fd())).unwrap();
        drop(ours);
        hear(&v, 1000);
        assert_eq!(four(&v).map(|n| n.load(Relaxed)), [7, 8, 9, 10]);
        theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!((&theirs).read(&mut [0]).unwrap(), 0, "the front kept the descriptor");
        // A flood, more than `HEARD` at once: one round reads no more than that, takes the last whole report of it, and comes back at
        // once; the next goes on where it stopped.
        let flood: Vec<u8> = (1..=1000u64).flat_map(|n| words(n, n + 1, n + 2, n + 3)).collect();
        (&worker).write_all(&flood).unwrap();
        let t = Instant::now();
        hear(&v, u64::MAX);
        let first = v.said.load(Relaxed);
        assert!((1..=(HEARD / REPORT) as u64).contains(&first) && t.elapsed() < Duration::from_millis(100), "{first} {:?}", t.elapsed());
        assert_eq!(four(&v).map(|n| n.load(Relaxed)), [first, first + 1, first + 2, first + 3]);
        hear(&v, u64::MAX);
        let next = v.said.load(Relaxed);
        assert!(next > first && next <= first + (HEARD / REPORT) as u64, "{first} {next}");
        // Nothing new: the last word stays. Gone: it holds nothing.
        let (v, worker) = task_view(0, 0);
        v.said.store(5, Relaxed);
        hear(&v, 1000);
        assert_eq!(v.said.load(Relaxed), 5);
        assert!(!hear(&v, 1000), "there, saying nothing new");
        drop(worker);
        assert!(hear(&v, 1000), "gone");
        assert_eq!(four(&v).map(|n| n.load(Relaxed)), [0; 4]);
    }
    /// A worker that ends before it read all the front sent it is gone all the same: Linux then says ECONNRESET rather than nothing.
    /// Taken for one that is there and quiet, it would be counted at its last word for good, and others would get less room for it.
    #[test]
    fn a_worker_that_ends_with_messages_unread_is_gone() {
        let (v, worker) = task_view(0, 0);
        (&worker).write_all(&words(1 << 20, 0, 0, 0)).unwrap();
        (&*v.tell).write_all(&frame(LIMIT, 1)).unwrap();
        drop(worker);
        // Its last word first, at the next round that it is gone.
        let gone = hear(&v, u64::MAX) || hear(&v, u64::MAX);
        assert!(gone && v.said.load(Relaxed) == 0, "gone: {gone}, holds {}", v.said.load(Relaxed));
    }
    fn four(v: &View) -> [&AtomicU64; 4] {
        [&v.said, &v.task_needed, &v.task_heard, &v.task_ack]
    }
    /// What a worker says of sign-ins counts in the order it was sent, also between reports, for its own tenant alone and only while its link
    /// is there. It is hostile: of more sign-ins than one tenant may have the front remembers none, and words that it doesn't know are passed over.
    #[test]
    fn what_a_worker_says_of_sign_ins_is_counted_and_bounded() {
        let f = task_front(4000);
        let (v, worker) = task_view(512, TASK_FLOOR);
        let slot = Arc::new(Slot::default());
        *lock(&slot.view) = Some(v.clone());
        lock(&f.workers).insert("t".into(), slot);
        lock(&f.workers).insert("other".into(), Arc::default());
        let to = ToFront::new(&worker).unwrap();
        let (one, two, key) = (sha256(b"one"), sha256(b"two"), [7; 32]);
        assert_eq!(f.signed_in("t", "one"), None, "nobody has signed in");
        assert!(to.signed_in(&one, &key) && to.signed_in(&two, &key));
        (&worker).write_all(&words(3, 4, 5, 6)).unwrap();
        (&worker).write_all(&word_frame(u64::MAX, &one, &key)).unwrap();
        assert_eq!((f.signed_in("t", "one"), f.signed_in("t", "two"), f.signed_in("t", "three")), (Some(key), Some(key), None));
        assert_eq!((f.signed_in("other", "one"), f.signed_in("nobody", "one")), (None, None), "another tenant's");
        assert_eq!(four(&v).map(|n| n.load(Relaxed)), [3, 4, 5, 6], "the report between them");
        assert!(to.signed_out(&one));
        assert_eq!((f.signed_in("t", "one"), f.signed_in("t", "two")), (None, Some(key)), "signed out");
        // More than one reading takes: the last word counts all the same.
        for _ in 0..100 {
            assert!(to.signed_out(&two) && to.signed_in(&two, &key));
        }
        assert!(to.signed_out(&two));
        assert_eq!(f.signed_in("t", "two"), None);
        for i in 0..SIGNED_IN_MAX as u32 + 100 {
            assert!(to.signed_in(&sha256(&i.to_le_bytes()), &key));
            if i % 64 == 0 {
                hear(&v, u64::MAX);
            }
        }
        while lock(&v.logins).len() < SIGNED_IN_MAX {
            assert!(!hear(&v, u64::MAX));
        }
        assert!(!hear(&v, u64::MAX) && !hear(&v, u64::MAX));
        assert_eq!(lock(&v.logins).len(), SIGNED_IN_MAX);
        assert_eq!(f.signed_in("t", "one"), None);
        // Its end is the end of all its sign-ins: both copies of its side of the link are closed.
        lock(&v.logins).insert(one, key);
        assert_eq!(f.signed_in("t", "one"), Some(key));
        drop((to, worker));
        assert_eq!(f.signed_in("t", "one"), None, "the worker is gone");
    }
    /// A worker that is there and says it holds nothing is still taken at no less than what Linux shows of it, as `split::worth` has
    /// it, and gets a limit like any other. What Linux shows is read once, and the front reads that same text from a file: this
    /// process' memory changes between two reads while other tests run (on a runner 9484 KiB, then 9404, 30 December 2026).
    #[test]
    fn review3_a_worker_that_says_nothing_is_taken_at_what_linux_shows() {
        let (front, worker) = UnixStream::pair().unwrap();
        (&worker).write_all(&words(0, TASK_FLOOR, 0, 512)).unwrap();
        let own = std::fs::read_to_string("/proc/self/status").unwrap();
        let measured = snowglob_base_sched::split::measured(&own).unwrap();
        assert!(measured > 0, "Linux shows memory of this process");
        let root = std::env::temp_dir().join(format!("snowglob-review3-says-nothing-{}", std::process::id()));
        let shown = root.with_extension("status");
        std::fs::write(&shown, &own).unwrap();
        let f = Front {
            tenants: Tenants::new(root, [0; 32]),
            workers: Mutex::default(),
            starter: Mutex::new(UnixStream::pair().unwrap().0),
            room: snowglob_base_sched::room::Room::new(None),
            cap: 1 << 30,
            tasks: 1024,
            task_lock: Mutex::new(()),
        };
        let status = Some(Arc::new(std::fs::File::open(&shown).unwrap()));
        std::fs::remove_file(&shown).unwrap();
        let (said, held, given) = (Arc::new(AtomicU64::new(FLOOR)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(u64::MAX)));
        let v = View {
            said,
            tell: Arc::new(front),
            since: Instant::now(),
            status,
            given,
            held,
            task_needed: Arc::new(AtomicU64::new(TASK_FLOOR)),
            task_ack: Arc::new(AtomicU64::new(512)),
            task_heard: Arc::default(),
            task_sent: Arc::default(),
            task_given: Arc::new(AtomicU64::new(512)),
            task_pending: Arc::new(AtomicU64::new(0)),
            logins: Arc::default(),
            gone: Arc::default(),
        };
        let slot = Arc::new(Slot::default());
        *lock(&slot.view) = Some(v.clone());
        lock(&f.workers).insert("t".into(), slot);
        f.split();
        let (h, g) = (v.held.load(Relaxed), v.given.load(Relaxed));
        assert!(h >= measured && g < u64::MAX, "Linux shows {measured} KiB of it; taken at {h}, given {g}");
    }
    /// A front with room for `kib` in all, whose starter answers each tenant slowly with a link, as the real one does; and the ends of
    /// those links, which say whether the front still has the other.
    fn slow_front(kib: u64) -> (Arc<Front>, std::thread::JoinHandle<Vec<UnixStream>>) {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut room = snowglob_base_sched::room::Room::new(Some(0));
        (room.total, room.reserve) = (Some(kib), 0);
        let root = std::env::temp_dir().join(format!("snowglob-front-slow-{}", std::process::id()));
        let f = Front {
            tenants: Tenants::new(root, [0; 32]),
            workers: Mutex::default(),
            starter: Mutex::new(ours),
            room,
            cap: 1 << 30,
            tasks: 1 << 20,
            task_lock: Mutex::new(()),
        };
        let starter = std::thread::spawn(move || {
            let (mut b, mut ends) = ([0; 256], vec![]);
            while recv(&theirs, &mut b).is_some() {
                // Long enough for another tenant to come while this one is started.
                std::thread::sleep(Duration::from_millis(300));
                let (link, worker) = UnixStream::pair().unwrap();
                send(&theirs, b"+", Some(link.as_raw_fd())).unwrap();
                send(&theirs, b"s", None).unwrap();
                ends.push(worker);
            }
            ends
        });
        (Arc::new(f), starter)
    }
    /// A worker with rules for the outside counts the host kernel's buffers for its connections (`SOCKETS`, 192 MiB) from its start,
    /// and so it must be given room beyond them before it said anything. It was given what one holds at least and `GROW` more, 200 MiB,
    /// and held 199 MiB when it built its template: room for an image of 5 MiB, and python:3.12-alpine failed with "image decompresses
    /// to more than allowed" (tenants_have_their_own_rules in tests/real.rs, on GitHub's runners with 4 CPUs, night run 53235206888).
    /// One without rules is taken at what one holds at least, as before.
    #[test]
    fn a_worker_with_rules_for_the_outside_has_room_beyond_its_socket_buffers() {
        let (ours, theirs) = UnixStream::pair().unwrap();
        let mut room = snowglob_base_sched::room::Room::new(Some(0));
        (room.total, room.reserve) = (Some(8 << 20), 0);
        let root = std::env::temp_dir().join(format!("snowglob-front-outside-{}", std::process::id()));
        let f = Front {
            tenants: Tenants::new(root, [0; 32]),
            workers: Mutex::default(),
            starter: Mutex::new(ours),
            room,
            cap: 8 << 20,
            tasks: 1 << 20,
            task_lock: Mutex::new(()),
        };
        // As the starter answers: the link, then the status, with the word of whether the tenant has rules for the outside.
        let starter = std::thread::spawn(move || {
            let (mut b, mut ends) = ([0; 256], vec![]);
            while let Some((n, _)) = recv(&theirs, &mut b) {
                let (link, worker) = UnixStream::pair().unwrap();
                send(&theirs, b"+", Some(link.as_raw_fd())).unwrap();
                send(&theirs, if &b[..n] == b"out" { OUTSIDE } else { b"s" }, None).unwrap();
                ends.push(worker);
            }
            ends
        });
        for t in ["out", "in"] {
            assert!(f.give(t, &connection(), true).unwrap());
        }
        f.split();
        let given = |t: &str| lock(&lock(&f.workers)[t].view).as_ref().unwrap().given.load(Relaxed);
        let holds = FLOOR + crate::hub::SOCKETS;
        assert!(given("out") >= holds + GROW, "given {} KiB, holding {holds} KiB from its start", given("out"));
        assert_eq!(given("in"), FLOOR + GROW, "one without rules");
        drop(f);
        drop(starter.join().unwrap());
    }
    fn connection() -> TcpStream {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        TcpStream::connect(l.local_addr().unwrap()).unwrap()
    }

    fn task_view(given: u64, needed: u64) -> (View, UnixStream) {
        let (front, worker) = UnixStream::pair().unwrap();
        let view = View {
            said: Arc::new(AtomicU64::new(0)),
            tell: Arc::new(front),
            since: Instant::now(),
            status: None,
            given: Arc::new(AtomicU64::new(0)),
            held: Arc::new(AtomicU64::new(0)),
            task_needed: Arc::new(AtomicU64::new(needed)),
            task_ack: Arc::new(AtomicU64::new(given)),
            task_heard: Arc::default(),
            task_sent: Arc::default(),
            task_given: Arc::new(AtomicU64::new(given)),
            task_pending: Arc::new(AtomicU64::new(0)),
            logins: Arc::default(),
            gone: Arc::default(),
        };
        (view, worker)
    }

    /// The worker of `v` answers the last share sent to it, and has `share` now.
    fn answer(v: &View, share: u64) {
        v.task_ack.store(share, Relaxed);
        v.task_heard.store(v.task_sent.load(Relaxed), Relaxed);
    }

    fn task_front(total: u64) -> Front {
        let root = std::env::temp_dir().join(format!("snowglob-front-tasks-{}", std::process::id()));
        Front {
            tenants: Tenants::new(root, [0; 32]),
            workers: Mutex::default(),
            starter: Mutex::new(UnixStream::pair().unwrap().0),
            room: snowglob_base_sched::room::Room::new(Some(0)),
            cap: 1 << 30,
            tasks: total,
            task_lock: Mutex::new(()),
        }
    }

    fn sent_tasks(worker: &UnixStream) -> Option<u64> {
        worker.set_nonblocking(true).unwrap();
        let mut part = Default::default();
        match recv_link(worker, &mut part) {
            Some(FromFront::Tasks(n, _)) => Some(n),
            Some(_) => panic!("a message other than a task share"),
            None => None,
        }
    }

    /// A report is stored in parts, now also by threads that route (`signed_in`). The split must not take the half that is there for the
    /// whole: the number of a new share beside the old share reads as a refusal, and its tasks would be given to others while the worker has them.
    #[test]
    fn half_a_report_is_no_answer_to_a_share() {
        let f = task_front(4000);
        let (v, _worker) = task_view(256, 0);
        v.task_sent.store(1, Relaxed);
        v.task_pending.store(384, Relaxed);
        std::thread::scope(|s| {
            // As in `hear_some`, with all the time in the world between the two.
            let logins = lock(&v.logins);
            v.task_heard.store(1, Relaxed);
            let split = s.spawn(|| f.split_tasks(std::slice::from_ref(&v)));
            std::thread::sleep(Duration::from_millis(200));
            v.task_ack.store(384, Relaxed);
            drop(logins);
            split.join().unwrap();
        });
        assert!(task_reserved(&v) >= 384, "the worker has 384 tasks, and the front counts {}", task_reserved(&v));
    }

    #[test]
    fn a_task_share_is_freed_only_after_it_is_acknowledged() {
        let f = task_front(2000);
        let (a, a_worker) = task_view(1800, 1600);
        let (b, b_worker) = task_view(128, 128);
        let views = [a.clone(), b.clone()];
        assert_eq!(task_budget(2000, 2), 1872);
        assert_eq!(task_budget(2 * TASK_FLOOR - 1, 1), 2 * TASK_FLOOR - 1);
        assert_eq!(task_budget(3 * TASK_FLOOR, 3), 3 * TASK_FLOOR, "no reserve where the minimum fills the limit");
        assert_eq!(task_budget(3 * TASK_FLOOR, 2), 2 * TASK_FLOOR, "one minimum stays for the next tenant");
        let (growing, _) = task_view(100, 200);
        assert_eq!((task_reserved(&growing), task_need(&growing)), (100, 100), "a need counts within the share");
        growing.task_pending.store(150, Relaxed);
        assert_eq!((task_reserved(&growing), task_need(&growing)), (150, 150), "a share on its way counts as well");

        f.split_tasks(&views);
        assert_eq!(sent_tasks(&a_worker), Some(1672));
        assert_eq!(sent_tasks(&b_worker), None, "an increase may not spend an unacknowledged reduction");
        assert_eq!((a.task_given.load(Relaxed), a.task_pending.load(Relaxed)), (1800, 1672));

        a.task_needed.store(1700, Relaxed);
        answer(&a, 1800);
        f.split_tasks(&views);
        assert_eq!(sent_tasks(&a_worker), Some(1722), "the refusal is answered with a share above the new need");
        assert_eq!(sent_tasks(&b_worker), None);

        answer(&a, 1722);
        f.split_tasks(&views);
        assert_eq!(sent_tasks(&a_worker), None);
        assert_eq!(sent_tasks(&b_worker), Some(150), "the acknowledged reduction frees share for the neighbour");
        assert_eq!(a.task_given.load(Relaxed), 1722);

        f.split_tasks(&views);
        assert_eq!(sent_tasks(&a_worker), None);
        assert_eq!(sent_tasks(&b_worker), None, "a stale acknowledgement does not release an increase");
        assert_eq!(b.task_pending.load(Relaxed), 150);

        answer(&b, 150);
        f.split_tasks(&views);
        assert_eq!(sent_tasks(&a_worker), None);
        assert_eq!(sent_tasks(&b_worker), None);
        let reserved = views.iter().map(task_reserved).fold(0, u64::saturating_add);
        assert_eq!((reserved, f.tasks - reserved), (1872, TASK_FLOOR));
    }

    /// A report written before the worker read a reduction looks like a refusal: the share it names is the one it had. Taken for one, the
    /// front sent the next share while the worker took the first, never heard an answer it knew, and kept the larger share reserved for good.
    /// The worker here goes by its own rule (`serve::task_share`) and its reports go over the link.
    #[test]
    fn a_report_that_crosses_a_reduction_is_no_answer_to_it() {
        let f = task_front(4000);
        let (v, worker) = task_view(1800, 1500);
        let views = [v.clone()];
        let (mut share, mut seq) = (1800, 0);
        let round = |need, share, seq| {
            (&worker).write_all(&words(0, need, seq, share)).unwrap();
            assert!(!hear(&v, 0));
            f.split_tasks(&views);
        };
        let take = |need, share: &mut u64, seq: &mut u64| {
            worker.set_nonblocking(true).unwrap();
            let got = recv_link(&worker, &mut Default::default());
            if let Some(FromFront::Tasks(n, s)) = &got {
                (*share, *seq) = (crate::serve::task_share(*share, need, *n), *s);
            }
            got.is_some()
        };
        f.split_tasks(&views);
        // Written before the worker reads the reduction to 1628.
        round(1400, share, seq);
        assert!(take(1400, &mut share, &mut seq));
        assert_eq!((share, v.task_pending.load(Relaxed)), (1628, 1628), "the reduction still waits for its answer");
        assert!(!take(1400, &mut share, &mut seq), "another share was sent before the first was answered");
        // The next is refused, since the need has risen by then.
        round(1400, share, seq);
        assert!(take(1600, &mut share, &mut seq));
        assert_eq!((share, v.task_given.load(Relaxed), v.task_pending.load(Relaxed)), (1628, 1628, 1528));
        for need in [1600, 0] {
            for _ in 0..20 {
                round(need, share, seq);
                take(need, &mut share, &mut seq);
            }
        }
        let (given, pending) = (v.task_given.load(Relaxed), v.task_pending.load(Relaxed));
        assert_eq!((share, given, pending), (TASK_FLOOR + TASK_GROW, TASK_FLOOR + TASK_GROW, 0), "an idle worker's share came back");
    }

    /// Whatever need a worker reports, it counts within its share: the others grow, and a new tenant finds its minimum.
    #[test]
    fn a_reported_need_counts_within_the_share() {
        let f = task_front(4096);
        let (a, a_worker) = task_view(256, 0);
        let (b, b_worker) = task_view(256, 300);
        (&a_worker).write_all(&words(0, u64::MAX, 0, 256)).unwrap();
        assert!(!hear(&a, 0));
        let views = [a, b];
        f.split_tasks(&views);
        assert_eq!((sent_tasks(&a_worker), sent_tasks(&b_worker)), (Some(384), Some(384)), "each grows by one allowance");
        for _ in 0..100 {
            for v in &views {
                if v.task_pending.load(Relaxed) != 0 {
                    answer(v, v.task_pending.load(Relaxed));
                }
            }
            f.split_tasks(&views);
            for w in [&a_worker, &b_worker] {
                sent_tasks(w);
            }
            let reserved = views.iter().map(task_reserved).fold(0, u64::saturating_add);
            assert!(f.tasks - reserved >= TASK_FLOOR, "{reserved} of {} reserved", f.tasks);
            assert!(task_reserved(&views[1]) >= 300, "the neighbour keeps what it needs");
        }
    }

    #[test]
    fn a_new_tenant_waits_for_a_task_share() {
        let (mut f, starter) = slow_front(1 << 30);
        Arc::get_mut(&mut f).unwrap().tasks = 2 * TASK_FLOOR;
        assert!(f.give("a", &connection(), true).unwrap());
        let second = f.give("b", &connection(), true);
        assert!(second.is_err(), "the second tenant got a share: {second:?}");
        assert!(second.unwrap_err().to_string().contains("short of threads"), "the refusal says why");
        drop(f);
        assert_eq!(starter.join().unwrap().len(), 1, "a tenant refused for tasks is not spawned");
    }

    #[test]
    fn a_start_reserves_only_its_pending_task_share() {
        let (mut f, starter) = slow_front(1 << 30);
        Arc::get_mut(&mut f).unwrap().tasks = 4 * TASK_FLOOR;
        assert!(f.give("a", &connection(), true).unwrap());
        let slot = lock(&f.workers)["a"].clone();
        let view = lock(&slot.view).clone().unwrap();
        assert_eq!(task_reserved(&view), 2 * TASK_FLOOR, "only the pending share is reserved before the first answer");

        f.split_tasks(&f.views(None));
        assert_eq!(task_reserved(&view), 2 * TASK_FLOOR, "a stale answer does not release the pending share");
        assert_eq!(view.task_pending.load(Relaxed), 2 * TASK_FLOOR);
        assert!(f.give("b", &connection(), true).unwrap(), "the unallocated remainder admits the next tenant");
        drop(f);
        assert_eq!(starter.join().unwrap().len(), 2);
    }

    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn the_control_gives_a_new_tenant_the_whole_task_limit() {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "front::tests::a_new_tenant_waits_for_a_task_share", "--nocapture", "--test-threads=1"]);
        let o = c.env("PK_NOSPLIT", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && said.contains("the second tenant got a share: Ok(true)"), "{said}");
    }

    /// Room for one worker is room for one, however many tenants come at once: whether one more fits is asked and answered with the
    /// start of the one admitted, before the next is asked about (rule 5).
    #[test]
    fn two_tenants_that_come_at_once_get_room_for_one_once() {
        let (f, starter) = slow_front(FLOOR + FLOOR / 2);
        let got: Vec<_> = ["a", "b"]
            .map(|t| {
                let f = f.clone();
                std::thread::spawn(move || f.give(t, &connection(), true).map_err(|e| e.kind()))
            })
            .into_iter()
            .map(|h| h.join().unwrap())
            .collect();
        let started = got.iter().filter(|r| matches!(r, Ok(true))).count();
        assert_eq!(started, 1, "room for one, and {got:?}");
        assert!(got.contains(&Err(io::ErrorKind::OutOfMemory)), "{got:?}");
        drop(f);
        assert_eq!(starter.join().unwrap().len(), 1, "workers started");
    }
    /// The control of the test above: asked before the start, as before (PK_LATESTART=1), both fit.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn tenants_that_are_admitted_before_their_start_are_noticed() {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "front::tests::two_tenants_that_come_at_once_get_room_for_one_once", "--nocapture", "--test-threads=1"]);
        let o = c.env("PK_LATESTART", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && said.contains("room for one, and [Ok(true), Ok(true)]"), "{said}");
    }
    /// A worker that is gone keeps nothing of the front's: neither the link on which it said what it holds, nor its status. Tenants
    /// come and go while the front runs, and each would keep two descriptors of the front's for good.
    #[test]
    fn a_gone_workers_descriptors_are_closed() {
        let (f, starter) = slow_front(1 << 30);
        assert!(f.give("a", &connection(), true).unwrap());
        let slot = lock(&f.workers)["a"].clone();
        let tell = lock(&slot.view).as_ref().unwrap().tell.clone();
        assert_eq!(Arc::strong_count(&tell), 2, "the view's and ours");
        // The worker ends: its end of the link closes. (The starter is done when it hears no more.)
        lock(&f.starter).shutdown(std::net::Shutdown::Both).unwrap();
        drop(starter.join().unwrap());
        f.split();
        assert!(lock(&slot.view).is_none(), "the view of a gone worker is kept");
        assert_eq!(Arc::strong_count(&tell), 1, "the front keeps the link of a gone worker");
    }
    /// A signal that comes while the front waits to hand over a connection says nothing of the worker: the connection is handed over
    /// all the same, and no second worker is started. A link with a time limit is not taken up again by Linux (SA_RESTART or not).
    #[test]
    fn a_signal_while_a_connection_is_handed_over_is_not_a_gone_worker() {
        extern "C" fn nothing(_: i32) {}
        let (front, worker) = UnixStream::pair().unwrap();
        front.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
        front.set_nonblocking(true).unwrap();
        while (&front).write(&[0; 4096]).is_ok() {}
        front.set_nonblocking(false).unwrap();
        // SAFETY: a handler that does nothing, for a signal only this test sends.
        unsafe {
            let mut a: libc::sigaction = std::mem::zeroed();
            a.sa_sigaction = nothing as extern "C" fn(i32) as usize;
            a.sa_flags = libc::SA_RESTART;
            libc::sigaction(libc::SIGUSR2, &a, std::ptr::null_mut());
        }
        let c = connection();
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            // SAFETY: plain query.
            tx.send(unsafe { libc::pthread_self() }).unwrap();
            send(&front, &frame(CONNECTION, 0), Some(c.as_raw_fd()))
        });
        let t = rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        // SAFETY: a thread that is waiting in sendmsg, and our handler.
        unsafe { libc::pthread_kill(t, libc::SIGUSR2) };
        std::thread::sleep(Duration::from_millis(200));
        // The worker reads again.
        let mut b = vec![0; 1 << 20];
        worker.set_nonblocking(true).unwrap();
        while (&worker).read(&mut b).is_ok_and(|n| n > 0) {}
        assert!(h.join().unwrap().is_ok(), "a signal was taken for a gone worker");
    }
    /// Descriptors that don't all fit are none: the kernel closes those that had no room, and says so.
    #[test]
    fn of_descriptors_cut_short_none_is_taken() {
        let (a, b) = UnixStream::pair().unwrap();
        let pairs: Vec<_> = (0..6).map(|_| UnixStream::pair().unwrap()).collect();
        let fds: Vec<i32> = pairs.iter().map(|p| p.0.as_raw_fd()).collect();
        let mut c = [0u8; 64];
        let mut iov = libc::iovec { iov_base: b"x".as_ptr().cast_mut().cast(), iov_len: 1 };
        // SAFETY: as in `send`, with room for six.
        unsafe {
            let mut m: libc::msghdr = std::mem::zeroed();
            (m.msg_iov, m.msg_iovlen) = (&mut iov, 1);
            (m.msg_control, m.msg_controllen) = (c.as_mut_ptr().cast(), libc::CMSG_SPACE(24) as _);
            let h = libc::CMSG_FIRSTHDR(&m);
            ((*h).cmsg_level, (*h).cmsg_type, (*h).cmsg_len) = (libc::SOL_SOCKET, libc::SCM_RIGHTS, libc::CMSG_LEN(24) as _);
            std::ptr::copy_nonoverlapping(fds.as_ptr(), libc::CMSG_DATA(h).cast::<i32>(), 6);
            assert_eq!(libc::sendmsg(a.as_raw_fd(), &m, 0), 1);
        }
        let got = recv(&b, &mut [0; 8]).unwrap();
        assert!(got.1.is_none(), "a descriptor of six was taken");
    }
    /// A worker that ended soon after its start is not started again at once, however often the front splits the host meanwhile:
    /// each start costs a recovery, and a guest may be the reason. The split that finds it gone gives back its descriptors, and
    /// keeps when it started and how many ended so (`give`'s pause).
    #[test]
    fn a_worker_that_ended_waits_its_pause_also_after_a_split() {
        let (front, worker) = UnixStream::pair().unwrap();
        let link = front.try_clone().unwrap();
        drop(worker);
        let root = std::env::temp_dir().join(format!("snowglob-pause-split-{}", std::process::id()));
        let f = Front {
            tenants: Tenants::new(root, [0; 32]),
            workers: Mutex::default(),
            // Nobody answers: a start that is tried says so.
            starter: Mutex::new(UnixStream::pair().unwrap().0),
            room: snowglob_base_sched::room::Room::new(None),
            cap: 1 << 30,
            tasks: 1024,
            task_lock: Mutex::new(()),
        };
        let (said, held, given) = (Arc::new(AtomicU64::new(FLOOR)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(u64::MAX)));
        let v = View {
            said,
            tell: Arc::new(front),
            since: Instant::now(),
            status: None,
            given,
            held,
            task_needed: Arc::new(AtomicU64::new(TASK_FLOOR)),
            task_ack: Arc::new(AtomicU64::new(512)),
            task_heard: Arc::default(),
            task_sent: Arc::default(),
            task_given: Arc::new(AtomicU64::new(512)),
            task_pending: Arc::new(AtomicU64::new(0)),
            logins: Arc::default(),
            gone: Arc::default(),
        };
        let slot = Arc::new(Slot::default());
        *lock(&slot.view) = Some(v);
        *lock(&slot.w) = Some(Worker { link: Some(link), started: Instant::now(), row: 0 });
        lock(&f.workers).insert("t".into(), slot);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = std::net::TcpStream::connect(l.local_addr().unwrap()).unwrap();
        f.split();
        let e = f.give("t", &s, true).unwrap_err().to_string();
        assert_eq!(e, "the worker keeps failing", "started again at once after a split");
    }
    /// What the front sends a worker comes whole, however the kernel cuts it; a message of a kind nobody knows, a connection without
    /// its descriptor and a limit with one are passed over, and the descriptor is not kept.
    #[test]
    fn a_worker_takes_only_whole_messages_of_the_front() {
        let (front, worker) = UnixStream::pair().unwrap();
        let mut part = Default::default();
        let f = frame(LIMIT, 1 << 40);
        (&front).write_all(&f[..4]).unwrap();
        let w = std::thread::spawn(move || {
            let mut got = vec![];
            while let Some(m) = recv_link(&worker, &mut part) {
                got.push(match m {
                    FromFront::Limit(n) => format!("limit {n}"),
                    FromFront::Tasks(n, seq) => format!("tasks {n}, number {seq}"),
                    FromFront::Connection(_) => "connection".into(),
                });
            }
            got
        });
        std::thread::sleep(Duration::from_millis(50));
        (&front).write_all(&f[4..]).unwrap();
        (&front).write_all(&frame(9, 1)).unwrap();
        (&front).write_all(&frame(CONNECTION, 0)).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        send(&front, &frame(LIMIT, 2), Some(ours.as_raw_fd())).unwrap();
        send(&front, &frame(TASKS, 2), Some(ours.as_raw_fd())).unwrap();
        let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let c = TcpStream::connect(tcp.local_addr().unwrap()).unwrap();
        send(&front, &frame(CONNECTION, 0), Some(c.as_raw_fd())).unwrap();
        (&front).write_all(&numbered(TASKS, 4, 5)).unwrap();
        (&front).write_all(&frame(LIMIT, 3)).unwrap();
        drop((front, ours, c));
        assert_eq!(w.join().unwrap(), ["limit 1099511627776", "connection", "tasks 4, number 5", "limit 3"]);
        theirs.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        assert_eq!((&theirs).read(&mut [0]).unwrap(), 0, "the worker kept the descriptor of a limit");
    }
    // The walls of the front and its starter, as `confine_front` and `confine_starter` put them up. In a forked child each, as in
    // snowglob-dome' own tests of the walls.
    /// Run the calling test again in a process where no other test runs; true there. A copy made by `fork` has only the thread that
    /// made it, but the locks as they were: if another test is just starting a thread, the copy waits for the standard library's lock forever.
    /// The C library, too, remembers per process what it read, and other tests make it read.
    fn alone_here(name: &str) -> bool {
        const ALONE: &str = "SNOWGLOB_TEST_ALONE";
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("front::tests::{name}"), "--nocapture", "--test-threads=1"]);
        let o = c.env(ALONE, "1").output().unwrap();
        assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stdout).contains("1 passed"));
        false
    }
    /// The one other thread that may exist is the harness's own, once it sleeps until the test is over.
    fn nobody_else_works() {
        // SAFETY: a plain call.
        let me = unsafe { libc::gettid() }.to_string();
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
            let pid = libc::fork();
            if pid == 0 {
                // One that hangs ends with SIGALRM; one that panics must not go on as a second test program that ends well.
                libc::alarm(300);
                libc::_exit(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(PANICKED));
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            if libc::WIFSIGNALED(st) {
                libc::WTERMSIG(st)
            } else {
                -libc::WEXITSTATUS(st)
            }
        }
    }
    /// The front listens to anybody, and the starter to the front. Each gets by with less than a server: the front writes nothing and reaches
    /// nobody, and the starter runs our program and no other, least of all one that lies among the operator's rules.
    /// The control of the test below: with the rule of before (PK_FRONTDATA=1), the front reads a tenant's data, and the test notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_front_that_reads_the_tenants_data_is_noticed() {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", "front::tests::the_front_and_the_starter_may_do_only_their_work", "--nocapture", "--test-threads=1"]);
        let o = c.env("PK_FRONTDATA", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && said.contains("the front reads a tenant's data"), "{said}");
    }
    #[test]
    fn the_front_and_the_starter_may_do_only_their_work() {
        if !alone_here("the_front_and_the_starter_may_do_only_their_work") {
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let all = std::env::temp_dir().join(format!("snowglob-front-rights-{}", std::process::id()));
        let (root, net) = (all.join("data"), all.join("rules"));
        let tenant = tenant_dir(&root, "acme");
        for d in [&tenant, &net, &root.join("network/acme")] {
            std::fs::create_dir_all(d).unwrap();
        }
        let (keys, log) = (snowglob_base_edge::front::keys_of(&tenant, "acme"), root.join("network/acme/log"));
        std::fs::create_dir_all(keys.parent().unwrap()).unwrap();
        let tool = net.join("tool");
        std::fs::write(&keys, "{}").unwrap();
        std::fs::write(&log, "names that a guest asked for").unwrap();
        // What a tenant keeps beside its keys: its sessions, templates and log.
        let data = tenant.join("sessions.log");
        std::fs::write(&data, "what a tenant's machines wrote").unwrap();
        std::fs::copy("/bin/false", &tool).unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let locked = snowglob_net::walls::version().unwrap();
        let mut wrong = vec![];
        // What is asked, from which version of Landlock on it is forbidden, what does it, and what is right for the front and for the starter.
        type Try<'a> = &'a dyn Fn() -> bool;
        use std::path::Path;
        let read = |p: &Path| std::fs::read(p).is_ok();
        let run = |p: &Path| {
            let c = std::ffi::CString::new(p.to_str().unwrap()).unwrap();
            // SAFETY: valid strings. It only comes back if it could not start; both of the programs below end with an error.
            unsafe {
                libc::execve(c.as_ptr(), [c.as_ptr(), c"--nonsense".as_ptr(), std::ptr::null()].as_ptr(), [std::ptr::null()].as_ptr())
            };
            false
        };
        let front: [(&str, i32, Try, bool); 9] = [
            ("reads the keys", 1, &|| read(&keys), true),
            ("reads a tenant's data", 1, &|| read(&data), false),
            ("lists the tenants' keys", 1, &|| std::fs::read_dir(snowglob_base_edge::front::keys_dir(&root)).is_ok(), true),
            ("lists the tenants' data", 1, &|| std::fs::read_dir(root.join("tenants")).is_ok(), false),
            ("writes a key file", 1, &|| std::fs::File::options().append(true).open(&keys).is_ok(), false),
            ("makes a file", 1, &|| std::fs::write(keys.with_file_name("new"), "").is_ok(), false),
            ("deletes a file", 1, &|| std::fs::remove_file(&keys).is_ok(), false),
            ("reads a broker's log", 1, &|| read(&log), false),
            ("connects to a service", 4, &|| std::net::TcpStream::connect(to).is_ok(), false),
        ];
        for (what, from, f, right) in front {
            let got = child(|| {
                confine_front(&root, true).unwrap();
                f() as i32
            });
            if got != -(right as i32) && locked >= from {
                wrong.push(format!("the front {what}: {got}"));
            }
        }
        let starter: [(&str, i32, Try, bool); 4] = [
            ("reads the rules", 1, &|| read(&net.join("tool")), true),
            ("runs a file among the rules", 1, &|| run(&tool), false),
            ("runs a program of the system", 1, &|| run(Path::new("/bin/false")), false),
            ("runs this program", 1, &|| run(&std::env::current_exe().unwrap()), true),
        ];
        for (what, from, f, right) in starter {
            let got = child(|| {
                confine_starter(&root, Some(&net), true).unwrap();
                f() as i32
            });
            if (got != 0) != right && locked >= from {
                wrong.push(format!("the starter {what}: {got}"));
            }
        }
        std::fs::remove_dir_all(&all).unwrap();
        if locked == 0 {
            crate::not_run::not_run("this kernel has no Landlock");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }
}

/// What a child does between `fork` and the program that it becomes, while other threads of ours may hold any lock.
#[cfg(test)]
mod after_fork_tests {
    use super::*;
    use crate::after_fork;
    const NAME: &str = "front::after_fork_tests::a_new_process_allocates_nothing_before_its_program";

    #[test]
    fn a_new_process_allocates_nothing_before_its_program() {
        if !after_fork::here() {
            let (ok, said) = after_fork::passed(&mut after_fork::again(NAME));
            return assert!(ok, "{said}");
        }
        let root = std::env::temp_dir().join(format!("snowglob-fork-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        // This program, which doesn't know the arguments of a worker and ends.
        let n = after_fork::calls(|| _ = spawn(&root, &[], &[0; 32], "a").unwrap().0.wait());
        let _ = std::fs::remove_dir_all(&root);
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
