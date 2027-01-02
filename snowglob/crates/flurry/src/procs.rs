//! The confined processes: how one is made, wiped, used again and ended, and who asks first. What confines them, and how their parent starts, is snowglob-dome'.
use super::*;

// ---- the host side: zygote, control pages, watchdog ----
pub(super) struct Host {
    pub(super) sock: OwnedFd,
    pub(super) places: Places,
    /// ns without another try after the last failure.
    pub(super) pause: u64,
    pub(super) seq: u64,
    /// The parent of the confined processes, as the host itself said who sent its first message, and not as a word of the message. Only
    /// its word counts for which process a start made, and that it is gone: a worker can't free a place that it still maps.
    pub(super) zygote: i32,
    /// By plan: processes that map it already.
    pub(super) armed: BTreeMap<u64, Vec<Arc<Stub>>>,
}
/// Confined processes that never ran anything.
pub(super) static READY: Mutex<Vec<Arc<Stub>>> = Mutex::new(Vec::new());
/// How many of them a thread of ours keeps ready. 0: none is started ahead.
static KEEP: AtomicU64 = AtomicU64::new(0);
static REFILL: std::sync::Condvar = std::sync::Condvar::new();
/// The parent of the confined processes, or why there is none. It is asked for once: a process that has confined itself may start no
/// other, and its filter would end it for trying.
static HOST: OnceLock<Result<Mutex<Host>, String>> = OnceLock::new();
/// The second word of what the zygote says of a process (stub/stub.c): it is gone, and here is a new one.
pub(super) const GONE: i64 = -1;
pub(super) const NEW: i64 = -2;
/// The zygote's first word to us names this marker, then its Landlock level. Must match SNOWGLOB_HELLO in stub/stub.c.
pub(super) const HELLO: i64 = 0x6d6f74656c6f636b;
/// Set true by the operator's `--allow-no-landlock` or `--no-sandbox`. When false, no guest gets a process of a zygote that
/// reports it reached no Landlock (level 0): the worker's own answer, not the server's earlier probe of a different process,
/// is what protects it. Asked when a guest gets its process and not when the zygote starts, which has to be before the
/// server has threads or has read what the operator allows.
pub static ALLOW_NO_LANDLOCK: AtomicBool = AtomicBool::new(false);
/// Set true by the operator's `--restrict-branch-speculation`, before the zygote starts: the processes that run guest code then run
/// with indirect branch speculation restricted.
pub static RESTRICT_BRANCHES: AtomicBool = AtomicBool::new(false);
pub use snowglob_dome::zygote::can_restrict_branches;
/// The Landlock level the running zygote reported it reached (the ABI number, or 0 for none). For logging.
pub(crate) static LANDLOCK_LEVEL: AtomicI32 = AtomicI32::new(-1);
pub(super) fn may_run_guests() -> bool {
    LANDLOCK_LEVEL.load(Relaxed) >= 1 || ALLOW_NO_LANDLOCK.load(Relaxed)
}
/// Lanes of new confined processes: one for each CPU that guests may use.
pub static NCPU: AtomicU64 = AtomicU64::new(1);
static LIVE: AtomicU64 = AtomicU64::new(0);
/// Whether the process behind the bell that ends it is gone, with its memory. Waits up to `ms` for that. It alone has the other end of
/// the pipe, in the descriptor table of each of its threads, and a thread closes its files after it has given up the memory. So the pipe
/// is closed when the last thread is through with both (stub/stub.c, `child`; `only_the_helper_has_the_memory_and_every_thread_the_end_pipe`).
pub(super) fn gone(end: &OwnedFd, ms: i32) -> bool {
    let mut p = libc::pollfd { fd: end.as_raw_fd(), events: 0, revents: 0 };
    // SAFETY: one valid entry.
    unsafe { libc::poll(&mut p, 1, ms) == 1 && p.revents & libc::POLLERR != 0 }
}
/// Who took part in a start. The numbers are those that the host kernel gives for the senders, and the one that the parent named.
#[derive(Default)]
pub(super) struct Senders {
    pub(super) named: Option<i32>,
    pub(super) first: Option<i32>,
}
impl Senders {
    /// A message that isn't from the parent. All of a start must come from one process.
    pub(super) fn same(&mut self, who: i32) -> bool {
        *self.first.get_or_insert(who) == who
    }
    /// The new process, if it is the one that sent everything.
    /// PK_NAMED=1, a control: the number that the parent named counts, whoever sent the rest.
    pub(super) fn new_one(&self) -> Option<i32> {
        self.named.filter(|p| self.first == Some(*p) || snowglob_flake::switch("PK_NAMED").is_ok())
    }
}
/// The slot a worker's lane message claims, if the start has one. A start waits for `lanes + 1` descriptors, placed at
/// indices `0..=lanes` (0 the first lane, 1 the helper, then the rest). The index is the worker's own word and therefore
/// hostile: a value past the array, or a negative one widened to a huge `usize`, must not index the descriptor vector —
/// it would write out of bounds and end this kernel process. `None` here fails the one start, as any other bad answer does.
pub(super) fn lane_slot(lane: i64, lanes: usize) -> Option<usize> {
    let i = usize::try_from(lane).ok()?;
    (i <= lanes).then_some(i)
}
/// The descriptors of a received control message, and who sent it. SO_PASSCRED is set on our end, so the host attaches
/// SCM_CREDENTIALS to every message from the zygote or a worker: an unprivileged sender can leave only its own pid there, and the
/// host translates it into our pid namespace. Unlike the sender's own word in the body it names who truly sent the message.
///
/// SAFETY: `h` is a `msghdr` a successful `recvmsg` filled in; its control buffer is read only through the CMSG macros.
unsafe fn ancillary(h: &libc::msghdr) -> (Vec<OwnedFd>, Option<i32>) {
    // Every descriptor the message carries is taken into an owner at once, so a hostile message that attaches more than it may
    // leaves none of them open in our process. The payload of one SCM_RIGHTS can itself be an array of descriptors, and a message may
    // carry more than one such control message, so both are walked.
    let (mut fds, mut pid): (Vec<OwnedFd>, _) = (vec![], None);
    let mut at = libc::CMSG_FIRSTHDR(h);
    while !at.is_null() {
        let c = &*at;
        if c.cmsg_level == libc::SOL_SOCKET && c.cmsg_type == libc::SCM_RIGHTS {
            let bytes = c.cmsg_len as usize - libc::CMSG_LEN(0) as usize;
            let data = libc::CMSG_DATA(at).cast::<i32>();
            for i in 0..bytes / std::mem::size_of::<i32>() {
                fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(data.add(i))));
            }
        } else if c.cmsg_level == libc::SOL_SOCKET && c.cmsg_type == libc::SCM_CREDENTIALS {
            let u: libc::ucred = std::ptr::read_unaligned(libc::CMSG_DATA(at).cast());
            pid = Some(u.pid);
        }
        at = libc::CMSG_NXTHDR(h, at);
    }
    // If the host had to truncate it, one may be missing, and nobody knows which: then there are none.
    if h.msg_flags & libc::MSG_CTRUNC != 0 {
        fds.clear();
    }
    (fds, pid)
}
pub(super) fn cvt(r: i64, what: &str) -> i64 {
    if r < 0 {
        panic!("{what}: {}", std::io::Error::last_os_error());
    }
    r
}
/// This kernel does not wake us when a confined process dies, and finding out costs a call for each stop. Known after `start`.
pub fn asks() -> bool {
    enter::asks()
}
pub use snowglob_dome::zygote::memory_file;
pub(super) fn memfd(name: &str, len: usize) -> OwnedFd {
    let n = std::ffi::CString::new(name).unwrap();
    unsafe {
        let fd = cvt(libc::memfd_create(n.as_ptr(), libc::MFD_CLOEXEC) as i64, "memfd") as RawFd;
        cvt(libc::ftruncate(fd, len as i64) as i64, "ftruncate");
        OwnedFd::from_raw_fd(fd)
    }
}
pub(super) fn map(fd: &OwnedFd, len: usize) -> *mut u8 {
    let p = unsafe { libc::mmap(std::ptr::null_mut(), len, 3, libc::MAP_SHARED, fd.as_raw_fd(), 0) };
    assert_ne!(p, libc::MAP_FAILED);
    p.cast()
}
/// Run `f` on a thread that lasts as long as the process: Linux ends a child that asked for it (PR_SET_PDEATHSIG) with the THREAD that made
/// it. The main thread is one, and the only one that a server has when it starts and may still make processes. For any other we make one.
/// PK_BYCALLER=1, the control of `who_asks_first_may_end_at_once`: whoever comes first does it.
fn lasting<T: Send + 'static>(f: fn() -> std::io::Result<T>) -> std::io::Result<T> {
    // SAFETY: two numbers.
    if unsafe { libc::gettid() == libc::getpid() } || snowglob_flake::switch("PK_BYCALLER").is_ok_and(|v| v == "1") {
        return f();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let run = move || {
        let _ = tx.send(f());
        loop {
            std::thread::park();
        }
    };
    std::thread::Builder::new().name("zygote".into()).spawn(run)?;
    rx.recv().map_err(|_| std::io::Error::other("the thread that started it ended"))?
}
/// The parent of the confined processes, started the first time it is asked for. `None`: the host gave none (no more processes,
/// no memory), and no machine gets a process; the server goes on (issue 100, 7.7). Said once, when it happens.
pub(super) fn host() -> Option<&'static Mutex<Host>> {
    let h = HOST.get_or_init(|| {
        lasting(open_host).map_err(|e| {
            let e = format!("cannot start the parent of the confined processes: {e}; no machine can run");
            eprintln!("snowglob: {e}");
            e
        })
    });
    h.as_ref().ok()
}
/// Start the parent of all confined processes. Only `host` calls it, once.
fn open_host() -> std::io::Result<Mutex<Host>> {
    let zygote;
    enter::learn();
    let (places, [ctl, cmd]) = Places::new();
    let (sock, started) =
        snowglob_dome::zygote::spawn([snowglob_flake::arena_fd(), ctl.as_raw_fd(), cmd.as_raw_fd()], RESTRICT_BRANCHES.load(Relaxed))?;
    let link = sock.as_raw_fd();
    // SAFETY: plain calls on our end of the link, and a message the kernel fills in no further than the lengths given.
    unsafe {
        // The zygote may be faster than we are: in tests it always is.
        #[cfg(test)]
        std::thread::sleep(std::time::Duration::from_millis(50));
        let t = libc::timeval { tv_sec: 30, tv_usec: 0 };
        libc::setsockopt(link, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&t as *const libc::timeval).cast(), 16);
        // Before any worker, the zygote reports the Landlock level it actually reached: the worker's own answer, not a
        // probe of the server process at another moment, is what guards the guest. `may_run_guests` decides by it. The
        // same message carries the zygote's pid, from the kernel, so later "gone" replies can be known as truly its.
        let mut hello = [0i64; 2];
        let mut hc = [0u64; 8];
        let mut iov = libc::iovec { iov_base: hello.as_mut_ptr().cast(), iov_len: 16 };
        let mut h: libc::msghdr = std::mem::zeroed();
        (h.msg_iov, h.msg_iovlen, h.msg_control, h.msg_controllen) = (&mut iov, 1, hc.as_mut_ptr().cast(), 64);
        let n = libc::recvmsg(link, &mut h, 0);
        assert_eq!(n, 16, "the zygote did not report its Landlock level (sent {n} bytes)");
        assert_eq!(hello[0], HELLO, "the zygote's first word was not the Landlock-level marker");
        // Without its number we would take its honest "gone" for a worker's lie, and end it and with it every machine.
        zygote = ancillary(&h).1.unwrap_or(0);
        assert!(zygote > 0, "the kernel did not say who sent the hello");
        assert_eq!(zygote, started, "the hello is not from the process that we started");
        LANDLOCK_LEVEL.store(hello[1] as i32, Relaxed);
        // From now on: so often we look whether the one we wait for is still there.
        let t = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
        libc::setsockopt(link, libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&t as *const libc::timeval).cast(), 16);
    }
    Ok(Mutex::new(Host { sock, places, pause: 0, seq: 0, zygote, armed: BTreeMap::new() }))
}

/// One confined process. The kernel lock protects it, except that a lane belongs to the CPU that runs on it.
pub(crate) struct Stub {
    /// Until its process ends.
    pub(super) place: Option<Place>,
    pub(crate) pid: i32,
    /// Its bell that ends it.
    pub(super) end: Option<OwnedFd>,
    pub(super) lanes: Vec<std::cell::UnsafeCell<Lane>>,
    /// Held while commands run. There is one helper and one command page.
    pub(super) helper: Mutex<Option<Calls>>,
    /// Commands in the order in which our kernel decided them, not begun yet, and the number of the last one.
    pub(super) queue: Mutex<Queue<Op>>,
    /// All commands up to this number have been carried out.
    ran: AtomicU64,
    pub(super) broken: AtomicBool,
    /// Lanes in guest code.
    pub(crate) running: AtomicU32,
    /// Emptied, and to be kept for another address space as soon as no lane runs.
    pub(super) retired: AtomicBool,
    pub(super) ran_for: Mutex<RanFor>,
    /// The machine that used it.
    pub(super) home: OnceLock<std::sync::Weak<Used>>,
    /// What the host spends on the process itself, for the key whose machine it is.
    pub(super) cost: Mutex<snowglob_flake::Cost>,
}
impl Stub {
    /// Stands for one that could not be had, as if it had broken at once.
    pub(super) fn none() -> Stub {
        Stub {
            place: None,
            pid: 0,
            end: None,
            lanes: vec![],
            helper: None.into(),
            queue: Default::default(),
            ran: AtomicU64::new(u64::MAX),
            broken: AtomicBool::new(true),
            running: Default::default(),
            retired: AtomicBool::new(false),
            ran_for: Default::default(),
            home: OnceLock::new(),
            cost: Default::default(),
        }
    }
}
unsafe impl Send for Stub {}
unsafe impl Sync for Stub {}
impl Drop for Stub {
    fn drop(&mut self) {
        // Its parent, the zygote, ignores SIGCHLD, so no zombie stays.
        if let Some(fd) = self.end.take() {
            LIVE.fetch_sub(1, Relaxed);
            #[cfg(feature = "hostile")]
            snowglob_flake::book::gone(self.pid);
            ring(fd.as_raw_fd());
            self.cost.get_mut().unwrap_or_else(|e| e.into_inner()).set(0);
            if let Some(p) = self.place.take() {
                place::bury(p, fd, std::mem::take(&mut self.queue.lock().unwrap_or_else(|e| e.into_inner()).weight));
            }
            if let Some(u) = self.home.get().and_then(std::sync::Weak::upgrade) {
                u.count(-1);
            }
        }
    }
}

/// Whether we can still end a process that we have started. A lock of our own that is set in the wrong order takes that away.
pub fn ends_ours() -> bool {
    let Some(s) = fresh() else { return false };
    let Some(fd) = s.end.as_ref() else { return false };
    ring(fd.as_raw_fd());
    // While we still hold what it stops at: an unused process ends by itself when we let go of that, a guest in a loop does not.
    gone(fd, 5000)
}

/// How many confined processes are waiting to be used.
pub(crate) fn spare() -> usize {
    READY.lock().unwrap().len()
}
/// How many confined processes there are.
pub fn live() -> u64 {
    LIVE.load(Relaxed)
}
/// Look which of those that were ended are really gone.
pub fn settle() {
    place::settle()
}
/// See to it that `n` fresh ones wait to be used. Fewer will do.
pub fn prepare(n: usize) {
    for _ in 0..n {
        // One at a time: others may be waiting for theirs.
        let Some(mut h) = hosts() else { return };
        if spare() >= n || live() >= places() / 4 * 3 || !h.start() {
            return;
        }
    }
}
/// Who ran in a confined process so far.
#[derive(Default)]
pub(super) enum RanFor {
    #[default]
    Nobody,
    One(Who),
    Several,
}
/// On whose behalf guest code runs: everything that decides what the guest's process may do.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Who {
    /// Ids, capabilities, and what it gave up for good.
    pub fixed: [u64; 9],
    pub groups: Arc<[u32]>,
}
/// Empty confined processes, or such whose last command empties them, of one machine. They never go to another one, or
/// to somebody else in it: the guest had all of its process, down to signal masks and stacks, and our code there is
/// only as good as it left it.
#[derive(Default)]
pub(crate) struct Used {
    pub(super) idle: Mutex<Vec<Arc<Stub>>>,
    /// All of the machine, those at work too.
    pub(super) n: AtomicU64,
    /// What their mappings cost the host, and the plans of its processes.
    pub(crate) account: Arc<Account>,
}
impl Used {
    pub(super) fn count(&self, by: i64) {
        let old = self.n.fetch_add(by as u64, Relaxed);
        if old == 0 {
            MACHINES.fetch_add(1, Relaxed);
        } else if old as i64 + by == 0 {
            MACHINES.fetch_sub(1, Relaxed);
        }
    }
    /// The machine has as many as it may when all want some.
    pub(crate) fn greedy(&self) -> bool {
        self.n.load(Relaxed) > places() / machines()
    }
    /// The machine should make do with those that it has: there are no more, or few and it has its share.
    pub(crate) fn tight(&self) -> bool {
        let (all, max) = (live(), places());
        all >= max || all >= max / 4 * 3 && self.greedy()
    }
    /// Have the host really take away what those that wait to be used again still map. This takes time.
    pub(crate) fn empty_idle(&self) {
        place::settle();
        if !self.account.late() {
            return;
        }
        for s in self.idle.lock().unwrap().iter() {
            if let Some(n) = s.behind() {
                s.catch_up(n);
            }
        }
    }
    /// End those that wait to be used again.
    pub(crate) fn clear(&self) {
        let old = std::mem::take(&mut *self.idle.lock().unwrap());
        drop(old);
    }
}
/// A machine keeps no more than this.
const USED_MAX: usize = 32;
pub(super) fn reuse(s: Arc<Stub>) {
    let Some(to) = s.home.get().and_then(std::sync::Weak::upgrade) else { return };
    if matches!(&*s.ran_for.lock().unwrap(), RanFor::Several) && !dirty() {
        return;
    }
    let mut g = to.idle.lock().unwrap();
    if g.len() < USED_MAX || dirty() {
        if s.weight() > HEAVY {
            let q = EMPTY.lock().unwrap();
            // Without that thread whoever needs the process next does it.
            _ = q.as_ref().map(|q| q.send(Arc::downgrade(&s)));
        }
        g.push(s);
    }
}
/// A process that weighs more than this is emptied by a thread for that, and nobody waits for it: about 0.5 ms.
pub(super) const HEAVY: u64 = 128 << 10;
static EMPTY: Mutex<Option<std::sync::mpsc::Sender<std::sync::Weak<Stub>>>> = Mutex::new(None);
/// Start that thread.
pub(super) fn emptier() {
    let (tx, rx) = std::sync::mpsc::channel::<std::sync::Weak<Stub>>();
    let f = move || {
        confine();
        while let Ok(s) = rx.recv() {
            if weigh::tardy() > 0 {
                std::thread::sleep(std::time::Duration::from_millis(weigh::tardy()));
            }
            if let Some(s) = s.upgrade() {
                s.behind().iter().for_each(|n| _ = s.catch_up(*n));
            }
        }
    };
    thread("empty", Box::new(f));
    *EMPTY.lock().unwrap() = Some(tx);
}
/// Confined processes that machines share when the host has room for no more: `live` counts at that moment, until then.
static CAP: AtomicU64 = AtomicU64::new(0);
pub(super) static CAP_UNTIL: AtomicU64 = AtomicU64::new(0);
/// Until then somebody waits for a place, and machines with more than their share give some back.
pub(super) static WANTED: AtomicU64 = AtomicU64::new(0);
/// Machines that have any.
static MACHINES: AtomicU64 = AtomicU64::new(0);
/// Machines with processes, at least one: to divide by. The last of a machine may be taken off before its first is put on, by another
/// thread: then it is less than none for a moment.
pub(super) fn machines() -> u64 {
    (MACHINES.load(Relaxed) as i64).max(1) as u64
}
/// How many the limit for open files allows: each needs two per lane, two more while it lives, and one until its place is
/// used again. A quarter is left for everything else.
fn by_files() -> u64 {
    if files() != 1 {
        return place::MOST as u64;
    }
    (FILES.load(Relaxed) / 4 * 3 / (2 * NCPU.load(Relaxed) + 3)).max(1)
}
/// The limit for open files. Set it at the start: threads that run guests may not ask.
pub static FILES: AtomicU64 = AtomicU64::new(1024);
/// Set `FILES` to the limit of this process as it is now, and `TASKS` too (`know_tasks`).
pub fn know_files() {
    // SAFETY: a plain struct that the call fills.
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) } == 0 {
        FILES.store(r.rlim_cur, Relaxed);
    }
    know_tasks();
}
/// How many the limit for tasks allows: each has a thread for each lane and one for its helper. A quarter is left for the
/// threads of the server and whatever else runs under the same limit. Issue 175: without it, machines that rest could keep
/// confined processes until the control group of the service (`TasksMax` in packaging/snowglob.service) had no task left for
/// anybody, the server's own threads and, with `--multi`, the other tenants' servers included.
fn by_tasks() -> u64 {
    match TASKS.load(Relaxed) {
        0 => u64::MAX,
        t => (t / 4 * 3 / (NCPU.load(Relaxed) + 1)).max(1),
    }
}
/// The limit for tasks (threads) of this process: the lower of `RLIMIT_NPROC` and the nearest `pids.max` of its control group
/// and those above it; `u64::MAX` if there is none, 0 while it is not known (`know_tasks`). Set it at the start, as `FILES`.
pub static TASKS: AtomicU64 = AtomicU64::new(0);
/// Whether `TASKS` was read. Until then machines that rest keep no more than they did before it was: `slots_native::take`.
pub fn tasks_known() -> bool {
    TASKS.load(Relaxed) != 0
}
/// Set `TASKS` to the limits of this process as they are now. If one of them can't be read, it stays unknown.
pub fn know_tasks() {
    if let Some((n, _)) = task_limit() {
        TASKS.store(n.max(1), Relaxed);
    }
}
/// The lower of `RLIMIT_NPROC` (as it is now) and the nearest `pids.max` of this process's control group, with what to raise;
/// `u64::MAX` if neither limits. `None` if one of them can't be read. `snowglob check` says the same.
pub fn task_limit() -> Option<(u64, &'static str)> {
    // SAFETY: a plain struct that the call fills.
    let mut r: libc::rlimit = unsafe { std::mem::zeroed() };
    if unsafe { libc::getrlimit(libc::RLIMIT_NPROC, &mut r) } != 0 {
        return None;
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    let pids = pids_max(&own, std::path::Path::new("/sys/fs/cgroup"), |p| std::fs::read_to_string(p).ok())?;
    Some([(r.rlim_cur, "ulimit -u"), (pids, "pids.max of the control group")].into_iter().min().unwrap())
}
/// The lowest `pids.max` of the control group named in `own` (the text of /proc/self/cgroup) and those above it, under `root`, of
/// version 2 or the `pids` hierarchy of version 1; `u64::MAX` for none. `None` if a `pids.max` that is there says something else
/// than a number or `max`. A container that sees its own group at the top finds it at `root` itself.
pub fn pids_max(own: &str, root: &std::path::Path, read: impl Fn(&std::path::Path) -> Option<String>) -> Option<u64> {
    let (v1, v2) = (own.lines().find_map(|l| l.split_once(":pids:")), own.lines().find_map(|l| l.strip_prefix("0::")));
    let (top, path) = match (v1, v2) {
        (Some((_, p)), _) => (root.join("pids"), p),
        (None, Some(p)) => (root.to_path_buf(), p),
        (None, None) => return Some(u64::MAX),
    };
    let mut most = u64::MAX;
    let mut at = top.join(path.trim().trim_start_matches('/'));
    loop {
        if let Some(t) = read(&at.join("pids.max")) {
            let t = t.trim();
            most = most.min(if t == "max" { u64::MAX } else { t.parse().ok()? });
        }
        if at == top || !at.pop() || !at.starts_with(&top) {
            break;
        }
    }
    Some(most)
}
/// How many confined processes there can be now.
pub fn places() -> u64 {
    // Not kept: the first to ask may come before the limit and the number of CPUs are known.
    let n = by_files().min(by_tasks()).min(few());
    if CAP_UNTIL.load(Relaxed) > clock() {
        n.min(CAP.load(Relaxed))
    } else {
        n
    }
}
/// Whether machines should look if they have too many (`Used::greedy`).
#[inline]
pub(crate) fn wanted() -> bool {
    let t = WANTED.load(Relaxed);
    t != 0 && (t > clock() || WANTED.swap(0, Relaxed) > clock())
}
/// A new list for a machine.
pub(crate) fn used() -> Arc<Used> {
    static ALL: OnceLock<Arc<Used>> = OnceLock::new();
    if dirty() {
        ALL.get_or_init(Default::default).clone()
    } else {
        Default::default()
    }
}
/// PK_DIRTY=1, for the control of `pk heir`: anybody gets any used process.
pub(super) fn dirty() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| snowglob_flake::switch("PK_DIRTY").is_ok_and(|v| v == "1"))
}
/// PK_FILES, for `pk crowd`. 0: we do not know the limit and meet it. 2, the control: and then we panic, as we once did.
fn files() -> u64 {
    static N: OnceLock<u64> = OnceLock::new();
    *N.get_or_init(|| snowglob_flake::switch("PK_FILES").ok().and_then(|v| v.parse().ok()).unwrap_or(1))
}
/// PK_PLACES: fewer confined processes, for tests.
fn few() -> u64 {
    static N: OnceLock<u64> = OnceLock::new();
    *N.get_or_init(|| snowglob_flake::switch("PK_PLACES").ok().and_then(|v| v.parse().ok()).unwrap_or(place::MOST as u64))
}
/// End the spare ones, for `pk orphans`.
pub fn end_ready() {
    let old = std::mem::take(&mut *READY.lock().unwrap());
    drop(old);
}
/// As a host short of memory does: end all prepared processes, and say to nobody that they are gone. How many, for `pk returns`. It waits
/// until they are: one that is still being ended looks alive, and a machine that takes it then loses its program, as if it had run.
pub fn end_armed(wait: bool) -> usize {
    let Some(h) = hosts() else { return 0 };
    let all: Vec<_> = h.armed.values().flatten().filter_map(|s| s.end.as_ref()).collect();
    all.iter().for_each(|e| ring(e.as_raw_fd()));
    for e in all.iter().filter(|_| wait) {
        gone(e, 5000);
    }
    all.len()
}
/// Always have `n` spare confined processes, so that waking a machine need not wait for one to start.
pub(crate) fn keep_ready(n: usize) {
    if host().is_none() {
        return;
    }
    // With the lock: the thread looks at the number before it sleeps.
    let r = READY.lock().unwrap();
    KEEP.store(n as u64, Relaxed);
    drop(r);
    REFILL.notify_one();
}
/// The thread for `keep_ready`. Without it, everything is only slower.
pub(super) fn readier() {
    let _ = std::thread::Builder::new().name("ready".into()).spawn(|| {
        confine();
        loop {
            let mut r = READY.lock().unwrap();
            while r.len() >= KEEP.load(Relaxed) as usize {
                r = REFILL.wait(r).unwrap();
            }
            drop(r);
            // When places are few, those who run come first.
            if live() >= places() / 2 || !hosts().is_some_and(|mut h| h.start()) {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    });
}
/// A new one, started now if none is ready. `None`: there are too many, or the host refuses.
/// Not only for guests: `fp_size` at the start (before the server has read what the operator allows) and `ends_ours` in
/// `snowglob check` take one where no guest runs. A guest gets one through `Shadow::stub` or `arm`, which ask `may_run_guests` first.
pub(super) fn fresh() -> Option<Arc<Stub>> {
    loop {
        {
            let mut r = READY.lock().unwrap();
            if let Some(s) = r.pop() {
                if r.len() < KEEP.load(Relaxed) as usize {
                    REFILL.notify_one();
                }
                return Some(s);
            }
        }
        if !hosts().is_some_and(|mut h| h.start()) {
            return None;
        }
    }
}
/// Names a plan for its prepared processes, and lets go of them when the plan goes. An address would name a later plan too.
#[derive(Default)]
pub(super) struct Tag(pub(super) std::sync::OnceLock<u64>);
impl Drop for Tag {
    fn drop(&mut self) {
        self.release();
    }
}
impl Tag {
    /// Give up the processes that wait for it.
    fn release(&self) {
        let Some(id) = self.0.get() else { return };
        let left = HOST.get().and_then(|h| h.as_ref().ok()?.lock().unwrap_or_else(|e| e.into_inner()).armed.remove(id));
        for s in left.into_iter().flatten() {
            let much = s.weight() > weigh::LITTLE / 4;
            let n = s.push(&mut vec![Op([11, 0x10000, VA_LIMIT - 0x10000, 0, 0, 0, 0, 0])], 0);
            if much {
                s.catch_up(n);
            }
            // No guest ever ran in it.
            READY.lock().unwrap().push(s);
        }
    }
}
/// Processes prepared for `p`.
pub fn armed(p: &Plan) -> usize {
    p.tag.0.get().and_then(|id| hosts()?.armed.get(id).map(Vec::len)).unwrap_or(0)
}
/// Fill `n` spare processes with the mappings of `p`.
pub(crate) fn arm(p: &Arc<Plan>, n: usize) {
    // A prepared process goes to a guest in `install`, past `Shadow::stub`: none are prepared where none may run.
    if host().is_none() || !may_run_guests() {
        return;
    }
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = *p.tag.0.get_or_init(|| NEXT.fetch_add(1, Relaxed));
    for _ in 0..n {
        // Only faster with it.
        if weigh::nobody().over(p.mapped()) {
            place::settle();
            return;
        }
        let Some(s) = fresh() else { return };
        // Without a lock: this may be many pages, and others want processes meanwhile.
        let mut ops: Vec<Op> = p
            .ops
            .iter()
            .map(|o| {
                let mut o = *o;
                o.0[4] |= 0x8000;
                o
            })
            .collect();
        let n = s.push(&mut ops, p.mapped());
        if s.catch_up(n) {
            if let Some(mut h) = hosts() {
                h.armed.entry(id).or_default().push(s);
            }
        }
    }
}
/// Finds out which plans to prepare for.
type Job = Box<dyn FnOnce() -> Vec<std::sync::Weak<Plan>> + Send>;
static ARM: Mutex<Option<std::sync::mpsc::SyncSender<(Instant, Job)>>> = Mutex::new(None);
/// Prepare a process for each of these soon, on a thread of its own, unless there is one or places are few. For the next
/// return to a snapshot: such a process never ran guest code and has everything mapped.
pub(crate) fn arm_later(job: Job) {
    if let Some(q) = &*ARM.lock().unwrap() {
        // Too many wait: each may hold a whole snapshot, and this one is only slower without.
        let _ = q.try_send((Instant::now(), job));
    }
}
/// Prepared processes of all machines at most, and how long one waits for its return.
const ARMED: u64 = 128;
const ARMED_FOR: std::time::Duration = std::time::Duration::from_secs(60);
/// The thread for `arm_later`. Without it, the next return is only slower.
pub(super) fn armer() {
    let (tx, rx) = std::sync::mpsc::sync_channel::<(Instant, Job)>(64);
    let made = std::thread::Builder::new().name("arm".into()).spawn(move || {
        confine();
        // The next command after a return needs unused processes too: those that the machine used so far are given up then.
        // Kept from the first return on, but not made while one is going on: whoever needs a process meanwhile waits.
        let mut fill = false;
        let mut since = std::collections::VecDeque::<(Instant, std::sync::Weak<Plan>)>::new();
        loop {
            while since.front().is_some_and(|s| s.0.elapsed() >= ARMED_FOR) {
                let p = since.pop_front().and_then(|s| s.1.upgrade());
                // Prepared again since: that one's time comes later.
                p.filter(|p| !since.iter().any(|s| s.1.as_ptr() == Arc::as_ptr(p))).iter().for_each(|p| p.tag.release());
            }
            let wait = match since.front() {
                _ if fill => std::time::Duration::from_millis(20),
                Some(s) => ARMED_FOR.saturating_sub(s.0.elapsed()),
                None => std::time::Duration::MAX,
            };
            let (t, job) = match rx.recv_timeout(wait) {
                Ok(q) => q,
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => return,
                Err(_) => {
                    if std::mem::take(&mut fill) {
                        keep_ready(reserve());
                    }
                    continue;
                }
            };
            fill = reserve() > KEEP.load(Relaxed) as usize;
            // The machine that just went back runs first, and takes the process that was ready.
            std::thread::sleep(std::time::Duration::from_millis(2).saturating_sub(t.elapsed()));
            for p in job().iter().filter_map(std::sync::Weak::upgrade) {
                let n = hosts().map_or(0, |h| h.armed.values().map(Vec::len).sum::<usize>()) as u64;
                if armed(&p) == 0 && live() < places() / 2 && n < ARMED.min(places() / 8) {
                    arm(&p, 1);
                }
                since.push_back((Instant::now(), Arc::downgrade(&p)));
            }
        }
    });
    *ARM.lock().unwrap() = made.is_ok().then_some(tx);
}
/// So many unused processes wait, for all machines together, once snapshots are being returned to. PK_FRESH=0: none.
fn reserve() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| snowglob_flake::switch("PK_FRESH").ok().and_then(|v| v.parse().ok()).unwrap_or(4))
}
/// Places are few: what is only prepared goes first.
pub(super) fn disarm() {
    let all = hosts().map(|mut h| std::mem::take(&mut h.armed));
    drop(all);
}
impl Host {
    /// A new process cannot be used, and it is gone: for a while try no more than there are now.
    fn refused(&mut self, place: Place) {
        assert!(files() != 2, "no process can be started");
        CAP.store(live().max(1), Relaxed);
        // Longer each time, as this may be over in a moment, and meanwhile it holds up every machine.
        self.pause = (self.pause * 2).clamp(20_000_000, 1_000_000_000);
        CAP_UNTIL.store(clock() + self.pause, Relaxed);
        self.places.give_back(place);
    }
    /// A message about the start `id`: its words, its descriptors, and who sent it in the host's word, never the sender's own.
    fn hear(&self, id: u64) -> ([i64; 3], Vec<OwnedFd>, i32) {
        let asked = Instant::now();
        loop {
            let mut msg = [0i64; 3];
            let mut c = [0u64; 8];
            // SAFETY: the kernel fills in no more than the lengths given.
            let (fds, who) = unsafe {
                let mut iov = libc::iovec { iov_base: msg.as_mut_ptr().cast(), iov_len: 24 };
                let mut h: libc::msghdr = std::mem::zeroed();
                (h.msg_iov, h.msg_iovlen, h.msg_control, h.msg_controllen) = (&mut iov, 1, c.as_mut_ptr().cast(), 64);
                match libc::recvmsg(self.sock.as_raw_fd(), &mut h, libc::MSG_CMSG_CLOEXEC) {
                    24 => {}
                    // Killed on the way? Its parent answers for it then, and says nothing while it lives. A parent that is
                    // silent itself for so long is no use to us.
                    -1 if *libc::__errno_location() == libc::EAGAIN && asked.elapsed().as_secs() < 30 => {
                        if libc::send(self.sock.as_raw_fd(), msg.as_ptr().cast(), 8, libc::MSG_NOSIGNAL | libc::MSG_DONTWAIT) != 8
                            && *libc::__errno_location() != libc::EAGAIN
                        {
                            orphaned();
                        }
                        continue;
                    }
                    -1 if *libc::__errno_location() == libc::EINTR => continue,
                    _ => orphaned(),
                }
                ancillary(&h)
            };
            if msg[0] as u64 == id {
                // There is always one. Were there somehow none, it is nobody whose word counts.
                return (msg, fds, who.unwrap_or(-1));
            }
        }
    }
    /// Have the process of the start `id` ended by its parent, and wait until it is gone.
    /// PK_EARLY=1, a control: the place is given back at once, whoever still maps it.
    pub(super) fn end(&mut self, id: u64, place: Place) {
        if snowglob_flake::switch("PK_EARLY").is_ok() {
            return self.refused(place);
        }
        // SAFETY: 4 bytes.
        if unsafe { libc::send(self.sock.as_raw_fd(), [0u8; 4].as_ptr().cast(), 4, libc::MSG_NOSIGNAL) } != 4 {
            orphaned();
        }
        while !matches!(self.hear(id), ([_, GONE, _], _, who) if who == self.zygote) {}
        self.refused(place);
    }
    /// Start one more. `false`: there are too many, or the host refuses.
    pub(super) fn start(&mut self) -> bool {
        if live() >= places() {
            return false;
        }
        let Some(place) = self.places.take().map(place::Clean::begin) else {
            return false;
        };
        // A number of its own tells messages of this process from late ones of another that failed.
        self.seq = (self.seq + 1) & 0x7fff_ffff;
        let lanes = NCPU.load(Relaxed) as usize;
        let id = place.number() | self.seq << 32;
        // SAFETY: 16 bytes.
        if unsafe { libc::send(self.sock.as_raw_fd(), [id, lanes as u64].as_ptr().cast(), 16, libc::MSG_NOSIGNAL) } != 16 {
            orphaned();
        }
        // From its parent: which process it is. From itself: for each lane, and for the helper, what it stops at and its bell.
        let mut by = Senders::default();
        let mut sent: Vec<Option<[OwnedFd; 2]>> = (0..=lanes).map(|_| None).collect();
        while by.named.is_none() || sent.iter().any(Option::is_none) {
            let (msg, fds, who) = self.hear(id);
            if who == self.zygote {
                if msg[1] == NEW {
                    by.named = Some(msg[2] as i32);
                    continue;
                }
                // It died, or never was.
                drop(sent);
                self.refused(place);
                return false;
            }
            // The rest is a worker's word, or its silence about what went wrong. The lane is checked before it indexes: a wild one
            // would otherwise write past the array. All must come from one process, and below it must be the one that its parent named.
            let slot = lane_slot(msg[1], lanes).filter(|_| by.same(who));
            let (Some(slot), Ok(fds)) = (slot, <[OwnedFd; 2]>::try_from(fds)) else {
                drop(sent);
                self.end(id, place);
                return false;
            };
            // Wake the other side on this CPU: it is about to run and we are about to sleep.
            // What is no listener at all says so to this call (a host that only doesn't know the flag says EINVAL): then nobody would
            // ever stop there, and a host that is asked first whether somebody is left would wait for ever.
            // SAFETY: a call without pointers.
            let set = unsafe { libc::ioctl(fds[0].as_raw_fd(), 0x4008_2104, 1u64) };
            if set < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOTTY) && !any_door() {
                drop((fds, sent));
                self.end(id, place);
                return false;
            }
            sent[slot] = Some(fds);
        }
        let Some(pid) = by.new_one() else {
            drop(sent);
            self.end(id, place);
            return false;
        };
        let [calls, end] = sent.remove(1).unwrap();
        let Some(calls) = Calls::new(calls, place.commands()) else {
            self.end(id, place);
            return false;
        };
        let mut lanes = vec![];
        for (i, [fd, bell]) in sent.into_iter().flatten().enumerate() {
            let (ctl, base) = place.lane(i);
            let mut l = Lane { guest: Door::new(fd, None), ctl, base, bell };
            if l.guest.wait().is_none() {
                // Somebody ended it already.
                self.end(id, place);
                return false;
            }
            // Only to compare: normally the wake-up flag keeps a lane where its broker thread is. The number is the word of the other
            // side and may be that of anybody, so this is not in the product.
            #[cfg(feature = "hostile")]
            if snowglob_flake::switch("PK_PIN").is_ok_and(|v| v == "1") {
                let c = 1u64 << i;
                // SAFETY: a plain system call with a valid mask.
                unsafe { libc::syscall(libc::SYS_sched_setaffinity, l.word(88) as i32, 8, &c) };
            }
            lanes.push(l.into());
        }
        add(&STATS.stubs, 1);
        LIVE.fetch_add(1, Relaxed);
        let mut s = Stub::none();
        (s.place, s.pid, s.end, s.lanes) = (Some(place), pid, Some(end), lanes);
        (s.helper, s.ran, s.broken) = (Some(calls).into(), AtomicU64::new(0), AtomicBool::new(false));
        s.cost.get_mut().unwrap_or_else(|e| e.into_inner()).set(weigh::PROCESS);
        READY.lock().unwrap().push(Arc::new(s));
        self.pause = 0;
        true
    }
}
/// PK_ANYDOOR=1, a control: a worker's descriptor is taken for a listener, whatever it is.
fn any_door() -> bool {
    snowglob_flake::switch("PK_ANYDOOR").is_ok()
}
/// The parent of the confined processes is gone, and they with it. We may not start another, and to report it as a
/// crash of the machine would cost every machine its latest changes. Whoever started us will do it again, and what
/// was acknowledged is in the log.
fn orphaned() -> ! {
    eprintln!("snowglob: the parent of the confined processes is gone or silent; ending");
    // SAFETY: ends the process.
    unsafe { libc::_exit(70) }
}
pub(super) fn hosts() -> Option<std::sync::MutexGuard<'static, Host>> {
    host().map(|h| h.lock().unwrap_or_else(|e| e.into_inner()))
}

impl Stub {
    /// Add commands. The kernel lock is held, so their order is that of the decisions. Returns the last one's number.
    /// `then`: what the process weighs with them, see `weigh`.
    pub(super) fn push(&self, ops: &mut Vec<Op>, then: u64) -> u64 {
        let mut q = self.queue.lock().unwrap();
        q.push(ops, then);
        q.last
    }
    pub(crate) fn weight(&self) -> u64 {
        self.queue.lock().unwrap().weight.get()
    }
    /// The number of the last command, if it has not been carried out. Under the kernel lock.
    pub(crate) fn behind(&self) -> Option<u64> {
        let last = self.queue.lock().unwrap().last;
        let late = (self.ran.load(Acquire) < last).then_some(last);
        trace!("w {} {}", self.pid, late.is_some() as u8);
        late
    }
    /// Return when every command up to `upto` has been carried out, by us or by another CPU. Needs no kernel lock.
    pub(crate) fn catch_up(&self, upto: u64) -> bool {
        let mut turns = 0;
        while self.ran.load(Acquire) < upto {
            // Whoever gets the helper does everybody's commands.
            let Ok(mut h) = self.helper.try_lock() else {
                turns += 1;
                if turns % 256 == 0 {
                    std::thread::yield_now();
                }
                std::hint::spin_loop();
                continue;
            };
            let (ops, last, then) = self.queue.lock().unwrap().take();
            if !ops.is_empty() {
                let t = clock();
                #[cfg(feature = "hostile")]
                snowglob_flake::book::begin(self.pid, &ops.iter().map(|o| o.0).collect::<Vec<_>>());
                let ok = h.as_mut().is_some_and(|h| h.run(&ops));
                #[cfg(feature = "hostile")]
                snowglob_flake::book::end(self.pid);
                // PK_HALFWAY=1, a control: commands that the host refused in the middle count as carried out.
                if ok || snowglob_flake::switch("PK_HALFWAY").is_ok() {
                    self.queue.lock().unwrap().done(then);
                } else {
                    // Nobody knows how far it came: it weighs the most until it is gone.
                    self.broken.store(true, Release);
                }
                STATS.ns_map.fetch_add(clock() - t, Relaxed);
            }
            self.ran.store(last, Release);
        }
        !self.broken.load(Acquire)
    }
}
