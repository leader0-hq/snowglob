//! Everything one tenant's process owns: sessions, the log, checkpoints and recovery.
use snowglob_glint::say;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{mpsc, Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use crate::auth::Auth;
use crate::image::ImageFile;
use crate::keep::{Files, Keep};
use crate::net::Net;
use crate::outbound::{Access, Outbound};
use crate::room::{count_on, judge, judge_running, Blame, Level, Limits as Bounds, Room, Use};
use crate::sched::{MakeSlot, Sched};
use crate::session::{rec, set_env, Cell, Core, Limits, Made, Mode, Msg, Out, Snap, State, Tap};
use crate::share::{no_more, Account, Share};
use crate::stored::Stored;
use crate::tmpl::{Entry, Template};
use crate::util::{hex, lock, random, unix_ns, Chan};
use crate::vm::{Input, Pid, Vm};
use crate::wal::{Dec, Enc};

/// Which program wrote a log, for people who read the message about it.
pub const ENGINE: &str = concat!("snowglob-", env!("CARGO_PKG_VERSION"), "/", env!("SNOWGLOB_ENGINE_ID"));
/// Checkpoints and templates hold plain state, which later engines can continue.
// The number counts what the rest cannot see (layout.rs): a header with other parts, a field that means something else.
const STATE: &str = concat!("state/9/", env!("SNOWGLOB_STATE_ID"));
/// The name of that layout. A machine holds registers as the processor lays them out, so its name says
/// how: another processor may not be able to load them.
pub fn state() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let (size, parts) = snowglob_flurry::host::registers();
        format!("{STATE}/registers-{size}-{parts:x}")
    })
}
/// The name for what versions from before images of more than 4 GiB would misread, though they have the same `state`: they take light fork
/// points for damaged and drop their sessions, and a large image needs more memory than there is. This name they refuse, and change nothing.
/// Everything else keeps the old name, so that they can read it.
pub fn state_since_large() -> &'static str {
    static S: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    S.get_or_init(|| state().replacen("state/", "state/large-", 1))
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Durability {
    Off,
    /// Log changed pages.
    Delta,
}
/// Where durable sessions are.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Store {
    /// A log for all, and a checkpoint for each.
    Files,
    /// `snowglob_storage::tree`. What is durable is the state.
    Tree,
}
#[derive(Clone)]
pub struct Cfg {
    /// Run even where the kernel cannot restrict file access.
    pub landlock_optional: bool,
    pub data: Option<PathBuf>,
    pub durability: Durability,
    /// `--durability acked`: stored as with `Delta`, but what a program sends (to its clients, a stream, a server outside) goes out
    /// before it is stored, also after a guest's `fsync`. Only what the API acknowledges waits for the store.
    pub acked: bool,
    pub store: Store,
    /// Size of a new `Store::Tree`. It cannot grow later.
    pub store_mib: Option<u64>,
    /// So many stretches of positions that were never stored `Store::Tree` tells apart. Tests lower it.
    pub lost_max: usize,
    /// Start although the disk has lost something that was acknowledged.
    pub accept_loss: bool,
    pub slots: usize,
    /// Address that session services are exposed on.
    pub expose_ip: IpAddr,
    /// Fixed host ports as (guest, host), for `snowglob run -p`.
    pub publish: Vec<(u16, u16)>,
    pub machine_kib: u64,
    pub tenant_kib: u64,
    /// What the first request of a new session is expected to need, until some of its template have ended. 0: nothing is expected.
    pub job_kib: u64,
    /// The most of the disk that machines may take that stand still.
    pub pause_kib: u64,
    pub max_sessions: usize,
    pub max_procs: usize,
    /// What a machine may add to its image.
    pub disk_mib: u64,
    /// The largest image that is taken, unpacked. See `Cfg::largest_image`.
    pub image_mib: u64,
    /// The most any session gets.
    pub limits: Limits,
    /// What all sessions of one key may hold on the disk. 0: no limit.
    pub key_stored_mib: u64,
    /// The memory of all machines of one key. 0: no limit.
    pub key_memory_mib: u64,
    /// What stays free on the host. None: a tenth. 0: we don't look.
    pub memory_reserve_mib: Option<u64>,
    pub default_image: String,
    /// Work, in ns of CPU time, after which a checkpoint is taken.
    pub ckpt_work: u64,
    /// What nobody synced is stored after this time, as Linux writes such data out by itself. A machine that has used less CPU time
    /// than `late_ns` since the last time gets ten times as long, so that many that only tick don't keep the disk busy.
    pub late: Duration,
    pub late_ns: u64,
    pub segment_bytes: u64,
    pub burst_max: u64,
    pub demo: bool,
    /// The web console: its pages, the sign-in and `/api/console/`. Off unless `--console` says so; without it they answer 404.
    pub console: bool,
    /// Whose word about where a request comes from counts.
    pub proxies: Vec<IpAddr>,
    /// Where browsers find us, as they write it in `Origin`, if the operator said so (`api::public_origin`).
    pub public: Option<String>,
    /// Connections arrive from a front process that serves several tenants.
    pub behind_front: bool,
    /// Ends the cookies we give out, so that the front believes the name in them.
    pub tag: String,
    /// The way outside, if the operator gave rules for it.
    pub outbound: Option<Arc<Outbound>>,
}
impl Cfg {
    /// Larger ones than 4 GiB only where their files can stay on the disk: with a data directory, and with the native engine.
    pub fn largest_image(&self) -> u64 {
        if cfg!(feature = "native") && self.data.is_some() {
            self.image_mib
        } else {
            self.image_mib.min(4096)
        }
    }
}
impl Default for Cfg {
    fn default() -> Cfg {
        Cfg {
            landlock_optional: false,
            data: None,
            durability: Durability::Delta,
            acked: false,
            store: Store::Files,
            store_mib: None,
            lost_max: 100_000,
            accept_loss: false,
            slots: std::thread::available_parallelism().map_or(1, |n| n.get()),
            expose_ip: IpAddr::from([127, 0, 0, 1]),
            publish: vec![],
            machine_kib: 512 << 10,
            tenant_kib: 8 << 20,
            job_kib: 0,
            pause_kib: u64::MAX,
            max_sessions: 100_000,
            max_procs: 1024,
            disk_mib: 1024,
            image_mib: 32 << 10,
            limits: Limits { output_kib: 8 << 10, ..Default::default() },
            key_stored_mib: 0,
            key_memory_mib: 0,
            memory_reserve_mib: None,
            default_image: "python:3.12-alpine".into(),
            ckpt_work: 2_000_000_000,
            late: Duration::from_secs(30),
            late_ns: 10_000_000,
            segment_bytes: 16 << 20,
            burst_max: 1000,
            demo: false,
            console: false,
            proxies: vec![],
            public: None,
            behind_front: false,
            tag: String::new(),
            outbound: None,
        }
    }
}

#[derive(Default)]
pub struct Stats {
    pub boots: AtomicU64,
    pub summon_ns: AtomicU64,
    pub exec_ns: AtomicU64,
    pub wal_ns: AtomicU64,
    pub execs: AtomicU64,
    pub requests: AtomicU64,
    pub errors: AtomicU64,
    pub crashes: AtomicU64,
    /// Best machines per second measured by a burst.
    pub capacity: AtomicU64,
    /// (second, boots in it, boots in the one before)
    window: Mutex<(u64, u64, u64)>,
}
impl Stats {
    pub fn boot(&self, ns: u64) {
        self.boots.fetch_add(1, Relaxed);
        self.summon_ns.fetch_add(ns, Relaxed);
        self.count(1);
    }
    pub fn count(&self, n: u64) {
        let now = unix_ns() / 1_000_000_000;
        let mut w = lock(&self.window);
        if w.0 != now {
            *w = (now, 0, if w.0 + 1 == now { w.1 } else { 0 });
        }
        w.1 += n;
    }
    pub fn rate(&self) -> u64 {
        self.count(0);
        let w = lock(&self.window);
        w.1.max(w.2)
    }
}

type Task = Box<dyn FnOnce(&Arc<Hub>) + Send>;
pub type TapFn = Box<dyn Fn(&Cell, Pid, Tap) + Send + Sync>;

pub struct Hub {
    /// Where our state is: `cfg.data`, or a place below it for this kind of processor.
    pub dir: Option<PathBuf>,
    pub elsewhere: crate::elsewhere::Elsewhere,
    pub cfg: Cfg,
    pub pause: crate::pause::Pause,
    keep: OnceLock<Arc<dyn Keep>>,
    pub sched: Sched,
    pub net: Net,
    pub auth: Auth,
    pub stats: Stats,
    pub ram_kib: AtomicU64,
    pub cells: RwLock<HashMap<String, Arc<Cell>>>,
    /// Names of deleted sessions, each with the position of the deletion, until that is durable: before, nobody may hear of it.
    leaving: Mutex<HashMap<String, u64>>,
    /// Found at the start, by name.
    pub damaged: Mutex<BTreeMap<String, Damaged>>,
    pub templates: Mutex<BTreeMap<String, Entry>>,
    /// Nameless templates that forks were made from.
    accounts: Mutex<HashMap<String, Arc<Account>>>,
    pub forks: Mutex<Vec<Arc<Template>>>,
    pub room: Arc<Room>,
    /// Behind a front: the limit for all that it gave this process, KiB (crates/base-sched/src/split.rs). `u64::MAX`: none yet.
    pub given: AtomicU64,
    /// Behind a front: the free frames that have memory, KiB, as last counted (`count_spare`). Elsewhere, and until then, all that
    /// may be there: one process can afford to count what it may keep, but each of many workers would count it for nothing.
    spare_kib: AtomicU64,
    /// The number of each key, on which its memory is counted.
    numbers: Mutex<HashMap<String, u16>>,
    pub building: AtomicBool,
    pub tap: OnceLock<TapFn>,
    /// Threads that run guests may not open files; they send such work here.
    clerk: Mutex<mpsc::Sender<Task>>,
    pub recovered: Mutex<Recovered>,
    /// An unused machine of the kind in use, for decoding. It is never run; only decoded copies are mutable and runnable.
    pub(crate) kind: Box<dyn Vm>,
    _lock: Option<std::fs::File>,
}
#[derive(Default, Clone, Debug)]
pub struct Recovered {
    pub sessions: usize,
    pub records: usize,
    pub ms: f64,
    pub failed: Vec<String>,
}
/// A session that is known to exist and can't be read as it was acknowledged. Its name stays taken: an empty or an older machine
/// under it would be wrong without anybody noticing.
#[derive(Clone, Debug)]
pub struct Damaged {
    pub sid: u64,
    /// It was stored at least up to here.
    pub at: u64,
    pub why: String,
}

pub(crate) fn invalid(m: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, m.into())
}
/// Two servers writing the same files would destroy them. The kernel drops the lock with the
/// process, however that ends.
fn own(dir: &Path) -> io::Result<std::fs::File> {
    use std::os::fd::AsRawFd;
    let f = std::fs::File::options().create(true).truncate(false).write(true).open(dir.join("lock"))?;
    // A predecessor may still be saving its sessions.
    for i in 0..1500 {
        if i == 50 {
            eprintln!("snowglob: {} is in use by another snowglob; waiting up to 30 s for it to end", dir.display());
        }
        // SAFETY: a plain call on a descriptor we own.
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(f);
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    Err(io::Error::other(format!("{} is in use by another process", dir.display())))
}
/// What to do with something written as `f`, which is not our `state()`.
fn other_state(f: &str) -> String {
    // Is only the end another? Then it is not the version. Older ones named no processor.
    let processor = f.starts_with(&format!("{STATE}/registers-"));
    let what = if processor {
        "on a processor of the kind that wrote it"
    } else if !f.contains("/native-") {
        "with the version that wrote it (if that ran programs for RISC-V, as the default did until December 2026: no later one does)"
    } else {
        "with the version that wrote it (`snowglob version` names what it reads)"
    };
    format!("was written as {f}, but this version reads {} here. Nothing was changed. Go on {what}, or start this one with another data directory", state())
}

/// Fail if an intact file holds state in another format. Such files are fine, just not for us, so
/// they must not be mistaken for damaged ones and put aside.
pub(crate) fn same_state(p: &Path) -> io::Result<()> {
    match ImageFile::load(p).ok().and_then(|(_, meta, _)| Dec(&meta).s()) {
        Some(f) if f != state() && f != state_since_large() => {
            Err(io::Error::new(io::ErrorKind::Unsupported, format!("{} {}", p.display(), other_state(&f))))
        }
        _ => Ok(()),
    }
}

/// A new copy, and what was true of it before it began to run: afterwards a busy one may keep its lock for long.
pub struct Forked {
    pub cell: Arc<Cell>,
    pub cwd: String,
    /// Ports of its services inside and outside.
    pub ports: Vec<(u16, u16)>,
}
impl Hub {
    /// What makes sessions durable, if they are to be.
    pub fn keep(&self) -> Option<&Arc<dyn Keep>> {
        self.keep.get()
    }
    /// Open the data directory, recover what is in it and start the service threads.
    pub fn open(cfg: Cfg, auth: Auth, make: MakeSlot, kind: Box<dyn Vm>) -> io::Result<Arc<Hub>> {
        if let Some(d) = &cfg.data {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d)?;
        }
        let lock_file = cfg.data.as_deref().map(own).transpose()?;
        let (dir, elsewhere) = match cfg.data.as_deref().map(crate::elsewhere::look).transpose()? {
            Some((d, e)) => (Some(d), e),
            None => Default::default(),
        };
        if let Some(d) = &dir {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(d)?;
        }
        let (clerk, tasks) = mpsc::channel::<Task>();
        let hub = Arc::new(Hub {
            pause: Default::default(),
            sched: Sched::new(cfg.slots, make),
            net: Net::new()?,
            auth,
            keep: OnceLock::new(),
            stats: Stats::default(),
            ram_kib: AtomicU64::new(0),
            cells: RwLock::default(),
            leaving: Mutex::default(),
            damaged: Mutex::default(),
            templates: Mutex::default(),
            forks: Mutex::default(),
            room: Arc::new(Room::new(cfg.memory_reserve_mib)),
            given: AtomicU64::new(u64::MAX),
            spare_kib: AtomicU64::new(crate::room::SPARE),
            numbers: Mutex::default(),
            accounts: Mutex::default(),
            building: AtomicBool::new(false),
            tap: OnceLock::new(),
            clerk: Mutex::new(clerk),
            recovered: Mutex::default(),
            kind,
            dir,
            elsewhere,
            cfg,
            _lock: lock_file,
        });
        let h = hub.clone();
        std::thread::Builder::new().name("clerk".into()).spawn(move || {
            for t in tasks {
                if catch_unwind(AssertUnwindSafe(|| t(&h))).is_err() {
                    say!("", "background", "snowglob: background task failed");
                }
            }
        })?;
        // Behind a front the limit grows in steps as this tenant holds more: a guest that reads pages of an image waits for the next one.
        #[cfg(feature = "native")]
        if hub.cfg.behind_front {
            snowglob_flake::cold::set_patience(READ_PATIENCE_MS);
        }
        let h = Arc::downgrade(&hub);
        hub.room.start(move || h.upgrade().map_or(0, |h| h.most_read()))?;
        hub.net.start(&hub)?;
        if let Some(o) = &hub.cfg.outbound {
            o.start(&hub)?;
        }
        hub.recover()?;
        match hub.keep() {
            Some(k) => k.clone().start(hub.clone())?,
            None => {
                let h = hub.clone();
                std::thread::Builder::new().name("forks".into()).spawn(move || loop {
                    std::thread::sleep(Duration::from_secs(1));
                    h.drop_forks();
                })?;
            }
        }
        let h = hub.clone();
        std::thread::Builder::new().name("pause".into()).spawn(move || crate::pause::tend(&h, &h.sched.quit))?;
        for i in 0..hub.sched.slots() {
            let h = hub.clone();
            std::thread::Builder::new().name(format!("worker{i}")).spawn(move || {
                crate::sandbox::guest_thread();
                h.sched.work(|c| crate::session::drive(&h, &c, Mode::Worker));
            })?;
        }
        // Warm the samples again in this process, the default template first.
        let mut known: Vec<_> = lock(&hub.templates).values().filter_map(|e| e.t.clone()).filter(|t| t.main.is_none()).collect();
        known.sort_by_key(|t| t.name != "default");
        if !known.is_empty() {
            // SAFETY: these published templates' private machines have no guest CPUs; only disposable copies run.
            unsafe { hub.warm_code(known.iter().map(|t| t.warm_up_job()).collect()) }?;
        }
        Ok(hub)
    }
    /// Run `f` on a thread that may use the file system.
    pub fn defer(&self, f: impl FnOnce(&Arc<Hub>) + Send + 'static) {
        let _ = lock(&self.clerk).send(Box::new(f));
    }

    // ---- sessions ----

    /// What memory looks like for the key with this number, and the limits.
    fn memory(&self, number: u16) -> (Use, Bounds) {
        let (all, own, others) = crate::room::held(number);
        let held = (all as u64 * 4, own as u64 * 4, others as u64 * 4);
        let mut u = crate::room::usage(held, self.room.now(held.0), self.sockets(), self.cfg.behind_front, self.room.reserve);
        u.all = u.all - crate::room::SPARE + self.spare_kib.load(Relaxed).min(crate::room::SPARE);
        (u, Bounds { all: self.cfg.tenant_kib.min(self.given.load(Relaxed)), key: self.cfg.key_memory_mib << 10 })
    }
    /// All that this process holds, as the limit for all counts it, KiB: what it tells its front. Counts the spare frames first.
    pub fn holds(&self) -> u64 {
        #[cfg(feature = "native")]
        self.spare_kib.store(snowglob_flake::spare() as u64 * 4, Relaxed);
        self.memory(0).0.all
    }
    /// How much may still be taken, by whoever may take it.
    pub fn room_mib(&self) -> u64 {
        let (u, l) = self.memory(0);
        l.all.saturating_sub(u.all).min(u.host.unwrap_or(u64::MAX)) >> 10
    }
    /// Who has to give back something for a machine of this key: only those of the key if it is the reason, or whoever holds the most.
    /// None: nobody, it may grow.
    pub fn blamed(&self, number: u16) -> Option<Blame> {
        let (u, l) = self.memory(number);
        judge_running(&u, &l).err().map(|f| f.blame(&u, &l))
    }
    /// Whether a machine of the key `number` with `kib` on the disk may come back (`room::comes_back`). `gone`: one of the key `n` with so
    /// many KiB goes to the disk first.
    pub fn comes_back(&self, number: u16, kib: u64, alone: bool, gone: Option<(u16, u64)>) -> bool {
        let (u, l) = self.memory(number);
        crate::room::comes_back(&u, &l, kib, alone, gone.map(|(n, g)| (n == number, g)))
    }
    /// The session, other than this one, of which the most could be taken back: of its key, or of all.
    pub fn largest_other(&self, me: &Arc<Cell>, blame: Blame) -> Option<Arc<Cell>> {
        let g = self.cells.read().unwrap_or_else(|e| e.into_inner());
        let of = |c: &&Arc<Cell>| !Arc::ptr_eq(c, me) && (!blame.key || c.number == me.number);
        g.values().filter(of).max_by_key(|c| c.takes()).cloned()
    }
    /// What the front gives this server, KiB, a part of the host: its memory, and of that what waits for the disk.
    pub fn give(&self, kib: u64) {
        self.given.store(kib, Relaxed);
        if let Some(k) = self.keep() {
            k.hold_at_most(waiting(kib));
        }
    }
    /// Reading the files of a large image takes memory too, and is charged to nobody. It ends before the limit, at which all others would be
    /// stopped: only machines of large images notice. `Room` ends it earlier where the host has less.
    fn most_read(&self) -> u64 {
        read_most(self.cfg.tenant_kib, self.given.load(Relaxed), self.sockets())
    }
    /// Buffers of the host's kernel for connections of one tenant (`SOCKETS`), behind a front and with rules for the outside.
    fn sockets(&self) -> u64 {
        if self.cfg.behind_front && self.cfg.outbound.is_some() {
            SOCKETS
        } else {
            0
        }
    }
    /// The number on which the memory of a key is counted. Nobody's, such as machines of the command line, is 0.
    pub fn number(&self, key: &str) -> u16 {
        if key.is_empty() {
            return 0;
        }
        let mut g = lock(&self.numbers);
        // Keys that come after so many others share the last number, and its limit.
        let next = u16::try_from(g.len() + 1).unwrap_or(u16::MAX);
        *g.entry(key.into()).or_insert(next)
    }
    #[cfg(test)]
    pub fn has_number(&self, key: &str) -> bool {
        lock(&self.numbers).contains_key(key)
    }
    /// Whether the key with this number may use more memory, and why not. Machines, histories, branches and templates count, what we
    /// need ourselves too.
    /// `running`: for a machine that is there already.
    pub fn may_grow(&self, number: u16, running: bool) -> Result<(), (u16, String)> {
        let (u, l) = self.memory(number);
        let r = if running { judge_running(&u, &l) } else { judge(&u, &l) };
        r.map_err(|f| (f.status(), f.text(&u, &l)))
    }
    /// How much is left for all, for `pause`.
    pub fn level(&self) -> Level {
        let (u, l) = self.memory(0);
        crate::room::level(&u, &l)
    }
    /// Why whoever has this number gets no more.
    pub fn why(&self, number: u16) -> String {
        self.may_grow(number, true).err().map_or_else(|| self.level().why(), |e| e.1)
    }
    /// Whoever wants more waits until others have made room, if need be from the disk.
    pub fn waits(&self) -> bool {
        cfg!(feature = "native") && self.cfg.data.is_some()
    }
    /// A new machine may be made. If only memory is short that others may give back, it waits with its first request instead.
    fn may_come(&self, owner: &str) -> Result<(), (u16, String)> {
        let (u, l) = self.memory(self.number(owner));
        match crate::room::may_come(judge(&u, &l), self.waits(), || self.level().bottom()) {
            Err(f) => Err((f.status(), f.text(&u, &l))),
            Ok(()) => self.not_full(),
        }
    }
    /// Whether `owner` may have another machine, as far as memory goes. One that stores nothing needs no more than that.
    pub fn memory_for(&self, owner: &str) -> Result<(), (u16, String)> {
        self.may_grow(self.number(owner), false)
    }
    /// Why `owner` may add nothing at the moment.
    pub fn no_room(&self, owner: &str) -> Result<(), (u16, String)> {
        self.memory_for(owner)?;
        self.not_full()
    }
    fn not_full(&self) -> Result<(), (u16, String)> {
        self.writable()?;
        if self.keep().is_some_and(|k| k.full()) {
            return Err((507, "the store is full; delete sessions".into()));
        }
        Ok(())
    }
    /// The keys that hold something on the disk, or did.
    pub fn accounts(&self) -> Vec<Arc<Account>> {
        lock(&self.accounts).values().cloned().collect()
    }
    pub fn account(&self, key: &str) -> Option<Arc<Account>> {
        // Nobody's: made on the command line of the server's host.
        (!key.is_empty()).then(|| {
            let make = || Arc::new(Account::new(key, self.cfg.key_stored_mib.saturating_mul(1 << 20)));
            lock(&self.accounts).entry(key.into()).or_insert_with(make).clone()
        })
    }
    /// The share of something that `key` made of `base`. It may have what it asked for, up to what the server allows now: an operator
    /// who raises that helps those who are stuck.
    pub(crate) fn share_of(&self, key: &str, base: Option<&Arc<Template>>, max_mib: u64) -> Share {
        // An image is there for everybody.
        let below = base.filter(|t| t.base.is_some()).map_or(0, |t| t.share.all());
        let most = self.cfg.limits.stored_mib;
        let max = if max_mib == 0 || (most > 0 && most < max_mib) { most } else { max_mib };
        Share::new(self.account(key), self.cfg.store == Store::Files, below, max)
    }
    /// Names of sessions that this processor can't go on with stay taken: back on theirs there would be two.
    pub fn free(&self, name: Option<&str>) -> Result<(), (u16, String)> {
        match name.and_then(|n| Some((n, self.elsewhere.get(n)?))) {
            Some((n, why)) => Err((409, format!("the session '{n}' can't be used here. It was {why}. It is unharmed and works there"))),
            None => Ok(()),
        }
    }
    /// Nothing is begun while it could not be stored.
    pub fn writable(&self) -> Result<(), (u16, String)> {
        match self.keep().and_then(|k| k.trouble()) {
            Some(why) => Err((507, format!("nothing can be stored at the moment, and nothing was done: {why}"))),
            None => Ok(()),
        }
    }
    /// Delete sessions that are past their time. Called about once a second.
    pub fn expire(self: &Arc<Hub>) {
        let g = self.cells.read().unwrap_or_else(|e| e.into_inner());
        let old: Vec<_> = g.values().filter(|c| c.expired(c.clients.load(Relaxed) > 0)).cloned().collect();
        drop(g);
        let stale = |c: &&Arc<Cell>| {
            let (used, saved) = (c.used_ns.load(Relaxed), c.used_saved.load(Relaxed));
            c.durable && c.limits.idle_s > 0 && used.saturating_sub(saved) > (c.limits.idle_s * 50_000_000).max(1_000_000_000)
        };
        let g = self.cells.read().unwrap_or_else(|e| e.into_inner());
        let late: Vec<_> = g.values().filter(stale).cloned().collect();
        drop(g);
        late.iter().for_each(|c| c.send_away(self, Msg::Used));
        for c in old {
            let r = Arc::new(Chan::default());
            c.send_away(self, Msg::Expire(r.clone()));
            // A machine that does not answer now is asked again.
            if matches!(r.recv(Duration::from_secs(5)), Some(Out::Val { r: Ok(_), .. })) {
                self.forget(&c);
            }
        }
    }

    /// What has to be durable before anybody hears that there is no session `name`, or which ones there are.
    pub fn left(&self, name: Option<&str>) -> u64 {
        let l = lock(&self.leaving);
        name.map_or_else(|| l.values().max(), |n| l.get(n)).copied().unwrap_or(0)
    }
    /// An error if there is one of this name that can't be read.
    pub fn sound(&self, name: &str) -> Result<(), (u16, String)> {
        lock(&self.damaged).get(name).map_or(Ok(()), |d| {
            Err((
                409,
                format!(
                    "session '{name}' is damaged: {}. Its files were left alone. Restore the data directory from a copy, or delete the \
                     session; with --accept-loss the server starts with what is left",
                    d.why
                ),
            ))
        })
    }
    /// Give up a damaged one. Needs the file system. The position to commit, or `None` if there is no such session.
    pub fn delete_damaged(&self, name: &str) -> Option<u64> {
        let mut g = lock(&self.damaged);
        let lsn = self.keep()?.delete_damaged(g.get(name)?.sid)?;
        lock(&self.leaving).insert(name.into(), lsn);
        g.remove(name);
        Some(lsn)
    }
    pub fn cell(&self, name: &str) -> Option<Arc<Cell>> {
        self.cells.read().unwrap_or_else(|e| e.into_inner()).get(name).cloned()
    }
    /// A machine to start with, and whether it could get the files it needs for the network.
    pub(crate) fn clone_template(
        t: &Template,
        env: &[(String, String)],
        wall: u64,
        seed: Option<[u8; 32]>,
        access: Option<&Access>,
    ) -> (Core, Result<(), String>) {
        // SAFETY: `Template`'s constructors require rest for every copy; only this new copy will run.
        let mut vm = unsafe { t.vm().dup() };
        // Without a seed it is an exact copy, which has the time of the original as well.
        if let Some(seed) = seed {
            vm.apply(&Input::Identity { wall, seed });
        }
        let mut e = t.env.clone();
        if !env.is_empty() {
            let e = Arc::make_mut(&mut e);
            env.iter().for_each(|(k, v)| set_env(e, k, v));
        }
        vm.apply(&Input::Network(access.is_some()));
        let files = access.filter(|a| a.files().is_some()).map_or(Ok(()), |a| a.furnish(&mut *vm, Arc::make_mut(&mut e)));
        let mut s = State::new(vm, t.cwd.clone(), e, t.rpc);
        s.resume(&t.carried, seed.is_none());
        (Core::new(s, wall), files)
    }
    /// A machine nobody else can find, which is thrown away after one operation. It stores nothing, so it goes on while the disk is full.
    pub fn ephemeral(&self, t: &Arc<Template>, env: &[(String, String)], owner: &str) -> Result<Arc<Cell>, (u16, String)> {
        self.memory_for(owner)?;
        let number = self.number(owner);
        let _counted = count_on(number);
        let core = Hub::clone_template(t, env, unix_ns(), Some(random()), None).0;
        let mut cell = Cell::new(0, String::new(), t.clone(), false, core, self.cfg.limits);
        Arc::get_mut(&mut cell).unwrap().number = number;
        self.pause.nameless(&cell);
        Ok(cell)
    }
    /// The named session, created if needed. Returns whether it is new and its log position.
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        &self,
        name: Option<&str>,
        t: &Arc<Template>,
        env: &[(String, String)],
        limits: Limits,
        access: Option<Arc<Access>>,
        durable: bool,
        owner: &str,
    ) -> Result<(Arc<Cell>, bool, u64), (u16, String)> {
        self.may_come(owner)?;
        let number = self.number(owner);
        let _counted = count_on(number);
        // If its last change was not stored, whoever made it was told. This is about whether it is there.
        let there = |c: &Arc<Cell>| {
            let last = c.last_lsn.load(Relaxed);
            (c.clone(), false, if self.keep().is_some_and(|k| k.lost(last)) { 0 } else { last })
        };
        // Before a machine is copied, which costs time and memory. Looked at again below: somebody may be faster.
        if let Some(c) = name.and_then(|n| self.cell(n)) {
            return Ok(there(&c));
        }
        if self.cells.read().unwrap_or_else(|e| e.into_inner()).len() >= self.cfg.max_sessions {
            return Err((429, "too many sessions".into()));
        }
        if let Some(why) = self.account(owner).filter(|_| durable).and_then(|k| no_more(&k)) {
            return Err((507, why));
        }
        self.free(name)?;
        let name = name.map_or_else(|| format!("s-{}", hex(&random::<8>())), String::from);
        self.sound(&name)?;
        if durable && self.keep().is_some() {
            self.stored(t)?;
        }
        let limits = limits.under(self.cfg.limits);
        let (sid, wall, seed) = (u64::from_le_bytes(random()) >> 1, unix_ns(), random::<32>());
        let (core, files) = Hub::clone_template(t, env, wall, Some(seed), access.as_deref());
        files.map_err(|e| (400, e))?;
        let mut cell = Cell::new(sid, name.clone(), t.clone(), durable && self.keep().is_some(), core, limits);
        let c = Arc::get_mut(&mut cell).unwrap();
        (c.access, c.number) = (access, number);
        if c.durable {
            lock(&c.ck).made = Some(Made { env: env.to_vec(), wall, seed: Some(seed) });
            c.share = Arc::new(self.share_of(owner, Some(t), limits.stored_mib));
        }
        if let Some(w) = self.keep() {
            c.first_lsn = w.durable();
        }
        // Not under the lock, which everybody needs: a disk that stalls would stop those who store nothing, and /healthz.
        let room = self.keep().filter(|_| cell.durable).map(|w| w.room());
        let mut g = self.cells.write().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get(&name) {
            return Ok(there(c));
        }
        if g.len() >= self.cfg.max_sessions {
            return Err((429, "too many sessions".into()));
        }
        let mut lsn = 0;
        if let (Some(w), Some(room)) = (self.keep().filter(|_| cell.durable), room) {
            let mut e = Enc(vec![rec::CREATE]);
            e.u(sid).s(&name).u(t.id).u(wall).b(&seed).pairs(env).u(unix_ns());
            limits.encode(&mut e);
            e.s(owner);
            Access::encode(cell.access.as_deref(), &mut e);
            lsn = w.create(room, &cell, &e.0);
        }
        g.insert(name, cell.clone());
        Ok((cell, true, lsn))
    }
    /// Make sessions of a copy taken by `Msg::Fork`: all of `names`, or none. The copy is stored once,
    /// apart from its parent, and each session is one log record. Needs the file system, so
    /// call it through `defer`. Commit the returned position before announcing them.
    #[allow(clippy::too_many_arguments)]
    pub fn fork(
        self: &Arc<Hub>,
        parent: &Cell,
        s: Snap,
        names: Vec<String>,
        exact: bool,
        limits: Limits,
        access: Option<Arc<Access>>,
        owner: &str,
    ) -> Result<(Vec<Forked>, u64), (u16, String)> {
        self.no_room(owner)?;
        let number = self.number(owner);
        let _counted = count_on(number);
        let limits = limits.under(self.cfg.limits);
        // What the copies share with their parent from the start, as it was counted before the copy was taken: afterwards none of it is
        // the parent's own, and whether a count was due then decided whether each copy waited for all of it again.
        let had = s.had_kib;
        // SAFETY: `Snap` can be made only between guest turns; optional secret renewal settles again before this call.
        let t = unsafe { self.fork_point(parent, s, owner) }?;
        let keep = self.keep().filter(|_| parent.durable);
        let (mut cells, mut recs) = (vec![], vec![]);
        for name in names {
            let sid = u64::from_le_bytes(random()) >> 1;
            // The parent's clock goes on in the copy, or timers that run there would start again.
            let (wall, seed) = (t.carried.wall(t.vm()), (!exact).then(random::<32>));
            let mut e = Enc(vec![rec::CREATE]);
            e.u(sid).s(&name).u(t.id).u(wall).b(seed.as_ref().map_or(&[][..], |s| s)).pairs(&[]).u(unix_ns());
            limits.encode(&mut e);
            e.s(owner);
            Access::encode(access.as_deref(), &mut e);
            recs.push(e.0);
            let (core, files) = Hub::clone_template(&t, &[], wall, seed, access.as_deref());
            files.map_err(|e| (400, e))?;
            let mut cell = Cell::new(sid, name, t.clone(), keep.is_some(), core, limits);
            let c = Arc::get_mut(&mut cell).unwrap();
            (c.access, c.number) = (access.clone(), number);
            c.had_kib = AtomicU64::new(had);
            if c.durable {
                lock(&c.ck).made = Some(Made { env: vec![], wall, seed });
                c.share = Arc::new(self.share_of(owner, Some(&t), limits.stored_mib));
            }
            if let Some(w) = keep {
                c.first_lsn = w.durable();
            }
            cells.push(cell);
        }
        // Each has a head of its own (name, network policies, key), which may be longer than its parent's. One whose first state is over
        // what a record holds could never be stored, and would hold the log for as long as it exists.
        if let Some(k) = keep {
            k.can_store(&cells).map_err(|why| (507, format!("no copy was made, its state could not be stored: {why}")))?;
        }
        let mut lsn = 0;
        // One for each record, all before the lock: after the first wait the others are there at once.
        let mut rooms: Vec<_> = keep.map_or(vec![], |w| recs.iter().map(|_| w.room()).collect());
        {
            let mut g = self.cells.write().unwrap_or_else(|e| e.into_inner());
            if let Some(c) = cells.iter().find(|c| g.contains_key(&c.name)) {
                return Err((409, format!("a session named '{}' exists", c.name)));
            }
            if g.len() + cells.len() > self.cfg.max_sessions {
                return Err((429, "too many sessions".into()));
            }
            for (c, r) in cells.iter().zip(&recs) {
                if let (Some(w), Some(room)) = (keep, rooms.pop()) {
                    lsn = w.create(room, c, r);
                }
                g.insert(c.name.clone(), c.clone());
            }
        }
        let start = |c: Arc<Cell>| {
            let mut core = lock(&c.core);
            core.sync_services(self, &c);
            let f = Forked { cwd: core.s.cwd.clone(), ports: core.bound.iter().map(|(p, b)| (*p, b.host_port)).collect(), cell: c.clone() };
            drop(core);
            // It may have work to do or timers to set.
            c.tick(&self.sched);
            f
        };
        Ok((cells.into_iter().map(start).collect(), lsn))
    }
    /// Remove a deleted session from the index. Its files go away in the background.
    pub fn forget(&self, cell: &Arc<Cell>) {
        let mut g = self.cells.write().unwrap_or_else(|e| e.into_inner());
        // Two may delete it at once, and by the time the second gets here the name may belong to a new one.
        if !g.get(&cell.name).is_some_and(|c| Arc::ptr_eq(c, cell)) {
            return;
        }
        if let Some(k) = self.keep().filter(|_| cell.durable) {
            let (mut l, durable) = (lock(&self.leaving), k.durable());
            l.retain(|_, lsn| *lsn > durable);
            l.insert(cell.name.clone(), cell.last_lsn.load(Relaxed));
        }
        g.remove(&cell.name);
        drop(g);
        // The control of a crash without its record (PK_CRASHNOREC=record) leaves the file too: without a durable record of the
        // deletion nothing may be erased, and erasing it all the same hid the missing record from the check after a restart.
        let planted = snowglob_flake::switch("PK_CRASHNOREC").is_ok_and(|h| h == "record");
        if cell.durable && !planted {
            let c = cell.clone();
            self.defer(move |h| h.erase(&c));
        }
    }
    fn erase(&self, cell: &Cell) {
        if let Some(k) = self.keep() {
            k.erase(cell);
        }
    }

    // ---- checkpoints ----

    /// A good moment for one.
    ///
    /// # Safety
    /// No guest of `core` or its history may run or begin while the frozen copy is made.
    pub unsafe fn checkpoint(&self, cell: &Arc<Cell>, core: &mut Core) {
        if let Some(k) = self.keep().filter(|_| cell.durable && !core.deleted) {
            // SAFETY: the caller keeps this core and its history at rest.
            unsafe { k.checkpoint(cell, core) };
        }
    }

    // ---- recovery ----

    fn recover(self: &Arc<Hub>) -> io::Result<()> {
        let Some(dir) = self.dir.clone() else { return Ok(()) };
        let t0 = Instant::now();
        // Pages read at this start are shared by their contents, so that copies keep across the restart what they
        // shared while running (issue #176). It dies with the recovery: what it holds is held by the machines too.
        let seen = crate::room::Seen::default();
        let mut by_id = self.load_templates(&dir, &seen)?;
        let mut info = Recovered::default();
        let (cells, keep) = match self.cfg.store {
            Store::Files => Files::recover(self, &dir, &mut by_id, &mut info, &seen)?,
            Store::Tree => Stored::recover(self, &dir, &mut by_id, &mut info)?,
        };
        info.failed.iter().for_each(|f| eprintln!("snowglob: recovery: {f}"));
        if let Some(k) = keep {
            let (n, o) = (self.net.waker(), self.cfg.outbound.clone());
            k.set_hook(Box::new(move || {
                n.wake();
                o.iter().for_each(|o| o.wake());
            }));
            let _ = self.keep.set(k);
        }
        let mut g = self.cells.write().unwrap_or_else(|e| e.into_inner());
        for c in &cells {
            g.insert(c.name.clone(), c.clone());
        }
        drop(g);
        for c in &cells {
            let r = catch_unwind(AssertUnwindSafe(|| {
                let mut core = lock(&c.core);
                core.go_live(self, c);
                // SAFETY: recovery decoded this core and has not given it a guest turn; `go_live` only repairs host-side state.
                unsafe { self.checkpoint(c, &mut core) };
                drop(core);
                c.tick(&self.sched);
            }));
            if r.is_err() {
                // It stays on disk, but nobody can use it in this state.
                eprintln!("snowglob: recovery: session {} does not work", c.name);
                info.failed.push(format!("session {}: the machine crashed", c.name));
                if !self.cfg.accept_loss {
                    let d = Damaged { sid: c.sid, at: c.last_lsn.load(Relaxed), why: "it can't be started again".into() };
                    lock(&self.damaged).insert(c.name.clone(), d);
                }
                self.cells.write().unwrap_or_else(|e| e.into_inner()).remove(&c.name);
            }
        }
        info.ms = t0.elapsed().as_secs_f64() * 1e3;
        self.drop_unused_templates(&dir, by_id);
        // They take memory before anybody used them, and may have to make room.
        for c in self.cells.read().unwrap_or_else(|e| e.into_inner()).values() {
            lock(&c.core).count_own(c);
        }
        *lock(&self.recovered) = info;
        Ok(())
    }
    pub(crate) fn recreate(&self, sid: u64, lsn: u64, d: &mut Dec, by_id: &HashMap<u64, Arc<Template>>) -> Option<Arc<Cell>> {
        let (name, tid, wall) = (d.s()?, d.u()?, d.u()?);
        let (seed, env) = (d.b()?, d.pairs()?);
        let seed = if seed.is_empty() { None } else { Some(seed.try_into().ok()?) };
        let (created, limits, owner) = (d.u()?, Limits::decode(d)?, d.s()?);
        let access = Access::decode(d, self.cfg.outbound.as_deref())?;
        let t = by_id.get(&tid)?;
        let number = self.number(&owner);
        let _counted = count_on(number);
        let (core, files) = Hub::clone_template(t, &env, wall, seed, access.as_deref());
        if let Err(e) = files {
            // An older version made it without a word. Its owner shouldn't lose it for that.
            say!(&name, "network", "snowglob: the network of {name} does not work: {e}");
        }
        let mut cell = Cell::new(sid, name, t.clone(), true, core, limits);
        let c = Arc::get_mut(&mut cell)?;
        (c.created_ns, c.access, c.number) = (created, access, number);
        lock(&c.ck).made = Some(Made { env, wall, seed });
        c.share = Arc::new(self.share_of(&owner, Some(t), limits.stored_mib));
        c.last_lsn = AtomicU64::new(lsn);
        c.first_lsn = 0;
        Some(cell)
    }
    /// Finish running slices, write final checkpoints and close the log.
    pub fn shutdown(self: &Arc<Hub>) {
        self.sched.stop();
        let _ = self.auth.save();
        let mut cells: Vec<Arc<Cell>> = self.cells.read().unwrap_or_else(|e| e.into_inner()).values().cloned().collect();
        // In the order they were made, so that a stop goes the same way each time.
        cells.sort_by_key(|c| c.created_ns);
        if let Some(k) = self.keep() {
            // SAFETY: `sched.stop` has finished every running slice before final states are written.
            unsafe { k.finish(&cells) };
        }
    }
}

/// Buffers of the host's kernel for connections of one tenant, KiB: 96 to the outside and 96 to services, up to 1 MiB each. A worker with
/// rules for the outside counts them from its start, and the front takes it to hold them before it said anything.
pub const SOCKETS: u64 = 192 << 10;
/// How long a guest waits at the limit for room for a page of an image, behind a front: the front gives more every 20 ms as a tenant holds
/// more, and `Room` looks every second.
const READ_PATIENCE_MS: u64 = 3000;
/// KiB in frames up to which the files of a large image may be read, less the host kernel's buffers for connections: 7/8 of the limit,
/// so that it ends before the limit at which all others would be stopped. Behind a front the limit is what the front gives, a part of the
/// host, which changes: with `--tenant-mib` alone 8 tenants of 1.5 GiB could each read 672 MiB of pages that count on nobody. That part
/// is the whole of it: it is at least the floor (`split::limits`), and grows only as this tenant holds more.
fn read_most(tenant: u64, given: u64, sockets: u64) -> u64 {
    match given < tenant {
        true => given,
        false => tenant / 8 * 7,
    }
    .saturating_sub(sockets)
}

/// Bytes that may wait in memory for the disk, of a part of `kib`: a sixteenth, as two batches of it may be there, the one that is
/// written and the next.
fn waiting(kib: u64) -> usize {
    usize::try_from(kib.saturating_mul(1 << 10) / 16).unwrap_or(usize::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A worker reads no more pages of images than its part, which the front gives; without a front, 7/8 of its limit.
    #[test]
    fn pages_of_images_stay_within_what_the_front_gives() {
        assert_eq!(read_most(768 << 10, 150 << 10, 0), 150 << 10);
        assert_eq!(read_most(768 << 10, 150 << 10, 192 << 10), 0);
        assert_eq!(read_most(8 << 20, u64::MAX, 0), 7 << 20);
        assert_eq!(read_most(100 << 10, 1 << 40, 0), (100 << 10) / 8 * 7);
    }
    /// With eight tenants in 1.5 GiB a part is 150 MiB, and 9 MiB of it may wait: two batches are an eighth.
    #[test]
    fn what_may_wait_is_a_sixteenth_of_the_part() {
        assert_eq!(waiting(150 << 10), (150 << 20) / 16);
        // Nothing given, as without a front: as large as it gets, and the log takes no more than its own `BUFFER`.
        assert!(waiting(u64::MAX) >= 64 << 20);
    }

    /// The advice is what an operator follows: a search for another processor doesn't help against another version.
    #[test]
    fn what_a_refusal_blames() {
        assert!(other_state(&format!("{STATE}/registers-1-2")).contains("on a processor"));
        for f in [
            "state/0/x".into(),
            STATE.replace("state/", "state/0"),
            if cfg!(feature = "native") { STATE.into() } else { "state/4/y".into() },
        ] {
            let said = other_state(&f);
            assert!(said.contains("with the version that wrote it") && said.contains(&f), "{said}");
        }
    }
}
