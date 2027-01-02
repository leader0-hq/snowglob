//! A session: one machine value, its undo history and branches, and the state machine that drives it.
//!
//! All interaction goes through a mailbox. Whoever finds the machine idle drives it (`drive`):
//! usually the thread that has just parsed the request, otherwise a worker. Nothing here blocks on
//! disk or network; results carry the log position that must be durable before they are released.
use snowglob_glint::say;
use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use snowglob_net::{Names, Questions};

use crate::hub::Hub;
use crate::image::{ImageFile, Pager};
use crate::outbound::{Access, Outbound, OURS};
use crate::pause;
use crate::room::{count_on, net, Blame};
use crate::sched::{Armed, Kind, Sched};
use crate::share::Share;
use crate::tmpl::Template;
use crate::util::{hex, lock, random, since_ns, unix_ns, Chan, J};
use crate::vm::{ConnId, Event, Input, Pid, Run, Slot, Vm};
use crate::wal::{Dec, Enc};
use snowglob_flake::held::made;

pub const ENV_FILE: &str = "/.snowglob-env";
pub(crate) const WRAP: &str = "trap 'export -p >/.snowglob-env 2>/dev/null' EXIT; eval \"$1\"";
/// Nanoseconds per scheduling slice.
pub(crate) const SLICE: u64 = 4_000_000;
/// What a machine may run before the worker looks at the others. SNOWGLOB_NO_SLICE=1, the control: a turn ends only when the machine
/// rests or is told to stop.
fn turn() -> u64 {
    static ENDLESS: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    // Not u64::MAX: a guest adds it to its count of instructions.
    if *ENDLESS.get_or_init(|| snowglob_flake::switch("SNOWGLOB_NO_SLICE").is_ok()) {
        u64::MAX / 2
    } else {
        SLICE
    }
}
/// Output that a stream may have, as a multiple of what fits into one reply. It waits in memory if the
/// client is slow.
const STREAM: usize = 8;
/// After an undo or a checkout the snapshots of so many commands are prepared for the next one.
const RETURNS: u32 = 8;
/// So many slices the programs of a machine have for ending before it is stored with what is left of them.
const ENDING: u32 = 100;
const MAX_HISTORY: usize = 64;
const MAX_BRANCHES: usize = 64;

/// What one session may use. 0 means no limit.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Limits {
    /// Seconds of CPU time over its whole life, at a billion guest instructions each. Counting
    /// instructions gives the same answer on every host and after a recovery.
    pub cpu_s: u64,
    /// Seconds without requests or clients after which the session is deleted.
    pub idle_s: u64,
    /// Seconds after which it is deleted in any case.
    pub life_s: u64,
    /// Output of one command.
    pub output_kib: u64,
    /// What it holds on the server's disk: see `share`.
    pub stored_mib: u64,
}
impl Limits {
    /// These, but never more than `cap` allows.
    pub fn under(self, cap: Limits) -> Limits {
        let min = |a: u64, b: u64| if a == 0 || (b > 0 && b < a) { b } else { a };
        Limits {
            cpu_s: min(self.cpu_s, cap.cpu_s),
            idle_s: min(self.idle_s, cap.idle_s),
            life_s: min(self.life_s, cap.life_s),
            output_kib: min(self.output_kib, cap.output_kib),
            // What was asked for: see `Hub::share_of`.
            stored_mib: self.stored_mib,
        }
    }
    pub fn encode(&self, e: &mut Enc) {
        e.u(self.cpu_s).u(self.idle_s).u(self.life_s).u(self.output_kib).u(self.stored_mib);
    }
    pub fn decode(d: &mut Dec) -> Option<Limits> {
        Some(Limits { cpu_s: d.u()?, idle_s: d.u()?, life_s: d.u()?, output_kib: d.u()?, stored_mib: d.u()? })
    }
}
/// Explain timeouts in the server's output, command lines of guests included. For tests.
fn debug_timeouts() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("SNOWGLOB_DEBUG_TIMEOUTS").is_some())
}
/// Guest instructions that count as one second.
const SECOND: u64 = 1_000_000_000;
/// What a guest synced is stored before anybody outside sees anything after it, and at the latest after this time.
const SYNC_WITHIN: Duration = Duration::from_secs(1);
/// When a machine that found no turn to be stored tries again.
const STORE_AGAIN: Duration = Duration::from_millis(100);

pub mod rec {
    pub const VERSION: u8 = 0;
    pub const CREATE: u8 = 1;
    pub const INPUT: u8 = 2;
    pub const PUSH: u8 = 3;
    pub const UNDO: u8 = 4;
    pub const BRANCH: u8 = 5;
    pub const CHECKOUT: u8 = 6;
    pub const META: u8 = 7;
    pub const MARK: u8 = 8;
    pub const DELETE: u8 = 9;
    pub const IMAGE: u8 = 10;
    /// Like UNDO, but the machine crashed: drop it without running it any further.
    pub const POP: u8 = 11;
    /// Whether a service lets its machine sleep through timers.
    pub const TIMERS: u8 = 12;
    /// The undo history was dropped to save memory.
    pub const TRIM: u8 = 13;
    /// All stored sessions, written before a part of the log is dropped: after it only this tells which files there have to be.
    pub const ROLL: u8 = 14;
    /// Only a position: the session or its key has used its share of the disk, and its state is not here.
    pub const OVER: u8 = 15;
    /// Two branches once took the same number for a new kind, and joined without a conflict.
    #[test]
    fn each_kind_has_its_own_number() {
        let mut l = [VERSION, CREATE, INPUT, PUSH, UNDO, BRANCH, CHECKOUT, META, MARK, DELETE, IMAGE, POP, TIMERS, TRIM, ROLL, OVER];
        l.sort();
        assert!(l.windows(2).all(|w| w[0] != w[1]), "{l:?}");
    }
}

pub type Env = Arc<Vec<(String, String)>>;

/// Everything that undo, checkout and checkpoints restore.
pub struct State {
    pub vm: Box<dyn Vm>,
    pub cwd: String,
    pub env: Env,
    env_dump: Arc<Vec<u8>>,
    /// Resident interpreter waiting for `/rpc`.
    pub rpc: Option<Pid>,
    /// Connections the guest believes are open. The value is the host side, 0 if there is none.
    conns: BTreeMap<ConnId, u64>,
    /// The same for those the guest made itself, or is making.
    dials: BTreeMap<ConnId, u64>,
    /// What the made-up addresses stand for that the guest got for names.
    names: Names,
    pub svcs: BTreeMap<u16, Svc>,
    /// Explicit choices by port, see `Core::deep`. They outlive the service, which may restart.
    timers: BTreeMap<u16, bool>,
    /// Tells the interpreter when to seed itself again. 0 stands for the session's own number.
    who: u64,
    /// Why its programs were ended while no request of its ran. The next one hears it, in a copy too. Not stored.
    untold: Option<String>,
    size: Size,
}
/// A wait for memory (for more, or on the disk) this long is said in the log, once for each machine: a slow answer can then be told from a slow host.
const LONG_WAIT: Duration = Duration::from_millis(200);
fn tell_wait(waited: Duration, told: bool) -> bool {
    !told && waited >= LONG_WAIT
}
/// For a bound of what a copy holds that the machine has replaced since: at most what it had, and at most what was made since.
#[derive(Clone, Copy, Default)]
struct Size {
    /// KiB beyond the template.
    had: u64,
    /// The value of `Core::made` then. None: as much as `had`, whatever came later.
    made: Option<u64>,
}
#[derive(Clone)]
pub struct Svc {
    /// Process group to signal when the service is stopped.
    group: i32,
    pub label: String,
}
/// What a fork point remembers beyond the fields of a template.
#[derive(Clone, Default)]
pub struct Carried {
    svcs: BTreeMap<u16, Svc>,
    timers: BTreeMap<u16, bool>,
    who: u64,
    epoch_off: u64,
    names: Names,
    /// Not stored: see `State`.
    untold: Option<String>,
}
impl Carried {
    pub fn encode(&self, e: &mut Enc) {
        e.u(self.who).u(self.epoch_off).u(self.svcs.len() as u64);
        for (p, s) in &self.svcs {
            e.u(*p as u64).u(s.group as u32 as u64).s(&s.label);
        }
        e.u(self.timers.len() as u64);
        for (p, on) in &self.timers {
            e.u(*p as u64).u(*on as u64);
        }
        e.b(&self.names.encode());
    }
    pub fn decode(d: &mut Dec) -> Option<Carried> {
        let (who, epoch_off) = (d.u()?, d.u()?);
        let svcs = (0..d.u()?).map(|_| Some((d.n()?, Svc { group: d.n::<u32>()? as i32, label: d.s()? })));
        let svcs = svcs.collect::<Option<_>>()?;
        let timers = (0..d.u()?).map(|_| Some((d.n()?, d.yes()?))).collect::<Option<_>>()?;
        let names = Names::decode(d.b()?)?;
        Some(Carried { svcs, timers, who, epoch_off, names, untold: None })
    }
    /// Ports that a Postgres may listen on.
    pub fn postgres(&self, by_image: bool) -> Vec<u16> {
        self.svcs.keys().copied().filter(|p| by_image || *p == 5432).collect()
    }
    pub fn service(&mut self, port: u16, on: bool) {
        if on {
            self.svcs.insert(port, Svc { group: 0, label: String::new() });
        } else {
            self.svcs.remove(&port);
        }
    }
    /// The time of day that the machine has reached.
    pub fn wall(&self, vm: &dyn Vm) -> u64 {
        self.epoch_off.wrapping_add(vm.now())
    }
}
impl State {
    /// Continue from a fork point; an exact copy also counts as the same session for `who`.
    pub fn resume(&mut self, c: &Carried, exact: bool) {
        (self.svcs, self.timers, self.names) = (c.svcs.clone(), c.timers.clone(), c.names.clone());
        self.who = if exact { c.who } else { 0 };
        self.untold = c.untold.clone();
    }
    pub fn new(vm: Box<dyn Vm>, cwd: String, env: Env, rpc: Option<Pid>) -> State {
        State {
            vm,
            cwd,
            env,
            env_dump: Arc::default(),
            rpc,
            conns: BTreeMap::new(),
            dials: BTreeMap::new(),
            names: Names::default(),
            svcs: BTreeMap::new(),
            timers: BTreeMap::new(),
            who: 0,
            untold: None,
            size: Size::default(),
        }
    }
    fn who(&self, cell: &Cell) -> u64 {
        if self.who == 0 {
            cell.sid
        } else {
            self.who
        }
    }
    /// Copy this state.
    ///
    /// # Safety
    /// No guest of `self.vm` may run or begin while the copy is made.
    pub unsafe fn dup(&self) -> State {
        State {
            // SAFETY: the caller keeps this machine at rest for the copy.
            vm: unsafe { self.vm.dup() },
            cwd: self.cwd.clone(),
            env: self.env.clone(),
            env_dump: self.env_dump.clone(),
            rpc: self.rpc,
            conns: self.conns.clone(),
            dials: self.dials.clone(),
            names: self.names.clone(),
            svcs: self.svcs.clone(),
            timers: self.timers.clone(),
            who: self.who,
            untold: self.untold.clone(),
            size: self.size,
        }
    }
    /// Encode this state.
    ///
    /// # Safety
    /// No guest of `self.vm` or `base` may run or begin while their pages are read.
    pub unsafe fn encode(&self, base: &dyn Vm, out: &mut Vec<u8>, sink: &mut dyn crate::vm::PageSink) {
        let mut e = Enc::default();
        e.s(&self.cwd).pairs(&self.env).u(self.rpc.map_or(0, |p| p as u64 + 1)).u(self.conns.len() as u64);
        self.conns.keys().for_each(|c| {
            e.u(*c);
        });
        e.u(self.dials.len() as u64);
        self.dials.keys().for_each(|c| {
            e.u(*c);
        });
        e.b(&self.names.encode()).u(self.svcs.len() as u64);
        for (p, s) in &self.svcs {
            e.u(*p as u64).u(s.group as u32 as u64).s(&s.label);
        }
        e.u(self.who).u(self.timers.len() as u64);
        for (p, on) in &self.timers {
            e.u(*p as u64).u(*on as u64);
        }
        let mut vm = Vec::new();
        // SAFETY: the caller keeps this machine and the base at rest while their pages are read.
        unsafe { self.vm.encode(Some(base), &mut vm, sink) };
        e.b(&vm);
        out.extend_from_slice(&e.0);
    }
    /// Decode a state beside a stopped base machine.
    ///
    /// # Safety
    /// No guest of `base` may run or begin while its pages are read; the decoded machine has not run.
    pub unsafe fn decode(base: &dyn Vm, d: &mut Dec, src: &mut dyn crate::vm::PageSource) -> Option<State> {
        let before = made();
        let (cwd, env) = (d.s()?, Arc::new(d.pairs()?));
        let rpc = d.u()?.checked_sub(1).map(|p| p as Pid);
        let conns = (0..d.u()?).map(|_| Some((d.u()?, 0))).collect::<Option<_>>()?;
        let dials = (0..d.u()?).map(|_| Some((d.u()?, 0))).collect::<Option<_>>()?;
        let names = Names::decode(d.b()?)?;
        let svcs = (0..d.u()?).map(|_| Some((d.n()?, Svc { group: d.n::<u32>()? as i32, label: d.s()? })));
        let svcs = svcs.collect::<Option<_>>()?;
        let who = d.u()?;
        let timers = (0..d.u()?).map(|_| Some((d.n()?, d.yes()?))).collect::<Option<_>>()?;
        // SAFETY: the caller keeps the base at rest; the decoded machine has not run.
        let vm = unsafe { base.decode(Some(base), d.b()?, src) }?;
        // What it shares with those read before it was not made again.
        let size = Size { had: made().wrapping_sub(before) >> 10, made: None };
        Some(State { conns, dials, names, svcs, timers, who, size, ..State::new(vm, cwd, env, rpc) })
    }
    /// KiB that it has beyond its template, at most.
    fn beyond(&self, t: &Template) -> u64 {
        let (u, of) = (self.vm.usage(), t.vm().usage());
        u.ram_kib + u.disk_kib.saturating_sub(of.disk_kib) + u.files.saturating_sub(of.files) * 5 / 8
    }
}

/// Names in an answer the processes known to repeat their random numbers. Without any there is no field: others may do so too.
pub fn repeating(mut j: J, l: &[(Pid, &str)]) -> J {
    if !l.is_empty() {
        j.push("repeats_random", l.iter().map(|(pid, name)| crate::obj! {"pid" => *pid as u64, "program" => *name}).collect::<Vec<_>>());
    }
    j
}
/// Why a copy with these is refused under `"fresh":"strict"`.
pub fn refusal(l: &[(Pid, &str)]) -> Option<String> {
    let (pid, name) = l.first()?;
    Some(format!("'{name}' (process {pid}) would repeat its random numbers: stop it first, or leave out 'fresh'"))
}

pub enum OpKind {
    Exec {
        cmd: String,
        env: Vec<(String, String)>,
    },
    Rpc {
        code: Option<String>,
        payload: Option<String>,
        env: Vec<(String, String)>,
    },
    Put {
        path: String,
        data: Vec<u8>,
    },
    Branch(String),
    /// With whether to refuse it if a program is known to repeat its random numbers.
    Checkout(String, bool),
    Undo(bool),
    /// Start a long-running process that is not a foreground command, such as an image entrypoint.
    Main {
        argv: Vec<String>,
        env: Vec<(String, String)>,
        user: (u32, u32, Vec<u32>),
    },
}
pub struct Op {
    pub kind: OpKind,
    pub timeout: Duration,
    /// When the request was dispatched.
    pub t0: Instant,
    pub stream: bool,
    /// Throw the machine away afterwards.
    pub ephemeral: bool,
    pub reply: Arc<Chan<Out>>,
}
pub enum Out {
    /// `lsn` has to be durable before anybody sees it.
    Data {
        err: bool,
        text: String,
        lsn: u64,
    },
    Done(Box<Done>),
    /// Result of a non-exec operation: body fields or an error with its HTTP status.
    Val {
        r: Result<J, (u16, String)>,
        lsn: u64,
    },
}
#[derive(Default)]
pub struct Done {
    pub error: Option<String>,
    pub code: i32,
    pub output: String,
    pub truncated: bool,
    pub cwd: String,
    pub summon_ns: u64,
    pub exec_ns: u64,
    pub vanish_ns: u64,
    pub epoch: u64,
    pub ram_kib: u64,
    pub disk_kib: i64,
    pub icount: u64,
    pub fresh: bool,
    pub lsn: u64,
    /// Freed by the receiver after it has replied.
    pub garbage: Vec<State>,
}

/// How long a command may wait to begin to run, for a place to run or for the store, before it is ended without having run. Begun
/// and run, it takes at most this and its timeout, and its clients wait for more than its timeout and less than a minute more: the
/// SDK 60 s, MCP's sql 5 s. Waited longer, a client would be told that it failed while it runs later, and a retry would run it
/// twice (a review of 5456a8e).
const START_PATIENCE: Duration = Duration::from_secs(2);
/// When a command that has not begun to run is ended: `START_PATIENCE` after it was started, and later by the time it stood still
/// for memory, which moves its deadline too.
fn start_by(f: &Fg) -> Instant {
    let given = f.deadline.checked_sub(f.op.timeout).unwrap_or(f.deadline);
    given.checked_add(START_PATIENCE).unwrap_or(f.deadline)
}
pub enum Msg {
    Op(Op),
    Interrupt(Arc<Chan<Out>>),
    /// The client of the operation that replies here is gone: stop it like an interrupt, or forget it if it has not begun. Nobody
    /// else's, which may be running by now.
    Leave(Arc<Chan<Out>>),
    Park(Arc<Chan<Out>>),
    Status(Arc<Chan<Out>>),
    Services(Arc<Chan<Out>>),
    StopService {
        port: Option<u16>,
        reply: Arc<Chan<Out>>,
    },
    /// Let the machine sleep through timers while nobody is connected to this service, or not.
    Timers {
        port: u16,
        sleep_through: bool,
        reply: Arc<Chan<Out>>,
    },
    /// Copy the current state or a branch, for `Hub::fork`.
    Fork {
        branch: Option<String>,
        reply: Arc<Chan<Forked>>,
    },
    Read {
        path: String,
        max: usize,
        reply: Arc<Chan<Seen>>,
    },
    Delete(Arc<Chan<Out>>),
    /// Delete the session if it is still past its time.
    Expire(Arc<Chan<Out>>),
    /// Write down when the session was last used.
    Used,
    Checkpoint,
    /// Memory is short, and this session holds the most.
    Shrink,
    NetOpen {
        token: u64,
        port: u16,
        peer: SocketAddr,
        t0: Instant,
    },
    NetData {
        token: u64,
        data: Vec<u8>,
        t0: Instant,
    },
    NetEof(u64),
    NetGone(u64),
    NetDrained(u64),
    /// What became of a connection that the guest wanted: 0 or an errno.
    NetDialed {
        token: u64,
        errno: i32,
    },
    /// It ended as with RST.
    NetReset {
        token: u64,
        t0: Instant,
    },
    Tick,
}
/// What `snowglob run` observes of its machine.
pub enum Tap<'a> {
    /// With the position that has to be durable before anybody sees it.
    Output(&'a [u8], u64),
    Exit(i32),
}
/// A consistent copy of a session, made between guest turns. `lsn` is the log position of the parent that it shows.
/// Its fields are crate-private so safe outside callers cannot manufacture one from a running machine.
pub struct Snap {
    pub(crate) state: State,
    pub(crate) carried: Carried,
    pub(crate) lsn: u64,
    /// What was its own when it was taken, in KiB: what each copy shares from the start. Counted before, as afterwards all of it is shared.
    pub(crate) had_kib: u64,
}
pub type Forked = Result<Box<Snap>, (u16, String)>;
pub type FileOut = Result<Vec<u8>, i32>;
/// With the position that has to be durable before anybody sees it.
pub type Seen = (FileOut, u64);

#[derive(PartialEq, Clone, Copy)]
enum Phase {
    Idle,
    Queued,
    Running,
}
struct Mbox {
    msgs: VecDeque<Msg>,
    phase: Phase,
}

pub struct CkState {
    pub pager: Pager,
    pub file: Option<ImageFile>,
    pub gen: u64,
    /// Something could not be written to the file: the next checkpoint needs another one.
    pub spoilt: bool,
    /// With page-delta logging: the last state that was logged, whose pages `pager` has, and whether the machine has more than it
    /// may keep since then.
    pub last: Vec<u8>,
    pub over: bool,
    /// What the session was made with, until its first state is stored: should that be refused, this is the state before it.
    pub made: Option<Made>,
}
/// What the record of a session's making says of its machine, apart from what the session knows itself: the same again gives the
/// machine that a start would make of that record.
#[derive(Clone)]
pub struct Made {
    pub env: Vec<(String, String)>,
    pub wall: u64,
    pub seed: Option<[u8; 32]>,
}

/// How often a machine crashed since the server started, and for how long it rests now. Each crash costs a restored state and
/// lines in the log, so one that crashes in a loop gets a pause that grows.
#[derive(Default)]
pub struct Crashes {
    pub all: u64,
    row: u32,
    last: Option<Instant>,
}
impl Crashes {
    /// So many in a row cost nothing: programs and people try again.
    const FREE: u32 = 3;
    const LONGEST: Duration = Duration::from_secs(30);
    /// Without a crash for this long a row is over. More than the longest pause.
    const OVER: Duration = Duration::from_secs(90);
    fn another(&mut self, now: Instant) {
        if self.last.is_some_and(|t| now.saturating_duration_since(t) > Self::OVER) {
            self.row = 0;
        }
        (self.all, self.row, self.last) = (self.all + 1, self.row.saturating_add(1), Some(now));
    }
    /// What is left of the pause.
    pub fn rest(&self, now: Instant) -> Option<Duration> {
        let n = self.row.checked_sub(Self::FREE + 1)?;
        let pause = (Duration::from_millis(250) * (1 << n.min(10))).min(Self::LONGEST);
        pause.checked_sub(now.saturating_duration_since(self.last?)).filter(|d| !d.is_zero())
    }
}

pub struct Cell {
    pub sid: u64,
    pub name: String,
    pub template: Arc<Template>,
    pub durable: bool,
    mbox: Mutex<Mbox>,
    stop: AtomicBool,
    pub armed: Arc<Armed>,
    pub core: Mutex<Core>,
    pub created_ns: u64,
    pub used_ns: AtomicU64,
    /// The value of `used_ns` that the log knows.
    pub used_saved: AtomicU64,
    pub limits: Limits,
    /// What it may reach outside, if anything.
    pub access: Option<Arc<Access>>,
    /// On which its memory is counted: that of its key.
    pub number: u16,
    pub ram_kib: AtomicU64,
    pub disk_kib: AtomicU64,
    /// What it holds that could be taken back if memory is short, in KiB: at least that much, and what is counted twice is its own.
    pub weight: AtomicU64,
    /// It has been asked to give something back.
    asked: AtomicBool,
    pub ck: Mutex<CkState>,
    /// What it holds on the disk.
    pub share: Arc<Share>,
    pub crashes: Mutex<Crashes>,
    /// Connections to its services from outside.
    pub clients: std::sync::atomic::AtomicUsize,
    /// Log position covered by the last checkpoint, and that of the last record.
    pub ck_lsn: AtomicU64,
    pub last_lsn: AtomicU64,
    /// No record of this session is older than this.
    pub first_lsn: u64,
    /// `pause::GO`, `HOLD`, `END` or `WAIT`.
    hold: std::sync::atomic::AtomicU8,
    /// What it takes itself, written files included, as counted last.
    own_kib: AtomicU64,
    /// Not to be brought back before this: somebody had it in hand for long.
    pub slow: Mutex<Option<Instant>>,
    /// Of its page tables, when it was sent there last.
    pub tables_kib: AtomicU64,
    /// Not to be sent to the disk before this: it was tried, and nothing could go.
    pub later: Mutex<Option<Instant>>,
    /// Copies of the machine that are being stored. They will be gone soon, but until then nearly nothing is its own.
    pub copied: AtomicU64,
    /// `pause::NEW`, `LINED` or `IN`.
    line: std::sync::atomic::AtomicU8,
    /// The most it had, what is set aside for it, and what of that it has not taken yet. KiB.
    peak: AtomicU64,
    /// What a copy shares with its parent from the start, as the parent held it then: of what its template's sessions needed, that much is
    /// there already. 0 for others, and for a copy that came back from the disk. KiB.
    pub(crate) had_kib: AtomicU64,
    aside: AtomicU64,
    ahead: AtomicU64,
    /// The same with the most it may need, for `Pause::owed`.
    bound: AtomicU64,
    owes: AtomicU64,
    /// It has a request that is not answered yet, although it may be waiting for something.
    working: AtomicBool,
    /// It stands still and there is something to do.
    wants: AtomicBool,
    /// What it has in a file.
    pub away_kib: AtomicU64,
    /// When (`pause::now_ms`) it last began to go on, or to stand still with something to do, for the turns of `pause::turn`.
    moved: AtomicU64,
}

/// The longest line that follows the end marker of an RPC: an exit code, a space and a working directory of at most PATH_MAX.
const END_LINE: usize = 16 + 4096;
struct Fg {
    pid: Pid,
    /// RPC: end marker expected on stderr.
    marker: Option<Vec<u8>>,
    op: Op,
    call_env: Vec<(String, String)>,
    out: Vec<u8>,
    /// Undecoded bytes per stream: split UTF-8 sequences, or a possible marker.
    tail: [Vec<u8>; 2],
    stdin: Vec<u8>,
    deadline: Instant,
    started: Option<Instant>,
    summon_ns: u64,
    icount0: u64,
    /// By second since the start: guest instructions, host time spent running them in ms, slices.
    pace: Vec<(u64, u64, u32)>,
    kill_at: Option<Instant>,
    /// Processes above this number are younger than the request.
    young: Pid,
    interrupted: bool,
    /// How much more output is taken, and if some was dropped.
    room: usize,
    cut: bool,
}
#[derive(Default, Clone)]
pub struct Bound {
    pub host_port: u16,
    pub wakes: u64,
    pub last_wake_ns: u64,
    pub last_sleep_ns: u64,
}
#[derive(Default)]
struct HostConn {
    conn: Option<ConnId>,
    buf: VecDeque<u8>,
    eof: bool,
    /// After what is in `buf`.
    reset: bool,
}

pub struct Core {
    pub s: State,
    pub history: VecDeque<State>,
    /// So many of the next snapshots are prepared for a return: it was done lately.
    returns: u32,
    pub branches: BTreeMap<String, State>,
    ops: VecDeque<Op>,
    /// Forks waiting for a request to reach the guest completely.
    forks: Vec<Msg>,
    fg: Option<Fg>,
    runnable: bool,
    parked: bool,
    /// Its pages that are in a file while it stands still, and since when its clock does.
    /// Its pages in files: one for each time that some were sent.
    away: Vec<crate::vm::Away>,
    since: Option<Instant>,
    /// Why it stands still for memory while somebody waits for it, for more or to make room; whether a long wait was said already, for the log says it once for each machine.
    for_memory: Option<String>,
    told_wait: bool,
    /// When what it takes is counted again.
    count: Instant,
    pub deleted: bool,
    /// Host realtime minus guest monotonic time.
    epoch_off: u64,
    /// The guest asked for durability since the last mark; outputs must wait for `gate`.
    /// Since when the guest has synced something that is not marked yet.
    sync_seen: Option<Instant>,
    /// Since when it has run without a mark, and the CPU time spent before.
    unsaved: Option<(Instant, u64)>,
    /// Its place in the line of those that wait to be stored (`store_first`), while it waits.
    store_ticket: Option<u64>,
    gate: u64,
    epoch: u64,
    work_since_ck: u64,
    net: HashMap<u64, HostConn>,
    clogged: HashSet<u64>,
    /// Its programs are being ended, why, and for how many slices already: they have their memory until each has run once more.
    ending: Option<(String, u32)>,
    /// Clients whose connection the guest has no room for yet: its queue of `listen` is full. Linux lets them wait too.
    /// They count as clients of the session, and `Net::hold` reads nothing from them and ends them after a while.
    waiting: VecDeque<(u64, u16, std::net::SocketAddr)>,
    /// Outside of the machine, so that going back refunds nothing. Made with the first question.
    questions: Option<Questions>,
    /// When the server's output last said that there were too many.
    many: Option<Instant>,
    pub bound: BTreeMap<u16, Bound>,
    /// Ports for which there was no room on the host.
    unbound: std::collections::BTreeSet<u16>,
    /// A connection event is waiting for the first instruction after it: (port, when).
    waking: Option<(u16, Instant)>,
    /// Guest time of the next timer when the machine last became idle.
    timer: Option<u64>,
    fresh: bool,
    /// Instructions executed in the life of the session, whatever was undone since.
    pub spent: u64,
    /// Unix time of the last use before the last mark.
    used: u64,
    /// A timer set for this machine has fired.
    ticked: bool,
    /// Pages it added since its key may have no more memory.
    grown: i64,
    /// Bytes made for this session so far, and what the thread that drives it had made when that was last looked at.
    made: (u64, u64),
}
/// 1 MiB, in pages.
const SOME: i64 = 256;

pub enum Mode {
    /// Worker thread: take turns until idle.
    Worker,
    /// Request thread: until the foreground operation is over.
    Request,
    /// Worker thread that waits for the foreground operation: until it is over. Another worker may never be free to go
    /// on with it, as all of them may be waiting like this.
    Job,
    /// One slice, on a thread that has somebody to answer: the request thread of a fork. Not the thread of the connections to services (`net`).
    Net,
}
enum Next {
    Idle,
    Requeue,
}

/// For tests. SNOWGLOB_PLANT_BUSY=NAME: a slice of this session takes 20 s once it has 40 MiB, as with a call that hangs in the host.
/// SNOWGLOB_PLANT_GRIP=NAME: somebody has it in hand for 20 s when it is asked for something while it is on the disk.
fn stand_in_the_way(cell: &Cell, out: bool) {
    static NAMES: std::sync::OnceLock<[Option<String>; 2]> = std::sync::OnceLock::new();
    let names =
        NAMES.get_or_init(|| [snowglob_flake::switch("SNOWGLOB_PLANT_BUSY").ok(), snowglob_flake::switch("SNOWGLOB_PLANT_GRIP").ok()]);
    if names[out as usize].as_ref().is_some_and(|n| *n == cell.name) && cell.own_kib.load(Relaxed) > 40 << 10 {
        eprintln!("planted: {} is busy", cell.name);
        std::thread::sleep(Duration::from_secs(20));
    }
}
impl Cell {
    pub fn new(sid: u64, name: String, template: Arc<Template>, durable: bool, core: Core, limits: Limits) -> Arc<Cell> {
        let weight = AtomicU64::new(core.weight(&template));
        Arc::new(Cell {
            sid,
            name,
            template,
            durable,
            mbox: Mutex::new(Mbox { msgs: VecDeque::new(), phase: Phase::Idle }),
            stop: AtomicBool::new(false),
            armed: Arc::default(),
            core: Mutex::new(core),
            created_ns: unix_ns(),
            used_ns: AtomicU64::new(unix_ns()),
            used_saved: AtomicU64::new(0),
            limits,
            access: None,
            number: 0,
            ram_kib: AtomicU64::new(0),
            weight,
            asked: AtomicBool::new(false),
            disk_kib: AtomicU64::new(0),
            ck: Mutex::new(CkState { pager: Pager::default(), file: None, gen: 0, spoilt: false, last: vec![], over: false, made: None }),
            share: Arc::default(),
            crashes: Default::default(),
            clients: Default::default(),
            ck_lsn: AtomicU64::new(0),
            last_lsn: AtomicU64::new(0),
            first_lsn: 0,
            hold: Default::default(),
            own_kib: AtomicU64::new(0),
            slow: Mutex::new(None),
            tables_kib: AtomicU64::new(0),
            later: Mutex::new(None),
            copied: AtomicU64::new(0),
            line: Default::default(),
            peak: AtomicU64::new(0),
            had_kib: AtomicU64::new(0),
            aside: AtomicU64::new(0),
            ahead: AtomicU64::new(0),
            bound: AtomicU64::new(0),
            owes: AtomicU64::new(0),
            working: AtomicBool::new(false),
            wants: AtomicBool::new(false),
            away_kib: AtomicU64::new(0),
            moved: AtomicU64::new(pause::now_ms()),
        })
    }
    pub fn order(&self, o: u8) {
        if pause::stands(self.hold.swap(o, AcqRel)) != pause::stands(o) {
            self.moved.store(pause::now_ms(), Relaxed);
        }
        self.stop.store(true, Relaxed);
    }
    fn held(&self) -> bool {
        matches!(self.hold.load(Acquire), pause::HOLD | pause::WAIT)
    }
    /// What could be taken back from it, in KiB: its weight, but for what is on the disk.
    pub fn takes(&self) -> u64 {
        self.weight.load(Relaxed).saturating_sub(self.away_kib.load(Relaxed))
    }
    pub fn lined(&self) -> bool {
        self.line.load(Acquire) == pause::LINED
    }
    /// Its first request may begin, and so much is set aside for it.
    /// What its first request will need, as far as anybody can say, and the most: `Pause::usual` and `bound` of its template, less what it
    /// has from its parent. A copy of a machine that built something waited for all of that again, though it only shares it.
    pub fn expects(&self, hub: &Hub) -> (u64, u64) {
        let p = &hub.pause;
        let (usual, bound, had) = (p.usual(hub, &self.template.name), p.bound(hub, &self.template.name), self.had_kib.load(Relaxed));
        (usual.saturating_sub(had), bound.saturating_sub(had))
    }
    pub fn let_in(&self, hub: &Hub, kib: u64, bound: u64) {
        self.aside.store(kib, Relaxed);
        self.bound.store(bound, Relaxed);
        self.to_come(hub, kib, bound);
        self.line.store(pause::IN, Release);
    }
    fn to_come(&self, hub: &Hub, kib: u64, bound: u64) {
        let _g = lock(&hub.pause.coming);
        for (mine, all, n) in [(&self.ahead, &hub.pause.ahead, kib), (&self.owes, &hub.pause.owed, bound)] {
            let old = mine.swap(n, Relaxed);
            if n > 0 && snowglob_flake::switch("PK_TO_COME_WAIT").is_ok() {
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = all.fetch_update(Relaxed, Relaxed, |all| {
                Some(if n >= old { all.saturating_add(n - old) } else { all.saturating_sub(old - n) })
            });
        }
    }
    pub fn out(&self) -> bool {
        self.hold.load(Acquire) == pause::HOLD
    }
    pub fn wanted(&self) -> bool {
        self.wants.load(Relaxed)
    }
    /// What it takes itself, counted now unless that was a moment ago or somebody works on it. For machines at rest.
    pub fn count_again(&self) -> u64 {
        if let Ok(mut core) = self.core.try_lock() {
            if Instant::now() >= core.count && !core.deleted {
                core.count_own(self);
            }
        }
        self.own_kib.load(Relaxed)
    }
    pub fn seen(&self) -> pause::Seen {
        let busy = self.working.load(Relaxed) || lock(&self.mbox).phase != Phase::Idle;
        let hold = self.hold.load(Acquire);
        pause::Seen {
            born: (self.created_ns, self.sid),
            used: self.used_ns.load(Relaxed),
            // Of one that is held: what is still in memory, and may be its own by now, if copies of it are gone.
            kib: self.own_kib.load(Relaxed).saturating_sub(if hold == pause::HOLD { self.away_kib.load(Relaxed) } else { 0 }),
            copied: self.copied.load(Acquire) > 0,
            stays: lock(&self.later).is_some_and(|t| Instant::now() < t),
            busy: busy && !self.lined(),
            held: hold == pause::HOLD,
            waits: hold == pause::WAIT,
            wanted: self.wanted(),
            since: self.moved.load(Relaxed),
            away: self.away_kib.load(Relaxed),
        }
    }
    pub fn expired(&self, busy: bool) -> bool {
        let over = |since: u64, s: u64| s > 0 && unix_ns().saturating_sub(since) / 1_000_000_000 >= s;
        over(self.created_ns, self.limits.life_s) || (!busy && over(self.used_ns.load(Relaxed), self.limits.idle_s))
    }
    pub fn mode(&self) -> &'static str {
        if lock(&self.mbox).phase == Phase::Idle {
            "asleep"
        } else {
            "running"
        }
    }
    /// Leave a message. True if the caller must now drive or enqueue the machine.
    #[must_use]
    fn post(&self, m: Msg) -> bool {
        let mut b = lock(&self.mbox);
        b.msgs.push_back(m);
        self.stop.store(true, Relaxed);
        let claim = b.phase == Phase::Idle;
        if claim {
            b.phase = Phase::Queued;
        }
        claim
    }
    pub fn tick(self: &Arc<Cell>, s: &Sched) {
        if self.post(Msg::Tick) {
            s.enqueue(self.clone());
        }
    }
    /// Deliver a message and, if the machine was idle, drive it on this thread.
    pub fn send(self: &Arc<Cell>, hub: &Arc<Hub>, m: Msg, mode: Mode) {
        if self.post(m) {
            drive(hub, self, mode);
        }
    }
    /// Like `send`, but let a worker do the driving, so that this thread can stream results.
    pub fn send_away(self: &Arc<Cell>, hub: &Arc<Hub>, m: Msg) {
        if self.post(m) {
            hub.sched.enqueue(self.clone());
        }
    }
}

/// Run the machine until it is idle or its turn is over. The caller owns the "queued" claim.
pub fn drive(hub: &Arc<Hub>, cell: &Arc<Cell>, mode: Mode) {
    let mut guard = lock(&cell.core);
    // The server stops, and what is stored of this machine may be stored already. If it went on, a client could hear of something that is
    // gone afterwards. Whoever stores it takes the same lock after `quit` is set, so nobody slips through, on whatever thread they run it.
    // Who waits for an answer is told by `Api::wait`.
    if hub.sched.quit.load(Relaxed) {
        return;
    }
    lock(&cell.mbox).phase = Phase::Running;
    let core = &mut *guard;
    let who = snowglob_glint::working_for(&cell.name);
    let _counted = count_on(cell.number);
    let next = catch_unwind(AssertUnwindSafe(|| core.drive(hub, cell, &mode)));
    drop(who);
    let next = next.unwrap_or_else(|p| {
        let why = p.downcast_ref::<String>().map(String::as_str).or(p.downcast_ref::<&str>().copied());
        core.crashed(hub, cell, why.unwrap_or("unknown fault"));
        lock(&cell.mbox).phase = Phase::Queued;
        Next::Requeue
    });
    drop(guard);
    if let Next::Requeue = next {
        hub.sched.enqueue(cell.clone());
    }
}

impl Core {
    pub fn new(s: State, wall: u64) -> Core {
        Core {
            epoch_off: wall.wrapping_sub(s.vm.now()),
            s,
            history: VecDeque::new(),
            returns: 0,
            branches: BTreeMap::new(),
            ops: VecDeque::new(),
            forks: Vec::new(),
            fg: None,
            runnable: true,
            parked: false,
            away: vec![],
            since: None,
            for_memory: None,
            told_wait: false,
            count: Instant::now(),
            deleted: false,
            sync_seen: None,
            unsaved: None,
            store_ticket: None,
            gate: 0,
            epoch: 0,
            work_since_ck: 0,
            net: HashMap::new(),
            clogged: HashSet::new(),
            ending: None,
            waiting: VecDeque::new(),
            questions: None,
            many: None,
            bound: BTreeMap::new(),
            unbound: Default::default(),
            waking: None,
            timer: None,
            fresh: true,
            spent: 0,
            used: 0,
            ticked: false,
            grown: 0,
            made: (0, made()),
        }
    }

    // ---- log ----

    /// Give the machine something, and let it run again.
    fn input(&mut self, i: Input) -> i64 {
        let r = self.s.vm.apply(&i);
        self.runnable |= r > 0 || !matches!(i, Input::Stdin { .. } | Input::Send { .. });
        r
    }
    /// Position that must be durable before anything the machine has done so far may be revealed.
    fn mark(&mut self, hub: &Hub, cell: &Cell) -> u64 {
        let Some(k) = hub.keep().filter(|_| cell.durable) else { return 0 };
        // The control of a test: what is answered isn't stored before (SNOWGLOB_STORE_HELD=all), as if it too waited for a turn.
        if snowglob_flake::switch("SNOWGLOB_STORE_HELD").is_ok_and(|v| v == "all") {
            return self.gate;
        }
        // Stored without a turn, before an answer: it need not wait for one any more.
        hub.sched.store_withdraw(&mut self.store_ticket);
        (self.sync_seen, self.unsaved) = (None, None);
        self.used = cell.used_ns.load(Relaxed);
        cell.used_saved.store(self.used, Relaxed);
        // SAFETY: marks run between guest turns under the core lock, and the template's private machine has no guest CPUs.
        self.gate = unsafe { k.mark(cell, self, self.used) };
        self.gate
    }

    /// It has run since the last mark.
    pub fn unmarked(&self) -> bool {
        self.unsaved.is_some()
    }

    // ---- images ----

    /// Encode this session and its branches.
    ///
    /// # Safety
    /// No guest of any of these machines or `base` may run or begin while their pages are read.
    pub unsafe fn encode(&self, base: &dyn Vm, out: &mut Vec<u8>, sink: &mut dyn crate::vm::PageSink) {
        let mut e = Enc::default();
        e.u(self.epoch_off).u(self.spent).u(self.used).u(self.runnable as u64).u(0).u(self.branches.len() as u64);
        self.branches.keys().for_each(|k| {
            e.s(k);
        });
        out.extend_from_slice(&e.0);
        // SAFETY: the caller keeps every machine and the base at rest while their pages are read.
        unsafe {
            self.s.encode(base, out, sink);
            self.branches.values().for_each(|s| s.encode(base, out, sink));
        }
    }
    /// Decode a session beside a stopped base machine.
    ///
    /// # Safety
    /// No guest of `base` may run or begin while its pages are read; the decoded machines have not run.
    pub unsafe fn decode(base: &dyn Vm, inp: &[u8], src: &mut dyn crate::vm::PageSource) -> Option<Core> {
        let mut d = Dec(inp);
        let (off, spent, used, runnable, hist) = (d.u()?, d.u()?, d.u()?, d.yes()?, d.u()?);
        let names: Vec<String> = (0..d.u()?).map(|_| d.s()).collect::<Option<_>>()?;
        // SAFETY: the caller keeps the base at rest; none of the decoded machines has run.
        let mut c = Core::new(unsafe { State::decode(base, &mut d, src) }?, 0);
        (c.epoch_off, c.runnable, c.fresh, c.spent, c.used) = (off, runnable, false, spent, used);
        for _ in 0..hist {
            c.history.push_back(unsafe { State::decode(base, &mut d, src) }?);
        }
        for n in names {
            c.branches.insert(n, unsafe { State::decode(base, &mut d, src) }?);
        }
        Some(c)
    }
    /// A frozen copy for the checkpoint thread.
    ///
    /// # Safety
    /// No guest of this session or its history may run or begin while the copies are made.
    pub unsafe fn freeze(&mut self) -> Core {
        self.work_since_ck = 0;
        // SAFETY: the caller keeps every source machine at rest for these copies.
        let mut c = Core::new(unsafe { self.s.dup() }, 0);
        (c.epoch_off, c.runnable, c.spent, c.used) = (self.epoch_off, self.runnable, self.spent, self.used);
        c.history = self.history.iter().map(|s| unsafe { s.dup() }).collect();
        c.branches = self.branches.iter().map(|(k, v)| (k.clone(), unsafe { v.dup() })).collect();
        c
    }

    // ---- recovery ----

    /// Recovery is over: drop connections whose host side died and open service ports again.
    pub fn go_live(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        self.fresh = false;
        // Time without a server counts as time without use.
        cell.used_ns.store(self.used.max(cell.created_ns), Relaxed);
        cell.used_saved.store(self.used, Relaxed);
        for c in std::mem::take(&mut self.s.conns).into_keys() {
            self.input(Input::Close { conn: c });
        }
        self.reset_dials();
        self.sync_services(hub, cell);
    }
    /// This machine is a copy or was away: the connections that it made are over.
    fn reset_dials(&mut self) {
        for conn in std::mem::take(&mut self.s.dials).into_keys() {
            self.input(Input::Reset { conn });
        }
    }

    // ---- driving ----

    fn drive(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, mode: &Mode) -> Next {
        self.made.1 = made();
        let mut slot = None;
        let mut slices = 0;
        let mut was_idle = !self.runnable;
        loop {
            cell.stop.store(false, Relaxed);
            let msgs = std::mem::take(&mut lock(&cell.mbox).msgs);
            for m in msgs {
                self.message(hub, cell, m);
            }
            // Whoever is to be ended gives its memory back, and needs no more to do so.
            if self.ending.is_some() && cell.hold.load(Acquire) == pause::WAIT {
                // SAFETY: `drive` holds the core lock between guest turns, and the storage layer holds the listed frames.
                unsafe { self.come_back(hub, cell) };
                cell.hold.store(pause::GO, Release);
                cell.moved.store(pause::now_ms(), Relaxed);
            }
            let held = cell.held();
            while !held && self.fg.is_none() && self.ending.is_none() && !self.deleted && !self.ops.is_empty() && self.enter(hub, cell) {
                let Some(op) = self.ops.pop_front() else { break };
                self.start(hub, cell, op);
            }
            if !held {
                self.check_deadlines(hub, cell, slot.as_deref_mut());
            }
            if !self.forks.is_empty() {
                std::mem::take(&mut self.forks).into_iter().for_each(|m| self.message(hub, cell, m));
            }
            // Whoever is ended runs in any case: a slow client is no way to keep the memory. Nor is a pause: see `leave`.
            let go = !held && !self.deleted && (self.ending.is_some() || self.runnable && !self.parked && self.clogged.is_empty());
            let my_part_done = match mode {
                Mode::Worker => slices > 0 && hub.sched.busy(),
                Mode::Request => slices > 0 && (self.fg.is_none() || hub.sched.busy()),
                Mode::Job => slices > 0 && (self.fg.is_none() || hub.sched.quit.load(Relaxed)),
                Mode::Net => slices > 0,
            };
            if !go || my_part_done {
                let mut b = lock(&cell.mbox);
                if !b.msgs.is_empty() {
                    continue;
                }
                if go {
                    b.phase = Phase::Queued;
                    return Next::Requeue;
                }
                b.phase = Phase::Idle;
                drop(b);
                self.say(hub, cell);
                if held && cell.wanted() {
                    hub.pause.kick();
                    if cell.out() {
                        stand_in_the_way(cell, true);
                    }
                }
                self.rest(hub, cell);
                return Next::Idle;
            }
            if slot.is_none() {
                slot = hub.sched.slot(cell.template.affinity, matches!(mode, Mode::Worker | Mode::Job));
                if slot.is_none() {
                    lock(&cell.mbox).phase = Phase::Queued;
                    return Next::Requeue;
                }
                // The wait for a place may have been long: a command that was to begin by now does not begin any more.
                if self.fg.as_ref().is_some_and(|f| f.started.is_none() && Instant::now() >= start_by(f)) {
                    continue;
                }
            }
            let slot = slot.as_mut().unwrap();
            self.sync_clock(was_idle);
            if was_idle {
                self.epoch += 1;
                was_idle = false;
            }
            let (before, cpu, ram) = (self.s.vm.icount(), self.s.vm.cpu_ns(), net());
            let now = Instant::now();
            if let Some(f) = self.fg.as_mut().filter(|f| f.started.is_none()) {
                f.started = Some(now);
                // Its time begins now: what it waited for before, a place to run or the store, is not its own.
                f.deadline = now.checked_add(f.op.timeout).unwrap_or(f.deadline);
                f.summon_ns = (now - f.op.t0).as_nanos() as u64;
                f.icount0 = before;
                hub.stats.boot(f.summon_ns);
            }
            if let Some((port, t0)) = self.waking.take() {
                if let Some(b) = self.bound.get_mut(&port) {
                    b.wakes += 1;
                    b.last_wake_ns = (now - t0).as_nanos() as u64;
                }
            }
            self.unsaved.get_or_insert((now, self.spent));
            stand_in_the_way(cell, false);
            let r = self.s.vm.run(slot, turn(), &cell.stop);
            self.work_since_ck += self.s.vm.icount() - before;
            self.spent += self.s.vm.cpu_ns() - cpu;
            if debug_timeouts() {
                let did = self.s.vm.icount() - before;
                if let Some(f) = &mut self.fg {
                    let sec = f.started.map_or(0, |s| s.elapsed().as_secs() as usize).min(600);
                    f.pace.resize(f.pace.len().max(sec + 1), (0, 0, 0));
                    let p = &mut f.pace[sec];
                    *p = (p.0 + did, p.1 + since_ns(now) / 1_000_000, p.2 + 1);
                }
            }
            match r {
                Run::Idle { wake_at } => {
                    self.runnable = false;
                    was_idle = true;
                    slices += 1;
                    // Remembered as host time by `rest`.
                    self.wake(cell, hub, wake_at);
                }
                Run::Budget => slices += 1,
                Run::Stopped | Run::Event => {}
            }
            self.take_events(hub, cell);
            self.settle(hub, cell);
            self.offer(hub);
            self.pump(hub);
            self.enforce(hub, cell, ram);
            self.ended(hub, cell);
            if self.work_since_ck > hub.cfg.ckpt_work {
                // SAFETY: the slice and `settle` have returned with every guest parked, under the core lock.
                unsafe { hub.checkpoint(cell, self) };
            }
        }
    }
    fn out_of_time(&self, cell: &Cell) -> Option<String> {
        let s = cell.limits.cpu_s;
        (s > 0 && self.spent / SECOND >= s).then(|| format!("this session has used its {s} s of CPU time"))
    }
    /// Stop a machine that uses more than it may. `before`: `net` before the last slice.
    fn enforce(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, before: i64) {
        if self.deleted {
            return;
        }
        if let Some(m) = self.out_of_time(cell) {
            return self.stop_all(m);
        }
        self.weigh(cell);
        if Instant::now() >= self.count {
            self.count_own(cell);
        }
        self.say(hub, cell);
        // Nobody else can make room.
        if cell.hold.compare_exchange(pause::END, pause::GO, AcqRel, Relaxed).is_ok() {
            self.forget_undo(cell);
            if hub.level().none() || hub.blamed(cell.number).is_some() {
                let why = hub.why(cell.number);
                self.stop_all(format!("out of memory of this server: {why}, and no other machine could make room"));
            }
            return;
        }
        // Pages taken, not what its programs believe to have: one that writes to memory it shares with its copies, its history or
        // files on its disk takes as much of the host's as one that asks for more.
        self.grown += net() - before;
        let Some(blame) = hub.blamed(cell.number) else {
            self.grown = 0;
            return;
        };
        // What describes files is in no page, so it isn't in `grown`, and each step that could be undone has a set of its own.
        if hub.level().beyond() && self.forget_undo(cell) {
            self.weigh(cell);
        }
        // Some come and go all the time, and whoever needs no more asks for nothing.
        if self.grown < SOME {
            return;
        }
        // Until others have made room it stands still, and takes no thread from those who may go on.
        if blame.waits && self.ending.is_none() && hub.waits() {
            if cell.hold.compare_exchange(pause::GO, pause::WAIT, AcqRel, Relaxed).is_ok() {
                cell.moved.store(pause::now_ms(), Relaxed);
                self.grown = 0;
                self.since.get_or_insert_with(Instant::now);
                self.for_memory.get_or_insert_with(|| hub.why(cell.number));
                hub.pause.kick();
            }
            return;
        }
        // Whoever holds the most gives back, not whoever happens to need a page now: it is asked, and this one goes on meanwhile. Unless
        // so little is left that others could be hurt before the answer.
        let mine = cell.takes();
        match hub.largest_other(cell, blame).filter(|c| !blame.now && c.takes() > mine) {
            Some(c) => {
                if !c.asked.swap(true, AcqRel) {
                    c.send_away(hub, Msg::Shrink);
                }
            }
            None => self.shrink(hub, cell),
        }
    }
    /// First what it could go back to. If that was not enough by the next time, its processes.
    fn shrink(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        self.grown = 0;
        if !self.history.is_empty() {
            self.history.clear();
            self.weigh(cell);
        }
        if let Err((_, why)) = hub.may_grow(cell.number, true) {
            self.stop_all(why);
        }
    }
    /// Another machine needs memory, and this one held the most then.
    fn asked(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        cell.asked.store(false, Release);
        self.weigh(cell);
        let mine = cell.takes();
        let still = |b: Blame| hub.largest_other(cell, b).is_none_or(|c| c.takes() <= mine);
        if !self.deleted && hub.blamed(cell.number).is_some_and(still) {
            self.shrink(hub, cell);
        }
    }
    fn count(&mut self) {
        let now = made();
        self.made = (self.made.0 + now.wrapping_sub(self.made.1), now);
    }
    /// See `Cell::weight`.
    fn weigh(&mut self, cell: &Cell) {
        self.count();
        cell.weight.store(self.weight(&cell.template), Relaxed);
    }
    fn weight(&self, t: &Template) -> u64 {
        // What a copy holds alone was replaced in the machine after it was made: before the next copy, or that one holds it too.
        let next = self.history.iter().skip(1).map(|s| s.size.made).chain([None]);
        let old = |s: &State, until: u64| s.size.made.map_or(s.size.had, |m| s.size.had.min(until.saturating_sub(m) >> 10));
        let history: u64 = self.history.iter().zip(next).map(|(s, n)| old(s, n.unwrap_or(self.made.0))).sum();
        let branches: u64 = self.branches.values().map(|s| old(s, self.made.0)).sum();
        // Its files stay whatever is done to it.
        let live = if self.s.vm.usage().procs > 1 { self.s.beyond(t) } else { 0 };
        history + branches + live
    }
    /// Gives up the undo history. False if there is none.
    pub fn forget_undo(&mut self, cell: &Cell) -> bool {
        if self.history.is_empty() || self.deleted {
            return false;
        }
        self.history.clear();
        self.count_own(cell);
        true
    }
    pub fn count_own(&mut self, cell: &Cell) {
        let t = Instant::now();
        let kib = self.s.vm.own_kib() + self.s.vm.tables_kib();
        if cell.copied.load(Acquire) > 0 {
            cell.own_kib.fetch_max(kib, Relaxed);
        } else {
            cell.own_kib.store(kib, Relaxed);
        }
        cell.peak.fetch_max(kib, Relaxed);
        // At most a hundredth of the time, however many files there are.
        self.count = Instant::now() + (t.elapsed() * 100).max(Duration::from_millis(100));
    }
    /// For those who look at the machine without its lock.
    fn say(&self, hub: &Hub, cell: &Cell) {
        let work = self.fg.is_some() || self.ending.is_some() || !self.ops.is_empty();
        if cell.bound.load(Relaxed) > 0 {
            let more = |n: &AtomicU64| if work && !self.deleted { n.load(Relaxed).saturating_sub(cell.own_kib.load(Relaxed)) } else { 0 };
            cell.to_come(hub, more(&cell.aside), more(&cell.bound));
        }
        cell.working.store(work, Relaxed);
        let wants = work || self.ticked || self.runnable && !self.parked;
        // One that stood still with nothing to do has waited for nobody: for its turn it stands still from now on.
        if !cell.wants.swap(wants, Relaxed) && wants && cell.held() {
            cell.moved.store(pause::now_ms(), Relaxed);
        }
    }
    /// May its first request begin? If not it waits in line, and `pause::tend` says when.
    fn enter(&self, hub: &Hub, cell: &Cell) -> bool {
        match cell.line.load(Acquire) {
            pause::IN => return true,
            pause::LINED => return false,
            _ => {}
        }
        let (kib, bound) = cell.expects(hub);
        let _g = lock(&hub.pause.gate);
        if hub.pause.may_enter(hub, kib, bound, true) {
            cell.let_in(hub, kib, bound);
            return true;
        }
        cell.line.store(pause::LINED, Release);
        hub.pause.lined.fetch_add(1, Relaxed);
        hub.pause.kick();
        false
    }
    /// It stands still from now on, and its pages go to a file in `dir`. Gives KiB. After an error it is as before, but for `come_back`.
    ///
    /// # Safety
    /// No guest may run or begin, and the caller holds every frame passed to the storage layer and keeps other users away from it.
    pub unsafe fn leave(&mut self, hub: &Hub, cell: &Cell, dir: &std::path::Path) -> std::io::Result<u64> {
        self.say(hub, cell);
        if self.deleted {
            return Ok(0);
        }
        // It gives back everything in a moment, if it runs.
        if self.ending.is_some() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        // One that waits for a client may see its clock jump, as after any other rest.
        if cell.wanted() {
            self.since.get_or_insert_with(Instant::now);
            self.for_memory.get_or_insert_with(|| format!("it went to a file to make room for others: {}", hub.level().why()));
        }
        // What comes back counts on whom it counted before.
        let _counted = count_on(cell.number);
        // A store has a reference to each page of a machine that is durable.
        let (mut sent, tables) = (None, self.s.vm.tables_kib());
        let vm = &mut self.s.vm;
        // SAFETY: the caller keeps the machine at rest and holds every frame handed to the storage layer.
        let mut send = |held: &[u32]| sent = Some(unsafe { vm.send_away(dir, held) });
        match hub.keep().filter(|_| cell.durable) {
            None => send(&[]),
            Some(k) if k.holding(cell, &mut send) => {}
            _ => return Err(std::io::ErrorKind::ResourceBusy.into()),
        }
        let Some((a, r)) = sent.flatten() else { return Err(std::io::ErrorKind::Unsupported.into()) };
        cell.tables_kib.store(tables, Relaxed);
        let kib = a.pages() as u64 * 4 + tables;
        cell.away_kib.fetch_add(kib, Relaxed);
        if a.pages() > 0 {
            self.away.push(a);
        }
        // All it has is held by others too: copies of it, or its own undo history.
        r.and(if kib == 0 { Err(std::io::ErrorKind::WouldBlock.into()) } else { Ok(kib) })
    }
    /// Bring pages back after `leave`.
    ///
    /// # Safety
    /// No guest may run or begin, and the caller holds every frame passed to the storage layer and keeps other users away from it.
    pub unsafe fn come_back(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        let away = cell.away_kib.swap(0, Relaxed);
        for a in std::mem::take(&mut self.away) {
            let (vm, mut a) = (&mut self.s.vm, Some(a));
            let mut fetch = |held: &[u32]| {
                if let Some(a) = a.take() {
                    // SAFETY: the caller keeps the machine at rest and holds every listed frame.
                    unsafe { vm.fetch_back(a, held) }
                }
            };
            // If it is being stored, pages that the store has too come back one by one, when somebody looks.
            if !hub.keep().filter(|_| cell.durable).is_some_and(|k| k.holding(cell, &mut fetch)) {
                fetch(&[]);
            }
        }
        let for_memory = self.for_memory.take();
        let Some(t) = self.since.take().map(|t| t.elapsed()).filter(|_| !self.deleted) else { return };
        if let Some(why) = for_memory.filter(|_| tell_wait(t, self.told_wait)) {
            self.told_wait = true;
            say!(
                &cell.name,
                "memory",
                "snowglob: {} stood still {} ms for memory ({why}); {away} KiB of it were in a file. Said once for each machine",
                cell.name,
                t.as_millis(),
            );
        }
        if let Some(f) = &mut self.fg {
            f.deadline += t;
            f.kill_at = f.kill_at.map(|k| k + t);
        }
        self.epoch_off = self.epoch_off.wrapping_add(t.as_nanos() as u64);
        let wall = self.epoch_off.wrapping_add(self.s.vm.now());
        let was = self.runnable;
        self.input(Input::Wall(wall));
        self.runnable = was;
    }
    /// End every process of the user. `ended` says so when it is done.
    fn stop_all(&mut self, why: String) {
        if self.ending.is_none() && self.s.vm.processes().iter().any(|p| p.0 != 1) {
            self.input(Input::Kill { target: -1, sig: libc::SIGKILL });
            self.ending = Some((why, 0));
        }
    }
    /// After a slice: tell why its programs were ended, once they have. Not before, as whoever is told is told of a stored state: with all
    /// their memory in it, that would go through the log's buffer just when there is no memory.
    fn ended(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        let Some((_, slices)) = &mut self.ending else { return };
        *slices += 1;
        if *slices < ENDING && self.s.vm.processes().iter().any(|p| p.0 != 1) {
            return;
        }
        let Some((why, _)) = self.ending.take() else { return };
        self.s.rpc = None;
        if self.fg.is_some() {
            self.finish(hub, cell, 137, None, Some(why));
        } else {
            self.s.untold = Some(why);
        }
    }
    fn sleeps_through(&self, cell: &Cell, port: u16) -> bool {
        self.s.timers.get(&port).copied().unwrap_or(cell.template.sleep_through)
    }
    /// True if timers should not wake the machine: all it does is wait for clients, nobody is
    /// connected, and its services said that they can catch up later. Timers that expire meanwhile
    /// fire at the next wake.
    fn deep(&self, cell: &Cell) -> bool {
        !self.s.svcs.is_empty()
            && self.s.vm.clients() == 0
            // A timeout for an answer must fire.
            && self.s.dials.is_empty()
            && self.fg.is_none()
            && self.s.svcs.keys().all(|p| self.sleeps_through(cell, *p))
    }
    fn wake(&mut self, cell: &Arc<Cell>, hub: &Hub, wake_at: Option<u64>) {
        self.timer = wake_at;
        if let Some(t) = wake_at.filter(|_| !self.deep(cell)) {
            let host = t.wrapping_add(self.epoch_off).saturating_sub(unix_ns());
            hub.sched.wake_at(Instant::now() + Duration::from_nanos(host.min(1 << 55)), Kind::Guest, cell);
        }
    }
    /// The machine has nothing to do: arm timers, account memory, maybe checkpoint.
    fn rest(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        if self.deleted {
            return;
        }
        self.weigh(cell);
        let t = Instant::now();
        if let Some(left) = self.settle(hub, cell) {
            hub.sched.wake_at(t + left, Kind::Later, cell);
        }
        if let Some(f) = &self.fg {
            let deadline = if f.started.is_some() { f.deadline } else { start_by(f) };
            hub.sched.wake_at(f.kill_at.map_or(deadline, |k| k.min(deadline)), Kind::Deadline, cell);
        }
        let u = self.s.vm.usage();
        let old = cell.ram_kib.swap(u.ram_kib, Relaxed);
        hub.ram_kib.fetch_add(u.ram_kib.wrapping_sub(old), Relaxed);
        cell.disk_kib.store(u.disk_kib, Relaxed);
        if self.work_since_ck > hub.cfg.ckpt_work / 16 && self.fg.is_none() {
            // SAFETY: `settle` has parked every guest and `drive` holds the core lock.
            unsafe { hub.checkpoint(cell, self) };
        }
        for b in self.bound.values_mut() {
            b.last_sleep_ns = since_ns(t);
        }
    }
    /// Let guest time catch up. Every jump is logged, so avoid pointless ones while running.
    fn sync_clock(&mut self, was_idle: bool) {
        let want = unix_ns().wrapping_sub(self.epoch_off);
        let lag = want.saturating_sub(self.s.vm.now());
        if want < 1 << 62 && lag > if was_idle { 1_000 } else { 10_000_000 } {
            self.input(Input::Advance(want));
        }
    }
    /// `slot` is the worker's, if it holds one.
    fn check_deadlines(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, slot: Option<&mut Slot>) {
        let Some(f) = &mut self.fg else {
            if self.runnable {
                return;
            }
            // A guest timer may be due.
            return self.sync_clock_if_due(cell);
        };
        let now = Instant::now();
        let pid = f.pid as i32;
        // Not begun yet: its own time has not begun either. Should it not begin at all, it is ended later, and said so.
        if f.started.is_none() {
            if now < start_by(f) {
                return;
            }
            let ms = START_PATIENCE.as_millis();
            self.input(Input::Kill { target: -pid, sig: libc::SIGKILL });
            self.end_young();
            if self.fg.as_ref().unwrap().marker.is_some() {
                self.s.rpc = None;
            }
            return self.finish(
                hub,
                cell,
                -1,
                None,
                Some(format!("the command did not begin to run within {ms} ms: the server is too busy")),
            );
        }
        if now >= f.deadline {
            let ms = f.op.timeout.as_millis();
            if debug_timeouts() {
                self.explain(hub, cell, slot);
            }
            self.input(Input::Kill { target: -pid, sig: libc::SIGKILL });
            self.end_young();
            if self.fg.as_ref().unwrap().marker.is_some() {
                self.s.rpc = None;
            }
            return self.finish(hub, cell, 124, None, Some(format!("command timed out after {ms} ms")));
        }
        if f.kill_at.is_some_and(|t| now >= t) {
            f.kill_at = None;
            self.input(Input::Kill { target: -pid, sig: libc::SIGKILL });
            self.end_young();
        }
        if !self.runnable {
            self.sync_clock_if_due(cell);
        }
    }
    /// Say what a request that ran out of time was doing. A copy of the machine is asked for its processes
    /// and then runs on for a while, which shows if it only needed another push. It runs in the worker's slot, or in a free one: to
    /// wait for one would be to wait, maybe for ever, for those of others whose time is up as well.
    fn explain(&self, hub: &Arc<Hub>, cell: &Cell, held: Option<&mut Slot>) {
        let Some(f) = &self.fg else { return };
        let vm = &self.s.vm;
        say!(
            &cell.name, "timeout",
            "snowglob: timeout in {}: pid {}, {} instructions, runnable {}, parked {}, clogged {}, stdin left {}, ops {}, guest clock {} ns behind, \
             timer {:?}, by second (instructions, ms on the host, slices): {:?}",
            cell.name, f.pid, vm.icount() - f.icount0, self.runnable, self.parked, self.clogged.len(), f.stdin.len(), self.ops.len(),
            unix_ns().wrapping_sub(self.epoch_off).wrapping_sub(vm.now()) as i64,
            self.timer.map(|t| t.wrapping_sub(vm.now()) as i64), f.pace,
        );
        let mut free;
        let slot: &mut Slot = match held {
            Some(s) => s,
            None => match hub.sched.slot(cell.template.affinity, false) {
                Some(s) => {
                    free = s;
                    &mut free
                }
                None => return say!(&cell.name, "timeout", "snowglob: no worker is free to look inside {}", cell.name),
            },
        };
        const PS: &str = "for p in /proc/[0-9]*; do echo; tr '\\0\\n' '  ' < $p/cmdline | cut -c1-100; echo; cut -c1-160 $p/stat; done";
        for (what, first) in [("as it was", 0u64), ("2 s of running later", 2_000)] {
            // SAFETY: deadline checks run between guest turns while `drive` holds the core lock.
            let mut copy = unsafe { vm.dup() };
            let t = Instant::now();
            // What the copy writes takes memory that nobody can send to the disk, and for which others that wait for memory would be ended:
            // it stops when that is short.
            while (t.elapsed().as_millis() as u64) < first && hub.blamed(cell.number).is_none() {
                copy.apply(&Input::Advance(vm.now() + since_ns(t)));
                if let Run::Idle { .. } = copy.run(slot, SLICE, &AtomicBool::new(false)) {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            copy.events();
            let ran = copy.icount() - vm.icount();
            let argv = [&*cell.template.shell, "-c", PS].map(String::from).to_vec();
            let pid = copy.apply(&Input::Spawn { argv, env: (*self.s.env).clone(), cwd: "/".into(), user: (0, 0, vec![]), stdin: false });
            let (mut out, mut done, t) = (vec![], false, Instant::now());
            while !done && t.elapsed() < Duration::from_secs(10) {
                copy.run(slot, SLICE, &AtomicBool::new(false));
                for e in copy.events() {
                    match e {
                        Event::Output { pid: p, data, .. } if p as i64 == pid => out.extend_from_slice(&data),
                        Event::Exit { pid: p, .. } if p as i64 == pid => done = true,
                        _ => {}
                    }
                }
            }
            say!(&cell.name, "timeout", "snowglob: {what} ({ran} instructions): {}", String::from_utf8_lossy(&out));
        }
    }
    /// Kill what the current request started, wherever it went: descendants of its process, and
    /// orphans that appeared since it began. Leaving the process group does not help them. All die at
    /// the same moment, so that none can start another.
    fn end_young(&mut self) {
        let Some(f) = &self.fg else { return };
        let all: BTreeMap<Pid, Pid> = self.s.vm.processes().into_iter().collect();
        let ours = |mut p: Pid| loop {
            match all.get(&p) {
                _ if p == f.pid => return true,
                Some(1) => return p > f.young,
                Some(up) if *up != p => p = *up,
                _ => return false,
            }
        };
        let hit: Vec<Pid> = all.keys().copied().filter(|p| *p > f.young && *p != f.pid && ours(*p)).collect();
        for p in hit {
            self.input(Input::Kill { target: p as i32, sig: libc::SIGKILL });
        }
    }
    fn sync_clock_if_due(&mut self, cell: &Cell) {
        // Ticks are the only reason to look; advancing the clock lets the kernel fire its timers.
        if std::mem::take(&mut self.ticked) && !self.parked && !self.deep(cell) {
            self.sync_clock(true);
        }
    }

    // ---- messages ----

    fn message(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, m: Msg) {
        if self.deleted {
            return refuse(m);
        }
        let val = |r: &Arc<Chan<Out>>, j: J| r.send(Out::Val { r: Ok(j), lsn: 0 });
        let m = match m {
            Msg::Expire(r) => {
                let busy = self.fg.is_some() || !self.ops.is_empty() || self.s.vm.clients() > 0;
                if !cell.expired(busy) {
                    return r.send(Out::Val { r: Err((409, "in use".into())), lsn: 0 });
                }
                Msg::Delete(r)
            }
            m => m,
        };
        match m {
            Msg::Op(op) => {
                self.parked = false;
                cell.used_ns.store(unix_ns(), Relaxed);
                self.ops.push_back(op);
            }
            Msg::Interrupt(r) => {
                let hit = self.interrupt();
                val(&r, crate::obj! {"interrupted" => hit});
            }
            Msg::Leave(who) => {
                self.ops.retain(|op| !Arc::ptr_eq(&op.reply, &who));
                if self.fg.as_ref().is_some_and(|f| Arc::ptr_eq(&f.op.reply, &who)) {
                    self.interrupt();
                }
            }
            Msg::Park(r) => {
                self.parked = self.fg.is_none() && self.ops.is_empty();
                // SAFETY: messages run between guest turns under the core lock.
                unsafe { hub.checkpoint(cell, self) };
                val(&r, crate::obj! {"parked" => self.parked, "vms_alive" => 0});
            }
            Msg::Status(r) => {
                let u = self.s.vm.usage();
                let st = crate::obj! {
                    "mode" => self.mode(), "cwd" => self.s.cwd.as_str(), "env_vars" => self.s.env.len(),
                    "checkpoints" => self.history.len(), "instructions" => self.spent, "processes" => u.procs,
                    "limits" => limits_json(&cell.limits, cell.share.max() >> 20),
                    "branches" => self.branches.keys().map(|k| J::from(k.as_str())).collect::<Vec<_>>(),
                    "disk_delta_kib" => self.disk_delta(cell, u.disk_kib), "ram_delta_kib" => u.ram_kib, "fs_disk" => J::Null,
                    "stored_kib" => cell.share.all() / 1024, "crashes" => lock(&cell.crashes).all,
                    "services_count" => self.s.svcs.len(), "vms_alive" => (self.fg.is_some() || self.runnable) as usize,
                };
                val(&r, crate::obj! {"cwd" => self.s.cwd.as_str(), "status" => st});
            }
            Msg::Services(r) => {
                // Also those for which the host had no socket at the time.
                self.sync_services(hub, cell);
                let u = self.s.vm.usage();
                let l = self.s.svcs.iter().map(|(p, s)| {
                    let b = self.bound.get(p).cloned().unwrap_or_default();
                    crate::obj! {
                        "port" => *p, "tap_port" => b.host_port, "bind_addr" => hub.cfg.expose_ip.to_string(),
                        "label" => s.label.as_str(), "ram_kib" => u.ram_kib, "disk_kib" => u.disk_kib,
                        "wake_count" => b.wakes, "last_wake_us" => b.last_wake_ns / 1000, "last_sleep_us" => b.last_sleep_ns / 1000,
                        "last_wake_ns" => b.last_wake_ns, "last_sleep_ns" => b.last_sleep_ns,
                        "sleep_through_timers" => self.sleeps_through(cell, *p),
                    }
                });
                val(&r, crate::obj! {"services" => l.collect::<Vec<_>>()});
            }
            Msg::StopService { port, reply } => {
                let hit: Vec<(u16, i32)> =
                    self.s.svcs.iter().filter(|(p, _)| port.is_none_or(|q| q == **p)).map(|(p, s)| (*p, s.group)).collect();
                for (p, g) in &hit {
                    if *g != 0 {
                        self.input(Input::Kill { target: -g, sig: libc::SIGTERM });
                    }
                    self.s.svcs.remove(p);
                }
                self.sync_services(hub, cell);
                let lsn = self.mark(hub, cell);
                let j = crate::obj! {"stopped" => hit.len(), "cwd" => self.s.cwd.as_str()};
                reply.send(Out::Val { r: Ok(j), lsn });
            }
            Msg::Timers { port, sleep_through, reply } => {
                if !self.s.svcs.contains_key(&port) {
                    return reply.send(Out::Val { r: Err((404, format!("nothing listens on port {port}"))), lsn: 0 });
                }
                self.s.timers.insert(port, sleep_through);
                let lsn = self.mark(hub, cell);
                // Timers may have been ignored so far.
                self.wake(cell, hub, self.timer);
                let j = crate::obj! {"port" => port, "sleep_through_timers" => sleep_through};
                reply.send(Out::Val { r: Ok(j), lsn });
            }
            Msg::Fork { branch, reply } => {
                cell.used_ns.store(unix_ns(), Relaxed);
                // A copy with half a request in it would wait for the rest forever.
                if branch.is_none() && self.fg.as_ref().is_some_and(|f| !f.stdin.is_empty()) {
                    return self.forks.push(Msg::Fork { branch, reply });
                }
                let from = match &branch {
                    None => &self.s,
                    Some(b) => match self.branches.get(b) {
                        Some(s) => s,
                        None => return reply.send(Err((404, format!("no branch named '{b}'")))),
                    },
                };
                let had_kib = from.vm.own_kib() + from.vm.tables_kib();
                // SAFETY: messages run between guest turns under the core lock; this is the only construction of a `Snap`.
                let mut state = unsafe { from.dup() };
                // The clients are the parent's.
                for conn in std::mem::take(&mut state.conns).into_keys() {
                    state.vm.apply(&Input::Close { conn });
                }
                // A server cannot be copied, so what the guest connected to stays with the parent.
                for conn in std::mem::take(&mut state.dials).into_keys() {
                    state.vm.apply(&Input::Reset { conn });
                }
                // An interpreter that is busy finishes its work unattended; the copy starts another.
                if branch.is_none() && self.fg.as_ref().is_some_and(|f| f.marker.is_some()) {
                    state.rpc = None;
                }
                let (svcs, timers, who) = (state.svcs.clone(), state.timers.clone(), state.who(cell));
                let carried =
                    Carried { svcs, timers, who, epoch_off: self.epoch_off, names: state.names.clone(), untold: state.untold.clone() };
                let lsn = self.mark(hub, cell);
                reply.send(Ok(Box::new(Snap { state, carried, lsn, had_kib })));
            }
            Msg::Read { path, max, reply } => {
                cell.used_ns.store(unix_ns(), Relaxed);
                let f = if self.s.vm.leads_out(&path) { Err(libc::EXDEV) } else { self.s.vm.read_file(&path, max) };
                self.show(hub, cell, true);
                reply.send((f, self.gate))
            }
            Msg::Delete(r) => {
                let lsn = self.end(hub, cell);
                r.send(Out::Val { r: Ok(crate::obj! {}), lsn });
            }
            Msg::Expire(_) => {}
            Msg::Used => {
                self.mark(hub, cell);
            }
            Msg::Checkpoint => {
                // SAFETY: messages run between guest turns under the core lock.
                unsafe { hub.checkpoint(cell, self) };
            }
            Msg::Shrink => {
                self.asked(hub, cell);
            }
            Msg::Tick => self.ticked = true,
            Msg::NetOpen { token, port, peer, t0 } => {
                self.parked = false;
                cell.used_ns.store(unix_ns(), Relaxed);
                if !self.runnable {
                    self.waking = Some((port, t0));
                }
                self.sync_clock(!self.runnable);
                self.net.insert(token, HostConn::default());
                if self.s.vm.connect_waits(port, as_seen_inside(peer)) {
                    hub.net.hold(token, true);
                    return self.waiting.push_back((token, port, peer));
                }
                self.connect(hub, token, port, peer);
            }
            Msg::NetData { token, data, .. } if token & OURS != 0 => {
                // Not a sign of use: nobody outside asked for it.
                let Some(c) = self.net.get_mut(&token) else { return };
                c.buf.extend(data);
                self.pump(hub);
            }
            Msg::NetDialed { token, errno } => {
                let Some(conn) = self.net.get(&token).and_then(|c| c.conn) else { return };
                self.input(Input::Dialed { conn, errno });
                if errno != 0 {
                    self.net.remove(&token);
                    self.s.dials.remove(&conn);
                }
            }
            Msg::NetReset { token, .. } => {
                self.clogged.remove(&token);
                if let Some(c) = self.net.get_mut(&token) {
                    c.reset = true;
                    self.pump(hub);
                }
            }
            Msg::NetData { token, data, t0 } => {
                cell.used_ns.store(unix_ns(), Relaxed);
                self.parked = false;
                let idle = !self.runnable;
                let Some(c) = self.net.get_mut(&token) else { return };
                c.buf.extend(data);
                if idle {
                    self.waking = self.s.svcs.keys().next().map(|p| (*p, t0));
                }
                self.pump(hub);
            }
            Msg::NetEof(token) => {
                if token & OURS == 0 {
                    cell.used_ns.store(unix_ns(), Relaxed);
                }
                if let Some(c) = self.net.get_mut(&token) {
                    c.eof = true;
                    self.pump(hub);
                }
            }
            Msg::NetGone(token) => {
                cell.used_ns.store(unix_ns(), Relaxed);
                self.clogged.remove(&token);
                if let Some(conn) = self.net.remove(&token).and_then(|c| c.conn) {
                    if self.s.conns.remove(&conn).is_some() {
                        self.input(Input::Close { conn });
                    }
                }
            }
            Msg::NetDrained(token) => {
                self.clogged.remove(&token);
            }
        }
    }
    /// Whether there was a command to interrupt.
    fn interrupt(&mut self) -> bool {
        let Some(pid) = self.fg.as_ref().map(|f| f.pid as i32) else { return false };
        self.input(Input::Kill { target: -pid, sig: libc::SIGINT });
        let f = self.fg.as_mut().unwrap();
        f.interrupted = true;
        f.kill_at = Some(Instant::now() + Duration::from_secs(2));
        true
    }
    fn mode(&self) -> &'static str {
        match () {
            _ if self.fg.is_some() => "running",
            _ if self.parked => "parked",
            _ if self.runnable => "background",
            _ => "asleep",
        }
    }
    fn disk_delta(&self, cell: &Cell, kib: u64) -> i64 {
        (kib as i64 - cell.template.disk_kib as i64).max(0)
    }
    /// A client reaches the guest, or hears that nobody listens.
    fn connect(&mut self, hub: &Hub, token: u64, port: u16, peer: std::net::SocketAddr) {
        let r = self.input(Input::Connect { port, peer: as_seen_inside(peer) });
        if r <= 0 {
            self.net.remove(&token);
            return hub.net.abort(token);
        }
        self.s.conns.insert(r as ConnId, token);
        if let Some(c) = self.net.get_mut(&token) {
            c.conn = Some(r as ConnId);
        }
    }
    /// The guest has run and may have accepted: offer it those who wait, in their order.
    fn offer(&mut self, hub: &Hub) {
        if self.waiting.is_empty() {
            return;
        }
        let (mut full, mut kept, mut tried) = (Vec::new(), VecDeque::new(), VecDeque::new());
        while let Some((token, port, peer)) = self.waiting.pop_front() {
            // Gone meanwhile.
            if !self.net.contains_key(&token) {
                continue;
            }
            // Asked once for all who want the same port, as long as nobody got through.
            let known = full.contains(&port);
            if known || self.s.vm.port_full(port) {
                if !known {
                    full.push(port);
                }
                kept.push_back((token, port, peer));
                continue;
            }
            // Several listeners share the port, and the one for this client is full. These go to the back, so that not always
            // the same ones are asked for.
            if self.s.vm.connect_waits(port, as_seen_inside(peer)) {
                tried.push_back((token, port, peer));
                if tried.len() >= 64 {
                    break;
                }
                continue;
            }
            hub.net.hold(token, false);
            self.connect(hub, token, port, peer);
        }
        kept.append(&mut self.waiting);
        kept.append(&mut tried);
        self.waiting = kept;
    }
    /// Move bytes that arrived for the guest into it, as far as it has room.
    fn pump(&mut self, hub: &Hub) {
        if let Some(f) = self.fg.as_mut().filter(|f| !f.stdin.is_empty()) {
            let (pid, data) = (f.pid, std::mem::take(&mut f.stdin));
            let n = self.input(Input::Stdin { pid, data: data.clone() }).max(0) as usize;
            self.fg.as_mut().unwrap().stdin = data[n..].to_vec();
        }
        if self.net.is_empty() {
            return;
        }
        let busy: Vec<u64> = self.net.iter().filter(|c| !c.1.buf.is_empty() || c.1.eof || c.1.reset).map(|c| *c.0).collect();
        for token in busy {
            let c = self.net.get_mut(&token).unwrap();
            let Some(conn) = c.conn else { continue };
            if !c.buf.is_empty() {
                let n = c.buf.len().min(256 << 10);
                let data = c.buf.make_contiguous()[..n].to_vec();
                let n = self.input(Input::Send { conn, data }).max(0) as usize;
                self.net.get_mut(&token).unwrap().buf.drain(..n);
                match &hub.cfg.outbound {
                    Some(o) if token & OURS != 0 && n > 0 => o.taken(token, n),
                    _ => hub.net.consumed(token, n),
                }
            }
            let c = self.net.get_mut(&token).unwrap();
            if c.reset && c.buf.is_empty() {
                self.net.remove(&token);
                self.s.dials.remove(&conn);
                self.input(Input::Reset { conn });
            } else if c.eof && c.buf.is_empty() {
                c.eof = false;
                self.input(Input::Shutdown { conn });
            }
        }
    }

    // ---- operations ----

    fn push(&mut self, _: &Hub, cell: &Cell) {
        if self.history.len() >= MAX_HISTORY {
            self.history.pop_front();
        }
        let mut copy = self.copy(&cell.template);
        if self.returns > 0 {
            self.returns -= 1;
            // Only the newest: each costs processes.
            // SAFETY: operations run between guest turns while `drive` holds the core lock; these copies have no CPUs of their own.
            unsafe {
                self.history.iter_mut().rev().take(1).for_each(|s| s.vm.expect_return(false));
                copy.vm.expect_return(true);
            }
        }
        self.history.push_back(copy);
    }
    /// To go back to later.
    fn copy(&mut self, t: &Template) -> State {
        self.count();
        // SAFETY: operations run between guest turns while `drive` holds the core lock.
        State { size: Size { had: self.s.beyond(t), made: Some(self.made.0) }, ..unsafe { self.s.dup() } }
    }
    fn restore(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, s: State) {
        self.returns = RETURNS;
        // Those who wait came to the state that goes.
        for (t, ..) in std::mem::take(&mut self.waiting) {
            self.net.remove(&t);
            hub.net.abort(t);
        }
        let old = std::mem::replace(&mut self.s, s);
        for t in old.conns.values().filter(|t| **t != 0) {
            self.net.remove(t);
            self.clogged.remove(t);
            hub.net.abort(*t);
        }
        for t in old.dials.values().filter(|t| **t != 0) {
            self.net.remove(t);
            self.clogged.remove(t);
            if let Some(o) = &hub.cfg.outbound {
                o.cut(*t);
            }
        }
        // Dropping a machine that crashed may itself fail; it must not take the session along.
        let _ = catch_unwind(AssertUnwindSafe(|| drop(old)));
        self.runnable = true;
        for conn in std::mem::take(&mut self.s.conns).into_keys() {
            self.input(Input::Close { conn });
        }
        self.reset_dials();
        if let Some(o) = &hub.cfg.outbound {
            o.rewound(cell);
        }
        // Somebody may have seen what this machine drew since then, a TLS server outside for one. It must not draw it again.
        self.input(Input::Identity { wall: self.epoch_off.wrapping_add(self.s.vm.now()), seed: random() });
        self.sync_services(hub, cell);
    }
    fn start(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, op: Op) {
        let fail = |op: &Op, code: u16, m: &str| op.reply.send(Out::Val { r: Err((code, m.into())), lsn: 0 });
        let keep = !op.ephemeral;
        let t0 = Instant::now();
        let mark = |c: &mut Core, name: Option<&str>, key: &str, extra: J, t0: Instant| {
            let ns = since_ns(t0);
            let mut j = crate::obj! {
                "elapsed_us" => ns / 1000, "elapsed_ns" => ns, "cwd" => c.s.cwd.as_str(), "mode" => c.mode(),
            };
            if let Some(n) = name {
                j.push("name", n);
                j.push("durable_fs", cell.durable && hub.keep().is_some());
                j.push("fs_disk", J::Null);
            }
            if let J::Obj(o) = extra {
                o.into_iter().for_each(|(k, v)| j.push(&k, v));
            }
            crate::obj! {key => j}
        };
        // Those that came at the same moment have passed the first look at this.
        if matches!(op.kind, OpKind::Exec { .. } | OpKind::Rpc { .. }) && lock(&cell.crashes).rest(Instant::now()).is_some() {
            return fail(&op, 429, "this session crashed again and again and rests");
        }
        if let (OpKind::Exec { .. } | OpKind::Rpc { .. } | OpKind::Main { .. }, Some(m)) = (&op.kind, self.out_of_time(cell)) {
            return fail(&op, 403, &m);
        }
        if matches!(op.kind, OpKind::Exec { .. } | OpKind::Rpc { .. } | OpKind::Main { .. }) {
            if let Some(m) = self.s.untold.take() {
                return fail(&op, 507, &format!("{m}: the programs of this session were ended, and nothing was done"));
            }
        }
        match &op.kind {
            OpKind::Exec { cmd, env } => {
                if keep {
                    self.push(hub, cell);
                }
                let mut full = (*self.s.env).clone();
                for (k, v) in env {
                    set_env(&mut full, k, v);
                }
                let argv = [&*cell.template.shell, "-c", WRAP, "sh", cmd].map(String::from).to_vec();
                let (env, cwd) = (env.clone(), self.s.cwd.clone());
                let spawn = Input::Spawn { argv, env: full, cwd, user: (0, 0, vec![]), stdin: false };
                let pid = self.input(spawn);
                if pid <= 0 {
                    return fail(&op, 507, &format!("cannot start a shell: {}", errno_name(-pid)));
                }
                self.fg(cell, op, pid as Pid, pid as Pid - 1, None, env, vec![]);
            }
            OpKind::Rpc { code, payload, env } => {
                if keep {
                    self.push(hub, cell);
                }
                if self.s.rpc.is_none() {
                    let Some(py) = &cell.template.python else {
                        return fail(&op, 400, "this template has no python3, which /rpc needs; use /exec");
                    };
                    let argv = [&**py, "-u", "-c", crate::tmpl::WORKER].map(String::from).to_vec();
                    let spawn =
                        Input::Spawn { argv, env: (*self.s.env).clone(), cwd: self.s.cwd.clone(), user: (0, 0, vec![]), stdin: true };
                    let pid = self.input(spawn);
                    if pid <= 0 {
                        return fail(&op, 507, &format!("cannot start python: {}", errno_name(-pid)));
                    }
                    self.s.rpc = Some(pid as Pid);
                }
                let nonce = hex(&random::<8>());
                let mut full = (*self.s.env).clone();
                env.iter().for_each(|(k, v)| set_env(&mut full, k, v));
                let mut q = crate::obj! {
                    "n" => nonce.as_str(), "cwd" => self.s.cwd.as_str(), "sid" => self.s.who(cell),
                    "env" => J::Obj(full.into_iter().map(|(k, v)| (k, v.into())).collect()),
                };
                if let Some(c) = code {
                    q.push("code", c.as_str());
                }
                if let Some(p) = payload {
                    q.push("payload", p.as_str());
                }
                let line = (q.to_string() + "\n").into_bytes();
                let env = env.clone();
                let pid = self.s.rpc.unwrap();
                let young = self.s.vm.processes().iter().map(|p| p.0).max().unwrap_or(0);
                self.fg(cell, op, pid, young, Some(format!("\0{nonce} ").into_bytes()), env, line);
                self.pump(hub);
            }
            OpKind::Main { argv, env, user } => {
                let (argv, env, cwd) = (argv.clone(), env.clone(), self.s.cwd.clone());
                let pid = self.input(Input::Spawn { argv, env, cwd, user: user.clone(), stdin: false });
                if pid <= 0 {
                    return fail(&op, 507, &format!("cannot start the process: {}", errno_name(-pid)));
                }
                let lsn = self.mark(hub, cell);
                op.reply.send(Out::Val { r: Ok(crate::obj! {"pid" => pid}), lsn });
            }
            OpKind::Put { path, data } => {
                if let Err((code, why)) = hub.may_grow(cell.number, true) {
                    return fail(&op, code, &why);
                }
                if self.s.vm.leads_out(path) {
                    return fail(&op, 400, &format!("{path}: a link leads out of /work"));
                }
                self.push(hub, cell);
                let r = self.input(Input::Put { path: path.clone(), data: data.clone() });
                let lsn = self.mark(hub, cell);
                let r = match -r as i32 {
                    0 => Ok(crate::obj! {"path" => path.as_str(), "bytes" => data.len(), "vms_summoned" => 0}),
                    e => Err((if e == libc::ENOSPC { 507 } else { 400 }, format!("cannot write {path}: {}", errno_name(e as i64)))),
                };
                op.reply.send(Out::Val { r, lsn });
            }
            OpKind::Branch(name) => {
                if self.branches.len() >= MAX_BRANCHES && !self.branches.contains_key(name) {
                    return fail(&op, 409, "too many branches");
                }
                let t0 = Instant::now();
                let mut copy = self.copy(&cell.template);
                // SAFETY: this stopped copy has no CPUs; the operation runs between guest turns under the core lock.
                unsafe { copy.vm.expect_return(true) };
                self.branches.insert(name.clone(), copy);
                let j = mark(self, Some(name), "branch", J::Null, t0);
                let lsn = self.mark(hub, cell);
                op.reply.send(Out::Val { r: Ok(j), lsn });
            }
            OpKind::Checkout(name, strict) => {
                // SAFETY: saved branches have no CPUs, and checkout runs between guest turns under the core lock.
                let Some(s) = self.branches.get(name).map(|s| unsafe { s.dup() }) else {
                    return fail(&op, 404, &format!("no branch named '{name}'"));
                };
                let l = s.vm.repeats();
                if let Some(why) = refusal(&l).filter(|_| *strict) {
                    return fail(&op, 409, &why);
                }
                self.restore(hub, cell, s);
                let j = mark(self, Some(name), "branch", repeating(crate::obj! {}, &l), t0);
                let lsn = self.mark(hub, cell);
                op.reply.send(Out::Val { r: Ok(j), lsn });
            }
            OpKind::Undo(strict) => {
                let hit = !self.history.is_empty();
                let l = self.history.back().map_or(vec![], |s| s.vm.repeats());
                if let Some(why) = refusal(&l).filter(|_| *strict) {
                    return fail(&op, 409, &why);
                }
                if hit {
                    let s = self.history.pop_back().unwrap();
                    self.restore(hub, cell, s);
                }
                let left = self.history.len();
                let j = mark(self, None, "undo", repeating(crate::obj! {"reverted" => hit, "checkpoints_remaining" => left}, &l), t0);
                let lsn = self.mark(hub, cell);
                op.reply.send(Out::Val { r: Ok(j), lsn });
            }
        }
    }
    fn fg(&mut self, cell: &Cell, op: Op, pid: Pid, young: Pid, marker: Option<Vec<u8>>, call_env: Vec<(String, String)>, stdin: Vec<u8>) {
        self.fg = Some(Fg {
            pid,
            marker,
            deadline: Instant::now() + op.timeout,
            room: ((cell.limits.output_kib as usize) << 10) * if op.stream { STREAM } else { 1 },
            cut: false,
            op,
            call_env,
            out: vec![],
            tail: Default::default(),
            stdin,
            started: None,
            summon_ns: 0,
            icount0: 0,
            pace: vec![],
            kill_at: None,
            young,
            interrupted: false,
        });
    }
    fn finish(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, code: i32, cwd: Option<Vec<u8>>, error: Option<String>) {
        cell.used_ns.store(unix_ns(), Relaxed);
        let end = Instant::now();
        if self.fg.as_ref().is_some_and(|f| f.interrupted) {
            self.end_young();
        }
        if self.fg.is_none() {
            return;
        }
        self.count_own(cell);
        let Some(mut f) = self.fg.take() else { return };
        // One that was too large for the server says nothing about others, but that it needs at least that much.
        hub.pause.learn(&cell.template.name, cell.sid, cell.peak.load(Relaxed));
        for i in 0..2 {
            let rest = std::mem::take(&mut f.tail[i]);
            f.emit(i == 1, &rest, true, self.sent(hub));
        }
        if let Some(c) = cwd.and_then(|c| String::from_utf8(c).ok()).filter(|c| c.starts_with('/')) {
            self.s.cwd = c;
        }
        let keep = !f.op.ephemeral;
        if keep && f.marker.is_none() && error.is_none() {
            self.learn_env(&f.call_env);
        }
        let (mut lsn, mut garbage) = (0, vec![]);
        if keep {
            lsn = self.mark(hub, cell);
        }
        let icount = self.s.vm.icount().saturating_sub(f.icount0);
        let u = self.s.vm.usage();
        if !keep {
            // Detach the machine now, free it after the reply.
            if snowglob_flake::switch("PK_FINISHKEEPS").is_ok() {
                self.deleted = true;
                hub.ram_kib.fetch_sub(cell.ram_kib.swap(0, Relaxed), Relaxed);
            } else {
                self.end(hub, cell);
            }
            garbage.push(std::mem::replace(&mut self.s, State::new(Box::new(Nothing), String::new(), Arc::default(), None)));
        }
        if let Some(w) = hub.keep().filter(|_| lsn > 0) {
            w.request(lsn);
        }
        f.op.reply.send(Out::Done(Box::new(Done {
            error,
            code,
            output: String::from_utf8_lossy(&f.out).into_owned(),
            truncated: f.cut,
            cwd: if keep { self.s.cwd.clone() } else { garbage[0].cwd.clone() },
            summon_ns: f.summon_ns,
            exec_ns: f.started.map_or(0, |s| (end - s).as_nanos() as u64),
            epoch: self.epoch,
            ram_kib: u.ram_kib,
            disk_kib: self.disk_delta(cell, u.disk_kib),
            icount,
            fresh: std::mem::take(&mut self.fresh),
            lsn,
            garbage,
            vanish_ns: since_ns(end),
        })));
    }
    /// Read back what the shell exported.
    fn learn_env(&mut self, call: &[(String, String)]) {
        let Ok(dump) = self.s.vm.read_file(ENV_FILE, 1 << 20) else { return };
        if dump == *self.s.env_dump {
            return;
        }
        let Some(mut new) = parse_exports(&dump) else { return };
        self.s.env_dump = Arc::new(dump);
        new.retain(|(k, _)| !matches!(k.as_str(), "_" | "PWD" | "OLDPWD" | "SHLVL"));
        for (k, v) in call {
            // Variables given for one call do not leak into the session unless the command changed them.
            if new.iter().any(|(n, w)| n == k && w == v) {
                new.retain(|(n, _)| n != k);
                new.extend(self.s.env.iter().find(|(n, _)| n == k).cloned());
            }
        }
        new.sort();
        if new == *self.s.env {
            return;
        }
        self.s.env = Arc::new(new);
    }

    // ---- events ----

    /// Something of the machine will be seen outside once `gate` is durable: what the guest has synced must survive then. `api`: an
    /// answer of the API, which waits in every mode. Not for what a program sends with `--durability acked`, which doesn't wait
    /// (`sent`); what it synced is stored soon all the same (`settle`).
    fn show(&mut self, hub: &Hub, cell: &Cell, api: bool) {
        // What was not stored for lack of room may fit by now.
        if self.sync_seen.is_some() && (api || !hub.cfg.acked) || hub.keep().is_some_and(|k| self.gate > 0 && k.lost(self.gate)) {
            self.mark(hub, cell);
        }
    }
    /// The position that what a program sends now waits for: `gate`, or with `--durability acked` none, so a crash can take back what
    /// a client of the program saw. What the API answers waits for its own position in any case.
    fn sent(&self, hub: &Hub) -> u64 {
        if hub.cfg.acked {
            0
        } else {
            self.gate
        }
    }
    /// The same if nobody looks, only later, and later still for what was not synced. Returns how much later, if there is something to store.
    fn settle(&mut self, hub: &Hub, cell: &Cell) -> Option<Duration> {
        let synced = self.sync_seen.map(|t| SYNC_WITHIN.saturating_sub(t.elapsed()));
        let late = self.unsaved.map(|(t, spent)| {
            let much = self.spent - spent.min(self.spent) >= hub.cfg.late_ns;
            if much { hub.cfg.late } else { hub.cfg.late * 10 }.saturating_sub(t.elapsed())
        });
        let left = synced.into_iter().chain(late).min()?;
        if !left.is_zero() {
            return Some(left);
        }
        // Not in every slot at once (`may_store`): the others' machines would wait for seconds. SNOWGLOB_STORE_ALL=1 is the control.
        // And in turn (`store_first`): a key with many machines doesn't keep another key's waiting.
        // SNOWGLOB_STORE_HELD=1 gives no turn ever, for a test of what was answered meanwhile.
        let turn =
            hub.sched.store_turn(cell.number, &mut self.store_ticket).filter(|_| snowglob_flake::switch("SNOWGLOB_STORE_HELD").is_err());
        if turn.is_none() && snowglob_flake::switch("SNOWGLOB_STORE_ALL").is_err() {
            return Some(STORE_AGAIN);
        }
        let lsn = self.mark(hub, cell);
        drop(turn);
        // Also where nothing is stored.
        (self.sync_seen, self.unsaved) = (None, None);
        if let Some(k) = hub.keep().filter(|_| lsn > 0) {
            k.request(lsn);
        }
        None
    }

    fn take_events(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        let evs = self.s.vm.events();
        if evs.is_empty() {
            return;
        }
        if evs.iter().any(|e| matches!(e, Event::Sync)) {
            self.sync_seen.get_or_insert_with(Instant::now);
        }
        // Output that is only shown at the end of its command is marked there.
        let live = self.fg.as_ref().filter(|f| f.op.stream).map(|f| f.pid);
        let tapped = hub.tap.get().is_some();
        let visible = |e: &Event| match e {
            Event::ConnData { .. } | Event::ConnClosed { .. } => true,
            Event::Output { pid, .. } => tapped || live == Some(*pid),
            _ => false,
        };
        if evs.iter().any(visible) {
            self.show(hub, cell, false);
        }
        // Before a server hears of anything, all that led to it has to be stored, or a crash would bring back a machine that has
        // forgotten what it asked for. Connections belong to what is stored: a recovered machine learns that they are over.
        let mut out = false;
        for e in &evs {
            match e {
                Event::Dial { conn, .. } => out |= self.s.dials.insert(*conn, 0).is_none(),
                Event::ConnData { conn, .. } | Event::ConnClosed { conn } => out |= self.s.dials.contains_key(conn),
                _ => {}
            }
        }
        if out && !hub.cfg.acked {
            self.mark(hub, cell);
        }
        let mut services = false;
        for e in evs {
            match e {
                Event::Output { pid, fd, data } => {
                    if let Some(t) = hub.tap.get() {
                        t(cell, pid, Tap::Output(&data, self.sent(hub)));
                    }
                    let sent = self.sent(hub);
                    if let Some(code) = self.fg.as_mut().filter(|f| f.pid == pid).and_then(|f| f.output(fd == 2, &data, sent)) {
                        self.finish(hub, cell, code.0, Some(code.1), None);
                    }
                }
                Event::Exit { pid, status, cwd } => {
                    let rpc = self.s.rpc == Some(pid);
                    if rpc {
                        self.s.rpc = None;
                    }
                    // Of one that is ended, `ended` tells.
                    if self.ending.is_none() && self.fg.as_ref().is_some_and(|f| f.pid == pid) {
                        self.finish(hub, cell, status, (!rpc).then_some(cwd), None);
                    }
                    if let Some(t) = hub.tap.get() {
                        t(cell, pid, Tap::Exit(status));
                    }
                }
                Event::Listen { port } => {
                    let (group, label) = match &self.fg {
                        Some(f) => (f.pid as i32, f.label()),
                        None => (0, cell.name.clone()),
                    };
                    self.s.svcs.insert(port, Svc { group, label });
                    services = true;
                }
                Event::Unlisten { port } => {
                    self.s.svcs.remove(&port);
                    services = true;
                }
                Event::ConnData { conn, data } if self.s.dials.contains_key(&conn) => {
                    let token = self.s.dials[&conn];
                    if let Some(o) = hub.cfg.outbound.as_ref().filter(|_| token != 0) {
                        if o.data(token, &data, self.sent(hub)) {
                            self.clogged.insert(token);
                        }
                    }
                }
                Event::ConnClosed { conn } if self.s.dials.contains_key(&conn) => {
                    let token = self.s.dials[&conn];
                    if let Some(o) = hub.cfg.outbound.as_ref().filter(|_| token != 0) {
                        o.fin(token, self.sent(hub));
                    }
                }
                Event::ConnData { conn, data } => {
                    if let Some(&token) = self.s.conns.get(&conn).filter(|t| **t != 0) {
                        if hub.net.send(token, data, self.sent(hub)) {
                            self.clogged.insert(token);
                        }
                    }
                }
                Event::ConnClosed { conn } => {
                    if let Some(&token) = self.s.conns.get(&conn).filter(|t| **t != 0) {
                        hub.net.close(token, self.sent(hub));
                    }
                }
                // Also comes for connections of clients, where ConnClosed has said enough.
                Event::ConnGone { conn } => {
                    if let Some(token) = self.s.dials.remove(&conn).filter(|t| *t != 0) {
                        self.net.remove(&token);
                        self.clogged.remove(&token);
                        if let Some(o) = &hub.cfg.outbound {
                            o.close(token, self.sent(hub));
                        }
                    }
                }
                Event::Dial { conn, addr } => self.dial(hub, cell, conn, addr),
                Event::Datagram { id, data, .. } => {
                    let (Some(a), o) = (&cell.access, hub.cfg.outbound.as_ref()) else { continue };
                    // A question too many is lost, as on any network.
                    if !Outbound::ask(o, self.questions.get_or_insert_with(|| a.questions())) {
                        if self.many.is_none_or(|t| t.elapsed() > Duration::from_secs(60)) {
                            self.many = Some(Instant::now());
                            say!(
                                &cell.name,
                                "names",
                                "snowglob: {} asks for more names than its limit allows; some get no answer",
                                cell.name
                            );
                        }
                        continue;
                    }
                    let Some(r) = self.s.names.answer(&data, |n| a.knows(o, n)) else { continue };
                    if let (Some(name), Some(o)) = (r.denied, o) {
                        o.denied(cell, name);
                    }
                    self.input(Input::Reply { id, data: r.packet });
                }
                Event::Accepted { .. } | Event::Sync => {}
            }
        }
        // `finish` may have ended an ephemeral machine in the middle of these events, and its ports are closed: one that it opened after
        // that would be bound for good. The control of a test (PK_LATELISTEN): it is bound all the same.
        if services && (!self.deleted || snowglob_flake::switch("PK_LATELISTEN").is_ok()) {
            self.sync_services(hub, cell);
        }
    }
    /// The guest wants to connect to somebody outside.
    fn dial(&mut self, hub: &Hub, cell: &Arc<Cell>, conn: ConnId, addr: SocketAddr) {
        let Some(to) = self.s.names.target(addr.ip()) else {
            self.s.dials.remove(&conn);
            self.input(Input::Dialed { conn, errno: libc::EACCES });
            return;
        };
        match hub.cfg.outbound.as_ref().map_or(Err(libc::ENETUNREACH), |o| o.open(cell, &to, addr.port(), self.sent(hub))) {
            Ok(token) => {
                self.s.dials.insert(conn, token);
                self.net.insert(token, HostConn { conn: Some(conn), ..Default::default() });
            }
            Err(errno) => {
                self.s.dials.remove(&conn);
                self.input(Input::Dialed { conn, errno });
            }
        }
    }
    /// Make the host's listening ports match the guest's.
    pub(crate) fn sync_services(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) {
        let gone: Vec<u16> = self.bound.keys().filter(|p| !self.s.svcs.contains_key(p)).copied().collect();
        for p in gone {
            self.bound.remove(&p);
            hub.net.unbind(cell, p);
        }
        self.unbound.retain(|p| self.s.svcs.contains_key(p));
        for &p in self.s.svcs.keys() {
            // Counted first: the entry holds the map.
            let mine = self.bound.values().filter(|b| b.host_port != 0).count();
            if let std::collections::btree_map::Entry::Vacant(e) = self.bound.entry(p) {
                match hub.net.bind(cell, p, mine) {
                    Ok(host_port) => {
                        e.insert(Bound { host_port, ..Default::default() });
                        self.unbound.remove(&p);
                    }
                    // Tried again each time, and said once.
                    Err(e) if self.unbound.insert(p) => say!(&cell.name, "port", "snowglob: cannot expose port {p} of {}: {e}", cell.name),
                    Err(_) => {}
                }
            }
        }
    }
    /// The machine is deleted, by whomever: with a record, or it would be back after a restart, and with all that it has open outside of
    /// itself. Returns where the record ends.
    fn end(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>) -> u64 {
        let new = !std::mem::replace(&mut self.deleted, true);
        let keep = hub.keep().filter(|_| new && cell.durable);
        let lsn = keep.map_or(0, |k| k.delete(cell, &Enc(vec![rec::DELETE]).u(cell.sid).u(0).0));
        if let Some(f) = self.fg.take() {
            self.ops.push_front(f.op);
        }
        self.ops.drain(..).for_each(|op| op.reply.send(gone()));
        self.net.keys().for_each(|t| hub.net.abort(*t));
        if let Some(o) = &hub.cfg.outbound {
            o.end(cell);
        }
        self.s.svcs.clear();
        self.sync_services(hub, cell);
        hub.ram_kib.fetch_sub(cell.ram_kib.swap(0, Relaxed), Relaxed);
        lsn
    }
    /// The machine or our handling of it panicked. Undo the operation that did it, if possible.
    fn crashed(&mut self, hub: &Arc<Hub>, cell: &Arc<Cell>, why: &str) {
        // The control of a test (SNOWGLOB_SAY_ALL=1): the line goes past the door, as it once did, without a limit.
        if snowglob_flake::switch("SNOWGLOB_SAY_ALL").is_ok_and(|v| v == "1") {
            eprintln!("snowglob: machine {} crashed: {why}", cell.name);
        } else if !snowglob_glint::told() {
            // Unless the panic hook has said it, which knows the place in the code.
            say!(&cell.name, "crash", "snowglob: machine {} crashed: {why}", cell.name);
        }
        hub.stats.crashes.fetch_add(1, Relaxed);
        lock(&cell.crashes).another(Instant::now());
        let f = self.fg.take();
        let recovered = !self.history.is_empty();
        let lsn;
        if let Some(s) = self.history.pop_back() {
            self.restore(hub, cell, s);
            // Whoever sees the machine from now on sees that it went back, also if nobody waits for this answer.
            lsn = self.mark(hub, cell);
        } else if let Ok(how) = snowglob_flake::switch("PK_CRASHNOREC") {
            // The control of a test: gone without a record, as before the repair; with its ports and connections left, or (`record`)
            // with only the record missing.
            if how == "record" {
                self.deleted = true;
                lsn = self.end(hub, cell);
            } else {
                self.deleted = true;
                lsn = 0;
            }
            hub.forget(cell);
        } else {
            // Whoever hears of it waits until this is stored, as for any deletion.
            lsn = self.end(hub, cell);
            hub.forget(cell);
        }
        let what = if recovered { "the machine crashed and was rolled back" } else { "the machine crashed" };
        if let Some(f) = f {
            f.op.reply.send(Out::Done(Box::new(Done {
                error: Some(format!("{what}: {why}")),
                code: -1,
                output: String::from_utf8_lossy(&f.out).into_owned(),
                cwd: self.s.cwd.clone(),
                lsn,
                ..Default::default()
            })));
        }
    }
}

fn gone() -> Out {
    Out::Val { r: Err((404, "session was deleted".into())), lsn: 0 }
}
/// The address a guest sees for a client. Images trust their own loopback: the official Postgres one
/// asks nobody at 127.0.0.1 for a password. A process on this host is not inside the machine, so it
/// appears as a gateway instead.
fn as_seen_inside(peer: SocketAddr) -> SocketAddr {
    let ip = peer.ip().to_canonical();
    let ip = if ip.is_loopback() || ip.is_unspecified() { [10, 0, 2, 2].into() } else { ip };
    SocketAddr::new(ip, peer.port())
}
fn refuse(m: Msg) {
    match m {
        Msg::Op(op) => op.reply.send(gone()),
        Msg::Interrupt(r) | Msg::Park(r) | Msg::Status(r) | Msg::Services(r) | Msg::Delete(r) | Msg::Expire(r) => r.send(gone()),
        Msg::StopService { reply, .. } | Msg::Timers { reply, .. } => reply.send(gone()),
        Msg::Read { reply, .. } => reply.send((Err(libc::ENOENT), 0)),
        Msg::Fork { reply, .. } => reply.send(Err((404, "the session was deleted".into()))),
        _ => {}
    }
}

impl Fg {
    fn label(&self) -> String {
        match &self.op.kind {
            OpKind::Exec { cmd, .. } => cmd.chars().take(80).collect(),
            _ => "rpc".into(),
        }
    }
    /// Take in output. Returns exit code and working directory when the RPC end marker arrives.
    fn output(&mut self, err: bool, data: &[u8], lsn: u64) -> Option<(i32, Vec<u8>)> {
        let mut b = std::mem::take(&mut self.tail[err as usize]);
        b.extend_from_slice(data);
        let mut done = None;
        if let (true, Some(m)) = (err, &self.marker) {
            // Normally the marker arrives in one piece at the end of the data.
            if let Some(at) = b.windows(m.len()).position(|w| w == m) {
                match b[at..].iter().position(|c| *c == b'\n') {
                    Some(e) => {
                        let line = &b[at + m.len()..at + e];
                        let sp = line.iter().position(|c| *c == b' ').unwrap_or(line.len());
                        let code = std::str::from_utf8(&line[..sp]).ok().and_then(|c| c.parse().ok()).unwrap_or(1);
                        done = Some((code, line.get(sp + 1..).unwrap_or(b"/").to_vec()));
                        b.truncate(at);
                    }
                    // The rest of the line comes with the next piece: hold back only the line, as long as it can be ours
                    // (worker.py writes the code and the working directory); what comes before it is output now.
                    None if b.len() - at <= m.len() + END_LINE => self.tail[1] = b.split_off(at),
                    // Longer than any end of a call: output like the rest, within the room of the request.
                    None => {}
                }
            } else if let Some(at) = b.iter().rposition(|c| *c == 0).filter(|at| m.starts_with(&b[*at..])) {
                self.tail[1] = b.split_off(at);
            }
        }
        let keep = self.emit(err, &b, done.is_some(), lsn);
        if keep > 0 {
            let mut t = b[b.len() - keep..].to_vec();
            t.append(&mut self.tail[err as usize]);
            self.tail[err as usize] = t;
        }
        done
    }
    /// Pass bytes on. Returns how many trailing bytes are an incomplete character to hold back.
    fn emit(&mut self, err: bool, b: &[u8], last: bool, lsn: u64) -> usize {
        let n = b.len().min(self.room);
        (self.room, self.cut) = (self.room - n, self.cut || n < b.len());
        let b = &b[..n];
        if !self.op.stream {
            self.out.extend_from_slice(b);
            return 0;
        }
        let keep = match std::str::from_utf8(b) {
            Err(e) if !last && e.error_len().is_none() => b.len() - e.valid_up_to(),
            _ => 0,
        };
        // It comes again with the next piece.
        self.room += keep;
        if b.len() > keep {
            self.op.reply.send(Out::Data { err, text: String::from_utf8_lossy(&b[..b.len() - keep]).into_owned(), lsn });
        }
        keep
    }
}

pub fn limits_json(l: &Limits, stored_mib: u64) -> J {
    crate::obj! {
        "cpu_s" => l.cpu_s, "expires_after_s" => l.idle_s, "max_lifetime_s" => l.life_s, "output_kib" => l.output_kib,
        "stored_mib" => stored_mib,
    }
}
pub fn set_env(env: &mut Vec<(String, String)>, k: &str, v: &str) {
    match env.iter_mut().find(|(n, _)| n == k) {
        Some(e) => e.1 = v.into(),
        None => env.push((k.into(), v.into())),
    }
}
pub fn errno_name(e: i64) -> String {
    snowglob_fs::Errno(e as i32).name().into()
}

/// Parse `export -p` as printed by dash, busybox ash (`export K='v'`) and bash (`declare -x K="v"`).
fn parse_exports(b: &[u8]) -> Option<Vec<(String, String)>> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let l = &b[i..];
        i += if l.starts_with(b"export ") {
            7
        } else if l.starts_with(b"declare -") {
            l.iter().skip(8).position(|c| *c == b' ')? + 9
        } else {
            return None;
        };
        let from = i;
        while i < b.len() && !matches!(b[i], b'=' | b'\n') {
            i += 1;
        }
        let name = String::from_utf8(b[from..i].to_vec()).ok()?;
        let has_value = b.get(i) == Some(&b'=');
        i += has_value as usize;
        let (mut v, mut q) = (Vec::new(), 0u8);
        while let Some(&c) = b.get(i) {
            i += 1;
            match (q, c) {
                (0, b'\n') => break,
                (0, b'$') if b.get(i) == Some(&b'\'') => {
                    q = b'$';
                    i += 1;
                }
                (0, b'\'' | b'"') => q = c,
                (0, b'\\') => {
                    v.push(*b.get(i)?);
                    i += 1;
                }
                (b'\'', b'\'') | (b'"', b'"') | (b'$', b'\'') => q = 0,
                (b'"', b'\\') if matches!(b.get(i), Some(b'"' | b'\\' | b'$' | b'`' | b'\n')) => {
                    v.push(b[i]);
                    i += 1;
                }
                (b'$', b'\\') => {
                    let e = *b.get(i)?;
                    i += 1;
                    v.push(match e {
                        b'n' => b'\n',
                        b't' => b'\t',
                        b'r' => b'\r',
                        b'E' => 27,
                        b'0'..=b'7' => {
                            let mut x = (e - b'0') as u32;
                            while let Some(d @ b'0'..=b'7') = b.get(i).filter(|_| x < 32) {
                                x = x * 8 + (d - b'0') as u32;
                                i += 1;
                            }
                            x as u8
                        }
                        e => e,
                    });
                }
                _ => v.push(c),
            }
        }
        if has_value && q == 0 {
            // Values that are not UTF-8 cannot travel through the JSON API; replace, do not drop.
            out.push((name, String::from_utf8_lossy(&v).into_owned()));
        }
    }
    Some(out)
}

/// Stands in for a machine that has been handed to someone else.
struct Nothing;
impl Vm for Nothing {
    unsafe fn dup(&self) -> Box<dyn Vm> {
        Box::new(Nothing)
    }
    fn apply(&mut self, _: &Input) -> i64 {
        -(libc::ESRCH as i64)
    }
    fn run(&mut self, _: &mut Slot, _: u64, _: &AtomicBool) -> Run {
        Run::Idle { wake_at: None }
    }
    fn events(&mut self) -> Vec<Event> {
        vec![]
    }
    fn clients(&self) -> usize {
        0
    }
    fn processes(&self) -> Vec<(Pid, Pid)> {
        vec![]
    }
    fn icount(&self) -> u64 {
        0
    }
    fn now(&self) -> u64 {
        0
    }
    fn place(&mut self, _: &str, _: &[u8]) -> Result<(), i32> {
        Err(libc::EIO)
    }
    fn read_file(&self, _: &str, _: usize) -> FileOut {
        Err(libc::ENOENT)
    }
    fn usage(&self) -> crate::vm::Usage {
        Default::default()
    }
    unsafe fn seal(&mut self) {}
    unsafe fn encode(&self, _: Option<&dyn Vm>, _: &mut Vec<u8>, _: &mut dyn crate::vm::PageSink) {}
    unsafe fn decode(&self, _: Option<&dyn Vm>, _: &[u8], _: &mut dyn crate::vm::PageSource) -> Option<Box<dyn Vm>> {
        None
    }
    fn any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Template publication below uses a scripted fake with no guest CPUs.
    /// One that does not begin to run within `START_PATIENCE` is ended without having run, and said so: never 124, and never
    /// begun later than its clients wait for.
    #[test]
    fn a_command_that_cannot_begin_is_ended_without_running() {
        use crate::vm::{fake::Fake, Slot};
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::default())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::default()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("busy"), &t, &[], Limits::default(), None, false, "owner").map_err(|e| e.1).unwrap().0;
        let taken: Vec<_> = (0..hub.sched.slots()).map(|_| hub.sched.slot(t.affinity, false).expect("a free place")).collect();
        let reply = Arc::new(Chan::default());
        let kind = OpKind::Exec { cmd: "echo 42".into(), env: vec![] };
        let timeout = Duration::from_millis(100);
        let op = Op { kind, timeout, t0: Instant::now(), stream: false, ephemeral: false, reply: reply.clone() };
        let t0 = Instant::now();
        let sent = {
            let (hub, cell) = (hub.clone(), cell.clone());
            std::thread::spawn(move || cell.send(&hub, Msg::Op(op), Mode::Request))
        };
        // Nobody looks while there is no place at all: the places are given back after its patience.
        std::thread::sleep(START_PATIENCE + Duration::from_millis(300));
        drop(taken);
        let got = reply.recv(Duration::from_secs(5));
        let took = t0.elapsed();
        sent.join().unwrap();
        match got {
            Some(Out::Done(d)) => {
                assert!(d.code == -1 && d.output.is_empty(), "exit {}: {:?} {:?}", d.code, d.error, d.output);
                assert!(d.error.is_some_and(|e| e.contains("did not begin to run")));
            }
            _ => panic!("no answer"),
        }
        assert!(took < START_PATIENCE + Duration::from_secs(1), "answered after {took:?}");
    }
    /// A command's time begins when it begins to run. Held back after it was started and before it ran, waiting for a place to run,
    /// it was told "timed out" though it never ran: a soak of 3 h had two of 300 ms that the store's sync before the
    /// start had used up (exit 124, exec_us 0).
    #[test]
    fn a_command_held_back_before_it_runs_is_not_timed_out() {
        use crate::vm::{fake::Fake, Slot};
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::default())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::default()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("held"), &t, &[], Limits::default(), None, false, "owner").map_err(|e| e.1).unwrap().0;
        // Every place to run is taken, as by whoever holds them for the store: the command is started, and waits to run.
        let taken: Vec<_> = (0..hub.sched.slots()).map(|_| hub.sched.slot(t.affinity, false).expect("a free place")).collect();
        let reply = Arc::new(Chan::default());
        let kind = OpKind::Exec { cmd: "echo 42".into(), env: vec![] };
        let op =
            Op { kind, timeout: Duration::from_millis(100), t0: Instant::now(), stream: false, ephemeral: false, reply: reply.clone() };
        let sent = {
            let (hub, cell) = (hub.clone(), cell.clone());
            std::thread::spawn(move || cell.send(&hub, Msg::Op(op), Mode::Request))
        };
        std::thread::sleep(Duration::from_millis(300));
        drop(taken);
        sent.join().unwrap();
        cell.tick(&hub.sched);
        match reply.recv(Duration::from_secs(20)) {
            Some(Out::Done(d)) => assert!(d.code == 0 && d.output == "42\n", "exit {}: {:?} {:?}", d.code, d.error, d.output),
            _ => panic!("no answer"),
        }
    }
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn coming_counters_never_wrap_during_concurrent_updates() {
        if snowglob_flake::switch("PK_TO_COME_WAIT").is_err() {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "session::tests::coming_counters_never_wrap_during_concurrent_updates", "--nocapture", "--test-threads=1"]);
            let o = c.env("PK_TO_COME_WAIT", "1").output().unwrap();
            let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success(), "{said}");
            return;
        }
        for owed in [false, true] {
            use crate::vm::{fake::Fake, Slot};
            let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
            let auth = crate::auth::Auth::open(None, "local", none).unwrap();
            let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::default())).unwrap();
            unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::default()), vec![], "/")) }.unwrap();
            let t = hub.template("default").map_err(|e| e.1).unwrap();
            let cell = hub.create(Some("count"), &t, &[], Limits::default(), None, false, "owner").map_err(|e| e.1).unwrap().0;
            let (kib, bound) = if owed { (0, 100) } else { (100, 0) };
            let (mine, all) = if owed { (&cell.owes, &hub.pause.owed) } else { (&cell.ahead, &hub.pause.ahead) };
            let (h, c) = (hub.clone(), cell.clone());
            let first = std::thread::spawn(move || c.to_come(&h, kib, bound));
            let deadline = Instant::now() + Duration::from_secs(1);
            while mine.load(Relaxed) != 100 && Instant::now() < deadline {
                std::hint::spin_loop();
            }
            assert_eq!(mine.load(Relaxed), 100, "the first update did not reach the swap");
            cell.to_come(&hub, 0, 0);
            let seen = all.load(Relaxed);
            first.join().unwrap();
            assert_eq!(seen, 0, "owed={owed}: a counter wrapped below zero");
            assert_eq!(all.load(Relaxed), 0, "owed={owed}: the final count is wrong");
        }
    }

    fn rpc_fg(room: usize) -> Fg {
        let op = Op {
            kind: OpKind::Rpc { code: None, payload: None, env: vec![] },
            timeout: Duration::from_secs(60),
            t0: Instant::now(),
            stream: false,
            ephemeral: false,
            reply: Arc::default(),
        };
        Fg {
            pid: 1,
            marker: Some(b"\0abcdef0123456789 ".to_vec()),
            op,
            call_env: vec![],
            out: vec![],
            tail: Default::default(),
            stdin: vec![],
            deadline: Instant::now(),
            started: None,
            summon_ns: 0,
            icount0: 0,
            pace: vec![],
            kill_at: None,
            young: 1,
            interrupted: false,
            room,
            cut: false,
        }
    }
    /// What an RPC writes to stderr is held back only as long as it may be the end of the call: the marker and the line our
    /// worker writes after it. A line that begins like the marker and goes on without end is output like any other, within
    /// --output-kib, and not kept in memory whole.
    #[test]
    fn a_marker_without_an_end_is_not_kept_whole() {
        let mut f = rpc_fg(1 << 10);
        assert!(f.output(true, b"before \0abcdef0123456789 ", 0).is_none());
        for _ in 0..100 {
            assert!(f.output(true, &[b'x'; 64 << 10], 0).is_none());
        }
        let held = f.tail[1].len();
        assert!(held <= 8 << 10, "{held} bytes held back on stderr");
        assert_eq!(f.out.len(), 1 << 10, "output beyond --output-kib");
        assert!(f.cut);
    }
    /// The end of an RPC is found, in one piece and in two, and what came before it is output.
    #[test]
    fn the_end_of_a_call_is_found() {
        let mut f = rpc_fg(1 << 10);
        assert_eq!(f.output(true, b"oops\n\0abcdef0123456789 3 /work\n", 0), Some((3, b"/work".to_vec())));
        assert_eq!(f.out, b"oops\n");
        let mut f = rpc_fg(1 << 10);
        assert!(f.output(true, b"oops\n\0abcdef0123456789 0 /tm", 0).is_none());
        assert_eq!(f.output(true, b"p\n", 0), Some((0, b"/tmp".to_vec())));
        assert_eq!(f.out, b"oops\n");
    }
    /// After a line that only began like the end, the real end is still found.
    #[test]
    fn the_end_after_a_false_one_is_found() {
        let mut f = rpc_fg(1 << 10);
        let mut fake = b"\0abcdef0123456789 ".to_vec();
        fake.extend_from_slice(&[b'x'; 8 << 10]);
        assert!(f.output(true, &fake, 0).is_none());
        assert_eq!(f.output(true, b"\0abcdef0123456789 0 /\n", 0), Some((0, b"/".to_vec())));
        assert!(f.tail[1].is_empty());
    }
    #[test]
    fn host_clients_are_not_local_to_the_guest() {
        for (a, want) in [
            ("127.0.0.1:5", "10.0.2.2:5"),
            ("127.8.8.8:5", "10.0.2.2:5"),
            ("[::1]:5", "10.0.2.2:5"),
            ("[::ffff:127.0.0.1]:5", "10.0.2.2:5"),
            ("192.0.2.7:5", "192.0.2.7:5"),
            ("[::ffff:192.0.2.7]:5", "192.0.2.7:5"),
            ("[2001:db8::1]:5", "[2001:db8::1]:5"),
        ] {
            assert_eq!(as_seen_inside(a.parse().unwrap()), want.parse().unwrap());
        }
    }
    #[test]
    fn exports() {
        let t = b"export A='x y'\nexport B='it'\\''s\nnew'\ndeclare -x C=\"a\\\"b\\$\"\ndeclare -x D\nexport E=''\ndeclare -x F=$'q\\n\\033'\nexport G='a'\"'\"'b'\n";
        let v = parse_exports(t).unwrap();
        let want = [("A", "x y"), ("B", "it's\nnew"), ("C", "a\"b$"), ("E", ""), ("F", "q\n\x1b"), ("G", "a'b")];
        assert_eq!(v, want.map(|(a, b)| (a.to_string(), b.to_string())));
        assert!(parse_exports(b"nonsense").is_none());
    }
}
