//! A machine on several CPUs. One host thread per CPU ("vcpu") takes the kernel lock, does kernel work, picks a guest
//! thread, puts its registers into this CPU's lane of the confined process, gives the lock back and lets the lane run.
//!
//! The rule for memory: unmaps and protections are queued for each confined process in the order in which the kernel
//! decided them. A CPU enters guest code only when the queue up to its last look at the kernel has been carried out,
//! and it lets frames it gave up be used again only when all processes with a running lane have come that far too.
//!
//! A machine has no host threads of its own. A CPU with nothing to do keeps its thread for `Tune::linger`, then gives it back to
//! the crew and is "away"; whoever has work for it asks the crew for a thread. When all CPUs of a machine have been away for
//! `Tune::rest`, the machine gives back its `Procs` too, and with them every confined process: what is left is the machine
//! itself, this structure, and at most one entry in the list of alarms.
//!
//! There are two ways to run a machine. [`Smp`] owns it until `finish`, and it runs whenever there is something to do. With
//! [`Cpus::run`] the caller is CPU 0 for a while, without a change of threads; the others come from the crew. All have let go
//! of the machine when `run` returns: at rest it is a plain value, whoever runs it next.
use crate::follow::Seen;
use crate::guest::Memory;
use crate::hands::Hands;
use crate::native::{self, clock, Go, Stop, Stub, Turn};
use crate::profile::{self, Part};
use crate::slots::{self, Procs};
use crate::Regs;
use std::cell::UnsafeCell;
use std::collections::{BTreeMap, VecDeque};
use std::panic::{catch_unwind, resume_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::*};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::Duration;

fn futex(w: &AtomicU32, op: i32, val: u32, ns: Option<u64>) {
    let t = ns.map(|n| libc::timespec { tv_sec: (n / 1_000_000_000) as i64, tv_nsec: (n % 1_000_000_000) as i64 });
    let p = t.as_ref().map_or(std::ptr::null(), |t| t as *const _);
    // SAFETY: private wait or wake on a live word.
    unsafe { libc::syscall(libc::SYS_futex, w.as_ptr(), op | 128, val, p) };
}
/// Counts wake-ups, so that none is lost between looking and sleeping.
#[derive(Default)]
struct Bell(AtomicU32);
impl Bell {
    fn now(&self) -> u32 {
        self.0.load(Acquire)
    }
    fn wait(&self, seen: u32, ns: Option<u64>) {
        futex(&self.0, 0, seen, ns);
    }
    fn ring(&self) {
        self.0.fetch_add(1, Release);
        futex(&self.0, 1, 64, None);
    }
}

/// How the experiments differ; all from the environment.
pub struct Tune {
    /// Turns of the loop before a waiter for the lock sleeps.
    pub(crate) spin: u32,
    /// How long an idle CPU looks for work before it sleeps, ns.
    pub(crate) poll: u64,
    /// 1: always look, whatever it brought so far and however busy the host is.
    pub(crate) mode: u64,
    /// Wake an idle CPU for a thread that became ready (1), or leave it to its end of slice (0).
    pub(crate) pin: bool,
    /// Threads looked at in one section before the lock is given up once; it is also given up after 2 ms. 1000 and more: no limit.
    pub rounds: u32,
    /// After taking output the client is not woken for more for so long, ns, unless it is urgent. 0: a wake for each write.
    pub(crate) gather: u64,
    /// Wait this long, us, at every other stop or so before the memory commands of a stop are carried out. Only for tests.
    pub(crate) lag: u64,
    /// How long an idle CPU keeps its host thread, ns.
    pub linger: u64,
    /// How long a machine keeps its confined processes after its last CPU has gone, ns.
    pub rest: u64,
    /// PK_CRASH=n, for `pk crash`: every n-th time that a CPU has given up pages and nobody yet knows, it crashes.
    crash: u64,
    /// PK_EARLY, us: a machine without threads gets one so long before its next timer. Less than `linger`, or the thread leaves again.
    pub(crate) early: u64,
    /// The longest that this grows to for a machine that wakes again and again, ns.
    pub(crate) hold: u64,
    /// Host threads for the CPUs of all machines.
    pub crew: usize,
    /// Free frames that stay ready instead of going back to the host.
    pub(crate) keep: usize,
    /// The host runs a thread only so long after it was woken for work, ms: as a busy host does now and then. Only for tests.
    drowsy: u64,
}
/// Lanes of all machines that do not sleep.
static AWAKE: AtomicU64 = AtomicU64::new(0);
/// A lane has a host thread for as long as this lives; made after counting it.
struct Awake;
impl Drop for Awake {
    fn drop(&mut self) {
        AWAKE.fetch_sub(1, Relaxed);
    }
}
/// It sleeps for as long as this lives.
struct Asleep;
impl Asleep {
    fn new() -> Asleep {
        AWAKE.fetch_sub(1, Relaxed);
        Asleep
    }
}
impl Drop for Asleep {
    fn drop(&mut self) {
        AWAKE.fetch_add(1, Relaxed);
    }
}
// ---- host threads for all machines ----
/// Start a thread that gives up its rights first. Whoever asks may be confined and not allowed to, so a thread that lasts does it.
fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    ask(name, false, f)
}
/// The same for a thread that we cannot do without: see `native::thread`.
fn spawn_sure(name: &str, f: impl FnOnce() + Send + 'static) {
    let _ = ask(name, true, f);
}
fn ask(name: &str, sure: bool, f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    type Made = std::io::Result<()>;
    type Ask = (String, bool, Box<dyn FnOnce() + Send>, Sender<Made>);
    static NURSE: Mutex<Option<Sender<Ask>>> = Mutex::new(None);
    let make = |name: String, sure: bool, f: Box<dyn FnOnce() + Send>| -> Made {
        if sure {
            native::thread(&name, f);
            return Ok(());
        }
        std::thread::Builder::new().name(name).stack_size(1 << 20).spawn(f).map(drop)
    };
    let (s, r) = channel();
    {
        let mut g = NURSE.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            let (s, r) = channel::<Ask>();
            native::thread("nurse", Box::new(move || r.iter().for_each(|(name, sure, f, back)| _ = back.send(make(name, sure, f)))));
            *g = Some(s);
        }
        let ask = (
            name.into(),
            sure,
            Box::new(move || {
                native::confine();
                f()
            }) as Box<dyn FnOnce() + Send>,
            s,
        );
        g.as_ref().expect("just made").send(ask).expect("the nurse lives on");
    }
    r.recv().expect("the nurse lives on")
}
thread_local! {
    /// This thread has one of `Crew::places`.
    static SEATED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// CPUs that have work and wait for a host thread, and how many threads wait for work, and exist.
///
/// Two classes keep machines that compute from slowing those that answer: a CPU that has just been woken gets a thread at once;
/// one that has computed for `SEAT` is "long" and takes one of as many places as the host has CPUs. If all are taken
/// they go round, one turn of `SEAT` for each tenant in order, however many machines and CPUs it has.
#[derive(Default)]
struct Crew {
    todo: VecDeque<(Arc<dyn Seat>, usize)>,
    long: BTreeMap<u64, VecDeque<(Arc<dyn Seat>, usize)>>,
    /// The tenant that had the last turn, and CPUs that have a place among the long ones.
    last: u64,
    places: usize,
    idle: usize,
    /// How many of the idle ones have been woken and don't run yet, and how many threads are being made. On a busy host both take a while.
    called: usize,
    made: usize,
    all: usize,
}
static CREW: Mutex<Crew> =
    Mutex::new(Crew { todo: VecDeque::new(), long: BTreeMap::new(), last: 0, places: 0, idle: 0, called: 0, made: 0, all: 0 });
static WORK: Condvar = Condvar::new();
/// CPUs in `Crew::long` and those in `todo` that no thread is on its way to, for those that have a place to look at. There may be no more
/// threads than places, and then nobody else makes room for a CPU that had no turn yet.
static WAITING: AtomicU32 = AtomicU32::new(0);
/// Host threads that exist for CPUs, and CPUs that wait for one.
pub fn crew() -> (usize, usize) {
    let c = CREW.lock().unwrap();
    (c.all, c.todo.len() + c.long.values().map(VecDeque::len).sum::<usize>())
}
fn places() -> usize {
    static N: OnceLock<usize> = OnceLock::new();
    *N.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
}
impl Crew {
    /// After each change.
    fn tally(&self) {
        let long: usize = self.long.values().map(VecDeque::len).sum();
        WAITING.store((long + self.todo.len().saturating_sub(self.called + self.made)) as u32, Relaxed);
    }
    /// The next CPU, and whether it is a long one.
    fn next(&mut self) -> Option<(Arc<dyn Seat>, usize, bool)> {
        if let Some((s, i)) = self.todo.pop_front() {
            self.tally();
            return Some((s, i, false));
        }
        if self.places >= places() {
            return None;
        }
        let t = *self.long.range(self.last + 1..).next().or_else(|| self.long.iter().next())?.0;
        let q = self.long.get_mut(&t)?;
        let (s, i) = q.pop_front()?;
        if q.is_empty() {
            self.long.remove(&t);
        }
        (self.last, self.places) = (t, self.places + 1);
        self.tally();
        Some((s, i, true))
    }
    /// See to it that a thread looks at the queues.
    fn call(&mut self) {
        if self.idle > self.called {
            self.called += 1;
            WORK.notify_one();
        } else if self.all < tune().crew {
            (self.all, self.made) = (self.all + 1, self.made + 1);
            if let Err(e) = spawn("cpu", member) {
                // The host has no more threads for us: the work waits for one we have.
                (self.all, self.made) = (self.all - 1, self.made - 1);
                assert!(self.all > 0, "not one host thread: {e}");
            }
        }
    }
}
/// A machine as the threads of the crew and the alarms see it, whatever its kernel is.
trait Seat: Send + Sync {
    fn tenant(&self) -> u64;
    fn vcpu(&self, i: usize, turn: &Turn, long: bool);
    fn keep_limbo(&self);
    fn wreck(&self);
    fn alarm(&self);
}
impl<M: System> Seat for Smp<M> {
    fn tenant(&self) -> u64 {
        self.tenant
    }
    fn vcpu(&self, i: usize, turn: &Turn, long: bool) {
        Smp::vcpu(self, i, turn, long)
    }
    fn keep_limbo(&self) {
        Smp::keep_limbo(self)
    }
    fn wreck(&self) {
        Smp::wreck(self)
    }
    fn alarm(&self) {
        Smp::alarm(self)
    }
}
fn seat(s: Arc<dyn Seat>, i: usize) {
    let mut c = CREW.lock().unwrap();
    c.todo.push_back((s, i));
    c.call();
    c.tally();
}
/// CPU `i` has computed for long. True: it has a place now and goes on.
fn place() -> bool {
    let mut c = CREW.lock().unwrap();
    let ok = c.places < places() && c.long.is_empty();
    c.places += ok as usize;
    SEATED.set(ok);
    ok
}
/// To the back of the queue of the long ones.
fn queue(s: Arc<dyn Seat>, i: usize) {
    let mut c = CREW.lock().unwrap();
    c.long.entry(s.tenant()).or_default().push_back((s, i));
    c.tally();
}
fn give_place() {
    SEATED.set(false);
    let mut c = CREW.lock().unwrap();
    c.places -= 1;
    if !c.long.is_empty() {
        c.call();
    }
}
/// The machine ends: nobody need run its CPUs any more.
fn forget(s: &dyn Seat) {
    let mut c = CREW.lock().unwrap();
    let mut old = vec![];
    let mut take = |q: &mut VecDeque<(Arc<dyn Seat>, usize)>| {
        let (mine, others): (VecDeque<_>, _) = std::mem::take(q).into_iter().partition(|x| std::ptr::addr_eq(Arc::as_ptr(&x.0), s));
        *q = others;
        old.extend(mine);
    };
    take(&mut c.todo);
    if let Some(q) = c.long.get_mut(&s.tenant()) {
        take(q);
        if q.is_empty() {
            c.long.remove(&s.tenant());
        }
    }
    c.tally();
    drop(c);
    drop(old);
}
fn member() {
    prompt();
    let turn = Turn::new();
    let mut c = CREW.lock().unwrap();
    let mut enough = false;
    c.made -= 1;
    loop {
        if let Some((s, i, long)) = c.next() {
            drop(c);
            SEATED.set(long);
            // A crash must not leave the others waiting for the lock or for this CPU. What this thread had given up goes with the machine.
            if catch_unwind(AssertUnwindSafe(|| s.vcpu(i, &turn, long))).is_err() {
                s.keep_limbo();
                s.wreck();
                if SEATED.get() {
                    give_place();
                }
                CREW.lock().unwrap().all -= 1;
                return;
            }
            drop(s);
            c = CREW.lock().unwrap();
            enough = false;
            continue;
        }
        if enough {
            c.all -= 1;
            return;
        }
        c.idle += 1;
        let (g, t) = WORK.wait_timeout(c, Duration::from_secs(2)).unwrap();
        c = g;
        if tune().drowsy > 0 && !t.timed_out() {
            drop(c);
            std::thread::sleep(Duration::from_millis(tune().drowsy));
            c = CREW.lock().unwrap();
        }
        c.idle -= 1;
        // Whoever gets here first answers a call, also one that has just waited long enough.
        c.called = c.called.saturating_sub(1);
        c.tally();
        enough = t.timed_out();
    }
}
/// The host may wake a thread 50 us late to gather timers. The guest's own slack is its business, not ours.
fn prompt() {
    if tune().early > 0 {
        // SAFETY: plain system call.
        unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1) };
    }
}
// ---- one clock for all machines that wait ----
type Alarms = BTreeMap<(u64, usize), Weak<dyn Seat>>;
/// When to look at which machine again, ns on `clock`.
static ALARMS: Mutex<Alarms> = Mutex::new(BTreeMap::new());
static EARLIER: Condvar = Condvar::new();
fn set_alarm(s: &Weak<dyn Seat>, at: u64) {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| spawn_sure("alarms", ring_alarms));
    let mut a = ALARMS.lock().unwrap();
    let first = a.keys().next().is_none_or(|k| at < k.0);
    a.insert((at, s.as_ptr() as *const () as usize), s.clone());
    if first {
        EARLIER.notify_one();
    }
}
fn ring_alarms() {
    prompt();
    let mut a = ALARMS.lock().unwrap();
    loop {
        let now = clock();
        match a.keys().next().copied() {
            Some(k) if k.0 <= now => {
                let s = a.remove(&k);
                drop(a);
                if let Some(s) = s.and_then(|s| s.upgrade()) {
                    // A machine that crashed is given up by unwinding. This thread is everybody's.
                    // The control of a test (PK_ALARMUNWINDS=1): nothing catches it, as before it was so.
                    static BARE: OnceLock<bool> = OnceLock::new();
                    if *BARE.get_or_init(|| snowglob_flake::switch("PK_ALARMUNWINDS").is_ok()) {
                        s.alarm();
                    } else {
                        // The last reference may be this one: the machine's teardown runs here too, and is caught as well (a review).
                        let _ = catch_unwind(AssertUnwindSafe(move || {
                            s.alarm();
                            drop(s);
                        }));
                    }
                }
                a = ALARMS.lock().unwrap();
            }
            Some(k) => a = EARLIER.wait_timeout(a, Duration::from_nanos(k.0 - now)).unwrap().0,
            None => a = EARLIER.wait(a).unwrap(),
        }
    }
}
/// Processes made ready for a thread that was about to wake.
pub(crate) static EARLY: AtomicU64 = AtomicU64::new(0);
/// PK_OLDPLAN=1, the control of `naps`: what an address space looked like when it was first made ready, for ever.
pub(crate) fn old_plan(mm: u32, now: &Arc<native::Plan>) -> Option<Arc<native::Plan>> {
    static OLD: OnceLock<Option<Mutex<BTreeMap<u32, Arc<native::Plan>>>>> = OnceLock::new();
    let old = OLD.get_or_init(|| snowglob_flake::switch("PK_OLDPLAN").is_ok().then(Mutex::default)).as_ref()?;
    Some(old.lock().unwrap().entry(mm).or_insert_with(|| now.clone()).clone())
}
pub fn tune() -> &'static Tune {
    static T: OnceLock<Tune> = OnceLock::new();
    let v = |n: &str, d: u64| snowglob_flake::switch(n).ok().and_then(|v| v.parse().ok()).unwrap_or(d);
    T.get_or_init(|| Tune {
        spin: v("PK_SPIN", 2000) as u32,
        rounds: v("PK_ROUNDS", 8) as u32,
        poll: v("PK_POLL", 50) * 1000,
        mode: v("PK_POLLMODE", 0),
        pin: v("PK_PIN", 0) != 0,
        gather: v("PK_GATHER", 1000) * 1000,
        lag: v("PK_LAG", 0),
        drowsy: v("PK_DROWSY", 0),
        linger: v("PK_LINGER", 2000) * 1000,
        crash: v("PK_CRASH", 0),
        rest: v("PK_REST", 50_000) * 1000,
        early: v("PK_EARLY", 1400) * 1000,
        hold: v("PK_HOLD", 5_000_000) * 1000,
        crew: v("PK_CREW", 64) as usize,
        keep: v("PK_SPARE", 32) as usize * 256,
    })
}

/// ns: waited for the lock, held it, in guest code, idle; counts: sections, contended ones, wake-ups of idle CPUs.
#[derive(Default)]
pub struct Times {
    pub(crate) wait: AtomicU64,
    pub(crate) hold: AtomicU64,
    pub(crate) guest: AtomicU64,
    pub(crate) idle: AtomicU64,
    pub(crate) sections: AtomicU64,
    pub(crate) contended: AtomicU64,
    pub(crate) wakes: AtomicU64,
    pub(crate) flushes: AtomicU64,
    pub(crate) flush: AtomicU64,
    /// From a ring for an idle CPU until it holds the lock, and until its guest thread is about to run.
    pub(crate) late: AtomicU64,
    pub(crate) later: AtomicU64,
}
impl Times {
    pub fn all(&self) -> [(&'static str, u64); 12] {
        let g = |a: &AtomicU64| a.load(Relaxed);
        [
            ("wait_us", g(&self.wait) / 1000),
            ("hold_us", g(&self.hold) / 1000),
            ("guest_us", g(&self.guest) / 1000),
            ("idle_us", g(&self.idle) / 1000),
            ("sections", g(&self.sections)),
            ("contended", g(&self.contended)),
            ("wakes", g(&self.wakes)),
            ("flushes", g(&self.flushes)),
            ("flush_us", g(&self.flush) / 1000),
            ("late_us", g(&self.late) / 1000),
            ("later_us", g(&self.later) / 1000),
            ("early", g(&EARLY)),
        ]
    }
}

/// What the CPUs of a machine need of its kernel, all of it under the lock. [`turn`](System::turn) is the kernel's work; the rest is what the
/// CPUs look at to know whom to wake and when.
pub trait System: Memory + Send + Sized + 'static {
    /// Something for the host: output, an end, a connection.
    type Event;
    /// A machine in which nothing is, for CPUs that have none.
    fn nothing() -> Self;
    /// One turn: takes over what stopped, answers it, and picks what runs next.
    fn turn(&mut self, hands: Hands<'_>, s: &mut Shift) -> Want;
    /// Was there an `attend` since the last time?
    fn asked(&mut self) -> bool;
    /// Must this thread, which runs on CPU `i`, stop and come back?
    fn must_stop(&self, tid: u32, i: usize) -> bool;
    /// What each CPU runs: thread or 0, and when its slice began.
    fn on(&mut self) -> &mut Vec<(u32, u64)>;
    /// ns that the machine has run, and its monotonic clock when that was 0.
    fn icount(&mut self) -> &mut u64;
    fn time_base(&self) -> u64;
    fn now(&self) -> u64;
    /// No timer is due before this; `u64::MAX`: there is none.
    fn next_timer(&self) -> u64;
    /// The same, exactly.
    fn earliest_timer(&self) -> Option<u64>;
    /// Threads that wait for a CPU.
    fn waiting(&self) -> usize;
    /// Some thread may not run everywhere. Then, for each that waits, the CPUs it may use, one bit each, never none.
    fn pinned(&self) -> bool;
    fn each_waiting(&self, f: &mut dyn FnMut(u64));
    fn events(&mut self) -> Vec<Self::Event>;
    /// How many events there are, and whether those from the `from`th on are output only.
    fn news(&self, from: usize) -> (usize, bool);
    fn out_bytes(&self) -> usize;
    /// A CPU came back: processes that wait for that to count as stopped.
    fn halted(&mut self);
    /// `Cpus::run` begins, and ends with everybody at rest.
    fn begin(&mut self);
    fn end(&mut self);
    /// Processor time of all CPUs, ns.
    fn add_busy(&mut self, ns: u64);
    /// Tells the account what the kernel's own queues take.
    fn count_kept(&mut self);
    /// For looking at a deadlock.
    fn show(&self) -> String;
}
/// One turn of a CPU at the lock, for [`System::turn`].
pub struct Shift<'a> {
    /// The CPU.
    pub i: usize,
    pub me: &'a mut Me,
    pub regs: &'a mut Box<Regs>,
    /// The address space of what ran here until now, why it stopped, and whether its process was dead before it ran.
    pub back: Option<u32>,
    pub stop: Option<Stop>,
    pub again: bool,
    /// Give the thread up instead of running it.
    pub leave: bool,
    /// Nothing runs, and there are no processes: one may be prepared.
    pub bare: bool,
}
/// What Linux wants of the CPU after its turn.
pub enum Want {
    /// Run this thread in its address space, on behalf of `who`, for `ns` at most.
    Run {
        tid: u32,
        mm: u32,
        who: native::Who,
        ns: u64,
    },
    Idle,
    /// It gave its thread up.
    Park,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Run {
    /// Nothing is runnable. `wake_at` is the guest time (see `Machine::now`) of the next timer.
    /// The kernel never skips time by itself: wait that long, or not, then call `advance_to`.
    Idle { wake_at: Option<u64> },
    /// `budget` instructions retired.
    Budget,
    /// `stop` was set.
    Stopped,
    /// Events should be handled now. Events can be pending after any other result too.
    Event,
}
/// `run` returns once this much output is waiting for the host.
pub const OUT_MAX: usize = 256 << 10;
/// In `System::on`: the thread there has ended, its CPU does not know yet.
pub const GONE: u32 = u32::MAX;
/// CPUs that a machine has.
pub fn ncpu() -> usize {
    (native::NCPU.load(Relaxed) as usize).clamp(1, 64)
}
/// A call of a guest is answered now: for the counts.
pub fn count_call(nr: u64) {
    NR[nr as usize & 511].fetch_add(1, Relaxed);
    LAST.set(nr as usize & 511);
}
pub(crate) struct Running {
    pub(crate) tid: u32,
    pub(crate) mm: u32,
    /// Which address space that was: the number may be another one's by now.
    pub(crate) stamp: u64,
    pub(crate) slot: usize,
    pub(crate) go: Go,
    /// Commands to be carried out before it starts.
    pub(crate) upto: u64,
}
impl Running {
    /// Run guest code. What stopped it, and whether the confined process was dead before the guest thread ran: then nothing of
    /// the guest is lost. `up`: its commands were carried out; `ok`: and its registers are in the lane.
    fn enter(&self, ok: bool, up: bool, end: u64, turn: &Turn, regs: &mut Regs) -> (Option<Stop>, bool) {
        let ran = if ok { self.go.run(end, turn) } else { None };
        let stop = if ran == Some(true) { self.go.store(regs) } else { None };
        (stop, (ok || !up) && ran.is_none() && self.go.dead())
    }
}
/// The confined processes of a machine that `Smp::with` lends.
pub struct Hold<'a>(&'a mut Procs);
impl Hold<'_> {
    /// How many there are, and whether there is one.
    pub fn made(&self) -> usize {
        self.0.made()
    }
    pub fn live(&self) -> bool {
        self.0.live()
    }
    /// See `Procs::adopt`.
    pub fn adopt<M: Memory>(&mut self, old: &mut M, new: &mut M) -> [usize; 2] {
        self.0.adopt(old, new)
    }
}
/// Whoever has one machine in his hands can't take up another: the pages that the first gave up would be free when he is done with the second,
/// and its guests may still have them mapped.
pub(crate) fn apart() {
    assert_eq!(HELD.get(), 0, "a machine is used from inside another one");
}
/// Confined processes that others run in, and how far they must have come before our frames are free.
pub(crate) type Behind = Vec<(Arc<Stub>, u64)>;
#[derive(Clone, Copy, Default)]
/// What a CPU keeps between two turns: thread, slice, and the slot of its address space.
pub struct Me {
    pub cur: u32,
    pub start: u64,
    pub end: u64,
    pub(crate) slot: usize,
}
/// So much output wakes the client at once.
const GATHER_MAX: usize = 64 << 10;
struct St<M> {
    /// Of `Cpus::run`, or an empty one between two calls.
    m: M,
    procs: Procs,
    run: Vec<Option<Arc<Running>>>,
    idle: u64,
    /// CPUs without a host thread. They are idle too.
    away: u64,
    /// CPUs in the queue of the long ones: their guest threads are in the run queue.
    queued: u64,
    /// When this machine gave its last thread back, and when `alarm` is to be called for its timers.
    left: u64,
    alarm: u64,
    /// How long it keeps its confined processes this time, and when it last gave them back. What wakes again soon after keeps them longer:
    /// starting them anew costs ms, which a process that wakes every second would pay every second.
    hold: u64,
    gave: u64,
    /// The idle CPU that waits for the next timer, and until when.
    keeper: Option<(usize, u64)>,
    park: bool,
    parked: u64,
    quit: bool,
    /// Length of the log of replaced file pages at the last look.
    seen: Seen,
    /// Machine time and host clock when they were last equal.
    base: (u64, u64),
    /// The most machine time that the host's clock gave: without what the kernel adds for the work of calls, which each tick leaves
    /// out again.
    floor: u64,
    /// The client looks for output again soon by itself, and how many events were there at the last look at them.
    quiet: bool,
    looked: usize,
}
thread_local! {
    /// How many machines this thread has locked. A panic here would skip `unlock` and wedge the tenant.
    static HELD: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}
/// A panic while a CPU holds the tenant lock leaves the lock held forever, so every other CPU of the
/// tenant spins/futex-waits with no way out: the whole tenant hangs. Arm this once so such a panic
/// aborts the tenant process at once instead -- one tenant ends cleanly and promptly rather than
/// wedging. A panic that does not hold the lock still unwinds as before (e.g. #[should_panic] tests).
fn arm_lock_guard() {
    static ARMED: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    if snowglob_flake::switch("PK_NOGUARD").is_ok() {
        return;
    }
    ARMED.get_or_init(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            prev(info);
            if HELD.with(|h| h.get()) > 0 {
                eprintln!("pk: panic while holding the tenant lock -> aborting this tenant at once");
                std::process::abort();
            }
        }));
    });
}
/// PK_TRIM=1, for hostile tests: every free page goes back at once, all the time.
fn trim_always() {
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        if snowglob_flake::switch("PK_TRIM").is_ok_and(|v| v == "1") {
            spawn_sure("trim", || loop {
                snowglob_flake::trim(0, usize::MAX);
                std::thread::sleep(std::time::Duration::from_micros(50));
            });
        }
    });
}
/// Much more memory than what is in use is with us, or a machine went to rest: give it to the host, a little later, since whoever freed it may soon want it again.
/// PK_NOTRIM=1: the control.
fn give_back() {
    static WANT: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    static CALL: std::sync::Condvar = std::sync::Condvar::new();
    static ONCE: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    ONCE.get_or_init(|| {
        if snowglob_flake::switch("PK_NOTRIM").is_ok() {
            return;
        }
        spawn_sure("give", || loop {
            let mut w = CALL.wait_while(WANT.lock().unwrap(), |w| !*w).unwrap();
            *w = false;
            drop(w);
            std::thread::sleep(std::time::Duration::from_millis(500));
            while snowglob_flake::trim_all(tune().keep, 8 << 20) >= 8 << 20 {}
        });
    });
    *WANT.lock().unwrap() = true;
    CALL.notify_one();
}
/// What only the thread that holds the lock of its machine may reach. Builds for tests look whether it does; the product doesn't.
struct Locked<T> {
    of: UnsafeCell<T>,
    #[cfg(any(test, debug_assertions, feature = "hostile"))]
    by: std::sync::atomic::AtomicUsize,
}
// SAFETY: it is reached by one thread at a time, whoever holds the lock (`get`), so it goes from thread to thread and is never shared.
unsafe impl<T: Send> Sync for Locked<T> {}
impl<T> Locked<T> {
    fn new(of: T) -> Locked<T> {
        Locked {
            of: of.into(),
            #[cfg(any(test, debug_assertions, feature = "hostile"))]
            by: Default::default(),
        }
    }
    /// A number that no other living thread has.
    #[cfg(any(test, debug_assertions, feature = "hostile"))]
    fn me() -> usize {
        HELD.with(|h| std::ptr::from_ref(h) as usize)
    }
    /// The calling thread has the lock, or is about to give it up.
    fn held(&self, _yes: bool) {
        #[cfg(any(test, debug_assertions, feature = "hostile"))]
        self.by.store(if _yes { Self::me() } else { 0 }, Relaxed);
    }
    /// To use only while the lock is held.
    fn get(&self) -> *mut T {
        #[cfg(any(test, debug_assertions, feature = "hostile"))]
        assert_eq!(self.by.load(Relaxed), Self::me(), "a machine reached without its lock");
        self.of.get()
    }
}
pub struct Smp<M: System> {
    lock: AtomicU32,
    st: Locked<St<M>>,
    /// Threads of the host that wait for the lock.
    host_waits: AtomicU32,
    lost: AtomicBool,
    /// It was lost as a page of its image could not be read within the memory limit.
    for_memory: AtomicBool,
    /// The machine comes with every call of `Cpus::run`, whose caller is CPU 0.
    hosted: bool,
    /// A CPU crashed: nobody goes on with the machine.
    wrecked: AtomicBool,
    /// Time of all CPUs since the machine came, except for sleep. Only if `hosted`.
    busy: AtomicU64,
    bells: Vec<Bell>,
    /// When an idle CPU was last rung for.
    rung: Vec<AtomicU64>,
    host: Bell,
    /// Threads waiting for a CPU, for idle ones to look at.
    ready: AtomicU32,
    /// Set by `finish`, so that a sleeping CPU can go without the lock.
    pub times: Times,
    n: usize,
    /// On whom the frames of the machine that is here are counted, for CPUs above 0.
    counted_on: std::sync::atomic::AtomicU16,
    /// Frames that CPUs above 0 took, less those they gave up, since CPU 0 last asked.
    net: std::sync::atomic::AtomicI64,
    /// For the CPUs made after a rest.
    tenant: u64,
    me: Weak<Smp<M>>,
    /// ns of guest code less ns without work, per CPU, and when it gave its thread back.
    used: Vec<(AtomicU64, AtomicU64)>,
    /// What threads that crashed had given up while others may still have had it mapped. It goes after the machine.
    kept: std::sync::Mutex<Vec<snowglob_flake::Kept>>,
}
/// Unless it is disarmed, for a thread that ends in a panic: what it had given up goes with the machine, and later the thread keeps nothing back.
struct Leaving<'a, M: System>(&'a Smp<M>);
impl<M: System> Drop for Leaving<'_, M> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.0.keep_limbo();
        }
    }
}
// No `unsafe impl` for `Smp`: that its CPUs may share it is for the compiler to see (`Seat` asks for it), from `Locked` and the rest.

/// What a CPU does after its turn.
enum Next {
    Enter(Arc<Running>, u64),
    Idle,
    Park,
    /// Goes on later, on another thread.
    Leave,
}
/// How long a CPU may compute before it has to share, and how long a turn is then, ns.
const SEAT: u64 = 5_000_000;
/// What to do once the lock is free: idle CPUs to wake, those that need a host thread, an alarm, the host.
#[derive(Default)]
struct Wakes {
    ring: u64,
    seat: u64,
    alarm: Option<u64>,
    host: bool,
}

impl<M: System> Smp<M> {
    /// `tenant`: machines with the same number share one turn when more CPUs compute than there are threads. It has nothing to do
    /// with who may use a confined process again: only the same machine with the same rights (`native::Used`).
    pub fn new(mut m: M, n: usize, tenant: Option<u64>) -> Arc<Smp<M>> {
        let n = n.clamp(1, 64);
        arm_lock_guard();
        native::watch(|| (), slots::tidy, slots::relief);
        snowglob_flake::on_excess(give_back);
        let procs = slots::take(&mut m);
        Smp::make(m, procs, n, tenant, false)
    }
    fn make(mut m: M, procs: Procs, n: usize, tenant: Option<u64>, hosted: bool) -> Arc<Smp<M>> {
        trim_always();
        let base = (*m.icount(), clock());
        let (all, tenant) = (u64::MAX >> (64 - n), tenant.unwrap_or_else(|| 1 << 63 | slots::fresh()));
        let mut st = St {
            m,
            procs,
            run: (0..n).map(|_| None).collect(),
            idle: all,
            away: if hosted { all & !1 } else { all },
            queued: 0,
            left: 0,
            alarm: u64::MAX,
            hold: tune().rest,
            gave: 0,
            keeper: None,
            park: false,
            parked: 0,
            quit: false,
            seen: Seen::default(),
            base,
            floor: base.0,
            quiet: false,
            looked: 0,
        };
        *st.m.on() = vec![(0, 0); n];
        Arc::new_cyclic(|me| Smp {
            me: me.clone(),
            lock: AtomicU32::new(0),
            st: Locked::new(st),
            host_waits: AtomicU32::new(0),
            lost: Default::default(),
            for_memory: Default::default(),
            hosted,
            wrecked: Default::default(),
            busy: Default::default(),
            bells: (0..n).map(|_| Bell::default()).collect(),
            rung: (0..n).map(|_| AtomicU64::new(0)).collect(),
            host: Bell::default(),
            ready: AtomicU32::new(0),
            times: Times::default(),
            n,
            counted_on: Default::default(),
            net: Default::default(),
            tenant,
            used: (0..n).map(|_| Default::default()).collect(),
            kept: Default::default(),
        })
    }
    /// Threads of the crew take the machine up. The list is empty; it is for callers of the time when each machine had threads.
    pub fn start(&self) -> Vec<std::thread::JoinHandle<()>> {
        self.with(|_, _| ());
        vec![]
    }
    fn lock(&self) {
        if self.lock.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
            HELD.with(|h| h.set(h.get() + 1));
            self.st.held(true);
            crate::trace!("L");
            return;
        }
        let t = clock();
        self.lock_slow();
        HELD.with(|h| h.set(h.get() + 1));
        self.st.held(true);
        crate::trace!("L");
        native::add(&self.times.contended, 1);
        native::add(&self.times.wait, clock() - t);
    }
    /// For threads of the host.
    fn host_lock(&self) {
        self.host_waits.fetch_add(1, Relaxed);
        self.lock();
        self.host_waits.fetch_sub(1, Relaxed);
        if self.wrecked.load(SeqCst) && !std::thread::panicking() {
            // Not only when we had to wait: the host would go on with a machine that lacks a CPU.
            self.unlock();
            self.check();
        }
    }
    fn lock_slow(&self) {
        for _ in 0..tune().spin {
            if self.lock.load(Relaxed) == 0 && self.lock.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
                return;
            }
            std::hint::spin_loop();
        }
        while self.lock.swap(2, Acquire) != 0 {
            futex(&self.lock, 0, 2, Some(100_000_000));
            self.check();
        }
    }
    /// Do not go on with a machine in an unknown state.
    fn check(&self) {
        if self.wrecked.load(SeqCst) && !std::thread::panicking() {
            resume_unwind(Box::new("another CPU of this machine crashed"));
        }
    }
    fn keep_limbo(&self) {
        let k = snowglob_flake::abandon();
        // PK_NOKEEP=1, the control of `pk crash`: nobody ever frees it.
        if snowglob_flake::switch("PK_NOKEEP").is_ok() {
            return std::mem::forget(k);
        }
        self.kept.lock().unwrap_or_else(|e| e.into_inner()).push(k);
    }
    /// The calling CPU crashed: end the others.
    fn wreck(&self) {
        HELD.set(0);
        self.wrecked.store(true, SeqCst);
        self.bells.iter().for_each(Bell::ring);
        self.host.ring();
        futex(&self.lock, 1, 64, None);
    }
    fn unlock(&self) {
        crate::trace!("N");
        HELD.with(|h| h.set(h.get() - 1));
        self.st.held(false);
        if self.lock.swap(0, Release) == 2 {
            futex(&self.lock, 1, 1, None);
        }
    }

    fn arc(&self) -> Arc<Smp<M>> {
        self.me.upgrade().expect("whoever calls us holds one")
    }
    /// One CPU, for as long as it has something to do.
    fn vcpu(&self, i: usize, turn: &Turn, mut long: bool) {
        // Two threads on one CPU would mix up what runs there.
        assert!(i != 0 || !self.hosted, "CPU 0 is the caller of `run`");
        // Whatever Linux is asked below, in its turn or beside it: others of this machine may run meanwhile.
        // SAFETY: `false` marks this thread busy and claims no rest state.
        let _busy = unsafe { snowglob_flake::working(false) };
        if tune().pin {
            // SAFETY: plain system call.
            unsafe {
                let mut c: libc::cpu_set_t = std::mem::zeroed();
                libc::CPU_SET(i, &mut c);
                libc::sched_setaffinity(0, std::mem::size_of_val(&c), &c);
            }
        }
        // The switch is the control for the tests: freed frames are used again at once.
        if snowglob_flake::switch("PK_NOLIMBO").is_err() {
            snowglob_flake::limbo();
        }
        let cpus = std::thread::available_parallelism().map_or(1, |n| n.get() as u64);
        AWAKE.fetch_add(1, Relaxed);
        let _awake = Awake;
        let mut luck = 0i32;
        let mut me = Me::default();
        let mut came = clock();
        // Time away counts as rest, except that spent in the queue.
        let mut used = self.used[i].0.load(Relaxed);
        if !long {
            used = used.saturating_sub(came - self.used[i].1.load(Relaxed));
        }
        let mut net = snowglob_flake::net();
        let mut regs = Box::new(Regs::default());
        let (mut stop, mut again, mut behind): (Option<Stop>, bool, Behind) = (None, false, vec![]);
        loop {
            if long && used < SEAT / 2 {
                long = false;
                give_place();
            }
            let yields = used > SEAT && if long { WAITING.load(Relaxed) > 0 && clock() - came > SEAT } else { !place() };
            if used > SEAT && !yields && !long {
                (long, came) = (true, clock());
            }
            let seen = self.bells[i].now();
            // The host goes first. Without this, busy CPUs hand the lock to each other and keep it out.
            let t = clock();
            while self.host_waits.load(Relaxed) > 0 && clock() - t < 1_000_000 {
                std::hint::spin_loop();
            }
            self.lock();
            self.check();
            let t0 = clock();
            let now = snowglob_flake::net();
            self.net.fetch_add(now - std::mem::replace(&mut net, now), Relaxed);
            // Another machine may be here than the last time.
            let _counted = snowglob_flake::count_on(self.counted_on.load(Relaxed));
            // SAFETY: we hold the lock.
            let st = unsafe { &mut *self.st.get() };
            if st.quit {
                self.settle(&mut behind);
                return self.leave(st, i, used, long);
            }
            st.queued &= !(1 << i);
            let rung = self.rung[i].swap(0, Relaxed);
            if rung != 0 {
                self.times.late.fetch_add(t0 - rung.min(t0), Relaxed);
            }
            let mut next = if self.hosted && st.park && me.cur == 0 && st.run[i].is_none() {
                // Nothing of the machine in our hands, and it may not even be there.
                st.idle &= !(1 << i);
                Next::Park
            } else {
                self.section(st, i, &mut me, &mut regs, (stop.take(), std::mem::take(&mut again)), &mut behind, yields)
            };
            if self.unread(st) {
                self.settle(&mut behind);
                return self.leave(st, i, used, long);
            }
            if let (true, Next::Park, false) = (yields, &next, st.park) {
                next = Next::Leave;
            }
            let mut nap = None;
            match &next {
                Next::Enter(r, _) => {
                    st.m.on()[i] = (r.tid, me.start);
                    st.run[i] = Some(r.clone());
                }
                Next::Idle => {
                    st.idle |= 1 << i;
                    if st.keeper.is_none() {
                        let at = st.m.next_timer();
                        if at != u64::MAX {
                            st.keeper = Some((i, at));
                            nap = Some(at.saturating_sub(st.m.now()).max(1000));
                        }
                    }
                }
                Next::Park => {
                    st.parked |= 1 << i;
                    self.host.ring();
                }
                Next::Leave => st.queued |= 1 << i,
            }
            if let Some(n) = &mut nap {
                // The section may have taken long: what it prepared belongs to the time before the timer.
                Self::tick(st);
                *n = st.m.next_timer().saturating_sub(st.m.now()).max(1000);
            }
            let wake = self.plan_wakes(st);
            native::add(&self.times.sections, 1);
            let held = clock() - t0;
            native::add(&self.times.hold, held);
            let l = &LONGEST[LAST.replace(0)];
            if held > l.load(Relaxed) {
                l.fetch_max(held, Relaxed);
            }
            self.unlock();
            self.do_wakes(wake);
            // For tests: stretch the time between a decision and the unmaps that follow from it.
            if tune().lag != 0 && matches!(next, Next::Enter(..)) {
                std::thread::sleep(std::time::Duration::from_micros(clock() / 64 % 2 * tune().lag));
            }
            // The guest thread waits for its own process first: often it is the only one.
            let up = if let Next::Enter(r, _) = &next { r.go.stub.catch_up(r.upto) } else { true };
            let ok = up && if let Next::Enter(r, _) = &next { r.go.load(&regs) } else { true };
            if tune().crash != 0 && snowglob_flake::in_limbo() {
                static LEFT: AtomicU64 = AtomicU64::new(0);
                assert!(LEFT.fetch_add(1, Relaxed) % tune().crash != tune().crash - 1, "the crash that a test asked for");
            }
            self.settle(&mut behind);
            if self.hosted {
                self.busy.fetch_add(clock() - t0, Relaxed);
            }
            match next {
                Next::Enter(r, end) => {
                    let t = clock();
                    if rung != 0 {
                        self.times.later.fetch_add(t - rung.min(t), Relaxed);
                    }
                    (stop, again) = r.enter(ok, up, end, turn, &mut regs);
                    let t = clock() - t;
                    used += t;
                    if self.hosted {
                        self.busy.fetch_add(t, Relaxed);
                    }
                    self.times.guest.fetch_add(t, Relaxed);
                }
                Next::Idle => {
                    let t = clock();
                    let mut found = false;
                    // Look before sleeping: only if the last times it would have been worth it, and only while the host has a CPU to spare.
                    let full = || AWAKE.load(Relaxed) > cpus && tune().mode != 1;
                    if luck > 0 || tune().mode == 1 {
                        while clock() - t < tune().poll.min(nap.unwrap_or(u64::MAX)) && !full() {
                            if self.ready.load(Relaxed) > 0 || self.bells[i].now() != seen {
                                found = true;
                                break;
                            }
                            std::hint::spin_loop();
                        }
                    }
                    let brief = nap.is_some_and(|n| n <= tune().linger);
                    if !found {
                        let _s = Asleep::new();
                        self.bells[i].wait(seen, Some(nap.unwrap_or(u64::MAX).min(tune().linger)));
                    }
                    luck = if found || clock() - t < 2 * tune().poll { (luck + 1).min(4) } else { (luck - 1).max(-2) };
                    let t = clock() - t;
                    used = used.saturating_sub(t);
                    self.times.idle.fetch_add(t, Relaxed);
                    if !found && !brief && self.bells[i].now() == seen {
                        self.lock();
                        // SAFETY: we hold the lock.
                        let st = unsafe { &mut *self.st.get() };
                        // Whoever wakes a CPU takes it out of `idle` under the lock.
                        if st.idle >> i & 1 != 0 && !st.park && !st.quit {
                            return self.leave(st, i, used, long);
                        }
                        self.unlock();
                    }
                }
                Next::Park => {
                    {
                        let _s = Asleep::new();
                        self.bells[i].wait(seen, Some(tune().linger.max(50_000)));
                    }
                    if self.bells[i].now() == seen {
                        self.lock();
                        // SAFETY: we hold the lock.
                        let st = unsafe { &mut *self.st.get() };
                        // Others may need the thread before they can stop too.
                        if st.park {
                            st.parked &= !(1 << i);
                            return self.leave(st, i, used, long);
                        }
                        self.unlock();
                    }
                }
                Next::Leave => {
                    snowglob_flake::end_limbo();
                    self.used[i].0.store(used, Relaxed);
                    queue(self.arc(), i);
                    if long {
                        give_place();
                    }
                    return;
                }
            }
        }
    }
    /// CPU `i` gives its host thread back. The lock is held, and free afterwards.
    fn leave(&self, st: &mut St<M>, i: usize, used: u64, long: bool) {
        self.used[i].0.store(used, Relaxed);
        self.used[i].1.store(clock(), Relaxed);
        if long {
            give_place();
        }
        st.idle |= 1 << i;
        st.away |= 1 << i;
        if st.keeper.is_some_and(|k| k.0 == i) {
            st.keeper = None;
        }
        let mut wake = self.plan_wakes(st);
        let rest = st.away.count_ones() as usize == self.n && tune().rest != u64::MAX / 1000 * 1000 && !self.hosted;
        if rest {
            st.left = clock();
        }
        let (left, hold) = (st.left, st.hold);
        // The host may be waiting for us to go.
        wake.host = true;
        self.unlock();
        self.do_wakes(wake);
        if rest {
            set_alarm(&(self.me.clone() as Weak<dyn Seat>), left + hold);
        }
        snowglob_flake::end_limbo();
    }
    /// A page of the machine could not be read: nothing of it runs any more, and nothing that it did since comes out.
    /// Under the lock, after everything that looks at the machine, before anyone else can. What a caller of `with` took out himself
    /// he must not use without asking `lost`.
    fn unread(&self, st: &mut St<M>) -> bool {
        // PK_READON=1: the control of `pk unread`.
        static OFF: OnceLock<bool> = OnceLock::new();
        if !st.m.spaces().1.is_unread() || *OFF.get_or_init(|| snowglob_flake::switch("PK_READON").is_ok()) {
            return false;
        }
        st.quit = true;
        #[cfg(feature = "native")]
        if snowglob_flake::cold::take_full() {
            self.for_memory.store(true, Relaxed);
        }
        self.lost.store(true, Relaxed);
        // Also what the same turn at the lock has just put there for the host.
        drop(st.m.events());
        st.run.iter().flatten().for_each(|r| r.go.kick());
        self.bells.iter().for_each(Bell::ring);
        self.host.ring();
        true
    }
    /// Why it was lost, for whoever is told: the words of `Hub` for memory, if that was it.
    fn why_lost(&self) -> &'static str {
        match self.for_memory.load(Relaxed) {
            true => "out of memory of this server: a page of its image is on the disk, and the memory limit was reached while it waited for room",
            false => "a page of the machine could not be read",
        }
    }
    /// The machine has ended because something of it could not be read.
    pub fn lost(&self) -> bool {
        self.lost.load(Relaxed)
    }
    /// The time has come that somebody asked for: for a timer of the guest, or to rest.
    fn alarm(&self) {
        self.lock();
        if self.wrecked.load(SeqCst) {
            // Nobody goes on with it, and what it has goes with the machine.
            return self.unlock();
        }
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        let now = clock();
        let mut old = None;
        if st.away.count_ones() as usize == self.n && now >= st.left + st.hold && st.left != 0 && st.procs.made() > 0 {
            old = Some(std::mem::take(&mut st.procs));
            st.gave = now;
            st.m.spaces().1.tidy();
        }
        if now >= st.alarm {
            st.alarm = u64::MAX;
        }
        let mut wake = Wakes::default();
        if !(self.hosted && st.park) {
            Self::tick(st);
            self.unread(st);
            wake = self.plan_wakes(st);
        }
        self.unlock();
        self.do_wakes(wake);
        // Nobody runs in these processes, and what they map is not freed by this.
        if let Some(c) = old {
            c.retire();
            give_back();
        }
    }
    /// Give the confined processes back now, if no CPU has a host thread. For tests, and for a host short of memory.
    pub fn rest(&self) -> bool {
        // PK_LOCKLESS=1, the control of a test: the machine is reached without its lock.
        if snowglob_flake::switch("PK_LOCKLESS").is_err() {
            self.lock();
        }
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        let old = (st.away.count_ones() as usize == self.n).then(|| std::mem::take(&mut st.procs));
        self.unlock();
        old.map(Procs::retire).is_some()
    }
    /// Our unmaps have reached everyone who runs: the frames are free.
    fn settle(&self, behind: &mut Behind) {
        if !behind.is_empty() {
            let t = clock();
            behind.drain(..).for_each(|(s, n)| _ = s.catch_up(n));
            self.times.flushes.fetch_add(1, Relaxed);
            self.times.flush.fetch_add(clock() - t, Relaxed);
        }
        crate::trace!("s");
        snowglob_flake::leave_limbo();
        crate::trace!("t");
    }
    /// Whom to wake after the lock is free.
    fn plan_wakes(&self, st: &mut St<M>) -> Wakes {
        let n = st.m.waiting();
        self.ready.store(n as u32, Relaxed);
        // The client has just taken output and looks again soon by itself. It must not wait for anything but output, nor for much of
        // it, nor when nobody runs: then what it has is a prompt.
        let (out, only_output) = st.m.news(st.looked);
        let plain = only_output && st.m.out_bytes() < GATHER_MAX;
        st.looked = out;
        let nothing = st.idle.count_ones() as usize == self.n && n == 0;
        let mut w = Wakes { host: out != 0 && !(st.quiet && plain) || nothing, ..Wakes::default() };
        if self.hosted {
            // CPU 0 is the host. While it computes it looks by itself, and it waits for the others when they are to stop.
            w.host = st.park || w.host && st.idle & 1 != 0;
            st.idle &= !(w.host as u64);
        }
        st.quiet &= !w.host;
        if st.park || st.quit {
            return w;
        }
        let mut who = 0;
        // CPUs that still have a thread first.
        let mut idle = st.idle & !st.away;
        let mut away = st.away;
        if st.m.pinned() {
            // Threads that may not run everywhere: for each a CPU that it may use.
            st.m.each_waiting(&mut |may| {
                let from = if idle & may != 0 { &mut idle } else { &mut away };
                let k = *from & may;
                who |= k & k.wrapping_neg();
                *from &= !who;
            });
        } else {
            for _ in 0..n.min(st.idle.count_ones() as usize) {
                let from = if idle != 0 { &mut idle } else { &mut away };
                who |= *from & from.wrapping_neg();
                *from &= *from - 1;
            }
        }
        let next = st.m.next_timer();
        // On our clock.
        let at_host = next.wrapping_sub(st.m.time_base()).wrapping_sub(st.base.0).wrapping_add(st.base.1);
        // The process takes longer than the thread.
        let early = if st.procs.live() { tune().early / 2 } else { tune().early }.min(tune().linger / 10 * 9);
        match st.keeper {
            // An earlier timer than the one it sleeps for.
            Some((k, at)) if next < at => who |= 1 << k,
            None if next != u64::MAX && who == 0 && st.idle != 0 => {
                if idle != 0 {
                    who |= idle & idle.wrapping_neg();
                } else if at_host <= clock() + early || next < st.m.time_base() {
                    who |= away & away.wrapping_neg();
                } else {
                    // A thread that comes only then is late by all that it takes to start it.
                    let at_host = at_host - early;
                    if at_host < st.alarm {
                        st.alarm = at_host;
                        w.alarm = Some(at_host);
                    }
                }
            }
            _ => {}
        }
        w.seat = who & st.away;
        if w.seat != 0 && st.gave != 0 {
            st.hold = if clock() - st.gave < tune().hold { (st.hold * 8).min(tune().hold) } else { tune().rest };
            st.gave = 0;
        }
        w.ring = who & !st.away;
        st.idle &= !who;
        st.away &= !who;
        if st.keeper.is_some_and(|k| who >> k.0 & 1 != 0) {
            st.keeper = None;
        }
        w
    }
    fn do_wakes(&self, w: Wakes) {
        for k in (0..self.n).filter(|k| (w.ring | w.seat) >> k & 1 != 0) {
            self.times.wakes.fetch_add(1, Relaxed);
            self.rung[k].store(clock(), Relaxed);
            if w.ring >> k & 1 != 0 {
                self.bells[k].ring();
            } else {
                seat(self.arc(), k);
            }
        }
        if let Some(at) = w.alarm {
            set_alarm(&(self.me.clone() as Weak<dyn Seat>), at);
        }
        if w.host {
            if self.hosted { &self.bells[0] } else { &self.host }.ring();
        }
    }
    /// The machine's time goes on with the host's. Never back: where the counters of the CPUs differ (`native::skewed`), the host's clock on
    /// this CPU may be behind what another one read before.
    fn tick(st: &mut St<M>) {
        let n = st.base.0.wrapping_add(clock().saturating_sub(st.base.1));
        // PK_NOCLAMP=1, the control: as we once did.
        if native::noclamp() {
            *st.m.icount() = n;
            return;
        }
        st.floor = st.floor.max(n);
        if native::mode() == 2 {
            Self::shared(st);
        }
        *st.m.icount() = st.floor;
    }
    /// Where the counters differ, the processes of a machine read through the most that any of them read (vdso/amd64.c), also what
    /// they ask of the kernel. The kernel hands on what the host's clock says here, and never takes that word for its own time: what
    /// it adds for calls, and each new base of the time, would come back to it from there and drive the clock on.
    fn shared(st: &mut St<M>) {
        let (mms, fs) = st.m.spaces();
        let Some(w) = crate::mm::clock_word(mms, fs) else { return };
        // SAFETY: an aligned word of a page of the machine's own, which only its processes write, with atomic operations; while we hold the
        // lock nothing else of ours touches the page, moves it or frees it.
        let w = unsafe { AtomicU64::from_ptr(w) };
        let base = st.m.time_base();
        let now = base.wrapping_add(st.floor);
        let mut l = w.load(Acquire);
        loop {
            if l >= now {
                if l - now < native::AHEAD {
                    return;
                }
                // Far ahead: some process wrote it. Take it back.
                if let Err(x) = w.compare_exchange_weak(l, now, AcqRel, Acquire) {
                    l = x;
                    continue;
                }
                return;
            }
            match w.compare_exchange_weak(l, now, AcqRel, Acquire) {
                Ok(_) => return,
                Err(x) => l = x,
            }
        }
    }
    /// Everything between taking the lock and giving it back.
    fn section(
        &self,
        st: &mut St<M>,
        i: usize,
        me: &mut Me,
        regs: &mut Box<Regs>,
        (stop, again): (Option<Stop>, bool),
        behind: &mut Behind,
        leave: bool,
    ) -> Next {
        // Only the lock of this machine is held here: a page of an image may wait for room at the limit (`cold::set_patience`).
        #[cfg(feature = "native")]
        let _guest = snowglob_flake::cold::Guest::enter();
        Self::tick(st);
        st.idle &= !(1 << i);
        if st.keeper.is_some_and(|k| k.0 == i) {
            st.keeper = None;
        }
        // What the guest's monotonic clock shows when the host's is 0.
        let zero = st.m.time_base().wrapping_add(st.base.0).wrapping_sub(st.base.1);
        let back = st.run[i].take();
        let bare = tune().early > 0 && back.is_none() && !st.park && !leave && st.run.iter().all(Option::is_none) && !st.procs.live();
        if std::mem::take(&mut st.m.on()[i].0) == GONE {
            me.cur = 0;
        }
        st.m.halted();
        let mut slot = me.slot;
        let _at = slots::At::of(&st.procs);
        let mut h = Hands::new(&mut st.procs, st.m.tlb(), &mut slot, behind);
        if let Some(r) = &back {
            r.go.done();
            if again {
                h.lost(r);
            }
        }
        let mut shift = Shift { i, me, regs, back: back.map(|r| r.mm), stop, again, leave: st.park || leave, bare };
        let want = st.m.turn(h, &mut shift);
        // What follows is ours: whatever Linux did, nobody runs before he was told.
        let mut h = Hands::new(&mut st.procs, st.m.tlb(), &mut slot, behind);
        h.reap();
        let next = match want {
            Want::Run { tid, mm, who, ns } => {
                let r = h.enter(&mut st.m, (tid, mm), who, i, zero).expect("the address space of what is to run");
                Next::Enter(Arc::new(r), clock().saturating_add(ns))
            }
            Want::Idle => Next::Idle,
            Want::Park => Next::Park,
        };
        let asked = st.m.asked();
        h.flush(&mut st.m, &st.run, &mut st.seen, asked);
        me.slot = slot;
        next
    }

    // ---- for the host ----
    /// Use the machine while it runs. No guest thread sees a half-done change. To copy it or to put another in its place, stop it
    /// before with `freeze`: anything else ends in a panic.
    pub fn with<R>(&self, f: impl FnOnce(&mut M, &mut Hold) -> R) -> R {
        apart();
        snowglob_flake::limbo();
        // The machine may have crashed, or crash meanwhile.
        let _leaving = Leaving(self);
        self.host_lock();
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        Self::tick(st);
        let ran: Vec<usize> = (0..st.m.on().len()).filter(|i| st.m.on()[*i].0 != 0).collect();
        let at = slots::At::of(&st.procs);
        // A guest enters only under the lock, which we hold.
        // SAFETY: the lock keeps every guest out when `st.run` says all are absent; otherwise this marks the thread busy.
        let said = unsafe { snowglob_flake::working(st.run.iter().all(Option::is_none)) };
        let r = f(&mut st.m, &mut Hold(&mut st.procs));
        drop((said, at));
        // Those CPUs still run the old one, and would take their registers and pages into the new one.
        assert!(
            ran.iter().all(|i| st.m.on().get(*i).is_some_and(|t| t.0 != 0)),
            "another machine in the place of one that CPUs run: {ran:?}"
        );
        let (w, mut behind) = self.host_done(st);
        self.unread(st);
        self.unlock();
        self.do_wakes(w);
        self.settle(&mut behind);
        // What this thread lets go of later, a snapshot say, no CPU maps.
        snowglob_flake::end_limbo();
        r
    }
    /// The host changed the machine: issue the unmaps that follow. Settle them with the lock free.
    fn host_done(&self, st: &mut St<M>) -> (Wakes, Behind) {
        // It may be another machine now, from a copy made before it ran on CPUs.
        st.m.on().resize(self.n, (0, 0));
        let mut behind = vec![];
        // A machine at rest has no confined process that would have to be told.
        if st.procs.made() > 0 {
            let _at = slots::At::of(&st.procs);
            let mut slot = 0;
            let mut h = Hands::new(&mut st.procs, st.m.tlb(), &mut slot, &mut behind);
            h.reap();
            st.m.asked();
            h.flush(&mut st.m, &st.run, &mut st.seen, true);
        } else {
            slots::none_dead();
        }
        (self.plan_wakes(st), behind)
    }
    /// Stop every CPU between two guest instructions, with all registers in the machine. Returns ns.
    pub fn freeze(&self) -> u64 {
        let t = clock();
        self.host_lock();
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        st.park = true;
        st.run.iter().flatten().for_each(|r| r.go.kick());
        self.unlock();
        self.bells.iter().for_each(Bell::ring);
        loop {
            let seen = self.host.now();
            self.host_lock();
            // SAFETY: as above.
            let n = unsafe { (*self.st.get()).parked | (*self.st.get()).away | (*self.st.get()).queued };
            self.unlock();
            if n.count_ones() as usize == self.n {
                return clock() - t;
            }
            self.host.wait(seen, None);
        }
    }
    pub fn thaw(&self) {
        self.host_lock();
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        (st.park, st.parked) = (false, 0);
        let wake = self.plan_wakes(st);
        self.unlock();
        self.bells.iter().for_each(Bell::ring);
        self.do_wakes(wake);
    }
    /// Handle events until `done` says so. False if nothing can happen any more.
    pub fn drive(&self, done: impl FnMut(&mut M, &M::Event) -> bool) -> bool {
        self.drive_for(u64::MAX / 2, done)
    }
    /// The same, for this many ns at most.
    pub fn drive_for(&self, ns: u64, mut done: impl FnMut(&mut M, &M::Event) -> bool) -> bool {
        apart();
        let end = clock() + ns;
        loop {
            let seen = self.host.now();
            self.host_lock();
            // SAFETY: we hold the lock.
            let st = unsafe { &mut *self.st.get() };
            let mut hit = false;
            // `done` may change the machine, as in `with`.
            static TORN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let events = st.m.events();
            let any = !events.is_empty() && !*TORN.get_or_init(|| snowglob_flake::switch("PK_NODONE").is_ok());
            if any {
                snowglob_flake::limbo();
            }
            for e in events {
                hit |= done(&mut st.m, &e);
            }
            let after = any.then(|| self.host_done(st));
            self.unread(st);
            // Only a client that comes back by itself may be left asleep.
            let now = clock();
            st.quiet = any && !hit && now < end && tune().gather > 0;
            let dead = st.quit || st.idle.count_ones() as usize == self.n && (st.m.waiting() == 0) && st.m.earliest_timer().is_none();
            self.unlock();
            if let Some((w, mut behind)) = after {
                let _leaving = Leaving(self);
                self.do_wakes(w);
                self.settle(&mut behind);
                snowglob_flake::end_limbo();
            }
            if hit || dead || now >= end {
                return hit;
            }
            let rest = if any { tune().gather.max(1) } else { u64::MAX };
            self.host.wait(seen, Some((end - now).min(if tune().gather > 0 { rest } else { u64::MAX })));
        }
    }
    /// The machine, with nothing running.
    pub fn finish(self: Arc<Smp<M>>, t: Vec<std::thread::JoinHandle<()>>) -> M {
        self.freeze();
        self.host_lock();
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        // Its time went on until here, also if everything in it slept and no CPU has looked since.
        Self::tick(st);
        st.quit = true;
        self.unlock();
        self.bells.iter().for_each(Bell::ring);
        t.into_iter().for_each(|t| t.join().unwrap());
        forget(&*self);
        // The CPUs are on their way out, and an alarm may be looking at us.
        let mut me = self;
        let mut st = loop {
            match Arc::try_unwrap(me) {
                Ok(s) => break s.st.of.into_inner(),
                Err(s) => me = s,
            }
            std::thread::sleep(Duration::from_micros(20));
        };
        st.m.on().clear();
        // Its confined processes rest where `Cpus::run` or another `Smp` finds them again.
        let mut m = st.m;
        slots::keep(m.tlb(), st.procs);
        m
    }
    /// For looking at a deadlock.
    pub fn show(&self) -> String {
        self.with(|m, _| m.show())
    }
}

/// How long an idle CPU 0 looks for work before it sleeps, ns: if that paid lately and the host has a CPU to spare.
const POLL: u64 = 50_000;
/// How long output may wait for more, ns.
const COALESCE: u64 = 200_000;

/// The CPUs of one worker thread. Use one for all machines the worker runs.
pub struct Cpus<M: System> {
    smp: Arc<Smp<M>>,
    turn: Arc<Turn>,
    /// Above 0: looking for work before sleep paid.
    luck: i32,
}
impl<M: System> Cpus<M> {
    /// `confine` is called first on every thread that we start.
    pub fn new(confine: fn()) -> Cpus<M> {
        native::watch(confine, slots::sweep, slots::relief);
        // From now on the caller may give up the right to start threads.
        spawn_sure("first", || ());
        let smp = Smp::make(M::nothing(), Procs::new(), ncpu(), None, true);
        smp.lock();
        // SAFETY: we hold the lock, and nobody else has it yet.
        unsafe { (*smp.st.get()).park = true };
        smp.unlock();
        Cpus { smp, turn: Turn::new(), luck: 0 }
    }
    /// Run for at most `ns`, until nothing can run, `stop` is set (seen within a slice) or there is output.
    pub fn run(&mut self, m: &mut M, ns: u64, stop: &AtomicBool) -> Run {
        apart();
        snowglob_flake::limbo();
        self.smp.counted_on.store(snowglob_flake::counted_on(), Relaxed);
        AWAKE.fetch_add(1, Relaxed);
        let _awake = Awake;
        // SAFETY: `false` marks this thread busy and claims no rest state.
        let _busy = unsafe { snowglob_flake::working(false) };
        let r = catch_unwind(AssertUnwindSafe(|| self.smp.host(&self.turn, &mut self.luck, m, ns, stop)));
        snowglob_flake::net_add(self.smp.net.swap(0, Relaxed));
        m.count_kept();
        if r.is_err() {
            self.smp.wreck();
            // Guest code that still runs could see frames which are about to be freed.
            forget(&*self.smp);
            while Arc::strong_count(&self.smp) > 1 {
                std::thread::sleep(Duration::from_micros(100));
            }
        }
        snowglob_flake::end_limbo();
        r.unwrap_or_else(|e| resume_unwind(e))
    }
}
impl<M: System> Drop for Cpus<M> {
    fn drop(&mut self) {
        forget(&*self.smp);
        // Those that sleep see it when they wake; there is no machine.
        if !self.smp.wrecked.load(SeqCst) {
            self.smp.lock();
            // SAFETY: we hold the lock.
            unsafe { (*self.smp.st.get()).quit = true };
            self.smp.unlock();
        }
        self.smp.bells.iter().for_each(Bell::ring);
    }
}
impl<M: System> Smp<M> {
    /// CPU 0 of a hosted machine.
    fn host(&self, turn: &Turn, luck: &mut i32, m: &mut M, ns: u64, stop: &AtomicBool) -> Run {
        let all = u64::MAX >> (64 - self.n);
        let end = clock().saturating_add(ns);
        let procs = slots::take(m);
        self.lock();
        self.check();
        // SAFETY: we hold the lock.
        let st = unsafe { &mut *self.st.get() };
        std::mem::swap(&mut st.m, m);
        st.procs = procs;
        *st.m.on() = vec![(0, 0); self.n];
        // The others sleep, have no thread, or wait for a place.
        (st.idle, st.keeper, st.park, st.parked) = (all & !1 & !st.queued, None, false, 0);
        (st.seen, st.base) = (Seen::default(), (*st.m.icount(), clock()));
        st.floor = st.base.0;
        (st.alarm, st.quiet, st.looked) = (u64::MAX, false, 0);
        st.m.begin();
        self.unlock();
        let (mut over, mut output) = (None, None);
        let mut me = Me::default();
        let mut regs = Box::new(Regs::default());
        let (mut stopped, mut behind): ((Option<Stop>, bool), Behind) = ((None, false), vec![]);
        // The kind of the last stop, while its way back is measured (`profile`).
        let mut profiled = None;
        loop {
            let seen = self.bells[0].now();
            self.host_lock();
            self.check();
            // SAFETY: as above.
            let st = unsafe { &mut *self.st.get() };
            let now = clock();
            if over.is_none() {
                if st.m.news(0).0 != 0 {
                    let since = *output.get_or_insert(now);
                    if now - since >= COALESCE || st.m.out_bytes() > OUT_MAX {
                        over = Some(Run::Event);
                    }
                }
                if stop.load(Relaxed) {
                    over = Some(Run::Stopped);
                } else if now >= end {
                    over = Some(Run::Budget);
                }
                if over.is_some() {
                    st.park = true;
                    st.run.iter().flatten().for_each(|r| r.go.kick());
                }
            }
            let mut nap = None;
            let next = if st.park && me.cur == 0 && st.run[0].is_none() {
                st.idle &= !1;
                Next::Park
            } else if profile::on() {
                let (kind, t) = (profile::kind(stopped.0.as_ref().map(Stop::why), regs.x[native::RAX]), clock());
                let next = self.section(st, 0, &mut me, &mut regs, std::mem::take(&mut stopped), &mut behind, false);
                profile::count(kind);
                profile::add(kind, Part::Section, clock() - t);
                profiled = Some(kind);
                next
            } else {
                self.section(st, 0, &mut me, &mut regs, std::mem::take(&mut stopped), &mut behind, false)
            };
            if self.unread(st) || self.lost() {
                resume_unwind(Box::new(self.why_lost()));
            }
            match &next {
                Next::Enter(r, _) => {
                    st.m.on()[0] = (r.tid, me.start);
                    st.run[0] = Some(r.clone());
                }
                Next::Idle => {
                    st.idle |= 1;
                    if st.keeper.is_none() && st.m.next_timer() != u64::MAX {
                        st.keeper = Some((0, st.m.next_timer()));
                        nap = Some(st.m.next_timer().saturating_sub(st.m.now()).max(1000));
                    }
                }
                Next::Park | Next::Leave => st.parked |= 1,
            }
            if st.run.iter().all(Option::is_none) && (st.idle | st.parked | st.queued) == all && (st.park || (st.m.waiting() == 0)) {
                // Everybody sleeps, or is about to and will not look at the machine again.
                st.park = true;
                let r = over.unwrap_or_else(|| Run::Idle { wake_at: st.m.earliest_timer() });
                st.m.end();
                st.m.on().clear();
                std::mem::swap(&mut st.m, m);
                m.add_busy(self.busy.swap(0, Relaxed) + (clock() - now));
                let procs = std::mem::take(&mut st.procs);
                self.unlock();
                self.settle(&mut behind);
                slots::keep(m.tlb(), procs);
                return r;
            }
            let mut wake = self.plan_wakes(st);
            wake.host = false;
            if let Next::Idle = next {
                st.idle |= 1;
            }
            self.unlock();
            self.do_wakes(wake);
            // The guest thread waits for its own process first: often it is the only one.
            let t = profiled.map(|_| clock());
            let up = if let Next::Enter(r, _) = &next { r.go.stub.catch_up(r.upto) } else { true };
            if let (Some(kind), Some(t)) = (profiled.take(), t) {
                profile::add(kind, Part::CatchUp, clock() - t);
            }
            let ok = up && if let Next::Enter(r, _) = &next { r.go.load(&regs) } else { true };
            self.settle(&mut behind);
            if let Next::Enter(r, until) = next {
                let t = profile::on().then(clock);
                stopped = r.enter(ok, up, until.min(end), turn, &mut regs);
                if let Some(t) = t {
                    let now = clock();
                    profile::add(profile::kind(stopped.0.as_ref().map(Stop::why), regs.x[native::RAX]), Part::Enter, now - t);
                    profile::report(now);
                }
                self.busy.fetch_add(clock() - now, Relaxed);
                continue;
            }
            self.busy.fetch_add(clock() - now, Relaxed);
            // Output may have to go, or time may be up, while another CPU is busy.
            let left =
                if over.is_some() { u64::MAX } else { end.saturating_sub(clock()).min(if output.is_some() { COALESCE } else { u64::MAX }) };
            let nap = nap.unwrap_or(u64::MAX).min(left.max(1000));
            self.doze(luck, seen, Some(nap).filter(|n| *n != u64::MAX));
        }
    }
    /// Nothing to do: look for a while if that is worth it, then sleep.
    fn doze(&self, luck: &mut i32, seen: u32, nap: Option<u64>) {
        let (t, bell) = (clock(), &self.bells[0]);
        let mut found = false;
        // With one CPU nobody but the host can bring work.
        if *luck > 0 && self.n > 1 {
            while !found && AWAKE.load(Relaxed) <= places() as u64 && clock() - t < POLL.min(nap.unwrap_or(u64::MAX)) {
                std::hint::spin_loop();
                found = bell.now() != seen;
            }
        }
        if !found {
            let _s = Asleep::new();
            bell.wait(seen, nap);
        }
        *luck = if found || clock() - t < 2 * POLL { (*luck + 1).min(4) } else { (*luck - 1).max(-2) };
    }
}

pub static NR: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
/// The longest section after each call, ns; 0: after a fault or the end of a slice. The number is the program's own.
pub static LONGEST: [AtomicU64; 512] = [const { AtomicU64::new(0) }; 512];
thread_local!(static LAST: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

/// For tests of the CPUs alone: a machine in which nothing ever runs.
#[cfg(test)]
impl System for crate::guest::bare::Machine {
    type Event = ();
    fn nothing() -> Self {
        Default::default()
    }
    fn turn(&mut self, _: Hands<'_>, _: &mut Shift) -> Want {
        Want::Idle
    }
    fn asked(&mut self) -> bool {
        false
    }
    fn must_stop(&self, _: u32, _: usize) -> bool {
        false
    }
    fn on(&mut self) -> &mut Vec<(u32, u64)> {
        &mut self.on
    }
    fn icount(&mut self) -> &mut u64 {
        &mut self.icount
    }
    fn time_base(&self) -> u64 {
        0
    }
    fn now(&self) -> u64 {
        self.icount
    }
    fn next_timer(&self) -> u64 {
        u64::MAX
    }
    fn earliest_timer(&self) -> Option<u64> {
        None
    }
    fn waiting(&self) -> usize {
        0
    }
    fn pinned(&self) -> bool {
        false
    }
    fn each_waiting(&self, _: &mut dyn FnMut(u64)) {}
    fn events(&mut self) -> Vec<()> {
        vec![]
    }
    fn news(&self, _: usize) -> (usize, bool) {
        (0, true)
    }
    fn out_bytes(&self) -> usize {
        0
    }
    fn halted(&mut self) {}
    fn begin(&mut self) {}
    fn end(&mut self) {}
    fn add_busy(&mut self, _: u64) {}
    fn count_kept(&mut self) {}
    fn show(&self) -> String {
        String::new()
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::guest::bare::Machine;
    /// One thread wakes all machines for their timers. One of them crashed, and nobody will ever unlock it: the others still wake.
    #[test]
    fn a_crashed_machine_takes_no_timers_along() {
        #[cfg(feature = "native")]
        let new = || Smp::new(Machine::nothing(), 1, None);
        let (bad, free, good) = (new(), new(), new());
        // SAFETY: nobody else knows them yet.
        let st = |s: &Arc<Smp<Machine>>| unsafe { &mut *s.st.of.get() };
        let soon = clock() + 50_000_000;
        // One crashed with the lock held, one after it let go.
        bad.lock.store(1, SeqCst);
        [&bad, &free].iter().for_each(|s| s.wrecked.store(true, SeqCst));
        for (i, s) in [&bad, &free, &good].into_iter().enumerate() {
            st(s).alarm = soon;
            set_alarm(&(Arc::downgrade(s) as Weak<dyn Seat>), soon + i as u64);
        }
        let t = std::time::Instant::now();
        let rang = |s: &Arc<Smp<Machine>>| {
            s.lock();
            let r = st(s).alarm != soon;
            s.unlock();
            r
        };
        while !rang(&good) {
            assert!(t.elapsed().as_secs() < 5, "the timer of a machine that is well never came");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(st(&free).alarm, soon, "nothing touches a machine in an unknown state");
    }
    /// The control of the test above: with nothing that catches the unwinding of a crashed machine in the thread of the timers
    /// (PK_ALARMUNWINDS=1), as point 1 of the second outside review found it, the thread ends and the test fails.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn without_the_catch_a_crashed_machine_ends_the_timers() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ALARMUNWINDS", "1");
            }
            let out = c.args(["--exact", "smp::tests::a_crashed_machine_takes_no_timers_along"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("the timer of a machine that is well never came"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// Every way to a machine from outside goes through its lock, which `Locked::get` looks at in builds for tests.
    #[test]
    fn who_reaches_a_machine_has_its_lock() {
        let s = Smp::new(Machine::nothing(), 2, None);
        s.with(|_, _| ());
        s.freeze();
        s.thaw();
        s.drive_for(1_000_000, |_, _| true);
        s.alarm();
        s.rest();
        // One that somebody else has locked is no more ours than one that nobody has.
        s.lock();
        let t = s.clone();
        let r = std::thread::spawn(move || _ = t.st.get()).join();
        s.unlock();
        assert!(r.is_err(), "another thread's lock counted as ours");
        let t = vec![];
        s.finish(t);
    }
    /// The control of the test above: `rest` without the lock.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_machine_reached_without_its_lock_is_noticed() {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        let o = c.env("PK_LOCKLESS", "1").args(["--exact", "smp::tests::who_reaches_a_machine_has_its_lock"]).output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && said.contains("a machine reached without its lock"), "{said}");
    }
    /// The hook ends the whole server at a panic while a machine is locked. When a machine is given up, the thread that had it locked
    /// goes on with others: whatever it was counted for must be gone, or the next harmless panic, in any machine, ends everybody's.
    #[test]
    fn a_thread_that_gave_a_machine_up_holds_nothing() {
        #[cfg(feature = "native")]
        let mut c = Cpus::new(|| ());
        let mut m = Machine::nothing();
        // As after a crash on another CPU: `host` finds out with the lock held.
        c.smp.wrecked.store(true, SeqCst);
        let r = catch_unwind(AssertUnwindSafe(|| c.run(&mut m, 1_000_000, &AtomicBool::new(false))));
        assert!(r.is_err(), "it does not go on with the machine");
        assert_eq!(HELD.get(), 0);
    }
}
