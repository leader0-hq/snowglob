//! Who runs which machine, and on what. There are as many execution slots as cores. A request thread
//! that finds a free slot runs the machine itself, so the common path has no thread hand-off; the
//! worker threads pick up long runs, timers and everything that found no slot.
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use crate::lock;

/// What the scheduler needs of a machine. The server's session is one; a test can bring its own.
pub trait Machine: Send + Sync + Sized + 'static {
    /// What a machine runs on: one for each worker, made again after a panic.
    type Slot;
    /// Where in the list its timers are.
    fn armed(&self) -> &Arc<Armed>;
    /// Which key this machine belongs to: machines of different keys take turns in [`take_ready`].
    fn key(&self) -> u16;
    /// Its time has come: it is told, and queued again if it was idle. Called without any lock of the scheduler held.
    fn wake(self: &Arc<Self>, s: &Sched<Self>);
}

pub type Job = Box<dyn FnOnce() + Send>;

/// States of `Sched::spin`.
const IDLE: u8 = 0;
const SPIN: u8 = 1;
const CLAIMED: u8 = 2;
/// The spinner sleeps until shortly before the next message is due (`Sched::dozer`): `LEAD` before it, as a thread
/// takes some tens of µs to wake up, and the kernel may wake a timer 50 µs late.
const DOZE: u8 = 3;
const LEAD: u64 = 120_000;
/// How long after [`Sched::warm`] a worker that has nothing to do spins before it sleeps, at most. A thread that sleeps takes 20 µs
/// and more to wake up on a virtual machine, where it waits for the host to run its CPU again; a client that sends every
/// millisecond or faster finds one awake.
pub const WARM: Duration = Duration::from_millis(1);
/// What one server's spinner may take of a core: `SPIN_BUDGET` in each `SPIN_WINDOW`, refilled evenly (a token bucket), so a
/// quarter of one core at most, whatever the clients send; once it is spent, workers sleep as they did before. A client that
/// sends every 500 µs already costs the server a third of a core without any spin (servicetrips), and one that sends back to
/// back more than a core: the spin adds less than the traffic that causes it. Time spent dozing is not counted.
pub const SPIN_WINDOW: Duration = Duration::from_millis(100);
pub const SPIN_BUDGET: Duration = Duration::from_millis(25);
/// Less budget than this left, and the worker sleeps.
const MIN_SPIN: u64 = 50_000;
/// How long to spin after a message that came `gap` ns after the one before: twice as long, up to [`WARM`]; not at all after a
/// longer gap, or on one core, where the spinner would only hold up whoever brings the work.
pub fn warm_for(gap: u64) -> u64 {
    static CORES: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    let warm = WARM.as_nanos() as u64;
    if gap >= warm || *CORES.get_or_init(|| std::thread::available_parallelism().map_or(1, |n| n.get())) < 2 {
        0
    } else {
        (2 * gap).min(warm)
    }
}
enum Work<M> {
    Machine(Arc<M>),
    Job(Job),
}
pub type MakeSlot<S> = Box<dyn Fn() -> S + Send + Sync>;

/// What a worker takes next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    Job,
    Machine,
    Nothing,
}
/// How many machines may go before a job that waits: jobs are slow work of the server (copies, timers' errands), machines are
/// what clients wait for.
pub const MACHINES_PER_JOB: u32 = 8;
/// Whether a worker takes a job or a machine, with `ready` machines and `jobs` jobs waiting, and `since_job` machines taken since the
/// last job. A job waits for at most `MACHINES_PER_JOB` machines; nobody waits while a worker is free.
pub fn pick(ready: usize, jobs: usize, since_job: u32) -> Pick {
    if jobs > 0 && (ready == 0 || since_job >= MACHINES_PER_JOB) {
        Pick::Job
    } else if ready > 0 {
        Pick::Machine
    } else {
        Pick::Nothing
    }
}
/// Whether one more may store a machine while `storing` others do, with `slots` slots. Storing a large machine can take seconds,
/// its pages may first have to come from the disk, and all copies of one key that ran unseen are stored at the same moment: they
/// would hold every slot, and nobody else's machine would run. One slot stays for the machines; with one slot there is none to keep.
pub fn may_store(storing: usize, slots: usize) -> bool {
    storing == 0 || storing + 1 < slots
}
/// Whether `me`, the ticket and key of a machine that waits to be stored, may go now, with `storing` stores going and `slots` slots,
/// `held(k)` turns held by key k and `waiting` the tickets and keys of all that wait (`me` among them or not). [`may_store`] must give a
/// turn, and nobody may wait who comes first: a key that holds fewer turns, then the older ticket. So a machine of another key waits
/// for one store at most, not for all of the many of one key, and those of one key go in the order in which they came.
pub fn store_first(
    me: (u64, u16),
    storing: usize,
    slots: usize,
    held: impl Fn(u16) -> usize,
    waiting: impl IntoIterator<Item = (u64, u16)>,
) -> bool {
    let rank = |(ticket, key): (u64, u16)| (held(key), ticket);
    may_store(storing, slots) && waiting.into_iter().all(|w| w.0 == me.0 || rank(w) > rank(me))
}
/// A ticket that nobody asked with for this long is dropped: its machine was stored another way, or is gone. They ask every 100 ms.
pub const STORE_TICKET_FOR: Duration = Duration::from_secs(1);
/// Who stores, and who waits to: [`store_first`]. An ask costs a few steps for each key that waits, not for each ticket.
#[derive(Default)]
struct Stores {
    /// Turns held, by key.
    held: BTreeMap<u16, usize>,
    storing: usize,
    /// By ticket: the key, and when it last asked.
    waiting: BTreeMap<u64, (u16, Instant)>,
    /// The tickets of each key that waits, the oldest first: only that one can come first.
    of_key: BTreeMap<u16, BTreeSet<u64>>,
    /// The tickets by when they last asked, to drop those that stopped.
    asked: BTreeSet<(Instant, u64)>,
    made: u64,
}
impl Stores {
    fn drop_ticket(&mut self, t: u64) {
        if let Some((key, at)) = self.waiting.remove(&t) {
            self.asked.remove(&(at, t));
            if let Some(k) = self.of_key.get_mut(&key) {
                k.remove(&t);
                if k.is_empty() {
                    self.of_key.remove(&key);
                }
            }
        }
    }
    fn ask(&mut self, t: u64, key: u16, now: Instant) {
        if let Some((_, at)) = self.waiting.insert(t, (key, now)) {
            self.asked.remove(&(at, t));
        }
        self.asked.insert((now, t));
        self.of_key.entry(key).or_default().insert(t);
    }
}
/// A turn to store a machine, given by [`Sched::store_turn`]. It ends when it is dropped.
pub struct StoreTurn<'a>(&'a Mutex<Stores>, u16);
impl Drop for StoreTurn<'_> {
    fn drop(&mut self) {
        let mut s = lock(self.0);
        s.storing -= 1;
        if let Some(n) = s.held.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                s.held.remove(&self.1);
            }
        }
    }
}

/// The machines that wait to run: one queue for each key, and the order in which the keys have their turns.
struct Ready<M> {
    /// The machines of each key that has any, in the order in which they became ready.
    of_key: BTreeMap<u16, VecDeque<Arc<M>>>,
    /// The keys of `of_key`, each once: the one whose turn it is first.
    turns: VecDeque<u16>,
    /// The machines of all keys.
    len: usize,
}
impl<M> Default for Ready<M> {
    fn default() -> Ready<M> {
        Ready { of_key: BTreeMap::new(), turns: VecDeque::new(), len: 0 }
    }
}
impl<M: Machine> Ready<M> {
    fn push(&mut self, m: Arc<M>) {
        let key = m.key();
        let of = self.of_key.entry(key).or_default();
        // A key that had nothing to run comes after all that have.
        if of.is_empty() {
            self.turns.push_back(key);
        }
        of.push_back(m);
        self.len += 1;
    }
}

/// Which of the ready machines goes next. Keys take turns: the first key of the rotation gives its oldest machine and goes to the
/// end if it has more. So a key that had nothing to run waits for one turn of each key that had, however many machines those have;
/// the machines of one key go first come first served. Here, and only here, taking turns between keys is decided (README.md).
fn take_ready<M: Machine>(q: &mut Queues<M>) -> Option<Arc<M>> {
    let r = &mut q.ready;
    let key = r.turns.pop_front()?;
    // A key is in `turns` only while it has a queue with a machine in it.
    let of = r.of_key.get_mut(&key).unwrap();
    let m = of.pop_front().unwrap();
    if of.is_empty() {
        r.of_key.remove(&key);
    } else {
        r.turns.push_back(key);
    }
    r.len -= 1;
    Some(m)
}

/// What a machine wants to be woken for. A newer timer of the same kind takes the place of the older one.
#[derive(Clone, Copy)]
pub enum Kind {
    /// The machine's own timers.
    Guest,
    /// Work of the session that can wait a little.
    Later,
    /// The time a command may take.
    Deadline,
}
/// Where in the list a machine's timer of each kind is: its time and number.
pub type Armed = Mutex<[Option<(Instant, u64)>; 3]>;

/// Timers, the next one first. A machine has at most one of each kind in here, whatever its guest does. Those of machines that
/// are gone may stay for a while, but not until their time comes, which can take a year.
struct Timers<T> {
    all: BTreeMap<(Instant, u64), (Kind, Arc<Armed>, Weak<T>)>,
    made: u64,
    /// With so many of them we look for machines that are gone.
    look: usize,
}
impl<T> Default for Timers<T> {
    fn default() -> Timers<T> {
        Timers { all: BTreeMap::new(), made: 0, look: Timers::<T>::FEW }
    }
}
impl<T> Timers<T> {
    const FEW: usize = 256;
    fn push(&mut self, t: Instant, k: Kind, armed: &Arc<Armed>, who: Weak<T>) {
        self.made += 1;
        let at = (t, self.made);
        if let Some(old) = lock(armed)[k as usize].replace(at) {
            // Not there if its time has come.
            self.all.remove(&old);
        }
        self.all.insert(at, (k, armed.clone(), who));
        if self.all.len() >= self.look {
            self.all.retain(|_, t| t.2.strong_count() > 0);
            self.look = Self::FEW.max(2 * self.all.len());
        }
    }
    fn next(&self) -> Option<Instant> {
        self.all.first_key_value().map(|(k, _)| k.0)
    }
    /// Who is to be woken now. May name somebody more than once.
    fn due(&mut self, now: Instant) -> Vec<Arc<T>> {
        let mut due = Vec::new();
        while self.next().is_some_and(|t| t <= now) {
            let (_, (k, armed, who)) = self.all.pop_first().unwrap();
            lock(&armed)[k as usize] = None;
            due.extend(who.upgrade());
        }
        due
    }
}

struct Queues<M> {
    /// Machines that wait to run. [`take_ready`] takes turns between their keys.
    ready: Ready<M>,
    jobs: VecDeque<Job>,
    timers: Timers<M>,
    /// When the workers that sleep will look at the timers, each once: they sleep until then. The first of these is when the
    /// timers are next looked at; none if nobody sleeps, or none until a second after it went to sleep.
    watch: BTreeMap<Instant, usize>,
    /// Machines taken since the last job.
    since_job: u32,
}
impl<M> Queues<M> {
    /// Whether no worker that sleeps will look at the timers before the first of them is due: one has to be woken.
    fn unwatched(&self) -> bool {
        self.timers.next().is_some_and(|t| self.watch.first_key_value().is_none_or(|(w, _)| *w > t))
    }
}
impl<M> Default for Queues<M> {
    fn default() -> Queues<M> {
        Queues { ready: Ready::default(), jobs: VecDeque::new(), timers: Timers::default(), watch: BTreeMap::new(), since_job: 0 }
    }
}
pub struct Sched<M: Machine> {
    q: Mutex<Queues<M>>,
    cv: Condvar,
    /// Machines and jobs that wait for a worker or a slot.
    queued: AtomicUsize,
    /// The first timer, in nanoseconds after `born`; `u64::MAX` without one.
    due: AtomicU64,
    born: Instant,
    slots: Vec<Mutex<Option<M::Slot>>>,
    /// Threads that wait for a slot. They go before threads that come later.
    waiting: AtomicUsize,
    /// `IDLE`, `SPIN` while a worker without work looks for some without sleeping, `DOZE` while it sleeps until shortly before the
    /// next message is due, `CLAIMED` once somebody gave it work: [`Sched::warm`].
    spin: AtomicU8,
    /// The last [`Sched::warm`], in nanoseconds after `born`; 0 for never.
    warm: AtomicU64,
    /// For how long after it a worker spins, in ns: [`warm_for`].
    warm_for: AtomicU64,
    /// What is left to spin of [`SPIN_BUDGET`], in ns, and when it was counted (ns after `born`). Only the spinner changes them.
    credit: AtomicU64,
    credit_at: AtomicU64,
    /// [`SPIN_BUDGET`]; a test lifts it, as a control.
    budget: AtomicU64,
    /// The last gap between two [`Sched::warm`], in ns.
    gap: AtomicU64,
    /// The spinner, while it dozes.
    dozer: Mutex<Option<std::thread::Thread>>,
    line: Mutex<()>,
    freed: Condvar,
    make: MakeSlot<M::Slot>,
    pub quit: AtomicBool,
    /// Who stores a machine now, and who waits to: [`store_first`].
    stores: Mutex<Stores>,
}

pub struct SlotGuard<'a, M: Machine> {
    /// There until the guard is dropped.
    g: Option<MutexGuard<'a, Option<M::Slot>>>,
    of: &'a Sched<M>,
}
impl<M: Machine> std::ops::Deref for SlotGuard<'_, M> {
    type Target = M::Slot;
    fn deref(&self) -> &M::Slot {
        self.g.as_ref().unwrap().as_ref().unwrap()
    }
}
impl<M: Machine> std::ops::DerefMut for SlotGuard<'_, M> {
    fn deref_mut(&mut self) -> &mut M::Slot {
        self.g.as_mut().unwrap().as_mut().unwrap()
    }
}
impl<M: Machine> Drop for SlotGuard<'_, M> {
    fn drop(&mut self) {
        if let Some(mut g) = self.g.take() {
            if std::thread::panicking() {
                // Whatever the engine was doing did not finish; start over with clean caches.
                *g = None;
            }
        }
        // Free now. Either a waiting thread sees that, or it is seen here; pairs with `slot`.
        fence(SeqCst);
        if self.of.waiting.load(Relaxed) > 0 {
            drop(lock(&self.of.line));
            self.of.freed.notify_one();
        }
    }
}

impl<M: Machine> Sched<M> {
    pub fn new(n: usize, make: MakeSlot<M::Slot>) -> Sched<M> {
        let slots = (0..n).map(|_| Mutex::new(Some(make()))).collect();
        Sched {
            q: Mutex::default(),
            cv: Condvar::new(),
            queued: AtomicUsize::new(0),
            due: AtomicU64::new(u64::MAX),
            born: Instant::now(),
            slots,
            waiting: AtomicUsize::new(0),
            spin: AtomicU8::new(IDLE),
            warm: AtomicU64::new(0),
            warm_for: AtomicU64::new(0),
            credit: AtomicU64::new(0),
            credit_at: AtomicU64::new(0),
            budget: AtomicU64::new(SPIN_BUDGET.as_nanos() as u64),
            gap: AtomicU64::new(0),
            dozer: Mutex::default(),
            line: Mutex::default(),
            freed: Condvar::new(),
            make,
            quit: AtomicBool::new(false),
            stores: Mutex::default(),
        }
    }
    /// A turn to store a machine of `key`, if [`store_first`] gives one. `ticket` is the machine's place in the line: taken at the
    /// first time it asks, given back with the turn. Without a turn it asks again soon, with the same ticket.
    pub fn store_turn(&self, key: u16, ticket: &mut Option<u64>) -> Option<StoreTurn<'_>> {
        let now = Instant::now();
        let mut s = lock(&self.stores);
        while let Some(&(_, old)) = s.asked.first().filter(|(at, _)| now.saturating_duration_since(*at) >= STORE_TICKET_FOR) {
            s.drop_ticket(old);
        }
        let t = match *ticket {
            Some(t) => t,
            None => {
                s.made += 1;
                s.made
            }
        };
        *ticket = Some(t);
        s.ask(t, key, now);
        let held = |k: u16| s.held.get(&k).copied().unwrap_or(0);
        // Of each key only the oldest ticket can come first: `store_first` over those says the same as over all.
        let oldest = s.of_key.iter().filter_map(|(k, ts)| ts.first().map(|t| (*t, *k)));
        if !store_first((t, key), s.storing, self.slots.len(), held, oldest) {
            return None;
        }
        s.drop_ticket(t);
        *ticket = None;
        s.storing += 1;
        *s.held.entry(key).or_default() += 1;
        Some(StoreTurn(&self.stores, key))
    }
    /// The machine with this ticket was stored without a turn, or is gone: nobody need wait for it.
    pub fn store_withdraw(&self, ticket: &mut Option<u64>) {
        if let Some(t) = ticket.take() {
            lock(&self.stores).drop_ticket(t);
        }
    }
    /// A slot outside the pool, for work that must not hold up requests.
    pub fn spare(&self) -> M::Slot {
        (self.make)()
    }
    pub fn slots(&self) -> usize {
        self.slots.len()
    }
    /// Whether a worker should end the turn of its machine. Guests that never rest may hold all workers,
    /// so whatever else needs one must show here, timers included.
    pub fn busy(&self) -> bool {
        self.queued.load(Relaxed) > 0 || self.quit.load(Relaxed) || self.since_born(Instant::now()) >= self.due.load(Relaxed)
    }
    fn since_born(&self, t: Instant) -> u64 {
        t.saturating_duration_since(self.born).as_nanos() as u64
    }
    fn set_due(&self, q: &Queues<M>) {
        self.due.store(q.timers.next().map_or(u64::MAX, |t| self.since_born(t)), Relaxed);
    }
    /// A free slot, preferring the one this affinity used before so its caches are warm.
    pub fn slot(&self, affinity: usize, block: bool) -> Option<SlotGuard<'_, M>> {
        // A lock alone would not do: whoever returns a slot and wants one again is faster than a thread
        // that has to wake up first, and with busy guests that goes on for seconds.
        if self.waiting.load(Relaxed) == 0 {
            if let Some(s) = self.free_slot(affinity) {
                return Some(s);
            }
        }
        if !block {
            return None;
        }
        let mut line = lock(&self.line);
        self.waiting.fetch_add(1, Relaxed);
        // Whoever holds a slot gives it back when somebody waits, see `busy`.
        self.queued.fetch_add(1, Relaxed);
        fence(SeqCst);
        let s = loop {
            if let Some(s) = self.free_slot(affinity) {
                break s;
            }
            line = self.freed.wait(line).unwrap_or_else(|e| e.into_inner());
        };
        self.waiting.fetch_sub(1, Relaxed);
        self.queued.fetch_sub(1, Relaxed);
        Some(s)
    }
    fn free_slot(&self, affinity: usize) -> Option<SlotGuard<'_, M>> {
        let n = self.slots.len();
        (0..n).find_map(|i| {
            let mut g = match self.slots[(affinity + i) % n].try_lock() {
                Ok(g) => g,
                Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
                Err(_) => return None,
            };
            if g.is_none() {
                *g = Some((self.make)());
            }
            Some(SlotGuard { g: Some(g), of: self })
        })
    }
    pub fn enqueue(&self, c: Arc<M>) {
        let mut q = lock(&self.q);
        q.ready.push(c);
        self.queued.fetch_add(1, Relaxed);
        drop(q);
        self.wake_one();
    }
    /// A worker for what was just queued: the one that spins, if one does and nobody gave it work yet, else one that sleeps.
    fn wake_one(&self) {
        // After the queue's lock was let go: the worker that sees `CLAIMED` takes that lock and finds the work.
        if self.spin.compare_exchange(SPIN, CLAIMED, SeqCst, Relaxed).is_ok() {
            return;
        }
        if self.spin.compare_exchange(DOZE, CLAIMED, SeqCst, Relaxed).is_ok() {
            // Set before `DOZE` was.
            lock(&self.dozer).iter().for_each(std::thread::Thread::unpark);
            return;
        }
        self.cv.notify_one();
    }
    /// Work for the workers is coming from clients that wait for it, one message after the other: a service's connection. For a
    /// while after this ([`warm_for`] the time since the last call), one worker that has nothing to do looks for work without
    /// sleeping, so the next message needn't wait for a thread to wake up. Without such messages, or with long gaps between them,
    /// no worker spins.
    pub fn warm(&self) {
        let now = self.since_born(Instant::now()).max(1);
        let last = self.warm.swap(now, Relaxed);
        let gap = if last == 0 { u64::MAX } else { now.saturating_sub(last) };
        self.gap.store(gap, Relaxed);
        self.warm_for.store(warm_for(gap), Relaxed);
    }
    /// When the next message comes if it keeps to the last gap, in ns after `born`.
    fn next_message(&self) -> u64 {
        self.warm.load(Relaxed).saturating_add(self.gap.load(Relaxed))
    }
    /// Whether a worker spins now after [`Sched::warm`].
    pub fn warm_now(&self) -> bool {
        self.is_warm(self.since_born(Instant::now()))
    }
    fn is_warm(&self, now: u64) -> bool {
        now.saturating_sub(self.warm.load(Relaxed)) < self.warm_for.load(Relaxed)
    }
    /// What is left of the spinner's budget at `now`, in ns.
    fn credit(&self, now: u64) -> u64 {
        let budget = self.budget.load(Relaxed);
        let window = SPIN_WINDOW.as_nanos() as u64;
        let earned = (now.saturating_sub(self.credit_at.load(Relaxed)) as u128 * budget as u128 / window as u128) as u64;
        self.credit.load(Relaxed).saturating_add(earned).min(budget)
    }
    /// Spin while warm, until work is given, a timer is due, the server stops or the budget is spent ([`SPIN_BUDGET`]). Called
    /// without the queue's lock, by the one worker that set `SPIN`.
    fn spin(&self) {
        let start = self.since_born(Instant::now());
        let credit = self.credit(start);
        let mut dozed = 0;
        loop {
            for _ in 0..64 {
                if self.spin.load(Relaxed) != SPIN {
                    break;
                }
                std::hint::spin_loop();
            }
            // A thread woken on this core, such as the client, runs now and not at the end of the spin.
            std::thread::yield_now();
            let now = self.since_born(Instant::now());
            if self.spin.load(Relaxed) != SPIN
                || !self.is_warm(now)
                || now - start - dozed >= credit
                || now >= self.due.load(Relaxed)
                || self.quit.load(Relaxed)
            {
                break;
            }
            // The next message is still far if it keeps to the last gap: doze until shortly before it, awake to any that comes.
            let wake = self.next_message().saturating_sub(LEAD).min(self.due.load(Relaxed));
            if wake > now + LEAD {
                *lock(&self.dozer) = Some(std::thread::current());
                if self.spin.compare_exchange(SPIN, DOZE, SeqCst, Relaxed).is_err() {
                    break;
                }
                std::thread::park_timeout(Duration::from_nanos(wake - now));
                let back = self.since_born(Instant::now());
                dozed += back - now;
                if self.spin.compare_exchange(DOZE, SPIN, SeqCst, Relaxed).is_err() {
                    break;
                }
            }
        }
        let end = self.since_born(Instant::now());
        self.credit.store(credit.saturating_sub(end - start - dozed), Relaxed);
        self.credit_at.store(end, Relaxed);
        // Whoever claimed it sees the queue's lock free after this; if nobody did, whoever comes now wakes a sleeper.
        self.spin.store(IDLE, SeqCst);
    }
    /// Run something on a worker thread, without holding up the machines that are waiting.
    pub fn job(&self, j: Job) {
        let mut q = lock(&self.q);
        q.jobs.push_back(j);
        // Under the lock, as in `enqueue`: a worker counts it off under the lock, and so never before it was counted on.
        self.queued.fetch_add(1, Relaxed);
        drop(q);
        self.wake_one();
    }
    pub fn wake_at(&self, t: Instant, k: Kind, c: &Arc<M>) {
        let mut q = lock(&self.q);
        q.timers.push(t, k, c.armed(), Arc::downgrade(c));
        self.set_due(&q);
        if q.unwatched() {
            drop(q);
            self.cv.notify_one();
        }
    }
    /// Next machine to run; `None` when shutting down.
    fn next(&self) -> Option<Work<M>> {
        let mut q = lock(&self.q);
        loop {
            if self.quit.load(Relaxed) {
                return None;
            }
            let now = Instant::now();
            let due = q.timers.due(now);
            self.set_due(&q);
            if !due.is_empty() {
                // `tick` takes the machine's mailbox lock and may enqueue, so not under ours.
                drop(q);
                due.iter().for_each(|c| c.wake(self));
                q = lock(&self.q);
                continue;
            }
            let work = match pick(q.ready.len, q.jobs.len(), q.since_job) {
                Pick::Job => {
                    q.since_job = 0;
                    q.jobs.pop_front().map(Work::Job)
                }
                Pick::Machine => take_ready(&mut q).map(Work::Machine),
                Pick::Nothing => None,
            };
            if let Some(w) = work {
                q.since_job += matches!(w, Work::Machine(_)) as u32;
                self.queued.fetch_sub(1, Relaxed);
                // If this thread was the one that watched the timers, another has to. One that sleeps until then does already.
                if q.unwatched() {
                    self.cv.notify_one();
                }
                return Some(w);
            }
            // With less left than a trip takes, sleep: spinning for it would not save a wake-up.
            let at = self.since_born(now);
            if self.is_warm(at) && self.credit(at) >= MIN_SPIN && self.spin.compare_exchange(IDLE, SPIN, SeqCst, Relaxed).is_ok() {
                drop(q);
                self.spin();
                q = lock(&self.q);
                continue;
            }
            let until = q.timers.next().unwrap_or(now + Duration::from_secs(1));
            *q.watch.entry(until).or_default() += 1;
            q = self.cv.wait_timeout(q, until.saturating_duration_since(now)).unwrap_or_else(|e| e.into_inner()).0;
            // This thread may leave with work now, so it no longer counts as watching.
            if let Some(n) = q.watch.get_mut(&until) {
                *n -= 1;
                if *n == 0 {
                    q.watch.remove(&until);
                }
            }
        }
    }
    pub fn work(&self, mut drive: impl FnMut(Arc<M>)) {
        while let Some(w) = self.next() {
            match w {
                Work::Machine(c) => drive(c),
                Work::Job(j) => j(),
            }
        }
    }
    pub fn stop(&self) {
        self.quit.store(true, Relaxed);
        drop(lock(&self.q));
        self.cv.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// However many want to store at once, one slot stays for the machines, if there are two or more; and a turn that ends is given again.
    #[test]
    fn storing_leaves_a_slot() {
        for slots in 1..=16 {
            let mut storing = 0;
            while may_store(storing, slots) {
                storing += 1;
                assert!(storing <= slots, "{slots} slots");
            }
            assert_eq!(storing, (slots - 1).max(1), "{slots} slots");
            assert!(may_store(storing - 1, slots));
        }
        let s: Sched<Nobody> = Sched::new(4, Box::new(|| ()));
        let mut turns: Vec<_> = std::iter::from_fn(|| s.store_turn(1, &mut None)).take(10).collect();
        assert_eq!(turns.len(), 3);
        // The 7 that found no turn hold tickets, which nobody gave back: until they are dropped, a newcomer of the same key waits.
        assert!(s.store_turn(1, &mut None).is_none());
        let mut t = None;
        assert!(s.store_turn(2, &mut t).is_none(), "no turn is free");
        // One is given back. Key 2 holds none and key 1 two: key 2 goes first, although key 1's tickets are older.
        turns.pop();
        let first = s.store_turn(2, &mut t).expect("a key with fewer turns goes first");
        assert!(t.is_none(), "the ticket goes with the turn");
        drop((first, turns));
        std::thread::sleep(STORE_TICKET_FOR);
        let again: Vec<_> = std::iter::from_fn(|| s.store_turn(1, &mut None)).take(10).collect();
        assert_eq!(again.len(), 3, "the tickets of those who stopped asking are dropped");
    }
    /// A review's model (arch/review/results/gate/store-turn-38ac5f7d/starve.py), with the rule itself: 50 machines of one key each
    /// store for 3 s and want to again 30 s later, on 4 slots; each that waits asks again every 100 ms. A machine of another key wants
    /// one store. With `store_first` it waits for one store at most; the control, `may_store` alone, lets it wait half a minute.
    #[test]
    fn a_store_of_another_key_waits_for_one_store_at_most() {
        let waits = |ordered: bool| -> Vec<u64> { (0..40).map(|seed| neighbour_waits(seed, ordered)).collect() };
        let (ordered, control) = (waits(true), waits(false));
        let most = *ordered.iter().max().unwrap();
        println!("the neighbour waited at most {most} ms with store_first; with may_store alone: {control:?} ms");
        assert!(most <= STORE + 200, "the neighbour waited {most} ms: {ordered:?}");
        let mut c = control.clone();
        c.sort();
        assert!(c[c.len() / 2] > 5 * STORE, "the control found nothing: {control:?}");
    }
    const STORE: u64 = 3000;
    /// In ms: how long the machine of the other key waits for its turn (`u64::MAX` for never, in 10 minutes).
    fn neighbour_waits(seed: u64, ordered: bool) -> u64 {
        const N: usize = 50;
        let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
        let mut r = move |n: u64| {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (x >> 33) % n
        };
        // Machine N is the neighbour, of key 2; the others are of key 1.
        let key = |i: usize| if i == N { 2 } else { 1 };
        let mut want: Vec<u64> = (0..N).map(|_| r(1000)).collect();
        let from = 60_000 + r(60_000);
        want.push(from);
        let phase: Vec<u64> = (0..=N).map(|_| r(10) * 10).collect();
        let (mut busy, mut ticket, mut made) = (Vec::<(u64, u16)>::new(), vec![None::<u64>; N + 1], 0);
        let mut t = 0;
        while t < 600_000 {
            busy.retain(|b| b.0 > t);
            let mut asks: Vec<usize> = (0..=N).filter(|&i| want[i] <= t && (t + 100 - phase[i]).is_multiple_of(100)).collect();
            for i in (1..asks.len()).rev() {
                asks.swap(i, r(i as u64 + 1) as usize);
            }
            for i in asks {
                let me = (
                    *ticket[i].get_or_insert_with(|| {
                        made += 1;
                        made
                    }),
                    key(i),
                );
                let waiting: Vec<(u64, u16)> = (0..=N).filter_map(|j| ticket[j].map(|t| (t, key(j)))).collect();
                let held = |k: u16| busy.iter().filter(|b| b.1 == k).count();
                let go = if ordered { store_first(me, busy.len(), 4, held, waiting) } else { may_store(busy.len(), 4) };
                if go {
                    busy.push((t + STORE, key(i)));
                    ticket[i] = None;
                    if i == N {
                        return t - from;
                    }
                    want[i] = t + STORE + 30_000;
                }
            }
            t += 10;
        }
        u64::MAX
    }
    /// A review: each ask looked at every ticket that waits, under one lock, and each waiting machine asks every 100 ms. With 10,000 of
    /// one key waiting that held the lock for 5 to 7 CPU-seconds a second. One round of asks by 10,000 waiting machines must take
    /// little: here at most 100 ms, where looking at all tickets each time takes seconds.
    #[test]
    fn many_that_wait_cost_little() {
        const N: usize = 10_000;
        let s: Sched<Nobody> = Sched::new(4, Box::new(|| ()));
        let held: Vec<_> = (0..3).map(|_| s.store_turn(1, &mut None).unwrap()).collect();
        let mut tickets = vec![None; N];
        for t in tickets.iter_mut() {
            assert!(s.store_turn(1, t).is_none());
        }
        let t0 = Instant::now();
        for t in tickets.iter_mut() {
            assert!(s.store_turn(1, t).is_none());
        }
        let took = t0.elapsed();
        println!("{N} asks with {N} waiting: {took:?}");
        assert!(took < Duration::from_millis(100), "{N} asks with {N} waiting took {took:?}");
        // They still go in order once there is a turn: the oldest first, and another key before them all.
        drop(held);
        let mut other = None;
        assert!(s.store_turn(1, &mut tickets[1]).is_none(), "ticket 1 comes after ticket 0");
        let first = s.store_turn(1, &mut tickets[0]).expect("the oldest goes first");
        assert!(s.store_turn(2, &mut other).is_some(), "a key with fewer turns goes before the many");
        drop(first);
    }
    struct Nobody(Arc<Armed>);
    impl Machine for Nobody {
        type Slot = ();
        fn armed(&self) -> &Arc<Armed> {
            &self.0
        }
        fn key(&self) -> u16 {
            0
        }
        fn wake(self: &Arc<Self>, _: &Sched<Self>) {}
    }

    /// Machines come and go, and those that stay ask to be woken again and again, always in a year: for the same moment or another.
    #[test]
    fn timers_nobody_needs_do_not_pile_up() {
        let (now, year) = (Instant::now(), Duration::from_secs(365 * 86400));
        let mut q = Timers::default();
        let stay: Vec<(Arc<u32>, Arc<Armed>)> = (0..100).map(|i| (Arc::new(i), Arc::default())).collect();
        for i in 0..20_000u64 {
            let (c, a) = &stay[i as usize % 100];
            q.push(now + year + Duration::from_secs(i), Kind::Guest, a, Arc::downgrade(c));
            q.push(now + year, Kind::Deadline, a, Arc::downgrade(c));
            // One that is deleted at once.
            q.push(now + year, Kind::Deadline, &Arc::default(), Arc::downgrade(&Arc::new(0)));
            let alive = if i % 100 == 0 { q.all.values().filter(|t| t.2.strong_count() > 0).count() } else { 0 };
            assert!(alive <= 200, "{alive} timers of 100 machines, two kinds");
            assert!(q.all.len() <= 2 * 201, "{} timers", q.all.len());
        }
        // Those that count are all there, each once, and at the last time it was given.
        let mut woken = |s| {
            let mut l: Vec<u32> = q.due(now + year + Duration::from_secs(s)).iter().map(|c| **c).collect();
            l.sort_unstable();
            l
        };
        let all: Vec<u32> = (0..100).collect();
        assert_eq!((woken(0), woken(19_899), woken(20_000)), (all.clone(), vec![], all));
        assert_eq!(q.all.len(), 0);
    }
    /// The rule as it was written in `next` before it became a function: a job if no machine is ready or eight went since the last job.
    #[test]
    fn pick_is_the_rule_of_next() {
        for (ready, jobs, since) in (0..4).flat_map(|r| (0..4).flat_map(move |j| (0..12).map(move |s| (r, j, s)))) {
            let job = (ready == 0 || since >= 8) && jobs > 0;
            let was = if job {
                Pick::Job
            } else if ready > 0 {
                Pick::Machine
            } else {
                Pick::Nothing
            };
            assert_eq!(pick(ready, jobs, since), was, "{ready} ready, {jobs} jobs, {since} since the last");
        }
    }
    /// Machines that are always ready don't keep a job waiting for more than eight of them, with one worker.
    #[test]
    fn a_job_waits_for_eight_machines_at_most() {
        struct M(Arc<Armed>, AtomicUsize);
        impl Machine for M {
            type Slot = ();
            fn armed(&self) -> &Arc<Armed> {
                &self.0
            }
            fn key(&self) -> u16 {
                0
            }
            fn wake(self: &Arc<M>, _: &Sched<M>) {}
        }
        let s: Arc<Sched<M>> = Arc::new(Sched::new(1, Box::new(|| ())));
        let m = Arc::new(M(Arc::default(), AtomicUsize::new(0)));
        (0..20).for_each(|_| s.enqueue(m.clone()));
        let s2 = s.clone();
        s.job(Box::new(move || s2.stop()));
        s.work(|m| {
            m.1.fetch_add(1, Relaxed);
        });
        assert_eq!(m.1.load(Relaxed), 8, "machines before the job that stops");
    }
    /// A timer of one kind does not take the place of another, and an earlier one counts although a later one is there.
    #[test]
    fn each_kind_has_its_own_timer() {
        let now = Instant::now();
        let mut q = Timers::default();
        let (c, a) = (Arc::new(1), Arc::default());
        let at = |s| now + Duration::from_secs(s);
        q.push(at(1), Kind::Deadline, &a, Arc::downgrade(&c));
        q.push(at(2), Kind::Later, &a, Arc::downgrade(&c));
        q.push(at(9), Kind::Guest, &a, Arc::downgrade(&c));
        q.push(at(3), Kind::Guest, &a, Arc::downgrade(&c));
        let many: Vec<Arc<i32>> = (0..1000).map(Arc::new).collect();
        many.iter().for_each(|c| q.push(at(100), Kind::Guest, &Arc::default(), Arc::downgrade(c)));
        assert_eq!([1, 2, 3, 99].map(|s| q.due(at(s)).len()), [1, 1, 1, 0]);
        // What has rung can be set again.
        q.push(at(101), Kind::Guest, &a, Arc::downgrade(&c));
        assert_eq!(q.due(at(101)).len(), 1001);
    }

    /// A machine for the workers of the tests below: `stuck` holds its worker for so long, as a slice that hangs in the host.
    /// It notes when it ran and when its timer rang.
    struct Timed {
        armed: Arc<Armed>,
        stuck: Duration,
        ran: Mutex<Vec<Instant>>,
        rang: Mutex<Vec<Instant>>,
    }
    impl Machine for Timed {
        type Slot = ();
        fn armed(&self) -> &Arc<Armed> {
            &self.armed
        }
        fn key(&self) -> u16 {
            0
        }
        fn wake(self: &Arc<Self>, _: &Sched<Self>) {
            lock(&self.rang).push(Instant::now());
        }
    }
    fn timed(stuck: u64) -> Arc<Timed> {
        Arc::new(Timed { armed: Arc::default(), stuck: Duration::from_millis(stuck), ran: Mutex::default(), rang: Mutex::default() })
    }
    fn workers(n: usize) -> (Arc<Sched<Timed>>, Vec<std::thread::JoinHandle<()>>) {
        let s: Arc<Sched<Timed>> = Arc::new(Sched::new(n, Box::new(|| ())));
        let w = (0..n)
            .map(|_| {
                let s = s.clone();
                std::thread::spawn(move || {
                    s.work(|m| {
                        lock(&m.ran).push(Instant::now());
                        std::thread::sleep(m.stuck);
                    })
                })
            })
            .collect();
        (s, w)
    }
    fn wait_for(what: &str, f: impl Fn() -> bool) {
        let t0 = Instant::now();
        while !f() {
            assert!(t0.elapsed() < Duration::from_secs(10), "waited 10 s for {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// A timer rings when it is due although the worker that would have looked at it took a machine that holds it for long: a
    /// worker that sleeps until the timer is due is left alone, and one that sleeps longer is woken when an earlier timer comes.
    #[test]
    fn timers_ring_on_time_while_a_worker_is_stuck() {
        let (s, w) = workers(2);
        std::thread::sleep(Duration::from_millis(20));
        // Both sleep until the timer; one of them takes the stuck machine.
        let (early, stuck) = (timed(0), timed(1500));
        let due = Instant::now() + Duration::from_millis(200);
        s.wake_at(due, Kind::Guest, &early);
        std::thread::sleep(Duration::from_millis(20));
        s.enqueue(stuck.clone());
        wait_for("the stuck machine", || !lock(&stuck.ran).is_empty());
        wait_for("the timer", || !lock(&early.rang).is_empty());
        let late = lock(&early.rang)[0].saturating_duration_since(due);
        assert!(late < Duration::from_millis(100), "the timer rang {late:?} late");
        // No timer now: the free worker sleeps for a second. A timer that comes earlier wakes it.
        std::thread::sleep(Duration::from_millis(20));
        let due = Instant::now() + Duration::from_millis(50);
        s.wake_at(due, Kind::Guest, &early);
        wait_for("the second timer", || lock(&early.rang).len() == 2);
        let late = lock(&early.rang)[1].saturating_duration_since(due);
        assert!(late < Duration::from_millis(100), "the second timer rang {late:?} late");
        s.stop();
        w.into_iter().for_each(|w| w.join().unwrap());
    }

    /// While messages come less than [`WARM`] apart, one worker spins and takes what comes without being woken, and it sleeps again
    /// once [`WARM`] has passed without a message: an idle server spins no worker. Two machines that come while one worker spins
    /// both run at once: the second one does not wait for the first, which holds its worker.
    #[test]
    fn a_worker_spins_only_while_warm() {
        let (s, w) = workers(2);
        std::thread::sleep(Duration::from_millis(20));
        assert_eq!(s.spin.load(SeqCst), IDLE, "nobody called warm");
        // Messages half of `WARM` apart: the worker that runs this one spins after it.
        let one = timed(0);
        let t0 = Instant::now();
        'found: loop {
            assert!(t0.elapsed() < Duration::from_secs(10), "waited 10 s for a spinner");
            s.warm();
            s.enqueue(one.clone());
            let t1 = Instant::now();
            while t1.elapsed() < WARM / 2 {
                if s.spin.load(SeqCst) == SPIN {
                    break 'found;
                }
            }
        }
        let (stuck, other) = (timed(1000), timed(0));
        let t0 = Instant::now();
        s.warm();
        s.enqueue(stuck.clone());
        s.enqueue(other.clone());
        wait_for("both machines", || !lock(&stuck.ran).is_empty() && !lock(&other.ran).is_empty());
        let took = t0.elapsed();
        assert!(took < Duration::from_millis(200), "the second machine waited {took:?}");
        wait_for("the spinner to sleep", || s.spin.load(SeqCst) == IDLE && !s.warm_now());
        std::thread::sleep(WARM * 5);
        assert_eq!(s.spin.load(SeqCst), IDLE, "a worker spins with no message for {:?}", WARM * 5);
        s.stop();
        w.into_iter().for_each(|w| w.join().unwrap());
    }

    /// After messages that came close together a worker spins for twice the gap, at most `WARM`; after a gap of `WARM` or more
    /// not at all, so a client that sends now and then costs no spinning.
    #[test]
    fn spin_after_short_gaps_only() {
        let (us, warm) = (1000, WARM.as_nanos() as u64);
        assert_eq!([0, 50 * us, 400 * us, 600 * us, warm - 1].map(warm_for), [0, 100 * us, 800 * us, warm, warm]);
        assert_eq!([warm, warm + 1, 2 * warm, u64::MAX].map(warm_for), [0; 4]);
        let s: Sched<Nobody> = Sched::new(2, Box::new(|| ()));
        assert!(!s.warm_now(), "never warmed");
        s.warm();
        assert!(!s.warm_now(), "one message alone does not warm");
        s.warm();
        assert!(s.warm_now(), "a second one right after it does");
        std::thread::sleep(WARM * 2);
        s.warm();
        assert!(!s.warm_now(), "nor does one after a long gap");
    }

    /// A client that sends every 500 µs, or whose gaps are 300 and 590 µs in turn (so that the guess of the next message is always
    /// wrong and the spinner wakes too early), can't make the workers spin for more than [`SPIN_BUDGET`] of each [`SPIN_WINDOW`].
    /// Their CPU time, read from the kernel, stays below a quarter of a core plus 0.15 for the machines they run and their
    /// wake-ups (about 0.11 here without any spin). The control lifts the budget in the engine, and the same test must find the
    /// workers' CPU above it. The spinner yields to whatever waits for its core, so beside other work it hardly spins and a round tells
    /// nothing: then all three are measured again, for a minute at most. The limit holds in every round, and without a round whose
    /// control finds the spinning the test fails: it needs a host with a core to spare.
    #[test]
    fn a_client_cannot_make_the_workers_spin_beyond_the_budget() {
        let share = SPIN_BUDGET.as_secs_f64() / SPIN_WINDOW.as_secs_f64();
        let t0 = Instant::now();
        loop {
            let regular = workers_cpu(SPIN_BUDGET, &[500]);
            let uneven = workers_cpu(SPIN_BUDGET, &[300, 590]);
            let lifted = workers_cpu(Duration::from_secs(3600), &[300, 590]);
            println!("workers' CPU per second: every 500 µs {regular:.3}, 300/590 µs {uneven:.3}, with the budget lifted {lifted:.3}");
            assert!(regular < share + 0.15 && uneven < share + 0.15, "the workers took {regular:.3} and {uneven:.3} of a core");
            if lifted > share + 0.15 && lifted > uneven + 0.1 {
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(60), "the control found nothing: {lifted:.3} of a core without the budget");
        }
    }
    /// The CPU time of two workers per second of a client that sends with these gaps (µs) for 2 s, with this budget.
    fn workers_cpu(budget: Duration, gaps: &[u64]) -> f64 {
        let s: Arc<Sched<Timed>> = Arc::new(Sched::new(2, Box::new(|| ())));
        s.budget.store(budget.as_nanos() as u64, SeqCst);
        let tids = Arc::new(Mutex::new(Vec::new()));
        let w: Vec<_> = (0..2)
            .map(|_| {
                let (s, tids) = (s.clone(), tids.clone());
                std::thread::spawn(move || {
                    lock(&tids).push(std::path::Path::new("/proc").join(std::fs::read_link("/proc/thread-self").unwrap()));
                    s.work(|m| lock(&m.ran).push(Instant::now()))
                })
            })
            .collect();
        wait_for("the workers", || lock(&tids).len() == 2);
        let cpu = || -> u64 {
            let one = |t: &std::path::PathBuf| {
                std::fs::read_to_string(t.join("schedstat")).unwrap().split(' ').next().unwrap().parse::<u64>().unwrap()
            };
            lock(&tids).iter().map(one).sum()
        };
        let m = timed(0);
        let (t0, cpu0) = (Instant::now(), cpu());
        let mut next = t0;
        for gap in gaps.iter().cycle() {
            if t0.elapsed() > Duration::from_secs(2) {
                break;
            }
            s.warm();
            s.enqueue(m.clone());
            next += Duration::from_micros(*gap);
            while Instant::now() < next {
                std::hint::spin_loop();
            }
        }
        let got = (cpu() - cpu0) as f64 / t0.elapsed().as_nanos() as f64;
        s.stop();
        w.into_iter().for_each(|w| w.join().unwrap());
        got
    }

    struct Keyed(Arc<Armed>, u16, usize);
    impl Machine for Keyed {
        type Slot = ();
        fn armed(&self) -> &Arc<Armed> {
            &self.0
        }
        fn key(&self) -> u16 {
            self.1
        }
        fn wake(self: &Arc<Self>, _: &Sched<Self>) {}
    }
    fn keyed(key: u16, id: usize) -> Arc<Keyed> {
        Arc::new(Keyed(Arc::default(), key, id))
    }

    /// A machine of another key does not wait for all of the many of the busy keys: with `n` keys that have ready machines when
    /// it comes, at most `n` machines run before it, although each that ran is ready again at once. The control is the same
    /// machines first come first served, which must show the wait.
    #[test]
    fn a_machine_of_another_key_waits_for_one_turn_of_each_busy_key() {
        const EACH: usize = 100;
        for busy in [1u16, 2, 3, 10] {
            // The machines of the busy keys one after the other, or all of one key before the next.
            for mixed in [true, false] {
                let ready = (0..EACH * busy as usize).map(|i| {
                    let key = if mixed { i % busy as usize } else { i / EACH };
                    keyed(key as u16, i)
                });
                let ready: Vec<_> = ready.chain([keyed(busy, usize::MAX)]).collect();
                let s: Sched<Keyed> = Sched::new(1, Box::new(|| ()));
                ready.iter().for_each(|m| s.enqueue(m.clone()));
                let mut n = 0;
                loop {
                    let m = take_ready(&mut lock(&s.q)).expect("the victim is ready");
                    if m.key() == busy {
                        break;
                    }
                    s.enqueue(m);
                    n += 1;
                    assert!(n <= busy as usize, "{busy} busy keys, mixed {mixed}: still waiting after {n} machines");
                }
                let mut control: VecDeque<_> = ready.into();
                let without = std::iter::from_fn(|| control.pop_front()).take_while(|m| m.key() != busy).count();
                assert_eq!(without, EACH * busy as usize, "the control found nothing");
            }
        }
    }

    /// Whatever comes and goes in between, each machine that became ready runs exactly once, those of one key in the order in
    /// which they came, and nothing is left behind.
    #[test]
    fn each_ready_machine_runs_once() {
        let s: Sched<Keyed> = Sched::new(1, Box::new(|| ()));
        let (mut made, mut ran) = (0, Vec::new());
        let mut x = 1u64;
        for _ in 0..10_000 {
            x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            if (x >> 33).is_multiple_of(2) {
                s.enqueue(keyed(((x >> 40) % 5) as u16, made));
                made += 1;
            } else {
                ran.extend(take_ready(&mut lock(&s.q)));
            }
            assert_eq!(lock(&s.q).ready.len, made - ran.len());
        }
        ran.extend(std::iter::from_fn(|| take_ready(&mut lock(&s.q))));
        for key in 0..5 {
            let ids: Vec<usize> = ran.iter().filter(|m| m.key() == key).map(|m| m.2).collect();
            assert!(ids.windows(2).all(|w| w[0] < w[1]), "key {key} out of order");
        }
        let mut ids: Vec<usize> = ran.iter().map(|m| m.2).collect();
        ids.sort_unstable();
        assert_eq!(ids, (0..made).collect::<Vec<_>>());
        let q = lock(&s.q);
        assert!(q.ready.len == 0 && q.ready.of_key.is_empty() && q.ready.turns.is_empty());
    }
}
