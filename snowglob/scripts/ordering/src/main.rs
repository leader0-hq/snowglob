//! Do snowglob's shared-memory protocols rely on x86's strong memory ordering? qemu on an x86-64 host cannot show that, because
//! the host never reorders what an arm64 processor may. This runs each protocol through the interleavings and reorderings the C11
//! model allows (with the stated preemption bound for the larger models), and checks that weaker orderings are caught:
//! * slab.rs: `incref`, `unique` before writing in place, `decref`, reuse through the shared free list;
//! * cold.rs: a page read in by one thread (`warm`, then `forget`) and looked at by another through `is`, the fast way that skips
//!   the bit once no page is cold;
//! * watchdog.rs: an offset stored before the bit of its CPU (`measure`), and read after it (`known`, `table`); and that the host is
//!   skewed (`SKEWED`), stored before such a bit and read after the bits (`Go::load` in native.rs: `table`, then `mode`);
//! * the clock page between `Go::load`, which writes the mode and the offset, then the bit with Release, and the guest's reader in
//!   crates/crystal/src/vdso/amd64.c, which reads the mode, the bit and the offset, then the mode again. Its loads are amd64's, each
//!   of which acquires;
//! * the same page with two lanes writing it at once, one with an older table than the other (`Go::load` runs without the
//!   machine's lock): what decides how the guest reads may only grow;
//! * smp.rs: the machine's lock with its sleep and wake; `Bell`; and `freeze`, which has two CPUs park, and `thaw`;
//! * base-sched's sched.rs: a waiter joining the line for a slot while its owner returns it, with both SeqCst fences; and the idle
//!   worker that spins or dozes and is claimed by whoever brings work;
//! * watchdog.rs and native.rs: `kick`, `act` and `over` across two turns with the same end; and `ASLEEP`, by which a lane wakes the
//!   watchdog.
//!
//! Loom has no futex: `Futex` stands for it. Not in here: pages shared with guests, what the kernel does with a signal or a
//! descriptor, timeouts, the crew and the alarms, several slots, the scheduler's timers and the spinner's budget.
//! Keep the orderings here equal to those in the sources; scripts/ordering.sh compares them.
use loom::cell::UnsafeCell;
use loom::sync::atomic::{fence, AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicU64, AtomicUsize, Ordering, Ordering::*};
use loom::sync::{Arc, Condvar, Mutex};
use loom::thread;

#[derive(Clone, Copy)]
struct Orders {
    init: Ordering,
    incref: Ordering,
    unique: Ordering,
    decref: Ordering,
}
impl Orders {
    const SLAB: Orders = Orders { init: Relaxed, incref: Relaxed, unique: Acquire, decref: AcqRel };
}

struct Slab {
    o: Orders,
    rc: AtomicU32,
    data: UnsafeCell<u64>,
    free: Mutex<Vec<u32>>,
}
// SAFETY: that is what the model checks; loom reports any unsynchronised access to `data`.
unsafe impl Sync for Slab {}
unsafe impl Send for Slab {}
impl Slab {
    fn new(o: Orders, refs: u32) -> Arc<Slab> {
        Arc::new(Slab { o, rc: AtomicU32::new(refs), data: UnsafeCell::new(1), free: Mutex::new(vec![]) })
    }
    fn unique(&self) -> bool {
        self.rc.load(self.o.unique) == 1
    }
    fn read(&self) -> u64 {
        // SAFETY: checked by loom.
        self.data.with(|p| unsafe { *p })
    }
    fn write(&self, v: u64) {
        // SAFETY: checked by loom.
        self.data.with_mut(|p| unsafe { *p = v })
    }
    /// `make_mut`: write in place if nobody else holds the cell. Dropping ends the reference.
    fn write_if_unique(&self) {
        if self.unique() {
            self.write(2);
        }
    }
    fn release(&self) {
        if self.unique() || self.rc.fetch_sub(1, self.o.decref) == 1 {
            self.write(0); // the owner may do anything: free lists of maps drop their children here
            self.free.lock().unwrap().push(0);
        }
    }
    fn reuse(&self) {
        if self.free.lock().unwrap().pop().is_some() {
            self.rc.store(1, self.o.init);
            self.write(3);
        }
    }
}

/// Two owners read; each then tries to write in place, and gives its reference up.
fn two_owners(o: Orders) {
    let s = Slab::new(o, 2);
    let t = {
        let s = s.clone();
        thread::spawn(move || {
            s.read();
            s.write_if_unique();
            s.release();
        })
    };
    s.read();
    s.write_if_unique();
    s.release();
    t.join().unwrap();
}
/// A clone is made and dropped on one thread while the other drops its own and a third reuses the cell.
fn clone_and_reuse(o: Orders) {
    let s = Slab::new(o, 2);
    let a = {
        let s = s.clone();
        thread::spawn(move || {
            s.rc.fetch_add(1, s.o.incref);
            s.read();
            s.release();
            s.read();
            s.release();
        })
    };
    let b = {
        let s = s.clone();
        thread::spawn(move || s.reuse())
    };
    s.read();
    s.release();
    a.join().unwrap();
    b.join().unwrap();
}

/// cold.rs: how many pages are cold, and one bit for the page.
#[derive(Clone, Copy)]
struct Cold {
    /// `COLD` in `is`.
    look: Ordering,
    /// `COLD` in `forget`.
    count_off: Ordering,
}
impl Cold {
    const COLD_RS: Cold = Cold { look: Acquire, count_off: Release };
}
/// One thread reads the last cold page in; another, which holds the same frame, looks at it and reads it if it is not cold.
fn last_cold_page(o: Cold) {
    struct Page {
        cold: AtomicUsize,
        bit: AtomicU64,
        bytes: UnsafeCell<u64>,
    }
    // SAFETY: that is what the model checks; loom reports any unsynchronised access to `bytes`.
    unsafe impl Sync for Page {}
    unsafe impl Send for Page {}
    let p = Arc::new(Page { cold: AtomicUsize::new(1), bit: AtomicU64::new(1), bytes: UnsafeCell::new(0) });
    let t = {
        let p = p.clone();
        thread::spawn(move || {
            // `warm`: the contents, then `forget`.
            // SAFETY: checked by loom.
            p.bytes.with_mut(|b| unsafe { *b = 7 });
            p.bit.fetch_and(!1, Release);
            p.cold.fetch_sub(1, o.count_off);
        })
    };
    // `is`; if cold, `warm` would take the locks, which the model leaves out.
    if !(p.cold.load(o.look) != 0 && p.bit.load(Acquire) & 1 != 0) {
        // SAFETY: checked by loom.
        assert_eq!(p.bytes.with(|b| unsafe { *b }), 7, "a page that is no longer cold is read before its contents");
    }
    t.join().unwrap();
}

/// watchdog.rs: the bit of a measured CPU and its offset.
#[derive(Clone, Copy)]
struct Table {
    /// `KNOWN` in `measure`.
    set: Ordering,
    /// `KNOWN` in `known` and `table`.
    look: Ordering,
}
impl Table {
    const WATCHDOG_RS: Table = Table { set: Release, look: Acquire };
}
/// One thread measures a CPU; another reads its offset once it finds the bit.
fn offset_after_bit(o: Table) {
    let known = Arc::new(AtomicU64::new(0));
    let off = Arc::new(AtomicI64::new(0));
    let t = {
        let (known, off) = (known.clone(), off.clone());
        thread::spawn(move || {
            off.store(-5, Relaxed);
            known.fetch_or(1, o.set);
        })
    };
    if known.load(o.look) & 1 != 0 {
        assert_eq!(off.load(Relaxed), -5, "a CPU is measured but its offset is not there");
    }
    t.join().unwrap();
}

/// watchdog.rs and native.rs: in which order `measure` stores `SKEWED` and the bit of a CPU with an offset, and in which order
/// `Go::load` reads them.
#[derive(Clone, Copy)]
struct Skew {
    /// `measure` stores `SKEWED` before the bit.
    skewed_first: bool,
    /// `Go::load` reads the bits (`table`) before `SKEWED` (`mode`).
    table_first: bool,
}
impl Skew {
    const WATCHDOG_RS: Skew = Skew { skewed_first: true, table_first: true };
}
/// A CPU whose counter is behind joins the mask and is measured while a lane writes the clock page: a page with its bit and offset
/// must say mode 2, which takes the offset off. With mode 1 the guest takes the counter as it is, and its clock goes back later.
fn mode_with_offset(o: Skew) {
    let (known, off, skewed) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicI64::new(0)), Arc::new(AtomicBool::new(false)));
    let t = {
        let (known, off, skewed) = (known.clone(), off.clone(), skewed.clone());
        thread::spawn(move || {
            off.store(-5, Relaxed);
            if o.skewed_first {
                skewed.store(true, Relaxed);
            }
            known.fetch_or(1, Release);
            if !o.skewed_first {
                skewed.store(true, Relaxed);
            }
        })
    };
    let (bits, mode2) = if o.table_first {
        let bits = known.load(Acquire);
        (bits, skewed.load(Relaxed))
    } else {
        let mode2 = skewed.load(Relaxed);
        (known.load(Acquire), mode2)
    };
    if bits & 1 != 0 && off.load(Relaxed) != 0 {
        assert!(mode2, "mode 1 with a non-zero offset");
    }
    t.join().unwrap();
}

/// The clock page: whether `Go::load` sets the bit with Release after the mode and offset, and whether the guest reads the bit inside
/// its loop, before it reads the mode again, or after the loop, as it did.
#[derive(Clone, Copy)]
struct Page {
    release: bool,
    bit_in_loop: bool,
}
impl Page {
    const NOW: Page = Page { release: true, bit_in_loop: true };
}
/// A lane writes mode 2 and the bit of a CPU with an offset while a guest on another lane reads the clock: it must not take the new
/// bit with mode 1.
fn guest_reads_the_page(o: Page) {
    let (mode, bit, off) = (Arc::new(AtomicU64::new(1)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicI64::new(0)));
    let t = {
        let (mode, bit, off) = (mode.clone(), bit.clone(), off.clone());
        thread::spawn(move || {
            // In `Go::load`: amd64 would keep these in order, arm64 only with the Release.
            mode.fetch_max(2, Relaxed);
            off.store(-5, Relaxed);
            bit.fetch_or(1, if o.release { Release } else { Relaxed });
        })
    };
    let read_bit = || {
        let b = bit.load(Acquire);
        (b, if b != 0 { off.load(Acquire) } else { 0 })
    };
    let (m, (b, v)) = loop {
        let m = mode.load(Acquire);
        let bv = if o.bit_in_loop { Some(read_bit()) } else { None };
        // `*m!=CTL[3]`: read again if the mode changed.
        if mode.load(Acquire) == m {
            break (m, bv.unwrap_or_else(read_bit));
        }
    };
    if b != 0 && v != 0 {
        assert_eq!(m, 2, "the guest took a new bit with the old mode");
    }
    t.join().unwrap();
}

/// One lane's `Go::load` of the clock page, with the table and mode it read: the words as plain stores, as before, or only growing.
fn write_page(p: &[Arc<AtomicU64>; 3], off: &AtomicI64, (n, bits, mode, offset): (u64, u64, u64, i64), grow: bool) {
    let [p_mode, p_bits, p_num] = p;
    if grow {
        p_mode.fetch_max(mode, Relaxed);
        if p_num.load(Relaxed) < n {
            if bits & 1 != 0 {
                off.store(offset, Relaxed);
            }
            p_bits.fetch_or(bits, Release);
            p_num.fetch_max(n, Relaxed);
        }
    } else {
        p_mode.store(mode, Relaxed);
        if p_num.load(Relaxed) != n {
            off.store(offset, Relaxed);
            loom::sync::atomic::fence(Release);
            p_bits.store(bits, Relaxed);
            p_num.store(n, Relaxed);
        }
    }
}
/// Two lanes write lane 0's page at once: one read the table before a CPU with an offset was measured (number 1, mode 1), the other
/// after (number 2, mode 2, its bit and offset). A guest reads as vdso/amd64.c does. It must never take the bit with mode 1.
fn two_writers(grow: bool) {
    // As the page was after an earlier load with the old table.
    let p = [Arc::new(AtomicU64::new(1)), Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0))];
    let off = Arc::new(AtomicI64::new(0));
    let lane = |t: (u64, u64, u64, i64)| {
        let (p, off) = (p.clone(), off.clone());
        thread::spawn(move || write_page(&p, &off, t, grow))
    };
    let (old, new) = (lane((1, 0, 1, 0)), lane((2, 1, 2, -5)));
    let [mode, bit, _] = &p;
    let (m, b, v) = loop {
        let m = mode.load(Acquire);
        let b = bit.load(Acquire);
        let v = if b & 1 != 0 { off.load(Acquire) } else { 0 };
        if mode.load(Acquire) == m {
            break (m, b, v);
        }
    };
    if b & 1 != 0 && v != 0 {
        assert_eq!(m, 2, "two writers: new bit with the old mode");
    }
    old.join().unwrap();
    new.join().unwrap();
}

/// A futex as the kernel keeps it: whether the word still has the expected value is looked at, and the sleep begun, under a lock that
/// the wake takes too. There are no timeouts here: where the source has one, it must not be what saves a lost wake.
struct Futex {
    queue: Mutex<()>,
    woken: Condvar,
}
impl Futex {
    fn new() -> Futex {
        Futex { queue: Mutex::new(()), woken: Condvar::new() }
    }
    fn wait(&self, word: &AtomicU32, val: u32) {
        let q = self.queue.lock().unwrap();
        if word.load(Relaxed) == val {
            drop(self.woken.wait(q).unwrap());
        }
    }
    fn wake(&self, all: bool) {
        let _q = self.queue.lock().unwrap();
        if all {
            self.woken.notify_all();
        } else {
            self.woken.notify_one();
        }
    }
}

/// flurry/src/smp.rs: the machine's lock around `st`, with its sleep: 0 free, 1 held, 2 held and somebody may sleep.
#[derive(Clone, Copy)]
struct LockRules {
    fast: Ordering,
    spin: Ordering,
    swap: Ordering,
    release: Ordering,
    /// What a thread that is about to sleep leaves in the word, and what `unlock` must find there to wake one.
    contended: u32,
    wakes_on: u32,
}
impl LockRules {
    const NOW: LockRules = LockRules { fast: Acquire, spin: Acquire, swap: Acquire, release: Release, contended: 2, wakes_on: 2 };
}
struct MachineLock {
    o: LockRules,
    word: AtomicU32,
    futex: Futex,
    st: UnsafeCell<u64>,
}
// SAFETY: `st` is accessed only while `word` says that this thread owns the machine lock; loom checks that premise.
unsafe impl Sync for MachineLock {}
unsafe impl Send for MachineLock {}
impl MachineLock {
    fn lock(&self) {
        if self.word.compare_exchange(0, 1, self.o.fast, Relaxed).is_ok() {
            return;
        }
        // `lock_slow`, with one turn of its spin.
        if self.word.load(Relaxed) == 0 && self.word.compare_exchange(0, 1, self.o.spin, Relaxed).is_ok() {
            return;
        }
        while self.word.swap(self.o.contended, self.o.swap) != 0 {
            self.futex.wait(&self.word, self.o.contended);
        }
    }
    fn unlock(&self) {
        if self.word.swap(0, self.o.release) == self.o.wakes_on {
            self.futex.wake(false);
        }
    }
    fn count(&self) {
        self.lock();
        // SAFETY: under the lock; checked by loom.
        self.st.with_mut(|p| unsafe { *p += 1 });
        self.unlock();
    }
}
fn machine_lock(o: LockRules) {
    let m = Arc::new(MachineLock { o, word: AtomicU32::new(0), futex: Futex::new(), st: UnsafeCell::new(0) });
    let others: Vec<_> = (0..2)
        .map(|_| {
            let m = m.clone();
            thread::spawn(move || m.count())
        })
        .collect();
    m.count();
    others.into_iter().for_each(|t| t.join().unwrap());
    // SAFETY: nobody else is left; checked by loom.
    assert_eq!(m.st.with(|p| unsafe { *p }), 3, "a turn with the machine was lost");
}

/// `Bell` in smp.rs: counts wake-ups, and sleeps only while the count is the one seen before looking.
#[derive(Clone, Copy)]
struct BellOrders {
    ring: Ordering,
    now: Ordering,
}
impl BellOrders {
    const NOW: BellOrders = BellOrders { ring: Release, now: Acquire };
}
struct Bell {
    o: BellOrders,
    ticks: AtomicU32,
    futex: Futex,
}
impl Bell {
    fn new(o: BellOrders) -> Bell {
        Bell { o, ticks: AtomicU32::new(0), futex: Futex::new() }
    }
    fn now(&self) -> u32 {
        self.ticks.load(self.o.now)
    }
    fn wait(&self, seen: u32) {
        self.futex.wait(&self.ticks, seen);
    }
    fn ring(&self) {
        self.ticks.fetch_add(1, self.o.ring);
        self.futex.wake(true);
    }
}
struct Rung {
    bell: Bell,
    news: UnsafeCell<u64>,
}
// SAFETY: `news` is written before the ring and read only once the count has moved; loom checks that premise.
unsafe impl Sync for Rung {}
unsafe impl Send for Rung {}
fn bell_wakeup(o: BellOrders) {
    let b = Arc::new(Rung { bell: Bell::new(o), news: UnsafeCell::new(0) });
    let t = {
        let b = b.clone();
        thread::spawn(move || {
            // SAFETY: checked by loom.
            b.news.with_mut(|p| unsafe { *p = 7 });
            b.bell.ring();
        })
    };
    while b.bell.now() == 0 {
        b.bell.wait(0);
    }
    // SAFETY: checked by loom.
    assert_eq!(b.news.with(|p| unsafe { *p }), 7, "a CPU woke before the state it was rung for");
    t.join().unwrap();
}

/// smp.rs: `freeze` asks two CPUs to park, waits until both have, and has the machine for itself until `thaw`. A CPU looks at its
/// bell, then under the lock at what to do, and sleeps only if the bell has not rung since. The machine's lock has a model of its
/// own, so here it is Loom's mutex. A CPU that leaves its thread (`away`, `queued`) is not in here.
#[derive(Clone, Copy)]
struct ParkRules {
    /// How many CPUs must have parked.
    all: u32,
    /// `freeze` and `vcpu` look at the bell before they look at the machine.
    host_seen_first: bool,
    cpu_seen_first: bool,
    /// Who rings: `freeze` and `thaw` the CPUs, a CPU that parks the host.
    freeze_rings: bool,
    thaw_rings: bool,
    cpu_rings: bool,
}
impl ParkRules {
    const NOW: ParkRules =
        ParkRules { all: 2, host_seen_first: true, cpu_seen_first: true, freeze_rings: true, thaw_rings: true, cpu_rings: true };
}
#[derive(Default)]
struct Parking {
    park: bool,
    parked: u32,
    quit: bool,
}
struct Parked {
    st: Mutex<Parking>,
    host: Bell,
    bells: [Bell; 2],
}
fn machine_parking(r: ParkRules) {
    let m = Arc::new(Parked {
        st: Mutex::new(Parking::default()),
        host: Bell::new(BellOrders::NOW),
        bells: std::array::from_fn(|_| Bell::new(BellOrders::NOW)),
    });
    let cpus: Vec<_> = (0..2)
        .map(|i| {
            let m = m.clone();
            thread::spawn(move || loop {
                let mut seen = m.bells[i].now();
                let mut st = m.st.lock().unwrap();
                if st.quit {
                    return;
                }
                if st.park {
                    st.parked |= 1 << i;
                    if r.cpu_rings {
                        m.host.ring();
                    }
                }
                drop(st);
                if !r.cpu_seen_first {
                    seen = m.bells[i].now();
                }
                // `Next::Park`, or `Next::Idle` where there is nothing to do.
                m.bells[i].wait(seen);
            })
        })
        .collect();
    // `freeze`.
    m.st.lock().unwrap().park = true;
    if r.freeze_rings {
        m.bells.iter().for_each(Bell::ring);
    }
    loop {
        let mut seen = m.host.now();
        let n = m.st.lock().unwrap().parked;
        if n.count_ones() >= r.all {
            break;
        }
        if !r.host_seen_first {
            seen = m.host.now();
        }
        m.host.wait(seen);
    }
    assert_eq!(m.st.lock().unwrap().parked, 0b11, "the machine was handed back before every CPU parked");
    // `thaw`; the CPUs find the end of the machine as their next work.
    *m.st.lock().unwrap() = Parking { park: false, parked: 0, quit: true };
    if r.thaw_rings {
        m.bells.iter().for_each(Bell::ring);
    }
    cpus.into_iter().for_each(|t| t.join().unwrap());
}

/// base-sched's sched.rs: a slot is returned while another thread is joining the line for it. The two SeqCst fences are the
/// store-buffering barrier between the waiter's count and its last try_lock, and between the giver's unlock and its look at
/// that count. Loom's condvar supplies the same atomic sleep-and-release of `line` as the real one.
#[derive(Clone, Copy)]
struct SlotRules {
    wait_fence: bool,
    drop_fence: bool,
    /// The giver takes the line's lock before it notifies: then the waiter sleeps already, or has yet to try.
    through_line: bool,
}
impl SlotRules {
    const NOW: SlotRules = SlotRules { wait_fence: true, drop_fence: true, through_line: true };
}
struct Slot {
    free: AtomicBool,
    line: Mutex<()>,
    freed: Condvar,
    waiting: AtomicUsize,
}
fn take_slot(s: &Slot) -> bool {
    s.free.compare_exchange(true, false, Acquire, Relaxed).is_ok()
}
fn slot_handoff(o: SlotRules) {
    let s = Arc::new(Slot { free: AtomicBool::new(false), line: Mutex::new(()), freed: Condvar::new(), waiting: AtomicUsize::new(0) });
    let waiter = {
        let s = s.clone();
        thread::spawn(move || {
            // The fast path in `slot`, before the line is taken. The slot starts held, so it fails in the interesting runs.
            if s.waiting.load(Relaxed) == 0 && take_slot(&s) {
                return;
            }
            let mut line = s.line.lock().unwrap();
            s.waiting.fetch_add(1, Relaxed);
            if o.wait_fence {
                fence(SeqCst);
            }
            loop {
                if take_slot(&s) {
                    break;
                }
                line = s.freed.wait(line).unwrap();
            }
            s.waiting.fetch_sub(1, Relaxed);
            drop(line);
        })
    };
    // `SlotGuard::drop`: release the slot first, then look for a waiter and notify it.
    s.free.store(true, Release);
    if o.drop_fence {
        fence(SeqCst);
    }
    if s.waiting.load(Relaxed) > 0 {
        if o.through_line {
            drop(s.line.lock().unwrap());
        }
        s.freed.notify_one();
    }
    waiter.join().unwrap();
}

/// base-sched's sched.rs: a worker without work that stays awake (`SPIN`) or dozes (`DOZE`), and whoever queues work and claims it
/// (`CLAIMED`) instead of waking a sleeper. The queue's lock orders what is in the queue, so the claims themselves need no more than
/// being atomic, and the controls are steps of the protocol, not orderings. There are no timeouts: a doze lasts until it is ended.
#[derive(Clone, Copy)]
struct IdleRules {
    /// The spinner dozes; without it, it is no longer warm after one look and goes to sleep.
    doze: bool,
    /// It looks at the queue again after the spin.
    look_again: bool,
    /// It says who it is before `DOZE`.
    named_first: bool,
    /// Whoever claims a dozing worker wakes it.
    unpark: bool,
    /// Work is given by a compare-and-swap, not by a look.
    claim: bool,
}
impl IdleRules {
    const NOW: IdleRules = IdleRules { doze: true, look_again: true, named_first: true, unpark: true, claim: true };
}
const IDLE: u32 = 0;
const SPIN: u32 = 1;
const CLAIMED: u32 = 2;
const DOZE: u32 = 3;
struct Workers {
    r: IdleRules,
    /// How many machines are ready.
    q: Mutex<u32>,
    cv: Condvar,
    spin: AtomicU32,
    dozer: Mutex<Option<thread::Thread>>,
    /// How many have been taken: a machine holds its worker until all have.
    taken: Mutex<u32>,
    all: Condvar,
}
impl Workers {
    fn claim(&self, from: u32) -> bool {
        if self.r.claim {
            self.spin.compare_exchange(from, CLAIMED, SeqCst, Relaxed).is_ok()
        } else {
            self.spin.load(SeqCst) == from
        }
    }
    fn enqueue(&self) {
        *self.q.lock().unwrap() += 1;
        // `wake_one`.
        if self.claim(SPIN) {
            return;
        }
        if self.claim(DOZE) {
            if self.r.unpark {
                self.dozer.lock().unwrap().iter().for_each(|t| t.unpark());
            }
            return;
        }
        self.cv.notify_one();
    }
    fn spin(&self) {
        while self.r.doze && self.spin.load(Relaxed) == SPIN {
            if self.r.named_first {
                *self.dozer.lock().unwrap() = Some(thread::current());
            }
            if self.spin.compare_exchange(SPIN, DOZE, SeqCst, Relaxed).is_err() {
                break;
            }
            if !self.r.named_first {
                *self.dozer.lock().unwrap() = Some(thread::current());
            }
            thread::park();
            if self.spin.compare_exchange(DOZE, SPIN, SeqCst, Relaxed).is_err() {
                break;
            }
        }
        self.spin.store(IDLE, SeqCst);
    }
    /// `next`, and then the machine runs until `machines` of them have been taken.
    fn work(&self, machines: u32) {
        let mut q = self.q.lock().unwrap();
        let mut warm = true;
        while *q == 0 {
            if warm && self.spin.compare_exchange(IDLE, SPIN, SeqCst, Relaxed).is_ok() {
                drop(q);
                self.spin();
                warm = self.r.doze;
                q = self.q.lock().unwrap();
                if self.r.look_again {
                    continue;
                }
            }
            q = self.cv.wait(q).unwrap();
        }
        *q -= 1;
        drop(q);
        let mut n = self.taken.lock().unwrap();
        *n += 1;
        self.all.notify_all();
        while *n < machines {
            n = self.all.wait(n).unwrap();
        }
    }
}
/// As many machines as workers come one after the other: each must get a worker, although the others hold theirs.
fn idle_worker(r: IdleRules, workers: u32) {
    let s = Arc::new(Workers {
        r,
        q: Mutex::new(0),
        cv: Condvar::new(),
        spin: AtomicU32::new(IDLE),
        dozer: Mutex::new(None),
        taken: Mutex::new(0),
        all: Condvar::new(),
    });
    let w: Vec<_> = (0..workers)
        .map(|_| {
            let s = s.clone();
            thread::spawn(move || s.work(workers))
        })
        .collect();
    (0..workers).for_each(|_| s.enqueue());
    w.into_iter().for_each(|t| t.join().unwrap());
}

/// flurry/src/watchdog.rs: `kick` claims an `end` with `act`, and the lane's `over` cannot finish while that claim is
/// ACTING. Two turns have the same end and different bells, so reading the bell before `act` can ring the previous turn.
#[derive(Clone, Copy)]
struct TurnRules {
    act: Ordering,
    act_store: Ordering,
    over: Ordering,
    /// `over` leaves a turn alone that the watchdog holds.
    waits: bool,
    /// `kick` reads the bell before `act`.
    early: bool,
}
impl TurnRules {
    const NOW: TurnRules = TurnRules { act: SeqCst, act_store: SeqCst, over: AcqRel, waits: true, early: false };
}
struct WatchTurn {
    o: TurnRules,
    end: AtomicU64,
    bell: AtomicI32,
    /// What the numbers of the turn stand for: the lane changes it between two turns, the watchdog uses it while it holds one.
    state: UnsafeCell<i32>,
}
// SAFETY: `state` is the lane's, and the watchdog's only between its claim and its closing store; loom checks that premise.
unsafe impl Sync for WatchTurn {}
unsafe impl Send for WatchTurn {}
const ACTING: u64 = u64::MAX - 1;
impl WatchTurn {
    fn act(&self, end: u64, next: u64, f: impl FnOnce()) {
        if self.end.compare_exchange(end, ACTING, self.o.act, Relaxed).is_ok() {
            f();
            self.end.store(next, self.o.act_store);
        }
    }
    fn over(&self) {
        loop {
            let end = self.end.load(Relaxed);
            if (end != ACTING || !self.o.waits) && self.end.compare_exchange_weak(end, u64::MAX, self.o.over, Relaxed).is_ok() {
                return;
            }
            if end == ACTING {
                thread::yield_now();
            }
        }
    }
    fn kick(&self, now: u64) {
        let end = self.end.load(SeqCst);
        let seen = self.o.early.then(|| self.bell.load(Acquire));
        // No yield here, where the real test has its pause: Loom then lets the lane go first, and the watchdog never acts in the
        // first of the two turns.
        if now > end && self.bell.load(Acquire) >= 0 {
            self.act(end, now + 1_000_000, || {
                let bell = seen.unwrap_or_else(|| self.bell.load(Acquire));
                // SAFETY: checked by loom.
                let state = self.state.with(|p| unsafe { *p });
                assert_eq!(bell, state, "the watchdog rang the bell of another turn");
            });
        }
    }
    fn run_turn(&self, bell: i32) {
        // SAFETY: between two turns; checked by loom.
        self.state.with_mut(|p| unsafe { *p = bell });
        self.bell.store(bell, Relaxed);
        self.end.store(5, SeqCst);
        self.over();
    }
}
fn watchdog_turn(o: TurnRules) {
    let t = Arc::new(WatchTurn { o, end: AtomicU64::new(u64::MAX), bell: AtomicI32::new(-1), state: UnsafeCell::new(-1) });
    let dog = {
        let t = t.clone();
        thread::spawn(move || t.kick(10))
    };
    t.run_turn(100);
    t.run_turn(101);
    dog.join().unwrap();
    assert_eq!(t.end.load(SeqCst), u64::MAX, "a turn that is over was left claimed");
}

/// watchdog.rs and native.rs: the watchdog says that it sleeps, then looks for a turn; the lane stores its turn, then looks whether the
/// watchdog sleeps. One of them must see the other.
#[derive(Clone, Copy)]
struct SleepRules {
    asleep_store: Ordering,
    watch_end: Ordering,
    lane_end: Ordering,
    asleep_load: Ordering,
    /// The lane takes `ASLEEP` back before it wakes: the watchdog may not sleep yet, and must then find another value.
    clears: bool,
}
impl SleepRules {
    const NOW: SleepRules = SleepRules { asleep_store: SeqCst, watch_end: SeqCst, lane_end: SeqCst, asleep_load: SeqCst, clears: true };
}
/// Loom 0.7 treats SeqCst accesses as AcqRel, so the order of a SeqCst store before a SeqCst load is a fence here. Only if both are:
/// C11 promises nothing for a pair of which one is weaker.
fn store_then_load(store: Ordering, load: Ordering) {
    if store == SeqCst && load == SeqCst {
        fence(SeqCst);
    }
}
fn watchdog_sleep(o: SleepRules) {
    let s = Arc::new((AtomicU64::new(u64::MAX), AtomicU32::new(0), Futex::new()));
    let dog = {
        let s = s.clone();
        thread::spawn(move || {
            let (end, asleep, futex) = &*s;
            asleep.store(1, o.asleep_store);
            store_then_load(o.asleep_store, o.watch_end);
            if end.load(o.watch_end) == u64::MAX {
                futex.wait(asleep, 1);
            }
            asleep.store(0, SeqCst);
        })
    };
    // `Go::run`.
    let (end, asleep, futex) = &*s;
    end.store(5, o.lane_end);
    store_then_load(o.lane_end, o.asleep_load);
    if asleep.load(o.asleep_load) == 1 {
        if o.clears {
            asleep.store(0, SeqCst);
        }
        futex.wake(false);
    }
    dog.join().unwrap();
}

fn main() {
    /// Each model with the orderings of the source, and with each weaker one that it must catch, and the word it is caught by.
    type Run = Box<dyn Fn()>;
    let variants: Vec<(&str, Run, &str)> = vec![
        ("slab.rs", Box::new(|| run_slab(Orders::SLAB)), ""),
        ("slab: relaxed uniqueness check", Box::new(|| run_slab(Orders { unique: Relaxed, ..Orders::SLAB })), "Causality violation"),
        ("slab: relaxed release", Box::new(|| run_slab(Orders { decref: Relaxed, ..Orders::SLAB })), "Causality violation"),
        ("cold.rs", Box::new(|| loom::model(|| last_cold_page(Cold::COLD_RS))), ""),
        (
            "cold: relaxed look at the count",
            Box::new(|| loom::model(|| last_cold_page(Cold { look: Relaxed, ..Cold::COLD_RS }))),
            "Causality violation",
        ),
        (
            "cold: relaxed count off",
            Box::new(|| loom::model(|| last_cold_page(Cold { count_off: Relaxed, ..Cold::COLD_RS }))),
            "Causality violation",
        ),
        ("watchdog.rs", Box::new(|| loom::model(|| offset_after_bit(Table::WATCHDOG_RS))), ""),
        (
            "table: relaxed bit",
            Box::new(|| loom::model(|| offset_after_bit(Table { set: Relaxed, ..Table::WATCHDOG_RS }))),
            "its offset is not there",
        ),
        (
            "table: relaxed look",
            Box::new(|| loom::model(|| offset_after_bit(Table { look: Relaxed, ..Table::WATCHDOG_RS }))),
            "its offset is not there",
        ),
        ("native.rs: table, then mode", Box::new(|| loom::model(|| mode_with_offset(Skew::WATCHDOG_RS))), ""),
        (
            "mode: skewed after the bit, as before",
            Box::new(|| loom::model(|| mode_with_offset(Skew { skewed_first: false, table_first: false }))),
            "mode 1 with a non-zero offset",
        ),
        (
            "mode: skewed after the bit",
            Box::new(|| loom::model(|| mode_with_offset(Skew { skewed_first: false, ..Skew::WATCHDOG_RS }))),
            "mode 1 with a non-zero offset",
        ),
        (
            "mode: mode before the table",
            Box::new(|| loom::model(|| mode_with_offset(Skew { table_first: false, ..Skew::WATCHDOG_RS }))),
            "mode 1 with a non-zero offset",
        ),
        ("vdso/amd64.c: the bit inside the loop", Box::new(|| loom::model(|| guest_reads_the_page(Page::NOW))), ""),
        (
            "page: the bit after the loop, as before",
            Box::new(|| loom::model(|| guest_reads_the_page(Page { bit_in_loop: false, ..Page::NOW }))),
            "the old mode",
        ),
        (
            "page: the bit without Release",
            Box::new(|| loom::model(|| guest_reads_the_page(Page { release: false, ..Page::NOW }))),
            "the old mode",
        ),
        ("native.rs: two lanes, the page only grows", Box::new(|| bounded(|| two_writers(true))), ""),
        ("page: two lanes with plain stores, as before", Box::new(|| bounded(|| two_writers(false))), "new bit with the old mode"),
        ("smp.rs: the machine lock", Box::new(|| bounded(|| machine_lock(LockRules::NOW))), ""),
        (
            "machine lock: relaxed first try",
            Box::new(|| bounded(|| machine_lock(LockRules { fast: Relaxed, ..LockRules::NOW }))),
            "Causality violation",
        ),
        (
            "machine lock: relaxed try while spinning",
            Box::new(|| bounded(|| machine_lock(LockRules { spin: Relaxed, ..LockRules::NOW }))),
            "Causality violation",
        ),
        (
            "machine lock: relaxed try before sleeping",
            Box::new(|| bounded(|| machine_lock(LockRules { swap: Relaxed, ..LockRules::NOW }))),
            "Causality violation",
        ),
        (
            "machine lock: relaxed release",
            Box::new(|| bounded(|| machine_lock(LockRules { release: Relaxed, ..LockRules::NOW }))),
            "Causality violation",
        ),
        (
            "machine lock: a sleeper leaves no mark",
            Box::new(|| bounded(|| machine_lock(LockRules { contended: 1, ..LockRules::NOW }))),
            "deadlock",
        ),
        (
            "machine lock: unlock wakes without a mark only",
            Box::new(|| bounded(|| machine_lock(LockRules { wakes_on: 1, ..LockRules::NOW }))),
            "deadlock",
        ),
        ("smp.rs: Bell wakes with its state", Box::new(|| loom::model(|| bell_wakeup(BellOrders::NOW))), ""),
        (
            "Bell: relaxed ring",
            Box::new(|| loom::model(|| bell_wakeup(BellOrders { ring: Relaxed, ..BellOrders::NOW }))),
            "Causality violation",
        ),
        (
            "Bell: relaxed look",
            Box::new(|| loom::model(|| bell_wakeup(BellOrders { now: Relaxed, ..BellOrders::NOW }))),
            "Causality violation",
        ),
        ("smp.rs: freeze has every CPU parked, thaw wakes them", Box::new(|| within(2, || machine_parking(ParkRules::NOW))), ""),
        (
            "parking: handed back after one CPU",
            Box::new(|| within(2, || machine_parking(ParkRules { all: 1, ..ParkRules::NOW }))),
            "before every CPU parked",
        ),
        (
            "parking: the host looks at its bell last",
            Box::new(|| within(2, || machine_parking(ParkRules { host_seen_first: false, ..ParkRules::NOW }))),
            "deadlock",
        ),
        (
            "parking: a CPU looks at its bell last",
            Box::new(|| within(2, || machine_parking(ParkRules { cpu_seen_first: false, ..ParkRules::NOW }))),
            "deadlock",
        ),
        (
            "parking: freeze rings nobody",
            Box::new(|| within(2, || machine_parking(ParkRules { freeze_rings: false, ..ParkRules::NOW }))),
            "deadlock",
        ),
        (
            "parking: thaw rings nobody",
            Box::new(|| within(2, || machine_parking(ParkRules { thaw_rings: false, ..ParkRules::NOW }))),
            "deadlock",
        ),
        (
            "parking: a parked CPU does not ring",
            Box::new(|| within(2, || machine_parking(ParkRules { cpu_rings: false, ..ParkRules::NOW }))),
            "deadlock",
        ),
        ("watchdog.rs: act, over and kick hold one turn", Box::new(|| bounded(|| watchdog_turn(TurnRules::NOW))), ""),
        (
            "watchdog: the bell read before act",
            Box::new(|| bounded(|| watchdog_turn(TurnRules { early: true, ..TurnRules::NOW }))),
            "another turn",
        ),
        (
            "watchdog: relaxed act",
            Box::new(|| bounded(|| watchdog_turn(TurnRules { act: Relaxed, ..TurnRules::NOW }))),
            "Causality violation",
        ),
        (
            "watchdog: relaxed closing store of act",
            Box::new(|| bounded(|| watchdog_turn(TurnRules { act_store: Relaxed, ..TurnRules::NOW }))),
            "Causality violation",
        ),
        (
            "watchdog: relaxed over",
            Box::new(|| bounded(|| watchdog_turn(TurnRules { over: Relaxed, ..TurnRules::NOW }))),
            "Causality violation",
        ),
        (
            "watchdog: over does not wait for act",
            Box::new(|| bounded(|| watchdog_turn(TurnRules { waits: false, ..TurnRules::NOW }))),
            "left claimed",
        ),
        ("watchdog.rs: ASLEEP cannot lose a wake", Box::new(|| loom::model(|| watchdog_sleep(SleepRules::NOW))), ""),
        (
            "ASLEEP: relaxed store of ASLEEP",
            Box::new(|| loom::model(|| watchdog_sleep(SleepRules { asleep_store: Relaxed, ..SleepRules::NOW }))),
            "deadlock",
        ),
        (
            "ASLEEP: relaxed look at the end",
            Box::new(|| loom::model(|| watchdog_sleep(SleepRules { watch_end: Relaxed, ..SleepRules::NOW }))),
            "deadlock",
        ),
        (
            "ASLEEP: relaxed store of the end",
            Box::new(|| loom::model(|| watchdog_sleep(SleepRules { lane_end: Relaxed, ..SleepRules::NOW }))),
            "deadlock",
        ),
        (
            "ASLEEP: relaxed look at ASLEEP",
            Box::new(|| loom::model(|| watchdog_sleep(SleepRules { asleep_load: Relaxed, ..SleepRules::NOW }))),
            "deadlock",
        ),
        (
            "ASLEEP: left as it is by the lane",
            Box::new(|| loom::model(|| watchdog_sleep(SleepRules { clears: false, ..SleepRules::NOW }))),
            "deadlock",
        ),
        ("sched.rs: the slot hand-off", Box::new(|| loom::model(|| slot_handoff(SlotRules::NOW))), ""),
        (
            "slot: no fence after joining the line",
            Box::new(|| loom::model(|| slot_handoff(SlotRules { wait_fence: false, ..SlotRules::NOW }))),
            "deadlock",
        ),
        (
            "slot: no fence after returning the slot",
            Box::new(|| loom::model(|| slot_handoff(SlotRules { drop_fence: false, ..SlotRules::NOW }))),
            "deadlock",
        ),
        (
            "slot: notified without the line's lock",
            Box::new(|| loom::model(|| slot_handoff(SlotRules { through_line: false, ..SlotRules::NOW }))),
            "deadlock",
        ),
        ("sched.rs: an idle worker that dozes is claimed", Box::new(|| loom::model(|| idle_worker(IdleRules::NOW, 1))), ""),
        (
            "idle worker: claimed but not woken",
            Box::new(|| loom::model(|| idle_worker(IdleRules { unpark: false, ..IdleRules::NOW }, 1))),
            "deadlock",
        ),
        (
            "idle worker: dozes before it says who it is",
            Box::new(|| loom::model(|| idle_worker(IdleRules { named_first: false, ..IdleRules::NOW }, 1))),
            "deadlock",
        ),
        (
            "sched.rs: an idle worker that cools down",
            Box::new(|| loom::model(|| idle_worker(IdleRules { doze: false, ..IdleRules::NOW }, 1))),
            "",
        ),
        (
            "idle worker: sleeps without another look",
            Box::new(|| loom::model(|| idle_worker(IdleRules { doze: false, look_again: false, ..IdleRules::NOW }, 1))),
            "deadlock",
        ),
        ("sched.rs: two machines, one idle worker", Box::new(|| bounded(|| idle_worker(IdleRules::NOW, 2))), ""),
        (
            "idle worker: a look instead of a claim",
            Box::new(|| bounded(|| idle_worker(IdleRules { claim: false, ..IdleRules::NOW }, 2))),
            "deadlock",
        ),
    ];
    // A failing model may abort, so each variant gets its own process.
    if let Some(i) = std::env::args().nth(1) {
        return (variants[i.parse::<usize>().unwrap()].1)();
    }
    for (i, (name, _, caught_by)) in variants.iter().enumerate() {
        let me = std::env::current_exe().unwrap();
        let r = std::process::Command::new(me).arg(i.to_string()).output().unwrap();
        let log = String::from_utf8_lossy(&r.stderr);
        if caught_by.is_empty() {
            assert!(r.status.success(), "{name} needs stronger memory ordering:\n{log}");
        } else {
            // The model must be able to fail, and for this reason.
            assert!(!r.status.success() && log.contains(caught_by), "the model misses a {name}: {log}");
        }
        println!("ordering: {name}: {}", if caught_by.is_empty() { "sound under the C11 memory model" } else { "caught" });
    }
}
/// Three threads with a loop between them: every interleaving with at most 3 preemptions, as loom suggests for models of this size
/// (unbounded, it did not end in ten minutes). Every reordering that the C11 model allows is still tried within them.
fn bounded(f: fn()) {
    within(3, f);
}
fn within(preemptions: usize, f: fn()) {
    let mut b = loom::model::Builder::new();
    b.preemption_bound = Some(preemptions);
    b.check(f);
}
/// Both models of slab.rs.
fn run_slab(o: Orders) {
    loom::model(move || two_owners(o));
    loom::model(move || clone_and_reuse(o));
}
