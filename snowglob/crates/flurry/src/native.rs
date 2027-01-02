//! Guest code on the bare CPU, in a confined host process, as an [`Engine`].
//!
//! The confined process's page table is used as one large TLB: `Shadow` remembers what it maps, the kernel
//! invalidates it where it would invalidate the software TLB, and faults fill it. See stub/stub.c for the other side.
#[path = "calls.rs"]
mod calls;
#[path = "enter.rs"]
mod enter;
#[path = "place.rs"]
mod place;
#[path = "procs.rs"]
mod procs;
#[path = "regs.rs"]
mod regs;
#[path = "shadow.rs"]
mod shadow;
#[path = "watchdog.rs"]
mod watchdog;
#[path = "weigh.rs"]
pub mod weigh;
use crate::*;
use calls::{Calls, Op};
use enter::Door;
use place::{abi, Pages, Place, Places};
pub use procs::*;
pub use regs::*;
pub use shadow::*;
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::AtomicU32;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::*};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;
pub use watchdog::*;
use weigh::{Account, Queue, Weight};

pub const FS: usize = 4;
pub const GS: usize = 3;
/// Where `Regs::x` keeps rax: after a stop for a call, its number.
pub(crate) const RAX: usize = 17;
/// (index in `Regs::x`, offset in ucontext)
const MAP: [(usize, usize); 17] = [
    (14, 40),
    (15, 48),
    (13, 56),
    (8, 64),
    (9, 72),
    (16, 80),
    (18, 88),
    (19, 96),
    (10, 104),
    (11, 112),
    (7, 120),
    (6, 128),
    (12, 136),
    (17, 144),
    (1, 152),
    (2, 160),
    (5, 176),
];
const UC_RIP: usize = 168;
const UC_ERR: usize = 192;
const UC_TRAP: usize = 200;
const UC_CR2: usize = 216;
const UC_FP: usize = 224;
const UC_MASK: usize = 296;

#[derive(Default, Debug)]
pub struct Stats {
    pub(crate) stops: AtomicU64,
    pub(crate) syscalls: AtomicU64,
    pub faults: AtomicU64,
    pub(crate) preempts: AtomicU64,
    pub(crate) batches: AtomicU64,
    pub(crate) ops: AtomicU64,
    pub pages: AtomicU64,
    pub stubs: AtomicU64,
    pub(crate) refused: AtomicU64,
    pub reused: AtomicU64,
    /// Pools of small mappings taken away.
    pub pools: AtomicU64,
    /// Processes prepared for a snapshot that were used.
    pub armed: AtomicU64,
    /// Confined processes that lost their mappings because there were too many.
    pub emptied: AtomicU64,
    pub(crate) ns_guest: AtomicU64,
    pub(crate) ns_map: AtomicU64,
    pub(crate) ns_fault: AtomicU64,
    pub(crate) ns_stub: AtomicU64,
    pub(crate) ns_empty: AtomicU64,
    pub(crate) kicks: AtomicU64,
    pub(crate) killed: AtomicU64,
    pub(crate) ns_ahead: AtomicU64,
    pub(crate) blind: AtomicU64,
    pub(crate) ns_begin: AtomicU64,
}
pub static STATS: Stats = Stats {
    stops: AtomicU64::new(0),
    syscalls: AtomicU64::new(0),
    faults: AtomicU64::new(0),
    preempts: AtomicU64::new(0),
    batches: AtomicU64::new(0),
    ops: AtomicU64::new(0),
    pages: AtomicU64::new(0),
    stubs: AtomicU64::new(0),
    refused: AtomicU64::new(0),
    reused: AtomicU64::new(0),
    ns_guest: AtomicU64::new(0),
    ns_map: AtomicU64::new(0),
    ns_fault: AtomicU64::new(0),
    ns_stub: AtomicU64::new(0),
    pools: AtomicU64::new(0),
    armed: AtomicU64::new(0),
    emptied: AtomicU64::new(0),
    ns_empty: AtomicU64::new(0),
    kicks: AtomicU64::new(0),
    killed: AtomicU64::new(0),
    ns_ahead: AtomicU64::new(0),
    blind: AtomicU64::new(0),
    ns_begin: AtomicU64::new(0),
};
impl Stats {
    pub fn all(&self) -> [(&'static str, u64); 23] {
        let g = |a: &AtomicU64| a.load(Relaxed);
        [
            ("stops", g(&self.stops)),
            ("syscalls", g(&self.syscalls)),
            ("faults", g(&self.faults)),
            ("preempts", g(&self.preempts)),
            ("batches", g(&self.batches)),
            ("ops", g(&self.ops)),
            ("pages", g(&self.pages)),
            ("stubs", g(&self.stubs)),
            ("refused", g(&self.refused)),
            ("reused", g(&self.reused)),
            ("pools", g(&self.pools)),
            ("armed", g(&self.armed)),
            ("emptied", g(&self.emptied)),
            ("guest_us", g(&self.ns_guest) / 1000),
            ("map_us", g(&self.ns_map) / 1000),
            ("fault_us", g(&self.ns_fault) / 1000),
            ("stub_us", g(&self.ns_stub) / 1000),
            ("empty_us", g(&self.ns_empty) / 1000),
            ("kicks", g(&self.kicks)),
            ("killed", g(&self.killed)),
            ("ahead_us", g(&self.ns_ahead) / 1000),
            ("blind", g(&self.blind)),
            ("plan_us", g(&self.ns_begin) / 1000),
        ]
    }
}
pub fn add(a: &AtomicU64, n: u64) {
    a.store(a.load(Relaxed) + n, Relaxed);
}
pub(crate) static AROUND_READ: AtomicU64 = AtomicU64::new(64);
/// 1: start children of a guest fork with their parent's mappings. 2: also with the pages copied that the last one wrote.
pub static PLAN_FORK: AtomicU64 = AtomicU64::new(0);
pub static AHEAD_WRITE: AtomicU64 = AtomicU64::new(128);

/// Interrupt the lane or end the process behind this pipe (stub/stub.c, `bell`). Whether it is full makes no difference. We have no call
/// that names a process: others of our user are the kernels of other tenants.
fn ring(bell: RawFd) {
    // SAFETY: one byte that lives. Nobody reads it. If the process is gone the error is of no interest.
    unsafe { libc::write(bell, [0u8].as_ptr().cast(), 1) };
}
/// Whether this host sends the signal that `ring` needs, also when the pipe is full. For a process of its own: it takes the signal away.
pub fn rings() -> bool {
    // SAFETY: plain calls on descriptors and memory of ours.
    unsafe {
        let (mut p, mut set, none) = ([0; 2], std::mem::zeroed(), std::mem::zeroed::<libc::timespec>());
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGURG);
        let owner = [0, libc::gettid()];
        // F_SETSIG, F_SETOWN_EX, F_SETPIPE_SZ.
        if libc::sigprocmask(libc::SIG_BLOCK, &set, std::ptr::null_mut()) != 0
            || libc::pipe2(p.as_mut_ptr(), libc::O_NONBLOCK) != 0
            || libc::fcntl(p[0], 10, libc::SIGURG) != 0
            || libc::fcntl(p[0], 15, &owner) != 0
            || libc::fcntl(p[0], libc::F_SETFL, libc::O_NONBLOCK | libc::O_ASYNC) != 0
        {
            return false;
        }
        libc::fcntl(p[1], 1031, 4096);
        // The first finds it empty, the last ones full.
        [1, 1, 65536, 65536, 1].iter().all(|n| {
            libc::write(p[1], [0u8; 65536].as_ptr().cast(), *n);
            libc::sigtimedwait(&set, std::ptr::null_mut(), &none) == libc::SIGURG
        })
    }
}
/// A thread of a confined process that runs guest code.
struct Lane {
    guest: Door,
    ctl: Pages,
    /// Where the confined process sees `ctl`.
    base: u64,
    /// See `ring`.
    bell: OwnedFd,
}
pub use place::{CHECK_WIPE, UNWIPED, WIPED};
impl Lane {
    fn word(&self, at: usize) -> u64 {
        self.ctl.word(at)
    }
    fn set(&self, at: usize, v: u64) {
        self.ctl.set(at, v)
    }
    /// The signal it stopped for. The confined side may have written anything.
    fn signal(&self) -> i32 {
        i32::try_from(self.word(0)).ok().filter(|s| (1..=64).contains(s)).unwrap_or(libc::SIGILL)
    }
    /// Offset of the signal frame in the control pages, checked: the confined side may have written anything.
    fn frame(&self) -> Option<(usize, usize)> {
        self.frame_for(*FP.get().unwrap_or(&512) as usize)
    }
    /// For an extended state of `len` bytes.
    fn frame_for(&self, len: usize) -> Option<(usize, usize)> {
        let base = self.base;
        let uc = self.word(16).wrapping_sub(base) as usize;
        if uc < 4096 || uc > self.ctl.len() - 512 || !uc.is_multiple_of(8) {
            return None;
        }
        let fp = self.word(uc + UC_FP).wrapping_sub(base) as usize;
        // Not `fp + len`: that comes out small again for an address just below our pages.
        (fp >= 4096 && fp <= self.ctl.len() - len && fp.is_multiple_of(64)).then_some((uc, fp))
    }
    /// Put registers into the frame at (`uc`, `fp`), which `frame` gave.
    fn load(&self, (uc, fp): (usize, usize), regs: &Regs, pool: u64) {
        for (x, o) in MAP {
            self.set(uc + o, regs.x[x]);
        }
        self.set(uc + UC_RIP, regs.pc);
        self.set(uc + UC_MASK, 0);
        self.set(32, regs.x[FS]);
        self.set(40, regs.x[GS]);
        self.set(96, pool);
        // SAFETY: plain numbers.
        let f = unsafe { std::slice::from_raw_parts(regs.f.as_ptr().cast::<u8>(), std::mem::size_of_val(&regs.f)) };
        // Bytes 464..512 describe the host's own layout and stay.
        self.ctl.write(fp, &f[..464]);
        self.ctl.write(fp + 512, &f[512..regs.fcsr as usize]);
    }
    /// The registers in the frame, and why the guest stopped. Every word is read once.
    fn store(&self, (uc, fp): (usize, usize), regs: &mut Regs) -> Stop {
        for (x, o) in MAP {
            regs.x[x] = self.word(uc + o);
        }
        regs.pc = self.word(uc + UC_RIP);
        regs.x[FS] = self.word(32);
        regs.x[GS] = self.word(40);
        // SAFETY: plain numbers.
        let f = unsafe { std::slice::from_raw_parts_mut(regs.f.as_mut_ptr().cast::<u8>(), std::mem::size_of_val(&regs.f)) };
        self.ctl.read(fp, &mut f[..regs.fcsr as usize]);
        Stop {
            sig: self.signal(),
            code: self.word(8) as i32,
            err: self.word(uc + UC_ERR),
            trap: self.word(uc + UC_TRAP),
            cr2: self.word(uc + UC_CR2),
        }
    }
}
/// Test only, never in the product build (behind the `hostile` feature): the hostile-stub fuzzer.
///
/// A confined process can write anything into the shared control pages. Our kernel reads the signal
/// frame (`frame`), the guest registers (`store`) and writes them back (`load`) out of those pages, and
/// must never read or write a byte outside them, whatever the other side wrote. This hammers that path
/// with forged `uc`/`fp` pointers (null, unaligned, at the edge of and beyond the page, into another
/// lane, wild) and forged register/sig/fp content, seeded, for `rounds` rounds. The control page is
/// bordered by `PROT_NONE` guard pages, so any out-of-bounds touch faults at once and the process dies.
/// With `frame`'s `uc`/`fp` bounds check in place a million rounds stay inside; take that check out and
/// the guard pages catch it on the first wild pointer. Returns (accepted, rejected).
#[cfg(feature = "hostile")]
pub fn fuzz_frame(seed: u64, rounds: u64) -> (u64, u64) {
    let ctl = place::guarded();
    let size = ctl.len();
    // A lane that reads/writes the guarded page. `base` is 0, so a forged word(16) is itself the `uc` offset.
    // The Door is never touched by frame/word/set; a dummy eventfd keeps the type honest.
    let fd = unsafe { OwnedFd::from_raw_fd(libc::eventfd(0, libc::EFD_CLOEXEC)) };
    let lane = Lane { guest: Door::new(fd, None), ctl, base: 0, bell: std::fs::File::open("/dev/null").expect("/dev/null").into() };
    let fp_len = *FP.get().unwrap_or(&512) as usize;
    let mut s = seed | 1;
    let mut rnd = move || {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        s
    };
    // Pointer values worth forcing on `uc` and `fp` (offsets, since base == 0).
    let pick = |r: u64| -> u64 {
        match r % 16 {
            0 => 0,                       // null
            1 => 4096,                    // first allowed
            2 => (size - 512) as u64,     // last allowed edge
            3 => (size - 512) as u64 + 8, // just past the edge
            4 => size as u64,             // page end
            5 => size as u64 + 0x2000,    // beyond the page
            6 => 4095,                    // below, unaligned
            7 => 4097,                    // unaligned
            8 => (size * 7) as u64,       // into another lane's page
            9 => 0x7fff_ffff_ffff,        // wild
            10 => u64::MAX,               // wraps to -1
            11 => 0x4080,                 // 64-aligned, near top
            // Just below the page: with the length added it would come out small again.
            12 => (r >> 8 & 63).wrapping_mul(64).wrapping_neg(),
            _ => r & 0x7fff, // random, in or around the page
        }
    };
    let (mut acc, mut rej) = (0u64, 0u64);
    for _ in 0..rounds {
        // The hostile side writes the whole control page with anything.
        for off in (0..size).step_by(8) {
            ctl.set(off, rnd());
        }
        // Force interesting values on the uc pointer (word 16) and, where that uc is a sane in-page
        // offset, on the fp pointer the frame reads from uc + UC_FP.
        lane.set(16, pick(rnd()));
        let ug = lane.word(16) as usize;
        if let Some(e) = ug.checked_add(UC_FP + 8) {
            // Our own write must be a proper one; `frame` refuses the others before it looks further.
            if e <= size && ug.is_multiple_of(8) {
                lane.set(ug + UC_FP, pick(rnd()));
            }
        }
        // Every other control word (pool, served, in_pool, call, call_code, helper_ready, ...) the host writes or never
        // reads, so there is nothing else of the worker's to forge into a host read.
        // The one guard that must hold: frame validates uc and fp before anyone uses them.
        match lane.frame() {
            None => rej += 1,
            Some((uc, fp)) => {
                acc += 1;
                // Read the guest state exactly as `store` does, through the checked uc/fp.
                let mut sink = 0u64;
                for (_, o) in MAP {
                    sink ^= lane.word(uc + o);
                }
                sink ^= lane.word(uc + UC_RIP) ^ lane.word(uc + UC_ERR) ^ lane.word(uc + UC_TRAP) ^ lane.word(uc + UC_CR2);
                // The kernel counts with it: any other number would end the tenant's whole kernel.
                assert!((1..=64).contains(&lane.signal()), "WRONG a signal that does not exist");
                sink ^= lane.word(8) ^ lane.word(32) ^ lane.word(40);
                for b in (0..fp_len).step_by(8) {
                    sink ^= lane.word(fp + b);
                }
                std::hint::black_box(sink);
                // Write it back exactly as `load` does, through the checked uc/fp.
                for (_, o) in MAP {
                    lane.set(uc + o, rnd());
                }
                lane.set(uc + UC_RIP, rnd());
                lane.set(uc + UC_MASK, 0);
                for b in (0..fp_len).step_by(8) {
                    lane.set(fp + b, rnd());
                }
            }
        }
    }
    (acc, rej)
}
pub use abi::{POOL_MOST, POOL_PAGES};
impl Stub {
    /// See POOL_OPEN in stub/abi.h.
    fn pool_open(&self) -> Option<&'static AtomicU64> {
        self.place.as_ref().map(|p| p.commands().atomic(abi::POOL_OPEN as usize))
    }
}
impl Stub {
    /// Make a lane stop soon. Harmless if it does not run: then its next run ends at once.
    pub(crate) fn kick(&self, lane: usize) {
        let Some(l) = self.lanes.get(lane) else {
            return;
        };
        // SAFETY: `bell` never changes.
        ring(unsafe { (*l.get()).bell.as_raw_fd() });
        add(&STATS.kicks, 1);
    }
}
/// A lane of a confined process, in the hands of one CPU.
pub(crate) struct Go {
    pub(crate) stub: Arc<Stub>,
    lane: usize,
    /// The pool of small mappings, if the guest may use it (stub/pool.h).
    pool: u64,
    /// What the guest's monotonic clock shows when `clock` is 0.
    zero: u64,
}
/// Why a lane stopped.
pub struct Stop {
    sig: i32,
    code: i32,
    err: u64,
    trap: u64,
    cr2: u64,
}
impl Go {
    #[allow(clippy::mut_from_ref)]
    fn lane(&self) -> &mut Lane {
        // SAFETY: lane `i` is used by CPU `i` only.
        unsafe { &mut *self.stub.lanes[self.lane].get() }
    }
    pub(crate) fn kick(&self) {
        self.stub.kick(self.lane)
    }
    /// Under the kernel lock: this lane will run. The commands for it must be published.
    pub fn new(shadow: &mut Shadow, lane: usize, zero: u64) -> (Go, u64) {
        let (stub, upto) = shadow.publish();
        stub.running.fetch_add(1, Relaxed);
        trace!("G {:p} {}", shadow, stub.pid);
        (Go { stub, lane, pool: shadow.pool(), zero }, upto)
    }
    /// Without the lock: put registers into the lane.
    pub(crate) fn load(&self, regs: &Regs) -> bool {
        let l = self.lane();
        let Some(at) = l.frame() else { return false };
        l.load(at, regs, self.pool);
        // What the clock page counts from, in the page of lane 0. For one machine these never change while it runs, so
        // other lanes may read them now. The guest can overwrite them; nobody reads them here.
        let (t0, per) = scale();
        // SAFETY: `ctl` never changes.
        let page = unsafe { &(*self.stub.lanes[0].get()).ctl };
        // The table before the mode: a CPU whose bit is in it has its offset, and the mode says whether to take that off (`measure`).
        let (n, known, off) = table();
        for (o, v) in [(256, t0), (264, self.zero), (272, per)] {
            page.set(o, v);
        }
        // Lanes write this page without the machine's lock, and one may have read an older table than another that wrote already.
        // So what decides how the guest reads only grows: the mode (it does in `mode`, as `SKEWED` is never taken back), the bits
        // and the table's number. An older writer can't put mode 1 back beside a newer one's bit with its offset. The guest may
        // write these words too, and then harms only its own clock, as before.
        page.atomic(280).fetch_max(mode(), Relaxed);
        // Which CPUs were measured, and their offsets: written again only when they changed. Other lanes of the machine may run and
        // read them meanwhile (vdso/amd64.c reads the mode, a CPU's bit, its offset, then the mode again).
        if page.word(288) < n {
            // Only offsets of CPUs in this table: they never change once measured, while another CPU's may be newer on the page.
            for (c, o) in off.iter().enumerate().filter(|(c, _)| known[c / 64] >> (c % 64) & 1 != 0) {
                page.set(1024 + 8 * c, o.load(Relaxed) as u64);
            }
            // PK_SKEW: how far each CPU's counter is behind, as the guest sees it; 0 in the product.
            for c in 0..56 {
                page.set(576 + 8 * c, lags(c));
            }
            // Release: the mode and the offsets before the bits, also on a CPU that reorders stores; a bit seen without its offset,
            // or with the mode before, would move the clock by that offset. Pairs with the guest's loads in that order.
            for (i, k) in known.iter().enumerate() {
                page.atomic(512 + 8 * i).fetch_or(*k, Release);
            }
            page.atomic(288).fetch_max(n, Relaxed);
        }
        true
    }
    /// The confined process is gone, or will be in a moment: somebody outside ended it.
    pub(crate) fn dead(&self) -> bool {
        // PK_UNSEEN=1, the control of `pk returns` with PK_END: as if it had run.
        static OFF: OnceLock<bool> = OnceLock::new();
        if *OFF.get_or_init(|| snowglob_flake::switch("PK_UNSEEN").is_ok_and(|v| v == "1")) {
            return false;
        }
        self.stub.end.as_ref().is_some_and(|fd| gone(fd, 100))
    }
    /// Without the kernel lock: run guest code until it needs us. `None`: it did not even start.
    pub fn run(&self, end: u64, w: &Turn) -> Option<bool> {
        let l = self.lane();
        w.bell.store(l.bell.as_raw_fd(), Relaxed);
        w.missed.store(0, Relaxed);
        w.end_bell.store(self.stub.end.as_ref().map_or(-1, |f| f.as_raw_fd()), Relaxed);
        w.end.store(end, SeqCst);
        // The watchdog may have looked before we had an end, and not sleep yet: then the wake finds nobody. It must also find
        // another value than the one it is about to sleep on.
        if ASLEEP.load(SeqCst) == 1 {
            if plant().1 == 0 {
                ASLEEP.store(0, SeqCst);
            }
            // SAFETY: private wake of a static.
            unsafe { libc::syscall(libc::SYS_futex, ASLEEP.as_ptr(), 129, 1) };
        }
        #[cfg(feature = "hostile")]
        snowglob_flake::book::enter(self.stub.pid, self.stub.home.get().map_or(0, |h| h.as_ptr() as usize));
        let ok = l.guest.resume().then(|| l.guest.wait().is_some());
        #[cfg(feature = "hostile")]
        snowglob_flake::book::leave(self.stub.pid);
        w.over();
        ok
    }
    /// Under the kernel lock, once for each `new`.
    pub(crate) fn done(&self) {
        trace!("D {}", self.stub.pid);
        if self.stub.running.fetch_sub(1, Relaxed) == 1 && self.stub.retired.swap(false, Relaxed) && !self.stub.broken.load(Relaxed) {
            reuse(self.stub.clone());
        }
    }
    /// The registers it stopped with. The guest's other threads can write to them while we read: every word is read
    /// once, and all of it is the guest's own state.
    pub(crate) fn store(&self, regs: &mut Regs) -> Option<Stop> {
        let l = self.lane();
        Some(l.store(l.frame()?, regs))
    }
}
impl Stop {
    /// Signal, `si_code`, error code and trap number, as the host saw them.
    pub fn why(&self) -> (i32, i32, u64, u64) {
        (self.sig, self.code, self.err, self.trap)
    }
    /// `None`: a page was missing and is there now.
    pub(crate) fn handle(&self, cpu: &mut Cpu, mmu: &mut dyn Mmu) -> Option<Exit> {
        add(&STATS.stops, 1);
        let cr2 = self.cr2;
        Some(match self.sig {
            libc::SIGSYS => {
                add(&STATS.syscalls, 1);
                Exit::Syscall
            }
            libc::SIGURG => {
                add(&STATS.preempts, 1);
                Exit::Deadline
            }
            libc::SIGSEGV | libc::SIGBUS if self.trap == 14 => {
                add(&STATS.faults, 1);
                let t1 = clock();
                let acc = if self.err & 16 != 0 {
                    Access::Exec
                } else if self.err & 2 != 0 {
                    Access::Write
                } else {
                    Access::Read
                };
                if cr2 >= VA_LIMIT {
                    return Some(Exit::Fault { va: cr2, acc });
                }
                let Some(p) = mmu.translate(cr2, acc) else { return Some(Exit::Fault { va: cr2, acc }) };
                let shadow = &mut cpu.shadow;
                // Neighbours first in address order gives longer runs.
                let mut got = vec![(cr2 >> 12, p)];
                let n = if acc == Access::Write { AHEAD_WRITE.load(Relaxed) } else { AROUND_READ.load(Relaxed) };
                if acc != Access::Write && n > 1 {
                    shadow.make_room();
                    shadow.put(cr2 >> 12, &p);
                    mmu.runs(cr2, n, &mut |pg, p, n| shadow.fill(pg, &p, n));
                    got.clear();
                } else if n > 1 {
                    mmu.around(cr2, acc, n, &mut |pg, p| {
                        got.push((pg, p));
                    });
                    got.sort_unstable_by_key(|g| g.0);
                }
                shadow.make_room();
                for (pg, p) in &got {
                    shadow.put(*pg, p);
                }
                // The kernel's own translations of pages that were just copied or created are old.
                if acc == Access::Write {
                    for (pg, _) in got {
                        cpu.invalidate_page(pg << 12);
                    }
                    mmu.entered(cr2);
                }
                let mut more = vec![];
                mmu.guess(cr2, acc, &mut |pg, p, n| more.push((pg, p, n)));
                if !more.is_empty() {
                    cpu.map_guess(more);
                }
                add(&STATS.ns_fault, clock() - t1);
                return None;
            }
            libc::SIGSEGV => Exit::Fault { va: u64::MAX, acc: Access::Read },
            libc::SIGTRAP => Exit::Break,
            libc::SIGFPE => Exit::Math { code: self.code },
            _ => Exit::Illegal { insn: 0 },
        })
    }
}
static FP: OnceLock<u64> = OnceLock::new();
static FP_PARTS: AtomicU64 = AtomicU64::new(0);
/// Which processors can take over the registers of a machine from here: those with the same size and the same parts of the
/// extended state. Size alone is not enough: AVX-512 and protection keys end at almost the same place.
pub fn registers() -> (u64, u64) {
    (fp_size(), FP_PARTS.load(Relaxed))
}
/// The part up to 512 is there on every processor; `load` and `store` count on it.
fn fp_fits(n: u64) -> bool {
    (512..=FP_BYTES as u64).contains(&n)
}
/// Size of the host's extended register state.
pub fn fp_size() -> u64 {
    *FP.get_or_init(|| {
        let mine = fresh().expect("the host refuses the first confined process");
        let s = &mine;
        // SAFETY: nobody uses it yet.
        let s = unsafe { &*s.lanes[0].get() };
        let (_, fp) = s.frame().expect("first frame");
        assert_eq!(s.word(fp + 464) as u32, 0x4650_5853, "no extended state in signal frames");
        // struct _fpx_sw_bytes: magic, extended_size, xfeatures, xstate_size
        let n = s.word(fp + 480) as u32 as u64;
        assert!(fp_fits(n), "extended state of {n} bytes");
        FP_PARTS.store(s.word(fp + 472), Relaxed);
        READY.lock().unwrap().push(mine);
        n
    })
}

/// Proofs with Kani, for all values: see verify/edges/README.md.
#[cfg(kani)]
mod proofs {
    use super::*;
    use std::mem::ManuallyDrop;
    const SIZE: usize = abi::CTL_SIZE as usize;
    #[repr(align(4096))]
    struct Ctl([u8; SIZE]);

    /// The other side writes at any time, so each look finds something new: `any_word` gives a new value and notes which look got
    /// it. The place is checked as in the product.
    static mut SEEN: ([(usize, u64); 2], usize) = ([(0, 0); 2], 0);
    fn any_word(p: &Pages, at: usize) -> u64 {
        // SAFETY: `ours` checks the range; there is one thread.
        unsafe {
            assert!(at % 8 == 0 && p.ours(at, 8).len() == 8);
            let v = kani::any();
            assert!(SEEN.1 < 2, "looks a third time");
            SEEN.0[SEEN.1] = (at, v);
            SEEN.1 += 1;
            v
        }
    }
    /// A word that tells where it was read.
    fn known_word(p: &Pages, at: usize) -> u64 {
        // SAFETY: as above.
        assert!(at % 8 == 0 && unsafe { p.ours(at, 8) }.len() == 8);
        known(at)
    }
    const fn known(at: usize) -> u64 {
        at as u64 | (at as u64) << 32
    }
    /// What a test asks of `Door` in the environment. To Kani that is a foreign program, and none of these proofs is about it.
    fn any_switch() -> u8 {
        kani::any()
    }
    /// A lane as the product makes it: whole control pages, seen by the other side at the address of one of its lanes.
    fn lane(c: &mut Ctl) -> ManuallyDrop<Lane> {
        let i: u64 = kani::any();
        kani::assume(i < abi::LANES);
        // SAFETY: never used and never closed.
        let guest = Door::new(unsafe { OwnedFd::from_raw_fd(3) }, None);
        ManuallyDrop::new(Lane {
            guest,
            ctl: place::whole(&mut c.0),
            base: abi::CTL_VA + i * abi::CTL_SIZE,
            bell: unsafe { OwnedFd::from_raw_fd(4) },
        })
    }
    fn fp_len() -> usize {
        let n: u64 = kani::any();
        kani::assume(fp_fits(n));
        n as usize
    }
    /// Where the parts of a frame of `len` bytes may lie: in the lane's pages behind the first, whole and aligned.
    fn inside(uc: u64, fp: u64, len: usize) -> bool {
        let size = SIZE as u64;
        uc >= 4096 && uc % 8 == 0 && uc <= size - 512 && fp >= 4096 && fp % 64 == 0 && fp <= size - len as u64
    }
    /// `frame` takes exactly the frames that lie inside, and says where they lie: the two words, less the lane's address.
    #[kani::proof]
    #[kani::stub(super::enter::once, any_switch)]
    #[kani::stub(Pages::word, any_word)]
    fn a_frame_lies_inside() {
        let mut c = Ctl([0; SIZE]);
        let (l, len) = (lane(&mut c), fp_len());
        let r = l.frame_for(len);
        // SAFETY: one thread.
        let ([first, second], looks) = unsafe { SEEN };
        let (uc, fp) = (first.1.wrapping_sub(l.base), second.1.wrapping_sub(l.base));
        assert!(first.0 == 16);
        match r {
            Some((u, f)) => {
                assert!(looks == 2 && second.0 == u + 40 + 8 * libc::REG_CR2 as usize + 8);
                assert!(u as u64 == uc && f as u64 == fp && inside(uc, fp, len));
                kani::cover!(u == SIZE - 512, "the last place for a frame");
                kani::cover!(f == 4096);
            }
            None => assert!(looks == 1 && !inside(uc, 4096, len) || looks == 2 && !inside(uc, fp, len)),
        }
        kani::cover!(r.is_none());
    }
    /// Our registers and Linux' names for their places in a frame, written down once more and not taken from `MAP`.
    const NAMES: [(usize, i32); 18] = [
        (17, libc::REG_RAX),
        (10, libc::REG_RDI),
        (11, libc::REG_RSI),
        (12, libc::REG_RDX),
        (13, libc::REG_R10),
        (14, libc::REG_R8),
        (15, libc::REG_R9),
        (2, libc::REG_RSP),
        (1, libc::REG_RCX),
        (6, libc::REG_RBX),
        (7, libc::REG_RBP),
        (8, libc::REG_R11),
        (9, libc::REG_R12),
        (16, libc::REG_R13),
        (18, libc::REG_R14),
        (19, libc::REG_R15),
        (5, libc::REG_EFL),
        (PC, libc::REG_RIP),
    ];
    const PC: usize = 99;
    /// In the frame: the general registers begin behind flags, link and stack of `struct ucontext`.
    const fn place_of(name: i32) -> usize {
        40 + 8 * name as usize
    }
    /// What went to the pages, instead of the pages: that `Pages` puts it where it says is proven beside it, in `place`.
    struct Log {
        words: [(usize, u64); 24],
        n: usize,
        /// Offset, our side of the copy, and length.
        bytes: [(usize, usize, usize); 2],
        copies: usize,
    }
    static mut LOG: Log = Log { words: [(0, 0); 24], n: 0, bytes: [(0, 0, 0); 2], copies: 0 };
    fn log_word(p: &Pages, at: usize, v: u64) {
        // SAFETY: as above.
        unsafe {
            assert!(at % 8 == 0 && p.ours(at, 8).len() == 8);
            LOG.words[LOG.n] = (at, v);
            LOG.n += 1;
        }
    }
    fn copy(p: &Pages, at: usize, ours: usize, len: usize) {
        // SAFETY: as above.
        unsafe {
            assert!(p.ours(at, len).len() == len);
            LOG.bytes[LOG.copies] = (at, ours, len);
            LOG.copies += 1;
        }
    }
    fn log_read(p: &Pages, at: usize, to: &mut [u8]) {
        copy(p, at, to.as_ptr() as usize, to.len())
    }
    fn log_write(p: &Pages, at: usize, from: &[u8]) {
        copy(p, at, from.as_ptr() as usize, from.len())
    }
    /// A frame that `frame` accepts, by the proof above.
    fn any_frame(len: usize) -> (usize, usize) {
        let (uc, fp): (usize, usize) = (kani::any(), kani::any());
        kani::assume(inside(uc as u64, fp as u64, len));
        (uc, fp)
    }
    /// Reading the registers after a stop neither leaves the pages nor panics, whatever is there, and each comes from its own place.
    #[kani::proof]
    #[kani::stub(super::enter::once, any_switch)]
    #[kani::stub(Pages::word, known_word)]
    #[kani::stub(Pages::read, log_read)]
    #[kani::unwind(19)]
    fn registers_are_read_inside() {
        let mut c = Ctl([0; SIZE]);
        let (l, len) = (lane(&mut c), fp_len());
        let (uc, fp) = any_frame(len);
        let mut r = Regs { x: [0; 32], f: [0; FP_BYTES / 8], pc: 0, fcsr: len as u64 };
        let s = l.store((uc, fp), &mut r);
        for (x, name) in NAMES {
            assert!(if x == PC { r.pc } else { r.x[x] } == known(uc + place_of(name)));
        }
        assert!(r.x[FS] == known(32) && r.x[GS] == known(40) && r.fcsr == len as u64);
        assert!(r.x[0] == 0 && r.x[20] == 0 && r.x[31] == 0, "one that the frame does not have");
        // SAFETY: one thread.
        assert!(unsafe { LOG.copies == 1 && LOG.bytes[0] == (fp, r.f.as_ptr() as usize, len) });
        // A signal that there is, and otherwise the end that an unknown instruction has.
        assert!(s.sig == if (1..=64).contains(&known(0)) { known(0) as i32 } else { libc::SIGILL } && s.code == known(8) as i32);
        assert!(s.err == known(uc + place_of(libc::REG_ERR)) && s.trap == known(uc + place_of(libc::REG_TRAPNO)));
        assert!(s.cr2 == known(uc + place_of(libc::REG_CR2)));
        kani::cover!(len == FP_BYTES);
    }
    /// Writing them: each to its own place, and nothing else.
    #[kani::proof]
    #[kani::stub(super::enter::once, any_switch)]
    #[kani::stub(Pages::set, log_word)]
    #[kani::stub(Pages::write, log_write)]
    #[kani::unwind(25)]
    fn registers_are_written_inside() {
        let mut c = Ctl([0; SIZE]);
        let (l, len) = (lane(&mut c), fp_len());
        let (uc, fp) = any_frame(len);
        let (r, pool) = (Regs { x: kani::any(), f: [0; FP_BYTES / 8], pc: kani::any(), fcsr: len as u64 }, kani::any());
        l.load((uc, fp), &r, pool);
        // SAFETY: one thread.
        let log = unsafe { &*(&raw const LOG) };
        // As many as there are, and each of these: so no other.
        assert!(log.n == NAMES.len() + 4);
        let there = |at: usize, v: u64| log.words[..NAMES.len() + 4].iter().any(|w| *w == (at, v));
        for (x, name) in NAMES {
            assert!(there(uc + place_of(name), if x == PC { r.pc } else { r.x[x] }));
        }
        // The signals that are held back: none. Behind the 256 bytes of registers in `struct ucontext`.
        assert!(there(uc + 40 + 256, 0) && there(32, r.x[FS]) && there(40, r.x[GS]) && there(96, pool));
        // All but the 48 bytes that describe the host's layout.
        let f = r.f.as_ptr() as usize;
        assert!(log.copies == 2 && log.bytes == [(fp, f, 464), (fp + 512, f + 512, len - 512)]);
        kani::cover!(len == 512);
    }
    /// A lane number that a starting process sends becomes a place in the list of `lanes + 1` descriptors, or nothing.
    #[kani::proof]
    fn a_lane_number_lies_in_the_list() {
        let (n, lanes): (i64, usize) = (kani::any(), kani::any());
        match lane_slot(n, lanes) {
            Some(i) => assert!(i <= lanes && i as i64 == n),
            None => assert!(n < 0 || n as u64 > lanes as u64),
        }
        kani::cover!(lane_slot(n, lanes) == Some(lanes));
        kani::cover!(n < 0);
    }
}

#[cfg(test)]
#[path = "../../children.rs"]
mod children;
#[cfg(test)]
mod tests {
    use super::*;
    /// `profile` sorts stops by the number of the call in rax: the index must be the one where a frame's rax goes.
    #[test]
    fn rax_is_where_the_frame_has_it() {
        assert!(MAP.contains(&(RAX, 40 + 8 * libc::REG_RAX as usize)));
    }
    /// The tests take processes from the same pool and give their places back, so they take turns.
    pub(super) fn alone() -> std::sync::MutexGuard<'static, ()> {
        static ONE: Mutex<()> = Mutex::new(());
        let one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        start();
        one
    }
    /// The watchdog rings bells by the number of their descriptor. Once a turn is over the number may be another machine's.
    #[test]
    fn the_watchdog_acts_only_while_the_turn_lasts() {
        let t = Turn { bell: (-1).into(), end_bell: (-1).into(), missed: 0.into(), end: u64::MAX.into() };
        let (on, stop) = (AtomicBool::new(false), AtomicBool::new(false));
        let ((acts, late), left) = std::thread::scope(|s| {
            let mut left = 0;
            let dog = s.spawn(|| {
                let (mut acts, mut late) = (0, 0);
                while !stop.load(Relaxed) {
                    let end = t.end.load(SeqCst);
                    if end < ACTING {
                        t.act(end, end + 1, || {
                            acts += 1;
                            for _ in 0..200 {
                                late += !on.load(SeqCst) as u64;
                            }
                        });
                        // The real one comes back after a ms. Without a gap the turn hardly ever gets to its end on a busy host.
                        (0..500).for_each(|_| std::hint::spin_loop());
                    }
                }
                (acts, late)
            });
            for i in 0..300_000 {
                on.store(true, SeqCst);
                t.end.store(i, SeqCst);
                (0..i % 64).for_each(|_| std::hint::spin_loop());
                t.over();
                left += (t.end.load(SeqCst) != u64::MAX) as u64;
                on.store(false, SeqCst);
            }
            stop.store(true, Relaxed);
            (dog.join().unwrap(), left)
        });
        assert!(acts > 1000, "{acts} acts are too few");
        assert_eq!((late, left), (0, 0), "acted on a turn that was over, or left an end behind; {acts} acts");
    }
    /// The bell that the watchdog rings is that of the turn whose time is up, also when the turn before had the same end: by then its
    /// number may be another lane's. Turns with bells 100 and 101 take turns, all with the same end. The control (`early`): the bell
    /// read before `act`, as until December 2026, rings the one of the turn before.
    #[test]
    fn the_watchdog_rings_the_bell_of_the_turn_it_holds() {
        let stale = |early: bool| {
            let t = Turn { bell: (-1).into(), end_bell: (-1).into(), missed: 0.into(), end: u64::MAX.into() };
            let (now, stop, rings, wrongs) = (AtomicI32::new(-1), AtomicBool::new(false), AtomicU64::new(0), AtomicU64::new(0));
            std::thread::scope(|s| {
                let dog = s.spawn(|| {
                    let (mut rung, mut stale) = (0u64, 0u64);
                    let pause = || (0..50).for_each(|_| std::hint::spin_loop());
                    while !stop.load(Relaxed) {
                        kick(&t, 10, early, &pause, &mut |fd| {
                            rung += 1;
                            rings.store(rung, Relaxed);
                            stale += (fd != now.load(SeqCst)) as u64;
                            wrongs.store(stale, Relaxed);
                        });
                    }
                    (rung, stale)
                });
                // Turns until the dog has rung often enough, and in the control until it rang a wrong bell, not a number of them:
                // on a busy host its thread may hardly run in 200,000 (30 rings on GitHub's ubuntu-latest, once in five runs).
                let mut i = 0;
                let more = || rings.load(Relaxed) <= 1000 || early && wrongs.load(Relaxed) == 0;
                while i < 200_000 || more() && i < 50_000_000 {
                    i += 1;
                    let bell = 100 + i % 2;
                    // As `run` does, after the turn before is over.
                    now.store(bell, SeqCst);
                    t.bell.store(bell, Relaxed);
                    t.end_bell.store(bell, Relaxed);
                    t.missed.store(0, Relaxed);
                    t.end.store(5, SeqCst);
                    (0..i % 64).for_each(|_| std::hint::spin_loop());
                    t.over();
                }
                stop.store(true, Relaxed);
                dog.join().unwrap()
            })
        };
        let (rung, wrong) = stale(false);
        assert!(rung > 1000, "{rung} rings are too few");
        assert_eq!(wrong, 0, "rang the bell of another turn, {wrong} of {rung} times");
        let (rung, wrong) = stale(true);
        assert!(wrong > 0, "the control: the bell read before act was always right, {rung} rings");
    }
    /// (page, frame, writable, executable) for each page of the guest, and the number of mappings, as the host has them.
    pub(super) fn on_host(pid: i32) -> (Vec<(u64, u64, bool, bool)>, usize) {
        let (mut all, mut n) = (vec![], 0);
        for l in std::fs::read_to_string(format!("/proc/{pid}/maps")).unwrap().lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            let hex = |s: &str| u64::from_str_radix(s, 16).unwrap();
            let (a, b) = f[0].split_once('-').map(|(a, b)| (hex(a), hex(b))).unwrap();
            if !(0x10000..VA_LIMIT).contains(&a) {
                continue;
            }
            n += 1;
            let first = hex(f[2]);
            all.extend((0..(b - a) >> 12).map(|i| ((a >> 12) + i, (first >> 12) + i, f[1].contains('w'), f[1].contains('x'))));
        }
        (all, n)
    }
    /// The limit on what a guest can make the host spend is as good as this count. So: the host has what we think it has, never
    /// in more mappings or tables than we count, and when all is gone the account shows nothing, whatever went wrong before.
    #[test]
    fn what_is_counted_is_never_less_than_the_host_has_and_ends_at_nothing() {
        let _one = alone();
        let seed = std::env::var("SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(1);
        let mut r: u64 = 0x9e37_79b9_7f4a_7c15 ^ (seed * 7919);
        let mut below = move |n: u64| {
            r ^= r << 13;
            r ^= r >> 7;
            r ^= r << 17;
            r % n
        };
        // SAFETY: every frame is overwritten below before any mapping sees it.
        let frames: Vec<snowglob_flake::Frame> = unsafe { snowglob_flake::Frame::extent(2048) }.collect();
        for f in &frames {
            // SAFETY: these frames are new and alone until the test maps them below.
            unsafe { std::ptr::write_bytes(f.ptr(), 0, snowglob_flake::PAGE_SIZE) };
        }
        // Few places, so that they meet: within a piece, across its end, in the next GB and far away.
        let places: Vec<u64> = [0x10, 0x3f0, 0x400, 0x40000, 0x7fff0, 0x100_0000, (VA_LIMIT >> 12) - 700].to_vec();
        let used: [Arc<Used>; 2] = Default::default();
        let before = weigh::nobody().now();
        let mut all: Vec<Shadow> = (0..4).map(|i| Shadow { used: used[i % 2].clone(), ..Default::default() }).collect();
        let mut plans: Vec<Arc<Plan>> = vec![];
        let who = |n: u64| Who { fixed: [n; 9], groups: Arc::new([]) };
        let (mut looked, mut died) = (0, 0);
        for step in 0..6000 {
            let i = below(4) as usize;
            let s = &mut all[i];
            let page = places[below(7) as usize] + below(600);
            let n = 1 + below(40);
            let f = below(2048 - n) as usize;
            let host = HostPage { ptr: frames[f].ptr(), writable: below(2) == 0, exec: below(4) == 0 };
            match below(100) {
                0..=29 => s.put(page, &host),
                30..=49 => s.fill(page, &host, n),
                50..=77 => s.unmap(page, page + if below(8) == 0 { 1500 } else { n }),
                78..=81 => s.protect_all(),
                82..=84 => s.count(),
                85 => s.empty(),
                86 => {
                    s.unmap_quietly(page);
                    s.unmap_missing(&[page]);
                }
                87..=88 => plans.extend(s.plan().map(Arc::new)),
                89 if !plans.is_empty() => {
                    let p = plans.swap_remove(below(plans.len() as u64) as usize);
                    s.recycle();
                    s.install(&p);
                    if below(3) == 0 {
                        arm(&p, 1);
                        plans.push(p);
                    }
                }
                90 => s.recycle(),
                // The process ends by itself, and what is asked of it fails.
                91 if s.live() && died < 200 => {
                    died += 1;
                    ring(s.stub.as_ref().unwrap().end.as_ref().unwrap().as_raw_fd());
                    s.ops.push(Op([11, 0x10000, 4096, 0, 0, 0, 0, 0]));
                    let mut t = 0;
                    while s.sync() && t < 1000 {
                        s.ops.push(Op([11, 0x10000, 4096, 0, 0, 0, 0, 0]));
                        t += 1;
                    }
                    let b = s.stub.clone().unwrap();
                    s.lost(&b);
                }
                _ => {
                    s.run_as(who(i as u64 / 2 + below(2)));
                    assert!(s.sync(), "step {step}");
                    let (mut have, n) = on_host(s.pid());
                    let mut want = vec![];
                    s.each(|p, f, w| want.push((p, f as u64, w, s.get(p) & X != 0)));
                    have.sort_unstable();
                    let odd: Vec<_> = have.iter().filter(|h| !want.contains(h)).chain(want.iter().filter(|w| !have.contains(w))).collect();
                    assert!(have == want, "step {step}, process {i}: these pages differ on the host and in our list: {odd:x?}");
                    assert!(n <= s.made, "step {step}: {n} mappings, and we count {}", s.made);
                    let stub = s.stub.as_ref().unwrap();
                    assert!(stub.weight() >= s.weight(), "step {step}");
                    looked += 1;
                    s.count();
                    assert!(n <= s.made && s.made <= n + 2, "step {step}: counted again {}, on the host {n}", s.made);
                }
            }
            if below(20) == 0 {
                let u = &used[below(2) as usize];
                u.idle.lock().unwrap().iter().for_each(|s| _ = s.behind().map(|n| s.catch_up(n)));
            }
        }
        assert!(looked > 300 && died > 20, "{looked} looks, {died} died");
        all.iter_mut().for_each(Shadow::recycle);
        plans.clear();
        assert_eq!(used.iter().map(|u| u.account.soon()).sum::<u64>(), 0, "nothing is to stay");
        drop(all);
        used.iter().for_each(|u| u.clear());
        std::mem::take(&mut *READY.lock().unwrap());
        for _ in 0..2000 {
            place::settle();
            if used.iter().all(|u| u.account.now() == 0) && weigh::nobody().now() <= before {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        panic!("left over: {:?} and {} of nobody, {before} before", used.each_ref().map(|u| u.account.now()), weigh::nobody().now());
    }
    /// The confined side writes the two words that say where its registers lie. We copy to and from there, so an address
    /// outside of its own pages would be our memory or another process's. The nearest ones below matter most: with the length
    /// added they come out small again.
    #[test]
    fn registers_lie_inside_the_control_pages_or_nowhere() {
        let _one = alone();
        let s = loop {
            prepare(1);
            if let Some(s) = READY.lock().unwrap().pop() {
                break s;
            }
        };
        // SAFETY: nobody else uses it, and its process sleeps.
        let l = unsafe { &*s.lanes[0].get() };
        let (uc, fp) = l.frame().expect("an honest frame");
        let (n, end) = (fp_size(), l.base + l.ctl.len() as u64);
        let mut bad: Vec<u64> = (1..=2 * n / 64).map(|i| l.base - 64 * i).collect();
        bad.extend((0..4096 / 64).map(|i| l.base + 64 * i));
        bad.extend((0..=2 * n / 64).map(|i| end - n / 64 * 64 + 64 * (i + 1)));
        bad.extend([0, 1 << 63, u64::MAX - 63, u64::MAX, l.base + fp as u64 + 8]);
        for at in bad {
            l.set(uc + UC_FP, at);
            assert_eq!(l.frame(), None, "registers at {at:#x}, the pages begin at {:#x}", l.base);
        }
        l.set(uc + UC_FP, l.base + fp as u64);
        assert_eq!(l.frame(), Some((uc, fp)));
        for at in [0, l.base - 8, l.base, l.base + 4088, end - 504, end, u64::MAX - 7, l.base + uc as u64 + 4] {
            l.set(16, at);
            assert_eq!(l.frame(), None, "context at {at:#x}");
        }
    }
    /// The helper's commands come from a page that only we can write. Should that ever fail, its filter still knows no other
    /// mapping than of frames, and nothing outside guest memory.
    #[test]
    fn the_helper_maps_frames_for_guests_and_nothing_else() {
        let _one = alone();
        const A: u64 = 0x100_0000;
        const FIX: u64 = MAP_SHARED_FIXED_POPULATE;
        const LAST: u64 = VA_LIMIT - 4096;
        let run = |op: [u64; 8]| {
            let s = loop {
                prepare(1);
                if let Some(s) = READY.lock().unwrap().pop() {
                    break s;
                }
            };
            let mut h = s.helper.lock().unwrap();
            let h = h.as_mut().unwrap();
            assert!(h.run(&[Op([9, A, 4096, 3, FIX, 3, 4096, 0])]), "an ordinary mapping");
            let ok = h.run(&[Op(op)]);
            // Refused by the host or by us: only the latter ends the process.
            (ok, h.run(&[Op([9, A, 4096, 1, 0x11, 3, 4096, 0])]))
        };
        for op in [
            [9, LAST, 4096, 7, FIX, 3, 4096, 0],
            [9, A, 4096, 5, 0x11, 3, 4096, 0],
            [10, A, 4096, 1, 0, 0, 0, 0],
            [11, A, 4096, 0, 0, 0, 0, 0],
            [11, 0x10000, VA_LIMIT - 0x10000, 0, 0, 0, 0, 0],
            [11, VA_LIMIT / 2, VA_LIMIT / 2, 0, 0, 0, 0, 0],
            [11, VA_LIMIT - 0xffff_f000, 0xffff_f000, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(run(op), (true, true), "{op:x?}");
        }
        const ANON: u64 = libc::MAP_ANONYMOUS as u64;
        for op in [
            // Memory that is not ours to hand out, private copies, and wherever the host likes.
            [9, A, 4096, 3, 0x11 | ANON, 3, 0, 0],
            [9, A, 4096, 3, 0x12 | ANON, u64::MAX, 0, 0],
            [9, A, 4096, 3, 0x12, 3, 4096, 0],
            [9, A, 4096, 3, 0x1, 3, 4096, 0],
            [9, A, 4096, 3, 0x11 | 1 << 32, 3, 4096, 0],
            // Another file.
            [9, A, 4096, 3, 0x11, 4, 4096, 0],
            [9, A, 4096, 3, 0x11, 5, 4096, 0],
            // Our own code and pages, and all that reaches there.
            [9, 0x7000_0000_0000, 4096, 3, 0x11, 3, 4096, 0],
            [9, 0x7100_0000_0000, 4096, 3, 0x11, 3, 4096, 0],
            [9, 0x7200_0000_0000, 4096, 3, 0x11, 3, 4096, 0],
            [9, VA_LIMIT, 4096, 3, 0x11, 3, 4096, 0],
            [9, A, 0x7300_0000_0000, 3, 0x11, 3, 4096, 0],
            [10, 0x7000_0000_0000, 4096, 7, 0, 0, 0, 0],
            [10, 0x7200_0000_0000, 4096, 3, 0, 0, 0, 0],
            [10, A, 0x7300_0000_0000, 3, 0, 0, 0, 0],
            [11, 0x7100_0000_0000, 4096, 0, 0, 0, 0, 0],
            [11, A, VA_LIMIT, 0, 0, 0, 0, 0],
            // Start and length are both allowed, and together they reach our code.
            [9, LAST, 8192, 3, 0x11, 3, 4096, 0],
            [10, LAST, 8192, 3, 0, 0, 0, 0],
            [11, VA_LIMIT / 2, VA_LIMIT / 2 + 4096, 0, 0, 0, 0, 0],
            [11, VA_LIMIT - (1 << 32), (1 << 32) + 4096, 0, 0, 0, 0, 0],
            [11, VA_LIMIT / 4 * 3, VA_LIMIT / 4 * 3, 0, 0, 0, 0, 0],
            [11, VA_LIMIT - 0xffff_f000, 0xffff_f000 + 4096, 0, 0, 0, 0, 0],
            [11, LAST, 1 << 32, 0, 0, 0, 0, 0],
            // Rights with other meanings: grows down, keys.
            [9, A, 4096, 8, 0x11, 3, 4096, 0],
            [9, A, 4096, 1 | 1 << 32, 0x11, 3, 4096, 0],
            [10, A, 4096, 0x0100_0001, 0, 0, 0, 0],
            // Other calls: madvise, mremap, write, clone, open.
            [28, A, 4096, 4, 0, 0, 0, 0],
            [25, A, 4096, 8192, 1, 0, 0, 0],
            [1, 3, A, 16, 0, 0, 0, 0],
            [56, 0, 0, 0, 0, 0, 0, 0],
            [2, A, 0, 0, 0, 0, 0, 0],
            [9 | 0x4000_0000, A, 4096, 3, 0x11, 3, 4096, 0],
        ] {
            assert_eq!(run(op), (false, false), "{op:x?}");
        }
    }
    /// How many commands there are is a number that only we write, and the page has room for 1023. The helper goes no further than that: with a
    /// larger number it ends the process before the first. The control: as many as fit, where the first is refused by the host and said to us.
    #[test]
    fn the_helper_takes_no_more_commands_than_its_page_holds() {
        let _one = alone();
        // An address inside a page: the filter lets it through, and the host refuses it, so nothing behind it is looked at.
        let first = Op([11, 0x100_0001, 4096, 0, 0, 0, 0, 0]);
        let most = abi::CMD_SIZE / 64 - 1;
        for (count, stops_at) in [(most, Some(abi::NR_FAIL as i32)), (most + 1, None), (1 << 32, None), (u64::MAX, None)] {
            let s = one_ready();
            let mut h = s.helper.lock().unwrap();
            assert_eq!(h.as_mut().unwrap().announce(count, first), stops_at, "{count} commands");
        }
    }
    /// The helper shares its memory with the threads that run guests. So from when they may run it has no stack, and it takes no signal: one would
    /// be handled on a stack.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_helper_has_no_stack_and_takes_no_signal() {
        let _one = alone();
        let s = one_ready();
        let mut seen = vec![];
        for t in std::fs::read_dir(format!("/proc/{}/task", s.pid)).unwrap() {
            let t = t.unwrap().path();
            let held: Vec<_> = match std::fs::read_dir(t.join("fd")) {
                Ok(d) => d.map(|x| std::fs::read_link(x.unwrap().path()).unwrap()).collect(),
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return crate::not_run::not_run("only root may see which thread of a worker is the helper")
                }
                Err(e) => panic!("{e}"),
            };
            // Only the helper has the memory of the guests (`only_the_helper_has_the_memory_and_every_thread_the_end_pipe`).
            if held.iter().any(|x| x.to_string_lossy().starts_with("/memfd:frames")) {
                let status = std::fs::read_to_string(t.join("status")).unwrap();
                let blocked = status.lines().find_map(|l| l.strip_prefix("SigBlk:")).unwrap().trim().to_string();
                // The number of the call it waits in, six arguments, the stack pointer and the place.
                let call = std::fs::read_to_string(t.join("syscall")).unwrap();
                let call: Vec<String> = call.split_whitespace().map(String::from).collect();
                assert_eq!(
                    (call.len(), call[0].as_str()),
                    (9, abi::NR_HELP.to_string().as_str()),
                    "the helper isn't waiting for commands: {call:?}"
                );
                seen.push((call[7].clone(), blocked));
            }
        }
        // All signals but SIGKILL and SIGSTOP, which nobody can block.
        let but: u64 = 1 << (libc::SIGKILL - 1) | 1 << (libc::SIGSTOP - 1);
        let (stack, blocked) = ("0x0".to_string(), format!("{:016x}", !but));
        assert_eq!(seen, [(stack, blocked)], "the stack and the blocked signals of each helper");
    }
    fn one_ready() -> Arc<Stub> {
        loop {
            prepare(1);
            if let Some(s) = READY.lock().unwrap().pop() {
                return s;
            }
        }
    }
    /// Linux ends the parent of all confined processes with the THREAD that made it, and with it every machine of the server. So whoever
    /// is the first to need it may end at once. In a process of its own, for only there somebody is first. The control has the caller make it.
    #[test]
    fn who_asks_first_may_end_at_once() {
        const HALF: &str = "SNOWGLOB_FIRST";
        const NAME: &str = "native::tests::who_asks_first_may_end_at_once";
        if std::env::var(HALF).is_ok() {
            // A second thread, since with one test at a time it is the main thread that runs us.
            std::thread::spawn(|| prepare(1)).join().unwrap();
            std::thread::sleep(std::time::Duration::from_millis(200));
            // Not `fresh`: that would hand out the one from above without a look whether it lives.
            assert!(std::thread::spawn(|| hosts().unwrap().start()).join().unwrap(), "no process");
            println!("both are served");
            return;
        }
        let (code, said) = first(NAME, HALF, "0");
        assert!(code == Some(0) && said.contains("both are served"), "{code:?}: {said}");
    }
    fn first(name: &str, half: &str, control: &str) -> (Option<i32>, String) {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        let o = c.args(["--exact", name, "--nocapture"]).env(half, "1").env("PK_BYCALLER", control).output().unwrap();
        (o.status.code(), String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned())
    }
    /// The control of the test above.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn the_control_of_who_asks_first() {
        let (code, said) = first("native::tests::who_asks_first_may_end_at_once", "SNOWGLOB_FIRST", "1");
        assert!(
            code == Some(70) && said.contains("the parent of the confined processes is gone"),
            "the control noticed nothing: {code:?}: {said}"
        );
    }
    /// ns per call of the helper, to compare filters, and per batch of a few: `--ignored --nocapture`.
    #[test]
    #[ignore = "a measurement"]
    fn cost_of_a_mapping() {
        prepare(1);
        let s = READY.lock().unwrap().pop().unwrap();
        let mut h = s.helper.lock().unwrap();
        let h = h.as_mut().unwrap();
        let page = |i: u64| 0x100_0000 + i * 8192;
        type Call = fn(u64, u64) -> [u64; 8];
        let kinds: [(&str, Call); 3] = [
            ("mmap", |va, _| [9, va, 4096, 3, MAP_SHARED_FIXED_POPULATE, 3, 4096, 0]),
            ("mprotect", |va, r| [10, va, 4096, 1 + 2 * (r & 1), 0, 0, 0, 0]),
            ("munmap", |va, _| [11, va, 4096, 0, 0, 0, 0, 0]),
        ];
        let mut best = [u64::MAX; 3];
        for r in 0..300 {
            for (k, best) in kinds.iter().zip(&mut best) {
                let ops: Vec<Op> = (0..1000).map(|i| Op(k.1(page(i), r))).collect();
                let t = clock();
                assert!(h.run(&ops));
                *best = (*best).min(clock() - t);
            }
        }
        kinds.iter().zip(best).for_each(|(k, b)| println!("{} {}", k.0, b / 1000));
        // After a fault a batch has a few commands: what one round trip costs beside them.
        for n in [1u64, 3, 15] {
            let mut ns: Vec<u64> = (0..2000u64)
                .map(|r| {
                    let ops: Vec<Op> =
                        (0..n).map(|i| Op([9, page(i + r % 50 * 16), 4096, 3, MAP_SHARED_FIXED_POPULATE, 3, 4096, 0])).collect();
                    let t = clock();
                    assert!(h.run(&ops));
                    clock() - t
                })
                .collect();
            ns.sort_unstable();
            println!("a batch of {n} mmap: p50 {} ns", ns[ns.len() / 2]);
        }
    }
    const FACTORY_GROUP: &str = "SNOWGLOB_TEST_FACTORY_GROUP";

    /// The other half of the next test: starts confined processes until somebody ends it. It stays in its caller's process group,
    /// so ending the test run ends the workers too.
    #[test]
    #[ignore = "one half, started by the test below"]
    fn starts_until_it_is_ended() {
        if let Ok(want) = std::env::var(FACTORY_GROUP) {
            // SAFETY: a plain system call.
            let got = unsafe { libc::getpgrp() };
            assert_eq!(want.parse::<libc::pid_t>().ok(), Some(got), "the worker factory left its caller's process group");
        }
        println!("begins");
        loop {
            prepare(4);
            READY.lock().unwrap().clear();
        }
    }
    /// A host short of memory ends processes at any moment, also one that is just starting. That is a start that failed, and
    /// no reason for the kernel to panic or to wait for ever.
    #[test]
    fn one_killed_while_it_starts_harms_nobody_else() {
        use super::children::children;
        use std::io::Read;
        let mut c = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "native::tests::starts_until_it_is_ended", "--ignored", "--nocapture"])
            // SAFETY: a plain system call.
            .env(FACTORY_GROUP, unsafe { libc::getpgrp() }.to_string())
            .stderr(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let (mut killed, began) = (0, std::time::Instant::now());
        // What fails is tried again after a pause of up to a second, so this takes a while. Without the question to the parent the
        // third or so ends everything, after 30 s of silence.
        while killed < 20 && began.elapsed() < std::time::Duration::from_secs(90) && c.try_wait().unwrap().is_none() {
            // Only what our program's own child has started.
            for parent in children(c.id()) {
                for p in children(parent) {
                    let wait = std::time::Instant::now();
                    while wait.elapsed() < std::time::Duration::from_micros(killed * 7 % 300) {}
                    // SAFETY: a plain system call. The child of a program of ours, seen just now.
                    killed += (unsafe { libc::kill(p as i32, libc::SIGKILL) } == 0) as u64;
                }
            }
        }
        let ended = c.try_wait().unwrap();
        let _ = c.kill();
        c.wait().unwrap();
        let mut said = String::new();
        c.stderr.take().unwrap().read_to_string(&mut said).unwrap();
        println!("{killed} killed");
        assert!(ended.is_none() && !said.contains("panicked"), "after {killed} killed: {said}");
        assert!(killed >= 20, "hardly any was killed: {killed}");
    }
    /// The lane index a worker sends is its own word, so a wild one must not index the descriptor vector. `lane_slot` is
    /// the guard; here a stand-in for the stub sends each number the real receive loop would feed it. The control is the
    /// old code `fds[msg[1] as usize]`: every row the guard rejects below is one it would have written out of bounds (or,
    /// for the negative values, at a vast index), ending the kernel process. The valid rows still map, so the guard does
    /// not refuse a sound start.
    #[test]
    fn a_wild_lane_index_is_refused_not_a_panic() {
        let lanes = 4usize; // The start waits for lanes + 1 descriptors, at indices 0..=4.
                            // Valid: every expected slot maps to itself.
        for i in 0..=lanes {
            assert_eq!(lane_slot(i as i64, lanes), Some(i), "a valid lane index {i} was refused");
        }
        // Wild: the stand-in stub's hostile words. Each would have indexed out of bounds.
        for wild in [lanes as i64 + 1, lanes as i64 + 2, 5, 1000, i64::MAX, -1, -4096, i64::MIN] {
            assert_eq!(lane_slot(wild, lanes), None, "a wild lane index {wild} was not refused");
        }
    }
    /// One message on the socket to our kernel, as stub.c sends it, with copies of descriptor `fd`.
    /// SAFETY: plain calls.
    pub(super) unsafe fn tell(to: i32, msg: [i64; 3], fd: i32, copies: usize) {
        let mut iov = libc::iovec { iov_base: msg.as_ptr() as *mut _, iov_len: 24 };
        let (mut cc, mut h): ([u64; 8], libc::msghdr) = ([0; 8], std::mem::zeroed());
        (h.msg_iov, h.msg_iovlen) = (&mut iov, 1);
        if copies > 0 {
            let bytes = 4 * copies as u32;
            (h.msg_control, h.msg_controllen) = (cc.as_mut_ptr().cast(), libc::CMSG_SPACE(bytes) as _);
            let cm = libc::CMSG_FIRSTHDR(&h);
            ((*cm).cmsg_level, (*cm).cmsg_type, (*cm).cmsg_len) = (libc::SOL_SOCKET, libc::SCM_RIGHTS, libc::CMSG_LEN(bytes) as _);
            (0..copies).for_each(|i| *libc::CMSG_DATA(cm).cast::<i32>().add(i) = fd);
        }
        libc::sendmsg(to, &h, 0);
    }
    /// A listener of the calling process, as stub/enter.h makes one, for the call that a lane stops with.
    /// SAFETY: plain calls. For a child that is the caller's to end: the filter stays.
    pub(super) unsafe fn listener() -> i32 {
        let f = |code: u16, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let mut p = [f(0x20, 0, 0, 0), f(0x15, 0, 1, abi::NR_STOP as u32), f(6, 0, 0, 0x7fc0_0000), f(6, 0, 0, 0x7fff_0000)];
        let g = libc::sock_fprog { len: 4, filter: p.as_mut_ptr() };
        libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
        libc::syscall(libc::SYS_seccomp, 1, 8, &g) as i32
    }
    /// What `start` makes of a worker that sends anything but the truth, with a parent and a worker of the test's own. `lie` gets the
    /// socket, the number of the start, and that of a neighbour, a process that isn't ours. Returned is whether the start was refused,
    /// whether the parent was asked to end the worker, whether nothing came back before it had, and whether the neighbour lives.
    fn told(lie: impl Fn(i32, i64, i32)) -> [bool; 4] {
        const LATE: std::time::Duration = std::time::Duration::from_millis(300);
        // SAFETY: plain calls; the children make no others, and allocate nothing.
        unsafe {
            assert!(live() < places(), "precondition: the global cap must allow a start here");
            let idle = || loop {
                libc::pause();
            };
            let neighbour = match libc::fork() {
                0 => idle(),
                p => p,
            };
            let mut sv = [0i32; 2];
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()), 0);
            let on = 1i32;
            libc::setsockopt(sv[0], libc::SOL_SOCKET, libc::SO_PASSCRED, (&on as *const i32).cast(), 4);
            let far = sv[1];
            let zygote = match libc::fork() {
                0 => {
                    // It must end if the test does.
                    libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                    let mut m = [0i64; 2];
                    if libc::recv(far, m.as_mut_ptr().cast(), 16, 0) != 16 {
                        libc::_exit(1);
                    }
                    let worker = match libc::fork() {
                        0 => {
                            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
                            lie(far, m[0], neighbour);
                            idle()
                        }
                        p => p,
                    };
                    // After the lie, so that this is what it meets.
                    libc::usleep(100_000);
                    tell(far, [m[0], NEW, worker as i64], -1, 0);
                    while libc::recv(far, m.as_mut_ptr().cast::<i64>().add(1).cast(), 8, 0) != 4 {}
                    libc::usleep(LATE.as_micros() as u32);
                    libc::kill(worker, libc::SIGKILL);
                    libc::waitpid(worker, std::ptr::null_mut(), 0);
                    tell(far, [m[0], GONE, 0], -1, 0);
                    libc::_exit(7)
                }
                p => p,
            };
            libc::close(far);
            let (places, parts) = Places::new();
            std::mem::forget(parts);
            let mut host = Host { sock: OwnedFd::from_raw_fd(sv[0]), places, pause: 0, seq: 0, zygote, armed: Default::default() };
            let t = Instant::now();
            let refused = !host.start();
            let waited = t.elapsed() >= LATE;
            // One that was never asked waits for ever.
            let mut st = 0;
            let asked = (0..200).any(|_| {
                libc::usleep(5000);
                libc::waitpid(zygote, &mut st, libc::WNOHANG) == zygote
            });
            if !asked {
                libc::kill(zygote, libc::SIGKILL);
                libc::waitpid(zygote, std::ptr::null_mut(), 0);
            }
            // A signal to it has landed by now, and this finds it dead; `kill(_, 0)` would still find a corpse.
            let lives = libc::waitpid(neighbour, std::ptr::null_mut(), libc::WNOHANG) == 0;
            libc::kill(neighbour, libc::SIGKILL);
            libc::waitpid(neighbour, std::ptr::null_mut(), 0);
            assert_eq!(host.places.freed(), refused as usize, "a place was lost, or given back without a reason");
            CAP_UNTIL.store(0, Relaxed);
            [refused, asked, waited, lives]
        }
    }
    /// Machines come and go on several threads. The first process of one may end before its start is counted: then there are none for a
    /// moment, and never 2^64 - 1, by which the memory and the processes of every other machine would be divided.
    #[test]
    fn there_are_never_fewer_machines_than_none() {
        let (u, end) = (used(), AtomicBool::new(false));
        std::thread::scope(|s| {
            for by in [1, -1] {
                let (u, end) = (&u, &end);
                s.spawn(move || {
                    while !end.load(Relaxed) {
                        u.count(by);
                        u.count(-by);
                    }
                });
            }
            let t = Instant::now();
            let mut most = 0;
            while t.elapsed().as_millis() < 500 {
                most = most.max(machines());
            }
            end.store(true, Relaxed);
            assert!((1..1000).contains(&most), "{most} machines");
        });
    }
    /// What a mixed start would lead to: guest code in one process, and our kernel would end another. The descriptors of the next test
    /// are none that a guest could stop at, so there such a start fails later anyway.
    #[test]
    fn a_start_comes_from_the_process_that_the_parent_named() {
        let one = |named: Option<i32>, who: &[i32]| {
            let mut s = Senders { named, first: None };
            who.iter().all(|w| s.same(*w)).then(|| s.new_one()).flatten()
        };
        assert_eq!(one(Some(5), &[5, 5]), Some(5));
        for (named, who) in [(Some(5), &[6, 6][..]), (Some(5), &[6, 5]), (Some(5), &[5, 6]), (Some(5), &[]), (None, &[5, 5]), (None, &[])] {
            assert_eq!(one(named, who), None, "{named:?} {who:?}");
        }
    }
    /// A worker sends the messages of its start itself, and whoever has taken it over sends what it likes. No number in them names whom
    /// we end, and its place, which it still maps, comes back only when its parent says that it is gone. Controls, by hand: with
    /// `who == self.zygote` left out in `end` or `start`, the worker's own "gone" gives its place back while it lives.
    #[test]
    fn a_worker_that_lies_is_ended_and_nobody_else() {
        let _one = alone();
        const ALL: [bool; 4] = [true; 4];
        let lanes = NCPU.load(Relaxed) as i64;
        // SAFETY: plain calls.
        unsafe {
            assert_eq!(told(|to, id, _| tell(to, [id, 0, 0], -1, 0)), ALL, "that it is gone");
            assert_eq!(told(|to, id, _| tell(to, [id, GONE, 0], -1, 0)), ALL, "the same as its parent says it");
            assert_eq!(told(|to, id, n| tell(to, [id, NEW, n as i64], -1, 0)), ALL, "that the neighbour is the new one");
            assert_eq!(told(|to, id, n| tell(to, [id, 0, n as i64], -1, 0)), ALL, "in the neighbour's name that it gives up");
            assert_eq!(told(|to, id, _| tell(to, [id, 0, 0], to, 1)), ALL, "a lane without its bell");
            assert_eq!(told(|to, id, _| tell(to, [id, 1, 0], to, 1)), ALL, "a helper without its bell");
            assert_eq!(told(|to, id, _| tell(to, [id, 0, 0], to, 3)), ALL, "one descriptor more");
            assert_eq!(told(|to, id, _| tell(to, [id, lanes + 1, 0], to, 2)), ALL, "a lane that there isn't");
            assert_eq!(told(|to, id, _| tell(to, [id, 0, 0], to, 2)), ALL, "a lane with nothing that it could stop at");
            let both = |to, id, _| {
                let l = listener();
                tell(to, [id, 0, 0], l, 2);
                if libc::fork() == 0 {
                    tell(to, [id, 1, 0], l, 2);
                    libc::_exit(0);
                }
            };
            assert_eq!(told(both), ALL, "two processes for one start");
        }
    }
    /// Whoever has taken over our kernel writes to the zygote what it likes. A place behind the control pages would be one that somebody
    /// else's process maps, and more lanes than there are stacks would write behind them.
    #[test]
    fn wild_orders_end_the_zygote() {
        use abi::{CMD_SIZE, CTL_SIZE, LANES, PLACES};
        // Other tests fork without exec, and such a child would hold the other end of our socket.
        let _one = alone();
        // What it says to an order for `lanes` threads in the place `id`, or how it ended.
        let order = |id: i64, lanes: i64| -> Result<i64, i32> {
            // SAFETY: plain calls on descriptors of ours; the child makes only such that may come between fork and exec.
            unsafe {
                let exe = snowglob_dome::stub::ELF;
                let bin = memfd("zygote", exe.len());
                assert_eq!(libc::pwrite(bin.as_raw_fd(), exe.as_ptr().cast(), exe.len(), 0), exe.len() as isize);
                let page = |n: u64| memfd("pages", (n * PLACES * LANES) as usize);
                let (frames, ctl, cmd) = (memfd("frames", 4096), page(CTL_SIZE), page(CMD_SIZE));
                let mut sv = [0; 2];
                assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()), 0);
                let (sock, far) = (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]));
                let (argv, envp) = ([c"zygote".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
                let pid = libc::fork();
                if pid == 0 {
                    let hi = [&frames, &ctl, &cmd, &far, &bin].map(|f| libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100));
                    (0..4).for_each(|i| _ = libc::dup2(hi[i], 3 + i as i32));
                    libc::syscall(libc::SYS_execveat, hi[4], c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                    libc::_exit(99);
                }
                drop(far);
                let hear = |m: &mut [i64; 3]| libc::recv(sock.as_raw_fd(), m.as_mut_ptr().cast(), 24, 0);
                let mut m = [0i64; 3];
                assert_eq!((hear(&mut m), m[0]), (16, HELLO));
                assert_eq!(libc::send(sock.as_raw_fd(), [id, lanes].as_ptr().cast(), 16, 0), 16);
                // The new process speaks for itself too.
                let said = loop {
                    match hear(&mut m) {
                        24 if m[1] == NEW => break Some(m[0]),
                        24 => {}
                        _ => break None,
                    }
                };
                drop(sock);
                let mut st = 0;
                assert_eq!(libc::waitpid(pid, &mut st, 0), pid);
                said.ok_or(libc::WEXITSTATUS(st))
            }
        };
        assert_eq!(order(0, 1), Ok(0), "the control: an honest order");
        assert_eq!(order(7 << 32 | 5, 1), Ok(7 << 32 | 5), "the place is the lower half, the number of the attempt the upper");
        let most = PLACES as i64;
        for (id, lanes) in
            [(most, 1), (-1, 1), (i32::MIN as i64, 1), (1 << 32 | most, 1), (0, 0), (0, -1), (0, LANES as i64 + 1), (0, 1 << 32 | 1)]
        {
            assert_eq!(order(id, lanes), Err(40), "place {id}, {lanes} lanes");
        }
    }
    #[test]
    fn nothing_outlives_its_kernel() {
        use std::io::BufRead;
        let of_session = |sid: u32| -> Vec<i32> {
            let all = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
            let sid = sid.to_string();
            all.filter(|p| {
                let s = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
                let mut f = s.rsplit(')').next().unwrap().split_whitespace();
                f.next().is_some_and(|state| state != "Z") && f.nth(2) == Some(&sid)
            })
            .collect()
        };
        for i in 0..200 {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "native::tests::starts_until_it_is_ended", "--ignored", "--nocapture"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut out = std::io::BufReader::new(c.stdout.take().unwrap()).lines();
            assert!(out.any(|l| l.unwrap().contains("begins")));
            std::thread::sleep(std::time::Duration::from_micros(20_000 + i * 113));
            // Half of the time their parent goes first, and what it has just started still finds a kernel to talk to.
            if i % 2 == 0 {
                let parent = of_session(c.id()).into_iter().filter(|p| {
                    let s = std::fs::read_to_string(format!("/proc/{p}/stat")).unwrap_or_default();
                    s.rsplit(')').next().unwrap().split_whitespace().nth(1) == Some(&c.id().to_string())
                });
                // SAFETY: it is ours.
                parent.for_each(|p| _ = unsafe { libc::kill(p, libc::SIGKILL) });
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            c.kill().unwrap();
            c.wait().unwrap();
            let end = Instant::now() + std::time::Duration::from_secs(3);
            let mut left = of_session(c.id());
            while !left.is_empty() && Instant::now() < end {
                std::thread::sleep(std::time::Duration::from_millis(5));
                left = of_session(c.id());
            }
            // SAFETY: they are ours.
            left.iter().for_each(|&p| _ = unsafe { libc::kill(p, libc::SIGKILL) });
            assert!(left.is_empty(), "round {i}: {} processes are left", left.len());
        }
    }

    /// The real zygote applies the lock before it clones the first worker, so the running zygote and its workers show it.
    /// Before the fix the zygote never set no_new_privs (only each worker did), which is the control for this assertion.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn the_real_zygote_wears_the_second_lock() {
        let s = loop {
            prepare(1);
            if let Some(s) = READY.lock().unwrap().pop() {
                break s;
            }
        };
        let field = |pid: i32, key: &str| {
            std::fs::read_to_string(format!("/proc/{pid}/status"))
                .unwrap_or_default()
                .lines()
                .find_map(|l| l.strip_prefix(key).map(|v| v.trim().to_string()))
                .unwrap_or_default()
        };
        let worker = s.pid;
        let zygote: i32 = field(worker, "PPid:").parse().expect("the worker's parent is the zygote");
        assert_eq!(field(zygote, "NoNewPrivs:"), "1", "the zygote did not apply the second lock");
        assert_eq!(field(worker, "NoNewPrivs:"), "1", "the worker did not inherit the lock");
        assert_eq!(field(zygote, "Seccomp:"), "2", "the zygote has no filter");
        // Capabilities are stripped; on an unprivileged host there were none, so this is a sanity check, not the control.
        assert_eq!(field(worker, "CapEff:").trim_start_matches('0'), "", "a worker kept an effective capability");
    }

    /// Each thread of a worker has a descriptor table of its own. Only the helper's has the memory of the tenant's guests, so a guest
    /// that found a gap in its filter has no descriptor to map it with. And each has the end of the pipe that says the process is gone:
    /// were it the helper's alone, `gone` would give the place back while a lane of the guest still lives with everything mapped.
    /// Controls, by hand in stub.c: `CLONE_FILES` in `THREAD_FLAGS` and `thread`, or a lane that doesn't close 3, fails the first part;
    /// the end bell made in `helper_main` and not in `child` fails the second.
    #[cfg(target_arch = "x86_64")]
    #[test]
    fn only_the_helper_has_the_memory_and_every_thread_the_end_pipe() {
        let _one = alone();
        let s = loop {
            prepare(1);
            if let Some(s) = READY.lock().unwrap().pop() {
                break s;
            }
        };
        let end = std::fs::read_link(format!("/proc/self/fd/{}", s.end.as_ref().unwrap().as_raw_fd())).unwrap();
        assert!(end.to_string_lossy().starts_with("pipe:["), "{end:?}");
        let mut helpers = vec![];
        let mut threads = 0;
        for t in std::fs::read_dir(format!("/proc/{}/task", s.pid)).unwrap() {
            let t = t.unwrap();
            let held: Vec<_> = match std::fs::read_dir(t.path().join("fd")) {
                Ok(d) => d.map(|x| std::fs::read_link(x.unwrap().path()).unwrap()).collect(),
                // A worker is not dumpable, so its files in /proc are root's.
                Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                    return crate::not_run::not_run("only root may see what a worker holds")
                }
                Err(e) => panic!("{e}"),
            };
            threads += 1;
            assert!(held.contains(&end), "thread {:?} doesn't hold the end pipe: {held:?}", t.file_name());
            let other: Vec<_> = held.iter().map(|x| x.to_string_lossy()).filter(|x| !x.starts_with("pipe:[")).collect();
            if !other.is_empty() {
                assert!(other.len() == 1 && other[0].starts_with("/memfd:frames"), "thread {:?} holds {other:?}", t.file_name());
                helpers.push(t.file_name());
            }
        }
        assert_eq!(threads, s.lanes.len() + 1, "a thread for each lane, and the helper");
        assert_eq!(helpers.len(), 1, "threads that hold the memory: {helpers:?}");
        assert_ne!(helpers[0].to_string_lossy(), s.pid.to_string(), "the first thread runs guests");
    }

    /// Where the zygote says that it has no Landlock, no guest gets a process, until the operator allows it. The other rows are the
    /// controls: with either of the two it gets one, so the refusal is not for another reason.
    #[test]
    fn without_landlock_no_guest_runs_unless_allowed() {
        let _one = alone();
        let level = LANDLOCK_LEVEL.load(Relaxed);
        for (l, allowed, runs) in [(0, false, false), (0, true, true), (1, false, true), (-1, false, false)] {
            LANDLOCK_LEVEL.store(l, Relaxed);
            ALLOW_NO_LANDLOCK.store(allowed, Relaxed);
            let got = std::panic::catch_unwind(|| Shadow::default().run_as(Who { fixed: [0; 9], groups: Arc::new([]) })).is_ok();
            LANDLOCK_LEVEL.store(level, Relaxed);
            ALLOW_NO_LANDLOCK.store(false, Relaxed);
            assert_eq!(got, runs, "level {l}, allowed: {allowed}");
        }
    }

    /// A machine whose plan has processes prepared for it (`arm`) takes one in `install`, without asking `Shadow::stub`. Below Landlock
    /// level 1, without the operator's leave, none is prepared and none is taken, and the machine gets no process at all (a review of
    /// the join with the split, 27 December 2026: before, the check stood in `stub` alone). The control is level 1: one is prepared
    /// and taken, so that the test sees the way it guards.
    #[test]
    fn without_landlock_no_prepared_process_is_taken() {
        let _one = alone();
        let level = LANDLOCK_LEVEL.load(Relaxed);
        let who = || Who { fixed: [7; 9], groups: Arc::new([]) };
        let mut seen = vec![];
        for l in [1, 0] {
            // A plan of its own each time: what was prepared for it is given back when it goes (`Tag`).
            let p = Arc::new(Shadow::default().plan().expect("room for a plan"));
            LANDLOCK_LEVEL.store(l, Relaxed);
            // `arm` prepares none where none may run, and ends well.
            let asked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| arm(&p, 1))).is_ok();
            let prepared = armed(&p);
            let before = STATS.armed.load(Relaxed);
            let mut m = Shadow::default();
            m.install(&p);
            let took = STATS.armed.load(Relaxed) - before;
            let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| m.run_as(who()))).is_ok();
            LANDLOCK_LEVEL.store(level, Relaxed);
            drop((m, p));
            seen.push((l, asked, prepared, took, ran));
        }
        assert_eq!(seen, [(1, true, 1, 1, true), (0, true, 0, 0, false)], "(level, arm ended well, prepared, taken, ran)");
    }

    /// Cost of starting a worker, to show the second lock is free per worker: `wall` runs once in the zygote before the
    /// fork loop, and each worker only inherits it across clone. Run with `--ignored --nocapture` on the build with the
    /// lock and on one with it removed; the p50 and p99 should not differ beyond the noise. One script, both numbers.
    #[cfg(target_arch = "x86_64")]
    #[test]
    #[ignore = "a measurement"]
    fn worker_start_cost() {
        // Warm the zygote and the first worker, so the one-time `wall` at zygote start is not counted per sample.
        while READY.lock().unwrap().pop().is_none() {
            prepare(1);
        }
        let mut us = vec![];
        for _ in 0..300 {
            let t = clock();
            let made = hosts().unwrap().start();
            let dt = (clock() - t) / 1000;
            while let Some(s) = READY.lock().unwrap().pop() {
                drop(s);
            }
            if made {
                us.push(dt);
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        us.sort_unstable();
        let q = |f: f64| us[(((us.len() - 1) as f64) * f) as usize];
        println!("worker start us: n={} p50={} p90={} p99={}", us.len(), q(0.5), q(0.9), q(0.99));
    }
    /// From now on every new process of this one fails as when the host's pids.max is reached (EAGAIN); threads still start. The same
    /// fault as in snowglob-dome' zygote tests.
    fn no_more_processes() {
        // clone3 is refused as by an older host: the C library then starts threads with clone, whose flags a filter can see.
        let (enosys, eagain, ok) = (0x0005_0000 | libc::ENOSYS as u32, 0x0005_0000 | libc::EAGAIN as u32, 0x7fff_0000);
        let at = |k| libc::sock_filter { code: 0x20, jt: 0, jf: 0, k };
        let ret = |k| libc::sock_filter { code: 0x06, jt: 0, jf: 0, k };
        let jeq = |k, jt, jf| libc::sock_filter { code: 0x15, jt, jf, k };
        let prog = [
            at(0),
            jeq(libc::SYS_fork as u32, 6, 0),
            jeq(libc::SYS_vfork as u32, 5, 0),
            jeq(libc::SYS_clone3 as u32, 3, 0),
            jeq(libc::SYS_clone as u32, 0, 4),
            at(16),
            libc::sock_filter { code: 0x45, jt: 2, jf: 1, k: libc::CLONE_THREAD as u32 },
            ret(enosys),
            ret(eagain),
            ret(ok),
        ];
        let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr().cast_mut() };
        // SAFETY: the program lives across the call, which copies it.
        unsafe {
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, 2, &fp as *const _ as libc::c_ulong, 0, 0), 0);
        }
    }
    /// A host that gives no process to start the parent of the confined processes (issue 100, 7.7: under a low pids.max a failed
    /// fork ended servers) refuses the machine that wants one, and the next, and ends nobody: the zygote's start returns the host's
    /// error. In a process of its own, as the fault stays there; the controls are the other tests here, whose machines get processes
    /// from the same code, and snowglob-dome' test of the same start without the fault.
    #[test]
    fn a_host_without_processes_refuses_machines_and_ends_nobody() {
        const ALONE: &str = "SNOWGLOB_TEST_NO_PROCESSES";
        if std::env::var_os(ALONE).is_none() {
            let me = std::env::current_exe().unwrap();
            let name = "native::tests::a_host_without_processes_refuses_machines_and_ends_nobody";
            let o =
                std::process::Command::new(me).args(["--exact", name, "--test-threads=1", "--nocapture"]).env(ALONE, "1").output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && out.contains("1 passed"), "with the fault:\n{out}");
            return;
        }
        // Not `start`: it needs one confined process to learn the host's registers, and ends a server's start without it.
        no_more_processes();
        let before = STATS.refused.load(Relaxed);
        for i in 0..2 {
            let r = std::panic::catch_unwind(|| Shadow::default().run_as(Who { fixed: [0; 9], groups: Arc::new([]) }));
            assert!(r.is_ok(), "machine {i}: one that can get no process ended its caller");
        }
        assert_eq!(STATS.refused.load(Relaxed) - before, 2, "each machine is refused");
    }
    /// The nearest `pids.max` counts, and any lower one above it, of version 2 and of version 1's `pids`; `max` is none, and a file
    /// that says something else is not known.
    #[test]
    fn the_lowest_pids_max_above_counts() {
        use std::path::Path;
        let files = |all: &'static [(&'static str, &'static str)]| {
            move |p: &Path| all.iter().find(|(f, _)| Path::new(f) == p).map(|(_, v)| v.to_string())
        };
        let root = Path::new("/c");
        let v2 = "0::/a/b/c\n";
        assert_eq!(pids_max(v2, root, files(&[("/c/a/b/c/pids.max", "max\n"), ("/c/a/pids.max", "3000\n")])), Some(3000));
        assert_eq!(pids_max(v2, root, files(&[("/c/a/b/c/pids.max", "500"), ("/c/a/pids.max", "3000")])), Some(500));
        assert_eq!(pids_max(v2, root, files(&[("/c/a/b/c/pids.max", "max")])), Some(u64::MAX));
        assert_eq!(pids_max("0::/\n", root, files(&[("/c/pids.max", "77")])), Some(77));
        assert_eq!(pids_max(v2, root, files(&[("/c/a/b/pids.max", "many")])), None);
        let v1 = "7:memory:/x\n4:pids:/x/y\n0::/\n";
        assert_eq!(pids_max(v1, root, files(&[("/c/pids/x/pids.max", "900"), ("/c/a/pids.max", "1")])), Some(900));
        assert_eq!(pids_max("", root, files(&[("/c/pids.max", "1")])), Some(u64::MAX));
    }
}
/// Starts of confined processes that go wrong, and mappings that are made only in part. A step of the start that the host refuses must leave
/// no process with the pages of a place that is given to the next one, and an answer of the host's must not be taken for more than it
/// says: a descriptor for a listener, a number for the process that the rest came from. Each test runs in a process of its own, where the
/// fault stays; its control takes the check away (`snowglob_flake::switch`), and the same test must then fail.
#[cfg(test)]
mod starts {
    use super::children::children;
    use super::tests::{alone, listener, on_host, tell};
    use super::*;

    /// Set in the process that a test starts of itself.
    const ALONE: &str = "SNOWGLOB_TEST_STARTS";
    /// One start takes milliseconds. One that never ends is ended, with the test, after so many seconds.
    const LONG: u32 = 15;

    type Switch = fn(&mut std::process::Command);
    /// Run the test `name` in a process of its own, with a check taken away by what `switch` sets. Whether it passed, and what it said.
    fn apart(name: &str, switch: Switch) -> (bool, String) {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("native::starts::{name}"), "--test-threads=1", "--nocapture"]).env(ALONE, "1");
        switch(&mut c);
        let o = c.output().unwrap();
        let said = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned();
        (o.status.success() && said.contains("1 passed"), said)
    }
    /// Whether this is the process that runs the test. If not, it has run there, and passed.
    fn runs_here(name: &str) -> bool {
        if std::env::var_os(ALONE).is_some() {
            return true;
        }
        let (passed, said) = apart(name, |_| ());
        assert!(passed, "{said}");
        false
    }
    /// For a control: the test `name` fails without the check that `switch` takes away, and says `why`.
    fn is_noticed(name: &str, switch: Switch, why: &str) -> String {
        let (passed, said) = apart(name, |_| ());
        assert!(passed, "with the check it has to pass: {said}");
        let (passed, said) = apart(name, switch);
        assert!(!passed && said.contains(why), "the control noticed nothing, or something else: {said}");
        said
    }

    /// One call that the host answers itself and doesn't make: its number, one argument that it must have (which, and its lower half), and the
    /// error. 0 is the answer 0.
    #[derive(Clone, Copy)]
    struct Plant {
        nr: i64,
        arg: Option<(u32, u32)>,
        error: i32,
    }
    /// A parent of confined processes as `open_host` starts it, but behind a filter that answers the call `plant`.
    fn parent(plant: Option<Plant>) -> Host {
        let exe = snowglob_dome::stub::ELF;
        let (bin, frames) = (memfd("zygote", exe.len()), memfd("frames", 4096));
        let (places, [ctl, cmd]) = Places::new();
        let f = |code: u16, jt, jf, k| libc::sock_filter { code, jt, jf, k };
        let Plant { nr, arg, error } = plant.unwrap_or(Plant { nr: -1, arg: None, error: 0 });
        // The number of the call, and the lower half of the argument: where nothing is asked of one, the number again.
        let (at, want) = arg.map_or((0, nr as u32), |(i, k)| (16 + 8 * i, k));
        let prog = [
            f(0x20, 0, 0, 0),
            f(0x15, 0, 3, nr as u32),
            f(0x20, 0, 0, at),
            f(0x15, 0, 1, want),
            f(6, 0, 0, 0x0005_0000 | error as u32),
            f(6, 0, 0, 0x7fff_0000),
        ];
        let fp = libc::sock_fprog { len: prog.len() as u16, filter: prog.as_ptr().cast_mut() };
        // SAFETY: plain calls on descriptors of ours and memory that lives across them; the child makes only such that may come between fork
        // and exec.
        unsafe {
            assert_eq!(libc::pwrite(bin.as_raw_fd(), exe.as_ptr().cast(), exe.len(), 0), exe.len() as isize);
            let mut sv = [0; 2];
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()), 0);
            let (sock, far) = (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1]));
            let on = 1i32;
            assert_eq!(libc::setsockopt(sv[0], libc::SOL_SOCKET, libc::SO_PASSCRED, (&on as *const i32).cast(), 4), 0);
            let (argv, envp) = ([c"zygote".as_ptr(), std::ptr::null()], [std::ptr::null::<i8>()]);
            let zygote = libc::fork();
            if zygote == 0 {
                let hi = [&frames, &ctl, &cmd, &far, &bin].map(|f| libc::fcntl(f.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 100));
                (0..4).for_each(|i| _ = libc::dup2(hi[i], 3 + i as i32));
                if plant.is_some()
                    && (libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 || libc::syscall(libc::SYS_seccomp, 1, 0, &fp) != 0)
                {
                    libc::_exit(98);
                }
                libc::syscall(libc::SYS_execveat, hi[4], c"".as_ptr(), argv.as_ptr(), envp.as_ptr(), libc::AT_EMPTY_PATH);
                libc::_exit(99);
            }
            drop(far);
            let mut hello = [0i64; 2];
            assert_eq!((libc::recv(sv[0], hello.as_mut_ptr().cast(), 16, 0), hello[0]), (16, HELLO), "the parent did not start");
            // As `open_host` has it: so often we look whether the one we wait for is still there.
            let t = libc::timeval { tv_sec: 0, tv_usec: 100_000 };
            assert_eq!(libc::setsockopt(sv[0], libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&t as *const libc::timeval).cast(), 16), 0);
            Host { sock, places, pause: 0, seq: 0, zygote, armed: Default::default() }
        }
    }
    /// End a parent of ours, and with it what it started.
    fn end_parent(h: Host) {
        let pid = h.zygote;
        drop(h);
        // SAFETY: plain calls, on a child of ours that nobody has waited for.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
            assert_eq!(libc::waitpid(pid, std::ptr::null_mut(), 0), pid);
        }
    }

    /// Each step of a start that the host may refuse, one at a time, from the start of the process itself to the last call of its first thread. The start is
    /// refused, and by the time its place is given back, once, no process is left that could map the pages of it; nor does a descriptor of the
    /// one that failed stay with us. Without a fault the same start works: it is the planted one that ends it.
    #[test]
    fn a_start_that_fails_at_any_step_leaves_nobody_with_its_pages() {
        if !runs_here("a_start_that_fails_at_any_step_leaves_nobody_with_its_pages") {
            return;
        }
        // More than one thread for guests, so that some steps come after others of the same kind were done.
        NCPU.store(2, Relaxed);
        let threads = libc::CLONE_VM | libc::CLONE_FS | libc::CLONE_SIGHAND | libc::CLONE_THREAD | libc::CLONE_SYSVSEM;
        let call = |nr, i, k: i32, error| Some(Plant { nr, arg: Some((i, k as u32)), error });
        let steps = [
            ("no fault", None),
            ("the process", call(libc::SYS_clone, 0, libc::SIGCHLD | libc::CLONE_PIDFD, libc::EAGAIN)),
            ("its control pages", call(libc::SYS_mmap, 4, 4, libc::ENOMEM)),
            ("its page of commands", call(libc::SYS_mmap, 4, 5, libc::ENOMEM)),
            ("the handler of a signal", call(libc::SYS_rt_sigaction, 0, libc::SIGSYS, libc::EINVAL)),
            ("a bell", Some(Plant { nr: libc::SYS_pipe2, arg: None, error: libc::EMFILE })),
            ("the signal of a bell", call(libc::SYS_fcntl, 1, 10, libc::EINVAL)),
            ("whom a bell is for", call(libc::SYS_fcntl, 1, 15, libc::EINVAL)),
            ("a thread", call(libc::SYS_clone, 0, threads, libc::EAGAIN)),
            ("a listener", call(libc::SYS_seccomp, 1, 8, libc::EBUSY)),
            ("a listener that is none", call(libc::SYS_seccomp, 1, 8, 0)),
            ("a message to us", Some(Plant { nr: libc::SYS_sendmsg, arg: None, error: libc::ENOBUFS })),
            // After everything was sent: what it got from the host is taken away.
            ("giving up what it was started with", call(libc::SYS_munmap, 0, 0x10000, libc::ENOMEM)),
        ];
        let open = || std::fs::read_dir("/proc/self/fd").unwrap().count();
        for (step, plant) in steps {
            let mut h = parent(plant);
            println!("{step}: starts");
            // SAFETY: a plain call. Should the start never end, this signal ends us.
            unsafe { libc::alarm(LONG) };
            let before = open();
            let started = h.start();
            // At once: this is the moment from which the place may be another's.
            let left = children(h.zygote as u32);
            // SAFETY: as above.
            unsafe { libc::alarm(0) };
            assert_eq!(started, plant.is_none(), "{step}: whether it started");
            if started {
                assert_eq!((left.len(), h.places.freed()), (1, 0), "{step}");
                READY.lock().unwrap().clear();
            } else {
                assert!(left.is_empty(), "{step}: {left:?} may still map the place that was given back");
                assert_eq!(h.places.freed(), 1, "{step}: the place was lost, or given back twice");
                assert_eq!(open(), before, "{step}: descriptors of a start that failed are left");
            }
            println!("{step}: ends");
            end_parent(h);
        }
    }
    /// With any descriptor taken for a listener, the start waits for a stop that never comes: the last step that begins has no end.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_descriptor_taken_for_a_listener_is_noticed() {
        let name = "a_start_that_fails_at_any_step_leaves_nobody_with_its_pages";
        let said = is_noticed(name, |c| _ = c.env("PK_ANYDOOR", "1"), "a listener that is none: starts");
        assert!(!said.contains("a listener that is none: ends"), "{said}");
    }

    /// The number that the parent gives for the new process is the host's answer to it, passed on. If it isn't that of the process that sent
    /// everything else, the start is refused and its process ended; the one with that number, which isn't ours, is left alone. Here all the
    /// rest is honest: listeners, and threads that stop at them.
    #[test]
    fn a_number_that_is_not_the_senders_is_no_start() {
        if !runs_here("a_number_that_is_not_the_senders_is_no_start") {
            return;
        }
        let lanes = NCPU.load(Relaxed) as i64;
        // SAFETY: plain calls; the children make no others, and allocate nothing.
        unsafe {
            let idle = || loop {
                libc::pause();
            };
            let bound = || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            let fork = |f: &dyn Fn()| match libc::fork() {
                0 => {
                    bound();
                    f();
                    idle()
                }
                p => p,
            };
            let neighbour = fork(&|| ());
            let mut sv = [0i32; 2];
            assert_eq!(libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET, 0, sv.as_mut_ptr()), 0);
            let on = 1i32;
            assert_eq!(libc::setsockopt(sv[0], libc::SOL_SOCKET, libc::SO_PASSCRED, (&on as *const i32).cast(), 4), 0);
            let far = sv[1];
            let zygote = fork(&|| {
                let mut m = [0i64; 2];
                if libc::recv(far, m.as_mut_ptr().cast(), 16, 0) != 16 {
                    libc::_exit(1);
                }
                let id = m[0];
                let worker = fork(&|| {
                    let l = listener();
                    (0..=lanes).for_each(|i| tell(far, [id, i, 0], l, 2));
                    (0..=lanes).for_each(|_| {
                        fork(&|| _ = libc::syscall(abi::NR_STOP as i64, 0, 0, 1));
                    });
                });
                tell(far, [id, NEW, neighbour as i64], -1, 0);
                while libc::recv(far, m.as_mut_ptr().cast(), 16, 0) != 4 {}
                // Somebody who doesn't wait for our word has the time to show it.
                libc::usleep(200_000);
                libc::kill(worker, libc::SIGKILL);
                libc::waitpid(worker, std::ptr::null_mut(), 0);
                tell(far, [id, GONE, 0], -1, 0);
            });
            libc::close(far);
            let (places, _files) = Places::new();
            let mut h = Host { sock: OwnedFd::from_raw_fd(sv[0]), places, pause: 0, seq: 0, zygote, armed: Default::default() };
            libc::alarm(LONG);
            let started = h.start();
            // At once: this is the moment from which the place may be another's.
            let left = children(zygote as u32);
            libc::alarm(0);
            let lives = libc::waitpid(neighbour, std::ptr::null_mut(), libc::WNOHANG) == 0;
            libc::kill(neighbour, libc::SIGKILL);
            libc::waitpid(neighbour, std::ptr::null_mut(), 0);
            let freed = h.places.freed();
            end_parent(h);
            assert!(!started, "a process that sent nothing was taken for the one that we started");
            assert!(lives, "a process that isn't ours was ended");
            assert!(left.is_empty(), "{left:?} may still map the place that was given back");
            assert_eq!(freed, 1, "the place was lost, or given back twice");
        }
    }
    /// With the place given back at once, the process that is still to be ended maps it. Here and not in the test of each step, whose processes
    /// end by themselves, and soon.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_place_given_back_before_its_process_is_gone_is_noticed() {
        is_noticed(
            "a_number_that_is_not_the_senders_is_no_start",
            |c| _ = c.env("PK_EARLY", "1"),
            "may still map the place that was given back",
        );
    }
    /// With the number believed, the neighbour is taken for the new process.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_number_that_is_believed_is_noticed() {
        is_noticed(
            "a_number_that_is_not_the_senders_is_no_start",
            |c| _ = c.env("PK_NAMED", "1"),
            "a process that sent nothing was taken for the one that we started",
        );
    }

    /// The host refuses one of several changes to a process's mappings, and what came after it isn't done: a page that was to go is still there.
    /// Nothing runs in that process again, and nobody gets it: the next one of the same guest is another, with no page of the last.
    #[test]
    fn a_process_whose_mappings_changed_in_part_is_not_used_again() {
        if !runs_here("a_process_whose_mappings_changed_in_part_is_not_used_again") {
            return;
        }
        let _one = alone();
        const PAGE: u64 = 0x400;
        // SAFETY: a frame of the test's own, which no guest sees.
        let frame = unsafe { snowglob_flake::Frame::extent(1) }.next().unwrap();
        let page = HostPage { ptr: frame.ptr(), writable: true, exec: false };
        let who = || Who { fixed: [3; 9], groups: Arc::new([]) };
        let used = Arc::new(Used::default());
        let mut s = Shadow { used: used.clone(), ..Default::default() };
        s.run_as(who());
        s.put(PAGE, &page);
        assert!(s.sync(), "an ordinary mapping");
        let first = s.stub.clone().unwrap();
        let has = |pid: i32| on_host(pid).0.iter().any(|p| p.0 == PAGE);
        assert!(has(first.pid), "the page is not where it was put");
        // No page lies there, so the host refuses to change its rights.
        s.ops.push(Op([10, (PAGE + 64) << 12, 4096, 1, 0, 0, 0, 0]));
        s.unmap(PAGE, PAGE + 1);
        let went = s.sync();
        assert!(has(first.pid), "the page went although the change before it was refused: nothing was planted");
        assert!(!went, "changes that were made in part count as made, and a page is mapped that the guest gave up");
        s.recycle();
        assert!(used.idle.lock().unwrap().is_empty(), "it waits to be used again");
        s.run_as(who());
        assert!(s.sync());
        let next = s.stub.clone().unwrap();
        assert!(!Arc::ptr_eq(&first, &next), "it is used again");
        assert_eq!(on_host(next.pid), (vec![], 0), "the next one has pages already");
    }
    /// With a refusal taken for the end of the work, the guest runs on with the page that it gave up.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn changes_made_in_part_that_count_as_made_are_noticed() {
        is_noticed(
            "a_process_whose_mappings_changed_in_part_is_not_used_again",
            |c| _ = c.env("PK_HALFWAY", "1"),
            "changes that were made in part count as made",
        );
    }
}
