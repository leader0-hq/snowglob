//! The machine value, the scheduler, wait queues and object lifetimes.
use crate::queue::Why;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

use snowglob_flurry::hands::{Hands, Lent};
use snowglob_flurry::{Access, RET, VA_LIMIT};
use snowglob_fs::{Cred, Errno, Fs, Ino};

pub use crate::guest::{Memory, Reach};
use crate::mm::{Mm, Note};
use crate::mount::{FsCtx, MntNs, Mount};
use crate::nspace::{NetNs, PidNs, PlainNs, Spaces, UserNs};
use crate::pipe::Pipe;
use crate::signal::*;
use crate::state::*;
use crate::util::{Map, Rng, Table, Weighed, WeighedMap};
use crate::{trace, ConnId, Event, Pid};

/// Preemption quantum in instructions, measured on the machine's own clock.
#[cfg(not(feature = "native"))]
pub const SLICE: u64 = 200_000;
/// Kernel work is charged to `icount` too, so that a budget bounds host time and time passes in
/// system call loops. In instructions: per system call, per signal, and per 2^shift bytes copied.
#[cfg(not(feature = "native"))]
mod cost {
    pub const SYS_COST: u64 = 100;
    pub const SIGNAL_COST: u64 = 500;
    pub const COPY_SHIFT: u32 = 4;
}
/// Time is the host's cycle counter and nothing else, so that the clock page and our kernel agree to the ns.
#[cfg(feature = "native")]
mod cost {
    pub const SLICE: u64 = 2_000_000;
    pub const SYS_COST: u64 = 0;
    pub const SIGNAL_COST: u64 = 0;
    pub const COPY_SHIFT: u32 = 63;
}
pub use crate::smp::{GONE, OUT_MAX};
pub use cost::*;
/// Per page of memory or file given back. It pays for the page's allocation too, which cannot be
/// charged when it happens: that is at a page fault, and which accesses fault depends on slicing.
#[cfg(not(feature = "native"))]
pub const PAGE_COST: u64 = 32;
/// Machine-wide bound on open file descriptions, pipes and sockets.
pub const MAX_FILES: usize = 16384;
/// The numbers that one call names and may wait with; no call that waits names more than a few. What a sendmsg passes on is
/// not among them (`Task::sending`).
pub(crate) const MAX_HELD_FDS: usize = 4;
/// What each process has for nothing: tables and lists beyond these are memory of the machine.
pub(crate) const FREE_FDS: usize = 1024;
pub(crate) const FREE_GROUPS: usize = 64;
/// A path, argument list or environment this long, kept for /proc, is memory of the machine.
const FREE_TEXT: usize = 4096;
/// What one of them takes from the machine.
pub(crate) fn text_bytes(text: &[u8]) -> usize {
    if text.len() > FREE_TEXT {
        text.len()
    } else {
        0
    }
}
/// The items of an epoll set are counted this many at a time, from the first on: a set's few items for nothing, times the sets
/// that the files of a machine allow, were more than a small machine has.
pub(crate) const ITEM_STEP: usize = 64;
pub(crate) fn epoll_bytes(items: usize) -> usize {
    items.div_ceil(ITEM_STEP).saturating_mul(ITEM_STEP.saturating_mul(std::mem::size_of::<crate::state::EpItem>()))
}
/// What the undo entries of a process take from the machine, beyond a few.
pub(crate) fn undo_bytes(entries: usize) -> usize {
    entries.saturating_sub(64).saturating_mul(std::mem::size_of::<(u32, u32, i32)>())
}
/// What the noted waits of threads take from the machine, beyond a few for each thread it can have.
pub(crate) fn wait_bytes(waits: usize) -> usize {
    waits.saturating_sub(4096).saturating_mul(std::mem::size_of::<(Chan, u32)>())
}
/// What a descriptor table of `len` entries takes from the machine.
pub(crate) fn table_bytes(len: usize) -> usize {
    len.saturating_sub(FREE_FDS).saturating_mul(std::mem::size_of::<Option<crate::state::Fd>>())
}

pub type Res = Result<u64, Errno>;
/// Added to a child's exit signal once its parent has run exec.
pub const FORMER: i32 = 0x100;
/// Internal results of a system call handler; never reach the guest.
pub const BLOCK: Errno = Errno(1000);
/// The registers are already final (sigreturn, execve, exit).
pub const DONE: Errno = Errno(1001);
/// The call has done part of its work and goes on at once, so that the host can take the output and
/// signals can interrupt it. `K::done` holds the progress.
pub const MORE: Errno = Errno(1002);
/// In `done` of a call that copies in steps: the rest is the number of bytes so far. Only SIGKILL interrupts it, as on Linux.
pub const BUSY: u64 = 1 << 63;

/// What each CPU runs in guest code, see `Machine::on`. While one does, the machine can't be copied: that CPU would go on writing to
/// pages which the copy and the original both take for their own, and its registers are not in the machine.
#[derive(Debug, Default)]
pub struct On(Vec<(u32, u64)>);
impl On {
    pub fn runs(&self) -> bool {
        self.0.iter().any(|t| t.0 != 0)
    }
}
impl Clone for On {
    fn clone(&self) -> On {
        assert!(!self.runs() || torn(), "a copy of a machine while a CPU runs it: {:?}", self.0);
        On(self.0.clone())
    }
}
impl From<Vec<(u32, u64)>> for On {
    fn from(v: Vec<(u32, u64)>) -> On {
        On(v)
    }
}
impl std::ops::Deref for On {
    type Target = Vec<(u32, u64)>;
    fn deref(&self) -> &Vec<(u32, u64)> {
        &self.0
    }
}
impl std::ops::DerefMut for On {
    fn deref_mut(&mut self) -> &mut Vec<(u32, u64)> {
        &mut self.0
    }
}
/// Whether the machine is inside `Cpus::run`, from its `begin` to its `end`: a CPU may run a guest of it at any moment, not only while
/// `On` says one does. It goes with the machine wherever the engine moves it, and any thread can read it through `&Machine`.
#[derive(Debug, Default)]
pub struct Driven(AtomicBool);
impl Driven {
    pub(crate) fn set(&self, on: bool) {
        self.0.store(on, Relaxed);
    }
    pub(crate) fn get(&self) -> bool {
        self.0.load(Relaxed)
    }
}
impl Clone for Driven {
    /// A copy has not run.
    fn clone(&self) -> Driven {
        assert!(!self.get() || torn(), "a copy of a machine while it runs");
        Driven::default()
    }
}
/// PK_TORN=1: the control of `pk snap` and `pk rest`, copies without stopping the machine. Not in the product.
pub(crate) fn torn() -> bool {
    static TORN: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TORN.get_or_init(|| snowglob_flurry::mem::switch("PK_TORN").is_ok())
}
/// See `Machine::nameless`.
type Nameless = std::sync::Arc<Vec<((Ino, Ino), (Vec<u8>, Vec<u8>))>>;

/// What our kernel keeps on the host for a machine, counted as the processes that run its programs are (`snowglob_flurry::mem::Cost`): on
/// the key whose machine the thread works for, in pages, until the machine goes. A copy of the machine holds as much again.
#[cfg(feature = "native")]
#[derive(Default)]
pub(crate) struct Kept {
    cost: snowglob_flurry::mem::Cost,
    bytes: u64,
}
#[cfg(feature = "native")]
impl Kept {
    fn set(&mut self, bytes: u64) {
        self.bytes = bytes;
        self.cost.give(snowglob_flurry::mem::counted_on());
        self.cost.set(bytes);
    }
}
#[cfg(feature = "native")]
impl Clone for Kept {
    fn clone(&self) -> Kept {
        let mut k = Kept::default();
        k.set(self.bytes);
        k
    }
}

#[derive(Clone)]
pub struct Machine {
    /// Inside a run: see `Driven`. Not part of the state. First, so that the derived `Clone` refuses a running machine before it copies anything.
    pub(crate) driven: Driven,
    /// CPU time of each CPU, ns; and how often a thread left one.
    pub(crate) used: Vec<u64>,
    pub(crate) turns: u64,
    /// The three load averages, times 2^32, when they were reckoned, and when to do it again.
    pub(crate) load: [u64; 3],
    pub(crate) load_was: u64,
    pub(crate) load_at: u64,
    /// Files that are open or mapped and whose last name went: ((file, folder or 0), (name, path of the folder then)).
    pub(crate) nameless: Nameless,
    pub(crate) seed: [u8; 32],
    /// 0 until the first `reseed`; see `K::fork_id`.
    pub(crate) fork_salt: u32,
    /// What `openssl::places` said about the file (see `openssl::id`) that asked last. Not stored.
    pub(crate) generator: crate::openssl::Known,
    pub(crate) tlb: crate::slots::TlbState,
    pub(crate) fs: Fs,
    pub(crate) proc_ino: Ino,
    pub(crate) boot_id: [u8; 16],
    /// Number 0 of each is the first namespace; see `nspace` and `mount`.
    pub(crate) users: Table<UserNs>,
    pub(crate) pidns: Table<PidNs>,
    pub(crate) nets: Table<NetNs>,
    pub(crate) utses: Table<PlainNs>,
    pub(crate) ipcs: Table<PlainNs>,
    pub(crate) cgroups: Table<PlainNs>,
    pub(crate) mntns: Table<MntNs>,
    pub(crate) mounts: Table<Mount>,
    pub(crate) over: crate::mount::Over,
    pub(crate) fscs: Table<FsCtx>,
    pub(crate) fdts: Weighed<FdTable>,
    /// Counts all namespaces and mounts ever made; 0: there was never any but the first.
    pub(crate) ns_serial: u32,
    /// Counts the epoll items ever added or changed: each item's `salt`.
    pub(crate) ep_serial: u64,
    pub(crate) hostname: Arc<[u8]>,
    pub(crate) mem_limit: usize,
    pub(crate) max_procs: usize,
    pub(crate) icount: u64,
    /// Guest time is `time_base + icount`.
    pub(crate) time_base: u64,
    /// Realtime minus guest time.
    pub(crate) wall_off: u64,
    pub(crate) rng: Rng,
    pub(crate) tasks: Map<Task>,
    pub(crate) procs: WeighedMap<Proc>,
    pub(crate) mms: Table<Mm>,
    pub(crate) files: Table<File>,
    pub(crate) pipes: Weighed<Pipe>,
    pub(crate) socks: Weighed<Sock>,
    pub(crate) epolls: Weighed<Vec<EpItem>>,
    pub(crate) eventfds: Table<EventFd>,
    /// How many of them are inotify instances, and the last number that tied two halves of a rename.
    pub(crate) inotifies: u32,
    /// Files with signal-driven I/O on (O_ASYNC by F_SETFL or FIOASYNC), by number, with the descriptor that turned it on, as
    /// Linux's fasync lists have them: whose owner gets SIGIO when they become readable or writable. Sorted.
    pub(crate) fasync: Vec<(u32, u32)>,
    pub(crate) cookie: u32,
    /// Some thread may have a tracer.
    pub(crate) tracing: bool,
    /// Traced threads that have ended and were not asked for yet.
    pub(crate) gone: Vec<crate::ptrace::Gone>,
    pub(crate) timerfds: Table<TimerFd>,
    pub(crate) ttys: Weighed<Tty>,
    pub(crate) shms: Table<Shm>,
    pub(crate) sems: Table<crate::sysv::SemSet>,
    pub(crate) msgqs: Weighed<crate::sysv::MsgQ>,
    pub(crate) posix_msgqs: Weighed<PosixMsgQ>,
    pub(crate) locks: Arc<Vec<Lock>>,
    /// Files of `memfd_create` and their seals, in order; see `seal`.
    pub(crate) seals: Arc<Vec<(Ino, u8)>>,
    pub(crate) waiters: Vec<(Chan, u32)>,
    pub(crate) futexes: Vec<FutexWait>,
    pub(crate) runq: VecDeque<u32>,
    /// Who of them is first. Not part of the state.
    #[cfg_attr(not(feature = "native"), allow(dead_code))]
    pub(crate) clocks: crate::queue::Clocks,
    /// The file of the page at `CLOCK_VA`, 0 while no process maps it. Not stored: a copy finds it in a process that maps it.
    pub(crate) clock_ino: Ino,
    /// The most descriptors a process may have, as `/proc/sys/fs/nr_open` says.
    pub(crate) nr_open: u32,
    /// Epoll sets that have been put into a set, so that an add to any other needs no look at all of them. Not stored: found
    /// again when a machine is read. A set that no longer is in one may stay; it only costs the look.
    pub(crate) watched: std::collections::BTreeSet<u32>,
    /// Who asked for random bytes, if somebody wants to know; see `watch_random`. Not stored.
    /// The callers noted and the bytes they take, while the host watches.
    pub(crate) drawn: Option<(usize, Vec<crate::Drawn>)>,
    /// Bytes of long lists of groups and long texts of processes, see `count_tables`. Made from the processes, so not part of a snapshot.
    pub(crate) tables: usize,
    /// The queues and tables as the one account of who holds how much memory has them, see `count_kept`. Not part of the state.
    #[cfg(feature = "native")]
    pub(crate) kept: Kept,
    /// Something changed that a CPU in guest code may have to know: see `K::flush`. Not part of the state.
    pub(crate) attn: bool,
    /// Processor time of all CPUs, ours included, ns. Not part of the state.
    #[cfg(feature = "native")]
    pub(crate) busy: u64,
    /// What each CPU runs in guest code: thread or 0, and when its slice began. Not part of the state.
    /// One list, as every switch writes it: two would be two lines of the cache that go from CPU to CPU.
    pub(crate) on: On,
    /// Processes that a signal stops, while a thread of theirs may still run on another CPU: nobody is told before it is back.
    pub(crate) halting: Vec<(Pid, i32)>,
    /// Thread that takes process-wide signals if it can, or 0.
    pub(crate) prefer: u32,
    /// Some thread may not run everywhere.
    pub(crate) pinned: bool,
    /// The thread that had the last signal of a CPU timer.
    pub(crate) turn: u32,
    /// Running task, or 0. It keeps the CPU across `run` calls until its slice ends.
    pub(crate) cur: u32,
    pub(crate) slice_start: u64,
    pub(crate) slice_end: u64,
    /// Always `u64::MAX`: of the engines for RISC-V. It is still here because stored machines have it.
    pub(crate) reservation: u64,
    /// No timer expires before this (it may be early, never late).
    pub(crate) next_timer: u64,
    /// Host connection and the guest socket it feeds.
    pub(crate) conns: Vec<(ConnId, u32)>,
    pub(crate) next_conn: ConnId,
    /// Host-fed stdin pipes and terminals by spawned pid.
    pub(crate) stdin: Vec<(Pid, u32)>,
    pub(crate) host_ttys: Vec<(Pid, u32)>,
    pub(crate) next_pid: u32,
    pub(crate) next_port: u16,
    pub(crate) next_shm: u32,
    /// Files mapped executable by some process; None when mappings changed since. A cache.
    pub(crate) xinos: Option<Arc<[Ino]>>,
    /// Files mapped private, which may hold copies of their pages, and by which address space, in order; None until asked for. A
    /// cache kept up to date: a pair may stay while that space maps the file shared only.
    pub(crate) pinos: Option<Arc<Vec<(Ino, u32)>>>,
    #[cfg(feature = "native")]
    /// See `guess`.
    pub(crate) hints: crate::guess::Hints,
    /// Pages given back since the main loop last charged for them. Always 0 between runs.
    pub(crate) freed: u64,
    pub(crate) mem_used: usize,
    /// When unused room of empty queues was last given back, in calls.
    pub(crate) swept: u64,
    pub(crate) syscalls: u64,
    pub(crate) out: Vec<Event>,
    pub(crate) out_bytes: usize,
    /// The host connects guests to the outside.
    pub(crate) outbound: bool,
    /// Datagrams to the resolver that wait for an answer, and the socket each came from.
    pub(crate) queries: Vec<(u64, u32)>,
    pub(crate) next_query: u64,
}

/// The registers of the running thread. The compiled engine works on those in the `Cpu`; with confined processes they are
/// beside it, and change places with those of the next thread, so nothing is copied under the lock.
#[cfg(feature = "native")]
macro_rules! regs {
    ($k:expr) => {
        (*$k.regs)
    };
}
#[cfg(not(feature = "native"))]
macro_rules! regs {
    ($k:expr) => {
        $k.cpu.regs
    };
}
pub(crate) use regs;

/// A machine together with the CPU it runs on.
pub struct K<'a> {
    pub m: &'a mut Machine,
    pub cpu: Hands<'a>,
    #[cfg(feature = "native")]
    pub regs: &'a mut Box<snowglob_flurry::Regs>,
    /// Scratch state of the system call being handled.
    pub chans: Vec<Chan>,
    pub until: Option<u64>,
    pub done: u64,
    /// The call blocked before and is running again.
    pub resumed: bool,
    /// The call installed a temporary signal mask.
    pub masked: bool,
    /// The host's CPU that runs this.
    pub vcpu: usize,
    /// Descriptors and files this turn resolved; they are held if the call waits or gives up the lock.
    pub resolved: std::cell::RefCell<Vec<(u64, u32)>>,
}

/// Controls of the tests. PK_LOSTWAKE=N: every Nth time that somebody waits on a socket and is to be woken, nobody is. PK_LOSTCHILD=N: from
/// the Nth time on, no parent is woken that waits for a child to end or to stop (an end wakes twice, so one lost wake would not show).
fn forgets(c: Chan) -> bool {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    static N: std::sync::OnceLock<[u64; 2]> = std::sync::OnceLock::new();
    static AT: AtomicU64 = AtomicU64::new(1);
    let read = |v: Result<String, _>| v.ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let [socket, child] =
        *N.get_or_init(|| [read(snowglob_flurry::mem::switch("PK_LOSTWAKE")), read(snowglob_flurry::mem::switch("PK_LOSTCHILD"))]);
    match c {
        Chan::SockR(_) | Chan::SockW(_) | Chan::SockQ(_) if socket != 0 => AT.fetch_add(1, Relaxed).is_multiple_of(socket),
        Chan::Child(_) if child != 0 => AT.fetch_add(1, Relaxed) >= child,
        _ => false,
    }
}
impl Machine {
    pub fn now_at(&self, icount: u64) -> u64 {
        self.time_base.wrapping_add(icount)
    }
    pub fn timer_at(&mut self, t: u64) {
        self.next_timer = self.next_timer.min(t);
    }
    pub fn task(&self, tid: u32) -> Option<&Task> {
        self.tasks.get(tid)
    }
    /// The leader thread of a process, or the first that is left: whose descriptors and fs context /proc shows.
    pub fn leader_task(&self, p: &Proc) -> Option<&Task> {
        p.threads
            .iter()
            .find_map(|&id| self.tasks.get(id).filter(|t| t.tid == p.pid))
            .or_else(|| p.threads.iter().find_map(|&id| self.tasks.get(id)))
    }
    /// The thread that /proc shows: the thread `tid` of this process, or for 0 `leader_task`.
    pub(crate) fn shown_task(&self, p: &Proc, tid: u32) -> Option<&Task> {
        if tid == 0 {
            self.leader_task(p)
        } else {
            self.tasks.get(tid).filter(|_| p.threads.contains(&tid))
        }
    }
    /// The table of descriptors that /proc shows: that of `shown_task`.
    pub(crate) fn shown_fdt(&self, p: &Proc, tid: u32) -> Option<&FdTable> {
        self.fdts.get(self.shown_task(p, tid)?.fdt)
    }
    pub fn emit(&mut self, e: Event) {
        match (&e, self.out.last_mut()) {
            (Event::Output { pid, fd, data }, Some(Event::Output { pid: p, fd: f, data: d })) if pid == p && fd == f => {
                self.out_bytes += data.len();
                d.extend_from_slice(data);
                return;
            }
            (Event::ConnData { conn, data }, Some(Event::ConnData { conn: c, data: d })) if conn == c => {
                self.out_bytes += data.len();
                d.extend_from_slice(data);
                return;
            }
            (Event::Sync, Some(Event::Sync)) => return,
            _ => {}
        }
        self.out_bytes += 64
            + match &e {
                Event::Output { data, .. } | Event::ConnData { data, .. } | Event::Datagram { data, .. } => data.len(),
                _ => 0,
            };
        self.out.push(e);
    }

    /// Threads that run or could.
    pub fn runnable(&self) -> usize {
        self.on.iter().filter(|o| !matches!(o.0, 0 | GONE) && o.0 != self.cur).count() + (self.cur != 0) as usize + self.runq.len()
    }
    /// The load averages: since the last sample nothing ran.
    pub fn loads(&self, now: u64) -> [f64; 3] {
        let idle = now.saturating_sub(self.load_was) as f64 / 1e9;
        std::array::from_fn(|i| self.load[i] as f64 / 4294967296.0 * (-idle / [60.0, 300.0, 900.0][i]).exp())
    }
    /// About once a second while something runs. `busy`: how long it surely did; before that, nothing is assumed.
    #[cold]
    pub fn sample_load(&mut self, now: u64, busy: u64) {
        let (n, was) = (self.runnable() as f64, now.saturating_sub(self.load_was));
        let busy = was.min(busy.max(2_000_000_000)) as f64 / 1e9;
        self.load = std::array::from_fn(|i| {
            let e = |s: f64| (-s / [60.0, 300.0, 900.0][i]).exp();
            (self.load[i] as f64 * e(was as f64 / 1e9) + n * 4294967296.0 * (1.0 - e(busy))) as u64
        });
        (self.load_was, self.load_at) = (now, now + 1_000_000_000);
    }

    // ---- waiting ----
    pub fn make_ready(&mut self, tid: u32) {
        if self.tasks.get(tid).is_some_and(|t| t.run == Run::Blocked) {
            self.forget_waits(|t| t == tid);
            self.ready(tid);
        }
    }
    /// A blocked thread that waits for nothing any more gets its turn.
    fn ready(&mut self, tid: u32) {
        if let Some(t) = self.tasks.get_mut(tid).filter(|t| t.run == Run::Blocked) {
            t.run = Run::Ready;
            self.line_up(tid, Why::Woken);
        }
    }
    /// The room the list of waits has after `more` of them. It grows by an eighth, not by half again: all of it is charged.
    fn wait_capacity(&self, more: usize) -> usize {
        let need = self.waiters.len().saturating_add(more);
        if need <= self.waiters.capacity() {
            self.waiters.capacity()
        } else {
            need.saturating_add(need / 8).saturating_add(64)
        }
    }
    /// Drops the waits of these threads, and gives back the room of a list that was long.
    fn forget_waits(&mut self, whose: impl Fn(u32) -> bool) {
        self.waiters.retain(|w| !whose(w.1));
        if self.waiters.capacity() > self.waiters.len().saturating_mul(2).saturating_add(4096) {
            let held = wait_bytes(self.waiters.capacity());
            self.waiters.shrink_to(self.waiters.len().saturating_mul(2).saturating_add(4096));
            if held != wait_bytes(self.waiters.capacity()) {
                self.share_memory();
            }
        }
    }
    pub fn wake(&mut self, c: Chan) {
        // Who asked for SIGIO hears of it (`fasync`): a look at a few files, and none on most machines.
        if !self.fasync.is_empty() {
            self.sigio(c);
        }
        // What stirs a socket concerns those who wait for its queue, too.
        if let Chan::SockW(i) = c {
            self.wake(Chan::SockQ(i));
        }
        self.wake_only(c);
    }
    /// `wake` for these waiters alone: news of a socket's own send buffer is none for who waits for room in its queue.
    pub fn wake_only(&mut self, c: Chan) {
        if matches!(c, Chan::SockR(_) | Chan::SockW(_) | Chan::SockQ(_) | Chan::Child(_))
            && self.waiters.iter().any(|w| w.0 == c)
            && forgets(c)
        {
            return;
        }
        // Those who waited for it, the first first, and their other waits in one pass: a thread can wait for every file of
        // the machine, and many threads for the same.
        let mut seen = std::collections::BTreeSet::new();
        let woken: Vec<u32> = self.waiters.iter().filter(|w| w.0 == c && seen.insert(w.1)).map(|w| w.1).collect();
        if woken.is_empty() {
            return;
        }
        self.forget_waits(|t| seen.contains(&t));
        woken.into_iter().for_each(|tid| self.ready(tid));
    }
    /// Finish a futex wait with `ret`.
    pub fn futex_done(&mut self, tid: u32, ret: u64) {
        if let Some(t) = self.tasks.get_mut(tid) {
            if t.trace.halt.sig != 0 {
                // Its tracer is looking at the registers.
                t.trace.woken = Some(ret);
                return;
            }
            t.regs.x[RET] = ret;
            t.in_sys = false;
            t.until = None;
            self.make_ready(tid);
        }
    }
    pub fn futex_wake(&mut self, key: FutexKey, n: usize, mask: u32) -> usize {
        let mut woken = Vec::new();
        self.futexes.retain(|w| {
            let hit = woken.len() < n && w.key == key && w.mask & mask != 0;
            if hit {
                woken.push(w.tid);
            }
            !hit
        });
        for &t in &woken {
            self.futex_done(t, 0);
        }
        woken.len()
    }
    /// Earliest timer, exactly.
    pub fn earliest_timer(&self) -> Option<u64> {
        let tasks = self.tasks.iter().filter(|t| t.1.run == Run::Blocked).filter_map(|t| t.1.until);
        let its = self
            .procs
            .iter()
            .filter(|p| p.1.exit.is_none())
            .flat_map(|(_, p)| std::iter::once(p.itimer.at).chain(p.timers.iter().filter(|t| t.cpu.is_none()).map(|t| t.t.at)));
        let fds = self.timerfds.iter().map(|t| t.1.t.at);
        tasks.chain(its.chain(fds).filter(|&t| t != 0)).min()
    }
    /// Expiries of a periodic timer up to `now`; re-arms it.
    fn expire(t: &mut Itimer, now: u64) -> u64 {
        if t.at == 0 || t.at > now {
            return 0;
        }
        if t.every == 0 {
            t.at = 0;
            return 1;
        }
        let n = (now - t.at) / t.every + 1;
        t.at = t.at.saturating_add(n.saturating_mul(t.every));
        n
    }
    /// Everything `fire_timers` looks at.
    #[cfg(not(feature = "native"))]
    fn timers_len(&self) -> usize {
        self.tasks.len() + self.timerfds.len() + self.procs.iter().map(|(_, p)| 1 + p.timers.len()).sum::<usize>()
    }
    pub fn fire_timers(&mut self, now: u64) {
        let due: Vec<u32> =
            self.tasks.iter().filter(|(_, t)| t.run == Run::Blocked && t.until.is_some_and(|u| u <= now)).map(|t| t.0).collect();
        for tid in due {
            if let Some(i) = self.futexes.iter().position(|w| w.tid == tid) {
                self.futexes.remove(i);
                self.futex_done(tid, -(Errno::ETIMEDOUT.0 as i64) as u64);
            } else {
                self.make_ready(tid);
            }
        }
        for pid in self.procs.keys() {
            let Some(p) = self.procs.get(pid) else { continue };
            if p.exit.is_some() || (p.itimer.at == 0 && p.timers.is_empty()) {
                continue;
            }
            let Some(p) = self.procs.get_mut(pid) else { continue };
            let mut sigs = Vec::new();
            if Self::expire(&mut p.itimer, now) > 0 {
                sigs.push((0, SigInfo { sig: SIGALRM, code: SI_KERNEL, ..Default::default() }));
            }
            // Process-directed ones only; a thread's queue is not looked at.
            let pending = std::mem::take(&mut p.pending.q);
            for t in p.timers.iter_mut().filter(|t| t.cpu.is_none()) {
                let n = Self::expire(&mut t.t, now);
                if n > 0 && t.sig != 0 {
                    let own = self.tasks.get(t.tid);
                    let mut q = pending.iter().chain(own.iter().flat_map(|t| t.pending.q.iter()));
                    let waiting = q.any(|s| s.code == SI_TIMER && s.pid == t.id);
                    t.over = if waiting { t.over.saturating_add(n) } else { n - 1 };
                    if waiting {
                        // One signal per timer at a time.
                        continue;
                    }
                    sigs.push((t.tid, SigInfo { sig: t.sig, code: SI_TIMER, pid: t.id, uid: 0, val: t.val }));
                }
            }
            p.pending.q = pending;
            for (tid, s) in sigs {
                self.send_sig(pid, (tid != 0).then_some(tid), s);
            }
        }
        let ids: Vec<u32> = self.timerfds.iter().filter(|t| t.1.t.at != 0 && t.1.t.at <= now).map(|t| t.0).collect();
        for id in ids {
            if let Some(t) = self.timerfds.get_mut(id) {
                t.fired = t.fired.saturating_add(Self::expire(&mut t.t, now));
                t.gen += 1;
            }
            self.wake(Chan::Timer(id));
        }
        self.next_timer = self.earliest_timer().unwrap_or(u64::MAX);
    }

    // ---- open files ----
    pub fn new_file(&mut self, kind: FileKind, flags: u32, ino: Ino) -> Result<u32, Errno> {
        if self.files.len() >= MAX_FILES {
            return Err(Errno::ENFILE);
        }
        if ino != 0 {
            self.fs.incref(ino);
        }
        Ok(self.files.insert(File {
            refs: 1,
            flags,
            pos: 0,
            ino,
            m: NO_MOUNT,
            kind,
            owner: 0,
            owner_kind: 0,
            sig: 0,
            owner_ids: (0, 0),
            own: None,
        }))
    }
    pub fn hold_file(&mut self, id: u32) {
        if let Some(f) = self.files.get_mut(id) {
            f.refs = f.refs.saturating_add(1);
        }
    }
    /// Drop one reference. Iterative, because sockets can carry descriptors of sockets.
    pub fn drop_file(&mut self, id: u32) {
        self.drop_files([id]);
    }
    /// One reference of each of these, at once: see `unwatch`.
    pub fn drop_files(&mut self, ids: impl IntoIterator<Item = u32>) {
        let mut ended = Vec::new();
        ids.into_iter().for_each(|id| self.drop_into(id, &mut ended));
        self.unwatch(ended);
    }
    /// The epoll sets forget files that are gone. One look at all their items for all the files, as a process can end with thousands of them:
    /// a look for each took a quarter of a second for 8,000 files in 8 sets, and nobody can interrupt it. Before any file is made, which could
    /// get the number of one of them.
    fn unwatch(&mut self, mut ended: Vec<u32>) {
        ended.sort_unstable();
        let gone = |i: &crate::state::EpItem| ended.binary_search(&i.file).is_ok();
        let sets = if ended.is_empty() { vec![] } else { self.epolls.iter().filter(|e| e.1.iter().any(gone)).map(|e| e.0).collect() };
        for e in sets {
            if let Some(e) = self.epolls.get_mut(e) {
                e.retain(|i| !gone(i));
            }
        }
    }
    /// `drop_file`, but for the epoll sets: they still have the files of `ended`.
    fn drop_into(&mut self, id: u32, ended: &mut Vec<u32>) {
        let mut todo = vec![id];
        while let Some(id) = todo.pop() {
            let Some(f) = self.files.get_mut(id) else { continue };
            f.refs = f.refs.saturating_sub(1);
            if f.refs > 0 {
                continue;
            }
            let Some(f) = self.files.remove(id) else { continue };
            if let Ok(at) = self.fasync.binary_search_by_key(&id, |a| a.0) {
                self.fasync.remove(at);
            }
            // The control of `bombs` in tests/hostile.rs: a look for each, as until 27 December 2026.
            if crate::slots::fault("PK_UNWATCHEACH") {
                self.unwatch(vec![id]);
            } else if self.epolls.len() > 0 {
                ended.push(id);
            }
            if self.locks.iter().any(|l| matches!(l.owner, LockOwner::File(x) | LockOwner::Flock(x) if x == id)) {
                Arc::make_mut(&mut self.locks).retain(|l| !matches!(l.owner, LockOwner::File(x) | LockOwner::Flock(x) if x == id));
                self.wake(Chan::Lock);
            }
            match f.kind {
                FileKind::Pipe(p, r, w) => self.drop_pipe(p, r, w),
                FileKind::Sock(s) => self.close_sock(s, &mut todo),
                FileKind::Epoll(e) => {
                    self.epolls.remove(e);
                    self.watched.remove(&e);
                }
                FileKind::Event(e) => self.inotifies -= self.eventfds.remove(e).is_some_and(|e| e.notes.is_some()) as u32,
                FileKind::Reg | FileKind::Dir => self.note(
                    f.ino,
                    if f.flags & crate::vfs::O_ACCMODE != 0 { crate::inotify::CLOSE_WRITE } else { crate::inotify::CLOSE_NOWRITE },
                ),
                FileKind::Timer(t) => drop(self.timerfds.remove(t)),
                FileKind::Tty(t) => self.drop_tty(t, false),
                FileKind::Ptm(t) => self.drop_tty(t, true),
                FileKind::PosixMsgQ(q) => self.drop_posix_msgq(q),
                _ => {}
            }
            if f.ino != 0 {
                self.fs.decref(f.ino);
                self.note_gone(f.ino);
            }
        }
    }
    pub fn drop_pipe(&mut self, id: u32, r: bool, w: bool) {
        let Some(p) = self.pipes.get_mut(id) else { return };
        if r {
            p.readers = p.readers.saturating_sub(1);
        }
        if w {
            p.writers = p.writers.saturating_sub(1);
        }
        let (nr, nw) = (p.readers, p.writers);
        if r && nr == 0 {
            p.wgen += 1;
        }
        if w && nw == 0 {
            p.rgen += 1;
        }
        if nr == 0 && nw == 0 {
            if let Some(p) = self.pipes.remove(id).filter(|p| p.fifo != 0) {
                self.fs.decref(p.fifo);
            }
        }
        if r && nr == 0 {
            self.wake(Chan::PipeW(id));
        }
        if w && nw == 0 {
            self.wake(Chan::PipeR(id));
        }
    }
    /// A descriptor of a POSIX message queue is gone: the queue itself goes when it was unlinked and nobody holds it.
    pub fn drop_posix_msgq(&mut self, id: u32) {
        let Some(q) = self.posix_msgqs.get_mut(id) else { return };
        q.refs = q.refs.saturating_sub(1);
        if q.refs == 0 && q.unlinked {
            self.mq_remove(id);
        }
    }
    /// Pages for a new pipe: as Linux, 16, or 2 when there are very many.
    pub fn pipe_pages(&self) -> usize {
        if self.buf_cap() < 65536 {
            crate::queues::LEAST_PAGES
        } else {
            16
        }
    }
    /// Buffer size for new sockets. Shrinks when a guest makes very many.
    pub fn buf_cap(&self) -> usize {
        if self.pipes.len() + self.socks.len() < 512 {
            65536
        } else {
            4096
        }
    }
    // ---- tables of descriptors ----
    pub(crate) fn fdt(&self, id: u32) -> &FdTable {
        self.fdts.get(id).expect("descriptor table")
    }
    /// A copy of a table for one user, which ends where the highest open descriptor is, as Linux makes it. `new_fdt` takes it.
    pub(crate) fn copy_fdt(&self, id: u32) -> FdTable {
        let t = self.fdt(id);
        let len = if t.fds.len() > FREE_FDS { t.used() } else { t.fds.len() };
        FdTable { users: 1, fds: t.fds[..len].to_vec(), fd_hint: t.fd_hint }
    }
    /// A table from a copy: it holds each of its files.
    pub(crate) fn new_fdt(&mut self, t: FdTable) -> u32 {
        t.fds.iter().flatten().for_each(|f| self.hold_file(f.file));
        self.fdts.insert(t)
    }
    /// The table of a new thread or process: the copy made for it, or else that of its maker, with one user more.
    pub(crate) fn child_fdt(&mut self, shared: u32, copy: Option<FdTable>) -> u32 {
        if let Some(copy) = copy {
            return self.new_fdt(copy);
        }
        if let Some(t) = self.fdts.get_mut(shared) {
            t.users = t.users.saturating_add(1);
        }
        shared
    }
    /// One user less. With the last one its files are closed.
    pub(crate) fn drop_fdt(&mut self, id: u32, pid: Pid) {
        let Some(t) = self.fdts.get_mut(id) else { return };
        t.users = t.users.saturating_sub(1);
        if t.users > 0 {
            return;
        }
        self.close_fds(id, pid, |_, _| true);
        self.fdts.remove(id);
        // Its number is given out again: no lock of it may stay.
        if self.locks.iter().any(|l| l.owner == LockOwner::Table(id)) {
            Arc::make_mut(&mut self.locks).retain(|l| l.owner != LockOwner::Table(id));
            self.wake(Chan::Lock);
        }
    }
    /// Close the descriptors of a table that `pick` chooses, as the process `pid`.
    pub fn close_fds(&mut self, table: u32, pid: Pid, pick: impl Fn(usize, &Fd) -> bool) {
        let Some(t) = self.fdts.get_mut(table) else { return };
        let mut gone = Vec::new();
        for (i, f) in t.fds.iter_mut().enumerate() {
            if f.as_ref().is_some_and(|f| pick(i, f)) {
                gone.extend(f.take());
                t.fd_hint = t.fd_hint.min(i);
            }
        }
        let mut ended = Vec::new();
        for f in gone {
            self.unlock_fd(table, pid, f.file);
            self.drop_into(f.file, &mut ended);
        }
        self.unwatch(ended);
    }
    /// What close(2) does beyond emptying the slot.
    pub fn release_fd(&mut self, table: u32, pid: Pid, file: u32) {
        self.unlock_fd(table, pid, file);
        self.drop_file(file);
    }
    /// Whoever closes a file loses the record locks that its table has on it, and its process the notification of a queue.
    fn unlock_fd(&mut self, table: u32, pid: Pid, file: u32) {
        self.mq_flush(pid, file);
        let ino = self.files.get(file).map_or(0, |f| f.ino);
        let owner = LockOwner::Table(table);
        if ino != 0 && self.locks.iter().any(|l| l.ino == ino && l.owner == owner) {
            Arc::make_mut(&mut self.locks).retain(|l| !(l.ino == ino && l.owner == owner));
            self.wake(Chan::Lock);
        }
    }

    // ---- processes ----
    /// `None`: all are taken.
    pub fn new_pid(&mut self) -> Option<u32> {
        for _ in 0..32768 {
            let p = self.next_pid;
            self.next_pid = if p >= 32767 { 300 } else { p + 1 };
            if !self.pid_in_use(p) {
                // A number in another namespace may not lead to the new process. (Nor a pidfd: see `forget_reaped`.)
                if self.pidns.len() > 1 {
                    for n in self.pidns.iter().map(|n| n.0).collect::<Vec<_>>() {
                        if self.pidns.get(n).is_some_and(|n| n.map.iter().any(|e| e.1 == p)) {
                            if let Some(n) = self.pidns.get_mut(n) {
                                n.map.retain(|e| e.1 != p);
                            }
                        }
                    }
                }
                return Some(p);
            }
        }
        None
    }
    pub fn drop_mm(&mut self, id: u32) {
        let Some(mm) = self.mms.get_mut(id) else { return };
        mm.users = mm.users.saturating_sub(1);
        if mm.users > 0 {
            return;
        }
        let Some(mm) = self.mms.remove(id) else { return };
        self.hints.end(&mm.guess, mm.first_writes());
        self.freed += mm.freed + mm.present() as u64;
        self.xinos = None;
        if let Some(p) = self.pinos.as_mut().filter(|p| p.iter().any(|e| e.1 == id)) {
            Arc::make_mut(p).retain(|e| e.1 != id);
        }
        self.mem_used = self.mem_used.saturating_sub(mm.charged);
        self.share_memory();
        let shm: Vec<u32> = mm.vmas().iter().filter(|v| v.shm != 0).map(|v| v.shm - 1).collect();
        mm.release(&mut self.fs);
        self.shm_detached(&shm);
    }
    /// Remove a thread that will not run again.
    fn reap_task(&mut self, tid: u32, status: i32) {
        #[cfg(feature = "native")]
        {
            self.attn = true;
            self.clocks.gone(tid);
            // The slice that it did not finish, here or on another CPU. For a short program that is all it ever had.
            let since = if tid == self.cur { Some(self.slice_start) } else { self.on.iter().find(|o| o.0 == tid).map(|o| o.1) };
            let used = since.map_or(0, |s| self.icount.saturating_sub(s));
            if let Some(p) = self.tasks.get(tid).map(|t| t.pid).and_then(|p| self.procs.get_mut(p)) {
                p.cpu += used;
            }
            // It may still be on another CPU, and exec gives its number to another thread at once.
            self.on.iter_mut().filter(|o| o.0 == tid).for_each(|o| o.0 = GONE);
        }
        // A process whose leader thread goes keeps who that was.
        if let Some(t) = self.tasks.get(tid).filter(|t| t.tid == t.pid) {
            let (pid, creds, nice) = (t.pid, t.creds.clone(), t.nice);
            if let Some(p) = self.procs.get_mut(pid) {
                (p.left, p.nice) = (Some(creds), nice);
            }
        }
        self.leaves_fifo(tid);
        self.release_files(tid);
        let gone = self.tasks.remove(tid);
        self.forget_waits(|t| t == tid);
        self.futexes.retain(|w| w.tid != tid);
        self.runq.retain(|&t| t != tid);
        if self.cur == tid {
            self.cur = 0;
        }
        if let Some(t) = gone {
            // The first thread's places stay as long as its process.
            if t.tid != t.pid {
                self.unmount_on_proc(t.pid, t.tid);
            }
            self.trace_ended(&t, status);
        }
    }
    /// End one thread, and the process with its last thread. `status` is a raw wait status.
    pub fn exit_task(&mut self, tid: u32, status: i32) {
        let Some(t) = self.tasks.get(tid) else { return };
        let (pid, clear, robust, fsc, fdt) = (t.pid, t.clear_tid, t.robust, t.fsc, t.fdt);
        if let (Some(p), true) = (self.procs.get(pid), robust != 0) {
            self.robust_exit(p.mm, self.vpid(p.ns.pid, tid), robust);
        }
        let spawned = self.procs.get(pid).is_some_and(|p| p.spawned);
        let exit_cwd = if spawned { self.fscs.get(fsc).and_then(|c| self.path_seen(c.cwd, c.root).ok()).map(|p| p.0) } else { None };
        self.connect_ends(tid);
        self.drop_fdt(fdt, pid);
        self.reap_task(tid, status);
        self.wake(Chan::Vfork(tid));
        self.drop_fsc(fsc);
        self.pi_exit(tid);
        let Some(p) = self.procs.get_mut(pid) else { return };
        p.threads.retain(|&t| t != tid);
        let (last, mm) = (p.threads.is_empty(), p.mm);
        // It may have been the one that was woken for a signal of the process.
        self.pass_on(pid);
        if clear != 0 {
            let shared = self.mms.get(mm).is_some_and(|m| m.users > 1);
            if !last || shared {
                let _ = self.mm_write(mm, clear, &0u32.to_le_bytes());
                if let Some(k) = self.futex_key(mm, clear) {
                    self.futex_wake(k, 1, u32::MAX);
                }
            }
        }
        if last {
            self.exit_proc(pid, status, exit_cwd);
        } else {
            self.parent_thread_ended(pid, tid);
        }
    }
    /// The thread `old` of `pid` is called `pid` now.
    pub(crate) fn parent_renumber(&mut self, pid: Pid, old: u32) {
        let kids: Vec<u32> = self.procs.iter().filter(|(_, c)| c.ppid == pid).flat_map(|(_, c)| c.threads.clone()).collect();
        for t in kids {
            if let Some(t) = self.tasks.get_mut(t).filter(|t| t.trace.maker == old) {
                t.trace.maker = pid;
            }
        }
    }
    /// As on Linux, the parent of a child is the thread that made it: its end sends the parent-death signal, though the
    /// process goes on, and another of its threads takes the child over.
    fn parent_thread_ended(&mut self, pid: Pid, gone: u32) {
        let heir =
            self.procs.get(pid).and_then(|p| p.threads.iter().copied().find(|&t| t == self.cur).or_else(|| p.threads.first().copied()));
        let Some(heir) = heir else { return };
        for k in self.procs.iter().filter(|(_, c)| c.ppid == pid && c.exit.is_none()).map(|c| c.0).collect::<Vec<_>>() {
            let Some(c) = self.procs.get(k) else { continue };
            let (death, threads) = (c.pdeathsig, c.threads.clone());
            let mut its = false;
            for t in threads {
                if let Some(t) = self.tasks.get_mut(t).filter(|t| t.trace.maker == gone) {
                    (t.trace.maker, its) = (heir, true);
                }
            }
            if its && death != 0 {
                self.send_sig(k, None, SigInfo { sig: death, code: SI_USER, pid, ..Default::default() });
            }
        }
    }
    /// Kill every thread of a process.
    /// The process to end at the memory limit, as Linux chooses (`oom_badness`); the control of a test (PK_OOMSELF=1) chooses
    /// none, so that the one that needs the page goes, as before.
    fn oom_victim(&self) -> Option<Pid> {
        if snowglob_flurry::mem::switch("PK_OOMSELF").is_ok() {
            return None;
        }
        let live = self.procs.iter().filter(|(_, p)| p.exit.is_none());
        let sizes = live.filter_map(|(i, p)| Some((i, p.oom_adj, self.held_pages(p)?)));
        oom_choice(sizes, self.mem_limit as u64)
    }
    /// What a process holds for the choice at the memory limit, as Linux counts it: resident pages and page tables (here the list of
    /// mappings). None without memory of its own.
    pub(crate) fn held_pages(&self, p: &Proc) -> Option<u64> {
        let m = self.mms.get(p.mm)?;
        let (files, memory) = m.file_pages(&self.fs, m.vmas().iter());
        Some((m.present() as u64).saturating_add(files).saturating_add(memory).saturating_add(m.list_frames() as u64))
    }
    pub fn exit_group(&mut self, pid: Pid, status: i32) {
        let Some(p) = self.procs.get(pid) else { return };
        let (mm, ns, spawned) = (p.mm, p.ns.pid, p.spawned);
        let mut exit_cwd = None;
        for t in p.threads.clone() {
            if let Some(head) = self.tasks.get(t).map(|t| t.robust).filter(|&r| r != 0) {
                self.robust_exit(mm, self.vpid(ns, t), head);
            }
            self.connect_ends(t);
            if let Some(task) = self.tasks.get(t) {
                let (fsc, fdt) = (task.fsc, task.fdt);
                if spawned && exit_cwd.is_none() {
                    exit_cwd = self.fscs.get(fsc).and_then(|c| self.path_seen(c.cwd, c.root).ok()).map(|p| p.0);
                }
                self.drop_fdt(fdt, pid);
                self.reap_task(t, status);
                self.drop_fsc(fsc);
            } else {
                self.reap_task(t, status);
            }
            self.pi_exit(t);
        }
        if let Some(p) = self.procs.get_mut(pid) {
            p.threads.clear();
            if p.exit.is_none() {
                self.exit_proc(pid, status, exit_cwd);
            }
        }
    }
    /// No live member has a live parent in the same session but outside the group.
    pub fn orphaned(&self, pgid: Pid) -> bool {
        !self.procs.iter().any(|(_, p)| {
            p.pgid == pgid
                && p.exit.is_none()
                && self.procs.get(p.ppid).is_some_and(|q| q.exit.is_none() && q.sid == p.sid && q.pgid != pgid)
        })
    }
    fn exit_proc(&mut self, pid: Pid, status: i32, exit_cwd: Option<Vec<u8>>) {
        // Where others have its table, what it asked of a message queue was not closed with it: no signal for whoever gets its number.
        self.mq_exec(pid);
        let Some(p) = self.procs.get_mut(pid) else { return };
        p.exit = Some(status);
        p.stopped = false;
        p.report = 0;
        p.timers.clear();
        p.itimer = Itimer::default();
        p.cpu_timers = Default::default();
        p.pending = Pending::default();
        let undo = std::mem::take(&mut p.sem_undo);
        let (mm, ppid, exe, spawned, exit_sig, tty, ns) = (p.mm, p.ppid, p.exe, p.spawned, p.exit_sig, p.tty, p.ns.pid);
        (p.mm, p.exe_m) = (u32::MAX, NO_MOUNT);
        self.undo_sems(undo);
        if let (Some(m), Some(p)) = (self.mms.get(mm), self.procs.get_mut(pid)) {
            p.count.peak = p.count.peak.max(m.most() as u64);
        }
        self.drop_mm(mm);
        self.wake(Chan::Vfork(pid));
        self.wake(Chan::Exit(pid));
        self.gone_ready(pid, status);
        if let Some(t) = tty.filter(|&t| self.ttys.get(t).is_some_and(|t| t.sid == pid)) {
            let fg = self.ttys.get(t).map_or(0, |t| t.fg);
            if let Some(t) = self.ttys.get_mut(t) {
                (t.sid, t.fg) = (0, 0);
            }
            if fg != 0 {
                self.send_pgrp(fg, SigInfo { sig: SIGHUP, code: SI_KERNEL, ..Default::default() });
            }
        }
        self.end_pid_ns(pid);
        // Children go to the nearest subreaper, else process 1, both of the same namespace, else they reap themselves.
        let (mut heir, mut steps) = (ppid, self.procs.len());
        while heir != 0 && !self.procs.get(heir).is_some_and(|p| p.subreaper && p.exit.is_none() && p.ns.pid == ns) {
            // They never do. Should they all the same, an end with a reason is better than all machines of the tenant hanging here.
            assert!(steps > 0, "the parents of process {pid} go round in a circle");
            heir = self.procs.get(heir).filter(|p| p.ns.pid == ns).map_or(0, |p| p.ppid);
            steps -= 1;
        }
        let first = self.pidns.get(ns).map_or(0, |n| n.init);
        if heir == 0 && pid != first && self.procs.get(first).is_some_and(|p| p.exit.is_none()) {
            heir = first;
        }
        let kids: Vec<Pid> = self.procs.iter().filter(|(_, p)| p.ppid == pid).map(|p| p.0).collect();
        for k in kids {
            let Some(c) = self.procs.get_mut(k) else { continue };
            c.ppid = heir;
            // Whoever inherits it did not ask for another signal, which could end it.
            c.exit_sig = SIGCHLD;
            let (dead, death) = (c.exit.is_some(), c.pdeathsig);
            if death != 0 && !dead {
                self.send_sig(k, None, SigInfo { sig: death, code: SI_USER, pid, ..Default::default() });
            }
            if dead {
                if heir == 0 {
                    self.reap_proc(k);
                } else {
                    self.notify_parent(k);
                }
            }
        }
        if spawned {
            let cwd = exit_cwd.unwrap_or(b"/".to_vec());
            let status = if status & 0x7f != 0 { 128 + (status & 0x7f) } else { status >> 8 & 0xff };
            self.emit(Event::Exit { pid, status, cwd });
        }
        if exe != 0 {
            self.fs.decref(exe);
        }
        let ignores = self.procs.get(ppid).is_none_or(|p| {
            p.exit.is_some() || p.actions.get(SIGCHLD as usize).is_some_and(|a| a.handler == SIG_IGN || a.flags & SA_NOCLDWAIT != 0)
        });
        if exit_sig != 0 || ignores {
            self.notify_parent(pid);
        }
        if ignores {
            // Nobody waited for it, so it counts for nobody.
            if let Some(p) = self.procs.get_mut(pid) {
                (p.cpu, p.child_cpu, p.count, p.child_count) = Default::default();
            }
            self.reap_proc(pid);
        }
        self.wake(Chan::Child(ppid));
        self.sweep_after(pid);
    }
    /// Namespaces go with the last process in them.
    fn sweep_after(&mut self, pid: Pid) {
        if self.ns_serial == 0 {
            return;
        }
        let Some((ns, user)) = self.procs.get(pid).map(|p| (p.ns, self.creds_of(p).cred().ns)) else { return self.sweep() };
        let still = |(_, q): (u32, &Proc)| q.exit.is_none() && q.ns == ns && self.creds_of(q).cred().ns == user;
        if (ns, user) != (Spaces::default(), 0) && !self.procs.iter().any(still) {
            self.sweep();
        }
    }
    /// The parent is another program now, which did not ask for another signal than SIGCHLD. Waiting still tells such children apart.
    pub fn forget_exit_sigs(&mut self, parent: Pid) {
        let kids: Vec<Pid> = self.procs.iter().filter(|(_, p)| p.ppid == parent && p.exit_sig != SIGCHLD).map(|p| p.0).collect();
        for k in kids {
            if let Some(c) = self.procs.get_mut(k) {
                c.exit_sig |= FORMER;
            }
        }
    }
    fn notify_parent(&mut self, pid: Pid) {
        let Some(p) = self.procs.get(pid) else { return };
        let Some(st) = p.exit else { return };
        let (code, val) = match st & 0x7f {
            0 => (CLD_EXITED, st >> 8 & 0xff),
            s if st & 0x80 != 0 => (CLD_DUMPED, s),
            s => (CLD_KILLED, s),
        };
        let (ppid, sig, uid) =
            (p.ppid, if p.exit_sig == 0 || p.exit_sig & FORMER != 0 { SIGCHLD } else { p.exit_sig }, self.creds_of(p).ruid());
        self.send_sig(ppid, None, SigInfo { sig, code, pid, uid, val: val as u64 });
        self.wake(Chan::Child(ppid));
    }
    /// A pidfd, or a folder of /proc opened for a process, stays that of this process: once it has been reaped they lead nowhere,
    /// whoever gets its number. `gone` says of which numbers that is so.
    pub(crate) fn forget_reaped(&mut self, gone: impl Fn(&Machine, u32) -> bool) {
        let stale: Vec<u32> = self
            .files
            .iter()
            .filter(|(_, f)| matches!(f.kind, FileKind::Pidfd(p) | FileKind::ProcDir(P::Pid(p)) if p & REAPED == 0 && gone(self, p)))
            .map(|f| f.0)
            .collect();
        for id in stale {
            if let Some(File { kind: FileKind::Pidfd(p) | FileKind::ProcDir(P::Pid(p)), .. }) = self.files.get_mut(id) {
                *p |= REAPED;
            }
        }
    }
    pub fn reap_proc(&mut self, pid: Pid) {
        if let Some(p) = self.procs.remove(pid) {
            self.forget_reaped(|_, p| p == pid);
            self.unmount_on_proc(pid, 0);
            if p.left.as_ref().is_some_and(|c| c.cred().groups.len() > FREE_GROUPS) || p.texts().iter().any(|t| text_bytes(t) > 0) {
                self.count_tables();
            }
            if let Some(q) = self.procs.get_mut(p.ppid) {
                q.child_cpu += p.cpu + p.child_cpu;
                q.child_count.add(&p.count);
                q.child_count.add(&p.child_count);
            }
            if p.ns.pid != 0 && !self.procs.iter().any(|(_, q)| q.ns.pid == p.ns.pid) {
                self.sweep();
            }
        }
        self.stdin.retain(|s| {
            // The pipe itself lives on while a descendant holds it.
            s.0 != pid || self.pipes.get(s.1).is_some_and(|p| p.readers > 0)
        });
    }

    /// The rule that keeps translated code honest: no file is mapped executable anywhere in the
    /// machine while it is also mapped shared and writable.
    pub fn alias_ok(&self, ino: Ino, shared: bool, prot: u8) -> bool {
        let (x, w) = (prot & crate::mm::X != 0, shared && prot & crate::mm::WR != 0);
        // Native code has no translation to keep honest.
        cfg!(feature = "native")
            || ino == 0
            || !(x || w)
            || !(x && w) && self.mms.iter().map(|m| m.1.maps_as(ino)).all(|(mx, mw)| !(x && mw) && !(w && mx))
    }
    /// The address spaces that map `ino` private. Some may map it shared only, but none that maps it private is missing.
    pub(crate) fn maps_private(&mut self, ino: Ino) -> Vec<u32> {
        let pi = match &self.pinos {
            Some(v) => v.clone(),
            None => {
                let mut v: Vec<(Ino, u32)> = Vec::new();
                for (id, mm) in self.mms.iter() {
                    v.extend(private_files(mm).into_iter().map(|i| (i, id)));
                }
                v.sort_unstable();
                self.pinos.insert(Arc::new(v)).clone()
            }
        };
        let i = pi.partition_point(|p| p.0 < ino);
        pi[i..].iter().take_while(|p| p.0 == ino).map(|p| p.1).collect()
    }
    /// `id` maps these files private now: `maps_private` hears of it, if it was asked before.
    pub(crate) fn maps_privately(&mut self, id: u32, inos: &[Ino]) {
        let Some(p) = &mut self.pinos else { return };
        for &ino in inos {
            if let Err(i) = p.binary_search(&(ino, id)) {
                Arc::make_mut(p).insert(i, (ino, id));
            }
        }
    }
    /// `id` maps these files no more at all.
    pub(crate) fn maps_no_more(&mut self, id: u32, inos: &[Ino]) {
        let Some(p) = &mut self.pinos else { return };
        for &ino in inos {
            if let Ok(i) = p.binary_search(&(ino, id)) {
                Arc::make_mut(p).remove(i);
            }
        }
    }
    /// The address space `id` is new: what it maps private goes into `pinos`, if that was asked for before.
    pub(crate) fn space_came(&mut self, id: u32) {
        if let Some(mm) = self.mms.get(id).filter(|_| self.pinos.is_some()) {
            let inos = private_files(mm);
            self.maps_privately(id, &inos);
        }
    }
    /// File contents changed: whoever maps them executable must see new code.
    pub fn code_changed(&mut self, ino: Ino) {
        let xi = match &self.xinos {
            Some(v) => v.clone(),
            None => {
                let vmas = self.mms.iter().flat_map(|m| m.1.vmas());
                let mut v: Vec<Ino> = vmas.filter(|v| v.ino != 0 && v.prot & crate::mm::X != 0).map(|v| v.ino).collect();
                v.sort_unstable();
                v.dedup();
                self.xinos.insert(v.into()).clone()
            }
        };
        if xi.binary_search(&ino).is_ok() {
            for id in self.mms.iter().filter(|m| m.1.maps_as(ino).0).map(|m| m.0).collect::<Vec<_>>() {
                if let Some(mm) = self.mms.get_mut(id) {
                    mm.code_changed();
                }
            }
        }
    }

    // ---- memory of an address space that is not necessarily loaded ----
    pub fn max_own(&self, mm: &Mm) -> usize {
        (self.mem_limit.saturating_add(mm.charged))
            .saturating_sub(self.mem_used.saturating_add(mm.list_frames()))
            .saturating_sub(self.mem_files().saturating_add(self.mem_queues()).saturating_add(self.mem_tables()))
    }
    /// Tells the account what the queues and tables take now. After every run, on the thread that ran it.
    #[cfg(feature = "native")]
    pub(crate) fn count_kept(&mut self) {
        let pages = self.mem_queues().saturating_add(self.mem_tables());
        self.kept.set((pages as u64).saturating_mul(4096));
    }
    /// Who a process is, asked about as a whole: its leader thread, or what that left behind.
    pub fn creds_of<'a>(&'a self, p: &'a Proc) -> &'a crate::creds::Creds {
        match self.tasks.get(p.pid).filter(|t| t.pid == p.pid) {
            Some(t) => &t.creds,
            // A saved machine is refused without one of the two (`sane`).
            None => p.left.as_deref().expect("a process has its leader or what it left"),
        }
    }
    /// Who the thread `id` is, or, where that is a process whose thread has gone, who it was.
    pub fn creds_for(&self, id: u32) -> Option<&crate::creds::Creds> {
        self.tasks.get(id).map(|t| &*t.creds).or_else(|| self.procs.get(id).map(|p| self.creds_of(p)))
    }
    /// The nice value of the thread `id` or, as `creds_for`, of a process whose thread has gone.
    pub(crate) fn nice_of(&self, id: u32) -> Option<i32> {
        self.tasks.get(id).map(|t| t.nice).or_else(|| self.procs.get(id).map(|p| p.nice))
    }
    pub(crate) fn mem_tables(&self) -> usize {
        let held =
            self.tables.saturating_add(self.epolls.weighed()).saturating_add(self.procs.weighed()).saturating_add(self.fdts.weighed());
        held.saturating_add(self.ttys.weighed()).saturating_add(wait_bytes(self.waiters.capacity())).div_ceil(4096)
    }
    /// Looks at all processes, so only whoever changed a large table, list or text calls it. A list or text that fork or
    /// clone shares counts once, as Linux shares it; a table counts for each process that has one.
    pub(crate) fn count_tables(&mut self) {
        let mut lists = std::collections::BTreeSet::new();
        let mut texts = std::collections::BTreeSet::new();
        let mut bytes = 0usize;
        // Threads share a list until one of them changes its own.
        let held = self.tasks.iter().map(|t| &t.1.creds).chain(self.procs.iter().filter_map(|p| p.1.left.as_ref()));
        for g in held.map(|c| &c.cred().groups) {
            if g.len() > FREE_GROUPS && lists.insert(g.as_ptr()) {
                bytes = bytes.saturating_add(g.len().saturating_mul(4));
            }
        }
        for (_, p) in self.procs.iter() {
            for t in p.texts() {
                if text_bytes(t) > 0 && texts.insert(t.as_ptr()) {
                    bytes = bytes.saturating_add(text_bytes(t));
                }
            }
        }
        if bytes != self.tables {
            self.tables = bytes;
            self.share_memory();
        }
    }
    /// ENOMEM if the machine has no `bytes` left for a table or a list. An eighth of it stays out of their reach: when
    /// all is used, whoever wants the next page is ended, however little it has.
    pub(crate) fn room_for(&self, bytes: usize) -> Result<(), Errno> {
        if bytes == 0 || bytes.div_ceil(4096).saturating_add(self.mem_limit / 8) <= self.free_frames() {
            Ok(())
        } else {
            Err(Errno::ENOMEM)
        }
    }
    pub fn recharge(&mut self, id: u32) {
        if let Some(mm) = self.mms.get(id) {
            let own = mm.cost();
            if own != mm.charged {
                self.mem_used = (self.mem_used + own).saturating_sub(mm.charged);
                self.share_memory();
                if let Some(mm) = self.mms.get_mut(id) {
                    mm.charged = own;
                }
            }
        }
    }
    /// Another CPU may have to know: a signal, a thread that ended. See `K::flush` in `smp`.
    #[inline]
    pub fn look(&mut self) {
        #[cfg(feature = "native")]
        {
            self.attn = true;
        }
    }
    pub fn futex_key(&self, mm: u32, va: u64) -> Option<FutexKey> {
        if va & 3 != 0 {
            return None;
        }
        let v = self.mms.get(mm)?.find(va)?;
        Some(if v.shared() {
            FutexKey { shared: true, space: v.ino, off: va - v.start + v.off }
        } else {
            FutexKey { shared: false, space: mm as u64, off: va }
        })
    }
}

impl Memory for Machine {
    fn spaces(&mut self) -> (&mut Table<Mm>, &mut Fs) {
        (&mut self.mms, &mut self.fs)
    }
    fn spaces_ref(&self) -> (&Table<Mm>, &Fs) {
        (&self.mms, &self.fs)
    }
    fn tlb(&mut self) -> &mut crate::slots::TlbState {
        &mut self.tlb
    }
    fn seal_all_but(&mut self, keep: &std::collections::BTreeSet<Ino>) {
        self.seal_except(keep)
    }
    fn may_own(&self, id: u32) -> Result<usize, Errno> {
        Ok(self.max_own(self.mms.get(id).ok_or(Errno::EFAULT)?))
    }
    fn charge(&mut self, id: u32) {
        self.recharge(id)
    }
    fn attend(&mut self) {
        self.look()
    }
}
impl Reach for K<'_> {
    type M = Machine;
    #[inline]
    fn parts(&mut self) -> (&mut Machine, Lent<'_>) {
        (self.m, self.cpu.lend())
    }
    fn space(&self) -> u32 {
        self.proc().mm
    }
}

#[cfg(feature = "native")]
impl K<'_> {
    /// Point the CPU at an address space.
    #[inline]
    pub fn use_mm(&mut self, id: u32) {
        self.cpu.use_mm(self.m, id)
    }
    pub fn foresee(&mut self, id: u32) {
        self.cpu.foresee(self.m, id)
    }
}

impl Machine {
    /// The call of this thread lets go of the files it holds.
    pub(crate) fn release_files(&mut self, tid: u32) {
        let Some(t) = self.tasks.get_mut(tid) else { return };
        let (held, sending) = (std::mem::take(&mut t.held), t.sending.take());
        self.drop_files(held.into_iter().map(|(_, file)| file).chain(sending.into_iter().flat_map(|s| s.files)));
    }
    /// A process stops. On Linux that ends the sleeps of its threads, and they begin their calls again when it goes on: they
    /// let go of their files now, and look their numbers up afresh then. A call that has done a part keeps what it has;
    /// an open that waits at a FIFO has done none, but it has succeeded once the other side came.
    pub(crate) fn stop_calls(&mut self, pid: Pid) {
        for tid in self.procs.get(pid).map_or(vec![], |p| p.threads.clone()) {
            let opened = self.tasks.get(tid).is_some_and(|t| {
                let (nr, a) = crate::waits::call(t);
                t.in_sys && self.fifo_opened(nr, a[2] as u32, t.done)
            });
            if !opened && self.leaves_fifo(tid) {
                self.make_ready(tid);
            }
            if self.tasks.get(tid).is_some_and(|t| t.done == 0 && (!t.held.is_empty() || t.sending.is_some())) {
                self.release_files(tid);
                // Its wait was for the old file.
                self.make_ready(tid);
            }
        }
    }
}

impl<'a> K<'a> {
    pub fn new(m: &'a mut Machine, cpu: Hands<'a>, regs: &'a mut Box<snowglob_flurry::Regs>) -> K<'a> {
        K {
            regs,
            m,
            cpu,
            chans: Vec::new(),
            until: None,
            done: 0,
            resumed: false,
            masked: false,
            vcpu: 0,
            resolved: std::cell::RefCell::new(Vec::new()),
        }
    }
}

impl K<'_> {
    #[inline]
    pub fn now(&self) -> u64 {
        self.cpu.time_base.wrapping_add(self.cpu.icount)
    }
    pub fn wall(&self) -> u64 {
        self.now().wrapping_add(self.m.wall_off)
    }
    /// The running task. Only valid while handling its system call or fault.
    #[inline]
    pub fn task(&self) -> &Task {
        self.m.tasks.get(self.m.cur).expect("current task")
    }
    #[inline]
    pub fn task_mut(&mut self) -> &mut Task {
        self.m.tasks.get_mut(self.m.cur).expect("current task")
    }
    /// getpid. OpenSSL asks before every use of its generator whether it is in a new process, and if so reseeds from
    /// `getrandom`. A copy of a machine must look like one to it, or all copies produce the same nonces and keys.
    /// So OpenSSL, and nobody else, gets a different number in each instance: libcrypto, or its functions inside a program.
    pub fn fork_id(&mut self) -> u64 {
        let pid = self.vp(self.pid()) as u64;
        if self.m.fork_salt == 0 || crate::same_id().is_some() {
            return pid;
        }
        if self.asked_by_openssl().unwrap_or(false) {
            pid ^ self.m.fork_salt as u64
        } else {
            pid
        }
    }
    /// The program gets random bytes, or `bytes` 0: it opens one of the devices.
    #[inline]
    pub fn note_random(&mut self, bytes: u64) {
        if self.m.drawn.is_some() {
            self.keep_random(bytes);
        }
    }
    #[cold]
    fn keep_random(&mut self, bytes: u64) {
        let (pid, sp) = (self.pid(), regs!(self).x[2]);
        let mut callers = vec![regs!(self).pc];
        // To the end of the page: what is there needs no fault, and so changes nothing.
        let end = (sp | 0xfff).min(sp.saturating_add(2047));
        callers.extend((sp & !7..end).step_by(8).map_while(|a| self.get_u64(a).ok()));
        // A sixteenth of the machine's size at most: it is memory of ours that nobody is charged.
        let most = self.m.mem_limit.saturating_mul(4096 / 16);
        let (held, all) = self.m.drawn.get_or_insert_default();
        let more = callers.len().saturating_mul(8).saturating_add(std::mem::size_of::<crate::Drawn>());
        if all.len() < 1 << 16 && held.saturating_add(more) <= most {
            *held = held.saturating_add(more);
            all.push(crate::Drawn { pid, bytes, callers });
        }
    }
    fn asked_by_openssl(&mut self) -> Option<bool> {
        // The caller of libc's getpid: its return address is on top of the stack, or in `ra`.
        let x = &regs!(self).x;
        let (ra, sp) = (x[1], x[2]);
        let ra = if cfg!(feature = "native") { self.get_u64(sp).ok()? } else { ra };
        let v = *self.m.mms.get(self.m.procs.get(self.pid())?.mm)?.find(ra)?;
        if v.ino == 0 {
            return None;
        }
        if self.m.fs.path_of(v.ino).is_ok_and(|p| p.windows(9).any(|w| w == b"libcrypto")) {
            return Some(true);
        }
        let st = self.m.fs.stat(v.ino).ok()?;
        let file = crate::openssl::id(st);
        let at = ra - v.start + v.off;
        let fs = &self.m.fs;
        let places = self.m.generator.get(file, &|off, b| fs.read_at(v.ino, off, b).unwrap_or(0))?.clone();
        let word = if cfg!(feature = "native") { self.get_u64(ra.wrapping_sub(8)).ok() } else { None };
        Some(crate::openssl::asks(&places, at, word.map(|w| w.to_le_bytes()[3..].try_into().unwrap())))
    }
    #[inline]
    pub fn pid(&self) -> Pid {
        self.task().pid
    }
    #[inline]
    /// Who the calling thread is.
    pub fn creds(&self) -> &crate::creds::Creds {
        &self.task().creds
    }
    pub fn proc(&self) -> &Proc {
        self.m.procs.get(self.task().pid).expect("current process")
    }
    #[inline]
    pub fn proc_mut(&mut self) -> &mut Proc {
        let pid = self.pid();
        self.m.procs.get_mut(pid).expect("current process")
    }
    /// Who the caller is for files: on the way to them, for what is in them, and as the owner of new ones. `proc().cred` is wrong there
    /// after setfsuid, with which a file server becomes its client.
    #[inline]
    pub fn files_as(&self) -> std::borrow::Cow<'_, Cred> {
        let c = self.creds();
        let ((uid, gid), eff) = (c.fs(), c.cred());
        if (uid, gid) == (eff.uid, eff.gid) {
            std::borrow::Cow::Borrowed(eff)
        } else {
            std::borrow::Cow::Owned(Cred { uid, gid, ..eff.clone() })
        }
    }
    pub fn cred(&self) -> Cred {
        self.files_as().into_owned()
    }
    pub fn mm(&mut self) -> &mut Mm {
        let id = self.proc().mm;
        self.m.mms.get_mut(id).expect("current address space")
    }

    // ---- blocking ----
    /// Absolute timeout of this call; `f` computes it on first entry.
    pub fn timeout(&mut self, f: impl FnOnce(&mut Self) -> Result<Option<u64>, Errno>) -> Result<Option<u64>, Errno> {
        if !self.resumed {
            self.until = f(self)?;
        }
        Ok(self.until)
    }
    pub fn timed_out(&self) -> bool {
        self.until.is_some_and(|u| u <= self.now())
    }
    pub fn block_on(&mut self, c: Chan) -> Errno {
        self.chans.push(c);
        BLOCK
    }
    fn keep_resolved(&mut self) {
        let resolved = std::mem::take(&mut *self.resolved.borrow_mut());
        let tid = self.m.cur;
        for (fd, file) in resolved {
            if self.m.tasks.get(tid).is_none_or(|t| t.held.len() >= MAX_HELD_FDS || t.held.iter().any(|&(at, _)| at == fd)) {
                continue;
            }
            self.m.hold_file(file);
            if let Some(t) = self.m.tasks.get_mut(tid) {
                t.held.push((fd, file));
            }
        }
    }
    pub(crate) fn release_held(&mut self) {
        self.resolved.borrow_mut().clear();
        self.m.release_files(self.m.cur);
    }
    /// Is there room to note what this call waits for? A thread that waits for a few things always may.
    fn may_wait(&self) -> bool {
        let held = wait_bytes(self.m.waiters.capacity());
        self.chans.len() <= 4 || self.m.room_for(wait_bytes(self.m.wait_capacity(self.chans.len())).saturating_sub(held)).is_ok()
    }
    fn block(&mut self) {
        let tid = self.m.cur;
        self.keep_resolved();
        let (until, done) = (self.until, self.done);
        self.chans.sort_unstable_by_key(|c| match *c {
            Chan::PipeR(i) => (0, i),
            Chan::PipeW(i) => (1, i),
            Chan::SockR(i) => (2, i),
            Chan::SockW(i) => (3, i),
            Chan::SockQ(i) => (20, i),
            Chan::Event(i) => (4, i),
            Chan::Timer(i) => (5, i),
            Chan::TtyR(i) => (6, i),
            Chan::TtyW(i) => (7, i),
            Chan::Child(i) => (8, i),
            Chan::Vfork(i) => (9, i),
            Chan::Signal(i) => (10, i),
            Chan::Exit(i) => (11, i),
            Chan::Lock => (12, 0),
            Chan::Fifo(i) => (13, i),
            Chan::Sem(i) => (14, i),
            Chan::MsgR(i) => (15, i),
            Chan::MsgW(i) => (16, i),
            Chan::MqR(i) => (17, i),
            Chan::MqW(i) => (18, i),
            Chan::MqRecv(i) => (19, i),
        });
        self.chans.dedup();
        let held = wait_bytes(self.m.waiters.capacity());
        let room = self.m.wait_capacity(self.chans.len());
        self.m.waiters.reserve_exact(room.saturating_sub(self.m.waiters.len()));
        self.m.waiters.extend(self.chans.drain(..).map(|c| (c, tid)));
        if held != wait_bytes(self.m.waiters.capacity()) {
            self.m.share_memory();
        }
        if let Some(u) = until {
            self.m.timer_at(u);
        }
        let first = !self.resumed;
        let t = self.task_mut();
        t.tried &= !first;
        t.run = Run::Blocked;
        t.in_sys = true;
        t.until = until;
        t.done = done;
        let again = t.check;
        self.turn(true);
        self.unload();
        if again {
            // A signal may be waiting: look at it before sleeping.
            self.m.make_ready(tid);
        }
    }
    /// Save the CPU into the current task and leave the CPU without one.
    /// As `getcpu` says.
    pub fn cpu_id(&self) -> u32 {
        #[cfg(feature = "native")]
        return self.vcpu as u32;
        #[cfg(not(feature = "native"))]
        0
    }
    pub fn unload(&mut self) {
        if self.m.cur != 0 {
            if let Some(t) = self.m.tasks.get_mut(self.m.cur) {
                std::mem::swap(&mut regs!(self), &mut t.regs);
            }
            self.account();
            self.m.cur = 0;
        }
    }
    /// The thread here gives up the CPU to wait, or somebody else gets it.
    fn turn(&mut self, waits: bool) {
        // These counts are only shown, and a stored machine may bring any: none is refused for it, they just stay at their end.
        let more = |n: &mut u64| *n = n.saturating_add(1);
        let one = |c: &mut Count| more(if waits { &mut c.waits } else { &mut c.turns });
        more(&mut self.m.turns);
        if let Some(t) = self.m.tasks.get_mut(self.m.cur) {
            one(&mut t.count);
            if let Some(p) = self.m.procs.get_mut(t.pid) {
                one(&mut p.count);
            }
        }
    }
    /// Charge CPU time since the slice began.
    fn account(&mut self) {
        let used = self.cpu.icount.saturating_sub(self.m.slice_start);
        let pid = self.m.tasks.get(self.m.cur).map(|t| t.pid);
        if let Some(p) = pid.and_then(|p| self.m.procs.get_mut(p)) {
            p.cpu += used;
        }
        if let Some(t) = self.m.tasks.get_mut(self.m.cur) {
            t.cpu += used;
        }
        let i = self.cpu_id() as usize;
        if self.m.used.len() <= i {
            self.m.used.resize(i + 1, 0);
        }
        self.m.used[i] = self.m.used[i].saturating_add(used);
        if self.cpu.icount >= self.m.load_at {
            self.m.sample_load(self.cpu.icount, used);
        }
        #[cfg(feature = "native")]
        self.m.clocks.ran(self.m.cur, used);
    }
    /// Give the CPU to the next runnable task. False when there is none.
    pub fn schedule(&mut self) -> bool {
        if self.m.cur != 0 {
            let cur = self.m.cur;
            let here = self.may_run_here(cur);
            #[cfg(feature = "native")]
            let first = {
                self.account();
                self.m.slice_start = self.cpu.icount;
                self.m.still_first(cur)
            };
            #[cfg(not(feature = "native"))]
            let first = self.m.runq.is_empty();
            if first && here {
                #[cfg(not(feature = "native"))]
                self.account();
                self.m.slice_start = self.cpu.icount;
                self.m.slice_end = self.cpu.icount + SLICE;
                return true;
            }
            self.turn(false);
            self.unload();
            self.m.line_up(cur, Why::Again);
        }
        let mut elsewhere = Vec::new();
        while let Some(tid) = self.m.runq.pop_front() {
            let Some(t) = self.m.tasks.get_mut(tid) else { continue };
            // Tasks of a stopped process are queued again when it continues.
            let Some(p) = self.m.procs.get(t.pid).filter(|p| !p.stopped || t.trace.ran) else { continue };
            if t.affinity != 0 && t.affinity >> self.vcpu & 1 == 0 {
                elsewhere.push(tid);
                continue;
            }
            // Continued while still on another CPU, or held by its tracer.
            if t.run != Run::Ready || t.trace.halt.sig != 0 {
                continue;
            }
            #[cfg(feature = "native")]
            if self.m.on.iter().any(|o| o.0 == tid) {
                continue;
            }
            #[cfg(feature = "native")]
            self.m.clocks.picked(tid);
            std::mem::swap(&mut regs!(self), &mut t.regs);
            self.use_mm(p.mm);
            self.m.cur = tid;
            self.m.slice_start = self.cpu.icount;
            self.m.slice_end = self.cpu.icount + SLICE;
            self.leave_to_others(elsewhere);
            return true;
        }
        self.leave_to_others(elsewhere);
        false
    }
    pub fn may_run_here(&self, tid: u32) -> bool {
        !self.m.pinned || self.m.tasks.get(tid).is_none_or(|t| t.affinity == 0 || t.affinity >> self.vcpu & 1 != 0)
    }
    fn leave_to_others(&mut self, v: Vec<u32>) {
        v.into_iter().rev().for_each(|t| self.m.runq.push_front(t));
    }
    pub fn fire_cpu_timers(&mut self) {
        let (now, pid, cur) = (self.cpu_time(), self.pid(), self.m.cur);
        // Running threads take the signals in turn, as each used up its share: that is what profilers count.
        let last = self.m.turn;
        let on = self.m.on.iter().map(|o| o.0).filter(|&t| t != 0 && self.m.tasks.get(t).is_some_and(|t| t.pid == pid)).chain([cur]);
        self.m.prefer = on.min_by_key(|&t| (t <= last, t)).unwrap_or(cur);
        let sent = self.m.prefer;
        for (i, sig) in [SIGVTALRM, SIGPROF].into_iter().enumerate() {
            if Machine::expire(&mut self.proc_mut().cpu_timers[i], now) > 0 {
                self.m.turn = sent;
                self.m.send_sig(pid, None, SigInfo { sig, code: SI_KERNEL, ..Default::default() });
            }
        }
        for i in 0..self.proc().timers.len() {
            let at = match self.proc().timers[i].cpu {
                Some(0) => now,
                Some(t) if t == cur => self.thread_time(t),
                _ => continue,
            };
            let q = &self.proc().timers[i];
            let waiting = self.proc().pending.q.iter().chain(&self.task().pending.q).any(|s| s.code == SI_TIMER && s.pid == q.id);
            let t = &mut self.proc_mut().timers[i];
            let n = Machine::expire(&mut t.t, at);
            if n > 0 {
                t.over = if waiting { t.over.saturating_add(n) } else { n - 1 };
                let (tid, s) = (t.tid, SigInfo { sig: t.sig, code: SI_TIMER, pid: t.id, uid: 0, val: t.val });
                if !waiting && s.sig != 0 {
                    self.m.turn = sent;
                    self.m.send_sig(pid, (tid != 0).then_some(tid), s);
                }
            }
        }
        let (mut soft, mut hard) = self.proc().rlimits.first().copied().unwrap_or((u64::MAX, u64::MAX));
        // The control of a test (PK_CPULIMIT=1): RLIMIT_CPU is kept, but nobody is stopped by it.
        if snowglob_flurry::mem::switch("PK_CPULIMIT").is_ok() {
            (soft, hard) = (u64::MAX, u64::MAX);
        }
        let secs = now / 1_000_000_000;
        // A limit of 0 means one second.
        let (soft, hard) = (soft.max(1), hard.max(1));
        if secs >= hard {
            self.m.send_sig(pid, None, SigInfo { sig: SIGKILL, code: SI_KERNEL, ..Default::default() });
        } else if secs >= soft {
            self.m.send_sig(pid, None, SigInfo { sig: SIGXCPU, code: SI_KERNEL, ..Default::default() });
            if let Some(r) = Arc::make_mut(&mut self.proc_mut().rlimits).first_mut() {
                r.0 = soft + 1;
            }
        }
        self.m.prefer = 0;
    }
    /// Does anything of this process depend on its CPU time?
    pub fn has_cpu_timers(&self) -> bool {
        let p = self.proc();
        p.cpu_timers != [Itimer::default(); 2]
            || p.timers.iter().any(|t| t.cpu.is_some())
            || p.rlimits.first().is_some_and(|r| r.0 != u64::MAX)
    }
    /// How long this CPU may run before one of them can be due, if the others run on.
    pub fn cpu_timers_left(&self) -> u64 {
        let (p, now, cur) = (self.proc(), self.cpu_time(), self.m.cur);
        let n = 1 + self.m.on.iter().filter(|o| o.0 != 0 && self.m.tasks.get(o.0).is_some_and(|t| t.pid == p.pid)).count() as u64;
        let mut left = u64::MAX;
        for t in p.cpu_timers.iter().chain(p.timers.iter().filter(|t| t.cpu == Some(0)).map(|t| &t.t)).filter(|t| t.at != 0) {
            left = left.min(t.at.saturating_sub(now) / n);
        }
        for t in p.timers.iter().filter(|t| t.cpu == Some(cur) && t.t.at != 0) {
            left = left.min(t.t.at.saturating_sub(self.thread_time(cur)));
        }
        if let Some(r) = p.rlimits.first().filter(|r| r.0 != u64::MAX) {
            left = left.min(r.0.saturating_mul(1_000_000_000).saturating_sub(now) / n);
        }
        left
    }
    pub fn fault(&mut self, va: u64, _acc: Access, note: Note) {
        let (sig, code) = match note {
            Note::Flush => return self.cpu.flush_tlb(),
            Note::Oom => {
                let pid = self.pid();
                trace!("[{pid}] out of memory: {} of {} pages", self.m.mem_used, self.m.mem_limit);
                // As Linux, whoever is largest by size and score goes with all that share its memory, and the page is asked for
                // again. With nobody to choose (all at -1000), the process that needs the page goes; how Linux then goes on was
                // not compared.
                let gone = self.m.oom_victim().unwrap_or(pid);
                let mm = self.m.procs.get(gone).map_or(u32::MAX, |p| p.mm);
                let all: Vec<Pid> = self.m.procs.iter().filter(|(_, p)| p.exit.is_none() && p.mm == mm).map(|(i, _)| i).collect();
                for v in all {
                    self.m.exit_group(v, SIGKILL);
                }
                return;
            }
            Note::Bus => (SIGBUS, 2),
            // Segv.
            _ => (SIGSEGV, if va < VA_LIMIT && self.mm().find(va).is_some() { 2 } else { 1 }),
        };
        trace!("[{}] fault at {va:#x} {_acc:?} {note:?} pc={:#x} ra={:#x}", self.m.cur, regs!(self).pc, regs!(self).x[1]);
        if va != u64::MAX {
            let err = 4
                | if _acc == Access::Write { 2 } else { 0 }
                | if _acc == Access::Exec { 16 } else { 0 }
                | (code == 2 && sig == SIGSEGV) as u64;
            self.task_mut().fault = [err, 14, va];
        }
        self.fault_signal(SigInfo { sig, code, val: va, ..Default::default() });
    }

    /// `dispatch`, with two mistakes for controls. PK_OLDFILE=1: `read`, `pread` and `fstat` see the files as they were when one was last
    /// opened. PK_SPILL=1: the beginning of an opened file stays in a page that the guest's process can read.
    #[cfg(feature = "hostile")]
    fn faulty(&mut self, nr: u64, a: [u64; 6]) -> Res {
        static OLD: std::sync::Mutex<Option<snowglob_fs::Fs>> = std::sync::Mutex::new(None);
        let old = crate::slots::fault("PK_OLDFILE");
        if let (true, 63 | 67 | 80, Some(then)) = (old, nr, OLD.lock().unwrap().as_mut()) {
            std::mem::swap(&mut self.m.fs, then);
            let r = self.dispatch(nr, a);
            std::mem::swap(&mut self.m.fs, then);
            return r;
        }
        let r = self.dispatch(nr, a);
        if let (56, Ok(fd)) = (nr, r) {
            if old {
                *OLD.lock().unwrap() = Some(self.m.fs.clone());
            }
            if crate::slots::fault("PK_SPILL") {
                let mut b = [0; 512];
                let ino = self.fd(fd).ok().and_then(|f| self.m.files.get(f)).map_or(0, |f| f.ino);
                if self.m.fs.read_at(ino, 0, &mut b).is_ok_and(|n| n > 0) {
                    self.cpu.spill(&b);
                }
            }
        }
        r
    }

    pub fn syscall(&mut self, resumed: bool) {
        let tr = &self.task().trace;
        let resumed = if tr.by != 0 || tr.fresh {
            let Some(r) = self.call_begins(resumed) else { return };
            r
        } else {
            resumed
        };
        self.cpu.icount += SYS_COST;
        self.resumed = resumed;
        self.chans.clear();
        self.resolved.borrow_mut().clear();
        if resumed {
            let t = self.task();
            (self.until, self.done) = (t.until, t.done);
        } else {
            self.release_held();
            (self.until, self.done) = (None, 0);
            self.m.syscalls += 1;
        }
        let x = &regs!(self).x;
        let (nr, a) = (x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
        let tid = self.m.cur;
        let t = self.task();
        let refused = if !resumed && (t.strict || !t.filters.is_empty()) && !crate::slots::fault("PK_UNASKED") {
            self.ask_filters(nr, a)
        } else {
            None
        };
        let (nr, a) = crate::arch::translate(nr, a);
        let files = self.m.fs.usage().bytes;
        let t0 = crate::counting().then(std::time::Instant::now);
        let r = match refused {
            Some(r) => r,
            #[cfg(feature = "hostile")]
            None => self.faulty(nr, a),
            #[cfg(not(feature = "hostile"))]
            None => self.dispatch(nr, a),
        };
        if let Some(t0) = t0 {
            self.count(nr, a, &r, t0.elapsed().as_nanos() as u64);
        }
        self.m.weigh();
        #[cfg(debug_assertions)]
        // Not when the call goes to wait: its thread is on the lists already, and put to sleep below.
        if let Some(fault) = Some(&r).filter(|r| **r != Err(BLOCK)).and_then(|_| crate::codec::count_fault(self.m)) {
            panic!("after call {nr}: {fault}");
        }
        self.m.freed += files.saturating_sub(self.m.fs.usage().bytes) / 4096;
        // The address space the call worked on, unless that is gone and was counted.
        let mm = self.m.tasks.get(tid).and_then(|t| self.m.procs.get(t.pid)).map(|p| p.mm);
        if let Some(mm) = mm.filter(|&i| self.m.mms.get(i).is_some_and(|m| m.freed != 0)).and_then(|i| self.m.mms.get_mut(i)) {
            self.m.freed += std::mem::take(&mut mm.freed);
        }
        let r = if r == Err(BLOCK) && !self.may_wait() {
            self.chans.clear();
            Err(Errno::ENOMEM)
        } else {
            r
        };
        if crate::tracing() {
            self.trace_call(tid, nr, a, &r);
        }
        let v = match r {
            Ok(v) => v,
            // What earlier steps did counts, whatever is wrong now.
            Err(e) if e != MORE && e != BLOCK && e != DONE && self.did() > 0 => self.did(),
            Err(BLOCK) => {
                self.block();
                self.m.tell_event(tid);
                return;
            }
            Err(DONE) => {
                self.release_held();
                return self.call_ends();
            }
            Err(MORE) => {
                self.keep_resolved();
                let (until, done) = (self.until, self.done);
                let t = self.task_mut();
                (t.in_sys, t.until, t.done) = (true, until, done);
                return;
            }
            Err(e) => -(e.0 as i64) as u64,
        };
        // read, write and their kin, as /proc/PID/io counts them.
        if let (63..=70 | 286 | 287, 0..) = (nr, v as i64) {
            let w = if nr == 286 { 0 } else { (nr & 1 == 0 || nr == 287) as usize };
            if let Some(p) = self.m.tasks.get(tid).and_then(|t| self.m.procs.get_mut(t.pid)) {
                // 2 GB to /dev/null again and again are soon more than any limit that could be asked of a stored machine.
                p.count.io[w] = p.count.io[w].saturating_add(v);
                p.count.io[w + 2] = p.count.io[w + 2].saturating_add(1);
            }
        }
        regs!(self).x[RET] = v;
        if self.masked || resumed {
            self.masked = false;
            let t = self.task_mut();
            if let Some(m) = t.saved_mask.take() {
                t.mask = m;
                t.check = true;
            }
        }
        if resumed {
            let t = self.task_mut();
            t.in_sys = false;
            t.until = None;
            t.check |= t.done & BUSY != 0;
            (t.done, t.mmsg) = (0, 0);
        }
        self.release_held();
        self.call_ends();
    }
    #[inline]
    pub fn code_changed(&mut self, ino: Ino) {
        self.m.code_changed(ino)
    }
}

/// The files that `mm` maps private, each once.
fn private_files(mm: &Mm) -> Vec<Ino> {
    let mut v: Vec<Ino> = mm.vmas().iter().filter(|v| v.ino != 0 && !v.shared()).map(|v| v.ino).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Of processes with their scores and the pages they hold, the one Linux ends when `total` pages are used up: the most pages, a
/// score counting as so many thousandths of `total`; never one at -1000. Of equal ones the last, as Linux, which goes on at a tie.
pub(crate) fn oom_choice(procs: impl Iterator<Item = (Pid, i32, u64)>, total: u64) -> Option<Pid> {
    let mut best: Option<(i64, Pid)> = None;
    for (pid, adj, pages) in procs {
        let Some(p) = oom_points(adj, pages, total) else { continue };
        if best.is_none_or(|(b, _)| p >= b) {
            best = Some((p, pid));
        }
    }
    best.map(|b| b.1)
}

/// Linux's `oom_badness`: the pages held, with the score as so many thousandths of `total`; None at -1000, never chosen.
pub(crate) fn oom_points(adj: i32, pages: u64, total: u64) -> Option<i64> {
    let big = |n: u64| i64::try_from(n).unwrap_or(i64::MAX);
    (adj > -1000).then(|| big(pages).saturating_add(i64::from(adj.min(1000)).saturating_mul(big(total / 1000))))
}
/// `/proc/PID/oom_score`, as Linux 6.18 (`proc_oom_score`): the points in [0, 2000] of `total` pages, times two thirds; 0 at -1000.
pub(crate) fn oom_score(adj: i32, pages: u64, total: u64) -> u64 {
    let total = i64::try_from(total.max(1)).unwrap_or(i64::MAX);
    oom_points(adj, pages, total as u64).map_or(0, |b| {
        let per = b.saturating_mul(1000).checked_div(total).unwrap_or(0);
        let s = 1000i64.saturating_add(per).saturating_mul(2).checked_div(3).unwrap_or(0);
        s.max(0) as u64
    })
}
/// Memory that counts itself: a collection whose size a guest decides is charged by the type that
/// holds it (`Weighed`, `WeighedMap`), or it stands here with what bounds it. A new plain one does not pass, whether it is a
/// field of the machine or of a struct that the machine holds.
///
/// What this does not see: what an enum or a tuple struct holds (`FileKind`, `Hints`, `Over`, `Known`), what the file system
/// and other crates hold, and a collection behind a name of its own (`type`). The bounds are read from the code, not tried
/// by this test.
#[cfg(test)]
mod plain_collections {
    use std::collections::{BTreeMap, BTreeSet};

    const PLAIN: &[(&str, &str)] = &[
        ("Machine.used", "the processors"),
        ("Machine.on", "the processors"),
        ("Machine.tasks", "one per thread, at most max_procs"),
        ("Machine.fscs", "at most one per thread"),
        ("Machine.runq", "at most one per thread"),
        ("Machine.halting", "at most one per thread"),
        ("Machine.watched", "at most one per epoll set"),
        ("Machine.gone", "at most one per process"),
        ("Machine.mms", "charges itself: Mm::cost, counted in mem_used"),
        ("Machine.users", "at most 1,024"),
        ("Machine.pidns", "at most 1,024"),
        ("Machine.nets", "at most 1,024"),
        ("Machine.utses", "at most 1,024"),
        ("Machine.ipcs", "at most 1,024"),
        ("Machine.cgroups", "at most 1,024"),
        ("Machine.mntns", "at most 1,024"),
        ("Machine.mounts", "at most 8,192"),
        ("Machine.files", "at most 16,384, about 2 MiB"),
        ("Machine.eventfds", "each needs an open file: at most 16,384"),
        ("Machine.timerfds", "each needs an open file: at most 16,384"),
        ("Machine.fasync", "at most one per open file, 8 bytes each: at most 16,384"),
        ("Machine.ttys", "at most 256"),
        ("Machine.shms", "at most 4,096 segments"),
        ("Machine.sems", "at most 65,536 semaphores"),
        ("Machine.locks", "at most 16,384"),
        ("Machine.seals", "memfd files that are there, and at most as many gone again"),
        ("Machine.waiters", "charged by mem_tables beyond 4,096; `poll` says ENOMEM"),
        ("Machine.futexes", "at most one per thread"),
        ("Machine.conns", "at most one per socket, 16,384"),
        ("Machine.stdin", "one per program the host starts"),
        ("Machine.host_ttys", "one per program the host starts"),
        ("Machine.xinos", "made from the mappings: at most one per mapping"),
        ("Machine.pinos", "made from the mappings: at most one per mapping"),
        ("Machine.out", "256 KiB, then the machine waits for the host"),
        ("Machine.queries", "at most 256 of 512 bytes"),
        ("Machine.drawn", "only while the host watches: a sixteenth of the machine's size at most"),
        ("Pipe.buf", "weighed with its queue (queues.rs)"),
        ("Pipe.slots", "weighed with its queue (queues.rs)"),
        ("Sock.rx", "weighed with its queue (queues.rs)"),
        ("Sock.anc", "weighed with its queue (queues.rs)"),
        ("Sock.rq", "weighed with its queue (queues.rs)"),
        ("Sock.accept", "weighed with its queue (queues.rs)"),
        ("Sock.opts", "weighed with its queue (queues.rs)"),
        ("Sock.errs", "weighed with its queue (queues.rs)"),
        ("MsgQ.msgs", "weighed with its queue (queues.rs)"),
        ("PosixMsgQ.name", "at most 255 bytes, weighed with its queue (queues.rs)"),
        ("PosixMsgQ.msgs", "weighed with its queue (queues.rs)"),
        ("Msg.data", "weighed with its queue (queues.rs)"),
        ("Msg.files", "weighed with its queue (queues.rs)"),
        ("Trouble.data", "weighed with its queue (queues.rs)"),
        ("Cork.data", "weighed with its queue (queues.rs)"),
        ("FdTable.fds", "charged: the weight of its table"),
        ("Task.held", "at most MAX_HELD_FDS, four"),
        ("Sending.files", "at most SCM_MAX, one list per thread that waits"),
        ("Cred.groups", "charged by count_tables, a list that several share once"),
        ("Mm.vmas", "charged: list_frames in Mm::cost"),
        ("Pending.q", "a share of the machine for signals and timers (K2)"),
        ("Proc.timers", "a share of the machine for signals and timers (K2)"),
        ("Inotify.watches", "a share of the machine for inotify (K2)"),
        ("Inotify.queue", "a share of the machine for inotify (K2)"),
        ("Machine.hostname", "a fixed size: 64 bytes, as sethostname takes"),
        ("Proc.actions", "a fixed number of entries"),
        ("Proc.rlimits", "a fixed number of entries"),
        ("UserNs.uid", "at most 340 lines"),
        ("UserNs.gid", "at most 340 lines"),
        ("PidNs.map", "at most one per process"),
        ("NetNs.addrs", "at most 64 addresses with names of at most 15 bytes in each of at most 1,024 networks"),
        ("PlainNs.name", "64 bytes of hostname"),
        ("Mount.source", "a path, for each of at most 8,192 mounts: 32 MiB at most, not charged"),
        ("Proc.threads", "at most one per thread"),
        ("Proc.exe_path", "charged by count_tables when long, one that several share once"),
        ("Proc.cmdline", "charged by count_tables when long, one that several share once"),
        ("Proc.environ", "charged by count_tables when long, one that several share once"),
        ("Proc.auxv", "what exec builds, a few hundred bytes, never longer"),
        ("Proc.sem_undo", "charged by the type that holds the processes"),
        ("Pages.told", "at most 1,024 pieces"),
        ("Mm.wrote", "about 2,048 pages"),
        ("Mm.ahead", "a copy of another's `wrote`"),
        ("Mm.children", "a copy of a child's `wrote`"),
        ("Mm.parent", "the parent's `children`"),
        ("Tty.input", "charged by the type that holds the terminals"),
        ("Tty.lines", "charged by the type that holds the terminals"),
        ("Tty.edit", "charged by the type that holds the terminals"),
        ("Tty.output", "charged by the type that holds the terminals"),
        ("SemSet.sems", "at most 65,536 in all sets"),
        ("SemSet.waits", "at most one per thread"),
        ("Clocks.of", "at most one per thread"),
        ("Drawn.callers", "at most 257 words"),
        ("Guess.seen", "at most 1,024 pages"),
        ("Guess.writes", "at most 1,024 pages"),
        ("Guess.reads", "at most 1,024 pages"),
    ];

    /// The collections that `Machine` in `source` reaches and that are neither charged nor listed.
    fn unlisted(source: &str) -> Vec<String> {
        let mut structs = BTreeMap::<&str, Vec<(&str, &str)>>::new();
        let mut lines = source.lines();
        while let Some(l) = lines.next() {
            let Some(name) = l.strip_suffix(" {").and_then(|l| l.split_once("struct ")).filter(|l| !l.0.starts_with([' ', '/'])) else {
                continue;
            };
            let fields = lines.by_ref().take_while(|l| *l != "}").map(str::trim).filter(|l| !l.starts_with("//") && !l.starts_with('#'));
            let fields = fields.filter_map(|l| l.split_once(": ")).map(|(n, t)| (n.rsplit(' ').next().unwrap_or(n), t));
            structs.entry(name.1.split('<').next().unwrap_or(name.1)).or_default().extend(fields);
        }
        let (mut seen, mut todo, mut found) = (BTreeSet::new(), vec!["Machine"], vec![]);
        while let Some(s) = todo.pop() {
            // The charging types' own insides are theirs to count.
            if s.starts_with("Weighed") || !seen.insert(s) {
                continue;
            }
            for &(n, t) in structs.get(s).into_iter().flatten() {
                let plain = ["Vec<", "VecDeque<", "Map<", "Set<", "Table<", "[Ino]", "[u8]", "[u32]"].iter().any(|c| t.contains(c));
                let name = format!("{s}.{n}");
                if plain && !t.starts_with("Weighed") && !PLAIN.iter().any(|p| p.0 == name) {
                    found.push(format!("{name}: {t}"));
                }
                todo.extend(t.split(|c: char| !c.is_alphanumeric()).filter(|w| w.starts_with(char::is_uppercase)));
            }
        }
        found.sort();
        found
    }

    #[test]
    fn a_plain_collection_in_the_machine_does_not_pass() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let source: String = std::fs::read_dir(dir)
            .unwrap()
            .map(|f| f.unwrap().path())
            .filter(|f| f.extension().is_some_and(|e| e == "rs"))
            .map(|f| std::fs::read_to_string(f).unwrap())
            .collect();
        assert_eq!(unlisted(&source), Vec::<String>::new());
        // The control: the field as it was, and a new one in a struct that the machine holds.
        let was = "pub struct Machine {\n    pub(crate) epolls: Table<Vec<EpItem>>,\n    procs: WeighedMap<Proc>,\n}\npub struct Proc {\n    pub more: Vec<u8>,\n}\n";
        assert_eq!(unlisted(was), ["Machine.epolls: Table<Vec<EpItem>>,", "Proc.more: Vec<u8>,"]);
    }
}
