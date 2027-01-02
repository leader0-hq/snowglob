//! Signals: generation, delivery, handler frames and the related system calls.
use crate::guest::Reach;
use crate::kern::regs;
use std::sync::Arc;

use snowglob_flurry::{INSN, RET};
use snowglob_fs::{cap, Errno};

use crate::arch;
use crate::kern::{Machine, Res, BLOCK, K};
use crate::ptrace::Why;
use crate::state::*;
use crate::time::Limit;
use crate::Pid;

pub const SIGHUP: i32 = 1;
pub const SIGINT: i32 = 2;
pub const SIGQUIT: i32 = 3;
pub const SIGILL: i32 = 4;
pub const SIGTRAP: i32 = 5;
pub const SIGABRT: i32 = 6;
pub const SIGBUS: i32 = 7;
pub const SIGFPE: i32 = 8;
pub const SIGKILL: i32 = 9;
pub const SIGSEGV: i32 = 11;
pub const SIGPIPE: i32 = 13;
pub const SIGALRM: i32 = 14;
pub const SIGCHLD: i32 = 17;
pub const SIGCONT: i32 = 18;
pub const SIGSTOP: i32 = 19;
pub const SIGTSTP: i32 = 20;
pub const SIGVTALRM: i32 = 26;
pub const SIGPROF: i32 = 27;
pub const SIGTTIN: i32 = 21;
pub const SIGTTOU: i32 = 22;
pub const SIGURG: i32 = 23;
pub const SIGIO: i32 = 29;
pub const SIGXCPU: i32 = 24;
pub const SIGXFSZ: i32 = 25;
pub const SIGWINCH: i32 = 28;
pub const SIGSYS: i32 = 31;

pub const SIG_DFL: u64 = 0;
pub const SIG_IGN: u64 = 1;
pub const SA_NOCLDSTOP: u64 = 1;
pub const SA_NOCLDWAIT: u64 = 2;
pub const SA_ONSTACK: u64 = 0x0800_0000;
pub const SA_RESTART: u64 = 0x1000_0000;
pub const SA_NODEFER: u64 = 0x4000_0000;
pub const SA_RESETHAND: u64 = 0x8000_0000;

pub const SI_USER: i32 = 0;
pub const SI_KERNEL: i32 = 0x80;
pub const SI_TIMER: i32 = -2;
pub const SI_TKILL: i32 = -6;
pub const CLD_EXITED: i32 = 1;
pub const CLD_KILLED: i32 = 2;
pub const CLD_DUMPED: i32 = 3;
pub const CLD_STOPPED: i32 = 5;
pub const CLD_CONTINUED: i32 = 6;

/// Queued realtime signals per queue.
/// The alternate stack is off while a handler runs on it.
pub const AUTODISARM: u32 = 1 << 31;
const MAX_QUEUED: usize = 1024;
pub const UNBLOCKABLE: u64 = bit(SIGKILL) | bit(SIGSTOP);
/// PK_EARLYSTOP, the control of guest/own/stopsoon.c: a stop is told when the first thread has taken the signal, and nobody calls the others
/// back, so they go on to the end of their slices.
pub(crate) fn stops_early() -> bool {
    static EARLY: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *EARLY.get_or_init(|| snowglob_flurry::mem::switch("PK_EARLYSTOP").is_ok())
}
const STOPS: u64 = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);

pub const fn bit(sig: i32) -> u64 {
    1 << (sig - 1)
}

#[derive(PartialEq, Clone, Copy)]
enum Dfl {
    Term,
    Core,
    Ignore,
    Stop,
}
fn default_of(sig: i32) -> Dfl {
    match sig {
        SIGCHLD | SIGURG | SIGWINCH | SIGCONT => Dfl::Ignore,
        SIGSTOP | SIGTSTP | SIGTTIN | SIGTTOU => Dfl::Stop,
        SIGQUIT | SIGILL | SIGTRAP | SIGABRT | SIGBUS | SIGFPE | SIGSEGV | SIGXCPU | SIGXFSZ | SIGSYS => Dfl::Core,
        _ => Dfl::Term,
    }
}

impl Machine {
    /// RLIMIT_SIGPENDING: one sum for each real user over the queued signals and the POSIX timers of all its processes. Each
    /// queue and each process has a limit of its own, and many of them are what took memory of ours without end. Root may
    /// raise the limit, so all users together have one too.
    pub(crate) fn no_more_queued(&self, pid: Pid) -> bool {
        let Some(of) = self.procs.get(pid) else { return false };
        let mut limit = of.rlimits.get(11).map_or(u64::MAX, |r| r.0);
        // The control of a test (PK_SIGPENDING=1): the limit is kept and not applied.
        if snowglob_flurry::mem::switch("PK_SIGPENDING").is_ok() {
            limit = u64::MAX;
        }
        let (mut user, mut all) = (0u64, 0u64);
        for (_, p) in self.procs.iter() {
            let n = p.timers.len()
                + p.pending.q.len()
                + p.threads.iter().filter_map(|&t| self.tasks.get(t)).map(|t| t.pending.q.len()).sum::<usize>();
            all += n as u64;
            if self.creds_of(p).ruid() == self.creds_of(of).ruid() {
                user += n as u64;
            }
        }
        // An entry takes less than 128 bytes.
        user >= limit || all >= (self.kernel_share() / 128) as u64
    }
}

impl Pending {
    /// `full`: the sum of queued signals and timers is at its limit. A standard signal still gets its place, as on Linux:
    /// there are at most 31 in a queue. A timer's signal too: its place was taken when the timer was made.
    pub fn add(&mut self, s: SigInfo, full: bool) -> bool {
        let b = bit(s.sig);
        if s.sig < 32 && self.set & b != 0 {
            return true;
        }
        if self.q.len() >= MAX_QUEUED || full && s.sig >= 32 && s.code != SI_TIMER {
            // As Linux: what carries data is refused, anything else arrives without details.
            let plain = s.sig < 32 || s.code == SI_USER || s.code == SI_KERNEL;
            self.set |= if plain { b } else { 0 };
            self.count = self.count.wrapping_add(plain as u64);
            return plain;
        }
        self.set |= b;
        self.q.push(s);
        self.count = self.count.wrapping_add(1);
        true
    }
    /// Lowest pending signal in `mask`.
    fn take(&mut self, mask: u64) -> Option<SigInfo> {
        let b = self.set & mask;
        if b == 0 {
            return None;
        }
        // Faults and SIGKILL come first.
        let sync = b & (bit(SIGKILL) | bit(SIGSEGV) | bit(SIGBUS) | bit(SIGILL) | bit(SIGTRAP) | bit(SIGFPE) | bit(SIGSYS));
        let sig = (if sync != 0 { sync } else { b }).trailing_zeros() as i32 + 1;
        let i = self.q.iter().position(|s| s.sig == sig);
        let s = i.map_or(SigInfo { sig, ..Default::default() }, |i| self.q.remove(i));
        if !self.q.iter().any(|s| s.sig == sig) {
            self.set &= !bit(sig);
        }
        Some(s)
    }
    pub fn forget(&mut self, f: impl Fn(&SigInfo) -> bool) {
        let n = self.q.len();
        self.q.retain(|s| !f(s));
        if self.q.len() != n {
            self.set = self.q.iter().fold(0, |m, s| m | bit(s.sig));
        }
    }
    fn discard(&mut self, mask: u64) {
        if self.set & mask != 0 {
            self.set &= !mask;
            self.q.retain(|s| bit(s.sig) & mask == 0);
        }
    }
}

impl SigInfo {
    pub fn to_bytes(self) -> [u8; 128] {
        let mut b = [0u8; 128];
        let mut w = |o: usize, d: &[u8]| b[o..o + d.len()].copy_from_slice(d);
        w(0, &self.sig.to_le_bytes());
        w(8, &self.code.to_le_bytes());
        if cfg!(feature = "native") && self.sig == SIGSEGV && self.val == u64::MAX {
            // A general protection fault has no address.
            w(8, &SI_KERNEL.to_le_bytes());
            return b;
        }
        if self.sig == SIGSYS && self.code == 1 {
            // A filter: what it said, where, which call, on what kind of machine.
            w(4, &self.pid.to_le_bytes());
            w(16, &self.val.to_le_bytes());
            w(24, &self.uid.to_le_bytes());
            w(28, &crate::arch::AUDIT.to_le_bytes());
        } else if self.code == SI_TIMER {
            w(16, &self.pid.to_le_bytes());
            w(20, &self.uid.to_le_bytes()); // overruns, see `take`
            w(24, &self.val.to_le_bytes());
        } else if matches!(self.sig, SIGSEGV | SIGBUS | SIGILL | SIGTRAP | SIGFPE) && self.code > 0 && self.code != SI_KERNEL {
            w(16, &self.val.to_le_bytes());
        } else {
            w(16, &self.pid.to_le_bytes());
            w(20, &self.uid.to_le_bytes());
            w(24, &self.val.to_le_bytes());
        }
        b
    }
}

impl Machine {
    /// Send to a process, or to one of its threads. False if the queue is full.
    pub fn send_sig(&mut self, pid: Pid, tid: Option<u32>, s: SigInfo) -> bool {
        self.look();
        if !(1..=64).contains(&s.sig) {
            return true;
        }
        let b = bit(s.sig);
        let Some(p) = self.procs.get(pid).filter(|p| p.exit.is_none()) else { return true };
        let mut s = s;
        // Whoever gets it, the whole process ends.
        let tid = tid.filter(|_| s.sig != SIGKILL);
        // Process 1 of a namespace: from inside only what it handles, from outside also what cannot be handled.
        let inside = s.code != SI_KERNEL && s.pid != 0 && self.vpid(p.ns.pid, s.pid) != 0;
        let spared = self.is_ns_init(p) && !(UNBLOCKABLE & b != 0 && !inside);
        if spared && UNBLOCKABLE & b != 0 {
            return true;
        }
        // The receiver sees the sender as its namespaces do.
        // Not a SIGIO with a reason: its band and descriptor stand where a sender is (`fasync::tell_owner`).
        if s.code != SI_TIMER && s.code != SI_KERNEL && !crate::fasync::is_poll(&s) {
            (s.pid, s.uid) = (self.vpid(p.ns.pid, s.pid), crate::nspace::uid_seen(self.creds_of(p).cred(), s.uid));
        }
        let threads = p.threads.clone();
        if s.sig == SIGKILL || s.sig == SIGCONT {
            let stopped = p.stopped;
            self.halting.retain(|h| h.0 != pid);
            if let Some(p) = self.procs.get_mut(pid) {
                p.stopped = false;
                p.pending.discard(STOPS);
                if stopped && s.sig == SIGCONT {
                    p.report = -1;
                }
            }
            let (mut again, mut ended) = (vec![], vec![]);
            for &t in &threads {
                if let Some(t) = self.tasks.get_mut(t) {
                    t.pending.discard(STOPS);
                    let held = s.sig == SIGKILL && t.trace.halt.sig != 0;
                    if held {
                        (t.trace.halt, t.trace.give, t.trace.listen) = Default::default();
                        // Before anything else: a call that was told must not happen any more.
                        (t.check, t.tried) = (true, true);
                        ended.extend(t.trace.woken.take().map(|ret| (t.tid, ret)));
                    }
                    // One that its tracer let go was never taken off the queue.
                    let queued = std::mem::take(&mut t.trace.ran);
                    if (stopped && !queued || held) && t.run == Run::Ready {
                        again.push(t.tid);
                    }
                }
            }
            again.into_iter().for_each(|t| self.line_up(t, crate::queue::Why::Again));
            // Their waits for a futex ended while they stood still: nothing else would wake them.
            ended.into_iter().for_each(|(t, ret)| self.futex_done(t, ret));
            if stopped && s.sig == SIGCONT {
                self.heard(pid);
                self.notify_stop(pid, CLD_CONTINUED, SIGCONT);
            }
        } else if STOPS & b != 0 {
            if let Some(p) = self.procs.get_mut(pid) {
                p.pending.discard(bit(SIGCONT));
            }
            for &t in &threads {
                if let Some(t) = self.tasks.get_mut(t).filter(|t| t.pending.set & bit(SIGCONT) != 0) {
                    t.pending.discard(bit(SIGCONT));
                }
            }
        }
        let Some(p) = self.procs.get(pid) else { return true };
        let h = p.actions.get(s.sig as usize).map_or(SIG_DFL, |a| a.handler);
        let ignored = h == SIG_IGN || (h == SIG_DFL && (spared || default_of(s.sig) == Dfl::Ignore));
        let pool: Vec<u32> = tid.map_or(threads, |t| vec![t]);
        let blocked = |t: &Task| (t.mask | t.saved_mask.unwrap_or(0)) & b != 0;
        // A tracer sees also what would be ignored.
        if ignored && s.sig != SIGKILL && !pool.iter().filter_map(|&t| self.tasks.get(t)).any(|t| blocked(t) || t.trace.by != 0) {
            return true;
        }
        let full = s.sig >= 32 && self.no_more_queued(pid);
        let queued = match tid {
            Some(t) => self.tasks.get_mut(t).is_some_and(|t| t.pending.add(s, full)),
            None => self.procs.get_mut(pid).is_some_and(|p| p.pending.add(s, full)),
        };
        if !queued {
            return false;
        }
        // Prefer a thread that is ready to take it.
        let first = pool.iter().copied().filter(|t| *t == self.prefer);
        let open = |t: &u32| self.tasks.get(*t).is_some_and(|t| t.mask & b == 0 || s.sig == SIGKILL);
        let all = first.chain(pool.iter().copied()).filter(open);
        // Who stands still for a tracer takes it only if nobody else can.
        let target = all.clone().find(|t| self.tasks.get(*t).is_some_and(|t| t.trace.halt.sig == 0)).or(all.clone().next());
        if let Some(t) = target {
            if let Some(t) = self.tasks.get_mut(t) {
                t.check = true;
            }
            self.make_ready(t);
        }
        self.wake(Chan::Signal(pid));
        true
    }
    /// Signals of a process are looked at by one thread. If that one ends or blocks them first, another one has to.
    pub fn pass_on(&mut self, pid: Pid) {
        let Some(p) = self.procs.get(pid).filter(|p| p.pending.set != 0 && p.exit.is_none()) else { return };
        let (set, threads) = (p.pending.set, p.threads.clone());
        for s in (1..=64).filter(|&s| set & bit(s) != 0) {
            let open = |t: &Task| t.mask & bit(s) == 0 || s == SIGKILL;
            // Nor one that stands still: it looks when its tracer lets it go.
            let mut can = threads.iter().filter(|&&t| self.tasks.get(t).is_some_and(|t| open(t) && t.trace.halt.sig == 0));
            if can.clone().any(|&t| self.tasks.get(t).is_some_and(|t| t.check)) {
                continue;
            }
            if let Some(&t) = can.next() {
                if let Some(t) = self.tasks.get_mut(t) {
                    t.check = true;
                }
                self.make_ready(t);
            }
        }
    }
    pub fn send_pgrp(&mut self, pgid: u32, s: SigInfo) -> usize {
        let v: Vec<Pid> = self.procs.iter().filter(|(_, p)| p.pgid == pgid && p.exit.is_none()).map(|p| p.0).collect();
        for &p in &v {
            self.send_sig(p, None, s);
        }
        v.len()
    }
    /// Tell of the stops that are complete: no thread of the process is on a CPU. Until then it may write to its memory, and
    /// whoever waited for the stop reads that. Called when a CPU comes back; a stopped process gets none anew.
    pub(crate) fn halted(&mut self) {
        for (pid, sig) in std::mem::take(&mut self.halting) {
            if !stops_early() && self.on.iter().any(|o| o.0 != 0 && self.tasks.get(o.0).is_some_and(|t| t.pid == pid)) {
                self.halting.push((pid, sig));
            } else if let Some(p) = self.procs.get_mut(pid).filter(|p| p.stopped && p.exit.is_none()) {
                p.report = sig;
                self.notify_stop(pid, CLD_STOPPED, sig);
            }
        }
    }
    fn notify_stop(&mut self, pid: Pid, code: i32, sig: i32) {
        let Some(p) = self.procs.get(pid) else { return };
        let (ppid, uid) = (p.ppid, self.creds_of(p).ruid());
        let quiet = self.procs.get(ppid).and_then(|p| p.actions.get(SIGCHLD as usize)).is_none_or(|a| a.flags & SA_NOCLDSTOP != 0);
        if !quiet {
            self.send_sig(ppid, None, SigInfo { sig: SIGCHLD, code, pid, uid, val: sig as u64 });
        }
        self.wake(Chan::Child(ppid));
    }
    /// kill(2) semantics for the target; `from` is the caller's uid and pid, None for the host.
    pub fn kill_target(&mut self, target: i32, sig: i32, from: Option<Pid>) -> Result<(), Errno> {
        if !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        let me = from.and_then(|p| self.procs.get(p));
        // The thread that calls, if it is the caller's; else who the process is.
        let who = me.map(|p| self.tasks.get(self.cur).filter(|t| t.pid == p.pid).map_or_else(|| self.creds_of(p), |t| &*t.creds));
        let cred = who.map(|c| c.cred().clone());
        let any = |m: &Machine, ns: u32| cred.as_ref().is_none_or(|c| crate::nspace::capable_in(m, c, ns, cap::KILL));
        let (uid, euid) = who.map_or((0, 0), |c| (c.ruid(), c.cred().uid));
        let (me, sid, ns) = me.map_or((0, 0, 0), |p| (p.pid, p.sid, p.ns.pid));
        let mine = self.procs.get(me).map_or(0, |p| p.pgid);
        let hit = |p: &Proc| match target {
            0 => p.pgid == mine,
            -1 => self.vpid(ns, p.pid) > 1 && p.pid != me,
            t if t > 0 => p.pid == t as u32,
            t => p.pgid == t.unsigned_abs(),
        };
        let mut v: Vec<(Pid, u32, u32, u32, u32)> = self
            .procs
            .iter()
            .filter(|(_, p)| hit(p))
            .map(|(i, p)| (i, self.creds_of(p), p.sid))
            .map(|(i, c, sid)| (i, c.ruid(), c.suid(), sid, c.cred().ns))
            .collect();
        if v.is_empty() && target > 0 {
            // A thread id addresses its process.
            if let Some(p) = self.tasks.get(target as u32).and_then(|t| self.procs.get(t.pid)) {
                let c = self.creds_of(p);
                v.push((p.pid, c.ruid(), c.suid(), p.sid, c.cred().ns));
            }
        }
        if v.is_empty() {
            return Err(Errno::ESRCH);
        }
        let mut ok = false;
        for (pid, r, s, tsid, user) in v {
            // One's own process, whoever its leader thread is by now.
            if pid == me && me != 0 || any(self, user) || [uid, euid].iter().any(|u| *u == r || *u == s) || (sig == SIGCONT && tsid == sid)
            {
                ok = true;
                if sig != 0 {
                    self.send_sig(pid, None, SigInfo { sig, code: SI_USER, pid: me, uid, val: 0 });
                }
            }
        }
        if ok {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }
}

/// Calls that return EINTR after a handler even with SA_RESTART.
fn never_restarts(nr: u64, has_timeout: bool) -> bool {
    match nr {
        // epoll_pwait, epoll_pwait2, pselect6, ppoll, nanosleep, clock_nanosleep, rt_sigsuspend,
        // rt_sigtimedwait, msgrcv, msgsnd, semop, semtimedop, pause-like waits; poll and select of amd64
        22 | 441 | 72 | 73 | 2007 | 2023 | 101 | 115 | 133 | 137 | 188 | 189 | 192 | 193 => true,
        // futex, accept, recvfrom, recvmsg, sendto, sendmsg, connect, accept4, recvmmsg
        98 | 202 | 203 | 206 | 207 | 211 | 212 | 242 | 243 => has_timeout,
        _ => false,
    }
}

impl K<'_> {
    /// Act on pending signals of the current task. False if it cannot continue right now.
    pub fn deliver_signals(&mut self) -> bool {
        let me = self.m.cur;
        // sigtimedwait takes what it waits for even if it is not blocked.
        let mut waits = 0;
        if self.task().in_sys && regs!(self).x[17] as u32 as u64 == crate::arch::SIGTIMEDWAIT {
            waits = self.get_u64(regs!(self).x[10]).unwrap_or(0) & !UNBLOCKABLE;
            waits = self.can_await(waits);
        }
        loop {
            // A vfork parent can only be killed.
            let busy = self.task().in_sys && self.task().done & crate::kern::BUSY != 0;
            let (deaf, tr) = (busy || self.task().vfork != 0, self.task().trace);
            let mask = !waits & if deaf { bit(SIGKILL) } else { !self.task().mask | bit(SIGKILL) | bit(SIGSTOP) };
            let set = self.task().pending.set | self.proc().pending.set;
            if (tr.fresh || tr.dying && tr.give.sig == 0) && set & bit(SIGKILL) == 0 {
                // It was told to its tracer: now it must happen.
                return true;
            }
            if tr.by != 0 && !deaf && set & bit(SIGKILL) == 0 {
                let tid = self.m.cur;
                if tr.entered && self.task().in_sys && (tr.intr || tr.give.sig != 0 || set & mask != 0) {
                    // Linux ends the call first, and begins it again if no handler runs.
                    self.task_mut().trace.entered = false;
                    if tr.calls {
                        self.park();
                        self.m.halt(tid, Why::Leave, SigInfo { sig: SIGTRAP, ..Default::default() });
                        return false;
                    }
                }
                if tr.intr && tr.give.sig == 0 {
                    self.park();
                    self.m.halt(tid, Why::Group, SigInfo { sig: SIGTRAP, ..Default::default() });
                    return false;
                }
            }
            let given = std::mem::take(&mut self.task_mut().trace.give);
            let mut s = (given.sig != 0).then_some(given);
            if s.is_none() && self.task().pending.set & mask != 0 {
                s = self.task_mut().pending.take(mask);
            }
            if s.is_none() && self.proc().pending.set & mask != 0 {
                s = self.proc_mut().pending.take(mask);
            }
            let Some(s) = s else {
                let t = self.task_mut();
                (t.check, t.tried) = (false, false);
                // sigsuspend and friends keep the temporary mask while the call still waits.
                if !t.in_sys {
                    if let Some(m) = t.saved_mask.take() {
                        t.mask = m;
                        t.check = true;
                        continue;
                    }
                }
                let (left, pid) = (self.proc().pending.set & self.task().mask, self.pid());
                if left != 0 && self.proc().threads.len() > 1 {
                    self.m.pass_on(pid);
                }
                return true;
            };
            if self.task().trace.by != 0 && given.sig == 0 && s.sig != SIGKILL {
                let tid = self.m.cur;
                self.park();
                self.m.halt(tid, Why::Signal, s);
                return false;
            }
            let pid = self.pid();
            let act = self.proc().actions.get(s.sig as usize).copied().unwrap_or_default();
            if act.handler == SIG_IGN && s.sig != SIGKILL && s.sig != SIGSTOP {
                continue;
            }
            if act.handler == SIG_DFL || s.sig == SIGKILL || s.sig == SIGSTOP {
                let fault = s.code > 0 && matches!(s.sig, SIGSEGV | SIGBUS | SIGILL | SIGTRAP | SIGFPE | SIGSYS);
                if UNBLOCKABLE & bit(s.sig) == 0 && !fault && self.m.is_ns_init(self.proc()) {
                    continue;
                }
                match default_of(s.sig) {
                    Dfl::Ignore => continue,
                    Dfl::Stop => {
                        // Nothing could continue an orphaned group.
                        if s.sig != SIGSTOP && self.m.orphaned(self.proc().pgid) {
                            continue;
                        }
                        self.m.look();
                        let p = self.proc_mut();
                        p.stopped = true;
                        // A new stop holds those too that their tracers had let go.
                        for t in p.threads.clone() {
                            if let Some(t) = self.m.tasks.get_mut(t).filter(|t| t.trace.ran) {
                                t.trace.ran = false;
                            }
                        }
                        self.park();
                        self.m.stop_calls(pid);
                        self.m.halting.push((pid, s.sig));
                        self.m.halted();
                        self.m.halt_stopped(pid);
                        return false;
                    }
                    d => {
                        if s.sig != SIGKILL && self.last_look(s.sig) {
                            if let Some(t) = self.m.tasks.get_mut(me) {
                                t.trace.give = s;
                            }
                            return false;
                        }
                        crate::trace!("[{pid}] killed by signal {}", s.sig);
                        self.leave_fifo();
                        self.connects_end();
                        self.m.exit_group(pid, s.sig); // no core file, so no bit for one
                        let _ = d;
                        return false;
                    }
                }
            }
            if self.task().in_sys {
                // The handler interrupts a blocking call.
                let x = &regs!(self).x;
                let (nr, a) = arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
                let tid = self.m.cur;
                self.m.futexes.retain(|w| w.tid != tid);
                self.leave_fifo();
                let t = self.task_mut();
                let (mut done, until, went) = (t.done, t.until, t.mmsg);
                let timed = until.is_some();
                (t.in_sys, t.until, t.done, t.mmsg) = (false, None, 0, 0);
                if let (101 | 115, Some(u)) = (nr, until) {
                    // nanosleep(req, rem), clock_nanosleep(clock, flags, req, rem)
                    let rem = if nr == 101 {
                        a[1]
                    } else if a[1] & 1 == 0 {
                        a[3]
                    } else {
                        0
                    };
                    if rem != 0 {
                        let _ = self.put_ts(rem, u.saturating_sub(self.now()));
                    }
                }
                if let 243 | 269 = nr {
                    // recvmmsg, sendmmsg: the messages that went, not the bytes.
                    done = self.mmsg_interrupted(a, went, done, nr == 269);
                }
                if done > 0 && matches!(nr, 207 | 212) {
                    // MSG_WAITALL that has a part: the caller is told from whom, and that nothing else came along.
                    self.done = done;
                    let r = if nr == 212 {
                        self.sys_recvmsg(a[0], a[1], a[2] | crate::io::MSG_DONTWAIT)
                    } else {
                        self.sys_recvfrom(a[0], a[1], a[2], a[3] | crate::io::MSG_DONTWAIT, a[4], a[5])
                    };
                    self.done = 0;
                    done = r.unwrap_or(done);
                }
                if done > 0 {
                    regs!(self).x[RET] = done;
                } else if nr == 98 && matches!(a[1] & 0x7f, 6 | 13) || act.flags & SA_RESTART != 0 && !never_restarts(nr, timed) {
                    if nr == 203 {
                        self.connect_interrupted(a[0], a[1], a[2], true);
                    }
                    regs!(self).pc = regs!(self).pc.wrapping_sub(INSN);
                } else {
                    if nr == 203 {
                        self.connect_interrupted(a[0], a[1], a[2], false);
                    }
                    regs!(self).x[RET] = -(Errno::EINTR.0 as i64) as u64;
                }
                self.release_held();
            }
            let s = self.with_overrun(s);
            if self.push_frame(s, act).is_err() {
                crate::trace!("[{pid}] cannot build signal frame, sp={:#x}", regs!(self).x[2]);
                if s.sig != SIGSEGV {
                    // As on Linux: a segmentation fault instead, which the program may handle on another stack.
                    self.fault_signal(SigInfo { sig: SIGSEGV, code: SI_KERNEL, ..Default::default() });
                    continue;
                }
                self.m.exit_group(pid, SIGSEGV);
                return false;
            }
            if act.flags & SA_RESETHAND != 0 {
                if let Some(a) = Arc::make_mut(&mut self.proc_mut().actions).get_mut(s.sig as usize) {
                    a.handler = SIG_DFL;
                }
            }
        }
    }
    /// Take the current task off the CPU without queueing it.
    pub fn park(&mut self) {
        let r = regs!(self).clone();
        self.task_mut().regs = r;
        self.m.cur = 0;
    }
    pub fn on_altstack(&self, sp: u64) -> bool {
        let (base, size, fl) = self.task().altstack;
        fl & (2 | AUTODISARM) == 0 && sp > base && sp - base <= size
    }
    /// A signal caused by the current instruction: cannot be blocked or ignored.
    pub fn fault_signal(&mut self, s: SigInfo) {
        let b = bit(s.sig);
        let h = self.proc().actions.get(s.sig as usize).map_or(SIG_DFL, |a| a.handler);
        if self.task().mask & b != 0 || h == SIG_IGN {
            if let Some(a) = Arc::make_mut(&mut self.proc_mut().actions).get_mut(s.sig as usize) {
                a.handler = SIG_DFL;
            }
            self.task_mut().mask &= !b;
        }
        let t = self.task_mut();
        // A fault of the thread itself: never refused.
        t.pending.add(s, false);
        t.check = true;
    }

    // ---- system calls ----
    pub fn sys_sigaction(&mut self, sig: u64, new: u64, old: u64, size: u64) -> Res {
        if size != 8 || !(1..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        let cur = self.proc().actions.get(sig as usize).copied().unwrap_or_default();
        let mut set = None;
        if new != 0 {
            if sig as i32 == SIGKILL || sig as i32 == SIGSTOP {
                return Err(Errno::EINVAL);
            }
            let (h, f, m) = (self.get_u64(new)?, self.get_u64(new.wrapping_add(8))?, self.get_u64(new.wrapping_add(arch::SIGMASK))?);
            #[cfg(feature = "native")]
            let restorer = self.get_u64(new.wrapping_add(16))?;
            set = Some(SigAction {
                handler: h,
                flags: f,
                mask: m & !UNBLOCKABLE,
                #[cfg(feature = "native")]
                restorer,
            });
        }
        if old != 0 {
            self.put_u64(old, cur.handler)?;
            self.put_u64(old.wrapping_add(8), cur.flags)?;
            #[cfg(feature = "native")]
            self.put_u64(old.wrapping_add(16), cur.restorer)?;
            self.put_u64(old.wrapping_add(arch::SIGMASK), cur.mask)?;
        }
        if let Some(a) = set.filter(|a| *a != cur) {
            let p = self.proc_mut();
            if let Some(x) = Arc::make_mut(&mut p.actions).get_mut(sig as usize) {
                *x = a;
            }
            if a.handler == SIG_IGN || (a.handler == SIG_DFL && default_of(sig as i32) == Dfl::Ignore) {
                p.pending.discard(bit(sig as i32));
                for t in p.threads.clone() {
                    if let Some(t) = self.m.tasks.get_mut(t) {
                        t.pending.discard(bit(sig as i32));
                    }
                }
            }
        }
        Ok(0)
    }
    pub fn sys_sigprocmask(&mut self, how: u64, set: u64, old: u64, size: u64) -> Res {
        if size != 8 {
            return Err(Errno::EINVAL);
        }
        let cur = self.task().mask;
        let mut new = cur;
        if set != 0 {
            let s = self.get_u64(set)?;
            new = match how {
                0 => cur | s,
                1 => cur & !s,
                2 => s,
                _ => return Err(Errno::EINVAL),
            } & !UNBLOCKABLE;
        }
        if old != 0 {
            self.put_u64(old, cur)?;
        }
        if new != cur {
            let t = self.task_mut();
            t.mask = new;
            t.check = true;
        }
        Ok(0)
    }
    pub fn sys_sigpending(&mut self, out: u64, size: u64) -> Res {
        if size > 8 {
            return Err(Errno::EINVAL);
        }
        let t = self.task();
        let v = (t.pending.set | self.proc().pending.set) & t.mask;
        self.put(out, &v.to_le_bytes()[..size as usize])?;
        Ok(0)
    }
    /// Install a temporary mask for the duration of this call.
    pub fn temp_mask(&mut self, mask: u64) {
        if !self.resumed {
            self.masked = true;
            let t = self.task_mut();
            t.saved_mask = Some(t.mask);
            t.mask = mask & !UNBLOCKABLE;
            t.check = true;
        }
    }
    /// Would a signal interrupt the current call right now?
    pub fn signal_waiting(&self) -> bool {
        let t = self.task();
        let set = (t.pending.set | self.proc().pending.set) & !t.mask;
        (1..=64).filter(|&s| set & bit(s) != 0).any(|s| {
            let h = self.proc().actions.get(s as usize).map_or(SIG_DFL, |a| a.handler);
            h != SIG_IGN && !(h == SIG_DFL && default_of(s) == Dfl::Ignore)
        })
    }
    pub fn sys_sigsuspend(&mut self, set: u64, size: u64) -> Res {
        if size != 8 {
            return Err(Errno::EINVAL);
        }
        let m = self.get_u64(set)?;
        self.temp_mask(m);
        // With a signal pending the task stays runnable and is interrupted on its next turn.
        Err(BLOCK)
    }
    /// What sigtimedwait may take of `set`. Not what simply ends the process: unless that was blocked before the call, it does so at once.
    fn can_await(&self, set: u64) -> u64 {
        let open = set & !self.task().mask;
        let ends = |s: i32| self.proc().actions.get(s as usize).is_none_or(|a| a.handler == SIG_DFL) && default_of(s) == Dfl::Term;
        set & !(1..=64).filter(|&s| open & bit(s) != 0 && ends(s)).fold(0, |m, s| m | bit(s))
    }
    pub fn sys_sigtimedwait(&mut self, set: u64, info: u64, ts: u64, size: u64) -> Res {
        if size != 8 {
            return Err(Errno::EINVAL);
        }
        let m = self.get_u64(set)?;
        let m = self.can_await(m);
        // Before anything is taken: a signal that a refused call swallows is lost.
        if ts != 0 && !self.resumed {
            self.rel_timeout(Limit::Timespec(ts))?;
        }
        let mut s = None;
        if self.task().pending.set & m != 0 {
            s = self.task_mut().pending.take(m);
        } else if self.proc().pending.set & m != 0 {
            s = self.proc_mut().pending.take(m);
        }
        if let Some(s) = s {
            let s = self.with_overrun(s);
            if info != 0 {
                self.put(info, &s.to_bytes())?;
            }
            return Ok(s.sig as u64);
        }
        self.timeout(|k| k.rel_timeout(Limit::Timespec(ts)))?;
        if self.timed_out() {
            return Err(Errno::EAGAIN);
        }
        if self.signal_waiting() {
            return Err(Errno::EINTR);
        }
        let pid = self.pid();
        Err(self.block_on(Chan::Signal(pid)))
    }
    fn with_overrun(&self, mut s: SigInfo) -> SigInfo {
        if s.code == SI_TIMER {
            s.uid = self.proc().timers.iter().find(|t| t.id == s.pid).map_or(0, |t| t.over.min(i32::MAX as u64) as u32);
        }
        s
    }
    /// Dequeue for signalfd.
    pub fn take_signal(&mut self, mask: u64) -> Option<SigInfo> {
        if self.task().pending.set & mask != 0 {
            return self.task_mut().pending.take(mask);
        }
        if self.proc().pending.set & mask != 0 {
            return self.proc_mut().pending.take(mask);
        }
        None
    }
    pub fn sys_sigaltstack(&mut self, new: u64, old: u64) -> Res {
        let (base, size, fl) = self.task().altstack;
        let on = self.on_altstack(regs!(self).x[2]) && size > 0;
        let set = if new != 0 {
            let (sp, f, sz) = (self.get_u64(new)?, self.get_u32(new.wrapping_add(8))?, self.get_u64(new.wrapping_add(16))?);
            if on {
                return Err(Errno::EPERM);
            }
            // SS_ONSTACK is taken for 0, as on Linux.
            if !matches!(f & !AUTODISARM, 0..=2) {
                return Err(Errno::EINVAL);
            }
            if f & 2 != 0 {
                Some((0, 0, 2))
            } else if sz < 2048 {
                return Err(Errno::ENOMEM);
            } else {
                Some((sp, sz, f & AUTODISARM))
            }
        } else {
            None
        };
        // As Linux: it takes even where the old one then cannot be told.
        if let Some(s) = set {
            self.task_mut().altstack = s;
        }
        if old != 0 {
            self.put_u64(old, base)?;
            // With the four bytes nobody uses.
            self.put_u64(old.wrapping_add(8), (if size == 0 { 2 } else { on as u32 } | fl & AUTODISARM) as u64)?;
            self.put_u64(old.wrapping_add(16), size)?;
        }
        Ok(0)
    }
    pub fn sys_tgkill(&mut self, tgid: i32, tid: i32, sig: i32, info: Option<SigInfo>) -> Res {
        // tkill passes i32::MIN: any process. The numbers are as the caller sees them.
        if tid <= 0 || (tgid <= 0 && tgid != i32::MIN) || !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        let tid = self.rp(tid as u32)?;
        let pid = self.m.tasks.get(tid).map(|t| t.pid).ok_or(Errno::ESRCH)?;
        if tgid > 0 && self.rp(tgid as u32) != Ok(pid) {
            return Err(Errno::ESRCH);
        }
        self.m.procs.get(pid).ok_or(Errno::ESRCH)?;
        let (me, mine) = (self.proc(), self.creds());
        let their = &self.m.tasks.get(tid).ok_or(Errno::ESRCH)?.creds;
        // Threads of one process signal each other whoever each of them is by now.
        if pid != me.pid
            && !self.capable_in(their.cred().ns, cap::KILL)
            && ![mine.ruid(), mine.cred().uid].iter().any(|u| *u == their.ruid() || *u == their.suid())
        {
            return Err(Errno::EPERM);
        }
        let s = info.unwrap_or(SigInfo { sig, code: SI_TKILL, pid: me.pid, uid: mine.ruid(), val: 0 });
        // RLIMIT_SIGPENDING is `send_sig`'s, by user, after a signal that is only thrown away has gone, as Linux.
        if sig != 0 && !self.m.send_sig(pid, Some(tid), s) {
            return Err(Errno::EAGAIN);
        }
        Ok(0)
    }
    /// rt_sigqueueinfo and rt_tgsigqueueinfo.
    pub fn sys_sigqueue(&mut self, pid: i32, tid: Option<i32>, sig: i32, info: u64) -> Res {
        let b: [u8; 48] = self.get_n(info)?;
        let code = i32::from_le_bytes(b[8..12].try_into().unwrap());
        // More than we would hand on, of a kind we do not know.
        let known = (-7..=6).contains(&code) || code == SI_KERNEL || code == -60;
        if !known && self.get_n::<80>(info.wrapping_add(48))? != [0; 80] {
            return Err(Errno::E2BIG);
        }
        const SI_TKILL: i32 = -6;
        // A thread may say anything to itself, but not to others, not even in its own process.
        if (code >= 0 || code == SI_TKILL) && self.rp(tid.unwrap_or(pid) as u32) != Ok(self.m.cur) {
            return Err(Errno::EPERM);
        }
        let (from, uid) = (u32::from_le_bytes(b[16..20].try_into().unwrap()), u32::from_le_bytes(b[20..24].try_into().unwrap()));
        let mut s = SigInfo { sig, code, pid: from, uid, val: u64::from_le_bytes(b[24..32].try_into().unwrap()) };
        // A SIGIO with a reason that a thread queues for itself holds a band and a descriptor, which go as they are.
        if !crate::fasync::is_poll(&s) {
            (s.pid, s.uid) = (self.rp(from).unwrap_or(0), self.ruid(uid).unwrap_or(crate::nspace::NOBODY));
        }
        if let Some(t) = tid {
            return self.sys_tgkill(pid, t, sig, Some(s));
        }
        if pid <= 0 {
            return Err(Errno::ESRCH);
        }
        let (me, to) = (self.pid(), self.rp(pid as u32)?);
        self.m.kill_target(to as i32, 0, Some(me))?;
        if !(0..=64).contains(&sig) {
            return Err(Errno::EINVAL);
        }
        // A thread id addresses its process, and in it this thread first.
        self.m.prefer = to;
        let to = if self.m.procs.get(to).is_some() { to } else { self.m.tasks.get(to).map_or(0, |t| t.pid) };
        let sent = self.m.send_sig(to, None, s);
        self.m.prefer = 0;
        if sent {
            Ok(0)
        } else {
            Err(Errno::EAGAIN)
        }
    }
}
