//! The kernel's turn: what one CPU does between taking the lock of the machine and giving it back. What the CPUs do otherwise, and who holds
//! the lock, is the engine's: `smp`.
use crate::kern::*;
use crate::signal::*;
use crate::smp::{count_call, tune, Shift, System, Want};
use crate::state::SigInfo;
use crate::{Config, Event, Machine};
use snowglob_flurry::hands::{clock, Hands, Stop, Who};
use snowglob_flurry::Exit;

/// Pages that are looked at to prepare a process, under the lock: 64 MB. With more it starts without its mappings, as before.
const PREPARE_MAX: u64 = 16 << 10;

impl System for Machine {
    type Event = Event;
    fn nothing() -> Machine {
        let cfg = Config { hostname: String::new(), mem_limit_frames: 0, max_procs: 0, seed: [0; 32], wall_ns: 0 };
        Machine::new(snowglob_fs::Fs::new(), cfg)
    }
    fn turn(&mut self, hands: Hands<'_>, s: &mut Shift) -> Want {
        (self.cur, self.slice_start, self.slice_end) = (s.me.cur, s.me.start, s.me.end);
        let mut k = K::new(self, hands, s.regs);
        k.cpu.allow(k.m.mem_limit);
        k.vcpu = s.i;
        (k.cpu.icount, k.cpu.time_base) = (k.m.icount, k.m.time_base);
        if let Some(mm) = s.back.take() {
            k.returned(mm, s.stop.take(), s.again);
        }
        let mut next = if k.next(s.leave) { Want::Park } else { Want::Idle };
        if let Want::Idle = next {
            if k.m.cur != 0 {
                next = k.enter();
            } else if s.bare && k.m.next_timer.saturating_sub(k.now()) <= tune().linger {
                k.prepare();
            }
        }
        (s.me.cur, s.me.start, s.me.end) = (k.m.cur, k.m.slice_start, k.m.slice_end);
        k.m.icount = k.cpu.icount;
        k.m.cur = 0;
        next
    }
    fn asked(&mut self) -> bool {
        std::mem::take(&mut self.attn)
    }
    fn must_stop(&self, tid: u32, i: usize) -> bool {
        let Some(t) = self.tasks.get(tid) else { return true };
        let stopped = !t.trace.ran && self.procs.get(t.pid).is_some_and(|p| p.stopped) && !crate::signal::stops_early();
        let lost = self.pinned && t.affinity != 0 && t.affinity >> i & 1 == 0;
        t.check || stopped || lost
    }
    fn on(&mut self) -> &mut Vec<(u32, u64)> {
        &mut self.on
    }
    fn icount(&mut self) -> &mut u64 {
        &mut self.icount
    }
    fn time_base(&self) -> u64 {
        self.time_base
    }
    fn now(&self) -> u64 {
        Machine::now(self)
    }
    fn next_timer(&self) -> u64 {
        self.next_timer
    }
    fn earliest_timer(&self) -> Option<u64> {
        Machine::earliest_timer(self)
    }
    fn waiting(&self) -> usize {
        self.runq.len()
    }
    fn pinned(&self) -> bool {
        self.pinned
    }
    fn each_waiting(&self, f: &mut dyn FnMut(u64)) {
        for t in &self.runq {
            let may = self.tasks.get(*t).map_or(0, |t| t.affinity);
            f(if may == 0 { u64::MAX } else { may });
        }
    }
    fn events(&mut self) -> Vec<Event> {
        Machine::events(self)
    }
    fn news(&self, from: usize) -> (usize, bool) {
        // PK_COPYASIDE=1, a fault: a copy that nobody stopped the guests for.
        #[cfg(feature = "hostile")]
        if self.on.runs() && crate::slots::fault("PK_COPYASIDE") {
            drop(self.clone());
        }
        // PK_COPYRUN=1, a fault: a copy by a thread that has said that the machine rests, as the server does before it copies one, while
        // the machine is inside a run and no CPU is in its guest code just now, which any may enter next.
        #[cfg(feature = "hostile")]
        if self.driven.get() && !self.on.runs() && crate::slots::fault("PK_COPYRUN") {
            snowglob_flurry::mem::said_at_rest(|| drop(self.clone()));
        }
        let new = self.out.get(from.min(self.out.len())..).unwrap_or(&[]);
        (self.out.len(), new.iter().all(|e| matches!(e, Event::Output { .. })))
    }
    fn out_bytes(&self) -> usize {
        self.out_bytes
    }
    fn halted(&mut self) {
        if !self.halting.is_empty() {
            Machine::halted(self);
        }
    }
    fn begin(&mut self) {
        self.freed = 0;
        self.driven.set(true);
    }
    fn end(&mut self) {
        self.driven.set(false);
        let t = Machine::now(self).wrapping_add(self.wall_off) as i64;
        self.fs.set_time(t);
    }
    fn add_busy(&mut self, ns: u64) {
        self.busy += ns;
    }
    fn count_kept(&mut self) {
        Machine::count_kept(self)
    }
    fn show(&self) -> String {
        let t: Vec<_> = self
            .tasks
            .iter()
            .map(|(i, t)| {
                format!(
                    "{i}/{} {:?} sys={} nr={} until={:?} pc={:#x} check={}",
                    t.pid, t.run, t.in_sys, t.regs.x[17], t.until, t.regs.pc, t.check
                )
            })
            .collect();
        format!("on {:?} runq {:?} futexes {:?}\n{}", self.on, self.runq, self.futexes, t.join("\n"))
    }
}
impl K<'_> {
    /// A lane stopped: take over its registers and answer what it wanted.
    fn returned(&mut self, was: u32, stop: Option<Stop>, again: bool) {
        // Another thread may have ended this one.
        let Some(t) = self.m.tasks.get(self.m.cur) else { return self.m.cur = 0 };
        let Some(id) = self.m.procs.get(t.pid).map(|p| p.mm).filter(|&id| id == was) else { return self.m.cur = 0 };
        self.use_mm(id);
        let pid = self.pid();
        if again {
            return;
        }
        let Some(stop) = stop else { return self.m.exit_group(pid, SIGKILL) };
        let (exit, note) = self.cpu.handle(self.m, id, &stop);
        let (s, code, err, trap) = stop.why();
        match exit {
            None => {
                if let Some(p) = self.m.procs.get_mut(pid) {
                    p.count.fault();
                }
            }
            Some(Exit::Deadline) => {}
            Some(Exit::Syscall) => {
                count_call(regs!(self).x[17]);
                self.syscall(false)
            }
            Some(Exit::Fault { va, acc }) => {
                if va == u64::MAX {
                    (self.task_mut().fault[0], self.task_mut().fault[1]) = (err, trap);
                }
                self.fault(va, acc, note)
            }
            // The host's answer is the answer: it saw the same instruction.
            Some(Exit::Illegal { .. } | Exit::Math { .. } | Exit::Break) => {
                (self.task_mut().fault[0], self.task_mut().fault[1]) = (err, trap);
                // `int3` and alignment checks have no address.
                let val = if code == SI_KERNEL || s == SIGBUS { 0 } else { regs!(self).pc };
                self.fault_signal(SigInfo { sig: s, code, val, ..Default::default() })
            }
        }
    }
    /// Kernel work until a guest thread can run (`cur` is not 0 then) or nothing is left to do. True: the CPU gave its thread up.
    fn next(&mut self, park: bool) -> bool {
        // Threads that wake each other for nothing must not hold the lock for ever: then not even the host could stop them.
        let t0 = clock();
        for round in 0u32.. {
            if park || round >= tune().rounds || round > 0 && tune().rounds < 1000 && clock() - t0 > 2_000_000 {
                let cur = self.m.cur;
                self.unload();
                if cur != 0 && self.m.tasks.get(cur).is_some() {
                    // Not to the front if it was too long: it would get a new slice, and nobody else would ever run.
                    if park {
                        self.m.runq.retain(|t| *t != cur);
                        self.m.runq.push_front(cur)
                    } else {
                        self.m.line_up(cur, crate::queue::Why::Again)
                    }
                }
                return park;
            }
            if self.now() >= self.m.next_timer {
                let now = self.now();
                self.m.fire_timers(now);
            }
            if self.m.cur == 0 || self.cpu.icount >= self.m.slice_end || !self.may_run_here(self.m.cur) {
                // Much output that nobody took: wait for the host.
                let full = self.m.out_bytes > OUT_MAX;
                if full || !self.schedule() {
                    let cur = self.m.cur;
                    self.unload();
                    // Its slice may be over just now, and nobody else would remember it.
                    if full && self.m.tasks.get(cur).is_some() {
                        self.m.runq.retain(|t| *t != cur);
                        self.m.runq.push_front(cur);
                    }
                    return false;
                }
            }
            if self.proc().stopped && !self.task().trace.ran {
                // SIGCONT queues it again.
                let pid = self.pid();
                self.unload();
                self.m.halt_stopped(pid);
                continue;
            }
            if self.has_cpu_timers() {
                self.fire_cpu_timers();
            }
            let t = self.task();
            let (check, in_sys) = (t.check, t.in_sys);
            if check && in_sys && (!t.tried || self.fifo_opens()) {
                // Linux looks for what a call waits for before it looks for signals: a child that ended, not EINTR. An open at a FIFO
                // whose other side came after that look has succeeded, too: begun again, it would miss a partner that is gone by now.
                self.task_mut().tried = true;
                self.syscall(true);
                continue;
            }
            if check && !self.deliver_signals() || self.m.cur == 0 {
                continue;
            }
            if in_sys && self.task().in_sys {
                self.syscall(true);
                continue;
            }
            let id = self.proc().mm;
            self.use_mm(id);
            return false;
        }
        unreachable!()
    }
    /// Nothing runs, and the machine has given its processes back, but a thread wakes soon: a process for it, as if we had just switched
    /// away from it. Whoever wakes first after all is not harmed: the place is like any other that is not in use.
    fn prepare(&mut self) {
        let at = self.m.next_timer;
        let wakes = |t: &crate::state::Task| t.run == crate::state::Run::Blocked && t.until == Some(at);
        let Some((tid, pid)) = self.m.tasks.iter().find(|t| wakes(t.1)).map(|t| (t.1.tid, t.1.pid)) else { return };
        let Some(mm) = self.m.procs.get(pid).filter(|p| p.exit.is_none()).map(|p| p.mm) else { return };
        // Everything that is looked at counts, the pages of mapped files too: how much there is, the guest decides.
        let who = self.acts_for(tid);
        self.cpu.prepare(self.m, mm, who, PREPARE_MAX);
    }
    fn acts_for(&self, tid: u32) -> Who {
        let p = &self.m.tasks.get(tid).expect("it runs, or was just looked up").creds;
        let two = |a: u32, b: u32| (a as u64) << 32 | b as u64;
        let c = &p.caps();
        let ids = [two(p.cred().uid, p.cred().gid), two(p.ruid(), p.rgid()), two(p.suid(), p.sgid())];
        let fixed = [
            ids[0],
            ids[1],
            ids[2],
            p.cred().caps,
            c.permitted,
            c.inheritable,
            c.bounding,
            c.ambient,
            two(p.cred().ns, p.no_new_privs() as u32),
        ];
        Who { fixed, groups: p.cred().groups.clone() }
    }
    fn enter(&mut self) -> Want {
        let mut at = self.m.next_timer.saturating_sub(self.cpu.time_base).min(self.m.slice_end);
        if self.has_cpu_timers() {
            at = at.min(self.cpu.icount.saturating_add(self.cpu_timers_left()));
        }
        let ns = at.saturating_sub(self.cpu.icount).max(20_000);
        Want::Run { tid: self.m.cur, mm: self.proc().mm, who: self.acts_for(self.m.cur), ns }
    }
}
