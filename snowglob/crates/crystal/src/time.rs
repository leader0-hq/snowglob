//! Clocks and timers. All time derives from the machine's instruction count.
use crate::guest::Reach;
use snowglob_fs::Errno;

use crate::kern::{Res, BLOCK, K};
use crate::state::*;
use crate::vfs::{O_CLOEXEC, O_NONBLOCK, O_RDWR};

const S: u64 = 1_000_000_000;

/// How long a call waits at most, as the program said it. The kind stands beside the address and never in it: every bit of an address is
/// the program's.
#[derive(Clone, Copy)]
pub enum Limit {
    /// Address of a `timespec`, 0 for none.
    Timespec(u64),
    /// Address of a `timeval`, 0 for none: `select`.
    #[cfg(feature = "native")]
    Timeval(u64),
    /// Less than nothing for none: `poll`.
    #[cfg(feature = "native")]
    Millis(i32),
}

/// Linux sets no clock to this second or a later one: its time in ns would end within 30 years.
const FAR: u64 = i64::MAX as u64 / S - 30 * 365 * 24 * 3600;
/// The size of `struct timex`.
const TIMEX: usize = 208;
impl K<'_> {
    pub fn get_ts(&mut self, at: u64) -> Result<u64, Errno> {
        let (s, n) = (self.get_u64(at)? as i64, self.get_u64(at.wrapping_add(8))?);
        if s < 0 || n >= S {
            return Err(Errno::EINVAL);
        }
        Ok((s as u64).saturating_mul(S).saturating_add(n))
    }
    pub fn put_ts(&mut self, at: u64, ns: u64) -> Result<(), Errno> {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&(ns / S).to_le_bytes());
        b[8..].copy_from_slice(&(ns % S).to_le_bytes());
        self.put(at, &b)
    }
    fn get_tv(&mut self, at: u64) -> Result<u64, Errno> {
        let (s, u) = (self.get_u64(at)? as i64, self.get_u64(at.wrapping_add(8))?);
        if s < 0 || u >= 1_000_000 {
            return Err(Errno::EINVAL);
        }
        Ok((s as u64).saturating_mul(S).saturating_add(u * 1000))
    }
    fn put_tv(&mut self, at: u64, ns: u64) -> Result<(), Errno> {
        self.put_u64(at, ns / S)?;
        self.put_u64(at.wrapping_add(8), ns % S / 1000)
    }
    /// The time that was not waited, where `rel_timeout` read it from: `select` and `ppoll` leave it there. Linux does
    /// not mind when it cannot be written.
    pub fn put_left(&mut self, l: Limit) {
        let Some(until) = self.until else { return };
        let left = until.saturating_sub(self.now());
        let _ = match l {
            Limit::Timespec(0) => return,
            Limit::Timespec(at) => self.put_ts(at, left),
            #[cfg(feature = "native")]
            Limit::Timeval(0) | Limit::Millis(_) => return,
            #[cfg(feature = "native")]
            Limit::Timeval(at) => self.put_tv(at, left),
        };
    }
    /// Guest time at which a relative limit is over; None if there is none.
    pub fn rel_timeout(&mut self, l: Limit) -> Result<Option<u64>, Errno> {
        let d = match l {
            Limit::Timespec(0) => return Ok(None),
            Limit::Timespec(at) => self.get_ts(at)?,
            #[cfg(feature = "native")]
            Limit::Timeval(0) => return Ok(None),
            #[cfg(feature = "native")]
            Limit::Timeval(at) => {
                // `select` alone lets the microseconds be more than a second, and takes whole seconds off that are less than nothing.
                let (s, u) = (self.get_u64(at)? as i64, self.get_u64(at.wrapping_add(8))? as i64);
                let (s, u) = (s.wrapping_add(u / 1_000_000), u % 1_000_000);
                if s < 0 || u < 0 {
                    return Err(Errno::EINVAL);
                }
                (s as u64).saturating_mul(S).saturating_add(u as u64 * 1000)
            }
            #[cfg(feature = "native")]
            Limit::Millis(ms) => return Ok(self.ms_timeout(ms)),
        };
        Ok(Some(self.now().saturating_add(d)))
    }
    pub fn abs_timeout(&mut self, ts: u64, realtime: bool) -> Result<Option<u64>, Errno> {
        if ts == 0 {
            return Ok(None);
        }
        let t = self.get_ts(ts)?;
        Ok(Some(if realtime { t.saturating_sub(self.m.wall_off) } else { t }))
    }
    pub fn ms_timeout(&mut self, ms: i32) -> Option<u64> {
        (ms >= 0).then(|| self.now().saturating_add(ms as u64 * 1_000_000))
    }
    fn clock(&self, id: u64) -> Result<u64, Errno> {
        Ok(match id as i32 {
            0 | 5 | 8 | 11 => self.wall(),
            1 | 4 | 6 | 7 | 9 => self.now(),
            _ => match self.cpu_clock(id)? {
                (pid, 0) => self.cpu_time_of(pid),
                (_, tid) => self.thread_time(tid),
            },
        })
    }
    /// A clock that counts CPU time: (process, thread or 0).
    fn cpu_clock(&self, id: u64) -> Result<(u32, u32), Errno> {
        Ok(match id as i32 {
            2 => (self.pid(), 0),
            3 => (self.pid(), self.m.cur),
            // Clocks of particular processes and threads: ~id << 3 | 4 for a thread | kind.
            i if i < 0 && i & 3 < 3 => {
                let n = !(i >> 3) as u32;
                if i & 4 != 0 {
                    let t = self.thread(n as u64).map_err(|_| Errno::EINVAL)?;
                    let pid = self.m.tasks.get(t).map(|t| t.pid).filter(|p| *p == self.pid()).ok_or(Errno::EINVAL)?;
                    (pid, t)
                } else {
                    let p = if n == 0 { self.pid() } else { self.rp(n).map_err(|_| Errno::EINVAL)? };
                    (self.m.procs.get(p).ok_or(Errno::EINVAL)?.pid, 0)
                }
            }
            _ => return Err(Errno::EINVAL),
        })
    }
    pub fn sys_clock_gettime(&mut self, id: u64, at: u64) -> Res {
        let t = self.clock(id)?;
        self.put_ts(at, t)?;
        Ok(0)
    }
    /// Only the wall clock can be set, and by nobody here.
    pub fn sys_clock_settime(&mut self, id: u64, at: u64) -> Res {
        self.clock(id)?;
        if id as i32 > 0 {
            return Err(Errno::EINVAL);
        }
        if self.get_ts(at)? / S >= FAR {
            return Err(Errno::EINVAL);
        }
        Err(Errno::EPERM)
    }
    /// The clock is set for nobody, as in `sys_clock_settime`.
    pub fn sys_settimeofday(&mut self, tv: u64, zone: u64) -> Res {
        let mut bad = false;
        if tv != 0 {
            bad = !(0..FAR as i64).contains(&(self.get_u64(tv)? as i64));
            if self.get_u64(tv.wrapping_add(8))? >= 1_000_000 {
                return Err(Errno::EINVAL);
            }
        }
        if zone != 0 {
            self.get_n::<8>(zone)?;
        }
        Err(if bad { Errno::EINVAL } else { Errno::EPERM })
    }
    pub fn sys_clock_adjtime(&mut self, id: u64, at: u64) -> Res {
        self.get_n::<TIMEX>(at)?;
        // Only the clock of the day is ever adjusted. A clock of a process isn't looked for, one behind a descriptor (3) we don't have.
        match id as i32 {
            0 => self.sys_adjtimex(at),
            i if i < 0 && i & 7 != 3 => Err(Errno::ENOTSUP),
            _ => self.clock(id).and(Err(Errno::ENOTSUP)),
        }
    }
    /// How well the machine's clock is kept. As nobody keeps it, the answer is that of a Linux whose clock nobody has adjusted since it started:
    /// it isn't synchronized, and its error can be anything. The host's clock is not asked, and a change is refused for everybody.
    pub fn sys_adjtimex(&mut self, at: u64) -> Res {
        const ADJTIME: u32 = 0x8000;
        /// With both, what is left of `adjtime`, which anybody may ask. Linux doesn't look at the other bits then, but for these two.
        const ONLY_READ: u32 = 0x2000;
        const SETOFFSET: u32 = 0x100;
        const FREQUENCY: u32 = 2;
        const MOST: i64 = i64::MAX / 65_536_000;
        let mut t = self.get_n::<TIMEX>(at)?;
        let modes = u32::from_le_bytes([t[0], t[1], t[2], t[3]]);
        if modes & ADJTIME != 0 && modes & 1 == 0 {
            return Err(Errno::EINVAL);
        }
        if modes != 0 && (modes & (ADJTIME | ONLY_READ) != ADJTIME | ONLY_READ || modes & SETOFFSET != 0) {
            return Err(Errno::EPERM);
        }
        let freq = i64::from_le_bytes(std::array::from_fn(|i| t[16 + i]));
        if modes & FREQUENCY != 0 && !(-MOST..=MOST).contains(&freq) {
            return Err(Errno::EINVAL);
        }
        const UNSYNC: u64 = 0x40;
        const TIME_ERROR: u64 = 5;
        // Offset, frequency, largest and estimated error (us), status, constant, precision (us), tolerance (500 ppm), then the time.
        let now = self.wall() / 1000;
        let all = [0, 0, 16_000_000, 16_000_000, UNSYNC, 2, 1, 500 << 16, now / 1_000_000, now % 1_000_000, 10_000];
        // What lies behind the last field stays as it was.
        t[8..164].fill(0);
        for (to, v) in t[8..].as_chunks_mut::<8>().0.iter_mut().zip(all) {
            to.copy_from_slice(&v.to_le_bytes());
        }
        self.put(at, &t)?;
        Ok(TIME_ERROR)
    }
    pub fn sys_clock_getres(&mut self, id: u64, at: u64) -> Res {
        self.clock(id)?;
        if at != 0 {
            self.put_ts(at, 1)?;
        }
        Ok(0)
    }
    pub fn sys_gettimeofday(&mut self, tv: u64, tz: u64) -> Res {
        if tv != 0 {
            let t = self.wall();
            self.put_tv(tv, t)?;
        }
        if tz != 0 {
            self.put_u64(tz, 0)?;
        }
        Ok(0)
    }
    pub fn sys_nanosleep(&mut self, clock: u64, flags: u64, req: u64) -> Res {
        self.clock(clock)?;
        self.can_wake(clock)?;
        // Clocks of processor time: refused, as nothing here would wake at the right time. Linux refuses that of the thread.
        if self.cpu_clock(clock).is_ok() {
            return Err(Errno::ENOTSUP);
        }
        self.timeout(|k| if flags & 1 != 0 { k.abs_timeout(req, matches!(clock, 0 | 11)) } else { k.rel_timeout(Limit::Timespec(req)) })?;
        if self.until.is_none() {
            return Err(Errno::EFAULT);
        }
        if self.timed_out() {
            return Ok(0);
        }
        Err(BLOCK)
    }
    /// A timer, and how often it has expired already: a time of day before this machine began has no `now`,
    /// so a periodic timer that starts there gets its first time in the machine, in step with the start.
    fn arm(&mut self, value: u64, every: u64, abs: bool, realtime: bool) -> (Itimer, u64) {
        if value == 0 {
            return (Itimer::default(), 0);
        }
        if abs && realtime && every != 0 && value < self.m.wall_off {
            let missed = (self.m.wall_off - value) / every + 1;
            let at = value.saturating_add(missed.saturating_mul(every)).saturating_sub(self.m.wall_off).max(1);
            self.m.timer_at(at);
            return (Itimer { at, every }, missed);
        }
        let at = match (abs, realtime) {
            (false, _) => self.now().saturating_add(value),
            (true, true) => value.saturating_sub(self.m.wall_off),
            (true, false) => value,
        }
        .max(1);
        self.m.timer_at(at);
        (Itimer { at, every }, 0)
    }
    fn left(&self, t: Itimer) -> u64 {
        if t.at == 0 {
            0
        } else {
            t.at.saturating_sub(self.now()).max(1)
        }
    }
    pub fn sys_setitimer(&mut self, which: u64, new: u64, old: u64) -> Res {
        if matches!(which, 1 | 2) {
            let (i, now) = (which as usize - 1, self.cpu_time());
            let was = self.proc().cpu_timers[i];
            if new != u64::MAX {
                let (every, value) = if new == 0 { (0, 0) } else { (self.get_tv(new)?, self.get_tv(new.wrapping_add(16))?) };
                let at = if value == 0 { 0 } else { now.saturating_add(value) };
                self.proc_mut().cpu_timers[i] = Itimer { at, every: if value == 0 { 0 } else { every } };
            }
            if old != 0 {
                self.put_tv(old, was.every)?;
                self.put_tv(old.wrapping_add(16), if was.at == 0 { 0 } else { was.at.saturating_sub(now).max(1000) })?;
            }
            return Ok(0);
        }
        if which != 0 {
            return Err(Errno::EINVAL);
        }
        let was = self.proc().itimer;
        if new != u64::MAX {
            let (every, value) = if new == 0 { (0, 0) } else { (self.get_tv(new)?, self.get_tv(new.wrapping_add(16))?) };
            let t = self.arm(value, every, false, false).0;
            let left = self.left(was);
            self.proc_mut().itimer = t;
            if old != 0 {
                self.put_tv(old, was.every)?;
                self.put_tv(old.wrapping_add(16), left)?;
            }
        } else if old != 0 {
            let left = self.left(was);
            self.put_tv(old, was.every)?;
            self.put_tv(old.wrapping_add(16), left)?;
        }
        Ok(0)
    }
    fn get_its(&mut self, at: u64) -> Result<(u64, u64), Errno> {
        Ok((self.get_ts(at)?, self.get_ts(at.wrapping_add(16))?))
    }
    fn put_its(&mut self, at: u64, t: Itimer) -> Result<(), Errno> {
        let left = self.left(t);
        self.put_ts(at, t.every)?;
        self.put_ts(at.wrapping_add(16), left)
    }
    pub fn sys_timerfd_create(&mut self, clock: u64, flags: u32) -> Res {
        if !matches!(clock, 0 | 1 | 7 | 8 | 9) || flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
            return Err(Errno::EINVAL);
        }
        self.can_wake(clock)?;
        let t = self.m.timerfds.insert(TimerFd { realtime: matches!(clock, 0 | 8), ..Default::default() });
        self.new_obj(FileKind::Timer(t), O_RDWR | flags & O_NONBLOCK, flags & O_CLOEXEC != 0)
    }
    fn timerfd(&self, fd: u64) -> Result<u32, Errno> {
        match self.file(fd)?.1.kind {
            FileKind::Timer(t) => Ok(t),
            _ => Err(Errno::EINVAL),
        }
    }
    pub fn sys_timerfd_settime(&mut self, fd: u64, flags: u64, new: u64, old: u64) -> Res {
        let (every, value) = self.get_its(new)?;
        if flags as u32 & !3 != 0 {
            return Err(Errno::EINVAL);
        }
        let id = self.timerfd(fd)?;
        let (rt, was) = self.m.timerfds.get(id).map(|t| (t.realtime, t.t)).ok_or(Errno::EBADF)?;
        if old != 0 {
            self.put_its(old, was)?;
        }
        let (t, missed) = self.arm(value, every, flags & 1 != 0, rt);
        if let Some(x) = self.m.timerfds.get_mut(id) {
            (x.t, x.fired) = (t, missed);
            x.gen += (missed != 0) as u64;
        }
        if missed != 0 {
            self.m.wake(Chan::Timer(id));
        }
        Ok(0)
    }
    pub fn sys_timerfd_gettime(&mut self, fd: u64, out: u64) -> Res {
        let id = self.timerfd(fd)?;
        let t = self.m.timerfds.get(id).map(|t| t.t).ok_or(Errno::EBADF)?;
        self.put_its(out, t)?;
        Ok(0)
    }
    /// Clocks that are only for looking, and those that wake a sleeping machine.
    fn can_wake(&self, clock: u64) -> Result<(), Errno> {
        match clock as i32 {
            4..=6 => Err(Errno::ENOTSUP),
            8 | 9 if !self.capable(35) => Err(Errno::EPERM),
            _ => Ok(()),
        }
    }
    pub fn sys_timer_create(&mut self, clock: u64, ev: u64, out: u64) -> Res {
        self.clock(clock)?;
        self.can_wake(clock)?;
        if self.proc().timers.len() >= 1024 || self.m.no_more_queued(self.pid()) {
            return Err(Errno::EAGAIN);
        }
        // Sorted by id, so this is the first gap.
        let id = {
            let t = &self.proc().timers;
            (0..t.len()).find(|&i| t[i].id != i as u32).unwrap_or(t.len()) as u32
        };
        let mut t = PosixTimer {
            id,
            sig: 14,
            tid: 0,
            val: id as u64,
            realtime: matches!(clock, 0 | 8 | 11),
            cpu: None,
            t: Itimer::default(),
            over: 0,
        };
        if let Ok((pid, tid)) = self.cpu_clock(clock) {
            // Only our own processor time ends a slice in time.
            if pid != self.pid() {
                return Err(Errno::EINVAL);
            }
            t.cpu = Some(tid);
        }
        if ev != 0 {
            self.get_n::<64>(ev)?; // all of it has to be there
            t.val = self.get_u64(ev)?;
            t.sig = self.get_u32(ev.wrapping_add(8))? as i32;
            match self.get_u32(ev.wrapping_add(12))? {
                0 | 2 => {}
                1 => t.sig = 0,
                4 => {
                    t.tid = self.get_u32(ev.wrapping_add(16))?;
                    t.tid = self.rp(t.tid).map_err(|_| Errno::EINVAL)?;
                    if !self.proc().threads.contains(&t.tid) {
                        return Err(Errno::EINVAL);
                    }
                }
                _ => return Err(Errno::EINVAL),
            }
            if !(0..=64).contains(&t.sig) {
                return Err(Errno::EINVAL);
            }
        }
        self.put_u32(out, id)?;
        self.proc_mut().timers.insert(id as usize, t);
        Ok(0)
    }
    pub fn sys_timer_settime(&mut self, id: u64, flags: u64, new: u64, old: u64) -> Res {
        let i = self.proc().timers.iter().position(|t| t.id == id as u32).ok_or(Errno::EINVAL)?;
        let (every, value) = self.get_its(new)?;
        let (rt, was) = (self.proc().timers[i].realtime, self.proc().timers[i].t);
        if old != 0 {
            let was = self.on_wall(was, self.proc().timers[i].cpu);
            self.put_its(old, was)?;
        }
        let (t, missed) = match self.proc().timers[i].cpu {
            Some(_) if value == 0 => (Itimer::default(), 0),
            Some(c) => (Itimer { at: if flags & 1 != 0 { value } else { self.cpu_now(c).saturating_add(value) }, every }, 0),
            None => self.arm(value, every, flags & 1 != 0, rt),
        };
        let x = &mut self.proc_mut().timers[i];
        (x.t, x.over) = (t, missed.saturating_sub(1));
        let (tid, info) = (x.tid, SigInfo { sig: x.sig, code: crate::signal::SI_TIMER, pid: x.id, uid: 0, val: x.val });
        // What it sent before is not reported any more.
        let gone = |s: &SigInfo| s.code == crate::signal::SI_TIMER && s.pid == id as u32;
        let p = self.proc_mut();
        p.pending.forget(gone);
        for t in p.threads.clone() {
            if let Some(t) = self.m.tasks.get_mut(t) {
                t.pending.forget(gone);
            }
        }
        if missed != 0 && info.sig != 0 {
            let pid = self.pid();
            self.m.send_sig(pid, (tid != 0).then_some(tid), info);
        }
        Ok(0)
    }
    /// A timer on CPU time as one on `now`, for looking at what is left.
    fn on_wall(&self, t: Itimer, cpu: Option<u32>) -> Itimer {
        match cpu {
            Some(c) if t.at != 0 => Itimer { at: self.now().saturating_add(t.at.saturating_sub(self.cpu_now(c))), ..t },
            _ => t,
        }
    }
    fn cpu_now(&self, c: u32) -> u64 {
        if c == 0 {
            self.cpu_time()
        } else {
            self.thread_time(c)
        }
    }
    pub fn sys_timer_gettime(&mut self, id: u64, out: u64) -> Res {
        let t = self.proc().timers.iter().find(|t| t.id == id as u32).ok_or(Errno::EINVAL)?;
        let t = self.on_wall(t.t, t.cpu);
        self.put_its(out, t)?;
        Ok(0)
    }
    pub fn sys_timer_getoverrun(&mut self, id: u64) -> Res {
        let t = self.proc().timers.iter().find(|t| t.id == id as u32).ok_or(Errno::EINVAL)?;
        Ok(t.over.min(i32::MAX as u64))
    }
    pub fn sys_timer_delete(&mut self, id: u64) -> Res {
        let n = self.proc().timers.len();
        self.proc_mut().timers.retain(|t| t.id != id as u32);
        if self.proc().timers.len() == n {
            return Err(Errno::EINVAL);
        }
        Ok(0)
    }
}
