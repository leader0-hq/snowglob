//! When memory runs short a machine stands still for a while and its pages wait on the disk, the youngest one first. Later it goes on where it was, and does
//! not notice: its clock stood still too, only the time of day has moved. Without this the host's kernel would end the server with all machines.
use std::cell::Cell;
use std::collections::{HashMap, VecDeque};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, OnceLock, TryLockError, Weak};
use std::time::{Duration, Instant};

use crate::hub::Hub;
use crate::session::Cell as Machine;
use crate::util::lock;

/// What is said to a machine between two of its slices.
pub const GO: u8 = 0;
/// Stand still.
pub const HOLD: u8 = 1;
/// There is no other way left: end what runs in it.
pub const END: u8 = 2;
/// It wants more and stands still until there is some. Its pages stay.
pub const WAIT: u8 = 3;

/// Nothing was asked of it yet.
pub const NEW: u8 = 0;
/// Its first request waits until there is room for what others of its kind needed.
pub const LINED: u8 = 1;
/// It was let in.
pub const IN: u8 = 2;

/// A machine with less is left in memory: it would cost more than it gives.
const FEW: u64 = 16 << 10;
/// So long a machine may take to stop before another one is asked.
const SLOW: Duration = Duration::from_millis(100);
/// So long what others did to us may last before somebody is ended for it.
const OTHERS: Duration = Duration::from_secs(60);
/// So long one that stood still for memory waits for one that keeps working, and so long one that came back may go on, before the two
/// change places: one large session that never stands still would else keep the others of its key on the disk until its time limit.
/// Each change writes what the one that goes has in memory to the disk, so not more often than this.
pub const TURN_MS: u64 = 5_000;
/// A turn is for one that is small beside the one that goes: it has at most this part of what that one holds. Two large ones that both
/// never end would else write each other to the disk and read it back at every turn (8 GiB for two of 512 MiB in 40 s each, 10 times
/// what main wrote), and neither would be done sooner for it. So one large one still waits for another, as before.
pub const SMALL: u64 = 4;

/// Milliseconds on a clock that only goes forward, since the first time somebody asked. For `Seen::since`.
pub fn now_ms() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_millis() as u64
}
/// Whether a machine with this order stands still: held, or waiting for memory.
pub fn stands(o: u8) -> bool {
    matches!(o, HOLD | WAIT)
}

#[derive(Default)]
pub struct Pause {
    kick: (Mutex<bool>, Condvar),
    /// Machines whose first request waits.
    pub lined: AtomicUsize,
    /// What those that work are still expected to take, in KiB.
    pub ahead: AtomicU64,
    /// The same, but for those of whom nothing is known their limit. What the disk could take: both only count when that is little.
    pub owed: AtomicU64,
    disk: AtomicU64,
    /// Two who come at once must not both see the same room.
    pub gate: Mutex<()>,
    pub(crate) coming: Mutex<()>,
    /// Of each template: the last sessions, and the most memory each had.
    peaks: Mutex<HashMap<String, VecDeque<(u64, u64)>>>,
    /// Machines that are not in the list of the hub.
    others: Mutex<Vec<Weak<Machine>>>,
    /// For the operator: how many were sent, brought back and ended, and KiB written.
    pub sent: AtomicU64,
    pub back: AtomicU64,
    pub ended: AtomicU64,
    pub kib: AtomicU64,
}
/// What is known of a machine without its lock.
#[derive(Clone, Debug)]
pub struct Seen {
    /// The older it is the longer it may go on.
    pub born: (u64, u64),
    pub used: u64,
    pub kib: u64,
    pub busy: bool,
    pub held: bool,
    pub waits: bool,
    /// It was tried a moment ago, and nothing of it could go.
    pub stays: bool,
    /// A copy of it is being stored. Until that is over nothing of it can go.
    pub copied: bool,
    /// It stands still and there is something to do.
    pub wanted: bool,
    /// Since when (`now_ms`) it goes on, or stands still with something to do: when it last changed between the two, or began to want.
    pub since: u64,
    /// KiB of it on the disk.
    pub away: u64,
}
/// One that does nothing, the one unused for longest first.
pub fn idle(all: &[Seen]) -> Option<usize> {
    let v = all.iter().enumerate().filter(|(_, s)| !s.held && !s.busy && !s.stays && !s.copied && s.kib >= FEW);
    v.min_by_key(|(_, s)| s.used).map(|v| v.0)
}
/// One that has nothing to do here: such, or one that is held and has more in memory that could go. What copies shared belongs to the last of them.
pub fn rest(all: &[Seen]) -> Option<usize> {
    let held = || all.iter().enumerate().filter(|(_, s)| s.held && !s.stays && !s.copied && s.kib >= FEW).min_by_key(|(_, s)| s.used);
    idle(all).or_else(|| held().map(|v| v.0))
}
/// Whom to send away: machines that do nothing, the one unused for longest first, then the youngest that works, as long as another one goes on.
pub fn victim(all: &[Seen]) -> Option<usize> {
    let here = || all.iter().enumerate().filter(|(_, s)| !s.held);
    let busy = || here().filter(|(_, s)| s.busy);
    let young = || {
        (all.iter().filter(|s| s.counts()).count() > 1)
            .then(|| busy().filter(|(_, s)| !s.stays && !s.copied && s.kib >= FEW).max_by_key(|(_, s)| s.born))
            .flatten()
    };
    rest(all).or_else(|| young().map(|v| v.0))
}
/// Whom to end if nobody can be sent away: nobody while one goes on that may finish and leave room. Else the youngest, which has the least to lose, if that helps.
/// If all that work are held there is no room for any of them, and there won't be: the youngest of those.
pub fn last(all: &[Seen]) -> Option<usize> {
    let here = || all.iter().enumerate().filter(|(_, s)| !s.held);
    if here().any(|(_, s)| s.counts() && !s.waits) {
        return None;
    }
    if !here().any(|(_, s)| s.waits) {
        return all.iter().enumerate().filter(|(_, s)| s.held && s.busy).max_by_key(|(_, s)| s.born).map(|v| v.0);
    }
    let waits = || here().filter(|(_, s)| s.waits);
    waits().filter(|(_, s)| s.kib >= FEW).max_by_key(|(_, s)| s.born).or_else(|| waits().max_by_key(|(_, s)| s.kib)).map(|v| v.0)
}
/// Of those that are held and have something to do, the one that may come back first: the one that stood still longest. Not the oldest,
/// or the one that was sent away to give another a turn would come back at once.
/// `ok` passes over some for the moment.
pub fn next(all: &[Seen], ok: impl Fn(usize) -> bool) -> Option<usize> {
    let v = all.iter().enumerate().filter(|&(i, s)| s.held && s.wanted && ok(i));
    v.min_by_key(|(_, s)| (s.since, s.born)).map(|v| v.0)
}
/// A turn: (who gets it, who goes to the disk for it). The one that stood still longest, held with something to do, for `TURN_MS` at
/// least, and the one that has gone on longest since it last stood still, also for `TURN_MS` at least, that works and has much in memory
/// that can go, `SMALL` times what the other has on the disk at least. None while one of them is not that far. So one that only needs a
/// moment beside a large one that never ends goes on, is done, and the large one comes back. Two large ones don't change places.
pub fn turn(all: &[Seen], now: u64) -> Option<(usize, usize)> {
    let long = |s: &Seen| now.saturating_sub(s.since) >= TURN_MS;
    let starved = next(all, |_| true).filter(|&i| long(&all[i]))?;
    let small = all[starved].away.max(FEW).saturating_mul(SMALL);
    let gives = |s: &Seen| s.busy && !s.held && !s.waits && !s.stays && !s.copied && s.kib >= small && long(s);
    let goes = all.iter().enumerate().filter(|&(i, s)| i != starved && gives(s));
    goes.min_by_key(|(_, s)| (s.since, s.born)).map(|(i, _)| (starved, i))
}

/// How many sessions of a template are remembered.
const LAST: usize = 8;
impl Seen {
    /// It works, and going without it would make a difference: it has much, or it can't go on. A small one that goes on needs nobody's memory and has none
    /// to give. Whoever is sent away and whoever is fetched must be judged by the same rule, or one machine goes back and forth.
    fn counts(&self) -> bool {
        self.busy && !self.held && (self.kib >= FEW || self.waits)
    }
}
impl Pause {
    /// What the first request of a new session of this template will need, as far as anybody can say.
    pub fn usual(&self, hub: &Hub, template: &str) -> u64 {
        let g = lock(&self.peaks);
        g.get(template).and_then(|v| v.iter().map(|x| x.1).max()).unwrap_or(hub.cfg.job_kib)
    }
    /// The most it will need, as far as anybody can say.
    pub fn bound(&self, hub: &Hub, template: &str) -> u64 {
        match self.usual(hub, template) {
            0 => hub.cfg.machine_kib,
            n => n,
        }
    }
    /// Machines may wait on the disk, but it could not take what fits into memory. Then only as many may work as can end: if all of them need more
    /// and nobody can go, one is lost. Otherwise nobody waits because nothing is known of him: others may work for long and need little.
    fn full(&self, hub: &Hub) -> bool {
        hub.waits() && self.disk.load(Relaxed) < hub.cfg.tenant_kib
    }
    pub fn learn(&self, template: &str, sid: u64, kib: u64) {
        let mut g = lock(&self.peaks);
        // Names come from users.
        if g.len() >= 1000 && !g.contains_key(template) {
            return;
        }
        let v = g.entry(template.into()).or_default();
        match v.iter_mut().find(|x| x.0 == sid && sid != 0) {
            Some(x) => x.1 = x.1.max(kib),
            None => {
                v.push_back((sid, kib));
                if v.len() > LAST {
                    v.pop_front();
                }
            }
        }
    }
    /// Is there room for one more that needs `kib`, beside what the others will still take? `new`: it has just come, and others may be in line.
    pub fn may_enter(&self, hub: &Hub, kib: u64, bound: u64, new: bool) -> bool {
        // SNOWGLOB_NO_LINE=1, the control.
        static OFF: OnceLock<bool> = OnceLock::new();
        if *OFF.get_or_init(|| snowglob_flake::switch("SNOWGLOB_NO_LINE").is_ok()) {
            return true;
        }
        if new && self.lined.load(Relaxed) > 0 {
            return false;
        }
        let ahead = self.ahead.load(Relaxed);
        // Little ones are not worth the wait.
        let level = hub.level();
        if self.full(hub) && !level.takes((bound + self.owed.load(Relaxed)).saturating_sub(self.disk.load(Relaxed))) {
            static SAID: std::sync::Once = std::sync::Once::new();
            SAID.call_once(|| {
                eprintln!(
                    "snowglob: the disk can take only {} MiB of machines that stand still, so new sessions wait until there is room for all they may need; \
                     --job-mib says how much that is",
                    self.disk.load(Relaxed) >> 10
                )
            });
            return false;
        }
        !level.none() && (kib < FEW && ahead == 0 || level.takes(kib + ahead))
    }
    pub fn nameless(&self, c: &Arc<Machine>) {
        let mut g = lock(&self.others);
        g.retain(|c| c.strong_count() > 0);
        g.push(Arc::downgrade(c));
    }
    /// Somebody who stands still is wanted.
    pub fn kick(&self) {
        *lock(&self.kick.0) = true;
        self.kick.1.notify_one();
    }
    fn nap(&self, t: Duration) {
        let g = lock(&self.kick.0);
        let mut g = self.kick.1.wait_timeout_while(g, t, |k| !*k).unwrap_or_else(|e| e.into_inner()).0;
        *g = false;
    }
}
fn seen(hub: &Hub) -> (Vec<Arc<Machine>>, Vec<Seen>) {
    let g = hub.cells.read().unwrap_or_else(|e| e.into_inner());
    let mut v: Vec<_> = g.values().cloned().collect();
    drop(g);
    v.extend(lock(&hub.pause.others).iter().filter_map(Weak::upgrade));
    let s = v.iter().map(|c| c.seen()).collect();
    (v, s)
}
/// Runs on a thread of its own, one that may use files.
pub fn tend(hub: &Arc<Hub>, quit: &AtomicBool) {
    // SNOWGLOB_NO_PAUSE=1, the control: machines are ended at once.
    let dir = hub.cfg.data.clone().filter(|_| snowglob_flake::switch("SNOWGLOB_NO_PAUSE").is_err());
    // The control of the turns: without them one that never stands still keeps the others on the disk.
    let no_turn = snowglob_flake::switch("PK_NOTURN").is_ok();
    let p = &hub.pause;
    // After a disk that took nothing: not before.
    let again = Cell::new(Instant::now());
    // Since when nobody could go on, and whether the disk took nothing the last time.
    let (mut stuck, full) = (None::<Instant>, Cell::new(false));
    // Since when the only one that wants to go on does not fit.
    let mut starves = None::<Instant>;
    let away = |cell: &Arc<Machine>, d: &Path| {
        let r = send(hub, cell, d);
        let kind = r.as_ref().map_or_else(|e| Some(e.kind()), |_| None);
        full.set(kind.is_some_and(|k| k != ErrorKind::WouldBlock));
        // The next one, then: this one is being stored, or nothing of it can go.
        if let Some(ms) = match kind {
            Some(ErrorKind::ResourceBusy) => Some(20),
            Some(ErrorKind::TimedOut) => Some(1000),
            Some(ErrorKind::WouldBlock) => Some(if cell.out() { 1000 } else { 200 }),
            _ => None,
        } {
            *lock(&cell.later) = Some(Instant::now() + Duration::from_millis(ms));
        } else if let Err(e) = r {
            eprintln!("snowglob: a machine could not be sent to the disk: {e}");
            again.set(Instant::now() + Duration::from_secs(5));
        }
        hub.room.again();
    };
    // Somebody waits for more than there is, although it is not short: who does nothing makes room, one at a time.
    let make = |cells: &[Arc<Machine>], all: &[Seen]| match (rest(all), &dir) {
        (Some(i), Some(d)) if Instant::now() >= again.get() => away(&cells[i], d),
        _ => p.nap(Duration::from_millis(10)),
    };
    // One that stood still for a turn gets it, if it can't come back as it is but can once the one that went on longest is on the disk.
    let give_turn = |cells: &[Arc<Machine>], all: &[Seen]| -> bool {
        let Some(((i, j), d)) = turn(all, now_ms()).zip(dir.as_ref()).filter(|_| !no_turn && Instant::now() >= again.get()) else {
            return false;
        };
        let (n, kib) = (cells[i].number, all[i].away);
        if hub.comes_back(n, kib, false, None) || !hub.comes_back(n, kib, false, Some((cells[j].number, all[j].kib))) {
            return false;
        }
        away(&cells[j], d);
        true
    };
    let mut looked = None::<Instant>;
    while !quit.load(Relaxed) {
        if looked.is_none_or(|t| t.elapsed() > Duration::from_millis(200)) {
            p.disk.store(dir.as_ref().and_then(|d| disk_room(hub, d).ok()).unwrap_or(0), Relaxed);
            looked = Some(Instant::now());
        }
        let level = hub.level();
        let (mut cells, mut all) = seen(hub);
        let slow = |c: &Arc<Machine>| lock(&c.slow).is_some_and(|t| Instant::now() < t);
        p.lined.store(cells.iter().filter(|c| c.lined()).count(), Relaxed);
        let mut none = level.none();
        if !none {
            // Who was going on already comes first, the oldest before the others. One at a time: it may take all there is.
            let mut waits: Vec<usize> = (0..all.len()).filter(|&i| all[i].waits && !slow(&cells[i])).collect();
            waits.sort_unstable_by_key(|&i| all[i].born);
            if let Some(&i) = waits.iter().find(|&&i| hub.blamed(cells[i].number).is_none()) {
                stuck = None;
                fetch(hub, &cells[i], GO);
                hub.room.again();
                continue;
            }
            // There is some, but not for a key that has so much more than others: whoever does nothing makes room, then its own machines.
            if !waits.is_empty() && rest(&all).is_some() && dir.is_some() && Instant::now() >= again.get() {
                make(&cells, &all);
                continue;
            }
            if let Some(n) = waits.first().map(|&i| cells[i].number) {
                none = true;
                (cells, all) = cells.into_iter().zip(all).filter(|(c, _)| c.number == n).unzip();
            } else {
                stuck = None;
            }
        }
        let slow = |i: &usize| slow(&cells[*i]);
        let held: Vec<usize> = (0..all.len()).filter(|&i| all[i].held).collect();
        let mut lined: Vec<usize> = (0..all.len()).filter(|&i| cells[i].lined()).collect();
        lined.sort_unstable_by_key(|&i| all[i].born);
        let short = none || level.little();
        if !short && held.is_empty() && lined.is_empty() {
            p.nap(Duration::from_millis(20));
            continue;
        }
        // Memory that lies ready for the next program first. That may be enough.
        #[cfg(feature = "native")]
        if short && snowglob_flake::trim_all(16 << 8, usize::MAX) > 32 << 8 {
            hub.room.again();
            continue;
        }
        // While a copy of it was being stored a machine at rest had nothing of its own, and nobody has counted since.
        if idle(&all).is_none()
            && cells.iter().zip(&all).filter(|(_, s)| !s.held && !s.busy && !s.stays && !s.copied).any(|(c, _)| c.count_again() >= FEW)
        {
            continue;
        }
        if none {
            let can = dir.as_ref().filter(|_| Instant::now() >= again.get());
            if let Some((i, d)) = victim(&all).zip(can) {
                away(&cells[i], d);
                continue;
            }
            if give_turn(&cells, &all) {
                continue;
            }
            // Nobody can make room but by ending. One at a time, and only if somebody needs it. A disk may have room again soon, and others on
            // the host may give back what they took.
            let Some(i) = last(&all) else {
                stuck = None;
                // Nobody works, and nobody can go: whoever is first in line has to try.
                if let Some(&i) = lined.first().filter(|_| !all.iter().any(|s| s.busy || s.waits)) {
                    cells[i].let_in(hub, 0, cells[i].expects(hub).1);
                    cells[i].tick(&hub.sched);
                }
                p.nap(Duration::from_millis(5));
                continue;
            };
            // What only an undo would need holds pages that can't go to the disk. It is worth less than a program. Unused ones first.
            let mut old: Vec<usize> = (0..all.len()).collect();
            old.sort_unstable_by_key(|&i| (all[i].busy, all[i].used));
            let t = *stuck.get_or_insert_with(Instant::now);
            let soon = dir.is_some() && all.iter().any(|s| s.copied);
            if !soon
                && t.elapsed() >= Duration::from_millis(100)
                && old.into_iter().any(|i| cells[i].core.try_lock().is_ok_and(|mut c| c.forget_undo(&cells[i])))
            {
                // What the allocator keeps would count as if it were still used, and somebody would be ended for it.
                crate::util::give_back();
                hub.room.again();
                continue;
            }
            // It has little by the last count, and may be about to end or to take more.
            let small = all.iter().any(|s| s.busy && !s.held && !s.waits);
            let patience = if !level.ours() || soon || small || dir.is_some() && full.get() { OTHERS } else { Duration::from_millis(500) };
            if t.elapsed() >= patience {
                if fetch(hub, &cells[i], END) {
                    p.ended.fetch_add(1, Relaxed);
                    eprintln!("snowglob: {} is ended: {}, and no other machine can make room", cells[i].name, hub.why(cells[i].number));
                }
                stuck = None;
            }
            p.nap(Duration::from_millis(5));
            continue;
        }
        // The one that stood still longest and has something to do, and of all those the first that can go on once it is back: one that
        // can't (the rule for keys holds it while others of its key are in memory) must not keep the others behind it on the disk, a small
        // one of another key that would fit at once too. Turns, and trying all the same, are for the first alone.
        let alone = !all.iter().any(Seen::counts);
        let ready = next(&all, |i| !slow(&i) && hub.comes_back(cells[i].number, all[i].away, alone, None));
        let next = next(&all, |i| !slow(&i));
        match next {
            Some(i) if ready.is_some() || alone && level.ours_with(all[i].away) && rest(&all).is_none() => {
                let i = ready.unwrap_or(i);
                starves = None;
                p.back.fetch_add(fetch(hub, &cells[i], GO) as _, Relaxed);
                hub.room.again();
                continue;
            }
            // Those who were here before go first.
            None => {}
            // Others on the host have the memory. In the end it tries all the same, and hears why it can't be done.
            Some(i) if alone && rest(&all).is_none() && starves.get_or_insert_with(Instant::now).elapsed() >= OTHERS => {
                starves = None;
                fetch(hub, &cells[i], GO);
                hub.room.again();
                continue;
            }
            _ => {
                if !give_turn(&cells, &all) {
                    make(&cells, &all);
                }
                continue;
            }
        }
        match lined.first() {
            Some(&i) => {
                let (kib, bound) = cells[i].expects(hub);
                let g = lock(&p.gate);
                let first = p.ahead.load(Relaxed) == 0 && !all.iter().any(|s| s.busy);
                if first || p.may_enter(hub, kib, bound, false) {
                    cells[i].let_in(hub, kib, bound);
                    cells[i].tick(&hub.sched);
                } else {
                    drop(g);
                    make(&cells, &all);
                }
            }
            None => p.nap(Duration::from_millis(10)),
        }
    }
}
fn send(hub: &Arc<Hub>, cell: &Arc<Machine>, dir: &Path) -> std::io::Result<()> {
    let room = disk_room(hub, dir)?;
    if room < cell.seen().kib {
        return Err(std::io::Error::other(format!("only {} MiB may still go there", room >> 10)));
    }
    // It may be held already, and stays so whatever comes of this.
    let held = cell.out();
    cell.order(HOLD);
    let before = crate::room::processes() as u64;
    // Its slice ends first, in 4 ms or little more. One that takes longer is passed over: we have to see to the others too.
    let t = Instant::now();
    // SAFETY: acquiring the core lock waits for `drive` to park the guest; the storage layer holds every listed frame.
    let r = loop {
        match cell.core.try_lock() {
            Ok(mut core) => break unsafe { core.leave(hub, cell, dir) },
            Err(TryLockError::Poisoned(p)) => break unsafe { p.into_inner().leave(hub, cell, dir) },
            Err(_) if t.elapsed() < SLOW => std::thread::sleep(Duration::from_micros(200)),
            Err(_) => {
                if !held {
                    cell.order(GO);
                    cell.tick(&hub.sched);
                }
                return Err(ErrorKind::TimedOut.into());
            }
        }
    };
    // Its confined processes end, and their page tables with them, which takes the host a few ms. Until then the next one would be sent for nothing.
    let t = Instant::now();
    while cell.tables_kib.load(Relaxed) >= FEW / 4 && t.elapsed() < Duration::from_millis(50) {
        snowglob_flurry::host::settle();
        if crate::room::processes() as u64 + cell.tables_kib.load(Relaxed) / 2 < before {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    match r {
        Ok(kib) => {
            hub.pause.sent.fetch_add(1, Relaxed);
            hub.pause.kib.fetch_add(kib, Relaxed);
            Ok(())
        }
        Err(e) => {
            if !held {
                fetch(hub, cell, GO);
            }
            Err(e)
        }
    }
}
/// It may go on, with `o`. Not if somebody has it in hand for longer than `SLOW`: the others are asked first, and it a second later.
fn fetch(hub: &Arc<Hub>, cell: &Arc<Machine>, o: u8) -> bool {
    let t = Instant::now();
    let mut core = loop {
        match cell.core.try_lock() {
            Ok(c) => break c,
            Err(TryLockError::Poisoned(p)) => break p.into_inner(),
            Err(_) if t.elapsed() < SLOW => std::thread::sleep(Duration::from_micros(200)),
            Err(_) => {
                *lock(&cell.slow) = Some(Instant::now() + Duration::from_secs(1));
                return false;
            }
        }
    };
    // SAFETY: this lock is acquired only between guest turns, and the storage layer holds every listed frame.
    unsafe { core.come_back(hub, cell) };
    cell.order(o);
    drop(core);
    // Whoever drives it finds out by himself what there is to do.
    cell.tick(&hub.sched);
    true
}
/// So much stays free: the store needs the disk too.
const LOW: u64 = 1 << 20;
/// KiB that may still go to the disk.
fn disk_room(hub: &Hub, dir: &Path) -> std::io::Result<u64> {
    use std::os::fd::AsRawFd;
    let d = std::fs::File::open(dir)?;
    // SAFETY: a structure of numbers that the call fills.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: valid for the call.
    if unsafe { libc::fstatfs(d.as_raw_fd(), &mut s) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let free = (s.f_bavail as u64).saturating_mul(s.f_bsize as u64) >> 10;
    let out = snowglob_flurry::host::OUT.load(Relaxed) as u64 * 4;
    Ok(free.saturating_sub(LOW).min(hub.cfg.pause_kib.saturating_sub(out)))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn m(born: u64, kib: u64, busy: bool, held: bool) -> Seen {
        Seen { born: (born, 0), used: born, kib, busy, held, waits: false, stays: false, copied: false, wanted: false, since: 0, away: 0 }
    }
    const BIG: u64 = 1 << 20;
    #[test]
    fn the_oldest_goes_on() {
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, BIG, true, false), m(3, 9, true, true)]), Some(1));
        // Never the last one that works, however large.
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, 9, true, true)]), None);
        // Who does nothing goes first, those without much stay.
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, BIG, false, false), m(3, 9, false, false)]), Some(1));
        // One that nothing could go of a moment ago doesn't keep the others from it.
        assert_eq!(victim(&[m(1, BIG, true, false), Seen { stays: true, ..m(2, BIG, false, false) }, m(3, BIG, false, false)]), Some(2));
        // A small one that goes on needs nobody's memory. One that can't go on does.
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, 9, true, false)]), None);
        assert_eq!(victim(&[m(1, BIG, true, false), Seen { waits: true, ..m(2, 9, true, false) }]), Some(0));
        assert_eq!(victim(&[Seen { copied: true, ..m(1, BIG, false, false) }]), None);
        assert_eq!(victim(&[]), None);
        // One that is held and has more by now, before one that works.
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, BIG, true, false), m(3, BIG, true, true)]), Some(2));
        assert_eq!(victim(&[m(1, BIG, true, false), m(2, BIG, true, false), Seen { stays: true, ..m(3, BIG, true, true) }]), Some(1));
    }
    /// Nobody is ended while somebody goes on who may finish and make room.
    #[test]
    fn ended_only_when_all_wait() {
        let w = |born, kib| Seen { waits: true, ..m(born, kib, true, false) };
        assert_eq!(last(&[w(1, BIG), m(2, BIG, true, false)]), None);
        // It has nothing that would help.
        assert_eq!(last(&[w(1, BIG), m(2, 9, true, false)]), Some(0));
        assert_eq!(last(&[w(1, BIG), w(2, BIG), m(3, BIG, true, true), m(4, 9, false, false)]), Some(1));
        // Ending a small one would not help.
        assert_eq!(last(&[w(1, BIG), w(2, 9)]), Some(0));
        assert_eq!(last(&[m(1, BIG, true, false)]), None);
        // All that work are held, and it was asked because nobody can make room: the youngest of them, or nobody would ever go on.
        assert_eq!(last(&[m(1, 9, true, true), m(2, 9, true, true), m(3, BIG, false, true), m(4, 9, false, false)]), Some(1));
        assert_eq!(last(&[m(1, 9, true, true), m(2, BIG, true, false)]), None);
        assert_eq!(last(&[m(3, BIG, false, true)]), None);
        assert_eq!(last(&[]), None);
    }
    /// One that stood still for memory for a turn gets it from the one that went on longest, if that went on for a turn too; one that
    /// came back a moment ago, or one that can give nothing, is left alone. The held ones come back in the order they stood still.
    #[test]
    fn one_that_stood_still_for_a_turn_gets_it() {
        const T: u64 = TURN_MS;
        let runs = |born, since| Seen { since, ..m(born, BIG, true, false) };
        let held = |born, since| Seen { wanted: true, since, ..m(born, 9, true, true) };
        // The large one works since 0, the neighbour stood still since 1000.
        let all = [runs(1, 0), held(2, 1000)];
        assert_eq!(turn(&all, 1000 + T - 1), None, "not before it stood still for a turn");
        assert_eq!(turn(&all, 1000 + T), Some((1, 0)));
        // The one that came back a moment ago goes on for its turn.
        assert_eq!(turn(&[runs(1, 1000), held(2, 0)], 1000 + T - 1), None);
        // Of two that work, the one that went on longest goes; a small one, one that waits, is held, is stored or was just tried stays.
        let all = [runs(1, 500), runs(2, 100), held(3, 0)];
        assert_eq!(turn(&all, 2 * T), Some((2, 1)));
        for other in [
            Seen { kib: 9, ..runs(2, 100) },
            Seen { waits: true, ..runs(2, 100) },
            Seen { copied: true, ..runs(2, 100) },
            Seen { stays: true, ..runs(2, 100) },
            Seen { busy: false, ..runs(2, 100) },
        ] {
            assert_eq!(turn(&[other.clone(), held(3, 0)], 2 * T), None, "{other:?}");
        }
        // Nobody held with something to do: no turn.
        assert_eq!(turn(&[runs(1, 0), Seen { wanted: false, ..held(2, 0) }], 2 * T), None);
        assert_eq!(turn(&[], 2 * T), None);
        // Only one that is small beside the one that goes: two large ones don't change places.
        assert_eq!(turn(&[runs(1, 0), Seen { away: BIG / SMALL, ..held(2, 0) }], 2 * T), Some((1, 0)));
        assert_eq!(turn(&[runs(1, 0), Seen { away: BIG / SMALL + 1, ..held(2, 0) }], 2 * T), None);
        assert_eq!(turn(&[Seen { kib: FEW * SMALL - 1, ..runs(1, 0) }, held(2, 0)], 2 * T), None, "nor a small one for a smaller one");
        // Held ones come back in the order they stood still, not by age: else the one sent away for a turn would come back at once.
        let all = [held(1, 900), held(2, 100), Seen { wanted: false, ..held(3, 0) }];
        assert_eq!(next(&all, |_| true), Some(1));
        assert_eq!(next(&all, |i| i != 1), Some(0));
        assert_eq!(next(&[held(1, 100), held(2, 100)], |_| true), Some(0), "the same moment: the oldest");
    }
    /// `seen` returns clones of the published cells to `tend`, which keeps them while it iterates. Hold that snapshot across the old
    /// clear/`get_mut` window: the published cell cannot be taken apart, while a cell built without publication still can. The hostile
    /// switch only widens this test's holder window; it is not a product delay.
    #[test]
    #[cfg(feature = "native")]
    fn a_pause_snapshot_keeps_published_cells_alive() {
        use crate::vm::{fake::Fake, Slot};
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(crate::tmpl::Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let mut published = hub
            .create(Some("published"), &t, &[], crate::session::Limits::default(), None, false, "pause-holder")
            .map_err(|e| e.1)
            .unwrap()
            .0;
        let (core, files) = Hub::clone_template(&t, &[], crate::util::unix_ns(), Some(crate::util::random()), None);
        files.unwrap();
        let mut detached = Machine::new(
            u64::from_le_bytes(crate::util::random()) >> 1,
            "detached".into(),
            t.clone(),
            false,
            core,
            crate::session::Limits::default(),
        );
        let (holders, _) = seen(&hub);
        assert!(holders.iter().any(|c| Arc::ptr_eq(c, &published)), "the snapshot holds the published cell");
        assert!(!holders.iter().any(|c| Arc::ptr_eq(c, &detached)), "the detached cell was never published");
        if let Ok(ms) = snowglob_flake::switch("SNOWGLOB_PAUSE_SEEN_HOLD") {
            std::thread::sleep(std::time::Duration::from_millis(ms.parse().unwrap_or(50)));
        }
        hub.cells.write().unwrap().clear();
        assert!(Arc::strong_count(&published) >= 2, "the snapshot still holds the published cell");
        assert_eq!(Arc::strong_count(&detached), 1, "no snapshot holds the detached cell");
        assert!(Arc::get_mut(&mut published).is_none(), "the old published-cell path has another owner");
        Arc::get_mut(&mut detached).unwrap().share = Arc::new(hub.share_of("detached", Some(&t), 0));
    }
}
