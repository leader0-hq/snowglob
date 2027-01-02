//! What makes sessions survive the server: the interface, and the way it is done by default.
//!
//! `Files` has one log for all sessions, a checkpoint file for each and a file for each fork point.
//! The log has the pages that changed.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::*};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::hub::{invalid, same_state, state, Damaged, Durability, Hub, Recovered, ENGINE};
use crate::image::{absorb, ImageFile, Pager, Pages, Records};
use crate::outbound::Access;
use crate::room::{count_on, share_pages, Seen, Whose};
use crate::session::{rec, Cell, CkState, Core, Limits, Msg};
use crate::share::PAGE;
use crate::tmpl::{template_file, Template};
use crate::util::lock;
use crate::wal::{self, Dec, Enc, Log, Wal};
use aws_lc_rs::digest::{Context, SHA256};
use snowglob_glint::say;
use snowglob_storage::contract::Room;
use snowglob_storage::files;
use snowglob_storage::staged::Lost;

/// Positions grow; what a machine did before a position may be revealed once `durable` has reached it.
/// Nothing here but `commit`, `fork_point`, `drop_template`, `erase` and `finish` waits for a disk, and only
/// those and `start` use the file system on the caller's thread: threads that run guests may not.
pub trait Keep: Send + Sync {
    /// Ask for everything up to `lsn` to become durable, without waiting.
    fn request(&self, lsn: u64);
    /// No more than about so many bytes wait in memory for the disk, and a batch that is written beside them (`Log::hold_at_most`); in the
    /// tree store, no more are copied to be written at once (`Staged::hold_at_most`).
    fn hold_at_most(&self, _bytes: usize) {}
    /// Wait for `lsn`. False: what happened there may not be acknowledged, see `lost`; or the disk has been failing for some
    /// seconds, and it may become durable later.
    #[must_use]
    fn commit(&self, lsn: u64) -> bool;
    fn durable(&self) -> u64;
    /// `durable` has passed this position, but what belongs to it was not stored, for lack of room. What the session does later
    /// may still store it.
    fn lost(&self, _lsn: u64) -> bool {
        false
    }
    /// `f` runs after every advance of `durable()`.
    fn set_hook(&self, f: Box<dyn Fn() + Send>);

    /// There is hardly any room: no session shall be added.
    fn full(&self) -> bool {
        false
    }

    /// What is stored, by session and by copy point.
    fn holdings(&self) -> Holdings {
        Holdings::default()
    }

    /// Why nothing new should be begun at the moment: the disk fails or is full. It ends by itself.
    fn trouble(&self) -> Option<String> {
        None
    }

    /// Wait until what waits for the disk is not too much: room for one record.
    fn room(&self) -> Room;
    /// Does not wait, since its caller holds the list of all sessions: `room` comes before. A new session. `body` is its record: number, name, template, time, seed, environment, limits.
    fn create(&self, room: Room, cell: &Cell, body: &[u8]) -> u64;
    /// Everything the machine did so far. Called for each answer; `used` is the time of last use.
    /// Record the machine's changes.
    ///
    /// # Safety
    /// No guest of `core` or its template may run or begin while their pages are read.
    unsafe fn mark(&self, cell: &Cell, core: &Core, used: u64) -> u64;
    fn delete(&self, cell: &Cell, body: &[u8]) -> u64;
    /// The same for one that can't be read. `None`: this store can't.
    fn delete_damaged(&self, _sid: u64) -> Option<u64> {
        None
    }
    /// Give up what is stored of a deleted session, once its deletion is durable.
    fn erase(&self, cell: &Cell);
    /// Deleted sessions of which something is still stored, because the disk refuses to delete it.
    fn undeleted(&self) -> usize {
        0
    }
    /// Forks will be made of `t`, a copy of the state of `parent` at `lsn`. It is durable on return, or this is false.
    ///
    /// # Safety
    /// No guest of `t` or its base may run or begin while their pages are read.
    unsafe fn fork_point(&self, t: &Template, parent: &Cell, lsn: u64) -> bool;
    /// Whether the state that each of these new copies of one fork point is made with can be stored, or why not. Nobody knows them yet, and
    /// none has run. One that can't must not be made: nothing of it could ever be stored.
    fn can_store(&self, _copies: &[Arc<Cell>]) -> Result<(), String> {
        Ok(())
    }
    /// Nobody needs the fork point any more.
    fn drop_template(&self, t: &Template);

    /// `f` gets the pages of a machine that are held here as well, one reference each, and nobody here looks at them until it returns. False, and
    /// `f` isn't called: some of them are on their way to the disk.
    fn holding(&self, cell: &Cell, f: &mut dyn FnMut(&[u32])) -> bool;

    /// A good moment to shorten recovery.
    ///
    /// # Safety
    /// No guest of `core` or its history may run or begin while the frozen copy is made.
    unsafe fn checkpoint(&self, cell: &Arc<Cell>, core: &mut Core);
    /// Begin background work. Recovery is over.
    fn start(self: Arc<Self>, hub: Arc<Hub>) -> io::Result<()>;
    /// The server ends, and no machine runs any more.
    ///
    /// # Safety
    /// No guest of any listed machine or its template may run or begin while final states are written.
    unsafe fn finish(&self, cells: &[Arc<Cell>]);
}

/// Bytes on the disk of each session and copy point by its number, and those of them that nobody else has: deleting it frees them.
#[derive(Default)]
pub struct Holdings {
    pub sessions: HashMap<u64, (u64, u64)>,
    pub points: HashMap<u64, (u64, u64)>,
    /// Used and in all, where the room is taken in advance.
    pub room: Option<(u64, u64)>,
}

/// A copy of its machine is there, for the time that this is: whose pages nobody can take from memory.
struct Copied(Arc<Cell>);
impl Copied {
    fn new(c: &Arc<Cell>) -> Copied {
        c.copied.fetch_add(1, AcqRel);
        Copied(c.clone())
    }
}
impl Drop for Copied {
    fn drop(&mut self) {
        self.0.copied.fetch_sub(1, AcqRel);
    }
}
/// A copy of the machine at a position of the log. The copy goes first.
type Frozen = (Core, Copied, u64);
/// A deletion that isn't finished: as long as a file of the session may be there, only the record in the log says that it was deleted.
struct Gone {
    sid: u64,
    /// Where that record ends.
    lsn: u64,
    /// Nobody writes files of this session any more.
    ended: bool,
    failed: bool,
    /// What the session was made from. Without it the session would come back as a damaged one if the power fails before the record is there.
    _from: Option<Arc<Template>>,
}
pub struct Files {
    dir: PathBuf,
    wal: Arc<dyn Log>,
    segment_bytes: u64,
    ckpt: Mutex<mpsc::Sender<Frozen>>,
    frozen: Mutex<Option<mpsc::Receiver<Frozen>>>,
    gone: Mutex<Vec<Gone>>,
    /// Positions of states that were not stored, because the session or its key has used its share.
    lost: Mutex<Lost>,
    lost_max: usize,
    /// Held for writing while the roll is made: what is in the log by then is known to the session it belongs to. Those who hold `cells`
    /// or `damaged` of the hub may take it, not the other way round.
    order: RwLock<()>,
}
impl Keep for Files {
    fn holding(&self, cell: &Cell, f: &mut dyn FnMut(&[u32])) -> bool {
        // Whoever stores these pages has this lock from the first look to the last.
        let ck = lock(&cell.ck);
        f(&ck.pager.frames());
        true
    }
    fn request(&self, lsn: u64) {
        self.wal.request(lsn)
    }
    fn commit(&self, lsn: u64) -> bool {
        self.wal.commit(lsn) && !self.lost(lsn)
    }
    fn lost(&self, lsn: u64) -> bool {
        lock(&self.lost).has(lsn)
    }
    fn hold_at_most(&self, bytes: usize) {
        self.wal.hold_at_most(bytes)
    }
    fn durable(&self) -> u64 {
        self.wal.durable()
    }
    fn set_hook(&self, f: Box<dyn Fn() + Send>) {
        self.wal.on_durable(f)
    }
    fn trouble(&self) -> Option<String> {
        self.wal.trouble()
    }
    fn room(&self) -> Room {
        self.wal.wait_for_room()
    }
    fn create(&self, room: Room, cell: &Cell, body: &[u8]) -> u64 {
        let lsn = self.wal.take(room, (), body);
        cell.last_lsn.store(lsn, Relaxed);
        lsn
    }
    unsafe fn mark(&self, cell: &Cell, core: &Core, _: u64) -> u64 {
        self.log_image(cell, core)
    }
    fn delete(&self, cell: &Cell, body: &[u8]) -> u64 {
        let lsn = self.append(cell, body);
        // Before the session leaves the list of those that hold the log: `retire` looks there first.
        lock(&self.gone).push(Gone { sid: cell.sid, lsn, ended: false, failed: false, _from: Some(cell.template.clone()) });
        lsn
    }
    fn undeleted(&self) -> usize {
        lock(&self.gone).iter().filter(|g| g.failed).count()
    }
    fn delete_damaged(&self, sid: u64) -> Option<u64> {
        let mut e = Enc(vec![rec::DELETE]);
        e.u(sid);
        let _g = self.order.read().unwrap_or_else(|e| e.into_inner());
        let lsn = self.wal.place((), &e.0);
        lock(&self.gone).push(Gone { sid, lsn, ended: true, failed: false, _from: None });
        Some(lsn)
    }
    fn erase(&self, cell: &Cell) {
        if !lock(&cell.core).deleted {
            // A copy that could not be stored in time, for example. Its record may still get to the disk.
            let mut e = Enc(vec![rec::DELETE]);
            e.u(cell.sid);
            self.delete(cell, &e.0);
        }
        let lsn = cell.last_lsn.load(Relaxed);
        let mut ck = lock(&cell.ck);
        let file = ck.file.take();
        ck.pager = Pager::default();
        ck.gen = u64::MAX;
        drop(ck);
        // Whether they are gone is for `finish_deletions` to see, on the thread for checkpoints, also if this takes too long.
        lock(&self.gone).iter_mut().filter(|g| g.sid == cell.sid).for_each(|g| g.ended = true);
        if let Some(f) = file {
            if self.wal.commit(lsn) {
                let _ = std::fs::remove_file(&f.path);
            }
            f.leave();
            // Instead of what the session held, not beside it: this one may live on for a moment.
            f.until_closed(|| {
                cell.share.set(0);
                cell.share.beside(f.len())
            });
        }
    }
    unsafe fn fork_point(&self, t: &Template, _: &Cell, lsn: u64) -> bool {
        if !self.commit(lsn) {
            return false;
        }
        let p = template_file(&self.dir, t.id);
        // SAFETY: the caller keeps this fork point and its base at rest while their pages are stored.
        let r = unsafe { t.store(&p) }.and_then(|n| t.share.take(n).map_err(io::Error::other));
        r.inspect_err(|e| {
            say!("", "fork", "snowglob: cannot store a fork: {e}");
            let _ = std::fs::remove_file(p);
        })
        .is_ok()
    }
    fn can_store(&self, copies: &[Arc<Cell>]) -> Result<(), String> {
        /// The mark before it, and what a start may make longer in the state that it makes again from the record: numbers take as many
        /// bytes as they need.
        const SPARE: usize = 64 << 10;
        // The copies are of one fork point and differ in nothing but their heads and random numbers. Beside the fork point their state is
        // next to nothing but what its file holds too, so a copy of one whose whole file is small needs no look, which would cost time.
        let Some(c) = copies.first().filter(|c| c.template.share.own() > wal::MAX_RECORD as u64 / 2) else { return Ok(()) };
        let mut meta = Vec::new();
        // SAFETY: the copy has not run, nobody else knows it, and its fork point is sealed and never runs.
        unsafe { lock(&c.core).encode(c.template.vm(), &mut meta, &mut Numbers(0)) };
        copies.iter().try_for_each(|c| may_be_stored(meta.len().saturating_add(SPARE), c))
    }
    fn drop_template(&self, t: &Template) {
        let _ = std::fs::remove_file(template_file(&self.dir, t.id));
    }
    /// Hand a frozen copy to the checkpoint thread.
    unsafe fn checkpoint(&self, cell: &Arc<Cell>, core: &mut Core) {
        let c = Copied::new(cell);
        // SAFETY: the caller keeps this core and its history at rest for the frozen copy.
        let _ = lock(&self.ckpt).send((unsafe { core.freeze() }, c, self.wal.end()));
    }
    fn start(self: Arc<Self>, hub: Arc<Hub>) -> io::Result<()> {
        let Some(q) = lock(&self.frozen).take() else { return Ok(()) };
        std::thread::Builder::new().name("ckpt".into()).spawn(move || self.checkpointer(hub, q)).map(|_| ())
    }
    unsafe fn finish(&self, cells: &[Arc<Cell>]) {
        self.wal.ending();
        // First what only memory has, of all machines: whoever stops us may not wait for the end. Checkpoints only shorten the next start.
        for c in cells.iter().filter(|c| c.durable) {
            // A machine still in a slice finishes it first; the lock waits for that.
            let core = lock(&c.core);
            if !core.deleted && core.unmarked() {
                // It ran after its last record, for a client on the network or a timer: nothing in the log says so.
                let saved = alone(&c.name, || self.log_image(c, &core));
                if saved.is_some_and(|lsn| self.lost(lsn)) {
                    say!(
                        &c.name,
                        "unsaved",
                        "snowglob: the last state of {} could not be saved: {}",
                        c.name,
                        c.share.why().unwrap_or_default()
                    );
                }
            }
        }
        if !self.wal.commit(self.wal.end()) {
            eprintln!("snowglob: the last state of some sessions could not be saved");
        }
        for c in cells.iter().filter(|c| c.durable) {
            let core = lock(&c.core);
            // The last checkpoint may be of a machine that had heard a client and not answered yet. The answer left no record.
            if !core.deleted && (c.last_lsn.load(Relaxed) > c.ck_lsn.load(Relaxed) || core.unmarked()) {
                if let Some(Err(e)) = alone(&c.name, || self.write_checkpoint(c, &core, self.wal.end(), true)) {
                    say!(&c.name, "checkpoint", "snowglob: final checkpoint of {} failed: {e}", c.name);
                }
            }
        }
        self.wal.stop();
    }
}
/// One machine's save at a stop. A failure there (`log_image` panics when the disk fails, and the encoder may) costs this machine its
/// last state and nobody else theirs: the others are still to come. `None`: it failed, and was told.
///
/// The test: SNOWGLOB_SAVE_FAILS names the machine whose save panics; with a `!` after the name, the control, without this guard.
pub(crate) fn alone<T>(name: &str, save: impl FnOnce() -> T) -> Option<T> {
    let plant = snowglob_flake::switch("SNOWGLOB_SAVE_FAILS").ok().filter(|p| p.trim_end_matches('!') == name);
    let save = || {
        if plant.is_some() {
            panic!("planted: SNOWGLOB_SAVE_FAILS");
        }
        save()
    };
    if plant.as_deref().is_some_and(|p| p.ends_with('!')) {
        return Some(save());
    }
    match catch_unwind(AssertUnwindSafe(save)) {
        Ok(r) => Some(r),
        Err(e) => {
            let why = e.downcast_ref::<String>().map(String::as_str).or_else(|| e.downcast_ref::<&str>().copied()).unwrap_or("");
            say!(name, "unsaved", "snowglob: the last state of {name} could not be saved: {why}");
            None
        }
    }
}
/// A session found on disk, the log records newer than its checkpoint, and its stored pages.
type Found = (Arc<Cell>, Vec<Vec<u8>>, Pages);
fn session_file(dir: &Path, sid: u64, gen: u64) -> PathBuf {
    dir.join(files::name(sid, gen))
}

/// Number, name and position of all stored sessions.
fn roll_of(l: &[(u64, &str, u64)]) -> Vec<u8> {
    let mut e = Enc(vec![rec::ROLL]);
    // 0 is where the others have their number. No session has this one, so older versions pass it over.
    e.u(0).u(l.len() as u64);
    l.iter().for_each(|(sid, name, at)| {
        e.u(*sid).s(name).u(*at);
    });
    e.0
}

/// Whose share of the log's buffer a session's records count on: its key's, however many sessions the key has. Those of no key (made on
/// the command line, number 0) share one.
fn share_of(cell: &Cell) -> u64 {
    // The control of a test (PK_SHAREOFSESSION=1): a share for each session, as before review 3's finding. The top bit keeps them apart
    // from the keys' numbers.
    if snowglob_flake::switch("PK_SHAREOFSESSION").is_ok() {
        return cell.sid | 1 << 63;
    }
    u64::from(cell.number)
}

fn checkpoint_head(cell: &Cell, lsn: u64) -> Vec<u8> {
    let mut e = Enc::default();
    e.s(state()).u(lsn).s(&cell.name).u(cell.template.id).u(cell.created_ns);
    cell.limits.encode(&mut e);
    e.s(cell.share.key_id());
    Access::encode(cell.access.as_deref(), &mut e);
    e.0
}

/// Gives pages numbers as a store does, and keeps none: for the size of a state.
struct Numbers(u64);
impl crate::vm::PageSink for Numbers {
    fn page(&mut self, _: &snowglob_flake::Frame) -> u64 {
        self.0 += 1;
        self.0
    }
}
/// What stands before the state of a session in its records of the log.
fn log_head(cell: &Cell) -> Enc {
    let mut e = Enc(vec![rec::IMAGE]);
    e.u(cell.sid).u(0);
    e
}
/// Whether both records that hold a state with so many bytes of metadata, the one in the log and the one in the session's file, could be
/// read back.
fn may_be_stored(meta: usize, cell: &Cell) -> Result<(), String> {
    let logged = meta.saturating_add(log_head(cell).0.len());
    let checkpoint = meta.saturating_add(checkpoint_head(cell, u64::MAX).len()).saturating_add(wal::HEADER);
    if wal::too_large(logged) || wal::too_large(checkpoint) {
        return Err(format!(
            "this session's state needs {} bytes in one record; the limit is {} MiB, so nothing was stored",
            logged.max(checkpoint),
            wal::MAX_RECORD >> 20
        ));
    }
    Ok(())
}

impl Files {
    fn append(&self, cell: &Cell, body: &[u8]) -> u64 {
        // Before the lock that a checkpoint waits for: who waits for its share holds up nobody else. The turn ends after the place.
        let _turn = self.wal.my_turn(share_of(cell));
        let _g = self.order.read().unwrap_or_else(|e| e.into_inner());
        let lsn = self.wal.place((), body);
        self.wal.placed(share_of(cell), lsn, body.len() as u64);
        cell.last_lsn.store(lsn, Relaxed);
        lsn
    }
    /// The machine as it is now, if it fits into what the session may have, or else a position that says it was not stored.
    fn log_image(&self, cell: &Cell, core: &Core) -> u64 {
        if let Some(lsn) = self.log_state(cell, core, false) {
            return lsn;
        }
        // Its first state is refused, and a checkpoint needs one before it, or the session would hold the log for as long as it has more
        // than it may keep (a_first_state_beyond_the_share_does_not_hold_the_log). That is the one it was made with: what a start makes
        // of the record of its making, so nothing that was acknowledged is lost by going back to it. Made without the locks that others
        // wait for; the machine is locked, so nobody else logs a state of this session in between.
        let made = lock(&cell.ck).made.clone();
        if let Some(m) = made {
            let _counted = count_on(cell.number);
            let first = Hub::clone_template(&cell.template, &m.env, m.wall, m.seed, cell.access.as_deref()).0;
            self.log_state(cell, &first, true);
        }
        self.log_state(cell, core, false).expect("there is a state before it")
    }
    /// Page-delta logging: the whole machine as metadata plus the pages that changed. `first`: it is the state the session was made
    /// with, which is taken whatever its share, but not beyond the record limit. None: this one is refused, and there is no state before
    /// it yet but the one it was made with; nothing has happened (for `first`: but that it is forgotten).
    fn log_state(&self, cell: &Cell, core: &Core, first: bool) -> Option<u64> {
        // Before the locks that a checkpoint waits for, `cell.ck` and `order`: who waits for its share holds up nobody else
        // (who_waits_for_its_share_holds_up_no_checkpoint). The turn ends after the place.
        let _turn = self.wal.my_turn(share_of(cell));
        let mut ck = lock(&cell.ck);
        let base = cell.template.vm();
        let _g = self.order.read().unwrap_or_else(|e| e.into_inner());
        // The state before is needed for a checkpoint if this one does not fit. After a store that failed there is none that could be
        // named, and the one the session was made with is too old: there is no way but to take this one.
        let none = ck.last.is_empty();
        // The control of a test (PK_NOMADESTATE=1): refused although no state is before it.
        let planted = snowglob_flake::switch("PK_NOMADESTATE").is_ok();
        let must = first || none && ck.made.is_none() && !planted;
        // A program that runs on would use up what is left for deletions.
        let full = self.wal.full().filter(|_| !must);
        let head = log_head(cell);
        let fits = |pages: usize, meta: usize| {
            may_be_stored(meta, cell)?;
            if let Some(why) = full {
                return Err(why);
            }
            let n = pages as u64 * PAGE;
            cell.share.take(n).or_else(|why| {
                cell.share.set(if must { n } else { return Err(why) });
                Ok(())
            })
        };
        // A refusal is no failure: the numbers of the pages of the state before must stay, for `again`.
        // SAFETY: callers hold the core lock between turns or own a frozen copy; the template's private machine has no guest CPUs.
        let logged = ck.pager.storing(|p| {
            let recs = match p.encode_if(fits, |o, s| unsafe { core.encode(base, o, s) }) {
                Ok(recs) => recs,
                Err(why) => return Ok(Err(why)),
            };
            let (mut lsn, mut last) = (0, vec![]);
            for r in recs {
                let mut e = Enc(head.0.clone());
                e.0.extend_from_slice(&r);
                lsn = self.wal.place((), &e.0);
                self.wal.placed(share_of(cell), lsn, e.0.len() as u64);
                last = r;
            }
            Ok(Ok((lsn, last)))
        });
        let lsn = match logged {
            Ok(Ok((lsn, last))) => {
                (ck.last, ck.over, ck.made) = (last, false, None);
                lsn
            }
            // The state it was made with is over the record limit itself (a copy of a fork point near it, with a longer head): there is
            // nothing to fall back to, and the state after it is refused as any other.
            Ok(Err(_)) if first => {
                ck.made = None;
                return None;
            }
            // Only where the state it was made with can take its place: without one, a state over the record limit is refused as any other.
            Ok(Err(_)) if none && ck.made.is_some() && !planted => return None,
            Ok(Err(why)) => {
                cell.share.refused(why);
                ck.over = true;
                // A position for those who wait, which says that nothing is there.
                let mut e = Enc(vec![rec::OVER]);
                e.u(cell.sid);
                let lsn = self.wal.place((), &e.0);
                lock(&self.lost).add(lsn, self.lost_max);
                lsn
            }
            // Nobody may get a position for what isn't in the log. The pages have no numbers any more, so the state before is none either.
            Err(e) => {
                ck.last.clear();
                panic!("{e}")
            }
        };
        cell.last_lsn.store(lsn, Relaxed);
        Some(lsn)
    }

    // ---- checkpoints ----

    fn write_checkpoint(&self, cell: &Cell, core: &Core, lsn: u64, last: bool) -> io::Result<()> {
        let dir = &self.dir;
        // The log must reach at least as far as the checkpoint, or positions would be reused.
        if !self.wal.commit(lsn) {
            return Err(io::Error::other("the log is unavailable"));
        }
        let mut ck = lock(&cell.ck);
        // Asked under the lock: a copy that waited here while a newer one was stored must not replace it. At the same position only `finish`
        // has a newer one, and nothing runs any more.
        let at = cell.ck_lsn.load(Relaxed);
        if !files::may_replace(ck.gen, at, lsn, last) {
            return Ok(());
        }
        if ck.over && ck.last.is_empty() {
            return Err(io::Error::other("its last stored state is only in the log"));
        }
        // After a store that failed the pages have no numbers. A file of an older state would number them anew, while a newer state in the
        // log names the old ones, which are only in records before `lsn`: once the file counted, that state could not be read. It waits
        // for one that is at least as new; the log keeps all until then.
        if ck.last.is_empty() && lsn < cell.last_lsn.load(Relaxed) {
            return Err(io::Error::other("a newer state in the log names pages that have no number any more"));
        }
        let base = cell.template.vm();
        let head = checkpoint_head(cell, lsn);
        // SAFETY: this core is the frozen copy handed to the checkpoint thread; the template's private machine has no guest CPUs.
        let enc = |o: &mut Vec<u8>, s: &mut dyn crate::vm::PageSink| {
            o.extend_from_slice(&head);
            unsafe { core.encode(base, o, s) };
        };
        let over = ck.over;
        let again = if over { [&head, ck.last.get(1..).unwrap_or(&[])].concat() } else { vec![] };
        let gen = ck.gen + 1;
        // Under its final name a file is always complete.
        let tmp = dir.join(files::unfinished(cell.sid));
        let r = ck.pager.storing(|p| {
            // The machine has more than it may keep: its last stored state takes the place of its records, so that the log can be cut.
            // A state too large for a file is refused before anything changes, and the pages keep their numbers: the state stored before
            // stays what a later checkpoint writes, once this one was refused in the log too. Otherwise the log would be held from here
            // for as long as the machine stays that large (a_checkpoint_too_large_for_a_file_leaves_the_state_before).
            let recs = match if over { Ok(p.again(&again)) } else { p.restart_if(enc) } {
                Ok(recs) => recs,
                Err(why) => return Ok(Err(why)),
            };
            files::store_in_order(
                || {
                    let mut f = ImageFile::create(&tmp)?;
                    f.store(recs)?;
                    Ok(f)
                },
                // Pages that were replaced since `lsn` have new numbers in it, and a state in the log may still name the old ones. So the
                // log has to be there up to the newest state, which names none of them. No later one comes in between: it needs `ck`.
                || self.wal.commit(cell.last_lsn.load(Relaxed)),
                |f| f.rename(session_file(dir, cell.sid, gen)),
                || wal::sync_dir(dir),
            )
            .map(Ok)
        });
        let r = match r {
            Ok(Err(why)) => return Err(io::Error::other(why)),
            Ok(Ok(f)) => Ok(f),
            Err(e) => Err(e),
        };
        if r.is_err() {
            // A full disk needs the room.
            let _ = std::fs::remove_file(tmp);
        }
        match r {
            Ok(f) => {
                (ck.gen, ck.spoilt) = (gen, false);
                let old = ck.file.replace(f);
                if let Some(old) = &old {
                    let _ = std::fs::remove_file(&old.path);
                    old.leave();
                }
                cell.ck_lsn.store(lsn, Relaxed);
                // The new one is durable: pages that nobody looked at since a start are read from it now, or the old file would stay
                // open, and on the disk without a name, until each of them was.
                if let Some(f) = ck.file.as_mut() {
                    f.take_over(cell.number);
                }
                // Except with a copy's page that the session has changed since, which is in no other file: then the old one keeps all its
                // pages, so that it is the only one that stays, and counts on the key. Each checkpoint tries again.
                if let Some(old) = &old {
                    old.until_closed(|| cell.share.beside(old.len()));
                }
                Ok(())
            }
            // The file keeps its last good commit; the next checkpoint starts a new one. Never this one again: what a flush could not
            // write counts as written for the kernel, and all that came behind that hole would be lost.
            Err(e) => {
                ck.last.clear();
                // PK_CKUNSPOILT=1 leaves it unmarked: the control of `a_failed_checkpoint_that_is_not_marked_is_noticed`.
                ck.spoilt = snowglob_flake::switch("PK_CKUNSPOILT").is_err();
                Err(e)
            }
        }
    }
    fn checkpointer(&self, hub: Arc<Hub>, q: mpsc::Receiver<Frozen>) {
        let mut last = Instant::now();
        // What these were loaded from may not be on the disk, so the log is needed until they have been stored. The start asked for that.
        let cells = hub.cells.read().unwrap_or_else(|e| e.into_inner()).values().cloned().collect::<Vec<_>>();
        // After a start that found sessions, the first cut comes as soon as it may, not a second later: a server that is killed sooner,
        // again and again, would never cut its log, and each start would read all of it. A start without sessions has no old log to
        // cut. PK_CUTLATE=1 waits as before, the control of `a_server_killed_again_and_again_cuts_its_log`.
        let early = !cells.is_empty() && snowglob_flake::switch("PK_CUTLATE").is_err();
        let mut unsure: Vec<_> = cells.into_iter().map(|c| (c.ck_lsn.load(Relaxed), c)).filter(|c| c.0 > 0).collect();
        let (start, mut first) = (last, early);
        loop {
            match q.recv_timeout(Duration::from_secs(1)) {
                Ok((core, copied, lsn)) => {
                    // So does a checkpoint in the first seconds: one that a kill would otherwise not let count.
                    first |= early && start.elapsed() < Duration::from_secs(2);
                    let cell = &copied.0;
                    let r = catch_unwind(AssertUnwindSafe(|| self.write_checkpoint(cell, &core, lsn, false)));
                    let r = r.unwrap_or_else(|_| Err(io::Error::other("encoder failed")));
                    // While the disk fails or is full the log has said so once, and every session would say it again and again.
                    if let Some(e) = r.err().filter(|_| self.wal.trouble().is_none()) {
                        say!(&cell.name, "checkpoint", "snowglob: checkpoint of {} failed: {e}", cell.name);
                    }
                    drop(core);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(_) => return,
            }
            if first {
                unsure.retain(|(at, c)| c.ck_lsn.load(Relaxed) == *at && lock(&c.ck).gen != u64::MAX);
            }
            // Not throttled: in a loop of kills each server lived 0.1 to 0.3 s, and with at most one cut in 20 ms the log grew again
            // (1.2 to 5.6 MiB in 200 kills, against 0.6 flat). A cut costs less than the checkpoint before it, and only the first
            // seconds after a start cut this way.
            if last.elapsed() > Duration::from_secs(1) || first && unsure.is_empty() {
                (last, first) = (Instant::now(), false);
                self.finish_deletions();
                unsure.retain(|(at, c)| c.ck_lsn.load(Relaxed) == *at && lock(&c.ck).gen != u64::MAX);
                if unsure.is_empty() {
                    self.retire(&hub);
                } else {
                    unsure.iter().filter(|c| lock(&c.1.ck).spoilt).for_each(|(_, c)| c.send_away(&hub, Msg::Checkpoint));
                }
            }
        }
    }
    /// See that nothing is left of deleted sessions, also what an earlier start or checkpoint could not delete. Only then the log may forget them.
    fn finish_deletions(&self) {
        // They may only disappear once the deletion itself is durable.
        let durable = self.wal.durable();
        let mut todo: BTreeMap<u64, bool> =
            lock(&self.gone).iter().filter(|g| g.ended && g.lsn <= durable).map(|g| (g.sid, false)).collect();
        if todo.is_empty() {
            return;
        }
        let r = std::fs::read_dir(&self.dir).and_then(|l| {
            for e in l {
                let e = e?;
                let name = e.file_name();
                // Only names we write: a foreign file is left alone, never deleted.
                let sid = name.to_str().and_then(files::session_of).map(|k| k.0);
                let Some(left) = sid.and_then(|s| todo.get_mut(&s)) else { continue };
                if let Err(e) = std::fs::remove_file(e.path()) {
                    *left |= e.kind() != io::ErrorKind::NotFound;
                }
            }
            wal::sync_dir(&self.dir)
        });
        let mut g = lock(&self.gone);
        for g in g.iter_mut() {
            let Some(left) = todo.get(&g.sid) else { continue };
            let failed = *left || r.is_err();
            if failed && !g.failed {
                say!("", "undeleted", "snowglob: a file of a deleted session in {} can't be deleted; trying again", self.dir.display());
            }
            g.failed = failed;
        }
        g.retain(|g| g.failed || !todo.contains_key(&g.sid));
        // One that lasts is written down again, or the log would grow for ever.
        let end = self.wal.durable();
        let old: Vec<u64> = g.iter().filter(|g| g.failed && end.saturating_sub(g.lsn) > 4 * self.segment_bytes).map(|g| g.sid).collect();
        drop(g);
        for sid in old {
            let mut e = Enc(vec![rec::DELETE]);
            e.u(sid);
            let lsn = self.wal.place((), &e.0);
            if self.wal.commit(lsn) {
                lock(&self.gone).iter_mut().filter(|g| g.sid == sid).for_each(|g| g.lsn = lsn);
            }
        }
    }
    /// Drop log segments nobody needs; ask sessions that hold back too much to checkpoint.
    fn retire(&self, hub: &Arc<Hub>) {
        hub.drop_forks();
        let end = self.wal.durable();
        // The roll must not wait for room in memory: others would wait for it. Later is early enough.
        if self.wal.end() - end > 16 << 20 {
            return;
        }
        let (mut late, mut held) = (Vec::new(), Vec::new());
        let cells = hub.cells.read().unwrap_or_else(|e| e.into_inner());
        let damaged = lock(&hub.damaged);
        let Ok(order) = self.order.try_write() else { return };
        let mut roll = vec![];
        for c in cells.values().filter(|c| c.durable) {
            let ck = c.ck_lsn.load(Relaxed);
            let last = c.last_lsn.load(Relaxed);
            held.push(files::Held { ck, last, first: c.first_lsn });
            // Far behind: stored sooner, so that the log can be cut.
            if last > ck && end - end.min(ck.max(c.first_lsn)) > 4 * self.segment_bytes {
                late.push(c.clone());
            }
            if ck > 0 {
                roll.push((c.sid, &*c.name, ck));
            }
        }
        // A damaged session holds the log from where its file was stored: its files are left alone, and so is what completes them. Should
        // the file come back, it opens with everything it was told was stored (a_damaged_session_keeps_what_the_log_has_of_it).
        held.extend(damaged.values().map(|d| files::Held { ck: d.at, last: u64::MAX, first: d.at }));
        // Read after the sessions: whoever left them before is here.
        let keep = files::cut_at(end, held, lock(&self.gone).iter().map(|g| g.lsn).min());
        // Once the log is cut, nothing else tells that these exist, nor how new their files have to be. A disk can lose a file it has confirmed.
        let mut lsn = 0;
        if self.wal.drops(keep) {
            roll.extend(damaged.iter().map(|(n, d)| (d.sid, &**n, d.at)));
            // Everybody needs what is locked here, so this may not wait for the disk.
            lsn = self.place_roll(&roll_of(&roll));
        }
        drop((order, damaged, cells));
        self.cut(keep, lsn);
        late.iter().for_each(|c| c.send_away(hub, Msg::Checkpoint));
    }
    /// The roll, without waiting for room: 0 if there is none now, and then nothing is cut. The next `retire` sees as much.
    fn place_roll(&self, roll: &[u8]) -> u64 {
        self.wal.try_room().map_or(0, |room| self.wal.take(room, (), roll))
    }
    /// Drop what is before `keep`, if the roll that ends at `roll` is stored. 0: there is none, since nothing would be dropped.
    fn cut(&self, keep: u64, roll: u64) {
        if roll > 0 && self.wal.commit(roll) {
            self.wal.retire(keep);
        }
    }

    // ---- recovery ----

    /// Whether there are any in `dir`, by the names of its files or in the log.
    /// The list of those stored counts too: their files may be lost.
    pub fn has_sessions(dir: &Path) -> io::Result<bool> {
        let mut found = false;
        for e in std::fs::read_dir(dir)? {
            found |= e?.file_name().to_string_lossy().starts_with("s-");
        }
        wal::read_with(dir, |_, b| {
            found |= b[0] == rec::CREATE || b[0] == rec::ROLL && b.get(2) != Some(&0);
        })?;
        Ok(found)
    }
    /// The sessions of `dir`, ready to go on, and the log to go on with, if sessions are to be durable.
    pub fn recover(
        hub: &Arc<Hub>,
        dir: &Path,
        by_id: &mut HashMap<u64, Arc<Template>>,
        info: &mut Recovered,
        seen: &Seen,
    ) -> io::Result<(Vec<Arc<Cell>>, Option<Arc<dyn Keep>>)> {
        if snowglob_storage::tree::Tree::exists(&dir.join("store")) {
            eprintln!("snowglob: {} also has sessions kept with --store tree; they are not visible now", dir.display());
        }
        let mut layout = None;
        let mut foreign_error = None;
        let mut ended = HashSet::new();
        let mut fingerprint = Context::new(&SHA256);
        let log = wal::read_with(dir, |lsn, b| {
            hash_record(&mut fingerprint, lsn, b);
            if foreign_error.is_none() {
                if let Err(e) = foreign_record(&mut layout, b) {
                    foreign_error = Some(e);
                }
            }
            if b[0] == rec::DELETE {
                if let Some(sid) = Dec(&b[1..]).u() {
                    ended.insert(sid);
                }
            }
        })?;
        let fingerprint = fingerprint.finish();
        if !hub.cfg.accept_loss {
            log.whole(dir)?;
        }
        if log.cut > 0 {
            eprintln!(
                "snowglob: the last {} bytes of the log in {} can't be read. That is normal if the server or the host went down while they were \
                 written: then nobody was told. It is known that nothing is missing up to {:#x} of {:#x}",
                log.cut,
                dir.display(),
                log.proven,
                log.end
            );
        }
        if let Some(e) = foreign_error {
            return Err(e);
        }
        if log.any {
            wal::settle(dir, &log)?;
        }
        // Files are removed or changed only when it is certain that the directory is fine.
        let mut names = vec![];
        for e in std::fs::read_dir(dir)? {
            names.extend(e?.file_name().to_str().map(String::from));
        }
        let found = files::found(names.iter().map(String::as_str));
        let mut junk: Vec<PathBuf> = found.unfinished.iter().map(|n| dir.join(n)).collect();
        let files = found.sessions.into_iter().map(|(k, n)| (k, dir.join(n)));
        let mut cells: HashMap<u64, Found> = HashMap::new();
        let mut bad = vec![];
        // A disk that didn't delete a file may not let us read it either. Nobody wants what is in it.
        for ((sid, gen), p) in files.into_iter().filter(|f| !ended.contains(&(f.0).0)) {
            let r = catch_unwind(AssertUnwindSafe(|| load_session(hub, &p, sid, gen, by_id, seen)));
            match r.unwrap_or_else(|_| Err(invalid("the decoder failed"))) {
                Ok((c, pages)) => {
                    // A newer generation is complete, so an older file is a leftover.
                    if let Some((old, ..)) = cells.insert(sid, (c, vec![], pages)) {
                        junk.extend(let_go(&old));
                    }
                }
                Err(e) => {
                    if wal::from_host(&e) && !hub.cfg.accept_loss {
                        return Err(wal::cannot_read(&p, &e));
                    }
                    same_state(&p)?;
                    bad.push((p, e));
                }
            }
        }
        // A checkpoint is written after the log has reached its position.
        let top = cells.values().map(|c| c.0.ck_lsn.load(Relaxed)).max().unwrap_or(0);
        if log.any && top > log.end && !hub.cfg.accept_loss {
            return Err(wal::damaged(dir, log.end, top));
        }
        if log.known.max(top) > log.end {
            eprintln!("snowglob: the log in {} is not complete: sessions may lack what they did last", dir.display());
        }
        // Whether a session was kept by what went into its machine, to be run again. What a checkpoint covers isn't needed any more, and a
        // crash that earlier versions noted here is in the next image.
        let mut engine = String::new();
        // Sessions without their template. Normally they were deleted, as the rest of the log tells.
        let mut lost = BTreeMap::new();
        let mut roll = BTreeMap::new();
        // Those whose whole story is in the log, and those that were deleted.
        let (mut made, mut dead) = (HashSet::new(), HashSet::new());
        let mut gone = BTreeMap::new();
        let mut deleted_files = vec![];
        let checkpoints = cells.iter().map(|(sid, c)| (*sid, c.0.ck_lsn.load(Relaxed))).collect::<HashMap<_, _>>();
        let mut replay_error = None;
        let mut second_fingerprint = Context::new(&SHA256);
        let again = {
            let mut take = |lsn: u64, b: &[u8]| {
                let mut d = Dec(&b[1..]);
                if b[0] == rec::VERSION {
                    return;
                }
                let Some(sid) = d.u() else { return };
                if b[0] == rec::ROLL {
                    let one = |d: &mut Dec| Some((d.u()?, (d.s()?, d.u()?)));
                    roll = (0..d.u().unwrap_or(0)).map_while(|_| one(&mut d)).collect();
                    return;
                }
                if b[0] == rec::CREATE {
                    made.insert(sid);
                    if let std::collections::hash_map::Entry::Vacant(e) = cells.entry(sid) {
                        match catch_unwind(AssertUnwindSafe(|| hub.recreate(sid, lsn, &mut d, by_id))).unwrap_or(None) {
                            Some(c) => {
                                e.insert((c, vec![], Pages::default()));
                            }
                            None => {
                                let mut d = Dec(&b[1..]);
                                d.u();
                                lost.insert(sid, (d.s().unwrap_or_default(), lsn));
                            }
                        }
                    }
                    return;
                }
                if b[0] == rec::DELETE {
                    dead.insert(sid);
                    gone.insert(sid, Gone { sid, lsn, ended: true, failed: false, _from: None });
                    lost.remove(&sid);
                    if let Some((c, ..)) = cells.remove(&sid) {
                        deleted_files.extend(let_go(&c));
                    }
                    return;
                }
                if b[0] == rec::OVER {
                    return;
                }
                let Some((c, recs, _)) = cells.get_mut(&sid) else { return };
                if lsn > c.ck_lsn.load(Relaxed) {
                    c.last_lsn.store(lsn, Relaxed);
                    if b[0] == rec::IMAGE {
                        recs.push(b.to_vec());
                    }
                }
            };
            // The control of tests/disk/each.rs: a loss that nothing below can see, the newest image of every session is forgotten.
            let mut forget = HashMap::new();
            if snowglob_flake::switch("SNOWGLOB_PLANT_FORGET_LAST").is_ok() {
                wal::read_with(dir, |lsn, b| {
                    if b[0] == rec::IMAGE {
                        if let Some(sid) = Dec(&b[1..]).u() {
                            forget.insert(sid, lsn);
                        }
                    }
                })?;
            }
            wal::read_with(dir, |lsn, b| {
                hash_record(&mut second_fingerprint, lsn, b);
                if replay_error.is_some() {
                    return;
                }
                let mut d = Dec(&b[1..]);
                match b[0] {
                    rec::VERSION => engine = d.s().unwrap_or_default(),
                    rec::CREATE | rec::DELETE | rec::IMAGE | rec::OVER | rec::POP | rec::ROLL => {}
                    _ => {
                        let sid = d.u().unwrap_or(0);
                        if !ended.contains(&sid) && checkpoints.get(&sid).is_none_or(|ck| lsn > *ck) {
                            replay_error = Some(invalid(format!(
                            "the sessions in {} were kept with --durability replay by {engine}: what went into their machines, to be run again. No \
                             version since December 2026 can do that, and their programs were for RISC-V. Nothing was changed. Go on with the version \
                             that wrote them, or start this one with another data directory",
                            dir.display()
                        )));
                            return;
                        }
                    }
                }
                if b[0] == rec::IMAGE && Dec(&b[1..]).u().is_some_and(|sid| forget.get(&sid) == Some(&lsn)) {
                    return;
                }
                take(lsn, b);
            })
        }?;
        let second_fingerprint = second_fingerprint.finish();
        if !hub.cfg.accept_loss {
            again.whole(dir)?;
        }
        let same = (log.end, log.known, log.any, log.cut, log.proven, log.headless)
            == (again.end, again.known, again.any, again.cut, again.proven, again.headless);
        if !same || fingerprint.as_ref() != second_fingerprint.as_ref() {
            return Err(invalid(format!("the log in {} changed while it was read. Nothing was changed. Try again", dir.display())));
        }
        if let Some(e) = replay_error {
            return Err(e);
        }
        for p in junk {
            std::fs::remove_file(&p)?;
        }
        for (p, e) in bad {
            eprintln!("snowglob: ignoring checkpoint {}: {e}", p.display());
            let _ = std::fs::rename(&p, p.with_extension("bad"));
        }
        for p in deleted_files {
            let _ = std::fs::remove_file(p);
        }
        let mut damaged = BTreeMap::new();
        for (sid, (name, at)) in lost {
            info.failed.push(format!("session {sid:x}: its template is missing"));
            damaged.insert(name, Damaged { sid, at, why: "its template is missing".into() });
        }
        for (sid, (name, at)) in roll.into_iter().filter(|(sid, _)| !dead.contains(sid) && !made.contains(sid)) {
            let has = cells.get(&sid).map(|c| c.0.ck_lsn.load(Relaxed));
            if has.is_some_and(|l| l >= at) {
                continue;
            }
            let why = if has.is_some() { "its file is older than what was acknowledged" } else { "its file is missing or can't be read" };
            info.failed.push(format!("session {name} is damaged: {why}"));
            if !hub.cfg.accept_loss {
                cells.remove(&sid).iter().for_each(|c| _ = let_go(&c.0));
            }
            damaged.insert(name, Damaged { sid, at, why: why.into() });
        }
        info.sessions = cells.len();
        info.records = cells.values().map(|c| c.1.len()).sum();
        let work = Mutex::new(cells.values_mut().collect::<Vec<_>>());
        let failed = Mutex::new(Vec::new());
        crate::util::crew("start", hub.sched.slots(), |_| loop {
            crate::sandbox::guest_thread();
            let Some((cell, recs, pages)) = lock(&work).pop() else { return };
            // SNOWGLOB_PLANT_OPEN_FAILS=NAME, for tests: that session's records can't be taken at this start, as with a fault of the
            // decoder that a later version repairs.
            let planted = snowglob_flake::switch("SNOWGLOB_PLANT_OPEN_FAILS").is_ok_and(|n| n == cell.name);
            let r = if planted { Ok(Err("planted".into())) } else { catch_unwind(AssertUnwindSafe(|| newest(cell, recs, pages, seen))) };
            if let Err(e) = r.unwrap_or_else(|_| Err("the machine crashed".into())) {
                lock(&failed).push((cell.sid, e));
            }
        })?;
        drop(work);
        for (sid, why) in failed.into_inner().unwrap() {
            let c = &cells[&sid].0;
            info.failed.push(format!("session {}: {why}", c.name));
            // Its file is stored up to `ck_lsn`, and the log holds the rest from there: it must still be there when this session opens
            // (a_session_that_fails_to_open_keeps_what_completes_its_file). Its last record would let the log go that the newest image needs.
            damaged.insert(c.name.clone(), Damaged { sid, at: c.ck_lsn.load(Relaxed), why });
            if !hub.cfg.accept_loss {
                cells.remove(&sid).iter().for_each(|c| _ = let_go(&c.0));
            }
        }
        let mut given_up = vec![];
        if hub.cfg.accept_loss {
            given_up.extend(damaged.into_values().map(|d| d.sid));
        } else {
            *lock(&hub.damaged) = damaged;
        }
        let cells: Vec<_> = cells.into_values().map(|c| c.0).collect();
        if hub.cfg.durability == Durability::Off {
            return Ok((cells, None));
        }
        // No position is used twice.
        let (from, pos) = if log.any { (log.end, log.known.max(top)) } else { (top, top) };
        let w = Wal::open_after(dir, from, pos, hub.cfg.segment_bytes)?;
        let mut e = Enc(vec![rec::VERSION]);
        e.s(ENGINE).s(state());
        // Nobody waits for it: what comes later is never durable before it, and on a full disk the server has to answer as well.
        w.append(&e.0);
        if !given_up.is_empty() {
            // From now on this is all there is. The log may still tell how one began of which nothing is left.
            for sid in given_up.into_iter().filter(|sid| cells.iter().all(|c| c.sid != *sid)) {
                let mut e = Enc(vec![rec::DELETE]);
                e.u(sid);
                w.append(&e.0);
            }
            let l: Vec<_> = cells.iter().map(|c| (c.sid, &*c.name, c.ck_lsn.load(Relaxed))).filter(|c| c.2 > 0).collect();
            w.append(&roll_of(&l));
        }
        let (ckpt, frozen) = mpsc::channel();
        let files = Files {
            dir: dir.into(),
            wal: w,
            segment_bytes: hub.cfg.segment_bytes,
            ckpt: Mutex::new(ckpt),
            frozen: Mutex::new(Some(frozen)),
            gone: Mutex::new(gone.into_values().collect()),
            lost: Mutex::default(),
            lost_max: hub.cfg.lost_max,
            order: RwLock::default(),
        };
        Ok((cells, Some(Arc::new(files))))
    }
}
fn hash_record(h: &mut Context, lsn: u64, b: &[u8]) {
    h.update(&lsn.to_le_bytes());
    h.update(&(b.len() as u64).to_le_bytes());
    h.update(b);
}

/// Refuse a log that is not ours, by what it says itself, before anything is changed.
fn foreign_record(layout: &mut Option<String>, b: &[u8]) -> io::Result<()> {
    // How the machines behind it are laid out. Versions until December 2026 didn't say, and a log that has gone on for long lost the
    // segment that did. The wall that always stands is the template of each session, which names its layout too.
    if b[0] == rec::VERSION {
        let mut d = Dec(&b[1..]);
        *layout = d.s().and_then(|_| d.s()).filter(|l| l != state());
    } else if let Some(l) = layout.as_ref() {
        return Err(invalid(format!(
            "the log was written as {l}, but this version reads {} here. Nothing was changed. Go on with the version that wrote it, \
             or start this one with another data directory",
            state()
        )));
    }
    Ok(())
}
type ById = HashMap<u64, Arc<Template>>;
type Head = (String, u64, String, u64, u64, Limits, String, Option<Arc<Access>>);
/// What a session's file says first: engine, position, name, template, when it was made, limits, key, access.
fn session_head(hub: &Hub, d: &mut Dec) -> Option<Head> {
    Some((d.s()?, d.u()?, d.s()?, d.u()?, d.u()?, Limits::decode(d)?, d.s()?, Access::decode(d, hub.cfg.outbound.as_deref())?))
}
fn load_session(hub: &Hub, p: &Path, sid: u64, gen: u64, by_id: &ById, seen: &Seen) -> io::Result<(Arc<Cell>, Pages)> {
    // `read_cold`, not `load`: the pages stay on the disk until somebody looks at them, whatever the
    // file's size. At a start every session is read back, and holding all their pages in memory at once
    // is what made a restart lose the sharing between copies. A session is decoded against its template,
    // so what did not change is the template's pages, shared with every copy; only what changed is read in.
    // The pages are its key's: one read later counts on it, as all of them did when the whole file was read
    // (`the_pages_of_a_session_read_back_are_counted_on_its_key`). The key is in the head, which comes first.
    let mut first = None;
    let (file, meta, mut pages) = ImageFile::read_cold(p, |meta| {
        let mut d = Dec(meta);
        let h = session_head(hub, &mut d);
        let number = h.as_ref().map_or(0, |h| hub.number(&h.6));
        first = Some((h, meta.len() - d.0.len()));
        number
    })?;
    // `read_cold` always asks.
    let (head, at) = first.unwrap_or((None, 0));
    let d = Dec(&meta[at..]);
    let (engine, lsn, name, tid, created, limits, owner, access) = head.ok_or_else(|| invalid("damaged header"))?;
    if engine != state() {
        return Err(invalid(format!("written as {engine}, this version reads {} here", state())));
    }
    let t = by_id.get(&tid).ok_or_else(|| invalid("its template is missing"))?;
    let number = hub.number(&owner);
    let _counted = count_on(number);
    // What this file names is shared with every other file of its key read at this start that names it, so that copies keep
    // across the restart the pages they shared while running (issue #176). Before the machine is decoded and before
    // its pager is made of the pages, so that both hold the same frames.
    file.compare(&mut pages, |p| share_pages(p, seen, number));
    // A page shared with another file is read from that one: a failure there is the host's, too, and says nothing of this file.
    #[cfg(feature = "native")]
    let failed = || crate::image::failed_reads();
    #[cfg(not(feature = "native"))]
    let failed = || 0;
    let before = failed();
    // A page that the disk doesn't give now ends the decoder: that is the host's error, as when `load` could not read the file, and
    // the start is refused with the file left alone. Taken for damage, the file was put aside as `.bad` (disk::each, ReadFails 72 1).
    // SAFETY: the template's private machine has no guest CPUs and the decoded core has not run.
    let decoded = catch_unwind(AssertUnwindSafe(|| unsafe { Core::decode(t.vm(), d.0, &mut Whose { from: &mut pages, number }) }));
    let core = match decoded {
        Err(_) if file.unread() || failed() != before => return Err(io::Error::from_raw_os_error(libc::EIO)),
        // It is put aside: what others share with it is read from their own files.
        Err(why) => {
            file.leave();
            std::panic::resume_unwind(why)
        }
        Ok(None) => {
            file.leave();
            return Err(invalid("damaged machine state"));
        }
        Ok(Some(core)) => core,
    };
    let mut cell = Cell::new(sid, name, t.clone(), true, core, limits);
    let c = Arc::get_mut(&mut cell).unwrap();
    (c.created_ns, c.access, c.number) = (created, access, number);
    c.share = Arc::new(hub.share_of(&owner, Some(t), limits.stored_mib));
    c.share.set(file.len());
    c.ck = Mutex::new(CkState {
        pager: Pager::from_pages(&pages),
        file: Some(file),
        gen,
        spoilt: false,
        last: vec![],
        over: false,
        made: None,
    });
    if hub.cfg.durability == Durability::Delta {
        count(c, &lock(&c.core), &mut lock(&c.ck));
    }
    c.ck_lsn = AtomicU64::new(lsn);
    c.last_lsn = AtomicU64::new(lsn);
    c.first_lsn = lsn;
    Ok((cell, pages))
}
/// The file of a session that isn't wanted after all: pages that others took from it are read from their own files, or it would stay
/// open, and on the disk, for them.
fn let_go(cell: &Cell) -> Option<PathBuf> {
    let f = lock(&cell.ck).file.take()?;
    f.leave();
    Some(f.path)
}
/// What a machine that was just read holds. Among the pages read are some that it has no more.
fn count(cell: &Cell, core: &Core, ck: &mut CkState) {
    // SAFETY: callers hold a decoded or locked core between turns; the template's private machine has no guest CPUs.
    let r = ck.pager.encode_if(
        |pages, _| {
            cell.share.set(pages as u64 * PAGE);
            Ok(())
        },
        |o, s| unsafe { core.encode(cell.template.vm(), o, s) },
    );
    ck.last = r.map(Records::commit).unwrap_or_default();
    // It has a state that was stored since it was made, which may have been acknowledged: it must never go back behind that.
    ck.made = None;
}
/// The last image in the log is the machine.
fn newest(cell: &Cell, recs: &[Vec<u8>], pages: &mut Pages, seen: &Seen) -> Result<(), String> {
    if recs.is_empty() {
        return Ok(());
    }
    let mut image = None;
    // Which pages the log gives anew: only those are shared here, the rest was shared when the file was read.
    let had: HashMap<u64, u32> = pages.0.iter().map(|(id, f)| (*id, f.index())).collect();
    for r in recs {
        let mut d = Dec(&r[1..]);
        d.u();
        d.u();
        image = absorb(d.0, pages).map(<[u8]>::to_vec).or(image);
    }
    for (id, f) in pages.0.iter_mut() {
        if had.get(id) != Some(&f.index()) {
            *f = seen.share(f.clone(), cell.number);
        }
    }
    if let Some(m) = image {
        let mut core = lock(&cell.core);
        // Counted on its key, as what `load_session` reads (what_the_log_gives_back_is_counted_on_the_key).
        let _counted = count_on(cell.number);
        let mut whose = Whose { from: pages, number: cell.number };
        // SAFETY: the template's private machine has no guest CPUs and the decoded replacement has not run.
        *core = unsafe { Core::decode(cell.template.vm(), &m, &mut whose) }.ok_or("damaged page log")?;
        let mut ck = lock(&cell.ck);
        ck.pager = Pager::from_pages(pages);
        count(cell, &core, &mut ck);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    // Direct storage calls below use scripted fakes with no guest CPUs, and hold the core lock between turns.
    use snowglob_storage::contract::Order;
    use snowglob_storage::fake;
    #[cfg(feature = "native")]
    fn cell_for_storage(hub: &Hub, t: &Arc<Template>, owner: &str) -> Arc<Cell> {
        let number = hub.number(owner);
        let mut cell = {
            let _counted = count_on(number);
            let (core, files) = Hub::clone_template(t, &[], crate::util::unix_ns(), Some(crate::util::random()), None);
            files.unwrap();
            let mut cell = Cell::new(
                u64::from_le_bytes(crate::util::random()) >> 1,
                "a".into(),
                t.clone(),
                false,
                core,
                Limits::default().under(hub.cfg.limits),
            );
            Arc::get_mut(&mut cell).unwrap().number = number;
            cell
        };
        // `Hub::create` drops its counting guard before returning. This cell is not published, so the pause snapshot cannot hold it.
        Arc::get_mut(&mut cell).unwrap().share = Arc::new(hub.share_of(owner, Some(t), 0));
        cell
    }
    /// The start of the log goes only after the list of what is stored elsewhere: without both nobody would notice a session that is lost.
    #[test]
    fn the_log_is_not_cut_before_the_list_is_stored() {
        for works in [false, true] {
            let wal = Arc::new(fake::Log::new(works, true, true));
            let files = Files {
                dir: PathBuf::new(),
                wal: wal.clone(),
                segment_bytes: 1,
                ckpt: Mutex::new(mpsc::channel().0),
                frozen: Mutex::default(),
                gone: Mutex::default(),
                order: RwLock::default(),
                lost: Mutex::default(),
                lost_max: 1,
            };
            files.cut(5, 9);
            assert_eq!(wal.cut(), if works { 5 } else { 0 }, "the list was stored: {works}");
        }
    }
    /// The roll may not wait for room (everybody needs the locks it holds). Without room it isn't placed, and nothing is cut: the cut
    /// needs its position. With room it is placed, and the cut comes only once it is stored. A review's question (27 December 2026).
    #[test]
    fn without_room_the_roll_waits_and_nothing_is_cut() {
        for full in [true, false] {
            let wal = Arc::new(fake::Log::new(true, !full, true));
            let files = Files {
                dir: PathBuf::new(),
                wal: wal.clone(),
                segment_bytes: 1,
                ckpt: Mutex::new(mpsc::channel().0),
                frozen: Mutex::default(),
                gone: Mutex::default(),
                order: RwLock::default(),
                lost: Mutex::default(),
                lost_max: 1,
            };
            let lsn = files.place_roll(b"roll");
            assert_eq!((lsn, wal.records().len()), if full { (0, 0) } else { (1, 1) });
            files.cut(5, lsn);
            assert_eq!(wal.cut(), if full { 0 } else { 5 }, "room: {}", !full);
        }
    }
    /// How much at most had to become durable before another key's record while `sessions` sessions of one key write faster than the
    /// disk, how long its slowest acknowledgement took, and how many MiB they wrote. On a disk of 100 MB/s besides the real one, which is
    /// the host's and shared with other tests.
    fn another_key_waits(sessions: usize) -> (u64, std::time::Duration, u64) {
        use crate::vm::{fake::Fake, Slot};
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
        use std::time::{Duration, Instant};
        let dir = std::env::temp_dir().join(format!("snowglob-key-share-{}-{sessions}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = |name: &str, key: &str| hub.create(Some(name), &t, &[], Limits::default(), None, false, key).map_err(|e| e.1).unwrap().0;
        let wal = snowglob_storage::wal::Wal::open(&dir, 0, 64 << 20).unwrap();
        // The disk: 10 ms for each MiB that became durable, about 100 MB/s.
        let (w2, seen) = (wal.clone(), Arc::new(AtomicU64::new(0)));
        wal.set_hook(move || {
            let now = w2.durable();
            let before = seen.swap(now, SeqCst);
            std::thread::sleep(Duration::from_micros(now.saturating_sub(before) * 10_000 / (1 << 20)));
        });
        let files = Arc::new(Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 64 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        });
        let over = Arc::new(AtomicBool::new(false));
        let floods: Vec<_> = (0..sessions)
            .map(|i| {
                let (c, files, over) = (cell(&format!("flood{i}"), "k"), files.clone(), over.clone());
                std::thread::spawn(move || {
                    let mut n = 0u64;
                    while !over.load(SeqCst) {
                        files.append(&c, &vec![3u8; 1 << 20]);
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        let other = cell("other", "j");
        let (mut ahead, mut slowest) = (0, Duration::ZERO);
        for _ in 0..30 {
            let t = Instant::now();
            let lsn = files.append(&other, b"small");
            // Read after the record was placed: what was durable before it may have become so meanwhile, and a thread put off between
            // the two would count a batch that was never ahead of it. So this may count less than was ahead, but never more.
            ahead = ahead.max(lsn.saturating_sub(wal.durable()));
            assert!(files.commit(lsn));
            slowest = slowest.max(t.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        over.store(true, SeqCst);
        let flooded: u64 = floods.into_iter().map(|f| f.join().unwrap()).sum();
        wal.stop();
        std::fs::remove_dir_all(&dir).unwrap();
        (ahead, slowest, flooded)
    }
    /// One key's share of the log's buffer is one, however many sessions it has: ten sessions of one key that write faster than the
    /// disk hold up another key's acknowledgements no more than one would. Review 3's finding on the share per session (29 December 2026).
    /// Counted in bytes, not time, as the log's own test of floods is (wal.rs, FLOOD_AHEAD): what may be ahead of another key's record is
    /// one key's share (8 MiB) and one of its records, and a batch of as much that the disk writes at the moment, whatever the disk does.
    /// Timed against one session on the same disk, the test failed on runners whose disk stalled: 0.8 to 1.1 s for ten sessions against
    /// about 0.5 s allowed, with nothing wrong (issue 316, 1 January 2027). A share for each session lets ten of them fill the buffer.
    #[test]
    fn many_sessions_of_one_key_hold_up_another_key_no_more_than_one() {
        // A key's share and one record, twice, and 1 MiB for the framing of the records: 19 MiB. Here 9 MiB and less were counted, with
        // a share for each session 40 MiB and more (1 January 2027).
        const ONE_TURN: u64 = 2 * ((8 << 20) + (1 << 20)) + (1 << 20);
        let (ahead, slowest, flooded) = another_key_waits(10);
        println!(
            "the other key's slowest acknowledgement: {slowest:?}, after {} KiB ahead of it, while ten sessions of one key flooded {flooded} MiB",
            ahead >> 10
        );
        assert!(flooded > 100, "the control: it flooded, {flooded} MiB");
        assert!(ahead <= ONE_TURN, "another key waited for {} KiB ahead of it, {slowest:?}", ahead >> 10);
    }
    /// The control of the test above: with a share for each session (PK_SHAREOFSESSION=1), the sessions of one key together hold up
    /// another key, and it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_share_for_each_session_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_SHAREOFSESSION", "1");
            }
            let test = "keep::tests::many_sessions_of_one_key_hold_up_another_key_no_more_than_one";
            let out = c.args(["--exact", "--nocapture", test]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            let said = text.lines().find(|l| l.contains("slowest acknowledgement")).unwrap_or("no measurement").to_string();
            ((out.status.success() && text.contains("1 passed"), text.contains("another key waited")), said)
        };
        let (without, with) = (run(false), run(true));
        assert_eq!(without.0, (true, false), "without the fault: {}", without.1);
        assert_eq!(with.0, (false, true), "with it: {}", with.1);
    }
    /// A checkpoint is frozen and written later. A page that was replaced meanwhile has a new number in its file, while a state in the log
    /// may still name the old one. So the file counts only once the log is there up to the newest state: otherwise a crash leaves the
    /// state in between as the last one, one of its pages is nowhere, and the session is lost with all that was ever acknowledged.
    #[test]
    fn a_checkpoint_counts_only_with_the_log_that_goes_with_it() {
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-late-checkpoint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "").map_err(|e| e.1).unwrap().0;
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        let state = |first: u8, second: u8| {
            let mut core = lock(&cell.core);
            core.s.vm.place("/f", &[[first; 4096], [second; 4096]].concat()).unwrap();
            unsafe { files.mark(&cell, &core, 0) }
        };
        state(1, 1);
        let (frozen, at) = (unsafe { lock(&cell.core).freeze() }, wal.end());
        // This one is acknowledged, the next one isn't.
        let told = state(1, 2);
        assert!(files.commit(told));
        state(3, 2);
        files.write_checkpoint(&cell, &frozen, at, false).unwrap();
        // The host goes down, and the server starts again.
        let (_, _, mut pages) = ImageFile::load(&session_file(&dir, cell.sid, 1)).unwrap();
        let recs: Vec<_> = wal.records().iter().filter(|r| r.0 > at && r.0 <= wal.durable()).map(|r| r.1.clone()).collect();
        newest(&cell, &recs, &mut pages, &Seen::default()).expect("the session is lost");
        let is = lock(&cell.core).s.vm.read_file("/f", 1 << 20).unwrap();
        assert!([1, 3].contains(&is[0]) && is[4096] == 2, "{} {}", is[0], is[4096]);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A session read back at a start through `load_session` is whole and right, also with the pages
    /// kept on the disk (`ImageFile::read_cold`, not `ImageFile::load`). Before, every page of every
    /// session came into memory at once during recovery, and a restart lost the sharing between copies
    /// (1.9 GiB running against 9.6 GiB after it for eight calls with one copy each; 350 copies could not
    /// start). The scripted guest reads every page during decode, so that the pages stay on the disk is
    /// proven at the storage level (`image::tests::read_cold_keeps_pages_on_the_disk`); this test proves
    /// the reading path itself.
    #[test]
    #[cfg(feature = "native")]
    fn a_session_read_back_through_the_cold_path_is_whole() {
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-cold-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "").map_err(|e| e.1).unwrap().0;
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        {
            let mut core = lock(&cell.core);
            core.s.vm.place("/f", &[[7u8; 4096], [8u8; 4096]].concat()).unwrap();
            unsafe { files.mark(&cell, &core, 0) };
        }
        let frozen = unsafe { lock(&cell.core).freeze() };
        files.write_checkpoint(&cell, &frozen, wal.end(), false).unwrap();
        // The host goes down, and the server starts again: the session is read back by `load_session`.
        let by_id = [(t.id, t.clone())].into_iter().collect();
        let (read, pages) = load_session(&hub, &session_file(&dir, cell.sid, 1), cell.sid, 1, &by_id, &Seen::default()).unwrap();
        assert!(!pages.0.is_empty(), "the control: there are pages");
        assert_eq!(lock(&read.core).s.vm.read_file("/f", 1 << 20).unwrap(), [[7u8; 4096], [8u8; 4096]].concat());
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Two sessions whose files name the same pages come back from a start sharing one frame per page, as copies
    /// do while they run: a restart must not multiply the pages (issue #176). Before pages were shared by their
    /// contents, each read gave every page a frame of its own, and the server's memory grew with the number of
    /// copies. The end-to-end proof, with the server's own count of its frames, is `copies_share_their_pages_after_a_restart`.
    #[test]
    #[cfg(feature = "native")]
    fn sessions_read_back_share_their_pages() {
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-shared-sessions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        // Two sessions with the same files, each stored in a file of its own, as two copies of one machine are.
        let data: Vec<u8> = (0..64).flat_map(|i| [i as u8 + 1; 4096]).collect();
        let mut sids = vec![];
        for name in ["a", "b"] {
            let cell = hub.create(Some(name), &t, &[], Limits::default(), None, false, "shared").map_err(|e| e.1).unwrap().0;
            {
                let mut core = lock(&cell.core);
                core.s.vm.place("/f", &data).unwrap();
                unsafe { files.mark(&cell, &core, 0) };
            }
            let frozen = unsafe { lock(&cell.core).freeze() };
            files.write_checkpoint(&cell, &frozen, wal.end(), false).unwrap();
            sids.push(cell.sid);
        }
        // The host goes down, and the server starts again: both are read back, and the pages they name are shared.
        let by_id = [(t.id, t.clone())].into_iter().collect();
        let seen = Seen::default();
        let (ra, pa) = load_session(&hub, &session_file(&dir, sids[0], 1), sids[0], 1, &by_id, &seen).unwrap();
        let (rb, pb) = load_session(&hub, &session_file(&dir, sids[1], 1), sids[1], 1, &by_id, &seen).unwrap();
        assert!(!pa.0.is_empty(), "the control: there are pages");
        assert_eq!(pa.0.len(), pb.0.len());
        for (id, f) in &pa.0 {
            assert_eq!(pb.0[id].index(), f.index(), "page {id} came back as two frames");
        }
        for cell in [&ra, &rb] {
            assert_eq!(lock(&cell.core).s.vm.read_file("/f", 1 << 20).unwrap(), data, "a session read back without its data");
        }
        // What is shared stays each one's own: a write through one frame copies it, and the other keeps its contents.
        let id = *pa.0.keys().next().unwrap();
        let mut mine = pb.0[&id].clone();
        let other = pa.0[&id].clone();
        assert_eq!(mine.index(), other.index(), "the control: the pages are one frame");
        let was = unsafe { other.bytes() }[0];
        unsafe { mine.make_mut()[0] ^= 0xff };
        assert_eq!(unsafe { other.bytes() }[0], was, "a write to a shared page changed the other session's page");
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Two machines that have nothing to do with each other, "a" of the first key and "b" of the second, as a start reads them back: both
    /// have 64 pages that are looked at, "/w", and one that isn't; "a" has 256 more that nobody looks at.
    #[cfg(feature = "native")]
    struct TwoReadBack {
        hub: Arc<Hub>,
        files: Files,
        wal: Arc<fake::Log>,
        sids: Vec<u64>,
        cells: Vec<Arc<Cell>>,
    }
    #[cfg(feature = "native")]
    impl TwoReadBack {
        fn new(name: &str, keys: [&str; 2]) -> TwoReadBack {
            let mut two = TwoReadBack::stored(name, keys, &Self::looked_at());
            let seen = Seen::default();
            two.cells = (0..2).map(|n| two.read(n, 1, &seen).unwrap()).collect();
            two
        }
        /// Both are stored, and none was read back yet. `b_has`: what "b" has in "/w".
        fn stored(name: &str, keys: [&str; 2], b_has: &[u8]) -> TwoReadBack {
            use crate::vm::{fake::Fake, Slot};
            let dir = std::env::temp_dir().join(format!("snowglob-two-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
            let auth = crate::auth::Auth::open(None, "local", none).unwrap();
            let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
            unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
            // Numbers that no other test of this process counts on: the first ones are everybody's.
            static FROM: AtomicU64 = AtomicU64::new(0);
            let from = 2000 + 10 * FROM.fetch_add(1, Relaxed);
            (0..from).for_each(|i| _ = hub.number(&format!("another-{i}")));
            let t = hub.template("default").map_err(|e| e.1).unwrap();
            let wal = Arc::new(fake::Log::default());
            let files = Files {
                dir: dir.clone(),
                wal: wal.clone(),
                segment_bytes: 1 << 20,
                ckpt: Mutex::new(mpsc::channel().0),
                frozen: Mutex::default(),
                gone: Mutex::default(),
                order: RwLock::default(),
                lost: Mutex::default(),
                lost_max: 1,
            };
            let (w, mut sids) = (Self::looked_at(), vec![]);
            for (n, name) in ["a", "b"].into_iter().enumerate() {
                let mut cell = hub.create(Some(name), &t, &[], Limits::default(), None, false, keys[n]).map_err(|e| e.1).unwrap().0;
                hub.cells.write().unwrap().clear();
                Arc::get_mut(&mut cell).unwrap().share = Arc::new(hub.share_of(keys[n], Some(&t), 0));
                {
                    let mut core = lock(&cell.core);
                    core.s.vm.place("/unread", &Self::unread()[..if n == 0 { 257 * 4096 } else { 4096 }]).unwrap();
                    core.s.vm.place("/w", if n == 0 { &w } else { b_has }).unwrap();
                    unsafe { files.mark(&cell, &core, 0) };
                }
                let frozen = unsafe { lock(&cell.core).freeze() };
                files.write_checkpoint(&cell, &frozen, wal.end(), false).unwrap();
                sids.push(cell.sid);
            }
            TwoReadBack { hub, files, wal, sids, cells: vec![] }
        }
        fn file(&self, n: usize, gen: u64) -> PathBuf {
            session_file(&self.files.dir, self.sids[n], gen)
        }
        fn by_id(&self) -> ById {
            let t = self.hub.template("default").map_err(|e| e.1).unwrap();
            [(t.id, t)].into_iter().collect()
        }
        fn read(&self, n: usize, gen: u64, seen: &Seen) -> io::Result<Arc<Cell>> {
            load_session(&self.hub, &self.file(n, gen), self.sids[n], gen, &self.by_id(), seen).map(|r| r.0)
        }
        fn unread() -> Vec<u8> {
            (0..257u32).flat_map(|i| [&i.to_le_bytes()[..], &[7; 4092]].concat()).collect()
        }
        fn looked_at() -> Vec<u8> {
            (0..64u8).flat_map(|i| [i + 100; 4096]).collect()
        }
        /// Open files here: without a name, and with one.
        fn open(&self) -> (usize, usize) {
            let links = std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter_map(|f| std::fs::read_link(f.path()).ok());
            let ours: Vec<PathBuf> = links.filter(|l| l.starts_with(&self.files.dir)).collect();
            let gone = ours.iter().filter(|l| l.to_string_lossy().ends_with(" (deleted)")).count();
            (gone, ours.len() - gone)
        }
        fn store(&self, cell: &Cell) {
            unsafe { self.files.mark(cell, &lock(&cell.core), 0) };
            let frozen = unsafe { lock(&cell.core).freeze() };
            self.files.write_checkpoint(cell, &frozen, self.wal.end(), false).unwrap();
        }
        fn delete(&mut self, n: usize) {
            let cell = self.cells.remove(n);
            self.files.erase(&cell);
        }
        fn is_whole(&self, cell: &Cell) {
            let vm = &lock(&cell.core).s.vm;
            assert_eq!(vm.read_file("/w", 1 << 20).unwrap(), Self::looked_at());
            assert!(vm.read_file("/unread", 2 << 20).unwrap()[..4096] == Self::unread()[..4096]);
        }
    }
    #[cfg(feature = "native")]
    impl Drop for TwoReadBack {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.files.dir);
        }
    }
    /// A session that is deleted after a start gives back its disk at once, although another one, which does nothing, has a page that was
    /// read from its file and that nobody has looked at. The page moved to the other one's file, for the same key as for two. Before, the
    /// deleted file stayed open and counted for as long as the other session lived. Found by a review of the sharing at a start.
    #[test]
    #[cfg(feature = "native")]
    fn a_session_deleted_after_a_start_gives_back_its_disk() {
        for (name, keys) in [("disk-one", ["one", "one"]), ("disk-two", ["first", "second"])] {
            for first in [0, 1] {
                let mut two = TwoReadBack::new(&format!("{name}-{first}"), keys);
                let account = two.hub.account(keys[first]).unwrap();
                let other = two.cells[1 - first].clone();
                two.delete(first);
                let left = if keys[0] == keys[1] { other.share.own() } else { 0 };
                assert_eq!((two.open(), account.used()), ((0, 1), left), "{name}: {first} was deleted and is still on the disk");
                two.is_whole(&other);
            }
        }
    }
    /// The same after the one whose file had the page has stored again: it is in the new file, and the page goes back there.
    #[test]
    #[cfg(feature = "native")]
    fn a_page_goes_back_to_a_session_that_stored_again() {
        let mut two = TwoReadBack::new("back", ["one", "one"]);
        let account = two.hub.account("one").unwrap();
        for _ in 0..3 {
            two.store(&two.cells[0]);
            assert_eq!(two.open(), (0, 2), "a replaced file is still open");
        }
        two.delete(1);
        assert_eq!((two.open(), account.used()), ((0, 1), two.cells[0].share.own()), "the deleted file is still on the disk");
        two.is_whole(&two.cells[0]);
    }
    /// Sessions of two keys have a page each of what both hold: it counts on its own key for both, and one that deletes its session has
    /// nothing any more. Before, it counted on the key that was read first, also once that had nothing.
    #[test]
    #[cfg(feature = "native")]
    fn pages_read_at_a_start_count_on_their_own_key() {
        let held = |two: &TwoReadBack, n: usize| snowglob_flake::held(two.cells[n].number).1;
        let mut two = TwoReadBack::new("keys", ["first", "second"]);
        let (a, b) = (held(&two, 0), held(&two, 1));
        assert!(a >= 64 && b >= 64, "both hold 64 pages in memory, and {a} and {b} are counted");
        let number = two.cells[0].number;
        two.delete(0);
        assert_eq!(snowglob_flake::held(number).1, 0, "a key without a session holds pages");
        assert_eq!(held(&two, 0), b, "the other key");
        // The control: one key holds them once.
        let two = TwoReadBack::new("keys-one", ["one", "one"]);
        assert!(held(&two, 0) < a + b, "nothing is shared");
    }
    /// The disk fails between the comparison of two files' pages and the use of them: the second session's page is read from the first
    /// one's file, so its own, which is whole, isn't taken for damaged and put aside. Before, it was.
    #[test]
    #[cfg(feature = "native")]
    fn a_shared_page_that_cannot_be_read_is_no_damage_of_the_other_file() {
        // What "b" looks at is what nobody has looked at yet in "a".
        let two = TwoReadBack::stored("fails", ["one", "one"], &TwoReadBack::unread()[..4096]);
        let mut seen = Seen::default();
        let _a = two.read(0, 1, &seen).unwrap();
        let p = two.file(0, 1);
        seen.compared = Some(Box::new(move || {
            let f = std::fs::File::options().write(true).open(&p).unwrap();
            let n = f.metadata().unwrap().len();
            std::os::unix::fs::FileExt::write_all_at(&f, &vec![0x5a; n as usize], 0).unwrap();
        }));
        let read = catch_unwind(AssertUnwindSafe(|| two.read(1, 1, &seen)));
        let e = read.expect("taken for a fault of the decoder, and the file for damaged").err().expect("the control: nothing failed");
        assert!(wal::from_host(&e), "taken for damage: {e}");
        assert!(ImageFile::load(&two.file(1, 1)).is_ok(), "the control: the file is whole");
    }
    /// An older file of a session beside its newer one, as a server leaves it that is killed between the two, is removed at the start and
    /// not kept open by what the newer one has in common with it.
    #[test]
    #[cfg(feature = "native")]
    fn an_older_file_of_a_session_is_closed_at_a_start() {
        let mut two = TwoReadBack::new("older", ["one", "one"]);
        let old = std::fs::read(two.file(0, 1)).unwrap();
        two.store(&two.cells[0]);
        two.cells.clear();
        std::fs::write(two.file(0, 1), old).unwrap();
        assert_eq!(two.open(), (0, 0));
        let (mut info, mut by_id) = (Recovered::default(), two.by_id());
        let (cells, _keep) = Files::recover(&two.hub, &two.files.dir, &mut by_id, &mut info, &Seen::default()).unwrap();
        assert!(cells.len() == 2 && !two.file(0, 1).exists() && two.file(0, 2).exists(), "the control: an older file was removed");
        assert_eq!(two.open().0, 0, "the older file is still open");
        cells.iter().for_each(|c| two.is_whole(c));
    }

    /// What a checkpoint does to the pages that a session left in its file at the last start: one that fails leaves them where they are,
    /// with the file; one that is stored takes them over, and the old file is closed. Pages that only a copy still has are in no other
    /// file: it stays open for them, counted on the key, also when the session is deleted, until the copy gives them up.
    #[test]
    #[cfg(feature = "native")]
    fn a_replaced_file_is_closed_or_counted() {
        use crate::vm::{fake::Fake, Slot};
        use snowglob_flake::Frame;
        let dir = std::env::temp_dir().join(format!("snowglob-replaced-file-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        // Stored with its key, as a durable session of a server with a data directory is, but never published in `hub.cells`.
        let cell = cell_for_storage(&hub, &t, "replaced");
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        let place = |cell: &Cell, first: u8| {
            let mut core = lock(&cell.core);
            let data: Vec<u8> = (0..64).flat_map(|i| [if i == 0 { first } else { i + 1 }; 4096]).collect();
            core.s.vm.place("/unread", &data).unwrap();
            unsafe { files.mark(cell, &core, 0) };
        };
        let store = |cell: &Cell| {
            let frozen = unsafe { lock(&cell.core).freeze() };
            files.write_checkpoint(cell, &frozen, wal.end(), false)
        };
        place(&cell, 1);
        store(&cell).unwrap();
        let by_id = [(t.id, t.clone())].into_iter().collect();
        let (read, pages) = load_session(&hub, &session_file(&dir, cell.sid, 1), cell.sid, 1, &by_id, &Seen::default()).unwrap();
        drop(cell);
        // Open files without a name, and with one.
        let open = || {
            let links = std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter_map(|f| std::fs::read_link(f.path()).ok());
            let ours: Vec<PathBuf> = links.filter(|l| l.starts_with(&dir)).collect();
            let gone = ours.iter().filter(|l| l.to_string_lossy().ends_with(" (deleted)")).count();
            (gone, ours.len() - gone)
        };
        let byte = |f: &Frame| {
            let mut b = [0; 4096];
            assert!(f.peek(&mut b), "a page cannot be read");
            b[0]
        };
        // What a copy shares with it: all pages as they are now.
        let mut copy: Vec<Frame> = pages.0.into_values().collect();
        copy.sort_by_key(&byte);
        let right = |copy: &[Frame]| copy.iter().zip(1..).all(|(f, i)| byte(f) == i);
        assert!(copy.len() == 64 && copy.iter().all(Frame::seems_cold) && right(&copy), "the control: pages on the disk");
        assert_eq!(open(), (0, 1));
        let key = hub.account("replaced").unwrap();
        // Something new to store, and the planted fault: the disk refuses the file once.
        unsafe { files.mark(&read, &lock(&read.core), 0) };
        let tmp = dir.join(files::unfinished(read.sid));
        std::fs::create_dir(&tmp).unwrap();
        assert!(store(&read).is_err(), "the control: the checkpoint failed");
        std::fs::remove_dir(&tmp).unwrap();
        assert!(open() == (0, 1) && session_file(&dir, read.sid, 1).exists() && right(&copy), "a checkpoint that failed");
        unsafe { files.mark(&read, &lock(&read.core), 0) };
        store(&read).unwrap();
        assert_eq!(open(), (0, 1), "the replaced file is open");
        assert!(copy.iter().all(Frame::seems_cold) && right(&copy), "the pages are in the new file");
        // The session changes the first page; the copy has the one from before, which no newer file has.
        let old = std::fs::metadata(session_file(&dir, read.sid, 2)).unwrap().len();
        place(&read, 99);
        store(&read).unwrap();
        assert_eq!(open(), (1, 0), "a page of the copy is only in the old file: that one keeps all, and the new one none");
        assert_eq!(key.used(), read.share.own() + old, "a file without a name that is still on the disk counts on the key");
        assert!(right(&copy), "the copy's pages");
        for more in 0..5 {
            place(&read, 100 + more);
            store(&read).unwrap();
            assert_eq!((open(), key.used()), ((1, 0), read.share.own() + old), "another file stays for the same copy");
        }
        let first = copy.remove(0);
        drop(first);
        place(&read, 98);
        store(&read).unwrap();
        assert_eq!((open(), key.used()), ((0, 1), read.share.own()), "without that page the next checkpoint takes the others over");
        // Deleted: the copy has the only references to its file.
        let old = std::fs::metadata(session_file(&dir, read.sid, 9)).unwrap().len();
        files.erase(&read);
        assert_eq!((open(), key.used()), ((1, 0), old), "the file of a deleted session");
        drop(read);
        assert!(copy.iter().zip(2..).all(|(f, i)| byte(f) == i), "the copy's pages after the original is deleted");
        assert_eq!(key.used(), old);
        drop(copy);
        assert_eq!((open(), key.used()), ((0, 0), 0));
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The pages of a session read back at a start are its key's, as they were before the restart, also when they stay on the disk
    /// until somebody looks: a page read later counts on the key, so that its limit holds after a start, and the limit of the whole
    /// process doesn't refuse it as a page of an image. Found by a review of the cold reading (31 December 2026): they counted on nobody.
    #[test]
    #[cfg(feature = "native")]
    fn the_pages_of_a_session_read_back_are_counted_on_its_key() {
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-counted-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        // A number that no other test in this process gives a key: counts are of the whole process.
        (0..4000).for_each(|i| _ = hub.number(&format!("filler-{i}")));
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        // Stored with its key, as a durable session of a server with a data directory is, but never published in `hub.cells`.
        let cell = cell_for_storage(&hub, &t, "restored");
        assert!(cell.number > 4000, "{}", cell.number);
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        let many = 64;
        {
            let mut core = lock(&cell.core);
            let data: Vec<u8> = (0..many).flat_map(|i| [i as u8 + 1; 4096]).collect();
            core.s.vm.place("/f", &data).unwrap();
            unsafe { files.mark(&cell, &core, 0) };
        }
        let frozen = unsafe { lock(&cell.core).freeze() };
        files.write_checkpoint(&cell, &frozen, wal.end(), false).unwrap();
        let by_id = [(t.id, t.clone())].into_iter().collect();
        let before = snowglob_flake::held(cell.number).1;
        let (read, _pages) = load_session(&hub, &session_file(&dir, cell.sid, 1), cell.sid, 1, &by_id, &Seen::default()).unwrap();
        // The scripted guest has read every page by now.
        let after = snowglob_flake::held(cell.number).1;
        assert_eq!(read.number, cell.number);
        assert!(after >= before + many, "of {many} pages read back, {} are counted on the key", after.saturating_sub(before));
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// A session whose key waits for its share of the log holds no lock that others wait for. The thread for checkpoints, which is one
    /// for all keys, and whoever takes memory back look at `cell.ck`: while it was held across `my_turn` they waited, up to `PATIENCE`,
    /// for the disk to take the flood of another key.
    #[test]
    fn who_waits_for_its_share_holds_up_no_checkpoint() {
        use crate::vm::{fake::Fake, Slot};
        use std::sync::atomic::AtomicBool;
        let dir = std::env::temp_dir().join(format!("snowglob-turn-ck-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "flood").map_err(|e| e.1).unwrap().0;
        let w = Wal::open(&dir, 0, 64 << 20).unwrap();
        // A slow disk, once the flood is placed: 1.5 s for each write.
        let slow = Arc::new(AtomicBool::new(false));
        let s2 = slow.clone();
        w.set_hook(move || {
            if s2.load(SeqCst) {
                std::thread::sleep(Duration::from_millis(1500));
            }
        });
        let files = Arc::new(Files {
            dir: dir.clone(),
            wal: w.clone(),
            segment_bytes: 64 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        });
        slow.store(true, SeqCst);
        // The disk is busy with a write: what comes now waits behind it.
        w.append(&[rec::OVER]);
        std::thread::sleep(Duration::from_millis(100));
        // More than its share of the key's records are not durable yet.
        for _ in 0..10 {
            let b = vec![rec::OVER; 1 << 20];
            let lsn = w.append(&b);
            w.placed(share_of(&cell), lsn, b.len() as u64);
        }
        let image = {
            let (files, cell) = (files.clone(), cell.clone());
            std::thread::spawn(move || {
                let core = lock(&cell.core);
                files.log_image(&cell, &core)
            })
        };
        std::thread::sleep(Duration::from_millis(200));
        let t0 = Instant::now();
        files.holding(&cell, &mut |_| {});
        let waited = t0.elapsed();
        slow.store(false, SeqCst);
        image.join().unwrap();
        w.stop();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(waited < Duration::from_millis(500), "a look at the session's pages waited {waited:?} while it waited for its share");
    }
    /// What a start reads from the log for a machine is counted on the key of the machine, as what it reads from its file is
    /// (`load_session`): else, after a crash, a key could hold more memory than its limit, and nobody would be blamed for it.
    #[test]
    fn what_the_log_gives_back_is_counted_on_the_key() {
        use crate::vm::{fake::Fake, Slot};
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        // A number that no other test in this process gives a key: counts are of the whole process.
        (0..3000).for_each(|i| _ = hub.number(&format!("filler-{i}")));
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "owner").map_err(|e| e.1).unwrap().0;
        assert!(cell.number > 3000, "{}", cell.number);
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: PathBuf::new(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 1,
        };
        let many = 64;
        {
            let mut core = lock(&cell.core);
            let data: Vec<u8> = (0..many).flat_map(|i| [i as u8 + 1; 4096]).collect();
            core.s.vm.place("/f", &data).unwrap();
            assert!(files.commit(unsafe { files.mark(&cell, &core, 0) }));
        }
        // The server starts again, without a file of the session: all of it is in the log.
        let before = snowglob_flake::held(cell.number).1;
        let recs: Vec<_> = wal.records().iter().map(|r| r.1.clone()).collect();
        let mut pages = Pages::default();
        newest(&cell, &recs, &mut pages, &Seen::default()).expect("the session is lost");
        let after = snowglob_flake::held(cell.number).1;
        assert!(after >= many, "of {many} pages read back, {after} are counted on the key, {before} were before");
    }
    /// A session that a start read back from the log has states that were acknowledged. If a store fails later, there is no state left
    /// that can be named, and the next one may be beyond the share: the one the session was made with must not take its place, or a
    /// crash would show a session without all it was told is stored.
    #[test]
    fn a_session_read_back_never_goes_back_to_how_it_was_made() {
        use crate::vm::{fake::Fake, Slot};
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let mut cell = Cell::new(1, "a".into(), t.clone(), true, Hub::clone_template(&t, &[], 1, Some([1; 32]), None).0, Limits::default());
        let c = Arc::get_mut(&mut cell).unwrap();
        c.share = Arc::new(crate::share::Share::new(None, true, 0, 1));
        let made = crate::session::Made { env: vec![], wall: 1, seed: Some([1; 32]) };
        lock(&c.ck).made = Some(made.clone());
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: PathBuf::new(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 9,
        };
        let read_back = || {
            let recs: Vec<_> = wal.records().iter().filter(|r| r.1[0] == rec::IMAGE).map(|r| r.1.clone()).collect();
            newest(&cell, &recs, &mut Pages::default(), &Seen::default()).expect("the session is lost");
        };
        lock(&cell.core).s.vm.place("/told", b"told").unwrap();
        assert!(files.commit(unsafe { files.mark(&cell, &lock(&cell.core), 0) }));
        // As `recover` does: made by the record of its making, then given its newest state.
        lock(&cell.ck).made = Some(made);
        read_back();
        // As after a checkpoint that failed.
        lock(&cell.ck).last.clear();
        lock(&cell.ck).pager.forget();
        let much: Vec<u8> = (0..512).flat_map(|i| [(i % 255) as u8 + 1; 4096]).collect();
        lock(&cell.core).s.vm.place("/much", &much).unwrap();
        unsafe { files.mark(&cell, &lock(&cell.core), 0) };
        read_back();
        assert_eq!(lock(&cell.core).s.vm.read_file("/told", 9).as_deref(), Ok(&b"told"[..]), "it was acknowledged");
    }
    /// A checkpoint that fails (a full disk) makes the pager forget its numbers. If the next one stores an older frozen state, its file
    /// has new numbers, while the newest state in the log, which was acknowledged, names the old ones: those pages are in no file and in
    /// no record behind it, and the session can't be opened. Found by tests/disk/each.rs (NoSpace 549 3 and 149 3, kept pages, 28 December 2026).
    /// An image that could not be logged (its encoder panicked) leaves the pager the same way, and is asked here too.
    #[test]
    fn a_failed_checkpoint_does_not_lose_the_newest_state() {
        use crate::vm::{fake::Fake, Slot};
        for fails in ["nothing", "the checkpoint", "an image"] {
            let dir = std::env::temp_dir().join(format!("snowglob-failed-checkpoint-{}-{}", std::process::id(), fails.len()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
            let auth = crate::auth::Auth::open(None, "local", none).unwrap();
            let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
            unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
            let t = hub.template("default").map_err(|e| e.1).unwrap();
            let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "").map_err(|e| e.1).unwrap().0;
            let wal = Arc::new(fake::Log::default());
            let files = Files {
                dir: dir.clone(),
                wal: wal.clone(),
                segment_bytes: 1 << 20,
                ckpt: Mutex::new(mpsc::channel().0),
                frozen: Mutex::default(),
                gone: Mutex::default(),
                order: RwLock::default(),
                lost: Mutex::default(),
                lost_max: 1,
            };
            let state = |first: u8, second: u8| {
                let mut core = lock(&cell.core);
                core.s.vm.place("/f", &[[first; 4096], [second; 4096]].concat()).unwrap();
                unsafe { files.mark(&cell, &core, 0) }
            };
            state(1, 1);
            let (frozen, at) = (unsafe { lock(&cell.core).freeze() }, wal.end());
            // Acknowledged: its first page is the one of the frozen state, the second one is new.
            let told = state(1, 2);
            assert!(files.commit(told));
            if fails == "the checkpoint" {
                // The planted fault: the disk refuses the file of the checkpoint once.
                let tmp = dir.join(files::unfinished(cell.sid));
                std::fs::create_dir(&tmp).unwrap();
                assert!(files.write_checkpoint(&cell, &frozen, at, false).is_err(), "the control: the checkpoint failed");
                std::fs::remove_dir(&tmp).unwrap();
            }
            if fails == "an image" {
                // The planted fault: the encoder of the machine panics, the state after `told` is never logged nor acknowledged.
                let bad = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let mut core = lock(&cell.core);
                    core.s.vm.place("/work/poison-encode", b"x").unwrap();
                    unsafe { files.mark(&cell, &core, 0) }
                }));
                assert!(bad.is_err(), "the control: the image was not logged");
                assert_eq!(cell.last_lsn.load(Relaxed), told, "nobody got a position for it");
            }
            // Whether the frozen state is stored or refused, what was acknowledged must be there after a crash.
            let stored = files.write_checkpoint(&cell, &frozen, at, false).is_ok() && session_file(&dir, cell.sid, 1).exists();
            let (from, mut pages) = if stored {
                let (_, _, pages) = ImageFile::load(&session_file(&dir, cell.sid, 1)).unwrap();
                (at, pages)
            } else {
                (0, Pages::default())
            };
            let recs: Vec<_> = wal.records().iter().filter(|r| r.0 > from && r.0 <= wal.durable()).map(|r| r.1.clone()).collect();
            newest(&cell, &recs, &mut pages, &Seen::default()).unwrap_or_else(|e| panic!("{fails} failed before; stored: {stored}: {e}"));
            let is = lock(&cell.core).s.vm.read_file("/f", 1 << 20).unwrap();
            assert_eq!((is[0], is[4096]), (1, 2), "{fails} failed before");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
    /// A state over the record limit is refused with a position that says so (`OVER`), also where no state stands before it: after a
    /// checkpoint that failed, and when the state the session was made with, which it falls back to, is itself over the limit (a copy
    /// of a fork point near it). With #261's fallback both panicked ("there is a state before it"): the machine crashed, and without a
    /// history its session ended.
    #[test]
    fn a_state_over_the_record_limit_is_refused_without_a_state_before() {
        use crate::vm::{fake::Fake, Slot};
        for case in ["a failed checkpoint", "a made state over the limit"] {
            let dir = std::env::temp_dir().join(format!("snowglob-over-limit-{}-{}", std::process::id(), case.len()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
            let auth = crate::auth::Auth::open(None, "local", none).unwrap();
            let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
            let mut vm = Fake::that_keeps_pages();
            if case == "a made state over the limit" {
                crate::vm::Vm::place(&mut vm, &"y".repeat(wal::MAX_RECORD), b"").unwrap();
            }
            unsafe { hub.add_template(Template::from_vm("default", Box::new(vm), vec![], "/")) }.unwrap();
            let t = hub.template("default").map_err(|e| e.1).unwrap();
            let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "").map_err(|e| e.1).unwrap().0;
            let wal = Arc::new(fake::Log::default());
            let files = Files {
                dir: dir.clone(),
                wal: wal.clone(),
                segment_bytes: 1 << 20,
                ckpt: Mutex::new(mpsc::channel().0),
                frozen: Mutex::default(),
                gone: Mutex::default(),
                order: RwLock::default(),
                lost: Mutex::default(),
                lost_max: 16,
            };
            if case == "a failed checkpoint" {
                let told = {
                    let mut core = lock(&cell.core);
                    core.s.vm.place("/f", &[1; 4096]).unwrap();
                    unsafe { files.mark(&cell, &core, 0) }
                };
                assert!(files.commit(told));
                // The planted fault: the disk refuses the file of a checkpoint once, and the pages of the state before have no numbers.
                let tmp = dir.join(files::unfinished(cell.sid));
                std::fs::create_dir(&tmp).unwrap();
                let (frozen, at) = (unsafe { lock(&cell.core).freeze() }, wal.end());
                assert!(files.write_checkpoint(&cell, &frozen, at, false).is_err(), "the control: the checkpoint failed");
                std::fs::remove_dir(&tmp).unwrap();
                assert!(lock(&cell.ck).made.is_none());
            } else {
                lock(&cell.ck).made = Some(crate::session::Made { env: vec![], wall: 1, seed: Some([1; 32]) });
            }
            lock(&cell.core).s.vm.place(&"x".repeat(wal::MAX_RECORD), b"").unwrap();
            let lsn = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| unsafe { files.mark(&cell, &lock(&cell.core), 0) }));
            std::fs::remove_dir_all(dir).unwrap();
            let lsn = lsn.unwrap_or_else(|_| panic!("{case}: the state over the limit crashed the machine"));
            assert!(files.lost(lsn), "{case}: a state over the limit was given a position");
            assert!(cell.share.why().is_some_and(|w| w.contains("MiB")), "{case}: nobody is told why");
        }
    }
    /// A machine whose state grew too large for a file without being marked: its checkpoint is refused before the pager changes, so the
    /// state stored before keeps the numbers of its pages. Then the checkpoint after the refused marks writes that state again (`again`),
    /// and the log can be cut. Had the pager forgotten them, every later checkpoint failed ("its last stored state is only in the log"),
    /// and the log was held from there for as long as the machine stayed that large.
    #[test]
    fn a_checkpoint_too_large_for_a_file_leaves_the_state_before() {
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-large-checkpoint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
        let auth = crate::auth::Auth::open(None, "local", none).unwrap();
        let hub = Hub::open(Default::default(), auth, Box::new(Slot::plain), Box::new(Fake::that_keeps_pages())).unwrap();
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::that_keeps_pages()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let cell = hub.create(Some("a"), &t, &[], Limits::default(), None, false, "").map_err(|e| e.1).unwrap().0;
        let wal = Arc::new(fake::Log::default());
        let files = Files {
            dir: dir.clone(),
            wal: wal.clone(),
            segment_bytes: 1 << 20,
            ckpt: Mutex::new(mpsc::channel().0),
            frozen: Mutex::default(),
            gone: Mutex::default(),
            order: RwLock::default(),
            lost: Mutex::default(),
            lost_max: 16,
        };
        let told = {
            let mut core = lock(&cell.core);
            core.s.vm.place("/f", &[1; 4096]).unwrap();
            unsafe { files.mark(&cell, &core, 0) }
        };
        assert!(files.commit(told));
        // It grows beyond what a record holds, and nobody has asked for its state yet.
        lock(&cell.core).s.vm.place(&"x".repeat(wal::MAX_RECORD), b"").unwrap();
        let (frozen, at) = (unsafe { lock(&cell.core).freeze() }, wal.end());
        let refused = files.write_checkpoint(&cell, &frozen, at, false);
        assert!(refused.is_err(), "a file that could not be read back was written");
        drop(frozen);
        // Its next state is refused in the log too; whoever asked hears so.
        let lost = unsafe { files.mark(&cell, &lock(&cell.core), 0) };
        assert!(files.lost(lost), "a state too large was given a position");
        let (frozen, at) = (unsafe { lock(&cell.core).freeze() }, wal.end());
        let again = files.write_checkpoint(&cell, &frozen, at, false).map_err(|e| e.to_string());
        let stored = session_file(&dir, cell.sid, 1);
        let meta = snowglob_storage::image::meta(&stored);
        std::fs::remove_dir_all(dir).unwrap();
        assert_eq!(again, Ok(()), "after {refused:?}, the state stored before can't be written");
        assert!(meta.is_some(), "no file of the state stored before");
    }
    /// A copy of a fork point near the record limit gets a head of its own, which can be longer than its parent's (network policies, a name).
    /// If the state it is made with is over the limit by that, nothing of it could ever be stored, and it would hold the log for as long as it
    /// exists. So the fork is refused, and nothing of it is there, now or after a start. With a head that fits, the same fork point gives a
    /// copy whose state is stored and read back.
    #[test]
    fn a_copy_whose_first_state_is_over_the_record_limit_is_not_made() {
        use crate::session::{Carried, Snap};
        use crate::vm::{fake::Fake, Slot};
        let dir = std::env::temp_dir().join(format!("snowglob-copy-limit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let open = |dir: &Path| {
            let none = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 9, max_keys: 0 };
            let auth = crate::auth::Auth::open(None, "local", none).unwrap();
            let cfg = crate::hub::Cfg { data: Some(dir.into()), ..Default::default() };
            Hub::open(cfg, auth, Box::new(Slot::plain), Box::new(Fake::default())).unwrap()
        };
        let hub = open(&dir);
        unsafe { hub.add_template(Template::from_vm("default", Box::new(Fake::default()), vec![], "/")) }.unwrap();
        let t = hub.template("default").map_err(|e| e.1).unwrap();
        let parent = hub.create(Some("parent"), &t, &[], Limits::default(), None, true, "").map_err(|e| e.1).unwrap().0;
        let keep = hub.keep().unwrap();
        // The name of a file is in the metadata: the parent and its fork point fit with 300 KiB to spare.
        let lsn = {
            let mut core = lock(&parent.core);
            core.s.vm.place(&"x".repeat(wal::MAX_RECORD - (300 << 10)), b"").unwrap();
            unsafe { keep.mark(&parent, &core, 0) }
        };
        assert!(keep.commit(lsn), "the control: the parent is stored");
        let fork = |names: &[&str], access| {
            let state = unsafe { lock(&parent.core).s.dup() };
            let s = Snap { state, carried: Carried::default(), lsn, had_kib: 0 };
            hub.fork(&parent, s, names.iter().map(|n| n.to_string()).collect(), false, Limits::default(), access, "")
        };
        // As much as the broker takes is 1 MiB.
        let mut e = Enc::default();
        e.u(1).s(&"p".repeat(600 << 10)).u(0).s("");
        let access = Access::decode(&mut Dec(&e.0), None).unwrap();
        let over = fork(&["over", "too"], access).map(|(cells, _)| {
            let c = &cells[0].cell;
            keep.commit(unsafe { keep.mark(c, &lock(&c.core), 0) })
        });
        match over {
            Ok(stored) => panic!("a copy was made that has no state in the store; its next state is stored: {stored}"),
            Err((code, why)) => assert!(code == 507 && why.contains("256 MiB"), "{code} {why}"),
        }
        assert!(hub.cell("over").is_none() && hub.cell("too").is_none(), "a copy that was refused is listed");
        let (cells, lsn) = fork(&["fits"], None).map_err(|e| e.1).unwrap();
        assert!(keep.commit(lsn));
        for f in &cells {
            assert!(keep.commit(unsafe { keep.mark(&f.cell, &lock(&f.cell.core), 0) }), "a copy that fits is not stored");
        }
        drop((cells, parent, t));
        hub.shutdown();
        // Threads of the first hub hold its lock until the process ends, so the next one gets what it stored in another place.
        let moved = dir.with_extension("moved");
        let _ = std::fs::remove_dir_all(&moved);
        std::fs::rename(&dir, &moved).unwrap();
        std::fs::remove_file(moved.join("lock")).unwrap();
        let hub = open(&moved);
        let mut names: Vec<_> = hub.cells.read().unwrap().keys().cloned().collect();
        names.sort();
        let whole = hub.cell("fits").is_some_and(|c| lock(&c.core).s.vm.usage().files == 1);
        hub.shutdown();
        // A checkpoint may still be on its way.
        let until = Instant::now() + Duration::from_secs(10);
        while let Err(e) = std::fs::remove_dir_all(&moved) {
            assert!(Instant::now() < until, "{}: {e}", moved.display());
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(names, ["fits", "parent"]);
        assert!(whole, "the copy came back without its state");
    }
}
