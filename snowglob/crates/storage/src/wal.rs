//! Append-only log with group commit, and the record framing it shares with checkpoint files.
//!
//! A record is `len: u32, crc32c: u32, body`. The checksum also covers the record's position, so
//! stale bytes from an earlier use of a block can never be mistaken for a record. Appending only
//! touches memory; one thread writes and syncs, which lets worker threads run without any
//! file-system access. Positions in the log ("LSNs") are byte offsets that never restart.
//!
//! A write or a flush that fails is not tried again on the same file: the kernel forgets what it could not write, and a second
//! flush would report success (PostgreSQL's fsync problem of 2018). The same bytes go to a new segment that starts where the
//! durable part ends, again and again until that works. Nothing is acknowledged meanwhile.
//!
//! Every batch begins with a MARK that repeats its position. It is written only after everything before it is durable. So a start
//! that finds one behind damage knows that acknowledged records are missing, and not just the end of a batch that a crash cut off.
//!
//! Behind the last batch there is no mark. So its end is noted in a second file when the log has been quiet for a
//! moment, at a stop, and after the first batch of every file, together with where the log begins.
//! What was acknowledged in the last half second before a crash is all that can still be lost by a disk without anybody noticing.
//!
//! What a start reads may be in the page cache and not on the disk: the server was killed before the flush, or the flush had failed.
//! So the last batch is written again (`settle`) before anything is built on it.
use snowglob_glint::say;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::shared::{crc32c, lock};

pub const HEADER: usize = 8;
pub const MAX_RECORD: usize = 256 << 20;
pub fn too_large(len: usize) -> bool {
    len > MAX_RECORD && snowglob_flake::switch("PK_NORECORDLIMIT").is_err()
}
/// A record that may be given a position: `unframe` reads it back. Asked in every build, before any lock of the log is taken: a longer
/// record would end the log at the next start, with everything acknowledged after it. Callers refuse what is too long first (`keep.rs`
/// for the state of a machine, through the path of a full share), so this is a fault of the caller, and the panic ends only its work.
fn readable(body: &[u8]) {
    assert!(!body.is_empty() && body[0] != MARK, "a record that nobody would ever read");
    assert!(!too_large(body.len()), "a record of {} bytes, which could not be read back: at most {MAX_RECORD}", body.len());
}
/// Records with this first byte are the log's own; `scan` keeps them to itself.
/// No kind of record in `session::rec`, or the reader would drop those with the marks.
const MARK: u8 = 255;
const MARK_LEN: usize = HEADER + 25;
/// `from`: where the log ended before, if it goes on elsewhere; otherwise `pos`. Nobody who can write into records knows `id`.
fn mark(pos: u64, id: u64, from: u64) -> Vec<u8> {
    let mut b = vec![];
    frame(&mut b, pos, &[&[MARK][..], &pos.to_le_bytes(), &id.to_le_bytes(), &from.to_le_bytes()].concat());
    b
}
/// The first place of a mark of `id` in `b`, which lies at `pos`, and what it says.
fn find_mark(b: &[u8], pos: u64, id: u64) -> Option<(u64, u64)> {
    // Mostly there is nothing but zeros.
    let used = b.chunks(4096).rposition(|c| c.iter().fold(0, |a, x| a | x) != 0).map_or(0, |n| b.len().min((n + 1) * 4096));
    let len = ((MARK_LEN - HEADER) as u32).to_le_bytes();
    (0..used.saturating_sub(MARK_LEN - 1)).filter(|i| b[*i..].starts_with(&len) && b[i + HEADER] == MARK).find_map(|i| {
        let body = unframe(&b[i..], pos + i as u64)?;
        let n = |at: usize| u64::from_le_bytes(body[at..at + 8].try_into().unwrap());
        (n(1) == pos + i as u64 && n(9) == id).then(|| (n(1), n(17)))
    })
}
#[cfg(test)]
thread_local! {
    /// For the tests of `new_segment`: the step that fails, on this thread only, as the disk or the host may let it.
    static PLANT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}
/// A step that a test makes fail (`PLANT`); outside the tests it never does.
fn planted(_step: u8) -> io::Result<()> {
    #[cfg(test)]
    if PLANT.with(|p| p.get()) == _step {
        return Err(io::Error::other("planted"));
    }
    Ok(())
}
/// What is in a file that should have a few bytes: not more than two blocks of it, whatever its size.
fn short(p: &Path) -> io::Result<Vec<u8>> {
    let mut b = vec![];
    File::open(p)?.take(8192).read_to_end(&mut b)?;
    Ok(b)
}
const ID_NAME: &str = "wal-id";
/// Drawn once for each directory. `None`: it has none yet. One that is damaged is refused and left alone: with a new number, segments
/// of another log or a hole would pass as this log's. It is written whole or not at all (`write_atomic`).
fn read_id(dir: &Path) -> io::Result<Option<u64>> {
    match short(&dir.join(ID_NAME)) {
        Ok(b) => match <[u8; 8]>::try_from(b.as_slice()) {
            Ok(b) => Ok(Some(u64::from_le_bytes(b))),
            // The control of a test (PK_WALID=damaged): one that is damaged is taken for none, and a new one drawn, as before.
            Err(_) if snowglob_flake::switch("PK_WALID").is_ok_and(|v| v == "damaged") => Ok(None),
            Err(_) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{} is damaged: {} bytes, where it has 8. Nothing was changed. It names this log, so that a hole in it is noticed: \
                     restore the directory from a copy",
                    dir.join(ID_NAME).display(),
                    b.len()
                ),
            )),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        // Without it holes would go unnoticed.
        Err(e) => Err(cannot_read(&dir.join(ID_NAME), &e)),
    }
}
fn witness(id: u64, pos: u64, first: u64) -> [u8; 28] {
    let mut b = [0; 28];
    for (i, n) in [id, pos, first].into_iter().enumerate() {
        b[i * 8..][..8].copy_from_slice(&n.to_le_bytes());
    }
    let crc = crc32c(0, &b[..24]);
    b[24..].copy_from_slice(&crc.to_le_bytes());
    b
}
/// The log was durable at least up to the first, and began at the second or before. 0 and the highest number: nobody can say.
fn read_end(dir: &Path, id: Option<u64>) -> io::Result<(u64, u64)> {
    let p = dir.join(END_NAME);
    let b = match short(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => vec![],
        Err(e) => return Err(cannot_read(&p, &e)),
    };
    let one = |b: &[u8]| {
        let n = |i| Some(u64::from_le_bytes(b.get(i..i + 8)?.try_into().ok()?));
        let (pos, first) = (n(8)?, n(16)?);
        (b.get(..28)? == witness(id?, pos, first)).then_some((pos, first))
    };
    // Both only grow.
    Ok(b.chunks(4096).filter_map(one).reduce(|a, b| (a.0.max(b.0), a.1.max(b.1))).unwrap_or((0, u64::MAX)))
}
/// Whether the disk or the host said this, and not we after we had read something damaged. It may be over at the next try, so nothing
/// may be put aside or left out for it.
pub fn from_host(e: &io::Error) -> bool {
    e.raw_os_error().is_some()
}
pub fn cannot_read(p: &Path, e: &io::Error) -> io::Error {
    let m = format!(
        "cannot read {}: {e}. Nothing was changed. Try again; if it stays like this, restore the directory from a copy, or go on without \
         what cannot be read: save a copy and start once with --accept-loss",
        p.display()
    );
    io::Error::new(e.kind(), m)
}
/// So long do those who wait for the disk wait for one that fails. A slow one is no failing one.
pub const PATIENCE: Duration = Duration::from_secs(5);
/// How much waits in memory at most.
const BUFFER: usize = 64 << 20;
/// How much of what one key placed may wait in memory before it waits for its own to be durable, at most half of what may wait at all
/// (`Wal::share`). Others' acknowledgements wait for no more of its records than this, one image of it that was begun, and the batch the disk writes at the moment.
const SHARE: u64 = 8 << 20;

/// The keys of which one session places at the moment.
#[derive(Default)]
pub struct Turns {
    busy: Mutex<std::collections::HashSet<u64>>,
    free: std::sync::Condvar,
}
/// A key's turn to place records; it ends when this is dropped.
#[must_use = "the turn ends when this is dropped: keep it until the records are placed"]
pub struct Turn(Option<(Arc<Turns>, u64)>);
impl Drop for Turn {
    fn drop(&mut self) {
        if let Some((t, who)) = self.0.take() {
            lock(&t.busy).remove(&who);
            t.free.notify_all();
        }
    }
}
/// Room on the disk that is kept for deletions, for the day when it is full: as much as may wait in memory, and on a small disk less.
const RESERVE: (u64, u64) = (4 << 20, BUFFER as u64);
const RESERVE_NAME: &str = "wal-reserve";
/// Free and all bytes of the disk of `dir`, for those who may not use what is kept for root.
fn room(dir: &Path) -> Option<(u64, u64)> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: plain system call, all zeroes is valid for the result.
    let v = unsafe {
        let mut v: libc::statvfs = std::mem::zeroed();
        (libc::statvfs(p.as_ptr(), &mut v) == 0).then_some(v)?
    };
    Some((v.f_bavail * v.f_frsize, v.f_blocks * v.f_frsize))
}
/// How much has to be free before new work begins: a twentieth, and at most 256 MiB. One command can write more than was left,
/// and the checkpoints that let the log be cut need room too.
fn low_water(all: u64) -> u64 {
    (all / 20).min(256 << 20)
}
/// The second witness: how far the log was durable, noted elsewhere once nothing has been written for a moment. A mark proves only what
/// stands before it. Two places in turn, each with `id`, position and checksum.
const END_NAME: &str = "wal-end";
const PAUSE: Duration = Duration::from_millis(500);

pub fn frame(out: &mut Vec<u8>, pos: u64, body: &[u8]) {
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc32c(crc32c(0, &pos.to_le_bytes()), body).to_le_bytes());
    out.extend_from_slice(body);
}
/// The record at the start of `b`, which lies at `pos`. `None` at a torn or missing record.
pub fn unframe(b: &[u8], pos: u64) -> Option<&[u8]> {
    let len = u32::from_le_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let crc = u32::from_le_bytes(b.get(4..8)?.try_into().ok()?);
    if len == 0 || len > MAX_RECORD {
        return None;
    }
    let body = b.get(HEADER..HEADER + len)?;
    (crc32c(crc32c(0, &pos.to_le_bytes()), body) == crc).then_some(body)
}
pub fn sync_dir(p: &Path) -> io::Result<()> {
    File::open(p)?.sync_all()
}
pub fn create_private(p: &Path) -> io::Result<File> {
    OpenOptions::new().read(true).write(true).create(true).truncate(true).mode(0o600).open(p)
}
/// Replace `p` atomically and durably.
pub fn write_atomic(p: &Path, data: &[u8]) -> io::Result<()> {
    let tmp = p.with_extension("tmp");
    let write = || {
        let f = create_private(&tmp)?;
        f.write_all_at(data, 0)?;
        f.sync_all()?;
        fs::rename(&tmp, p)?;
        sync_dir(p.parent().unwrap_or(Path::new(".")))
    };
    write().map_err(|e: io::Error| {
        let _ = fs::remove_file(&tmp);
        io::Error::new(e.kind(), format!("cannot write {}: {e}", p.display()))
    })
}

#[derive(Default)]
struct State {
    buf: Vec<u8>,
    end: u64,
    /// Where the log ended before, for the first mark.
    from: Option<u64>,
    /// Someone waits for everything up to here.
    want: u64,
    stop: bool,
    /// And has, with everything that was to be written.
    stopped: bool,
    /// The server ends: nobody waits for room any more.
    ending: bool,
}
/// What the rest of the server needs from a log; `scan` and `Wal::open` start one. Any store that
/// orders records, says when they are durable and forgets those covered by checkpoints will do.
/// How a record is placed is `crate::contract::Place` (take, wait_for_room, place), and what it waits for `crate::contract::Order`.
pub trait Log: for<'a> crate::contract::Place<(), &'a [u8]> {
    fn end(&self) -> u64;
    /// Checkpoints cover everything up to `lsn`.
    fn retire(&self, lsn: u64);
    /// Whether that would drop anything.
    fn drops(&self, lsn: u64) -> bool;
    /// Why nothing but deletions may be written: what is left was set aside for them.
    fn full(&self) -> Option<String>;
    /// The server is about to end: `append` never waits any more.
    fn ending(&self);
    /// No more than about so many bytes wait in memory for the disk, at most `BUFFER`, and the batch that is being written beside them:
    /// about twice as many, and the largest record. What a server behind a front is given is its part of the host, and what waits is in
    /// it too.
    fn hold_at_most(&self, _bytes: usize) {}
    /// Before `who` (a key: the server passes its number) places records: it waits while another of its own places, and while too much
    /// of what it placed is not durable yet. Its turn ends when the answer is dropped, after its records are placed.
    fn my_turn(&self, _who: u64) -> Turn {
        Turn(None)
    }
    /// `who` placed `bytes` that are durable at `end`.
    fn placed(&self, _who: u64, _end: u64, _bytes: u64) {}
    fn stop(&self);
}
impl Log for Wal {
    fn full(&self) -> Option<String> {
        Wal::full(self)
    }
    fn end(&self) -> u64 {
        Wal::end(self)
    }
    fn retire(&self, lsn: u64) {
        Wal::retire(self, lsn)
    }
    fn drops(&self, lsn: u64) -> bool {
        lock(&self.segs).keys().nth(1).is_some_and(|next| *next <= lsn)
    }
    fn ending(&self) {
        lock(&self.st).ending = true;
        self.done.notify_all();
    }
    fn hold_at_most(&self, bytes: usize) {
        Wal::hold_at_most(self, bytes)
    }
    fn my_turn(&self, who: u64) -> Turn {
        // The control of a test (PK_ONEBUFFER=1): one buffer for all, without a share for each, as before.
        if snowglob_flake::switch("PK_ONEBUFFER").is_ok() {
            return Turn(None);
        }
        // One of a key at a time: otherwise each of its sessions could pass the look below at once, and together place the whole buffer.
        let mut busy = lock(&self.turns.busy);
        while busy.contains(&who) {
            busy = self.turns.free.wait(busy).unwrap_or_else(|e| e.into_inner());
        }
        busy.insert(who);
        drop(busy);
        let turn = Turn(Some((self.turns.clone(), who)));
        if let Some((end, bytes)) = lock(&self.owners).get(&who).copied() {
            if bytes > self.share() && self.durable() < end && !lock(&self.st).ending {
                // A disk that fails says so to whoever waits for its acknowledgement; here only the flood waits.
                let _ = self.commit(end);
            }
        }
        turn
    }
    fn placed(&self, who: u64, end: u64, bytes: u64) {
        let durable = self.durable();
        let mut o = lock(&self.owners);
        let e = o.entry(who).or_insert((0, 0));
        *e = (end, if e.0 <= durable { bytes } else { e.1.saturating_add(bytes) });
        // Those that are all durable are forgotten, now and then.
        if o.len() > 4096 {
            o.retain(|_, (end, _)| *end > durable);
        }
    }
    fn stop(&self) {
        Wal::stop(self)
    }
}
impl crate::contract::Place<(), &[u8]> for Wal {
    fn take(&self, _: crate::contract::Room, _: (), body: &[u8]) -> u64 {
        readable(body);
        self.put(lock(&self.st), body)
    }
    fn make_room(&self) {
        drop(self.with_room())
    }
    fn has_room(&self) -> bool {
        let g = lock(&self.st);
        g.buf.len() <= self.most() || g.ending
    }
    /// Under one lock: nobody fills the room between the two.
    fn place(&self, _: (), body: &[u8]) -> u64 {
        Wal::append(self, body)
    }
}
impl crate::contract::Order for Wal {
    fn request(&self, lsn: u64) {
        Wal::request(self, lsn)
    }
    fn commit(&self, lsn: u64) -> bool {
        Wal::commit(self, lsn)
    }
    fn durable(&self) -> u64 {
        Wal::durable(self)
    }
    fn on_durable(&self, f: Box<dyn Fn() + Send>) {
        Wal::set_hook(self, f)
    }
    fn trouble(&self) -> Option<String> {
        Wal::trouble(self)
    }
}

pub struct Wal {
    dir: PathBuf,
    /// The same, open: when there are no descriptors left, it must still be possible to take a file back.
    open_dir: File,
    seg_bytes: u64,
    id: u64,
    st: Mutex<State>,
    /// What may wait in memory, `BUFFER` at most: see `Log::hold_at_most`.
    most: AtomicUsize,
    work: Condvar,
    done: Condvar,
    durable: AtomicU64,
    /// Writing fails since then, and why.
    failing: Mutex<Option<(Instant, String)>>,
    /// The same as a flag, for those who look often.
    failed: AtomicBool,
    /// The reserve is not there: used, or there was no room for it.
    tight: AtomicBool,
    /// There is little room, and so no new work.
    low: AtomicBool,
    /// Segment start positions and their files.
    segs: Mutex<BTreeMap<u64, PathBuf>>,
    /// The log doesn't need what is before this position.
    given_up: AtomicU64,
    /// The file of the witness was made, and its directory not synced since: whatever it holds may be gone after a crash.
    dir_owed: AtomicBool,
    /// What the second witness says, see `END_NAME`.
    noted: AtomicU64,
    /// Which of its two places is next.
    second: Mutex<bool>,
    pub syncs: AtomicU64,
    pub sync_ns: AtomicU64,
    /// Called after `durable` moves, for consumers that cannot block here.
    hook: Mutex<Option<Box<dyn Fn() + Send>>>,
    /// For each key that placed records lately: where the last one becomes durable, and how many bytes of it may not be yet.
    owners: Mutex<std::collections::HashMap<u64, (u64, u64)>>,
    turns: Arc<Turns>,
}

/// The name of the segment that begins at `start`: `wal-` and 16 hexadecimal digits, the only spelling ever written.
pub fn segment_name(start: u64) -> String {
    format!("wal-{start:016x}")
}
/// Where a segment begins, if `n` is one we write: exactly as `segment_name` spells it. Another spelling of the same number is a file
/// we never wrote, and takes the place of none of ours (rule 4; a review's finding at 8a92016).
pub fn segment_of(n: &str) -> Option<u64> {
    let start = u64::from_str_radix(n.strip_prefix("wal-")?, 16).ok()?;
    (segment_name(start) == n).then_some(start)
}
fn segments(dir: &Path) -> io::Result<BTreeMap<u64, PathBuf>> {
    let mut m = BTreeMap::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if let Some(s) = p.file_name().and_then(|n| n.to_str()).and_then(segment_of) {
            m.insert(s, p);
        }
    }
    Ok(m)
}

/// What is in a log.
#[derive(Default)]
pub struct Found {
    /// The intact records with the positions where they end.
    pub recs: Vec<(u64, Vec<u8>)>,
    /// Where the readable part ends. What a crash cut off behind it was never acknowledged.
    pub end: u64,
    /// Everything up to here was acknowledged. Beyond `end`: the disk has lost some of it.
    pub known: u64,
    /// Whether there is a log at all.
    pub any: bool,
    /// So many bytes behind `end` are neither empty nor readable.
    pub cut: u64,
    /// It is certain that nothing is missing up to here: the last mark or the second witness says so.
    pub proven: u64,
    /// The log begins here, and it is known that it began earlier: the disk has lost a file. `end` tells nothing then.
    pub headless: Option<(u64, u64)>,
    /// The last batch: its file, where it is in there, and its bytes. All before it is on the disk.
    last: Option<(PathBuf, u64, Vec<u8>)>,
}
pub fn read(dir: &Path) -> io::Result<Found> {
    let mut recs = Vec::new();
    let mut l = read_inner(dir, |end, b| recs.push((end, b.to_vec())))?;
    l.recs = recs;
    Ok(l)
}

pub fn read_with(dir: &Path, mut f: impl FnMut(u64, &[u8])) -> io::Result<Found> {
    if snowglob_flake::switch("PK_WALWHOLE").is_ok() {
        let mut l = read(dir)?;
        for (end, b) in &l.recs {
            f(*end, b);
        }
        l.recs = Vec::new();
        return Ok(l);
    }
    static READS: AtomicUsize = AtomicUsize::new(0);
    let changed = snowglob_flake::switch("PK_WALCHANGE").is_ok() && READS.fetch_add(1, Relaxed) > 0;
    read_inner(dir, |end, b| {
        if changed && b.len() > 4096 {
            let mut b = b.to_vec();
            *b.last_mut().unwrap() ^= 1;
            f(end, &b);
        } else {
            f(end, b);
        }
    })
}

fn read_inner(dir: &Path, mut f: impl FnMut(u64, &[u8])) -> io::Result<Found> {
    let (segs, id) = (segments(dir)?, read_id(dir)?);
    // A log has its number before its first segment, so a crash can't leave one without it. If bytes in a segment or in the second
    // witness say that there is a log, readable or not, a new number would let segments of another log or a hole pass as its own.
    let missing = || {
        let m = format!(
            "{} is missing, while there is a log in {}. Nothing was changed. It names this log, so that a hole in it is \
             noticed: restore the directory from a copy",
            dir.join(ID_NAME).display(),
            dir.display()
        );
        io::Error::new(io::ErrorKind::InvalidData, m)
    };
    // The control of a test (PK_WALID=missing, or damaged, which takes it for none): a log without its number is read as a
    // new one and gets another, as before.
    let lax = snowglob_flake::switch("PK_WALID").is_ok();
    if id.is_none()
        && !lax
        && (short(&dir.join(END_NAME)).is_ok_and(|b| !b.is_empty()) || segs.values().any(|p| short(p).is_ok_and(|b| !b.is_empty())))
    {
        return Err(missing());
    }
    let first = segs.keys().next().copied();
    let (noted, began) = read_end(dir, id)?;
    let headless = first.filter(|f| *f > began).map(|f| (began, f));
    let mut l = Found { end: first.unwrap_or(0), known: noted, any: first.is_some(), headless, ..Default::default() };
    for (&start, p) in &segs {
        let mut b = Vec::new();
        File::open(p)?.read_to_end(&mut b)?;
        // A segment is begun only when everything before it is durable.
        if start != l.end {
            let jump = id.and_then(|id| find_mark(&b[..b.len().min(MARK_LEN)], start, id));
            if jump != Some((start, l.end)) {
                l.known = l.known.max(start);
                return Ok(l);
            }
            l.end = start;
        }
        // The end of a segment may be what could not be flushed there. It is at the start of the next one.
        let next = segs.range(start + 1..).next().map_or(u64::MAX, |s| *s.0);
        let (mut at, mut last) = (0, 0);
        while let Some(body) = unframe(&b[at..], l.end).filter(|_| l.end < next) {
            if body[0] == MARK {
                if id.is_none() && !lax {
                    return Err(missing());
                }
                last = at;
            }
            at += HEADER + body.len();
            l.end = start + at as u64;
            if body[0] != MARK {
                f(l.end, body);
            }
        }
        if at > 0 {
            l.proven = start + last as u64;
            l.last = Some((p.clone(), last as u64, b[last..at].to_vec()));
        }
        if let (u64::MAX, Some(id)) = (next, id) {
            // Every mark behind the damage was written after what is missing had been acknowledged; the last one tells most.
            let mut from = at + 1;
            while let Some((pos, _)) = b.get(from..).and_then(|b| find_mark(b, start + from as u64, id)) {
                l.known = l.known.max(pos);
                from = (pos - start) as usize + 1;
            }
        }
        if next == u64::MAX {
            l.cut = b[at..].iter().rposition(|x| *x != 0).map_or(0, |n| n as u64 + 1);
        }
    }
    l.known = l.known.max(l.end);
    l.proven = l.proven.max(noted);
    Ok(l)
}
impl Found {
    /// An error if acknowledged records are missing.
    pub fn whole(&self, dir: &Path) -> io::Result<()> {
        let hole = self.headless.or((self.known > self.end).then_some((self.end, self.known)));
        hole.map_or(Ok(()), |(from, to)| Err(damaged(dir, from, to)))
    }
}
/// Feed every record to `f` as `(end position, body)`. Returns the end of the log. An error if acknowledged records are missing.
pub fn scan(dir: &Path, mut f: impl FnMut(u64, &[u8])) -> io::Result<u64> {
    let l = read(dir)?;
    l.whole(dir)?;
    l.recs.iter().for_each(|(end, b)| f(*end, b));
    Ok(l.end)
}
/// Make what was found durable before anything is built on it. A flush alone would prove nothing: after one that failed the kernel counts
/// the pages as written. So they are written again, the same bytes in the same place.
pub fn settle(dir: &Path, l: &Found) -> io::Result<()> {
    if let Some((p, at, b)) = &l.last {
        let again = || {
            let f = File::options().write(true).open(p)?;
            f.write_all_at(b, *at)?;
            f.sync_all()
        };
        again().map_err(|e| io::Error::new(e.kind(), format!("cannot write to {}: {e}", p.display())))?;
    }
    sync_dir(dir)
}
/// Everything up to `known` was acknowledged, but the log can only be read up to `end`.
pub fn damaged(dir: &Path, end: u64, known: u64) -> io::Error {
    let files = segments(dir).unwrap_or_default();
    let name = |p: &PathBuf| p.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let (before, behind) = (files.range(..=end).next_back(), files.range(end + 1..).next());
    let mut between = String::new();
    if let Some((at, p)) = behind {
        let ends = before.map_or("nothing is there before".into(), |b| format!("{} can be read up to {end:#x}", name(b.1)));
        between = format!(" There is a gap: {ends}, and the next file, {}, begins at {at:#x}.", name(p));
    }
    let m = format!(
        "the log in {} is damaged: the disk has lost some of {} bytes that were acknowledged, behind position {end:#x}.{between} Nothing was changed. \
         What can be done stands in docs/HTTP_API.md under \"When the disk fails or is full\": restore the directory from a copy, or go on without what sessions did since then: save a copy and start once with --accept-loss",
        dir.display(),
        known - end,
    );
    io::Error::new(io::ErrorKind::InvalidData, m)
}

impl Wal {
    /// Start logging at `end`, as returned by `scan`. Older segments stay until `retire`.
    pub fn open(dir: &Path, end: u64, seg_bytes: u64) -> io::Result<Arc<Wal>> {
        Wal::open_after(dir, end, end, seg_bytes)
    }
    /// The same at `end`, a position that was never used, after a log that can only be read up to `from`.
    pub fn open_after(dir: &Path, from: u64, end: u64, seg_bytes: u64) -> io::Result<Arc<Wal>> {
        let id = match read_id(dir)? {
            Some(id) => id,
            None => {
                let id = u64::from_le_bytes(crate::shared::random());
                write_atomic(&dir.join(ID_NAME), &id.to_le_bytes())?;
                id
            }
        };
        let mut segs = segments(dir)?;
        for (start, p) in segs.split_off(&from) {
            // One that starts right here holds nothing and is replaced below.
            if start > from {
                fs::rename(&p, p.with_extension("bad"))?;
            } else if from != end {
                segs.insert(start, p);
            }
        }
        let w = Arc::new(Wal {
            dir: dir.into(),
            open_dir: File::open(dir)?,
            seg_bytes,
            id,
            st: Mutex::new(State { end, from: Some(from), ..Default::default() }),
            most: AtomicUsize::new(BUFFER),
            work: Condvar::new(),
            done: Condvar::new(),
            durable: AtomicU64::new(end),
            failing: Mutex::new(None),
            failed: AtomicBool::new(false),
            tight: AtomicBool::new(false),
            low: AtomicBool::new(false),
            segs: Mutex::new(segs),
            given_up: AtomicU64::new(0),
            dir_owed: AtomicBool::new(false),
            noted: AtomicU64::new(end),
            second: Mutex::default(),
            syncs: AtomicU64::new(0),
            sync_ns: AtomicU64::new(0),
            hook: Mutex::new(None),
            owners: Mutex::default(),
            turns: Arc::default(),
        });
        let first = w.new_segment(end, false)?;
        w.reserve();
        w.look();
        let me = w.clone();
        std::thread::Builder::new().name("wal".into()).spawn(move || me.flusher(first, end))?;
        Ok(w)
    }
    /// As `Log::hold_at_most`. At least 1 MiB, or writes would hardly ever come in batches.
    pub fn hold_at_most(&self, bytes: usize) {
        // Under the lock of those who wait for room: one that looked at the old bound just before it waits is woken too.
        let g = lock(&self.st);
        self.most.store(bytes.clamp(1 << 20, BUFFER), Relaxed);
        drop(g);
        self.done.notify_all();
    }
    /// What one key may place before it waits for its own: `SHARE`, and no more than half of what may wait in memory, so that one key
    /// never fills it (a_key_fills_no_more_than_its_share_of_a_small_buffer).
    fn share(&self) -> u64 {
        SHARE.min(self.most() as u64 / 2)
    }
    /// The control of a test (PK_WHOLEBUFFER=1): `BUFFER`, whatever it was given, as before.
    fn most(&self) -> usize {
        static WHOLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        match *WHOLE.get_or_init(|| snowglob_flake::switch("PK_WHOLEBUFFER").is_ok()) {
            true => BUFFER,
            false => self.most.load(Relaxed),
        }
    }
    pub fn set_hook(&self, f: impl Fn() + Send + 'static) {
        *lock(&self.hook) = Some(Box::new(f));
    }
    /// `reserve`: the file set aside becomes the segment. It would be useless to delete it: others may be faster to take the room.
    fn new_segment(&self, start: u64, reserve: bool) -> io::Result<File> {
        let (p, new) = (self.dir.join(segment_name(start)), self.dir.join("new-wal"));
        // The control of a test (PK_LOSERESERVE=1): what was set aside isn't given back when the segment fails, as before.
        let back = snowglob_flake::switch("PK_LOSERESERVE").is_err();
        // A new file in any case: what failed in one of this name may count as written. And never none, or positions would start again.
        let _ = fs::remove_file(&new);
        let f = if reserve {
            fs::rename(self.dir.join(RESERVE_NAME), &new)?;
            match planted(1).and_then(|_| File::options().read(true).write(true).open(&new)) {
                Ok(f) => f,
                Err(e) => {
                    if back {
                        let _ = fs::rename(&new, self.dir.join(RESERVE_NAME));
                    }
                    return Err(e);
                }
            }
        } else {
            let f = create_private(&new)?;
            // Preallocation keeps the file size fixed, which roughly halves the cost of fdatasync.
            // SAFETY: plain syscall on a descriptor we own. Failure only costs speed.
            unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, self.seg_bytes as i64) };
            f
        };
        if let Err(e) = f.sync_all().and_then(|_| fs::rename(&new, &p)) {
            // What was set aside stays set aside: the next try would delete it, and a full disk would have none left for deletions.
            if reserve && back {
                let _ = fs::rename(&new, self.dir.join(RESERVE_NAME));
            }
            return Err(e);
        }
        if let Err(e) = planted(2).and_then(|_| self.open_dir.sync_all()) {
            // It is a segment now that the log doesn't know of: the next try would rename over it. Nothing was written to it yet.
            if reserve && back {
                let _ = fs::rename(&p, self.dir.join(RESERVE_NAME));
            }
            return Err(e);
        }
        lock(&self.segs).insert(start, p);
        Ok(f)
    }
    /// How much is set aside.
    fn reserved(&self) -> u64 {
        fs::metadata(self.dir.join(RESERVE_NAME)).map(|m| m.len()).ok().filter(|n| *n >= RESERVE.0).unwrap_or(0)
    }
    /// Whether new work may begin. It takes more room to begin again than to go on, or it would change with every command.
    fn look(&self) {
        let Some((free, all)) = room(&self.dir) else { return };
        let (was, want) = (self.low.load(Relaxed), low_water(all));
        let low = free < if was { want + want / 2 } else { want };
        if low != was {
            self.low.store(low, Release);
            let (dir, mib) = (self.dir.display(), |n: u64| n >> 20);
            if low {
                say!(
                    "",
                    "disk",
                    "snowglob: the disk of {dir} is nearly full, {} MiB are free. New work is refused until there are {}: delete sessions or make room",
                    mib(free),
                    mib(want + want / 2)
                );
            } else {
                say!("", "disk is well again", "snowglob: {} MiB are free on the disk of {dir}: new work is accepted again", mib(free));
            }
        }
    }
    /// Set room aside, if there is any.
    fn reserve(&self) {
        let (p, new) = (self.dir.join(RESERVE_NAME), self.dir.join("new-reserve"));
        let (free, all) = room(&self.dir).unwrap_or((0, 0));
        let (want, was) = ((all / 32).clamp(RESERVE.0, RESERVE.1), self.tight.load(SeqCst));
        let make = || -> io::Result<()> {
            let margin = if was { low_water(all) / 2 } else { 2 * low_water(all) };
            let len = Some(want).filter(|n| free > n + margin).unwrap_or(RESERVE.0);
            if self.reserved() >= len {
                return Ok(());
            }
            let f = create_private(&new)?;
            // SAFETY: plain syscall on a descriptor we own.
            match unsafe { libc::posix_fallocate(f.as_raw_fd(), 0, len as i64) } {
                0 => f.sync_all().and_then(|_| fs::rename(&new, &p)),
                e => Err(io::Error::from_raw_os_error(e)),
            }
        };
        let r = make();
        if r.is_err() {
            let _ = fs::remove_file(&new);
        }
        // Without room for it. That it can't be made for another reason is no lack of room. Once it was needed, a small one is good for
        // a deletion, but not for machines that go on: what they write at once can be more, and then nobody could delete them.
        let tight = r.is_err_and(|e| e.raw_os_error() == Some(libc::ENOSPC)) || was && self.reserved() < want;
        match (self.tight.swap(tight, SeqCst), tight) {
            (false, true) => say!(
                "",
                "disk",
                "snowglob: the disk of {} is full. Only deletions are accepted. Delete sessions or make room; then it goes on by itself",
                self.dir.display()
            ),
            (true, false) => {
                say!("", "disk is well again", "snowglob: there is room on the disk of {} again: it goes on", self.dir.display())
            }
            _ => {}
        }
    }
    /// See `Log::full`.
    pub fn full(&self) -> Option<String> {
        self.tight.load(Acquire).then(|| "the disk is full; delete sessions or make room".into())
    }
    /// Why nothing new should be begun at the moment.
    pub fn trouble(&self) -> Option<String> {
        if self.failed.load(Acquire) {
            // Those who come early wait: it may be over soon.
            let g = lock(&self.failing);
            if let Some(f) = g.as_ref().filter(|f| f.0.elapsed() > PATIENCE) {
                return Some(format!("writing to the disk fails: {}", f.1));
            }
        }
        if let Some(why) = self.full() {
            return Some(why);
        }
        self.low.load(Acquire).then(|| "the disk is nearly full; delete sessions or make room".into())
    }
    /// Everything up to `pos` is durable, `batch` comes next and could not be written. Do it on a new file until it works.
    /// `None`: the server ends.
    fn insist(&self, pos: u64, batch: &[u8], mut e: io::Error) -> Option<File> {
        let since = Instant::now();
        say!(
            "",
            "log",
            "snowglob: the log in {} cannot be written: {e}. It is tried again until it works; nothing is acknowledged meanwhile",
            self.dir.display()
        );
        let (mut pause, mut told) = (20, false);
        loop {
            *lock(&self.failing) = Some((since, e.to_string()));
            self.failed.store(true, Release);
            drop(lock(&self.st));
            self.done.notify_all();
            let mut reserve = false;
            if e.raw_os_error() == Some(libc::ENOSPC) {
                self.tight.store(true, SeqCst);
                // What waits may be more than fits in there, such as whole images of many sessions. Deletions stand behind it.
                reserve = (1..=self.reserved()).contains(&(batch.len().max(1) as u64));
                if reserve {
                    told = true;
                    say!("", "full", "snowglob: the disk is full: only deletions are accepted until there is room again");
                } else if !std::mem::replace(&mut told, true) {
                    say!(
                        "",
                        "full",
                        "snowglob: the disk is full, and {} KiB have to be written before a deletion can be noted: deleting sessions does not \
                         help. Make room on it, then it goes on by itself",
                        batch.len() / 1024 + 1
                    );
                }
            }
            let again = || {
                let f = self.new_segment(pos, reserve)?;
                f.write_all_at(batch, 0)?;
                f.sync_data()?;
                Ok(f)
            };
            match again() {
                Ok(f) => {
                    self.failed.store(false, Release);
                    *lock(&self.failing) = None;
                    say!(
                        "",
                        "log is well again",
                        "snowglob: the log can be written again after {:.1} s: it goes on",
                        since.elapsed().as_secs_f64()
                    );
                    return Some(f);
                }
                Err(x) => e = x,
            }
            let g = lock(&self.st);
            if g.stop {
                return None;
            }
            drop(self.work.wait_timeout(g, Duration::from_millis(pause)));
            pause = (pause * 2).min(500);
        }
    }
    /// `new_segment` failed, and the last one goes on. The new file must be gone for good: if it came back after a power
    /// failure, `retire` would take the last one for older than it is.
    fn no_segment(&self, start: u64) -> io::Result<()> {
        match fs::remove_file(self.dir.join(segment_name(start))) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e),
            Ok(()) => self.open_dir.sync_all(),
        }
    }
    /// Add a record to the log in memory and return the position that must become durable for it.
    pub fn append(&self, body: &[u8]) -> u64 {
        readable(body);
        self.put(self.with_room(), body)
    }
    fn with_room(&self) -> MutexGuard<'_, State> {
        let mut g = lock(&self.st);
        while g.buf.len() > self.most() && !g.ending {
            g.want = g.end;
            self.work.notify_one();
            g = self.done.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        g
    }
    /// `readable(body)` was asked before the lock.
    fn put(&self, mut g: MutexGuard<State>, body: &[u8]) -> u64 {
        if g.buf.is_empty() {
            let from = g.from.take().unwrap_or(g.end);
            let m = mark(g.end, self.id, from);
            g.end += m.len() as u64;
            g.buf.extend(m);
        }
        let pos = g.end;
        frame(&mut g.buf, pos, body);
        g.end = pos + (HEADER + body.len()) as u64;
        g.end
    }
    pub fn durable(&self) -> u64 {
        self.durable.load(Acquire)
    }
    pub fn end(&self) -> u64 {
        lock(&self.st).end
    }
    /// Ask for everything up to `lsn` to be synced, without waiting.
    pub fn request(&self, lsn: u64) {
        if self.durable() < lsn {
            let mut g = lock(&self.st);
            if g.want < lsn {
                g.want = lsn;
                self.work.notify_one();
            }
        }
    }
    /// Wait until `lsn` is on disk. False if the disk has been failing for a while: nothing may be acknowledged.
    #[must_use]
    pub fn commit(&self, lsn: u64) -> bool {
        self.request(lsn);
        let t0 = Instant::now();
        while self.durable() < lsn {
            if self.failed.load(Acquire) && lock(&self.failing).as_ref().is_some_and(|f| f.0.elapsed() > PATIENCE) {
                return false;
            }
            if t0.elapsed() < crate::shared::spin_budget() {
                std::hint::spin_loop();
                continue;
            }
            let g = lock(&self.st);
            if self.durable() < lsn {
                drop(self.done.wait_timeout(g, Duration::from_millis(100)).unwrap_or_else(|e| e.into_inner()));
            }
        }
        true
    }
    /// Everything up to `pos` is durable, and the log begins at `first` or before. Failing costs only that nobody will know.
    fn note(&self, pos: u64, first: u64) -> bool {
        let mut second = lock(&self.second);
        // Whoever asked where it begins may have waited here while `retire` gave something up. What was said last counts.
        let first = first.max(self.given_up.load(Acquire));
        let pos = pos.max(self.noted.load(Acquire));
        let p = self.dir.join(END_NAME);
        let write = || {
            // Made now, or made by a try whose sync of the directory failed: until one succeeds, the name may not be on the disk.
            let new = !p.exists() || self.dir_owed.load(Acquire);
            if new {
                self.dir_owed.store(true, Release);
            }
            let f = File::options().write(true).create(true).truncate(false).mode(0o600).open(&p)?;
            f.write_all_at(&witness(self.id, pos, first), if *second { 4096 } else { 0 })?;
            f.sync_all()?;
            if new {
                planted(3).and_then(|_| self.open_dir.sync_all())?;
                self.dir_owed.store(false, Release);
            }
            Ok::<_, io::Error>(())
        };
        let ok = write().is_ok();
        if ok {
            // The one that was just written stays until the next one is there.
            *second = !*second;
            self.noted.store(pos, Release);
        }
        ok
    }
    /// `note` for a new segment: until it is written nobody is told that the segment holds their records, as while the log can't be
    /// written (`insist`). False: the log stops.
    fn witness(&self, pos: u64) -> bool {
        if self.note(pos, self.first()) {
            return true;
        }
        let since = Instant::now();
        say!(
            "",
            "log",
            "snowglob: the end of the log in {} cannot be noted in {END_NAME}. It is tried again until it works; nothing is acknowledged meanwhile",
            self.dir.display()
        );
        let mut pause = 20;
        loop {
            *lock(&self.failing) = Some((since, format!("{END_NAME} cannot be written")));
            self.failed.store(true, Release);
            drop(lock(&self.st));
            self.done.notify_all();
            let g = lock(&self.st);
            if g.stop {
                return false;
            }
            drop(self.work.wait_timeout(g, Duration::from_millis(pause)));
            pause = (pause * 2).min(500);
            if self.note(pos, self.first()) {
                self.failed.store(false, Release);
                *lock(&self.failing) = None;
                say!(
                    "",
                    "log is well again",
                    "snowglob: the end of the log can be noted again after {:.1} s: it goes on",
                    since.elapsed().as_secs_f64()
                );
                return true;
            }
        }
    }
    fn first(&self) -> u64 {
        lock(&self.segs).keys().next().copied().unwrap_or(0)
    }
    fn flusher(&self, mut file: File, mut start: u64) {
        let mut pos = start;
        let mut spare = Vec::new();
        let mut grown = false;
        let (mut looked, mut wrote) = (Instant::now(), 0);
        let mut quiet = Instant::now();
        // The file `file` has no batch yet that is noted.
        let mut fresh = true;
        loop {
            let short = self.tight.load(Relaxed) || self.low.load(Relaxed);
            if wrote > 8 << 20 || looked.elapsed() > Duration::from_millis(if short { 200 } else { 1000 }) {
                if self.tight.load(Relaxed) {
                    self.reserve();
                }
                self.look();
                (looked, wrote) = (Instant::now(), 0);
            }
            let mut g = lock(&self.st);
            while g.want <= pos && !g.stop {
                let (h, t) = self.work.wait_timeout(g, Duration::from_millis(50)).unwrap_or_else(|e| e.into_inner());
                g = h;
                let unsaid = self.noted.load(Relaxed) < pos && quiet.elapsed() > PAUSE;
                if t.timed_out() && (!g.buf.is_empty() || short || unsaid || looked.elapsed() > Duration::from_secs(1)) {
                    break;
                }
            }
            if g.buf.is_empty() && self.noted.load(Relaxed) < pos && (g.stop || quiet.elapsed() > PAUSE) {
                let stop = g.stop;
                drop(g);
                self.note(pos, self.first());
                quiet = Instant::now();
                g = lock(&self.st);
                if stop && g.buf.is_empty() {
                    g.stopped = true;
                    self.done.notify_all();
                    return;
                }
            }
            if g.stop && g.buf.is_empty() {
                g.stopped = true;
                self.done.notify_all();
                return;
            }
            std::mem::swap(&mut g.buf, &mut spare);
            drop(g);
            if spare.is_empty() {
                continue;
            }
            wrote += spare.len();
            let t = Instant::now();
            match file.write_all_at(&spare, pos - start).and_then(|_| file.sync_data()) {
                Ok(()) => pos += spare.len() as u64,
                Err(e) => {
                    let Some(f) = self.insist(pos, &spare, e) else { return };
                    (file, start, grown, fresh) = (f, pos, false, true);
                    pos += spare.len() as u64;
                }
            }
            self.syncs.fetch_add(1, Relaxed);
            self.sync_ns.fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
            // The file can be lost as a whole, with every mark that would prove it. Said before anybody is told; once for each file.
            if std::mem::take(&mut fresh) && !self.witness(pos) {
                return;
            }
            quiet = Instant::now();
            spare.clear();
            spare.shrink_to(1 << 20);
            self.durable.store(pos, Release);
            drop(lock(&self.st));
            self.done.notify_all();
            if let Some(h) = &*lock(&self.hook) {
                h();
            }
            if pos - start >= self.seg_bytes {
                match self.new_segment(pos, false) {
                    Ok(f) => (file, start, grown, fresh) = (f, pos, false, true),
                    // What we were given is on disk. Out of descriptors, for example: try again after the next write.
                    Err(e) => match self.no_segment(pos) {
                        Ok(()) => {
                            if !std::mem::replace(&mut grown, true) {
                                say!("", "log", "snowglob: no new log segment yet, the last one grows: {e}");
                            }
                        }
                        // It may come back after a loss of power, and then the log ends here: so it has to be the one that goes on.
                        Err(e) => {
                            let Some(f) = self.insist(pos, &[], e) else { return };
                            (file, start, grown, fresh) = (f, pos, false, true);
                        }
                    },
                }
            }
        }
    }
    /// Give up what is older than `lsn`, strictly from the front. If one file stayed, or came back after a power failure, while a later one is
    /// gone, the next start would take that gap for the end of the log and throw away all behind it.
    pub fn retire(&self, lsn: u64) {
        // A beginning that is missing without having been given up was lost.
        // Nor may what was written to make up for it be missing later.
        let begin = {
            let g = lock(&self.segs);
            g.range(..=lsn).next_back().map(|s| *s.0).filter(|s| g.keys().next() < Some(s))
        };
        let Some(begin) = begin else { return };
        // From now on nobody says that it begins earlier, though the files go one by one.
        self.given_up.fetch_max(begin, AcqRel);
        if !self.note(self.durable(), begin) {
            return;
        }
        // Without the lock while the disk works: whoever writes needs it for a new file.
        let first = || {
            let g = lock(&self.segs);
            let next = *g.keys().nth(1)?;
            g.iter().next().filter(|_| next <= lsn).map(|(at, p)| (*at, p.clone()))
        };
        while let Some((at, p)) = first() {
            let gone = fs::remove_file(p);
            if gone.is_err_and(|e| e.kind() != io::ErrorKind::NotFound) || self.open_dir.sync_all().is_err() {
                // Tried again with the next round.
                return;
            }
            lock(&self.segs).remove(&at);
        }
    }
    pub fn stop(&self) {
        let _ = self.commit(self.end());
        let mut g = lock(&self.st);
        g.stop = true;
        self.work.notify_all();
        // The second witness is written last. If the disk fails or is slow, the end does not wait for it for ever.
        let t0 = Instant::now();
        while !g.stopped && !self.failed.load(Acquire) && t0.elapsed() < PATIENCE {
            g = self.done.wait_timeout(g, Duration::from_millis(50)).unwrap_or_else(|e| e.into_inner()).0;
        }
    }
}

// ---- compact binary encoding ----

#[derive(Default)]
pub struct Enc(pub Vec<u8>);
impl Enc {
    pub fn u(&mut self, mut v: u64) -> &mut Self {
        while v >= 128 {
            self.0.push(v as u8 | 128);
            v >>= 7;
        }
        self.0.push(v as u8);
        self
    }
    pub fn b(&mut self, v: &[u8]) -> &mut Self {
        self.u(v.len() as u64);
        self.0.extend_from_slice(v);
        self
    }
    pub fn s(&mut self, v: &str) -> &mut Self {
        self.b(v.as_bytes())
    }
    pub fn pairs(&mut self, v: &[(String, String)]) -> &mut Self {
        self.u(v.len() as u64);
        for (a, b) in v {
            self.s(a).s(b);
        }
        self
    }
}
pub struct Dec<'a>(pub &'a [u8]);
impl<'a> Dec<'a> {
    pub fn u(&mut self) -> Option<u64> {
        let mut v = 0u64;
        for s in (0..64).step_by(7) {
            let (&b, r) = self.0.split_first()?;
            self.0 = r;
            // The tenth byte holds the last bit; more is no number, as is a last byte of zeroes after the first: `Enc` spells neither.
            if s == 63 && b > 1 || s > 0 && b == 0 {
                return None;
            }
            v |= ((b & 127) as u64) << s;
            if b < 128 {
                return Some(v);
            }
        }
        None
    }
    /// A smaller number. One that does not fit is damage, not another number.
    pub fn n<T: TryFrom<u64>>(&mut self) -> Option<T> {
        T::try_from(self.u()?).ok()
    }
    pub fn yes(&mut self) -> Option<bool> {
        match self.u()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
    pub fn b(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u()?).ok()?;
        let (a, r) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = r;
        Some(a)
    }
    pub fn s(&mut self) -> Option<String> {
        String::from_utf8(self.b()?.to_vec()).ok()
    }
    pub fn pairs(&mut self) -> Option<Vec<(String, String)>> {
        let n = self.u()?;
        (0..n).map(|_| Some((self.s()?, self.s()?))).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// What is read back is right or damage. Taken for the nearest thing that fits, a user of 2^32 would be root.
    #[test]
    fn a_number_is_right_or_refused() {
        let of = |n: u64| {
            let mut e = Enc::default();
            e.u(n);
            e.0
        };
        assert_eq!([0, 1, 2, 256].map(|n| Dec(&of(n)).yes()), [Some(false), Some(true), None, None]);
        assert_eq!([u32::MAX as u64, 1 << 32, 1 << 32 | 1].map(|n| Dec(&of(n)).n::<u32>()), [Some(u32::MAX), None, None]);
        assert_eq!([80, 65_616].map(|n| Dec(&of(n)).n::<u16>()), [Some(80), None]);
    }
    /// A number has one spelling, the one `Enc` writes, and none of more than 64 bits. In the tenth byte the bits above the first
    /// were dropped, so that ten bytes of 0xff and 0x7f read as u64::MAX, and any other number could be spelled with zeroes at its end.
    #[test]
    fn a_number_spelled_otherwise_is_refused() {
        let back = |b: &[u8]| Dec(b).u();
        for n in [0, 1, 127, 128, 300, u32::MAX as u64, 1 << 63, u64::MAX] {
            let mut e = Enc::default();
            e.u(n);
            assert_eq!(back(&e.0), Some(n), "{n}");
        }
        let max = [&[0xff; 9][..], &[0x01]].concat();
        assert_eq!(back(&max), Some(u64::MAX));
        for b in [[&[0xff; 9][..], &[0x7f]].concat(), [&[0xff; 9][..], &[0x02]].concat(), vec![0x80, 0x00], vec![0x81, 0x80, 0x00]] {
            assert_eq!(back(&b), None, "{b:02x?}");
        }
    }
    /// One session that writes faster than the disk doesn't hold up the acknowledgements of another beyond a bound (row 2 of
    /// SECURITY_FINDINGS): here a disk of about 100 MB/s, a session that places 1 MiB records as fast as it can, and another that
    /// places small ones and waits for each. Every one of the other's is read back afterwards, once and in order, and so is every one
    /// of the flooder's: nothing acknowledged is lost or moved.
    /// The tests of floods measure time: they don't run beside each other.
    static FLOODS: Mutex<()> = Mutex::new(());
    /// How much may have to become durable before another writer's record while a key floods: the key's share and one of its records
    /// (9 MiB), and a batch of as much. Counted in bytes, not time: on a disk of 100 MB/s that the hook makes they were 180 ms, but the
    /// test writes 600 MiB to the real disk beside the other tests, and a busy runner's disk made 849 ms of 9 MiB (30 December 2026).
    /// Without the share (`PK_ONEBUFFER=1`) 64 MiB and more were ahead, and with ten sessions of one key 122 MiB and more.
    pub const FLOOD_AHEAD: u64 = 2 * (SHARE + (1 << 20));
    /// Behind a front a tenant's server has a part of the host, 150 MiB with eight tenants in 1.5 GiB, and the log's buffer of 64 MiB
    /// (two, while one is written) was not in it: under memory.py's attack the workers held 100 MiB of it beside their machines' memory,
    /// and Linux ended one (30 December 2026). Given less, no more waits.
    #[test]
    fn no_more_waits_in_memory_than_it_was_given() {
        let _alone = lock(&FLOODS);
        let d = tmp("given");
        let w = Wal::open(&d, 0, 64 << 20).unwrap();
        w.hold_at_most(4 << 20);
        // A slow disk: 10 ms for each write.
        w.set_hook(|| std::thread::sleep(Duration::from_millis(10)));
        let over = Arc::new(AtomicBool::new(false));
        let flood = {
            let (w, over) = (w.clone(), over.clone());
            std::thread::spawn(move || {
                while !over.load(SeqCst) {
                    w.append(&[7u8; 128 << 10]);
                }
            })
        };
        let (mut most, t) = (0, std::time::Instant::now());
        while t.elapsed() < Duration::from_millis(600) {
            most = most.max(lock(&w.st).buf.len());
            std::thread::sleep(Duration::from_micros(200));
        }
        over.store(true, SeqCst);
        flood.join().unwrap();
        w.stop();
        fs::remove_dir_all(&d).unwrap();
        assert!(most > 1 << 20, "the control: it flooded, {most} bytes waited");
        assert!(most <= (4 << 20) + (128 << 10), "{} KiB waited in memory, with 4 MiB given", most >> 10);
    }
    /// The control of the test above: with the whole buffer, whatever was given (PK_WHOLEBUFFER=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn more_in_memory_than_was_given_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_WHOLEBUFFER", "1");
            }
            let out = c.args(["--exact", "wal::tests::no_more_waits_in_memory_than_it_was_given"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("waited in memory, with 4 MiB given"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    #[test]
    fn a_flood_holds_up_no_other_writer() {
        let _alone = lock(&FLOODS);
        let d = tmp("flood");
        let w = Wal::open(&d, 0, 64 << 20).unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (w2, s2) = (w.clone(), seen.clone());
        // The disk: 10 ms for each MiB that became durable.
        w.set_hook(move || {
            let now = w2.durable();
            let before = s2.swap(now, SeqCst);
            std::thread::sleep(Duration::from_micros(now.saturating_sub(before) * 10_000 / (1 << 20)));
        });
        let over = Arc::new(AtomicBool::new(false));
        let flood = {
            let (w, over) = (w.clone(), over.clone());
            std::thread::spawn(move || {
                let mut n = 0u32;
                while !over.load(SeqCst) {
                    let mut b = vec![3u8; 1 << 20];
                    b[1..5].copy_from_slice(&n.to_le_bytes());
                    let _turn = w.my_turn(1);
                    let end = w.append(&b);
                    w.placed(1, end, b.len() as u64);
                    n += 1;
                }
                n
            })
        };
        std::thread::sleep(Duration::from_millis(300));
        let (mut slowest, mut ahead) = (Duration::ZERO, 0);
        for i in 0..30u32 {
            let b = [&[4u8][..], &i.to_le_bytes()].concat();
            let _turn = w.my_turn(2);
            let t = Instant::now();
            let before = w.durable();
            let end = w.append(&b);
            w.placed(2, end, b.len() as u64);
            assert!(w.commit(end));
            slowest = slowest.max(t.elapsed());
            ahead = ahead.max(end - before);
            std::thread::sleep(Duration::from_millis(20));
        }
        over.store(true, SeqCst);
        let flooded = flood.join().unwrap();
        w.stop();
        let (mut mine, mut theirs) = (vec![], vec![]);
        scan(&d, |_, b| match b[0] {
            4 => mine.push(u32::from_le_bytes(b[1..5].try_into().unwrap())),
            3 => theirs.push(u32::from_le_bytes(b[1..5].try_into().unwrap())),
            _ => {}
        })
        .unwrap();
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(mine, (0..30).collect::<Vec<_>>(), "the other's records, once and in order");
        assert_eq!(theirs, (0..flooded).collect::<Vec<_>>(), "the flooder's records, once and in order");
        println!(
            "the other's slowest acknowledgement: {slowest:?}, after {} KiB ahead of it, while {flooded} MiB were flooded",
            ahead >> 10
        );
        assert!(flooded > 100, "the control: it flooded, {flooded} MiB");
        assert!(ahead <= FLOOD_AHEAD, "another writer waited for {} KiB ahead of it, {slowest:?}", ahead >> 10);
    }
    /// The share of a key fits in what may wait in memory. Given 4 MiB (a server behind a front), one key with the fixed share of 8 MiB
    /// placed until the whole buffer was its own, and everybody else's records waited for room behind it. Its share is now half of what
    /// may wait, so no more than that and one of its records waits in memory for it.
    #[test]
    fn a_key_fills_no_more_than_its_share_of_a_small_buffer() {
        let _alone = lock(&FLOODS);
        let d = tmp("smallshare");
        let w = Wal::open(&d, 0, 64 << 20).unwrap();
        w.hold_at_most(4 << 20);
        // A slow disk: 10 ms for each write.
        w.set_hook(|| std::thread::sleep(Duration::from_millis(10)));
        let over = Arc::new(AtomicBool::new(false));
        let flood = {
            let (w, over) = (w.clone(), over.clone());
            std::thread::spawn(move || {
                while !over.load(SeqCst) {
                    let _turn = w.my_turn(1);
                    let end = w.append(&[3u8; 128 << 10]);
                    w.placed(1, end, 128 << 10);
                }
            })
        };
        let (mut most, t) = (0, std::time::Instant::now());
        while t.elapsed() < Duration::from_millis(600) {
            most = most.max(lock(&w.st).buf.len());
            std::thread::sleep(Duration::from_micros(200));
        }
        over.store(true, SeqCst);
        flood.join().unwrap();
        w.stop();
        fs::remove_dir_all(&d).unwrap();
        assert!(most > 1 << 20, "the control: it flooded, {most} bytes waited");
        assert!(most <= (2 << 20) + (256 << 10), "{} KiB of one key waited in memory, with 4 MiB given", most >> 10);
    }
    /// The control of the test above: without a share for each key (PK_ONEBUFFER=1) it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_key_over_its_share_of_a_small_buffer_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ONEBUFFER", "1");
            }
            let out = c.args(["--exact", "wal::tests::a_key_fills_no_more_than_its_share_of_a_small_buffer"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("of one key waited in memory"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// Review 3's: the flood comes from ten sessions of one key, which share one share (keep.rs asks by the key's number).
    #[test]
    fn a_flood_of_many_sessions_of_one_key_holds_up_no_other_writer() {
        let _alone = lock(&FLOODS);
        let d = tmp("flood10");
        let w = Wal::open(&d, 0, 64 << 20).unwrap();
        let seen = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let (w2, s2) = (w.clone(), seen.clone());
        // The disk: 10 ms for each MiB that became durable.
        w.set_hook(move || {
            let now = w2.durable();
            let before = s2.swap(now, SeqCst);
            std::thread::sleep(Duration::from_micros(now.saturating_sub(before) * 10_000 / (1 << 20)));
        });
        let over = Arc::new(AtomicBool::new(false));
        let floods: Vec<_> = (0..10)
            .map(|_| {
                let (w, over) = (w.clone(), over.clone());
                std::thread::spawn(move || {
                    let mut n = 0u32;
                    while !over.load(SeqCst) {
                        let mut b = vec![3u8; 1 << 20];
                        b[1..5].copy_from_slice(&n.to_le_bytes());
                        let _turn = w.my_turn(1);
                        let end = w.append(&b);
                        w.placed(1, end, b.len() as u64);
                        n += 1;
                    }
                    n
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(300));
        let (mut slowest, mut ahead) = (Duration::ZERO, 0);
        for i in 0..30u32 {
            let b = [&[4u8][..], &i.to_le_bytes()].concat();
            let _turn = w.my_turn(2);
            let t = Instant::now();
            let before = w.durable();
            let end = w.append(&b);
            w.placed(2, end, b.len() as u64);
            assert!(w.commit(end));
            slowest = slowest.max(t.elapsed());
            ahead = ahead.max(end - before);
            std::thread::sleep(Duration::from_millis(20));
        }
        over.store(true, SeqCst);
        let flooded: u32 = floods.into_iter().map(|f| f.join().unwrap()).sum();
        w.stop();
        let (mut mine, mut theirs) = (vec![], vec![]);
        scan(&d, |_, b| match b[0] {
            4 => mine.push(u32::from_le_bytes(b[1..5].try_into().unwrap())),
            3 => theirs.push(u32::from_le_bytes(b[1..5].try_into().unwrap())),
            _ => {}
        })
        .unwrap();
        fs::remove_dir_all(&d).unwrap();
        assert_eq!(mine, (0..30).collect::<Vec<_>>(), "the other's records, once and in order");
        let _ = theirs;
        println!(
            "the other's slowest acknowledgement: {slowest:?}, after {} KiB ahead of it, while {flooded} MiB were flooded",
            ahead >> 10
        );
        assert!(flooded > 100, "the control: it flooded, {flooded} MiB");
        assert!(ahead <= FLOOD_AHEAD, "another writer waited for {} KiB ahead of it, {slowest:?}", ahead >> 10);
    }
    /// The control of the test above: with one buffer for all and no share for each (PK_ONEBUFFER=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_flood_that_holds_up_others_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ONEBUFFER", "1");
            }
            let out = c.args(["--exact", "wal::tests::a_flood_holds_up_no_other_writer"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("another writer waited"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    #[test]
    fn a_record_at_the_read_limit_is_written_and_a_larger_one_is_refused() {
        for n in [MAX_RECORD, MAX_RECORD + 1] {
            let d = tmp(if n == MAX_RECORD { "record-limit" } else { "record-over" });
            let w = Wal::open(&d, 0, 64 << 20).unwrap();
            let first = w.append(b"first");
            assert!(w.commit(first));
            let body = vec![7; n];
            let placed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.append(&body)));
            let committed = placed.as_ref().ok().map(|lsn| w.commit(*lsn));
            let last = w.append(b"last");
            assert!(w.commit(last));
            w.stop();
            let mut got = vec![];
            let found = read_with(&d, |_, b| got.push((b.len(), b[0]))).unwrap();
            let whole = found.whole(&d);
            fs::remove_dir_all(&d).unwrap();
            if n == MAX_RECORD {
                assert!(placed.is_ok(), "the largest readable record was refused");
                assert_eq!(committed, Some(true));
                assert_eq!(got, [(5, b'f'), (n, 7), (4, b'l')]);
                assert!(whole.is_ok(), "{whole:?}");
            } else {
                assert!(placed.is_err(), "a record that cannot be read back was acknowledged");
                assert_eq!(committed, None);
                assert_eq!(got, [(5, b'f'), (4, b'l')], "the records around the refused one: {got:?}");
                assert!(whole.is_ok(), "the refused record damaged the log: {whole:?}");
            }
        }
    }
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_record_over_the_limit_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_NORECORDLIMIT", "1");
            }
            let out =
                c.args(["--exact", "wal::tests::a_record_at_the_read_limit_is_written_and_a_larger_one_is_refused"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("a record that cannot be read back was acknowledged"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    fn tmp(n: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("snowglob-wal-{n}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }
    /// A new segment is made beside the test: a name that was listed may be another one by now.
    fn copy_all(from: &Path, to: &Path) {
        for e in fs::read_dir(from).unwrap().flatten() {
            let r = fs::copy(e.path(), to.join(e.file_name()));
            assert!(r.is_ok() || r.is_err_and(|e| e.kind() == io::ErrorKind::NotFound));
        }
    }
    #[test]
    fn survives_reopen_rotation_and_torn_tails() {
        let d = tmp("torn");
        let mut want: Vec<Vec<u8>> = Vec::new();
        for round in 0..30usize {
            let mut got = Vec::new();
            let end = scan(&d, |_, b| got.push(b.to_vec())).unwrap();
            assert_eq!(got, want, "round {round}");
            let w = Wal::open(&d, end, 700).unwrap();
            for i in 0..20usize {
                // Every kind of record but the log's own mark, 0 among them.
                let b = vec![((round * 20 + i) % 255) as u8; 1 + (i * 37 + round) % 90];
                let l = w.append(&b);
                assert!(w.commit(l));
                want.push(b);
            }
            let end = w.durable();
            w.stop();
            // Garbage after the end, as left by a crash during an unacknowledged write.
            let (s, p) = segments(&d).unwrap().pop_last().unwrap();
            let f = OpenOptions::new().write(true).open(p).unwrap();
            let mut junk = Vec::new();
            frame(&mut junk, end, &[9; 50]);
            junk.truncate(1 + round * 57 / 30);
            f.write_all_at(&junk, end - s).unwrap();
        }
        fs::remove_dir_all(d).unwrap();
    }
    fn log(d: &Path, bodies: &[&[u8]]) -> u64 {
        let w = Wal::open(d, scan(d, |_, _| ()).unwrap(), 1 << 20).unwrap();
        bodies.iter().for_each(|b| assert!(w.commit(w.append(b))));
        let end = w.durable();
        w.stop();
        end
    }
    #[test]
    fn a_log_with_bytes_and_no_number_is_refused() {
        let d = tmp("number");
        log(&d, &[&[1; 100]]);
        let p = segments(&d).unwrap().into_values().next().unwrap();
        let b = fs::read(&p).unwrap();
        fs::write(&p, &b[..HEADER - 1]).unwrap();
        fs::remove_file(d.join(ID_NAME)).unwrap();
        fs::write(d.join(END_NAME), []).unwrap();
        let snapshot =
            |d: &Path| fs::read_dir(d).unwrap().flatten().map(|e| (e.file_name(), fs::read(e.path()).unwrap())).collect::<BTreeMap<_, _>>();
        let before = snapshot(&d);
        let start = |d: &Path| {
            let end = scan(d, |_, _| ())?;
            Wal::open(d, end, 1 << 20)
        };
        let e = match start(&d) {
            Ok(w) => {
                let id = read_id(&d).unwrap();
                w.stop();
                panic!("opened a log with bytes but no number, and gave it {id:?}");
            }
            Err(e) => e,
        };
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert!(e.to_string().contains("wal-id") && e.to_string().contains("is missing"), "{e}");
        assert!(
            e.to_string().contains("there is a log in") && !e.to_string().contains("marks"),
            "it claims what this log doesn't have: {e}"
        );
        assert_eq!(snapshot(&d), before, "a refused log was changed");
        let new = tmp("number-new");
        let w = start(&new).unwrap();
        w.stop();
        fs::remove_dir_all(new).unwrap();
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn control_a_log_with_bytes_and_no_number_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_WALID", "missing");
            }
            let out = c.args(["--exact", "wal::tests::a_log_with_bytes_and_no_number_is_refused"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("opened a log with bytes but no number"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    fn change(d: &Path, pos: u64, f: impl FnOnce(&mut [u8])) {
        let (s, p) = segments(d).unwrap().range(..=pos).next_back().map(|s| (*s.0, s.1.clone())).unwrap();
        let mut b = fs::read(&p).unwrap();
        f(&mut b[(pos - s) as usize..]);
        fs::write(p, b).unwrap();
    }
    /// What was acknowledged and is gone is an error, wherever the hole is; the end of the last batch may be missing.
    #[test]
    fn a_hole_is_no_end() {
        let d = tmp("hole");
        let first = log(&d, &[&[1; 100], &[2; 100]]);
        let second = log(&d, &[&[3; 100], &[4; 100], &[5; 100]]);
        // What the marks prove by themselves, as after a crash without a pause before it.
        fs::remove_file(d.join(END_NAME)).unwrap();
        let good = |d: &Path| read(d).unwrap().recs.iter().map(|r| r.1[0]).collect::<Vec<_>>();
        assert_eq!(good(&d), [1, 2, 3, 4, 5]);
        let copy = |name: &str| {
            let to = tmp(name);
            fs::read_dir(&d).unwrap().flatten().for_each(|e| assert!(fs::copy(e.path(), to.join(e.file_name())).is_ok()));
            to
        };
        // (where, whether more was acknowledged later, what is still there)
        for (at, hole, left) in
            [(60, true, vec![]), (first - 1, true, vec![1]), (first + 60, true, vec![1, 2]), (second - 1, false, vec![1, 2, 3, 4])]
        {
            let c = copy("hole-copy");
            change(&c, at, |b| b[0] ^= 1);
            assert_eq!(good(&c), left, "{at}");
            let r = scan(&c, |_, _| ());
            assert_eq!(r.is_err(), hole, "{at}: {r:?}");
            if hole {
                assert!(r.unwrap_err().to_string().contains("damaged"));
                // Told to go on: the rest stays, no position is used twice, and the next start finds nothing wrong.
                let l = read(&c).unwrap();
                let w = Wal::open_after(&c, l.end, l.known + 1000, 1 << 20).unwrap();
                assert!(w.commit(w.append(&[9; 10])));
                w.stop();
                let mut all = left;
                all.push(9);
                let mut got = vec![];
                scan(&c, |end, b| got.push((end, b[0]))).unwrap();
                assert!(got.last().unwrap().0 > l.known);
                assert_eq!(got.iter().map(|g| g.1).collect::<Vec<_>>(), all);
            }
            fs::remove_dir_all(c).unwrap();
        }
        fs::remove_dir_all(d).unwrap();
    }
    /// The very last batch has no mark behind it. That it was acknowledged stands in a file of its own after a pause or a stop, so its loss
    /// is an error too, whatever is left of the log.
    #[test]
    fn the_loss_of_the_last_batch_is_noticed() {
        let copy = |d: &Path, name: &str| {
            let to = tmp(name);
            fs::read_dir(d).unwrap().flatten().for_each(|e| assert!(fs::copy(e.path(), to.join(e.file_name())).is_ok()));
            to
        };
        for stop in [true, false] {
            let d = tmp("last");
            let w = Wal::open(&d, 0, 1 << 20).unwrap();
            assert!(w.commit(w.append(&[1; 100])));
            let first = w.durable();
            assert!(w.commit(w.append(&[2; 100])));
            // Killed at once: nobody can know yet, and it starts.
            let early = copy(&d, "last-early");
            if stop {
                w.stop();
            } else {
                std::thread::sleep(3 * PAUSE);
            }
            let late = copy(&d, "last-late");
            assert_eq!(scan(&late, |_, _| ()).unwrap(), w.durable(), "nothing is missing");
            for (c, noticed) in [(&late, true), (&early, false)] {
                change(c, first, |b| b[..200].fill(0));
                assert_eq!(scan(c, |_, _| ()).is_err_and(|e| e.to_string().contains("damaged")), noticed, "stop {stop}");
            }
            // One of its places is damaged: at worst nothing is known. Both: the same.
            fs::write(late.join(END_NAME), [7; 5000]).unwrap();
            assert_eq!(scan(&late, |_, _| ()).unwrap(), first);
            // All of the log is gone.
            let c = copy(&d, "last-none");
            segments(&c).unwrap().values().for_each(|p| fs::remove_file(p).unwrap());
            assert!(scan(&c, |_, _| ()).is_err());
            w.stop();
            [d, early, late, c].iter().for_each(|d| drop(fs::remove_dir_all(d)));
        }
    }
    /// The first file of the log is lost. That must not look as if it had been given up, and what was given up must not look lost.
    #[test]
    fn a_beginning_that_is_gone_is_noticed() {
        let d = tmp("beginning");
        let w = Wal::open(&d, 0, 1).unwrap();
        let ends: Vec<u64> = (1..6).map(|i| w.append(&[i; 100])).inspect(|l| assert!(w.commit(*l))).collect();
        // The segment after the last commit is made beside us. It counts below.
        let t = Instant::now();
        while segments(&d).unwrap().len() < 6 {
            assert!(t.elapsed() < Duration::from_secs(20), "no next segment");
            std::thread::sleep(Duration::from_millis(1));
        }
        let lose_first = |name: &str| {
            let c = tmp(name);
            copy_all(&d, &c);
            assert_eq!(scan(&c, |_, _| ()).unwrap(), *ends.last().unwrap());
            fs::remove_file(segments(&c).unwrap().into_values().next().unwrap()).unwrap();
            let r = scan(&c, |_, _| ());
            fs::remove_dir_all(c).unwrap();
            r.is_err_and(|e| e.to_string().contains("damaged"))
        };
        assert!(lose_first("beginning-1"));
        w.retire(ends[1]);
        assert_eq!(segments(&d).unwrap().len(), 4);
        assert!(lose_first("beginning-2"));
        w.stop();
        // The next server gives something up as well.
        let w = Wal::open(&d, w.durable(), 1).unwrap();
        w.retire(ends[2]);
        w.stop();
        assert!(lose_first("beginning-3"));
        fs::remove_dir_all(d).unwrap();
    }
    /// The witness of a new segment is written before anybody is told that it holds their records: without it a segment lost as a
    /// whole would look like the end of the log, and what was acknowledged in it would be gone without a word. While it can't be
    /// written nothing is acknowledged; once it can, it goes on.
    #[test]
    fn nothing_is_acknowledged_in_a_segment_without_its_witness() {
        let d = tmp("no-witness");
        let w = Wal::open(&d, 0, 1).unwrap();
        assert!(w.commit(w.append(&[1; 100])));
        fs::remove_file(d.join(END_NAME)).unwrap();
        fs::create_dir(d.join(END_NAME)).unwrap();
        let lsn = w.append(&[2; 100]);
        let acknowledged = w.commit(lsn);
        fs::remove_dir(d.join(END_NAME)).unwrap();
        assert!(!acknowledged, "acknowledged in a segment that nothing proves");
        let t = Instant::now();
        while !w.commit(lsn) {
            assert!(t.elapsed() < Duration::from_secs(10), "not again once the witness can be written");
        }
        let c = tmp("no-witness-copy");
        copy_all(&d, &c);
        let (_, last) = segments(&c).unwrap().into_iter().rfind(|(_, p)| fs::metadata(p).unwrap().len() > 100).unwrap();
        fs::remove_file(last).unwrap();
        assert!(scan(&c, |_, _| ()).is_err_and(|e| e.to_string().contains("damaged")), "a lost segment is not noticed");
        fs::remove_dir_all(c).unwrap();
        w.stop();
        fs::remove_dir_all(d).unwrap();
    }
    /// A witness whose name may not be on the disk yet proves nothing: when the directory could not be synced after its file was made,
    /// the next try must sync it too, not take the file that is there for one that will be found after a crash.
    #[test]
    fn a_witness_whose_directory_was_not_synced_is_not_taken_for_written() {
        let d = tmp("witness-dir");
        let w = Wal::open(&d, 0, 1).unwrap();
        assert!(w.commit(w.append(&[1; 100])));
        fs::remove_file(d.join(END_NAME)).unwrap();
        // The directory can't be synced, now and on the next try.
        PLANT.with(|p| p.set(3));
        let first = w.note(1, w.first());
        let again = w.note(1, w.first());
        PLANT.with(|p| p.set(0));
        w.stop();
        fs::remove_dir_all(d).unwrap();
        assert!(!first, "noted without syncing the directory of a new witness");
        assert!(!again, "noted on the next try, though the directory of the witness was never synced");
    }
    /// The last segment can be gone as a whole, right after a crash, and with it every mark that could prove it.
    #[test]
    fn a_last_segment_that_is_gone_is_noticed_at_once() {
        let d = tmp("last-segment");
        let w = Wal::open(&d, 0, 1).unwrap();
        for i in 1..6 {
            assert!(w.commit(w.append(&[i; 100])));
            let c = tmp("last-segment-copy");
            copy_all(&d, &c);
            // The next one may be there already, empty.
            let (_, last) = segments(&c).unwrap().into_iter().rfind(|(_, p)| fs::metadata(p).unwrap().len() > 100).unwrap();
            assert_eq!(scan(&c, |_, _| ()).unwrap(), w.durable());
            fs::remove_file(last).unwrap();
            assert!(scan(&c, |_, _| ()).is_err_and(|e| e.to_string().contains("damaged")), "segment {i}");
            fs::remove_dir_all(c).unwrap();
        }
        w.stop();
        fs::remove_dir_all(d).unwrap();
    }
    /// A record holds what guests and clients sent. If it looks like a mark, and a crash cuts off the batch before it, that must
    /// not keep the server from starting.
    #[test]
    fn nobody_can_forge_a_mark() {
        let d = tmp("forged");
        let end = log(&d, &[&[1; 100]]);
        let id = read_id(&d).unwrap().unwrap();
        // The position of the body: after the mark of its batch and its own frame.
        let at = end + (MARK_LEN + HEADER + 1) as u64;
        for (guess, found) in [(id ^ 1, false), (id, true)] {
            let c = tmp("forged-copy");
            copy_all(&d, &c);
            log(&c, &[&[&[7][..], &mark(at, guess, at)].concat()]);
            fs::remove_file(c.join(END_NAME)).unwrap();
            change(&c, end + MARK_LEN as u64 + 1, |b| b[0] ^= 1);
            // With the right number it works, so this test looks at the right place.
            assert_eq!(scan(&c, |_, _| ()).is_err(), found);
            fs::remove_dir_all(c).unwrap();
        }
        fs::remove_dir_all(d).unwrap();
    }
    /// What could not be flushed may be in the old file as well, whole or in part. What counts is in the new one.
    #[test]
    fn a_batch_written_again_counts_once() {
        let d = tmp("again");
        let end = log(&d, &[&[1; 100]]);
        let id = read_id(&d).unwrap().unwrap();
        let batch = |c: u8| {
            let mut b = mark(end, id, end);
            frame(&mut b, end + MARK_LEN as u64, &[c; 50]);
            b
        };
        change(&d, end, |b| b[..batch(2).len()].copy_from_slice(&batch(2)));
        // The new file is there and still empty: a crash in between. Nobody was told of the batch.
        let new = d.join(segment_name(end));
        fs::write(&new, []).unwrap();
        assert_eq!(scan(&d, |_, _| ()).unwrap(), end);
        fs::write(&new, batch(3)).unwrap();
        let mut got = vec![];
        scan(&d, |_, b| got.push(b[0])).unwrap();
        assert_eq!(got, [1, 3]);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn group_commit_and_retire() {
        let d = tmp("group");
        let w = Wal::open(&d, 0, 4096).unwrap();
        std::thread::scope(|s| {
            for t in 0..8u8 {
                let w = &w;
                s.spawn(move || (0..200).for_each(|_| assert!(w.commit(w.append(&[t + 1; 40])))));
            }
        });
        assert!(w.syncs.load(Relaxed) < 1600);
        // The next file begins after the last answer, so it may come a moment later than this.
        let t0 = Instant::now();
        while segments(&d).unwrap().len() > 1 {
            assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", segments(&d));
            w.retire(w.durable());
        }
        w.stop();
        fs::remove_dir_all(d).unwrap();
    }
    /// The room set aside for a full disk becomes the next segment. If that fails after it was taken (here the name of the segment
    /// is a directory, and the rename fails), it is set aside again: the next try deleted it, and then a full disk had none left
    /// for deletions. Second outside review, 48037f0.
    #[test]
    fn a_segment_that_fails_gives_the_reserve_back() {
        let d = tmp("reserve");
        let w = Wal::open(&d, 0, 4096).unwrap();
        let had = w.reserved();
        assert!(had > 0, "the control: there is a reserve");
        let start = 1 << 40;
        fs::create_dir_all(d.join(segment_name(start)).join("x")).unwrap();
        assert!(w.new_segment(start, true).is_err(), "the control: the segment can't be made");
        assert_eq!(w.reserved(), had, "the reserve is gone");
        // The same where the file can't be opened (1: out of descriptors) and where the directory can't be synced (2) after the
        // rename: a segment that the log doesn't know of, which the next try would rename over.
        for step in [1, 2] {
            PLANT.with(|p| p.set(step));
            let r = w.new_segment(start + step as u64, true);
            PLANT.with(|p| p.set(0));
            assert!(r.is_err(), "the control: step {step} fails");
            assert_eq!(w.reserved(), had, "step {step}: the reserve is gone");
        }
        w.stop();
        fs::remove_dir_all(d).unwrap();
    }
    /// The control of the test above: with what was set aside not given back (PK_LOSERESERVE=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_reserve_that_is_not_given_back_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_LOSERESERVE", "1");
            }
            let out = c.args(["--exact", "wal::tests::a_segment_that_fails_gives_the_reserve_back"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("the reserve is gone"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// A file of the log that can't be deleted holds up those behind it. Without it the next start found a gap, and lost all after that.
    #[test]
    fn a_file_that_cannot_be_deleted_costs_no_records() {
        let d = tmp("stuck");
        let w = Wal::open(&d, 0, 4096).unwrap();
        for i in 1..=400u32 {
            assert!(w.commit(w.append(&[&[1][..], &i.to_le_bytes().repeat(10)].concat())));
        }
        let first = segments(&d).unwrap().pop_first().unwrap().1;
        let attr = |how: &str| std::process::Command::new("chattr").arg(how).arg(&first).status().is_ok_and(|s| s.success());
        if !attr("+i") {
            return crate::not_run::not_run("no file here can be made one that can't be deleted");
        }
        w.retire(w.durable());
        w.stop();
        let mut last = None;
        let end = scan(&d, |_, b| last = Some(u32::from_le_bytes(b[1..5].try_into().unwrap()))).unwrap();
        attr("-i");
        assert_eq!((last, end), (Some(400), w.durable()));
        // Earlier versions made that gap. The start refuses it and changes nothing; without the files before it, the rest can be read.
        let l = segments(&d).unwrap();
        fs::remove_file(l.values().nth(1).unwrap()).unwrap();
        fs::remove_file(d.join(END_NAME)).unwrap();
        let e = scan(&d, |_, _| ()).unwrap_err().to_string();
        let name = |n: usize| l.values().nth(n).unwrap().file_name().unwrap().to_string_lossy().into_owned();
        assert!(["There is a gap", &name(0), &name(2), "Nothing was changed", "HTTP_API.md"].iter().all(|w| e.contains(w)), "{e}");
        assert_eq!(segments(&d).unwrap().len(), l.len() - 1);
        fs::rename(&first, d.join("old")).unwrap();
        let mut got = vec![];
        let end = scan(&d, |_, b| got.push(u32::from_le_bytes(b[1..5].try_into().unwrap()))).unwrap();
        assert_eq!((got.last(), end), (Some(&400), w.durable()));
        assert!(got.windows(2).all(|w| w[1] == w[0] + 1) && got.len() > 200, "{got:?}");
        fs::rename(d.join("old"), &first).unwrap();
        // Once it can be deleted, it is.
        w.retire(w.durable());
        assert_eq!(segments(&d).unwrap().len(), 1);
        fs::remove_dir_all(d).unwrap();
    }
    #[test]
    fn codec() {
        let mut e = Enc::default();
        e.u(0).u(300).u(u64::MAX).b(b"hi").pairs(&[("a".into(), "b".into())]);
        let mut d = Dec(&e.0);
        assert_eq!((d.u(), d.u(), d.u()), (Some(0), Some(300), Some(u64::MAX)));
        assert_eq!((d.b(), d.pairs().unwrap().len(), d.u()), (Some(&b"hi"[..]), 1, None));
    }
    /// Damage anywhere in the log: what is read is the beginning of what was written, with nothing changed, left out or added.
    #[test]
    fn a_damaged_log_is_a_beginning_or_an_error() {
        let d = tmp("noise");
        let bodies: Vec<Vec<u8>> = (0..40u8).map(|i| vec![i + 1; 1 + i as usize * 7 % 90]).collect();
        for part in bodies.chunks(10) {
            log(&d, &part.iter().map(Vec::as_slice).collect::<Vec<_>>());
        }
        let files: Vec<_> = segments(&d).unwrap().into_values().map(|p| (fs::read(&p).unwrap(), p)).collect();
        let used = |b: &[u8]| b.iter().rposition(|c| *c != 0).unwrap() + 1;
        let (mut r, mut whole, mut refused) = (crate::noise::Noise::new(), 0, 0);
        for _ in 0..crate::noise::rounds(3000) {
            let (b, p) = &files[r.below(files.len())];
            let (u, n) = (used(b), b.len());
            let mut bad = r.damage(&b[..u], &[&b[..HEADER], &b[u - HEADER..u], &[MARK]]);
            bad.extend_from_slice(&b[u..]);
            bad.resize(n, 0);
            fs::write(p, &bad).unwrap();
            let mut got = Vec::new();
            match scan(&d, |_, b| got.push(b.to_vec())) {
                Ok(_) => whole += 1,
                Err(_) => refused += 1,
            }
            assert!(bodies.starts_with(&got), "{} records, not the ones that were written", got.len());
            fs::write(p, b).unwrap();
        }
        assert!(whole > 50 && refused > 50, "{whole} read, {refused} refused: this looks at too little");
        fs::remove_dir_all(d).unwrap();
    }
}
#[cfg(test)]
mod review4 {
    /// A review at 8a92016: segments are written `wal-{start:016x}` only. Another spelling is a file we never wrote (rule 4).
    #[test]
    fn only_the_spelling_we_write_is_a_segment() {
        for other in ["wal-0", "wal-+0", "wal-00000000000000000"] {
            let d = std::env::temp_dir().join(format!("review4-wal-{}-{}", other.len(), std::process::id()));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("wal-0000000000000000"), b"ours").unwrap();
            std::fs::write(d.join(other), b"foreign").unwrap();
            let m = super::segments(&d).unwrap();
            let _ = std::fs::remove_dir_all(&d);
            let names: Vec<_> = m.values().map(|p| p.file_name().unwrap().to_str().unwrap().to_string()).collect();
            assert_eq!(names, ["wal-0000000000000000"], "with {other}");
        }
    }
    /// Control: our own names are segments.
    #[test]
    fn control_our_segments_are_found() {
        let d = std::env::temp_dir().join(format!("review4-walc-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("wal-0000000000000000"), b"a").unwrap();
        std::fs::write(d.join("wal-00000000000000ff"), b"b").unwrap();
        let n = super::segments(&d).unwrap().len();
        let _ = std::fs::remove_dir_all(&d);
        assert_eq!(n, 2);
    }
}
