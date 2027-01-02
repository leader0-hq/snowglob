//! Machines as references to stored pages: one log says which pages each machine has, one file holds them.
//!
//! * `data`           page contents, one per block of 4 KiB, written before or at the same time as the record that needs them.
//! * `log-0`, `log-1` batches of records: STATE (what differs from an earlier state: pages and metadata), HEAD (a machine is
//!   now at that state, which also creates it), DROP, MARK. When one is full, what lives is written to the other.
//! * `SUPER`          which log counts, up to where it was durable, and the format: two places written in turn. `valid.rs` decides with it.
//! * `END`            the same about how far the log goes, without a flush at each commit.
//!
//! All files have their full size from the start, so a full disk cannot stop a store; only its own room can run out. `apply`
//! then fails before it changed anything. A write that fails is repeated until it works (`trouble` tells): same bytes, same
//! place, and nothing counts as durable meanwhile. Asking only for another flush would prove nothing.
//!
//! Contents and records go to the disk at the same time, so that a change costs one wait. A record may then arrive without its
//! contents; nobody was told of it. MARK says up to which state contents are known to be there, and a start looks at the
//! younger ones and ends the log before the first that lacks something.
use snowglob_glint::say;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant};

use imbl::OrdMap;

use crate::io::Buf;
use crate::util::crc32c;
use crate::valid::{choose, newest, next_state, reached, Head, Note, Why};

#[cfg(feature = "tape")]
#[path = "tape.rs"]
pub mod tape;

const PG: usize = 4096;
pub type Page = [u8; PG];

/// The layout of everything below. Whoever changes what is written changes this text, and with it the name of the format.
const LAYOUT: &str =
    "super: seq gen nonce at mark blocks name-length name crc, 2 x 4096; batch: nonce at length crc records, padded to 4096; \
    record: length:u32 kind:u8; state=1: id parent pages meta-length meta (key block crc:u32)*; head=2: machine state; \
    drop=3: machine 0; mark=4: state 0; gen=5, first of a log: gen 0; end: gen nonce at mark crc; block: number, zero=-1, gone=-2; data: blocks of 4096";
const fn hash(s: &str) -> u64 {
    let (b, mut h, mut i) = (s.as_bytes(), 0xcbf2_9ce4_8422_2325u64, 0);
    while i < b.len() {
        h = (h ^ b[i] as u64).wrapping_mul(0x100_0000_01b3);
        i += 1;
    }
    h
}
/// The name of this format, and of what the caller keeps in it.
fn name(inner: &str) -> String {
    format!("store/1/{:016x} {inner}", hash(LAYOUT))
}

const STATE: u8 = 1;
const HEAD: u8 = 2;
const DROP: u8 = 3;
const MARK: u8 = 4;
const GEN: u8 = 5;
const ZERO: u64 = u64::MAX;
const GONE: u64 = u64::MAX - 1;

fn bad(m: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("the store is damaged: {m}"))
}
/// The next free state number after one of value `id`. State numbers are handed out from zero, one at a time, so a number
/// at the ceiling can only come from a damaged or foreign log: refuse it (rule 4) rather than wrap past it or, with
/// overflow checks on, panic the whole process during recovery.
fn after(id: u64) -> io::Result<u64> {
    if id > HIGHEST {
        return Err(bad("a state number at its ceiling"));
    }
    Ok(id + 1)
}
/// No room in the store, or not for whoever this is counted on: it has to be made by dropping machines. Everything else in the store
/// works on.
pub fn no_room(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded)
}
/// The number of blocks in SUPER is the size of a table. The checksum says only that it is what somebody wrote, so it is compared with the
/// files. This is before anything is made of it.
fn sound(dir: &Path, blocks: u64) -> io::Result<()> {
    // What is missing is found out elsewhere, or was accepted as lost. A log has a 64th of the contents at least (`Tree::create`), and tells
    // how large they were if `data` has lost its end.
    let len = |p: PathBuf| std::fs::metadata(p).map_or(0, |m| m.len());
    let log = len(log_path(dir, 0)).max(len(log_path(dir, 1)));
    let most = len(dir.join("data")).max(log.saturating_mul(64)) / PG as u64;
    if blocks == 0 || !blocks.is_multiple_of(64) || blocks > most {
        let m = format!("SUPER speaks of {blocks} blocks, a multiple of 64 up to {most} fits the files. Nothing was changed. Restore the directory from a copy");
        return Err(bad(&m));
    }
    Ok(())
}
/// Numbers of logs, notes and states are counted on from what is found. Nobody gets this far, so there is always a next one.
const HIGHEST: u64 = u64::MAX / 2;
/// There is no room for it.
pub fn full() -> io::Error {
    io::Error::from_raw_os_error(libc::ENOSPC)
}
/// From the pool of `shared::random`, whose call of the system is checked under Miri (scripts/miri.sh).
fn nonce() -> u64 {
    u64::from_le_bytes(crate::shared::random())
}
/// Past the page cache, where the file system can do that. `sync`: each write is durable when it returns.
fn direct(p: &Path, sync: bool) -> io::Result<File> {
    let open = |flags| OpenOptions::new().read(true).write(true).custom_flags(flags).open(p);
    let sync = if sync { libc::O_DSYNC } else { 0 };
    match open(libc::O_DIRECT | sync) {
        Err(e) if e.raw_os_error() == Some(libc::EINVAL) => open(sync),
        r => r,
    }
}
/// One write to a file opened with `sync`, durable when it returns.
fn write(f: &File, what: &'static str, b: &[u8], at: u64) -> io::Result<()> {
    #[cfg(feature = "tape")]
    if let Some(r) = tape::write(f, what, &[(b, at)], || f.write_all_at(b, at)) {
        return r;
    }
    let _ = what;
    f.write_all_at(b, at)
}
/// Flush the names in a directory. If that fails, a later flush proves nothing: the names have to be made anew.
fn sync_names(dir: &Path) -> io::Result<()> {
    #[cfg(feature = "tape")]
    if let Some(r) = tape::names(dir, || File::open(dir)?.sync_all()) {
        return r;
    }
    File::open(dir)?.sync_all()
}

/// Whether a batch of the same log stands behind `pos`, where there is none. A batch is written when the one before it is durable, so
/// one that a crash cut off is the last. The nonce is known to nobody who can write into batches.
fn later_batch(f: &File, nonce: u64, pos: u64, size: u64) -> io::Result<Option<u64>> {
    const PART: u64 = 1 << 20;
    // The log of a large store has a gigabyte, too much to read at every start. A hole is as long as what was lost.
    const REACH: u64 = 64 << 20;
    let mut b = vec![0; PART as usize];
    let mut at = pos.next_multiple_of(PG as u64);
    let end = size.min(at.saturating_add(REACH));
    while at < end {
        let n = PART.min(end - at) as usize;
        f.read_exact_at(&mut b[..n], at)?;
        for i in (0..n.saturating_sub(31)).step_by(PG) {
            let here = at + i as u64;
            if let Some(h) = batch_head(&b[i..], here, size - here - 32).filter(|h| h.nonce == nonce && here > pos) {
                let mut body = vec![0; h.len as usize];
                f.read_exact_at(&mut body, here + 32)?;
                if h.fits(&body) {
                    return Ok(Some(here));
                }
            }
        }
        at += n as u64;
    }
    Ok(None)
}

/// What stands before the records of a batch.
struct BatchHead {
    nonce: u64,
    /// Bytes of records.
    len: u64,
    /// The checksum of the rest of the head and of the records, and that of the former alone.
    crc: u64,
    own: u32,
}
/// The head at the start of `b`, which was read at `pos` with `room` bytes of the log after the head. `None` if it is of another place or
/// names more than there is.
fn batch_head(b: &[u8], pos: u64, room: u64) -> Option<BatchHead> {
    let mut r = Rd(b.get(..32)?);
    let (nonce, p, len, crc) = (r.u().ok()?, r.u().ok()?, r.u().ok()?, r.u().ok()?);
    (p == pos && len <= room).then(|| BatchHead { nonce, len, crc, own: crc32c(0, &b[..24]) })
}
impl BatchHead {
    fn fits(&self, recs: &[u8]) -> bool {
        crc32c(self.own, recs) as u64 == self.crc
    }
}
struct Batch {
    nonce: u64,
    recs: Vec<u8>,
    /// Where the one after it stands.
    next: u64,
}
fn batch_at(f: &File, pos: u64, size: u64) -> io::Result<Option<Batch>> {
    let mut h = [0; 32];
    if pos + 32 > size {
        return Ok(None);
    }
    f.read_exact_at(&mut h, pos)?;
    let Some(h) = batch_head(&h, pos, size - pos - 32) else { return Ok(None) };
    let mut recs = vec![0; h.len as usize];
    f.read_exact_at(&mut recs, pos + 32)?;
    Ok(h.fits(&recs).then(|| Batch { nonce: h.nonce, recs, next: (pos + 32 + h.len).next_multiple_of(PG as u64) }))
}
/// The one of log `nonce`. That there is none is believed only if the disk says it twice: whoever takes the end of the log for nearer than it
/// is writes over what was acknowledged.
fn batch_of(f: &File, pos: u64, size: u64, nonce: u64) -> io::Result<Option<Batch>> {
    if let Some(b) = batch_at(f, pos, size)?.filter(|b| b.nonce == nonce) {
        return Ok(Some(b));
    }
    forget(f, 0, 0);
    Ok(batch_at(f, pos, size)?.filter(|b| b.nonce == nonce))
}
/// What the log in this file says of itself.
fn head(path: &Path) -> io::Result<Option<Head>> {
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let Some(b) = batch_at(&f, 0, size)? else { return Ok(None) };
    if b.recs.len() < 21 || b.recs[4] != GEN {
        return Ok(None);
    }
    let gen = Rd(&b.recs[5..]).u()?;
    let second = batch_of(&f, b.next, size, b.nonce)?;
    let third = second.map(|s| batch_of(&f, s.next, size, b.nonce)).transpose()?.flatten();
    Ok(Some(Head { gen, nonce: b.nonce, third: third.is_some() }))
}
/// Free blocks of the data file, one bit each (1: in use).
struct Space(Mutex<Bits>);
struct Bits {
    words: Vec<u64>,
    /// Where to go on looking.
    at: usize,
    used: u64,
}
impl Space {
    fn lock(&self) -> MutexGuard<'_, Bits> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// `n` blocks as runs, long ones if there are any.
    fn take(&self, n: u64) -> io::Result<Vec<(u64, u64)>> {
        let mut g = self.lock();
        let words = g.words.len();
        if (words * 64) as u64 - g.used < n {
            return Err(full());
        }
        let (mut out, mut left): (Vec<(u64, u64)>, u64) = (vec![], n);
        for whole in [true, false] {
            for i in 0..words {
                if left == 0 {
                    break;
                }
                let w = (g.at + i) % words;
                if g.words[w] == u64::MAX || whole && g.words[w] != 0 {
                    continue;
                }
                for b in w as u64 * 64..w as u64 * 64 + 64 {
                    if left > 0 && g.words[w] >> (b % 64) & 1 == 0 {
                        g.set(b);
                        left -= 1;
                        match out.last_mut() {
                            Some(l) if l.0 + l.1 == b => l.1 += 1,
                            _ => out.push((b, 1)),
                        }
                    }
                }
                if left == 0 {
                    g.at = w;
                }
            }
        }
        Ok(out)
    }
}
impl Bits {
    fn set(&mut self, b: u64) {
        self.words[b as usize / 64] |= 1 << (b % 64);
        self.used += 1;
    }
}
/// Bytes that are counted together, and how many there may be. 0: no limit.
pub struct Account {
    id: String,
    used: AtomicU64,
    max: u64,
}
impl Account {
    pub fn new(id: &str, max: u64) -> Account {
        Account { id: id.into(), used: AtomicU64::new(0), max }
    }
    pub fn id(&self) -> &str {
        &self.id
    }
    pub fn max(&self) -> u64 {
        self.max
    }
    pub fn used(&self) -> u64 {
        self.used.load(Relaxed)
    }
    fn holds(&self, used: u64, fresh: u64, gone: u64) -> bool {
        // What needs less than before is welcome in any case, or there would be no way back.
        self.max == 0 || used.saturating_add(fresh) <= self.max || fresh < gone
    }
    /// Whether `fresh` more bytes fit where `gone` will be given back.
    pub fn fits(&self, fresh: u64, gone: u64) -> bool {
        self.holds(self.used(), fresh, gone)
    }
    /// The same, and take them.
    pub fn take(&self, fresh: u64, gone: u64) -> bool {
        self.used.fetch_update(Relaxed, Relaxed, |u| self.holds(u, fresh, gone).then_some(u + fresh)).is_ok()
    }
    pub fn add(&self, n: u64) {
        self.used.fetch_add(n, Relaxed);
    }
    pub fn sub(&self, n: u64) {
        self.used.fetch_sub(n, Relaxed);
    }
}
/// A block; free again when the last page in it is forgotten.
struct Block {
    no: u64,
    space: Arc<Space>,
    /// Whoever wrote it pays for it until it is free, whoever else refers to it.
    account: OnceLock<Arc<Account>>,
}
impl Drop for Block {
    fn drop(&mut self) {
        if let Some(a) = self.account.get() {
            a.sub(PG as u64);
        }
        let mut g = self.space.lock();
        g.words[self.no as usize / 64] &= !(1 << (self.no % 64));
        g.used -= 1;
    }
}
/// Where a page is. Without a block it is all zeroes.
#[derive(Clone)]
struct Loc {
    block: Option<Arc<Block>>,
    crc: u32,
}
impl Loc {
    fn no(&self) -> u64 {
        self.block.as_ref().map_or(ZERO, |b| b.no)
    }
}
impl PartialEq for Loc {
    fn eq(&self, o: &Loc) -> bool {
        (self.no(), self.crc) == (o.no(), o.crc)
    }
}

/// A machine at one moment. As long as somebody holds it, its pages stay.
pub struct State {
    id: u64,
    pages: OrdMap<u64, Loc>,
    meta: Vec<u8>,
    earlier: Option<Arc<Earlier>>,
}
struct Earlier {
    state: Weak<State>,
    id: u64,
    up: Option<Arc<Earlier>>,
}
impl State {
    pub fn meta(&self) -> &[u8] {
        &self.meta
    }
    /// The numbers of all pages, ascending, with a value that is the same for pages that share their storage.
    pub fn pages(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.pages.iter().map(|(k, l)| (*k, l.no()))
    }
    pub fn has(&self, k: u64) -> bool {
        self.pages.contains_key(&k)
    }
    pub fn len(&self) -> usize {
        self.pages.len()
    }
    pub fn is_empty(&self) -> bool {
        self.pages.is_empty()
    }
    fn earlier(self: &Arc<State>) -> Arc<Earlier> {
        // Skip those nobody holds any more, or the chain would grow with the history.
        let mut up = self.earlier.clone();
        while let Some(u) = up.as_ref().filter(|u| u.state.strong_count() == 0) {
            up = u.up.clone();
        }
        Arc::new(Earlier { state: Arc::downgrade(self), id: self.id, up })
    }
}
impl Drop for Earlier {
    fn drop(&mut self) {
        // Not by recursion: the chain may be long.
        let mut up = self.up.take();
        while let Some(mut u) = up.and_then(Arc::into_inner) {
            up = u.up.take();
        }
    }
}

/// What to do to a machine.
pub enum Op<'a> {
    Put(Put<'a>),
    /// It is gone.
    Drop(u64),
}
/// The machine is now at a new state, which also creates it: that of `parent` with these pages changed (`None`: gone) and this metadata.
pub struct Put<'a> {
    pub machine: u64,
    pub parent: Option<&'a Arc<State>>,
    pub changes: &'a [(u64, Option<&'a Page>)],
    pub meta: &'a [u8],
    /// Who pays for the new pages.
    pub account: Option<&'a Arc<Account>>,
}
struct Mem {
    heads: HashMap<u64, Arc<State>>,
    next: u64,
    /// Records that are not being written yet, and the position after them.
    buf: Vec<u8>,
    end: u64,
    /// The log is on disk up to here.
    logged: u64,
    /// States whose record may be on disk before their contents: position after the record, number.
    pending: BTreeMap<u64, u64>,
    flushing: bool,
    /// Offset of the next batch in the file.
    pos: u64,
    /// How many batches the log has.
    batches: u64,
    log: Arc<File>,
    gen: u64,
    nonce: u64,
    /// While the log is rewritten: records that go to both.
    tee: Option<Vec<u8>>,
    /// States that a record in this log may refer to, and the same for the log being written.
    known: HashSet<u64>,
    tee_known: Option<HashSet<u64>>,
    /// Kept until the record that replaced them is durable: their blocks must not be written before.
    dead: Vec<(u64, Arc<State>)>,
    /// No log that can be seen has a higher number.
    above: u64,
}
/// Pages copied for one write at once, unless less was given (`Tree::hold_at_most`).
const COPY_PAGES: u64 = 1024;
pub struct Tree {
    dir: PathBuf,
    /// Each write durable on return; and without that, for several at once.
    data: File,
    lazy: File,
    /// Through the page cache.
    read: File,
    notes: Arc<Notes>,
    /// It writes them.
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    m: Mutex<Mem>,
    done: Condvar,
    space: Arc<Space>,
    blocks: u64,
    log_size: u64,
    /// Writes that fail at the moment, since when, and why.
    trouble: Mutex<(u32, Option<Instant>, String)>,
    pub written: AtomicU64,
    pub flushes: AtomicU64,
    /// The most bytes of pages copied for one write at once.
    pub copied_at_once: AtomicU64,
    /// Pages copied for one write at once, at most: see `hold_at_most`.
    part: AtomicU64,
}

struct Rd<'a>(&'a [u8]);
impl Rd<'_> {
    fn n<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let (a, b) = self.0.split_first_chunk().ok_or_else(|| bad("a record is too short"))?;
        self.0 = b;
        Ok(*a)
    }
    fn u(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.n()?))
    }
}
/// A record of a batch. `a` and `c` are its two numbers; only a STATE has a body.
struct Rec<'a> {
    kind: u8,
    a: u64,
    c: u64,
    body: &'a [u8],
}
/// The record at the start of `b`, which goes on after it.
fn record<'a>(b: &mut &'a [u8]) -> io::Result<Rec<'a>> {
    let n = u32::from_le_bytes(Rd(b).n()?) as usize;
    let (rec, rest) = b.split_at_checked(n).filter(|_| n >= 21).ok_or_else(|| bad("the length of a record"))?;
    *b = rest;
    let mut r = Rd(&rec[5..]);
    Ok(Rec { kind: rec[4], a: r.u()?, c: r.u()?, body: r.0 })
}
/// The body of a STATE: how many pages it lists, its metadata, and the list.
fn state_body(body: &[u8]) -> io::Result<(u64, &[u8], Rd<'_>)> {
    let mut r = Rd(body);
    let (np, ml) = (r.u()?, r.u()? as usize);
    let (meta, list) = r.0.split_at_checked(ml).ok_or_else(|| bad("the length of metadata"))?;
    Ok((np, meta, Rd(list)))
}
/// Where the contents of a listed page are.
#[derive(Debug, PartialEq)]
enum Spot {
    /// The state has no such page any more.
    Gone,
    Zero,
    Block(u64),
}
/// The next page of a STATE's list, in a store of so many blocks: its number, where it is, and the checksum of its contents.
fn listed(r: &mut Rd, blocks: u64) -> io::Result<(u64, Spot, u32)> {
    let (k, no, crc) = (r.u()?, r.u()?, u32::from_le_bytes(r.n()?));
    let spot = match no {
        GONE => Spot::Gone,
        ZERO => Spot::Zero,
        _ if no >= blocks => return Err(bad("a block outside of the file")),
        _ => Spot::Block(no),
    };
    Ok((k, spot, crc))
}
/// The bytes a state record takes: length, kind, id, parent, page count, meta length, meta, and 20 bytes per page.
fn state_rec_len(meta_len: usize, pages: usize) -> usize {
    4 + 1 + 8 + 8 + 8 + 8 + meta_len + pages * 20
}
fn state_rec(o: &mut Vec<u8>, id: u64, parent: u64, meta: &[u8], pages: impl ExactSizeIterator<Item = (u64, u64, u32)>) {
    let at = o.len();
    o.extend_from_slice(&[0; 4]);
    o.push(STATE);
    for v in [id, parent, pages.len() as u64, meta.len() as u64] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(meta);
    for (k, no, crc) in pages {
        o.extend_from_slice(&k.to_le_bytes());
        o.extend_from_slice(&no.to_le_bytes());
        o.extend_from_slice(&crc.to_le_bytes());
    }
    let n = (o.len() - at) as u32;
    o[at..at + 4].copy_from_slice(&n.to_le_bytes());
}
/// A state record that the reader can take back, refused before the writer is called if its length does not fit the u32.
fn checked_state_rec(
    o: &mut Vec<u8>,
    id: u64,
    parent: u64,
    meta: &[u8],
    pages: impl ExactSizeIterator<Item = (u64, u64, u32)>,
) -> io::Result<()> {
    let len = state_rec_len(meta.len(), pages.len());
    if len > u32::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::StorageFull,
            format!("a state record of {len} bytes cannot be read back, the length is stored as u32; nothing was stored"),
        ));
    }
    state_rec(o, id, parent, meta, pages);
    Ok(())
}
fn small_rec(o: &mut Vec<u8>, kind: u8, a: u64, b: u64) {
    o.extend_from_slice(&21u32.to_le_bytes());
    o.push(kind);
    o.extend_from_slice(&a.to_le_bytes());
    o.extend_from_slice(&b.to_le_bytes());
}
fn batch(nonce: u64, at: u64, recs: &[u8]) -> Buf {
    let mut b = Buf::with_capacity(32 + recs.len());
    for v in [nonce, at, recs.len() as u64] {
        b.extend(&v.to_le_bytes());
    }
    let c = crc32c(crc32c(0, &b), recs);
    b.extend(&(c as u64).to_le_bytes());
    b.extend(recs);
    b.pad(PG);
    b
}
fn log_path(dir: &Path, gen: u64) -> PathBuf {
    dir.join(format!("log-{}", gen % 2))
}
fn superblock(f: &File, n: &Note, blocks: u64, name: &str) -> io::Result<()> {
    let mut b = Buf::with_capacity(PG);
    for v in [n.seq, n.gen, n.nonce, n.at, n.mark, blocks, name.len() as u64] {
        b.extend(&v.to_le_bytes());
    }
    b.extend(name.as_bytes());
    let c = crc32c(0, &b);
    b.extend(&c.to_le_bytes());
    b.pad(PG);
    write(f, "super", &b, n.seq % 2 * PG as u64)
}
/// What a place says, the number of blocks and the name, if it is valid.
fn read_super(b: &[u8]) -> Option<(Note, u64, String)> {
    let mut r = Rd(b);
    let mut u = || r.u().ok();
    let (note, blocks, n) = (Note { seq: u()?, gen: u()?, nonce: u()?, at: u()?, mark: u()? }, u()?, u()?);
    let end = 56usize.checked_add(usize::try_from(n).ok()?)?;
    let crc = u32::from_le_bytes(b.get(end..end.checked_add(4)?)?.try_into().ok()?);
    let name = String::from_utf8(b[56..end].to_vec()).ok()?;
    (blocks > 0 && crc32c(0, &b[..end]) == crc).then_some((note, blocks, name))
}
struct Super {
    notes: [Option<Note>; 2],
    blocks: u64,
    name: String,
}
/// Whoever reads once may get what was there before the last write. The second time it is read from the disk itself, and the later one of
/// each place counts.
fn supers(dir: &Path) -> io::Result<Super> {
    let f = match File::open(dir.join("SUPER")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(bad(&format!("{} is missing", dir.join("SUPER").display()))),
        r => r?,
    };
    let (mut places, mut b) = ([None, None], [0; 2 * PG]);
    for _ in 0..2 {
        let n = f.metadata()?.len().min(b.len() as u64) as usize;
        f.read_exact_at(&mut b[..n], 0)?;
        forget(&f, 0, b.len() as u64);
        for (old, new) in places.iter_mut().zip(b.chunks_exact(PG).map(read_super)) {
            if new.as_ref().map(|n| n.0.seq) > old.as_ref().map(|o: &(Note, u64, String)| o.0.seq) {
                *old = new;
            }
        }
    }
    let notes = places.each_ref().map(|p| p.as_ref().map(|p| p.0));
    let last = newest(notes);
    let (_, blocks, name) = places.into_iter().flatten().find(|p| Some(p.0) == last).ok_or_else(|| {
        bad(&format!(
            "neither place in {} can be read. Nothing was changed. Restore the directory from a copy",
            dir.join("SUPER").display()
        ))
    })?;
    Ok(Super { notes, blocks, name })
}
/// The next read of this comes from the disk, unless it waits to be written there.
fn forget(f: &File, at: u64, len: u64) {
    // SAFETY: plain call on a descriptor we own. It is advice: if it fails, the page cache answers again.
    unsafe { libc::posix_fadvise(f.as_raw_fd(), at as i64, len as i64, libc::POSIX_FADV_DONTNEED) };
}

/// All within one sector, and written by one call.
fn end_note(n: &Note) -> [u8; 36] {
    let mut b = [0; 36];
    for (p, v) in b.chunks_mut(8).zip([n.gen, n.nonce, n.at, n.mark]) {
        p.copy_from_slice(&v.to_le_bytes());
    }
    let c = crc32c(0, &b[..32]);
    b[32..].copy_from_slice(&c.to_le_bytes());
    b
}
/// `None` if there is none that can be read: it only adds to what SUPER says.
fn read_end(dir: &Path) -> Option<Note> {
    let mut b = [0; 36];
    File::open(dir.join("END")).ok()?.read_exact_at(&mut b, 0).ok()?;
    said_at_end(&b)
}
/// What these bytes of END say, if their checksum fits.
fn said_at_end(b: &[u8; 36]) -> Option<Note> {
    let mut r = Rd(b);
    let mut u = || r.u().ok();
    let n = Note { seq: 0, gen: u()?, nonce: u()?, at: u()?, mark: u()? };
    (*b == end_note(&n)).then_some(n)
}

/// For the fuzz target `storage_tree` in `fuzz/`: the functions that a start reads the store's records with, each on plain bytes. No
/// caller in the product.
#[doc(hidden)]
pub mod fuzz {
    use super::*;

    /// A place in SUPER: whether it counts.
    pub fn super_place(b: &[u8]) -> bool {
        read_super(b).is_some()
    }
    /// END: whether it counts.
    pub fn end(b: &[u8]) -> bool {
        b.first_chunk().is_some_and(|b| said_at_end(b).is_some())
    }
    /// The records of the batch at the start of `b`, if its head and its checksum fit.
    pub fn batch(b: &[u8], pos: u64) -> Option<&[u8]> {
        let recs = b.get(32..)?;
        let h = batch_head(b, pos, recs.len() as u64)?;
        let recs = &recs[..h.len as usize];
        h.fits(recs).then_some(recs)
    }
    /// A batch around these records, as the store writes it.
    pub fn batch_of(recs: &[u8], pos: u64) -> Vec<u8> {
        super::batch(7, pos, recs).to_vec()
    }
    /// Every record of a batch, in a store of so many blocks. How many there are, and how many pages they list.
    pub fn records(mut b: &[u8], blocks: u64) -> io::Result<(usize, usize)> {
        let (mut all, mut pages) = (0, 0);
        while !b.is_empty() {
            let r = record(&mut b)?;
            all += 1;
            if r.kind == STATE {
                let (np, _, mut list) = state_body(r.body)?;
                for _ in 0..np {
                    listed(&mut list, blocks)?;
                    pages += 1;
                }
            }
        }
        Ok((all, pages))
    }
}
/// What SUPER says about the log is written again by a thread of its own, so that no commit waits for it.
#[derive(Default)]
struct Want {
    /// What there is to say.
    note: Note,
    /// That was the end.
    end: bool,
    /// The writer has nothing to do, and has to be woken. Doing that at each commit would cost a tenth of its time.
    idle: bool,
    /// When the note was made, on the tape.
    #[cfg(feature = "tape")]
    since: usize,
}
struct Notes {
    sup: File,
    /// The same note through the page cache, at each commit and before anybody hears of it: no flush, about a microsecond. A process that is
    /// killed leaves the last one. After a loss of power it may be an old one, and SUPER says more.
    end: File,
    blocks: u64,
    name: String,
    /// What was written last. Whoever writes holds this.
    last: Mutex<Note>,
    want: Mutex<Want>,
    more: Condvar,
}
/// Not more often than this, and on a slow disk, for a fifth of the time at most: the commits need it too. A log that loses less than what came in
/// this time before a crash looks like one that had not got it.
const NOTE_EVERY: Duration = Duration::from_millis(2);
impl Notes {
    fn want(&self) -> MutexGuard<'_, Want> {
        self.want.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// The log is durable up to `at` and so are contents of states below `mark`.
    fn tell(&self, n: Note) {
        let mut w = self.want();
        if n != w.note {
            w.note = n;
            #[cfg(feature = "tape")]
            {
                w.since = tape::now(&self.end);
            }
            // If this fails, an old one stays there, which says less.
            let _ = write(&self.end, "end", &end_note(&n), 0);
            if w.idle {
                self.more.notify_all();
            }
        }
    }
    /// Durable on return. `again`: the bytes that are there already, if nothing is new.
    fn put(&self, n: Note, again: bool) -> io::Result<()> {
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        // The log was changed meanwhile, and that has been noted.
        if n.gen < last.gen {
            return Ok(());
        }
        let same = Note { seq: last.seq, ..n } == *last;
        if same && !again {
            return Ok(());
        }
        // If this fails, the next one goes to the same place: the other one is still whole.
        let n = Note { seq: if same { last.seq } else { last.seq + 1 }, ..n };
        superblock(&self.sup, &n, self.blocks, &self.name)?;
        *last = n;
        Ok(())
    }
    fn run(&self) {
        let (mut done, mut next) = (Note::default(), Instant::now());
        loop {
            let mut w = self.want();
            while w.note == done && !w.end {
                w.idle = true;
                w = self.more.wait(w).unwrap_or_else(|e| e.into_inner());
            }
            w.idle = false;
            // The first after a rest at once, or a kill soon after the last answer would find an old one.
            while let Some(left) = next.checked_duration_since(Instant::now()).filter(|t| !w.end && !t.is_zero()) {
                w = self.more.wait_timeout(w, left).map_or_else(|e| e.into_inner().0, |r| r.0);
            }
            let (n, end) = (w.note, w.end);
            #[cfg(feature = "tape")]
            let since = w.since;
            #[cfg(feature = "tape")]
            tape::tell(&self.sup, tape::Ev::Decided("super", since));
            drop(w);
            let t = Instant::now();
            let ok = n == done || self.put(n, false).is_ok();
            if ok {
                done = n;
            }
            next = Instant::now() + if ok { NOTE_EVERY.max(t.elapsed() * 4) } else { Duration::from_millis(100) };
            if end {
                return;
            }
        }
    }
}

/// What the log that counts has, as it is read.
struct Found {
    tree: Arc<Tree>,
    /// Blocks of states whose contents may be missing.
    young: HashSet<u64>,
    /// Which record brought each state.
    at: HashMap<u64, u64>,
    /// There is a batch behind the end, here.
    hole: Option<u64>,
    /// Where the last batch begins.
    last: u64,
    mark: u64,
    /// Behind the end stands one of this log that is not whole.
    torn: bool,
}
/// The log to go on with.
struct Pick {
    gen: u64,
    nonce: u64,
    /// It must have reached this byte.
    at: u64,
    /// Contents of states below were there.
    mark: u64,
    /// The last that SUPER said.
    last: Note,
    blocks: u64,
    name: String,
    /// No log has a higher number.
    above: u64,
    /// It is not the right one, but what there is.
    lost: bool,
}
impl Pick {
    fn new(dir: &Path, name: &str, accept_loss: bool) -> io::Result<Pick> {
        let sup = supers(dir)?;
        if sup.name != name {
            let m = format!(
                "{} was written as '{}', but this version reads '{name}'. Nothing was changed. Go on with the version that wrote it, \
                 on a processor of the same kind, or start this one with another data directory",
                dir.display(),
                sup.name
            );
            return Err(io::Error::new(io::ErrorKind::Unsupported, m));
        }
        let last = newest(sup.notes).ok_or_else(|| bad("SUPER"))?;
        let files = [log_path(dir, 0), log_path(dir, 1)];
        let mut logs = [None, None];
        let mut c = Err(Why::NoLog);
        for _ in 0..2 {
            for (l, p) in logs.iter_mut().zip(&files) {
                let new = head(p)?;
                if new.map(|h| (h.gen, h.third)) > l.map(|h: Head| (h.gen, h.third)) {
                    *l = new;
                }
            }
            c = choose(sup.notes, logs);
            if c.is_ok_and(|c| !c.unnamed) {
                break;
            }
            // Once more, from the disk itself.
            files.iter().try_for_each(|p| File::open(p).map(|f| forget(&f, 0, 0)))?;
        }
        let above = logs.iter().flatten().map(|l| l.gen).chain([last.gen]).max().unwrap_or(0);
        sound(dir, sup.blocks)?;
        if above > HIGHEST || sup.notes.iter().flatten().any(|n| n.seq > HIGHEST || n.mark > HIGHEST) {
            return Err(bad("SUPER or a log has a number at its ceiling. Nothing was changed. Restore the directory from a copy"));
        }
        let pick =
            |gen, nonce, at, lost| Pick { gen, nonce, at, mark: last.mark, last, blocks: sup.blocks, name: name.into(), above, lost };
        match c {
            Ok(c) => {
                if c.unnamed {
                    eprintln!(
                        "snowglob: the disk has lost the note that {} counts now; what is in it proves it, and nothing is missing",
                        log_path(dir, c.gen).display()
                    );
                }
                let mut p = pick(c.gen, c.nonce, c.at, false);
                (p.at, p.mark) = reached(&c, read_end(dir).filter(|e| e.mark <= HIGHEST), last.mark);
                Ok(p)
            }
            Err(_) if accept_loss => {
                // The best there is, or nothing.
                let l = logs.into_iter().flatten().max_by_key(|l| l.gen).map_or((last.gen, last.nonce), |l| (l.gen, l.nonce));
                Ok(pick(l.0, l.1, 0, true))
            }
            Err(_) => Err(bad(&format!(
                "{} is not the log that {} names: it is an older one, or can't be read at its beginning. Nothing was changed. Restore the \
                 directory from a copy, or go on with what is left: save a copy and start once with --accept-loss",
                log_path(dir, last.gen).display(),
                dir.join("SUPER").display()
            ))),
        }
    }
}

impl Tree {
    /// Whether there is one in `dir`.
    pub fn exists(dir: &Path) -> bool {
        // A directory without SUPER is a store that was damaged, and no place for a new one.
        std::fs::read_dir(dir).is_ok_and(|mut l| l.next().is_some())
    }
    /// What the one that made it called the contents.
    pub fn name_of(dir: &Path) -> Option<String> {
        supers(dir).ok().map(|s| s.name)
    }
    /// The last states in a store of any contents, without a change to its files. Their pages were not looked at.
    pub fn look(dir: &Path) -> io::Result<HashMap<u64, Arc<State>>> {
        let theirs = Tree::name_of(dir).filter(|n| n.starts_with(&name(""))).ok_or_else(|| bad("SUPER"))?;
        let pick = Pick::new(dir, &theirs, false)?;
        Ok(Tree::replay(dir, &pick, u64::MAX, 0)?.tree.heads())
    }
    /// A new store with room for `bytes` of pages. All of its space is taken now.
    pub fn create(dir: &Path, inner: &str, bytes: u64) -> io::Result<()> {
        // A rewritten log has at most 20 bytes for each page in use, and has to fit into half of its file.
        Tree::create_with(dir, inner, bytes, (bytes / 64).next_multiple_of(1 << 20).max(16 << 20))
    }
    /// The same with logs of `log` bytes each, a multiple of 4096.
    pub fn create_with(dir: &Path, inner: &str, bytes: u64, log: u64) -> io::Result<()> {
        if Tree::exists(dir) {
            return Err(io::Error::new(io::ErrorKind::AlreadyExists, "there is a store already"));
        }
        // Made elsewhere and put in its place by one rename: a store is there as a whole or not at all. If a flush fails, nobody
        // knows which names the disk has, so what was made is given up, and the next try begins with another directory.
        let (up, last) =
            dir.parent().zip(dir.file_name()).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "no place for a store"))?;
        let up = if up.as_os_str().is_empty() { Path::new(".") } else { up };
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(up)?;
        let begins = format!("{}.new-", last.to_string_lossy());
        let old = || -> io::Result<Vec<_>> {
            let l = std::fs::read_dir(up)?.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(&begins));
            Ok(l.map(|e| e.path()).collect())
        };
        let tmp = up.join(format!("{begins}{:016x}", nonce()));
        std::fs::DirBuilder::new().mode(0o700).create(&tmp)?;
        #[cfg(feature = "tape")]
        tape::made(&tmp, dir);
        let blocks = (bytes / PG as u64).next_multiple_of(64).max(64);
        let new = |n: &str, size: u64, fill: bool| -> io::Result<()> {
            #[cfg(feature = "tape")]
            tape::note(dir, tape::Ev::New(n.into()));
            let f = OpenOptions::new().create_new(true).write(true).mode(0o600).open(tmp.join(n))?;
            // SAFETY: plain call on a descriptor we own.
            let r = unsafe { libc::fallocate(f.as_raw_fd(), 0, 0, size as i64) };
            let e = io::Error::last_os_error();
            if r != 0 && e.raw_os_error() != Some(libc::EOPNOTSUPP) {
                return Err(e);
            }
            if r != 0 || fill {
                // Written once, blocks need no change of the file's own metadata later, which makes each flush cheaper.
                let z = vec![0; size.min(1 << 20) as usize];
                (0..size).step_by(z.len()).try_for_each(|at| f.write_all_at(&z[..z.len().min((size - at) as usize)], at))?;
            }
            #[cfg(feature = "tape")]
            if let Some(r) = tape::write(&f, "fill", &[(&vec![0; size as usize], 0)], || f.sync_all()) {
                return r;
            }
            f.sync_all()
        };
        let r = new("data", blocks * PG as u64, false)
            .and_then(|_| new("log-0", log, true))
            .and_then(|_| new("log-1", log, true))
            .and_then(|_| new("SUPER", 2 * PG as u64, true))
            .and_then(|_| new("END", PG as u64, true))
            .and_then(|_| {
                // The first batch, so that a log always says which one it is.
                let (nonce, mut b) = (nonce(), vec![]);
                small_rec(&mut b, GEN, 0, 0);
                let b = batch(nonce, 0, &b);
                write(&direct(&tmp.join("log-0"), true)?, "records", &b, 0)?;
                let n = Note { nonce, at: b.len() as u64, ..Note::default() };
                superblock(&direct(&tmp.join("SUPER"), true)?, &n, blocks, &name(inner))
            })
            .and_then(|_| sync_names(&tmp));
        if let Err(e) = r {
            // It may have been the lack of room.
            let _ = std::fs::remove_dir_all(&tmp);
            // Somebody was killed while making a store, again and again perhaps, and that takes the room.
            let l = old()?;
            if e.kind() != io::ErrorKind::StorageFull || l.is_empty() {
                return Err(e);
            }
            l.iter().try_for_each(std::fs::remove_dir_all)?;
            return Tree::create_with(dir, inner, bytes, log);
        }
        #[cfg(feature = "tape")]
        tape::note(dir, tape::Ev::Placed);
        std::fs::rename(&tmp, dir)?;
        sync_names(up).inspect_err(|_| {
            // Nobody shall find it and go on: it may be missing after a loss of power.
            let _ = std::fs::rename(dir, &tmp);
        })?;
        // What earlier tries left.
        for p in old()? {
            let _ = std::fs::remove_dir_all(p);
        }
        Ok(())
    }
    /// The store in `dir`, after whatever happened to it. One written in another format is refused, and none of its files is touched.
    pub fn open(dir: &Path, inner: &str) -> io::Result<Arc<Tree>> {
        Tree::open_with(dir, inner, false)
    }
    /// `accept_loss`: also if the disk has lost something, without it and what came later.
    pub fn open_with(dir: &Path, inner: &str, accept_loss: bool) -> io::Result<Arc<Tree>> {
        const HELP: &str =
            "Nothing was changed. Restore the directory from a copy, or go on with what is left: save a copy and start once with \
                            --accept-loss";
        if !accept_loss {
            Tree::full_size(dir, &name(inner))?;
        }
        let pick = Pick::new(dir, &name(inner), accept_loss)?;
        let (mut end, mut sure) = (u64::MAX, pick.mark);
        loop {
            let Found { tree: t, young, at, hole, last, mark, torn } = Tree::replay(dir, &pick, end, sure)?;
            let (pos, log) = (t.lock().pos, log_path(dir, pick.gen));
            if let Some(later) = hole.filter(|_| !accept_loss) {
                return Err(bad(&format!(
                    "{} cannot be read at byte {pos}, but there is a later batch at byte {later}, which was written after everything before it \
                     had been acknowledged. The disk has lost something. {HELP}",
                    log.display()
                )));
            }
            if pos < pick.at && !accept_loss {
                return Err(bad(&format!(
                    "{} ends at byte {pos}, and what {} notes about it says that it had reached byte {}. It is an older one, or the disk has lost its end. {HELP}",
                    log.display(),
                    dir.display(),
                    pick.at
                )));
            }
            let cut = hole.is_some() || pick.lost || pos < pick.at;
            // A batch may have arrived without the contents it speaks of. Nobody was told of it or of anything after it: end the
            // log there. Older contents are not looked at here: a database of 1 GB would take a second.
            let mut heads: Vec<Arc<State>> = t.lock().heads.values().cloned().collect();
            heads.sort_by_key(|s| s.id);
            heads.dedup_by_key(|s| s.id);
            // Written again as well, together with the last batch: what is read may have got no further than the page cache or the
            // cache of the disk, if a flush failed or the process was killed before it.
            let mut lost = None;
            for s in &heads {
                let mut again: Vec<(u64, Page)> = vec![];
                match t.each(
                    s,
                    |l| young.contains(&l.no()),
                    |k, p| {
                        again.extend(s.pages[&k].block.as_ref().map(|b| (b.no, *p)));
                        Ok(())
                    },
                ) {
                    // That a disk can't be read now says nothing of what is on it.
                    Err(e) if e.raw_os_error().is_some() => return Err(e),
                    Err(_) => {
                        lost = Some(s);
                        break;
                    }
                    Ok(()) => again.chunks(256).try_for_each(|c| {
                        let pages: Vec<&Page> = c.iter().map(|p| &p.1).collect();
                        t.contents(&c.iter().map(|p| (p.0, 1)).collect::<Vec<_>>(), &pages)
                    })?,
                }
            }
            // A copy of the state in a rewritten log may stand before others, so look for the first bad one again. What the batches
            // that go now have said stays true: contents of states before the mark were there. If they aren't any more, that is
            // damage, and whoever loads them is told. Else each state would be the youngest once, and all of them would go.
            if let Some(s) = lost {
                (end, sure) = (at[&s.id], mark);
                continue;
            }
            if torn || end != u64::MAX {
                eprintln!(
                    "snowglob: what was written last to {} is not complete, and is left out. That is normal if the server or the host went down while \
                     it was written: then nobody was told",
                    dir.display()
                );
            }
            if end == u64::MAX && !cut {
                t.settle(last)?;
            } else {
                // The cut must not come back at the next start, so the log is written anew.
                drop(heads);
                // Over the one before. What was read in SUPER may be in no more than the cache of the disk, if whoever wrote it was killed.
                let last = *t.notes.last.lock().unwrap_or_else(|e| e.into_inner());
                if (last.gen, last.nonce) == (pick.last.gen, pick.last.nonce) {
                    t.notes.put(last, true)?;
                }
                t.compact()?;
            }
            let notes = t.notes.clone();
            *t.writer.lock().unwrap_or_else(|e| e.into_inner()) =
                Some(std::thread::Builder::new().name("store-notes".into()).spawn(move || notes.run())?);
            return Ok(t);
        }
    }
    /// Write the last batch again, which begins at `last`, and what says that this log counts.
    fn settle(&self, last: u64) -> io::Result<()> {
        let mut g = self.lock();
        if last < g.pos {
            let f = File::open(log_path(&self.dir, g.gen))?;
            let b = batch_of(&f, last, self.log_size, g.nonce)?.ok_or_else(|| bad("the last batch changed while it was read"))?;
            write(&g.log, "records", &batch(g.nonce, last, &b.recs), last)?;
        }
        self.notes.put(g.note(), true)?;
        while g.batches < 3 {
            g.pos = self.prove(&g.log, g.nonce, g.pos, g.mark())?;
            g.batches += 1;
        }
        self.notes.tell(g.note());
        Ok(())
    }
    /// A third batch says that SUPER has named this log, so that it counts even if SUPER loses that. It has to be there before anything is written
    /// over the other log: that one may be all that an older place in SUPER knows of. Returns where the next batch goes.
    fn prove(&self, log: &File, nonce: u64, pos: u64, mark: u64) -> io::Result<u64> {
        let mut r = vec![];
        small_rec(&mut r, MARK, mark, 0);
        let b = batch(nonce, pos, &r);
        write(log, "proof", &b, pos)?;
        self.written.fetch_add(b.len() as u64, Relaxed);
        Ok(pos + b.len() as u64)
    }
    /// All files have their size from the start. One that is shorter has lost something, and nobody could tell what.
    fn full_size(dir: &Path, name: &str) -> io::Result<()> {
        let sup = supers(dir)?;
        // Of another format it is not known how it should be.
        if sup.name != name {
            return Ok(());
        }
        sound(dir, sup.blocks)?;
        let len = |p: &Path| match std::fs::metadata(p) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                Err(bad(&format!("{} is missing. Nothing was changed. Restore the directory from a copy", p.display())))
            }
            r => r.map(|m| m.len()),
        };
        let logs = [log_path(dir, 0), log_path(dir, 1)];
        let log = len(&logs[0])?.max(len(&logs[1])?);
        let [a, b] = logs;
        for (p, want) in [
            (dir.join("SUPER"), 2 * PG as u64),
            (dir.join("END"), PG as u64),
            (dir.join("data"), sup.blocks.saturating_mul(PG as u64)),
            (a, log),
            (b, log),
        ] {
            let n = len(&p)?;
            if n < want {
                return Err(bad(&format!(
                    "{} has {n} bytes and should have {want}. Nothing was changed. Restore the directory from a copy, or go on with what is \
                     left: save a copy and start once with --accept-loss",
                    p.display()
                )));
            }
        }
        Ok(())
    }
    /// The store as of its first `end` records. States from the last mark on are young, or from `sure` on, if that is later.
    fn replay(dir: &Path, pick: &Pick, end: u64, sure: u64) -> io::Result<Found> {
        let (gen, nonce, blocks) = (pick.gen, pick.nonce, pick.blocks);
        let space = Arc::new(Space(Mutex::new(Bits { words: vec![0; blocks as usize / 64], at: 0, used: 0 })));
        let mut used: HashMap<u64, Arc<Block>> = HashMap::new();
        let path = log_path(dir, gen);
        let rd = File::open(&path)?;
        let log_size = rd.metadata()?.len();
        let (mut states, mut heads) = (HashMap::<u64, Arc<State>>::new(), HashMap::new());
        let (mut pos, mut next, mut mark, mut count) = (0u64, 1, sure, 0u64);
        let mut young: Vec<(u64, Vec<u64>)> = vec![];
        let mut at = HashMap::new();
        let (mut last, mut batches) = (0, 0u64);
        // Up to the first batch that does not fit.
        while let Some(batch) = batch_of(&rd, pos, log_size, nonce)? {
            let mut b = &batch.recs[..];
            while !b.is_empty() {
                let Rec { kind, a, c, body } = record(&mut b)?;
                count += 1;
                if count > end {
                    // Numbers of states that were cut off are not used again.
                    next = next.max(if kind == STATE { after(a)? } else { 0 });
                    continue;
                }
                match kind {
                    STATE => {
                        let (id, (np, meta, mut list)) = (a, state_body(body)?);
                        let parent = if c == 0 { None } else { Some(states.get(&c).ok_or_else(|| bad("an unknown state"))?) };
                        let mut pages = parent.map_or_else(OrdMap::new, |p| p.pages.clone());
                        let mut new = vec![];
                        for _ in 0..np {
                            let (k, spot, crc) = listed(&mut list, blocks)?;
                            let block = match spot {
                                Spot::Gone => {
                                    pages.remove(&k);
                                    continue;
                                }
                                Spot::Zero => None,
                                Spot::Block(no) => {
                                    new.push(no);
                                    let make = || {
                                        space.lock().set(no);
                                        Arc::new(Block { no, space: space.clone(), account: OnceLock::new() })
                                    };
                                    Some(used.entry(no).or_insert_with(make).clone())
                                }
                            };
                            pages.insert(k, Loc { block, crc });
                        }
                        let earlier = parent.map(State::earlier);
                        young.push((id, new));
                        at.entry(id).or_insert(count - 1);
                        next = next.max(after(id)?);
                        states.insert(id, Arc::new(State { id, pages, meta: meta.into(), earlier }));
                    }
                    HEAD => {
                        heads.insert(a, states.get(&c).ok_or_else(|| bad("an unknown state"))?.clone());
                    }
                    DROP => {
                        heads.remove(&a);
                    }
                    MARK => mark = a.max(sure),
                    GEN if a == gen && pos == 0 => {}
                    _ => return Err(bad("an unknown record")),
                }
            }
            young.retain(|y| y.0 >= mark);
            last = pos;
            pos = batch.next;
            batches += 1;
        }
        let hole = later_batch(&rd, nonce, pos, log_size)?;
        let mut h = [0; 16];
        let torn =
            pos + 32 <= log_size && rd.read_exact_at(&mut h, pos).map(|()| h[..8] == nonce.to_le_bytes() && h[8..] == pos.to_le_bytes())?;
        let known = states.keys().copied().collect();
        // Blocks that only they had are free.
        drop(states);
        drop(used);
        let data = dir.join("data");
        let m = Mem {
            heads,
            next: next_state(sure, next),
            buf: vec![],
            end: 0,
            logged: 0,
            pending: BTreeMap::new(),
            flushing: false,
            pos,
            batches,
            log: Arc::new(direct(&path, true)?),
            gen,
            nonce,
            tee: None,
            known,
            tee_known: None,
            dead: vec![],
            above: pick.above,
        };
        let t = Tree {
            data: direct(&data, true)?,
            lazy: direct(&data, false)?,
            read: File::open(&data)?,
            notes: Arc::new(Notes {
                sup: direct(&dir.join("SUPER"), true)?,
                // Only with `accept_loss` it can be missing here.
                end: OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).open(dir.join("END"))?,
                blocks,
                name: pick.name.clone(),
                // The log that was picked, whatever stands there.
                last: Mutex::new(if (pick.last.gen, pick.last.nonce) == (gen, nonce) {
                    pick.last
                } else {
                    Note { seq: pick.last.seq, gen, ..Note::default() }
                }),
                want: Mutex::default(),
                more: Condvar::new(),
            }),
            writer: Mutex::default(),
            m: Mutex::new(m),
            done: Condvar::new(),
            space,
            blocks,
            log_size,
            dir: dir.into(),
            trouble: Mutex::default(),
            written: AtomicU64::new(0),
            flushes: AtomicU64::new(0),
            copied_at_once: AtomicU64::new(0),
            part: AtomicU64::new(COPY_PAGES),
        };
        Ok(Found { tree: Arc::new(t), young: young.into_iter().flat_map(|y| y.1).collect(), at, hole, last, mark, torn })
    }
    fn lock(&self) -> MutexGuard<'_, Mem> {
        self.m.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn wait<'a>(&self, g: MutexGuard<'a, Mem>) -> MutexGuard<'a, Mem> {
        self.done.wait(g).unwrap_or_else(|e| e.into_inner())
    }
    /// Do it until it works. Only for writes that may be done twice.
    fn insist(&self, mut f: impl FnMut() -> io::Result<()>) {
        let trouble = || self.trouble.lock().unwrap_or_else(|e| e.into_inner());
        let mut failed = false;
        while let Err(e) = f() {
            let mut t = trouble();
            if !failed {
                (t.0, failed) = (t.0 + 1, true);
                t.1.get_or_insert_with(Instant::now);
                say!(
                    "",
                    "store",
                    "snowglob: a write to {} fails: {e}. It is repeated until it works; nothing is acknowledged meanwhile",
                    self.dir.display()
                );
            }
            t.2 = e.to_string();
            drop(t);
            std::thread::sleep(Duration::from_millis(50));
        }
        if failed {
            let mut t = trouble();
            t.0 -= 1;
            if t.0 == 0 {
                let long = t.1.take().map_or(0., |t| t.elapsed().as_secs_f64());
                say!("", "store is well again", "snowglob: writes to {} work again after {long:.1} s: it goes on", self.dir.display());
            }
        }
    }
    /// For how long and why nothing gets durable at the moment, if a write fails.
    pub fn trouble(&self) -> Option<(Duration, String)> {
        let t = self.trouble.lock().unwrap_or_else(|e| e.into_inner());
        t.1.map(|since| (since.elapsed(), t.2.clone()))
    }
    /// All machines and where they are.
    pub fn heads(&self) -> HashMap<u64, Arc<State>> {
        self.lock().heads.clone()
    }
    pub fn head(&self, m: u64) -> Option<Arc<State>> {
        self.lock().heads.get(&m).cloned()
    }

    /// How many blocks of those that `p` writes anew get free by it: `a` pays for them, and no other machine has them, nor will by one of `ops`.
    /// Only as much as says whether it is more than `enough`. It asks each machine for each page, so this is for whoever is at the limit.
    fn frees(&self, p: &Put, a: &Arc<Account>, ops: &[Op], enough: u64) -> u64 {
        let heads = self.lock().heads.clone();
        let Some(was) = p.parent.filter(|s| heads.get(&p.machine).is_some_and(|h| h.id == s.id)) else { return 0 };
        let paid = |b: &Arc<Block>| b.account.get().is_some_and(|x| Arc::ptr_eq(x, a)).then_some(b.no);
        let mut l: Vec<(u64, u64)> = p.changes.iter().filter_map(|c| Some((c.0, paid(was.pages.get(&c.0)?.block.as_ref()?)?))).collect();
        let copies = ops.iter().filter_map(|o| match o {
            Op::Put(o) if o.machine != p.machine => o.parent,
            _ => None,
        });
        for s in heads.iter().filter(|h| *h.0 != p.machine).map(|h| h.1).chain(copies) {
            if l.len() as u64 <= enough {
                break;
            }
            // Who has a block has it under the same number.
            l.retain(|(k, no)| s.pages.get(k).is_none_or(|x| x.no() != *no));
        }
        l.len() as u64
    }

    /// Do all of `ops`, in this order. They are durable on return, after one wait for the disk, together with those that other
    /// threads bring meanwhile. If it fails, nothing has changed. The result has the new states, in the order of the `Op::Put`s.
    pub fn apply(&self, ops: &[Op]) -> io::Result<Vec<Arc<State>>> {
        let puts = || ops.iter().filter_map(|o| if let Op::Put(p) = o { Some(p) } else { None });
        let zero = |p: &Page| p.iter().all(|b| *b == 0);
        let n = puts().flat_map(|p| p.changes).filter_map(|c| c.1).filter(|p| !zero(p)).count();
        let runs = if n == 0 { vec![] } else { self.space.take(n as u64)? };
        // From here on they free themselves if we give up.
        let blocks: Vec<Arc<Block>> = runs
            .iter()
            .flat_map(|r| r.0..r.0 + r.1)
            .map(|no| Arc::new(Block { no, space: self.space.clone(), account: OnceLock::new() }))
            .collect();
        let mut left = blocks.into_iter();
        let mut out: Vec<&Page> = Vec::with_capacity(n);
        let mut need = 200;
        type Todo = (OrdMap<u64, Loc>, Vec<(u64, u64, u32)>);
        let mut todo: Vec<Todo> = vec![];
        for p in puts() {
            let rec_len = state_rec_len(p.meta.len(), p.changes.len());
            if rec_len > u32::MAX as usize {
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!("a state record of {rec_len} bytes cannot be read back, the length is stored as u32; nothing was stored"),
                ));
            }
            if let Some(a) = p.account {
                let fresh = p.changes.iter().filter_map(|c| c.1).filter(|p| !zero(p)).count() as u64;
                let had = |k: &u64| p.parent.and_then(|p| p.pages.get(k)).is_some_and(|l| l.block.is_some());
                let gone = p.changes.iter().filter(|c| had(&c.0)).count() as u64;
                let bytes = fresh * PG as u64;
                // Above the limit it counts what really gets free. The bytes are taken first: from then on no copy of the same account is made.
                let mut fits = a.take(bytes, 0);
                if !fits && gone > fresh {
                    a.add(bytes);
                    fits = fresh == 0 || self.frees(p, a, ops, fresh) > fresh;
                    if !fits {
                        a.sub(bytes);
                    }
                }
                if !fits {
                    return Err(io::Error::new(io::ErrorKind::QuotaExceeded, format!("{} has used its share", a.id)));
                }
                // From here on each block gives back its part.
                for b in left.as_slice().iter().take(fresh as usize) {
                    let _ = b.account.set(a.clone());
                }
            }
            let mut pages = p.parent.map_or_else(OrdMap::new, |p| p.pages.clone());
            let mut list = Vec::with_capacity(p.changes.len());
            for (k, page) in p.changes {
                let Some(page) = page else {
                    pages.remove(k);
                    list.push((*k, GONE, 0));
                    continue;
                };
                let loc = if zero(page) {
                    Loc { block: None, crc: 0 }
                } else {
                    out.push(page);
                    Loc { block: left.next(), crc: crc32c(0, &page[..]) }
                };
                list.push((*k, loc.no(), loc.crc));
                pages.insert(*k, loc);
            }
            need += p.meta.len() + list.len() * 20 + 100;
            todo.push((pages, list));
        }
        // Room for the records first: after they are in the log, a failure could not be undone.
        let mut g = self.lock();
        for again in [true, false] {
            if g.pos + 2 * (g.buf.len() + need) as u64 + self.log_size / 8 <= self.log_size || todo.is_empty() {
                break;
            }
            drop(g);
            if !again {
                // Pages may have room: what describes them has not, which grows with the number of files and not with their size.
                let mib = |n: u64| n.div_ceil(1 << 20);
                return Err(io::Error::new(
                    io::ErrorKind::StorageFull,
                    format!("a record of {} MiB doesn't fit into the store's log of {} MiB", mib(need as u64), mib(self.log_size)),
                ));
            }
            self.compact()?;
            g = self.lock();
        }
        let first = g.next;
        let mut lsn = g.end;
        let (mut made, mut old) = (vec![], vec![]);
        let mut todo = todo.into_iter();
        for o in ops {
            let (m, new) = match o {
                Op::Drop(m) => {
                    let mut b = vec![];
                    small_rec(&mut b, DROP, *m, 0);
                    lsn = g.append(&b);
                    (*m, None)
                }
                Op::Put(p) => {
                    let (pages, list) = todo.next().expect("one for each");
                    let id = g.next;
                    g.next += 1;
                    if let Some(p) = p.parent {
                        g.ensure(p)?;
                    }
                    let s = Arc::new(State { id, pages, meta: p.meta.into(), earlier: p.parent.map(State::earlier) });
                    g.knows(id);
                    let mut b = Vec::with_capacity(100 + p.meta.len() + list.len() * 20);
                    checked_state_rec(&mut b, id, p.parent.map_or(0, |p| p.id), p.meta, list.into_iter())?;
                    small_rec(&mut b, HEAD, p.machine, id);
                    lsn = g.append(&b);
                    made.push(s.clone());
                    (p.machine, Some(s))
                }
            };
            old.extend(match new {
                Some(s) => g.heads.insert(m, s),
                None => g.heads.remove(&m),
            });
        }
        // All of them are needed until all of this is durable: contents may be missing for any of the records.
        g.dead.extend(old.into_iter().map(|o| (lsn, o)));
        #[cfg(feature = "tape")]
        tape::tell(&self.data, tape::Ev::Made(lsn, runs.clone()));
        if out.is_empty() {
            drop(g);
            self.commit(lsn);
            #[cfg(feature = "tape")]
            tape::tell(&self.data, tape::Ev::Told(lsn));
            return Ok(made);
        }
        g.pending.insert(lsn, first);
        drop(g);
        let contents = || {
            self.insist(|| self.contents(&runs, &out));
            self.written.fetch_add((out.len() * PG) as u64, Relaxed);
            let mut g = self.lock();
            g.pending.remove(&lsn);
            self.notes.tell(g.note());
            let gone = g.give_up();
            self.done.notify_all();
            drop(g);
            drop(gone);
        };
        std::thread::scope(|sc| {
            // Beside the log. If the host has no thread for it, one after the other.
            if std::thread::Builder::new().spawn_scoped(sc, contents).is_err() {
                contents();
            }
            self.commit(lsn);
        });
        #[cfg(feature = "tape")]
        tape::tell(&self.data, tape::Ev::Told(lsn));
        if out.len() > 1024 {
            // The next start would look at all of this again, unless a mark says that it is there.
            let mut b = vec![];
            small_rec(&mut b, MARK, 0, 0);
            let lsn = self.lock().append(&b);
            self.commit(lsn);
        }
        Ok(made)
    }
    /// Write pages to these blocks and make them durable, with one flush however scattered they are.
    fn contents(&self, runs: &[(u64, u64)], pages: &[&Page]) -> io::Result<()> {
        // No more than this is copied at a time.
        let part = self.part.load(Relaxed);
        let mut rest = pages;
        let mut parts: Vec<(&[&Page], u64)> = vec![];
        for &(from, n) in runs {
            for at in (from..from + n).step_by(part as usize) {
                let (a, b) = rest.split_at((from + n - at).min(part) as usize);
                rest = b;
                parts.push((a, at * PG as u64));
            }
        }
        let copy = |b: &mut Buf, pages: &[&Page]| {
            b.clear();
            pages.iter().for_each(|p| b.extend(&p[..]));
        };
        let all = || {
            let mut b = Buf::with_capacity(pages.len().min(part as usize) * PG);
            self.copied_at_once.fetch_max(b.capacity() as u64, Relaxed);
            if let [(p, at)] = parts[..] {
                copy(&mut b, p);
                return self.data.write_all_at(&b, at);
            }
            for (p, at) in &parts {
                copy(&mut b, p);
                self.lazy.write_all_at(&b, *at)?;
            }
            self.lazy.sync_data()
        };
        #[cfg(feature = "tape")]
        {
            let bytes: Vec<Vec<u8>> = parts.iter().map(|(p, _)| p.iter().flat_map(|p| p.iter().copied()).collect()).collect();
            let list: Vec<(&[u8], u64)> = bytes.iter().zip(&parts).map(|(b, p)| (&b[..], p.1)).collect();
            if let Some(r) = tape::write(&self.data, "contents", &list, all) {
                return r;
            }
        }
        all()
    }
    /// Wait until everything before `lsn` is on disk. One waiter writes for all.
    fn commit(&self, lsn: u64) {
        let mut g = self.lock();
        loop {
            if g.durable() >= lsn {
                return;
            }
            // The log is there and only contents are missing: their writers will tell.
            if g.flushing || g.logged >= lsn {
                g = self.wait(g);
                continue;
            }
            if g.pos + g.buf.len() as u64 + 8192 > self.log_size {
                // `apply` keeps more room than this, so only small records can get here. Rewriting fails while there is too much
                // in the store; then those who delete machines make room.
                drop(g);
                if self.compact().is_err() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                g = self.lock();
                continue;
            }
            g.flushing = true;
            // The mark as it is now: a state appended during the yield has a higher number, so it still holds for the records taken
            // after it. Taken later, contents that end meanwhile move it past states that a start would otherwise look at, and
            // `a_start_writes_super_again_before_it_writes_over_the_log_before` (tests/power.rs) no longer finds a record without them.
            let mark = g.mark();
            drop(g);
            // Where a write returns at once, give threads that commit at the same time a chance to
            // append their records, so that one flush covers them all and not each its own.
            std::thread::yield_now();
            g = self.lock();
            if g.pos + g.buf.len() as u64 + 8192 > self.log_size {
                g.flushing = false;
                self.done.notify_all();
                drop(g);
                if self.compact().is_err() {
                    std::thread::sleep(Duration::from_millis(50));
                }
                g = self.lock();
                continue;
            }
            let mut recs = std::mem::take(&mut g.buf);
            small_rec(&mut recs, MARK, mark, 0);
            let (end, pos, log) = (g.end, g.pos, g.log.clone());
            #[cfg(feature = "tape")]
            tape::decided(&self.data, "records");
            let b = batch(g.nonce, pos, &recs);
            drop(g);
            self.insist(|| write(&log, "records", &b, pos));
            self.written.fetch_add(b.len() as u64, Relaxed);
            self.flushes.fetch_add(1, Relaxed);
            g = self.lock();
            g.flushing = false;
            g.pos += b.len() as u64;
            #[cfg(feature = "tape")]
            tape::tell(&self.data, tape::Ev::Counts);
            g.batches += 1;
            g.logged = end;
            self.notes.tell(g.note());
            let gone = g.give_up();
            self.done.notify_all();
            if !gone.is_empty() {
                drop(g);
                drop(gone);
                g = self.lock();
            }
        }
    }
    /// Write all living states to the other log and switch to it. Commits go on in the old one until the switch. Fails, with nothing
    /// changed, if they would not leave half of it free.
    pub fn compact(&self) -> io::Result<()> {
        let mut g = self.lock();
        while g.flushing {
            g = self.wait(g);
        }
        if g.tee.is_some() {
            while g.tee.is_some() {
                g = self.wait(g);
            }
            return Ok(());
        }
        let heads = g.heads.clone();
        // In the other file, and higher than any that a start can find.
        let next = g.above.max(g.gen) + 1;
        let gen = if next % 2 == g.gen % 2 { next + 1 } else { next };
        // Records in `buf` are part of `heads`; those that follow go to both logs.
        let (mark, here) = (g.mark(), g.end);
        #[cfg(feature = "tape")]
        tape::decided(&self.data, "rewrite");
        g.tee = Some(vec![]);
        g.tee_known = Some(heads.values().map(|s| s.id).collect());
        drop(g);
        let mut live: Vec<&Arc<State>> = heads.values().collect();
        live.sort_by_key(|s| s.id);
        live.dedup_by_key(|s| s.id);
        let ids: HashSet<u64> = live.iter().map(|s| s.id).collect();
        let mut out = vec![];
        small_rec(&mut out, GEN, gen, 0);
        let empty = OrdMap::new();
        for s in &live {
            // Differences to the nearest earlier state that some machine still points to.
            let mut a = s.earlier.clone();
            let up = loop {
                let Some(x) = a else { break None };
                match x.state.upgrade().filter(|_| ids.contains(&x.id)) {
                    Some(u) => break Some(u),
                    None => a = x.up.clone(),
                }
            };
            use imbl::ordmap::DiffItem::*;
            let from = up.as_ref().map_or(&empty, |u| &u.pages);
            let ch: Vec<(u64, u64, u32)> = from
                .diff(&s.pages)
                .map(|d| match d {
                    Add(k, l) | Update { new: (k, l), .. } => (*k, l.no(), l.crc),
                    Remove(k, _) => (*k, GONE, 0),
                })
                .collect();
            if let Err(e) = checked_state_rec(&mut out, s.id, up.map_or(0, |u| u.id), &s.meta, ch.into_iter()) {
                // Or everyone who wants to rewrite it later waits for us.
                let mut g = self.lock();
                (g.tee, g.tee_known) = (None, None);
                self.done.notify_all();
                return Err(e);
            }
        }
        heads.iter().for_each(|(m, s)| small_rec(&mut out, HEAD, *m, s.id));
        small_rec(&mut out, MARK, mark, 0);
        let nonce = nonce();
        let b = batch(nonce, 0, &out);
        let log = if b.len() as u64 * 2 < self.log_size { direct(&log_path(&self.dir, gen), true) } else { Err(full()) };
        let log = log.inspect_err(|_| {
            // Or everyone who wants to rewrite it later waits for us.
            let mut g = self.lock();
            (g.tee, g.tee_known) = (None, None);
            self.done.notify_all();
        })?;
        self.insist(|| write(&log, "rewrite", &b, 0));
        self.written.fetch_add(b.len() as u64, Relaxed);
        let mut g = self.lock();
        // A state without contents would stand before machines that were acknowledged long ago, and a start that ends the log there
        // would lose them. So contents of everything in the new log come first; what follows is in the order of the old one.
        while g.flushing || g.pending.keys().next().is_some_and(|&l| l <= here) {
            g = self.wait(g);
        }
        let mut pos = b.len() as u64;
        let mut tee = g.tee.take().unwrap_or_default();
        small_rec(&mut tee, MARK, g.mark(), 0);
        #[cfg(feature = "tape")]
        tape::decided(&self.data, "rest of rewrite");
        g.known = g.tee_known.take().unwrap_or_default();
        let b = batch(nonce, pos, &tee);
        self.insist(|| write(&log, "rest of rewrite", &b, pos));
        pos += b.len() as u64;
        let note = Note { seq: 0, gen, nonce, at: pos, mark: g.mark() };
        self.insist(|| self.notes.put(note, false));
        self.insist(|| {
            pos = self.prove(&log, nonce, note.at, note.mark)?;
            Ok(())
        });
        let note = Note { at: pos, ..note };
        (g.log, g.gen, g.nonce, g.pos, g.batches, g.above) = (Arc::new(log), gen, nonce, pos, 3, gen);
        self.notes.tell(note);
        g.buf.clear();
        g.logged = g.end;
        let dead = g.give_up();
        self.done.notify_all();
        drop(g);
        drop(dead);
        Ok(())
    }
    /// After a start: `a` pays for the pages of `s` that nobody pays for yet.
    pub fn charge(&self, s: &State, a: &Arc<Account>) {
        for b in s.pages.iter().filter_map(|(_, l)| l.block.as_ref()) {
            if b.account.set(a.clone()).is_ok() {
                a.add(PG as u64);
            }
        }
    }
    /// For each machine: the bytes of its pages, and of those that nobody else has, which are free once it is gone.
    pub fn holdings(&self) -> HashMap<u64, (u64, u64)> {
        let heads = self.heads();
        let mut n = vec![0u8; self.blocks as usize];
        let blocks = |s: &State| s.pages.iter().filter_map(|(_, l)| l.block.as_ref().map(|b| b.no as usize)).collect::<Vec<_>>();
        // Two numbers of one machine may stand for the same block.
        let own = |s: &State| {
            let mut b = blocks(s);
            b.sort_unstable();
            b.dedup();
            b
        };
        heads.values().for_each(|s| own(s).into_iter().for_each(|b| n[b] = n[b].saturating_add(1)));
        let count = |s: &State| {
            let b = own(s);
            let alone = b.iter().filter(|b| n[**b] == 1).count();
            ((b.len() * PG) as u64, (alone * PG) as u64)
        };
        heads.iter().map(|(m, s)| (*m, count(s))).collect()
    }
    /// The end: SUPER says how far everything went when this returns, and nobody writes to it any more. A disk that fails is tried once.
    /// No more than about so many bytes of pages are copied for one write at once (`Log::hold_at_most`): what a server behind a front
    /// is given is its part of the host. At least 16 pages, at most `COPY_PAGES`.
    pub fn hold_at_most(&self, bytes: usize) {
        self.part.store(((bytes / PG) as u64).clamp(16, COPY_PAGES), Relaxed);
    }
    pub fn rest(&self) {
        if let Some(w) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take() {
            self.notes.want().end = true;
            self.notes.more.notify_all();
            let _ = w.join();
        }
    }
    /// Bytes for pages: in use and in all.
    pub fn usage(&self) -> (u64, u64) {
        (self.space.lock().used * PG as u64, self.blocks * PG as u64)
    }

    /// All pages of `s` whose key `want` accepts, in the order of the file.
    pub fn load(&self, s: &State, want: impl Fn(u64) -> bool, mut f: impl FnMut(u64, &Page)) -> io::Result<()> {
        let mut v: Vec<(u64, &Loc)> = s.pages.iter().filter(|p| want(*p.0)).map(|(k, l)| (*k, l)).collect();
        v.sort_unstable_by_key(|x| x.1.no());
        self.read_in(&v, |k, p| {
            f(k, p);
            Ok(())
        })
    }
    fn each(&self, s: &State, want: impl Fn(&Loc) -> bool, f: impl FnMut(u64, &Page) -> io::Result<()>) -> io::Result<()> {
        let mut v: Vec<(u64, &Loc)> = s.pages.iter().filter(|p| want(p.1)).map(|(k, l)| (*k, l)).collect();
        v.sort_unstable_by_key(|x| x.1.no());
        self.read_in(&v, f)
    }
    /// Read pages sorted by block in as few pieces as reasonable, and check them.
    fn read_in(&self, v: &[(u64, &Loc)], mut f: impl FnMut(u64, &Page) -> io::Result<()>) -> io::Result<()> {
        let stored = v.partition_point(|x| x.1.block.is_some());
        let (v, zero) = v.split_at(stored);
        let (mut i, mut b) = (0, vec![]);
        while i < v.len() {
            let from = v[i].1.no();
            let n =
                v[i..].iter().zip(v[i..].iter().skip(1)).take_while(|(a, b)| b.1.no() - a.1.no() <= 16 && b.1.no() - from < 1024).count()
                    + 1;
            let part = &v[i..i + n];
            b.resize((part[n - 1].1.no() - from + 1) as usize * PG, 0);
            self.read.read_exact_at(&mut b, from * PG as u64)?;
            for (k, l) in part {
                let p: &Page = b[(l.no() - from) as usize * PG..].first_chunk().expect("read whole");
                if crc32c(0, p) == l.crc {
                    f(*k, p)?;
                    continue;
                }
                // It may have been what was there before. Once more, from the disk itself.
                let (mut p, at) = ([0; PG], l.no() * PG as u64);
                forget(&self.read, at, PG as u64);
                self.read.read_exact_at(&mut p, at)?;
                if crc32c(0, &p) != l.crc {
                    return Err(bad(&format!("contents of page {k:#x}")));
                }
                f(*k, &p)?;
            }
            i += n;
        }
        zero.iter().try_for_each(|(k, _)| f(*k, &[0; PG]))
    }
}
impl Drop for Tree {
    fn drop(&mut self) {
        self.rest();
    }
}
impl Mem {
    /// What SUPER may say by now.
    fn note(&self) -> Note {
        Note { seq: 0, gen: self.gen, nonce: self.nonce, at: self.pos, mark: self.mark() }
    }
    /// Everything before this is on disk, contents too. Only this counts for answers and for freeing blocks.
    fn durable(&self) -> u64 {
        self.pending.keys().next().map_or(self.logged, |&p| self.logged.min(p - 1))
    }
    /// States from this number on may lack contents; written into every batch, so that a start checks only those.
    fn mark(&self) -> u64 {
        self.pending.values().min().copied().unwrap_or(self.next)
    }
    /// What was given up before the durable position can go. Drop the result without the lock.
    fn give_up(&mut self) -> Vec<(u64, Arc<State>)> {
        let d = self.durable();
        let (gone, dead) = std::mem::take(&mut self.dead).into_iter().partition(|x| x.0 <= d);
        self.dead = dead;
        gone
    }
    fn knows(&mut self, id: u64) {
        self.known.insert(id);
        if let Some(t) = &mut self.tee_known {
            t.insert(id);
        }
    }
    /// A state that no machine points to any more is missing after a rewrite of the log: write it again, whole.
    fn ensure(&mut self, s: &Arc<State>) -> io::Result<()> {
        if self.known.contains(&s.id) && self.tee_known.as_ref().is_none_or(|t| t.contains(&s.id)) {
            return Ok(());
        }
        let mut b = vec![];
        let all: Vec<_> = s.pages.iter().map(|(k, l)| (*k, l.no(), l.crc)).collect();
        checked_state_rec(&mut b, s.id, 0, &s.meta, all.into_iter())?;
        self.append(&b);
        self.knows(s.id);
        Ok(())
    }
    fn append(&mut self, b: &[u8]) -> u64 {
        self.buf.extend_from_slice(b);
        if let Some(t) = &mut self.tee {
            t.extend_from_slice(b);
        }
        self.end += b.len() as u64;
        self.end
    }
}

#[cfg(test)]
mod ceiling_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::FileExt;

    fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut m = BTreeMap::new();
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_file() {
                m.insert(p.file_name().unwrap().to_string_lossy().into_owned(), std::fs::read(&p).unwrap());
            }
        }
        m
    }

    /// A tree log whose state number is at the ceiling can only be damaged or foreign data — we hand numbers out from
    /// zero, one at a time — so recovery must REFUSE it and leave the store alone (rule 4), rather than take it in.
    ///
    /// Control: change the two `next = next.max(after(..)?)` sites back to `.. + 1` and run `cargo test --release -p
    /// snowglob-store ceiling`. Without overflow checks (as on this base), `id + 1` wraps to 0, `next` is left wrong, and the
    /// damaged log is wrongly ACCEPTED — `Tree::open` returns Ok, so the `.expect` below fires. With overflow checks on
    /// (this commit travels with the change that turns them on), the same `id + 1` instead panics inside `Tree::replay`.
    /// Either way the fix is what turns a ceiling number into the clean refusal this test asserts.
    #[test]
    fn a_state_number_at_the_ceiling_is_refused_and_the_store_untouched() {
        let d = std::env::temp_dir().join(format!("snowglob-tree-ceiling-{}", std::process::id())).join("store");
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
        Tree::create(&d, "a", 64 << 20).unwrap();
        // SUPER names the live log and the nonce a batch must carry for recovery to accept it.
        let Note { gen, nonce, .. } = newest(supers(&d).unwrap().notes).unwrap();
        // One valid, CRC-correct STATE record carrying the ceiling number, in the first batch of the log.
        let mut recs = vec![];
        small_rec(&mut recs, GEN, gen, 0);
        state_rec(&mut recs, u64::MAX, 0, b"", std::iter::empty());
        let framed = batch(nonce, 0, &recs);
        let log = std::fs::OpenOptions::new().write(true).open(log_path(&d, gen)).unwrap();
        log.write_all_at(&framed, 0).unwrap();
        log.sync_all().unwrap();
        drop(log);

        let before = snapshot(&d);
        let e = Tree::open(&d, "a").err().expect("a ceiling state number must be refused, not accepted or a panic");
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "wrong kind: {e}");
        assert!(e.to_string().contains("ceiling"), "wrong reason: {e}");
        assert_eq!(snapshot(&d), before, "recovery changed the store while refusing a damaged log");
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
    }
}
#[cfg(test)]
mod size_tests {
    use super::*;

    /// The number of blocks in SUPER is the size of a table. A checksum that fits doesn't make it true: it is compared with the files before
    /// anything is made of it. With 1 << 40 the start took 128 GiB and was ended by the host; 65 let a record write behind the table.
    #[test]
    fn numbers_in_super_that_the_files_deny_are_refused() {
        let d = std::env::temp_dir().join(format!("snowglob-tree-sizes-{}", std::process::id())).join("store");
        let _ = std::fs::remove_dir_all(d.parent().unwrap());
        Tree::create(&d, "a", 1 << 20).unwrap();
        let sup = File::options().read(true).write(true).open(d.join("SUPER")).unwrap();
        let good = std::fs::read(d.join("SUPER")).unwrap();
        let there = supers(&d).unwrap();
        let (n, name) = (newest(there.notes).unwrap(), there.name);
        let files = || ["SUPER", "END", "data", "log-0", "log-1"].map(|f| crc32c(0, &std::fs::read(d.join(f)).unwrap()));
        let refused = |why: String, accept: &[bool]| {
            let before = files();
            for r in accept.iter().map(|a| Tree::open_with(&d, "a", *a).err()).chain([Tree::look(&d).err()]) {
                let e = r.unwrap_or_else(|| panic!("{why}: accepted"));
                assert!(e.kind() == io::ErrorKind::InvalidData && e.to_string().contains("SUPER"), "{why}: {e}");
            }
            assert!(before == files(), "{why}: something was changed");
            sup.write_all_at(&good, 0).unwrap();
        };
        for blocks in [1 << 40, 65, 1 << 20, 1 << 52, u64::MAX - 63, u64::MAX] {
            for seq in [n.seq, n.seq + 1] {
                superblock(&sup, &Note { seq, ..n }, blocks, &name).unwrap();
            }
            refused(format!("{blocks} blocks"), &[false, true]);
        }
        // From these the next ones are counted on.
        for (why, bad) in [("seq", Note { seq: u64::MAX, ..n }), ("mark", Note { mark: u64::MAX, seq: n.seq + 1, ..n })] {
            superblock(&sup, &bad, there.blocks, &name).unwrap();
            refused(format!("{why} at its ceiling"), &[false, true]);
        }
        // The control: as it was, and a store whose contents are cut short, which `accept_loss` promises to open.
        Tree::open(&d, "a").unwrap();
        File::options().write(true).open(d.join("data")).unwrap().set_len(4096).unwrap();
        assert!(Tree::open(&d, "a").is_err());
        Tree::open_with(&d, "a", true).unwrap();
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    }
}
#[cfg(test)]
mod note_tests {
    use super::*;

    /// A note is written beside the one before it, or a power cut while it is written would leave none. And once a new log counts, the writer in the
    /// background, which may still hold a note of the old one, doesn't name that again.
    #[test]
    fn a_note_goes_beside_the_last_one_and_never_back_to_an_older_log() {
        let d = std::env::temp_dir().join(format!("snowglob-notes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let sup = File::options().create_new(true).read(true).write(true).open(d.join("SUPER")).unwrap();
        let first = Note { seq: 0, gen: 1, nonce: 5, at: 8192, mark: 3 };
        superblock(&sup, &first, 9, "x").unwrap();
        let end = File::create(d.join("END")).unwrap();
        let n = Notes { sup, end, blocks: 9, name: "x".into(), last: Mutex::new(first), want: Mutex::default(), more: Condvar::new() };
        let mut before = first;
        for at in 3..7 {
            n.put(Note { at: at * 4096, ..first }, false).unwrap();
            let there = supers(&d).unwrap().notes;
            let now = newest(there).unwrap();
            assert_eq!((now.at, now.seq), (at * 4096, before.seq + 1));
            assert!(there.contains(&Some(before)), "the one before is gone");
            before = now;
        }
        n.put(Note { gen: 2, nonce: 6, at: 8192, ..first }, false).unwrap();
        let there = supers(&d).unwrap().notes;
        for again in [false, true] {
            n.put(Note { at: 1 << 20, ..first }, again).unwrap();
            assert!(supers(&d).unwrap().notes == there, "it names the old log again");
        }
        // What a process leaves that is killed right after a commit, when SUPER doesn't have it yet.
        let last = Note { gen: 2, nonce: 6, at: 1 << 30, mark: 77, seq: 0 };
        n.tell(last);
        assert_eq!(read_end(&d), Some(last));
        assert!(supers(&d).unwrap().notes == there);
        std::fs::remove_dir_all(d).unwrap();
    }
}

#[cfg(test)]
mod record_limit_tests {
    use super::*;

    /// The length of a state record is stored as u32; past 4 GiB it would wrap and the reader would take a wrong
    /// length. The size is checked where the record is written (`checked_state_rec`) and before any change is made (`apply`).
    /// A record that large needs about 200 million pages or 4 GiB of metadata, too much for a test to hand over, so
    /// the size formula and its edge at the limit are checked here, and the checked writer is asked for a record whose
    /// computed size matches what it writes.
    #[test]
    fn a_state_record_over_the_u32_limit_is_refused() {
        const OVERHEAD: usize = 4 + 1 + 8 + 8 + 8 + 8;
        assert_eq!(OVERHEAD, 37);
        // The formula matches what state_rec writes, for a record with metadata and pages.
        let (meta, pages) = (b"metadata".as_slice(), vec![(1u64, 2u64, 3u32), (4, 5, 6)]);
        let mut o = vec![];
        checked_state_rec(&mut o, 7, 8, meta, pages.iter().copied()).unwrap();
        assert_eq!(o.len(), state_rec_len(meta.len(), pages.len()));
        assert_eq!(u32::from_le_bytes(o[..4].try_into().unwrap()) as usize, o.len());
        // At the edge: the largest number of pages whose record still fits, and one page more.
        let fits = (u32::MAX as usize - OVERHEAD) / 20;
        assert!(state_rec_len(0, fits) <= u32::MAX as usize, "the largest fitting record is refused");
        assert!(state_rec_len(0, fits + 1) > u32::MAX as usize, "one page over the limit is accepted");
        // The checked writer refuses before it iterates the pages, so the refusal itself needs no large allocation.
        let pages = std::iter::repeat_n((1u64, 2u64, 3u32), fits + 1);
        let e = checked_state_rec(&mut vec![], 7, 8, b"", pages).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::StorageFull);
        assert!(e.to_string().contains("nothing was stored"), "{e}");
        // Metadata alone can push a record over the limit.
        assert!(state_rec_len(u32::MAX as usize - OVERHEAD, 0) <= u32::MAX as usize);
        assert!(state_rec_len(u32::MAX as usize - OVERHEAD + 1, 0) > u32::MAX as usize);
        // An empty record is far below the limit.
        assert!(state_rec_len(0, 0) < u32::MAX as usize);
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;

    fn refused<T>(r: io::Result<T>, why: &str) {
        let e = r.err().unwrap_or_else(|| panic!("taken: {why}"));
        assert!(e.kind() == io::ErrorKind::InvalidData && e.to_string().contains(why), "{e}, not {why}");
    }

    /// What a start reads the log with gives back what the store wrote, and refuses each length and number that the bytes deny: a wrong one
    /// taken would be another state than the one acknowledged, without a word.
    #[test]
    fn records_come_back_and_lengths_that_lie_are_refused() {
        let pages = [(5, 8, 0xABCD), (6, ZERO, 0), (7, GONE, 1)];
        let (mut b, mut state) = (vec![], vec![]);
        state_rec(&mut state, 3, 2, b"meta", pages.into_iter());
        b.extend_from_slice(&state);
        small_rec(&mut b, HEAD, 11, 3);

        let mut at = &b[..];
        let r = record(&mut at).unwrap();
        assert_eq!((r.kind, r.a, r.c), (STATE, 3, 2));
        let (np, meta, mut list) = state_body(r.body).unwrap();
        assert_eq!((np, meta), (3, &b"meta"[..]));
        let got: Vec<_> = (0..np).map(|_| listed(&mut list, 9).unwrap()).collect();
        assert_eq!(got, [(5, Spot::Block(8), 0xABCD), (6, Spot::Zero, 0), (7, Spot::Gone, 1)]);
        refused(listed(&mut list, 9), "too short");
        let r = record(&mut at).unwrap();
        assert_eq!((r.kind, r.a, r.c, r.body.len(), at.len()), (HEAD, 11, 3, 0, 0));
        // The first block that isn't in the file.
        refused(listed(&mut Rd(&state[45 + 4..]), 8), "a block outside of the file");

        // A record cut short anywhere, one that names one byte more than there is, and one too short for its two numbers.
        for n in 0..state.len() {
            refused(record(&mut &state[..n]), if n < 4 { "too short" } else { "the length of a record" });
        }
        for n in [0u32, 20, state.len() as u32 + 1, u32::MAX] {
            let mut s = state.clone();
            s[..4].copy_from_slice(&n.to_le_bytes());
            refused(record(&mut &s[..]), "the length of a record");
        }
        // Metadata up to the last byte of the record, and beyond it.
        let body = &state[21..];
        for (n, fits) in [(body.len() - 16, true), (body.len() - 15, false), (usize::MAX, false)] {
            let mut s = body.to_vec();
            s[8..16].copy_from_slice(&(n as u64).to_le_bytes());
            match fits {
                true => assert_eq!(state_body(&s).unwrap().1.len(), n),
                false => refused(state_body(&s).map(|_| ()), "the length of metadata"),
            }
        }
    }

    /// A batch counts only at its own place, with room for what it names, and with every bit as it was written; so does a note in END.
    #[test]
    fn a_batch_and_a_note_count_only_as_they_were_written() {
        let recs = [7u8; 21];
        let b = batch(9, 4096, &recs);
        let h = batch_head(&b, 4096, 21).unwrap();
        assert!((h.nonce, h.len) == (9, 21) && h.fits(&recs));
        assert!(batch_head(&b, 8192, 21).is_none(), "of another place");
        assert!(batch_head(&b, 4096, 20).is_none(), "longer than the log");
        assert!(batch_head(&b[..31], 4096, 21).is_none(), "half a head");
        for bit in 0..(32 + 21) * 8 {
            let mut d = b[..32 + 21].to_vec();
            d[bit / 8] ^= 1 << (bit % 8);
            assert!(batch_head(&d, 4096, 21).is_none_or(|h| h.len != 21 || !h.fits(&d[32..])), "bit {bit}");
        }
        let n = Note { seq: 0, gen: 1, nonce: 2, at: 3, mark: 4 };
        let e = end_note(&n);
        assert_eq!(said_at_end(&e), Some(n));
        for bit in 0..36 * 8 {
            let mut d = e;
            d[bit / 8] ^= 1 << (bit % 8);
            assert_eq!(said_at_end(&d), None, "bit {bit}");
        }
    }
}
