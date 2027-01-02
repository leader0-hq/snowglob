//! Frames whose contents are elsewhere, for a machine that slept: each is read when somebody first looks at it.
use super::{frames, Frame, Unread, PAGE_SIZE};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};

pub trait Source: Send + Sync {
    /// Fill in page `key`. `false`: it cannot be read. The page stays cold: others who share it are told too.
    fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool;
    /// The same for `key` and those after it, one for each place. `false`: at least one cannot be read, and any place may have changed.
    fn read_many(&self, key: u64, to: &[*mut u8]) -> bool {
        // SAFETY: the caller gives us these places alone.
        to.iter().zip(key..).all(|(p, k)| self.read(k, unsafe { &mut *(*p).cast() }))
    }
    /// Somebody's own pages, that were in memory before: they count on this number once they are back, and `set_most` doesn't keep
    /// them away. None: pages of an image, which are nobody's.
    fn of(&self) -> Option<u16> {
        None
    }
    /// What it reads from is kept for these pages alone: its file was replaced or deleted. Whoever has the same pages elsewhere may take
    /// them over (`take_over`). Once true it stays true.
    fn left(&self) -> bool {
        false
    }
}
type Place = (Arc<dyn Source>, u64);
/// Where the frames of one call of `Frame::cold` come from.
struct From {
    source: Arc<dyn Source>,
    keys: Vec<u64>,
    /// How many of them are still cold. Changed with the lock of the frame's shard.
    left: AtomicUsize,
}
/// Cold frames among 64 neighbours: which were made together, which of them are still cold, and the key of the first.
/// One entry for up to 64 pages: a machine with 500,000 is there in milliseconds.
struct Part {
    all: u64,
    left: u64,
    from: Arc<From>,
    first: usize,
    /// Other files that have some of these pages too (`also`). Goes with the last cold page, so it says nothing of a frame's next owner.
    /// Not empty for pages that were ever shared that way, though those files may be gone.
    also: Vec<Also>,
}
impl Part {
    fn at(&self, bit: u32) -> usize {
        self.first + (self.all & ((1 << bit) - 1)).count_ones() as usize
    }
    fn place(&self, bit: u32) -> Place {
        (self.from.source.clone(), self.from.keys[self.at(bit)])
    }
}
/// The pages `mask` are there as well, the first of them with the key at `first`. It keeps no file open: `Kept` does.
#[derive(Clone)]
struct Also {
    from: Weak<From>,
    mask: u64,
    first: usize,
}
/// Keeps a file open of which perhaps no page is read now, for pages that may have to be read from it later (`move_away`).
pub struct Kept(Arc<From>);
impl Kept {
    /// Whether a page that is read from elsewhere is noted to be there too.
    pub fn is_noted(&self) -> bool {
        Arc::weak_count(&self.0) > 0
    }
}
const SHARDS: usize = 64;
static PLACES: OnceLock<Vec<Mutex<HashMap<u32, Vec<Part>>>>> = OnceLock::new();
/// How many there are, and how many were read.
static COLD: AtomicUsize = AtomicUsize::new(0);
static READ: AtomicUsize = AtomicUsize::new(0);

/// Frames with memory from which on no more are read.
static MOST: AtomicUsize = AtomicUsize::new(usize::MAX);
/// With so many frames in memory, cold ones count as unreadable: who wants more ends, and not this process with all others in it.
pub fn set_most(frames: usize) {
    MOST.store(frames, Relaxed);
}

/// How long a thread that runs a guest waits at the limit for room before a page of an image counts as unreadable, ms. 0: not at all.
/// The server sets it: behind a front the limit grows in steps, as a tenant holds more, and a burst of reads would end the machine
/// before the next step. Others, who may hold locks of more than one machine, never wait.
pub fn set_patience(ms: u64) {
    PATIENCE.store(ms, Relaxed);
}
static PATIENCE: AtomicU64 = AtomicU64::new(0);
thread_local! {
    /// How many `Guest`s this thread holds, and whether it gave a page up for memory.
    static GUEST: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
    static FULL: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}
/// While it lives, this thread runs a guest, with no lock of more than its machine: it may wait at the limit (`set_patience`).
pub struct Guest(std::marker::PhantomData<*const ()>);
impl Guest {
    pub fn enter() -> Guest {
        // What a thread gave up before it ran a guest is not this guest's (review 3): a hub thread that is CPU 0 of a machine.
        if GUEST.with(|g| g.replace(g.get() + 1)) == 0 {
            FULL.with(|f| f.set(false));
        }
        Guest(std::marker::PhantomData)
    }
}
impl Drop for Guest {
    fn drop(&mut self) {
        GUEST.with(|g| g.set(g.get() - 1));
    }
}
/// Whether this thread gave a page up since it last asked, as the limit was reached: the machine ends for want of memory, and says so.
pub fn take_full() -> bool {
    FULL.with(|f| f.replace(false))
}
/// At the limit, with a page of an image to read: whether there is room before patience ends. Only a guest waits, and without a lock of
/// ours or a claim of the page: who wants the same one meanwhile, perhaps a thread with locks of more than one machine, reads it or
/// gives up at once, as without patience (review 3).
fn room_comes(full: impl Fn() -> bool) -> bool {
    if !may_wait() {
        return false;
    }
    let ms = PATIENCE.load(Relaxed);
    let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
    while std::time::Instant::now() < end {
        std::thread::sleep(std::time::Duration::from_millis(5));
        if !full() {
            return true;
        }
    }
    false
}

/// Whether this thread runs a guest and may wait at the limit.
fn may_wait() -> bool {
    static NO: OnceLock<bool> = OnceLock::new();
    // The control of a test (PK_NOREADWAIT=1): given up at once, as before.
    PATIENCE.load(Relaxed) > 0 && GUEST.with(|g| g.get()) > 0 && !*NO.get_or_init(|| crate::switch("PK_NOREADWAIT").is_ok())
}
fn bits() -> &'static [AtomicU64] {
    static B: OnceLock<Vec<AtomicU64>> = OnceLock::new();
    // Zeroes from the host: only what is used costs memory.
    B.get_or_init(|| {
        let v = std::mem::ManuallyDrop::new(vec![0u64; super::ARENA_BYTES / PAGE_SIZE / 64]);
        // SAFETY: same size, alignment and validity.
        unsafe { Vec::from_raw_parts(v.as_ptr().cast_mut().cast(), v.len(), v.capacity()) }
    })
}
fn shard(i: u32) -> &'static Mutex<HashMap<u32, Vec<Part>>> {
    // Neighbours are used together, by different threads less often.
    &PLACES.get_or_init(|| (0..SHARDS).map(|_| Mutex::default()).collect())[i as usize / 64 % SHARDS]
}
/// All machines share these: somebody's panic is nobody else's. What is under the lock changes in single steps.
fn open(i: u32) -> std::sync::MutexGuard<'static, HashMap<u32, Vec<Part>>> {
    shard(i).lock().unwrap_or_else(|e| e.into_inner())
}
/// As `Frame::seems_cold`, by number.
pub fn seems(i: u32) -> bool {
    is(i)
}
#[inline]
pub(super) fn is(i: u32) -> bool {
    // Acquire, as the bit: with no cold frame left the bit is not looked at, and the page's contents must still be seen. Pairs with
    // the Release in `forget`.
    COLD.load(Acquire) != 0 && bits()[i as usize / 64].load(Acquire) >> (i % 64) & 1 != 0
}
fn find(s: &HashMap<u32, Vec<Part>>, i: u32) -> Option<Place> {
    s.get(&(i / 64))?.iter().find(|p| p.left >> (i % 64) & 1 != 0).map(|p| p.place(i % 64))
}
fn drop_one(s: &mut HashMap<u32, Vec<Part>>, i: u32) {
    if let Some(v) = s.get_mut(&(i / 64)) {
        for p in v.iter_mut().filter(|p| p.left >> (i % 64) & 1 != 0) {
            p.left &= !(1 << (i % 64));
            p.from.left.fetch_sub(1, SeqCst);
        }
        v.retain(|p| p.left != 0);
        if v.is_empty() {
            s.remove(&(i / 64));
        }
    }
}
/// Pages that somebody is reading now, for those who want the same one. Whoever wants another does not wait.
static ON_ITS_WAY: Mutex<Vec<u32>> = Mutex::new(Vec::new());
static ARRIVED: Condvar = Condvar::new();
/// While it exists its pages are on their way. However we leave, those who wait go on.
struct Here<'a>(&'a [u32]);
impl Drop for Here<'_> {
    fn drop(&mut self) {
        ON_ITS_WAY.lock().unwrap_or_else(|e| e.into_inner()).retain(|x| !self.0.contains(x));
        ARRIVED.notify_all();
    }
}
/// Reads it in. An error: it is as it was, and has no memory.
#[cold]
pub(super) fn warm(i: u32) -> Result<(), Unread> {
    let mut waited = false;
    let (from, key, full) = loop {
        let mut w = ON_ITS_WAY.lock().unwrap_or_else(|e| e.into_inner());
        while w.contains(&i) {
            w = ARRIVED.wait(w).unwrap_or_else(|e| e.into_inner());
        }
        // Perhaps somebody else was first. If they could not read it, we try ourselves, and are told as well.
        let place = find(&open(i), i);
        let Some((from, key)) = place else { return Ok(()) };
        let at_limit = || from.of().is_none() && super::resident() >= MOST.load(Relaxed);
        // A guest waits for room once, before it claims the page, and then looks again from the start: meanwhile another may have
        // read it, and where it was is then no more.
        if !waited && at_limit() && may_wait() {
            drop(w);
            waited = true;
            room_comes(at_limit);
            continue;
        }
        w.push(i);
        drop(w);
        let full = at_limit();
        break (from, key, full);
    };
    let one = [i];
    let here = Here(&one);
    if full {
        FULL.with(|f| f.set(true));
        static SAID: std::sync::Once = std::sync::Once::new();
        SAID.call_once(|| eprintln!("snowglob: the memory limit is reached: pages of images that are on the disk are not read any more"));
    }
    // No lock while the disk works: it may take seconds, and all machines share them.
    // SAFETY: whoever calls us holds the frame, and until the bit is gone everybody else waits above.
    let to: &mut [u8; PAGE_SIZE] = unsafe { &mut *frames().ptr(i).cast() };
    // The control of a test (PK_FULLWRITES=1): a page that isn't read at the limit is written all the same, and costs the host
    // memory, as point 2 of the second outside review found it.
    if full && crate::switch("PK_FULLWRITES").is_ok() {
        to.fill(0);
    }
    // A source that crashes is one that cannot read. We may be anywhere in our kernel, with the lock of a machine: nothing may unwind.
    let read = !full && std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| from.read(key, to))).unwrap_or(false);
    if read {
        // It adds to `net`, so that a machine that reads much is looked at as often as one that writes much.
        there(i, &*from);
    }
    if !read && !full {
        // Perhaps a part of it was read. It goes back before others may look: nobody counts this memory.
        frames().empty(i, 1);
    }
    drop(here);
    read.then_some(()).ok_or(Unread)
}
pub(super) fn forget(i: u32) {
    // `free_bit` takes off what it never counted.
    super::super::net_add(1);
    drop_one(&mut open(i), i);
    bits()[i as usize / 64].fetch_and(!(1 << (i % 64)), Release);
    // Release: whoever reads 0 in `is` reads the page without the bit, and must see what `warm` wrote to it.
    COLD.fetch_sub(1, Release);
    frames().away.fetch_sub(1, Relaxed);
}
/// Its contents are in memory now.
fn there(i: u32, from: &dyn Source) {
    if let Some(n) = from.of() {
        frames().assign(i, n);
    }
    forget(i);
    READ.fetch_add(1, Relaxed);
}
/// Frames whose contents are at `from` now, as `first` and those after it: their memory goes, and they count on nobody.
///
/// # Safety
/// The caller holds every reference to these frames, nobody has them mapped, and nobody reads or writes them meanwhile.
pub unsafe fn send(v: &[u32], from: &Arc<dyn Source>, first: u64) {
    let mut v: Vec<(u32, u64)> = v.iter().copied().zip(first..).filter(|&(i, _)| !is(i)).collect();
    v.sort_unstable();
    let idx: Vec<u32> = v.iter().map(|x| x.0).collect();
    note(&idx, from, v.iter().map(|x| x.1).collect());
    for r in idx.chunk_by(|a, b| *b == a + 1) {
        frames().empty(r[0], r.len());
    }
    frames().nobody(&idx);
    super::super::net_add(-(idx.len() as i64));
}
/// Read frames back that are still away, `step` with one call: number and key, by key. The caller holds a reference to each. Whoever
/// looks at one meanwhile waits.
pub fn bring(v: &[(u32, u64)], from: &Arc<dyn Source>, step: usize) {
    // Somebody may have read one, or be about to.
    let w = ON_ITS_WAY.lock().unwrap_or_else(|e| e.into_inner());
    let v: Vec<(u32, u64)> = v.iter().copied().filter(|x| !w.contains(&x.0) && is(x.0)).collect();
    drop(w);
    for c in v.chunk_by(|a, b| b.1 == a.1 + 1).flat_map(|c| c.chunks(step)) {
        let mut w = ON_ITS_WAY.lock().unwrap_or_else(|e| e.into_inner());
        // Since then too: these are read one by one, when somebody looks at them.
        let ours = |&(i, key): &(u32, u64)| !w.contains(&i) && find(&open(i), i).is_some_and(|(s, k)| k == key && Arc::ptr_eq(&s, from));
        if !c.iter().all(ours) {
            continue;
        }
        let list: Vec<u32> = c.iter().map(|x| x.0).collect();
        w.extend(&list);
        drop(w);
        let _here = Here(&list);
        let to: Vec<*mut u8> = c.iter().map(|x| frames().ptr(x.0)).collect();
        let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| from.read_many(c[0].1, &to))).unwrap_or(false);
        for &(i, _) in c {
            if read {
                there(i, &**from);
            } else {
                frames().empty(i, 1);
            }
        }
    }
}
/// Whether `to` may take pages over from there: that is `left`, and they would count on the same as before.
fn may_take(from: &dyn Source, to: &dyn Source) -> bool {
    from.left() && from.of() == to.of()
}
/// One after the other: two at once could each take a part, and both files would be needed from then on.
static TAKING: Mutex<()> = Mutex::new(());
/// Of these pages, by number, those that come from a source that is `left` and of which every page that is still cold is among them.
fn whole(v: &[(u32, u64)], to: &dyn Source) -> Vec<Arc<From>> {
    let mut all: HashMap<*const From, (Arc<From>, usize, usize)> = HashMap::new();
    for c in v.chunk_by(|a, b| a.0 / 64 == b.0 / 64) {
        let mask = c.iter().fold(0, |m, x| m | 1u64 << (x.0 % 64));
        let s = open(c[0].0);
        for p in s.get(&(c[0].0 / 64)).into_iter().flatten().filter(|p| p.left & mask != 0) {
            // How many are still cold is asked first and the pages are counted afterwards. It only ever gets less: if both are the same,
            // it was all of them. If some were read meanwhile, it may look like a part, and the next checkpoint asks again.
            let e = all.entry(Arc::as_ptr(&p.from)).or_insert_with(|| (p.from.clone(), p.from.left.load(SeqCst), 0));
            e.2 += (p.left & mask).count_ones() as usize;
        }
    }
    all.into_values().filter(|(f, cold, n)| cold == n && may_take(&*f.source, to)).map(|e| e.0).collect()
}
/// Keeps the file open that this page is read from, if it is cold.
pub fn keep(f: &Frame) -> Option<Kept> {
    let s = open(f.0);
    let p = s.get(&(f.0 / 64))?.iter().find(|p| p.left >> (f.0 % 64) & 1 != 0)?;
    Some(Kept(p.from.clone()))
}
/// `f` is used in the place of `same`, which has the same contents: should the file of `f` be left, `f` is read from that of `same`, as
/// long as somebody keeps that one (`Kept`). Nothing to note if one of them is in memory.
pub fn also(f: &Frame, same: &Frame) {
    let (i, bit) = (same.0, same.0 % 64);
    let found = open(i).get(&(i / 64)).and_then(|v| v.iter().find(|p| p.left >> bit & 1 != 0)).map(|p| (p.from.clone(), p.at(bit)));
    let Some((from, at)) = found else { return };
    let (i, bit) = (f.0, f.0 % 64);
    let mut s = open(i);
    let Some(p) = s.get_mut(&(i / 64)).and_then(|v| v.iter_mut().find(|p| p.left >> bit & 1 != 0)) else { return };
    let is = |a: &Also| std::ptr::eq(a.from.as_ptr(), Arc::as_ptr(&from));
    // A file may have the same page many times: one place is enough.
    if Arc::ptr_eq(&p.from.source, &from.source) || p.also.iter().rev().take_while(|a| is(a)).any(|a| a.mask >> bit & 1 != 0) {
        return;
    }
    match p.also.last_mut() {
        // Files of copies have their pages in the same order: one entry for up to 64.
        Some(a) if is(a) && a.mask >> bit == 0 && a.first + a.mask.count_ones() as usize == at => a.mask |= 1 << bit,
        _ => p.also.push(Also { from: Arc::downgrade(&from), mask: 1 << bit, first: at }),
    }
}
/// `from` is `left`: its cold pages that another file has too (`also`), one that isn't left and counts on the same, are read from there
/// from now on. Returns how many.
pub fn move_away(from: &Arc<dyn Source>) -> usize {
    let _one = TAKING.lock().unwrap_or_else(|e| e.into_inner());
    // Dropped without a lock of a shard, as in `take_over`.
    let (mut old, mut unused) = (vec![], vec![]);
    let mut n = 0;
    for s in PLACES.get().into_iter().flatten() {
        let mut s = s.lock().unwrap_or_else(|e| e.into_inner());
        for parts in s.values_mut() {
            let mut new = vec![];
            for p in parts.iter_mut().filter(|p| !p.also.is_empty() && Arc::ptr_eq(&p.from.source, from)) {
                for a in &p.also {
                    let moved = a.mask & p.left;
                    let Some(to) = a.from.upgrade().filter(|_| moved != 0) else { continue };
                    if to.source.left() || to.source.of() != from.of() {
                        unused.push(to);
                        continue;
                    }
                    // Under one lock of the shard: whoever looks finds each page in one place.
                    p.left &= !moved;
                    p.from.left.fetch_sub(moved.count_ones() as usize, SeqCst);
                    to.left.fetch_add(moved.count_ones() as usize, SeqCst);
                    n += moved.count_ones() as usize;
                    new.push(Part { all: a.mask, left: moved, from: to, first: a.first, also: p.also.clone() });
                }
            }
            old.extend(parts.extract_if(.., |p| p.left == 0));
            parts.append(&mut new);
        }
    }
    n
}
/// From now on these pages, each with its key there, are read from `to`, as far as they are still cold and what they came from is
/// `left`; all others stay as they are. Returns how many were taken over.
///
/// What they came from gives all its cold pages or none. With a part of them, it would stay for the rest, and `to` would be one more to
/// stay when it is replaced in turn: a copy that still has one page of each file would keep every one of them.
///
/// The caller holds a reference to each frame since before it read the contents that are at `to`: so it is the same page, and a cold
/// page has the same contents for as long as it is cold. Whoever is reading one now has its old source, and goes on with that.
pub fn take_over(v: &[(Frame, u64)], to: &Arc<dyn Source>) -> usize {
    take_over_or_note(v, to).0
}
/// As `take_over`. Pages that stay in a file that isn't left, and were shared by what two files had at a start (`also`), are noted to be in
/// `to` too: should that file be left, they are read from here. The second is there if any were noted.
pub fn take_over_or_note(v: &[(Frame, u64)], to: &Arc<dyn Source>) -> (usize, Option<Kept>) {
    let mut v: Vec<(u32, u64)> = v.iter().filter(|(f, _)| f.seems_cold()).map(|(f, k)| (f.0, *k)).collect();
    v.sort_unstable();
    v.dedup_by_key(|x| x.0);
    let _one = TAKING.lock().unwrap_or_else(|e| e.into_inner());
    // They are dropped without a lock of a shard: the last of a file closes it, and a large one without a name takes the disk a while.
    let give = whole(&v, &**to);
    let from = Arc::new(From { source: to.clone(), keys: v.iter().map(|x| x.1).collect(), left: AtomicUsize::new(0) });
    let mut old = vec![];
    let (mut first, mut n) = (0, 0);
    for c in v.chunk_by(|a, b| a.0 / 64 == b.0 / 64) {
        let all = c.iter().fold(0, |m, x| m | 1u64 << (x.0 % 64));
        let mut s = open(c[0].0);
        // Since we looked, some may have been read.
        if let Some(parts) = s.get_mut(&(c[0].0 / 64)) {
            let mut left = 0;
            for p in parts.iter_mut().filter(|p| p.left & all != 0 && give.iter().any(|g| Arc::ptr_eq(g, &p.from))) {
                let moved = p.left & all;
                p.from.left.fetch_sub(moved.count_ones() as usize, SeqCst);
                left |= moved;
                p.left &= !all;
            }
            old.extend(parts.extract_if(.., |p| p.left == 0));
            for p in parts.iter_mut().filter(|p| p.left & all != 0 && !p.also.is_empty()) {
                if !p.from.source.left() && p.from.source.of() == to.of() {
                    p.also.retain(|a| a.from.strong_count() > 0);
                    p.also.push(Also { from: Arc::downgrade(&from), mask: all, first });
                }
            }
            if left != 0 {
                n += left.count_ones() as usize;
                from.left.fetch_add(left.count_ones() as usize, SeqCst);
                let part = Part { all, left, from: from.clone(), first, also: vec![] };
                // The control of a test (PK_TAKEINTWO=1): a page leaves its old place under one lock and comes to its new one under
                // another, and whoever looks in between finds it in neither.
                if crate::switch("PK_TAKEINTWO").is_ok() {
                    drop(s);
                    std::thread::sleep(std::time::Duration::from_micros(200));
                    s = open(c[0].0);
                }
                s.entry(c[0].0 / 64).or_default().push(part);
            }
        }
        first += c.len();
    }
    (n, Some(Kept(from)).filter(Kept::is_noted))
}
/// From now on these, in ascending order, are cold.
fn note(v: &[u32], from: &Arc<dyn Source>, keys: Vec<u64>) {
    COLD.fetch_add(v.len(), Relaxed);
    frames().away.fetch_add(v.len(), Relaxed);
    let left = AtomicUsize::new(keys.len());
    let from = Arc::new(From { source: from.clone(), keys, left });
    let mut first = 0;
    for c in v.chunk_by(|a, b| a / 64 == b / 64) {
        let all = c.iter().fold(0, |m, i| m | 1u64 << (i % 64));
        open(c[0]).entry(c[0] / 64).or_default().push(Part { all, left: all, from: from.clone(), first, also: vec![] });
        bits()[c[0] as usize / 64].fetch_or(all, Release);
        first += c.len();
    }
}
/// `(cold frames, frames read)`.
pub fn stats() -> (usize, usize) {
    (COLD.load(Relaxed), READ.load(Relaxed))
}
impl Frame {
    /// New frames, in ascending order, for pages of `from`, without memory until they are looked at.
    pub fn cold(from: &Arc<dyn Source>, keys: &[u64]) -> Vec<Frame> {
        // On nobody's account, though they are made for somebody: they have no memory, and who reads them is not who made them.
        let _nobody = super::super::count_on(0);
        let v = frames().alloc_run(keys.len());
        super::super::net_add(-(v.len() as i64));
        // They come in long runs: sorting those takes a tenth of the time.
        let mut runs: Vec<&[u32]> = v.chunk_by(|a, b| *b == a + 1).collect();
        runs.sort_unstable_by_key(|r| r[0]);
        let v = runs.concat();
        for r in v.chunk_by(|a, b| *b == a + 1) {
            frames().empty(r[0], r.len());
        }
        note(&v, from, keys.to_vec());
        v.into_iter().map(Frame).collect()
    }
    /// Nobody has looked at it yet: where it comes from.
    pub fn is_cold(&self) -> Option<Place> {
        is(self.0).then(|| find(&open(self.0), self.0)).flatten()
    }
    /// As `is_cold().is_some()`, for a hint.
    pub fn seems_cold(&self) -> bool {
        is(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A file that is replaced by the next one while others read its pages: page `k` of file `n` is at `k ^ n`, so that a key used with
    /// another file gives another page.
    struct Moved(u64, std::sync::atomic::AtomicBool, Option<u16>);
    impl Source for Moved {
        fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
            to.chunks_mut(8).for_each(|c| c.copy_from_slice(&(key ^ self.0).to_le_bytes()));
            true
        }
        fn of(&self) -> Option<u16> {
            self.2
        }
        fn left(&self) -> bool {
            self.1.load(SeqCst)
        }
    }
    /// Pages go from file to file while threads read them, and each reads its own contents, whatever the file it is in. A file that
    /// nobody has left keeps its pages, as one of another key does, and one that was left goes with the last page.
    #[test]
    fn pages_taken_over_are_the_same_pages() {
        let file = |n: u64, of| Arc::new(Moved(n, Default::default(), of));
        let n = 5000u64;
        let mut now = file(0, Some(0));
        // Not in the order of their keys, and with gaps: a frame's place among its neighbours isn't its key.
        let all = Frame::cold(&(now.clone() as Arc<dyn Source>), &(0..n).rev().collect::<Vec<_>>());
        let of = |i: usize| n - 1 - i as u64;
        let is = |f: &Frame, i: usize, how: &str| {
            let mut b = [0; PAGE_SIZE];
            assert!(f.peek(&mut b), "{how}");
            assert_eq!(u64::from_le_bytes(b[..8].try_into().unwrap()), of(i), "{how}: page {i}");
        };
        let to = |m: u64, step: usize| -> Vec<(Frame, u64)> {
            all.iter().enumerate().step_by(step).map(|(i, f)| (f.clone(), of(i) ^ m)).collect()
        };
        let (live, other) = (file(1, Some(0)), file(1, Some(7)));
        assert_eq!(take_over(&to(1, 1), &(live.clone() as Arc<dyn Source>)), 0, "a file that is still there gave its pages away");
        now.1.store(true, SeqCst);
        assert_eq!(take_over(&to(1, 1), &(other as Arc<dyn Source>)), 0, "pages count on another key now");
        // Some of them only: then all stay, or both files would be needed.
        let gone = Arc::downgrade(&now);
        drop(now);
        assert_eq!(take_over(&to(1, 3), &(live.clone() as Arc<dyn Source>)), 0, "a part was taken over");
        assert_eq!(take_over(&to(1, 1)[1..], &(live.clone() as Arc<dyn Source>)), 0, "all but one were taken over");
        assert!(gone.upgrade().is_some(), "the file went before its last page");
        all.iter().enumerate().for_each(|(i, f)| is(f, i, "after a part"));
        // Of what is still cold: one that was read since doesn't count, whether it is among them or not.
        assert!(unsafe { all[0].read() }.is_ok() && unsafe { all[9].read() }.is_ok());
        assert_eq!(take_over(&to(1, 1)[1..], &(live.clone() as Arc<dyn Source>)), n as usize - 2);
        assert!(gone.upgrade().is_none(), "nobody needs the file, and it is still there");
        now = live;
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            for t in 0..3 {
                let (all, done, is) = (&all, &done, &is);
                s.spawn(move || {
                    let mut x = t * 1000 + 7;
                    while !done.load(SeqCst) {
                        x = (x * 7919 + 13) % all.len();
                        is(&all[x], x, "while it moves");
                        // A few only: the others stay cold, and move in every round while they are looked at.
                        if x % 50 == t {
                            assert!(unsafe { all[x].read() }.is_ok());
                            is(&all[x], x, "once read");
                        }
                    }
                });
            }
            let mut moved = 0;
            for m in 2..60 {
                let next = file(m, Some(0));
                now.1.store(true, SeqCst);
                moved += take_over(&to(m, 1), &(next.clone() as Arc<dyn Source>));
                now = next;
            }
            done.store(true, SeqCst);
            assert!(moved > 0, "the control: nothing moved");
        });
        all.iter().enumerate().for_each(|(i, f)| is(f, i, "at the end"));
    }
    /// Pages that two or three files have, each in an order of its own, go to another one that is still there when theirs is left, while
    /// threads read them, and each reads its own contents. The rest stay, and a file without any more goes.
    #[test]
    fn pages_move_to_another_file_that_has_them() {
        let n = 3000u64;
        let file = |i: u64, of| Arc::new(Moved(i, Default::default(), Some(of)));
        let files = [file(0, 1), file(1, 1), file(2, 1), file(3, 2)];
        // What page `i` holds. The second file has them backwards, the third a few at a time in turn, and the last counts on another key.
        let orders: [Vec<u64>; 4] =
            [(0..n).collect(), (0..n).rev().collect(), (0..n).map(|i| i ^ 5).filter(|i| *i < n).collect(), (0..n).collect()];
        let read = |f: usize| {
            let keys: Vec<u64> = orders[f].iter().map(|k| k ^ f as u64).collect();
            let v = Frame::cold(&(files[f].clone() as Arc<dyn Source>), &keys);
            let kept = keep(&v[0]).unwrap();
            (orders[f].iter().copied().zip(v).collect::<HashMap<u64, Frame>>(), kept)
        };
        let (all, kept) = read(0);
        let mut others: Vec<Kept> = vec![];
        for (f, has) in [(3, 0..n), (1, 0..n - 1000), (2, 500..n - 500)] {
            let (same, kept) = read(f);
            // In the order of the frames, as `share_pages` has it, and a page a second time, which is noted once.
            let mut v: Vec<_> = same.iter().filter(|e| has.contains(e.0)).collect();
            v.sort_unstable_by_key(|e| e.1.index());
            v.iter().chain(&v[..9]).for_each(|(i, f)| also(&all[i], f));
            assert!(kept.is_noted());
            others.push(kept);
        }
        let is = |i: u64, how: &str| {
            let mut b = [0; PAGE_SIZE];
            assert!(all[&i].peek(&mut b) && u64::from_le_bytes(b[..8].try_into().unwrap()) == i, "{how}: page {i}");
        };
        let of = |f: usize| {
            let from = files[f].clone() as Arc<dyn Source>;
            all.values().filter(|x| x.is_cold().is_some_and(|p| Arc::ptr_eq(&p.0, &from))).count() as u64
        };
        let leave = |f: usize| {
            files[f].1.store(true, SeqCst);
            move_away(&(files[f].clone() as Arc<dyn Source>)) as u64
        };
        drop(kept);
        let done = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|s| {
            for t in 0..3 {
                let (done, is) = (&done, &is);
                s.spawn(move || {
                    let mut x = t * 1000 + 7;
                    while !done.load(SeqCst) {
                        x = (x * 7919 + 13) % n;
                        is(x, "while it moves");
                    }
                });
            }
            assert_eq!((leave(0), of(1), of(2), of(3), of(0)), (n - 500, n - 1000, 500, 0, 500), "to those that have them");
            assert_eq!((leave(1), of(1), of(2)), (n - 1500, 500, n - 1000), "and on from there");
            assert_eq!((leave(2), of(2)), (0, n - 1000), "nobody else has them");
            done.store(true, SeqCst);
        });
        (0..n).for_each(|i| is(i, "at the end"));
        // The last rule of `take_over` still holds: it counts every page that came here.
        let next = file(4, 1);
        let to: Vec<_> = all.iter().filter(|e| (500..n).contains(e.0)).map(|(i, f)| (f.clone(), i ^ 4)).collect();
        assert_eq!(take_over(&to, &(next.clone() as Arc<dyn Source>)) as u64, n - 500, "of all left files that have no others");
        (0..n).for_each(|i| is(i, "after all moved"));
        drop(others);
        assert_eq!(Arc::strong_count(&files[2]), 1, "a file without a page is still kept");
    }
    /// The control of the test above: with a page taken from its old place and given its new one under two locks (PK_TAKEINTWO=1),
    /// a reader in between finds it in neither, takes the frame's empty memory for the page, and the test fails.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_page_in_no_place_while_it_moves_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_TAKEINTWO", "1");
            }
            let out = c.args(["--exact", "arena::cold::tests::pages_taken_over_are_the_same_pages"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("while it moves") || text.contains("once read"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    use crate::Frame;
    use std::sync::{
        atomic::{AtomicU32, Ordering::SeqCst},
        Arc,
    };
    struct From(Vec<AtomicU32>);
    impl Source for From {
        fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
            assert!(to.iter().all(|&b| b == 0), "memory of somebody else");
            self.0[key as usize].fetch_add(1, SeqCst);
            std::thread::yield_now();
            to.chunks_mut(8).for_each(|c| c.copy_from_slice(&(key * 3 + 1).to_le_bytes()));
            true
        }
    }
    /// A page that cannot be read shows zeros and tells everyone who looks, and is read after all once that works.
    #[test]
    fn lost_pages() {
        struct Bad(AtomicU32);
        impl Source for Bad {
            fn read(&self, _: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
                to.fill(3);
                self.0.fetch_add(1, SeqCst) >= 4
            }
        }
        let v = Frame::cold(&(Arc::new(Bad(AtomicU32::new(0))) as Arc<dyn Source>), &[1, 2]);
        for _ in 0..2 {
            assert!(unsafe { v[0].read() } == Err(Unread) && v[0].is_cold().is_some());
            // Whoever doesn't ask gets no zeroes either.
            assert!(std::panic::catch_unwind(|| unsafe { v[1].bytes() }[0]).is_err());
        }
        assert!(unsafe { v[0].bytes() }.iter().all(|&b| b == 3) && v[0].is_cold().is_none());
    }
    /// New cold frames between old ones that are still cold.
    #[test]
    fn mixed_ages() {
        let from: Arc<dyn Source> = Arc::new(From((0..9000).map(|_| AtomicU32::new(0)).collect()));
        let mut have: Vec<(u64, Frame)> = vec![];
        for round in 0..9u64 {
            let keys: Vec<u64> = (round * 1000..round * 1000 + 1000).collect();
            have.extend(keys.iter().copied().zip(Frame::cold(&from, &keys)));
            let mut n = round;
            have.retain(|(k, f)| {
                n += 1;
                if n % 5 == 0 {
                    assert!(unsafe { f.bytes() }.chunks(8).all(|c| c == (k * 3 + 1).to_le_bytes()), "page {k}");
                }
                n % 3 != 0
            });
        }
        assert!(have.iter().filter(|x| x.1.seems_cold()).all(|(k, f)| f.is_cold().unwrap().1 == *k));
        assert!(have.iter().all(|(k, f)| unsafe { f.bytes() }.chunks(8).all(|c| c == (k * 3 + 1).to_le_bytes())));
        assert!(have.iter().all(|x| !x.1.seems_cold()));
    }
    /// Read once, whoever looks first; not at all if nobody looks; never shows what was in the memory before.
    #[test]
    fn cold_pages() {
        // Dirty memory with holes for the new frames.
        let mut dirt: Vec<_> = (0..3000).map(|_| Frame::from_slice(&[7; PAGE_SIZE])).collect();
        let mut n = 0;
        dirt.retain(|_| {
            n += 1;
            n % 3 == 0
        });
        let from = Arc::new(From((0..2000).map(|_| AtomicU32::new(0)).collect()));
        let keys: Vec<u64> = (0..2000).collect();
        let v = Frame::cold(&(from.clone() as Arc<dyn Source>), &keys);
        assert!(v.iter().zip(&keys).all(|(f, k)| f.is_cold().is_some_and(|p| p.1 == *k)));
        std::thread::scope(|s| {
            for t in 0..4 {
                let v = &v;
                s.spawn(move || {
                    for k in (0..2000).map(|i| (i * 7 + t) % 2000).filter(|k| k % 5 != 0) {
                        assert!(unsafe { v[k].bytes() }.chunks(8).all(|c| c == (k as u64 * 3 + 1).to_le_bytes()), "page {k}");
                    }
                });
            }
        });
        for (k, n) in from.0.iter().enumerate() {
            assert_eq!(n.load(SeqCst), (k % 5 != 0) as u32, "page {k}");
        }
        assert!(v.iter().filter(|f| f.is_cold().is_some()).count() == 400);
        let mut w = v[5].clone();
        unsafe { w.make_mut()[0] = 9 };
        assert_eq!((unsafe { v[5].bytes() }[0], unsafe { w.bytes() }[0]), (16, 9));
        drop((v, w));
        assert!(dirt.iter().all(|f| unsafe { f.bytes() } == &[7; PAGE_SIZE]));
        // Given up unread and used again: ordinary frames.
        let v: Vec<_> = (0..4000).map(|_| Frame::zeroed()).collect();
        assert!(v.iter().all(|f| !f.seems_cold() && unsafe { f.bytes() } == &[0; PAGE_SIZE]));
    }
    /// A source that crashes loses its page and nothing else: neither the thread that looks nor the machines whose pages lie nearby.
    #[test]
    fn a_source_that_crashes_blocks_nobody() {
        struct Bad;
        impl Source for Bad {
            fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
                to[..9].fill(9);
                assert_ne!(key, 3, "on purpose");
                to.fill(1);
                true
            }
        }
        let from: Arc<dyn Source> = Arc::new(Bad);
        let v = Frame::cold(&from, &(0..64 * SHARDS as u64).map(|i| if i < 64 { 3 } else { 5 }).collect::<Vec<_>>());
        for f in &v[..64] {
            assert!(unsafe { f.read() }.is_err() && f.is_cold().is_some());
        }
        // Every part, whichever of them the first 64 lie in.
        assert!(v[64..].iter().all(|f| unsafe { f.bytes() }.iter().all(|&b| b == 1)));
    }
    /// A disk that takes long for one page holds up who wants that page, and nobody else: neither those whose pages lie beside it nor any other
    /// machine. And it is asked once, however many want the page.
    #[test]
    fn a_slow_page_holds_up_only_who_wants_it() {
        use std::time::{Duration, Instant};
        struct Slow(AtomicU32);
        impl Source for Slow {
            fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
                if key == 0 {
                    self.0.fetch_add(1, SeqCst);
                    std::thread::sleep(Duration::from_millis(1500));
                }
                to.fill(key as u8 + 1);
                true
            }
        }
        let slow = Arc::new(Slow(AtomicU32::new(0)));
        let from: Arc<dyn Source> = slow.clone();
        let v = Frame::cold(&from, &(0..200).collect::<Vec<_>>());
        std::thread::scope(|t| {
            for _ in 0..3 {
                t.spawn(|| assert!(unsafe { v[0].bytes() }.iter().all(|&b| b == 1)));
            }
            while slow.0.load(SeqCst) == 0 {
                std::thread::yield_now();
            }
            let begin = Instant::now();
            for (i, f) in v.iter().enumerate().skip(1) {
                assert_eq!(unsafe { f.bytes() }[9], i as u8 + 1);
            }
            // Those that go need not wait either.
            drop(Frame::cold(&from, &[7; 100]));
            assert!(begin.elapsed() < Duration::from_millis(700), "waited {:?} for somebody else's page", begin.elapsed());
        });
        assert_eq!(slow.0.load(SeqCst), 1);
    }
}
