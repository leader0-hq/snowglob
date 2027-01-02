//! Fixed-size, reference-counted cells in reserved address space, named by `u32` index.
//!
//! Counts live in a side table, so sharing a cell never dirties the cell itself.
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::*};
use std::sync::{Arc, Mutex};
use std::thread::LocalKey;

const CACHE_MAX: usize = 1024;

#[cfg(feature = "native")]
#[path = "bits.rs"]
pub(crate) mod bits;

/// Pages of the host, which are larger than guest pages on some arm64 systems (16 or 64 KiB).
fn host_page() -> usize {
    // SAFETY: a query without side effects.
    let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    usize::try_from(n).unwrap_or(4096).max(4096)
}

/// The start of a mapping that stays for as long as the process lives.
struct Stays<T>(*mut T);
// SAFETY: only an address: who reads or writes there says at that place why he may. Cells belong to who took them (`bits`, `free`), the
// counts are atomic, and the numbers in `whose` are written with the lock of `bits` held.
unsafe impl<T> Send for Stays<T> {}
unsafe impl<T> Sync for Stays<T> {}

pub(crate) struct Slab {
    base: Stays<u8>,
    refs: Stays<AtomicU32>,
    /// On whose number each cell is counted. Written by whoever takes it, with the lock of `bits` held.
    #[cfg(feature = "native")]
    whose: Stays<u16>,
    cell: usize,
    cells: usize,
    first: usize,
    #[cfg(feature = "native")]
    bits: Mutex<bits::Bits>,
    /// Cells can be mapped by confined processes.
    #[cfg(feature = "native")]
    pub fd: i32,
    next: AtomicUsize,
    /// Cells in use that have no memory, as their contents are elsewhere.
    #[cfg(feature = "native")]
    pub away: AtomicUsize,
    /// Called, with no lock of ours held, when much memory is free, until the next `trim` once.
    #[cfg(feature = "native")]
    pub excess: std::sync::OnceLock<fn()>,
    free: Mutex<Vec<u32>>,
    /// Per-thread live counts, plus the total left behind by finished threads. A single thread's
    /// count may be negative (it can free what another allocated), hence wrapping arithmetic.
    threads: Mutex<(usize, Vec<Arc<AtomicUsize>>)>,
}
fn try_reserve(len: usize) -> Option<*mut u8> {
    if cfg!(miri) {
        // Miri has no address space to reserve.
        // SAFETY: never empty.
        return Some(unsafe { std::alloc::alloc_zeroed(std::alloc::Layout::from_size_align(len, 1 << 16).unwrap()) });
    }
    // SAFETY: a fresh anonymous mapping aliases nothing.
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            len,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_NORESERVE,
            -1,
            0,
        )
    };
    (p != libc::MAP_FAILED).then_some(p.cast())
}
fn reserve(len: usize) -> *mut u8 {
    try_reserve(len).unwrap_or_else(|| panic!("cannot reserve {len} bytes of address space"))
}
/// `cells`, or fewer where address space is limited (`RLIMIT_AS`, `vm.overcommit_memory=2`): half
/// of the largest power of two that still fits, which leaves room for everything else.
fn affordable(cell: usize, cells: usize) -> usize {
    if cfg!(miri) {
        return cells.min(1 << 11);
    }
    let mut n = cells;
    while n * cell > 1 << 20 {
        // A count of four bytes comes with each cell.
        if let Some(p) = try_reserve(n * (cell + 4)) {
            // SAFETY: just mapped, and never used.
            unsafe { libc::munmap(p.cast(), n * (cell + 4)) };
            break;
        }
        n /= 2;
    }
    if n < cells {
        n /= 2;
        eprintln!("snowglob: address space is limited; reserving {} MiB instead of {}", (n * cell) >> 20, (cells * cell) >> 20);
    }
    n
}

/// One thread's free cells and live count, so that alloc and free usually take no lock.
pub(crate) struct Local {
    slab: &'static Slab,
    free: RefCell<Vec<u32>>,
    live: Arc<AtomicUsize>,
    delta: Cell<usize>,
}
impl Local {
    pub fn new(slab: &'static Slab) -> Local {
        let live = Arc::new(AtomicUsize::new(0));
        slab.threads.lock().unwrap().1.push(live.clone());
        Local { slab, free: RefCell::default(), live, delta: Cell::new(0) }
    }
    fn count(&self, by: usize) {
        self.delta.set(self.delta.get().wrapping_add(by));
        // Only this thread writes the counter, so a plain store is enough.
        self.live.store(self.delta.get(), Relaxed);
    }
}
impl Drop for Local {
    fn drop(&mut self) {
        self.slab.free.lock().unwrap().append(self.free.get_mut());
        let mut t = self.slab.threads.lock().unwrap();
        t.0 = t.0.wrapping_add(self.delta.get());
        t.1.retain(|a| !Arc::ptr_eq(a, &self.live));
    }
}
pub(crate) type Key = &'static LocalKey<Local>;

impl Slab {
    /// Indices below `first` are never allocated; their memory reads as zero.
    pub fn new(cell: usize, cells: usize, first: usize, huge: bool) -> Slab {
        let guard = host_page();
        let cells = affordable(cell, cells);
        let bytes = (cell * cells).next_multiple_of(guard);
        let raw = reserve(bytes + 2 * guard);
        // SAFETY: all three ranges lie inside the mapping just created.
        unsafe {
            for g in [raw, raw.add(guard + bytes)].into_iter().filter(|_| !cfg!(miri)) {
                assert_eq!(libc::mprotect(g.cast(), guard, libc::PROT_NONE), 0, "cannot protect a guard page");
            }
            #[cfg(not(feature = "native"))]
            if huge && !cfg!(miri) {
                // Only a hint: fails harmlessly on kernels without transparent huge pages.
                libc::madvise(raw.add(guard).cast(), bytes, libc::MADV_HUGEPAGE);
            }
        }
        // Shared memory instead, for those that something else is to map: here, frames.
        #[cfg(feature = "native")]
        let fd = if huge && !cfg!(miri) { bits::back(unsafe { raw.add(guard) }, bytes) } else { -1 };
        Slab {
            // SAFETY: inside the mapping.
            base: Stays(unsafe { raw.add(guard) }),
            refs: Stays(reserve(cells * 4).cast()),
            #[cfg(feature = "native")]
            whose: Stays(reserve(cells * 2).cast()),
            cell,
            cells,
            first,
            #[cfg(feature = "native")]
            bits: Mutex::default(),
            #[cfg(feature = "native")]
            fd,
            next: AtomicUsize::new(first),
            #[cfg(feature = "native")]
            away: Default::default(),
            #[cfg(feature = "native")]
            excess: Default::default(),
            free: Mutex::default(),
            threads: Mutex::default(),
        }
    }
    pub fn base(&self) -> *mut u8 {
        self.base.0
    }
    #[inline]
    pub fn ptr(&self, i: u32) -> *mut u8 {
        debug_assert!((i as usize) < self.cells);
        // SAFETY: indices come from `alloc` or are below `first`, so they are in range.
        unsafe { self.base.0.add(i as usize * self.cell) }
    }
    #[inline]
    fn rc(&self, i: u32) -> &AtomicU32 {
        // SAFETY: as for `ptr`.
        unsafe { &*self.refs.0.add(i as usize) }
    }
    fn refill(&self, into: &mut Vec<u32>) -> u32 {
        {
            let mut g = self.free.lock().unwrap();
            let keep = g.len().saturating_sub(CACHE_MAX / 2);
            into.extend(g.drain(keep..));
        }
        into.pop().unwrap_or_else(|| {
            let i = self.next.fetch_add(1, Relaxed);
            assert!(i < self.cells, "out of {}-byte cells", self.cell);
            i as u32
        })
    }
    /// A cell with one reference and unspecified contents.
    #[inline]
    pub fn alloc(&self, key: Key) -> u32 {
        let i = key.try_with(|l| {
            l.count(1);
            let mut v = l.free.borrow_mut();
            v.pop().unwrap_or_else(|| self.refill(&mut v))
        });
        // Without thread-local storage (thread exit), go straight to the shared list.
        let i = i.unwrap_or_else(|_| {
            let mut v = Vec::new();
            let i = self.refill(&mut v);
            self.free.lock().unwrap().append(&mut v);
            self.count_shared(1);
            i
        });
        self.rc(i).store(1, Relaxed);
        i
    }
    fn count_shared(&self, by: usize) {
        let mut t = self.threads.lock().unwrap();
        t.0 = t.0.wrapping_add(by);
    }
    #[inline]
    pub fn incref(&self, i: u32) {
        let old = self.rc(i).fetch_add(1, Relaxed);
        assert!(old < u32::MAX / 2, "reference count overflow");
    }
    #[inline]
    pub fn unique(&self, i: u32) -> bool {
        self.rc(i).load(Acquire) == 1
    }
    #[cfg(feature = "native")]
    pub fn count(&self, i: u32) -> u32 {
        self.rc(i).load(Acquire)
    }
    /// Give up one reference. True if it was the last: the caller now owns the cell exclusively
    /// and must pass it to `free`.
    #[inline]
    #[must_use]
    pub fn decref(&self, i: u32) -> bool {
        // The control of scripts/miri.sh: whoever gives up the last one doesn't see what the others did before.
        #[cfg(snowglob_miri_control)]
        return self.unique(i) || self.rc(i).fetch_sub(1, Relaxed) == 1;
        #[cfg(not(snowglob_miri_control))]
        // A unique reference cannot race with anyone.
        return self.unique(i) || self.rc(i).fetch_sub(1, AcqRel) == 1;
    }
    #[inline]
    pub fn free(&self, key: Key, i: u32) {
        let ok = key.try_with(|l| {
            l.count(usize::MAX);
            let mut v = l.free.borrow_mut();
            v.push(i);
            if v.len() > CACHE_MAX {
                // Hand back the older half; the recent half is still in the CPU cache.
                self.free.lock().unwrap().extend(v.drain(..CACHE_MAX / 2));
            }
        });
        if ok.is_err() {
            self.free.lock().unwrap().push(i);
            self.count_shared(usize::MAX);
        }
    }
    /// Give the host the pages in which every cell is free, for cells of our own memory (the bitmap has `trim`). Returns bytes.
    /// What threads keep for themselves stays, and so do the cells freed last.
    pub fn give_back(&self) -> usize {
        const READY: usize = 4096;
        let mut v = {
            let mut g = self.free.lock().unwrap();
            let n = g.len().saturating_sub(READY);
            g.drain(..n).collect::<Vec<_>>()
        };
        // Nobody else has these now. Lowest last: they are used first, so that the high ones get free together.
        v.sort_unstable_by(|a, b| b.cmp(a));
        let (page, mut given) = (host_page(), 0);
        for run in v.chunk_by(|a, b| a - 1 == *b) {
            let end = self.ptr(run[0]) as usize + self.cell;
            let from = (self.ptr(run[run.len() - 1]) as usize).next_multiple_of(page);
            let n = (end & !(page - 1)).saturating_sub(from);
            // SAFETY: whole pages of our private mapping, and we own every cell in them. Contents are unspecified until `alloc`.
            if n > 0 && !cfg!(miri) && unsafe { libc::madvise(from as *mut _, n, libc::MADV_DONTNEED) } == 0 {
                given += n;
            }
        }
        let mut g = self.free.lock().unwrap();
        v.append(&mut g);
        *g = v;
        given
    }
    /// `(live, ever touched)`.
    pub fn stats(&self) -> (usize, usize) {
        #[cfg(feature = "native")]
        if self.fd >= 0 {
            let b = self.bits();
            return (b.in_use(), self.next.load(Relaxed) - self.first);
        }
        let t = self.threads.lock().unwrap();
        let live = t.1.iter().fold(t.0, |a, c| a.wrapping_add(c.load(Relaxed)));
        (live, self.next.load(Relaxed) - self.first)
    }
}
