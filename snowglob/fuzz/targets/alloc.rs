//! A counting global allocator: what one small input makes a decoder take must stay within a bound.
//! `mark` notes the bytes held and returns them; `grew` says how much more was held at the peak
//! since. One-time allocations (thread stacks, the test harness) fall before the first mark of a
//! test and are not counted against any input.
//!
//! The counts are kept for each thread: the harness runs the tests of a file at once, and with one
//! count for all, one test's `mark` would put the peak back under what another's decode had just
//! taken and freed (a fault missed), and one test's bytes would count against another's input. A
//! block freed by another thread than took it lowers that thread's count, which can go below zero;
//! only the growth since a mark on the same thread is asked.
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

pub struct Counting;

thread_local! {
    // `const` and without a destructor: no allocation and no registration, so the allocator may use them.
    static HELD: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

fn add(n: isize) {
    let now = HELD.with(|h| {
        let now = h.get().wrapping_add(n);
        h.set(now);
        now
    });
    PEAK.with(|p| p.set(p.get().max(now)));
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        add(l.size() as isize);
        System.alloc(l)
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        add(l.size() as isize);
        System.alloc_zeroed(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        add(-(l.size() as isize));
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, old: Layout, new: usize) -> *mut u8 {
        add((new as isize).wrapping_sub(old.size() as isize));
        System.realloc(p, old, new)
    }
}

/// Notes the bytes this thread holds now and returns them; its peak starts from here.
pub fn mark() -> isize {
    let now = HELD.with(Cell::get);
    PEAK.with(|p| p.set(now));
    now
}

/// How much more this thread held at the peak since `mark` returned `since`.
pub fn grew(since: isize) -> usize {
    PEAK.with(Cell::get).saturating_sub(since).max(0) as usize
}
