//! Free frames as a bitmap, for the native engine.
use super::*;

/// Free cells as a bitmap, so that consecutive ones can be found.
pub(crate) struct Bits {
    words: Vec<u64>,
    /// Free cells in each `GROUP` words, so that a search passes over what is full.
    groups: Vec<u16>,
    /// One bit per word: the host may have memory behind it.
    backed: Vec<u64>,
    /// Free cells of words with memory that went back by themselves, and how many: these have none.
    bare: Vec<u64>,
    bares: usize,
    /// Bits set in `backed`, and how many free cells with memory may be there before `Slab::excess` is called. 0: it has been.
    held: usize,
    call_at: usize,
    /// Where to look for a run, and for a single cell.
    run: usize,
    one: usize,
    free: usize,
    pub live: usize,
    /// Cells in use by number of whom they are counted on.
    by: Vec<usize>,
    /// Of these, cells that nobody uses: the host is being given their memory.
    going: usize,
}
/// 16 MiB of pages.
const GROUP: usize = 64;
/// Free cells with memory, 64 MiB, from which on `Slab::excess` is called.
const EXCESS: usize = 1 << 14;
/// How many groups with enough free cells are searched for a run before we take what there is.
const LOOK: usize = 16;
impl Bits {
    /// The longest run in a word that is not 0, at most `n`.
    fn longest(w: u64, n: u32) -> (u32, u32) {
        (1..=n).rev().find_map(|n| Bits::find(w, n).map(|at| (at, n))).expect("not 0")
    }
    /// A word with `n` consecutive free cells, else any with a free cell unless few are left.
    fn search(&self, n: u32) -> Option<(usize, u32, u32)> {
        let (all, start) = (self.groups.len(), self.run / GROUP);
        let (mut looked, mut some) = (0, None);
        for g in (0..all).map(|d| (start + d) % all).filter(|&g| self.groups[g] > 0) {
            for w in g * GROUP..((g + 1) * GROUP).min(self.words.len()) {
                if let Some(at) = Bits::find(self.words[w], n) {
                    return Some((w, at, n));
                }
                if some.is_none() && self.words[w] != 0 {
                    some = Some(w);
                }
            }
            looked += 1;
            if looked == LOOK {
                break;
            }
        }
        // New memory gives long runs, which make few mappings, but an eighth of holes is enough.
        some.filter(|_| self.free > self.words.len() * 64 / 8).map(|w| {
            let (at, n) = Bits::longest(self.words[w], n);
            (w, at, n)
        })
    }
    /// Position of `n` (1 to 64) consecutive ones in a word.
    fn find(w: u64, n: u32) -> Option<u32> {
        let (mut x, mut have) = (w, 1);
        while have < n && x != 0 {
            let s = have.min(n - have);
            x &= x >> s;
            have += s;
        }
        (x != 0).then(|| x.trailing_zeros())
    }
    fn back(&mut self, w: usize) {
        self.held += (self.backed[w / 64] >> (w % 64) & 1 == 0) as usize;
        self.backed[w / 64] |= 1 << (w % 64);
    }
    /// Cells that somebody uses.
    pub fn in_use(&self) -> usize {
        self.live - self.going
    }
    /// Free cells that may cost the host memory. `away` cells are in use and cost none, as their contents are elsewhere.
    fn slack(&self, away: usize) -> usize {
        (self.held * 64 + away).saturating_sub(self.live + self.bares)
    }
    fn take(&mut self, w: usize, at: u32, n: u32) -> usize {
        let cells = (u64::MAX >> (64 - n)) << at;
        self.words[w] &= !cells;
        self.bares -= (self.bare[w] & cells).count_ones() as usize;
        self.bare[w] &= !cells;
        self.groups[w / GROUP] -= n as u16;
        self.back(w);
        self.free -= n as usize;
        self.live += n as usize;
        w * 64 + at as usize
    }
}
impl Default for Bits {
    fn default() -> Bits {
        Bits {
            words: vec![],
            groups: vec![],
            backed: vec![],
            bare: vec![],
            bares: 0,
            held: 0,
            call_at: EXCESS,
            run: 0,
            one: 0,
            free: 0,
            live: 0,
            by: vec![],
            going: 0,
        }
    }
}
thread_local! {
    static FOR: Cell<u16> = const { Cell::new(0) };
    static NET: Cell<i64> = const { Cell::new(0) };
}
/// Frames this thread took less those it gave up, so far. Whoever compares two moments sees what was added between them.
pub fn net() -> i64 {
    NET.get()
}
/// What another thread took on behalf of this one.
pub fn net_add(n: i64) {
    NET.set(NET.get().wrapping_add(n));
}
/// Until it is dropped, frames that this thread takes are counted on `n`. 0: on nobody.
pub struct Counted(u16);
pub fn count_on(n: u16) -> Counted {
    Counted(FOR.replace(n))
}
/// On whom this thread's frames are counted.
pub fn counted_on() -> u16 {
    FOR.get()
}
impl Drop for Counted {
    fn drop(&mut self) {
        FOR.set(self.0);
    }
}
impl Slab {
    /// Count a cell that was just taken.
    fn note(&self, b: &mut Bits, i: u32) {
        let n = FOR.get();
        if b.by.len() <= n as usize {
            b.by.resize(n as usize + 1, 0);
        }
        b.by[n as usize] += 1;
        net_add(1);
        // SAFETY: in range, as for `ptr`; the lock is held, as `b` shows.
        unsafe { *self.whose.0.add(i as usize) = n };
    }
    /// Cells in use: all, those counted on `n`, and those counted on others, not on nobody.
    pub fn held(&self, n: u16) -> (usize, usize, usize) {
        let b = self.bits();
        let own = b.by.get(n as usize).copied().unwrap_or(0);
        let nobody = if n == 0 { 0 } else { b.by.first().copied().unwrap_or(0) };
        (b.in_use(), own, b.in_use().saturating_sub(own + nobody))
    }
    /// Count a cell in use, so far nobody's, on `n`.
    pub fn assign(&self, i: u32, n: u16) {
        let mut b = self.bits();
        // SAFETY: as in `note`; the caller has a reference.
        let old = unsafe { *self.whose.0.add(i as usize) };
        if old == 0 && n != 0 && b.words[i as usize / 64] >> (i % 64) & 1 == 0 {
            b.by[0] -= 1;
            let _for = count_on(n);
            self.note(&mut b, i);
        }
    }
    /// Cells in use that count on nobody from now on, as they have no memory.
    pub fn nobody(&self, v: &[u32]) {
        let mut b = self.bits();
        for &i in v {
            // SAFETY: as in `note`; the caller has a reference.
            let old = std::mem::take(unsafe { &mut *self.whose.0.add(i as usize) });
            if b.by.is_empty() {
                b.by.push(0);
            }
            b.by[old as usize] -= 1;
            b.by[0] += 1;
        }
    }
    /// Also after a panic of somebody who held it: that is only possible before anything is changed.
    pub(super) fn bits(&self) -> std::sync::MutexGuard<'_, Bits> {
        self.bits.lock().unwrap_or_else(|e| e.into_inner())
    }
    /// Free cells with memory in words where others are in use: `trim` leaves them.
    pub fn torn(&self) -> usize {
        let b = self.bits();
        let torn = |w: &usize| b.backed[w / 64] >> (w % 64) & 1 != 0 && b.words[*w] != u64::MAX;
        (0..b.words.len()).filter(torn).map(|w| (b.words[w] & !b.bare[w]).count_ones() as usize).sum()
    }
    /// Free cells that have memory, between others in use or not: what the next to come get without the host.
    pub fn spare(&self) -> usize {
        let b = self.bits();
        let backed = |w: &usize| b.backed[w / 64] >> (w % 64) & 1 != 0;
        (0..b.words.len()).filter(backed).map(|w| (b.words[w] & !b.bare[w]).count_ones() as usize).sum()
    }
    fn grow(&self, b: &mut Bits) {
        let w = b.words.len();
        assert!((w + 8) * 64 <= self.cells, "out of {}-byte cells", self.cell);
        b.words.resize(w + 8, u64::MAX);
        b.groups.resize((w + 8).div_ceil(GROUP), 0);
        b.backed.resize((w + 8).div_ceil(64), 0);
        b.bare.resize(w + 8, 0);
        b.groups[w / GROUP] += 512;
        b.free += 512;
        if w == 0 {
            b.words[0] &= !0 << self.first;
            b.free -= self.first;
            b.groups[0] -= self.first as u16;
        }
        self.next.store((w + 8) * 64, Relaxed);
    }
    pub fn alloc_one(&self) -> u32 {
        let mut b = self.bits();
        if b.free == 0 {
            self.grow(&mut b);
        }
        let n = b.words.len();
        let mut w = b.one.min(n - 1);
        while b.words[w] == 0 {
            w = if w + 1 == n { 0 } else { w + 1 };
        }
        b.one = w;
        let at = b.words[w].trailing_zeros();
        let i = b.take(w, at, 1) as u32;
        self.note(&mut b, i);
        self.rc(i).store(1, Relaxed);
        i
    }
    /// `n` cells in ascending order, consecutive if any 64 aligned cells allow it.
    pub fn alloc_run(&self, n: usize) -> Vec<u32> {
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let want = (n - out.len()).min(64) as u32;
            let mut b = self.bits();
            let len = b.words.len();
            let found = b.search(want);
            if found.is_none() && (len + 8) * 64 > self.cells {
                // They have no count yet. Nobody else is to lose them with us.
                drop(b);
                out.iter().for_each(|&i| self.free_bit(i));
                panic!("out of {}-byte cells", self.cell);
            }
            let (w, at, want) = found.unwrap_or_else(|| {
                self.grow(&mut b);
                let at = if len == 0 { self.first as u32 } else { 0 };
                (len, at, want.min(64 - at))
            });
            b.run = w;
            let i = b.take(w, at, want) as u32;
            (i..i + want).for_each(|i| self.note(&mut b, i));
            out.extend(i..i + want);
        }
        out.iter().for_each(|&i| self.rc(i).store(1, Relaxed));
        out
    }
    /// `n` consecutive cells of any number, from memory never used before.
    pub fn alloc_extent(&self, n: usize) -> std::ops::Range<u32> {
        let mut b = self.bits();
        // The control of a test (PK_EXTENTLOW=1): the first word isn't made first, as before the repair.
        if b.words.is_empty() && crate::switch("PK_EXTENTLOW").is_err() {
            // The first word has cells that nobody may have.
            self.grow(&mut b);
        }
        let w = b.words.len();
        assert!((w + n.div_ceil(512) * 8) * 64 <= self.cells, "out of {}-byte cells", self.cell);
        while (b.words.len() - w) * 64 < n {
            self.grow(&mut b);
        }
        let s = w * 64;
        for i in s..s + n {
            b.words[i / 64] &= !(1 << (i % 64));
            b.groups[i / 64 / GROUP] -= 1;
            b.back(i / 64);
            self.note(&mut b, i as u32);
            self.rc(i as u32).store(1, Relaxed);
        }
        b.free -= n;
        b.live += n;
        s as u32..(s + n) as u32
    }
    #[cfg(feature = "hostile")]
    pub fn is_free(&self, i: u32) -> bool {
        self.bits.lock().unwrap().words.get(i as usize / 64).is_some_and(|w| w >> (i % 64) & 1 == 1)
    }
    pub fn free_bit(&self, i: u32) {
        let mut b = self.bits();
        b.words[i as usize / 64] |= 1 << (i % 64);
        b.groups[i as usize / 64 / GROUP] += 1;
        b.free += 1;
        b.live -= 1;
        let _ = NET.try_with(|n| n.set(n.get().wrapping_sub(1)));
        // SAFETY: as in `note`.
        b.by[unsafe { *self.whose.0.add(i as usize) } as usize] -= 1;
        // Single cells fill the holes low down; runs come from what follows.
        b.one = b.one.min(i as usize / 64);
        if b.call_at != 0 && b.slack(self.away.load(Relaxed)) > b.call_at {
            if let Some(f) = self.excess.get() {
                b.call_at = 0;
                drop(b);
                f();
            }
        }
    }
    /// Cells that we own lose their contents and their memory. By `madvise`, which threads under the server's filter may use.
    pub fn empty(&self, i: u32, n: usize) {
        // SAFETY: a range of our own file.
        let r = if cfg!(miri) { -1 } else { unsafe { libc::madvise(self.ptr(i).cast(), n * self.cell, libc::MADV_REMOVE) } };
        if r != 0 {
            // The memory stays, but not what was in it.
            // SAFETY: the caller owns the cells.
            unsafe { std::ptr::write_bytes(self.ptr(i), 0, n * self.cell) };
        }
    }
    /// Give the host the memory behind words that are wholly free, but keep `keep` free cells ready.
    /// At most `most` bytes and one range more. Returns bytes given back.
    pub fn trim(&self, keep: usize, most: usize) -> usize {
        let mut given = 0;
        let mut b = self.bits();
        let free = |b: &Bits, w: usize| b.words[w] == u64::MAX && b.backed[w / 64] >> (w % 64) & 1 != 0;
        let mut ready = (0..b.words.len()).filter(|&w| free(&b, w)).count();
        // From the top: allocation prefers the bottom.
        let mut w = b.words.len();
        while w > 0 && ready * 64 > keep && given < most {
            w -= 1;
            if !free(&b, w) {
                continue;
            }
            let mut s = w;
            while s > 0 && free(&b, s - 1) && w - s < 63 && (ready - (w + 1 - s)) * 64 > keep {
                s -= 1;
            }
            // Nobody gets them while the host works, and others need not wait.
            let n = w + 1 - s;
            b.going += n * 64;
            for x in s..=w {
                b.take(x, 0, 64);
            }
            drop(b);
            // SAFETY: a range of our own file that nobody refers to.
            let r = unsafe { libc::madvise(self.ptr(s as u32 * 64).cast(), n * 64 * self.cell, libc::MADV_REMOVE) };
            b = self.bits();
            for x in s..=w {
                b.words[x] = u64::MAX;
                b.groups[x / GROUP] += 64;
                if r == 0 {
                    b.held -= 1;
                    b.backed[x / 64] &= !(1 << (x % 64));
                }
            }
            b.free += n * 64;
            b.live -= n * 64;
            b.going -= n * 64;
            b.one = b.one.min(s);
            ready -= n;
            w = s;
            if r != 0 {
                // The host cannot do it now. They stay ours and are used again.
                break;
            }
            given += n * 64 * self.cell;
        }
        // What is left lies between cells in use: no use in calling for that again.
        b.call_at = EXCESS.max(b.slack(self.away.load(Relaxed)) / 4 * 5);
        given
    }
}
impl Slab {
    /// What `trim` leaves: a program that ends frees most cells of its words, but rarely all, as others allocated at the same time. Runs of at
    /// least four free cells go back, while more than `keep` free cells have memory, and `most` bytes or a little more. Returns bytes given back.
    pub fn shred(&self, keep: usize, most: usize) -> usize {
        let mut given = 0;
        let mut b = self.bits();
        let mut w = b.words.len();
        while w > 0 && given < most && b.slack(self.away.load(Relaxed)) > keep {
            w -= 1;
            let full = b.words[w] & !b.bare[w];
            if b.backed[w / 64] >> (w % 64) & 1 == 0 {
                continue;
            }
            // Where a run of four begins, and then all that belongs to one.
            let first = full & full >> 1 & full >> 2 & full >> 3;
            let runs = first | first << 1 | first << 2 | first << 3;
            if runs == 0 {
                continue;
            }
            // Nobody gets them while the host works, and others need not wait.
            let n = runs.count_ones() as usize;
            b.words[w] &= !runs;
            b.groups[w / GROUP] -= n as u16;
            b.free -= n;
            b.live += n;
            b.going += n;
            drop(b);
            let (mut left, mut gone) = (runs, 0u64);
            while left != 0 {
                let at = left.trailing_zeros();
                let cells = (u64::MAX >> (64 - (left >> at).trailing_ones())) << at;
                left &= !cells;
                // SAFETY: a range of our own file that nobody refers to.
                if unsafe { libc::madvise(self.ptr(w as u32 * 64 + at).cast(), cells.count_ones() as usize * self.cell, libc::MADV_REMOVE) }
                    == 0
                {
                    gone |= cells;
                }
            }
            b = self.bits();
            b.words[w] |= runs;
            b.groups[w / GROUP] += n as u16;
            b.free += n;
            b.live -= n;
            b.going -= n;
            b.bare[w] |= gone;
            b.bares += gone.count_ones() as usize;
            if gone != runs {
                // The host cannot do it now.
                break;
            }
            given += n * self.cell;
        }
        b.call_at = EXCESS.max(b.slack(self.away.load(Relaxed)) / 4 * 5);
        given
    }
}
/// Put a new descriptor behind `bytes` of reserved address space at `at`.
pub(super) fn back(at: *mut u8, bytes: usize) -> i32 {
    // SAFETY: replaces a part of a fresh mapping.
    unsafe {
        let fd = libc::memfd_create(c"frames".as_ptr(), libc::MFD_CLOEXEC);
        assert!(fd >= 0 && libc::ftruncate(fd, bytes as i64) == 0, "cannot reserve {bytes} bytes for frames");
        let p = libc::mmap(at.cast(), bytes, 3, libc::MAP_SHARED | libc::MAP_FIXED | libc::MAP_NORESERVE, fd, 0);
        assert_ne!(p, libc::MAP_FAILED);
        fd
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Whoever takes a cell pays for it until it is free, whoever else uses it and whoever frees it.
    #[test]
    fn each_cell_is_counted_on_who_took_it() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        let a = {
            let _a = count_on(7);
            let _inner = count_on(3);
            drop(_inner);
            s.alloc_run(100)
        };
        assert_eq!(counted_on(), 0);
        let b = std::thread::spawn(move || (count_on(9), s.alloc_one()).1).join().unwrap();
        let c = s.alloc_extent(64);
        assert_eq!((s.held(7), s.held(9), s.held(0)), ((165, 100, 1), (165, 1, 100), (165, 64, 101)));
        // A second reference costs nobody anything, and the last one out frees it for the first.
        s.incref(a[0]);
        assert!(!s.decref(a[0]));
        let _x = count_on(9);
        a.iter().for_each(|&i| s.free_bit(i));
        assert_eq!((s.held(7).1, s.held(9).1), (0, 1));
        assert_eq!(net(), 64, "100 taken and given up by two threads, 64 taken here");
        // What was read before anybody knew whose it is.
        c.clone().for_each(|i| s.assign(i, 7));
        c.clone().for_each(|i| s.assign(i, 9));
        assert_eq!((s.held(7).1, s.held(9).1, s.held(0).1), (64, 1, 0));
        c.chain([b]).for_each(|i| s.free_bit(i));
        assert_eq!(s.held(7), (0, 0, 0));
        // Trimming takes cells for a moment, on nobody's account.
        s.trim(0, usize::MAX);
        assert_eq!(s.held(0), (0, 0, 0));
    }
    /// Free cells that have memory are counted, wholly free words and those between cells in use, and none once the host has them
    /// back: a worker behind a front says that much (crates/base-sched/src/split.rs).
    #[test]
    fn free_cells_with_memory_are_counted() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        assert_eq!(s.spare(), 0);
        let a = s.alloc_run(256);
        // Memory is counted by words of 64: the rest of the last one the run touched is free and counts too, which errs to the safe side.
        let rest = s.spare();
        assert!(rest < 64, "{rest}");
        a.iter().step_by(2).for_each(|&i| s.free_bit(i));
        assert_eq!(s.spare(), rest + 128, "between others");
        a.iter().skip(1).step_by(2).for_each(|&i| s.free_bit(i));
        assert_eq!(s.spare(), rest + 256);
        s.trim(0, usize::MAX);
        // Words that are wholly free go back; the first keeps the cell that is never handed out.
        assert!(s.spare() < 64, "given back: {}", s.spare());
    }
    /// A panic while a machine runs must not leave its number on the thread, which goes on for others.
    #[test]
    fn a_panic_puts_the_number_back() {
        let _outer = count_on(4);
        let r = std::panic::catch_unwind(|| {
            let _g = count_on(5);
            panic!("on purpose");
        });
        assert!(r.is_err() && counted_on() == 4);
    }
    fn held(s: &Slab) -> usize {
        // SAFETY: our own file.
        unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            assert_eq!(libc::fstat(s.fd, &mut st), 0);
            st.st_blocks as usize * 512
        }
    }
    fn mark(s: &Slab, v: &[u32], word: u64) {
        // SAFETY: we own these cells.
        v.iter().for_each(|&i| unsafe { s.ptr(i).cast::<u64>().write(word ^ i as u64) });
    }
    fn check(s: &Slab, v: Vec<u32>, word: u64) {
        for i in v {
            // SAFETY: we own the cell until it is freed.
            assert_eq!(unsafe { s.ptr(i).cast::<u64>().read() }, word ^ i as u64, "cell {i}");
            assert!(s.decref(i));
            s.free_bit(i);
        }
    }
    /// What the counts say is what the bits say.
    fn agree(s: &Slab) {
        let b = s.bits();
        let free: usize = b.words.iter().map(|w| w.count_ones() as usize).sum();
        assert_eq!(b.free, free);
        for (g, w) in b.groups.iter().zip(b.words.chunks(GROUP)) {
            assert_eq!(*g as u32, w.iter().map(|w| w.count_ones()).sum::<u32>());
        }
        assert_eq!(b.live + free + s.first.min(b.words.len() * 64), b.words.len() * 64);
    }
    /// In an arena of a few MB, nobody gets 0 or 1 or what somebody else has, and the counts stay right, whatever comes first.
    #[test]
    fn a_tiny_arena_gives_each_cell_to_one() {
        for first in 0..3u64 {
            let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 14, 2, true)));
            let (mut x, mut have, mut taken) = (first + 7, Vec::<Vec<u32>>::new(), std::collections::HashSet::new());
            for step in 0..400 {
                x = x.wrapping_mul(6364136223846793005).wrapping_add(1);
                let n = (x >> 40) as usize % 90 + 1;
                let v: Vec<u32> = match (step + first) % 3 {
                    // An extent never uses anything again: 16,384 cells are enough for few of them.
                    0 if step < 60 => s.alloc_extent(n).collect(),
                    1 => vec![s.alloc_one()],
                    _ => s.alloc_run(n),
                };
                for i in &v {
                    assert!(*i >= 2 && (*i as usize) < s.cells && taken.insert(*i), "cell {i} at step {step}");
                }
                have.push(v);
                if have.len() > 20 {
                    for i in have.swap_remove((x >> 33) as usize % have.len()) {
                        taken.remove(&i);
                        assert!(s.decref(i));
                        s.free_bit(i);
                    }
                }
                agree(s);
            }
        }
    }
    /// One machine asks for more than there is: that ends it, and the others go on.
    #[test]
    fn a_full_arena_stops_only_who_asks() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 10, 2, true)));
        let v = s.alloc_run(900);
        for f in [|s: &Slab| _ = s.alloc_run(500), |s: &Slab| _ = s.alloc_extent(500)] {
            assert!(std::panic::catch_unwind(|| f(s)).is_err());
            agree(s);
            assert_eq!(s.stats().0, 900);
        }
        v.into_iter().for_each(|i| s.free_bit(i));
        assert!(s.alloc_one() >= 2);
    }
    /// Whoever frees much is noticed, once until the next `trim`, and also when others hold a cell in every range.
    #[test]
    fn excess_is_called_once() {
        static CALLS: AtomicUsize = AtomicUsize::new(0);
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        assert!(s.excess.set(|| _ = CALLS.fetch_add(1, Relaxed)).is_ok());
        let fill = |n: usize| (0..n).flat_map(|_| s.alloc_run(64)).collect::<Vec<_>>();
        let drop_all = |v: Vec<u32>| v.into_iter().for_each(|i| s.free_bit(i));
        drop_all(fill(EXCESS / 64 - 8));
        assert_eq!(CALLS.load(Relaxed), 0);
        let v = fill(EXCESS / 32);
        drop_all(v);
        assert_eq!(CALLS.load(Relaxed), 1);
        while s.trim(256, 1 << 20) >= 1 << 20 {}
        assert!(s.bits().slack(0) <= 512);
        // Holes that cannot be given back call once more, and then only when there are many more.
        let v = fill(EXCESS / 32);
        let (keep, rest): (Vec<u32>, Vec<u32>) = v.into_iter().partition(|i| i % 64 == 5);
        drop_all(rest);
        assert_eq!(CALLS.load(Relaxed), 2);
        s.trim(256, usize::MAX);
        for _ in 0..20 {
            drop_all(fill(10));
        }
        assert_eq!(CALLS.load(Relaxed), 2);
        drop_all(keep);
    }
    /// A cell in use in every word: the others give their memory back all the same, once, and can be used again.
    #[test]
    fn free_cells_between_others_give_their_memory_back() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        let v = s.alloc_run(20_000);
        mark(s, &v, 1);
        let (stay, go): (Vec<u32>, Vec<u32>) = v.into_iter().partition(|i| i % 64 == 5);
        check(s, go, 1);
        s.trim(0, usize::MAX);
        assert!(held(s) > 19_000 * 4096, "trim alone does it: this test shows nothing");
        while s.shred(0, 1 << 20) > 0 {}
        assert!(held(s) < 700 * 4096, "{} pages held", held(s) / 4096);
        assert!(s.bits.lock().unwrap().slack(0) < 700);
        let w = s.alloc_run(30_000);
        mark(s, &w, 2);
        check(s, stay, 1);
        check(s, w, 2);
        while s.trim(0, usize::MAX) > 0 {}
        let b = s.bits.lock().unwrap();
        // The first word never goes: cell 0 belongs to nobody.
        assert_eq!((b.held, b.bares, b.live), (1, 0, 0));
    }
    /// Memory follows what is in use down again, and nobody loses what is in use, while others allocate and free.
    #[test]
    fn trim_gives_back_only_what_is_free() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        let stop = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|t| {
            let h: Vec<_> = (0..4u64)
                .map(|k| {
                    t.spawn(move || {
                        let (mut x, mut have) = (k + 1, Vec::new());
                        for round in 0..6000u64 {
                            x = x.wrapping_mul(6364136223846793005).wrapping_add(k * 2 + 1);
                            let n = (x >> 40) as usize % 150 + 1;
                            let v = if round % 7 == 0 { vec![s.alloc_one()] } else { s.alloc_run(n) };
                            mark(s, &v, x);
                            have.push((v, x));
                            if have.len() > 40 {
                                let (v, w) = have.swap_remove((x >> 33) as usize % have.len());
                                check(s, v, w);
                            }
                        }
                        have.into_iter().for_each(|(v, w)| check(s, v, w));
                    })
                })
                .collect();
            let stop = &stop;
            let trimmer = t.spawn(move || {
                let (mut given, mut shredded) = (0, 0);
                while !stop.load(Relaxed) {
                    given += s.trim(256, 1 << 20);
                    shredded += s.shred(256, 1 << 20);
                }
                assert!(shredded > 0);
                given
            });
            h.into_iter().for_each(|h| h.join().unwrap());
            stop.store(true, Relaxed);
            assert!(trimmer.join().unwrap() > 0);
        });
        assert_eq!(s.stats().0, 0);
        let v = s.alloc_run(20_000);
        mark(s, &v, 1);
        assert!(held(s) >= 20_000 * 4096);
        check(s, v, 1);
        while s.trim(512, 8 << 20) > 0 {}
        assert!(held(s) <= 512 * 4096 + 256 * 4096, "{} bytes held", held(s));
        // Given back, and usable again.
        let v = s.alloc_run(2000);
        mark(s, &v, 2);
        check(s, v, 2);
    }
    /// An extent on an empty arena, where E1 was, is counted once, on whoever takes it, and all of it comes back. Written by a review.
    #[test]
    fn an_extent_on_an_empty_arena_is_counted_once() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 2, true)));
        let r = {
            let _c = count_on(5);
            s.alloc_extent(100)
        };
        assert_eq!((s.held(5).0, s.held(5).1), (100, 100), "after the extent");
        r.clone().for_each(|i| s.free_bit(i));
        assert_eq!(s.held(5), (0, 0, 0), "after it came back");
        let again = s.alloc_run(100);
        assert!(again.iter().all(|&i| i >= 2), "a low cell after the extent came back");
    }
    /// Frames 0 and 1 mean "inherit" and "hole" in a page map.
    #[test]
    fn cells_below_the_first_go_to_nobody() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 2, true)));
        assert!(s.alloc_extent(100).start >= 2);
        assert!(s.alloc_run(5000).iter().all(|&i| i >= 2));
    }
    /// The control of the test above: with the first word not made before an extent (PK_EXTENTLOW=1), as E1 of the first outside
    /// review found it, an empty arena hands out frames 0 and 1, and the test fails.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn with_the_low_cells_given_out_it_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_EXTENTLOW", "1");
            }
            let out = c.args(["--exact", "slab::bits::tests::cells_below_the_first_go_to_nobody"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("start >= 2"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// Whoever keeps one page of each run it asked for must not keep the whole run away from others.
    #[test]
    fn runs_come_from_holes() {
        let s: &Slab = Box::leak(Box::new(Slab::new(4096, 1 << 20, 1, true)));
        for _ in 0..4000 {
            s.alloc_run(64).iter().skip(1).for_each(|&i| s.free_bit(i));
        }
        assert!(s.stats().1 <= 4 * 4000, "{} pages touched for 4000 in use", s.stats().1);
    }
    #[test]
    fn free_cells_behind_many_full_ones_are_found() {
        let touched = || crate::arena_stats().1;
        // Nothing is written, so this takes no memory.
        let _full: Vec<crate::Frame> = unsafe { crate::Frame::extent(64 * 4300) }.collect();
        drop(unsafe { crate::Frame::run(64 * 600) });
        let before = touched();
        for _ in 0..40 {
            drop(unsafe { crate::Frame::run(64 * 600) });
        }
        let more = touched() - before;
        assert!(more < 64 * 6000, "{more} new cells for 40 times 38400");
    }
}
