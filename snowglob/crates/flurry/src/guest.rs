//! The one door to the memory of a guest, and the starts and lengths that come from it. Other threads of the guest write to it while
//! we read, so nobody else gets its address: only a [`Piece`], which can be used once. `verify/edges` says what is proven about this file.
// A sum that can overflow is an error here unless a proof says that this one can't.
#![warn(clippy::arithmetic_side_effects)]
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

use crate::hands::Lent;
use crate::{Access, Mmu, TLB_SIZE, VA_LIMIT};
use snowglob_fs::{Errno, Fs, Ino};
use snowglob_seal::guest::{chunk, entry, seek};
pub use snowglob_seal::guest::{end, pages_up, range, MAX_RW};

use crate::mm::{Mm, Note, Space, PAGE};
use crate::slots::TlbState;
use crate::util::Table;

// ---- starts and lengths: crates/seal, but for what a piece of a page is ----

// The pages of the guest are those of wire's sums.
const _: () = assert!(snowglob_seal::guest::PAGE == PAGE && snowglob_seal::guest::VA_LIMIT == VA_LIMIT);

/// How many of `most` bytes at `va` lie in its page.
#[inline]
#[allow(clippy::arithmetic_side_effects)] // 4096 less at most 4095
fn in_page(va: u64, most: usize) -> usize {
    most.min(4096 - (va & 0xfff) as usize)
}

/// User buffers of one call. The single-buffer case does not allocate.
pub struct Iov {
    one: [(u64, u64); 1],
    many: Option<Vec<(u64, u64)>>,
}
impl Iov {
    pub fn one(va: u64, len: u64) -> Iov {
        Iov { one: [(va, len.min(MAX_RW))], many: None }
    }
    /// No program has memory above this. Linux says so before it looks at anything else, also where it would have waited.
    pub fn outside(&self) -> Result<(), Errno> {
        const TOP: u64 = (1 << 47) - 4096;
        let out = self.segs().iter().any(|&(va, len)| end(va, len, TOP).is_none());
        if out {
            Err(Errno::EFAULT)
        } else {
            Ok(())
        }
    }
    pub(crate) fn segs(&self) -> &[(u64, u64)] {
        self.many.as_deref().unwrap_or(&self.one)
    }
    /// The places as a file sees them that takes each by itself: none if a list holds no byte at all, and an empty one only as the first.
    pub fn apart(&self) -> Vec<(u64, u64)> {
        if self.many.is_some() && self.len() == 0 {
            return Vec::new();
        }
        self.segs().iter().enumerate().filter(|(i, s)| *i == 0 || s.1 != 0).map(|(_, s)| *s).collect()
    }
    pub fn len(&self) -> usize {
        self.segs().iter().map(|s| s.1 as usize).sum()
    }
    /// Next chunk that stays within one page.
    #[inline]
    pub fn chunk(&self, cur: &mut (usize, u64)) -> Option<(u64, usize)> {
        chunk(self.segs(), cur)
    }
    /// Cursor `at` bytes in.
    pub fn seek(&self, at: u64) -> (usize, u64) {
        seek(self.segs(), at)
    }
}

// ---- memory ----

/// Bytes in one page of a guest, to be used at once: the page stays only until the next operation that changes memory. Whatever is done
/// with it takes it away, so nothing can be checked in it and then read again. No `&[u8]` is made of it, as others may write to it.
/// While there is one, whoever gave it is lent: no mapping can change under it. It is for reading: the page may be one that copies of the
/// machine have as well, and so may be other tenants'. Who writes goes through `Reach::put` and its neighbours.
///
/// ```compile_fail,E0499
/// fn keeps(k: &mut impl snowglob_flurry::guest::Reach) {
///     let p = k.piece(0, 8).unwrap();
///     k.parts();
///     p.copy_to(&mut [0; 8]);
/// }
/// ```
/// Without the line that changes something in between, it compiles:
/// ```no_run
/// fn uses(k: &mut impl snowglob_flurry::guest::Reach) {
///     let p = k.piece(0, 8).unwrap();
///     p.copy_to(&mut [0; 8]);
///     k.parts();
/// }
/// ```
pub struct Piece<'a> {
    p: *mut u8,
    n: usize,
    of: std::marker::PhantomData<&'a mut [u8]>,
}
impl<'a> Piece<'a> {
    /// # Safety
    /// `page` is a live page.
    #[inline]
    unsafe fn new(page: *mut u8, va: u64, most: usize) -> Piece<'a> {
        Piece { p: page.add((va & 0xfff) as usize), n: in_page(va, most), of: std::marker::PhantomData }
    }
    #[inline]
    pub fn len(&self) -> usize {
        self.n
    }
    /// Where the piece begins and how long it is, for a copy that another crate makes (`Fs::read_raw`, `write_raw`). Takes it away.
    #[inline]
    fn raw(self) -> (*mut u8, usize) {
        (self.p, self.n)
    }
    /// To `out`, which has as many bytes.
    #[inline]
    pub fn copy_to(self, out: &mut [u8]) {
        assert_eq!(out.len(), self.n);
        // SAFETY: `n` bytes inside one live page, and `out` is memory of ours.
        unsafe { snowglob_flake::raw::copy(self.p, out.as_mut_ptr(), self.n) }
    }
    /// To the end of `v`.
    #[inline]
    #[allow(clippy::arithmetic_side_effects)] // `reserve` has just looked
    pub fn push_to(self, v: &mut Vec<u8>) {
        v.reserve(self.n);
        // SAFETY: as above; the room was just made, and all of it is written before it counts.
        unsafe {
            snowglob_flake::raw::copy(self.p, v.as_mut_ptr().add(v.len()), self.n);
            v.set_len(v.len() + self.n);
        }
    }
    /// To the end of a ring, whose free room may be in two parts: by way of a copy.
    pub fn push_to_ring(self, d: &mut VecDeque<u8>) {
        let (mut b, n) = ([0u8; 4096], self.n);
        self.copy_to(&mut b[..n]);
        d.extend(&b[..n]);
    }
    /// From `data`, which has as many bytes.
    /// # Safety
    /// The page was asked for with `Access::Write` and is therefore exclusive to this machine. Any other may be a copy's too.
    #[inline]
    unsafe fn copy_from(self, data: &[u8]) {
        assert_eq!(data.len(), self.n);
        // SAFETY: as above, and the caller says that the page is this machine's alone.
        unsafe { snowglob_flake::raw::copy(data.as_ptr(), self.p, self.n) }
    }
}

/// The memory of a machine, as this file needs it. Whatever these say, pages come from `Pages` alone: a wrong space or limit gives
/// the guest a wrong answer, and nobody the page of another machine.
pub trait Memory {
    /// The address spaces and the files behind them.
    fn spaces(&mut self) -> (&mut Table<Mm>, &mut Fs);
    fn spaces_ref(&self) -> (&Table<Mm>, &Fs);
    /// The mark that ties the machine to its confined processes.
    fn tlb(&mut self) -> &mut TlbState;
    /// Freezes all pages, so that copies share them, but for these files.
    fn seal_all_but(&mut self, keep: &std::collections::BTreeSet<Ino>);
    /// How many pages of its own this space may have by now.
    fn may_own(&self, id: u32) -> Result<usize, Errno>;
    /// Bring the account up to date after a change of this space.
    fn charge(&mut self, id: u32);
    /// Another CPU may have to know: whoever runs there is asked to look.
    fn attend(&mut self);

    /// Load from an address space, not through a TLB.
    fn mm_read(&mut self, id: u32, mut va: u64, mut out: &mut [u8]) -> Result<(), Errno> {
        while !out.is_empty() {
            // SAFETY: `mm_page` gives a page of 4096 bytes.
            let p = unsafe { Piece::new(mm_page(self, id, va, Access::Read)?, va, out.len()) };
            let (now, rest) = out.split_at_mut(p.len());
            va = va.checked_add(now.len() as u64).ok_or(Errno::EFAULT)?;
            p.copy_to(now);
            out = rest;
        }
        Ok(())
    }
    /// Store into an address space, not through a TLB. Kept translations of it are given up.
    fn mm_write(&mut self, id: u32, mut va: u64, mut data: &[u8]) -> Result<(), Errno> {
        while !data.is_empty() {
            // SAFETY: a page of 4096 bytes, exclusive as it is asked for writing.
            let p = unsafe { Piece::new(mm_page(self, id, va, Access::Write)?, va, data.len()) };
            let n = p.len();
            // SAFETY: as above.
            unsafe { p.copy_from(&data[..n]) };
            va = va.checked_add(n as u64).ok_or(Errno::EFAULT)?;
            data = &data[n..];
            self.charge(id);
        }
        Ok(())
    }
    /// Change a word that running threads may change at the same time. Returns the old value.
    fn mm_update(&mut self, id: u32, va: u64, f: impl Fn(u32) -> Option<u32>) -> Result<u32, Errno> {
        if va & 3 != 0 {
            return Err(Errno::EINVAL);
        }
        let p = mm_page(self, id, va, Access::Write)?;
        // SAFETY: an exclusive page, and an aligned word in it.
        let w: &AtomicU32 = unsafe { &*p.add((va & 0xfff) as usize).cast() };
        let old = w.try_update(SeqCst, SeqCst, f);
        self.charge(id);
        old.map_err(|_| Errno::EAGAIN)
    }
}

/// The page of `va` in an address space, not through a TLB. Who runs there is asked to look, see `Memory::attend`.
fn mm_page<M: Memory + ?Sized>(m: &mut M, id: u32, va: u64, acc: Access) -> Result<*mut u8, Errno> {
    loop {
        if acc == Access::Write {
            m.attend();
        }
        let max_own = m.may_own(id)?;
        let (mms, fs) = m.spaces();
        let mm = mms.get_mut(id).ok_or(Errno::EFAULT)?;
        let mut s = Space { mm, fs, max_own, note: Note::Segv };
        match s.translate(va, acc) {
            Some(p) => return Ok(p.ptr),
            None if s.note == Note::Flush => {}
            None => return Err(Errno::EFAULT),
        }
    }
}
/// Host address of guest address `va`, valid to the end of its page and until the next
/// operation that changes memory. Goes through, and warms, the CPU's TLB so that both always
/// agree on which frame backs a page.
#[inline]
fn page<K: Reach + ?Sized>(k: &mut K, va: u64, acc: Access) -> Result<*mut u8, Errno> {
    let tag = va & !0xfff;
    let e = &k.parts().1 .0.tlb[(va >> 12) as usize & (TLB_SIZE - 1)];
    if (if acc == Access::Write { e.write_tag } else { e.read_tag }) == tag {
        return Ok(tag.wrapping_add(e.addend) as *mut u8);
    }
    page_slow(k, va, acc)
}
fn page_slow<K: Reach + ?Sized>(k: &mut K, va: u64, acc: Access) -> Result<*mut u8, Errno> {
    if va >= VA_LIMIT {
        return Err(Errno::EFAULT);
    }
    let id = k.space();
    let (m, cpu) = k.parts();
    let cpu = cpu.0;
    loop {
        let max_own = m.may_own(id)?;
        let (mms, fs) = m.spaces();
        let mm = mms.get_mut(id).ok_or(Errno::EFAULT)?;
        let mut s = Space { mm, fs, max_own, note: Note::Segv };
        match s.translate(va, acc) {
            Some(p) => {
                // What the CPU of another address space keeps stays there when this one has long given the page up.
                if cpu.is_of(s.mm, s.fs) {
                    // This also takes an older place from the process.
                    cpu.fill_tlb(va, p);
                    s.entered(va);
                }
                if acc == Access::Write {
                    m.charge(id);
                }
                return Ok(p.ptr);
            }
            None => match s.note {
                Note::Flush => cpu.flush_tlb(),
                Note::Oom => return Err(Errno::ENOMEM),
                _ => return Err(Errno::EFAULT),
            },
        }
    }
}
/// Only to be looked at if it is asked for reading: the word may then be a copy's too, and `store` needs no `unsafe`.
fn word<K: Reach + ?Sized>(k: &mut K, va: u64, acc: Access) -> Result<&AtomicU32, Errno> {
    if va & 3 != 0 {
        return Err(Errno::EINVAL);
    }
    // SAFETY: aligned, inside a live page.
    Ok(unsafe { &*page(k, va, acc)?.add((va & 0xfff) as usize).cast() })
}
/// Somebody who answers a call of a guest thread: `K`. What it is given and gives are bytes, never an address of ours.
pub trait Reach {
    type M: Memory;
    /// The machine, and the CPU that this runs on: the only way to either, so what is looked up and what is filled is one CPU's.
    fn parts(&mut self) -> (&mut Self::M, Lent<'_>);
    /// The address space of the thread.
    fn space(&self) -> u32;

    /// Up to `most` bytes at `va`, as many as lie in its page, to be read.
    #[inline]
    fn piece(&mut self, va: u64, most: usize) -> Result<Piece<'_>, Errno> {
        // SAFETY: `page` gives a live page.
        Ok(unsafe { Piece::new(page(self, va, Access::Read)?, va, most) })
    }
    /// From a file into the first `n` bytes at `va`, as many as lie in its page. The outer error is that of the memory, the inner one the
    /// file's. `mapped`: this address space maps the file, so that the page may be one of the file's own, and the bytes go by way of a copy.
    #[inline]
    fn load_file(&mut self, va: u64, n: usize, ino: Ino, off: u64, mapped: bool) -> Result<Result<usize, Errno>, Errno> {
        let (at, n) = (page(self, va, Access::Write)?, in_page(va, n));
        let fs = self.parts().0.spaces_ref().1;
        if mapped {
            let mut b = [0u8; 4096];
            let r = fs.read_at(ino, off, &mut b[..n]);
            // SAFETY: a live page, exclusive to this machine; `fs` was only read since.
            unsafe { Piece::new(at, va, n).copy_from(&b[..n]) };
            return Ok(r);
        }
        // Where and how long, as a piece says (the proof `a_piece_lies_in_its_page`): `n` bytes from there lie in that page.
        // SAFETY: a live page, exclusive to this machine.
        let (p, n) = unsafe { Piece::new(at, va, n) }.raw();
        // SAFETY: as above. It is none of the file's; if it were, `read_raw` stops the copy.
        Ok(unsafe { fs.read_raw(ino, off, p, n) })
    }
    /// The other way. If the file is mapped, what is remembered of its pages is to be looked at after it.
    #[inline]
    fn store_file(&mut self, va: u64, n: usize, ino: Ino, off: u64, mapped: bool) -> Result<Result<usize, Errno>, Errno> {
        let (at, n) = (page(self, va, Access::Read)?, in_page(va, n));
        let fs = self.parts().0.spaces().1;
        if mapped {
            let mut b = [0u8; 4096];
            // SAFETY: a live page; nothing was changed since.
            unsafe { Piece::new(at, va, n) }.copy_to(&mut b[..n]);
            return Ok(fs.write_at(ino, off, &b[..n]));
        }
        // SAFETY: a live page; as above, where and how long is a piece's.
        let (p, n) = unsafe { Piece::new(at, va, n) }.raw();
        // SAFETY: as above, and none of the file's; if it were, `write_raw` stops the copy.
        Ok(unsafe { fs.write_raw(ino, off, p, n) })
    }
    #[inline]
    fn get(&mut self, mut va: u64, mut out: &mut [u8]) -> Result<(), Errno> {
        while !out.is_empty() {
            let p = self.piece(va, out.len())?;
            let (now, rest) = out.split_at_mut(p.len());
            va = va.wrapping_add(now.len() as u64); // it was below VA_LIMIT, or there were no piece
            p.copy_to(now);
            out = rest;
        }
        Ok(())
    }
    #[inline]
    fn put(&mut self, mut va: u64, mut data: &[u8]) -> Result<(), Errno> {
        while !data.is_empty() {
            // SAFETY: a live page, exclusive to this machine as it is asked for writing.
            let p = unsafe { Piece::new(page(self, va, Access::Write)?, va, data.len()) };
            let (now, rest) = data.split_at(p.len());
            va = va.wrapping_add(now.len() as u64); // it was below VA_LIMIT, or there were no piece
                                                    // SAFETY: as above.
            unsafe { p.copy_from(now) };
            data = rest;
        }
        Ok(())
    }
    /// As `put`, but stops at the first page that may not be written and returns how many bytes were written;
    /// the error is returned only when nothing was written. The bytes past the count may hold a part of what did not fit.
    #[inline]
    fn put_partial(&mut self, mut va: u64, mut data: &[u8]) -> Result<usize, Errno> {
        let mut written = 0;
        while !data.is_empty() {
            let p = match page(self, va, Access::Write) {
                Ok(p) => p,
                Err(e) => return if written == 0 { Err(e) } else { Ok(written) },
            };
            // SAFETY: a live page, exclusive to this machine as it is asked for writing.
            let piece = unsafe { Piece::new(p, va, data.len()) };
            let n = piece.len();
            // SAFETY: as above.
            unsafe { piece.copy_from(&data[..n]) };
            written = written.saturating_add(n);
            va = va.wrapping_add(n as u64);
            data = &data[n..];
        }
        Ok(written)
    }
    fn get_n<const N: usize>(&mut self, va: u64) -> Result<[u8; N], Errno> {
        let mut b = [0; N];
        self.get(va, &mut b)?;
        Ok(b)
    }
    fn get_u32(&mut self, va: u64) -> Result<u32, Errno> {
        self.get_n(va).map(u32::from_le_bytes)
    }
    fn get_u64(&mut self, va: u64) -> Result<u64, Errno> {
        self.get_n(va).map(u64::from_le_bytes)
    }
    fn put_u32(&mut self, va: u64, v: u32) -> Result<(), Errno> {
        self.put(va, &v.to_le_bytes())
    }
    fn put_u64(&mut self, va: u64, v: u64) -> Result<(), Errno> {
        self.put(va, &v.to_le_bytes())
    }
    /// A word that other guest threads change at the same time, to be changed: its page is this machine's alone.
    fn word(&mut self, va: u64) -> Result<&AtomicU32, Errno> {
        word(self, va, Access::Write)
    }
    /// What such a word has now. Its page may be one that copies have as well, so nobody gets the word itself.
    fn peek(&mut self, va: u64) -> Result<u32, Errno> {
        Ok(word(self, va, Access::Read)?.load(SeqCst))
    }
    /// A whole page of such words, to be written to as well.
    #[cfg(feature = "native")]
    fn words(&mut self, page: u64) -> Result<&[std::sync::atomic::AtomicU64; 512], Errno> {
        // SAFETY: a live page, exclusive to this machine; whoever else writes to it does so atomically, too.
        Ok(unsafe { &*self::page(self, page, Access::Write)?.cast() })
    }
    /// NUL-terminated string without the NUL. `too_long` if there is none within `max` bytes.
    #[allow(clippy::arithmetic_side_effects)] // `had` is at most `max`, and `va` below VA_LIMIT
    fn get_str(&mut self, mut va: u64, max: usize, too_long: Errno) -> Result<Vec<u8>, Errno> {
        let mut v: Vec<u8> = Vec::new();
        loop {
            let had = v.len();
            let p = self.piece(va, max + 1 - had)?;
            va += p.len() as u64;
            // Copy first, then look: another thread of the guest can change it meanwhile.
            p.push_to(&mut v);
            if let Some(i) = v[had..].iter().position(|&b| b == 0) {
                v.truncate(had + i);
                return Ok(v);
            }
            if v.len() > max {
                return Err(too_long);
            }
        }
    }
    fn get_path(&mut self, va: u64) -> Result<Vec<u8>, Errno> {
        self.get_str(va, snowglob_fs::PATH_MAX, Errno::ENAMETOOLONG)
    }
    fn iov(&mut self, va: u64, n: u64) -> Result<Iov, Errno> {
        let v = self.iov_elsewhere(va, n)?;
        v.outside().map(|_| v)
    }
    /// The same for places in another process, which are looked at only once that is found.
    #[allow(clippy::arithmetic_side_effects)] // `i` is below 1024
    fn iov_elsewhere(&mut self, va: u64, n: u64) -> Result<Iov, Errno> {
        if n > 1024 {
            return Err(Errno::EINVAL);
        }
        let mut v = Vec::with_capacity(n as usize);
        let mut left = MAX_RW;
        for i in 0..n {
            let b: [u8; 16] = self.get_n(va.wrapping_add(i * 16))?;
            let (p, l) = (u64::from_le_bytes(b[..8].try_into().unwrap()), u64::from_le_bytes(b[8..].try_into().unwrap()));
            v.push((p, entry(l, &mut left)?));
        }
        Ok(Iov { one: [(0, 0)], many: Some(v) })
    }
    /// Whether the program can read all of its bytes `from..to`.
    fn readable(&mut self, iov: &Iov, from: usize, to: usize) -> bool {
        let (mut c, mut left) = (iov.seek(from as u64), to.saturating_sub(from));
        while left > 0 {
            let Some((va, n)) = iov.chunk(&mut c) else { return false };
            if self.piece(va, n).is_err() {
                return false;
            }
            left = left.saturating_sub(n);
        }
        true
    }
    /// Copy host bytes to the user buffers, starting `skip` bytes in.
    #[allow(clippy::arithmetic_side_effects)] // at most the length of `data`
    fn scatter(&mut self, iov: &Iov, skip: usize, mut data: &[u8]) -> Result<usize, Errno> {
        let mut c = iov.seek(skip as u64);
        let mut done = 0;
        while !data.is_empty() {
            let Some((va, n)) = iov.chunk(&mut c) else { break };
            let n = n.min(data.len());
            match self.put(va, &data[..n]) {
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
                Ok(()) => {}
            }
            done += n;
            data = &data[n..];
        }
        Ok(done)
    }
    /// Feed up to `max` user bytes, starting `skip` bytes in, to `f`.
    #[allow(clippy::arithmetic_side_effects)] // at most `max`
    fn gather(&mut self, iov: &Iov, skip: usize, max: usize, mut f: impl FnMut(Piece)) -> Result<usize, Errno> {
        let mut c = iov.seek(skip as u64);
        let mut done = 0;
        while done < max {
            let Some((va, n)) = iov.chunk(&mut c) else { break };
            let p = match self.piece(va, n.min(max - done)) {
                Ok(p) => p,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            };
            done += p.len();
            f(p);
        }
        Ok(done)
    }
}

/// The least that is a machine: for tests of the engine without Linux.
#[cfg(test)]
pub mod bare {
    use super::*;
    #[derive(Clone)]
    pub(crate) struct Machine {
        pub(crate) mms: Table<Mm>,
        pub(crate) fs: Fs,
        pub(crate) tlb: TlbState,
        pub(crate) on: Vec<(u32, u64)>,
        pub icount: u64,
    }
    impl Default for Machine {
        fn default() -> Machine {
            Machine { mms: Default::default(), fs: Fs::new(), tlb: TlbState::new(), on: vec![], icount: 0 }
        }
    }
    impl Memory for Machine {
        fn spaces(&mut self) -> (&mut Table<Mm>, &mut Fs) {
            (&mut self.mms, &mut self.fs)
        }
        fn spaces_ref(&self) -> (&Table<Mm>, &Fs) {
            (&self.mms, &self.fs)
        }
        fn tlb(&mut self) -> &mut TlbState {
            &mut self.tlb
        }
        fn may_own(&self, _: u32) -> Result<usize, Errno> {
            Ok(usize::MAX)
        }
        fn charge(&mut self, _: u32) {}
        fn attend(&mut self) {}
        fn seal_all_but(&mut self, keep: &std::collections::BTreeSet<Ino>) {
            self.fs.freeze_except(keep)
        }
    }
}

/// `verify/edges` runs these with Kani and says what they cover. The sums on their right sides are done in 128 bits, where none wraps.
#[cfg(test)]
mod tests {
    use super::bare::Machine;
    use super::*;
    use crate::mm::{Vma, R, WR};
    use crate::Cpu;
    use snowglob_flake::Frame;

    const VA: u64 = 0x10_0000;
    struct K<'a>(&'a mut Machine, &'a mut Cpu, u32);
    impl Reach for K<'_> {
        type M = Machine;
        fn parts(&mut self) -> (&mut Machine, Lent<'_>) {
            (self.0, Lent::of(self.1))
        }
        fn space(&self) -> u32 {
            self.2
        }
    }
    /// A machine with one page, and a CPU that points at its address space.
    fn machine(pages: impl FnOnce(&mut Mm)) -> (Machine, Box<Cpu>, u32) {
        let (mut m, mut mm, mut cpu) = (Machine::default(), Mm::new(), Cpu::new());
        mm.insert(Vma { start: VA, end: VA + 4096, ino: 0, off: 0, shm: 0, mnt: 0, prot: R | WR, flags: 0 }, &mut m.fs).unwrap();
        pages(&mut mm);
        let id = m.mms.insert(mm);
        cpu.stamp = m.mms.get(id).unwrap().stamp.name();
        crate::follow::catch_up(m.mms.get_mut(id).unwrap(), &m.fs, &mut cpu);
        (m, cpu, id)
    }

    /// What the copy of a machine reads after `f` had the machine, whose page the two share.
    fn copy_after(f: impl FnOnce(&mut K)) -> [u8; 4] {
        let (mut a, mut cpu, id) = machine(|mm| mm.pages.place(VA >> 12, Frame::from_slice(&[b'A'; 4096])));
        let copy = a.mms.get_mut(id).unwrap().pages.share_all();
        crate::follow::catch_up(a.mms.get_mut(id).unwrap(), &a.fs, &mut cpu);
        f(&mut K(&mut a, &mut cpu, id));
        let (mut c, mut cpu, id) = machine(|mm| mm.pages = copy);
        K(&mut c, &mut cpu, id).get_n(VA).unwrap()
    }
    /// A review, 27 December 2026: a piece or a word that was asked for reading could be written to, and the copy had that (rule 2; with the
    /// pages of a template, rule 1). Now no door for reading gives anything to write with (closed.rs), and those for writing leave the
    /// copy alone. The control does in here what Linux could do before.
    #[test]
    fn what_is_given_for_reading_is_a_copys_too() {
        // SAFETY: none, that is the control: the page is not this machine's alone. Nothing else runs.
        assert_eq!(copy_after(|k| unsafe { k.piece(VA, 1).unwrap().copy_from(b"Z") }), *b"ZAAA", "the control: a piece for reading");
        assert_eq!(copy_after(|k| word(k, VA, Access::Read).unwrap().store(0x5a5a_5a5a, SeqCst)), *b"ZZZZ", "the control: a word");
        let old = |k: &mut K| assert_eq!(k.peek(VA), Ok(0x4141_4141), "read first, so that the page is remembered for reading");
        assert_eq!(copy_after(|k| (old(k), k.put(VA, b"Z").unwrap()).1), *b"AAAA");
        assert_eq!(copy_after(|k| (old(k), k.word(VA).unwrap().store(0x5a5a_5a5a, SeqCst)).1), *b"AAAA");
    }

    /// What a copy shares stays the copy's: a write of our kernel into a page that it has read before, so that the page is remembered for
    /// reading, makes the page its own first. A review found that no other test here saw `fill_tlb` give the right to write to everybody.
    #[test]
    fn a_write_after_a_read_leaves_the_copy_alone() {
        let (mut a, mut cpu, id) = machine(|mm| mm.pages.place(VA >> 12, Frame::from_slice(&[b'A'; 4096])));
        let copy = a.mms.get_mut(id).unwrap().pages.share_all();
        crate::follow::catch_up(a.mms.get_mut(id).unwrap(), &a.fs, &mut cpu);
        let mut k = K(&mut a, &mut cpu, id);
        assert_eq!(k.get_n(VA), Ok(*b"A"));
        assert_eq!(k.1.tlb[(VA >> 12) as usize & (TLB_SIZE - 1)].read_tag, VA, "the read is remembered, or this shows nothing");
        k.put(VA, b"Z").unwrap();
        assert_eq!(k.get_n(VA), Ok(*b"Z"), "the machine reads what it wrote");
        let (mut c, mut cpu, id) = machine(|mm| mm.pages = copy);
        assert_eq!(K(&mut c, &mut cpu, id).get_n(VA), Ok(*b"A"), "the copy has what the machine wrote after the copy");
    }
}

#[cfg(kani)]
#[allow(clippy::arithmetic_side_effects)]
mod proofs {
    use super::*;

    /// With the three below: whatever is done with a piece touches those bytes of the page and no other.
    #[kani::proof]
    fn a_piece_lies_in_its_page() {
        let mut page = [0u8; 4096];
        let (va, most): (u64, usize) = (kani::any(), kani::any());
        // SAFETY: a page of ours.
        let p = unsafe { Piece::new(page.as_mut_ptr(), va, most) };
        let o = p.p as usize - page.as_ptr() as usize;
        assert!(o as u64 == va % 4096);
        // All that was asked for, or up to the end of the page.
        assert!(p.len() <= most && o + p.len() <= 4096 && (p.len() == most || o + p.len() == 4096));
        kani::cover!(o == 4095 && p.len() == 1 && most > 1);
        kani::cover!(o == 0 && p.len() == 4096);
        kani::cover!(p.len() == 0);
        kani::cover!(p.len() == most && o > 0 && most > 0);
    }

    const MOST: usize = 4;
    /// A piece of up to 4 bytes in the middle of 6 with other values, and those 6. Kani itself looks whether more is read or written.
    fn piece(of: &mut [u8; MOST + 2]) -> (Piece<'_>, [u8; MOST + 2]) {
        let n: usize = kani::any();
        kani::assume(n <= MOST);
        kani::cover!(n == 0);
        kani::cover!(n == MOST);
        // SAFETY: inside of `of`.
        (Piece { p: unsafe { of.as_mut_ptr().add(1) }, n, of: std::marker::PhantomData }, *of)
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_piece_is_written_whole() {
        let (mut m, what) = (kani::any(), kani::any::<[u8; MOST]>());
        let (p, was) = piece(&mut m);
        let n = p.len();
        // SAFETY: a page of ours alone.
        unsafe { p.copy_from(&what[..n]) };
        for i in 0..MOST + 2 {
            assert!(m[i] == if (1..=n).contains(&i) { what[i - 1] } else { was[i] });
        }
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_piece_is_read_whole() {
        let mut m = kani::any();
        let (p, was) = piece(&mut m);
        let (n, mut out) = (p.len(), kani::any::<[u8; MOST]>());
        let old = out;
        p.copy_to(&mut out[..n]);
        for i in 0..MOST {
            assert!(out[i] == if i < n { was[i + 1] } else { old[i] });
        }
        assert!(m == was);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    fn a_piece_goes_to_the_end_of_a_list() {
        let mut m = kani::any();
        let (p, was) = piece(&mut m);
        let (n, first, mut v) = (p.len(), kani::any(), Vec::with_capacity(1));
        v.push(first);
        p.push_to(&mut v);
        assert!(v.len() == n + 1 && v[0] == first);
        for i in 0..n {
            assert!(v[i + 1] == was[i + 1]);
        }
    }
}
