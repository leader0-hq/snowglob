//! Memory system calls, futexes and SysV shared memory.
use crate::guest::Memory;
use crate::guest::Reach;
use crate::guest::{pages_up, range};
use snowglob_flurry::VA_LIMIT;
use snowglob_fs::{cap, Cred, Errno, Ino, SetTime};

use crate::kern::{Machine, Res, K};
use crate::mm::*;
use crate::state::*;
use crate::time::Limit;
use crate::vfs::{O_ACCMODE, O_RDWR};
use crate::Event;
use std::sync::atomic::Ordering::SeqCst;

const MAP_FIXED: u64 = 0x10;
const MAP_ANON: u64 = 0x20;
const MAP_HUGETLB: u64 = 0x40000;
const MAP_NORESERVE: u64 = 0x4000;
const MAP_FIXED_NOREPLACE: u64 = 0x100000;
const MAP_SYNC: u64 = 0x80000;
/// Flags that MAP_SHARED_VALIDATE knows for a file on an ordinary disk (LEGACY_MAP_MASK). MAP_SYNC is not among them.
const MAP_KNOWN: u64 = 3
    | MAP_FIXED
    | MAP_ANON
    | MAP_HUGETLB
    | MAP_NORESERVE
    | 0x40
    | 0x80
    | 0x100
    | 0x800
    | 0x1000
    | 0x2000
    | 0x8000
    | 0x1_0000
    | 0x2_0000
    | 0x400_0000
    | 21 << 26
    | 30 << 26;

impl K<'_> {
    /// Unmap and keep every cache in step.
    pub fn unmap(&mut self, s: u64, e: u64) -> Result<(), Errno> {
        let id = self.proc().mm;
        let hit = self.mm().overlapping(s, e);
        if hit.is_empty() {
            return Ok(());
        }
        if hit.len() == 1 && hit[0].start < s && hit[0].end > e {
            self.one_more_mapping()?;
        }
        #[cfg(feature = "native")]
        self.claim(s, e)?;
        let hit = self.mm().overlapping(s, e).to_vec();
        self.touch(&hit);
        let shm: Vec<u32> = hit.iter().filter(|v| v.shm != 0).map(|v| v.shm - 1).collect();
        let gone = self.m.mms.get_mut(id).ok_or(Errno::ENOMEM)?.remove(s, e, &mut self.m.fs)?;
        if self.m.xinos.is_some() {
            self.m.xinos = None;
        }
        self.m.maps_no_more(id, &gone);
        self.flush_range(s, e);
        self.m.recharge(id);
        self.m.shm_detached(&shm);
        Ok(())
    }
    /// Files these mappings could have changed get a new mtime, whether or not they did.
    fn touch(&mut self, v: &[Vma]) {
        for v in v.iter().filter(|v| v.ino != 0 && v.shm == 0 && v.shared() && v.prot & WR != 0) {
            let _ = self.fsw().utimens(v.ino, SetTime::Omit, SetTime::Now, &Cred::root());
        }
    }
    /// `ino` was cut to `size`. As Linux (`truncate_pagecache`), the private copies of its pages wholly past the new end go from
    /// every address space that maps it: an access there is then SIGBUS, as for a page never copied, and once the file grows
    /// again the page is the file's (gVisor `MMapDeathTest.TruncateAfterCOWBreak`). The copy of the page that holds the end stays.
    /// Other address spaces hear of it as of any page taken from them (`told`), the one that runs here at once.
    pub(crate) fn drop_copies_past(&mut self, ino: Ino, size: u64) {
        let first = size.div_ceil(PAGE);
        let here = self.proc().mm;
        // Not by every mapping of the machine: a cut of a file that nobody maps would cost that much.
        let ids = self.m.maps_private(ino);
        for id in ids {
            let Some(mm) = self.m.mms.get(id) else { continue };
            // Page ranges past the end, of private mappings of the file that hold a copy there, and whether code may be in them.
            let cut: Vec<(u64, u64, bool)> = mm
                .vmas()
                .iter()
                .filter(|v| v.ino == ino && !v.shared())
                .filter_map(|v| {
                    let skip = first.saturating_sub(v.off >> 12);
                    let (s, e) = (v.start >> 12, v.end >> 12);
                    (skip < e - s).then(|| (s + skip, e, v.prot & X != 0))
                })
                .filter(|&(s, e, _)| mm.first_page(s..e).is_some())
                .collect();
            if cut.is_empty() {
                continue;
            }
            let Some(mm) = self.m.mms.get_mut(id) else { continue };
            for &(s, e, x) in &cut {
                mm.drop_pages(s..e);
                if x {
                    mm.code_changed();
                }
            }
            if id == here {
                for &(s, e, _) in &cut {
                    self.cpu.forget(self.m, id, s << 12, e << 12);
                }
            }
            self.m.recharge(id);
        }
    }
    fn flush_range(&mut self, s: u64, e: u64) {
        let id = self.proc().mm;
        self.cpu.forget(self.m, id, s, e);
    }
    /// The list of mappings is part of the memory limit. Without this check a process that only splits them would never meet it.
    fn one_more_mapping(&mut self) -> Result<(), Errno> {
        // Everybody may have a few, also to get out of trouble.
        if self.mm().vmas().len() >= 128 && self.m.free_frames() == 0 {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }
    pub fn map(&mut self, v: Vma) -> Result<(), Errno> {
        self.one_more_mapping()?;
        let id = self.proc().mm;
        if v.prot & X != 0 {
            self.m.xinos = None;
        }
        let mm = self.m.mms.get_mut(id).ok_or(Errno::ENOMEM)?;
        mm.insert(v, &mut self.m.fs)?;
        if v.ino != 0 && !v.shared() {
            self.m.maps_privately(id, &[v.ino]);
        }
        self.m.recharge(id);
        Ok(())
    }
    pub fn sys_mmap(&mut self, addr: u64, len: u64, prot: u64, flags: u64, fd: u64, off: u64) -> Res {
        let ty = flags & 15;
        if off & 0xfff != 0 {
            return Err(Errno::EINVAL);
        }
        // The order is Linux's: the descriptor, the length, the place, and only then what may be done with the file.
        let file = if flags & MAP_ANON == 0 {
            let f = self.file(fd)?.1.clone();
            if matches!(f.kind, FileKind::Path(_)) {
                return Err(Errno::EBADF);
            }
            Some(f)
        } else if flags & MAP_HUGETLB != 0 && !matches!((flags >> 26) & 0x3f, 0 | 21 | 30) {
            // As Linux: a size of huge pages that amd64 has none of (2 MiB, 1 GiB or the default) is refused before anything else.
            return Err(Errno::EINVAL);
        } else {
            None
        };
        let atime_of = file.as_ref().filter(|f| f.kind == FileKind::Reg).map(|f| (f.ino, f.m, f.flags));
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let len = pages_up(len).filter(|&l| l != 0).ok_or(Errno::ENOMEM)?;
        off.checked_add(len).ok_or(Errno::EOVERFLOW)?;
        let fixed_at = if flags & (MAP_FIXED | MAP_FIXED_NOREPLACE) != 0 {
            let (s, e) = if len > VA_LIMIT || addr > VA_LIMIT - len { Err(Errno::ENOMEM) } else { range(addr, len) }?;
            if s < MIN_ADDR || e > VVAR_VA {
                return Err(if s < MIN_ADDR { Errno::EPERM } else { Errno::ENOMEM });
            }
            if flags & MAP_FIXED_NOREPLACE != 0 && !self.mm().overlapping(s, e).is_empty() {
                return Err(Errno::EEXIST);
            }
            Some((s, e))
        } else {
            None
        };
        if !(1..=3).contains(&ty) {
            return Err(Errno::EINVAL);
        }
        #[cfg(feature = "native")]
        if addr == 0 && prot == 3 && flags == 2 | MAP_ANON && len <= snowglob_flurry::hands::POOL_MOST * 4096 && self.small_mmap()? {
            return Err(crate::kern::DONE);
        }
        // MAP_LOCKED.
        let lock = flags & 0x2000 != 0;
        if lock && !self.capable(cap::IPC_LOCK) {
            let max = self.proc().rlimits.get(8).map_or(u64::MAX, |r| r.0);
            if max == 0 {
                return Err(Errno::EPERM);
            }
            if self.mm().locked().saturating_add(len) > max {
                return Err(Errno::EAGAIN);
            }
        }
        let prot = prot as u8 & 7;
        let mut v = Vma { start: 0, end: 0, ino: 0, off: 0, shm: 0, mnt: 0, prot, flags: if ty != 2 { SHARED } else { 0 } };
        if flags & MAP_HUGETLB != 0 {
            return Err(Errno::ENOMEM);
        }
        if let Some(f) = file {
            if f.kind == FileKind::Reg {
                off.checked_add(len).filter(|&e| e <= i64::MAX as u64).ok_or(Errno::EOVERFLOW)?;
            }
            if ty == 3 && flags & !MAP_KNOWN != 0 {
                return Err(Errno::ENOTSUP);
            }
            let acc = f.flags & O_ACCMODE;
            if crate::vfs::no_read(acc) || (v.shared() && prot & WR != 0 && acc != O_RDWR) {
                return Err(Errno::EACCES);
            }
            // /dev/zero is anonymous memory by another name.
            if !matches!(f.kind, FileKind::Reg | FileKind::Zero) {
                return Err(Errno::ENODEV);
            }
            if f.kind == FileKind::Reg {
                // Like ext4 without DAX. Whoever is granted this never calls fsync, and would lose what it acknowledged.
                if flags & MAP_SYNC != 0 {
                    return Err(Errno::ENOTSUP);
                }
                (v.ino, v.off) = (f.ino, off);
                let fixed = v.shared() && self.m.sealed(v.ino, crate::seal::FIXED);
                if fixed && prot & WR != 0 {
                    return Err(Errno::EPERM);
                }
                if acc == O_RDWR && !fixed {
                    v.flags |= MAYWRITE;
                }
                // It holds the file, and a file opened for writing holds its mount writable (see `Vma::mnt`).
                if acc == O_RDWR && f.m != NO_MOUNT {
                    v.mnt = f.m + 1;
                }
                if self.m.mnt_flags(f.m) & crate::mount::MS_NOEXEC != 0 {
                    if prot & X != 0 {
                        return Err(Errno::EPERM);
                    }
                    v.flags |= NOEXEC;
                }
            }
        } else if ty == 3 {
            return Err(Errno::EINVAL);
        }
        if !self.m.alias_ok(v.ino, v.shared(), prot) || (!cfg!(feature = "native") && v.shared() && prot & (WR | X) == WR | X) {
            return Err(Errno::EACCES);
        }
        self.may_map(len, prot & WR != 0 && !v.shared())?;
        // Like Linux by default: refuse only what could never be used.
        if prot & WR != 0 && !v.shared() && flags & MAP_NORESERVE == 0 && len / 4096 > self.m.mem_limit as u64 {
            return Err(Errno::ENOMEM);
        }
        let start = if let Some((s, e)) = fixed_at {
            self.unmap(s, e)?;
            s
        } else {
            let hint = addr & !0xfff;
            // Below 2 GiB, for code that keeps addresses in 32 bits.
            let low = flags & 0x40 != 0;
            let ok = hint >= MIN_ADDR
                && hint
                    .checked_add(len)
                    .is_some_and(|e| e <= if low { 1 << 31 } else { MMAP_TOP } && self.mm().overlapping(hint, e).is_empty());
            if ok {
                hint
            } else {
                self.mm().find_gap_below(len, if low { 1 << 31 } else { MMAP_TOP }).ok_or(Errno::ENOMEM)?
            }
        };
        (v.start, v.end) = (start, start + len);
        if v.shared() && v.ino == 0 {
            let i = self.fsw().anon_inode(true)?;
            self.m.fs.incref(i);
            let r = self.m.fs.truncate(i, len);
            v.ino = i;
            // /dev/zero, opened for reading, stays unwritable.
            if flags & MAP_ANON != 0 || self.file(fd)?.1.flags & O_ACCMODE == O_RDWR {
                v.flags |= MAYWRITE;
            }
            let r = r.and_then(|_| self.map(v));
            self.m.fs.decref(i);
            r?;
        } else {
            self.map(v)?;
        }
        if let Some((ino, m, fflags)) = atime_of {
            if fflags & crate::vfs::O_NOATIME == 0 {
                self.update_atime(ino, m);
            }
        }
        if lock {
            match self.lock_range(start, start + len, true, true) {
                Err(Errno::ENOMEM) => {}
                r => {
                    r?;
                }
            }
        }
        Ok(start)
    }
    pub fn limited(&self) -> Option<(u64, u64)> {
        let get = |n: usize| self.proc().rlimits.get(n).map_or(u64::MAX, |r| r.0);
        let l = (get(9), get(2));
        (l != (u64::MAX, u64::MAX)).then_some(l)
    }
    /// RLIMIT_AS, and RLIMIT_DATA for private writable memory.
    fn may_map(&mut self, more: u64, data: bool) -> Result<(), Errno> {
        let Some((all, own)) = self.limited() else { return Ok(()) };
        if self.mm().mapped_bytes().saturating_add(more) > all {
            return Err(Errno::ENOMEM);
        }
        let used = |mm: &Mm| {
            mm.vmas().iter().filter(|v| v.prot & WR != 0 && !v.shared() && v.end <= MMAP_TOP).map(|v| v.end - v.start).sum::<u64>()
        };
        if data && own != u64::MAX && used(self.mm()).saturating_add(more) > own {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }
    #[cfg(feature = "native")]
    /// Of a process whose memory is limited, every mapping is counted here: no pool.
    pub fn limits_changed(&mut self) -> Result<(), Errno> {
        if self.limited().is_some() && self.mm().pool != 0 {
            self.leave_pool()
        } else {
            Ok(())
        }
    }
    /// Memory never leaves for a disk here, so locking has nothing to do but to check.
    /// `make`: its pages now, not when they are first used.
    pub fn sys_mlock(&mut self, va: u64, len: u64, on: bool, make: bool) -> Res {
        let mut max = self.proc().rlimits.get(8).map_or(u64::MAX, |r| r.0);
        // The control of a test (PK_MEMLOCK=1): RLIMIT_MEMLOCK is kept, but locking ignores it.
        if snowglob_flurry::mem::switch("PK_MEMLOCK").is_ok() {
            max = u64::MAX;
        }
        let free = !on || self.capable_in(0, cap::IPC_LOCK);
        if !free && max == 0 {
            return Err(Errno::EPERM);
        }
        let (s, e) = range(va & !0xfff, len.checked_add(va & 0xfff).filter(|l| va.checked_add(*l).is_some()).ok_or(Errno::EINVAL)?)
            .map_err(|_| Errno::ENOMEM)?;
        if !free {
            let had: u64 =
                self.mm().overlapping(s, e).iter().filter(|v| v.flags & LOCKED != 0).map(|v| v.end.min(e) - v.start.max(s)).sum();
            if self.mm().locked() + (e - s) - had > max {
                return Err(Errno::ENOMEM);
            }
        }
        let mut end = s;
        for v in self.mm().overlapping(s, e) {
            if v.start > end {
                break;
            }
            end = v.end.min(e);
        }
        if end < e {
            // Up to the hole it is done, but nothing is made.
            if end > s {
                self.lock_range(s, end, on, false)?;
            }
            return Err(Errno::ENOMEM);
        }
        self.lock_range(s, e, on, make)
    }
    /// Locked memory is there: it is made now, as far as one call may take. What is not made then is still never written out.
    fn lock_range(&mut self, s: u64, e: u64, on: bool, make: bool) -> Res {
        if s == e {
            return Ok(0);
        }
        #[cfg(feature = "native")]
        self.claim(s, e)?;
        self.mm().lock(s, e, on)?;
        if on && make {
            // What nobody may touch cannot be made, and Linux says so; mlockall does not.
            let mut shut = self.mm().overlapping(s, e).iter().any(|v| v.prot == 0);
            for i in 0..((e - s) >> 12).min(2048) {
                let at = s + i * PAGE;
                let Some(v) = self.mm().find(at).copied() else { continue };
                if v.ino != 0 && v.page_of(at) << 12 >= self.m.fs.stat(v.ino).map_or(0, |s| s.size) {
                    // Nor what lies behind the end of its file.
                    shut = true;
                    break;
                } else if v.prot & WR != 0 && !v.shared() {
                    let _ = self.word(at);
                } else if v.prot & R != 0 {
                    let _ = self.peek(at);
                }
            }
            if shut {
                return Err(Errno::ENOMEM);
            }
        }
        Ok(0)
    }
    /// Lock, or with `unlock` (and no flags) unlock everything. MCL_FUTURE is kept in effect, as no memory is ever written out, but VmLck does not count what comes later.
    pub fn sys_mlockall(&mut self, flags: u64, unlock: bool) -> Res {
        if flags & !7 != 0 || flags & 3 == 0 && !(flags == 0 && unlock) {
            return Err(Errno::EINVAL);
        }
        let all: Vec<(u64, u64)> = self.mm().vmas().iter().filter(|v| v.flags & VDSO == 0).map(|v| (v.start, v.end)).collect();
        if flags != 0 && !self.capable(cap::IPC_LOCK) {
            let max = self.proc().rlimits.get(8).map_or(u64::MAX, |r| r.0);
            if max == 0 {
                return Err(Errno::EPERM);
            }
            if flags & 1 != 0 && self.mm().vmas().iter().map(Vma::told).sum::<u64>() > max {
                return Err(Errno::ENOMEM);
            }
        }
        if flags & 1 != 0 || flags == 0 {
            for (s, e) in all {
                match self.lock_range(s, e, flags != 0, true) {
                    Err(Errno::ENOMEM) => {}
                    r => {
                        r?;
                    }
                }
            }
        }
        Ok(0)
    }
    pub fn sys_munmap(&mut self, va: u64, len: u64) -> Res {
        if len == 0 {
            return Err(Errno::EINVAL);
        }
        let (s, e) = range(va, len).map_err(|_| Errno::EINVAL)?;
        #[cfg(feature = "native")]
        if self.small_munmap(s, e) {
            return Err(crate::kern::DONE);
        }
        self.unmap(s, e)?;
        Ok(0)
    }
    pub fn sys_mprotect(&mut self, va: u64, len: u64, prot: u64) -> Res {
        // Beyond the end of all memory is nothing, but what lies before it changes.
        let over = va & 0xfff == 0
            && va < VA_LIMIT
            && len.checked_next_multiple_of(PAGE).and_then(|l| va.checked_add(l)).is_some_and(|e| e > VA_LIMIT);
        let (s, e) = range(va, if over { VA_LIMIT - va } else { len })?;
        // PROT_GROWSDOWN is for stacks, PROT_GROWSUP for other processors.
        if prot & !0x0100_000f != 0 {
            return Err(Errno::EINVAL);
        }
        if s == e {
            return Ok(0);
        }
        // PROT_GROWSDOWN is for the stack, and nothing grows upwards.
        if prot >> 24 != 0 && (prot >> 24 != 1 || self.mm().overlapping(s, e).first().is_some_and(|v| v.flags & STACK == 0)) {
            return Err(Errno::EINVAL);
        }
        #[cfg(feature = "native")]
        self.claim(s, e)?;
        let prot = prot as u8 & 7;
        for v in self.mm().overlapping(s, e).to_vec() {
            // The rest of this mapping does not count against its own change.
            if !cfg!(feature = "native") && v.ino != 0 && v.prot != prot && (prot & X != 0 || (v.shared() && prot & WR != 0)) {
                let both = v.shared() && prot & (WR | X) == WR | X;
                let clash = both || !self.alias_ok_except(v.ino, v.shared(), prot, (s, e));
                if clash {
                    return Err(Errno::EACCES);
                }
            }
        }
        self.m.xinos = None;
        self.one_more_mapping()?;
        let r = self.mm().protect(s, e, prot);
        self.m.recharge(self.proc().mm);
        // Also after an error: what lies before it has changed.
        self.flush_range(s, e);
        if over {
            r.and(Err(Errno::ENOMEM))
        } else {
            r.map(|_| 0)
        }
    }
    /// `alias_ok`, ignoring what `[s, e)` of this address space maps now.
    fn alias_ok_except(&self, ino: Ino, shared: bool, prot: u8, (s, e): (u64, u64)) -> bool {
        let (x, w) = (prot & X != 0, shared && prot & WR != 0);
        let mine = self.proc().mm;
        self.m.mms.iter().all(|(id, mm)| {
            mm.vmas().iter().filter(|v| v.ino == ino && !(id == mine && v.start >= s && v.end <= e)).all(|v| {
                let (vx, vw) = (v.prot & X != 0, v.shared() && v.prot & WR != 0);
                !(x && vw) && !(w && vx)
            })
        })
    }
    pub fn sys_mremap(&mut self, old: u64, osz: u64, nsz: u64, flags: u64, to: u64) -> Res {
        if old & 0xfff != 0 || nsz == 0 || flags & !3 != 0 || flags & 3 == 2 {
            return Err(Errno::EINVAL);
        }
        let (osz, nsz) = (pages_up(osz).ok_or(Errno::EINVAL)?, pages_up(nsz).filter(|&n| n <= VA_LIMIT).ok_or(Errno::EINVAL)?);
        // The new place is looked at before the old one.
        if flags & 2 != 0 && (to & 0xfff != 0 || to > VA_LIMIT - nsz || (old < to + nsz && to < old.saturating_add(osz))) {
            return Err(Errno::EINVAL);
        }
        let oend = old.checked_add(osz).filter(|&e| e <= VA_LIMIT).ok_or(Errno::EFAULT)?;
        #[cfg(feature = "native")]
        self.claim(old, oend.max(old + 1))?;
        let v = *self.mm().find(old).ok_or(Errno::EFAULT)?;
        if osz == 0 {
            return Err(Errno::EINVAL);
        }
        if oend > v.end || v.flags & VDSO != 0 {
            return Err(Errno::EFAULT);
        }
        // A mapping of a file ends at offset 2^63 at the latest, as `mmap` sees to: one past it can't be stored.
        // The control of a test (PK_MREMAPPAST=1) takes the check away, as before it was there.
        let past = (v.off + (old - v.start)).checked_add(nsz).is_none_or(|e| e > i64::MAX as u64);
        if v.ino != 0 && nsz > osz && past && snowglob_flurry::mem::switch("PK_MREMAPPAST").is_err() {
            return Err(Errno::EINVAL);
        }
        // On Linux the stack is mapped only as far down as it was used, at least 132 KB. musl looks for its end with this call,
        // page by page: 2,047 calls for our 8 MB.
        if v.flags & STACK != 0 && flags == 0 && nsz > osz {
            let mut low = v.end.saturating_sub(132 << 10);
            low = self.mm().first_page(v.start >> 12..low >> 12).map_or(low, |i| i << 12);
            if old < low {
                return Err(Errno::EFAULT);
            }
        }
        if nsz > osz {
            self.may_map(nsz - osz, v.prot & WR != 0 && !v.shared())?;
        }
        if flags & 2 == 0 {
            if nsz <= osz {
                self.unmap(old + nsz, oend)?;
                return Ok(old);
            }
            let nend = old.checked_add(nsz).ok_or(Errno::ENOMEM)?;
            if oend == v.end && nend <= VVAR_VA && self.mm().overlapping(oend, nend).is_empty() {
                let off = if v.ino != 0 { v.off + (oend - v.start) } else { 0 };
                self.map(Vma { start: oend, end: nend, off, ..v })?;
                return Ok(old);
            }
            if flags & 1 == 0 {
                return Err(Errno::ENOMEM);
            }
        }
        // Before anything is changed: afterwards the old place must be unmapped, and a hole in the middle of one needs room.
        if !self.mm().may_move() {
            return Err(Errno::ENOMEM);
        }
        let dst = if flags & 2 != 0 {
            let (s, e) = range(to, nsz)?;
            if s < MIN_ADDR || e > VVAR_VA || (s < oend && old < e) {
                return Err(Errno::EINVAL);
            }
            self.unmap(s, e)?;
            s
        } else {
            self.mm().find_gap(nsz).ok_or(Errno::ENOMEM)?
        };
        let off = if v.ino != 0 { v.off + (old - v.start) } else { 0 };
        self.map(Vma { start: dst, end: dst + nsz, off, ..v })?;
        self.mm().move_pages(old, dst, osz.min(nsz));
        self.unmap(old, oend)?;
        // Moved pages were reachable through both translations.
        self.cpu.flush_tlb();
        Ok(dst)
    }
    pub fn sys_brk(&mut self, to: u64) -> Res {
        let mm = self.mm();
        let (lo, cur) = (mm.brk0, mm.brk);
        let Some(end) = pages_up(to).filter(|&e| to >= lo && e < MMAP_TOP - (4 << 30)) else { return Ok(cur) };
        let have = pages_up(cur).unwrap_or(cur);
        if end > have {
            if (end - have) / 4096 > self.m.mem_limit as u64 {
                return Ok(cur);
            }
            if !self.mm().overlapping(have, end).is_empty() {
                return Ok(cur);
            }
            if self.may_map(end - have, true).is_err() {
                return Ok(cur);
            }
            let v = Vma { start: have, end, ino: 0, off: 0, shm: 0, mnt: 0, prot: R | WR, flags: HEAP };
            if self.map(v).is_err() {
                return Ok(cur);
            }
        } else if end < have {
            self.unmap(end, have)?;
        }
        self.mm().brk = to;
        Ok(to)
    }
    /// ENOMEM if something is not mapped there.
    pub fn sys_madvise(&mut self, va: u64, len: u64, advice: u64) -> Res {
        // The advice is looked at first, and an unknown one is refused for no bytes at all too.
        // 25, COLLAPSE, says whether it did it, and is refused as where there are no huge pages.
        if !matches!(advice, 0..=4 | 8..=17 | 20..=24) {
            return Err(Errno::EINVAL);
        }
        if va & 0xfff != 0 || pages_up(len).and_then(|l| va.checked_add(l)).is_none() {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let (s, e) = range(va, len)?;
        #[cfg(feature = "native")]
        if matches!(advice, 4 | 8..=11 | 24) {
            self.claim(s, e)?;
        }
        // Advice is taken where something is mapped, but holes are told.
        let holes = |k: &mut Self| {
            let mut at = s;
            for v in k.mm().overlapping(s, e) {
                if v.start > at {
                    break;
                }
                at = v.end;
            }
            if at < e {
                Err(Errno::ENOMEM)
            } else {
                Ok(0)
            }
        };
        match advice {
            // MADV_WIPEONFORK stays refused on purpose: programs that get it reseed only when this page is wiped, and a
            // clone of the machine does not wipe it. BoringSSL then asks for our randomness on every call instead.
            4 | 8 | 20 | 21 if self.mm().overlapping(s, e).iter().any(|v| v.flags & LOCKED != 0) => Err(Errno::EINVAL),
            // Only memory of one's own can be let go.
            8 if self.mm().overlapping(s, e).iter().any(|v| v.shared() || v.ino != 0) => Err(Errno::EINVAL),
            // 24 is 4 for locked memory as well.
            4 | 8 | 24 => {
                let id = self.proc().mm;
                let v: Vec<Vma> = self.mm().overlapping(s, e).iter().filter(|v| !v.shared()).copied().collect();
                for v in v {
                    if v.flags & VDSO != 0 {
                        return Err(Errno::EINVAL);
                    }
                    let mm = self.mm();
                    mm.drop_pages(v.start.max(s) >> 12..v.end.min(e) >> 12);
                    if v.prot & X != 0 {
                        mm.code_changed();
                    }
                }
                self.flush_range(s, e);
                self.m.recharge(id);
                holes(self)
            }
            9 => {
                for v in self.mm().overlapping(s, e).to_vec() {
                    if v.ino == 0 {
                        return Err(Errno::EINVAL);
                    }
                    if !v.shared() || v.flags & MAYWRITE == 0 {
                        return Err(Errno::EACCES);
                    }
                    if self.m.sealed(v.ino, crate::seal::FIXED) {
                        return Err(Errno::EPERM);
                    }
                    let (a, b) = (v.start.max(s), v.end.min(e));
                    self.fsw().punch_hole(v.ino, a - v.start + v.off, b - a)?;
                }
                self.cpu.flush_tlb();
                holes(self)
            }
            // Make the pages now, for reading or for writing, as far as one call may take: the rest comes when it is used.
            22 | 23 => {
                let need = if advice == 22 { R } else { WR };
                let v = self.mm().overlapping(s, e).to_vec();
                for v in v.iter().take_while(|v| v.prot & need != 0) {
                    let (a, b) = (v.start.max(s), v.end.min(e));
                    for i in 0..((b - a) >> 12).min(2048) {
                        if advice == 22 { self.peek(a + i * PAGE).map(drop) } else { self.word(a + i * PAGE).map(drop) }?;
                    }
                }
                if v.iter().any(|v| v.prot & need == 0) {
                    return Err(Errno::EINVAL);
                }
                holes(self)
            }
            10 | 11 => {
                let v: Vec<(u64, u64)> = self.mm().overlapping(s, e).iter().map(|v| (v.start.max(s), v.end.min(e))).collect();
                for (a, b) in v {
                    if advice == 11 && self.mm().find(a).is_some_and(|v| v.flags & VDSO != 0) {
                        return Err(Errno::EINVAL);
                    }
                    // The control of a test (PK_DONTFORK=1): the advice is answered yes and forgotten.
                    if snowglob_flurry::mem::switch("PK_DONTFORK").is_ok() {
                        continue;
                    }
                    self.mm().set_dontfork(a, b, advice == 10)?;
                }
                holes(self)
            }
            // 18, MADV_WIPEONFORK, must stay refused unless `Machine::instantiate` wipes such pages as well.
            // BoringSSL keeps its random state there if it is accepted; two instances of one template then
            // send the same TLS key share. Refused, it asks `getrandom` every time.
            _ => holes(self),
        }
    }
    pub fn sys_msync(&mut self, va: u64, len: u64, flags: u64) -> Res {
        let (s, e) = range(va, len)?;
        if flags & !7 != 0 || flags & 5 == 5 {
            return Err(Errno::EINVAL);
        }
        let hit = self.mm().overlapping(s, e).to_vec();
        self.touch(&hit);
        let mut at = s;
        for v in hit {
            if v.start > at {
                return Err(Errno::ENOMEM);
            }
            if flags & 2 != 0 && v.flags & LOCKED != 0 {
                return Err(Errno::EBUSY);
            }
            at = v.end;
        }
        if at < e {
            return Err(Errno::ENOMEM);
        }
        if flags & 4 != 0 {
            self.m.emit(Event::Sync);
        }
        Ok(0)
    }
    pub fn sys_mincore(&mut self, va: u64, len: u64, out: u64) -> Res {
        let (s, e) = range(va, len)?;
        let n = (e - s) >> 12;
        if n > 1 << 20 {
            return Err(Errno::ENOMEM);
        }
        // What lies before a hole is told all the same.
        let mut b = Vec::with_capacity(n as usize);
        let hit = self.mm().overlapping(s, e).to_vec();
        for v in hit {
            if v.start > s + ((b.len() as u64) << 12) {
                break;
            }
            for at in (v.start.max(s) >> 12)..(v.end.min(e) >> 12) {
                let there = self.mm().has_page(at) || v.ino != 0 && self.m.fs.has_page(v.ino, at - (v.start >> 12) + (v.off >> 12));
                b.push(there as u8);
            }
        }
        self.put(out, &b)?;
        if (b.len() as u64) < n {
            Err(Errno::ENOMEM)
        } else {
            Ok(0)
        }
    }

    // ---- futexes ----
    pub fn sys_futex(&mut self, va: u64, op: u64, val: u32, ts: u64, va2: u64, val3: u32) -> Res {
        let (cmd, realtime) = (op as u32 as u64 & !0x180, op & 0x100 != 0);
        let id = self.proc().mm;
        // Linux looks at the time limit first, then at the flag for the clock, then at the mask, and only then at the address.
        match cmd {
            0 => _ = self.timeout(|k| k.rel_timeout(Limit::Timespec(ts)))?,
            6 | 9 | 13 => _ = self.timeout(|k| k.abs_timeout(ts, cmd == 6 || realtime))?,
            _ => {}
        }
        if realtime && !matches!(cmd, 9 | 11 | 13) {
            return Err(Errno::ENOSYS);
        }
        let mask = if matches!(cmd, 9 | 10) { val3 } else { u32::MAX };
        if mask == 0 {
            return Err(Errno::EINVAL);
        }
        let mut key = self.m.futex_key(id, va).ok_or(if va & 3 != 0 { Errno::EINVAL } else { Errno::EFAULT });
        if matches!(cmd, 1 | 3 | 4 | 10) {
            if op & 0x80 != 0 {
                // A private one is only an address: nobody looks whether anything is there.
                if key == Err(Errno::EFAULT) && va < VA_LIMIT {
                    key = Ok(FutexKey { shared: false, space: id as u64, off: va });
                }
            } else if key.is_ok() && matches!(cmd, 3 | 4) {
                self.peek(va)?;
                self.peek(va2)?;
            }
        }
        match cmd {
            // WAIT, WAIT_BITSET
            0 | 9 => {
                let key = key?;
                let tid = self.m.cur;
                if self.resumed {
                    // Woken for a signal that needed no handler: keep the place in the queue.
                    if self.timed_out() {
                        self.m.futexes.retain(|w| w.tid != tid);
                        return Err(Errno::ETIMEDOUT);
                    }
                    return Err(crate::kern::BLOCK);
                }
                if self.peek(va)? != val {
                    return Err(Errno::EAGAIN);
                }
                if self.timed_out() {
                    return Err(Errno::ETIMEDOUT);
                }
                self.m.futexes.push(FutexWait { key, tid, mask, pi: 0 });
                Err(crate::kern::BLOCK)
            }
            // LOCK_PI, TRYLOCK_PI, LOCK_PI2. All threads have the same priority, so only the hand-over is left of it.
            6 | 8 | 13 => {
                let key = key?;
                let tid = self.m.cur;
                if self.resumed {
                    if self.timed_out() {
                        self.m.futexes.retain(|w| w.tid != tid);
                        return Err(Errno::ETIMEDOUT);
                    }
                    return Err(crate::kern::BLOCK);
                }
                let more = self.m.futexes.iter().any(|w| w.pi != 0 && w.key == key);
                self.word(va)?;
                // The word holds numbers as the program knows them.
                let seen = self.vp(tid);
                // Take it if it is free, else announce that someone waits.
                let old = self.m.mm_update(id, va, |v| {
                    Some(if v & PI_TID == 0 {
                        seen | v & PI_DIED | if more { PI_WAITERS } else { 0 }
                    } else if cmd == 8 {
                        v
                    } else {
                        v | PI_WAITERS
                    })
                })?;
                match old & PI_TID {
                    0 => return Ok(0),
                    o if o == seen => return Err(Errno::EDEADLK),
                    o if self.rp(o).ok().and_then(|o| self.m.tasks.get(o)).is_none() => return Err(Errno::ESRCH),
                    _ if cmd == 8 => return Err(Errno::EAGAIN),
                    _ => {}
                }
                if self.timed_out() {
                    return Err(Errno::ETIMEDOUT);
                }
                self.m.futexes.push(FutexWait { key, tid, mask: 0, pi: va });
                Err(crate::kern::BLOCK)
            }
            // UNLOCK_PI
            7 => {
                let key = key?;
                if self.peek(va)? & PI_TID != self.vp(self.m.cur) {
                    return Err(Errno::EPERM);
                }
                if !self.m.pi_pass(key, 0) {
                    self.m.mm_update(id, va, |_| Some(0))?;
                }
                Ok(0)
            }
            // WAKE, WAKE_BITSET
            1 | 10 => {
                // The control of `odd_arguments` (abi.rs): PK_WAKEZERO=1 wakes nobody for 0, where Linux wakes one.
                static ZERO: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
                let least = if *ZERO.get_or_init(|| snowglob_flurry::mem::switch("PK_WAKEZERO").is_ok()) { 0 } else { 1 };
                let n = (val as i32).max(least) as usize;
                let n = self.m.futex_wake(key?, n, mask) as u64;
                if n == 0 && op & 0x80 == 0 {
                    // Who waits proves that memory is there. Otherwise look, and only now: another CPU has just written that word.
                    self.peek(va)?;
                }
                Ok(n)
            }
            // REQUEUE, CMP_REQUEUE
            3 | 4 => {
                let key = key?;
                let to = self.m.futex_key(id, va2).ok_or(Errno::EFAULT)?;
                if (val as i32) < 0 || (ts as i32) < 0 {
                    return Err(Errno::EINVAL);
                }
                if cmd == 4 && self.peek(va)? != val3 {
                    return Err(Errno::EAGAIN);
                }
                let woke = if val > 0 { self.m.futex_wake(key, val as usize, u32::MAX) } else { 0 };
                let mut left = ts as u32 as usize;
                let mut moved = 0;
                for w in self.m.futexes.iter_mut().filter(|w| w.key == key) {
                    if left == 0 {
                        break;
                    }
                    w.key = to;
                    left -= 1;
                    moved += 1;
                }
                Ok((woke + moved) as u64)
            }
            // WAKE_OP
            5 => {
                let key = key?;
                let to = self.m.futex_key(id, va2).ok_or(Errno::EFAULT)?;
                let sx = |v: u32| ((v << 20) as i32) >> 20;
                let mut arg = sx(val3 >> 12 & 0xfff);
                if val3 >> 31 != 0 {
                    arg = 1i32.wrapping_shl(arg as u32);
                }
                if val3 >> 28 & 7 > 4 {
                    return Err(Errno::ENOSYS);
                }
                let f = |old: u32| match val3 >> 28 & 7 {
                    0 => arg as u32,
                    1 => old.wrapping_add(arg as u32),
                    2 => old | arg as u32,
                    3 => old & !arg as u32,
                    _ => old ^ arg as u32,
                };
                let old = self.word(va2)?.try_update(SeqCst, SeqCst, |v| Some(f(v))).unwrap_or(0) as i32;
                let c = sx(val3 & 0xfff);
                let hit = match val3 >> 24 & 0xf {
                    0 => old == c,
                    1 => old != c,
                    2 => old < c,
                    3 => old <= c,
                    4 => old > c,
                    5 => old >= c,
                    _ => return Err(Errno::ENOSYS),
                };
                let mut n = self.m.futex_wake(key, (val as i32).max(1) as usize, u32::MAX);
                if hit {
                    n += self.m.futex_wake(to, (ts as i32).max(1) as usize, u32::MAX);
                }
                Ok(n as u64)
            }
            _ => Err(Errno::ENOSYS),
        }
    }

    // ---- SysV shared memory ----
    fn shm(&self, id: u64) -> Result<(u32, &Shm), Errno> {
        let i = id as u32 & 0xffff;
        let s = self.m.shms.get(i).filter(|s| s.seq & 0x7fff == id as u32 >> 16 && s.ns == self.ipc()).ok_or(Errno::EINVAL)?;
        Ok((i, s))
    }
    fn shm_access(&self, s: &Shm, want: u32) -> Result<(), Errno> {
        let c = &self.creds().cred();
        let bits = if c.uid == s.uid || c.uid == s.cuid {
            s.mode >> 6
        } else if c.in_group(s.gid) || c.in_group(s.cgid) {
            s.mode >> 3
        } else {
            s.mode
        };
        if self.who().any || bits & want == want {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }
    pub fn sys_shmget(&mut self, key: u64, size: u64, flags: u64) -> Res {
        let key = key as i32;
        let fl = flags as u32;
        // Huge pages: there are none.
        if fl & 0o4000 != 0 {
            return Err(if self.capable(cap::IPC_LOCK) { Errno::ENOMEM } else { Errno::EPERM });
        }
        let id = |i: u32, s: &Shm| ((s.seq & 0x7fff) << 16 | i) as u64;
        if key != 0 {
            if let Some((i, s)) = self.m.shms.iter().find(|(_, s)| s.key == key && !s.dead && s.ns == self.ipc()) {
                if fl & 0o3000 == 0o3000 {
                    return Err(Errno::EEXIST);
                }
                if size > s.size {
                    return Err(Errno::EINVAL);
                }
                self.shm_access(s, fl >> 6 & 6)?;
                return Ok(id(i, s));
            }
            if fl & 0o1000 == 0 {
                return Err(Errno::ENOENT);
            }
        }
        if size == 0 || size > 1 << 36 {
            return Err(Errno::EINVAL);
        }
        if self.m.shms.len() >= 4096 {
            return Err(Errno::ENOSPC);
        }
        let ino = self.fsw().anon_inode(true)?;
        self.m.fs.incref(ino);
        if let Err(e) = self.m.fs.truncate(ino, pages_up(size).ok_or(Errno::EINVAL)?) {
            self.m.fs.decref(ino);
            return Err(e);
        }
        let now = (self.wall() / 1_000_000_000) as i64;
        let p = self.proc();
        let s = Shm {
            key,
            ns: p.ns.ipc,
            ino,
            size,
            mode: fl & 0o777,
            uid: self.creds().cred().uid,
            gid: self.creds().cred().gid,
            cuid: self.creds().cred().uid,
            cgid: self.creds().cred().gid,
            cpid: p.pid,
            lpid: 0,
            atime: 0,
            dtime: 0,
            ctime: now,
            dead: false,
            seq: self.m.next_shm,
        };
        self.m.next_shm = self.m.next_shm.wrapping_add(1);
        let c = s.clone();
        let i = self.m.shms.insert(s);
        Ok(id(i, &c))
    }
    pub fn sys_shmat(&mut self, id: u64, addr: u64, flags: u64) -> Res {
        let (i, s) = self.shm(id)?;
        let ro = flags & 0o10000 != 0;
        let exec = flags & 0o100000 != 0;
        self.shm_access(s, if ro { 4 } else { 6 } | exec as u32)?;
        let prot = if ro { R } else { R | WR } | if exec { X } else { 0 };
        let (ino, len) = (s.ino, pages_up(s.size).ok_or(Errno::EINVAL)?);
        if !self.m.alias_ok(ino, true, prot) {
            return Err(Errno::EACCES);
        }
        if addr == 0 && flags & 0o40000 != 0 {
            return Err(Errno::EINVAL);
        }
        let at = if addr == 0 {
            self.mm().find_gap(len).ok_or(Errno::ENOMEM)?
        } else {
            let a = if flags & 0o20000 != 0 { addr & !0xfff } else { addr };
            let (a, e) = range(a, len)?;
            if a < MIN_ADDR || e > VVAR_VA {
                return Err(Errno::EINVAL);
            }
            if flags & 0o40000 == 0 && !self.mm().overlapping(a, e).is_empty() {
                return Err(Errno::EINVAL);
            }
            a
        };
        // What it takes the place of goes. Only then, as a call that is refused leaves everything as it was.
        let old: u64 = self.mm().overlapping(at, at + len).iter().map(|v| v.end.min(at + len) - v.start.max(at)).sum();
        self.may_map(len.saturating_sub(old), false)?;
        if old != 0 {
            self.unmap(at, at + len)?;
        }
        let fl = SHARED | if ro { 0 } else { MAYWRITE };
        self.map(Vma { start: at, end: at + len, ino, off: 0, shm: i + 1, mnt: 0, prot, flags: fl })?;
        let (now, pid) = ((self.wall() / 1_000_000_000) as i64, self.pid());
        if let Some(s) = self.m.shms.get_mut(i) {
            (s.atime, s.lpid) = (now, pid);
        }
        Ok(at)
    }
    pub fn sys_shmdt(&mut self, addr: u64) -> Res {
        let v = *self.mm().find(addr).filter(|v| v.shm != 0 && v.start.checked_sub(v.off) == Some(addr)).ok_or(Errno::EINVAL)?;
        let i = v.shm - 1;
        let (now, pid) = ((self.wall() / 1_000_000_000) as i64, self.pid());
        let len = self.m.shms.get(i).and_then(|s| pages_up(s.size)).unwrap_or(v.end - v.start);
        if let Some(s) = self.m.shms.get_mut(i) {
            (s.dtime, s.lpid) = (now, pid);
        }
        self.unmap(addr, addr.saturating_add(len).min(VA_LIMIT))?;
        Ok(0)
    }
    pub fn sys_shmctl(&mut self, id: u64, cmd: u64, buf: u64) -> Res {
        match cmd & !0x100 {
            0 => {
                let (i, s) = self.shm(id)?;
                self.shm_owner(s)?;
                if let Some(s) = self.m.shms.get_mut(i) {
                    s.dead = true;
                    s.key = 0;
                }
                self.m.shm_detached(&[i]);
                Ok(0)
            }
            1 => {
                let b: [u8; 112] = self.get_n(buf)?;
                let w = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
                let (i, s) = self.shm(id)?;
                self.shm_owner(s)?;
                let (u, g) = (self.ruid(w(4))?, self.rgid(w(8))?);
                let now = (self.wall() / 1_000_000_000) as i64;
                if let Some(s) = self.m.shms.get_mut(i) {
                    (s.uid, s.gid, s.mode, s.ctime) = (u, g, w(20) & 0o777 | s.mode & 0o2000, now);
                }
                Ok(0)
            }
            2 | 13 | 15 => {
                let (i, s) = if cmd & 0xff == 2 {
                    self.shm(id)?
                } else {
                    (id as u32, self.m.shms.get(id as u32).filter(|s| s.ns == self.ipc()).ok_or(Errno::EINVAL)?)
                };
                if cmd & 0xff != 15 {
                    self.shm_access(s, 4)?;
                }
                let mut b = [0u8; 112];
                for (o, v) in [
                    (0, s.key as u32),
                    (4, self.vuid(s.uid)),
                    (8, self.vgid(s.gid)),
                    (12, self.vuid(s.cuid)),
                    (16, self.vgid(s.cgid)),
                    (20, s.mode | if s.dead { 0o1000 } else { 0 }),
                    (24, s.seq & 0xffff),
                    (80, self.vp(s.cpid)),
                    (84, self.vp(s.lpid)),
                ] {
                    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
                }
                for (o, v) in [(48, s.size), (56, s.atime as u64), (64, s.dtime as u64), (72, s.ctime as u64), (88, self.m.shm_nattch(i))] {
                    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
                }
                let r = if cmd & 0xff == 2 { 0 } else { ((s.seq & 0x7fff) << 16 | i) as u64 };
                self.put(buf, &b)?;
                Ok(r)
            }
            3 => {
                let mut b = [0u8; 72];
                for (i, v) in [1u64 << 36, 1, 4096, 4096, 1 << 36].iter().enumerate() {
                    b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
                }
                self.put(buf, &b)?;
                Ok(self.m.shms.iter().filter(|s| s.1.ns == self.ipc()).last().map_or(0, |s| s.0) as u64)
            }
            11 | 12 => {
                let (i, s) = self.shm(id)?;
                let mine = [s.uid, s.cuid].contains(&self.creds().cred().uid);
                if !self.capable(cap::IPC_LOCK) && (!mine || (cmd & 0xff == 11 && self.proc().rlimits.get(8).is_some_and(|r| r.0 == 0))) {
                    return Err(Errno::EPERM);
                }
                // Never written out in any case. SHM_LOCKED in the mode.
                if let Some(s) = self.m.shms.get_mut(i) {
                    s.mode = if cmd & 0xff == 11 { s.mode | 0o2000 } else { s.mode & !0o2000 };
                }
                Ok(0)
            }
            _ => Err(Errno::EINVAL),
        }
    }
    fn shm_owner(&self, s: &Shm) -> Result<(), Errno> {
        let u = self.creds().cred().uid;
        if self.who().admin || u == s.uid || u == s.cuid {
            Ok(())
        } else {
            Err(Errno::EPERM)
        }
    }
}

impl Machine {
    pub fn shm_nattch(&self, i: u32) -> u64 {
        // A partly unmapped attachment counts once per piece only if its first page is gone.
        let at = |mm: &Mm| {
            mm.vmas().iter().filter(|v| v.shm == i + 1 && v.off == 0).count().max(mm.vmas().iter().any(|v| v.shm == i + 1) as usize)
        };
        self.procs.iter().filter(|(_, p)| p.exit.is_none()).filter_map(|(_, p)| self.mms.get(p.mm)).map(|m| at(m) as u64).sum()
    }
    /// Mappings of these segments went away: destroy the ones marked for removal.
    pub fn shm_detached(&mut self, ids: &[u32]) {
        for &i in ids {
            if self.shms.get(i).is_some_and(|s| s.dead) && self.shm_nattch(i) == 0 {
                if let Some(s) = self.shms.remove(i) {
                    self.fs.decref(s.ino);
                }
            }
        }
    }
}
