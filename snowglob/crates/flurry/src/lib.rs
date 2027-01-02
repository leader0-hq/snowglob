//! Running amd64 programs on the host's CPU, in confined processes: `native`. Here: what our kernel and that engine tell each other,
//! and the addresses our kernel has looked up already. What the engine promises, and which of it Linux may use: CONTRACT.md.
// Of lists that nobody asks whether they are empty, and of what is made on purpose only.
#![allow(clippy::len_without_is_empty, clippy::new_without_default)]
#[cfg(not(all(target_endian = "little", target_pointer_width = "64")))]
compile_error!("snowglob reads guest memory in host byte order: only little-endian 64-bit hosts are supported");

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
compile_error!(
    "snowglob runs programs for amd64 directly on the processor, so it needs Linux on amd64 (x86_64). There is no version for ARM yet: see docs/PORTING.md"
);
#[cfg(not(feature = "native"))]
compile_error!("the feature `native` is the only engine: build with the default features");

// For the paths of files that were in another crate.

#[cfg(test)]
#[path = "../../after_fork.rs"]
mod after_fork;
mod ahead;
mod away;
#[cfg(doctest)]
mod closed;
mod follow;
pub mod guess;
pub mod guest;
pub mod hands;
pub mod host;
mod layout;
pub mod mm;
/// Parts of `snowglob_flake` that every crate may use. The rest is not for Linux: who has it could free a page too early, or read any frame.
pub mod mem {
    #[cfg(feature = "hostile")]
    pub use snowglob_flake::said_at_rest;
    pub use snowglob_flake::{costs, count_on, counted_on, switch, Cost, Frame, PageMap, MAX_PAGES};
}
mod native;
#[cfg(test)]
#[path = "../../not_run.rs"]
mod not_run;
mod pagestate;
#[path = "slots_native.rs"]
mod slots_native;
pub mod slots {
    pub(crate) use crate::slots_native::*;
    pub use crate::slots_native::{fault, TlbState};
}
#[cfg(feature = "hostile")]
mod profile;
/// The product has no profile, not even its text: the hooks in `smp` ask `on`, which says no, and fall away.
#[cfg(not(feature = "hostile"))]
mod profile {
    #[derive(Clone, Copy)]
    pub(crate) enum Part {
        Section,
        CatchUp,
        Enter,
    }
    pub(crate) fn on() -> bool {
        false
    }
    pub(crate) fn kind(_: Option<(i32, i32, u64, u64)>, _: u64) -> usize {
        0
    }
    pub(crate) fn count(_: usize) {}
    pub(crate) fn add(_: usize, _: Part, _: u64) {}
    pub(crate) fn report(_: u64) {}
}
pub mod smp;
#[cfg(feature = "hostile")]
pub mod trace;
pub mod util;
mod wire;
/// A line for `trace`. Nothing at all, arguments included, unless the crate that uses it is built for tests.
#[macro_export]
macro_rules! trace {
    ($($a:tt)*) => {{
        #[cfg(feature = "hostile")]
        $crate::trace::say(format_args!($($a)*));
    }};
}
#[cfg(feature = "native")]
pub use native::{Regs, RegsPlace, INSN, RET};

/// Only our kernel uses it here, and there is one per address space.
#[cfg(feature = "native")]
pub(crate) const TLB_BITS: u32 = 6;
pub(crate) const TLB_SIZE: usize = 1 << TLB_BITS;
/// Guest addresses are below this. What lies above belongs to our own code in the confined process: part of the wall, also
/// in stub/abi.h.
#[cfg(feature = "native")]
pub const VA_LIMIT: u64 = 0x7000_0000_0000;
/// A tag no canonical page-aligned address can equal.
pub(crate) const TAG_INVALID: u64 = u64::MAX;

/// `index = (va >> 12) & (TLB_SIZE - 1)`. An access of `n` bytes hits when
/// `va & !(0xfff & !(n - 1)) == tag`, so misaligned accesses always take the slow path.
/// On a hit the host address is `va.wrapping_add(addend)`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct TlbEntry {
    pub(crate) read_tag: u64,
    pub(crate) write_tag: u64,
    pub(crate) addend: u64,
    pub(crate) _pad: u64,
}
pub(crate) const TLB_EMPTY: TlbEntry = TlbEntry { read_tag: TAG_INVALID, write_tag: TAG_INVALID, addend: 0, _pad: 0 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Access {
    Read = 0,
    Write = 1,
    Exec = 2,
}

/// A host page backing one guest page.
#[derive(Clone, Copy)]
pub(crate) struct HostPage {
    pub(crate) ptr: *mut u8,
    /// Set only if the guest may write and the frame is exclusive to this machine.
    pub(crate) writable: bool,
    #[cfg(feature = "native")]
    pub(crate) exec: bool,
}

/// Address translation, supplied by the kernel. `None` means the access faults.
pub(crate) trait Mmu {
    /// Translate the page containing `va` for a read or a write, resolving copy-on-write.
    fn translate(&mut self, va: u64, acc: Access) -> Option<HostPage>;
    /// Pages near `va` that may be mapped together with it, at no extra cost in memory for reads.
    #[cfg(feature = "native")]
    fn around(&mut self, _va: u64, _acc: Access, _n: u64, _f: &mut dyn FnMut(u64, HostPage)) {}
    /// The guest was stopped at `va`, and that is dealt with: what will it need soon?
    #[cfg(feature = "native")]
    fn guess(&mut self, _va: u64, _acc: Access, _f: &mut dyn FnMut(u64, HostPage, u64)) {}
    /// Pages near `va`, itself included, that may be mapped with it for reading, as runs: the first page, what it is, and how many
    /// pages follow each other in the guest and in the arena.
    #[cfg(feature = "native")]
    fn runs(&mut self, _va: u64, _n: u64, _f: &mut dyn FnMut(u64, HostPage, u64)) {}
    /// What `translate` said of `va` is known now to the process and to our own translations. Without this both are asked again later.
    /// What the functions above give out has to be made known before the guest runs, without this.
    #[cfg(feature = "native")]
    fn entered(&mut self, _va: u64) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// `ecall`; `pc` already points past it.
    Syscall,
    /// `pc` is at the faulting instruction, which has not retired.
    Fault { va: u64, acc: Access },
    /// `pc` is at the instruction.
    Illegal { insn: u32 },
    /// `ebreak`; `pc` is at the instruction.
    Break,
    /// Arithmetic error, with the host's `si_code`.
    #[cfg(feature = "native")]
    Math { code: i32 },
    /// `icount >= deadline`; `pc` is at the next instruction.
    Deadline,
}

/// What our kernel and the confined process of one address space have looked up. All of it is a cache.
#[repr(C, align(64))]
pub(crate) struct Cpu {
    /// The address space, see `mm::Stamp`. 0: none yet.
    pub(crate) stamp: u64,
    /// Written only through `Cpu`'s methods.
    pub(crate) tlb: Tlb,
    /// Indices of entries that may be valid, unless `log_len > TLB_LOG`.
    log: [u16; TLB_LOG],
    log_len: usize,
    /// The confined process of this address space.
    #[cfg(feature = "native")]
    pub(crate) shadow: native::Shadow,
}

/// Entries filled since the last flush that are remembered individually.
const TLB_LOG: usize = 2 * TLB_SIZE;
const _: () = assert!(TLB_BITS <= 16, "log entries are u16");

/// The TLB entries. There is deliberately no way to get `&mut` to one from safe code: a flush only
/// visits logged entries, so a fill that bypassed [`Cpu::fill_tlb`] would survive it and leak one
/// address space into the next.
#[repr(transparent)]
pub(crate) struct Tlb([TlbEntry; TLB_SIZE]);
impl std::ops::Deref for Tlb {
    type Target = [TlbEntry; TLB_SIZE];
    fn deref(&self) -> &[TlbEntry; TLB_SIZE] {
        &self.0
    }
}

impl Cpu {
    /// Built in place: at over 32 KiB this must not pass through a worker's stack.
    pub fn new() -> Box<Cpu> {
        let mut b = Box::<Cpu>::new_uninit();
        let p = b.as_mut_ptr();
        // SAFETY: `p` is valid for writes, and every field is written before `assume_init`.
        unsafe {
            (&raw mut (*p).stamp).write(0);
            let tlb = (&raw mut (*p).tlb).cast::<TlbEntry>();
            for i in 0..TLB_SIZE {
                tlb.add(i).write(TLB_EMPTY);
            }
            (&raw mut (*p).log).write_bytes(0, 1);
            (&raw mut (*p).log_len).write(0);
            #[cfg(feature = "native")]
            (&raw mut (*p).shadow).write(Default::default());
            b.assume_init()
        }
    }
    /// Is this the CPU of that address space, and are the files those that it knows?
    #[inline]
    pub(crate) fn is_of(&self, mm: &mm::Mm, fs: &snowglob_fs::Fs) -> bool {
        mm.stamp.name() == self.stamp && self.shadow.seen.same(fs)
    }
    /// Enter the translation of the page containing `va`: the only way to make an entry valid.
    /// `page` must come from [`Mmu::translate`] and hold until the next flush.
    #[inline]
    pub(crate) fn fill_tlb(&mut self, va: u64, page: HostPage) {
        if va >= VA_LIMIT {
            return;
        }
        #[cfg(feature = "native")]
        self.shadow.check(va >> 12, &page);
        let at = (va >> 12) as usize & (TLB_SIZE - 1);
        trace!("F {:p} {} {} {}", &self.shadow, va >> 12, snowglob_flake::frame_of(page.ptr), page.writable as u8);
        let e = &mut self.tlb.0[at];
        // A valid entry is in the log already.
        if e.read_tag == TAG_INVALID && e.write_tag == TAG_INVALID {
            if let Some(slot) = self.log.get_mut(self.log_len) {
                *slot = at as u16;
            }
            // One more than fits means that entries are missing from the log.
            self.log_len = (self.log_len + 1).min(TLB_LOG + 1);
        }
        let tag = va & !0xfff;
        *e = TlbEntry {
            read_tag: tag,
            write_tag: if page.writable || slots::fault("PK_ALLWRITE") { tag } else { TAG_INVALID },
            addend: (page.ptr as u64).wrapping_sub(tag),
            _pad: 0,
        };
    }
    /// Apply `f` to every entry that may be valid.
    #[inline]
    fn each_filled(&mut self, f: impl Fn(&mut TlbEntry)) {
        match self.log.get(..self.log_len) {
            Some(log) => log.iter().for_each(|&i| f(&mut self.tlb.0[i as usize & (TLB_SIZE - 1)])),
            None => self.tlb.0.iter_mut().for_each(f),
        }
    }
    /// Required after switching address spaces, unmapping, reducing permissions, or cloning any
    /// `PageMap` reachable from this address space. Costs what was filled since the last flush.
    pub fn flush_tlb(&mut self) {
        self.each_filled(|e| *e = TLB_EMPTY);
        self.log_len = 0;
        trace!("J {:p}", &self.shadow);
    }
    /// Map pages that nobody asked for yet.
    #[cfg(feature = "native")]
    pub(crate) fn map_guess(&mut self, mut got: Vec<(u64, HostPage, u64)>) {
        got.sort_by_key(|g| (g.0, g.2));
        for (pg, p, n) in &got {
            if *n > 1 {
                self.shadow.fill(*pg, p, *n);
                continue;
            }
            self.shadow.put(*pg, p);
            if p.writable {
                self.invalidate_page(pg << 12);
            }
        }
    }
    /// Forget the translation of the page containing `va`.
    #[inline]
    pub(crate) fn invalidate_page(&mut self, va: u64) {
        let tag = va & !0xfff;
        let e = &mut self.tlb.0[(va >> 12) as usize & (TLB_SIZE - 1)];
        if e.read_tag == tag || e.write_tag == tag {
            trace!("I {:p} {}", &self.shadow, va >> 12);
            *e = TLB_EMPTY;
        }
    }
    /// Clear every write tag, keeping read translations. Enough after cloning a `PageMap` (its
    /// pages become shared, not wrong). An engine must also call this whenever it starts holding a
    /// `Frame` from `Mmu::fetch`: that makes the page shared, but `fetch` cannot reach the TLB.
    pub(crate) fn drop_writable(&mut self) {
        self.each_filled(|e| e.write_tag = TAG_INVALID);
        trace!("O {:p}", &self.shadow);
        #[cfg(feature = "native")]
        self.shadow.protect_all();
    }
}
