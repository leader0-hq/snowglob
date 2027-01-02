//! Guest memory as a persistent, copy-on-write map.
//!
//! A `Frame` is a refcounted 4 KiB page in one process-wide arena. A `PageMap` is a sparse,
//! persistent (copy-on-write) map from page index to frame. Cloning a `PageMap` is O(1), so
//! forking a process, booting a machine from a template, or taking a checkpoint copies nothing.
//!
//! Safety contract for raw-pointer users (the software TLB): a pointer obtained through
//! `PageMap::own_ptr` may be written only until the map is next cloned or modified. Anyone who
//! clones a map must first drop cached writable translations into it.
// Only for Miri, which runs on a nightly compiler: atomic accesses through a raw pointer (`raw::copy`).
#![cfg_attr(miri, feature(core_intrinsics), allow(internal_features))]

mod addr;
mod arena;
#[cfg(feature = "hostile")]
pub mod book;
#[cfg(feature = "native")]
mod cost;
pub mod held;
mod map;
pub mod raw;
mod slab;
pub use addr::{is_own, own_addresses};
#[cfg(feature = "hostile")]
pub use arena::limbo::said_at_rest;
pub use arena::{arena_base, arena_stats, prefault, resident, Frame, Unread, ARENA_BYTES};
#[cfg(feature = "native")]
pub use arena::{
    arena_fd, cold, frame_of, frame_ptr, held,
    limbo::{abandon, at_rest, end_limbo, in_limbo, leave_limbo, limbo, may_copy, seen_to, working, Kept, Said},
    on_excess, spare, torn, trim, trim_all,
};
#[cfg(feature = "native")]
pub use cost::{costs, Cost};
#[cfg(feature = "native")]
pub use map::only_in;
pub use map::{give_back_nodes, node_stats, PageMap, MAX_PAGES};
#[cfg(feature = "native")]
pub use slab::bits::{count_on, counted_on, net, net_add, Counted};
pub const PAGE_SIZE: usize = 4096;

/// The one door for switches from the environment: the faults that controls of the tests ask for (`PK_NOLIMBO=1`), and settings that only
/// tests and measurements change. Only builds with the feature `hostile` have any. The product has not even the names: scripts/switches.py.
#[inline(always)]
pub fn switch(name: &str) -> Result<String, std::env::VarError> {
    if cfg!(feature = "hostile") {
        std::env::var(name)
    } else {
        Err(std::env::VarError::NotPresent)
    }
}
pub const PAGE_SHIFT: u32 = 12;
