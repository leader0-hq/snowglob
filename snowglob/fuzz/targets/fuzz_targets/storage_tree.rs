#![no_main]
//! `storage/src/tree.rs`: what a start of the tree store reads from the disk, by the very functions it
//! reads it with. A place in SUPER, the note in END, a batch of the log and its records (STATE, HEAD,
//! DROP, MARK, GEN): no panic, no hang, a damaged or foreign record is refused. One input takes no more
//! than `input_max` bytes: every count is paid for by input bytes before memory is reserved for it.
use libfuzzer_sys::fuzz_target;
use snowglob_storage::tree::fuzz::{batch, batch_of, end, records, super_place};

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one round may take for an input of `n` bytes: the name a place in SUPER carries, and the batch
/// made around the input. Four times the input and 64 KiB cover them.
fn input_max(n: usize) -> usize {
    n.saturating_mul(4).saturating_add(64 << 10)
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    let _ = super_place(data);
    let _ = end(data);
    // As a batch, at the place it names itself: seldom with a checksum that fits.
    let pos = data.get(8..16).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()));
    if let Some(recs) = batch(data, pos) {
        let _ = records(recs, 1 << 20);
    }
    // As the records of a batch that the store wrote: they come back as they were, and are read as at a start.
    let whole = batch_of(data, 4096);
    assert!(batch(&whole, 4096) == Some(data), "a batch does not come back");
    if let Ok((all, pages)) = records(data, 1 << 20) {
        assert!(all <= data.len() / 21 && pages <= data.len() / 20, "{all} records and {pages} pages from {} bytes", data.len());
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "tree round of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
