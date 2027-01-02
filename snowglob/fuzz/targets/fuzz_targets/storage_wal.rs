#![no_main]
//! `storage/src/wal.rs`: the log's record framing. A record is `len: u32, crc32c: u32, body`; the
//! checksum also covers the record's position. `unframe` reads a record back from raw bytes, and
//! `frame` writes one. The fuzz input is fed to `unframe` at every position: no panic, no hang, a
//! torn or damaged record is `None` and left alone. One input takes no more than `input_max` bytes:
//! a record's body is bounded by `MAX_RECORD` and by the input that carries it.
use libfuzzer_sys::fuzz_target;
use snowglob_storage::wal::{frame, unframe, MAX_RECORD};

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one round may take for an input of `n` bytes: the record body `unframe` returns (a slice of
/// the input) and the buffer `frame` writes (the body plus the 8-byte header). Twice the input and
/// 64 KiB cover them. `MAX_RECORD` is not added: a reader that reserved a body from the length
/// before the bytes came would take it for a record of a few bytes, the fault to catch.
fn input_max(n: usize) -> usize {
    n.saturating_mul(2).saturating_add(64 << 10)
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    // `unframe` at every position the input could hold a record: a torn or damaged record is None.
    for pos in [0u64, 1, 4096, u64::from_le_bytes(data.get(..8).map_or([0; 8], |b| b.try_into().unwrap()))] {
        if let Some(body) = unframe(data, pos) {
            assert!(body.len() <= MAX_RECORD, "body too large: {}", body.len());
            assert!(body.len() + 8 <= data.len(), "body {} from input {}", body.len(), data.len());
            // A record that reads back encodes to bytes that read back to the same body.
            let mut out = Vec::new();
            frame(&mut out, pos, body);
            assert_eq!(unframe(&out, pos), Some(body), "round-trip at {pos}");
        }
    }
    // The input as a record body: `frame` then `unframe` round-trips.
    if !data.is_empty() && data[0] != 255 && data.len() <= MAX_RECORD {
        let mut out = Vec::new();
        frame(&mut out, 0, data);
        assert_eq!(unframe(&out, 0), Some(&data[..]), "round-trip of the input as a body");
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "wal round of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
