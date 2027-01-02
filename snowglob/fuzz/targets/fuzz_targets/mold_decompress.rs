#![no_main]
//! `mold/src/decompress.rs`: layer decompression chosen by magic bytes. The fuzz input is opened
//! and read back up to a cap, as the caller in `lib.rs` does with its budget: no panic, no hang.
//! One input takes no more than `input_max` bytes: the zstd window is capped at `MAX_ZSTD_WINDOW`,
//! the `BufReader` holds 256 KiB, and the output goes to a stack buffer.
use libfuzzer_sys::fuzz_target;
use snowglob_mold::decompress::open;
use std::io::Read;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// The zstd window is capped at 128 MiB in `decompress.rs`; the `BufReader` holds 256 KiB and the
/// gzip state is bounded. 136 MiB covers the window, the reader and the decoder state with room.
fn input_max(_n: usize) -> usize {
    (136 << 20) + (1 << 20)
}

/// How much a single input may decompress to; the caller in `lib.rs` bounds this with a budget.
const MAX_OUT: u64 = 16 << 20;

/// Gives at most `most` bytes at a time.
struct Bits<'a>(&'a [u8], usize);
impl Read for Bits<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.1);
        self.0.read(&mut b[..n])
    }
}

/// Open `b` and read at most `MAX_OUT` bytes; no panic, no hang.
fn check(b: &[u8], most: usize) {
    let m = alloc::mark();
    let Ok(mut r) = open(Bits(b, most)) else {
        assert!(alloc::grew(m) <= input_max(b.len()), "open took {} bytes for {} input", alloc::grew(m), b.len());
        return;
    };
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                if total > MAX_OUT {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    assert!(alloc::grew(m) <= input_max(b.len()), "decompress of {} bytes took {} bytes", b.len(), alloc::grew(m));
}

fuzz_target!(|data: &[u8]| {
    for most in [1, 6, 4096, usize::MAX] {
        check(data, most);
    }
});
