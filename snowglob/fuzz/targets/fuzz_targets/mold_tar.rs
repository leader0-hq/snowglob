#![no_main]
//! `mold/src/tar.rs`: the streaming tar reader for hostile input. The fuzz input is read as an
//! archive: no panic, no hang, an entry's content never exceeds the size it declares, and the
//! content read stays bounded by the input. One input takes no more than `input_max` bytes: a path
//! is at most `MAX_NAME`, the PAX headers at most `MAX_PAX`, and the content read stays within the
//! input.
use libfuzzer_sys::{fuzz_mutator, fuzz_target, fuzzer_mutate};
use snowglob_mold::tar::Reader;
use std::io::Read;

#[path = "../alloc.rs"]
mod alloc;
#[path = "../cut.rs"]
mod cut;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one read may take for an input of `n` bytes: the entry metadata (a path of at most 64 KiB,
/// PAX headers of at most 1 MiB, xattrs) and the content buffer, which is on the stack. The global
/// PAX state is kept across entries and bounded by `MAX_PAX`; twice the input plus 2 MiB covers the
/// per-entry copies and that state.
fn input_max(n: usize) -> usize {
    n.saturating_mul(2).saturating_add(2 << 20)
}

/// Gives at most `most` bytes at a time, as a slow pipe may.
struct Bits<'a>(&'a [u8], usize);
impl Read for Bits<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = b.len().min(self.1);
        self.0.read(&mut b[..n])
    }
}

/// Read every entry; its content must not exceed the size it declares, and the total must stay
/// within the input size plus two blocks.
fn check(b: &[u8], most: usize) {
    let m = alloc::mark();
    let mut r = Reader::new(Bits(b, most));
    let mut total_content = 0u64;
    let mut entries = 0u64;
    loop {
        match r.next_entry() {
            Ok(None) => break,
            Err(_) => break,
            Ok(Some(e)) => {
                entries += 1;
                // Each has a header of its own.
                assert!(entries <= b.len() as u64 / 512, "{entries} entries from {} bytes", b.len());
                // A path is at most MAX_NAME (64 KiB); a small input must not yield a huge one.
                assert!(e.path.len() <= 64 << 10, "path too long: {}", e.path.len());
                assert!(e.xattrs.len() <= 256, "too many xattrs: {}", e.xattrs.len());
                let mut left = e.size;
                let mut buf = [0u8; 8192];
                loop {
                    match r.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            total_content += n as u64;
                            left = left.checked_sub(n as u64).expect("more content than the entry declares");
                            assert!(total_content <= b.len() as u64 + 2 * 512, "read more than the input holds");
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    }
    assert!(alloc::grew(m) <= input_max(b.len()), "tar read of {} bytes took {} bytes", b.len(), alloc::grew(m));
}

fuzz_target!(|data: &[u8]| {
    // Read at several chunk sizes, as a slow or a fast pipe may give the bytes.
    for most in [1, 512, 4096, usize::MAX] {
        check(data, most);
    }
    // A truncated archive must not hang or panic.
    check(cut::short(data), 512);
});

// Without this the checksum stops nearly every changed header before the reader looks at its fields. Half of the changed inputs stay
// as they are, for the checksum itself.
fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    let size = fuzzer_mutate(data, size, max_size);
    if seed % 2 == 0 {
        for h in data[..size].chunks_exact_mut(512).filter(|h| h[257..262] == *b"ustar") {
            h[148..156].fill(b' ');
            let sum: u32 = h.iter().map(|&b| b as u32).sum();
            h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        }
    }
    size
});
