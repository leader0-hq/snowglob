#![no_main]
//! `crystal/src/exec.rs`: ELF loading. The fuzz input is the content of a file that `fuzz_elf`
//! parses as an ELF program: headers and segments checked before they are mapped. No panic, no
//! hang; a foreign header is refused with `ENOEXEC`. One input takes no more than `input_max`
//! bytes: the parser reads the header, the program headers (at most 64) and an interpreter path of
//! at most 4096 bytes, each paid for by input bytes.
use libfuzzer_sys::fuzz_target;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one parse may take for an input of `n` bytes: the in-memory file system holding the input
/// (its pages and inode), the ELF header, up to 64 program headers of 56 bytes and an interpreter
/// path of at most 4096 bytes. Four times the input and 1 MiB cover them.
fn input_max(n: usize) -> usize {
    n.saturating_mul(4).saturating_add(1 << 20)
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    // The input as the content of an executable file: parsed as ELF, refused or accepted.
    let _ = snowglob_crystal::fuzz_elf(data);
    // The same bytes cut short: a truncated header must not hang or panic.
    if data.len() > 64 {
        let _ = snowglob_crystal::fuzz_elf(&data[..64]);
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "elf parse of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
