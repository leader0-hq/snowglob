#![no_main]
//! `mold/src/config.rs`: the image manifest's config. The fuzz input is parsed as JSON and checked
//! as `ImageConfig::from_json` checks it: no panic, no hang, NUL bytes refused, ports bounded,
//! `argv` answers. One input takes no more than `input_max` bytes: the parsed value and the config
//! follow from the input's size.
use libfuzzer_sys::fuzz_target;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one parse may take for an input of `n` bytes: the JSON value, the `ImageConfig` built from it and the `argv` copy. An empty string
/// in a list is 3 bytes of text and up to 64 in the value, 48 in the config and 24 in the copy; an object of one name is a node with
/// room for eleven, some 630 bytes for the 5 of `{"":}`. 128 for each byte cover them. Beside that a few bytes can name all
/// 65,536 ports, each of them 32 bytes and its text, in a list that grows by doubling and is sorted with a copy: 8 MiB.
fn input_max(n: usize) -> usize {
    n.saturating_mul(128).saturating_add(8 << 20)
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    let _ = snowglob_mold::fuzz_config(data);
    assert!(alloc::grew(m) <= input_max(data.len()), "manifest parse of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
