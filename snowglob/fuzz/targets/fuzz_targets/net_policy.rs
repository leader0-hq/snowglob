#![no_main]
//! `net/src/policy.rs`: `Policy::parse`, the network policy of a session. The fuzz input is parsed
//! as a policy JSON object: no panic, no hang, an unknown field is refused (`deny_unknown_fields`),
//! nesting is bounded by serde_json's own limit, and each rule narrows the operator's rules. One
//! input takes no more than `input_max` bytes: the parsed rules and limits follow from the input's
//! size, and the SHA-256 of the text is fixed-size.
use libfuzzer_sys::fuzz_target;
use snowglob_net::Policy;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one parse may take for an input of `n` bytes: the JSON value, the rules built from it (each
/// host name, CIDR and port list paid for by input bytes), the secrets and the SHA-256 digest.
/// A rule is some 100 bytes, in a list that grows by doubling, for the 3 of `{},`: 128 for each byte of
/// the input and 64 KiB cover them.
fn input_max(n: usize) -> usize {
    n.saturating_mul(128).saturating_add(64 << 10)
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Policy::parse(s);
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "policy parse of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
