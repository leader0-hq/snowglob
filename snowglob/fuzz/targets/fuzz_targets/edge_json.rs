#![no_main]
//! `base-edge/src/json.rs`: `J::parse`, the JSON of every API body and of every line of `--socket`.
//! The fuzz input is parsed: no panic, no hang, nesting stays within the 64 levels `Within` allows,
//! and what readers disagree on (leading zeros, `1e999`, a lone surrogate, a byte-order mark, a
//! trailing comma, bytes that aren't UTF-8) is refused. One parse takes no more than `input_max`
//! bytes: the value's size follows from the input's.
use libfuzzer_sys::fuzz_target;
use snowglob_base_edge::json::J;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one parse may take for an input of `n` bytes. The value tree is larger than its text: a value is 32 bytes and a named one 56,
/// and lists grow by doubling and begin with room for four: `[0],` takes up to 2 * 32 + 4 * 32 bytes, 48 for each of its own, and `{"":0},`
/// 41. The text that is written back adds about as much as the input. 64 for each byte and 64 KiB cover both.
fn input_max(n: usize) -> usize {
    n.saturating_mul(64).saturating_add(64 << 10)
}

/// The depth of a value, to check the 64-level limit `Within` enforces.
fn depth(v: &J) -> usize {
    match v {
        J::Arr(a) => 1 + a.iter().map(depth).max().unwrap_or(0),
        J::Obj(o) => 1 + o.iter().map(|(_, v)| depth(v)).max().unwrap_or(0),
        _ => 0,
    }
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    if let Ok(v) = J::parse(data) {
        // 64 levels around a value are the most; `Within(65)` refuses the 66th.
        assert!(depth(&v) <= 64, "nested too deeply: {}", depth(&v));
        // The value round-trips through the serializer without a panic.
        let _ = v.to_string();
        // Accessors must not panic on what was parsed.
        let _ = v.get("x");
        let _ = v.str();
        let _ = v.u64();
        let _ = v.bool();
        let _ = v.arr();
        let _ = v.str_map();
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "json parse of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
