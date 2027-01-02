#![no_main]
//! `base-edge/src/http.rs`: HTTP/1.1 requests from clients. The fuzz input is parsed with `first`
//! and `whole`: no panic, no hang, and the body of a parsed request stays bounded. `unescape` is
//! fed the input as a string. One parse takes no more than `input_max` bytes: the body is never
//! more than the input holds, whatever `Content-Length` says.
use libfuzzer_sys::fuzz_target;
use snowglob_base_edge::http::{first, unescape, whole, MAX_BODY};

#[path = "../alloc.rs"]
mod alloc;
#[path = "../cut.rs"]
mod cut;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one input may take: the parsed request (head strings, headers, and a body never larger
/// than the input) and the `unescape` copies. Twice the input and 64 KiB cover them. `MAX_BODY` is
/// not added: a parser that reserved a body from `Content-Length` before the bytes came would take
/// up to `MAX_BODY` for a request of a hundred bytes, the fault to catch.
fn input_max(n: usize) -> usize {
    n.saturating_mul(2).saturating_add(64 << 10)
}

fn check(data: &[u8]) {
    let m = alloc::mark();
    // `first` parses the first request; its body is at most MAX_BODY, and for a small input
    // it can only hold what the input gave.
    if let Some((req, _)) = first(data) {
        assert!(req.body.len() <= MAX_BODY, "body too large: {}", req.body.len());
        assert!(req.body.len() <= data.len(), "body {} from input {}", req.body.len(), data.len());
        assert!(req.headers.len() <= 64, "too many headers: {}", req.headers.len());
        // Accessors must not panic on what was parsed.
        let _ = req.segments();
        let _ = req.header("host");
        let _ = req.param("x");
    }
    // `whole` says whether a thread should look at the connection; it must not panic.
    let mut seen = 0;
    let _ = whole(data, &mut seen);
    assert!(seen <= data.len(), "seen {} beyond input {}", seen, data.len());
    // `unescape` percent-decodes; only valid UTF-8 can be passed.
    if let Ok(s) = std::str::from_utf8(data) {
        for plus in [false, true] {
            let _ = unescape(s, plus);
        }
    }
    assert!(alloc::grew(m) <= input_max(data.len()), "parse of {} bytes took {} bytes", data.len(), alloc::grew(m));
}

fuzz_target!(|data: &[u8]| {
    check(data);
    // What has come of a request at any moment.
    check(cut::short(data));
});
