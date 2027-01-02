#![no_main]
//! `net/src/http.rs`: the HTTP/1.1 request and response filters of the broker. The fuzz input is
//! pushed through `Request` and `Response` in pieces: no panic, no hang, and the output stays
//! bounded for a small input. One push takes no more than `input_max` bytes: the filter holds the
//! head (at most 32 KiB) and what it has seen of the body, and the output copy is bounded by the
//! input plus the head.
use libfuzzer_sys::fuzz_target;
use snowglob_net::fuzz_secret;
use snowglob_net::http::{Request, Response};
use std::sync::Arc;
use zeroize::Zeroizing;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one input may take: the filter's own buffers (the head, at most 32 KiB, and the body seen
/// so far) and the output copy, which the size checks bound by the input plus 64 KiB. Twice the
/// input plus 128 KiB covers both.
fn input_max(n: usize) -> usize {
    n.saturating_mul(2).saturating_add(128 << 10)
}

/// Push `b` through a request filter in pieces of `step` bytes; the output must stay bounded.
fn check_request(secret: &Arc<snowglob_net::Secret>, b: &[u8], step: usize) {
    let m = alloc::mark();
    let (mut req, mut out) = (Request::new(secret.clone()), Zeroizing::new(Vec::new()));
    for c in b.chunks(step) {
        if req.push(c, &mut out).is_err() {
            break;
        }
        assert!(out.len() <= b.len() + (64 << 10), "request output {} bytes from {} input", out.len(), b.len());
    }
    assert!(alloc::grew(m) <= input_max(b.len()), "request filter took {} bytes for {} input", alloc::grew(m), b.len());
}

/// Push `b` through a response filter in pieces of `step` bytes; the output must stay bounded.
fn check_response(secret: &Arc<snowglob_net::Secret>, b: &[u8], step: usize) {
    let m = alloc::mark();
    let (mut resp, mut out) = (Response::new(secret.clone()), Vec::new());
    for c in b.chunks(step) {
        if resp.push(c, &mut out).is_err() {
            assert!(alloc::grew(m) <= input_max(b.len()), "response filter took {} bytes for {} input", alloc::grew(m), b.len());
            return;
        }
        assert!(out.len() <= b.len() + (64 << 10), "response output {} bytes from {} input", out.len(), b.len());
    }
    let _ = resp.finish(&mut out);
    assert!(out.len() <= b.len() + (64 << 10), "response output {} bytes from {} input", out.len(), b.len());
    assert!(alloc::grew(m) <= input_max(b.len()), "response filter took {} bytes for {} input", alloc::grew(m), b.len());
}

fuzz_target!(|data: &[u8]| {
    let secret = fuzz_secret();
    // Push through both filters at several chunk sizes, as a slow or a fast peer may send.
    for step in [1, 7, 4096, usize::MAX] {
        check_request(&secret, data, step);
        check_response(&secret, data, step);
    }
});
