#![no_main]
//! `net/src/proto.rs`: the frames between the worker and the broker. The fuzz input is pushed
//! through `Frames` and parsed as `ToBroker` and `ToWorker` messages: no panic, no hang, and what
//! parses encodes to bytes that parse to the same message. One input takes no more than `input_max`
//! bytes: a frame's body is bounded by what the input holds, whatever its length says, and the
//! round-trip copy doubles that.
use libfuzzer_sys::fuzz_target;
use snowglob_net::proto::{Frames, Message, ToBroker, ToWorker, BODY_MAX};

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one input may take: the `Frames` buffer, the parsed messages (a body no larger than the
/// input), the re-encoded copy and its re-parse. Four times the input and 64 KiB cover all of them.
/// `BODY_MAX` is not added: a reader that reserved a body from a frame's length before the bytes
/// came would take it for a frame of a few bytes, the fault to catch.
fn input_max(n: usize) -> usize {
    n.saturating_mul(4).saturating_add(64 << 10)
}

/// Parse every frame in `b`; each that parses must encode to bounded bytes that parse to the same
/// message. (An empty `Data` body encodes to no frame at all, so nothing is compared for it.)
fn check<M: Message + PartialEq + std::fmt::Debug>(b: &[u8], step: usize) {
    let m = alloc::mark();
    let (mut f, mut at) = (Frames::default(), 0);
    while at < b.len() {
        let end = (at + step).min(b.len());
        f.push(&b[at..end]);
        at = end;
        loop {
            match f.take::<M>() {
                Ok(Some(msg)) => {
                    let mut out = Vec::new();
                    msg.encode(&mut out);
                    // A frame is at most BODY_MAX + 13 bytes; the copy is bounded by that.
                    assert!(out.len() <= BODY_MAX + 13 + 8, "encoded frame too large: {}", out.len());
                    // What was encoded parses to the same message.
                    let (mut f2, mut count) = (Frames::default(), 0);
                    f2.push(&out);
                    while let Ok(Some(back)) = f2.take::<M>() {
                        assert_eq!(back, msg, "encode and parse changed it");
                        count += 1;
                        assert!(count <= 64, "encoding one message gave too many frames");
                    }
                }
                Ok(None) => break,
                Err(_) => break,
            }
        }
    }
    assert!(alloc::grew(m) <= input_max(b.len()), "parse of {} bytes took {} bytes", b.len(), alloc::grew(m));
}

fuzz_target!(|data: &[u8]| {
    for step in [1, 13, 4096, usize::MAX] {
        check::<ToBroker>(data, step);
        check::<ToWorker>(data, step);
    }
});
