#![no_main]
//! `seal`: the pure decoders (varint, guest ranges, page places, addresses, call counts).
//! The fuzz input drives each decoder: no panic, and what has an encoder round-trips. One input
//! takes no more than `input_max` bytes; the decoders are pure and take what they are given.
use libfuzzer_sys::fuzz_target;
use snowglob_seal::addr::{carried, never, plain, public, Cidr, Guard};
use snowglob_seal::calls::failed;
use snowglob_seal::guest::{chunk, end, entry, pages_up, range, seek, MAX_RW, PAGE, VA_LIMIT};
use snowglob_seal::place::{has_word, inside};
use snowglob_seal::varint::{get, get32, put, take, unzigzag, zigzag};
use std::net::IpAddr;

#[path = "../alloc.rs"]
mod alloc;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// The decoders take what they are given and keep nothing. The list of segments made here is as long as the input.
fn input_max(n: usize) -> usize {
    n.saturating_add(64 << 10)
}

/// A number from the input at `at`, or 0 when the input is too short.
fn num(data: &[u8], at: usize) -> u64 {
    data.get(at..at + 8).map_or(0, |b| u64::from_le_bytes(b.try_into().unwrap()))
}

fuzz_target!(|data: &[u8]| {
    let m = alloc::mark();
    // Varints: random bytes are a number or a refusal, never a panic; `take` stays in bounds.
    let mut inp = data;
    let _ = get(&mut inp);
    let mut inp = data;
    let _ = get32(&mut inp);
    let mut inp = data;
    if let Some(t) = take(&mut inp, num(data, 0)) {
        assert!(t.len() as u64 == num(data, 0) && t.len() <= data.len(), "take returned too much");
    }
    // Round-trip: a stored number comes back.
    let v = num(data, 0);
    let mut buf = Vec::new();
    put(&mut buf, v);
    assert!(buf.len() <= 10, "varint too long: {}", buf.len());
    let mut inp = &buf[..];
    assert_eq!(get(&mut inp), Some(v), "round-trip of {v}");
    assert!(inp.is_empty(), "bytes left after {v}");
    let s = v as i64;
    assert_eq!(unzigzag(zigzag(s)), s, "zigzag round-trip of {s}");
    assert_eq!(zigzag(unzigzag(v)), v, "unzigzag round-trip of {v}");
    // Guest ranges: numbers in, a result or an error out, never a panic.
    let (va, len) = (num(data, 0), num(data, 8));
    let _ = pages_up(len);
    let _ = range(va, len);
    let _ = end(va, len, VA_LIMIT);
    let mut left = num(data, 16) % (MAX_RW + 1);
    let _ = entry(len, &mut left);
    assert!(left <= MAX_RW, "left grew: {left}");
    // `seek` and `chunk` over a list of buffers the input names.
    let segs: Vec<(u64, u64)> =
        (0..data.len() / 16).map(|i| (num(data, i * 16) % VA_LIMIT, num(data, i * 16 + 8) % (MAX_RW + 1))).collect();
    let mut cur = seek(&segs, num(data, 24));
    for _ in 0..16 {
        if chunk(&segs, &mut cur).is_none() {
            break;
        }
    }
    let aligned = va & !(PAGE - 1);
    let _ = range(aligned, len & 0xffff);
    // Page places: `has_word` and `inside` with values from the input.
    let shift = (num(data, 0) % 64) as u32;
    if (3..usize::BITS).contains(&shift) {
        let len = 1usize << shift;
        let at = num(data, 8) as usize;
        let _ = has_word(at, len);
        let _ = has_word(usize::MAX, len);
        // The last place where the word still ends at the top of the numbers.
        let _ = has_word(len.wrapping_neg(), len);
    }
    let _ = inside(num(data, 0) as usize, num(data, 8) as usize, num(data, 16) as usize);
    let _ = inside(usize::MAX, usize::MAX, usize::MAX);
    // Addresses: a CIDR string from the input, and addresses through the classifiers.
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = Cidr::parse(s);
    }
    let ip: IpAddr = if data.len() >= 4 && data[0] % 2 == 0 {
        [data[0], data[1], data[2], data[3]].into()
    } else {
        let segs: [u16; 8] = std::array::from_fn(|i| num(data, i * 2) as u16);
        segs.into()
    };
    let _ = plain(ip);
    let _ = carried(ip);
    let _ = public(ip);
    let _ = never(ip);
    let g = Guard::default();
    let _ = g.allows(ip, num(data, 0) as u16, &[]);
    // Call counts: `failed` with values from the input.
    let done = failed(num(data, 0), num(data, 8) as usize);
    assert!(done <= num(data, 8) as usize, "failed returned {done}");
    assert!(alloc::grew(m) <= input_max(data.len()), "seal decode of {} bytes took {} bytes", data.len(), alloc::grew(m));
});
