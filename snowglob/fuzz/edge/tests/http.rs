//! `base-edge/src/http.rs`: HTTP/1.1 requests from clients. Samples from the crate's tests are
//! mutated and parsed with `first` and `whole`: no panic, no hang, and the body of a parsed
//! request stays bounded. `unescape` is fed random strings. One parse takes no more than
//! `input_max` bytes: the body is never more than the input holds, whatever `Content-Length` says. `FUZZ_SECS` sets the running time (default 10).
use snowglob_base_edge::http::{first, unescape, whole, MAX_BODY};
use std::time::{Duration, Instant};

#[path = "../../alloc.rs"]
mod alloc;
#[path = "../../watch.rs"]
mod watch;
use watch::Watch;

#[global_allocator]
static ALLOC: alloc::Counting = alloc::Counting;

/// What one `check` may take for an input of `n` bytes: the parsed request (head strings, headers,
/// and a body never larger than the input) and the `unescape` copies. Twice the input and 64 KiB
/// cover them. `MAX_BODY` is not added: a parser that reserved a body from `Content-Length` before
/// the bytes came would take up to `MAX_BODY` for a request of a hundred bytes, the fault to catch.
fn input_max(n: usize) -> usize {
    n.saturating_mul(2).saturating_add(64 << 10)
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 16) % n.max(1)
    }
    fn byte(&mut self) -> u8 {
        self.below(256) as u8
    }
}

fn limit() -> Duration {
    Duration::from_secs(std::env::var("FUZZ_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(10))
}

/// Request samples from the crate's tests.
const REQUESTS: &[&str] = &[
    "GET /a%20b?x=1 HTTP/1.1\r\nHost: x\r\n\r\n",
    "POST /c HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc",
    "PUT /d HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\n\r\n",
    "GET /e HTTP/1.0\r\n\r\n",
    "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na",
    "GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
    "GET /%zz HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET / HTTP/2.0\r\n\r\n",
    "PUT /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
    "HEAD /a HTTP/1.1\r\nHost: x\r\n\r\n",
    "GET /a=b&c=d HTTP/1.1\r\nHost: x\r\nAuthorization: yes\r\n\r\n",
    // Signing in, the one chunked request whose body `whole` reads.
    "POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
];

const WORDS: &[&[u8]] = &[
    b"\r\n\r\n",
    b"\r\n",
    b"\n",
    b"Content-Length: 99999999999\r\n",
    b"Transfer-Encoding: chunked\r\n",
    b"0\r\n\r\n",
    b"ffffffff\r\n",
    b"%zz",
    b"%00",
    b"\xff\xfe",
    b"\x00",
    b"HTTP/1.1",
];

fn damage(r: &mut Rng, good: &[u8]) -> Vec<u8> {
    let mut b = good.to_vec();
    if b.is_empty() {
        b.push(0);
    }
    for _ in 0..=r.below(4) {
        if b.is_empty() {
            b.push(0);
        }
        let i = r.below(b.len() as u64) as usize;
        let n = (r.below(8) as usize).min(b.len() - i);
        match r.below(9) {
            0 => b.truncate(i.max(1)),
            1 => drop(b.drain(i..i + n)),
            2 => b.extend_from_within(i..),
            3 => b[i..i + n].fill(0),
            4 => b[i..i + n].fill(0xff),
            5 => {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                let n = w.len().min(b.len() - i);
                b[i..i + n].copy_from_slice(&w[..n]);
            }
            6 => {
                let w = WORDS[r.below(WORDS.len() as u64) as usize];
                b.splice(i..i, w.iter().copied());
            }
            7 if i < b.len() => b[i] ^= 1 << r.below(8),
            _ if i < b.len() => b[i] = r.byte(),
            _ => {}
        }
    }
    b
}

/// Parse `b` with `first` and `whole`; a parsed request must have a bounded body and head.
fn check(b: &[u8]) {
    let m = alloc::mark();
    // `first` parses the first request; its body is at most MAX_BODY, and for a small input
    // it can only hold what the input gave.
    if let Some((req, _)) = first(b) {
        assert!(req.body.len() <= MAX_BODY, "body too large: {}", req.body.len());
        assert!(req.body.len() <= b.len(), "body {} from input {}", req.body.len(), b.len());
        assert!(req.headers.len() <= 64, "too many headers: {}", req.headers.len());
        // Accessors must not panic on what was parsed.
        let _ = req.segments();
        let _ = req.header("host");
        let _ = req.param("x");
    }
    // `whole` says whether a thread should look at the connection; it must not panic.
    let mut seen = 0;
    let _ = whole(b, &mut seen);
    assert!(seen <= b.len(), "seen {} beyond input {}", seen, b.len());
    assert!(alloc::grew(m) <= input_max(b.len()), "parse of {} bytes took {} bytes", b.len(), alloc::grew(m));
}

#[test]
fn requests_survive_mutation() {
    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let end = Instant::now() + limit();
    let mut n = 0u64;
    let watch = Watch::new("requests_survive_mutation");
    while Instant::now() < end {
        let sample = REQUESTS[r.below(REQUESTS.len() as u64) as usize];
        let b = damage(&mut r, sample.as_bytes());
        if b.len() > 64 << 10 {
            continue;
        }
        check(&b);
        // The same bytes cut at a random point.
        if b.len() > 2 {
            let cut = r.below(b.len() as u64) as usize;
            check(&b[..cut]);
        }
        watch.done();
        n += 1;
    }
    println!("edge http: {n} mutations");
    assert!(n > 100, "too few rounds: {n}");
}

/// Random bytes: the parser must refuse or answer, never panic.
#[test]
fn random_bytes_do_not_crash() {
    let mut r = Rng(0x1234_5678_9ABC_DEF0);
    let end = Instant::now() + limit();
    let mut n = 0u64;
    let watch = Watch::new("random_bytes_do_not_crash");
    while Instant::now() < end {
        let len = r.below(2048) as usize;
        let b: Vec<u8> = (0..len).map(|_| r.byte()).collect();
        check(&b);
        watch.done();
        n += 1;
    }
    println!("edge http random: {n} inputs");
    assert!(n > 100, "too few rounds: {n}");
}

/// `unescape` percent-decodes; random and mutated strings must not panic.
#[test]
fn unescape_survives_mutation() {
    let samples = ["/a%20b", "/x%2f%2F%41", "a+b+c", "%zz", "%", "%2", "%%41", "/a?b=c&d=e", "%C3%A9", "\u{e9}"];
    let mut r = Rng(0xD1B5_4A32_D192_ED03);
    let end = Instant::now() + limit();
    let mut n = 0u64;
    let watch = Watch::new("unescape_survives_mutation");
    while Instant::now() < end {
        let m = alloc::mark();
        let sample = samples[r.below(samples.len() as u64) as usize];
        let b = damage(&mut r, sample.as_bytes());
        // unescape takes a &str; only valid UTF-8 can be passed.
        if let Ok(s) = std::str::from_utf8(&b) {
            for plus in [false, true] {
                let _ = unescape(s, plus);
            }
        }
        // And a random ASCII string.
        let len = r.below(64) as usize;
        let s: String = (0..len).map(|_| (r.byte() % 128) as char).collect();
        for plus in [false, true] {
            let _ = unescape(&s, plus);
        }
        assert!(alloc::grew(m) <= input_max(b.len()), "unescape round took {} bytes", alloc::grew(m));
        watch.done();
        n += 1;
    }
    println!("unescape: {n} inputs");
    assert!(n > 100, "too few rounds: {n}");
}
