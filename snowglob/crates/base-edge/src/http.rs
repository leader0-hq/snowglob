//! HTTP/1.1 server: one blocking thread per request, keep-alive, chunked bodies, hard limits.
//! Connections without a whole request wait at the door (`door.rs`) and take no thread.
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::door::{Client, Door};
use crate::json::J;
use crate::pace::Pace;
use crate::util::lock;
use snowglob_dome::foreign::{Foreign, Strict};

const MAX_HEAD: usize = 16 << 10;
const MAX_HEADERS: usize = 64;
pub const MAX_BODY: usize = 8 << 20;
/// Larger bodies are read only for clients that have shown a valid key, and count against `MAX_HELD`.
/// So all clients without a key together use at most about 50 KiB for each allowed connection.
pub const FREE_BODY: usize = 16 << 10;
/// Room for the larger bodies of all connections together.
const MAX_HELD: usize = 256 << 20;
static HELD: AtomicUsize = AtomicUsize::new(0);
const TICK: Duration = Duration::from_secs(1);
/// What the door looks at: a head and a small body.
pub const PEEK: usize = MAX_HEAD + FREE_BODY + 1024;
/// More than half of the threads are at work: nobody without a key may keep one waiting.
static CROWDED: AtomicBool = AtomicBool::new(false);
pub(crate) fn crowded() -> bool {
    CROWDED.load(Relaxed)
}
/// A request head must arrive completely within this time of its first byte.
const HEAD_TIME: Duration = Duration::from_secs(10);
const BODY_TIME: Duration = Duration::from_secs(60);
/// The same for clients that have not shown a key.
pub(crate) const STRANGER_TIME: Duration = Duration::from_secs(2);
/// A client that takes nothing of the reply for this long has gone. How slowly it may take it all: `pace`.
const WRITE_TIME: Duration = Duration::from_secs(20);

#[derive(Debug, Default, PartialEq)]
pub struct Request {
    pub method: String,
    /// Decoded path without the query.
    pub path: String,
    /// Path as sent, for routing segments that contain an encoded slash.
    pub raw_path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    keep: bool,
    /// HTTP/1.0: knows neither chunked bodies nor interim replies, and keeps connections only on request.
    old: bool,
}
impl Request {
    /// The path's parts, decoded one by one: an encoded slash separates nothing. Empty if it can't be decoded.
    pub fn segments(&self) -> Vec<String> {
        let all: Option<Vec<String>> = self.raw_path.split('/').skip(1).map(|s| unescape(s, false)).collect();
        all.unwrap_or_default()
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn param(&self, name: &str) -> Option<String> {
        self.query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k == name).then(|| unescape(v, true)).flatten()
        })
    }
}
/// Percent-decode; `None` for malformed escapes or invalid UTF-8.
pub fn unescape(s: &str, plus: bool) -> Option<String> {
    let b = s.as_bytes();
    let mut o = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = |c: u8| (c as char).to_digit(16);
                o.push((h(*b.get(i + 1)?)? * 16 + h(*b.get(i + 2)?)?) as u8);
                i += 2;
            }
            b'+' if plus => o.push(b' '),
            c => o.push(c),
        }
        i += 1;
    }
    String::from_utf8(o).ok()
}

#[derive(Debug, PartialEq)]
pub struct Bad(pub u16, pub &'static str);

enum Framing {
    Len(usize),
    Chunked,
}
struct Head {
    req: Request,
    framing: Framing,
    expect: bool,
    len: usize,
}

/// Two of these say two things, and whoever is in front of us might have read the other one.
const ONCE: [&str; 4] = ["authorization", "cookie", "host", "origin"];

fn token(s: &[u8]) -> bool {
    !s.is_empty() && s.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c))
}

// The parts of a head that say where something begins and ends. They are written out, so that the proofs below can follow them: the
// searches of the standard library are more than Kani gets through.

/// Where the empty line of a head begins, which is not in the first `seen` bytes.
fn end_of_head(b: &[u8], seen: usize) -> Option<usize> {
    let from = seen.saturating_sub(3);
    b[from..].windows(4).position(|w| w == b"\r\n\r\n").map(|p| from + p)
}
/// How long the line is that `b` begins with, if it has an end.
fn end_of_line(b: &[u8]) -> Option<usize> {
    b.windows(2).position(|w| w == b"\r\n")
}
/// Where the name of a header's line ends, and where its value begins and ends. Rejecting odd names, folding and control bytes keeps
/// us and any proxy in agreement.
fn field(line: &[u8]) -> Option<(usize, usize, usize)> {
    let blank = |c: u8| c == b' ' || c == b'\t';
    let colon = line.iter().position(|c| *c == b':')?;
    let (mut from, mut to) = (colon + 1, line.len());
    if !token(&line[..colon]) || line[from..].iter().any(|c| (*c < 0x20 && *c != b'\t') || *c == 0x7f) {
        return None;
    }
    while from < to && blank(line[from]) {
        from += 1;
    }
    while from < to && blank(line[to - 1]) {
        to -= 1;
    }
    Some((colon, from, to))
}
/// The number of a `Content-Length`: up to 15 digits and nothing else.
fn length(v: &[u8]) -> Option<usize> {
    if v.is_empty() || v.len() > 15 {
        return None;
    }
    v.iter().try_fold(0, |n, c| c.is_ascii_digit().then(|| n * 10 + (c - b'0') as usize))
}

/// The first `seen` bytes were there at the last attempt.
fn parse_head(buf: &[u8], seen: usize) -> Result<Option<Head>, Bad> {
    let Some(end) = end_of_head(buf, seen) else {
        return if buf.len() > MAX_HEAD { Err(Bad(431, "request header too large")) } else { Ok(None) };
    };
    if end > MAX_HEAD {
        return Err(Bad(431, "request header too large"));
    }
    let text = std::str::from_utf8(&buf[..end]).map_err(|_| Bad(400, "header is not UTF-8"))?;
    let mut left = Some(text);
    let mut lines = std::iter::from_fn(|| {
        let text = left.take()?;
        let Some(at) = end_of_line(text.as_bytes()) else { return Some(text) };
        left = Some(&text[at + 2..]);
        Some(&text[..at])
    });
    let mut first = lines.next().unwrap_or("").split(' ');
    let (Some(method), Some(target), Some(version), None) = (first.next(), first.next(), first.next(), first.next()) else {
        return Err(Bad(400, "malformed request line"));
    };
    if !token(method.as_bytes()) || !target.starts_with('/') || target.bytes().any(|c| c <= 0x20 || c == 0x7f) {
        return Err(Bad(400, "malformed request line"));
    }
    let mut keep = match version {
        "HTTP/1.1" => true,
        "HTTP/1.0" => false,
        _ => return Err(Bad(505, "HTTP version not supported")),
    };
    let (raw_path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut req = Request {
        method: method.into(),
        path: unescape(raw_path, false).ok_or(Bad(400, "malformed path"))?,
        raw_path: raw_path.into(),
        query: query.into(),
        ..Default::default()
    };
    let (mut len, mut chunked, mut expect, mut close) = (None, false, false, false);
    for l in lines {
        let found = field(l.as_bytes()).filter(|_| req.headers.len() < MAX_HEADERS);
        let (colon, from, to) = found.ok_or(Bad(400, "malformed header"))?;
        let (k, v) = (l[..colon].to_ascii_lowercase(), &l[from..to]);
        match k.as_str() {
            "content-length" => {
                if len.is_some() {
                    return Err(Bad(400, "bad Content-Length"));
                }
                len = Some(length(v.as_bytes()).ok_or(Bad(400, "bad Content-Length"))?);
            }
            "transfer-encoding" => {
                if version == "HTTP/1.0" || chunked || !v.eq_ignore_ascii_case("chunked") {
                    return Err(Bad(501, "unsupported Transfer-Encoding"));
                }
                chunked = true;
            }
            "connection" => {
                for t in v.split(',') {
                    match t.trim_matches(|c| c == ' ' || c == '\t').to_ascii_lowercase().as_str() {
                        // Counts wherever it stands, in this header or another.
                        "close" => close = true,
                        "keep-alive" => keep = true,
                        _ => {}
                    }
                }
            }
            // The control of a test (PK_TWICE=header): the second one is taken too, as S3 of the first outside review found it.
            k if ONCE.contains(&k) && req.header(k).is_some() && snowglob_flake::switch("PK_TWICE").map_or(true, |v| v != "header") => {
                return Err(Bad(400, "a header that may come only once came twice"))
            }
            "expect" => expect = v.eq_ignore_ascii_case("100-continue"),
            _ => {}
        }
        req.headers.push((k, v.into()));
    }
    if version == "HTTP/1.1" && req.header("host").is_none() {
        return Err(Bad(400, "no Host header"));
    }
    if chunked && len.is_some() {
        return Err(Bad(400, "both Content-Length and Transfer-Encoding"));
    }
    (req.keep, req.old) = (keep && !close, version == "HTTP/1.0");
    let framing = if chunked { Framing::Chunked } else { Framing::Len(len.unwrap_or(0)) };
    Ok(Some(Head { req, framing, expect, len: end + 4 }))
}

/// Whether a thread should look at a connection that begins with `b`: it has sent a whole request, or as much as it
/// may without a key, or nonsense. The end of the head is not in the first `seen` bytes.
pub fn whole(b: &[u8], seen: &mut usize) -> bool {
    match parse_head(b, *seen) {
        Ok(None) => {
            *seen = b.len();
            false
        }
        Err(_) => true,
        Ok(Some(h)) => match h.framing {
            Framing::Len(n) if n <= FREE_BODY && !h.expect => b.len() >= h.len + n,
            Framing::Chunked if !h.expect && crate::auth::signs_in(&h.req) => {
                let mut body = Vec::new();
                match Chunks::default().step(&b[h.len..], &mut body, FREE_BODY) {
                    Ok((_, true)) | Err(_) => true,
                    Ok((_, false)) => b.len() >= PEEK,
                }
            }
            _ => true,
        },
    }
}

/// The request shows a key in its head: a bearer token or a cookie. A sign-in carries its key in the body, which only the
/// handler reads, so it shows none.
fn shows_key(r: &Request) -> bool {
    use crate::auth::{shown, signs_in, Shown};
    !signs_in(r) && !matches!(shown(r), None | Some(Shown::Key("")))
}
/// The request that `b` begins with shows no key, or can't be read. Whether a key is good isn't asked here: the door would wait
/// for the key file with it (`Keys::lookup`), and everybody for the door. `converse` asks.
fn keyless(b: &[u8]) -> bool {
    parse_head(b, 0).ok().flatten().is_none_or(|h| !shows_key(&h.req))
}

/// How many threads of a pool work for clients without a key, and how many may.
struct Strangers {
    n: AtomicUsize,
    most: usize,
}
/// One of those places, given back when it is dropped: when the thread is done with its client.
pub struct Place {
    of: Arc<Strangers>,
    held: bool,
}
impl Place {
    /// Hold a place, if it doesn't yet: false if there is none. The control of a test (PK_ANYPLACE=1): there is always one,
    /// as before.
    fn take(&mut self) -> bool {
        let most = self.of.most;
        self.held = self.held
            || self
                .of
                .n
                .fetch_update(Relaxed, Relaxed, |n| (n < most || snowglob_flake::switch("PK_ANYPLACE").is_ok()).then_some(n + 1))
                .is_ok();
        self.held
    }
}
impl Drop for Place {
    fn drop(&mut self) {
        if self.held {
            self.of.n.fetch_sub(1, Relaxed);
        }
    }
}

/// The request that `b` begins with, for one who hands it on, and whether its whole body is there.
pub fn first(b: &[u8]) -> Option<(Request, bool)> {
    let h = parse_head(b, 0).ok()??;
    if matches!(h.framing, Framing::Len(n) if n > MAX_BODY) {
        return None;
    }
    let (mut req, rest) = (h.req, &b[h.len..]);
    let whole = match h.framing {
        Framing::Len(n) => rest.get(..n).map(|b| req.body = b.into()).is_some(),
        Framing::Chunked => matches!(Chunks::default().step(rest, &mut req.body, MAX_BODY), Ok((_, true))),
    };
    Some((req, whole))
}

/// What a peeked buffer holds of the first request, for the front that chooses a tenant.
pub(crate) enum First {
    /// Complete enough to route (not a sign-in, or a sign-in whose whole body is in `Request::body`).
    Ready(Request),
    /// A sign-in whose body is not whole yet and still fits within `FREE_BODY` and `PEEK`.
    /// `expect`: HTTP/1.1 `Expect: 100-continue` with no body bytes received yet.
    Wait { expect: bool },
    /// A sign-in whose body cannot fit (`Content-Length > FREE_BODY`, decoded chunks `> FREE_BODY`, or chunks past `PEEK`).
    TooLarge,
    /// Malformed head, malformed chunked body, or incomplete head: let the `local` worker reply.
    Malformed,
}

pub(crate) fn inspect(b: &[u8]) -> First {
    let Ok(Some(h)) = parse_head(b, 0) else {
        return First::Malformed;
    };
    let (mut req, rest) = (h.req, &b[h.len..]);
    if !crate::auth::signs_in(&req) {
        return First::Ready(req);
    }
    match h.framing {
        Framing::Len(n) if n > FREE_BODY => First::TooLarge,
        Framing::Len(n) => {
            if let Some(body) = rest.get(..n) {
                req.body = body.into();
                First::Ready(req)
            } else {
                First::Wait { expect: h.expect && !req.old && rest.is_empty() }
            }
        }
        Framing::Chunked => match Chunks::default().step(rest, &mut req.body, FREE_BODY) {
            Ok((_, true)) => First::Ready(req),
            Ok((_, false)) if b.len() >= PEEK => First::TooLarge,
            Ok((_, false)) => First::Wait { expect: h.expect && !req.old && rest.is_empty() },
            Err(Bad(413, _)) => First::TooLarge,
            Err(_) => First::Malformed,
        },
    }
}

/// Decodes a chunked body piece by piece, looking at every byte of data once.
#[derive(Default)]
struct Chunks {
    left: usize,
    stage: Stage,
}
#[derive(Default, Clone, Copy)]
enum Stage {
    #[default]
    Size,
    Data,
    /// The line end after the data.
    Gap,
    End,
}
impl Chunks {
    /// Move what `b` has into `out`. Returns how much of `b` is done with, and if that was the end.
    fn step(&mut self, b: &[u8], out: &mut Vec<u8>, limit: usize) -> Result<(usize, bool), Bad> {
        const BAD: Bad = Bad(400, "malformed chunked body");
        let mut at = 0;
        loop {
            let rest = &b[at..];
            match self.stage {
                Stage::Size => {
                    let Some(e) = rest.windows(2).take(256).position(|w| w == b"\r\n") else {
                        return if rest.len() > 256 { Err(BAD) } else { Ok((at, false)) };
                    };
                    let line = std::str::from_utf8(&rest[..e]).map_err(|_| BAD)?;
                    if line.bytes().any(|c| c.is_ascii_control() && c != b'\t') {
                        return Err(BAD);
                    }
                    // Space and tab may stand before the `;` of an extension (RFC 9112, 7.1.1), nowhere else beside the size.
                    let size = line.split_once(';').map_or(line, |(size, _)| size.trim_end_matches([' ', '\t']));
                    if size.is_empty() || size.len() > 8 || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return Err(BAD);
                    }
                    self.left = usize::from_str_radix(size, 16).map_err(|_| BAD)?;
                    if out.len().saturating_add(self.left) > limit {
                        return Err(Bad(413, "request body too large"));
                    }
                    at += e + 2;
                    self.stage = if self.left == 0 { Stage::End } else { Stage::Data };
                }
                Stage::Data => {
                    let n = self.left.min(rest.len());
                    out.extend_from_slice(&rest[..n]);
                    (self.left, at) = (self.left - n, at + n);
                    if self.left > 0 {
                        return Ok((at, false));
                    }
                    self.stage = Stage::Gap;
                }
                // Trailers are not accepted.
                Stage::Gap | Stage::End => {
                    if rest.len() < 2 {
                        return Ok((at, false));
                    }
                    if &rest[..2] != b"\r\n" {
                        return Err(BAD);
                    }
                    at += 2;
                    if matches!(self.stage, Stage::End) {
                        return Ok((at, true));
                    }
                    self.stage = Stage::Size;
                }
            }
        }
    }
}
/// May this request, on a connection that has served that many before, send a large body?
type Gate<'a> = &'a (dyn Fn(&Request, u64) -> Result<(), (u16, String)> + Sync);

pub struct Conn<S> {
    s: S,
    buf: Vec<u8>,
    out: Vec<u8>,
    /// Serve another request after this one.
    keep: bool,
    /// Writing failed: the client has gone.
    broken: bool,
    old: bool,
    /// HEAD: the reply is the one to GET without its body.
    bare: bool,
    sent: bool,
    chunked: bool,
    /// How its client reads the replies, those to requests that follow at once together. A connection that wanted nothing for a while
    /// has waited at the door and is a new one here.
    pace: Pace,
    /// Requests answered on this connection.
    pub served: u64,
    /// It has shown a valid key.
    pub known: bool,
    /// It showed a key that is no good (`door::Client::wrong`).
    wrong: bool,
    /// Its place among those without a key, if it has come from a pool and needed one.
    place: Option<Place>,
    /// Where it comes from, see `door::source`.
    pub source: u64,
    /// This thread has answered a request on it. Until then there is one to read.
    turn: bool,
    /// It wants nothing now and can wait elsewhere.
    idle: bool,
    held: Held,
    quit: Arc<AtomicBool>,
}
/// A connection's part of `HELD`.
struct Held(usize);
impl Held {
    fn release(&mut self) {
        HELD.fetch_sub(std::mem::take(&mut self.0), Relaxed);
    }
}
impl Drop for Held {
    fn drop(&mut self) {
        self.release();
    }
}
impl<S> Conn<S> {
    /// Account for a body of `n` bytes in total.
    fn hold(&mut self, n: usize) -> Result<(), Bad> {
        let more = n.saturating_sub(self.held.0);
        self.held.0 += more;
        if HELD.fetch_add(more, Relaxed) + more > MAX_HELD {
            return Err(Bad(503, "too many large requests at once"));
        }
        Ok(())
    }
}
impl<S: Read + Write> Conn<S> {
    /// Read and forget the rest of a refused request, or closing would take the reply back.
    fn linger(&mut self) {
        let (end, mut tmp, mut n) = (Instant::now() + Duration::from_secs(5), [0u8; 16 << 10], 0);
        while Instant::now() < end && n < 2 * MAX_BODY && !self.quit.load(Relaxed) && !CROWDED.load(Relaxed) {
            match self.s.read(&mut tmp) {
                Ok(0) => return,
                Ok(k) => n += k,
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {}
                Err(_) => return,
            }
        }
    }
    fn fill(&mut self, deadline: Instant) -> Result<bool, Bad> {
        // Larger than MAX_HEAD + 4 so a maximal head and the start of a buffered body arrive together, avoiding a second 100 Continue.
        let mut tmp = [0u8; MAX_HEAD + 1024];
        loop {
            match self.s.read(&mut tmp) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(true);
                }
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    if self.buf.is_empty() && self.quit.load(Relaxed) {
                        return Ok(false);
                    }
                }
                Err(_) => return Ok(false),
            }
            if Instant::now() > deadline {
                self.idle = self.buf.is_empty();
                return if self.idle { Ok(false) } else { Err(Bad(408, "request timed out")) };
            }
        }
    }
    /// The next request, or `None` at a clean end of the connection.
    fn next(&mut self, gate: Gate) -> Result<Option<Request>, Bad> {
        self.bare = false;
        self.held.release();
        if self.buf.is_empty() {
            // A busy client's next request comes at once. For any other, the thread has better things to do.
            self.idle = self.turn && CROWDED.load(Relaxed);
            if self.idle || !self.fill(Instant::now())? {
                return Ok(None);
            }
        }
        let deadline = Instant::now() + HEAD_TIME;
        let mut seen = 0;
        let h = loop {
            if let Some(h) = parse_head(&self.buf, seen)? {
                break h;
            }
            seen = self.buf.len();
            if !self.fill(deadline)? {
                return Ok(None);
            }
            if Instant::now() > deadline {
                return Err(Bad(408, "request timed out"));
            }
        };
        if matches!(h.framing, Framing::Len(n) if n > MAX_BODY) {
            return Err(Bad(413, "request body too large"));
        }
        self.buf.drain(..h.len);
        let mut req = h.req;
        let mut known = false;
        let refuse = |c: &mut Self, (status, msg): (u16, String)| {
            (c.keep, c.old, c.bare) = (false, false, false);
            c.buf = Vec::new();
            c.error(status, &msg);
            c.linger();
            Ok(None)
        };
        if let Framing::Len(n) = h.framing {
            if n > FREE_BODY {
                if let Err(e) = gate(&req, self.served) {
                    return refuse(self, e);
                }
                self.hold(n)?;
            }
        }
        if h.expect
            && !req.old
            && !matches!(h.framing, Framing::Len(0))
            && self.buf.is_empty()
            && self.s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").is_err()
        {
            return Ok(None);
        }
        let begun = Instant::now();
        let (mut chunks, mut asked) = (Chunks::default(), false);
        loop {
            let done = match h.framing {
                Framing::Len(n) => {
                    let k = self.buf.len().min(n - req.body.len());
                    req.body.extend(self.buf.drain(..k));
                    req.body.len() == n
                }
                Framing::Chunked => {
                    let (used, done) = chunks.step(&self.buf, &mut req.body, MAX_BODY)?;
                    self.buf.drain(..used);
                    if req.body.len() > FREE_BODY {
                        if !known {
                            if let Err(e) = gate(&req, self.served) {
                                return refuse(self, e);
                            }
                            known = true;
                        }
                        self.hold(req.body.len())?;
                    }
                    done
                }
            };
            if done {
                break;
            }
            // Its answer depends on the head, which stays.
            if !known && !asked {
                asked = true;
                known = gate(&req, self.served).is_ok();
            }
            if !known && CROWDED.load(Relaxed) {
                return Err(Bad(503, "too many requests at once"));
            }
            let deadline = begun + if known { BODY_TIME } else { STRANGER_TIME };
            if !self.fill(deadline)? {
                return Ok(None);
            }
            if Instant::now() > deadline {
                return Err(Bad(408, "request timed out"));
            }
        }
        self.bare = req.method == "HEAD";
        (self.keep, self.old, self.sent, self.chunked) = (req.keep, req.old, false, false);
        Ok(Some(req))
    }
    fn head(&mut self, status: u16, ctype: &str, extra: &[(&str, String)]) {
        self.sent = true;
        self.out.clear();
        let _ = write!(self.out, "HTTP/1.1 {status} {}\r\nContent-Type: {ctype}\r\n", reason(status));
        for (k, v) in extra {
            debug_assert!(!v.contains(['\r', '\n']));
            let _ = write!(self.out, "{k}: {v}\r\n");
        }
        if !self.keep {
            self.out.extend_from_slice(b"Connection: close\r\n");
        } else if self.old {
            self.out.extend_from_slice(b"Connection: keep-alive\r\n");
        }
    }
    fn flush(&mut self) {
        let (mut at, mut last) = (0, Instant::now());
        while at < self.out.len() {
            // It gives up after a `TICK`, with what was taken until then.
            let t = Instant::now();
            let r = self.s.write(&self.out[at..]);
            self.pace.waited(t.elapsed(), *r.as_ref().unwrap_or(&0));
            if self.pace.late() {
                (self.keep, self.broken) = (false, true);
                break;
            }
            match r {
                Ok(n) if n > 0 => (at, last) = (at + n, Instant::now()),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                    if last.elapsed() > WRITE_TIME || !self.known && CROWDED.load(Relaxed) {
                        (self.keep, self.broken) = (false, true);
                        break;
                    }
                }
                _ => {
                    (self.keep, self.broken) = (false, true);
                    break;
                }
            }
        }
        self.out.clear();
    }
    pub fn reply(&mut self, status: u16, ctype: &str, extra: &[(&str, String)], body: &[u8]) {
        self.head(status, ctype, extra);
        let _ = write!(self.out, "Content-Length: {}\r\n\r\n", body.len());
        if !self.bare {
            self.out.extend_from_slice(body);
        }
        self.flush();
    }
    pub fn json(&mut self, status: u16, body: &J) {
        self.json_with(status, &[], body)
    }
    pub fn json_with(&mut self, status: u16, extra: &[(&str, String)], body: &J) {
        let retry = (status == 429 || status == 503).then(|| {
            body.get("retry_after_s")
                .u64()
                .or_else(|| extra.iter().find(|(k, _)| k.eq_ignore_ascii_case("Retry-After")).and_then(|(_, v)| v.parse().ok()))
                .unwrap_or(1)
                .max(1)
        });
        let normalized;
        let body = if status >= 400 {
            normalized = error_envelope(status, body, retry);
            &normalized
        } else {
            body
        };
        let mut extra = extra.to_vec();
        if let Some(after) = retry {
            if let Some((_, value)) = extra.iter_mut().find(|(k, _)| k.eq_ignore_ascii_case("Retry-After")) {
                *value = after.to_string();
            } else {
                extra.push(("Retry-After", after.to_string()));
            }
        }
        self.reply(status, "application/json", &extra, body.to_string().as_bytes())
    }
    /// Close the connection after the next reply.
    pub fn close(&mut self) {
        self.keep = false;
    }
    pub fn error(&mut self, status: u16, msg: &str) {
        self.json(status, &crate::obj! {"error" => msg})
    }
    pub fn start_stream(&mut self, ctype: &str) {
        // Without chunks only the end of the connection can mark the end of the body.
        self.chunked = !self.old;
        self.keep &= self.chunked;
        let mut extra = vec![("Cache-Control", "no-store".to_string())];
        if self.chunked {
            extra.push(("Transfer-Encoding", "chunked".into()));
        }
        self.head(200, ctype, &extra);
        self.out.extend_from_slice(b"\r\n");
    }
    /// Send one piece of a stream; false when the client has gone away.
    pub fn chunk(&mut self, data: &str) -> bool {
        if !self.chunked {
            self.out.extend_from_slice(data.as_bytes());
        } else if !data.is_empty() {
            let _ = write!(self.out, "{:x}\r\n{data}\r\n", data.len());
        }
        self.flush();
        !self.broken
    }
    pub fn end_stream(&mut self) {
        if self.chunked {
            self.out.extend_from_slice(b"0\r\n\r\n");
        }
        self.flush();
    }
}

fn error_envelope(status: u16, body: &J, retry: Option<u64>) -> J {
    let message = body.get("error").str().map(str::to_owned).unwrap_or_else(|| reason(status).into());
    let mut fields = vec![("ok".into(), J::Bool(false)), ("error".into(), J::Str(message))];
    if let Some(after) = retry {
        fields.push(("retry_after_s".into(), J::from(after.max(1))));
    }
    if let J::Obj(old) = body {
        fields.extend(old.iter().filter(|(k, _)| !matches!(k.as_str(), "ok" | "error" | "retry_after_s")).cloned());
    }
    J::Obj(fields)
}

pub(crate) fn error_response(status: u16, message: &str, retry_after_s: Option<u64>) -> Vec<u8> {
    debug_assert!(status >= 400);
    let retry = (status == 429 || status == 503).then(|| retry_after_s.unwrap_or(1).max(1));
    let body = error_envelope(status, &crate::obj! {"error" => message}, retry).to_string();
    let retry = retry.map_or(String::new(), |after| format!("Retry-After: {after}\r\n"));
    let head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\n{retry}Connection: close\r\nContent-Length: {}\r\n\r\n",
        reason(status),
        body.len()
    );
    let mut response = head.into_bytes();
    response.extend_from_slice(body.as_bytes());
    response
}

pub(crate) fn busy_reply() -> &'static [u8] {
    static REPLY: OnceLock<Vec<u8>> = OnceLock::new();
    REPLY.get_or_init(|| error_response(503, "too many requests at once", Some(1)))
}

fn reason(s: u16) -> &'static str {
    match s {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        411 => "Length Required",
        413 => "Payload Too Large",
        421 => "Misdirected Request",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        507 => "Insufficient Storage",
        _ => "Status",
    }
}

fn converse<S: Read + Write>(c: &mut Conn<S>, gate: Gate, handler: &(dyn Fn(Request, &mut Conn<S>) + Sync)) {
    loop {
        match c.next(gate) {
            Ok(Some(req)) => {
                // Half of the threads are for those with a key. Each request without one needs a place of the other half, also
                // behind another on the same connection, and a key in the head that is no good counts as none; the door counts
                // such a connection so from then on. Signing in is how one gets a key: it isn't refused for being without one when
                // the server is busy, but it needs such a place too. `known` stays the handler's to say: behind the front it says
                // more than that a key is good (`Api::at_home`).
                let keyless = !c.known && !(shows_key(&req) && gate(&req, c.served).is_ok());
                if shows_key(&req) {
                    c.wrong = keyless;
                }
                if keyless && (CROWDED.load(Relaxed) && !crate::auth::signs_in(&req) || !c.place.as_mut().is_none_or(Place::take)) {
                    c.keep = false;
                    return c.error(503, "too many requests at once");
                }
                handler(req, c);
                if !c.sent {
                    c.error(500, "no reply");
                }
                c.served += 1;
                c.turn = true;
                if !c.keep || c.quit.load(Relaxed) {
                    return;
                }
            }
            Ok(None) => return,
            Err(Bad(status, msg)) => {
                c.keep = false;
                return c.error(status, msg);
            }
        }
    }
}

/// Threads for connections that have sent a request. Reusing them saves a thread start, and the installation of a
/// system call filter, on every new connection.
pub struct Pool {
    q: Mutex<Queue>,
    cv: Condvar,
    /// More threads are wanted.
    more: Condvar,
    live: AtomicUsize,
    /// Of them, those for clients that have shown no good key. They may take only half of the places.
    strangers: Arc<Strangers>,
    max: usize,
    door: OnceLock<Arc<Door>>,
}
#[derive(Default)]
struct Queue {
    clients: VecDeque<Client>,
    idle: usize,
    wanted: usize,
    /// Threads that run or are to be started.
    threads: usize,
}
type Run = dyn Fn(Client, Strict) -> Option<Client> + Send + Sync;
impl Pool {
    /// `start` puts every thread behind the filter, `run` for every client with a request; it gives the connection back if there
    /// may be another. Beyond `max` requests at once clients get 503. `waiting` connections may have no request yet.
    pub fn new(
        max: usize,
        waiting: usize,
        start: fn() -> Strict,
        run: impl Fn(Client, Strict) -> Option<Client> + Send + Sync + 'static,
    ) -> std::io::Result<Arc<Pool>> {
        Pool::new_named("http", max, waiting, start, run)
    }
    /// The same, with its threads called `name`.
    pub fn new_named(
        name: &str,
        max: usize,
        waiting: usize,
        start: fn() -> Strict,
        run: impl Fn(Client, Strict) -> Option<Client> + Send + Sync + 'static,
    ) -> std::io::Result<Arc<Pool>> {
        let name = name.to_string();
        let p = Arc::new(Pool {
            q: Mutex::new(Queue { wanted: 8.min(max), threads: 8.min(max), ..Default::default() }),
            cv: Condvar::new(),
            more: Condvar::new(),
            live: AtomicUsize::new(0),
            strangers: Arc::new(Strangers { n: AtomicUsize::new(0), most: (max / 2).max(1) }),
            max,
            door: OnceLock::new(),
        });
        let (g, run): (_, Arc<Run>) = (p.clone(), Arc::new(run));
        // Threads that read from clients may not start others.
        std::thread::Builder::new().name("http-start".into()).spawn(move || {
            loop {
                let mut q = lock(&g.q);
                while q.wanted == 0 {
                    q = g.more.wait(q).unwrap_or_else(|e| e.into_inner());
                }
                q.wanted -= 1;
                drop(q);
                let (p, run) = (g.clone(), run.clone());
                let r = std::thread::Builder::new().name(name.clone()).stack_size(2 << 20).spawn(move || p.work(&*run, start()));
                if r.is_err() {
                    // The client waits for a thread that exists, or for this one: there may be none.
                    std::thread::sleep(Duration::from_millis(20));
                    lock(&g.q).wanted += 1;
                }
            }
        })?;
        let g = p.clone();
        let _ = p.door.set(Door::open(waiting, start, move |c, b| g.give(c, b))?);
        Ok(p)
    }
    fn work(&self, run: &Run, strict: Strict) {
        loop {
            let c = {
                let mut q = lock(&self.q);
                q.idle += 1;
                while q.clients.is_empty() {
                    q = self.cv.wait(q).unwrap_or_else(|e| e.into_inner());
                }
                q.idle -= 1;
                q.clients.pop_front().unwrap()
            };
            let c = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(c, strict)));
            CROWDED.store((self.live.fetch_sub(1, Relaxed) - 1) * 2 > self.max, Relaxed);
            if let (Ok(Some(c)), Some(d)) = (c, self.door.get()) {
                d.wait(c);
            }
        }
    }
    /// A client with a whole request, which begins `b`.
    fn give(&self, mut c: Client, b: &[u8]) {
        // Half of the places are for those with a key. Whoever shows none, also to sign in, or one that was no good, waits for a
        // place of the other half: so many of them at once, however long each takes, leave the places of the others. The thread
        // keeps it for its client until it is done with it; `converse` takes one for a request that needs it later.
        let mut place = Place { of: self.strangers.clone(), held: false };
        let full = !c.known && (c.wrong || keyless(b)) && !place.take();
        // Only this thread adds to `live`, so what it reads can only have become less.
        if full || self.live.load(Relaxed) >= self.max {
            // It does not wait: one thread does this for everybody.
            return c.s.say(busy_reply());
        }
        c.place = Some(place);
        CROWDED.store((self.live.fetch_add(1, Relaxed) + 1) * 2 > self.max, Relaxed);
        let mut q = lock(&self.q);
        q.clients.push_back(c);
        // With `max` threads, one of them comes back for it: no more clients than that are let in.
        if q.clients.len() > q.idle && q.threads < self.max {
            (q.wanted, q.threads) = (q.wanted + 1, q.threads + 1);
            self.more.notify_one();
        }
        drop(q);
        self.cv.notify_one();
    }
    /// A new connection.
    pub fn enter(&self, s: Foreign<TcpStream>) {
        s.prepare(TICK);
        if let Some(d) = self.door.get() {
            d.wait(Client { s, served: 0, known: false, wrong: false, place: None });
        }
    }
    pub fn accept(&self, l: TcpListener) {
        loop {
            match Foreign::accept(&l) {
                Ok(s) => self.enter(s),
                // Out of descriptors, most likely; do not spin.
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
    }
}
/// Threads that answer HTTP requests with `handler`. Clients that `gate` turns away get its error
/// instead, if they want to send more than a small body.
pub fn serve(
    max: usize,
    waiting: usize,
    quit: Arc<AtomicBool>,
    gate: impl Fn(&Request, u64) -> Result<(), (u16, String)> + Send + Sync + 'static,
    handler: impl Fn(Request, &mut Conn<TcpStream>) + Send + Sync + 'static,
) -> std::io::Result<Arc<Pool>> {
    Pool::new(max, waiting, snowglob_dome::sandbox::guest_thread, move |k, strict| {
        let source = k.s.source();
        let mut c = conn(k.s.open(strict), quit.clone());
        c.source = source;
        (c.served, c.known, c.wrong, c.place) = (k.served, k.known, k.wrong, k.place);
        // A failing handler costs its connection, not the thread.
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| converse(&mut c, &gate, &handler)));
        if r.is_err() {
            c.keep = false;
            if !c.sent {
                c.error(500, "internal error");
            }
        }
        (r.is_ok() && c.idle && !quit.load(Relaxed)).then(|| Client {
            s: Foreign::new(c.s),
            served: c.served,
            known: c.known,
            wrong: c.wrong,
            place: None,
        })
    })
}
fn conn<S>(s: S, quit: Arc<AtomicBool>) -> Conn<S> {
    Conn {
        s,
        buf: Vec::new(),
        out: Vec::new(),
        keep: true,
        broken: false,
        old: false,
        bare: false,
        sent: false,
        chunked: false,
        pace: Pace::default(),
        served: 0,
        known: false,
        wrong: false,
        place: None,
        source: 0,
        turn: false,
        idle: false,
        held: Held(0),
        quit,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake {
        input: Vec<u8>,
        at: usize,
        step: usize,
        out: Vec<u8>,
        /// The client leaves after receiving this much.
        room: usize,
    }
    impl Read for Fake {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            let left = &self.input[self.at..];
            let n = self.step.min(left.len()).min(b.len());
            b[..n].copy_from_slice(&left[..n]);
            self.at += n;
            Ok(n)
        }
    }
    impl Write for Fake {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            if self.out.len() + b.len() > self.room {
                return Err(ErrorKind::BrokenPipe.into());
            }
            self.out.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    /// Threads confine themselves at their start. However long that takes, nothing of a client may reach one before.
    #[test]
    fn nobody_is_served_before_the_start_is_over() {
        thread_local!(static STARTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) });
        static NTH: AtomicUsize = AtomicUsize::new(0);
        // Each thread is slower than the one before, as on a busy host.
        fn slow() -> Strict {
            std::thread::sleep(Duration::from_millis(NTH.fetch_add(1, Relaxed) as u64 % 10 * 20));
            snowglob_dome::sandbox::guest_thread()
        }
        fn start() -> Strict {
            let strict = slow();
            STARTED.set(true);
            strict
        }
        // How many of 40 clients came to a thread that had not started.
        let early = |start: fn() -> Strict| {
            let n = Arc::new(AtomicUsize::new(0));
            let seen = n.clone();
            let p = Pool::new(100, 100, start, move |c: Client, _| {
                seen.fetch_add(!STARTED.get() as usize, Relaxed);
                c.s.say(b"x");
                None
            });
            let (p, l) = (p.unwrap(), TcpListener::bind("127.0.0.1:0").unwrap());
            let all: Vec<_> = (0..40)
                .map(|_| {
                    let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
                    p.enter(Foreign::accept(&l).unwrap());
                    c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                    c
                })
                .collect();
            for mut c in all {
                c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
                c.read_exact(&mut [0]).unwrap();
            }
            n.load(Relaxed)
        };
        assert_eq!(early(start), 0);
        assert_eq!(early(slow), 40, "the control: threads that never say they have started must be seen");
    }
    /// Half of the places are for whoever has a key. Sign-ins show none in their head, and requests whose key is no good have
    /// none either, also on a connection that showed another before. However long those that came first take, a key holder who
    /// comes after them finds a place.
    #[test]
    fn sign_ins_leave_the_places_of_key_holders() {
        // Alone in a process: it makes more than half of its threads busy, and others without a key would be refused meanwhile
        // (`CROWDED` is one for all pools).
        const ALONE: &str = "SNOWGLOB_TEST_ALONE";
        if std::env::var_os(ALONE).is_none() {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "http::tests::sign_ins_leave_the_places_of_key_holders", "--nocapture", "--test-threads=1"]);
            let o = c.env(ALONE, "1").output().unwrap();
            let text = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success() && text.contains("1 passed"), "{text}");
            return;
        }
        let body = "{\"token\":\"sg_guess\"}";
        let sign_in =
            format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        let wrong = "GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer no\r\n\r\n";
        let plain = Step { first: sign_in.clone(), then: None };
        // A request that shows a key that is no good, and a sign-in behind it on the same connection: in the same write, or
        // after its answer.
        let behind = Step { first: format!("{wrong}{sign_in}"), then: None };
        let kept = Step { first: wrong.into(), then: Some(sign_in.clone()) };
        let held =
            Step { first: "GET /hold HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer no\r\nConnection: close\r\n\r\n".into(), then: None };
        let rep = |s: &Step, n: usize| vec![s.clone(); n];
        // All cases, also after one failed: the control looks for each.
        let wrong: Vec<String> = [
            places("sign-ins", rep(&plain, 8)),
            places("sign-ins behind a wrong key in the same write", [rep(&behind, 2), rep(&plain, 4)].concat()),
            places("sign-ins behind a wrong key on a kept connection", [rep(&kept, 2), rep(&plain, 4)].concat()),
            places("requests with a wrong key", rep(&held, 8)),
        ]
        .into_iter()
        .filter_map(Result::err)
        .collect();
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
    /// What a client sends: a request, and once its answer has come, maybe another on the same connection.
    #[derive(Clone)]
    struct Step {
        first: String,
        then: Option<String>,
    }
    /// A pool of four places whose handler holds sign-ins and requests for /hold until the end. The clients of `steps` come one
    /// after the other, and then one with a key: two places at most are taken, and the key holder has one.
    fn places(name: &str, steps: Vec<Step>) -> Result<(), String> {
        const MAX: usize = 4;
        // The threads of the case before have given back their places.
        let t = Instant::now();
        while crowded() {
            assert!(t.elapsed() < Duration::from_secs(10), "{name}: the places of the case before were not given back");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (held, open) = (Arc::new(AtomicUsize::new(0)), Arc::new((Mutex::new(false), Condvar::new())));
        let (h, o) = (held.clone(), open.clone());
        let gate = |r: &Request, _: u64| if r.header("authorization") == Some("Bearer yes") { Ok(()) } else { Err((401, "no".into())) };
        let p = serve(MAX, 100, Default::default(), gate, move |r, c: &mut Conn<TcpStream>| {
            if crate::auth::signs_in(&r) || r.path == "/hold" {
                // Each stays until the end of the case, the longest a request could take.
                h.fetch_add(1, Relaxed);
                let mut g = lock(&o.0);
                while !*g {
                    g = o.1.wait(g).unwrap_or_else(|e| e.into_inner());
                }
                return c.reply(401, "t", &[], b"no");
            }
            c.reply(200, "t", &[], b"yes")
        })
        .unwrap();
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let send = |t: &str| {
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            p.enter(Foreign::accept(&l).unwrap());
            c.write_all(t.as_bytes()).unwrap();
            c.set_read_timeout(Some(Duration::from_millis(10))).unwrap();
            c
        };
        // What came on `c` so far.
        let more = |c: &mut TcpStream, o: &mut Vec<u8>| {
            let mut b = [0; 4096];
            if let Ok(n) = c.read(&mut b) {
                o.extend_from_slice(&b[..n]);
            }
            String::from_utf8_lossy(o).into_owned()
        };
        // Each request that is held is at work, or has its answer.
        let (mut refused, mut waiting) = (0, vec![]);
        for s in &steps {
            let (before, t) = (held.load(Relaxed), Instant::now());
            let (mut c, mut o) = (send(&s.first), vec![]);
            let mut then = s.then.as_deref();
            loop {
                assert!(t.elapsed() < Duration::from_secs(10), "{name}: a request was neither worked on nor answered");
                if held.load(Relaxed) > before {
                    break waiting.push(c);
                }
                let got = more(&mut c, &mut o);
                if got.contains("HTTP/1.1 503 ") {
                    refused += 1;
                    break;
                }
                if got.ends_with("yes") {
                    if let Some(t) = then.take() {
                        c.write_all(t.as_bytes()).unwrap();
                    }
                }
            }
        }
        let mut c = send("GET / HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer yes\r\nConnection: close\r\n\r\n");
        c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut o = String::new();
        let _ = c.read_to_string(&mut o);
        let took = held.load(Relaxed);
        *lock(&open.0) = true;
        open.1.notify_all();
        for mut c in waiting {
            c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut o = String::new();
            let _ = c.read_to_string(&mut o);
            assert!(o.contains("HTTP/1.1 401 "), "{name}: {o}");
        }
        println!("{name}: of {} clients {took} were worked on and {refused} refused", steps.len());
        if !o.starts_with("HTTP/1.1 200 ") {
            return Err(format!("{name}: a key holder was refused: {}", o.lines().next().unwrap_or("")));
        }
        if took > MAX / 2 {
            return Err(format!("{name}: they took {took} places, more than half"));
        }
        Ok(())
    }
    /// The control of the test above: with requests without a key let into any place (PK_ANYPLACE=1), as before, it notices, in
    /// each case of sign-ins. (Requests with a wrong key alone are refused at once when more than half of the threads are busy,
    /// with or without it.)
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn sign_ins_in_any_place_are_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ANYPLACE", "1");
            }
            let out = c.args(["--exact", "http::tests::sign_ins_leave_the_places_of_key_holders"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            let cases = ["sign-ins", "sign-ins behind a wrong key in the same write", "sign-ins behind a wrong key on a kept connection"];
            (out.status.success() && text.contains("1 passed"), cases.map(|c| text.contains(&format!("{c}: a key holder was refused"))))
        };
        assert_eq!(run(false), (true, [false; 3]), "without the fault");
        assert_eq!(run(true), (false, [true; 3]), "with it");
    }
    fn key(r: &Request, _: u64) -> Result<(), (u16, String)> {
        if r.header("authorization") == Some("yes") {
            Ok(())
        } else {
            Err((401, "who are you".into()))
        }
    }
    #[test]
    fn large_bodies_need_a_key() {
        let len = |k: &str, n: usize| format!("PUT /a HTTP/1.1\r\nHost: x\r\n{k}Content-Length: {n}\r\n\r\n{}", "x".repeat(n)).into_bytes();
        let chunked = |k: &str, n: usize, of: usize| {
            let mut t = format!("PUT /a HTTP/1.1\r\nHost: x\r\n{k}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
            (0..n / of).for_each(|_| t.extend(format!("{of:x}\r\n{}\r\n", "x".repeat(of)).bytes()));
            t.extend(b"0\r\n\r\n");
            t
        };
        for t in [len("", FREE_BODY), chunked("", FREE_BODY, 1024)] {
            assert!(talk(&t, 1000).ends_with("PUT /a [16384]"));
        }
        for t in [len("", FREE_BODY + 1), len("Authorization: no\r\n", 1 << 20), chunked("", 1 << 20, 4096)] {
            let o = talk(&t, 1000);
            assert!(o.starts_with("HTTP/1.1 401 ") && o.contains("Connection: close") && o.matches("HTTP/1.1").count() == 1, "{o}");
        }
        // The refusal comes before the client has sent anything of the body.
        assert!(
            talk(b"PUT /a HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 99999\r\n\r\n", 99).starts_with("HTTP/1.1 401 ")
        );
        // Many small pieces take time in proportion to their number.
        let t0 = Instant::now();
        for t in [len("Authorization: yes\r\n", 4 << 20), chunked("Authorization: yes\r\n", 4 << 20, 16)] {
            assert!(talk(&t, 1000).ends_with("PUT /a [4194304]"));
        }
        assert!(t0.elapsed() < Duration::from_secs(20), "{:?}", t0.elapsed());
        assert!(talk(&chunked("Authorization: yes\r\n", MAX_BODY + 4096, 4096), 9999).contains(" 413 "));
        assert_eq!(HELD.load(Relaxed), 0);
    }
    fn talk(input: &[u8], step: usize) -> String {
        let mut c = conn(Fake { input: input.into(), at: 0, step, out: vec![], room: usize::MAX }, Default::default());
        converse(&mut c, &key, &|r, c: &mut Conn<Fake>| {
            c.reply(200, "t", &[], format!("{} {} [{}]", r.method, r.path, r.body.len()).as_bytes())
        });
        assert!(c.buf.len() <= 32 << 10, "nothing is kept that has been used");
        String::from_utf8_lossy(&c.s.out).into_owned()
    }

    /// Whether a request may send more is the same for all of its body: its head says. So it is asked once, not for each piece.
    #[test]
    fn the_gate_is_asked_once_for_a_body() {
        static ASKED: AtomicUsize = AtomicUsize::new(0);
        fn stranger(_: &Request, _: u64) -> Result<(), (u16, String)> {
            ASKED.fetch_add(1, Relaxed);
            Err((401, "who are you".into()))
        }
        for body in ["x".repeat(1000), "x".repeat(FREE_BODY)] {
            ASKED.store(0, Relaxed);
            let t = format!("PUT /a HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let mut c = conn(Fake { input: t.into_bytes(), at: 0, step: 1, out: vec![], room: usize::MAX }, Default::default());
            converse(&mut c, &stranger, &|r, c: &mut Conn<Fake>| c.reply(200, "t", &[], format!("[{}]", r.body.len()).as_bytes()));
            let out = String::from_utf8_lossy(&c.s.out).into_owned();
            assert!(out.ends_with(&format!("[{}]", body.len())), "{} bytes: {}", body.len(), out.lines().next().unwrap_or(""));
            let n = ASKED.load(Relaxed);
            assert!(n <= 1, "asked {n} times for {} bytes", body.len());
        }
    }
    /// What a reader takes a request for: the request, and the key or cookie that says whose it is.
    #[derive(Debug, PartialEq)]
    struct Taken(Request, Option<String>);
    fn taken(mut r: Request, token: Option<String>) -> Taken {
        use crate::auth::{shown, signs_in, Shown};
        let shown = match shown(&r) {
            _ if signs_in(&r) => token.map(|t| format!("signs in with {t}")),
            Some(Shown::Key(k)) => Some(format!("key {k}")),
            Some(Shown::Cookie(c)) => Some(format!("cookie {c}")),
            None => None,
        };
        // The front hands on the bytes and reads the body of a sign-in alone.
        if !signs_in(&r) {
            r.body = vec![];
        }
        Taken(r, shown)
    }
    /// The front, which sees what has come so far without taking it.
    fn front(b: &[u8]) -> Result<Taken, &'static str> {
        match inspect(&b[..b.len().min(PEEK)]) {
            First::Ready(r) => {
                let token = J::parse(&r.body).ok().and_then(|b| crate::api::console::token(&b).map(String::from));
                Ok(taken(r, token))
            }
            First::Wait { .. } => Err("waits"),
            First::TooLarge => Err("too large"),
            First::Malformed => Err("malformed"),
        }
    }
    /// The worker, which reads the same bytes again from the connection, `step` at a time. Nobody has a key that would allow a large body.
    fn worker(b: &[u8], step: usize) -> Option<Taken> {
        let mut c = conn(Fake { input: b.into(), at: 0, step, out: vec![], room: usize::MAX }, Default::default());
        let r = c.next(&|_, _| Err((401, "no".into()))).ok()??;
        // What it refuses to sign in has no key for it.
        let token = crate::api::console::login(&r.body).ok().flatten();
        Some(taken(r, token))
    }
    /// Requests put together from parts, most of them good, then damaged at up to two places. The same ones each time.
    struct Requests(u64);
    impl Requests {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as usize % n
        }
        fn one<'a>(&mut self, of: &[&'a str]) -> &'a str {
            of[self.below(of.len())]
        }
        fn next(&mut self) -> Vec<u8> {
            let login = self.below(2) == 0;
            let target = if login {
                self.one(&["/api/console/login", "/api/console/login?x=1", "/api/console/log%69n", "/api/console%2flogin"])
            } else {
                self.one(&["/", "/v1/sessions", "/a%20b?c=d", "/api/console/me"])
            };
            let method = if login { "POST" } else { self.one(&["GET", "POST", "HEAD"]) };
            let mut b =
                format!("{method} {target} {}\r\nHost: x\r\n", self.one(&["HTTP/1.1", "HTTP/1.1", "HTTP/1.1", "HTTP/1.0"])).into_bytes();
            for _ in 0..self.below(4) {
                b.extend(
                    self.one(&[
                        "Authorization: Bearer sg_1\r\n",
                        "authorization:bearer  sg_2 \r\n",
                        "Authorization: Basic sg_3\r\n",
                        "Cookie: snowglob_session=a~1~2\r\n",
                        "Cookie: x=y; mote_session=b~1~2; snowglob_session=c~1~2\r\n",
                        "Cookie: mote_session=d~1~2\r\n",
                        "Connection: close\r\n",
                        "X: y\r\n",
                    ])
                    .bytes(),
                );
            }
            let body = self.one(&[
                "{\"token\":\"sg_1\"}",
                "{\"token\":\"sg_1\",\"token\":\"sg_2\"}",
                "{\"token\":\"sg_1\",\"more\":1}",
                "{\"t\\u006fken\":\"sg_3\"}",
                "{\"token\":4}",
                "",
            ]);
            match self.below(3) {
                0 => b.extend(format!("Content-Length: {}\r\n\r\n{body}", body.len()).bytes()),
                1 => {
                    let (one, two) = body.split_at(body.len() / 2);
                    b.extend(b"Transfer-Encoding: chunked\r\n\r\n");
                    for p in [one, two].iter().filter(|p| !p.is_empty()) {
                        b.extend(format!("{:x}{}\r\n{p}\r\n", p.len(), self.one(&["", ";a=b", " ;a"])).bytes());
                    }
                    b.extend(b"0\r\n\r\n");
                }
                _ => b.extend(b"\r\n"),
            }
            if self.below(3) == 0 {
                b.extend(b"GET /next HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer sg_9\r\n\r\n");
            }
            for _ in 0..self.below(3) {
                let (at, to) = (self.below(b.len()), self.below(b.len() + 1));
                match self.below(6) {
                    0 => b[at] ^= 1 << self.below(8),
                    1 if b.len() > 1 => drop(b.remove(at)),
                    1 => {}
                    2 => b.truncate(at.max(1)),
                    3 => drop(b.splice(at..at, b"\r\n".iter().copied())),
                    4 => drop(b.splice(at..at, self.one(&["\n", "\r", " ", "\t", ":", ";", "\0", "%2f", "0", "\u{e9}"]).bytes())),
                    _ => {
                        // A part once more, somewhere else.
                        let part = b[at..b.len().min(at + 40)].to_vec();
                        drop(b.splice(to..to, part));
                    }
                }
            }
            b
        }
    }
    /// How `look` and the worker differ about a request of which `cut` bytes had come when `look` saw it, if they do.
    fn differ(look: impl Fn(&[u8]) -> Result<Taken, &'static str>, b: &[u8], cut: usize, step: usize) -> Option<String> {
        let (theirs, early, late) = (worker(b, step), look(&b[..cut]), look(b));
        let what = match (&theirs, &early, &late) {
            // What the front chose the tenant by, be it early or late, is what the worker finds.
            (Some(w), Ok(f), _) | (Some(w), _, Ok(f)) if w.0 != f.0 => "another request",
            (Some(w), Ok(f), _) | (Some(w), _, Ok(f)) if w.1 != f.1 && w.1.is_some() => "another key",
            (Some(_), _, Err(_)) => "one that the front doesn't see",
            // More bytes change nothing of what was seen.
            (_, Ok(a), Ok(b)) if a != b => "another one with more bytes",
            (_, Ok(_), Err(_)) => "none with more bytes",
            _ => return None,
        };
        Some(format!("{what}: {:?}\nworker {theirs:?}\nfront {early:?} of {cut} bytes, {late:?} of all", String::from_utf8_lossy(b)))
    }
    /// The front chooses a tenant by what it reads of a request, and the tenant's worker reads the same bytes again. They must find
    /// the same request and the same key or cookie in them, however the bytes come, or a request would reach one tenant with the key
    /// of another. The controls are fronts that read for themselves, each a little differently: the same requests must show it.
    #[test]
    fn the_front_and_the_worker_read_the_same_request() {
        let does_not_wait = |b: &[u8]| {
            let r = first(&b[..b.len().min(PEEK)]).ok_or("malformed")?.0;
            let token = J::parse(&r.body).ok().and_then(|b| crate::api::console::token(&b).map(String::from));
            Ok(taken(r, token))
        };
        let first_cookie = |b: &[u8]| {
            let mut t = front(b)?;
            if let Some(c) = t.0.header("cookie").filter(|_| t.1.as_ref().is_some_and(|k| k.starts_with("cookie "))) {
                t.1 = c.split(';').find_map(|c| c.split_once("_session=")).map(|(_, v)| format!("cookie {v}"));
            }
            Ok(t)
        };
        let first_token = |b: &[u8]| {
            let mut t = front(b)?;
            if t.1.as_ref().is_some_and(|k| k.starts_with("signs in ")) {
                let body = String::from_utf8_lossy(&t.0.body).into_owned();
                t.1 = body.split('"').nth(3).map(|k| format!("signs in with {k}"));
            }
            Ok(t)
        };
        let (mut rng, mut noticed, mut seen) = (Requests(0x9e37_79b9_7f4a_7c15), [0; 3], [0; 4]);
        for _ in 0..40_000 {
            let b = rng.next();
            let (cut, step) = (rng.below(b.len() + 1), [1, 7, usize::MAX][rng.below(3)]);
            if let Some(d) = differ(front, &b, cut, step) {
                panic!("{d}");
            }
            noticed[0] += differ(does_not_wait, &b, cut, step).is_some() as u32;
            noticed[1] += differ(first_cookie, &b, cut, step).is_some() as u32;
            noticed[2] += differ(first_token, &b, cut, step).is_some() as u32;
            match worker(&b, step) {
                None => seen[0] += 1,
                Some(Taken(_, None)) => {}
                Some(Taken(_, Some(k))) => seen[1 + ["key ", "cookie ", "signs in "].iter().position(|w| k.starts_with(w)).unwrap()] += 1,
            }
        }
        println!("refused, keys, cookies, sign-ins {seen:?}; noticed of the controls {noticed:?}");
        assert!(seen.iter().all(|n| *n > 1000), "too few of a kind: {seen:?}");
        assert!(noticed.iter().all(|n| *n > 50), "the controls: {noticed:?}");
    }
    #[test]
    fn framing_does_not_depend_on_segmentation() {
        let t = b"GET /a%20b?x=1 HTTP/1.1\r\nHost: x\r\n\r\nPOST /c HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabcPUT /d HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5;x=y\r\nhello\r\n0\r\n\r\nGET /e HTTP/1.0\r\n\r\nGET /never HTTP/1.1\r\nHost: x\r\n\r\n";
        let whole = talk(t, usize::MAX);
        for want in ["GET /a b [0]", "POST /c [3]", "PUT /d [5]", "GET /e [0]"] {
            assert!(whole.contains(want), "{whole}");
        }
        assert!(!whole.contains("never"));
        for step in 1..9 {
            assert_eq!(talk(t, step), whole);
        }
    }
    /// Stream three pieces per request. Returns what was sent and what `chunk` said.
    fn stream(input: &str, room: usize) -> (String, Vec<bool>) {
        let mut c = conn(Fake { input: input.into(), at: 0, step: usize::MAX, out: vec![], room }, Default::default());
        let seen = Mutex::new(vec![]);
        converse(&mut c, &key, &|_, c: &mut Conn<Fake>| {
            c.start_stream("t");
            ["", "one", "two"].iter().for_each(|p| seen.lock().unwrap().push(c.chunk(p)));
            c.end_stream();
        });
        (String::from_utf8(std::mem::take(&mut c.s.out)).unwrap(), seen.into_inner().unwrap())
    }
    #[test]
    fn closing_after_a_stream_is_not_a_lost_client() {
        let (o, seen) = stream("GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\nGET /never HTTP/1.1\r\nHost: x\r\n\r\n", usize::MAX);
        assert_eq!(seen, [true; 3]);
        assert!(o.contains("Connection: close") && o.ends_with("\r\n\r\n3\r\none\r\n3\r\ntwo\r\n0\r\n\r\n"), "{o}");
        // On a kept connection the next request is served.
        assert_eq!(stream("GET / HTTP/1.1\r\nHost: x\r\n\r\nGET / HTTP/1.1\r\nHost: x\r\n\r\n", usize::MAX).1.len(), 6);
    }
    #[test]
    fn a_lost_client_is_noticed() {
        for v in ["1.1", "1.0"] {
            let t = format!("GET / HTTP/{v}\r\nHost: x\r\n\r\n");
            let whole = stream(&t, usize::MAX).0;
            let head = whole.find("\r\n\r\n").unwrap() + 4;
            assert_eq!(stream(&t, head).1, [true, false, false]);
        }
    }
    #[test]
    fn old_clients_get_plain_streams() {
        for t in ["GET / HTTP/1.0\r\n\r\n", "GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET / HTTP/1.0\r\n\r\n"] {
            let (o, seen) = stream(t, usize::MAX);
            assert_eq!(seen, [true; 3], "the connection ends with the stream");
            assert!(o.ends_with("\r\n\r\nonetwo") && !o.contains("chunked") && o.contains("Connection: close"), "{o}");
        }
        let o = talk(b"GET /a HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /b HTTP/1.0\r\n\r\n", 99);
        assert!(o.contains("Connection: keep-alive") && o.contains("GET /b"), "{o}");
    }
    #[test]
    fn head_has_no_body() {
        let o = talk(b"HEAD /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n", 99);
        assert!(!o.contains("HEAD /a [0]") && o.contains("Content-Length: 11\r\n\r\nHTTP/1.1 200") && o.ends_with("GET /b [0]"), "{o}");
    }
    #[test]
    fn rejects_malformed_and_smuggling() {
        for (t, code) in [
            ("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\na", 400),
            ("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", 400),
            ("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: +1\r\n\r\na", 400),
            ("GET / HTTP/1.1\r\nHost: x\r\nContent-Length : 1\r\n\r\na", 400),
            ("GET / HTTP/1.1\r\nHost: x\r\nA: b\r\n c: d\r\n\r\n", 400),
            ("GET  / HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            ("GET /%zz HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            ("GET http://x/ HTTP/1.1\r\nHost: x\r\n\r\n", 400),
            ("GET / HTTP/2.0\r\n\r\n", 505),
            ("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: gzip, chunked\r\n\r\n", 501),
            ("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\n\r\n", 400),
            ("GET / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\nffffffff\r\n", 413),
            ("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: 99999999999\r\n\r\n", 413),
            ("GET / HTTP/1.1\r\nHost: x\r\nA: \x01\r\n\r\n", 400),
        ] {
            let o = talk(t.as_bytes(), usize::MAX);
            assert!(o.starts_with(&format!("HTTP/1.1 {code} ")), "{t:?} -> {o}");
        }
        let long = format!("GET / HTTP/1.1\r\nHost: x\r\nA: {}\r\n\r\n", "x".repeat(20_000));
        assert!(talk(long.as_bytes(), 1000).contains(" 431 "));
    }
    /// Mutated and random input must neither panic nor hang.
    #[test]
    fn survives_noise() {
        let base = b"PUT /v1/x?path=a HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
        let mut s = 88172645463325252u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as usize
        };
        for _ in 0..50_000 {
            let mut t = base.to_vec();
            for _ in 0..rnd() % 6 {
                let i = rnd() % t.len();
                match rnd() % 3 {
                    0 => t[i] = rnd() as u8,
                    1 => t.truncate(i.max(1)),
                    _ => t.insert(i, b"\r\n:0 ;%"[rnd() % 7]),
                }
            }
            talk(&t, 1 + rnd() % 40);
        }
    }

    #[test]
    fn header_space_is_only_space_and_tab() {
        for value in ["\u{a0}1", "1\u{a0}", "\u{2003}1"] {
            let t = format!("GET / HTTP/1.1\r\nHost: x\r\nContent-Length: {value}\r\n\r\na");
            let o = talk(t.as_bytes(), usize::MAX);
            assert!(o.starts_with("HTTP/1.1 400 "), "{value:?} -> {o}");
        }
        let o = talk(b"GET / HTTP/1.1\r\nHost: x\r\nContent-Length: \t1 \t\r\n\r\na", usize::MAX);
        assert!(o.starts_with("HTTP/1.1 200 "), "{o}");
    }

    #[test]
    fn chunk_sizes_have_no_surrounding_space() {
        for size in [" 1", "1 ", "\t1", "1\t"] {
            let t = format!("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{size}\r\na\r\n0\r\n\r\n");
            let o = talk(t.as_bytes(), usize::MAX);
            assert!(o.starts_with("HTTP/1.1 400 "), "{size:?} -> {o}");
        }
    }

    /// RFC 9112, 7.1.1: space and tab may stand before the `;` of an extension, and only there.
    #[test]
    fn space_before_a_chunk_extension_is_accepted() {
        for line in ["1 ;x=y", "1\t;x", "1 \t ; x = y", "1;x=\"a\tb\""] {
            let t = format!("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{line}\r\na\r\n0 ;z\r\n\r\n");
            let o = talk(t.as_bytes(), usize::MAX);
            assert!(o.starts_with("HTTP/1.1 200 ") && o.ends_with("POST / [1]"), "{line:?} -> {o}");
        }
        for line in [" 1;x", "\t1;x", " ;x", ";x", "1\u{a0};x", "1 1;x"] {
            let t = format!("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{line}\r\na\r\n0\r\n\r\n");
            let o = talk(t.as_bytes(), usize::MAX);
            assert!(o.starts_with("HTTP/1.1 400 "), "{line:?} -> {o}");
        }
    }

    /// The line with a chunk's size is text: of the control bytes only tab may stand in it.
    #[test]
    fn a_chunk_size_line_holds_no_control_bytes() {
        for c in (0..0x20).chain([0x7f]).map(|c: u8| c as char) {
            for line in [format!("1;x{c}y"), format!("1;x{c}")] {
                let t = format!("POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{line}\r\na\r\n0\r\n\r\n");
                let o = talk(t.as_bytes(), usize::MAX);
                let want = if c == '\t' { "HTTP/1.1 200 " } else { "HTTP/1.1 400 " };
                assert!(o.starts_with(want), "{line:?} -> {o}");
            }
        }
    }

    #[test]
    fn http_10_has_no_transfer_encoding() {
        let o = talk(b"POST / HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n", usize::MAX);
        assert!(o.starts_with("HTTP/1.1 501 "), "{o}");
    }

    #[test]
    fn http_11_requires_a_host() {
        let o = talk(b"GET / HTTP/1.1\r\nConnection: close\r\n\r\n", usize::MAX);
        assert!(o.starts_with("HTTP/1.1 400 "), "{o}");
        let o = talk(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", usize::MAX);
        assert!(o.starts_with("HTTP/1.1 200 "), "{o}");
        let o = talk(b"GET / HTTP/1.0\r\nConnection: close\r\n\r\n", usize::MAX);
        assert!(o.starts_with("HTTP/1.1 200 "), "{o}");
    }

    #[test]
    fn an_error_after_head_has_its_body() {
        let o = talk(b"HEAD /a HTTP/1.1\r\nHost: x\r\n\r\nBROKEN\r\n\r\n", usize::MAX);
        let at = o.find("HTTP/1.1 400 ").unwrap_or_else(|| panic!("{o}"));
        let error = &o[at..];
        let body = error.split_once("\r\n\r\n").map(|(_, body)| body).unwrap_or("");
        assert!(body.contains("\"error\""), "{o}");
    }

    /// RFC 9112, 9.3: a `close` among the options ends the connection, whatever else is said beside it. Who reads the last word as
    /// the one that counts serves a request that its client, or a proxy in front, takes for never sent.
    #[test]
    fn close_wins_over_keep_alive_in_any_order() {
        let next = "GET /next HTTP/1.1\r\nHost: x\r\n\r\n";
        for version in ["HTTP/1.1", "HTTP/1.0"] {
            for said in [
                "Connection: close, keep-alive",
                "Connection: keep-alive, close",
                "Connection: close\r\nConnection: keep-alive",
                "Connection: keep-alive\r\nConnection: close",
                "Connection: Close ,\tx, KEEP-ALIVE",
                "Connection: close\r\nX: y\r\nConnection: upgrade\r\nConnection: keep-alive, keep-alive",
            ] {
                let o = talk(format!("GET /first {version}\r\nHost: x\r\n{said}\r\n\r\n{next}").as_bytes(), usize::MAX);
                assert!(o.contains("GET /first") && !o.contains("GET /next"), "{version}, {said}: the connection was kept: {o}");
                assert!(o.contains("Connection: close\r\n") && !o.contains("Connection: keep-alive"), "{version}, {said}: {o}");
            }
            // The control: without `close` the same second request is served.
            let o = talk(format!("GET /first {version}\r\nHost: x\r\nConnection: keep-alive, x\r\n\r\n{next}").as_bytes(), usize::MAX);
            assert!(o.contains("GET /first") && o.contains("GET /next"), "{version}: {o}");
        }
    }

    #[test]
    fn expect_100_continue_not_sent_twice_with_full_head_or_empty_body() {
        let prefix = "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\nX-Pad: ";
        let suffix = "\r\n\r\n";
        let pad = "a".repeat((16 << 10) - prefix.len() - suffix.len());
        let full_head = format!("{prefix}{pad}{suffix}hello");
        assert_eq!(prefix.len() + pad.len() + suffix.len(), 16 << 10);
        let o = talk(full_head.as_bytes(), usize::MAX);
        assert!(!o.contains("100 Continue"), "spurious 100 Continue on 16 KiB head: {}", &o[..o.len().min(120)]);
        assert!(o.starts_with("HTTP/1.1 200 OK\r\n") && o.ends_with("POST /api/console/login [5]"), "{o}");

        let empty = b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 0\r\n\r\n";
        let o = talk(empty, usize::MAX);
        assert!(!o.contains("100 Continue"), "spurious 100 Continue on empty body: {o}");
        assert!(o.starts_with("HTTP/1.1 200 OK\r\n") && o.ends_with("POST /api/console/login [0]"), "{o}");
    }
}

#[cfg(kani)]
mod proofs {
    use super::*;
    /// A head has ended exactly if it has an empty line, and there is where the first one begins, however much was looked at before.
    #[kani::proof]
    #[kani::unwind(26)]
    fn a_head_ends_at_its_first_empty_line() {
        let b: [u8; 24] = kani::any();
        let (n, seen): (usize, usize) = (kani::any(), kani::any());
        kani::assume(n <= b.len() && seen <= n);
        let b = &b[..n];
        let end = (0..n.saturating_sub(3)).find(|&i| b[i..i + 4] == *b"\r\n\r\n");
        kani::assume(end.is_none_or(|e| e + 4 > seen));
        assert!(end_of_head(b, seen) == end);
        kani::cover!(end.is_some_and(|e| e + 4 == n && seen + 1 == n));
        kani::cover!(end.is_none() && n == 24);
    }
    /// A line goes up to the first CR LF. A CR or an LF alone ends none.
    #[kani::proof]
    #[kani::unwind(18)]
    fn a_line_ends_at_its_first_cr_lf() {
        let b: [u8; 16] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= b.len());
        let b = &b[..n];
        assert!(end_of_line(b) == (1..n).find(|&i| b[i - 1] == b'\r' && b[i] == b'\n').map(|i| i - 1));
        kani::cover!(end_of_line(b) == Some(14));
        kani::cover!(end_of_line(b).is_none() && n == 16);
    }
    /// A header is a name of allowed characters right before the first colon, and what follows without the spaces and tabs around it.
    /// With a control character anywhere, a CR or LF alone too, it is none.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_header_is_a_name_and_a_value() {
        let b: [u8; 10] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= b.len());
        let b = &b[..n];
        let blank = |c: u8| c == b' ' || c == b'\t';
        let odd = |c: u8| c < 0x20 && c != b'\t' || c == 0x7f;
        // RFC 9110, 5.6.2: what can be seen, without the delimiters.
        let plain = |c: u8| {
            c > b' ' && c < 0x7f && !matches!(c, b'"' | b'(' | b')' | b',' | b'/' | b':'..=b'@' | b'[' | b'\\' | b']' | b'{' | b'}')
        };
        let (i, j): (usize, usize) = (kani::any(), kani::any());
        match field(b) {
            Some((colon, from, to)) => {
                assert!(0 < colon && colon < from && from <= to && to <= n && b[colon] == b':');
                // Each byte by its place.
                kani::assume(i < n);
                assert!(!odd(b[i]));
                assert!(i >= colon || plain(b[i]));
                assert!(!(colon < i && i < from || to <= i) || blank(b[i]));
                assert!(from == to || !blank(b[from]) && !blank(b[to - 1]));
                kani::cover!(from == colon + 3 && to == from + 2 && n == to + 2);
                kani::cover!(from == to);
            }
            None => {
                // No name before a colon, or something odd: for no place can it be a colon with a good name and nothing odd around.
                kani::assume(j > 0 && j < n && b[j] == b':');
                let named = (0..j).all(|i| plain(b[i]));
                assert!(!named || (j..n).any(|i| odd(b[i])));
            }
        }
    }
    /// A length has 1 to 15 digits and nothing else.
    #[kani::proof]
    #[kani::unwind(18)]
    fn a_length_is_made_of_digits() {
        let b: [u8; 17] = kani::any();
        let n: usize = kani::any();
        kani::assume(n <= b.len());
        assert!(length(&b[..n]).is_some() == (n > 0 && n < 16 && b[..n].iter().all(|c| matches!(c, b'0'..=b'9'))));
        kani::cover!(length(&b[..n]).is_some() && n == 15);
    }
    /// It is the number that they say: each digit counts ten times the one behind it.
    #[kani::proof]
    #[kani::unwind(7)]
    fn a_length_is_the_number_of_its_digits() {
        let b: [u8; 5] = kani::any();
        if let Some(l) = length(&b) {
            let d = |i: usize| (b[i] - b'0') as usize;
            assert!(l == d(0) * 10000 + d(1) * 1000 + d(2) * 100 + d(3) * 10 + d(4));
            kani::cover!(l == 65535);
        }
    }
}
