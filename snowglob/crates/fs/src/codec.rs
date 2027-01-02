//! Serialized form. Integers are LEB128 varints.
//!
//! * Metadata ("pages" form): header, inodes in ascending order, references. Page contents are
//!   represented by ids from a [`PageSink`]. With a base only changed inodes, changed directory
//!   entries and changed pages are written.
//! * Image (`encode`/`decode`): the distinct pages, then the metadata with ids counting them. It is
//!   framed in checksummed chunks, so corruption is found before anything is interpreted.
//!
//! Decoding trusts nothing: every count is paid for by input bytes before memory is reserved for it.
use crate::dir::Dir;
use crate::*;
use std::io::{self, Read, Write};

/// Receives page contents during serialization; the returned id is stored in their place.
pub trait PageSink {
    fn page(&mut self, f: &Frame) -> u64;
}
/// Resolves ids handed out by a [`PageSink`]. `None` means unknown and fails the decode.
pub trait PageSource {
    fn page(&mut self, id: u64) -> Option<Frame>;
}

pub fn fold(a: u64, b: u64) -> u64 {
    let p = a as u128 * b as u128;
    p as u64 ^ (p >> 64) as u64
}
/// Fast non-cryptographic hash. Callers that deduplicate compare the bytes as well.
pub fn hash(data: &[u8]) -> u64 {
    const S: [u64; 4] = [0xA076_1D64_78BD_642F, 0xE703_7ED1_A0B4_28DB, 0x8EBC_6AF0_9C88_C6E3, 0x5899_65CC_7537_4CC3];
    let mut h = S;
    let word = |b: &[u8]| {
        let mut w = [0; 8];
        w[..b.len()].copy_from_slice(b);
        u64::from_le_bytes(w)
    };
    let (chunks, remainder) = data.as_chunks::<64>();
    for c in chunks {
        for i in 0..4 {
            let (a, b) = (word(&c[16 * i..16 * i + 8]), word(&c[16 * i + 8..16 * i + 16]));
            h[i] = fold(a ^ h[i], b ^ S[(i + 1) & 3]);
        }
    }
    let mut r = h.iter().fold(data.len() as u64, |r, &x| fold(r ^ x, S[0]));
    for c in remainder.chunks(8) {
        r = fold(r ^ word(c), S[1]);
    }
    fold(r, S[2])
}
/// `hash` of a page of zeroes, to avoid a scan of every other page.
pub const ZERO_PAGE: u64 = 0x1f3f_ec06_981b_5315;

use snowglob_seal::varint::{byte, get, get32, put, take, unzigzag, zigzag};

// ---- page maps ----

/// Append `map` to `out`, page contents going through `sink` (one call per page written). With
/// `base`, an ancestor that shares its frozen layer, only differences are written.
pub fn encode_page_map(map: &PageMap, base: Option<&PageMap>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
    let mut idx = Vec::new();
    let delta = base.and_then(|b| map.diff(b));
    out.push(delta.is_some() as u8);
    match delta {
        Some(d) => idx = d,
        None => map.for_each(0..MAX_PAGES, |i, _| idx.push(i)),
    }
    // Runs of consecutive pages that are all present or all absent.
    let runs = || idx.chunk_by(|a, b| *b == a + 1 && map.get(*a).is_some() == map.get(*b).is_some());
    put(out, runs().count() as u64);
    let (mut at, mut last) = (0, 0u64);
    for r in runs() {
        let present = map.get(r[0]).is_some();
        put(out, r[0] - at);
        put(out, (r.len() as u64) << 1 | present as u64);
        at = r[0] + r.len() as u64;
        if present {
            for f in r.iter().filter_map(|&i| map.get(i)) {
                let id = sink.page(f);
                put(out, zigzag(id.wrapping_sub(last) as i64));
                last = id.wrapping_add(1);
            }
        }
    }
}
/// Inverse of [`encode_page_map`]; advances `inp` past the map.
pub fn decode_page_map(base: Option<&PageMap>, inp: &mut &[u8], src: &mut dyn PageSource) -> Option<PageMap> {
    let mut m = match byte(inp)? {
        0 => PageMap::new(),
        1 => base?.clone(),
        _ => return None,
    };
    let (mut at, mut last) = (0u64, 0u64);
    for _ in 0..get(inp)? {
        at = at.checked_add(get(inp)?)?;
        let n = get(inp)?;
        let end = at.checked_add(n >> 1).filter(|&e| e <= MAX_PAGES && e > at)?;
        if n & 1 == 0 {
            m.remove_range(at..end);
        } else {
            for i in at..end {
                let id = last.wrapping_add(unzigzag(get(inp)?) as u64);
                m.insert(i, src.page(id)?);
                last = id.wrapping_add(1);
            }
        }
        at = end;
    }
    Some(m)
}

// ---- metadata ----

/// 2: even inode numbers are files in memory.
const VERSION: u8 = 2;
const GONE: u8 = 0;

fn put_inode(i: &Inode, old: Option<&Inode>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
    let s = &i.stat;
    out.push(s.kind as u8);
    for v in [s.mode as u64, s.nlink as u64, s.uid as u64, s.gid as u64, s.rdev, s.size, s.pages, i.parent] {
        put(out, v);
    }
    out.extend_from_slice(&i.key.to_le_bytes());
    // Usually all equal, hence differences.
    put(out, zigzag(s.mtime));
    put(out, zigzag(s.ctime.wrapping_sub(s.mtime)));
    put(out, zigzag(s.atime.wrapping_sub(s.mtime)));
    match &i.body {
        Body::File(m) => encode_page_map(m, old.and_then(Inode::file), out, sink),
        Body::Link(t) => {
            put(out, t.len() as u64);
            out.extend_from_slice(t);
        }
        Body::Dir(d) => {
            let empty = Dir::default();
            let old = old.and_then(|o| o.dir().ok());
            out.push(old.is_some() as u8);
            let (new, gone) = d.diff(old.unwrap_or(&empty));
            put(out, gone.len() as u64);
            gone.iter().for_each(|k| out.extend_from_slice(&k.to_le_bytes()));
            put(out, new.len() as u64);
            for e in new {
                put(out, e.ino);
                out.extend_from_slice(&[e.kind as u8, e.name.len() as u8]);
                out.extend_from_slice(e.name);
            }
        }
        Body::Special => {}
    }
}
fn get_inode(ino: Ino, kind: Kind, old: Option<&Inode>, inp: &mut &[u8], src: &mut dyn PageSource) -> Option<Inode> {
    let stat = Stat {
        ino,
        kind,
        mode: get32(inp).filter(|m| m & !0o7777 == 0)?,
        nlink: get32(inp)?,
        uid: get32(inp)?,
        gid: get32(inp)?,
        rdev: get(inp)?,
        size: get(inp).filter(|&s| s <= MAX_SIZE)?,
        pages: get(inp).filter(|&p| p <= MAX_PAGES)?,
        atime: 0,
        mtime: 0,
        ctime: 0,
    };
    let parent = get(inp)?;
    let key = u64::from_le_bytes(take(inp, 8)?.try_into().ok()?);
    let mtime = unzigzag(get(inp)?);
    let ctime = mtime.wrapping_add(unzigzag(get(inp)?));
    let atime = mtime.wrapping_add(unzigzag(get(inp)?));
    let stat = Stat { atime, mtime, ctime, ..stat };
    let body = match kind {
        Kind::File => Body::File(decode_page_map(old.and_then(Inode::file), inp, src)?),
        Kind::Symlink => {
            let n = get(inp).filter(|&n| n > 0 && n <= PATH_MAX as u64 && n == stat.size)?;
            Body::Link(take(inp, n).filter(|t| !t.contains(&0))?.into())
        }
        Kind::Dir => {
            let mut d = match byte(inp)? {
                0 => Dir::default(),
                1 => old?.dir().ok()?.clone(),
                _ => return None,
            };
            for _ in 0..get(inp)? {
                let k = u64::from_le_bytes(take(inp, 8)?.try_into().ok()?);
                let name = d.by_key(k)?.name.to_vec();
                d.remove(&name)?;
            }
            for _ in 0..get(inp)? {
                let ino = get(inp)?;
                let kind = Kind::from_dt(byte(inp)?)?;
                let n = byte(inp)?;
                let name = take(inp, n as u64)?;
                if name.is_empty() || name == b"." || name == b".." || name.iter().any(|&b| b == 0 || b == b'/') {
                    return None;
                }
                d.insert(name, ino, kind).ok()?;
            }
            Body::Dir(d)
        }
        _ => Body::Special,
    };
    Some(Inode { stat, parent, key, held: weight(&body), body })
}

impl Fs {
    /// Append this filesystem to `out`, page contents going through `sink` (one call per page
    /// reference written). If `base` is the frozen template that `self` was cloned from, or any
    /// other clone of it, only differences are written; otherwise everything is.
    pub fn encode_pages(&self, base: Option<&Fs>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
        let base = base.filter(|b| self.base.is_some() && self.same_base(b));
        out.extend_from_slice(&[VERSION, base.is_some() as u8]);
        out.extend_from_slice(&base.map_or(0, Fs::tag).to_le_bytes());
        put(out, self.next);
        put(out, zigzag(self.now));
        put(out, self.limits.bytes);
        put(out, self.limits.inodes);
        let changed: Vec<(Ino, Option<&Inode>, Option<&Inode>)> = match base {
            None => self.inodes().into_iter().map(|i| (i.stat.ino, Some(i), None)).collect(),
            Some(b) => {
                let all = self.delta.diff(&b.delta).into_iter().map(|i| (i, self.inode(i), b.inode(i)));
                all.filter(|(_, new, old)| new.map(std::ptr::from_ref) != old.map(std::ptr::from_ref)).collect()
            }
        };
        put(out, changed.len() as u64);
        let mut at = 0;
        for (ino, new, old) in changed {
            put(out, ino - at);
            at = ino;
            match new {
                None => out.push(GONE),
                Some(i) => put_inode(i, old, out, sink),
            }
        }
        let mut refs = Vec::new();
        self.refs.for_each(&mut |k, n| {
            if *n > 0 {
                refs.push((k, *n))
            }
        });
        put(out, refs.len() as u64);
        for (k, n) in refs {
            put(out, k);
            put(out, n as u64);
        }
    }

    /// Inverse of [`Fs::encode_pages`]. `None` for corrupt input or if `base` is not the template
    /// used for encoding (compared by metadata, not page contents); a template that was itself
    /// encoded and decoded still counts. Without a base the result is frozen.
    pub fn decode_pages(base: Option<&Fs>, inp: &[u8], src: &mut dyn PageSource) -> Option<Fs> {
        let inp = &mut &*inp;
        if byte(inp)? != VERSION {
            return None;
        }
        let delta = match byte(inp)? {
            0 => false,
            1 => true,
            _ => return None,
        };
        let tag = u64::from_le_bytes(take(inp, 8)?.try_into().ok()?);
        let base = if delta { Some(base.filter(|b| b.tag() == tag)?) } else { None };
        let mut fs = base.cloned().unwrap_or_else(|| Fs {
            base: None,
            delta: Radix::default(),
            refs: Radix::default(),
            children: Radix::default(),
            next: 0,
            now: 0,
            limits: Limits::default(),
            usage: Usage::default(),
            memory: u64::MAX,
            epoch: 0,
            moved: Default::default(),
            unread: Default::default(),
        });
        fs.next = get(inp).filter(|&n| n <= i64::MAX as u64)?;
        fs.now = unzigzag(get(inp)?);
        fs.limits = Limits { bytes: get(inp)?, inodes: get(inp)? };
        let (mut ino, mut all, mut changed) = (0u64, Vec::new(), Vec::new());
        for n in 0..get(inp)? {
            let gap = get(inp)?;
            ino = ino.checked_add(gap).filter(|&i| (gap > 0 || n == 0) && i > 0)?;
            let kind = byte(inp)?;
            // The base may be the later of two snapshots, so inodes beyond `next` can be gone.
            if kind != GONE && ino >= fs.next {
                return None;
            }
            if let Some(b) = base {
                let old = b.inode(ino);
                let new = if kind == GONE {
                    old?;
                    None
                } else {
                    Some(get_inode(ino, Kind::from_dt(kind)?, old, inp, src)?)
                };
                // Accounts move by the difference, so the cost stays proportional to the change.
                let (was, is) = (old.map_or((0, 0), charge), new.as_ref().map_or((0, 0), charge));
                fs.charge(ino, is.0, was.0);
                fs.usage.inodes = fs.usage.inodes.saturating_add(is.1).saturating_sub(was.1);
                // So do the counts of children, which the base brought along.
                if let Some(o) = old {
                    fs.unpin_parent(ino, o.parent);
                }
                if let Some(n) = &new {
                    fs.pin_parent(ino, n.parent);
                }
                match new {
                    Some(i) => {
                        fs.delta.insert(ino, Slot::Live(Arc::new(i)));
                    }
                    None if fs.base.as_ref().is_some_and(|b| b.get(ino).is_some()) => {
                        fs.delta.insert(ino, Slot::Gone);
                    }
                    None => {
                        fs.delta.remove(ino);
                    }
                }
                changed.push(ino);
            } else {
                let mut i = get_inode(ino, Kind::from_dt(kind)?, None, inp, src)?;
                if let Body::File(m) = &mut i.body {
                    *m = m.freeze();
                }
                let c = charge(&i);
                fs.charge(ino, c.0, 0);
                fs.usage.inodes = fs.usage.inodes.saturating_add(c.1);
                all.push(i);
            }
        }
        if base.is_none() {
            check(&all)?;
            fs.base = Some(Arc::new(Base::new(all)));
            fs.rebuild_children();
        } else {
            fs.check_delta(&changed, base?)?;
        }
        fs.refs = Radix::default();
        for _ in 0..get(inp)? {
            let (ino, n) = (get(inp)?, get32(inp)?);
            fs.inode(ino).filter(|_| n > 0)?;
            fs.refs.insert(ino, n);
        }
        inp.is_empty().then_some(fs)
    }
    fn tag(&self) -> u64 {
        let mut t = self.base.as_ref().map_or(0, |b| b.tag);
        self.delta.for_each(&mut |k, s| {
            t = match s {
                Slot::Gone => fold(t ^ k, 3),
                Slot::Live(i) => mix(t, i),
            }
        });
        t
    }
    /// Local consistency of what a delta touched. Entries point at live inodes of the right kind
    /// and directories know their parent. The rest of the crate copes with anything beyond that.
    fn check_delta(&self, changed: &[Ino], base: &Fs) -> Option<()> {
        for &ino in changed {
            let Some(i) = self.inode(ino) else { continue };
            let Ok(d) = i.dir() else { continue };
            let old = base.inode(ino).and_then(|o| o.dir().ok().cloned()).unwrap_or_default();
            for e in d.diff(&old).0 {
                let t = self.inode(e.ino).filter(|t| t.stat.kind == e.kind)?;
                if e.ino == ROOT || (e.kind == Kind::Dir && (t.parent, t.key) != (ino, e.key)) {
                    return None;
                }
            }
        }
        let root = self.inode(ROOT)?;
        (root.dir().is_ok() && root.parent == ROOT && root.stat.nlink > 0).then_some(())
    }

    // ---- images ----

    /// Self-contained image; equal filesystems give equal bytes. Freeze first to store identical
    /// pages once. The caller must have declared the machine at rest; otherwise `may_copy` refuses the read.
    pub fn encode(&self, w: &mut dyn Write) -> io::Result<()> {
        snowglob_flake::may_copy();
        #[derive(Default)]
        struct Collect {
            ids: HashMap<u32, u64>,
            pages: Vec<Frame>,
        }
        impl PageSink for Collect {
            fn page(&mut self, f: &Frame) -> u64 {
                *self.ids.entry(f.index()).or_insert_with(|| {
                    self.pages.push(f.clone());
                    self.pages.len() as u64 - 1
                })
            }
        }
        let (mut c, mut meta) = (Collect::default(), Vec::new());
        self.encode_pages(None, &mut meta, &mut c);
        w.write_all(MAGIC)?;
        let mut out = Chunks { w, buf: Vec::with_capacity(CHUNK) };
        for f in &c.pages {
            // Trailing zeroes are implied; most of the last page of a file is slack.
            // SAFETY: `may_copy` above refuses a machine whose guests may write these pages.
            let b = unsafe { f.read() }.map_err(io::Error::other)?;
            let n = b.as_chunks::<8>().0.iter().rposition(|c| *c != [0; 8]).map_or(0, |i| 8 * i + 8);
            out.record(PAGE_REC, &b[..n])?;
        }
        for m in meta.chunks(CHUNK - 8) {
            out.record(META_REC, m)?;
        }
        out.record(END_REC, &[])?;
        out.flush()
    }

    /// Read an image written by [`Fs::encode`]. The result is frozen, ready to use as a template.
    pub fn decode(r: &mut dyn Read) -> io::Result<Fs> {
        let bad = || io::Error::new(io::ErrorKind::InvalidData, "corrupt filesystem image");
        let mut magic = [0; 8];
        r.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(bad());
        }
        let (mut pages, mut meta, mut buf) = (Pages(Vec::new()), Vec::new(), Vec::new());
        'stream: loop {
            let mut head = [0; 12];
            r.read_exact(&mut head)?;
            let len = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
            if len > CHUNK {
                return Err(bad());
            }
            buf.resize(len, 0);
            r.read_exact(&mut buf)?;
            if hash(&buf).to_le_bytes() != head[4..] {
                return Err(bad());
            }
            let mut c = &buf[..];
            while !c.is_empty() {
                let h = take(&mut c, 4).and_then(|h| h.try_into().ok()).map(u32::from_le_bytes).ok_or_else(bad)?;
                let data = take(&mut c, (h >> 8) as u64).ok_or_else(bad)?;
                match h as u8 {
                    PAGE_REC if data.len() <= PAGE_SIZE => pages.0.push(Frame::from_slice(data)),
                    META_REC => meta.extend_from_slice(data),
                    END_REC if c.is_empty() => break 'stream,
                    _ => return Err(bad()),
                }
            }
        }
        Fs::decode_pages(None, &meta, &mut pages).ok_or_else(bad)
    }
}
/// Pages and inode units an inode uses.
fn charge(i: &Inode) -> (u64, u64) {
    let links = if i.stat.kind == Kind::Dir { 1 } else { i.stat.nlink.max(1) as u64 };
    (i.stat.pages, links)
}
struct Pages(Vec<Frame>);
impl PageSource for Pages {
    fn page(&mut self, id: u64) -> Option<Frame> {
        self.0.get(usize::try_from(id).ok()?).cloned()
    }
}

/// Full consistency check: the directories form one tree under the root, entries match their
/// targets and link counts are exact.
fn check(all: &[Inode]) -> Option<()> {
    let pos = |ino: Ino| all.binary_search_by_key(&ino, |i| i.stat.ino).ok();
    let mut links = vec![0u32; all.len()];
    let mut subdirs = vec![0u32; all.len()];
    for (p, i) in all.iter().enumerate() {
        let Ok(d) = i.dir() else { continue };
        if d.len() > 0 && i.stat.nlink == 0 {
            return None;
        }
        for e in d.iter_from(0) {
            let t = pos(e.ino)?;
            let c = &all[t];
            links[t] = links[t].checked_add(1)?;
            if c.stat.kind != e.kind || e.ino == ROOT {
                return None;
            }
            if e.kind == Kind::Dir {
                subdirs[p] += 1;
                if (c.parent, c.key) != (i.stat.ino, e.key) || links[t] > 1 {
                    return None;
                }
            }
        }
    }
    let root = pos(ROOT)?;
    if all[root].dir().is_err() || all[root].parent != ROOT || all[root].stat.nlink == 0 {
        return None;
    }
    // 1 = on the current path, 2 = known to reach the root.
    let mut state = vec![0u8; all.len()];
    state[root] = 2;
    // Trees of their own: see `new_root`.
    let own = |p: usize| links[p] == 0 && all[p].parent == all[p].stat.ino && all[p].dir().is_ok();
    (0..all.len()).filter(|&p| own(p)).for_each(|p| state[p] = 2);
    for (p, i) in all.iter().enumerate() {
        let n = i.stat.nlink;
        if i.dir().is_err() {
            if n != links[p] {
                return None;
            }
            continue;
        }
        if n == 0 && links[p] == 0 {
            continue;
        }
        if n != subdirs[p].checked_add(2)? || (p != root && links[p] != 1 && !own(p)) {
            return None;
        }
        let mut path = Vec::new();
        let mut at = p;
        while state[at] == 0 {
            state[at] = 1;
            path.push(at);
            at = pos(all[at].parent)?;
        }
        if state[at] == 1 {
            return None;
        }
        path.into_iter().for_each(|q| state[q] = 2);
    }
    Some(())
}

const MAGIC: &[u8; 8] = b"MOTEFS\x00\x01";
const CHUNK: usize = 1 << 20;
const END_REC: u8 = 0;
const PAGE_REC: u8 = 1;
const META_REC: u8 = 2;

/// Writes `len u32, hash u64, payload` chunks; a payload is whole records of `kind u8, len u24,
/// data`, so the reader never has to join pieces.
struct Chunks<'a> {
    w: &'a mut dyn Write,
    buf: Vec<u8>,
}
impl Chunks<'_> {
    fn record(&mut self, kind: u8, data: &[u8]) -> io::Result<()> {
        if self.buf.len() + 4 + data.len() > CHUNK {
            self.flush()?;
        }
        self.buf.extend_from_slice(&((data.len() as u32) << 8 | kind as u32).to_le_bytes());
        self.buf.extend_from_slice(data);
        Ok(())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.w.write_all(&(self.buf.len() as u32).to_le_bytes())?;
        self.w.write_all(&hash(&self.buf).to_le_bytes())?;
        self.w.write_all(&self.buf)?;
        self.buf.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_page_hash() {
        assert_eq!(hash(&[0; PAGE_SIZE]), ZERO_PAGE, "{:#x}", hash(&[0; PAGE_SIZE]));
    }
}
