//! The server's side of the image helper: what it asks for, what it takes back, and what of it
//! counts.
//!
//! The helper writes archives made by strangers into a filesystem. Its answer is treated as if a
//! stranger had written it: every length, number, name and digest is checked here, and the
//! filesystem is rebuilt from the answer only through the structural check that `snowglob_fs` makes on
//! a serialized filesystem (one tree, entries match their targets, link counts exact).
//!
//! The control of the tests that guard this wall is `SNOWGLOB_OCI_NOCHECK=1`: it takes the checks away,
//! and each test then has to find the wrong data that no check let through. Only a build with the
//! feature `hostile` hears it (`snowglob_flake::switch`): the product has no such switch.
use crate::error::{Error, Result};
use crate::reference::{Digest, Reference};
use crate::wire::{self, In, Out};
use crate::{Image, ImageConfig, PullRequest};
use snowglob_flake::{cold, Frame, PAGE_SIZE};
use snowglob_fs::Fs;
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::fs::{FileExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

const REQUEST: &[u8; 8] = b"sglob-q1";
const ANSWER: &[u8; 8] = b"sglob-a1";
/// The certificates a request may carry: a system's store holds about 150, each about 1.5 KiB.
const MOST_ROOTS: usize = 4096;
const MOST_ROOT: usize = 16 << 10;
/// Linux lets one variable of an environment be no longer.
const MOST_PROXY: usize = 128 << 10;
// The flags of x86_64, the only target (crates/flurry); other processors give them other numbers.
#[cfg(not(target_arch = "x86_64"))]
compile_error!("O_NOFOLLOW, O_NONBLOCK and O_TMPFILE below are the numbers of x86_64");
const O_NOFOLLOW: i32 = 0o400000;
const O_NONBLOCK: i32 = 0o4000;
/// A file without a name, in the directory that is opened (`__O_TMPFILE | O_DIRECTORY`).
const O_TMPFILE: i32 = 0o20200000;
/// Longest page file that a pull of the given bounds may leave.
pub fn most_bytes(b: &Bounds) -> u64 {
    b.max_unpacked_bytes.saturating_add(PAGE_SIZE as u64)
}

/// The control of the tests: without these checks the same answer gives wrong data. Shut in the
/// product: only builds with the feature `hostile` listen (`tests/switch.rs`).
fn checking() -> bool {
    snowglob_flake::switch("SNOWGLOB_OCI_NOCHECK").map_or(true, |v| v != "1")
}

/// One image to fetch, in a process of its own.
#[derive(Clone)]
pub struct Job {
    pub req: PullRequest,
    /// Where the page file goes: a directory the server made and may write in.
    pub unpack: PathBuf,
    /// The file's name, 32 hex digits. The server made it and accepts no other.
    pub nonce: String,
}

impl Job {
    pub fn new(req: PullRequest, unpack: PathBuf, nonce: String) -> Job {
        Job { req, unpack, nonce }
    }

    pub fn encode(&self) -> Vec<u8> {
        let r = &self.req;
        let mut o = Out::new();
        o.bytes(REQUEST);
        o.u32(4);
        o.text(&r.image);
        match &r.auth {
            crate::Auth::Anonymous => o.u8(0),
            crate::Auth::Basic { username, password } => {
                o.u8(1);
                o.text(username);
                o.text(password);
            }
            crate::Auth::Bearer(t) => {
                o.u8(2);
                o.text(t);
            }
        }
        let n = &r.net;
        o.u8(u8::from(n.allow_private) | u8::from(n.proxy_guards) << 1 | u8::from(n.plain_http) << 2);
        match &n.registries {
            Some(l) => {
                o.bool(true);
                o.u32(l.len() as u32);
                l.iter().for_each(|s| o.text(s));
            }
            None => o.bool(false),
        }
        o.opt_text(n.docker_mirror.as_deref());
        o.u32(n.private_origins.len() as u32);
        n.private_origins.iter().for_each(|s| o.text(s));
        match &n.roots {
            Some(l) => {
                o.bool(true);
                o.u32(l.len() as u32);
                l.iter().for_each(|c| o.bytes(c));
            }
            None => o.bool(false),
        }
        o.bool(n.proxy.is_some());
        if let Some(p) = &n.proxy {
            o.opt_text(p.url.as_deref());
            o.opt_text(p.except.as_deref());
        }
        o.text(&r.platform);
        o.u64(r.max_bytes);
        o.u64(r.max_unpacked_bytes);
        o.u64(r.max_entries);
        o.u32(r.parallel as u32);
        o.u64(r.timeout.map_or(0, |t| t.as_millis().min(u64::MAX as u128) as u64));
        o.opt_text(r.cache_dir.as_deref().and_then(|p| p.to_str()));
        o.opt_text(r.images.as_deref().and_then(|p| p.to_str()));
        o.text(&self.unpack.to_string_lossy());
        o.text(&self.nonce);
        o.done()
    }

    pub fn decode(b: &[u8]) -> Result<Job> {
        let mut i = In::new(b);
        if i.bytes(8)? != REQUEST {
            return Err(Error::Protocol("the request for an image is not of the expected kind".into()));
        }
        match i.u32()? {
            4 => {}
            v => return Err(Error::Protocol(format!("the request for an image is of version {v}"))),
        }
        let image = i.text(wire::MAX_TEXT)?;
        let auth = match i.u8()? {
            0 => crate::Auth::Anonymous,
            1 => crate::Auth::Basic { username: i.text(wire::MAX_TEXT)?, password: i.text(wire::MAX_TEXT)? },
            2 => crate::Auth::Bearer(i.text(wire::MAX_TEXT)?),
            n => return Err(Error::Protocol(format!("a login of kind {n} was asked for"))),
        };
        let f = i.u8()?;
        if f & !0b111 != 0 {
            return Err(Error::Protocol(format!("network flags {f}")));
        }
        let registries = match i.bool()? {
            true => {
                let n = i.u32()? as usize;
                if n > 64 {
                    return Err(Error::Protocol(format!("{n} registries on the allowlist")));
                }
                Some((0..n).map(|_| i.text(wire::MAX_TEXT)).collect::<Result<Vec<_>>>()?)
            }
            false => None,
        };
        let docker_mirror = i.opt_text(wire::MAX_TEXT)?;
        let n = i.u32()? as usize;
        if n > 64 {
            return Err(Error::Protocol(format!("{n} registries that may be private")));
        }
        let private_origins = (0..n).map(|_| i.text(wire::MAX_TEXT)).collect::<Result<Vec<_>>>()?;
        let roots = match i.bool()? {
            true => {
                let n = i.u32()? as usize;
                if n > MOST_ROOTS {
                    return Err(Error::Protocol(format!("{n} certificates to trust")));
                }
                Some(std::sync::Arc::new((0..n).map(|_| i.bytes(MOST_ROOT).map(<[u8]>::to_vec)).collect::<Result<Vec<_>>>()?))
            }
            false => None,
        };
        let proxy = match i.bool()? {
            true => Some(crate::ProxySettings { url: i.opt_text(MOST_PROXY)?, except: i.opt_text(MOST_PROXY)? }),
            false => None,
        };
        let platform = i.text(wire::MAX_TEXT)?;
        let (max_bytes, max_unpacked_bytes, max_entries) = (i.u64()?, i.u64()?, i.u64()?);
        let parallel = i.u32()? as usize;
        let timeout = match i.u64()? {
            0 => None,
            ms => Some(std::time::Duration::from_millis(ms)),
        };
        let cache_dir = i.opt_text(wire::MAX_TEXT)?.map(PathBuf::from);
        let images = i.opt_text(wire::MAX_TEXT)?.map(PathBuf::from);
        let unpack = PathBuf::from(i.text(wire::MAX_TEXT)?);
        let nonce = i.text(64)?;
        i.done()?;
        if nonce.len() != 32 || !nonce.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err(Error::Protocol("a file name that is not 32 hex digits was asked for".into()));
        }
        let mut req = PullRequest::new(image);
        req.auth = auth;
        req.net.allow_private = f & 1 != 0;
        req.net.proxy_guards = f & 2 != 0;
        req.net.plain_http = f & 4 != 0;
        req.net.registries = registries;
        req.net.docker_mirror = docker_mirror;
        req.net.private_origins = private_origins;
        req.net.roots = roots;
        req.net.proxy = proxy;
        req.platform = platform;
        req.max_bytes = max_bytes;
        req.max_unpacked_bytes = max_unpacked_bytes;
        req.max_entries = max_entries;
        req.parallel = parallel.max(1);
        req.timeout = timeout;
        req.cache_dir = cache_dir;
        req.images = images;
        Ok(Job { req, unpack, nonce })
    }
}

/// Where one page of the image is in the page file, and what is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Place {
    pub at: u64,
    pub sum: u64,
}

/// What the helper says about the image it unpacked: its own words, none of which counts yet.
#[derive(Clone)]
pub struct Answer {
    /// The page file's name; it must be the one that was asked for.
    pub name: String,
    pub reference: String,
    pub digest: String,
    pub ref_digest: String,
    /// Digest of `config`, so that the config of one image and a filesystem of another are refused.
    pub config_digest: String,
    pub compressed_bytes: u64,
    pub ignored_xattrs: u64,
    pub config: Vec<u8>,
    /// One place per page number, in the order that `meta` refers to them.
    pub pages: Vec<Place>,
    /// A filesystem written by `Fs::encode_pages`, whose page contents are in the page file.
    pub meta: Vec<u8>,
}

pub enum Reply {
    Image(Answer),
    Failed(Error),
}

impl Answer {
    pub fn encode(&self) -> Vec<u8> {
        let mut o = Out::new();
        o.bytes(ANSWER);
        o.u8(0);
        o.text(&self.name);
        o.text(&self.reference);
        o.text(&self.digest);
        o.text(&self.ref_digest);
        o.text(&self.config_digest);
        o.u64(self.compressed_bytes);
        o.u64(self.ignored_xattrs);
        o.bytes(&self.config);
        o.u32(self.pages.len() as u32);
        for p in &self.pages {
            o.u64(p.at);
            o.u64(p.sum);
        }
        o.bytes(&self.meta);
        o.done()
    }

    /// Reads an answer whose message has already been bounded by [`read_reply`].
    fn decode(i: &mut In<'_>) -> Result<Answer> {
        let mut a = Answer {
            name: i.text(wire::MAX_TEXT)?,
            reference: i.text(wire::MAX_TEXT)?,
            digest: i.text(wire::MAX_TEXT)?,
            ref_digest: i.text(wire::MAX_TEXT)?,
            config_digest: i.text(wire::MAX_TEXT)?,
            compressed_bytes: i.u64()?,
            ignored_xattrs: i.u64()?,
            config: i.bytes(crate::MAX_CONFIG as usize)?.to_vec(),
            pages: Vec::new(),
            meta: Vec::new(),
        };
        let n = i.u32()? as usize;
        // Sixteen bytes each, and no more of them than the message still has room for.
        if n > i.rest().len() / 16 + 1 {
            return Err(Error::Protocol(format!("the image helper claims {n} pages of an image")));
        }
        a.pages = (0..n).map(|_| Ok(Place { at: i.u64()?, sum: i.u64()? })).collect::<Result<Vec<_>>>()?;
        let left = i.rest().len();
        a.meta = i.bytes(left)?.to_vec();
        i.done()?;
        Ok(a)
    }
}

/// A request with its length in front, as it goes over the link.
pub fn write_job(job: &Job, to: &mut impl Write) -> std::io::Result<()> {
    let body = job.encode();
    to.write_all(&(body.len() as u64).to_le_bytes())?;
    to.write_all(&body)?;
    to.flush()
}

/// An answer with its length in front, as it goes over the link.
pub fn write_reply(reply: &Reply, to: &mut impl Write) -> std::io::Result<()> {
    let body = match reply {
        Reply::Image(a) => a.encode(),
        Reply::Failed(e) => {
            let mut o = Out::new();
            o.bytes(ANSWER);
            o.u8(1);
            encode_error(e, &mut o);
            o.done()
        }
    };
    to.write_all(&(body.len() as u64).to_le_bytes())?;
    to.write_all(&body)
}

/// Most bytes an answer may hold, for the filesystem it describes.
fn answer_cap(max_entries: u64) -> usize {
    let meta = max_entries.saturating_mul(512).saturating_add(1 << 20).min(1 << 30);
    meta.saturating_add(crate::MAX_CONFIG).saturating_add(1 << 20) as usize
}

pub fn read_reply(from: &mut impl Read, max_entries: u64) -> Result<Reply> {
    let cut = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::UnexpectedEof => Error::Protocol("the image helper cut its answer short".into()),
        _ => Error::Io(format!("cannot read what the image helper answers: {e}")),
    };
    let mut len = [0u8; 8];
    from.read_exact(&mut len).map_err(cut)?;
    let len = u64::from_le_bytes(len);
    let cap = answer_cap(max_entries);
    if len > cap as u64 {
        return Err(Error::Limit(format!("the image helper answers {len} bytes; at most {cap} may come")));
    }
    let mut b = vec![0u8; len as usize];
    from.read_exact(&mut b).map_err(cut)?;
    let mut i = In::new(&b);
    if i.bytes(8)? != ANSWER {
        return Err(Error::Protocol("what the image helper answered is not of the expected kind".into()));
    }
    match i.u8()? {
        0 => Ok(Reply::Image(Answer::decode(&mut i)?)),
        1 => Ok(Reply::Failed(decode_error(&mut i)?)),
        n => Err(Error::Protocol(format!("the image helper answered of kind {n}"))),
    }
}

fn encode_error(e: &Error, o: &mut Out) {
    let (tag, a, b): (u8, String, String) = match e {
        Error::InvalidReference(s) => (0, s.clone(), String::new()),
        Error::PlatformMissing { wanted, available } => (1, wanted.clone(), available.join("\x1f")),
        Error::NotFound(s) => (2, s.clone(), String::new()),
        Error::Unauthorized(s) => (3, s.clone(), String::new()),
        Error::Http { status, url } => (4, status.to_string(), url.clone()),
        Error::Transport(s) => (5, s.clone(), String::new()),
        Error::DigestMismatch { expected, actual } => (6, expected.clone(), actual.clone()),
        Error::Limit(s) => (7, s.clone(), String::new()),
        Error::Policy(s) => (8, s.clone(), String::new()),
        Error::Protocol(s) => (9, s.clone(), String::new()),
        Error::Layer(s) => (10, s.clone(), String::new()),
        Error::Unsupported(s) => (11, s.clone(), String::new()),
        Error::Fs { path, errno } => (12, path.clone(), errno.to_string()),
        Error::Io(s) => (13, s.clone(), String::new()),
    };
    o.u8(tag);
    o.text(&a);
    o.text(&b);
}

fn decode_error(i: &mut In<'_>) -> Result<Error> {
    let tag = i.u8()?;
    let a = i.text(wire::MAX_SAID)?;
    let b = i.text(wire::MAX_SAID)?;
    let num = |s: &str| s.parse::<i32>().unwrap_or(0);
    let e = match tag {
        0 => Error::InvalidReference(a),
        1 => Error::PlatformMissing { wanted: a, available: b.split('\x1f').filter(|s| !s.is_empty()).map(String::from).collect() },
        2 => Error::NotFound(a),
        3 => Error::Unauthorized(a),
        4 => Error::Http { status: a.parse().unwrap_or(0), url: b },
        5 => Error::Transport(a),
        6 => Error::DigestMismatch { expected: a, actual: b },
        7 => Error::Limit(a),
        8 => Error::Policy(a),
        9 => Error::Protocol(a),
        10 => Error::Layer(a),
        11 => Error::Unsupported(a),
        12 => Error::Fs { path: a, errno: num(&b) },
        13 => Error::Io(a),
        n => return Err(Error::Protocol(format!("the image helper failed of kind {n}"))),
    };
    Ok(e)
}

/// What the server is willing to take back, whatever the helper says.
#[derive(Clone, Debug)]
pub struct Bounds {
    pub max_bytes: u64,
    pub max_unpacked_bytes: u64,
    pub max_entries: u64,
    pub platform: String,
    /// Contents of an image up to this size are read back into memory, as a small one is today.
    pub in_memory: u64,
    /// Who the helper is, and so who must own its page file: the owner of the directory if not said.
    pub owner: Option<u32>,
    /// The digest that the pull asked for, if it named one: the image must be that one, whatever the helper says it was asked.
    pub pinned: Option<Digest>,
}

impl Bounds {
    pub fn of(req: &PullRequest, in_memory: u64) -> Bounds {
        Bounds {
            max_bytes: req.max_bytes,
            max_unpacked_bytes: req.max_unpacked_bytes,
            max_entries: req.max_entries,
            platform: req.platform.clone(),
            in_memory,
            owner: None,
            pinned: Reference::parse(&req.image).ok().and_then(|r| r.digest),
        }
    }
}

/// The pages of an image, in a file the helper wrote and the server opened.
struct Pages {
    file: File,
    places: Vec<Place>,
}

impl cold::Source for Pages {
    fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
        let Some(p) = self.places.get(key as usize) else { return false };
        match self.file.read_exact_at(to, p.at) {
            Ok(()) if wire::page_hash(to) == p.sum => true,
            Ok(()) => {
                eprintln!("snowglob: page {key} of the unpacked image is not what was written there");
                false
            }
            Err(e) => {
                eprintln!("snowglob: cannot read page {key} of the unpacked image: {e}");
                false
            }
        }
    }
}

struct Source(Vec<Frame>);

impl snowglob_fs::PageSource for Source {
    fn page(&mut self, id: u64) -> Option<Frame> {
        self.0.get(usize::try_from(id).ok()?).cloned()
    }
}

/// Turn what the helper answered into an image, or refuse it and leave nothing of it behind.
pub fn adopt(reply: Reply, b: &Bounds, dir: &Path, nonce: &str) -> Result<Image> {
    let a = match reply {
        Reply::Failed(e) => return Err(e),
        Reply::Image(a) => a,
    };
    let check = checking();
    // The name: the file is looked for under the directory the server opened, and only under the
    // name the server made. A helper that names `../x` or a file of its own chooses nothing.
    if check && (a.name.len() != 32 || a.name != nonce || !a.name.bytes().all(|c| c.is_ascii_hexdigit())) {
        return Err(Error::Protocol(format!(
            "the image helper named the file {:?} where it was given another",
            crate::reference::clip(&a.name)
        )));
    }
    let path = dir.join(&a.name);
    let file = open_page_file(&path, check)?;
    let meta = file.metadata().map_err(|e| Error::Io(format!("cannot look at {}: {e}", path.display())))?;
    // No link is followed, and only a plain file of ours, of at most what an image may have, is
    // taken. What is not a plain file is refused before it is read: a FIFO would wait for a writer
    // for ever, and a device would answer with whatever is behind it.
    let most = most_bytes(b);
    let ours = b.owner.or_else(|| std::fs::metadata(dir).map(|m| m.uid()).ok());
    if check && (!meta.is_file() || Some(meta.uid()) != ours) {
        forget(dir, &a.name);
        return Err(Error::Protocol(format!(
            "what the image helper left where the files of an image go is not a plain file of this directory: {}",
            path.display()
        )));
    }
    if check && meta.len() > most {
        forget(dir, &a.name);
        return Err(Error::Limit(format!("the image helper wrote {} bytes as the files of the image; at most {most} may be", meta.len())));
    }
    adopt_from(a, b, dir, file, check)
}

fn adopt_from(a: Answer, b: &Bounds, dir: &Path, file: File, check: bool) -> Result<Image> {
    let size = file.metadata().map_err(|e| Error::Io(format!("cannot look at the files of the image: {e}")))?.len();
    let name = a.name.clone();
    let blamed = move |e: Error| {
        forget(dir, &name);
        e
    };
    let digest = Digest::parse(&a.digest).map_err(&blamed)?;
    let ref_digest = Digest::parse(&a.ref_digest).map_err(&blamed)?;
    let reference = Reference::parse(&a.reference).map_err(&blamed)?;
    // A reference that names a digest names the one that was fetched: the one the server asked for, and the one the helper names.
    for want in b.pinned.iter().chain(&reference.digest) {
        if check && *want != ref_digest {
            return Err(blamed(Error::DigestMismatch { expected: want.to_string(), actual: ref_digest.to_string() }));
        }
    }
    if check && a.compressed_bytes > b.max_bytes {
        return Err(blamed(Error::Limit(format!("image is {} bytes compressed, the limit is {}", a.compressed_bytes, b.max_bytes))));
    }
    // The config is parsed here, as it was parsed here before, and held to its own digest.
    let want = Digest::parse(&a.config_digest).map_err(&blamed)?;
    let of = Digest::of(&a.config);
    if check && (of.algo != want.algo || of.hex != want.hex) {
        return Err(blamed(Error::DigestMismatch { expected: want.to_string(), actual: of.to_string() }));
    }
    let raw: serde_json::Value = serde_json::from_slice(&a.config).map_err(|e| blamed(Error::Protocol(format!("invalid JSON: {e}"))))?;
    let actual = platform_of(&raw).unwrap_or_else(|| "unknown".into());
    if actual != b.platform {
        return Err(blamed(Error::PlatformMissing { wanted: b.platform.clone(), available: vec![actual] }));
    }
    let mut config = ImageConfig::from_json(&raw).map_err(&blamed)?;
    // The pages: bounded in number, and each of them inside the file.
    if check && a.pages.len() as u64 * PAGE_SIZE as u64 > b.max_unpacked_bytes.saturating_add(PAGE_SIZE as u64) {
        return Err(blamed(Error::Limit("image decompresses to more than allowed".into())));
    }
    for p in &a.pages {
        if check && p.at.checked_add(PAGE_SIZE as u64).is_none_or(|e| e > size) {
            return Err(blamed(Error::Protocol(format!("the image helper put page data at {} of {size} bytes", p.at))));
        }
    }
    // And each in a place of its own, as the helper writes them: one place named for many pages would make a small file stand for
    // many pages, which would all be read into memory below, as the file is small.
    if check && !apart(&a.pages) {
        return Err(blamed(Error::Protocol("the image helper put two pages in one place of the page file".into())));
    }
    let frames = if size <= b.in_memory {
        // Small enough to be in memory, as it is today: every page is read and checked now.
        read_pages(&file, &a.pages, check).map_err(&blamed)?
    } else {
        // These pages are read later, when somebody looks at them, and the mark of a page is a sum
        // that anybody can compute: whoever still held the helper's file could change a page by then
        // and keep its mark (a review of pull request 101, B2). So they are read from a copy that has
        // no name and that only this process holds, made now; the marks still find a page that was
        // damaged before or while it was copied.
        let file = if check { private_copy(&file, dir, size).map_err(&blamed)? } else { file };
        let pages = Pages { file, places: a.pages.clone() };
        let keys: Vec<u64> = (0..pages.places.len() as u64).collect();
        Frame::cold(&(Arc::new(pages) as Arc<dyn cold::Source>), &keys)
    };
    let mut src = Source(frames);
    let mut fs = match Fs::decode_pages(None, &a.meta, &mut src) {
        Some(fs) => fs,
        None => return Err(blamed(Error::Protocol("the filesystem of the image is damaged or does not fit together".into()))),
    };
    // The size is measured here, not taken from the helper.
    let (used, inodes) = (fs.usage().bytes, fs.usage().inodes);
    if check && used > b.max_unpacked_bytes {
        return Err(blamed(Error::Limit("image decompresses to more than allowed".into())));
    }
    if check && inodes > b.max_entries.saturating_add(1) {
        return Err(blamed(Error::Limit(format!("more than {} files", b.max_entries))));
    }
    fs.set_time(0);
    fs.set_limits(snowglob_fs::Limits::default());
    config.user = crate::resolve_user(&fs, &config.user_spec).map_err(&blamed)?;
    forget(dir, &a.name);
    Ok(Image {
        fs,
        config,
        digest,
        ref_digest,
        reference,
        compressed_bytes: a.compressed_bytes,
        ignored_xattrs: a.ignored_xattrs.min(usize::MAX as u64) as usize,
    })
}

/// The page file: no link is followed, so one that the helper made to `/etc/shadow` is not read,
/// and the open does not wait, so a FIFO under the name the server gave cannot hold it. A plain
/// file is read the same either way.
fn open_page_file(path: &Path, check: bool) -> Result<File> {
    let mut o = std::fs::OpenOptions::new();
    o.read(true).custom_flags(if check { O_NOFOLLOW | O_NONBLOCK } else { 0 });
    o.open(path).map_err(|e| Error::Io(format!("cannot open {} as the files of the image: {e}", path.display())))
}

/// A copy of the first `size` bytes of `from` in a file without a name in `dir`, which nobody but
/// this process can open: a name could be opened by whoever may write in `dir` before it is gone.
fn private_copy(from: &File, dir: &Path, size: u64) -> Result<File> {
    let io = |e: std::io::Error| Error::Io(format!("cannot copy the files of the image in {}: {e}", dir.display()));
    let to = std::fs::OpenOptions::new().read(true).write(true).mode(0o600).custom_flags(O_TMPFILE).open(dir).map_err(io)?;
    let mut buf = vec![0u8; 1 << 20];
    let mut at = 0u64;
    while at < size {
        let want = (size - at).min(buf.len() as u64) as usize;
        let n = from.read_at(&mut buf[..want], at).map_err(io)?;
        if n == 0 {
            return Err(Error::Protocol(format!("the files of the image end at {at} of {size} bytes")));
        }
        to.write_all_at(&buf[..n], at).map_err(io)?;
        at += n as u64;
    }
    Ok(to)
}

/// Read every page now, checking each, so that a damaged or hostile page is refused here rather
/// than by the machine that looks at it later.
fn read_pages(file: &File, pages: &[Place], check: bool) -> Result<Vec<Frame>> {
    let mut out = Vec::with_capacity(pages.len());
    let mut buf = [0u8; PAGE_SIZE];
    for (i, p) in pages.iter().enumerate() {
        file.read_exact_at(&mut buf, p.at).map_err(|e| Error::Io(format!("cannot read page {i} of the image: {e}")))?;
        if check && wire::page_hash(&buf) != p.sum {
            return Err(Error::Protocol(format!("page {i} of the image is not what the helper wrote")));
        }
        out.push(Frame::from_slice(&buf));
    }
    Ok(out)
}

/// Whether no two pages lie in the same bytes of the page file.
fn apart(pages: &[Place]) -> bool {
    let mut at: Vec<u64> = pages.iter().map(|p| p.at).collect();
    at.sort_unstable();
    at.windows(2).all(|w| w[1] - w[0] >= PAGE_SIZE as u64)
}

/// Nothing of an image that failed stays behind: a name that is not ours is not touched.
pub fn forget(dir: &Path, name: &str) {
    if name.len() != 32 || !name.bytes().all(|c| c.is_ascii_hexdigit()) {
        return;
    }
    let _ = std::fs::remove_file(dir.join(name));
}

fn platform_of(v: &serde_json::Value) -> Option<String> {
    Some(format!("{}/{}", v["os"].as_str()?, v["architecture"].as_str()?))
}
