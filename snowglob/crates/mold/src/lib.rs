//! Pull OCI/Docker images and unpack them into a [`snowglob_fs::Fs`].
//!
//! Registries, manifests and layers are untrusted: every object is checked against its digest,
//! every size is bounded, and nothing is written to the host except the optional blob cache.
//!
//! ```no_run
//! let mut req = snowglob_mold::PullRequest::new("alpine:latest");
//! req.cache_dir = Some("/var/cache/snowglob".into());
//! let image = snowglob_mold::pull(&req)?;
//! println!("{} runs {:?}", image.digest, image.config.argv(&[]));
//! # Ok::<(), snowglob_mold::Error>(())
//! ```
#![forbid(unsafe_code)]

mod cache;
mod config;
#[doc(hidden)]
pub mod decompress;
mod error;
pub mod helper;
mod http;
mod local;
#[cfg(test)]
#[path = "../../noise.rs"]
mod noise;
#[cfg(test)]
#[path = "../../not_run.rs"]
mod not_run;
mod reference;
mod registry;
pub mod remote;
pub mod tar;
mod unpack;
mod wire;

#[doc(hidden)]
pub use config::fuzz_config;
pub use config::{read_file, resolve_user, ImageConfig, User};
pub use error::{Error, Result};
pub use http::{is_public, operator_proxy, operator_roots, NetPolicy, ProxySettings};
pub use local::{Entry as LocalImage, Images, Loaded, PREFIX as LOCAL};
pub use reference::{Algo, Digest, Reference};
pub use registry::Auth;
pub use unpack::{Spill, Unpacker};

use cache::{Blob, Cache};
use registry::Client;
use serde_json::Value;
use snowglob_fs::{Fs, Limits};
use std::collections::HashMap;
use std::io::{self, Read};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const MAX_LAYERS: usize = 512;
const MAX_CONFIG: u64 = 8 << 20;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    /// Compressed bytes, cached ones included.
    pub downloaded: u64,
    pub total: u64,
    pub layers_unpacked: usize,
    pub layers: usize,
}

/// Called often and from several threads; must be cheap.
pub type ProgressFn = Arc<dyn Fn(Progress) + Send + Sync>;

#[derive(Clone)]
pub struct PullRequest {
    /// `alpine`, `ghcr.io/org/app:v1`, `name@sha256:...`, `local:NAME` for one in `images`
    pub image: String,
    pub auth: Auth,
    pub net: NetPolicy,
    /// `os/architecture`; `linux/amd64` by default, the only one whose programs snowglob runs.
    pub platform: String,
    /// Total compressed size of layers and config. Default 4 GiB.
    pub max_bytes: u64,
    /// Total decompressed size, and size of the resulting filesystem. Default 16 GiB.
    pub max_unpacked_bytes: u64,
    /// Archive entries over all layers. Default 2 million.
    pub max_entries: u64,
    /// Where contents of files go once the image has more than so many bytes. Without it all are in memory.
    pub spill: Option<(Arc<dyn Spill>, u64)>,
    /// Blobs are kept here by digest and re-verified on use. In-memory only if `None`.
    pub cache_dir: Option<PathBuf>,
    /// Where images are that were loaded from files.
    pub images: Option<PathBuf>,
    /// Concurrent downloads. Default 4.
    pub parallel: usize,
    /// For the whole pull, unpacking included. Default 15 minutes.
    pub timeout: Option<Duration>,
    pub progress: Option<ProgressFn>,
}

impl PullRequest {
    pub fn new(image: impl Into<String>) -> PullRequest {
        PullRequest {
            image: image.into(),
            auth: Auth::Anonymous,
            net: NetPolicy::default(),
            platform: "linux/amd64".into(),
            max_bytes: 4 << 30,
            max_unpacked_bytes: 16 << 30,
            max_entries: 2_000_000,
            spill: None,
            cache_dir: None,
            images: None,
            parallel: 4,
            timeout: Some(Duration::from_secs(900)),
            progress: None,
        }
    }
}

#[derive(Clone)]
pub struct Image {
    pub fs: Fs,
    pub config: ImageConfig,
    /// Digest of the platform-specific manifest; identifies the contents.
    pub digest: Digest,
    /// Digest the reference pointed to (the multi-platform index, or the same as `digest`).
    pub ref_digest: Digest,
    pub reference: Reference,
    /// Compressed size of all layers.
    pub compressed_bytes: u64,
    /// Extended attributes (such as file capabilities) that `Fs` cannot represent.
    pub ignored_xattrs: usize,
}

struct Layer {
    blob: usize,
    diff_id: Digest,
}

struct Manifest {
    digest: Digest,
    ref_digest: Digest,
    config: (Digest, u64),
    layers: Vec<(Digest, u64)>,
}

/// Where the parts of an image come from. Whatever is returned was checked against its digest.
trait Origin: Sync {
    /// When the time for the whole pull is over.
    fn deadline(&self) -> Option<Instant>;
    fn manifest(&self, tag: Option<&str>, digest: Option<&Digest>) -> Result<(Vec<u8>, Digest)>;
    /// Is it here already, as far as one can tell without reading it?
    fn has(&self, d: &Digest) -> bool;
    fn blob(&self, d: &Digest, size: u64, abort: &AtomicBool, on_bytes: &(dyn Fn(i64) + Sync)) -> Result<Blob>;
}

/// Download, verify and unpack an image. Blocks until done.
pub fn pull(req: &PullRequest) -> Result<Image> {
    pull_raw(req).map(|(image, _)| image)
}

/// The same, with the image's config exactly as the registry sent it. A helper hands those bytes
/// over, so that the server can hold them to the digest they are named by.
pub fn pull_raw(req: &PullRequest) -> Result<(Image, Vec<u8>)> {
    pull_raw_with_own(req, None)
}

pub(crate) fn pull_raw_with_own(req: &PullRequest, own: Option<Vec<IpAddr>>) -> Result<(Image, Vec<u8>)> {
    if let Some(name) = req.image.strip_prefix(LOCAL) {
        let none = || Error::NotFound("no images were loaded here: there is no data directory".into());
        return Images::new(req.images.as_ref().ok_or_else(none)?).open(name, req).map(|i| (i, Vec::new()));
    }
    let reference = Reference::parse(&req.image)?;
    let cache = Cache { dir: req.cache_dir.clone() };
    let client = Client::new(&reference, &req.auth, &req.net, req.timeout, cache, own)?;
    pull_from(req, &client, reference.clone())
}

fn pull_from(req: &PullRequest, client: &dyn Origin, reference: Reference) -> Result<(Image, Vec<u8>)> {
    let m = resolve(client, &reference, &req.platform)?;

    let compressed_bytes = m.layers.iter().fold(0u64, |a, l| a.saturating_add(l.1));
    let total = compressed_bytes.saturating_add(m.config.1);
    if total > req.max_bytes {
        return Err(Error::Limit(format!("image is {total} bytes compressed, the limit is {}", req.max_bytes)));
    }
    if let Some((s, _)) = &req.spill {
        let fetch = m.layers.iter().filter(|l| !client.has(&l.0)).map(|l| l.1).sum();
        s.begin(fetch, compressed_bytes).map_err(Error::Limit)?;
    }
    if m.config.1 > MAX_CONFIG {
        return Err(Error::Limit("image config too large".into()));
    }

    let never = AtomicBool::new(false);
    let config_bytes = client.blob(&m.config.0, m.config.1, &never, &|_| {})?.to_vec()?;
    let raw = json(&config_bytes)?;
    let actual = platform_of(&raw).unwrap_or_else(|| "unknown".into());
    if actual != req.platform {
        return Err(Error::PlatformMissing { wanted: req.platform.clone(), available: vec![actual] });
    }
    let mut config = ImageConfig::from_json(&raw)?;
    let diff_ids = raw["rootfs"]["diff_ids"].as_array().map(Vec::as_slice).unwrap_or_default();
    if diff_ids.len() != m.layers.len() {
        return Err(Error::Protocol("config and manifest disagree on the number of layers".into()));
    }

    // The same blob can appear as several layers; fetch it once.
    let mut blobs: Vec<(Digest, u64)> = Vec::new();
    let mut index = HashMap::new();
    let mut layers = Vec::new();
    for (l, diff) in m.layers.iter().zip(diff_ids) {
        let blob = *index.entry(l.clone()).or_insert_with(|| {
            blobs.push(l.clone());
            blobs.len() - 1
        });
        layers.push(Layer { blob, diff_id: Digest::parse(diff.as_str().unwrap_or(""))? });
    }
    let (fs, ignored_xattrs) = fetch_and_unpack(req, client, &blobs, &layers)?;
    config.user = resolve_user(&fs, &config.user_spec)?;
    let image = Image { fs, config, digest: m.digest, ref_digest: m.ref_digest, reference, compressed_bytes, ignored_xattrs };
    Ok((image, config_bytes))
}

fn json(b: &[u8]) -> Result<Value> {
    serde_json::from_slice(b).map_err(|e| Error::Protocol(format!("invalid JSON: {e}")))
}

fn platform_of(v: &Value) -> Option<String> {
    Some(format!("{}/{}", v["os"].as_str()?, v["architecture"].as_str()?))
}

fn descriptor(v: &Value) -> Result<(Digest, u64)> {
    let d = Digest::parse(v["digest"].as_str().unwrap_or(""))?;
    let size = v["size"].as_u64().ok_or_else(|| Error::Protocol("descriptor without size".into()))?;
    Ok((d, size))
}

/// Reference to platform manifest, through at most a few levels of index.
fn resolve(client: &dyn Origin, r: &Reference, platform: &str) -> Result<Manifest> {
    let (mut body, mut digest) = client.manifest(r.tag.as_deref(), r.digest.as_ref())?;
    let ref_digest = digest.clone();
    for _ in 0..4 {
        let v = json(&body)?;
        if let Some(list) = v["manifests"].as_array() {
            let mut available: Vec<String> = Vec::new();
            let mut found = None;
            for e in list {
                // Build attestations are listed as unknown/unknown.
                let Some(p) = platform_of(&e["platform"]).filter(|p| p != "unknown/unknown") else { continue };
                if p == platform && found.is_none() {
                    found = Some(descriptor(e)?.0);
                }
                let variant = e["platform"]["variant"].as_str().map(|v| format!("/{v}")).unwrap_or_default();
                let p = reference::clip(&format!("{p}{variant}"));
                if available.len() < 100 && !available.contains(&p) {
                    available.push(p);
                }
            }
            let d = found.ok_or_else(|| Error::PlatformMissing { wanted: platform.into(), available })?;
            body = client.manifest(None, Some(&d))?.0;
            digest = d;
            continue;
        }
        if v["schemaVersion"].as_u64() != Some(2) {
            return Err(Error::Unsupported("image manifest schema (only version 2)".into()));
        }
        let list = v["layers"].as_array().ok_or_else(|| Error::Protocol("manifest without layers".into()))?;
        if list.len() > MAX_LAYERS {
            return Err(Error::Limit(format!("more than {MAX_LAYERS} layers")));
        }
        if list.iter().any(|l| l["mediaType"].as_str().is_some_and(|t| t.contains("encrypted"))) {
            return Err(Error::Unsupported("encrypted layers".into()));
        }
        return Ok(Manifest {
            digest,
            ref_digest,
            config: descriptor(&v["config"])?,
            layers: list.iter().map(descriptor).collect::<Result<_>>()?,
        });
    }
    Err(Error::Protocol("image indexes nested too deeply".into()))
}

/// Downloaded blobs, filled in by the download threads and awaited by the unpackers.
struct Slots {
    done: Mutex<Vec<Option<Result<Blob>>>>,
    cv: Condvar,
}

impl Slots {
    fn put(&self, i: usize, b: Result<Blob>) {
        self.done.lock().unwrap()[i] = Some(b);
        self.cv.notify_all();
    }
    fn wait(&self, i: usize) -> Result<Blob> {
        let mut g = self.done.lock().unwrap();
        loop {
            // A failed download fails the pull, whichever layer it belongs to.
            if let Some(Err(e)) = g.iter().flatten().find(|r| r.is_err()) {
                return Err(e.clone());
            }
            if let Some(Ok(b)) = &g[i] {
                return Ok(b.clone());
            }
            g = self.cv.wait(g).unwrap();
        }
    }
}

/// Layers download in parallel, up to three decompress ahead, and one thread applies them in order.
fn fetch_and_unpack(req: &PullRequest, client: &dyn Origin, blobs: &[(Digest, u64)], layers: &[Layer]) -> Result<(Fs, usize)> {
    let total: u64 = blobs.iter().map(|b| b.1).sum();
    let (downloaded, unpacked) = (AtomicI64::new(0), AtomicUsize::new(0));
    let report = || {
        if let Some(f) = &req.progress {
            f(Progress {
                downloaded: downloaded.load(Ordering::Relaxed).max(0) as u64,
                total,
                layers_unpacked: unpacked.load(Ordering::Relaxed),
                layers: layers.len(),
            });
        }
    };
    let slots = Slots { done: Mutex::new(blobs.iter().map(|_| None).collect()), cv: Condvar::new() };
    let (next, abort) = (AtomicUsize::new(0), AtomicBool::new(false));
    let budget = AtomicU64::new(req.max_unpacked_bytes);
    let deadline = client.deadline();

    std::thread::scope(|s| {
        for _ in 0..req.parallel.clamp(1, 16).min(blobs.len()) {
            s.spawn(|| {
                while let Some((i, (d, size))) = {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    blobs.get(i).map(|b| (i, b))
                } {
                    let r = client.blob(d, *size, &abort, &|n| {
                        downloaded.fetch_add(n, Ordering::Relaxed);
                        report();
                    });
                    // An error in any slot wakes every waiter, so later blobs need no entry.
                    let r = if abort.load(Ordering::Relaxed) { Err(Error::Io("aborted".into())) } else { r };
                    let failed = r.is_err();
                    slots.put(i, r);
                    if failed {
                        break;
                    }
                }
            });
        }
        let run = || -> Result<(Fs, usize)> {
            let mut fs = Fs::new();
            fs.set_time(0); // the result depends on the image only
            fs.set_limits(Limits { bytes: req.max_unpacked_bytes, inodes: req.max_entries.saturating_add(1) });
            let mut un = Unpacker::new(fs, req.max_entries).until(deadline);
            if let Some((s, from)) = &req.spill {
                un.spill(s.clone(), *from);
            }
            let mut streams = std::collections::VecDeque::new();
            let mut todo = layers.iter();
            for _ in 0..layers.len() {
                while streams.len() < 3 {
                    let Some(l) = todo.next() else { break };
                    let (tx, rx) = sync_channel(8);
                    let (slots, budget) = (&slots, &budget);
                    s.spawn(move || {
                        let r = slots.wait(l.blob).and_then(|b| inflate(&b, &l.diff_id, budget, deadline, &tx));
                        let _ = tx.send(r.map(|()| Vec::new()));
                    });
                    streams.push_back(Stream { rx, cur: Vec::new(), pos: 0, end: false, err: None });
                }
                let mut st = streams.pop_front().expect("one stream per layer");
                let r = un.layer(&mut st);
                // Drain, so that the whole layer has been checked against its diff id.
                let drained = if r.is_ok() { io::copy(&mut st, &mut io::sink()).map(drop) } else { Ok(()) };
                if let Some(e) = st.err.take() {
                    return Err(e);
                }
                r?;
                drained?;
                unpacked.fetch_add(1, Ordering::Relaxed);
                report();
            }
            let (mut fs, x) = un.finish()?;
            fs.set_limits(Limits::default());
            Ok((fs, x))
        };
        // Leaving `run` drops the streams, which ends the decompressors.
        let r = run();
        abort.store(true, Ordering::Relaxed);
        r
    })
}

/// Decompress into `tx`, checking the size budget and finally the digest of the plain archive.
fn inflate(b: &Blob, diff_id: &Digest, budget: &AtomicU64, deadline: Option<Instant>, tx: &SyncSender<Result<Vec<u8>>>) -> Result<()> {
    // On the way in too: compressed data can go on for long without giving a byte.
    let mut r = decompress::open(Until { inner: b.reader(), deadline })?;
    let mut hash = reference::Hasher::new(diff_id.algo);
    loop {
        let mut buf = vec![0u8; 256 << 10];
        let mut n = 0;
        while n < buf.len() {
            match r.read(&mut buf[n..]) {
                Ok(0) => break,
                Ok(k) => n += k,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return unpack::in_time(deadline).and(Err(Error::Layer(format!("decompression failed: {e}")))),
            }
        }
        unpack::in_time(deadline)?;
        if n == 0 {
            return diff_id.expect(hash.finish());
        }
        buf.truncate(n);
        budget
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| b.checked_sub(n as u64))
            .map_err(|_| Error::Limit("image decompresses to more than allowed".into()))?;
        hash.update(&buf);
        if tx.send(Ok(buf)).is_err() {
            return Ok(()); // the unpacker gave up
        }
    }
}

/// Fails after the deadline.
struct Until<R> {
    inner: R,
    deadline: Option<Instant>,
}

impl<R: Read> Read for Until<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        unpack::in_time(self.deadline).map_err(|e| io::Error::other(e.to_string()))?;
        self.inner.read(buf)
    }
}

/// Reading end of `inflate`. An empty chunk marks verified success.
struct Stream {
    rx: Receiver<Result<Vec<u8>>>,
    cur: Vec<u8>,
    pos: usize,
    end: bool,
    err: Option<Error>,
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos == self.cur.len() && !self.end {
            self.pos = 0;
            self.cur = match self.rx.recv() {
                Ok(Ok(v)) => {
                    self.end = v.is_empty();
                    v
                }
                Ok(Err(e)) => {
                    let text = e.to_string();
                    self.err = Some(e);
                    return Err(io::Error::other(text));
                }
                Err(_) => return Err(io::Error::other("decompressor died")),
            };
        }
        let n = buf.len().min(self.cur.len() - self.pos);
        buf[..n].copy_from_slice(&self.cur[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}
