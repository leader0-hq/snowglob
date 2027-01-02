//! The program that fetches and unpacks one image for a server that will not do it in its own
//! process.
//!
//! It is started by the server's pull starter with a socket on descriptor 3 and nothing else: no
//! arguments, no environment. Its walls (no other files, no programs, no listening, no signals) are
//! put up by whoever starts it, before it reads the first byte of the request; see
//! `crates/dome/src/sandbox.rs` (`pull`). Everything it needs for the pull — the image, the login, the
//! limits, where the page file goes — comes over that socket, never on a command line where
//! `/proc/PID/cmdline` would show the login to whoever may read it.
//!
//! It writes the contents of the image once, into the page file, and answers with the metadata
//! that refers to it. It ends afterwards, whatever happened: the server cannot make it pull a
//! second image.
use crate::error::{Error, Result};
use crate::remote::{Answer, Job, Place, Reply};
use crate::unpack::Spill;
use crate::PullRequest;
use snowglob_flake::{cold, Frame, PAGE_SIZE};
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};

/// Read one request, pull, answer. `1` if the pull failed, `0` if the image is in the page file.
///
/// The process that runs this has its walls already; see `crates/dome/src/sandbox.rs` (`pull`). Two steps
/// of it are separate, so that whoever starts the helper can put the walls up between them: the
/// request is read and checked first, because the paths of the walls are in it, and nothing is
/// opened or reached before they are up.
pub fn serve(input: &mut impl Read, output: &mut impl Write) -> i32 {
    match read_job(input) {
        Ok(job) => serve_job(&job, output),
        Err(e) => {
            tell(&e, output);
            1
        }
    }
}

/// The same, for a job that was read already: pull it and answer.
pub fn serve_job(job: &Job, output: &mut impl Write) -> i32 {
    serve_job_inner(job, output, None)
}

/// Serve one job with interface addresses captured before the caller's walls were installed.
#[doc(hidden)]
pub fn serve_job_with_own(job: &Job, output: &mut impl Write, own: Vec<IpAddr>) -> i32 {
    serve_job_inner(job, output, Some(own))
}

fn serve_job_inner(job: &Job, output: &mut impl Write, own: Option<Vec<IpAddr>>) -> i32 {
    let reply = match pull_job(job, own) {
        Ok(a) => Reply::Image(a),
        Err(e) => Reply::Failed(e),
    };
    let failed = matches!(reply, Reply::Failed(_));
    let _ = crate::remote::write_reply(&reply, output);
    let _ = output.flush();
    failed as i32
}

/// Say why nothing was pulled, in the words the server knows.
pub fn tell(e: &Error, output: &mut impl Write) {
    let _ = crate::remote::write_reply(&Reply::Failed(e.clone()), output);
    let _ = output.flush();
}

/// One request, checked. Bounded: a request holds a few names, a login and numbers.
pub fn read_job(input: &mut impl Read) -> Result<Job> {
    // A request is small: a few names, a login, some numbers and the certificates to trust.
    const MOST: u64 = 8 << 20;
    let mut len = [0u8; 8];
    input.read_exact(&mut len).map_err(|e| Error::Protocol(format!("the request for an image cannot be read: {e}")))?;
    let len = u64::from_le_bytes(len);
    if len == 0 || len > MOST {
        return Err(Error::Protocol(format!("a request of {len} bytes was sent")));
    }
    let mut b = vec![0u8; len as usize];
    input.read_exact(&mut b).map_err(|e| Error::Protocol(format!("the request for an image is short: {e}")))?;
    Job::decode(&b)
}

/// The contents of the image, in one file, written once. Every page gets a number: the place it is
/// at and the mark of what is in it travel back to the server with the metadata.
struct Pages {
    file: File,
    places: RwLock<Vec<Place>>,
    end: AtomicU64,
    /// Which number the frame of each page has, so that the metadata can refer to it.
    ids: Mutex<HashMap<u32, u64>>,
}

impl cold::Source for Pages {
    fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
        let Some(p) = self.places.read().unwrap_or_else(|e| e.into_inner()).get(key as usize).copied() else { return false };
        self.file.read_exact_at(to, p.at).is_ok() && crate::wire::page_hash(to) == p.sum
    }
}

#[derive(Clone)]
struct Sink(Arc<Pages>);

impl Sink {
    fn new(file: File) -> Sink {
        Sink(Arc::new(Pages { file, places: RwLock::default(), end: AtomicU64::new(0), ids: Mutex::default() }))
    }
}

impl Spill for Sink {
    fn begin(&self, _fetch: u64, _compressed: u64) -> std::result::Result<(), String> {
        // How much room the disk has is the server's question; a full one is answered where the
        // write fails, with the error that the server knows.
        Ok(())
    }

    fn put(&self, pages: &[u8]) -> std::result::Result<Vec<Frame>, String> {
        let n = pages.len() as u64;
        let at = self.0.end.fetch_add(n, Relaxed);
        let f = &self.0;
        f.file.write_all_at(pages, at).map_err(|e| format!("cannot write the files of the image: {e}"))?;
        let mut places = f.places.write().unwrap_or_else(|e| e.into_inner());
        let first = places.len() as u64;
        for (i, p) in pages.chunks(PAGE_SIZE).enumerate() {
            places.push(Place { at: at + i as u64 * PAGE_SIZE as u64, sum: crate::wire::page_hash(p) });
        }
        let keys: Vec<u64> = (first..places.len() as u64).collect();
        drop(places);
        let from = self.0.clone() as Arc<dyn cold::Source>;
        let frames = Frame::cold(&from, &keys);
        let mut ids = f.ids.lock().unwrap_or_else(|e| e.into_inner());
        for (i, fr) in frames.iter().enumerate() {
            ids.insert(fr.index(), first + i as u64);
        }
        Ok(frames)
    }
}

/// Writes the metadata of the filesystem, referring to the pages by their numbers.
struct Refer<'a>(&'a Sink);

impl snowglob_fs::PageSink for Refer<'_> {
    fn page(&mut self, f: &Frame) -> u64 {
        let ids = self.0 .0.ids.lock().unwrap_or_else(|e| e.into_inner());
        // A page that did not come through the sink has no place in the page file. The number
        // `u64::MAX` is more than there are pages, so the server refuses the whole filesystem
        // rather than taking a page from where there is none.
        ids.get(&f.index()).copied().unwrap_or(u64::MAX)
    }
}

fn pull_job(job: &Job, own: Option<Vec<IpAddr>>) -> Result<Answer> {
    let path = job.unpack.join(&job.nonce);
    let file = open_page_file(&path)?;
    let sink = Sink::new(file);
    let mut req: PullRequest = job.req.clone();
    // Contents go to the page file from the first byte: the server reads them from there, so
    // nothing of the image is held in memory twice while it is made.
    req.spill = Some((Arc::new(sink.clone()) as Arc<dyn Spill>, 0));
    req.progress = None;
    let (image, config) = crate::pull_raw_with_own(&req, own)?;
    let (fs, places) = (image.fs, sink.0.places.read().unwrap_or_else(|e| e.into_inner()).clone());
    let mut meta = Vec::new();
    fs.encode_pages(None, &mut meta, &mut Refer(&sink));
    if meta.is_empty() {
        return Err(Error::Protocol("the filesystem of the image cannot be described".into()));
    }
    Ok(Answer {
        name: job.nonce.clone(),
        reference: image.reference.to_string(),
        digest: image.digest.to_string(),
        ref_digest: image.ref_digest.to_string(),
        config_digest: crate::reference::Digest::of(&config).to_string(),
        compressed_bytes: image.compressed_bytes,
        ignored_xattrs: image.ignored_xattrs as u64,
        config,
        pages: places,
        meta,
    })
}

/// The page file: a new name, and nobody else's. A name that is there already is not reused.
///
/// Readable by others: where the server is root, the helper is another user, and the server reads it
/// as one of them. Nobody else can: the directory lets in the two of them only (`sandbox::pull::share`).
fn open_page_file(path: &Path) -> Result<File> {
    File::options()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o604)
        .open(path)
        .map_err(|e| Error::Io(format!("cannot make {} for the files of the image: {e}", path.display())))
}
