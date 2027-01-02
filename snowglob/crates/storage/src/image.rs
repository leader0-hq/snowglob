//! Machine images on disk: page contents once, then metadata that refers to them by number.
//!
//! An image file is a sequence of framed records: any number of page batches, then a commit record.
//! Later commits append only the pages that changed, and a reader takes the last intact commit. The
//! same encoding is used inside the log when page-delta logging is selected.
use std::collections::HashMap;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileExt;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use snowglob_flake::{Frame, PAGE_SIZE};

use crate::wal::{create_private, frame, too_large, unframe, HEADER, MAX_RECORD};
use snowglob_fs::{PageSink, PageSource};

const PAGES: u8 = b'P';
const COMMIT: u8 = b'C';
const BATCH: usize = 256;

/// Pages already stored for one stream. Holding the frames makes "same frame index" mean "same
/// contents": nobody can write to a page that is referenced from here.
#[derive(Default)]
pub struct Pager {
    ids: HashMap<u32, (u64, Frame)>,
    next: u64,
}
struct Sink<'a> {
    old: &'a HashMap<u32, (u64, Frame)>,
    new: HashMap<u32, (u64, Frame)>,
    next: &'a mut u64,
    out: Vec<(u64, Frame)>,
    all: bool,
}
impl PageSink for Sink<'_> {
    fn page(&mut self, f: &Frame) -> u64 {
        if let Some((id, _)) = self.new.get(&f.index()) {
            return *id;
        }
        let (id, fresh) = match self.old.get(&f.index()) {
            Some((id, _)) => (*id, false),
            None => {
                *self.next += 1;
                (*self.next, true)
            }
        };
        self.new.insert(f.index(), (id, f.clone()));
        if fresh || self.all {
            self.out.push((id, f.clone()));
        }
        id
    }
}
#[derive(Default)]
pub struct Pages(pub HashMap<u64, Frame>);
impl PageSource for Pages {
    fn page(&mut self, id: u64) -> Option<Frame> {
        self.0.get(&id).cloned()
    }
}

impl Pager {
    pub fn known(&self) -> usize {
        self.ids.len()
    }
    /// Numbers of the frames it has a reference to, one each.
    pub fn frames(&self) -> Vec<u32> {
        self.ids.keys().copied().collect()
    }
    /// Run `enc` and return record bodies: new pages (or all of them) followed by the commit.
    pub fn encode(&mut self, all: bool, enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink)) -> Records {
        self.records(all, false, enc)
    }
    /// The same if `fits` agrees to so many pages and metadata bytes, or nothing has happened.
    pub fn encode_if(
        &mut self,
        fits: impl FnOnce(usize, usize) -> Result<(), String>,
        enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink),
    ) -> Result<Records, String> {
        let mut meta = vec![COMMIT];
        let mut s = Sink { old: &self.ids, new: HashMap::new(), next: &mut self.next, out: vec![], all: false };
        enc(&mut meta, &mut s);
        let (new, out) = (s.new, s.out);
        fits(new.len(), meta.len())?;
        self.ids = new;
        Ok(bodies(out, meta))
    }
    /// All pages that have a number, with metadata that was written before.
    pub fn again(&self, meta: &[u8]) -> Records {
        bodies(self.ids.values().cloned().collect(), [&[COMMIT], meta].concat())
    }
    /// A file that starts anew while the log goes on: it holds every page that has a number, whoever refers to it. What
    /// `enc` writes was frozen a while ago. The log may have named pages since then that are not part of it, after an undo
    /// for example, and have relied on records from before, which do not count any more once this file does.
    pub fn restart(&mut self, enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink)) -> Records {
        self.records(true, true, enc)
    }
    /// The same if its commit can be read back from a file, with the header that `meta` and `disk::read` count in. Otherwise nothing has
    /// happened, and the pages keep their numbers: a checkpoint of a machine too large to store leaves the state stored before it as it
    /// was, so that a later checkpoint can still write that one (`again`) and the log can be cut.
    pub fn restart_if(&mut self, enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink)) -> Result<Records, String> {
        self.records_if(true, true, true, enc)
    }
    /// Its file could not be written: what is in it does not count. Numbers are never used twice.
    pub fn forget(&mut self) {
        self.ids.clear();
    }
    /// Store what this gives out with `store`. Unless that ends well, none of its pages count as stored,
    /// not after a panic either: who called us may go on.
    pub fn storing<T>(&mut self, store: impl FnOnce(&mut Pager) -> io::Result<T>) -> io::Result<T> {
        let r = catch_unwind(AssertUnwindSafe(|| store(self))).unwrap_or_else(|_| Err(io::Error::other("storing the machine crashed")));
        if r.is_err() {
            self.forget();
        }
        r
    }
    fn records(&mut self, all: bool, keep: bool, enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink)) -> Records {
        self.records_if(all, keep, false, enc).unwrap_or_else(|why| unreachable!("{why}"))
    }
    fn records_if(
        &mut self,
        all: bool,
        keep: bool,
        in_file: bool,
        enc: impl FnOnce(&mut Vec<u8>, &mut dyn PageSink),
    ) -> Result<Records, String> {
        let mut meta = vec![COMMIT];
        let mut s = Sink { old: &self.ids, new: HashMap::new(), next: &mut self.next, out: vec![], all };
        enc(&mut meta, &mut s);
        let (mut new, mut out) = (s.new, s.out);
        if in_file && too_large(meta.len().saturating_add(HEADER)) {
            return Err(format!(
                "this session's state needs {} bytes in one record of its file; the limit is {} MiB, so it was not stored",
                meta.len().saturating_add(HEADER),
                MAX_RECORD >> 20
            ));
        }
        if keep {
            for (i, (id, f)) in self.ids.drain() {
                new.entry(i).or_insert_with(|| {
                    out.push((id, f.clone()));
                    (id, f)
                });
            }
        }
        self.ids = new;
        Ok(bodies(out, meta))
    }
    pub fn from_pages(p: &Pages) -> Pager {
        let next = p.0.keys().copied().max().unwrap_or(0);
        Pager { ids: p.0.iter().map(|(id, f)| (f.index(), (*id, f.clone()))).collect(), next }
    }
}
/// Record bodies: pages, then the commit. Each is made when it is asked for. All at once would be a second copy of everything that
/// a machine changed, in memory that no limit of the machine counts.
pub struct Records {
    pages: std::vec::IntoIter<(u64, Frame)>,
    meta: Option<Vec<u8>>,
}
impl Records {
    /// The last one only, without making the others.
    pub fn commit(self) -> Vec<u8> {
        self.meta.unwrap_or_default()
    }
}
impl Iterator for Records {
    type Item = Vec<u8>;
    fn next(&mut self) -> Option<Vec<u8>> {
        self.next_with(|_, _, _| ())
    }
}
impl Records {
    /// The next one. `seen` is told of each page in it: the frame, the place in the record, the contents.
    fn next_with(&mut self, mut seen: impl FnMut(Frame, usize, &[u8; PAGE_SIZE])) -> Option<Vec<u8>> {
        let n = self.pages.len().min(BATCH);
        if n == 0 {
            return self.meta.take();
        }
        let mut b = Vec::with_capacity(1 + n * (8 + PAGE_SIZE));
        b.push(PAGES);
        for (id, f) in self.pages.by_ref().take(n) {
            b.extend_from_slice(&id.to_le_bytes());
            let mut p = [0; PAGE_SIZE];
            // Better no record than one of zeroes: whoever wants one takes what is thrown here for a crash.
            assert!(f.peek(&mut p), "a page could not be read from the disk");
            let at = b.len();
            b.extend_from_slice(&p);
            seen(f, at, &p);
        }
        Some(b)
    }
}
fn bodies(pages: Vec<(u64, Frame)>, meta: Vec<u8>) -> Records {
    Records { pages: pages.into_iter(), meta: Some(meta) }
}
fn unframe_checkpoint(b: &[u8], pos: u64) -> Option<&[u8]> {
    let body = unframe(b, pos)?;
    (body.len().saturating_add(HEADER) <= MAX_RECORD).then_some(body)
}
/// Take in one record; returns the metadata if it was a commit.
pub fn absorb<'a>(body: &'a [u8], pages: &mut Pages) -> Option<&'a [u8]> {
    match body.split_first()? {
        (&COMMIT, meta) => Some(meta),
        (&PAGES, mut b) => {
            while b.len() >= 8 + PAGE_SIZE {
                let id = u64::from_le_bytes(b[..8].try_into().unwrap());
                pages.0.insert(id, Frame::from_slice(&b[8..8 + PAGE_SIZE]));
                b = &b[8 + PAGE_SIZE..];
            }
            None
        }
        _ => None,
    }
}

/// Files of an image that has more than so many bytes stay on the disk. Smaller ones are in memory, as copies of them start fastest.
pub const IN_MEMORY: u64 = 1 << 30;
static IN_MEMORY_NOW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(IN_MEMORY);
/// What stays in memory of an image's files, bytes: `IN_MEMORY`, unless the operator said less (`--image-in-memory-mib`). With many
/// tenants, each with its own template, the files are most of what an idle one holds, and a first command reads few of them.
pub fn in_memory() -> u64 {
    IN_MEMORY_NOW.load(std::sync::atomic::Ordering::Relaxed)
}
/// Set once, at the start, before any image is read. More than `IN_MEMORY` is not taken.
pub fn set_in_memory(bytes: u64) {
    IN_MEMORY_NOW.store(bytes.min(IN_MEMORY), std::sync::atomic::Ordering::Relaxed);
}

/// Bytes free on the disk that `p` is on.
pub fn free(p: &Path) -> io::Result<u64> {
    use std::os::unix::ffi::OsStrExt;
    let p = std::ffi::CString::new(p.as_os_str().as_bytes())?;
    // SAFETY: plain system call, all zeroes is valid for the result.
    let v = unsafe {
        let mut v: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(p.as_ptr(), &mut v) != 0 {
            return Err(io::Error::last_os_error());
        }
        v
    };
    Ok(v.f_bavail * v.f_frsize)
}

#[cfg(feature = "native")]
pub mod disk {
    //! Pages that are read from a file when somebody looks at them. A page that cannot be read ends the machine that looked: see
    //! `snowglob_flake::cold`.
    use super::*;
    use crate::shared::{crc32c, page_sum};
    use snowglob_flake::cold::{Kept, Source};
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
    use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};

    /// Room that a large image leaves on the disk, for the sessions.
    const LEAVE: u64 = 1 << 30;

    /// The file, its name, and of each page the place and the checksum, made when it was seen to be right. The key of a page is its number here.
    /// Then on whom a page counts once it is read (`Source::of`): a session's own pages are its key's, an image's are nobody's. Last,
    /// whether a page could not be read, for whoever holds the file (`ImageFile::unread`), and what becomes of the file.
    struct Pages(File, PathBuf, RwLock<Vec<(u64, u32)>>, Option<u16>, Arc<AtomicBool>, Left);
    /// Whether the file was replaced or deleted (`ImageFile::leave`), and what is kept until it is closed (`ImageFile::until_closed`).
    #[derive(Default)]
    struct Left(AtomicBool, OnceLock<Box<dyn std::any::Any + Send + Sync>>);
    /// Cold pages that were written to a new file, with their place there and the checksum.
    pub(super) type Written = Vec<(Frame, (u64, u32))>;
    /// The pages that are read from a file, for whoever holds its name. It keeps the file open only for pages that are read from another
    /// file now and are noted to be in this one too (`cold::also`), until it is left.
    pub(super) struct Readers(Weak<Pages>, Mutex<Option<Kept>>);
    impl Readers {
        pub fn leave(&self) {
            let kept = self.kept().take();
            if let Some(p) = self.0.upgrade() {
                p.5 .0.store(true, Relaxed);
                // What another file has too is read from there, so that this one can go.
                snowglob_flake::cold::move_away(&(p as Arc<dyn Source>));
            }
            drop(kept);
        }
        pub fn keep(&self, pages: &super::Pages) {
            *self.kept() = pages.0.values().find_map(snowglob_flake::cold::keep);
        }
        pub fn compared(&self) {
            self.kept().take_if(|k| !k.is_noted());
        }
        fn kept(&self) -> std::sync::MutexGuard<'_, Option<Kept>> {
            self.1.lock().unwrap_or_else(|e| e.into_inner())
        }
        pub fn until_closed<T: std::any::Any + Send + Sync>(&self, keep: impl FnOnce() -> T) {
            if let Some(p) = self.0.upgrade() {
                _ = p.5 .1.set(Box::new(keep()));
            }
        }
    }
    /// Note the page if it is cold, as written at `at` of a file.
    pub(super) fn note(v: &mut Written, f: Frame, at: u64, p: &[u8; PAGE_SIZE]) {
        if f.seems_cold() {
            v.push((f, (at, sum(at, p))));
        }
    }
    /// The pages `v`, which are in `f` on the disk, are read from there from now on, if the file they were in was left and has no others.
    pub(super) fn take_over(f: File, path: &Path, v: Written, of: u16) -> Readers {
        let (frames, places): (Vec<Frame>, Vec<(u64, u32)>) = v.into_iter().unzip();
        let p = Arc::new(Pages(f, path.into(), RwLock::new(places), Some(of), Arc::default(), Left::default()));
        let readers = Arc::downgrade(&p);
        // None moved, and none noted: the file is closed here.
        let (_, kept) = snowglob_flake::cold::take_over_or_note(&frames.into_iter().zip(0..).collect::<Vec<_>>(), &(p as Arc<dyn Source>));
        Readers(readers, Mutex::new(kept))
    }
    /// With the place, so that no page is taken for another.
    fn sum(at: u64, p: &[u8; PAGE_SIZE]) -> u32 {
        page_sum(crc32c(0, &at.to_le_bytes()), p)
    }
    impl Source for Pages {
        fn of(&self) -> Option<u16> {
            self.3
        }
        fn left(&self) -> bool {
            self.5 .0.load(Relaxed)
        }
        fn read(&self, key: u64, to: &mut [u8; PAGE_SIZE]) -> bool {
            let place = self.2.read().unwrap_or_else(|e| e.into_inner()).get(key as usize).copied();
            let Some((at, right)) = place else { return false };
            // The control of a test (PK_PAGENOSUM=1): the sum isn't looked at, as before pages read later were checked.
            let r = self.0.read_exact_at(to, at).and_then(|()| match sum(at, to) == right || unchecked() {
                true => Ok(()),
                false => Err(io::Error::new(io::ErrorKind::InvalidData, "it is not what was written there")),
            });
            if let Err(e) = &r {
                self.4.store(true, Relaxed);
                FAILED.with(|n| n.set(n.get() + 1));
                eprintln!("snowglob: cannot read {} at {at}: {e}", self.1.display());
            }
            r.is_ok()
        }
    }
    thread_local! {
        static FAILED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }
    /// How many pages this thread could not read so far, of any file.
    pub fn failed() -> u64 {
        FAILED.with(|n| n.get())
    }
    fn unchecked() -> bool {
        static NO: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *NO.get_or_init(|| snowglob_flake::switch("PK_PAGENOSUM").is_ok())
    }
    /// Where the files of an image are while it is unpacked. The file has no name: it goes with the last page of it.
    pub struct Unpacked {
        from: Arc<Pages>,
        dir: PathBuf,
        end: AtomicU64,
    }
    impl Unpacked {
        pub fn new(dir: &Path) -> io::Result<Unpacked> {
            // Nobody else's: `snowglob pull` may work in the same directory, and process numbers repeat in containers.
            let p = dir.join(format!("unpacking-{:016x}.tmp", u64::from_le_bytes(crate::shared::random())));
            let f = File::options().read(true).write(true).create_new(true).mode(0o600).open(&p)?;
            std::fs::remove_file(&p)?;
            Ok(Unpacked {
                from: Arc::new(Pages(f, p, RwLock::default(), None, Arc::default(), Left::default())),
                dir: dir.into(),
                end: AtomicU64::new(0),
            })
        }
        #[cfg(test)]
        pub fn file(&self) -> &File {
            &self.from.0
        }
        fn room(&self, need: u64) -> Result<(), String> {
            let have = free(&self.dir).map_err(|e| format!("cannot tell how much is free in {}: {e}", self.dir.display()))?;
            if have >= need {
                return Ok(());
            }
            let mib = |n: u64| n.div_ceil(1 << 20);
            Err(format!(
                "not enough room on the disk: this image needs {} MiB more in {}, or even more than that, and {} are free. A large image is there \
                 twice while its template is made",
                mib(need), self.dir.display(), mib(have)
            ))
        }
    }
    /// What `snowglob_mold::Spill` asks for; the server gives it on (`image::disk` there), so that storage needs nothing of images.
    impl Unpacked {
        pub fn begin(&self, fetch: u64, compressed: u64) -> Result<(), String> {
            // How large it will be nobody says; hardly ever is it smaller than compressed.
            let twice = if compressed > in_memory() { 2 * compressed + LEAVE } else { 0 };
            self.room(fetch.saturating_add(twice))
        }
        pub fn put(&self, b: &[u8]) -> Result<Vec<Frame>, String> {
            let n = b.len() as u64;
            let at = self.end.fetch_add(n, Relaxed);
            // What is there will be written once more, as the template.
            self.room(IN_MEMORY + at + 2 * n + LEAVE)?;
            self.from.0.write_all_at(b, at).map_err(|e| format!("cannot write the files of the image to {}: {e}", self.dir.display()))?;
            let new: Vec<_> =
                b.as_chunks::<PAGE_SIZE>().0.iter().zip((at..).step_by(PAGE_SIZE)).map(|(p, at)| (at, sum(at, p))).collect();
            let mut all = self.from.2.write().unwrap_or_else(|e| e.into_inner());
            let first = all.len() as u64;
            all.extend(new);
            let keys: Vec<u64> = (first..all.len() as u64).collect();
            drop(all);
            Ok(Frame::cold(&(self.from.clone() as Arc<dyn Source>), &keys))
        }
    }

    /// As `ImageFile::load`, but the pages stay in the file. Every record is checked once, now.
    /// The `ImageFile` comes back too, for whoever means to replace the file with a new checkpoint:
    /// the loaded file is never appended to (each checkpoint is a new file), so it needs no handle of
    /// its own, only the file's size as its length; the one handle stays with the cold source. A
    /// second one would be a descriptor more for each session read at a start, for as long as it lives. `whose` is told the metadata
    /// before any page is made, and names on whom the pages count once they are read: `None`, nobody's, as for an image.
    pub(super) fn read(path: &Path, whose: impl FnOnce(&[u8]) -> Option<u16>) -> io::Result<(super::ImageFile, Vec<u8>, super::Pages)> {
        let f = File::open(path)?;
        let size = f.metadata()?.len();
        let (mut at, mut b, mut meta) = (0, Vec::new(), None);
        let (mut ids, mut places) = (vec![], vec![]);
        let mut good = 0;
        while size - at > HEADER as u64 {
            let mut h = [0; HEADER];
            f.read_exact_at(&mut h, at)?;
            let len = HEADER as u64 + u32::from_le_bytes(h[..4].try_into().unwrap()) as u64;
            if len > size - at || len > MAX_RECORD as u64 {
                break;
            }
            b.resize(len as usize, 0);
            f.read_exact_at(&mut b, at)?;
            let Some(body) = unframe_checkpoint(&b, at) else { break };
            match body[0] {
                COMMIT => (meta, good) = (Some(body[1..].to_vec()), ids.len()),
                PAGES => {
                    for (i, p) in body[1..].as_chunks::<{ 8 + PAGE_SIZE }>().0.iter().enumerate() {
                        ids.push(u64::from_le_bytes(p[..8].try_into().unwrap()));
                        let at = at + (HEADER + 1 + i * (8 + PAGE_SIZE) + 8) as u64;
                        places.push((at, sum(at, p[8..].try_into().unwrap())));
                    }
                }
                _ => {}
            }
            at += len;
        }
        // As `load`: whole, or refused.
        let whole = meta.filter(|_| at == size && good == ids.len());
        let meta = whole.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("damaged at byte {at} of {size}")))?;
        places.shrink_to_fit();
        let keys: Vec<u64> = (0..places.len() as u64).collect();
        let of = whose(&meta);
        let unread = Arc::new(AtomicBool::new(false));
        let from = Arc::new(Pages(f, path.into(), RwLock::new(places), of, unread.clone(), Left::default()));
        let readers = Some(Readers(Arc::downgrade(&from), Mutex::default()));
        let frames = Frame::cold(&(from as Arc<dyn Source>), &keys);
        let image = super::ImageFile { path: path.into(), f: None, len: size, unread: Some(unread), cold: vec![], readers };
        Ok((image, meta, super::Pages(ids.into_iter().zip(frames).collect())))
    }
}

/// How many pages that stayed on the disk this thread could not read so far, of any file. Whoever fails to decode a machine and sees it grow
/// has a host's error, also where the page was shared with another file (`ImageFile::unread` tells of its own only).
#[cfg(feature = "native")]
pub fn failed_reads() -> u64 {
    disk::failed()
}
/// The metadata of the last commit, for whoever wants nothing else: pages are skipped unread, and the file stays as it is.
pub fn meta(path: &Path) -> Option<Vec<u8>> {
    let f = File::open(path).ok()?;
    let all = f.metadata().ok()?.len();
    let (mut at, mut last) = (0, None);
    let mut h = [0; HEADER + 1];
    while f.read_exact_at(&mut h, at).is_ok() {
        let size = HEADER + u32::from_le_bytes(h[..4].try_into().unwrap()) as usize;
        if h[HEADER] == COMMIT && size <= MAX_RECORD && size as u64 <= all - at {
            let mut b = vec![0; size];
            f.read_exact_at(&mut b, at).ok()?;
            last = Some(unframe_checkpoint(&b, at)?[1..].to_vec());
        }
        at += size as u64;
    }
    last
}
/// An image file open for appending. One whose pages stay on the disk (`disk::read`) has no handle here: nobody appends to it.
pub struct ImageFile {
    pub path: PathBuf,
    f: Option<File>,
    len: u64,
    /// Of one whose pages stay on the disk: whether one of them could not be read since.
    unread: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
    /// Pages in it that were cold when they were written (`store`), until `take_over`.
    #[cfg(feature = "native")]
    cold: disk::Written,
    /// Pages that are read from it.
    #[cfg(feature = "native")]
    readers: Option<disk::Readers>,
}
impl ImageFile {
    pub fn create(path: &Path) -> io::Result<ImageFile> {
        Ok(ImageFile::of(path, Some(create_private(path)?), 0))
    }
    fn of(path: &Path, f: Option<File>, len: u64) -> ImageFile {
        ImageFile {
            path: path.into(),
            f,
            len,
            unread: None,
            #[cfg(feature = "native")]
            cold: vec![],
            #[cfg(feature = "native")]
            readers: None,
        }
    }
    pub fn rename(&mut self, to: PathBuf) -> io::Result<()> {
        std::fs::rename(&self.path, &to)?;
        self.path = to;
        Ok(())
    }
    /// Whether a page of it that stayed on the disk could not be read since (`read_cold`): the disk failed or gave something else
    /// than it gave when the file was checked. Whoever then fails to use the pages has a host's error, not a damaged file.
    pub fn unread(&self) -> bool {
        self.unread.as_ref().is_some_and(|u| u.load(std::sync::atomic::Ordering::Relaxed))
    }
    #[allow(clippy::len_without_is_empty)] // Of a file; nobody asks.
    pub fn len(&self) -> u64 {
        self.len
    }
    /// Append records and make them durable. On failure the file must be abandoned.
    pub fn append(&mut self, recs: impl IntoIterator<Item = impl AsRef<[u8]>>) -> io::Result<()> {
        let f = self.f.as_ref().ok_or_else(|| io::Error::other("a file that was read is never appended to"))?;
        let mut buf = Vec::new();
        for r in recs {
            let r = r.as_ref();
            if r.is_empty() || too_large(r.len().saturating_add(HEADER)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "a checkpoint record of {} bytes cannot be read back; with its header, at most {MAX_RECORD} bytes are allowed",
                        r.len()
                    ),
                ));
            }
            let at = self.len + buf.len() as u64;
            frame(&mut buf, at, r);
            if buf.len() > 4 << 20 {
                f.write_all_at(&buf, self.len)?;
                self.len += buf.len() as u64;
                buf.clear();
            }
        }
        f.write_all_at(&buf, self.len)?;
        self.len += buf.len() as u64;
        // PK_CKFLUSHLIES=1 takes a failed flush for one that worked: the control of `a_failed_checkpoint_taken_for_stored_is_noticed`.
        f.sync_data().or_else(|e| if snowglob_flake::switch("PK_CKFLUSHLIES").is_ok() { Ok(()) } else { Err(e) })
    }
    /// As `append`, for a checkpoint that takes the place of another file: it notes where the pages are that are only on the disk, for
    /// `take_over`.
    pub fn store(&mut self, mut recs: Records) -> io::Result<()> {
        let (mut at, mut cold) = (self.len, vec![]);
        self.append(std::iter::from_fn(|| {
            let r = recs.next_with(|f, i, p| {
                #[cfg(feature = "native")]
                disk::note(&mut cold, f, at + (HEADER + i) as u64, p);
                #[cfg(not(feature = "native"))]
                let _: (&mut Vec<()>, Frame, usize, &[u8; PAGE_SIZE]) = (&mut cold, f, i, p);
            })?;
            at += (HEADER + r.len()) as u64;
            Some(r)
        }))?;
        #[cfg(feature = "native")]
        (self.cold = cold);
        Ok(())
    }
    /// The file is durable under its name, and took the place of another one (`leave`). Pages of it that are still only in a file that
    /// was left are read from this one from now on, whoever shares them, so that the old one can go. Not before: until then a page's
    /// only durable copy is the old one. Pages in a file that is still somebody's stay there, or they would go from file to file with each
    /// copy's checkpoint. So do all pages of a file that has one which isn't in this one, such as a copy's that the session changed since:
    /// that file stays anyway, and with a part of its pages here this one would have to stay as well once it is replaced. `of` is the number of the key they count on, as `read_cold` says: pages of another key stay, too.
    /// Nothing is appended any more: the one descriptor is for these pages, and goes with the last of them.
    pub fn take_over(&mut self, of: u16) {
        let f = self.f.take();
        #[cfg(feature = "native")]
        if let Some(f) = f {
            self.readers = Some(disk::take_over(f, &self.path, std::mem::take(&mut self.cold), of));
        }
        #[cfg(not(feature = "native"))]
        let _ = (f, of);
    }
    /// `f` compares the `pages` that were read from this file with those of others, and may put others' frames in their place. The file stays
    /// open meanwhile, and after that only if one of those may be read from it later (`cold::also`).
    pub fn compare(&self, pages: &mut Pages, f: impl FnOnce(&mut Pages)) {
        #[cfg(feature = "native")]
        self.readers.iter().for_each(|r| r.keep(pages));
        f(pages);
        #[cfg(feature = "native")]
        self.readers.iter().for_each(disk::Readers::compared);
    }
    /// The file was replaced or is deleted. Pages that another file has too are read from that one; those that are only there are read
    /// from it until another file takes them over.
    pub fn leave(&self) {
        #[cfg(feature = "native")]
        self.readers.iter().for_each(disk::Readers::leave);
    }
    /// If pages are still read from it, `keep` makes what is dropped once it is closed: what counts its bytes, for a file without a name.
    pub fn until_closed<T: std::any::Any + Send + Sync>(&self, keep: impl FnOnce() -> T) {
        #[cfg(feature = "native")]
        if let Some(r) = &self.readers {
            r.until_closed(keep);
        }
        #[cfg(not(feature = "native"))]
        let _ = keep;
    }
    /// As `load`, for whoever wants nothing else. The pages of a large one stay where they are until somebody looks.
    /// The `ImageFile` comes back too, for whoever means to replace the file with a new checkpoint.
    pub fn read(path: &Path) -> io::Result<(ImageFile, Vec<u8>, Pages)> {
        #[cfg(feature = "native")]
        if std::fs::metadata(path)?.len() > in_memory() {
            return disk::read(path, |_| None);
        }
        ImageFile::load(path)
    }
    /// As `load`, but the pages stay on the disk until somebody looks at them, whatever the file's size.
    /// For a session's checkpoint, read back at a start: holding every page of every session in memory at
    /// once is what made a restart lose the sharing between copies. The `ImageFile` comes back as in `read`.
    /// `whose` is told the metadata first and gives the number of the key whose pages these are: a page read later counts on it, as it
    /// did when the whole file was read under `count_on`, and the limit of the process doesn't refuse it as a page of an image.
    pub fn read_cold(path: &Path, whose: impl FnOnce(&[u8]) -> u16) -> io::Result<(ImageFile, Vec<u8>, Pages)> {
        #[cfg(feature = "native")]
        return disk::read(path, |meta| Some(whose(meta)));
        #[cfg(not(feature = "native"))]
        ImageFile::load(path).inspect(|(_, meta, _)| _ = whose(meta))
    }
    /// Read the last commit. A file has its name only since it was complete: one that is damaged anywhere is refused, as what stands
    /// before the damage would be an older machine. Nothing is changed, and nothing can be appended: nobody knows whether what was read
    /// is on the disk (see `wal::settle`), so the next checkpoint is a new file.
    pub fn load(path: &Path) -> io::Result<(ImageFile, Vec<u8>, Pages)> {
        let f = File::open(path)?;
        let mut b = Vec::new();
        (&f).read_to_end(&mut b)?;
        let (mut at, mut end, mut meta) = (0, 0, None);
        let (mut pages, mut pending) = (Pages::default(), Pages::default());
        while let Some(body) = unframe_checkpoint(&b[at..], at as u64) {
            at += HEADER + body.len();
            if let Some(m) = absorb(body, &mut pending) {
                pages.0.extend(pending.0.drain());
                meta = Some(m);
                end = at;
            }
        }
        let whole = meta.filter(|_| end == b.len());
        let meta =
            whole.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, format!("damaged behind byte {end} of {}", b.len())))?.to_vec();
        Ok((ImageFile::of(path, Some(f), end as u64), meta, pages))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_checkpoint_record_that_cannot_be_read_is_refused() {
        let p = std::env::temp_dir().join(format!("snowglob-img-record-limit-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let mut f = ImageFile::create(&p).unwrap();
        let empty = f.append([b""]);
        let body = vec![COMMIT; crate::wal::MAX_RECORD];
        let large = f.append([&body]);
        let len = f.len();
        drop(f);
        let mut bytes = vec![];
        frame(&mut bytes, 0, &body);
        std::fs::write(&p, bytes).unwrap();
        let loaded = ImageFile::load(&p);
        let metadata = meta(&p);
        #[cfg(feature = "native")]
        let cold = disk::read(&p, |_| None);
        std::fs::remove_file(&p).unwrap();
        assert!(empty.is_err(), "an empty record was written");
        assert!(large.is_err(), "a record beyond the reader's limit was written");
        assert_eq!(len, 0, "a refused record changed the file");
        assert!(loaded.is_err(), "the in-memory reader accepted the record");
        assert!(metadata.is_none(), "the metadata reader accepted the record");
        #[cfg(feature = "native")]
        assert!(cold.is_err(), "the on-disk reader accepted the record");
    }
    /// A checkpoint is frozen, the session goes back to an older state, that is logged, and only then is the file written.
    #[test]
    fn a_late_checkpoint_has_what_the_log_relies_on() {
        let page = |c: u8| Frame::from_slice(&[c; 64]);
        let enc = |fr: &[&Frame], out: &mut Vec<u8>, s: &mut dyn PageSink| {
            fr.iter().for_each(|x| out.extend_from_slice(&s.page(x).to_le_bytes()))
        };
        let (kept, before, after) = (page(1), page(2), page(3));
        let mut pg = Pager::default();
        // Logged before the checkpoint's position: these records do not count later.
        pg.encode(false, |o, s| enc(&[&kept, &before], o, s));
        let frozen = [&kept, &after];
        // Since then: an undo.
        let log: Vec<_> = pg.encode(false, |o, s| enc(&[&kept, &before], o, s)).collect();
        let first = pg.restart(|o, s| enc(&frozen, o, s));
        // The same for a second checkpoint that waited behind the first.
        let second = pg.restart(|o, s| enc(&frozen, o, s));
        for file in [first, second] {
            let mut pages = Pages::default();
            let last = file.chain(log.iter().cloned()).filter_map(|r| absorb(&r, &mut pages).map(<[u8]>::to_vec)).last().unwrap();
            let found = last.chunks(8).map(|id| pages.page(u64::from_le_bytes(id.try_into().unwrap())).map(|f| unsafe { f.bytes() }[0]));
            assert_eq!(found.collect::<Vec<_>>(), [Some(1), Some(2)]);
        }
    }
    /// Every byte of a file is covered by the checksum of its record.
    /// The checkpointer goes on after a panic. If pages of a file that was never finished counted as stored, the log would only name them,
    /// and after a crash they'd be in no file at all.
    #[test]
    fn pages_of_a_store_that_crashed_are_stored_again() {
        let n = 3 * BATCH;
        let frames: Vec<Frame> = (0..n as u32).map(|i| Frame::from_slice(&(i + 1).to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|f| o.extend_from_slice(&s.page(f).to_le_bytes()));
        type Store = fn(Records) -> io::Result<()>;
        let ends: [(&str, Store); 3] = [
            ("crashed between two records", |mut r| {
                r.next();
                panic!("planted")
            }),
            ("crashed after the last one", |r| {
                r.for_each(drop);
                panic!("planted")
            }),
            ("failed", |_| Err(io::Error::other("planted"))),
        ];
        for (how, store) in ends {
            let mut p = Pager::default();
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| p.storing(|p| store(p.restart(enc)))));
            let (mut pages, mut meta) = (Pages::default(), None);
            p.encode(false, enc).for_each(|r| meta = absorb(&r, &mut pages).map(|m| m.to_vec()).or(meta.take()));
            let ids: Vec<u64> = meta.unwrap().chunks(8).map(|b| u64::from_le_bytes(b.try_into().unwrap())).collect();
            let missing = ids.iter().filter(|i| !pages.0.contains_key(i)).count();
            assert_eq!((ids.len(), missing), (n, 0), "{how}: pages that are named and stored nowhere");
            assert!(
                ids.iter().zip(&frames).all(|(i, f)| unsafe { pages.0[i].bytes() } == unsafe { f.bytes() }),
                "{how}: another page's contents"
            );
        }
    }
    #[test]
    fn a_damaged_page_is_never_read() {
        let p = std::env::temp_dir().join(format!("snowglob-img-bad-{}", std::process::id()));
        let frames: Vec<Frame> = (0..300u32).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let recs = Pager::default().encode(true, |o, s| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes())));
        ImageFile::create(&p).unwrap().append(recs).unwrap();
        let good = std::fs::read(&p).unwrap();
        assert_eq!(ImageFile::load(&p).unwrap().2 .0.len(), 300);
        for i in (0..good.len()).step_by(9973).chain([good.len() - 1]) {
            let mut b = good.clone();
            b[i] ^= 1 << (i % 8);
            std::fs::write(&p, &b).unwrap();
            assert!(ImageFile::load(&p).is_err(), "byte {i}");
        }
        std::fs::remove_file(p).unwrap();
    }
    /// Two at once in one directory, from one process or, in containers, from two with the same number: each has a file of its own.
    #[test]
    #[cfg(feature = "native")]
    fn images_unpacked_at_once() {
        let dir = std::env::temp_dir().join(format!("snowglob-at-once-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        // What a process that was killed at the wrong moment leaves, under the old name and under any other.
        std::fs::write(dir.join(format!("unpacking-{}.tmp", std::process::id())), [9; 100]).unwrap();
        std::thread::scope(|s| {
            for t in 1..=16u8 {
                let dir = &dir;
                s.spawn(move || {
                    for i in 0..50 {
                        let u = disk::Unpacked::new(dir).unwrap();
                        let f = u.put(&[t + i; 3 * PAGE_SIZE]).unwrap();
                        std::thread::yield_now();
                        assert!(f.iter().all(|f| unsafe { f.bytes() } == &[t + i; PAGE_SIZE]));
                    }
                });
            }
        });
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Files of an image that are damaged while it is unpacked, or exchanged for each other, are not read as if they were right.
    #[test]
    #[cfg(feature = "native")]
    fn unpacked_files_that_change_are_noticed() {
        let dir = std::env::temp_dir().join(format!("snowglob-spill-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let u = disk::Unpacked::new(&dir).unwrap();
        let v = u.put(&(0..4 * PAGE_SIZE).map(|i| (i / PAGE_SIZE) as u8).collect::<Vec<_>>()).unwrap();
        // The second is damaged, the third holds what the fourth should.
        u.file().write_all_at(&[7], PAGE_SIZE as u64 + 100).unwrap();
        u.file().write_all_at(&[3; PAGE_SIZE], 2 * PAGE_SIZE as u64).unwrap();
        let mut b = [0; PAGE_SIZE];
        assert_eq!(v.iter().map(|f| f.peek(&mut b)).collect::<Vec<_>>(), [true, false, false, true]);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The control of the test above: without the checksum of a page read later (PK_PAGENOSUM=1), as point 4 of the second outside
    /// review found it, the test fails.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn without_the_sum_changed_files_are_read() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_PAGENOSUM", "1");
            }
            let out = c.args(["--exact", "image::tests::unpacked_files_that_change_are_noticed"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("[true, true, true, true]"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// Pages that stay on the disk are the same ones, without memory until somebody looks, and a damaged file is noticed at once.
    #[test]
    #[cfg(feature = "native")]
    fn pages_on_the_disk() {
        let p = std::env::temp_dir().join(format!("snowglob-img-disk-{}", std::process::id()));
        let frames: Vec<Frame> = (1..=1000u32).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()));
        ImageFile::create(&p).unwrap().append(Pager::default().encode(true, enc)).unwrap();
        let (_, meta, all) = ImageFile::load(&p).unwrap();
        let (_f, m2, cold) = disk::read(&p, |_| None).unwrap();
        assert_eq!((&meta, all.0.len()), (&m2, cold.0.len()));
        assert!(cold.0.values().all(Frame::seems_cold));
        let mut b = [0; PAGE_SIZE];
        for (id, f) in &cold.0 {
            assert!(f.peek(&mut b) && f.seems_cold() && b == *unsafe { all.0[id].bytes() }, "page {id}");
            assert!(unsafe { f.bytes() } == unsafe { all.0[id].bytes() } && !f.seems_cold(), "page {id}");
        }
        let good = std::fs::read(&p).unwrap();
        for i in (0..good.len()).step_by(99_991).chain([good.len() - 1]) {
            let mut b = good.clone();
            b[i] ^= 1 << (i % 8);
            std::fs::write(&p, &b).unwrap();
            assert!(disk::read(&p, |_| None).is_err(), "byte {i}");
        }
        // It changes after it was read, wherever: each page is the one that was read then, or it cannot be read.
        std::fs::write(&p, &good).unwrap();
        let (_f, _, cold) = disk::read(&p, |_| None).unwrap();
        let f = File::options().write(true).open(&p).unwrap();
        let mut hit = 0;
        for i in (0..good.len()).step_by(4099) {
            f.write_all_at(&[good[i] ^ 1 << (i % 8)], i as u64).unwrap();
        }
        for (id, f) in &cold.0 {
            match f.peek(&mut b) {
                true => assert_eq!(b, *unsafe { all.0[id].bytes() }, "page {id} is another one"),
                false => hit += 1,
            }
        }
        assert!(hit > 900, "only {hit} of 1000 pages were damaged: the test shows little");
        // It shrinks after it was read: no zeroes in the place of what is gone.
        std::fs::write(&p, &good).unwrap();
        let (_f, _, cold) = disk::read(&p, |_| None).unwrap();
        File::options().write(true).open(&p).unwrap().set_len(5000).unwrap();
        assert!(cold.0.values().filter(|f| f.peek(&mut b)).count() <= 1);
        std::fs::remove_file(p).unwrap();
    }
    /// `read_cold` keeps the pages on the disk whatever the file's size, and gives back the `ImageFile`
    /// as `load` does, so that a session's file can be replaced by a new checkpoint after a start.
    #[test]
    #[cfg(feature = "native")]
    fn read_cold_keeps_pages_on_the_disk() {
        let p = std::env::temp_dir().join(format!("snowglob-img-cold-{}", std::process::id()));
        let frames: Vec<Frame> = (1..=100u32).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()));
        ImageFile::create(&p).unwrap().append(Pager::default().encode(true, enc)).unwrap();
        let (loaded, meta, pages) = ImageFile::load(&p).unwrap();
        let (cold_file, meta2, cold) = ImageFile::read_cold(&p, |_| 0).unwrap();
        assert_eq!((&meta, pages.0.len()), (&meta2, cold.0.len()));
        assert_eq!(cold_file.path, loaded.path);
        assert_eq!(cold_file.len(), loaded.len(), "the length is where a new record would go");
        assert!(cold.0.values().all(Frame::seems_cold), "every page stays on the disk");
        for (id, f) in &pages.0 {
            assert_eq!(unsafe { cold.0[id].bytes() }, unsafe { f.bytes() }, "page {id}");
        }
        std::fs::remove_file(p).unwrap();
    }
    /// A session read back keeps one descriptor of its file open, for its pages on the disk, as `load` kept one: not two. Each session
    /// read at a start holds it for as long as it has such pages, and descriptors are what limits the confined processes of the host.
    /// What comes back as the `ImageFile` is never appended to, and is refused if somebody tries.
    #[test]
    #[cfg(feature = "native")]
    fn a_file_read_cold_is_open_once() {
        let p = std::env::temp_dir().join(format!("snowglob-img-once-{}", std::process::id()));
        let frames: Vec<Frame> = (1..=10u32).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()));
        ImageFile::create(&p).unwrap().append(Pager::default().encode(true, enc)).unwrap();
        // Other tests open their own files meanwhile, never this one.
        let open =
            || std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter(|e| std::fs::read_link(e.path()).is_ok_and(|l| l == p)).count();
        let (mut file, _, cold) = ImageFile::read_cold(&p, |_| 0).unwrap();
        assert_eq!(open(), 1, "descriptors of the file while its pages are on the disk");
        assert!(file.append([b"more"]).is_err(), "a file that was read is never appended to");
        assert_eq!(std::fs::metadata(&p).unwrap().len(), file.len(), "and is unchanged");
        drop(cold);
        assert_eq!(open(), 0);
        drop(file);
        std::fs::remove_file(p).unwrap();
    }
    /// A new file takes the cold pages of the one it replaces over: each is read from its place there, across records, and checked there.
    /// The old file is closed then, and one that was not left keeps its pages.
    #[test]
    #[cfg(feature = "native")]
    fn a_new_file_takes_cold_pages_over() {
        let p = |n: u32| std::env::temp_dir().join(format!("snowglob-img-over-{n}-{}", std::process::id()));
        let n = 2 * BATCH as u32 + 100;
        let frames: Vec<Frame> = (1..=n).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()));
        ImageFile::create(&p(0)).unwrap().append(Pager::default().encode(true, enc)).unwrap();
        let open = |p: &Path| {
            let links = std::fs::read_dir("/proc/self/fd").unwrap().flatten().filter_map(|e| std::fs::read_link(e.path()).ok());
            links.filter(|l| l.to_string_lossy().trim_end_matches(" (deleted)") == p.to_string_lossy()).count()
        };
        let (old, _, pages) = ImageFile::read_cold(&p(0), |_| 3).unwrap();
        // One was read before, so it is only copied.
        assert!(unsafe { pages.0.values().next().unwrap().read() }.is_ok());
        let mut pager = Pager::from_pages(&pages);
        let mut next = |i: u32| {
            let mut f = ImageFile::create(&p(i)).unwrap();
            f.store(pager.restart(|_, _| ())).unwrap();
            f
        };
        let (mut copy, mut new) = (next(1), next(2));
        copy.take_over(3);
        assert_eq!((open(&p(0)), open(&p(1))), (1, 0), "a file that was not left keeps its pages");
        old.leave();
        new.take_over(3);
        assert_eq!((open(&p(0)), open(&p(2))), (0, 1), "the old file is closed, and the new one open once");
        assert_eq!(pages.0.values().filter(|f| f.seems_cold()).count(), n as usize - 1, "nothing was read into memory");
        let (_, _, want) = ImageFile::load(&p(0)).unwrap();
        let same = |f: &Frame, id: &u64| {
            let mut b = [0; PAGE_SIZE];
            f.peek(&mut b).then(|| b == *unsafe { want.0[id].bytes() })
        };
        assert!(pages.0.iter().all(|(id, f)| same(f, id) == Some(true)), "another page's contents");
        // The new file is damaged behind our back: a page is refused, never another one.
        let size = std::fs::metadata(p(2)).unwrap().len();
        let f = File::options().read(true).write(true).open(p(2)).unwrap();
        let mut b = vec![0; size as usize];
        f.read_exact_at(&mut b, 0).unwrap();
        b.rotate_left(8 + PAGE_SIZE);
        f.write_all_at(&b, 0).unwrap();
        let cold: Vec<_> = pages.0.iter().filter(|(_, f)| f.seems_cold()).map(|(id, f)| same(f, id)).collect();
        assert!(cold.iter().all(|s| *s != Some(false)) && cold.contains(&None), "a page of another place was taken");
        drop((f, pager, pages));
        assert_eq!(open(&p(2)), 0);
        (0..3).for_each(|i| std::fs::remove_file(p(i)).unwrap());
    }
    /// A page of a file read with its pages on the disk that the disk doesn't give later is told to whoever holds the file: at a start
    /// that is the host's error, not a damaged file, and the file must be left alone (the disk suite found it renamed to `.bad` after one
    /// read failed while the session was decoded).
    #[test]
    #[cfg(feature = "native")]
    fn a_page_that_cannot_be_read_later_is_told() {
        let p = std::env::temp_dir().join(format!("snowglob-img-unread-{}", std::process::id()));
        let frames: Vec<Frame> = (1..=4u32).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let enc = |o: &mut Vec<u8>, s: &mut dyn PageSink| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()));
        ImageFile::create(&p).unwrap().append(Pager::default().encode(true, enc)).unwrap();
        let (file, _, cold) = ImageFile::read_cold(&p, |_| 0).unwrap();
        let (good, _, _good_pages) = ImageFile::read_cold(&p, |_| 0).unwrap();
        assert!(!file.unread(), "nothing was read yet");
        assert!(unsafe { cold.0.values().next().unwrap().read() }.is_ok());
        assert!(!file.unread(), "a page that was read");
        // The disk gives something else now than it gave when the file was checked.
        let size = std::fs::metadata(&p).unwrap().len();
        File::options().write(true).open(&p).unwrap().write_all_at(&vec![0x5a; size as usize], 0).unwrap();
        assert!(cold.0.values().any(|f| unsafe { f.read() }.is_err()), "the control: a page cannot be read");
        assert!(file.unread(), "and whoever holds the file is told");
        assert!(!good.unread(), "only who read it");
        std::fs::remove_file(p).unwrap();
    }
    #[test]
    fn incremental_and_torn() {
        let p = std::env::temp_dir().join(format!("snowglob-img-{}", std::process::id()));
        let mut frames: Vec<Frame> = (0..600).map(|i| Frame::from_slice(&[(i % 255) as u8 + 1; 64])).collect();
        let mut pg = Pager::default();
        let mut f = ImageFile::create(&p).unwrap();
        let enc =
            |fr: &[Frame], out: &mut Vec<u8>, s: &mut dyn PageSink| fr.iter().for_each(|x| out.extend_from_slice(&s.page(x).to_le_bytes()));
        let a: Vec<_> = pg.encode(false, |o, s| enc(&frames, o, s)).collect();
        assert_eq!(a.len(), 4);
        f.append(a.clone()).unwrap();
        unsafe { frames[3].make_mut()[0] = 200 };
        let b: Vec<_> = pg.encode(false, |o, s| enc(&frames, o, s)).collect();
        assert_eq!(b[0].len(), 1 + 8 + PAGE_SIZE);
        f.append(b.clone()).unwrap();
        let check = |want: u8| {
            let (_, meta, mut pages) = ImageFile::load(&p).unwrap();
            let id = u64::from_le_bytes(meta[24..32].try_into().unwrap());
            assert_eq!(unsafe { pages.page(id).unwrap().bytes() }[0], want);
            assert_eq!(meta.len(), 600 * 8);
        };
        check(200);
        // Never the state of before, as if that were the machine: a file is whole or it is none. And it is left as it was found.
        let n = f.len();
        f.f.as_ref().unwrap().set_len(n - 5).unwrap();
        assert!(ImageFile::load(&p).is_err());
        assert_eq!(std::fs::metadata(&p).unwrap().len(), n - 5);
        std::fs::remove_file(p).unwrap();
    }
    /// Three states in one file, and damage anywhere: it is refused, or it is the last state.
    #[test]
    fn damage_never_gives_another_machine() {
        let p = std::env::temp_dir().join(format!("snowglob-img-noise-{}", std::process::id()));
        let (mut pg, mut f) = (Pager::default(), ImageFile::create(&p).unwrap());
        let state = |n: u8| -> Vec<Frame> { (1..4).map(|i| Frame::from_slice(&[i * n; 30])).collect() };
        for n in 1..4 {
            let fr = state(n);
            let recs: Vec<_> = pg.encode(false, |o, s| fr.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes()))).collect();
            f.append(recs).unwrap();
        }
        let read = || {
            let (_, meta, mut pages) = ImageFile::load(&p).ok()?;
            Some(
                meta.chunks(8)
                    .map(|i| unsafe { pages.page(u64::from_le_bytes(i.try_into().unwrap())).unwrap().bytes() }[0])
                    .collect::<Vec<_>>(),
            )
        };
        let good = std::fs::read(&p).unwrap();
        assert_eq!(read(), Some(vec![3, 6, 9]));
        let (mut r, one) = (crate::noise::Noise::new(), good.len() / 3);
        for _ in 0..crate::noise::rounds(2000) {
            // Mostly at the edges of the records, where the lengths are.
            let at = [0, one, 2 * one, r.below(good.len())][r.below(4)];
            let end = (at + 40).min(good.len());
            let b = [&good[..at], &r.damage(&good[at..end], &[&good[..40]]), &good[end..]].concat();
            std::fs::write(&p, &b).unwrap();
            let got = read();
            #[cfg(feature = "native")]
            assert_eq!(disk::read(&p, |_| None).is_ok(), got.is_some(), "the two readers differ about a damaged file");
            assert!(got.is_none() || b == good, "{got:?} from a damaged file");
            assert!(std::fs::read(&p).unwrap() == b, "reading changed the file");
        }
        std::fs::remove_file(p).unwrap();
    }
    /// The pages of a machine are not all copied before the first one is written.
    #[test]
    #[cfg(target_os = "linux")]
    fn pages_are_copied_as_they_are_written() {
        // A process of its own: other tests allocate meanwhile.
        const MARK: &str = "SNOWGLOB_TEST_PEAK";
        if std::env::var_os(MARK).is_none() {
            let me = std::thread::current().name().unwrap().to_string();
            let o = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &me, "--nocapture"])
                .env(MARK, "1")
                .output()
                .unwrap();
            assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            return;
        }
        // The most this process ever had, in MiB.
        let most = || {
            let s = std::fs::read_to_string("/proc/self/status").unwrap();
            let l = s.lines().find(|l| l.starts_with("VmHWM")).unwrap();
            l.split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() / 1024
        };
        let frames: Vec<Frame> = (0..32u32 << 10).map(|i| Frame::from_slice(&i.to_le_bytes())).collect();
        let p = std::env::temp_dir().join(format!("snowglob-img-peak-{}", std::process::id()));
        let was = most();
        let recs = Pager::default().encode(true, |o, s| frames.iter().for_each(|x| o.extend_from_slice(&s.page(x).to_le_bytes())));
        ImageFile::create(&p).unwrap().append(recs).unwrap();
        let more = most() - was;
        assert_eq!(ImageFile::load(&p).unwrap().2 .0.len(), frames.len());
        std::fs::remove_file(p).unwrap();
        println!("{more} MiB more for 128 MiB of pages");
        assert!(more < 40, "writing 128 MiB of pages took {more} MiB");
    }
}
