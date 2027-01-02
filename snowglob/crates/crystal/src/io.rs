//! Reading, writing, readiness and the small descriptor types.
use crate::guest::Reach;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use snowglob_fs::{cap, Errno, Ino};

use crate::guest::{Iov, MAX_RW};
use crate::kern::{regs, Machine, Res, BLOCK, BUSY, COPY_SHIFT, K, MORE};
use crate::pipe::{Pipe, PAGE};
use crate::signal::*;
use crate::state::*;
use crate::time::Limit;
use crate::vfs::*;
use crate::Event;

/// Entries in all epoll sets together.
const WATCHES: usize = 1 << 18;
/// Edges in the longest chain of sets in sets, as Linux's `EP_MAX_NESTS`.
pub(crate) const EP_NESTS: u32 = 4;
/// How many ways there may be from a file up to sets that nobody holds, by the number of sets above the one that holds the file
/// (Linux's `path_limits`; with none above there is no limit).
const EP_PATHS: [u32; EP_NESTS as usize + 1] = [u32::MAX, 500, 100, 50, 10];

/// What one call has already looked into. A set can be held by many ways, more than K^4 with K descriptors for each set, so
/// each is looked at once.
#[derive(Default)]
pub struct Walk {
    /// Sets, whether they are ready, and their news (see `ep_news`) where it was asked for.
    ready: BTreeMap<u32, (bool, Option<u64>)>,
    /// Whether the file now looked at is watched with EPOLLET, so that a set must say its news.
    news: bool,
    /// Sets, and files with whether writing is waited for, whose channels are noted.
    sets: BTreeSet<u32>,
    files: BTreeSet<(u32, bool)>,
    /// Entries of sets looked at, to be counted as work.
    looked: u64,
}

/// What one look down and up the sets in sets has found.
#[derive(Default)]
struct Nest {
    /// Edges in the longest chain that starts at a set.
    down: BTreeMap<u32, u32>,
    /// The files below that are no sets.
    files: BTreeSet<u32>,
    /// The ways from a set up to sets that nobody holds, by their length. None: longer than allowed.
    up: BTreeMap<u32, Option<[u32; EP_NESTS as usize + 1]>>,
    looked: u64,
}
/// Copying to or from a file gives up the lock after so many bytes: nobody waits longer for one call.
pub const STEP: u64 = 1 << 20;
/// Most bytes one pass of a system call hands to the host.
const HOST_CHUNK: usize = 256 << 10;

pub const IN: u32 = 1;
pub const PRI: u32 = 2;
pub const OUT: u32 = 4;
pub const ERR: u32 = 8;
pub const HUP: u32 = 0x10;
pub const NVAL: u32 = 0x20;
pub const RDNORM: u32 = 0x40;
pub const WRNORM: u32 = 0x100;
pub const WRBAND: u32 = 0x200;
pub const RDHUP: u32 = 0x2000;
pub const RD: u32 = IN | RDNORM;
pub const WR: u32 = OUT | WRNORM;
const ONESHOT: u32 = 1 << 30;
const ET: u32 = 1 << 31;

pub const MSG_PEEK: u64 = 2;
pub const MSG_TRUNC: u64 = 0x20;
pub const MSG_DONTWAIT: u64 = 0x40;
pub const MSG_WAITALL: u64 = 0x100;
pub const MSG_MORE: u64 = 0x8000;
pub const MSG_NOSIGNAL: u64 = 0x4000;
pub const MSG_CMSG_CLOEXEC: u64 = 0x4000_0000;

#[cfg(feature = "native")]
fn herd() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| snowglob_flurry::mem::switch("PK_HERD").is_ok())
}
#[cfg(not(feature = "native"))]
fn herd() -> bool {
    false
}
/// Of an open with these flags that waits at a FIFO: its pipe, and whether it counts there as a reader and as a writer. `done` is that of
/// its thread: the number of the pipe plus 1, and in the lower half how often the other side had been opened.
pub(crate) fn opening(done: u64, flags: u32) -> Option<(u32, bool, bool)> {
    Some((((done >> 32) as u32).checked_sub(1)?, flags & O_ACCMODE != O_WRONLY, flags & O_ACCMODE != 0))
}
/// Has the other side come to this pipe since an open, as a reader if `r`, began to wait there? Then the open has succeeded, as Linux's
/// `wait_for_partner` has it: also if the other side has gone again, and whatever became due before the thread had its next turn.
fn partner_came(q: &Pipe, done: u64, r: bool) -> bool {
    let (there, opens) = if r { (q.writers, q.wopens) } else { (q.readers, q.ropens) };
    there != 0 || opens as u32 != done as u32
}
impl Machine {
    /// The call `nr` of this thread ends without a file. If it is an open that waits at a FIFO, it is no longer counted there.
    fn open_ends(&mut self, tid: u32, nr: u64, flags: u32) {
        let Some(t) = self.tasks.get_mut(tid).filter(|t| nr == 56 && t.in_sys) else { return };
        if let Some((p, r, w)) = opening(std::mem::take(&mut t.done), flags) {
            self.drop_pipe(p, r, w);
        }
    }
    /// Is the call `nr`, which has come as far as `done`, an open whose other side came to its FIFO?
    pub(crate) fn fifo_opened(&self, nr: u64, flags: u32, done: u64) -> bool {
        let at = opening(done, flags).filter(|_| nr == 56);
        at.is_some_and(|(p, r, _)| self.pipes.get(p).is_some_and(|q| q.fifo != 0 && partner_came(q, done, r)))
    }
    /// The same for a thread that isn't here: it ends, or its process stops. Was it such an open?
    pub(crate) fn leaves_fifo(&mut self, tid: u32) -> bool {
        let Some(t) = self.tasks.get(tid).filter(|t| tid != self.cur && t.in_sys && t.done != 0) else { return false };
        let (nr, a) = crate::waits::call(t);
        self.open_ends(tid, nr, a[2] as u32);
        nr == 56
    }
}
impl K<'_> {
    /// Linux moves the bytes of a pipe, a stream or a terminal in pieces, and a piece that cannot be read to its end not
    /// at all. Of the bytes of one call, `n` from `done` on were read where `want` were wanted: how many of them count.
    /// Pieces are `step` long, the first one `first`.
    pub fn pieces(&mut self, iov: &Iov, done: usize, n: usize, want: usize, (first, step): (usize, usize)) -> Result<usize, Errno> {
        let (end, len) = (done + n, iov.len());
        let (from, to) = if end < first { (0, first) } else { (end - (end - first) % step, end - (end - first) % step + step) };
        if n == want && (end == from || end == len || self.readable(iov, end, to.min(len))) {
            return Ok(n);
        }
        Some(from.saturating_sub(done)).filter(|n| *n > 0).ok_or(Errno::EFAULT)
    }
    /// Bytes that earlier steps of this call have copied.
    pub fn did(&self) -> u64 {
        if self.done & BUSY != 0 {
            self.done & !BUSY
        } else {
            0
        }
    }
    /// After a step of `n` bytes: go on after giving up the lock, or the result.
    pub fn copied(&mut self, n: u64, len: u64) -> Res {
        let all = self.did() + n;
        if n < STEP || all >= len {
            return Ok(all);
        }
        self.done = all | BUSY;
        Err(MORE)
    }
    /// Hand everything in the user buffers to the host, in pieces of bounded size.
    pub fn write_host(&mut self, iov: &Iov, step: usize, event: impl FnOnce(Vec<u8>) -> Event) -> Res {
        let done = self.done as usize;
        let want = (iov.len() - done.min(iov.len())).min(HOST_CHUNK);
        let mut data = Vec::new();
        let r = self.gather(iov, done, want, |p| p.push_to(&mut data));
        let n = match r.and_then(|n| self.pieces(iov, done, n, want, (step, step))) {
            Ok(n) => n,
            Err(_) if done > 0 => return Ok(done as u64),
            Err(e) => return Err(e),
        };
        data.truncate(n);
        if n > 0 {
            self.m.emit(event(data));
        }
        self.done = (done + n) as u64;
        // An unmapped tail cannot appear later. The list may have become shorter than what is already out: another thread writes to it.
        if n < want || done + n >= iov.len() {
            Ok(self.done)
        } else {
            Err(MORE)
        }
    }
    /// Move bytes from a queue to the user buffers, in pieces of `step`: one for which there is no memory stays.
    pub fn drain_to(&mut self, q: &mut VecDeque<u8>, iov: &Iov, skip: usize, max: usize, step: usize, peek: bool) -> Result<usize, Errno> {
        let want = q.len().min(iov.len().saturating_sub(skip)).min(max);
        let (a, b) = q.as_slices();
        let a = &a[..a.len().min(want)];
        let b = &b[..want - a.len()];
        let mut n = self.scatter(iov, skip, a)?;
        if n == a.len() && !b.is_empty() {
            n += self.scatter(iov, skip + n, b).unwrap_or(0);
        }
        if n < want {
            n -= n % step;
            if n == 0 {
                return Err(Errno::EFAULT);
            }
        }
        if !peek {
            q.drain(..n);
        }
        Ok(n)
    }

    /// What a descriptor can't do for a read at `at`, said before anything else is looked at: readv and preadv say it before they
    /// read their list of places, as Linux's `vfs_readv` and `do_preadv` do.
    pub fn may_read(&self, id: u32, at: Option<u64>) -> Result<(), Errno> {
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        if matches!(f.kind, FileKind::Path(_)) {
            return Err(Errno::EBADF);
        }
        // Without a position first: also the end of a pipe that is for writing.
        if at.is_some()
            && !matches!(
                f.kind,
                FileKind::Reg
                    | FileKind::Dir
                    | FileKind::Text(_)
                    | FileKind::ProcFile(_)
                    | FileKind::Maps(..)
                    | FileKind::IdMap(..)
                    | FileKind::Zero
                    | FileKind::Null
                    | FileKind::PosixMsgQ(_)
            )
        {
            return Err(Errno::ESPIPE);
        }
        let readable = match f.kind {
            FileKind::Pipe(_, read, _) => read,
            _ => !crate::vfs::no_read(f.flags),
        };
        if !readable {
            return Err(Errno::EBADF);
        }
        // Nothing can be read from these at all: Linux's `FMODE_CAN_READ`, also for a read of no bytes.
        if matches!(f.kind, FileKind::Epoll(_) | FileKind::Pidfd(_)) {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
    pub fn read_file(&mut self, id: u32, iov: &Iov, at: Option<u64>) -> Res {
        self.may_read(id, at)?;
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        iov.outside()?;
        let nb = f.flags & O_NONBLOCK != 0;
        if at.is_some_and(|a| a > i64::MAX as u64) {
            return Err(Errno::EINVAL);
        }
        let len = iov.len();
        // No file goes on behind the last position there is.
        if at.is_some_and(|a| a.saturating_add(len as u64) > i64::MAX as u64) {
            return Err(Errno::EINVAL);
        }
        let did = self.did();
        if did > 0 && !matches!(f.kind, FileKind::Reg | FileKind::Zero | FileKind::Full | FileKind::Random) {
            // Another thread put something else behind the descriptor.
            return Ok(did);
        }
        match f.kind {
            FileKind::Reg => {
                // Without `at`, each step starts where the file stands: nothing is read twice, whoever else reads.
                let (ino, pos, m) = (f.ino, at.map_or(f.pos, |a| a.saturating_add(did)), f.m);
                let quiet = f.flags & crate::vfs::O_NOATIME != 0;
                if pos.checked_add((iov.len() - did as usize) as u64).is_none_or(|e| e > i64::MAX as u64) {
                    return Err(Errno::EINVAL);
                }
                let n = self.read_reg(ino, iov, pos)?;
                if n > 0 {
                    self.m.note(ino, crate::inotify::ACCESS);
                }
                // A read that finds nothing, at the end or of an empty file, is an access too; one that asks for nothing is none.
                if len > 0 && !quiet {
                    self.update_atime(ino, m);
                }
                if at.is_none() && n > 0 {
                    if let Some(f) = self.m.files.get_mut(id) {
                        f.pos = pos + n;
                    }
                }
                self.copied(n, len as u64)
            }
            FileKind::Pipe(p, true, _) => {
                if len == 0 {
                    return Ok(0);
                }
                let q = self.m.pipes.get(p).ok_or(Errno::EBADF)?;
                if q.is_empty() {
                    let ended = q.writers == 0;
                    self.m.sigio_only(Chan::PipeW(p));
                    if ended {
                        return Ok(0);
                    }
                    return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::PipeR(p)) });
                }
                // As Linux's `pipe_read`, a writer that waits with EPOLLET hears of a read only when it makes room where none was.
                let (was_full, want) = (self.m.pipe_room(q) == 0, q.ahead(len));
                let q = self.m.pipes.get_mut(p).ok_or(Errno::EBADF)?;
                let mut buf = q.take();
                let r = self.drain_to(&mut buf, iov, 0, want, 1, true);
                let q = self.m.pipes.get_mut(p).ok_or(Errno::EBADF)?;
                let (n, freed) = q.read(buf, r.unwrap_or(0), want);
                q.wgen = q.wgen.wrapping_add((was_full && freed) as u64);
                self.m.wake(Chan::PipeW(p));
                if n == 0 {
                    return Err(Errno::EFAULT);
                }
                Ok(n as u64)
            }
            // Nothing asked for: Linux doesn't even look at the socket.
            FileKind::Sock(_) if len == 0 => Ok(0),
            FileKind::Sock(s) => {
                let r = self.sock_recv(s, iov, if nb { MSG_DONTWAIT } else { 0 })?;
                // Descriptors that nobody took are closed.
                self.m.drop_files(r.files);
                Ok(r.n as u64)
            }
            FileKind::Null | FileKind::HostOut(..) => Ok(0),
            FileKind::Zero | FileKind::Full => {
                let z = [0u8; 4096];
                self.fill(iov, len, |_, b| b.copy_from_slice(&z[..b.len()]))
            }
            FileKind::Random => self.fill(iov, len, |k, b| k.m.rng.fill(b)),
            FileKind::Text(_) | FileKind::ProcFile(_) | FileKind::IdMap(..) | FileKind::PosixMsgQ(_) => {
                let pos = at.unwrap_or(f.pos);
                let t = match &f.kind {
                    FileKind::Text(t) => t.clone(),
                    FileKind::IdMap(_, _, o) => o.0.clone(),
                    FileKind::ProcFile(p) => self.proc_text(f.m, *p)?.into(),
                    FileKind::PosixMsgQ(q) => self.mq_status(*q)?.into(),
                    _ => return Err(Errno::EBADF),
                };
                let n = self.scatter(iov, 0, t.get(pos as usize..).unwrap_or(&[]))?;
                if at.is_none() {
                    if let Some(f) = self.m.files.get_mut(id) {
                        f.pos += n as u64;
                    }
                }
                Ok(n as u64)
            }
            FileKind::Maps(p, from, ref rest) => {
                let (m, pos, rest) = (f.m, at.unwrap_or(f.pos), rest.clone());
                let (from, rest) = if at.is_some() { self.maps_seek(m, p, pos) } else { (from, rest.to_vec()) };
                let (mut piece, from, mut left) = self.maps_piece(m, p, from, &rest, len.min(4096));
                let n = self.scatter(iov, 0, &piece)?;
                if at.is_none() {
                    // What did not reach the program is what comes next.
                    left.splice(0..0, piece.drain(n..));
                    self.keep_maps(id, p, from, left, pos.saturating_add(n as u64))?;
                }
                Ok(n as u64)
            }
            FileKind::Event(e) => {
                if self.m.eventfds.get(e).is_some_and(|e| e.notes.is_some()) {
                    return self.read_notes(e, iov, nb);
                }
                if len < 8 {
                    return Err(Errno::EINVAL);
                }
                let ev = self.m.eventfds.get(e).ok_or(Errno::EBADF)?;
                if ev.count == 0 {
                    return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::Event(e)) });
                }
                let v = if ev.sema { 1 } else { ev.count };
                // The count is gone, also where the reader has no room for it.
                let n = self.scatter(iov, 0, &v.to_le_bytes());
                if let Some(ev) = self.m.eventfds.get_mut(e) {
                    ev.count -= v;
                    ev.gen += 1;
                }
                self.m.wake(Chan::Event(e));
                if n? < 8 {
                    Err(Errno::EFAULT)
                } else {
                    Ok(8)
                }
            }
            FileKind::Timer(t) => {
                if len < 8 {
                    return Err(Errno::EINVAL);
                }
                let tm = self.m.timerfds.get_mut(t).ok_or(Errno::EBADF)?;
                if tm.fired == 0 {
                    return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::Timer(t)) });
                }
                let v = std::mem::take(&mut tm.fired);
                self.scatter(iov, 0, &v.to_le_bytes())?;
                Ok(8)
            }
            FileKind::Signal(mask) => {
                if len < 128 {
                    return Err(Errno::EINVAL);
                }
                let mut n = 0;
                while n + 128 <= len {
                    let Some(s) = self.take_signal(mask) else { break };
                    let mut b = [0u8; 128];
                    let mut w = |o: usize, d: &[u8]| b[o..o + d.len()].copy_from_slice(d);
                    w(0, &s.sig.to_le_bytes());
                    w(8, &s.code.to_le_bytes());
                    if crate::fasync::is_poll(&s) {
                        // ssi_fd and ssi_band, as `fasync::tell_owner` keeps them.
                        w(20, &(s.val as u32).to_le_bytes());
                        w(28, &s.pid.to_le_bytes());
                    } else {
                        w(12, &s.pid.to_le_bytes());
                        w(16, &s.uid.to_le_bytes());
                        w(40, &(s.val as u32).to_le_bytes());
                        w(44, &(s.val as u32).to_le_bytes());
                        w(48, &s.val.to_le_bytes());
                    }
                    self.scatter(iov, n, &b)?;
                    n += 128;
                }
                if n == 0 {
                    let pid = self.pid();
                    return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::Signal(pid)) });
                }
                Ok(n as u64)
            }
            FileKind::Tty(t) => self.tty_read(t, iov, nb),
            FileKind::Ptm(t) => self.ptm_read(t, iov, nb),
            FileKind::Dir | FileKind::ProcDir(_) => Err(Errno::EISDIR),
            FileKind::Epoll(_) | FileKind::Pidfd(_) => Err(Errno::EINVAL),
            FileKind::Path(_) | FileKind::Pipe(..) => Err(Errno::EBADF),
        }
    }
    /// Produce `len` bytes in pieces.
    fn fill(&mut self, iov: &Iov, len: usize, mut f: impl FnMut(&mut Self, &mut [u8])) -> Res {
        let did = self.did() as usize;
        let left = len.saturating_sub(did).min(STEP as usize);
        let mut done = 0;
        let mut b = [0u8; 4096];
        while done < left {
            let n = (left - done).min(4096);
            f(self, &mut b[..n]);
            match self.scatter(iov, did + done, &b[..n]) {
                Ok(0) => break,
                Ok(n) => done += n,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
        }
        self.copied(done as u64, len as u64)
    }
    fn read_reg(&mut self, ino: Ino, iov: &Iov, pos: u64) -> Res {
        let size = self.m.fs.stat(ino)?.size;
        if pos >= size {
            return Ok(0);
        }
        let alias = self.mm().maps_ino(ino) && !direct();
        let mut c = iov.seek(self.did());
        let mut done = 0u64;
        while let Some((va, n)) = iov.chunk(&mut c) {
            let n = n.min((size - pos - done).min(4096).min(STEP - done) as usize);
            if n == 0 {
                break;
            }
            match self.load_file(va, n, ino, pos + done, alias) {
                Ok(r) => _ = r?,
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
            }
            done += n as u64;
        }
        self.cpu.icount += done >> COPY_SHIFT;
        Ok(done)
    }
    /// Atime of a file that was read, as the mount's flags say: never under `noatime` or through a read-only mount, not for a
    /// directory under `nodiratime`, always under `strictatime`, and under `relatime` (the default)
    /// only when atime is behind mtime or ctime or a day old. ctime does not move, as on Linux.
    pub(crate) fn update_atime(&mut self, ino: Ino, m: u32) {
        use crate::mount::{MS_NOATIME, MS_NODIRATIME, MS_RDONLY, MS_RELATIME};
        let flags = self.m.mnt_flags(m);
        if flags & (MS_NOATIME | MS_RDONLY) != 0 {
            return;
        }
        let Ok(s) = self.m.fs.stat(ino) else { return };
        if flags & MS_NODIRATIME != 0 && s.kind == snowglob_fs::Kind::Dir {
            return;
        }
        let now = self.wall() as i64;
        // Relatime: only what is behind or a day old. A mount keeps MS_RELATIME unless it was made `noatime` or
        // `strictatime` (mount.rs), as Linux's MNT_RELATIME; without it, and without MS_NOATIME, atime is strict.
        let fresh = s.atime > s.mtime && s.atime > s.ctime && now.saturating_sub(s.atime) < 24 * 60 * 60 * 1_000_000_000;
        if flags & MS_RELATIME != 0 && fresh {
            return;
        }
        if s.atime != now {
            let _ = self.fsw().touch_atime(ino);
        }
    }
    /// Writing removes the file's set-id bits, unless the writer has CAP_FSETID in the first user
    /// namespace. A root of a user namespace of its own does not keep them, as Linux's capable() asks
    /// for the capability over the whole machine here, not only in the namespace.
    pub fn drop_suid(&mut self, ino: Ino) {
        // The control of `set_id_bits_after_calls` (abi.rs): PK_SETIDKEPT=1 leaves them.
        if self.cred().has_all(cap::FSETID) || snowglob_flurry::mem::switch("PK_SETIDKEPT").is_ok() {
            return;
        }
        let Ok(st) = self.m.fs.stat(ino) else { return };
        // The set-user-ID bit always goes; the set-group-ID bit unless the writer is in the file's group and it has no
        // group-execute bit (mandatory record locking, which gave that a meaning, left Linux in 5.15). As `without_suid`.
        let sgid = st.mode & 0o2000 != 0 && (st.mode & 0o10 != 0 || !self.cred().in_group(st.gid));
        let drop = (st.mode & 0o4000) | if sgid { 0o2000 } else { 0 };
        if drop != 0 {
            let to = st.mode & 0o7777 & !drop;
            let _ = self.fsw().chmod(ino, to, &snowglob_fs::Cred::root());
        }
    }
    fn write_reg(&mut self, ino: Ino, iov: &Iov, pos: u64) -> Res {
        let limit = self.proc().rlimits.get(1).map_or(u64::MAX, |r| r.0).min(i64::MAX as u64);
        let len = iov.len() as u64;
        if self.did() > 0 && pos >= limit {
            return Ok(0);
        }
        if len > 0 && pos >= limit {
            return Err(self.too_long());
        }
        let mut limit = limit;
        if len > 0 {
            match self.write_room(ino, pos.saturating_add(self.did()), limit.min(pos.saturating_add(len))) {
                Ok(l) => limit = l,
                Err(_) if self.did() > 0 => return Ok(0),
                Err(e) => return Err(e),
            }
            self.drop_suid(ino);
        }
        let alias = self.mm().maps_ino(ino) && !direct();
        let t = self.wall();
        self.m.fs.set_time(t as i64);
        let epoch = self.m.fs.epoch();
        let mut c = iov.seek(self.did());
        let mut done = 0u64;
        let mut fail = None;
        while let Some((va, n)) = iov.chunk(&mut c) {
            let n = (n as u64).min(limit - pos - done).min(STEP - done) as usize;
            if n == 0 {
                break;
            }
            let r = self.store_file(va, n, ino, pos + done, alias);
            if alias && r.is_ok() {
                self.sync_tlb(epoch);
            }
            match r.and_then(|r| r) {
                Ok(k) => {
                    done += k as u64;
                    if k < n {
                        break;
                    }
                }
                Err(e) => {
                    fail = Some(e);
                    break;
                }
            }
        }
        self.cpu.icount += done >> COPY_SHIFT;
        self.code_changed(ino);
        match fail {
            Some(e) if done == 0 => Err(e),
            _ => Ok(done),
        }
    }

    pub fn write_file(&mut self, id: u32, iov: &Iov, at: Option<u64>, no_append: bool) -> Res {
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        if crate::vfs::no_write(f.flags) && !matches!(f.kind, FileKind::Pipe(..)) {
            return Err(Errno::EBADF);
        }
        let flags = f.flags;
        iov.outside()?;
        let nb = flags & O_NONBLOCK != 0;
        if at.is_some_and(|a| a > i64::MAX as u64) {
            return Err(Errno::EINVAL);
        }
        if at.is_some() && !matches!(f.kind, FileKind::Reg | FileKind::Null | FileKind::Zero | FileKind::ProcFile(_)) {
            return Err(Errno::ESPIPE);
        }
        let len = iov.len();
        // No file goes on behind the last position there is.
        if at.is_some_and(|a| a.saturating_add(len as u64) > i64::MAX as u64) {
            return Err(Errno::EINVAL);
        }
        let did = self.did();
        if did > 0 && !matches!(f.kind, FileKind::Reg) {
            return Ok(did);
        }
        match f.kind {
            FileKind::Reg => {
                let ino = f.ino;
                let mut pos = at.map_or(f.pos, |a| a + did);
                if flags & O_APPEND != 0 && !no_append {
                    pos = self.m.fs.stat(ino)?.size;
                }
                let n = self.write_reg(ino, iov, pos)?;
                if n > 0 {
                    self.m.note(ino, crate::inotify::MODIFY);
                }
                if at.is_none() && n > 0 {
                    if let Some(f) = self.m.files.get_mut(id) {
                        f.pos = pos + n;
                    }
                }
                if flags & O_DSYNC != 0 && n > 0 {
                    self.m.emit(Event::Sync);
                }
                self.copied(n, len as u64)
            }
            FileKind::Pipe(p, _, true) => {
                let mut done = (self.done as usize).min(len);
                if len == 0 {
                    return Ok(0);
                }
                let q = self.m.pipes.get(p).ok_or(Errno::EBADF)?;
                if q.readers == 0 {
                    // The signal comes even when a part was taken, and the call says how much.
                    let gone = self.epipe();
                    return if done > 0 { Ok(done as u64) } else { gone };
                }
                self.m.weigh();
                let q = self.m.pipes.get(p).ok_or(Errno::EBADF)?;
                let left = len - done;
                let (behind, most) = q.plan(self.m.pipe_room(q), left, !self.resumed);
                // Linux tells the readers once for each call, and before each wait for room.
                let wrote = most > 0;
                if wrote {
                    let q = self.m.pipes.get_mut(p).ok_or(Errno::EBADF)?;
                    let mut buf = q.take();
                    let had = buf.len();
                    // The first piece ends where the pages of this call begin.
                    let first = match (done % PAGE, behind) {
                        (0, 0) => PAGE,
                        (0, b) => b,
                        (d, _) => d,
                    };
                    let r = self.gather(iov, done, most, |p| p.push_to_ring(&mut buf));
                    let r = r.and_then(|n| self.pieces(iov, done, n, most, (first, PAGE)));
                    buf.truncate(had + r.unwrap_or(0));
                    if let Some(q) = self.m.pipes.get_mut(p) {
                        q.written(buf, behind, flags & O_DIRECT != 0);
                        q.rgen = q.rgen.wrapping_add(1);
                    }
                    self.m.wake(Chan::PipeR(p));
                    match r {
                        // An unmapped tail cannot appear later, so stop here.
                        Ok(n) if n < most => return Ok(done.saturating_add(n) as u64),
                        Ok(n) => done += n,
                        Err(e) => return if done > 0 { Ok(done as u64) } else { Err(e) },
                    }
                }
                if done == len {
                    return Ok(len as u64);
                }
                if !wrote {
                    self.m.sigio_only(Chan::PipeR(p));
                }
                if nb {
                    return if done > 0 { Ok(done as u64) } else { Err(Errno::EAGAIN) };
                }
                self.done = done as u64;
                Err(self.block_on(Chan::PipeW(p)))
            }
            FileKind::Sock(s) => self.sock_send(s, iov, if nb { MSG_DONTWAIT } else { 0 }, None, Default::default()),
            FileKind::HostOut(pid, fd) => self.write_host(iov, PAGE, |data| Event::Output { pid, fd, data }),
            FileKind::Null | FileKind::Zero | FileKind::Random | FileKind::Text(_) | FileKind::Maps(..) => Ok(len as u64),
            FileKind::ProcFile(p) => self.proc_write(f.m, p, iov),
            FileKind::Full => Err(Errno::ENOSPC),
            FileKind::IdMap(what, ns, ref o) => {
                let (o, pos) = (o.clone(), f.pos);
                if pos != 0 || len >= 4096 {
                    return Err(Errno::EINVAL);
                }
                let mut b = Vec::with_capacity(len);
                // SAFETY: `n` readable bytes, copied once.
                if self.gather(iov, 0, len, |p| p.push_to(&mut b))? < len {
                    return Err(Errno::EFAULT);
                }
                self.write_idmap(what, ns, &o.1, &b)?;
                if let Some(f) = self.m.files.get_mut(id) {
                    f.pos = b.len() as u64;
                }
                Ok(b.len() as u64)
            }
            FileKind::Event(e) => {
                // Linux hands over one place after the other, each as a number of its own.
                let mut done = 0;
                for (va, n) in iov.apart() {
                    // Added before the call had to wait.
                    if done < self.done {
                        done = done.saturating_add(8);
                        continue;
                    }
                    match self.add_event(e, va, n) {
                        Ok(true) => done = done.saturating_add(8),
                        Ok(false) if !nb => {
                            self.done = done;
                            return Err(self.block_on(Chan::Event(e)));
                        }
                        _ if done > 0 => break,
                        Ok(false) => return Err(Errno::EAGAIN),
                        Err(e) => return Err(e),
                    }
                }
                Ok(done)
            }
            FileKind::Tty(t) => self.tty_write(t, iov, nb),
            FileKind::Ptm(t) => self.ptm_write(t, iov),
            FileKind::Dir | FileKind::ProcDir(_) | FileKind::Pipe(..) | FileKind::Path(_) => Err(Errno::EBADF),
            FileKind::Epoll(_) | FileKind::Timer(_) | FileKind::Signal(_) | FileKind::Pidfd(_) | FileKind::PosixMsgQ(_) => {
                Err(Errno::EINVAL)
            }
        }
    }
    /// Add the number at `va` to an eventfd; false if there is no room for it.
    fn add_event(&mut self, e: u32, va: u64, len: u64) -> Result<bool, Errno> {
        // Not 16 either: Linux since 6.9.
        if len != 8 {
            return Err(Errno::EINVAL);
        }
        let v = self.get_u64(va)?;
        if v == u64::MAX {
            return Err(Errno::EINVAL);
        }
        let ev = self.m.eventfds.get_mut(e).ok_or(Errno::EBADF)?;
        if v > u64::MAX - 1 - ev.count {
            return Ok(false);
        }
        ev.count += v;
        ev.gen += 1;
        self.m.wake(Chan::Event(e));
        Ok(true)
    }
    /// The process may not make files that long.
    pub fn too_long(&mut self) -> Errno {
        // Only a limit that somebody set has a signal; the greatest file that there can be has none.
        if self.proc().rlimits.get(1).is_none_or(|r| r.0 >= i64::MAX as u64) {
            return Errno::EFBIG;
        }
        let (pid, tid) = (self.pid(), self.m.cur);
        let uid = self.creds().ruid();
        self.m.send_sig(pid, Some(tid), SigInfo { sig: SIGXFSZ, code: SI_USER, pid, uid, val: 0 });
        Errno::EFBIG
    }
    pub fn epipe(&mut self) -> Res {
        let (pid, tid) = (self.pid(), self.m.cur);
        let uid = self.creds().ruid();
        self.m.send_sig(pid, Some(tid), SigInfo { sig: SIGPIPE, code: SI_USER, pid, uid, val: 0 });
        Err(Errno::EPIPE)
    }
    /// Linux's `wait_for_space` before sendfile or splice read a file into pipe `p`: `EPIPE` without readers, then wait for
    /// room, or `EAGAIN` with `nb`. Before the file is read, so a call that finds no room leaves its atime alone.
    /// The pages there is room for.
    fn pipe_space(&mut self, p: u32, nb: bool) -> Result<usize, Errno> {
        self.m.weigh();
        let q = self.m.pipes.get(p).ok_or(Errno::EBADF)?;
        if q.readers == 0 {
            return self.epipe().map(|_| 0);
        }
        let free = self.m.pipe_room(q);
        if free > 0 {
            return Ok(free);
        }
        Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::PipeW(p)) })
    }

    /// Where reading of `maps` stands after `pos` bytes: the address to go on at and what is left of a record.
    fn maps_seek(&mut self, m: u32, p: crate::state::P, mut pos: u64) -> (u64, Vec<u8>) {
        let (mut from, mut rest) = (0, Vec::new());
        while pos > 0 {
            let (piece, next, left) = self.maps_piece(m, p, from, &rest, pos.min(4096) as usize);
            if piece.is_empty() {
                break;
            }
            self.cpu.icount = self.cpu.icount.saturating_add(piece.len() as u64 >> COPY_SHIFT);
            (from, rest) = (next, left);
            pos = pos.saturating_sub(piece.len() as u64);
        }
        (from, rest)
    }
    /// The state of an open `maps` after a call. What is left of records shares what open texts may hold.
    fn keep_maps(&mut self, id: u32, p: crate::state::P, from: u64, rest: Vec<u8>, pos: u64) -> Result<(), Errno> {
        if !rest.is_empty() {
            self.cpu.icount = self.cpu.icount.saturating_add(self.m.files.len() as u64 / 8);
            self.may_hold_text(rest.len())?;
        }
        if let Some(f) = self.m.files.get_mut(id) {
            (f.kind, f.pos) = (FileKind::Maps(p, from, rest.into()), pos);
        }
        Ok(())
    }
    pub fn sys_lseek(&mut self, fd: u64, off: u64, whence: u64) -> Res {
        let (id, f) = self.file(fd)?;
        let (pos, ino) = (f.pos, f.ino);
        if whence as u32 > 4 {
            return Err(Errno::EINVAL);
        }
        let size = match &f.kind {
            FileKind::Reg => self.m.fs.stat(ino)?.size,
            FileKind::Dir | FileKind::ProcDir(_) => 0,
            FileKind::Text(t) => t.len() as u64,
            FileKind::ProcFile(_) => 0,
            // As Linux's seq_lseek: there is no end to seek from.
            FileKind::Maps(..) if !matches!(whence, 0 | 1) => return Err(Errno::EINVAL),
            FileKind::Maps(..) => 0,
            FileKind::IdMap(_, _, o) => o.0.len() as u64,
            FileKind::Null | FileKind::Zero | FileKind::Full | FileKind::Random => return Ok(0),
            FileKind::Event(_) | FileKind::Epoll(_) | FileKind::Timer(_) | FileKind::Signal(_) => return Ok(0),
            FileKind::PosixMsgQ(_) => crate::mq::FILE_SIZE,
            FileKind::Path(_) => return Err(Errno::EBADF),
            _ => return Err(Errno::ESPIPE),
        };
        let p = match whence {
            0..=2 => {
                let base = [0, pos, size][whence as usize];
                (base as i64).checked_add(off as i64).filter(|p| *p >= 0).ok_or(Errno::EINVAL)? as u64
            }
            // Holes are not reported: all data, then the hole at the end.
            3 | 4 if off >= size => return Err(Errno::ENXIO),
            3 => off,
            4 => size,
            _ => return Err(Errno::EINVAL),
        };
        match f.kind {
            FileKind::Maps(what, ..) if p != pos => {
                let (from, rest) = self.maps_seek(f.m, what, p);
                self.keep_maps(id, what, from, rest, p)?;
            }
            _ => {
                if let Some(f) = self.m.files.get_mut(id) {
                    f.pos = p;
                }
            }
        }
        Ok(p)
    }
    pub fn sys_fsync(&mut self, fd: u64) -> Res {
        match self.file(fd)?.1.kind {
            FileKind::Reg | FileKind::Dir => {
                self.m.emit(Event::Sync);
                Ok(0)
            }
            FileKind::Path(_) => Err(Errno::EBADF),
            _ => Err(Errno::EINVAL),
        }
    }
    /// Write host bytes to a descriptor; may take fewer than offered.
    fn sink(&mut self, kind: &FileKind, flags: u32, ino: Ino, pos: u64, b: &[u8]) -> Result<usize, Errno> {
        let nb = flags & O_NONBLOCK != 0;
        match *kind {
            FileKind::Reg => {
                let limit = self.proc().rlimits.get(1).map_or(u64::MAX, |r| r.0).min(i64::MAX as u64);
                if !b.is_empty() && pos.saturating_add(b.len() as u64) > limit {
                    // Also where some of it still goes in: Linux tries the rest at once.
                    let e = self.too_long();
                    if pos >= limit {
                        return Err(e);
                    }
                }
                let e = self.m.fs.epoch();
                let end = if b.is_empty() { pos } else { self.write_room(ino, pos, pos.saturating_add(b.len() as u64).min(limit))? };
                let r = self.fsw().write_at(ino, pos, &b[..(end - pos) as usize]);
                self.sync_tlb(e);
                self.m.note(ino, crate::inotify::MODIFY);
                if flags & O_DSYNC != 0 {
                    self.m.emit(Event::Sync);
                }
                r
            }
            FileKind::Sock(s) => self.sock_push(s, b, nb),
            FileKind::HostOut(pid, fd) => {
                self.m.emit(Event::Output { pid, fd, data: b.to_vec() });
                Ok(b.len())
            }
            FileKind::Tty(t) => {
                self.tty_out(t, b);
                Ok(b.len())
            }
            FileKind::Null | FileKind::Zero => Ok(b.len()),
            _ => Err(Errno::EINVAL),
        }
    }
    /// One end must be a pipe, and the source a pipe or a regular file. Moves what is there now.
    pub fn sys_splice(&mut self, inp: u64, off_in: u64, out: u64, off_out: u64, len: u64, flags: u64) -> Res {
        if len == 0 {
            return Ok(0);
        }
        if flags & !0xf != 0 {
            return Err(Errno::EINVAL);
        }
        let (iid, i) = self.file(inp)?;
        let (ikind, iflags, ino, ipos, im) = (i.kind.clone(), i.flags, i.ino, i.pos, i.m);
        let (oid, o) = self.file(out)?;
        let (okind, mut oflags, oino, opos) = (o.kind.clone(), o.flags, o.ino, o.pos);
        if crate::vfs::no_read(iflags) || crate::vfs::no_write(oflags) {
            return Err(Errno::EBADF);
        }
        let (ip, op) = (matches!(ikind, FileKind::Pipe(..)), matches!(okind, FileKind::Pipe(..)));
        if (ip && off_in != 0) || (op && off_out != 0) {
            return Err(Errno::ESPIPE);
        }
        if let (FileKind::Pipe(a, ..), FileKind::Pipe(b, ..)) = (&ikind, &okind) {
            if a == b {
                return Err(Errno::EINVAL);
            }
        }
        if !(ip || op) || (off_out != 0 && okind != FileKind::Reg) || (!op && !matches!(okind, FileKind::Sock(_)) && oflags & O_APPEND != 0)
        {
            return Err(Errno::EINVAL);
        }
        if flags & 2 != 0 {
            oflags |= O_NONBLOCK;
        }
        let dst = if off_out != 0 { self.get_u64(off_out)? } else { opos };
        let src = if off_in != 0 { self.get_u64(off_in)? } else { ipos };
        // Nor where the last byte asked for would have no position.
        let far = |at: u64| (at as i64).checked_add(len.min(0x7fff_f000) as i64).is_none();
        if src > i64::MAX as u64 || dst > i64::MAX as u64 || far(src) || far(dst) {
            return Err(Errno::EINVAL);
        }
        if let (&FileKind::Pipe(from, ..), &FileKind::Pipe(to, ..)) = (&ikind, &okind) {
            return self.between_pipes(from, to, len, (iflags | oflags) & O_NONBLOCK != 0, true);
        }
        let mut len = len.min(if op { MAX_RW } else { 65536 }) as usize;
        let b = match ikind {
            FileKind::Pipe(p, ..) => match self.pipe_peek(p, len, (iflags | oflags) & O_NONBLOCK != 0)? {
                b if b.is_empty() => return Ok(0),
                b => b,
            },
            FileKind::Reg => {
                // Into a pipe (the other end is one): room first, as on Linux, and only then is the file read.
                if let FileKind::Pipe(p, ..) = okind {
                    len = len.min(Pipe::paged_room(self.pipe_space(p, oflags & O_NONBLOCK != 0)?, src));
                }
                let mut b = vec![0; len];
                let n = self.m.fs.read_at(ino, src, &mut b)?;
                b.truncate(n);
                if iflags & crate::vfs::O_NOATIME == 0 {
                    self.update_atime(ino, im);
                }
                if n == 0 {
                    return Ok(0);
                }
                b
            }
            _ => return Err(Errno::EINVAL),
        };
        if okind == FileKind::Reg {
            self.drop_suid(oino);
        }
        self.cpu.icount += b.len() as u64 >> COPY_SHIFT;
        let n = match okind {
            FileKind::Pipe(p, ..) => self.m.pipe_paged(p, src, &b),
            _ => self.sink(&okind, oflags, oino, dst, &b)?,
        };
        if let FileKind::Pipe(p, ..) = ikind {
            self.m.pipe_spliced(p, n);
        } else if off_in != 0 {
            self.put_u64(off_in, src + n as u64)?;
        } else if let Some(f) = self.m.files.get_mut(iid) {
            f.pos = src + n as u64;
        }
        if okind == FileKind::Reg {
            self.code_changed(oino);
            if off_out != 0 {
                self.put_u64(off_out, dst + n as u64)?;
            } else if let Some(f) = self.m.files.get_mut(oid) {
                f.pos = dst + n as u64;
            }
        }
        Ok(n as u64)
    }
    fn pipe_peek(&mut self, p: u32, len: usize, nb: bool) -> Result<Vec<u8>, Errno> {
        let q = self.m.pipes.get(p).ok_or(Errno::EBADF)?;
        if q.is_empty() && q.writers > 0 {
            return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::PipeR(p)) });
        }
        Ok(q.first(len))
    }
    /// splice (`moved`) and tee from pipe `from` to pipe `to`, page by page. As Linux, first wait for something to take, or for
    /// the last writer to go, and then for room.
    fn between_pipes(&mut self, from: u32, to: u32, len: u64, nb: bool, moved: bool) -> Res {
        self.pipe_peek(from, 0, nb)?;
        let free = self.pipe_space(to, nb)?;
        let b = self.m.pipes.get(from).ok_or(Errno::EBADF)?.pieces(free, len.min(MAX_RW) as usize, moved);
        let n = b.len();
        if n == 0 {
            return Ok(0);
        }
        self.cpu.icount = self.cpu.icount.saturating_add(n as u64 >> COPY_SHIFT);
        let q = self.m.pipes.get_mut(to).ok_or(Errno::EBADF)?;
        q.add(b);
        q.rgen = q.rgen.wrapping_add(1);
        self.m.wake(Chan::PipeR(to));
        if moved {
            self.m.pipe_spliced(from, n);
        }
        Ok(n as u64)
    }
    pub fn sys_tee(&mut self, inp: u64, out: u64, len: u64, flags: u64) -> Res {
        if flags & !0xf != 0 {
            return Err(Errno::EINVAL);
        }
        if len == 0 {
            return Ok(0);
        }
        let (i, o) = (self.file(inp)?.1, self.file(out)?.1);
        let nb = (i.flags | o.flags) & O_NONBLOCK != 0 || flags & 2 != 0;
        let (FileKind::Pipe(p, true, _), FileKind::Pipe(q, _, true)) = (i.kind.clone(), o.kind.clone()) else {
            let bad = crate::vfs::no_read(i.flags) || crate::vfs::no_write(o.flags);
            return Err(if bad { Errno::EBADF } else { Errno::EINVAL });
        };
        if p == q {
            return Err(Errno::EINVAL);
        }
        self.between_pipes(p, q, len, nb, false)
    }
    /// sendfile, and copy_file_range if `range` holds its flags: move `len` bytes between descriptors through host memory.
    pub fn sys_sendfile(&mut self, out: u64, inp: u64, off_in: u64, off_out: u64, len: u64, range: Option<u64>) -> Res {
        let copy_range = range.is_some();
        let (oid, o) = self.file(out)?;
        let (okind, oflags, oino) = (o.kind.clone(), o.flags, o.ino);
        let (iid, i) = self.file(inp)?;
        let (ino, ipos, iflags, im) = (i.ino, i.pos, i.flags, i.m);
        if !matches!(i.kind, FileKind::Reg) || (copy_range && okind != FileKind::Reg) {
            return Err(Errno::EINVAL);
        }
        if crate::vfs::no_read(i.flags) || crate::vfs::no_write(oflags) {
            return Err(Errno::EBADF);
        }
        let src = if off_in != 0 { self.get_u64(off_in)? } else { ipos };
        let dst = if off_out != 0 { self.get_u64(off_out)? } else { self.m.files.get(oid).map_or(0, |f| f.pos) };
        // As Linux: neither writes to what is open for appending, and programs then use write. We would overwrite the start.
        // Looked at once, like there; a call that goes on after a wait has passed.
        let append = self.done == 0 && oflags & O_APPEND != 0;
        if range.is_some_and(|f| f as u32 != 0) {
            return Err(Errno::EINVAL);
        }
        if append && copy_range {
            return Err(Errno::EBADF);
        }
        if src > i64::MAX as u64 || dst > i64::MAX as u64 || append && !matches!(okind, FileKind::Pipe(..)) {
            return Err(Errno::EINVAL);
        }
        if !copy_range && len > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        let mut len = len;
        let far = |at: u64| (at as i64).checked_add(len.min(0x7fff_f000) as i64).is_none();
        if !copy_range && (far(src) || far(dst)) {
            return Err(Errno::EINVAL);
        }
        if copy_range {
            if src.checked_add(len).is_none() || dst.checked_add(len).is_none() {
                return Err(Errno::EOVERFLOW);
            }
            // Only what there is counts and what the process may write, also for whether the two places overlap. At the
            // limit it is too much, even if there is nothing to copy.
            len = len.min(self.m.fs.stat(ino)?.size.saturating_sub(src));
            let limit = self.proc().rlimits.get(1).map_or(u64::MAX, |r| r.0);
            if self.done == 0 && dst >= limit {
                return Err(self.too_long());
            }
            len = len.min(limit.saturating_sub(dst));
            if ino == oino && src < dst.saturating_add(len) && dst < src.saturating_add(len) {
                return Err(Errno::EINVAL);
            }
            // In one go, or the call would find its own copy behind the end when it goes on.
            len = if ino == oino { len.min(STEP) } else { len };
        }
        let mut len = len.min(MAX_RW) as usize;
        if self.did() > 0 && okind != FileKind::Reg {
            return Ok(self.did());
        }
        // Into a pipe, as Linux's splice_file_to_pipe: room first, and a call for nothing reads nothing. Into a file or a
        // socket the file is read first (atime moves also for nothing, and when the socket then takes nothing);
        // copy_file_range stops before that when there is nothing to copy.
        let pipe = if let FileKind::Pipe(p, ..) = okind { Some(p) } else { None };
        if let Some(p) = pipe {
            // And no more than there is room for now, in one go.
            len = len.min(Pipe::paged_room(self.pipe_space(p, oflags & O_NONBLOCK != 0)?, src));
        }
        if (len > 0 || !copy_range && pipe.is_none()) && iflags & crate::vfs::O_NOATIME == 0 {
            self.update_atime(ino, im);
        }
        let start = (self.done & !BUSY) as usize;
        let mut done = start;
        let mut b = vec![0u8; if pipe.is_some() { len } else { 65536.min(len) }];
        let mut fail = None;
        while done < len {
            let want = (len - done).min(b.len());
            let n = self.m.fs.read_at(ino, src.saturating_add(done as u64), &mut b[..want])?;
            if n == 0 {
                break;
            }
            self.cpu.icount += n as u64 >> COPY_SHIFT;
            if let Some(p) = pipe {
                done = self.m.pipe_paged(p, src, &b[..n]);
                break;
            }
            // Not before there is something to write: Linux leaves a file alone that gets nothing.
            if done == start && okind == FileKind::Reg {
                self.drop_suid(oino);
            }
            let r = self.sink(&okind, oflags, oino, dst.saturating_add(done as u64), &b[..n]);
            match r {
                Ok(k) => {
                    done += k;
                    // The file takes no more: too long for the process, or no room.
                    if k < n && okind == FileKind::Reg {
                        break;
                    }
                }
                Err(e) => {
                    fail = Some(e);
                    break;
                }
            }
            // Everything the host has to take is counted here, whoever is at the other end.
            if done - start >= HOST_CHUNK && done < len && okind != FileKind::Reg {
                fail = Some(MORE);
                break;
            }
            if done - start >= STEP as usize && done < len {
                fail = Some(MORE);
                break;
            }
        }
        if okind == FileKind::Reg {
            self.code_changed(oino);
        }
        if done > start {
            self.m.note(ino, crate::inotify::ACCESS);
        }
        match fail {
            Some(e @ (BLOCK | MORE)) => {
                self.done = done as u64 | if okind == FileKind::Reg { BUSY } else { 0 };
                return Err(e);
            }
            Some(e) if done == 0 => return Err(e),
            _ => {}
        }
        if off_in != 0 {
            self.put_u64(off_in, src + done as u64)?;
        } else if let Some(f) = self.m.files.get_mut(iid) {
            f.pos = src + done as u64;
        }
        if off_out != 0 {
            self.put_u64(off_out, dst + done as u64)?;
        } else if okind == FileKind::Reg {
            if let Some(f) = self.m.files.get_mut(oid) {
                f.pos = dst + done as u64;
            }
        }
        Ok(done as u64)
    }

    // ---- pipes and small descriptors ----
    /// Install two new files and store their numbers as two ints.
    pub fn install_pair(&mut self, a: u32, b: u32, out: u64, cloexec: bool) -> Res {
        let x = match self.install(a, 0, cloexec) {
            Ok(x) => x,
            Err(e) => {
                self.m.drop_file(b);
                return Err(e);
            }
        };
        let r = self.install(b, 0, cloexec).and_then(|y| match self.put_u64(out, x | y << 32) {
            Ok(()) => Ok(0),
            Err(e) => {
                let _ = self.sys_close(y);
                Err(e)
            }
        });
        if r.is_err() {
            let _ = self.sys_close(x);
        }
        r
    }
    pub fn sys_pipe2(&mut self, out: u64, flags: u32) -> Res {
        if flags & !(O_CLOEXEC | O_NONBLOCK | O_DIRECT) != 0 {
            return Err(Errno::EINVAL);
        }
        if self.m.no_more_queues() {
            return Err(Errno::ENFILE);
        }
        let p = self.m.pipes.insert(Pipe::open(self.m.pipe_pages()));
        let nb = flags & O_NONBLOCK;
        let r = match self.m.new_file(FileKind::Pipe(p, true, false), nb, 0) {
            Ok(r) => r,
            Err(e) => {
                self.m.pipes.remove(p);
                return Err(e);
            }
        };
        let w = match self.m.new_file(FileKind::Pipe(p, false, true), nb | (flags & O_DIRECT) | O_WRONLY, 0) {
            Ok(w) => w,
            Err(e) => {
                self.m.drop_file(r);
                self.m.pipes.remove(p);
                return Err(e);
            }
        };
        self.made(r, 0o600);
        self.made(w, 0o600);
        self.install_pair(r, w, out, flags & O_CLOEXEC != 0)
    }
    pub fn open_fifo(&mut self, ino: Ino, flags: u32) -> Result<u32, Errno> {
        if flags & O_ACCMODE == 3 {
            return Err(Errno::EINVAL);
        }
        let (r, w) = (flags & O_ACCMODE != O_WRONLY, flags & O_ACCMODE != 0);
        let nb = flags & O_NONBLOCK != 0;
        let have = self.m.pipes.iter().find(|p| p.1.fifo == ino).map(|p| p.0);
        let peer = have.and_then(|p| self.m.pipes.get(p)).is_some_and(|q| (r && q.writers > 0) || (w && q.readers > 0));
        if w && !r && nb && !peer {
            return Err(Errno::ENXIO);
        }
        let pages = self.m.pipe_pages();
        let p = match have {
            Some(p) => p,
            None => {
                self.m.fs.incref(ino);
                self.m.pipes.insert(Pipe::named(pages, ino))
            }
        };
        let q = self.m.pipes.get_mut(p).ok_or(Errno::ENXIO)?;
        q.readers += r as u32;
        q.writers += w as u32;
        q.ropens += r as u64;
        q.wopens += w as u64;
        // While an open waits, its side already counts as present; `done` remembers that, and where (`opening`).
        let wait = !(peer || nb || (r && w));
        if wait {
            self.done = (p as u64 + 1) << 32 | if r { q.wopens } else { q.ropens } as u32 as u64;
        }
        // Only a new end is news. Otherwise two that wait here wake each other for ever (`PK_HERD=1`, for the test of `Tune::rounds`).
        self.m.wake(Chan::Fifo(p));
        if wait {
            return Err(self.block_on(Chan::Fifo(p)));
        }
        self.m.new_file(FileKind::Pipe(p, r, w), flags, ino).inspect_err(|_| self.m.drop_pipe(p, r, w))
    }
    /// An open that waited at a FIFO goes on. It has found its file: the path may lead elsewhere by now, or nowhere.
    pub fn fifo_met(&mut self, flags: u32) -> Result<u32, Errno> {
        let (p, r, w) = opening(self.done, flags).ok_or(Errno::ENXIO)?;
        let q = self.m.pipes.get(p).filter(|q| q.fifo != 0).ok_or(Errno::ENXIO)?;
        let (ino, came) = (q.fifo, partner_came(q, self.done, r));
        if herd() {
            self.m.wake(Chan::Fifo(p));
        }
        if !came {
            return Err(self.block_on(Chan::Fifo(p)));
        }
        self.done = 0;
        self.m.new_file(FileKind::Pipe(p, r, w), flags & KEEP, ino).inspect_err(|_| self.m.drop_pipe(p, r, w))
    }
    /// Is the current thread in an open whose other side came to its FIFO? It ends with its next turn.
    pub fn fifo_opens(&self) -> bool {
        let (t, x) = (self.task(), &regs!(self).x);
        let (nr, a) = crate::arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
        t.in_sys && self.m.fifo_opened(nr, a[2] as u32, t.done)
    }
    /// The current thread's call ends without its file, if it is an open that waits at a FIFO.
    pub fn leave_fifo(&mut self) {
        let t = self.task();
        if t.in_sys && t.done != 0 {
            let x = &regs!(self).x;
            let (nr, a) = crate::arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
            self.m.open_ends(self.m.cur, nr, a[2] as u32);
        }
    }
    /// Like `new_fd`, but frees the object behind `kind` if no descriptor can be made.
    pub fn new_obj(&mut self, kind: FileKind, flags: u32, cloexec: bool) -> Res {
        match self.m.new_file(kind.clone(), flags, 0) {
            Ok(f) => {
                if let FileKind::Sock(_) = kind {
                    self.made(f, 0o777);
                }
                self.install(f, 0, cloexec)
            }
            Err(e) => {
                match kind {
                    FileKind::Event(i) => drop(self.m.eventfds.remove(i)),
                    FileKind::Timer(i) => drop(self.m.timerfds.remove(i)),
                    FileKind::Epoll(i) => drop(self.m.epolls.remove(i)),
                    FileKind::Sock(i) => drop(self.m.socks.remove(i)),
                    FileKind::PosixMsgQ(i) => self.m.drop_posix_msgq(i),
                    _ => {}
                }
                Err(e)
            }
        }
    }
    pub fn sys_eventfd(&mut self, init: u64, flags: u32) -> Res {
        if flags & !(O_CLOEXEC | O_NONBLOCK | 1) != 0 {
            return Err(Errno::EINVAL);
        }
        let e = self.m.eventfds.insert(EventFd { count: init as u32 as u64, sema: flags & 1 != 0, ..Default::default() });
        self.new_obj(FileKind::Event(e), O_RDWR | flags & O_NONBLOCK, flags & O_CLOEXEC != 0)
    }
    pub fn sys_signalfd(&mut self, fd: u64, mask: u64, size: u64, flags: u32) -> Res {
        if size != 8 || flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
            return Err(Errno::EINVAL);
        }
        let m = self.get_u64(mask)? & !UNBLOCKABLE;
        if fd as i32 == -1 {
            return self.new_obj(FileKind::Signal(m), O_RDWR | flags & O_NONBLOCK, flags & O_CLOEXEC != 0);
        }
        let id = self.fd(fd)?;
        let f = self.m.files.get_mut(id).ok_or(Errno::EBADF)?;
        if !matches!(f.kind, FileKind::Signal(_)) {
            return Err(Errno::EINVAL);
        }
        f.kind = FileKind::Signal(m);
        Ok(fd)
    }

    // ---- readiness ----
    /// (ready mask, read generation, write generation)
    pub fn poll_file(&self, id: u32, depth: u32, walk: &mut Walk) -> (u32, u64, u64) {
        let Some(f) = self.m.files.get(id) else { return (NVAL, 0, 0) };
        match f.kind {
            FileKind::Pipe(p, r, w) => {
                let Some(q) = self.m.pipes.get(p) else { return (ERR, 0, 0) };
                let mut m = 0;
                if r {
                    m |= if q.is_empty() { 0 } else { RD };
                    m |= if q.writers == 0 && q.wopens > 0 { HUP } else { 0 };
                }
                if w {
                    m |= if self.m.pipe_room(q) > 0 { WR } else { 0 };
                    m |= if q.readers == 0 { ERR } else { 0 };
                }
                (m, q.rgen, q.wgen)
            }
            FileKind::Sock(s) => self.sock_poll(s),
            FileKind::Event(e) => self.m.eventfds.get(e).map_or((ERR, 0, 0), |e| {
                // Counters, timers and signals know no bands.
                let read = if e.notes.is_some() { RD } else { IN };
                (if e.count > 0 { read } else { 0 } | if e.count < u64::MAX - 1 && e.notes.is_none() { OUT } else { 0 }, e.gen, e.gen)
            }),
            FileKind::Timer(t) => self.m.timerfds.get(t).map_or((ERR, 0, 0), |t| (if t.fired > 0 { IN } else { 0 }, t.gen, 0)),
            FileKind::Signal(m) => {
                let set = (self.task().pending.set | self.proc().pending.set) & m;
                (if set != 0 { IN } else { 0 }, self.task().pending.count.wrapping_add(self.proc().pending.count), 0)
            }
            FileKind::Pidfd(p) => (if self.m.procs.get(p).is_none_or(|p| p.exit.is_some()) { RD } else { 0 }, 0, 0),
            FileKind::PosixMsgQ(q) => self.m.posix_msgqs.get(q).map_or((ERR, 0, 0), |q| {
                let rd = if q.msgs.is_empty() { 0 } else { RD };
                let wr = if q.msgs.len() as i64 >= q.max_msgs { 0 } else { WR };
                (rd | wr, q.gens.0, q.gens.1)
            }),
            FileKind::Epoll(e) => {
                // Looked at once, or twice when its news is asked for after a look that didn't need it.
                let known = walk.ready.get(&e).copied().filter(|k| k.1.is_some() || !walk.news);
                let (ready, news) = known.unwrap_or_else(|| {
                    // Said before the look, so that not even a circle would be followed.
                    walk.ready.insert(e, (false, Some(0)));
                    let (mut ready, mut news) = (false, walk.news.then_some(0u64));
                    let asked = walk.news;
                    if depth <= EP_NESTS {
                        if let Some(v) = self.m.epolls.get(e) {
                            for i in v.iter() {
                                walk.looked = walk.looked.saturating_add(1);
                                // An item with EPOLLET needs the news of what it watches, to see whether there is any.
                                walk.news = asked || i.events & ET != 0;
                                let (m, r, w) = self.poll_file(i.file, depth.saturating_add(1), walk);
                                ready |= ep_ready(i, m, r, w) != 0;
                                // News on any item is news on the set: then each is looked at, else up to the first ready.
                                match &mut news {
                                    Some(n) => *n = n.wrapping_add(ep_news(i, r, w)),
                                    None if ready => break,
                                    None => {}
                                }
                            }
                            walk.news = asked;
                        }
                    }
                    walk.ready.insert(e, (ready, news));
                    (ready, news)
                });
                let news = news.unwrap_or(0);
                (if ready { RD } else { 0 }, news, news)
            }
            FileKind::Tty(t) => self.tty_poll(t, false),
            FileKind::Ptm(t) => self.tty_poll(t, true),
            FileKind::Path(_) => (NVAL, 0, 0),
            _ => (RD | WR, 0, 0),
        }
    }
    /// Register the wait channels whose events can change `poll_file(id)`.
    pub fn wait_file(&mut self, id: u32, events: u32, depth: u32, walk: &mut Walk) {
        let Some(f) = self.m.files.get(id) else { return };
        let wr = events & WR != 0;
        if !walk.files.insert((id, wr)) {
            return;
        }
        match f.kind {
            FileKind::Pipe(p, r, w) => {
                if r {
                    self.chans.push(Chan::PipeR(p));
                }
                if w {
                    self.chans.push(Chan::PipeW(p));
                }
            }
            FileKind::Sock(s) => {
                // Errors and hangups are reported on the read channel.
                self.chans.push(Chan::SockR(s));
                if wr {
                    self.chans.push(Chan::SockW(s));
                    // A datagram socket also waits for its partner's queue.
                    if let Some(Peer::Sock(p)) = self.m.socks.get(s).filter(|s| s.ty == crate::net::DGRAM).map(|s| s.peer) {
                        self.chans.push(Chan::SockQ(p));
                    }
                }
            }
            FileKind::Event(e) => self.chans.push(Chan::Event(e)),
            FileKind::Timer(t) => self.chans.push(Chan::Timer(t)),
            FileKind::Signal(_) => {
                let pid = self.pid();
                self.chans.push(Chan::Signal(pid));
            }
            FileKind::Pidfd(p) => self.chans.push(Chan::Exit(p)),
            FileKind::PosixMsgQ(q) => {
                self.chans.push(Chan::MqR(q));
                if wr {
                    self.chans.push(Chan::MqW(q));
                }
            }
            FileKind::Epoll(e) if depth <= EP_NESTS && walk.sets.insert(e) => {
                // What another thread arms in it from now on counts too.
                self.chans.push(Chan::Event(EP_CHAN | e));
                for i in self.m.epolls.get(e).cloned().unwrap_or_default() {
                    walk.looked = walk.looked.saturating_add(1);
                    self.wait_file(i.file, i.events, depth.saturating_add(1), walk);
                }
            }
            FileKind::Tty(t) => {
                self.chans.push(Chan::TtyR(t));
                if wr {
                    self.chans.push(Chan::TtyW(t));
                }
            }
            // The master reads what the slave writes.
            FileKind::Ptm(t) => self.chans.push(Chan::TtyW(t)),
            _ => {}
        }
    }
    fn poll_mask(&mut self, mask: u64, size: u64) -> Result<(), Errno> {
        if mask != 0 {
            if size != 8 {
                return Err(Errno::EINVAL);
            }
            let m = self.get_u64(mask)?;
            self.temp_mask(m);
        }
        Ok(())
    }
    pub fn sys_ppoll(&mut self, fds: u64, n: u64, limit: Limit, mask: u64, size: u64) -> Res {
        // The process's limit alone: `nr_open` bounds what is opened, not how much is polled.
        if n > self.nofile() as u64 {
            return Err(Errno::EINVAL);
        }
        self.timeout(|k| k.rel_timeout(limit))?;
        let mut b = vec![0u8; n as usize * 8];
        self.get(fds, &mut b)?;
        self.poll_mask(mask, size)?;
        let mut ready = 0;
        let mut waits = Vec::new();
        let mut walk = Walk::default();
        for e in b.chunks_exact_mut(8) {
            let fd = i32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            let ev = u16::from_le_bytes([e[4], e[5]]) as u32;
            let r = if fd < 0 {
                0
            } else {
                match self.fd_now(fd as u64) {
                    Ok(id) => {
                        waits.push((id, ev));
                        self.poll_file(id, 0, &mut walk).0 & (ev | ERR | HUP | NVAL)
                    }
                    Err(_) => NVAL,
                }
            };
            e[6..8].copy_from_slice(&(r as u16).to_le_bytes());
            ready += (r != 0) as u64;
        }
        self.cpu.icount = self.cpu.icount.saturating_add(walk.looked);
        if ready == 0 && !self.timed_out() {
            for (id, ev) in waits {
                self.wait_file(id, ev, 0, &mut walk);
            }
            return Err(BLOCK);
        }
        self.put(fds, &b)?;
        self.put_left(limit);
        Ok(ready)
    }
    pub fn sys_pselect(&mut self, n: u64, sets: [u64; 3], limit: Limit, sig: u64) -> Res {
        let n = n as i32;
        if n < 0 {
            return Err(Errno::EINVAL);
        }
        let n = (n as usize).min(self.fdt().fds.len().max(64));
        self.timeout(|k| k.rel_timeout(limit))?;
        let bytes = n.div_ceil(64) * 8;
        let mut inp = [vec![0u8; bytes], vec![0u8; bytes], vec![0u8; bytes]];
        for (s, v) in sets.iter().zip(&mut inp) {
            if *s != 0 {
                self.get(*s, v)?;
            }
        }
        if sig != 0 {
            let (p, sz) = (self.get_u64(sig)?, self.get_u64(sig.wrapping_add(8))?);
            self.poll_mask(p, sz)?;
        }
        let mut out = [vec![0u8; bytes], vec![0u8; bytes], vec![0u8; bytes]];
        let mut ready = 0u64;
        let mut waits = Vec::new();
        let mut walk = Walk::default();
        for fd in 0..n {
            let has = |v: &Vec<u8>| v[fd / 8] >> (fd % 8) & 1 != 0;
            let want = [has(&inp[0]), has(&inp[1]), has(&inp[2])];
            if want == [false; 3] {
                continue;
            }
            let id = match self.fd_now(fd as u64) {
                Ok(id) => id,
                Err(Errno::EBADF) if self.resumed => {
                    for i in 0..3 {
                        if want[i] {
                            out[i][fd / 8] |= 1 << (fd % 8);
                            ready = ready.saturating_add(1);
                        }
                    }
                    continue;
                }
                Err(e) => return Err(e),
            };
            let m = self.poll_file(id, 0, &mut walk).0;
            for (i, bits) in [RD | HUP | ERR, WR | ERR, PRI].into_iter().enumerate() {
                if want[i] && m & bits != 0 {
                    out[i][fd / 8] |= 1 << (fd % 8);
                    ready += 1;
                }
            }
            waits.push((id, if want[1] { WR } else { 0 }));
        }
        self.cpu.icount = self.cpu.icount.saturating_add(walk.looked);
        if ready == 0 && !self.timed_out() {
            for (id, ev) in waits {
                self.wait_file(id, ev, 0, &mut walk);
            }
            return Err(BLOCK);
        }
        for (s, v) in sets.iter().zip(&out) {
            if *s != 0 {
                self.put(*s, v)?;
            }
        }
        self.put_left(limit);
        Ok(ready)
    }
    pub fn sys_epoll_create(&mut self, flags: u32) -> Res {
        if flags & !O_CLOEXEC != 0 {
            return Err(Errno::EINVAL);
        }
        let e = self.m.epolls.insert(Vec::new());
        self.new_obj(FileKind::Epoll(e), O_RDWR, flags != 0)
    }
    fn epoll(&self, fd: u64) -> Result<u32, Errno> {
        match self.file(fd)?.1.kind {
            FileKind::Epoll(e) => Ok(e),
            _ => Err(Errno::EINVAL),
        }
    }
    fn epoll_of(&self, file: u32) -> Option<u32> {
        match self.m.files.get(file)?.kind {
            FileKind::Epoll(e) => Some(e),
            _ => None,
        }
    }
    /// Edges in the longest chain of sets in sets from `start` down, and more than allowed if `target` is on the way (a circle)
    /// or the chain is too long. The files met that are no sets go into `n.files`.
    fn epoll_down(&self, start: u32, target: u32, depth: u32, n: &mut Nest) -> u32 {
        if start == target || depth > EP_NESTS {
            return EP_NESTS + 1;
        }
        if let Some(&d) = n.down.get(&start) {
            return d;
        }
        n.down.insert(start, EP_NESTS + 1);
        let mut most = 0;
        for i in self.m.epolls.get(start).map_or(&[][..], |v| v) {
            n.looked = n.looked.saturating_add(1);
            match self.epoll_of(i.file) {
                Some(next) => most = most.max(self.epoll_down(next, target, depth.saturating_add(1), n).saturating_add(1)),
                None => _ = n.files.insert(i.file),
            }
        }
        n.down.insert(start, most);
        most
    }
    /// The ways from the set `e` up to sets that nobody holds, by their length. `holders`: who holds each set, once for each
    /// descriptor it is held by.
    fn epoll_up(e: u32, holders: &BTreeMap<u32, Vec<u32>>, depth: u32, n: &mut Nest) -> Option<[u32; EP_NESTS as usize + 1]> {
        if depth > EP_NESTS {
            return None;
        }
        if let Some(&w) = n.up.get(&e) {
            return w;
        }
        n.up.insert(e, None);
        let ways = (|| {
            let mut ways = [0u32; EP_NESTS as usize + 1];
            let Some(above) = holders.get(&e) else {
                ways[0] = 1;
                return Some(ways);
            };
            for &h in above {
                n.looked = n.looked.saturating_add(1);
                let w = Self::epoll_up(h, holders, depth.saturating_add(1), n)?;
                if w[EP_NESTS as usize] != 0 {
                    return None;
                }
                for (to, from) in ways.iter_mut().skip(1).zip(w) {
                    *to = to.saturating_add(from);
                }
            }
            Some(ways)
        })();
        n.up.insert(e, ways);
        ways
    }
    /// May `file` be added to the set `e`? As Linux: sets in sets make no circle and no chain of more than four edges
    /// (ELOOP), and the ways from a file up to the outermost sets are limited (EINVAL), which `add` asks for.
    fn epoll_nesting(&mut self, e: u32, file: u32, add: bool) -> Result<(), Errno> {
        let inner = self.epoll_of(file);
        // A file in a set that was never held by another has no ways to count.
        if inner.is_none() && (!add || !self.m.watched.contains(&e)) {
            return Ok(());
        }
        let mut n = Nest::default();
        let below = match inner {
            Some(i) => self.epoll_down(i, e, 0, &mut n),
            None => {
                n.files.insert(file);
                0
            }
        };
        if below > EP_NESTS {
            self.cpu.icount = self.cpu.icount.saturating_add(n.looked / 4);
            return Err(Errno::ELOOP);
        }
        // Who holds each set, and each of the files below, with the new entry.
        let (mut sets, mut files) = (BTreeMap::<u32, Vec<u32>>::new(), BTreeMap::<u32, Vec<u32>>::new());
        for (s, v) in self.m.epolls.iter() {
            for i in v.iter() {
                n.looked = n.looked.saturating_add(1);
                if let Some(x) = self.epoll_of(i.file) {
                    sets.entry(x).or_default().push(s);
                } else if n.files.contains(&i.file) {
                    files.entry(i.file).or_default().push(s);
                }
            }
        }
        // Charged here, so that a call that is refused pays for the look too.
        self.cpu.icount = self.cpu.icount.saturating_add(n.looked / 4);
        if inner.is_some() {
            // Without the new entry: how far up the chains go from here.
            let up = Self::epoll_up(e, &sets, 0, &mut n).ok_or(Errno::ELOOP)?;
            let above = up.iter().rposition(|&w| w != 0).unwrap_or(0) as u32;
            if above.saturating_add(1).saturating_add(below) > EP_NESTS {
                return Err(Errno::ELOOP);
            }
        }
        if !add {
            return Ok(());
        }
        match inner {
            Some(i) => sets.entry(i).or_default().push(e),
            None => files.entry(file).or_default().push(e),
        }
        n.up.clear();
        for f in std::mem::take(&mut n.files) {
            let mut all = [0u32; EP_NESTS as usize + 1];
            for &s in files.get(&f).map_or(&[][..], |v| v) {
                let ways = Self::epoll_up(s, &sets, 0, &mut n).ok_or(Errno::EINVAL)?;
                for (to, from) in all.iter_mut().zip(ways) {
                    *to = to.saturating_add(from);
                }
                if all.iter().zip(EP_PATHS).any(|(&ways, limit)| ways > limit) {
                    return Err(Errno::EINVAL);
                }
            }
        }
        Ok(())
    }
    pub fn sys_epoll_ctl(&mut self, ep: u64, op: u64, fd: u64, ev: u64) -> Res {
        // In this order: the event, both descriptors, whether one can wait for the thing at all, and then what is asked.
        let (events, data) = if op as u32 == 2 {
            (0, 0)
        } else {
            (self.get_u32(ev)? | ERR | HUP, self.get_u64(ev.wrapping_add(crate::arch::EPOLL.1 as u64))?)
        }; // these two are always told
        self.file(ep)?;
        let (file, f) = self.file(fd)?;
        if matches!(
            f.kind,
            FileKind::Reg
                | FileKind::Dir
                | FileKind::ProcDir(_)
                | FileKind::Text(_)
                | FileKind::ProcFile(_)
                | FileKind::Maps(..)
                | FileKind::IdMap(..)
                | FileKind::Path(_)
                | FileKind::Null
                | FileKind::Zero
                | FileKind::Full
        ) {
            return Err(Errno::EPERM);
        }
        let e = self.epoll(ep)?;
        // Who shall be the only one to wake up is said when the descriptor is added, with few other wishes, and never changed.
        let exclusive = events & 1 << 28 != 0;
        if exclusive
            && (op as u32 == 3
                || op as u32 == 1
                    && (matches!(f.kind, FileKind::Epoll(_)) || events & !(IN | OUT | ERR | HUP | 1 << 29 | ET | 1 << 28) != 0))
        {
            return Err(Errno::EINVAL);
        }
        let inner = if let FileKind::Epoll(inner) = f.kind { Some(inner) } else { None };
        if inner == Some(e) {
            return Err(Errno::EINVAL);
        }
        // Like max_user_watches. Counted only once this set is large.
        let len = self.m.epolls.get(e).map_or(0, |v| v.len());
        let full = op == 1 && len >= 64 && self.m.epolls.iter().map(|e| e.1.len()).sum::<usize>() >= WATCHES;
        self.cpu.icount += len as u64 / 4;
        // Items are charged by whole steps (`epoll_bytes`): a set about to take one more step needs room for it.
        if op == 1 && len.is_multiple_of(crate::kern::ITEM_STEP) {
            self.m.room_for(crate::kern::epoll_bytes(len.saturating_add(1)).saturating_sub(crate::kern::epoll_bytes(len)))?;
        }
        let at = self.m.epolls.get(e).ok_or(Errno::EBADF)?.iter().position(|i| i.fd == fd as i32 && i.file == file);
        // A circle is told before anything else about the entry, too many ways only for one that would go in.
        if op == 1 && !(full && at.is_none()) {
            self.epoll_nesting(e, file, at.is_none())?;
        }
        // An item added or changed starts afresh for a set that watches this one with EPOLLET: news only if it is ready.
        let mut it = EpItem { fd: fd as i32, file, events, data, seen: (0, 0), salt: self.m.ep_serial, base: 0 };
        if op == 1 || op == 3 {
            self.m.ep_serial = self.m.ep_serial.wrapping_add(1);
            let mut walk = Walk { news: true, ..Walk::default() };
            let (m, r, w) = self.poll_file(file, 1, &mut walk);
            self.cpu.icount = self.cpu.icount.saturating_add(walk.looked);
            let c = ep_count(&it, r, w);
            it.base = if ep_ready(&it, m, r, w) != 0 { c.wrapping_sub(1) } else { c };
        }
        let v = self.m.epolls.get_mut(e).ok_or(Errno::EBADF)?;
        match (op, at) {
            (1, None) if full => return Err(Errno::ENOSPC),
            (1, None) => v.push(it),
            (1, Some(_)) => return Err(Errno::EEXIST),
            (2, Some(i)) => drop(v.remove(i)),
            (3, Some(i)) if v[i].events & 1 << 28 != 0 => return Err(Errno::EINVAL),
            (3, Some(i)) => {
                v[i] = it;
            }
            (2 | 3, None) => return Err(Errno::ENOENT),
            _ => return Err(Errno::EINVAL),
        }
        if let Some(i) = inner.filter(|_| op == 1) {
            self.m.watched.insert(i);
        }
        // Another thread may be waiting on the old set.
        self.m.wake(Chan::Event(EP_CHAN | e));
        Ok(0)
    }
    pub fn sys_epoll_wait(&mut self, ep: u64, out: u64, max: u64, mask: u64, size: u64) -> Res {
        self.file(ep)?;
        let max = max as i32;
        if max <= 0 {
            return Err(Errno::EINVAL);
        }
        Iov::one(out, max as u64 * crate::arch::EPOLL.0 as u64).outside()?;
        let e = self.epoll(ep)?;
        self.poll_mask(mask, size)?;
        let n = self.m.epolls.get(e).map_or(0, |v| v.len());
        self.cpu.icount += n as u64;
        let mut got: Vec<(usize, u32, u64, u64, u64)> = Vec::new();
        let mut walk = Walk::default();
        for i in 0..n {
            let Some(it) = self.m.epolls.get(e).and_then(|v| v.get(i)) else { break };
            walk.news = it.events & ET != 0;
            let (m, r, w) = self.poll_file(it.file, 1, &mut walk);
            let ev = ep_ready(it, m, r, w);
            if ev != 0 {
                got.push((i, ev, it.data, r, w));
                if got.len() == max as usize {
                    break;
                }
            }
        }
        self.cpu.icount = self.cpu.icount.saturating_add(walk.looked);
        if got.is_empty() {
            if self.timed_out() {
                return Ok(0);
            }
            for i in self.m.epolls.get(e).cloned().unwrap_or_default() {
                self.wait_file(i.file, i.events, 1, &mut walk);
            }
            self.chans.push(Chan::Event(EP_CHAN | e));
            return Err(BLOCK);
        }
        for (k, g) in got.iter().enumerate() {
            const LEN: usize = crate::arch::EPOLL.0;
            let mut b = [0u8; LEN];
            b[..4].copy_from_slice(&g.1.to_le_bytes());
            b[crate::arch::EPOLL.1..].copy_from_slice(&g.2.to_le_bytes());
            self.put(out.wrapping_add((k * LEN) as u64), &b)?;
        }
        let full = got.len() < n && got.len() == max as usize;
        let edgy = self.m.epolls.get(e).is_some_and(|v| got.iter().any(|g| v[g.0].events & (ET | ONESHOT) != 0));
        if let Some(v) = (edgy || full).then(|| self.m.epolls.get_mut(e)).flatten() {
            for g in &got {
                let it = &mut v[g.0];
                if g.1 & !WR != 0 {
                    it.seen.0 = g.3.wrapping_add(1);
                }
                if g.1 & WR != 0 {
                    it.seen.1 = g.4.wrapping_add(1);
                }
                if it.events & ONESHOT != 0 {
                    it.events &= ET | ONESHOT;
                }
            }
            if full {
                // Start behind the last reported entry next time, so none starves.
                v.rotate_left(got[got.len() - 1].0 + 1);
            }
        }
        Ok(got.len() as u64)
    }

    // ---- fcntl, locks, ioctl ----
    /// F_SETOWN and F_SETOWN_EX: who gets SIGIO, and, as Linux keeps them, the real and effective user of who said so.
    fn set_owner(&mut self, id: u32, v: i32, kind: u8) {
        let ids = (self.creds().ruid(), self.creds().cred().uid);
        if let Some(f) = self.m.files.get_mut(id) {
            (f.owner, f.owner_kind) = (v, kind);
            if v != 0 {
                f.owner_ids = ids;
            }
        }
    }
    pub fn sys_fcntl(&mut self, fd: u64, cmd: u64, arg: u64) -> Res {
        let (id, f) = self.file(fd)?;
        let slot = fd as u32 as usize;
        // Opened for its path alone: it can be copied and asked about, no more.
        if matches!(f.kind, FileKind::Path(_)) && !matches!(cmd, 0..=3 | 1027 | 1030) {
            return Err(Errno::EBADF);
        }
        match cmd {
            0 => self.sys_dup(fd, arg, false),
            1030 => self.sys_dup(fd, arg, true),
            1 => Ok(self.fdt().fds[slot].is_some_and(|f| f.cloexec) as u64),
            2 => {
                if let Some(f) = &mut self.fdt_mut().fds[slot] {
                    f.cloexec = arg & 1 != 0;
                }
                Ok(0)
            }
            // O_LARGEFILE is there on whatever has been opened by a name, except for O_PATH.
            3 => {
                let named = f.ino != 0
                    || !matches!(
                        f.kind,
                        FileKind::Pipe(..)
                            | FileKind::HostOut(..)
                            | FileKind::Sock(_)
                            | FileKind::Event(_)
                            | FileKind::Epoll(_)
                            | FileKind::Timer(_)
                            | FileKind::Signal(_)
                            | FileKind::Pidfd(_)
                            | FileKind::PosixMsgQ(_)
                    );
                Ok((f.flags & !crate::state::MEMFD_OWN | if named && f.flags & O_PATH == 0 { 0o100000 } else { 0 }) as u64)
            }
            4 => {
                // O_ASYNC is not among them: only the file's `fasync` changes it, and a kind without one keeps it as it is.
                const SET: u32 = O_APPEND | O_NONBLOCK | O_DIRECT | O_NOATIME;
                let had = f.flags;
                // As at open: only for who may act as the owner. Looked at before anything changes.
                if arg as u32 & !had & O_NOATIME != 0 && !self.cred().owns(&self.stat_file(id)?.0) {
                    return Err(Errno::EPERM);
                }
                if (arg as u32 ^ had) & O_ASYNC != 0 {
                    match self.fasync(fd, id, arg as u32 & O_ASYNC != 0) {
                        Err(Errno::ENOTTY) => {}
                        r => r?,
                    }
                }
                if let Some(f) = self.m.files.get_mut(id) {
                    f.flags = f.flags & !SET | arg as u32 & SET;
                }
                Ok(0)
            }
            5 | 36 => self.get_lock(id, arg, cmd == 36),
            6 | 7 => {
                let table = self.task().fdt;
                self.set_lock(fd, id, arg, LockOwner::Table(table), cmd == 7)
            }
            37 | 38 => self.set_lock(fd, id, arg, LockOwner::File(id), cmd == 38),
            // F_SETSIG: 0 for a plain SIGIO, or SIGIO for one with the descriptor and the reason. Any other signal is refused:
            // Linux queues it once for each event and falls back to plain SIGIO when the queue is full, and that isn't done here.
            10 => {
                let v = arg as i32;
                if !(0..=64).contains(&v) || v != 0 && v != crate::signal::SIGIO {
                    return Err(Errno::EINVAL);
                }
                if let Some(f) = self.m.files.get_mut(id) {
                    f.sig = v;
                }
                Ok(0)
            }
            8 => {
                let v = arg as i32;
                if v == i32::MIN {
                    return Err(Errno::EINVAL);
                }
                let v = self.rp_signed(v)?;
                let there = v == 0
                    || self.m.tasks.get(v.unsigned_abs()).is_some()
                    || self.m.procs.iter().any(|(p, q)| if v > 0 { p == v as u32 } else { q.pgid == v.unsigned_abs() });
                if !there {
                    return Err(Errno::ESRCH);
                }
                self.set_owner(id, v, if v < 0 { 2 } else { 1 });
                Ok(0)
            }
            9 => Ok(if f.owner < 0 { -(self.vp(f.owner.unsigned_abs()) as i64) } else { self.vp(f.owner as u32) as i64 } as u64),
            11 => Ok(f.sig as u64),
            // F_SETOWN_EX and F_GETOWN_EX. The kinds are a thread (0), a process (1) and a group (2); a group's number is stored negated.
            15 => {
                let b: [u8; 8] = self.get_n(arg)?;
                let kind = i32::from_le_bytes(b[0..4].try_into().unwrap());
                let pid = i32::from_le_bytes(b[4..8].try_into().unwrap());
                if !(0..=2).contains(&kind) {
                    return Err(Errno::EINVAL);
                }
                if pid < 0 {
                    return Err(Errno::ESRCH);
                }
                let v = if kind == 2 { (pid as i64).wrapping_neg() } else { pid as i64 } as i32;
                let v = if v == i32::MIN { return Err(Errno::EINVAL) } else { self.rp_signed(v)? };
                let there = v == 0
                    || self.m.tasks.get(v.unsigned_abs()).is_some()
                    || self.m.procs.iter().any(|(p, q)| if v > 0 { p == v as u32 } else { q.pgid == v.unsigned_abs() });
                if !there {
                    return Err(Errno::ESRCH);
                }
                self.set_owner(id, v, kind as u8);
                Ok(0)
            }
            16 => {
                let kind = i32::from(f.owner_kind);
                let pid = if f.owner == 0 { 0 } else { self.vp(f.owner.unsigned_abs()) as i32 };
                let mut b = [0u8; 8];
                b[0..4].copy_from_slice(&kind.to_le_bytes());
                b[4..8].copy_from_slice(&pid.to_le_bytes());
                self.put(arg, &b)?;
                Ok(0)
            }
            // Seals are accepted but not enforced.
            1031 | 1032 => {
                let FileKind::Pipe(p, ..) = f.kind else { return Err(Errno::EBADF) };
                // As much for all pipes as an ordinary user gets on Linux (`pipe-user-pages-soft`), and with the same errno.
                const ALL: usize = 64 << 20;
                let roomy = self.m.buf_cap() >= 65536;
                let others = if cmd == 1031 { self.m.pipes.iter().filter(|q| q.0 != p).map(|q| q.1.size()).sum() } else { 0 };
                // Linux's pipe_set_size: past `pipe-max-size` only with CAP_SYS_RESOURCE, past the pages of a user also with
                // CAP_SYS_ADMIN; whoever has the right is refused only when the memory isn't there (ENOMEM, as for 1 GiB). We give
                // nobody more, and tell a caller with the right that way.
                let (resource, admin) = (self.capable_in(0, cap::SYS_RESOURCE), self.capable_in(0, cap::SYS_ADMIN));
                let q = self.m.pipes.get_mut(p).ok_or(Errno::EBADF)?;
                if cmd == 1031 {
                    let want = (arg as u32).max(4096).checked_next_power_of_two().ok_or(Errno::EINVAL)? as usize;
                    if want > q.size() && (want > 1 << 20 || !roomy || others.saturating_add(want) > ALL) {
                        let right = if want > 1 << 20 { resource } else { resource || admin };
                        return Err(if right { Errno::ENOMEM } else { Errno::EPERM });
                    }
                    if !q.resize(want / PAGE) {
                        return Err(Errno::EBUSY);
                    }
                    // There may be more room for those who wait to write. Linux tells them each time,
                    // but sends nobody SIGIO.
                    q.wgen = q.wgen.wrapping_add(1);
                    let size = q.size() as u64;
                    self.m.wake_only(Chan::PipeW(p));
                    return Ok(size);
                }
                Ok(q.size() as u64)
            }
            // F_GETLEASE: none.
            1025 if f.kind == FileKind::Reg => Ok(2),
            // F_NOTIFY: only turning it off.
            1026 if arg & 0x7fff_ffff == 0 => Ok(0),
            1033 => self.add_seals(id, arg),
            1034 => self.m.seals_of(f.ino).map(|s| s as u64).ok_or(Errno::EINVAL),
            _ => Err(Errno::EINVAL),
        }
    }
    fn read_flock(&mut self, id: u32, at: u64, ofd: bool) -> Result<(i16, u64, u64), Errno> {
        let b: [u8; 32] = self.get_n(at)?;
        if ofd && b[24..28] != [0; 4] {
            return Err(Errno::EINVAL);
        }
        let ty = i16::from_le_bytes([b[0], b[1]]);
        let wh = i16::from_le_bytes([b[2], b[3]]);
        let start = i64::from_le_bytes(b[8..16].try_into().unwrap());
        let len = i64::from_le_bytes(b[16..24].try_into().unwrap());
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        if f.ino == 0 {
            return Err(Errno::EINVAL);
        }
        let base = match wh {
            0 => 0,
            1 => f.pos as i64,
            2 => self.m.fs.stat(f.ino)?.size as i64,
            _ => return Err(Errno::EINVAL),
        };
        let mut s = base.checked_add(start).ok_or(Errno::EOVERFLOW)?;
        let mut e = if len == 0 { i64::MAX } else { s.checked_add(len).ok_or(Errno::EOVERFLOW)? };
        if len < 0 {
            std::mem::swap(&mut s, &mut e);
        }
        if s < 0 || e <= s {
            return Err(Errno::EINVAL);
        }
        Ok((ty, s as u64, if len == 0 { u64::MAX } else { e as u64 }))
    }
    fn conflict(&self, ino: Ino, s: u64, e: u64, excl: bool, owner: LockOwner) -> Option<Lock> {
        let flock = |o: LockOwner| matches!(o, LockOwner::Flock(_));
        let hit =
            |l: &&Lock| l.ino == ino && l.owner != owner && flock(l.owner) == flock(owner) && l.start < e && s < l.end && (excl || l.excl);
        self.m.locks.iter().filter(hit).min_by_key(|l| l.start).copied()
    }
    fn get_lock(&mut self, id: u32, at: u64, ofd: bool) -> Res {
        let (ty, s, e) = self.read_flock(id, at, ofd)?;
        if !matches!(ty, 0 | 1) {
            return Err(Errno::EINVAL);
        }
        let ino = self.m.files.get(id).map_or(0, |f| f.ino);
        let owner = if ofd { LockOwner::File(id) } else { LockOwner::Table(self.task().fdt) };
        match self.conflict(ino, s, e, ty == 1, owner) {
            None => self.put(at, &2i16.to_le_bytes())?,
            Some(l) => {
                let mut b = [0u8; 28];
                b[0] = l.excl as u8;
                b[8..16].copy_from_slice(&l.start.to_le_bytes());
                let len = if l.end == u64::MAX { 0 } else { l.end - l.start };
                b[16..24].copy_from_slice(&len.to_le_bytes());
                let pid = if let LockOwner::Table(_) = l.owner { self.vp(l.pid) as i32 } else { -1 };
                b[24..28].copy_from_slice(&pid.to_le_bytes());
                self.put(at, &b)?;
            }
        }
        Ok(0)
    }
    fn set_lock(&mut self, fd: u64, id: u32, at: u64, owner: LockOwner, wait: bool) -> Res {
        let (ty, s, e) = self.read_flock(id, at, matches!(owner, LockOwner::File(_)))?;
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        match (ty, f.flags & O_ACCMODE) {
            (0, O_WRONLY | 3) | (1, 0 | 3) => return Err(Errno::EBADF),
            (0..=2, _) => {}
            _ => return Err(Errno::EINVAL),
        }
        let ino = f.ino;
        let r = self.do_lock(ino, s, e, ty, owner, wait);
        if wait && ty != 2 && matches!(owner, LockOwner::Table(_)) && self.resumed && r.is_ok() && self.fd_now(fd) != Ok(id) {
            let _ = self.do_lock(ino, s, e, 2, owner, false);
            return Err(Errno::EBADF);
        }
        r
    }
    fn do_lock(&mut self, ino: Ino, s: u64, e: u64, ty: i16, owner: LockOwner, wait: bool) -> Res {
        if ty != 2 {
            let hit = self.conflict(ino, s, e, ty == 1, owner);
            if hit.is_some() {
                if !wait {
                    return Err(Errno::EAGAIN);
                }
                let mut on = 0;
                if let (LockOwner::Table(me), Some(Lock { owner: LockOwner::Table(other), .. })) = (owner, hit) {
                    if crate::sysv::lock_cycle(self.m, me, other) {
                        return Err(Errno::EDEADLK);
                    }
                    on = other.saturating_add(1);
                }
                self.task_mut().lock_on = on;
                return Err(self.block_on(Chan::Lock));
            }
            if self.m.locks.len() >= 16384 {
                return Err(Errno::ENOLCK);
            }
        }
        // Neighbours of the same kind become one lock.
        let near = |l: &&Lock| ty != 2 && l.ino == ino && l.owner == owner && l.excl == (ty == 1) && l.end >= s && l.start <= e;
        // What they become is the first of them made longer, as on Linux: it keeps the number of who made it.
        let first = self.m.locks.iter().filter(near).min_by_key(|l| l.start).map(|l| l.pid);
        let (s, e) = self.m.locks.iter().filter(near).fold((s, e), |r, l| (r.0.min(l.start), r.1.max(l.end)));
        // Replace the owner's coverage of the range.
        let mut out = Vec::with_capacity(self.m.locks.len() + 2);
        for l in self.m.locks.iter() {
            if l.ino != ino || l.owner != owner || l.end <= s || l.start >= e {
                out.push(*l);
                continue;
            }
            if l.start < s {
                out.push(Lock { end: s, ..*l });
            }
            if l.end > e {
                out.push(Lock { start: e, ..*l });
            }
        }
        if ty != 2 {
            let pid = if let LockOwner::Table(_) = owner { first.unwrap_or_else(|| self.pid()) } else { 0 };
            out.push(Lock { ino, start: s, end: e, excl: ty == 1, owner, pid });
        }
        self.m.locks = Arc::new(out);
        self.m.wake(Chan::Lock);
        Ok(0)
    }
    pub fn sys_flock(&mut self, fd: u64, op: u64) -> Res {
        let ty = match op as u32 & !4 {
            1 => 0,
            2 => 1,
            8 => 2,
            // LOCK_MAND: Linux ignores it since 5.18.
            o if o & 32 != 0 => return Ok(0),
            _ => return Err(Errno::EINVAL),
        };
        let (id, f) = self.file(fd)?;
        let ino = f.ino;
        if f.flags & O_PATH != 0 {
            return Err(Errno::EBADF);
        }
        if ino == 0 {
            return Err(Errno::EINVAL);
        }
        self.do_lock(ino, 0, u64::MAX, ty, LockOwner::Flock(id), op & 4 == 0)
    }
    pub fn sys_ioctl(&mut self, fd: u64, cmd: u32, arg: u64) -> Res {
        let (id, f) = self.file(fd)?;
        let (kind, ino, pos) = (f.kind.clone(), f.ino, f.pos);
        if matches!(kind, FileKind::Path(_)) {
            return Err(Errno::EBADF);
        }
        match cmd {
            // FIONBIO, FIONCLEX, FIOCLEX, FIOASYNC, FIONREAD
            0x5421 => {
                let on = self.get_u32(arg)? != 0;
                if let Some(f) = self.m.files.get_mut(id) {
                    f.flags = f.flags & !O_NONBLOCK | if on { O_NONBLOCK } else { 0 };
                }
                return Ok(0);
            }
            // FICLONE, FICLONERANGE: two files here never share what they hold. Said as a file system without it does, so programs copy.
            0x4004_9409 | 0x4020_940d => {
                let from = if cmd == 0x4004_9409 { arg } else { self.get_u64(arg)? };
                let from = self.file(from as u32 as u64)?.1;
                let to = self.file(fd)?.1;
                let on_disk = |f: &File| matches!(f.kind, FileKind::Reg | FileKind::Dir);
                return Err(if !on_disk(from) || !on_disk(to) {
                    Errno::EXDEV
                } else if from.kind == FileKind::Dir || to.kind == FileKind::Dir {
                    Errno::EISDIR
                } else if crate::vfs::no_read(from.flags) || crate::vfs::no_write(to.flags) || to.flags & O_APPEND != 0 {
                    Errno::EBADF
                } else {
                    Errno::ENOTSUP
                });
            }
            0x5450 | 0x5451 => return self.sys_fcntl(fd, 2, (cmd == 0x5451) as u64),
            // FIOASYNC: the file's `fasync` when it would change O_ASYNC, ENOTTY where there is none; else nothing.
            0x5452 => {
                let on = self.get_u32(arg)? != 0;
                let flags = self.m.files.get(id).map_or(0, |f| f.flags);
                if (flags & O_ASYNC != 0) != on {
                    self.fasync(fd, id, on)?;
                }
                return Ok(0);
            }
            // FIGETBSZ
            2 if ino != 0 => {
                self.put_u32(arg, 4096)?;
                return Ok(0);
            }
            0x541b => {
                let n = match kind {
                    FileKind::Pipe(p, ..) => self.m.pipes.get(p).map_or(0, |p| p.len()),
                    FileKind::Sock(s) if self.m.socks.get(s).is_some_and(|s| s.listening) => return Err(Errno::EINVAL),
                    FileKind::Sock(s) => self.m.socks.get(s).map_or(0, |s| {
                        if s.ty == 1 {
                            s.rx.len()
                        } else if s.ty == 5 {
                            s.rq.iter().map(|m| m.data.len()).sum()
                        } else {
                            s.rq.front().map_or(0, |m| m.data.len())
                        }
                    }),
                    FileKind::Reg => self.m.fs.stat(ino)?.size.saturating_sub(pos) as usize,
                    FileKind::Tty(t) => self.m.ttys.get(t).map_or(0, |t| t.input.len()),
                    FileKind::Ptm(t) => self.m.ttys.get(t).map_or(0, |t| t.output.len()),
                    FileKind::Event(e) => self.notes_len(e).ok_or(Errno::ENOTTY)?,
                    _ => return Err(Errno::ENOTTY),
                };
                self.put_u32(arg, n.min(i32::MAX as usize) as u32)?;
                return Ok(0);
            }
            _ => {}
        }
        let (readable, m) = (!crate::vfs::no_read(self.file(fd)?.1.flags), self.file(fd)?.1.m);
        match kind {
            FileKind::Tty(t) => self.tty_ioctl(t, false, cmd, arg, readable, m),
            FileKind::Ptm(t) => self.tty_ioctl(t, true, cmd, arg, readable, m),
            FileKind::Sock(s) if (0x8910..0x8950).contains(&cmd) => self.if_ioctl(s, cmd, arg),
            FileKind::Path(_) => Err(Errno::EBADF),
            _ => Err(Errno::ENOTTY),
        }
    }
    /// Place of a descriptor, for fstatfs and fchdir.
    pub fn fd_loc(&self, fd: u64) -> Result<Loc, Errno> {
        let f = self.file(fd)?.1;
        Ok(match f.kind {
            FileKind::ProcDir(p) => Loc::proc(f.m, p),
            FileKind::ProcFile(p) | FileKind::Maps(p, ..) => Loc::proc(f.m, p),
            FileKind::Path(l) => l,
            FileKind::Text(_) | FileKind::IdMap(..) => Loc::proc(f.m, P::File(0)),
            _ if f.ino != 0 => Loc::fs(f.m, f.ino),
            _ => return Err(Errno::ENOTDIR),
        })
    }
}
/// Wait channel of an epoll set itself, for changes made by other threads.
pub(crate) const EP_CHAN: u32 = 1 << 31;

fn ep_ready(i: &EpItem, m: u32, rgen: u64, wgen: u64) -> u32 {
    let armed = i.events & 0x0fff_ffff;
    if armed == 0 && i.events & ONESHOT != 0 {
        return 0;
    }
    let ev = m & (armed | ERR | HUP);
    if i.events & ET == 0 {
        return ev;
    }
    // `seen` is the reported generation plus one, so zero means "never reported".
    // Anything new makes the whole state reported, as on Linux.
    let new = ev & !(WR | WRBAND) != 0 && rgen.wrapping_add(1) != i.seen.0 || ev & (WR | WRBAND) != 0 && wgen.wrapping_add(1) != i.seen.1;
    if new {
        ev
    } else {
        0
    }
}

/// What the file of an item has had that the item's interest takes: the sum of the generations of the sides it waits for.
/// Errors and hang-ups, which every item takes, move the generation of the side they end. An item that waits for neither side
/// but its end counts both, rather than miss the end; one disarmed after EPOLLONESHOT counts nothing, as on Linux.
fn ep_count(i: &EpItem, rgen: u64, wgen: u64) -> u64 {
    let armed = i.events & 0x0fff_ffff & !(ERR | HUP);
    let (reads, writes) = (armed & !(WR | WRBAND) != 0, armed & (WR | WRBAND) != 0);
    let both = !reads && !writes && i.events & 0x0fff_ffff != 0;
    (if reads || both { rgen } else { 0 }).wrapping_add(if writes || both { wgen } else { 0 })
}

/// What an item adds to the news of its set, which an outer set watching the set with EPOLLET compares. On Linux that set is
/// told of each event on an item that the item's interest takes (`ep_poll_callback`), and of an item added or changed that is
/// ready. So an item adds nothing until its file has news since it was added (`base`), and then a mix of that news and of its
/// own number (`salt`), which no other item, also one later in the same slot, shares: a ready item read empty, another one
/// written as often, or a new file where an old one was, is no news, and its end is.
fn ep_news(i: &EpItem, rgen: u64, wgen: u64) -> u64 {
    // splitmix64's finish: summed, the terms of different items don't cancel out.
    let mix = |mut x: u64| {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    };
    let salt = mix(i.salt);
    mix(salt ^ ep_count(i, rgen, wgen)).wrapping_sub(mix(salt ^ i.base))
}

impl Machine {
    /// The host writes to a pipe of the guest: how much of it went in.
    pub fn pipe_push(&mut self, p: u32, data: &[u8]) -> usize {
        self.weigh();
        let Some(q) = self.pipes.get(p).filter(|q| q.readers > 0) else { return 0 };
        let (behind, n) = q.plan(self.pipe_room(q), data.len(), true);
        if n > 0 {
            if let Some(q) = self.pipes.get_mut(p) {
                let mut buf = q.take();
                buf.extend(&data[..n]);
                q.written(buf, behind, false);
                q.rgen = q.rgen.wrapping_add(1);
            }
            self.wake(Chan::PipeR(p));
        }
        n
    }
    /// What sendfile and splice read from position `at` of a file goes into pipe `p`, which has room for it (`Pipe::paged_room`).
    fn pipe_paged(&mut self, p: u32, at: u64, data: &[u8]) -> usize {
        if let Some(q) = self.pipes.get_mut(p).filter(|_| !data.is_empty()) {
            q.paged(at, data);
            q.rgen = q.rgen.wrapping_add(1);
            self.wake(Chan::PipeR(p));
        }
        data.len()
    }
    /// splice took `n` bytes out of pipe `p`. Unlike a read, it tells writers of each page that became free, and of nothing else, on
    /// Linux too.
    fn pipe_spliced(&mut self, p: u32, n: usize) {
        if let Some(q) = self.pipes.get_mut(p) {
            if q.taken(n) {
                q.wgen = q.wgen.wrapping_add(1);
                self.wake(Chan::PipeW(p));
            }
        }
    }
}

/// PK_ALIASDIRECT=1: a file that this address space maps is read and written as if it were not, straight between the guest's page and
/// the file's, which may be the same page. The control of `reads_and_writes_through_the_files_own_mapping` and `writes_from_the_files_own_mapping` (tests/abi.rs).
fn direct() -> bool {
    static DIRECT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DIRECT.get_or_init(|| snowglob_flurry::mem::switch("PK_ALIASDIRECT").is_ok())
}
