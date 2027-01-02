//! Paths, descriptors and file metadata.
use crate::guest::Reach;
use std::sync::Arc;

use snowglob_fs::{cap, Errno, Fs, Ino, Kind, SetTime, Stat, ROOT};

use crate::inotify::{ATTRIB, CREATE, DELETE, MODIFY, OPEN};
use crate::kern::{Res, K};
use crate::mount::*;
use crate::state::*;

/// What `/proc/sys/fs/nr_open` takes: from Linux's least to the most descriptors we support, which is where it starts.
pub const NR_OPEN_MIN: u32 = 64;
pub const NR_OPEN_MAX: u32 = 1 << 16;
pub const O_ACCMODE: u32 = 3;
/// Mode 3 is for ioctls alone: neither reading nor writing.
pub fn no_read(flags: u32) -> bool {
    flags & 1 != 0
}
pub fn no_write(flags: u32) -> bool {
    matches!(flags & O_ACCMODE, 0 | 3)
}
pub const O_WRONLY: u32 = 1;
pub const O_RDWR: u32 = 2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_NOCTTY: u32 = 0o400;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_NONBLOCK: u32 = 0o4000;
pub const O_DSYNC: u32 = 0o10000;
pub const O_ASYNC: u32 = 0o20000;
pub const O_DIRECT: u32 = 0o40000;
pub const O_DIRECTORY: u32 = 0o200000;
pub const O_NOFOLLOW: u32 = 0o400000;
pub const O_NOATIME: u32 = 0o1000000;
pub const O_CLOEXEC: u32 = 0o2000000;
pub const O_PATH: u32 = 0o10000000;
pub const O_TMPFILE: u32 = 0o20000000;
/// Flags kept in the open file description.
pub(crate) const KEEP: u32 =
    O_ACCMODE | O_APPEND | O_NONBLOCK | O_DSYNC | 0o4000000 | O_DIRECT | O_NOATIME | O_NOFOLLOW | O_ASYNC | O_DIRECTORY;
/// The device of what has no name and no type either: eventfd, epoll, timers, signals.
const ANON_DEV: u64 = 0xe;
/// `st_dev` of a file system of major 0 and this minor, as Linux writes it: the minor's low 8 bits, then 12 for the major, then
/// the minor's other bits. `statx` and `/proc` give the minor as it is.
fn encode_dev(minor: u64) -> u64 {
    minor & 0xff | (minor & !0xff) << 12
}

pub const AT_FDCWD: i32 = -100;
pub const AT_SYMLINK_NOFOLLOW: u64 = 0x100;
pub const AT_REMOVEDIR: u64 = 0x200;
pub const AT_SYMLINK_FOLLOW: u64 = 0x400;
pub const AT_EMPTY_PATH: u64 = 0x1000;

const fn dev(major: u64, minor: u64) -> u64 {
    major << 8 | minor
}
pub const DEV_NULL: u64 = dev(1, 3);
pub const DEV_ZERO: u64 = dev(1, 5);
pub const DEV_FULL: u64 = dev(1, 7);
pub const DEV_RANDOM: u64 = dev(1, 8);
pub const DEV_URANDOM: u64 = dev(1, 9);
pub const DEV_TTY: u64 = dev(5, 0);
pub const DEV_CONSOLE: u64 = dev(5, 1);
pub const DEV_PTMX: u64 = dev(5, 2);
const PTS_MAJOR: u64 = 136;

/// The few files of /sys that runtimes read to size themselves, unless the image brings its own.
pub fn populate_sys(fs: &mut Fs, cfg: &crate::Config) {
    let (mem, tasks) = (format!("{}\n", cfg.mem_limit_frames as u64 * 4096), format!("{}\n", cfg.max_procs));
    let cpus = match crate::ncpu() {
        1 => "0\n".to_string(),
        n => format!("0-{}\n", n - 1),
    };
    let mut put = |path: &str, text: &str| put_file(fs, path, text);
    for (path, text) in [
        ("/sys/devices/system/cpu/online", &cpus[..]),
        ("/sys/devices/system/cpu/possible", &cpus),
        ("/sys/devices/system/cpu/present", &cpus),
        ("/sys/devices/system/cpu/offline", "\n"),
        ("/sys/devices/system/cpu/isolated", "\n"),
        ("/sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n"),
        ("/sys/fs/cgroup/cpu.max", "max 100000\n"),
        ("/sys/fs/cgroup/memory.max", &mem),
        ("/sys/fs/cgroup/memory.high", "max\n"),
        ("/sys/fs/cgroup/memory.swap.max", "0\n"),
        ("/sys/fs/cgroup/pids.max", &tasks),
        ("/sys/kernel/mm/transparent_hugepage/enabled", "always madvise [never]\n"),
        ("/sys/kernel/mm/transparent_hugepage/defrag", "always defer defer+madvise madvise [never]\n"),
        ("/sys/kernel/mm/transparent_hugepage/hpage_pmd_size", "2097152\n"),
        ("/sys/devices/system/node/online", "0\n"),
        ("/sys/devices/system/node/possible", "0\n"),
        ("/sys/devices/system/node/has_cpu", "0\n"),
        ("/sys/devices/system/node/has_memory", "0\n"),
        ("/sys/devices/system/node/node0/cpulist", &cpus),
        ("/sys/devices/system/node/node0/distance", "10\n"),
        // Empty: there are no such devices.
        ("/sys/block/", ""),
        ("/sys/bus/pci/devices/", ""),
        ("/sys/class/block/", ""),
    ] {
        put(path, text);
    }
    // One socket with a core for each CPU, as in /proc/cpuinfo.
    let all = (1u64 << crate::ncpu().min(63)) - 1;
    for i in 0..crate::ncpu().min(63) {
        for (name, text) in [
            ("core_id", format!("{i}\n")),
            ("physical_package_id", "0\n".into()),
            ("thread_siblings", format!("{:x}\n", 1u64 << i)),
            ("thread_siblings_list", format!("{i}\n")),
            ("core_cpus", format!("{:x}\n", 1u64 << i)),
            ("core_cpus_list", format!("{i}\n")),
            ("core_siblings", format!("{all:x}\n")),
            ("core_siblings_list", cpus.clone()),
            ("package_cpus", format!("{all:x}\n")),
            ("package_cpus_list", cpus.clone()),
        ] {
            put(&format!("/sys/devices/system/cpu/cpu{i}/topology/{name}"), &text);
        }
        if i > 0 {
            put(&format!("/sys/devices/system/cpu/cpu{i}/online"), "1\n");
        }
    }
}
fn put_file(fs: &mut Fs, path: &str, text: &str) {
    let c = snowglob_fs::Cred::root();
    {
        let mut dir = ROOT;
        let mut parts = path[1..].split('/').peekable();
        while let Some(p) = parts.next() {
            if parts.peek().is_some() {
                let next = fs.lookup(dir, p.as_bytes(), &c).or_else(|_| fs.mkdir(dir, p.as_bytes(), 0o755, &c));
                let Ok(d) = next else { break };
                dir = d;
            } else if p.is_empty() {
                break;
            } else if let Ok(i) = fs.create(dir, p.as_bytes(), 0o444, &c) {
                let _ = fs.write_at(i, 0, text.as_bytes());
            }
        }
    }
}
/// Remove a name with everything below it, which an image may have made deeper than our stack.
fn remove(fs: &mut Fs, dir: Ino, name: &[u8]) {
    let c = snowglob_fs::Cred::root();
    let mut path = vec![(dir, name.to_vec())];
    while let Some((d, n)) = path.last() {
        let Ok(i) = fs.lookup(*d, n, &c) else { return };
        let below = fs.readdir(i, 0).ok().and_then(|mut l| l.nth(2)).map(|e| e.name.to_vec());
        if let Some(b) = below {
            path.push((i, b));
        } else if fs.rmdir(*d, n, &c).or_else(|_| fs.unlink(*d, n, &c)).is_err() {
            return;
        } else {
            path.pop();
        }
    }
}
/// See `Machine::tell_of_copy`.
pub const COPY_NOTICE: &str = "/dev/sysgenid";
/// The largest /etc/hosts of an image that gets a line for the machine.
const HOSTS_MAX: u64 = 4 << 20;
/// Is `name` in a line of this /etc/hosts?
fn has_host(text: &[u8], name: &[u8]) -> bool {
    text.split(|b| *b == b'\n').any(|line| {
        let line = line.split(|b| *b == b'#').next().unwrap_or_default();
        line.split(u8::is_ascii_whitespace).filter(|w| !w.is_empty()).skip(1).any(|w| w.eq_ignore_ascii_case(name))
    })
}
/// Give /etc/hosts a line for the machine's own name, as Docker does, unless it has one. Otherwise a program that looks for its own
/// machine asks a name server, and musl waits 5 s for one that isn't there. What the image has in the file stays. The new file takes the
/// old one's place only when it is whole, and the place of a link, too: what that leads to is not changed.
fn name_in_hosts(fs: &mut Fs, etc: Ino, name: &[u8]) -> Result<(), Errno> {
    const NEW: &[u8] = b".hosts.new";
    let c = snowglob_fs::Cred::root();
    let (mut text, mut mode, mut owner) = (vec![], 0o644, (0, 0));
    match fs.resolve(etc, b"hosts", true, &c) {
        // A loop leads nowhere either.
        Err(Errno::ENOENT | Errno::ELOOP) => {}
        Err(e) => return Err(e),
        Ok(i) => {
            let s = *fs.stat(i)?;
            if s.kind != Kind::File || s.size > HOSTS_MAX {
                return Ok(());
            }
            text.resize(s.size as usize, 0);
            let n = fs.read_at(i, 0, &mut text)?;
            text.truncate(n);
            (mode, owner) = (s.mode, (s.uid, s.gid));
        }
    }
    let had = text.len();
    // Image builds leave it empty for the runtime to fill.
    if had == 0 {
        text.extend_from_slice(b"127.0.0.1\tlocalhost\n::1\tlocalhost\n");
    }
    if !name.is_empty() && !has_host(&text, name) {
        if !text.ends_with(b"\n") {
            text.push(b'\n');
        }
        text.extend_from_slice(&[b"127.0.0.1\t", name, b"\n"].concat());
    }
    if text.len() == had {
        return Ok(());
    }
    let new = fs.create(etc, NEW, mode, &c)?;
    let done = (|| {
        let mut at = 0;
        while at < text.len() {
            match fs.write_at(new, at as u64, &text[at..])? {
                0 => return Err(Errno::ENOSPC),
                n => at += n,
            }
        }
        fs.chown(new, Some(owner.0), Some(owner.1), &c)?;
        fs.chmod(new, mode, &c)?;
        fs.rename(etc, NEW, etc, b"hosts", 0, &c)
    })();
    if done.is_err() {
        let _ = fs.unlink(etc, NEW, &c);
    }
    done
}
/// Create the device nodes, mount points and files a container expects. `hostname` is the machine's.
pub fn populate(fs: &mut Fs, hostname: &str) {
    let c = snowglob_fs::Cred::root();
    for d in ["/proc", "/sys", "/dev", "/dev/shm", "/dev/pts", "/dev/mqueue", "/tmp", "/run"] {
        let mode = if matches!(d, "/dev/shm" | "/tmp" | "/dev/mqueue") { 0o1777 } else { 0o755 };
        if let Ok((dir, name)) = fs.resolve_parent(ROOT, d.as_bytes(), &c) {
            let _ = match d {
                // What an image has there would be hidden by the mount.
                "/dev/shm" if fs.lookup(dir, &name, &c).is_ok_and(snowglob_fs::in_memory) => continue,
                "/dev/shm" => {
                    remove(fs, dir, &name);
                    fs.mount_tmpfs(dir, &name, mode)
                }
                _ => fs.mkdir(dir, &name, mode, &c),
            };
        }
    }
    let Ok(d) = fs.resolve(ROOT, b"/dev", true, &c) else { return };
    for (name, rdev) in [
        ("null", DEV_NULL),
        ("zero", DEV_ZERO),
        ("full", DEV_FULL),
        ("random", DEV_RANDOM),
        ("urandom", DEV_URANDOM),
        ("tty", DEV_TTY),
        ("console", DEV_CONSOLE),
        ("ptmx", DEV_PTMX),
    ] {
        // An image may carry a plain file in its place.
        let have = fs.lookup(d, name.as_bytes(), &c).and_then(|i| fs.stat(i).map(|s| (s.kind, s.rdev)));
        if have != Ok((Kind::Char, rdev)) {
            let _ = fs.unlink(d, name.as_bytes(), &c);
            let _ = fs.mknod(d, name.as_bytes(), Kind::Char, 0o666, rdev, &c);
        }
    }
    for (name, to) in [("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"), ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2")]
    {
        let _ = fs.symlink(d, name.as_bytes(), to.as_bytes(), &c);
    }
    if let Ok(i) = fs.create(d, &COPY_NOTICE.as_bytes()[5..], 0o444, &c) {
        // A page, since Python and Java map no more than there is.
        let _ = fs.write_at(i, 0, &[0; 4096]);
    }
    if let Ok(etc) = fs.resolve(ROOT, b"/etc", true, &c) {
        for name in ["resolv.conf", "hostname"] {
            if fs.lookup(etc, name.as_bytes(), &c).is_err() {
                let _ = fs.create(etc, name.as_bytes(), 0o644, &c);
            }
        }
        // Without room for it the machine has what the image has.
        let _ = name_in_hosts(fs, etc, hostname.as_bytes());
    }
}

impl K<'_> {
    /// The filesystem, with its clock set, for changes.
    pub fn fsw(&mut self) -> &mut Fs {
        let t = self.wall();
        self.m.fs.set_time(t as i64);
        &mut self.m.fs
    }

    // ---- descriptors ----
    /// The table of the thread that calls.
    #[inline]
    pub fn fdt(&self) -> &FdTable {
        self.m.fdt(self.task().fdt)
    }
    #[inline]
    pub fn fdt_mut(&mut self) -> &mut FdTable {
        let id = self.task().fdt;
        self.m.fdts.get_mut(id).expect("descriptor table")
    }
    /// ENOMEM if the copy that `own_fds` would make has no room.
    pub fn room_to_own_fds(&self) -> Result<(), Errno> {
        let t = self.fdt();
        if t.users > 1 && t.fds.len() > crate::kern::FREE_FDS {
            self.m.room_for(crate::kern::table_bytes(t.used()))?;
        }
        Ok(())
    }
    /// Stop sharing the table of descriptors with others: the calling thread gets a copy.
    pub fn own_fds(&mut self) {
        let old = self.task().fdt;
        if self.fdt().users > 1 {
            let new = self.m.new_fdt(self.m.copy_fdt(old));
            self.task_mut().fdt = new;
            self.m.drop_fdt(old, self.pid());
        }
    }
    #[inline]
    pub fn fd(&self, fd: u64) -> Result<u32, Errno> {
        if let Some(&(_, file)) = self.task().held.iter().find(|&&(at, _)| at == fd) {
            return Ok(file);
        }
        let file = self.fd_now(fd)?;
        let mut resolved = self.resolved.borrow_mut();
        if !resolved.iter().any(|&(at, _)| at == fd) {
            resolved.push((fd, file));
        }
        Ok(file)
    }
    #[inline]
    pub fn fd_now(&self, fd: u64) -> Result<u32, Errno> {
        self.fdt().fds.get(fd as u32 as usize).copied().flatten().map(|f| f.file).ok_or(Errno::EBADF)
    }
    #[inline]
    pub fn file(&self, fd: u64) -> Result<(u32, &File), Errno> {
        let id = self.fd(fd)?;
        Ok((id, self.m.files.get(id).ok_or(Errno::EBADF)?))
    }
    pub fn fd_limit(&self) -> usize {
        self.nofile().min(self.m.nr_open as usize)
    }
    /// The process's `RLIMIT_NOFILE`.
    pub fn nofile(&self) -> usize {
        self.proc().rlimits.get(7).map_or(1024, |r| r.0.min(NR_OPEN_MAX as u64) as usize)
    }
    /// EMFILE if no slot is left. Asked before anything is made, emptied or taken from a queue, which nobody could then use.
    pub fn slot_left(&self) -> Result<(), Errno> {
        let t = self.fdt();
        let i = (t.fd_hint..t.fds.len()).find(|&i| t.fds[i].is_none()).unwrap_or(t.fds.len().max(t.fd_hint));
        if i < self.fd_limit() {
            Ok(())
        } else {
            Err(Errno::EMFILE)
        }
    }
    /// Put an already counted reference to `file` in the lowest free slot at or above `min`.
    pub fn install(&mut self, file: u32, min: usize, cloexec: bool) -> Res {
        let limit = self.fd_limit();
        let t = self.fdt();
        let from = min.max(t.fd_hint);
        let i = (from..t.fds.len()).find(|&i| t.fds[i].is_none()).unwrap_or(t.fds.len().max(from));
        if i >= limit {
            self.m.drop_file(file);
            return Err(if min >= limit { Errno::EINVAL } else { Errno::EMFILE });
        }
        let grows = i >= t.fds.len() && i >= crate::kern::FREE_FDS;
        if grows {
            let len = t.fds.len();
            if let Err(e) = self.m.room_for(crate::kern::table_bytes(i + 1) - crate::kern::table_bytes(len)) {
                self.m.drop_file(file);
                return Err(e);
            }
        }
        let t = self.fdt_mut();
        let v = &mut t.fds;
        if i >= v.len() {
            v.resize(i + 1, None);
        }
        v[i] = Some(Fd { file, cloexec });
        if min <= t.fd_hint {
            t.fd_hint = i + 1;
        }
        Ok(i as u64)
    }
    /// An open file reached through mount `m`.
    fn opened(&mut self, kind: FileKind, flags: u32, l: Loc) -> Result<u32, Errno> {
        let ino = if let At::Fs(i) = l.at { i } else { 0 };
        let f = self.m.new_file(kind, flags, ino)?;
        if let Some(f) = self.m.files.get_mut(f) {
            f.m = l.m;
        }
        Ok(f)
    }
    pub fn new_fd(&mut self, kind: FileKind, flags: u32, ino: Ino, cloexec: bool) -> Res {
        let f = self.m.new_file(kind, flags, ino)?;
        self.install(f, 0, cloexec)
    }
    pub fn sys_close(&mut self, fd: u64) -> Res {
        let i = fd as u32 as usize;
        if self.fdt().fds.get(i).copied().flatten().is_none() {
            return Err(Errno::EBADF);
        }
        let t = self.fdt_mut();
        let Some(f) = t.fds[i].take() else { return Err(Errno::EBADF) };
        t.fd_hint = t.fd_hint.min(i);
        let (table, pid) = (self.task().fdt, self.pid());
        self.m.release_fd(table, pid, f.file);
        Ok(0)
    }
    pub fn sys_close_range(&mut self, first: u64, last: u64, flags: u64) -> Res {
        let (first, last) = (first as u32 as usize, last as u32 as usize);
        if first > last || flags & !6 != 0 {
            return Err(Errno::EINVAL);
        }
        // CLOSE_RANGE_UNSHARE: a thread gets a table of its own, as with unshare(CLONE_FILES).
        if flags & 2 != 0 {
            self.room_to_own_fds()?;
            self.own_fds();
        }
        if flags & 4 == 0 {
            let (table, pid) = (self.task().fdt, self.pid());
            self.m.close_fds(table, pid, |i, _| (first..=last).contains(&i));
            return Ok(0);
        }
        let n = self.fdt().fds.len();
        for i in first..=last.min(n.max(1) - 1) {
            if let Some(Some(f)) = self.fdt_mut().fds.get_mut(i) {
                f.cloexec = true;
            }
        }
        Ok(0)
    }
    pub fn sys_dup(&mut self, fd: u64, min: u64, cloexec: bool) -> Res {
        let f = self.fd(fd)?;
        if min as usize >= self.fd_limit() {
            return Err(Errno::EINVAL);
        }
        self.m.hold_file(f);
        self.install(f, min as usize, cloexec)
    }
    pub fn sys_dup3(&mut self, old: u64, new: u64, flags: u64) -> Res {
        if old as u32 == new as u32 || flags & !(O_CLOEXEC as u64) != 0 {
            return Err(Errno::EINVAL);
        }
        let f = self.fd(old)?;
        let new = new as u32 as usize;
        if new >= self.fd_limit() {
            return Err(Errno::EBADF);
        }
        let len = self.fdt().fds.len();
        let grows = new >= len && new >= crate::kern::FREE_FDS;
        if grows {
            self.m.room_for(crate::kern::table_bytes(new + 1) - crate::kern::table_bytes(len))?;
        }
        self.m.hold_file(f);
        let t = self.fdt_mut();
        let v = &mut t.fds;
        if new >= v.len() {
            v.resize(new + 1, None);
        }
        let was = v[new].replace(Fd { file: f, cloexec: flags != 0 });
        let (table, pid) = (self.task().fdt, self.pid());
        if let Some(w) = was {
            self.m.release_fd(table, pid, w.file);
        }
        Ok(new as u64)
    }

    // ---- paths ----
    pub fn at(&self, dfd: u64) -> Result<Loc, Errno> {
        if dfd as i32 == AT_FDCWD {
            return Ok(self.fsc().cwd);
        }
        let f = self.file(dfd)?.1;
        match f.kind {
            FileKind::Dir | FileKind::Reg => Ok(Loc::fs(f.m, f.ino)),
            FileKind::Path(l) => Ok(l),
            FileKind::ProcDir(p) => Ok(Loc::proc(f.m, p)),
            _ => Err(Errno::ENOTDIR),
        }
    }
    fn base(&self, dfd: u64, path: &[u8]) -> Result<Loc, Errno> {
        if path.first() == Some(&b'/') {
            Ok(self.fsc().root)
        } else {
            self.at(dfd)
        }
    }
    /// Resolve a path, crossing mounts.
    pub fn walk(&self, base: Loc, path: &[u8], follow: bool) -> Result<Loc, Errno> {
        self.m.find_path(self.me(), &self.files_as(), self.fsc().root, base, path, follow)
    }
    /// Nothing but the initial mounts is there to be met on the way from `base`.
    fn plain(&self, base: Loc) -> Option<Ino> {
        match base.at {
            At::Fs(b) if base.m == M_ROOT && self.m.is_plain(self.fsc().root) => Some(b),
            _ => None,
        }
    }
    /// Parent directory and name for operations that create or remove an entry.
    pub fn parent(&self, dfd: u64, path: &[u8]) -> Result<(Loc, Ino, Vec<u8>), Errno> {
        let base = self.base(dfd, path)?;
        if let Some(b) = self.plain(base) {
            match self.m.fs.resolve_parent(b, path, &self.files_as()) {
                Ok((d, _)) if d == self.m.proc_ino => return Err(Errno::EPERM),
                Err(Errno::ENOENT) => {}
                r => return r.map(|(d, n)| (self.m.first(d, d), d, n)),
            }
        }
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let end = path.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        let cut = path[..end].iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
        let dir = if cut == 0 { base } else { self.walk(base, &path[..cut], true)? };
        match dir.at {
            At::Fs(d) => Ok((dir, d, path[cut..].to_vec())),
            At::Proc(_) => Err(Errno::EPERM),
        }
    }
    /// Resolve a user path relative to `dfd`, with AT_EMPTY_PATH.
    pub fn at_path(&mut self, dfd: u64, path: u64, flags: u64) -> Result<Loc, Errno> {
        let p = if path == 0 && flags & AT_EMPTY_PATH != 0 { Vec::new() } else { self.get_path(path)? };
        if p.is_empty() && flags & AT_EMPTY_PATH != 0 {
            return self.at(dfd);
        }
        let b = self.base(dfd, &p)?;
        let l = self.walk(b, &p, flags & AT_SYMLINK_NOFOLLOW == 0)?;
        self.reached_by(b, &p, flags & AT_SYMLINK_NOFOLLOW == 0, l);
        Ok(l)
    }
    /// As `at_path`, for operations that need a real inode: that, and its mount.
    pub fn at_place(&mut self, dfd: u64, path: u64, flags: u64) -> Result<(u32, Ino), Errno> {
        if flags & AT_EMPTY_PATH != 0 && (path == 0 || self.get_n::<1>(path)? == [0]) && dfd as i32 != AT_FDCWD {
            let f = self.file(dfd)?.1;
            return if f.ino != 0 { Ok((f.m, f.ino)) } else { Err(Errno::EINVAL) };
        }
        let l = self.at_path(dfd, path, flags)?;
        match l.at {
            At::Fs(i) => Ok((l.m, i)),
            At::Proc(P::Fd(pid, tid, n)) if flags & AT_SYMLINK_NOFOLLOW == 0 => {
                let f = self.m.proc_fd(self.me(), l.m, pid, tid, n)?;
                self.m.files.get(f).filter(|f| f.ino != 0).map(|f| (f.m, f.ino)).ok_or(Errno::EPERM)
            }
            At::Proc(_) => Err(Errno::EPERM),
        }
    }
    pub fn at_ino(&mut self, dfd: u64, path: u64, flags: u64) -> Result<Ino, Errno> {
        Ok(self.at_place(dfd, path, flags)?.1)
    }
    /// For changes: `EROFS` through a mount that is read-only.
    pub fn at_ino_rw(&mut self, dfd: u64, path: u64, flags: u64) -> Result<Ino, Errno> {
        let (m, i) = self.at_place(dfd, path, flags)?;
        self.m.rw(m).map(|_| i)
    }

    // ---- open ----
    pub fn sys_openat(&mut self, dfd: u64, path: u64, flags: u32, mode: u32) -> Res {
        // What contradicts itself is refused before the path is read. O_TMPFILE goes with O_DIRECTORY, so that old kernels refuse it.
        if flags & O_PATH == 0
            && (flags & O_TMPFILE != 0 && (flags & O_DIRECTORY == 0 || flags & O_ACCMODE == 0)
                || flags & (O_DIRECTORY | O_CREAT) == O_DIRECTORY | O_CREAT)
        {
            return Err(Errno::EINVAL);
        }
        if self.done != 0 {
            let f = self.fifo_met(flags)?;
            return self.install(f, 0, flags & O_CLOEXEC != 0);
        }
        let path = self.get_path(path)?;
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        self.slot_left()?;
        let f = self.open(dfd, &path, flags, mode)?;
        if flags & (O_DIRECT | O_PATH) == O_DIRECT
            && self.m.files.get(f).is_some_and(|f| {
                matches!(f.kind, FileKind::Null | FileKind::Zero | FileKind::Full | FileKind::Random | FileKind::Dir | FileKind::ProcDir(_))
            })
        {
            self.m.drop_file(f);
            return Err(Errno::EINVAL);
        }
        self.install(f, 0, flags & O_CLOEXEC != 0)
    }
    pub fn open(&mut self, dfd: u64, path: &[u8], flags: u32, mode: u32) -> Result<u32, Errno> {
        if path.is_empty() {
            return Err(Errno::ENOENT);
        }
        let base = self.base(dfd, path)?;
        let cred = self.cred();
        if flags & O_PATH != 0 {
            let l = self.walk(base, path, flags & O_NOFOLLOW == 0)?;
            if flags & O_DIRECTORY != 0 && !self.is_dir(l) {
                return Err(Errno::ENOTDIR);
            }
            return self.opened(FileKind::Path(l), O_PATH | flags & (O_DIRECTORY | O_NOFOLLOW), l);
        }
        let mode = mode & 0o7777 & !self.fsc().umask;
        if flags & O_TMPFILE != 0 {
            let l = self.walk(base, path, true)?;
            let At::Fs(d) = l.at else { return Err(Errno::ENOTSUP) };
            if self.m.fs.stat(d)?.kind != Kind::Dir {
                return Err(Errno::ENOTDIR);
            }
            if flags & O_ACCMODE == 0 {
                return Err(Errno::EINVAL);
            }
            self.m.rw(l.m)?;
            self.can_own(l.m, d, b"\0", &cred).map_err(|e| if e == Errno::EINVAL { Errno::EOVERFLOW } else { e })?;
            self.m.fs.access(d, 3, &cred)?;
            let i = self.fsw().anon_inode(snowglob_fs::in_memory(d))?;
            let root = snowglob_fs::Cred::root();
            let _ = self.m.fs.chown(i, Some(cred.uid), Some(cred.gid), &root);
            let _ = self.m.fs.chmod(i, mode, &root);
            if flags & O_EXCL == 0 {
                self.m.fs.linkable(i);
            }
            self.m.keep_name(i, d, format!("#{i}").as_bytes());
            return self.opened(FileKind::Reg, flags & (KEEP | O_TMPFILE), Loc::fs(l.m, i));
        }
        let mut created = false;
        let loc = if flags & O_CREAT != 0 {
            match self.walk(base, path, flags & (O_NOFOLLOW | O_EXCL) == 0) {
                Ok(_) if flags & O_EXCL != 0 => return Err(Errno::EEXIST),
                Ok(l) => {
                    if path.last() == Some(&b'/') || self.is_dir(l) {
                        return Err(Errno::EISDIR);
                    }
                    l
                }
                Err(Errno::ENOENT) => {
                    let (dir, name) = self.create_target(dfd, base, path, flags & O_NOFOLLOW == 0)?;
                    if name.ends_with(b"/") {
                        return Err(Errno::EISDIR);
                    }
                    created = true;
                    self.m.rw(dir.m)?;
                    let At::Fs(d) = dir.at else { return Err(Errno::EPERM) };
                    self.can_own(dir.m, d, &name, &cred)?;
                    let i = self.fsw().create(d, &name, mode, &cred)?;
                    self.m.note_name(d, &name, false, CREATE);
                    Loc::fs(dir.m, i)
                }
                Err(e) => return Err(e),
            }
        } else {
            self.walk(base, path, flags & O_NOFOLLOW == 0)?
        };
        // The links of /proc are links.
        if flags & O_NOFOLLOW != 0 && matches!(loc.at, At::Proc(p) if self.m.proc_kind(p) == Kind::Symlink) {
            return Err(Errno::ELOOP);
        }
        self.reached_by(base, path, flags & O_NOFOLLOW == 0, loc);
        self.open_loc(loc, flags, created)
    }
    /// Where O_CREAT puts a missing file: a dangling symlink creates its target.
    fn create_target(&mut self, dfd: u64, base: Loc, path: &[u8], follow: bool) -> Result<(Loc, Vec<u8>), Errno> {
        if let Some(b) = self.plain(base).filter(|_| follow) {
            if let Ok(t) = self.m.fs.resolve_create(b, path, &self.files_as()) {
                return Ok((self.m.first(t.dir, t.dir), t.name));
            }
        }
        let (mut dir, _, mut name) = self.parent(dfd, path)?;
        for _ in 0..snowglob_fs::MAX_SYMLINKS {
            let At::Fs(d) = dir.at else { return Err(Errno::EPERM) };
            let hit = if follow { self.m.fs.lookup(d, &name, &self.files_as()).ok() } else { None };
            let Some(to) = hit.and_then(|i| self.m.fs.readlink(i).ok()).map(|t| t.to_vec()) else { return Ok((dir, name)) };
            let end = to.iter().rposition(|&b| b != b'/').ok_or(Errno::EISDIR)? + 1;
            let cut = to[..end].iter().rposition(|&b| b == b'/').map_or(0, |i| i + 1);
            if cut > 0 {
                let from = if to[0] == b'/' { self.fsc().root } else { dir };
                dir = self.walk(from, &to[..cut], true)?;
            }
            name = to[cut..].to_vec();
        }
        Err(Errno::ELOOP)
    }
    pub fn is_dir(&self, l: Loc) -> bool {
        match l.at {
            At::Fs(i) => self.m.fs.stat(i).is_ok_and(|s| s.kind == Kind::Dir),
            At::Proc(p) => self.m.proc_kind(p) == Kind::Dir,
        }
    }
    fn open_loc(&mut self, loc: Loc, flags: u32, created: bool) -> Result<u32, Errno> {
        let keep = flags & KEEP;
        let acc = flags & O_ACCMODE;
        let (m, ino) = match loc.at {
            At::Proc(P::Fd(pid, tid, n)) => {
                // Reopening through /proc/self/fd shares the object but not the position.
                let id = self.m.proc_fd(self.me(), loc.m, pid, tid, n)?;
                let f = self.m.files.get(id).ok_or(Errno::ENOENT)?.clone();
                match f.kind {
                    FileKind::Reg | FileKind::Dir | FileKind::Path(Loc { at: At::Fs(_), .. }) if f.ino != 0 => (f.m, f.ino),
                    FileKind::Pipe(..) if acc == 3 => return Err(Errno::EINVAL),
                    FileKind::Pipe(p, ..) => {
                        let (r, w) = (acc != O_WRONLY, acc != 0);
                        let q = self.m.pipes.get_mut(p).ok_or(Errno::ENXIO)?;
                        q.readers += r as u32;
                        q.writers += w as u32;
                        let n = self.m.new_file(FileKind::Pipe(p, r, w), keep, f.ino)?;
                        if let Some(n) = self.m.files.get_mut(n) {
                            n.own = f.own;
                        }
                        return Ok(n);
                    }
                    FileKind::Sock(_) => return Err(Errno::ENXIO),
                    FileKind::PosixMsgQ(q) => {
                        self.mq_reopen(q, acc)?;
                        let n = self.m.new_file(FileKind::PosixMsgQ(q), keep, 0);
                        return n.inspect_err(|_| self.m.drop_posix_msgq(q));
                    }
                    FileKind::Tty(t) => return self.open_tty(t, keep, f.ino, f.m),
                    FileKind::Epoll(_) | FileKind::Event(_) | FileKind::Timer(_) | FileKind::Ptm(_) => return Err(Errno::EACCES),
                    k => {
                        let n = self.m.new_file(k, keep, f.ino)?;
                        if let Some(n) = self.m.files.get_mut(n) {
                            n.m = f.m;
                        }
                        return Ok(n);
                    }
                }
            }
            At::Proc(p) => {
                if self.m.proc_kind(p) == Kind::Dir {
                    if acc != 0 {
                        return Err(Errno::EISDIR);
                    }
                    return self.opened(FileKind::ProcDir(p), keep, loc);
                }
                if flags & O_DIRECTORY != 0 {
                    return Err(Errno::ENOTDIR);
                }
                // An open namespace is good for setns, which there is not.
                if matches!(p, P::Ns(..)) {
                    return Err(Errno::EACCES);
                }
                if self.m.proc_kind(p) == Kind::Symlink {
                    return Err(Errno::ELOOP);
                }
                let s = self.proc_stat(loc.m, p);
                let c = &self.files_as();
                let over = c.has_over(cap::DAC_OVERRIDE, &s);
                if s.mode & 0o444 == 0o400 && s.uid != c.uid && !over && !c.has_over(cap::DAC_READ_SEARCH, &s) {
                    return Err(Errno::EACCES);
                }
                if flags & O_TRUNC != 0 {
                    self.m.rw(loc.m)?; // before permissions
                }
                if acc != 0 {
                    // A read-only entry of /proc/sys (boot_id, ostype) says so before the mount does, to root too, as Linux's
                    // sysctl_perm does.
                    if self.sys_write_denied(p) || matches!(p, P::Sys(_)) && s.mode & 0o222 == 0 {
                        return Err(Errno::EACCES);
                    }
                    self.m.rw(loc.m)?;
                    // As in a container: /proc/sys is mounted read-only, but for the few entries Linux lets root write.
                    if matches!(p, P::Sys(_)) && !self.sys_file_writable(p) {
                        return Err(Errno::EROFS);
                    }
                    if !over && !(self.proc_writable(p) && s.uid == c.uid) {
                        return Err(Errno::EACCES);
                    }
                }
                if let Some((what, ns)) = self.m.idmap_file(p) {
                    let t = self.proc_text(loc.m, p)?;
                    let who = crate::nspace::opener(self.creds().cred());
                    let f = self.opened(FileKind::IdMap(what, ns, Arc::new((t.into(), who))), keep, loc)?;
                    self.owned(f, &s);
                    return Ok(f);
                }
                if acc != 0 {
                    return self.opened(FileKind::ProcFile(p), keep, loc);
                }
                // Made as it is read, and nothing of it is held. Who may not look is told at once.
                if let Some((pid, _)) = K::is_maps(p) {
                    let who = self.m.shows(loc.m, pid).ok_or(Errno::ENOENT)?;
                    self.m.may_peek(self.me(), who)?;
                    return self.opened(FileKind::Maps(p, 0, [].into()), keep, loc);
                }
                let t = self.proc_text(loc.m, p)?;
                // The text stays in our memory until the file is closed, and that of smaps can be megabytes. All that is
                // held has a share of the machine; small files open even when it is used up.
                if t.len() > 1 << 16 {
                    self.may_hold_text(t.len())?;
                }
                let f = self.opened(FileKind::Text(t.into()), keep, loc)?;
                self.owned(f, &s);
                return Ok(f);
            }
            At::Fs(i) => (loc.m, i),
        };
        let loc = Loc::fs(m, ino);
        let st = *self.m.fs.stat(ino)?;
        if flags & O_DIRECTORY != 0 && st.kind != Kind::Dir {
            return Err(Errno::ENOTDIR);
        }
        let cred = self.cred();
        if !created {
            if flags & O_NOATIME != 0 && !cred.owns(&st) {
                return Err(Errno::EPERM);
            }
            if (acc != 0 || flags & O_TRUNC != 0)
                && st.kind == Kind::File
                && self.m.procs.iter().any(|(_, p)| p.exe == ino && p.exit.is_none())
            {
                return Err(Errno::ETXTBSY);
            }
            let want = match acc {
                0 => 4,
                1 => 2,
                _ => 6,
            } | if flags & O_TRUNC != 0 { 2 } else { 0 };
            if st.kind == Kind::Dir && want & 2 != 0 {
                return Err(Errno::EISDIR);
            }
            if flags & O_TRUNC != 0 && st.kind == Kind::File {
                self.m.rw(m)?;
            }
            if st.kind != Kind::Symlink {
                self.m.fs.access(ino, want, &cred)?;
            }
            if want & 2 != 0 && st.kind == Kind::File {
                self.m.rw(m)?;
            }
        }
        match st.kind {
            Kind::Dir => {
                self.m.note(ino, OPEN);
                self.opened(FileKind::Dir, keep, loc)
            }
            Kind::Symlink => Err(Errno::ELOOP),
            Kind::Sock => Err(Errno::ENXIO),
            Kind::Block => Err(Errno::ENXIO),
            Kind::Fifo => self.open_fifo(ino, keep),
            Kind::File => {
                self.m.note(ino, OPEN);
                // An empty file too: it has changed, and `make` looks when.
                if flags & O_TRUNC != 0 && !created {
                    self.truncate(ino, 0)?;
                }
                self.opened(FileKind::Reg, keep, loc)
            }
            Kind::Char if self.m.mnt_flags(m) & MS_NODEV != 0 => Err(Errno::EACCES),
            Kind::Char => {
                let kind = match st.rdev {
                    DEV_NULL => FileKind::Null,
                    DEV_ZERO => FileKind::Zero,
                    DEV_FULL => FileKind::Full,
                    DEV_RANDOM | DEV_URANDOM => {
                        self.note_random(0);
                        FileKind::Random
                    }
                    DEV_TTY | DEV_CONSOLE => {
                        let t = self.proc().tty.ok_or(Errno::ENXIO)?;
                        return self.open_tty(t, keep, ino, NO_MOUNT);
                    }
                    DEV_PTMX => return self.open_ptmx(keep, ino, loc.m),
                    d if d >> 8 == PTS_MAJOR => {
                        // The terminal of that number in the devpts that the file is in, or in that of the machine.
                        let own = self.m.mounts.get(loc.m).filter(|m| m.kind == crate::mount::DEVPTS);
                        let dir = own.map_or(0, |m| m.top);
                        let n = (d & 0xff) as u32;
                        let t = self.m.ttys.iter().find(|(_, x)| x.dir == dir && x.host == 0 && x.n == n).map_or(u32::MAX, |x| x.0);
                        let f = self.open_tty(t, keep, ino, loc.m)?;
                        if flags & O_NOCTTY == 0 {
                            self.maybe_ctty(t);
                        }
                        return Ok(f);
                    }
                    _ => return Err(Errno::ENXIO),
                };
                self.opened(kind, keep, loc)
            }
        }
    }

    // ---- metadata ----
    /// What a file is, and the device it is on.
    pub fn stat_loc(&mut self, l: Loc, follow: bool) -> Result<(Stat, u64), Errno> {
        match l.at {
            At::Fs(i) => Ok((*self.m.fs.stat(i)?, self.m.dev_of(l.m))),
            At::Proc(P::Fd(pid, tid, n)) if follow => {
                let f = self.m.proc_fd(self.me(), l.m, pid, tid, n)?;
                self.stat_file(f)
            }
            At::Proc(P::Ns(pid, k)) if follow => {
                let ino = self.m.proc_ns(self.me(), l.m, pid, k)? as u64;
                Ok((Stat { ino, kind: Kind::File, mode: 0o444, ..self.proc_stat(l.m, P::Root) }, 4))
            }
            At::Proc(p) => Ok((self.proc_stat(l.m, p), self.m.dev_of(l.m))),
        }
    }
    /// The texts of /proc that open files hold, and `more` bytes: they have a share of the machine. Small ones fit even
    /// when it is used up.
    pub(crate) fn may_hold_text(&self, more: usize) -> Result<(), Errno> {
        let held: usize = self
            .m
            .files
            .iter()
            .map(|(_, f)| match &f.kind {
                FileKind::Text(t) | FileKind::Maps(_, _, t) => t.len(),
                _ => 0,
            })
            .fold(0, usize::saturating_add);
        if held > 1 << 20 && held.saturating_add(more) > self.m.kernel_share() {
            return Err(Errno::ENOMEM);
        }
        Ok(())
    }
    pub fn stat_file(&mut self, id: u32) -> Result<(Stat, u64), Errno> {
        let f = self.m.files.get(id).ok_or(Errno::EBADF)?;
        if f.ino != 0 {
            return Ok((*self.m.fs.stat(f.ino)?, self.m.dev_of(f.m)));
        }
        if let FileKind::PosixMsgQ(q) = f.kind {
            return Ok((self.m.posix_msgqs.get(q).ok_or(Errno::EBADF)?.stat(q), 0xd));
        }
        let (kind, mode, size) = match &f.kind {
            FileKind::ProcDir(p) | FileKind::Path(Loc { at: At::Proc(p), .. }) => return Ok((self.proc_stat(f.m, *p), self.m.dev_of(f.m))),
            FileKind::Pipe(..) | FileKind::HostOut(..) => (Kind::Fifo, 0o600, 0),
            FileKind::Sock(_) => (Kind::Sock, 0o777, 0),
            FileKind::Tty(_) | FileKind::Ptm(_) => (Kind::Char, 0o620, 0),
            FileKind::ProcFile(p) | FileKind::Maps(p, ..) => return Ok((self.proc_stat(f.m, *p), self.m.dev_of(f.m))),
            FileKind::Text(_) | FileKind::IdMap(..) => (Kind::File, 0o444, 0),
            FileKind::Pidfd(_) => (Kind::File, 0o700, 0),
            _ => (Kind::File, 0o600, 0),
        };
        let rdev = match f.kind {
            FileKind::Tty(t) => self.m.tty_dev(t),
            FileKind::Ptm(_) => DEV_PTMX,
            FileKind::Null => DEV_NULL,
            _ => 0,
        };
        let kind = if rdev != 0 { Kind::Char } else { kind };
        let ino = match f.kind {
            FileKind::Pipe(p, ..) => p as u64 * 2 + 1,
            FileKind::Sock(s) => s as u64 * 2 + 2,
            // All of these are one inode, on Linux too.
            FileKind::Event(_) | FileKind::Epoll(_) | FileKind::Timer(_) | FileKind::Signal(_) => 0,
            FileKind::Pidfd(p) => (p & !REAPED) as u64, // on a device of its own
            // Not a number that a pipe or socket has: programs take two files with one number for the same file.
            _ => id as u64 | 1 << 41,
        } | 1 << 40;
        // Sockets have no times.
        let t = if kind == Kind::Sock { 0 } else { self.wall() as i64 };
        let c = &self.files_as();
        let bare =
            matches!(f.kind, FileKind::Event(_) | FileKind::Epoll(_) | FileKind::Timer(_) | FileKind::Signal(_) | FileKind::Pidfd(_));
        // The one inode of the kinds without a name is root's, whoever has them made.
        let (uid, gid) = if bare { (0, 0) } else { (c.uid, c.gid) };
        let (uid, gid, mode) = f.own.unwrap_or((uid, gid, mode));
        Ok((
            Stat { ino, kind, mode, nlink: 1, uid, gid, rdev, size, pages: 0, atime: t, mtime: t, ctime: t },
            if bare { ANON_DEV } else { 0xd },
        ))
    }
    /// As the guest sees it.
    pub fn stat_bytes(&self, (s, dev): &(Stat, u64)) -> [u8; crate::arch::STAT] {
        let s = &Stat { uid: self.vuid(s.uid), gid: self.vgid(s.gid), ..*s };
        let mut b = [0u8; crate::arch::STAT];
        let mut w = |o: usize, d: &[u8]| b[o..o + d.len()].copy_from_slice(d);
        w(0, &encode_dev(*dev).to_le_bytes());
        w(8, &s.ino.to_le_bytes());
        crate::arch::put_owner(s, if *dev == ANON_DEV { s.mode } else { s.st_mode() }, &mut w);
        w(48, &s.size.to_le_bytes());
        w(56, &4096u32.to_le_bytes());
        w(64, &(s.pages * 8).to_le_bytes());
        for (o, t) in [(72, s.atime), (88, s.mtime), (104, s.ctime)] {
            w(o, &t.div_euclid(1_000_000_000).to_le_bytes());
            w(o + 8, &t.rem_euclid(1_000_000_000).to_le_bytes());
        }
        b
    }
    pub fn put_stat(&mut self, at: u64, s: &(Stat, u64)) -> Res {
        let b = self.stat_bytes(s);
        self.put(at, &b)?;
        Ok(0)
    }
    pub fn sys_fstatat(&mut self, dfd: u64, path: u64, out: u64, flags: u64) -> Res {
        // AT_NO_AUTOMOUNT changes nothing here.
        if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | 0x800) != 0 {
            return Err(Errno::EINVAL);
        }
        let s = self.do_stat(dfd, path, flags)?;
        self.put_stat(out, &s)
    }
    fn do_stat(&mut self, dfd: u64, path: u64, flags: u64) -> Result<(Stat, u64), Errno> {
        if flags & AT_EMPTY_PATH != 0 && (path == 0 || self.get_n::<1>(path)? == [0]) && dfd as i32 != AT_FDCWD {
            let f = self.fd(dfd)?;
            return self.stat_file(f);
        }
        let l = self.at_path(dfd, path, flags)?;
        self.stat_loc(l, flags & AT_SYMLINK_NOFOLLOW == 0)
    }
    /// The mount of the file that `do_stat` finds, for STATX_MNT_ID; `None` for one that lies on no mount (a pipe, a
    /// socket, a memfd), where any id would be another file's.
    fn stat_mount(&mut self, dfd: u64, path: u64, flags: u64) -> Result<Option<u32>, Errno> {
        let m = if flags & AT_EMPTY_PATH != 0 && (path == 0 || self.get_n::<1>(path)? == [0]) && dfd as i32 != AT_FDCWD {
            let f = self.fd(dfd)?;
            self.m.files.get(f).ok_or(Errno::EBADF)?.m
        } else {
            let l = self.at_path(dfd, path, flags)?;
            match l.at {
                At::Proc(P::Fd(pid, tid, n)) if flags & AT_SYMLINK_NOFOLLOW == 0 => {
                    let f = self.m.proc_fd(self.me(), l.m, pid, tid, n)?;
                    self.m.files.get(f).ok_or(Errno::EBADF)?.m
                }
                // A namespace file, too, is on no mount of the guest.
                At::Proc(P::Ns(..)) if flags & AT_SYMLINK_NOFOLLOW == 0 => NO_MOUNT,
                _ => l.m,
            }
        };
        Ok((m != NO_MOUNT).then_some(m))
    }
    pub fn sys_statx(&mut self, dfd: u64, path: u64, flags: u64, mask: u64, out: u64) -> Res {
        // Bit 31 is kept for later. AT_NO_AUTOMOUNT and how fresh the answer shall be (FORCE_SYNC or DONT_SYNC, not both) change nothing here.
        if mask & 1 << 31 != 0 || flags & 0x6000 == 0x6000 || flags & 0xffff_ffff & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW | 0x6800) != 0 {
            return Err(Errno::EINVAL);
        }
        let (s, dev) = self.do_stat(dfd, path, flags)?;
        let mnt = self.stat_mount(dfd, path, flags)?;
        let (uid, gid) = (self.vuid(s.uid), self.vgid(s.gid));
        let mut b = [0u8; 256];
        let mut w = |o: usize, d: &[u8]| b[o..o + d.len()].copy_from_slice(d);
        w(0, &(if mnt.is_some() { 0x17ffu32 } else { 0x7ff }).to_le_bytes());
        w(4, &4096u32.to_le_bytes());
        w(16, &s.nlink.to_le_bytes());
        w(20, &uid.to_le_bytes());
        w(24, &gid.to_le_bytes());
        w(28, &(if dev == ANON_DEV { s.mode } else { s.st_mode() } as u16).to_le_bytes());
        w(32, &s.ino.to_le_bytes());
        w(40, &s.size.to_le_bytes());
        w(48, &(s.pages * 8).to_le_bytes());
        for (o, t) in [(64, s.atime), (96, s.ctime), (112, s.mtime)] {
            w(o, &t.div_euclid(1_000_000_000).to_le_bytes());
            w(o + 8, &(t.rem_euclid(1_000_000_000) as u32).to_le_bytes());
        }
        w(128, &((s.rdev >> 8) as u32).to_le_bytes());
        w(132, &((s.rdev & 0xff) as u32).to_le_bytes());
        w(140, &(dev as u32).to_le_bytes());
        // Shown as in `/proc/PID/mountinfo` and `fdinfo`: the internal id plus one.
        w(144, &mnt.map_or(0, |m| m as u64 + 1).to_le_bytes());
        self.put(out, &b)?;
        Ok(0)
    }
    pub fn sys_faccessat(&mut self, dfd: u64, path: u64, mode: u64, flags: u64) -> Res {
        if mode & !7 != 0 {
            return Err(Errno::EINVAL);
        }
        if path == 0 {
            return Err(Errno::EFAULT);
        }
        if flags & 0x200 != 0 {
            return self.access_as_is(dfd, path, mode, flags);
        }
        // access(2) asks about the real ids, for the folders on the way as well: a set-id program must not tell its
        // user what is in a folder that this user cannot enter.
        let c = self.creds();
        let Some(real) = c.for_access(self.m.root_of(c.cred().ns).0) else {
            return self.access_as_is(dfd, path, mode, flags);
        };
        let was = std::mem::replace(&mut self.task_mut().creds, Arc::new(real));
        let r = self.access_as_is(dfd, path, mode, flags);
        self.task_mut().creds = was;
        r
    }
    /// With the rights that the process has now.
    fn access_as_is(&mut self, dfd: u64, path: u64, mode: u64, flags: u64) -> Res {
        let l = self.at_path(dfd, path, flags)?;
        let i = match l.at {
            At::Fs(i) => i,
            At::Proc(p) if mode & 2 != 0 => {
                let s = self.proc_stat(l.m, p);
                if self.sys_write_denied(p) || !self.files_as().has_over(cap::DAC_OVERRIDE, &s) {
                    return Err(Errno::EACCES);
                }
                return self.m.rw(l.m).map(|_| 0);
            }
            // Nobody runs a file of /proc.
            At::Proc(p) if mode & 1 != 0 && self.m.proc_kind(p) == Kind::File => return Err(Errno::EACCES),
            At::Proc(_) => return Ok(0),
        };
        let c = self.cred();
        self.m.fs.access(i, mode as u32, &c)?;
        if mode & 2 != 0 && matches!(self.m.fs.stat(i)?.kind, Kind::File | Kind::Dir) {
            self.m.rw(l.m)?;
        }
        if mode & 1 != 0 && self.m.mnt_flags(l.m) & MS_NOEXEC != 0 && self.m.fs.stat(i)?.kind == Kind::File {
            return Err(Errno::EACCES);
        }
        Ok(0)
    }
    pub fn sys_readlinkat(&mut self, dfd: u64, path: u64, buf: u64, len: u64) -> Res {
        if len as i32 <= 0 {
            return Err(Errno::EINVAL);
        }
        if dfd as i32 == AT_FDCWD && self.get_n::<1>(path)? == [0] {
            return Err(Errno::ENOENT);
        }
        let l = self.at_path(dfd, path, AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)?;
        let t = match l.at {
            At::Fs(i) => self.m.fs.readlink(i)?.to_vec(),
            At::Proc(p) => self.proc_readlink(l.m, p)?,
        };
        let n = t.len().min(len as usize);
        self.put(buf, &t[..n])?;
        Ok(n as u64)
    }
    pub fn sys_getcwd(&mut self, buf: u64, len: u64) -> Res {
        let c = self.fsc();
        if matches!(c.cwd.at, At::Fs(i) if self.m.fs.stat(i)?.nlink == 0) {
            return Err(Errno::ENOENT);
        }
        let (mut p, seen) = self.m.path_seen(c.cwd, c.root)?;
        if !seen {
            p.splice(0..0, *b"(unreachable)");
        }
        p.push(0);
        if (len as usize) < p.len() {
            return Err(Errno::ERANGE);
        }
        self.put(buf, &p)?;
        Ok(p.len() as u64)
    }
    pub fn set_cwd(&mut self, l: Loc) -> Res {
        if !self.is_dir(l) {
            return Err(Errno::ENOTDIR);
        }
        if let At::Fs(i) = l.at {
            self.m.fs.access(i, 1, &self.files_as())?;
        }
        self.set_fsc(l, false)
    }
    /// Put a new working folder or root in place.
    fn set_fsc(&mut self, l: Loc, root: bool) -> Res {
        let id = self.task().fsc;
        self.m.hold(l.at);
        let c = self.m.fscs.get_mut(id).ok_or(Errno::EINVAL)?;
        let was = std::mem::replace(if root { &mut c.root } else { &mut c.cwd }, l);
        self.m.unhold(was.at);
        if was.m != l.m && self.m.is_off(was.m) {
            self.m.sweep();
        }
        Ok(0)
    }
    pub fn sys_chroot(&mut self, path: u64) -> Res {
        let l = self.at_path(AT_FDCWD as u64, path, 0)?;
        if !self.is_dir(l) {
            return Err(Errno::ENOTDIR);
        }
        if let At::Fs(i) = l.at {
            self.m.fs.access(i, 1, &self.files_as())?;
        }
        self.need(cap::SYS_CHROOT)?;
        self.set_fsc(l, true)
    }
    /// `parent` for something to be made; /proc says ENOENT to that.
    fn new_in(&mut self, dfd: u64, path: &[u8]) -> Result<(Ino, Vec<u8>), Errno> {
        let (l, d, n) = self.parent(dfd, path).map_err(|e| if e == Errno::EPERM { Errno::ENOENT } else { e })?;
        if self.m.rw(l.m).is_err() {
            // What is there already is said first.
            return Err(if self.m.fs.lookup(d, &n, &self.files_as()).is_ok() { Errno::EEXIST } else { Errno::EROFS });
        }
        self.can_own(l.m, d, &n, &self.files_as())?;
        Ok((d, n))
    }
    /// What a name stands for, or 0.
    fn named(&self, d: Ino, n: &[u8]) -> Ino {
        self.m.fs.lookup(d, n, &self.files_as()).unwrap_or(0)
    }
    /// Not a name of its own: these are refused before anything else is looked at.
    fn special(n: &[u8]) -> bool {
        let end = n.iter().rposition(|&b| b != b'/').map_or(0, |i| i + 1);
        matches!(&n[..end], b"" | b"." | b"..")
    }
    pub fn sys_mkdirat(&mut self, dfd: u64, path: u64, mode: u64) -> Res {
        let p = self.get_path(path)?;
        let (d, n) = self.new_in(dfd, &p)?;
        let (c, m) = (self.cred(), mode as u32 & 0o1777 & !self.fsc().umask);
        self.fsw().mkdir(d, &n, m, &c)?;
        self.m.note_name(d, &n, true, CREATE);
        Ok(0)
    }
    pub fn sys_mknodat(&mut self, dfd: u64, path: u64, mode: u64, rdev: u64) -> Res {
        let kind = if mode as u32 & 0o170000 == 0 { Kind::File } else { Kind::from_mode(mode as u32).ok_or(Errno::EINVAL)? };
        match kind {
            Kind::Dir => return Err(Errno::EPERM),
            Kind::Symlink => return Err(Errno::EINVAL),
            _ => {}
        }
        let p = self.get_path(path)?;
        let (d, n) = self.new_in(dfd, &p)?;
        let c = self.cred();
        if matches!(kind, Kind::Char | Kind::Block) && !c.has_all(cap::MKNOD) {
            return Err(if self.m.fs.lookup(d, &n, &c).is_ok() { Errno::EEXIST } else { Errno::EPERM });
        }
        let m = mode as u32 & 0o7777 & !self.fsc().umask;
        self.fsw().mknod(d, &n, kind, m, rdev, &c)?;
        self.m.note_name(d, &n, false, CREATE);
        Ok(0)
    }
    pub fn sys_unlinkat(&mut self, dfd: u64, path: u64, flags: u64) -> Res {
        if flags & !AT_REMOVEDIR != 0 {
            return Err(Errno::EINVAL);
        }
        let p = self.get_path(path)?;
        let (l, d, n) = self.parent(dfd, &p)?;
        if !Self::special(&n) {
            self.m.rw(l.m)?;
        }
        let (gone, busy) = (self.named(d, &n), self.m.points(self.proc().ns.mnt));
        let c = self.cred();
        let dir = flags & AT_REMOVEDIR != 0;
        if dir {
            self.fsw().rmdir_but(d, &n, &c, &busy)?;
        } else {
            self.fsw().unlink_but(d, &n, &c, &busy)?;
        }
        if gone != 0 {
            self.m.note_unlinked(gone, dir, (d, &n));
            self.m.note_name(d, &n, dir, DELETE);
        }
        self.m.unmount_on(gone);
        Ok(0)
    }
    pub fn sys_symlinkat(&mut self, target: u64, dfd: u64, path: u64) -> Res {
        let (t, p) = (self.get_path(target)?, self.get_path(path)?);
        if t.is_empty() {
            return Err(Errno::ENOENT);
        }
        let (d, n) = self.new_in(dfd, &p)?;
        let c = self.cred();
        self.fsw().symlink(d, &n, &t, &c)?;
        self.m.note_name(d, &n, false, CREATE);
        Ok(0)
    }
    pub fn sys_linkat(&mut self, ofd: u64, old: u64, nfd: u64, new: u64, flags: u64) -> Res {
        if flags & !(AT_EMPTY_PATH | AT_SYMLINK_FOLLOW) != 0 {
            return Err(Errno::EINVAL);
        }
        let f = (flags & AT_EMPTY_PATH) | if flags & AT_SYMLINK_FOLLOW == 0 { AT_SYMLINK_NOFOLLOW } else { 0 };
        let (m, i) = self.at_place(ofd, old, f)?;
        let p = self.get_path(new)?;
        let (l, d, n) = self.parent(nfd, &p)?;
        if self.m.rw(l.m).is_err() || m != l.m {
            let there = Self::special(&n) || self.named(d, &n) != 0;
            self.m.rw(l.m).map_err(|e| if there { Errno::EEXIST } else { e })?;
            return Err(if there { Errno::EEXIST } else { Errno::EXDEV });
        }
        let c = self.cred();
        self.fsw().link(i, d, &n, &c)?;
        self.m.note_self(i, ATTRIB);
        self.m.note_name(d, &n, false, CREATE);
        Ok(0)
    }
    pub fn sys_renameat2(&mut self, ofd: u64, old: u64, nfd: u64, new: u64, flags: u64) -> Res {
        if flags & !7 != 0 || (flags & 2 != 0 && flags & 5 != 0) {
            return Err(Errno::EINVAL);
        }
        let (o, n) = (self.get_path(old)?, self.get_path(new)?);
        let from = self.parent(ofd, &o);
        let to = self.parent(nfd, &n);
        if from.is_ok() != to.is_ok() && [&from, &to].iter().any(|r| matches!(r, Err(Errno::EPERM))) {
            return Err(Errno::EXDEV); // one side is in /proc
        }
        let ((ol, od, on), (nl, nd, nn)) = (from?, to?);
        if ol.m != nl.m {
            return Err(Errno::EXDEV);
        }
        if !Self::special(&on) && !Self::special(&nn) {
            self.m.rw(ol.m)?;
        }
        let (i, gone, busy) = (self.named(od, &on), self.named(nd, &nn), self.m.points(self.proc().ns.mnt));
        let c = self.cred();
        let watched = self.m.inotifies != 0;
        let look = |k: &Self, d, n: &[u8]| if watched { k.m.fs.lookup(d, n, &c).ok() } else { None };
        let (src, dst) = (look(self, od, &on), look(self, nd, &nn));
        self.fsw().rename_but((od, &on), (nd, &nn), flags as u32, &c, &busy)?;
        if let Some(i) = src.filter(|_| src != dst) {
            self.m.note_moved((od, &on), (nd, &nn), i);
            match dst {
                Some(d) if flags & 2 != 0 => self.m.note_moved((nd, &nn), (od, &on), d),
                Some(d) => self.m.note_unlinked(d, false, (nd, &nn)),
                None => {}
            }
        } else if gone != 0 && gone != i {
            self.m.keep_name(gone, nd, &nn);
        }
        if flags & 2 == 0 && i != gone {
            self.m.unmount_on(gone);
        }
        Ok(0)
    }
    pub fn chmod(&mut self, i: Ino, mode: u64) -> Res {
        let c = self.cred();
        if self.m.sealed(i, crate::seal::EXEC) && (self.m.fs.stat(i)?.mode ^ mode as u32) & 0o111 != 0 {
            return Err(Errno::EPERM);
        }
        self.fsw().chmod(i, mode as u32 & 0o7777, &c)?;
        self.m.note(i, ATTRIB);
        Ok(0)
    }
    pub fn chown(&mut self, i: Ino, uid: u64, gid: u64) -> Res {
        let c = self.cred();
        let id = |v: u32| (v != u32::MAX).then_some(v);
        let (u, g) = (self.ruid(uid as u32)?, self.rgid(gid as u32)?);
        self.fsw().chown(i, id(u), id(g), &c)?;
        self.m.note(i, ATTRIB);
        Ok(0)
    }
    /// A pipe or socket, which has an owner although no file system holds it.
    pub fn unnamed(&self, fd: u64) -> Option<u32> {
        let (id, f) = self.file(fd).ok()?;
        (f.ino == 0 && matches!(f.kind, FileKind::Pipe(..) | FileKind::HostOut(..) | FileKind::Sock(_) | FileKind::PosixMsgQ(_)))
            .then_some(id)
    }
    /// The same by its path in /proc, as for `chown mongodb /proc/self/fd/1`.
    pub fn unnamed_at(&mut self, dfd: u64, path: u64, flags: u64) -> Result<Option<u32>, Errno> {
        if flags & AT_EMPTY_PATH != 0 && (path == 0 || self.get_n::<1>(path)? == [0]) && dfd as i32 != AT_FDCWD {
            return Ok(self.unnamed(dfd));
        }
        if flags & AT_SYMLINK_NOFOLLOW != 0 {
            return Ok(None);
        }
        let Ok(l) = self.at_path(dfd, path, flags) else { return Ok(None) };
        let At::Proc(P::Fd(pid, tid, n)) = l.at else { return Ok(None) };
        let f = self.m.proc_fd(self.me(), l.m, pid, tid, n)?;
        Ok(self
            .m
            .files
            .get(f)
            .filter(|f| {
                f.ino == 0 && matches!(f.kind, FileKind::Pipe(..) | FileKind::HostOut(..) | FileKind::Sock(_) | FileKind::PosixMsgQ(_))
            })
            .map(|_| f))
    }
    /// A file of /proc whose text was made when it was opened, and that so doesn't know its name: it keeps whose it is.
    fn owned(&mut self, id: u32, s: &Stat) {
        if let Some(f) = self.m.files.get_mut(id) {
            f.own = Some((s.uid, s.gid, s.mode));
        }
    }
    /// A new pipe or socket belongs to who makes it, also after that one has become somebody else.
    pub fn made(&mut self, id: u32, mode: u32) {
        let c = self.files_as();
        let (u, g) = (c.uid, c.gid);
        if let Some(f) = self.m.files.get_mut(id) {
            f.own = Some((u, g, mode));
        }
    }
    pub fn set_own(&mut self, id: u32, uid: u64, gid: u64, mode: Option<u64>) -> Res {
        let ((s, _), c) = (self.stat_file(id)?, self.cred());
        let (u, g) = (self.ruid(uid as u32)?, self.rgid(gid as u32)?);
        let (u, g) = (if u == u32::MAX { s.uid } else { u }, if g == u32::MAX { s.gid } else { g });
        let may = match mode {
            Some(_) => c.owns(&s),
            None => c.has_over(cap::CHOWN, &s) || c.uid == s.uid && u == s.uid && (g == s.gid || c.in_group(g)),
        };
        if !may {
            return Err(Errno::EPERM);
        }
        let own = Some((u, g, mode.map_or(s.mode, |m| m as u32 & 0o7777)));
        // All open files of a queue are one inode, with what it says about who may open it.
        if let Some(&FileKind::PosixMsgQ(q)) = self.m.files.get(id).map(|f| &f.kind) {
            let q = self.m.posix_msgqs.get_mut(q).ok_or(Errno::EBADF)?;
            (q.uid, q.gid, q.mode) = (u, g, mode.map_or(q.mode, |m| m as u32 & 0o7777));
            return Ok(0);
        }
        // Both ends of a pipe are one inode.
        let ends: Vec<u32> = match self.m.files.get(id).ok_or(Errno::EBADF)?.kind {
            FileKind::Pipe(p, ..) => {
                self.m.files.iter().filter(|(_, f)| f.ino == 0 && matches!(f.kind, FileKind::Pipe(q, ..) if q == p)).map(|f| f.0).collect()
            }
            _ => vec![id],
        };
        for i in ends {
            if let Some(f) = self.m.files.get_mut(i) {
                f.own = own;
            }
        }
        Ok(0)
    }
    /// O_PATH descriptors allow few calls.
    pub fn not_path(&self, fd: u64) -> Result<(), Errno> {
        if matches!(self.file(fd)?.1.kind, FileKind::Path(_)) {
            Err(Errno::EBADF)
        } else {
            Ok(())
        }
    }
    /// The inode of a descriptor, to change something other than its content.
    pub fn sys_fd_ino(&self, fd: u64) -> Result<Ino, Errno> {
        let f = self.file(fd)?.1;
        if f.ino == 0 {
            return Err(Errno::EINVAL);
        }
        self.m.rw(f.m).map(|_| f.ino)
    }
    pub fn sys_utimensat(&mut self, dfd: u64, path: u64, times: u64, flags: u64) -> Res {
        // Linux reads the times first and looks at them last. Where both stay as they are nothing else is looked at.
        const NOW: u64 = 0x3fff_ffff;
        const OMIT: u64 = 0x3fff_fffe;
        let mut t = [(0, NOW); 2];
        if times != 0 {
            for (i, t) in t.iter_mut().enumerate() {
                let at = times.wrapping_add(i as u64 * 16);
                *t = (self.get_u64(at)? as i64, self.get_u64(at.wrapping_add(8))?);
            }
            if t[0].1 == OMIT && t[1].1 == OMIT {
                return Ok(0);
            }
        }
        let by_fd = path == 0 && dfd as i32 != AT_FDCWD;
        if flags & !(AT_EMPTY_PATH | AT_SYMLINK_NOFOLLOW) != 0 || by_fd && flags != 0 {
            return Err(Errno::EINVAL);
        }
        if path == 0 && !by_fd {
            return Err(Errno::EFAULT);
        }
        let i = if by_fd { self.sys_fd_ino(dfd)? } else { self.at_ino_rw(dfd, path, flags)? };
        let set = |(s, n): (i64, u64)| match n {
            NOW => Ok(SetTime::Now),
            OMIT => Ok(SetTime::Omit),
            n if n < 1_000_000_000 => Ok(SetTime::At(s.saturating_mul(1_000_000_000).saturating_add(n as i64))),
            _ => Err(Errno::EINVAL),
        };
        let (a, m) = (set(t[0])?, set(t[1])?);
        let c = self.cred();
        self.fsw().utimens(i, a, m, &c)?;
        self.m.note(i, ATTRIB);
        Ok(0)
    }
    /// Resize a file and drop translations of pages that went away.
    pub fn truncate(&mut self, ino: Ino, size: u64) -> Res {
        let limit = self.proc().rlimits.get(1).map_or(u64::MAX, |r| r.0);
        if size > limit && size > self.m.fs.stat(ino)?.size {
            return Err(self.too_long());
        }
        if let Some(s) = self.m.seals_of(ino) {
            let was = self.m.fs.stat(ino)?.size;
            if size < was && s & crate::seal::SHRINK != 0 || size > was && s & crate::seal::GROW != 0 {
                return Err(Errno::EPERM);
            }
        }
        self.drop_suid(ino);
        let e = self.m.fs.epoch();
        let was = self.m.fs.stat(ino)?.size;
        self.fsw().truncate(ino, size)?;
        if size < was {
            self.drop_copies_past(ino, size);
        }
        self.sync_tlb(e);
        self.code_changed(ino);
        self.m.note(ino, MODIFY);
        Ok(0)
    }
    /// After file operations: forget translations if a mapped page may have been replaced.
    #[inline]
    pub fn sync_tlb(&mut self, epoch: u64) {
        if self.m.fs.epoch() != epoch {
            self.cpu.flush_tlb();
        }
    }
    pub fn sys_ftruncate(&mut self, fd: u64, size: u64) -> Res {
        if size > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        let f = self.file(fd)?.1;
        // Nothing happens to files of /proc; pam_loginuid needs that for a login.
        if matches!(f.kind, FileKind::Text(_) | FileKind::ProcFile(_) | FileKind::Maps(..) | FileKind::IdMap(..))
            && f.flags & O_ACCMODE != 0
        {
            return Ok(0);
        }
        if f.kind != FileKind::Reg || no_write(f.flags) {
            return Err(Errno::EINVAL);
        }
        self.truncate(f.ino, size)
    }
    pub fn sys_truncate(&mut self, path: u64, size: u64) -> Res {
        if size > i64::MAX as u64 {
            return Err(Errno::EINVAL);
        }
        let (m, i) = self.at_place(AT_FDCWD as u64, path, 0)?;
        match self.m.fs.stat(i)?.kind {
            Kind::File => {}
            Kind::Dir => return Err(Errno::EISDIR),
            _ => return Err(Errno::EINVAL),
        }
        let c = self.cred();
        self.m.fs.access(i, 2, &c)?;
        self.m.rw(m)?;
        self.truncate(i, size)
    }
    pub fn sys_fallocate(&mut self, fd: u64, mode: u64, off: u64, len: u64) -> Res {
        let f = self.file(fd)?.1;
        if off as i64 <= -1 || len as i64 <= 0 {
            return Err(Errno::EINVAL);
        }
        if no_write(f.flags) {
            return Err(Errno::EBADF);
        }
        if f.kind != FileKind::Reg {
            return Err(if matches!(f.kind, FileKind::Pipe(..)) { Errno::ESPIPE } else { Errno::ENODEV });
        }
        if off as i64 <= -1 || len as i64 <= 0 {
            return Err(Errno::EINVAL);
        }
        let ino = f.ino;
        let end = off.checked_add(len).filter(|&e| e <= snowglob_fs::MAX_SIZE).ok_or(Errno::EFBIG)?;
        let size = self.m.fs.stat(ino)?.size;
        // Also with the size kept, as Linux's tmpfs does: nothing is reserved past what the process may write.
        if mode <= 1 && end > size && end > self.proc().rlimits.get(1).map_or(u64::MAX, |r| r.0) {
            return Err(self.too_long());
        }
        if mode & 0x12 != 0 && self.m.sealed(ino, crate::seal::FIXED)
            || mode & 2 == 0 && end > size && self.m.sealed(ino, crate::seal::GROW)
        {
            return Err(Errno::EPERM);
        }
        match mode {
            // KEEP_SIZE reserves space without changing the size.
            1 => {
                let e = self.m.fs.epoch();
                self.fsw().reserve(ino, off, len)?;
                self.sync_tlb(e);
                self.code_changed(ino);
                self.m.note(ino, MODIFY);
            }
            0 => {
                // Reserve first: if the room does not suffice, nothing has changed.
                let e = self.m.fs.epoch();
                self.fsw().reserve(ino, off, len)?;
                // Before `truncate`, which knows only of what it moves itself.
                self.sync_tlb(e);
                if end > size {
                    // `truncate` clears translations, notes the change and drops set-id bits.
                    self.truncate(ino, end)?;
                } else {
                    self.code_changed(ino);
                    self.m.note(ino, MODIFY);
                }
            }
            // PUNCH_HOLE | KEEP_SIZE, ZERO_RANGE
            3 | 0x10 | 0x11 => {
                // First what can be refused: a call that fails must not have wiped anything.
                if mode == 0x10 && end > size {
                    self.truncate(ino, end)?;
                }
                let e = self.m.fs.epoch();
                // A punch reaches past the end, where reserved pages may be; zeroing stops at it.
                let n = if mode == 3 { len } else { len.min(size.saturating_sub(off)) };
                self.fsw().punch_hole(ino, off, n)?;
                self.sync_tlb(e);
                self.code_changed(ino);
            }
            _ => return Err(Errno::ENOTSUP),
        }
        // Allocating, punching or zeroing is a write: it takes the set-id bits, as truncate does for the growing case above.
        self.drop_suid(ino);
        Ok(0)
    }
    /// `old`: getdents of amd64, by which C libraries before 2.28 read folders. Its records are as long, but the kind is their last byte.
    pub fn sys_getdents(&mut self, fd: u64, buf: u64, len: u64, old: bool) -> Res {
        let (id, f) = self.file(fd)?;
        // As Linux: a descriptor of O_PATH is none to read with, and a count is an int.
        if matches!(f.kind, FileKind::Path(_)) {
            return Err(Errno::EBADF);
        }
        let len = len as u32;
        if len > i32::MAX as u32 {
            return Err(Errno::EINVAL);
        }
        let (start, ino, kind, m) = (f.pos, f.ino, f.kind.clone(), f.m);
        let (mut out, pos, full) = self.dirents(kind, (ino, m), start, (len as usize).min(256 << 10))?;
        if out.is_empty() && full {
            return Err(Errno::EINVAL);
        }
        // Listing is an access, the call that finds nothing more too.
        self.m.note(ino, crate::inotify::ACCESS);
        let mut at = 0;
        while old && at < out.len() {
            let end = at + u16::from_le_bytes([out[at + 16], out[at + 17]]) as usize;
            out[at + 18..end].rotate_left(1);
            at = end;
        }
        // As Linux: entries are written one by one, and what does not fit in the pages mapped is left off,
        // not refused; only when nothing at all was written is the fault reported.
        let written = self.put_partial(buf, &out)?;
        // Only whole entries count: cut back to the last that lies wholly in what was written.
        let mut keep = 0;
        let mut at = 0;
        let mut kept_pos = start;
        while at < written {
            let end = at + u16::from_le_bytes([out[at + 16], out[at + 17]]) as usize;
            if end > written {
                break;
            }
            keep = end;
            kept_pos = u64::from_le_bytes(out[at + 8..at + 16].try_into().unwrap());
            at = end;
        }
        if keep == 0 && !out.is_empty() {
            return Err(Errno::EFAULT);
        }
        if let Some(f) = self.m.files.get_mut(id) {
            f.pos = if keep == out.len() { pos } else { kept_pos };
        }
        Ok(keep as u64)
    }
    /// Entries from `start` on that fit into `len` bytes, the position after them, and whether one did not fit.
    pub fn dirents(&mut self, kind: FileKind, (ino, m): (Ino, u32), start: u64, len: usize) -> Result<(Vec<u8>, u64, bool), Errno> {
        let mut pos = start;
        // Entries are assembled in host memory, so cap how much one call returns.
        let mut out: Vec<u8> = Vec::new();
        let mut full = false;
        let mut push = |cookie: u64, name: &[u8], ino: u64, dt: u8| -> bool {
            let n = (19 + name.len() + 1 + 7) & !7;
            if out.len() + n > len {
                full = true;
                return false;
            }
            let at = out.len();
            out.extend_from_slice(&ino.to_le_bytes());
            out.extend_from_slice(&cookie.to_le_bytes());
            out.extend_from_slice(&(n as u16).to_le_bytes());
            out.push(dt);
            out.extend_from_slice(name);
            out.resize(at + n, 0);
            pos = cookie;
            true
        };
        match kind {
            FileKind::Dir => {
                for e in self.m.fs.readdir(ino, start)? {
                    if !push(e.cookie, e.name, e.ino, e.kind.dt()) {
                        break;
                    }
                }
            }
            FileKind::ProcDir(p) => {
                // Numbers keep their place in the folder while others come and go: programs close descriptors as they read.
                for (i, (name, kind)) in self.proc_readdir(m, p).into_iter().enumerate() {
                    let n = std::str::from_utf8(&name).ok().and_then(|n| n.parse::<u32>().ok());
                    let at = n.map_or(i as u64 + 1, |n| (1 << 32) + n as u64);
                    if at <= start {
                        continue;
                    }
                    if !push(at, &name, i as u64 + 1000, kind.dt()) {
                        break;
                    }
                }
            }
            _ => return Err(Errno::ENOTDIR),
        }
        Ok((out, pos, full))
    }
    pub fn sys_statfs(&mut self, l: Loc, out: u64) -> Res {
        // The first tree is not tmpfs: apk refuses to install on that, and others keep things elsewhere. As in Docker.
        let (kind, first) = self.m.mounts.get(l.m).map_or((TMPFS, true), |m| (m.kind, m.is_first()));
        let (magic, u, lim) = match l.at {
            At::Fs(_) if kind == DEVPTS => (0x1cd1, Default::default(), snowglob_fs::Limits { bytes: 0, inodes: 0 }),
            At::Fs(i) if snowglob_fs::in_memory(i) => {
                let (u, inodes) = (self.m.fs.usage(), self.m.fs.limits().inodes);
                let most = u.memory + self.m.fs.room(i) * 4096;
                (0x0102_1994, snowglob_fs::Usage { bytes: u.memory, ..u }, snowglob_fs::Limits { bytes: most, inodes })
            }
            At::Fs(_) => (if first { 0x794c_7630u64 } else { 0x0102_1994 }, self.m.fs.usage(), self.m.fs.limits()),
            At::Proc(_) => (0x9fa0, Default::default(), snowglob_fs::Limits { bytes: 0, inodes: 0 }),
        };
        // Runtimes tell cgroup v2 from v1 by this.
        let is = |p: &[u8]| matches!(l.at, At::Fs(i) if self.m.fs.resolve(ROOT, p, true, &snowglob_fs::Cred::root()) == Ok(i));
        let cgroup = kind == CGROUP || is(b"/sys/fs/cgroup");
        let magic = if cgroup {
            0x6367_7270
        } else if first && is(b"/dev/shm") {
            0x0102_1994
        } else {
            magic
        };
        let blocks = lim.bytes.min(1 << 46) / 4096;
        let free = blocks.saturating_sub(u.bytes / 4096);
        let files = lim.inodes.min(1 << 32);
        let mut b = [0u8; 120];
        let flags = 0x20 | self.m.mnt_flags(l.m) as u64 & 15;
        for (i, v) in [magic, 4096, blocks, free, free, files, files.saturating_sub(u.inodes), 1, 255, 4096, flags].iter().enumerate() {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
        }
        self.put(out, &b)?;
        Ok(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Machine;
    use snowglob_fs::Cred;

    /// A machine with the name `snowglob`, and the files that `f` leaves.
    fn machine(f: impl FnOnce(&mut Fs, Ino)) -> Machine {
        let (mut fs, root) = (Fs::new(), Cred::root());
        let etc = fs.mkdir(ROOT, b"etc", 0o755, &root).unwrap();
        f(&mut fs, etc);
        let cfg = crate::Config { hostname: "snowglob".into(), mem_limit_frames: 16384, max_procs: 9, seed: [7; 32], wall_ns: 0 };
        Machine::new(fs, cfg)
    }
    fn write(fs: &mut Fs, dir: Ino, name: &str, mode: u32, text: &[u8]) -> Ino {
        let i = fs.create(dir, name.as_bytes(), mode, &Cred::root()).unwrap();
        assert_eq!(fs.write_at(i, 0, text), Ok(text.len()));
        i
    }
    fn read(m: &Machine, path: &str) -> String {
        let fs = m.fs();
        let i = fs.resolve(ROOT, path.as_bytes(), true, &Cred::root()).unwrap();
        let mut b = vec![0; fs.stat(i).unwrap().size as usize];
        assert_eq!(fs.read_at(i, 0, &mut b), Ok(b.len()));
        String::from_utf8(b).unwrap()
    }
    const OURS: &str = "127.0.0.1\tlocalhost\n::1\tlocalhost\n127.0.0.1\tsnowglob\n";

    /// Without a line for it a program that looks for its own machine asks a name server, and musl waits 5 s for one (issue 371).
    #[test]
    fn the_machines_name_is_in_etc_hosts() {
        assert_eq!(read(&machine(|_, _| ()), "/etc/hosts"), OURS);
        assert_eq!(read(&machine(|fs, etc| _ = write(fs, etc, "hosts", 0o644, b"")), "/etc/hosts"), OURS);
        // What an image has there stays, with or without an end to its last line. Names that only look like ours are not ours.
        for own in [
            "127.0.0.1 localhost\n",
            "10.0.0.1 db",
            "10.0.0.1 snowglobe my-snowglob snowglob.example\n",
            "# snowglob\n1.2.3.4 a # snowglob\n",
        ] {
            let m = machine(|fs, etc| _ = write(fs, etc, "hosts", 0o644, own.as_bytes()));
            assert_eq!(read(&m, "/etc/hosts"), format!("{}\n127.0.0.1\tsnowglob\n", own.trim_end()), "{own:?}");
        }
        // An image that says where the name leads is right.
        for own in ["10.0.0.1 snowglob\n", "10.0.0.1\ta\tSnowGlob", "::1 snowglob# here\n"] {
            let m = machine(|fs, etc| _ = write(fs, etc, "hosts", 0o644, own.as_bytes()));
            assert_eq!(read(&m, "/etc/hosts"), own);
        }
    }
    #[test]
    fn etc_hosts_keeps_its_owner_and_mode() {
        let m = machine(|fs, etc| {
            let i = write(fs, etc, "hosts", 0o444, b"127.0.0.1 localhost\n");
            fs.chown(i, Some(7), Some(8), &Cred::root()).unwrap();
        });
        assert_eq!(read(&m, "/etc/hosts"), "127.0.0.1 localhost\n127.0.0.1\tsnowglob\n");
        let s = *m.fs().stat(m.fs().resolve(ROOT, b"/etc/hosts", false, &Cred::root()).unwrap()).unwrap();
        assert_eq!((s.kind, s.mode & 0o7777, s.uid, s.gid, s.nlink), (Kind::File, 0o444, 7, 8, 1));
    }
    /// The file takes the link's place, as /etc/resolv.conf does: what the link leads to, or another name of the file, is not changed.
    #[test]
    fn a_link_at_etc_hosts_leads_our_line_nowhere() {
        let root = Cred::root();
        for (to, want) in [("other", "1.2.3.4 a\n127.0.0.1\tsnowglob\n"), ("../run/hosts", OURS), ("hosts", OURS)] {
            let m = machine(|fs, etc| {
                write(fs, etc, "other", 0o600, b"1.2.3.4 a\n");
                fs.symlink(etc, b"hosts", to.as_bytes(), &root).unwrap();
            });
            assert_eq!((read(&m, "/etc/hosts").as_str(), read(&m, "/etc/other").as_str()), (want, "1.2.3.4 a\n"), "{to}");
            assert!(m.fs().resolve(ROOT, b"/run/hosts", true, &root).is_err(), "{to}");
        }
        // With nothing to add the link stays.
        let m = machine(|fs, etc| {
            write(fs, etc, "other", 0o644, b"1.2.3.4 snowglob\n");
            fs.symlink(etc, b"hosts", b"other", &root).unwrap();
        });
        let i = m.fs().resolve(ROOT, b"/etc/hosts", false, &root).unwrap();
        assert_eq!((read(&m, "/etc/hosts").as_str(), m.fs().stat(i).unwrap().kind), ("1.2.3.4 snowglob\n", Kind::Symlink));
        let m = machine(|fs, etc| {
            let i = write(fs, etc, "other", 0o644, b"1.2.3.4 a\n");
            fs.link(i, etc, b"hosts", &root).unwrap();
        });
        assert_eq!((read(&m, "/etc/hosts").as_str(), read(&m, "/etc/other").as_str()), ("1.2.3.4 a\n127.0.0.1\tsnowglob\n", "1.2.3.4 a\n"));
    }
    /// What can't be read as a list of names, or is too large to go through, is the image's business, and is left whole.
    #[test]
    fn what_is_no_list_of_hosts_is_left_alone() {
        let root = Cred::root();
        let m = machine(|fs, etc| _ = fs.mkdir(etc, b"hosts", 0o700, &root).unwrap());
        assert_eq!(m.fs().stat(m.fs().resolve(ROOT, b"/etc/hosts", false, &root).unwrap()).unwrap().kind, Kind::Dir);
        // A hole of a terabyte costs an image nothing, and would cost the server all its memory.
        for size in [HOSTS_MAX + 1, 1 << 40] {
            let m = machine(|fs, etc| {
                let i = write(fs, etc, "hosts", 0o644, b"1.2.3.4 a\n");
                fs.truncate(i, size).unwrap();
            });
            let i = m.fs().resolve(ROOT, b"/etc/hosts", false, &root).unwrap();
            assert_eq!(m.fs().stat(i).unwrap().size, size);
        }
        // Nothing of ours is left beside it.
        let m = machine(|_, _| ());
        let etc = m.fs().resolve(ROOT, b"/etc", true, &root).unwrap();
        let names: Vec<_> = m.fs().readdir(etc, 0).unwrap().map(|e| String::from_utf8_lossy(e.name).into_owned()).collect();
        assert!(names.iter().all(|n| [".", "..", "hosts", "hostname", "resolv.conf"].contains(&n.as_str())), "{names:?}");
    }
    /// A full disk takes the line, never what the image has.
    #[test]
    fn a_full_disk_leaves_etc_hosts_whole() {
        let m = machine(|fs, etc| {
            write(fs, etc, "hosts", 0o644, b"1.2.3.4 a\n");
            let u = fs.usage();
            fs.set_limits(snowglob_fs::Limits { bytes: u.bytes, inodes: u.inodes + 100 });
        });
        assert_eq!(read(&m, "/etc/hosts"), "1.2.3.4 a\n");
        let etc = m.fs().resolve(ROOT, b"/etc", true, &Cred::root()).unwrap();
        assert!(m.fs().readdir(etc, 0).unwrap().all(|e| !e.name.starts_with(b".hosts")), "half a file is left");
    }
}
