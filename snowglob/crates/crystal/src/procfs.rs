//! Generated /proc entries. Text is a snapshot taken at open.
use crate::guest::Reach;
use std::fmt::Write;

use snowglob_fs::{Errno, Kind, Stat};

use crate::guest::Iov;
use crate::kern::{Machine, Res, K};
use crate::mm::*;
use crate::mount::*;
use crate::nspace::NS_NAMES;
use crate::state::*;
use crate::vfs::O_ACCMODE;
use crate::vfs::O_CLOEXEC;

pub(crate) const ROOT_FILES: &[&str] = &[
    "meminfo",
    "stat",
    "cpuinfo",
    "uptime",
    "loadavg",
    "version",
    "filesystems",
    "mounts",
    "cmdline",
    "swaps",
    "devices",
    "vmstat",
    "diskstats",
    "partitions",
];
pub(crate) const PID_FILES: &[&str] = &[
    "exe",
    "cwd",
    "root", // links
    "status",
    "stat",
    "statm",
    "cmdline",
    "environ",
    "comm",
    "maps",
    "limits",
    "mounts",
    "mountinfo",
    "cgroup",
    "oom_score_adj",
    "oom_score",
    "io",
    "wchan",
    "auxv",
    "loginuid",
    "uid_map",
    "gid_map",
    "setgroups",
    "smaps",
    "smaps_rollup",
    "coredump_filter",
    "cpuset",
    "personality",
    "timerslack_ns",
    "children",
];
/// Of a thread only.
pub(crate) const CHILDREN: u8 = 29;
/// The first of the three about a user namespace.
const UID_MAP: u8 = 20;
const NET_FILES: &[&str] = &["dev", "tcp", "tcp6", "udp", "udp6", "unix", "route", "if_inet6"];
const LINKS: u8 = 3;
impl P {
    /// Whether the names it counts in have that many.
    pub fn known(&self) -> bool {
        let (i, of) = match *self {
            P::PidFile(_, CHILDREN) => return false,
            P::File(i) => (i, ROOT_FILES.len()),
            P::Sys(i) => (i, SYS.len()),
            P::PidFile(_, i) | P::TaskFile(_, _, i) => (i, PID_FILES.len()),
            P::NetFile(_, i) => (i, NET_FILES.len()),
            P::Ns(_, i) => (i, NS_NAMES.len()),
            _ => return true,
        };
        (i as usize) < of
    }
    /// The process whose place this is, and the thread, or 0 where it is the whole process's.
    pub fn whose(&self) -> Option<(u32, u32)> {
        match *self {
            P::Pid(p) | P::PidFile(p, _) | P::TaskDir(p) | P::Net(p) | P::NetFile(p, _) | P::NsDir(p) | P::Ns(p, _) => Some((p, 0)),
            P::FdDir(p, t) | P::Fd(p, t, _) | P::FdInfoDir(p, t) | P::FdInfo(p, t, _) | P::Task(p, t) | P::TaskFile(p, t, _) => {
                Some((p, t))
            }
            P::Root | P::File(_) | P::SelfLink | P::ThreadSelf | P::Sys(_) => None,
        }
    }
}
/// /proc/sys as paths; directories end in '/'.
const SYS: &[(&str, &str)] = &[
    ("", ""),
    ("fs/", ""),
    ("kernel/", ""),
    ("kernel/random/", ""),
    ("net/", ""),
    ("net/core/", ""),
    ("net/ipv4/", ""),
    ("vm/", ""),
    ("fs/inotify/", ""),
    ("fs/inotify/max_queued_events", "16384\n"),
    ("fs/inotify/max_user_instances", "128\n"),
    ("fs/inotify/max_user_watches", "65536\n"),
    ("fs/mqueue/", ""),
    ("fs/mqueue/msg_max", "10\n"),
    ("fs/mqueue/msgsize_max", "8192\n"),
    ("fs/mqueue/queues_max", "256\n"),
    ("user/", ""),
    ("user/max_user_namespaces", "1024\n"),
    ("user/max_mnt_namespaces", "1024\n"),
    ("user/max_pid_namespaces", "1024\n"),
    ("user/max_net_namespaces", "1024\n"),
    ("user/max_uts_namespaces", "1024\n"),
    ("user/max_ipc_namespaces", "1024\n"),
    ("user/max_cgroup_namespaces", "1024\n"),
    ("fs/file-max", "16384\n"),
    ("fs/file-nr", "?"),
    ("fs/nr_open", "65536\n"),
    ("fs/pipe-max-size", "1048576\n"),
    ("kernel/ostype", "Linux\n"),
    ("kernel/osrelease", "6.12.0-snowglob\n"),
    ("kernel/version", "#1 SMP snowglob\n"),
    ("kernel/hostname", "?"),
    ("kernel/domainname", "(none)\n"),
    ("kernel/pid_max", "32768\n"),
    ("kernel/tainted", "0\n"),
    ("kernel/msgmax", "8192\n"),
    ("kernel/msgmnb", "16384\n"),
    ("kernel/msgmni", "32000\n"),
    // Others' files can't be linked by a user (fs/src/ns.rs), as with 1, Linux's default.
    ("fs/protected_hardlinks", "1\n"),
    ("fs/protected_symlinks", "0\n"),
    ("kernel/threads-max", "32768\n"),
    ("kernel/ngroups_max", "65536\n"),
    ("kernel/cap_last_cap", "40\n"),
    ("kernel/overflowuid", "65534\n"),
    ("kernel/overflowgid", "65534\n"),
    ("kernel/shmmax", "68719476736\n"),
    ("kernel/shmall", "68719476736\n"),
    ("kernel/shmmni", "4096\n"),
    ("kernel/sem", "32000\t1024000000\t500\t32000\n"),
    ("kernel/core_pattern", "core\n"),
    ("kernel/randomize_va_space", "0\n"),
    ("kernel/random/uuid", "?"),
    ("kernel/random/boot_id", "?"),
    ("kernel/random/entropy_avail", "256\n"),
    ("net/core/somaxconn", "4096\n"),
    ("net/ipv4/ip_local_port_range", "32768\t60999\n"),
    ("net/ipv4/tcp_max_syn_backlog", "4096\n"),
    ("vm/overcommit_memory", "0\n"),
    ("vm/overcommit_ratio", "50\n"),
    ("vm/max_map_count", "65530\n"),
    ("vm/nr_hugepages", "0\n"),
    ("vm/swappiness", "0\n"),
];

type List = Vec<(Vec<u8>, Kind)>;

fn number(b: &[u8]) -> Option<u32> {
    let ok = !b.is_empty() && b.len() <= 10 && b.iter().all(u8::is_ascii_digit) && (b[0] != b'0' || b.len() == 1);
    ok.then(|| std::str::from_utf8(b).ok()?.parse().ok()).flatten()
}
/// Such as `0-2,5`.
fn cpu_list(set: u64) -> String {
    let mut v: Vec<String> = Vec::new();
    let mut i = 0;
    while i < 64 {
        let n = (set >> i).trailing_ones();
        match n {
            0 => {}
            1 => v.push(i.to_string()),
            _ => v.push(format!("{i}-{}", i + n - 1)),
        }
        i += n + 1;
    }
    v.join(",")
}
fn file_in(list: &[&str], n: &[u8]) -> Option<u8> {
    list.iter().position(|f| f.as_bytes() == n).map(|i| i as u8)
}

/// ptrace_may_access by the effective ids; `real`: by the real ones.
pub fn may_access(m: &Machine, me: &crate::creds::Creds, own: bool, p: &Proc, their: &crate::creds::Creds, real: bool) -> bool {
    use snowglob_fs::cap;
    if own {
        return true;
    }
    let (u, g) = if real { (me.ruid(), me.rgid()) } else { (me.cred().uid, me.cred().gid) };
    let same = [their.ruid(), their.cred().uid, their.suid()].iter().all(|v| *v == u)
        && [their.rgid(), their.cred().gid, their.sgid()].iter().all(|v| *v == g);
    let mine = if real { me.caps().permitted } else { me.cred().caps };
    // Its capabilities must not exceed ours, where they count.
    let less = if their.cred().ns == me.cred().ns { their.caps().permitted & !mine == 0 } else { false };
    crate::nspace::capable_in(m, me.cred(), their.cred().ns, cap::SYS_PTRACE) || (same && p.dumpable && less)
}

/// Everything about /proc takes the mount it is seen through: that decides which processes there are.
impl Machine {
    /// The process namespace that a mount of /proc shows. None that exists, if it is no such mount.
    fn shown(&self, m: u32) -> u32 {
        self.mounts.get(m).filter(|m| m.kind == PROC).map_or(u32::MAX, |m| m.pidns)
    }
    /// A process that this mount shows.
    pub(crate) fn shows(&self, m: u32, pid: u32) -> Option<&Proc> {
        self.procs.get(pid).filter(|_| self.vpid(self.shown(m), pid) != 0)
    }
    /// The open file that descriptor `n` of the thread `tid` stands for, or of the process for 0.
    pub fn proc_fd(&self, me: Me, m: u32, pid: u32, tid: u32, n: u32) -> Result<u32, Errno> {
        let p = self.shows(m, pid).ok_or(Errno::ENOENT)?;
        let t = self.shown_fdt(p, tid).ok_or(Errno::ENOENT)?;
        let f = t.fds.get(n as usize).copied().flatten().map(|f| f.file).ok_or(Errno::ENOENT)?;
        self.may_peek(me, p)?;
        Ok(f)
    }
    /// ptrace-style access check for looking inside another process.
    pub(crate) fn may_peek(&self, me: Me, p: &Proc) -> Result<(), Errno> {
        let asks = self.tasks.get(me.tid).filter(|_| me.pid != 0);
        if asks.is_some_and(|t| may_access(self, &t.creds, t.pid == p.pid, p, self.creds_of(p), false)) {
            Ok(())
        } else {
            Err(Errno::EACCES)
        }
    }
    /// The number of a namespace of a process.
    pub fn proc_ns(&self, me: Me, m: u32, pid: u32, k: u8) -> Result<u32, Errno> {
        let p = self.shows(m, pid).filter(|p| p.exit.is_none()).ok_or(Errno::ENOENT)?;
        self.may_peek(me, p)?;
        Ok(self.ns_serial(p, k as usize))
    }
    /// Whether this is uid_map (0), gid_map (1) or setgroups (2), and of which user namespace.
    pub fn idmap_file(&self, p: P) -> Option<(u8, u32)> {
        match p {
            P::PidFile(i, f) if (UID_MAP..UID_MAP + 3).contains(&f) => Some((f - UID_MAP, self.creds_of(self.procs.get(i)?).cred().ns)),
            _ => None,
        }
    }
    pub fn proc_up(&self, p: P) -> P {
        match p {
            P::FdDir(i, 0) | P::FdInfoDir(i, 0) | P::TaskDir(i) | P::Net(i) | P::NsDir(i) => P::Pid(i),
            P::FdDir(i, t) | P::FdInfoDir(i, t) => P::Task(i, t),
            P::Task(i, _) => P::TaskDir(i),
            P::Sys(i) if i > 0 => {
                let path = SYS.get(i as usize).map_or("", |s| s.0).trim_end_matches('/');
                let up = path.rfind('/').map_or("", |j| &path[..=j]);
                P::Sys(SYS.iter().position(|s| s.0 == up).unwrap_or(0) as u8)
            }
            _ => P::Root,
        }
    }
    pub fn proc_lookup(&self, me: Me, m: u32, p: P, name: &[u8]) -> Result<P, Errno> {
        let no = Errno::ENOENT;
        if self.proc_kind(p) != Kind::Dir {
            return Err(Errno::ENOTDIR);
        }
        if name == b"." {
            return Ok(p);
        }
        let ns = self.shown(m);
        let alive = |i: u32| self.shows(m, i).is_some();
        Ok(match p {
            P::Root => match name {
                b"self" => P::SelfLink,
                b"thread-self" => P::ThreadSelf,
                b"sys" => P::Sys(0),
                b"net" if alive(me.pid) => P::Net(me.pid),
                _ => match (file_in(ROOT_FILES, name), number(name).and_then(|n| self.rpid(ns, n))) {
                    (Some(i), _) => P::File(i),
                    (_, Some(i)) if alive(i) => P::Pid(i),
                    _ => return Err(no),
                },
            },
            P::Net(i) => P::NetFile(i, file_in(NET_FILES, name).ok_or(no)?),
            P::Sys(i) => {
                let base = SYS.get(i as usize).ok_or(no)?.0;
                let hit = SYS
                    .iter()
                    .position(|s| s.0.strip_prefix(base).is_some_and(|r| !r.is_empty() && r.trim_end_matches('/').as_bytes() == name));
                P::Sys(hit.ok_or(no)? as u8)
            }
            P::Pid(i) if alive(i) => match name {
                b"fd" => P::FdDir(i, 0),
                b"net" => P::Net(i),
                b"ns" => P::NsDir(i),
                b"fdinfo" => P::FdInfoDir(i, 0),
                b"task" => P::TaskDir(i),
                _ => P::PidFile(i, file_in(PID_FILES, name).filter(|f| *f != CHILDREN).ok_or(no)?),
            },
            P::NsDir(i) if alive(i) => P::Ns(i, file_in(&NS_NAMES, name).ok_or(no)?),
            P::FdDir(i, t) => {
                let n = number(name).ok_or(no)?;
                self.proc_fd(me, m, i, t, n)?;
                P::Fd(i, t, n)
            }
            P::FdInfoDir(i, t) => {
                let n = number(name).ok_or(no)?;
                self.proc_fd(me, m, i, t, n)?;
                P::FdInfo(i, t, n)
            }
            P::TaskDir(i) if alive(i) => {
                let t = number(name).and_then(|n| self.rpid(ns, n)).ok_or(no)?;
                self.tasks.get(t).filter(|t| t.pid == i).ok_or(no)?;
                P::Task(i, t)
            }
            // What a thread can have of its own is the thread's; the rest describes the whole process.
            P::Task(i, t) if alive(i) && self.tasks.get(t).is_some_and(|t| t.pid == i) => match name {
                b"fd" => P::FdDir(i, t),
                b"fdinfo" => P::FdInfoDir(i, t),
                b"stat" | b"status" | b"comm" | b"children" | b"cwd" | b"root" | b"mounts" | b"mountinfo" => {
                    P::TaskFile(i, t, file_in(PID_FILES, name).ok_or(no)?)
                }
                b"ns" => P::NsDir(i),
                _ => P::PidFile(i, file_in(PID_FILES, name).ok_or(no)?),
            },
            _ => return Err(no),
        })
    }
    /// Target of a link entry, or None if `p` is not one (or leads to an object without a path).
    pub fn proc_follow(&self, me: Me, m: u32, p: P) -> Result<Option<Loc>, Errno> {
        // From outside the namespace there is no "self" in it.
        let seen = || self.shows(m, me.pid).map(|_| ()).ok_or(Errno::ENOENT);
        Ok(match p {
            P::SelfLink => seen().map(|_| Some(Loc::proc(m, P::Pid(me.pid))))?,
            P::ThreadSelf => seen().map(|_| Some(Loc::proc(m, P::Task(me.pid, me.tid))))?,
            P::Fd(i, t, n) => {
                let f = self.files.get(self.proc_fd(me, m, i, t, n)?).ok_or(Errno::ENOENT)?;
                match f.kind {
                    FileKind::Dir => Some(Loc::fs(f.m, f.ino)),
                    FileKind::Reg if f.m != NO_MOUNT && self.fs.path_of(f.ino).is_ok() => Some(Loc::fs(f.m, f.ino)),
                    FileKind::Path(l) => Some(l),
                    FileKind::ProcDir(p) => Some(Loc::proc(f.m, p)),
                    _ => None,
                }
            }
            P::PidFile(i, f) | P::TaskFile(i, _, f) if f < LINKS => {
                let t = if let P::TaskFile(_, t, _) = p { t } else { 0 };
                let p = self.shows(m, i).ok_or(Errno::ENOENT)?;
                self.may_peek(me, p)?;
                if p.exit.is_some() {
                    return Err(Errno::ENOENT);
                }
                let c = self.fsc_of(p, t).ok_or(Errno::ENOENT)?;
                Some([Loc::fs(p.exe_m, p.exe), c.cwd, c.root][f as usize])
            }
            _ => None,
        })
    }
    pub fn proc_kind(&self, p: P) -> Kind {
        match p {
            P::Root | P::Pid(_) | P::FdDir(..) | P::FdInfoDir(..) | P::TaskDir(_) | P::Task(..) | P::Net(_) | P::NsDir(_) => Kind::Dir,
            P::Sys(i) if SYS.get(i as usize).is_some_and(|s| s.0.is_empty() || s.0.ends_with('/')) => Kind::Dir,
            P::SelfLink | P::ThreadSelf | P::Fd(..) | P::Ns(..) => Kind::Symlink,
            P::PidFile(_, f) | P::TaskFile(_, _, f) if f < LINKS => Kind::Symlink,
            _ => Kind::File,
        }
    }
    /// The path of an entry, with the numbers that this process namespace has.
    pub fn proc_path(&self, ns: u32, p: P) -> Vec<u8> {
        let v = |i: u32| self.vpid(ns, i & !REAPED);
        let f = |l: &[&str], i: u8| l.get(i as usize).copied().unwrap_or("").to_string();
        // The folder of a process, or of one of its threads.
        let of = |i: u32, t: u32| if t == 0 { v(i).to_string() } else { format!("{}/task/{}", v(i), v(t)) };
        match p {
            P::Root => "/".into(),
            P::File(i) => format!("/{}", f(ROOT_FILES, i)),
            P::SelfLink => "/self".into(),
            P::ThreadSelf => "/thread-self".into(),
            P::Sys(i) => format!("/sys/{}", SYS.get(i as usize).map_or("", |s| s.0)).trim_end_matches('/').to_string(),
            P::Pid(i) => format!("/{}", v(i)),
            P::Net(i) => format!("/{}/net", v(i)),
            P::NetFile(i, n) => format!("/{}/net/{}", v(i), f(NET_FILES, n)),
            P::NsDir(i) => format!("/{}/ns", v(i)),
            P::Ns(i, k) => format!("/{}/ns/{}", v(i), f(&NS_NAMES, k)),
            P::PidFile(i, n) => format!("/{}/{}", v(i), f(PID_FILES, n)),
            P::FdDir(i, t) => format!("/{}/fd", of(i, t)),
            P::Fd(i, t, n) => format!("/{}/fd/{n}", of(i, t)),
            P::TaskDir(i) => format!("/{}/task", v(i)),
            P::Task(i, t) => format!("/{}/task/{}", v(i), v(t)),
            P::TaskFile(i, t, n) => format!("/{}/task/{}/{}", v(i), v(t), f(PID_FILES, n)),
            P::FdInfoDir(i, t) => format!("/{}/fdinfo", of(i, t)),
            P::FdInfo(i, t, n) => format!("/{}/fdinfo/{n}", of(i, t)),
        }
        .into_bytes()
    }
}

impl K<'_> {
    /// `their`: who the thread that was named is, or the process.
    pub fn may_access(&self, p: &Proc, their: &crate::creds::Creds, real: bool) -> bool {
        may_access(self.m, self.creds(), self.proc().pid == p.pid, p, their, real)
    }
    /// The settings of the machine belong to its root alone.
    pub fn sys_write_denied(&self, p: P) -> bool {
        matches!(p, P::Sys(_)) && self.creds().cred().ns != 0
    }
    /// The few entries under `/proc/sys` that Linux lets the root of the machine write.
    pub fn sys_file_writable(&self, p: P) -> bool {
        matches!(p, P::Sys(i) if SYS.get(i as usize).is_some_and(|s| s.0 == "fs/nr_open"))
    }
    pub fn loc_path(&self, l: Loc) -> Vec<u8> {
        let root = self.fsc().root;
        let see = |l| self.m.path_seen(l, root).ok().map(|p| p.0);
        let old = || if let At::Fs(i) = l.at { self.m.old_name(i, |d| see(Loc::fs(l.m, d))) } else { None };
        see(l).or_else(old).unwrap_or(b"/ (deleted)".to_vec())
    }
    pub fn proc_stat(&self, m: u32, p: P) -> Stat {
        let kind = self.m.proc_kind(p);
        let (a, b, pid) = match p {
            P::Root => (1, 0, 0),
            P::File(i) => (2, i as u32, 0),
            P::SelfLink => (3, 0, 0),
            P::ThreadSelf => (4, 0, 0),
            P::Sys(i) => (5, i as u32, 0),
            P::Pid(i) => (6, 0, i),
            P::PidFile(i, f) => (7, f as u32, i),
            P::FdDir(i, _) => (8, 0, i),
            P::Fd(i, _, n) => (9, n, i),
            P::TaskDir(i) => (10, 0, i),
            P::FdInfoDir(i, _) => (11, 0, i),
            P::FdInfo(i, _, n) => (12, n, i),
            P::Net(i) => (13, 0, i),
            P::Task(i, t) => (15, t, i),
            P::NetFile(i, f) => (14, f as u32, i),
            P::NsDir(i) => (16, 0, i),
            P::Ns(i, k) => (17, k as u32, i),
            P::TaskFile(i, t, f) => (18 + f as u32, t, i),
        };
        let at = p;
        // The thread whose own this is, if one was named.
        let named = match p {
            P::Task(_, t) | P::TaskFile(_, t, _) | P::FdDir(_, t) | P::Fd(_, t, _) | P::FdInfoDir(_, t) | P::FdInfo(_, t, _) => t,
            _ => 0,
        };
        // What a process that is not dumpable keeps to itself belongs to root.
        let (uid, gid) = self.m.shows(m, pid).map_or((0, 0), |p| {
            // Of a thread's folder, its own.
            let thread = self.m.tasks.get(named);
            let c = thread.map_or_else(|| self.m.creds_of(p), |t| &t.creds);
            if p.dumpable || kind == Kind::Dir && !matches!(at, P::FdDir(..) | P::FdInfoDir(..)) {
                (c.cred().uid, c.cred().gid)
            } else {
                self.m.root_of(c.cred().ns)
            }
        });
        let mode = match (kind, p) {
            (Kind::Dir, P::FdDir(..) | P::FdInfoDir(..)) => 0o500,
            (Kind::Dir, _) => 0o555,
            (Kind::Symlink, P::Fd(i, t, n)) => {
                let f = self.m.proc_fd(self.me(), m, i, t, n).ok().and_then(|f| self.m.files.get(f)).map_or(0, |f| f.flags & O_ACCMODE);
                [0o500, 0o300, 0o700, 0o700][f as usize]
            }
            (Kind::Symlink, _) => 0o777,
            (_, P::PidFile(_, f)) if PID_FILES.get(f as usize) == Some(&"environ") => 0o400,
            _ if self.proc_writable(p) => 0o644,
            _ => 0o444,
        };
        let t = self.wall() as i64;
        // A thread's folders and what is in them are not the process's, also for the leader thread.
        let (a, key) = match p {
            P::FdDir(_, t) | P::Fd(_, t, _) | P::FdInfoDir(_, t) | P::FdInfo(_, t, _) if t != 0 => (a.saturating_add(128), t),
            _ => (a, pid),
        };
        let ino = 2 << 40 | (a as u64) << 56 | ((key & !REAPED) as u64) << 16 | (b as u64 & 0xffff);
        let nlink = match p {
            // Chromium's sandbox counts its threads this way.
            P::TaskDir(i) => 2 + self.m.procs.get(i).map_or(0, |p| p.threads.len() as u32),
            _ if kind == Kind::Dir => 2,
            _ => 1,
        };
        Stat { ino, kind, mode, nlink, uid, gid, rdev: 0, size: 0, pages: 0, atime: t, mtime: t, ctime: t }
    }
    pub fn proc_readdir(&self, m: u32, p: P) -> List {
        let mut v: List = vec![(b".".to_vec(), Kind::Dir), (b"..".to_vec(), Kind::Dir)];
        let ns = self.m.shown(m);
        let num = |i: u32| self.m.vpid(ns, i);
        let mut add = |n: String, k| v.push((n.into_bytes(), k));
        match p {
            P::Root => {
                ROOT_FILES.iter().for_each(|f| add(f.to_string(), Kind::File));
                add("self".into(), Kind::Symlink);
                add("thread-self".into(), Kind::Symlink);
                add("sys".into(), Kind::Dir);
                add("net".into(), Kind::Dir);
                self.m.procs.iter().map(|p| num(p.0)).filter(|n| *n != 0).for_each(|n| add(n.to_string(), Kind::Dir));
            }
            P::NsDir(i) if self.m.shows(m, i).is_some() => NS_NAMES.iter().for_each(|f| add(f.to_string(), Kind::Symlink)),
            P::Net(_) => NET_FILES.iter().for_each(|f| add(f.to_string(), Kind::File)),
            P::Sys(i) => {
                let base = SYS.get(i as usize).map_or("", |s| s.0);
                for s in SYS {
                    let Some(r) = s.0.strip_prefix(base).filter(|r| !r.is_empty()) else { continue };
                    let name = r.trim_end_matches('/');
                    if !name.contains('/') {
                        add(name.into(), if r.ends_with('/') { Kind::Dir } else { Kind::File });
                    }
                }
            }
            P::Pid(_) | P::Task(..) => {
                let dirs = ["fd", "fdinfo", "ns", "net", "task"];
                for d in &dirs[..if matches!(p, P::Pid(_)) { 5 } else { 3 }] {
                    add(d.to_string(), Kind::Dir);
                }
                PID_FILES
                    .iter()
                    .enumerate()
                    .filter(|f| f.0 != CHILDREN as usize || matches!(p, P::Task(..)))
                    .for_each(|(i, f)| add(f.to_string(), if i < LINKS as usize { Kind::Symlink } else { Kind::File }));
            }
            P::FdDir(i, tid) | P::FdInfoDir(i, tid) => {
                let k = if matches!(p, P::FdDir(..)) { Kind::Symlink } else { Kind::File };
                if let Some(p) = self.m.shows(m, i).filter(|p| self.m.may_peek(self.me(), p).is_ok()) {
                    if let Some(t) = self.m.shown_fdt(p, tid) {
                        t.fds.iter().enumerate().filter(|f| f.1.is_some()).for_each(|f| add(f.0.to_string(), k));
                    }
                }
            }
            P::TaskDir(i) => {
                if let Some(p) = self.m.shows(m, i) {
                    let mut v: Vec<u32> = p.threads.iter().map(|t| num(*t)).collect();
                    v.sort_unstable();
                    v.iter().for_each(|t| add(t.to_string(), Kind::Dir));
                }
            }
            _ => {}
        }
        v
    }
    pub fn proc_readlink(&self, m: u32, p: P) -> Result<Vec<u8>, Errno> {
        Ok(match p {
            P::SelfLink | P::ThreadSelf => {
                let v = |i| self.m.vpid(self.m.shown(m), i);
                match v(self.pid()) {
                    0 => return Err(Errno::ENOENT),
                    pid if p == P::SelfLink => pid.to_string().into_bytes(),
                    pid => format!("{pid}/task/{}", v(self.m.cur)).into_bytes(),
                }
            }
            P::Ns(i, k) => format!("{}:[{}]", NS_NAMES.get(k as usize).unwrap_or(&""), self.m.proc_ns(self.me(), m, i, k)?).into_bytes(),
            P::Fd(i, t, n) => {
                let id = self.m.proc_fd(self.me(), m, i, t, n)?;
                let f = self.m.files.get(id).ok_or(Errno::ENOENT)?;
                match &f.kind {
                    FileKind::Path(l) => self.loc_path(*l),
                    FileKind::ProcDir(p) => self.loc_path(Loc::proc(f.m, *p)),
                    FileKind::Pipe(p, ..) if f.ino == 0 => format!("pipe:[{}]", p * 2 + 1).into_bytes(),
                    FileKind::HostOut(p, f) => format!("pipe:[{}]", (*p as u64) << 20 | *f as u64).into_bytes(),
                    FileKind::Sock(s) => format!("socket:[{}]", s * 2 + 2).into_bytes(),
                    FileKind::Epoll(_) => b"anon_inode:[eventpoll]".to_vec(),
                    FileKind::Event(e) if self.notes_len(*e).is_some() => b"anon_inode:inotify".to_vec(),
                    FileKind::Event(_) => b"anon_inode:[eventfd]".to_vec(),
                    FileKind::Timer(_) => b"anon_inode:[timerfd]".to_vec(),
                    FileKind::Signal(_) => b"anon_inode:[signalfd]".to_vec(),
                    FileKind::Pidfd(_) => b"anon_inode:[pidfd]".to_vec(),
                    FileKind::PosixMsgQ(q) => self
                        .m
                        .posix_msgqs
                        .get(*q)
                        .map_or_else(Vec::new, |q| [&b"/"[..], &q.name, if q.unlinked { b" (deleted)" } else { b"" }].concat()),
                    FileKind::ProcFile(p) | FileKind::Maps(p, ..) => self.loc_path(Loc::proc(f.m, *p)),
                    FileKind::Text(_) | FileKind::IdMap(..) => b"/proc".to_vec(),
                    FileKind::Tty(t) if self.m.ttys.get(*t).is_some_and(|t| t.host != 0) => b"/dev/console".to_vec(),
                    // Its file where it was opened, in the devpts that shows it.
                    FileKind::Tty(_) if f.m != NO_MOUNT && f.ino != 0 => self.loc_path(Loc::fs(f.m, f.ino)),
                    FileKind::Tty(t) => format!("/dev/pts/{}", self.m.ttys.get(*t).map_or(0, |x| x.n)).into_bytes(),
                    FileKind::Null if f.ino == 0 => b"/dev/null".to_vec(),
                    _ => self.loc_path(Loc::fs(f.m, f.ino)),
                }
            }
            P::PidFile(pid, f) | P::TaskFile(pid, _, f) if f < LINKS => {
                // `proc_follow` says whether the caller may know.
                let l = self.m.proc_follow(self.me(), m, p)?.ok_or(Errno::ENOENT)?;
                match self.m.procs.get(pid) {
                    // A file with several names was started by one of them.
                    Some(q)
                        if f == 0
                            && q.exe != 0
                            && self.m.is_plain(self.fsc().root)
                            && self.m.whole_view(q)
                            && self.m.fs.resolve(snowglob_fs::ROOT, &q.exe_path, false, &snowglob_fs::Cred::root()) == Ok(q.exe) =>
                    {
                        q.exe_path.to_vec()
                    }
                    _ => self.loc_path(l),
                }
            }
            _ => return Err(Errno::EINVAL),
        })
    }
    pub fn proc_writable(&self, p: P) -> bool {
        matches!(p, P::PidFile(_, f) | P::TaskFile(_, _, f) if matches!(PID_FILES.get(f as usize), Some(&("oom_score_adj" | "comm" | "timerslack_ns" | "coredump_filter" | "loginuid" | "uid_map" | "gid_map" | "setgroups"))))
            || self.sys_file_writable(p)
    }
    pub fn proc_write(&mut self, m: u32, p: P, iov: &Iov) -> Res {
        // A setting of the machine under /proc/sys, writable by its root.
        if let P::Sys(i) = p {
            let name = SYS.get(i as usize).ok_or(Errno::ENOENT)?.0;
            let mut b = Vec::new();
            if self.gather(iov, 0, 64, |p| p.push_to(&mut b))? < iov.len().min(12) {
                return Err(Errno::EFAULT);
            }
            if let Some(n) = b.iter().position(|c| *c == 0) {
                b.truncate(n);
            }
            match name {
                "fs/nr_open" => {
                    let v: u32 = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse().ok()).ok_or(Errno::EINVAL)?;
                    // Linux takes 64 and up; more than we support is not taken either.
                    if !(crate::vfs::NR_OPEN_MIN..=crate::vfs::NR_OPEN_MAX).contains(&v) {
                        return Err(Errno::EINVAL);
                    }
                    self.m.nr_open = v;
                    return Ok(iov.len() as u64);
                }
                _ => return Err(Errno::EIO),
            }
        }
        let (pid, tid, f) = match p {
            P::PidFile(p, f) => (p, 0, f),
            P::TaskFile(p, t, f) => (p, t, f),
            _ => return Err(Errno::EIO),
        };
        let mut b = Vec::new();
        // SAFETY: `n` readable bytes, copied once.
        // As much as a number may have is read, and has to be there.
        if self.gather(iov, 0, 64, |p| p.push_to(&mut b))? < iov.len().min(12) {
            return Err(Errno::EFAULT);
        }
        // Text ends at a zero, as in Linux.
        if let Some(n) = b.iter().position(|c| *c == 0) {
            b.truncate(n);
        }
        let q = self.m.shows(m, pid).ok_or(Errno::ESRCH)?;
        self.m.may_peek(self.me(), q)?;
        match *PID_FILES.get(f as usize).ok_or(Errno::EIO)? {
            "oom_score_adj" => {
                let v: i32 = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse().ok()).ok_or(Errno::EINVAL)?;
                if !(-1000..=1000).contains(&v) {
                    return Err(Errno::EINVAL);
                }
                let capable = self.capable_in(0, snowglob_fs::cap::SYS_RESOURCE);
                if v < q.oom_adj_min && !capable {
                    return Err(Errno::EACCES);
                }
                if let Some(q) = self.m.procs.get_mut(pid) {
                    q.oom_adj = v;
                    if capable {
                        q.oom_adj_min = v;
                    }
                }
            }
            "timerslack_ns" => {
                let v: u64 = std::str::from_utf8(&b).ok().and_then(|s| s.trim().parse().ok()).ok_or(Errno::EINVAL)?;
                let t = if tid != 0 { tid } else { q.threads.first().copied().unwrap_or(0) };
                if let Some(t) = self.m.tasks.get_mut(t) {
                    t.slack.0 = if v == 0 { t.slack.1 } else { v };
                }
            }
            // Nothing is dumped here, but who sets it reads it back.
            "coredump_filter" => {
                let t = std::str::from_utf8(&b).ok().map(|s| s.trim_end_matches('\n').trim_start_matches('+')).ok_or(Errno::EINVAL)?;
                let v = match t.strip_prefix("0x").or(t.strip_prefix("0X")) {
                    Some(h) => u32::from_str_radix(h, 16),
                    None if t.len() > 1 && t.starts_with('0') => u32::from_str_radix(t, 8),
                    None => t.parse(),
                };
                let v = v.map_err(|_| Errno::EINVAL)? & 0x1ff;
                if let Some(q) = self.m.procs.get_mut(pid) {
                    q.core_filter = v;
                }
            }
            "comm" => {
                if pid != self.pid() {
                    return Err(Errno::EINVAL);
                }
                let t = if tid != 0 { tid } else { q.threads.first().copied().unwrap_or(0) };
                let mut name = [0; 16];
                let n = b.iter().position(|c| *c == 0).unwrap_or(b.len()).min(15);
                name[..n].copy_from_slice(&b[..n]);
                if let Some(t) = self.m.tasks.get_mut(t) {
                    t.name = name;
                }
            }
            // pam_loginuid writes it for each session of sshd, login and cron, and refuses the session if it can't.
            "loginuid" => {
                if pid != self.pid() || q.loginuid != u32::MAX && !self.capable_in(0, snowglob_fs::cap::AUDIT_CONTROL) {
                    return Err(Errno::EPERM);
                }
                let b = b.strip_suffix(b"\n").unwrap_or(&b);
                let v = std::str::from_utf8(b).ok().and_then(|s| s.parse().ok()).ok_or(Errno::EINVAL)?;
                self.proc_mut().loginuid = self.ruid(v)?;
            }
            "uid_map" | "gid_map" | "setgroups" => return Err(Errno::EPERM),
            _ => return Err(Errno::EIO),
        }
        Ok(iov.len() as u64)
    }
    /// What `maps`, or `smaps`, says about one mapping of `p`.
    fn vma_text(&self, p: &Proc, v: &Vma, smaps: bool, s: &mut String) {
        let mm = self.m.mms.get(p.mm);
        let b = |c: u8, x: char| if v.prot & c != 0 { x } else { '-' };
        let head = format!(
            "{:08x}-{:08x} {}{}{}{} {:08x} 00:{:02x} {} ",
            v.start,
            v.end,
            b(R, 'r'),
            b(WR, 'w'),
            b(X, 'x'),
            if v.shared() { 's' } else { 'p' },
            v.off,
            if v.ino != 0 { 0x15 } else { 0 },
            v.ino
        );
        let tag = match v.flags & (HEAP | STACK | VDSO) {
            HEAP => "[heap]".into(),
            STACK => "[stack]".into(),
            VDSO if v.start == VVAR_VA => "[vvar]".into(),
            VDSO if v.start == CLOCK_VA => "[vvar_vclock]".into(),
            VDSO => "[vdso]".into(),
            _ if v.shm != 0 => format!("/SYSV{:08x} (deleted)", self.m.shms.get(v.shm - 1).map_or(0, |s| s.key)),
            _ if v.ino != 0 => self
                .m
                .name_seen(self.proc().ns.mnt, self.fsc().root, v.ino)
                .or_else(|| self.m.old_name(v.ino, |d| self.m.name_seen(self.proc().ns.mnt, self.fsc().root, d)))
                .map_or("/dev/zero (deleted)".into(), |p| String::from_utf8_lossy(&p).into_owned()),
            _ => String::new(),
        };
        // As Linux has it: a space ends the line that names nothing, and a name starts in column 74.
        let width = if tag.is_empty() { 0 } else { 73 };
        let _ = writeln!(s, "{head:width$}{tag}");
        if smaps {
            let _ = writeln!(s, "Size: {:>18} kB", (v.end - v.start) / 1024);
            let kb = |n: u64| n * 4;
            let own = mm.map_or(0, |m| m.count_pages(v.start >> 12..v.end >> 12));
            let there = own
                + mm.map_or(0, |m| {
                    let (f, s) = m.file_pages(&self.m.fs, std::iter::once(v));
                    f + s
                });
            let _ = writeln!(s, "KernelPageSize: {:>8} kB\nMMUPageSize: {:>11} kB\nRss: {:>19} kB\nPss: {:>19} kB\nAnonymous: {:>13} kB\nSwap: {:>18} kB\nLocked: {:>16} kB", 4, 4, kb(there), kb(there), kb(own), 0, if v.flags & LOCKED != 0 { kb(there) } else { 0 });
        }
    }
    /// Is this the list of mappings of a process, and the long one?
    pub(crate) fn is_maps(p: P) -> Option<(u32, bool)> {
        let (pid, f) = match p {
            P::PidFile(pid, f) | P::TaskFile(pid, _, f) => (pid, f),
            _ => return None,
        };
        match PID_FILES.get(f as usize) {
            Some(&"maps") => Some((pid, false)),
            Some(&"smaps") => Some((pid, true)),
            _ => None,
        }
    }
    /// The next piece of `maps` or `smaps`: what was left of a record, then the records of the mappings from `from` on, made
    /// as Linux makes them when they are read. At most `want` bytes; the rest of the last record is given back.
    /// Says the piece, the address to go on at and the rest. Who may not look any more, after an `execve`, reads an end.
    pub(crate) fn maps_piece(&self, m: u32, p: P, mut from: u64, rest: &[u8], want: usize) -> (Vec<u8>, u64, Vec<u8>) {
        let mut out = Vec::new();
        let whose = Self::is_maps(p).and_then(|(pid, smaps)| Some((self.m.shows(m, pid)?, smaps)));
        if let Some((who, smaps)) = whose.filter(|w| self.m.may_peek(self.me(), w.0).is_ok()) {
            out.extend_from_slice(rest);
            let vmas = self.m.mms.get(who.mm).map_or(&[][..], |m| m.vmas());
            let mut at = vmas.partition_point(|v| v.start < from);
            let mut one = String::new();
            while out.len() < want {
                let Some(v) = vmas.get(at) else { break };
                one.clear();
                self.vma_text(who, v, smaps, &mut one);
                out.extend_from_slice(one.as_bytes());
                from = v.end;
                at = at.saturating_add(1);
            }
        }
        let left = out.split_off(want.min(out.len()));
        (out, from, left)
    }
    pub fn proc_text(&mut self, m: u32, p: P) -> Result<Vec<u8>, Errno> {
        let mut s = String::new();
        match p {
            P::File(i) => self.root_text(ROOT_FILES.get(i as usize).copied().unwrap_or(""), &mut s),
            P::NetFile(pid, i) => {
                let net = self.m.shows(m, pid).ok_or(Errno::ENOENT)?.ns.net;
                self.net_text(net, NET_FILES.get(i as usize).ok_or(Errno::ENOENT)?, &mut s)
            }
            P::Sys(i) => match *SYS.get(i as usize).ok_or(Errno::ENOENT)? {
                // The control of a test (PK_HARDLINKS0=1): it says 0 while links are refused as with 1, as before.
                ("fs/protected_hardlinks", _) if snowglob_flurry::mem::switch("PK_HARDLINKS0").is_ok() => s.push_str("0\n"),
                ("kernel/hostname", _) => {
                    let _ = writeln!(s, "{}", String::from_utf8_lossy(&self.hostname()));
                }
                ("fs/file-nr", _) => _ = writeln!(s, "{}\t0\t16384", self.m.files.len()),
                ("fs/nr_open", _) => _ = writeln!(s, "{}", self.m.nr_open),
                (n @ ("kernel/random/uuid" | "kernel/random/boot_id"), _) => {
                    let mut b = self.m.boot_id;
                    if n.ends_with("uuid") {
                        self.m.rng.fill(&mut b);
                    }
                    b[6] = b[6] & 15 | 0x40;
                    b[8] = b[8] & 0x3f | 0x80;
                    for (i, x) in b.iter().enumerate() {
                        let _ = write!(s, "{}{x:02x}", if matches!(i, 4 | 6 | 8 | 10) { "-" } else { "" });
                    }
                    s.push('\n');
                }
                (_, t) => s.push_str(t),
            },
            P::PidFile(pid, f) => {
                let name = *PID_FILES.get(f as usize).ok_or(Errno::ENOENT)?;
                let p = self.m.shows(m, pid).ok_or(Errno::ENOENT)?;
                if matches!(name, "environ" | "auxv" | "maps" | "smaps" | "smaps_rollup" | "io") {
                    self.m.may_peek(self.me(), p)?;
                }
                match name {
                    // They were in the memory that has gone.
                    "cmdline" | "auxv" | "environ" if p.exit.is_some() => return Ok(Vec::new()),
                    "cmdline" => return Ok(p.cmdline.to_vec()),
                    "auxv" => return Ok(p.auxv.to_vec()),
                    "environ" => return Ok(p.environ.to_vec()),
                    _ => self.pid_text(self.m.shown(m), p, 0, name, &mut s),
                }
            }
            P::TaskFile(pid, tid, f) => {
                let p = self.m.shows(m, pid).filter(|p| p.threads.contains(&tid)).ok_or(Errno::ENOENT)?;
                let name = *PID_FILES.get(f as usize).ok_or(Errno::ENOENT)?;
                self.pid_text(self.m.shown(m), p, tid, name, &mut s);
            }
            P::FdInfo(pid, tid, n) => {
                let f = self.m.files.get(self.m.proc_fd(self.me(), m, pid, tid, n)?).ok_or(Errno::ENOENT)?;
                let mnt = f.m.wrapping_add(1).max(1);
                // Kept with the descriptor here, and shown with the file as Linux shows it.
                let cloexec = self
                    .m
                    .procs
                    .get(pid)
                    .and_then(|p| self.m.shown_fdt(p, tid))
                    .and_then(|t| t.fds.get(n as usize).copied().flatten())
                    .is_some_and(|d| d.cloexec);
                let _ = write!(
                    s,
                    "pos:\t{}\nflags:\t0{:o}\nmnt_id:\t{mnt}\nino:\t{}\n",
                    f.pos,
                    f.flags & !crate::state::MEMFD_OWN | 0o100000 | if cloexec { O_CLOEXEC } else { 0 },
                    f.ino
                );
                if let FileKind::Pidfd(p) = f.kind {
                    let _ =
                        writeln!(s, "Pid:\t{}", if self.m.procs.get(p).is_some() { self.m.vpid(self.m.shown(m), p) as i32 } else { -1 });
                }
                if let FileKind::Event(e) = f.kind {
                    s += &self.notes_info(e);
                }
            }
            _ => return Err(Errno::EISDIR),
        }
        Ok(s.into_bytes())
    }
    fn net_text(&self, net: u32, name: &str, s: &mut String) {
        use crate::net::{DGRAM, INET, INET6, STREAM, UNIX};
        let addr = |a: &Addr| match a {
            Addr::Inet(a) => match a.ip() {
                std::net::IpAddr::V4(i) => format!("{:08X}:{:04X}", u32::from_le_bytes(i.octets()), a.port()),
                std::net::IpAddr::V6(i) => {
                    let w: String = i
                        .octets()
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|w| format!("{:08X}", u32::from_le_bytes([w[0], w[1], w[2], w[3]])))
                        .collect();
                    format!("{w}:{:04X}", a.port())
                }
            },
            _ if name.ends_with('6') => format!("{:032X}:0000", 0),
            _ => "00000000:0000".into(),
        };
        let own = net != 0;
        let _ = match name {
            "dev" if own => write!(s, "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n"),
            "if_inet6" if own && self.m.nets.get(net).is_none_or(|n| !n.up) => Ok(()),
            "dev" => write!(s, "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    lo:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n  eth0:       0       0    0    0    0     0          0         0        0       0    0    0    0     0       0          0\n"),
            "tcp" | "tcp6" | "udp" | "udp6" => {
                let ty_udp = name.starts_with("udp");
                // Linux pads these lines, and programs compare the heading as it stands.
                let (width, more) = match name {
                    "tcp" => (149, ""),
                    "udp" => (127, " ref pointer drops"),
                    "udp6" => (0, " ref pointer drops"),
                    _ => (0, ""),
                };
                // The UDP one begins with one more space.
                let head = if ty_udp { "   sl" } else { "  sl" };
                let _ = writeln!(s, "{:width$}", format!("{head}  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode{more}"));
                let ty = if name.starts_with("tcp") { STREAM } else { DGRAM };
                let of = |x: &&(u32, &Sock)| x.1.net == net && matches!(x.1.family, INET | INET6) && x.1.ty == ty && (x.1.family == INET6) == name.ends_with('6') && x.1.local != Addr::None;
                for (n, (i, k)) in self.m.socks.iter().collect::<Vec<_>>().iter().filter(of).enumerate() {
                    let st = match k.peer {
                        _ if k.listening => 10,
                        Peer::None | Peer::Gone => 7,
                        _ if k.eof => 8,
                        _ => 1,
                    };
                    let tail = if ty == STREAM { "1 0 0 0" } else { "2 0000000000000000 0" };
                    let line = format!("{n:4}: {} {} {st:02X} 00000000:{:08X} 00:00000000 00000000 {:5}        0 {} {tail}", addr(&k.local), addr(&k.remote), k.rx.len().saturating_add(k.rq_bytes), self.vuid(k.cred.1), i.saturating_mul(2).saturating_add(2));
                    let _ = writeln!(s, "{line:width$}");
                }
                Ok(())
            }
            "unix" => {
                let _ = writeln!(s, "Num       RefCount Protocol Flags    Type St Inode Path");
                for (i, k) in self.m.socks.iter().filter(|k| k.1.family == UNIX && k.1.net == net) {
                    let path = if let Addr::Unix(p) = &k.local { String::from_utf8_lossy(p).replace('\0', "@") } else { String::new() };
                    let (fl, st) = (if k.listening { 0x10000 } else { 0 }, if matches!(k.peer, Peer::None) { 1 } else { 3 });
                    let _ = writeln!(s, "{i:016x}: 00000002 00000000 {fl:08X} {:04X} {st:02} {:5} {path}", k.ty, i * 2 + 2);
                }
                Ok(())
            }
            "route" => writeln!(s, "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"),
            _ => writeln!(s, "00000000000000000000000000000001 01 80 10 80       lo"),
        };
    }
    fn root_text(&self, name: &str, s: &mut String) {
        let kb = |p: usize| p as u64 * 4;
        let now = self.now();
        let _ = match name {
            "meminfo" => {
                let files = self.m.mem_files();
                let total = self.m.mem_limit;
                let free = self.m.free_frames();
                write!(
                    s,
                    "MemTotal: {:>15} kB\nMemFree: {:>16} kB\nMemAvailable: {:>11} kB\nBuffers:                0 kB\nCached: {:>17} kB\nSwapCached:             0 kB\nSwapTotal:              0 kB\nSwapFree:               0 kB\nShmem: {:>18} kB\nActive: {:>17} kB\nInactive:               0 kB\nUnevictable:            0 kB\nAnonPages: {:>14} kB\nCommitLimit: {:>12} kB\nHugePages_Total:       0\nHugePages_Free:        0\nHugepagesize:       2048 kB\n",
                    kb(total), kb(free), kb(free), kb(files), kb(files),
                    // All of it is in memory for good.
                    kb(files + self.m.mem_used), kb(self.m.mem_used), kb(total / 2)
                )
            }
            "stat" => {
                let n = crate::ncpu();
                // Time in calls counts for the program that made them: user, never system.
                let running = |i: usize| {
                    self.m.on.get(i).filter(|o| o.0 != 0 && o.0 != self.m.cur).map_or(0, |o| self.cpu.icount.saturating_sub(o.1))
                        + if i == self.cpu_id() as usize { self.cpu.icount.saturating_sub(self.m.slice_start) } else { 0 }
                };
                let used: Vec<u64> = (0..n)
                    .map(|i| (self.m.used.get(i).copied().unwrap_or(0).saturating_add(running(i)) / 10_000_000).min(now / 10_000_000))
                    .collect();
                let line =
                    |what: String, user: u64, all: u64, s: &mut String| _ = writeln!(s, "{what} {user} 0 0 {} 0 0 0 0 0 0", all - user);
                line("cpu ".into(), used.iter().sum(), now / 10_000_000 * n as u64, s);
                used.iter().enumerate().for_each(|(i, u)| line(format!("cpu{i}"), *u, now / 10_000_000, s));
                write!(
                    s,
                    "intr 0\nctxt {}\nbtime {}\nprocesses {}\nprocs_running {}\nprocs_blocked 0\nsoftirq 0 0 0 0 0 0 0 0 0 0 0\n",
                    self.m.turns,
                    self.m.wall_off / 1_000_000_000,
                    self.m.next_pid,
                    self.m.runnable()
                )
            }
            "cpuinfo" => write!(s, "{}", crate::arch::cpuinfo(crate::ncpu())),
            "uptime" => {
                let idle = (now / 10_000_000 * crate::ncpu() as u64)
                    .saturating_sub(self.m.used.iter().fold(0u64, |a, u| a.saturating_add(*u)) / 10_000_000);
                writeln!(s, "{}.{:02} {}.{:02}", now / 1_000_000_000, now / 10_000_000 % 100, idle / 100, idle % 100)
            }
            "loadavg" => {
                let l = self.m.loads(self.cpu.icount);
                writeln!(s, "{:.2} {:.2} {:.2} {}/{} {}", l[0], l[1], l[2], self.m.runnable(), self.m.tasks.len(), self.last_pid())
            }
            "version" => writeln!(s, "Linux version 6.12.0-snowglob (snowglob@snowglob) #1 SMP snowglob"),
            "filesystems" => write!(s, "nodev\ttmpfs\nnodev\tproc\nnodev\tdevpts\n"),
            "mounts" => write!(s, "{}", self.m.mounts_text(self.proc(), 0, false)),
            "cmdline" => writeln!(s, "snowglob"),
            "swaps" => writeln!(s, "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority"),
            // There is none.
            "diskstats" => Ok(()),
            "partitions" => write!(s, "major minor  #blocks  name\n\n"),
            "devices" => write!(s, "Character devices:\n  1 mem\n  5 /dev/tty\n136 pts\n\nBlock devices:\n"),
            _ => write!(
                s,
                "nr_free_pages {}\nnr_anon_pages {}\nnr_file_pages {}\npswpin 0\npswpout 0\n",
                self.m.free_frames(),
                self.m.mem_used,
                self.m.mem_files()
            ),
        };
    }
    /// Of the whole process, or of the thread `tid` if that is not 0, with the numbers of process namespace `ns`.
    fn pid_text(&self, ns: u32, p: &Proc, tid: u32, name: &str, s: &mut String) {
        let lead = self.m.tasks.get(if tid != 0 { tid } else { p.threads.first().copied().unwrap_or(0) });
        let comm = lead.map_or([0; 16], |t| t.name);
        let own = if tid != 0 { tid } else { p.pid };
        let comm = String::from_utf8_lossy(comm.split(|&b| b == 0).next().unwrap_or(&[])).into_owned();
        let mm = self.m.mms.get(p.mm);
        let v = |i: u32| self.m.vpid(ns, i);
        let size = mm.map_or(0, |m| m.mapped_bytes());
        // Only for the files that show it: this goes through all pages.
        let (files, memory) = if matches!(name, "stat" | "statm" | "status" | "smaps_rollup") {
            mm.map_or((0, 0), |m| m.file_pages(&self.m.fs, m.vmas().iter()))
        } else {
            (0, 0)
        };
        let anon = mm.map_or(0, |m| m.present() as u64);
        let rss = anon + files + memory;
        let sum = |f: &dyn Fn(&Vma) -> bool| mm.map_or(0, |m| m.vmas().iter().filter(|v| f(v)).map(Vma::told).sum::<u64>());
        let exe = sum(&|v| v.ino != 0 && v.ino == p.exe && v.prot & X != 0);
        let lib = sum(&|v| v.ino != 0 && v.ino != p.exe && v.prot & X != 0);
        let (stack, data) = (sum(&|v| v.flags & STACK != 0), sum(&|v| !v.shared() && v.prot & WR != 0 && v.flags & STACK == 0));
        let state = match (p.exit, p.stopped) {
            (Some(_), _) => 'Z',
            _ if lead.is_some_and(|t| t.trace.halt.sig != 0) => 't',
            (_, true) => 'T',
            _ if lead.is_some_and(|t| t.run == Run::Ready) => 'R',
            _ => 'S',
        };
        let _ = match name {
            "comm" => writeln!(s, "{comm}"),
            "stat" => {
                let (tty, fg) =
                    p.tty.and_then(|t| self.m.ttys.get(t).map(|x| (self.m.tty_dev(t) as i64, v(x.fg) as i64))).unwrap_or((0, -1));
                let nice = self.m.nice_of(own).unwrap_or(p.nice);
                let cpu = if tid != 0 { self.thread_time(tid) } else { self.cpu_time_of(p.pid) } / 10_000_000;
                // Fields 31 to 34: what the thread has pending, has blocked, ignores and catches, without real-time signals: those are only in
                // `status`.
                let (mut ign, mut cgt) = (0u64, 0u64);
                for (i, a) in p.actions.iter().enumerate().skip(1).take(64) {
                    match a.handler {
                        0 => {}
                        1 => ign |= 1 << (i - 1),
                        _ => cgt |= 1 << (i - 1),
                    }
                }
                let (pend, blocked) = (lead.map_or(0, |t| t.pending.set), lead.map_or(0, |t| t.mask));
                let [pend, blocked, ign, cgt] = [pend, blocked, ign, cgt].map(|s| s & 0x7fff_ffff);
                writeln!(s, "{} ({comm}) {state} {} {} {} {tty} {fg} 0 {} {} 0 0 {cpu} 0 {} 0 {} {} {} 0 {} {size} {rss} 18446744073709551615 0 0 0 0 0 {pend} {blocked} {ign} {cgt} 0 0 0 {} 0 0 {} 0 0 0 0 0 0 0 0 0 0 0",
                    v(own), v(p.ppid), v(p.pgid), v(p.sid), p.count.faults, p.child_count.faults, p.child_cpu / 10_000_000, 20 + nice, nice, p.threads.len(), p.started / 10_000_000, p.exit_sig & 0xff, lead.map_or(0, |t| t.policy))
            }
            "statm" => writeln!(s, "{} {rss} {} {} 0 {} 0", size >> 12, files + memory, exe >> 12, (data + stack) >> 12),
            "status" => {
                let mut ign = 0u64;
                let mut cgt = 0u64;
                for (i, a) in p.actions.iter().enumerate().skip(1).take(64) {
                    match a.handler {
                        0 => {}
                        1 => ign |= 1 << (i - 1),
                        _ => cgt |= 1 << (i - 1),
                    }
                }
                let who = self.m.tasks.get(tid).map_or_else(|| self.m.creds_of(p), |t| &t.creds);
                let g: Vec<String> = who.cred().groups.iter().map(|g| self.vgid(*g).to_string()).collect();
                let (cap, eff) = (who.caps(), who.cred().caps);
                // The numbers in this namespace and in those inside it that the process is in.
                let mut nums = String::new();
                for (what, i) in [("tgid", p.pid), ("pid", own), ("pgid", p.pgid), ("sid", p.sid)] {
                    let (mut at, mut all) = (p.ns.pid, vec![]);
                    while at != ns && at != 0 {
                        all.push(self.m.vpid(at, i).to_string());
                        at = self.m.pidns.get(at).map_or(0, |n| n.parent);
                    }
                    all.push(v(i).to_string());
                    all.reverse();
                    let _ = writeln!(nums, "NS{what}:\t{}", all.join("\t"));
                }
                let word = match state {
                    'R' => "running",
                    'S' => "sleeping",
                    'T' => "stopped",
                    't' => "tracing stop",
                    _ => "zombie",
                };
                write!(s, "Name:\t{comm}\nUmask:\t{:04o}\nState:\t{state} ({word})\nTgid:\t{pid}\nNgid:\t0\nPid:\t{tid}\nPPid:\t{}\nTracerPid:\t{}\nUid:\t{ru}\t{eu}\t{su}\t{fu}\nGid:\t{rg}\t{eg}\t{sg}\t{fg}\nFDSize:\t{}\nGroups:\t{} \n{nums}VmPeak:\t{kb} kB\nVmSize:\t{kb} kB\nVmLck:\t{lck} kB\nVmPin:\t0 kB\nVmHWM:\t{hwm} kB\nVmRSS:\t{} kB\nRssAnon:\t{} kB\nRssFile:\t{} kB\nRssShmem:\t{} kB\nVmData:\t{} kB\nVmStk:\t{} kB\nVmExe:\t{} kB\nVmLib:\t{} kB\nVmSwap:\t0 kB\nThreads:\t{}\nSigQ:\t0/1024\nSigPnd:\t{:016x}\nShdPnd:\t{:016x}\nSigBlk:\t{:016x}\nSigIgn:\t{ign:016x}\nSigCgt:\t{cgt:016x}\nCapInh:\t{:016x}\nCapPrm:\t{:016x}\nCapEff:\t{eff:016x}\nCapBnd:\t{:016x}\nCapAmb:\t{:016x}\nNoNewPrivs:\t{}\nSeccomp:\t{}\nSeccomp_filters:\t{}\nCpus_allowed:\t{cpus:x}\nCpus_allowed_list:\t{list}\nMems_allowed:\t1\nMems_allowed_list:\t0\nvoluntary_ctxt_switches:\t{}\nnonvoluntary_ctxt_switches:\t{}\n",
                    if p.exit.is_some() { 0 } else { self.m.fsc_of(p, tid).map_or(0, |c| c.umask) }, v(p.ppid), lead.and_then(|t| self.m.tasks.get(t.trace.by)).map_or(0, |t| v(t.pid)), self.m.shown_fdt(p, tid).map_or(0, |t| t.fds.len()), g.join(" "), rss * 4, anon * 4, files * 4, memory * 4, data / 1024, stack / 1024, exe / 1024, lib / 1024, p.threads.len(),
                    lead.map_or(0, |t| t.pending.set), p.pending.set, lead.map_or(0, |t| t.mask), cap.inheritable, cap.permitted, cap.bounding, cap.ambient, who.no_new_privs() as u8,
                    lead.map_or(0, |t| if t.strict { 1 } else { 2 * !t.filters.is_empty() as u8 }), lead.map_or(0, |t| t.filters.len()), lead.map_or(0, |t| t.count.waits), lead.map_or(0, |t| t.count.turns),
                    tid = v(own), pid = v(p.pid), ru = self.vuid(who.ruid()), eu = self.vuid(who.cred().uid), su = self.vuid(who.suid()), rg = self.vgid(who.rgid()), eg = self.vgid(who.cred().gid), sg = self.vgid(who.sgid()), fu = self.vuid(who.fs().0), fg = self.vgid(who.fs().1), lck = mm.map_or(0, |m| m.locked() / 1024), kb = size / 1024, hwm = (mm.map_or(0, |m| m.most() as u64) + files + memory) * 4,
                    cpus = lead.map_or(0, |t| if t.affinity == 0 { Self::all_cpus() } else { t.affinity }), list = cpu_list(lead.map_or(0, |t| if t.affinity == 0 { Self::all_cpus() } else { t.affinity })))
            }
            "maps" | "smaps" => {
                for v in mm.map_or(&[][..], |m| m.vmas()) {
                    self.vma_text(p, v, name == "smaps", s);
                }
                Ok(())
            }
            "smaps_rollup" => {
                // Pages that only this process has, and all others. Pss says how much would go with it, at most.
                let own = mm.map_or(0, |m| m.own_frames() as u64);
                let _ = writeln!(s, "00010000-7ffffffff000 ---p 00000000 00:00 0                          [rollup]");
                [
                    ("Rss", rss),
                    ("Pss", rss),
                    ("Pss_Anon", anon),
                    ("Pss_File", files),
                    ("Pss_Shmem", memory),
                    ("Shared_Clean", files + memory),
                    ("Shared_Dirty", anon.saturating_sub(own)),
                    ("Private_Clean", 0),
                    ("Private_Dirty", own),
                    ("Anonymous", anon),
                    ("Swap", 0),
                    ("SwapPss", 0),
                    ("Locked", mm.map_or(0, |m| m.locked() >> 12)),
                ]
                .iter()
                .for_each(|(n, v)| _ = writeln!(s, "{:<15}{:>9} kB", format!("{n}:"), v * 4));
                Ok(())
            }
            "limits" => {
                let _ = writeln!(s, "{:<26}{:<21}{:<21}{:<10}", "Limit", "Soft Limit", "Hard Limit", "Units");
                let names = [
                    ("cpu time", "seconds"),
                    ("file size", "bytes"),
                    ("data size", "bytes"),
                    ("stack size", "bytes"),
                    ("core file size", "bytes"),
                    ("resident set", "bytes"),
                    ("processes", "processes"),
                    ("open files", "files"),
                    ("locked memory", "bytes"),
                    ("address space", "bytes"),
                    ("file locks", "locks"),
                    ("pending signals", "signals"),
                    ("msgqueue size", "bytes"),
                    ("nice priority", ""),
                    ("realtime priority", ""),
                    ("realtime timeout", "us"),
                ];
                let f = |v: u64| if v == u64::MAX { "unlimited".to_string() } else { v.to_string() };
                for ((n, u), r) in names.iter().zip(p.rlimits.iter()) {
                    let _ = writeln!(s, "{:<26}{:<21}{:<21}{:<10}", format!("Max {n}"), f(r.0), f(r.1), u);
                }
                Ok(())
            }
            "mounts" | "mountinfo" => write!(s, "{}", self.m.mounts_text(p, tid, name == "mountinfo")),
            "cgroup" => writeln!(s, "0::/"),
            "uid_map" | "gid_map" => {
                self.idmap_text(self.m.creds_of(p).cred().ns, name == "gid_map", s);
                Ok(())
            }
            "setgroups" => writeln!(
                s,
                "{}",
                if self.m.users.get(self.m.creds_of(p).cred().ns).is_some_and(|n| n.setgroups) { "allow" } else { "deny" }
            ),
            "cpuset" => writeln!(s, "/"),
            "personality" => writeln!(s, "{:08x}", p.persona),
            "timerslack_ns" => writeln!(s, "{}", lead.map_or(0, |t| t.slack.0)),
            // Who made a child is not kept: all belong to the first thread.
            "children" => {
                if p.threads.first() == Some(&tid) {
                    self.m.procs.iter().filter(|(_, q)| q.ppid == p.pid && v(q.pid) != 0).for_each(|(_, q)| _ = write!(s, "{} ", v(q.pid)));
                }
                Ok(())
            }
            // One without a counterpart here is -1, not "nobody" as elsewhere.
            "loginuid" => write!(
                s,
                "{}",
                self.creds()
                    .cred()
                    .map
                    .as_ref()
                    .map_or(Some(p.loginuid), |m| snowglob_fs::IdMap::inside(&m.uid, p.loginuid))
                    .unwrap_or(u32::MAX)
            ),
            "oom_score_adj" => writeln!(s, "{}", p.oom_adj),
            // Of all the memory there is: ours has no swap. Without memory (ended), 0 as on Linux.
            "oom_score" => {
                writeln!(s, "{}", self.m.held_pages(p).map_or(0, |h| crate::kern::oom_score(p.oom_adj, h, self.m.mem_limit as u64)))
            }
            "coredump_filter" => writeln!(s, "{:08x}", p.core_filter),
            "io" => write!(
                s,
                "rchar: {}\nwchar: {}\nsyscr: {}\nsyscw: {}\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: 0\n",
                p.count.io[0], p.count.io[1], p.count.io[2], p.count.io[3]
            ),
            "wchan" => write!(s, "0"),
            _ => writeln!(s, "0"),
        };
    }
    /// The number given out last, as far as the namespace tells.
    fn last_pid(&self) -> u32 {
        let ns = self.proc().ns.pid;
        self.m.pidns.get(ns).filter(|_| ns != 0).map_or(self.m.next_pid, |n| n.next) - 1
    }
    pub fn sys_uname(&mut self, at: u64) -> Res {
        let mut b = [0u8; 390];
        let host = self.hostname();
        for (i, f) in [&b"Linux"[..], &host, b"6.12.0-snowglob", b"#1 SMP snowglob", crate::arch::NAME, b"(none)"].into_iter().enumerate() {
            let n = f.len().min(64);
            b[i * 65..i * 65 + n].copy_from_slice(&f[..n]);
        }
        self.put(at, &b)?;
        Ok(0)
    }
}
