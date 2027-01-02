//! Processes and threads: creation, exit, waiting, identity, limits.
use crate::creds::Creds;
use crate::guest::Memory;
use crate::guest::Reach;
use crate::kern::regs;
use std::sync::Arc;

use snowglob_fs::{cap, Cred, Errno, Kind, ROOT};

use crate::caps::Caps;
use crate::kern::{Machine, Res, DONE, K};
use crate::mount::*;
use crate::nspace::*;
use crate::pipe::Pipe;
use crate::signal::*;
use crate::state::*;
use crate::vfs::*;
use crate::{Io, Pid, Spawn};

const CLONE_VM: u64 = 0x100;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_PIDFD: u64 = 0x1000;
const CLONE_VFORK: u64 = 0x4000;
const CLONE_PARENT: u64 = 0x8000;
const CLONE_THREAD: u64 = 0x10000;
const CLONE_SETTLS: u64 = 0x80000;
const CLONE_PARENT_SETTID: u64 = 0x100000;
const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_CHILD_SETTID: u64 = 0x1000000;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SYSVSEM: u64 = 0x40000;
const CLONE_DETACHED: u64 = 0x40_0000;
const CLONE_CLEAR_SIGHAND: u64 = 1 << 32;
/// Where the addresses of a program end (TASK_SIZE_MAX).
const TASK_SIZE: u64 = 0x7fff_ffff_f000;

impl Machine {
    pub fn spawn_proc(&mut self, s: Spawn) -> Result<Pid, Errno> {
        if self.tasks.len() >= self.max_procs {
            return Err(Errno::EAGAIN);
        }
        let cred = Cred::new(s.uid, s.gid, &s.groups);
        // The root of the first namespace, which may have been changed.
        let me = Me { pid: 0, tid: 0 };
        let top = self.mntns.get(0).map_or(M_ROOT, |n| n.root);
        let root = Loc { m: top, at: self.mounts.get(top).map_or(At::Fs(ROOT), |m| m.root) };
        let cwd = self.find_path(me, &cred, root, root, if s.cwd.is_empty() { b"/" } else { &s.cwd }, true)?;
        if !matches!(cwd.at, At::Fs(i) if self.fs.stat(i)?.kind == Kind::Dir) {
            return Err(Errno::ENOTDIR);
        }
        let prog = s.argv.first().ok_or(Errno::EINVAL)?;
        let (path, ino) = if prog.contains(&b'/') {
            (prog.clone(), self.program(me, &cred, root, cwd, prog)?)
        } else {
            let dirs = s.env.iter().find_map(|e| e.strip_prefix(b"PATH=")).unwrap_or(b"/usr/local/bin:/usr/bin:/bin");
            let mut hit = Err(Errno::ENOENT);
            for d in dirs.split(|&c| c == b':') {
                let p = [if d.is_empty() { b"." } else { d }, b"/", prog].concat();
                if let Ok(i) = self.program(me, &cred, root, cwd, &p) {
                    if self.fs.stat(i.1).is_ok_and(|s| s.kind == Kind::File && s.mode & 0o111 != 0) {
                        hit = Ok((p, i));
                        break;
                    }
                }
            }
            hit?
        };
        let pid = self.new_pid();
        let mut find = |m: &mut Machine, p: &[u8]| m.program(me, &cred, root, cwd, p);
        let img = self.build_image(
            ino,
            &path,
            &s.argv,
            &s.env,
            &cred,
            Caps::new(&cred),
            (s.uid, s.gid),
            (cred.uid, cred.gid),
            false,
            0,
            &mut find,
        )?;
        let pid = pid.ok_or(Errno::EAGAIN)?;
        // Standard streams.
        let mut fds = Vec::new();
        let mut tty = None;
        if s.tty {
            let t = self.ttys.insert(Tty { host: pid, sid: pid, fg: pid, slaves: 1, used: true, ..Tty::new() });
            self.host_ttys.push((pid, t));
            let f = self.new_file(FileKind::Tty(t), O_RDWR, 0)?;
            for _ in 0..3 {
                self.hold_file(f);
                fds.push(Some(Fd { file: f, cloexec: false }));
            }
            self.drop_file(f);
            tty = Some(t);
        } else {
            for (i, io) in [s.stdin, s.stdout, s.stderr].into_iter().enumerate() {
                let f = match io {
                    Io::Null => self.new_file(FileKind::Null, O_RDWR, 0)?,
                    Io::Pipe if i == 0 => {
                        let p = self.pipes.insert(Pipe::open(self.pipe_pages()));
                        self.stdin.push((pid, p));
                        self.new_file(FileKind::Pipe(p, true, false), 0, 0)?
                    }
                    Io::Pipe => self.new_file(FileKind::HostOut(pid, i as u32), O_WRONLY, 0)?,
                };
                fds.push(Some(Fd { file: f, cloexec: false }));
            }
        }
        self.fs.incref(img.exe);
        let fsc = self.new_fsc(FsCtx { users: 1, cwd, root, umask: 0o22 });
        let mm = self.mms.insert(img.mm);
        self.xinos = None;
        self.space_came(mm);
        self.recharge(mm);
        let nofile = 4096;
        let mut rl = vec![(u64::MAX, u64::MAX); 16];
        rl[3] = (8 << 20, u64::MAX);
        rl[4] = (0, u64::MAX);
        rl[6] = (self.max_procs as u64, self.max_procs as u64);
        rl[7] = (nofile, 65536);
        rl[8] = (8 << 20, 8 << 20);
        rl[11] = (1024, 1024);
        rl[12] = (819200, 819200);
        rl[13] = (0, 0);
        rl[14] = (0, 0);
        let at = if let At::Fs(i) = cwd.at { i } else { ROOT };
        let exe_path = self.fs.opened_as(at, &img.path, img.exe).or_else(|| self.fs.path_of(img.exe).ok()).unwrap_or_else(|| path.clone());
        let first = Arc::new(Creds::new(img.who.cred, img.who.caps, (s.uid, s.gid)));
        let started = self.now_at(self.icount);
        self.procs.insert(
            pid,
            Proc {
                pid,
                ppid: 0,
                pgid: pid,
                sid: pid,
                mm,
                threads: vec![pid],
                ns: Spaces::default(),
                persona: 0,
                left: None,
                dumpable: true,
                actions: Arc::new(vec![SigAction::default(); 65]),
                pending: Default::default(),
                rlimits: Arc::new(rl),
                exe: img.exe,
                exe_m: img.exe_m,
                exe_path: exe_path.into(),
                cmdline: img.cmdline.into(),
                environ: img.environ.into(),
                auxv: img.auxv.into(),
                itimer: Default::default(),
                cpu_timers: Default::default(),
                nice: 0,
                sem_undo: vec![],
                timers: Vec::new(),
                stopped: false,
                report: 0,
                exit: None,
                exit_sig: SIGCHLD,
                pdeathsig: 0,
                spawned: true,
                tty,
                did_exec: true,
                oom_adj: 0,
                oom_adj_min: 0,
                core_filter: 0x33,
                loginuid: u32::MAX,
                subreaper: false,
                started,
                cpu: 0,
                child_cpu: 0,
                count: Default::default(),
                child_count: Default::default(),
            },
        );
        self.count_tables();
        let fdt = self.fdts.insert(FdTable { users: 1, fds, fd_hint: 3 });
        let mut regs = snowglob_flurry::RegsPlace::default();
        crate::arch::start(&mut regs, img.pc, img.sp);
        self.tasks.insert(pid, Task::new(pid, pid, regs, Machine::comm(&path), first, fdt, fsc));
        self.line_up(pid, crate::queue::Why::New);
        Ok(pid)
    }
}
impl Task {
    fn new(tid: u32, pid: u32, regs: snowglob_flurry::RegsPlace, name: [u8; 16], creds: Arc<Creds>, fdt: u32, fsc: u32) -> Task {
        Task {
            creds,
            nice: 0,
            tid,
            pid,
            fdt,
            fsc,
            lock_on: 0,
            regs,
            run: Run::Ready,
            mask: 0,
            saved_mask: None,
            pending: Default::default(),
            altstack: (0, 0, 2),
            clear_tid: 0,
            robust: 0,
            name,
            in_sys: false,
            tried: false,
            until: None,
            done: 0,
            held: Vec::new(),
            sending: None,
            mmsg: 0,
            vfork: 0,
            check: false,
            trace: Default::default(),
            fault: [0; 3],
            affinity: 0,
            policy: 0,
            ioprio: 0,
            slack: (50_000, 50_000),
            cpu: 0,
            count: Default::default(),
            filters: Default::default(),
            strict: false,
        }
    }
}

const WNOHANG: u64 = 1;
const WUNTRACED: u64 = 2;
const WEXITED: u64 = 4;
const WCONTINUED: u64 = 8;
const WNOWAIT: u64 = 0x100_0000;
const WNOTHREAD: u64 = 0x2000_0000;
const WALL: u64 = 0x4000_0000;
const WCLONE: u64 = 0x8000_0000;
/// Which children a wait is for, by the numbers of the kernel.
#[derive(Clone, Copy)]
enum Who {
    Any,
    Pid(u32),
    Group(u32),
}
/// Effective ids, filesystem ids, permitted capabilities.
pub(crate) type Before = ((u32, u32), (u32, u32), u64);
impl Proc {
    /// Drop the parent-death signal and lower dumpability if a credential change could have raised privilege:
    /// a change of the effective or the filesystem uid or gid, or a gain of a permitted capability. Linux
    /// does this in `commit_creds`, for the same reason: otherwise a program could arm PR_SET_PDEATHSIG, step
    /// up (a set-uid exec, a regain of ids), and have the more-privileged self be sent, when its parent dies, a
    /// signal the earlier unprivileged context chose and could not have delivered with kill(2) -- the same
    /// class as a child picking its parent's exit signal. `capset` cannot raise `permitted`, so it never fires
    /// this, matching Linux. `was` is read just before the change, via `before_cred`.
    pub(crate) fn raised_from(&mut self, was: Before, now: Before) {
        if (now.0, now.1) != (was.0, was.1) || now.2 & !was.2 != 0 {
            (self.dumpable, self.pdeathsig) = (false, 0);
        }
    }
}
impl Creds {
    /// The three facts `raised_from` compares, read before and after a change.
    pub(crate) fn facts(&self) -> Before {
        let eff = (self.cred().uid, self.cred().gid);
        (eff, self.fs(), self.caps().permitted)
    }
}

impl K<'_> {
    pub fn sys_clone(&mut self, flags: u64, stack: u64, ptid: u64, tls: u64, ctid: u64) -> Res {
        // clone takes one pointer for both CLONE_PARENT_SETTID and CLONE_PIDFD.
        // It has 32 bits of flags; Linux doesn't look at the rest, which mean something to clone3 only.
        self.sys_clone_common(flags & 0xffff_ffff, stack, ptid, tls, ctid, ptid)
    }
    /// clone3: the arguments in a struct, as Linux gives them. Whose pid, uid and gid the call takes
    /// and returns are the caller's own, as for clone: the child is numbered in the caller's pid
    /// namespace (or a new one, with CLONE_NEWPID), with the caller's user and group (or mapped by a
    /// new user namespace, with CLONE_NEWUSER), and with the caller's rights. `set_tid` is refused
    /// with EINVAL, as Linux refuses what it does not support; `cgroup` counts only with
    /// CLONE_INTO_CGROUP, which is not supported here.
    pub fn sys_clone3(&mut self, uargs: u64, size: u64) -> Res {
        // struct clone_args: 64 bytes to tls, 80 with set_tid, 88 with cgroup.
        const VER0: u64 = 64;
        const VER2: u64 = 88;
        // The second pass of a vfork parent (`sys_clone_common`): the child, which shares the memory, may have written over the
        // arguments or unmapped them. They were read and judged before it was made.
        if self.task().vfork != 0 {
            return self.sys_clone_common(0, 0, 0, 0, 0, 0);
        }
        if size < VER0 {
            return Err(Errno::EINVAL);
        }
        if size > 4096 {
            return Err(Errno::E2BIG);
        }
        let mut buf = [0u8; 88];
        let known = size.min(VER2) as usize;
        self.get(uargs, &mut buf[..known])?;
        // What lies beyond the newest field must be zero; Linux answers E2BIG for a non-zero byte.
        if size > VER2 {
            let mut rest = vec![0u8; (size - VER2) as usize];
            self.get(uargs + VER2, &mut rest)?;
            if rest.iter().any(|&b| b != 0) {
                return Err(Errno::E2BIG);
            }
        }
        let field = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
        let (flags, pidfd, child_tid, parent_tid) = (field(0), field(8), field(16), field(24));
        let (exit_signal, stack, stack_size, tls) = (field(32), field(40), field(48), field(56));
        // What the caller did not give is zero in `buf`; a field given in part counts, as on Linux.
        let (set_tid, set_tid_size) = (field(64), field(72));
        // CLONE_INTO_CGROUP and flags that Linux doesn't know, and the old CLONE_DETACHED, which only clone ignores.
        if flags & !(0xffff_ffff | CLONE_CLEAR_SIGHAND) != 0 || flags & CLONE_DETACHED != 0 {
            return Err(Errno::EINVAL);
        }
        if flags & CLONE_CLEAR_SIGHAND != 0 && flags & CLONE_SIGHAND != 0 {
            return Err(Errno::EINVAL);
        }
        // The low byte of flags is not the signal here; exit_signal is. Linux refuses both a non-zero
        // low byte and CLONE_PARENT with a signal of its own: the child would take the maker's.
        if flags & 0xff != 0 || exit_signal > 64 || flags & (CLONE_PARENT | CLONE_THREAD) != 0 && exit_signal != 0 {
            return Err(Errno::EINVAL);
        }
        // The stack is the lowest byte and its size; clone takes the top. One without the other is wrong.
        if (stack == 0) != (stack_size == 0) || stack.checked_add(stack_size).is_none_or(|top| top > TASK_SIZE) {
            return Err(Errno::EINVAL);
        }
        if set_tid_size > 0 || set_tid != 0 {
            return Err(Errno::EINVAL);
        }
        let clone_flags = flags | exit_signal;
        let clone_stack = if stack == 0 { 0 } else { stack + stack_size };
        self.sys_clone_common(clone_flags, clone_stack, parent_tid, tls, child_tid, pidfd)
    }
    fn sys_clone_common(&mut self, flags: u64, stack: u64, ptid: u64, tls: u64, ctid: u64, pidfd: u64) -> Res {
        if self.task().vfork != 0 {
            // Second pass of a vfork parent: wait until the child is gone or has new memory.
            let c = self.task().vfork;
            let mm = self.proc().mm;
            // A process child is in `procs`, its number also its main thread's in `tasks`: only `procs` may be asked, with the
            // memory check that refuses a reused number. A thread child is in `tasks` alone, `procs` having no entry for it.
            let still_waiting = match self.m.procs.get(c) {
                Some(p) => p.exit.is_none() && p.mm == mm,
                None => self.m.tasks.get(c).is_some(),
            };
            if still_waiting {
                return Err(self.block_on(Chan::Vfork(c)));
            }
            let t = self.task_mut();
            t.vfork = 0;
            t.check = true;
            if t.trace.by != 0 && t.trace.opts & 1 << crate::ptrace::VFORK_DONE != 0 {
                let seen = self.for_tracer(c);
                self.task_mut().trace.due = (crate::ptrace::VFORK_DONE, seen);
            }
            return Ok(self.vp(c) as u64);
        }
        let r = self.clone_inner(flags, stack, ptid, tls, ctid, pidfd);
        // Nobody uses what was made for a child that is not to be.
        if flags & NAMESPACES != 0 && r.is_err_and(|e| e != DONE && e != crate::kern::BLOCK) {
            self.m.sweep();
        }
        r
    }
    fn clone_inner(&mut self, flags: u64, stack: u64, ptid: u64, tls: u64, ctid: u64, pidfd: u64) -> Res {
        let thread = flags & CLONE_THREAD != 0;
        if (thread && flags & CLONE_SIGHAND == 0) || (flags & CLONE_SIGHAND != 0 && flags & CLONE_VM == 0) {
            return Err(Errno::EINVAL);
        }
        // One place can't take both numbers; clone has only one for the two. CLONE_DETACHED is kept free beside a pidfd.
        if flags & CLONE_PIDFD != 0 && (flags & CLONE_DETACHED != 0 || flags & CLONE_PARENT_SETTID != 0 && pidfd == ptid) {
            return Err(Errno::EINVAL);
        }
        // A pidfd stands for a process here, not for one of its threads (Linux before 6.9 refuses this too).
        if thread && flags & CLONE_PIDFD != 0 {
            return Err(Errno::EINVAL);
        }
        let new = flags & NAMESPACES;
        let own = self.proc().ns;
        // Namespaces belong to processes here, so a thread cannot have its own. No time namespaces.
        if (thread && (new != 0 || own.pid != own.pid_kids))
            || flags & 0x80 != 0
            || (flags & CLONE_FS != 0 && new & (CLONE_NEWNS | CLONE_NEWUSER) != 0)
            || (flags & CLONE_SYSVSEM != 0 && new & CLONE_NEWIPC != 0)
            // As on Linux, process 1 of a nested pid namespace cannot make its brother. Linux refuses this to the machine's own
            // process 1 too; we don't (docs/KNOWN_ISSUES.md): its brother has no parent and is reaped as it ends.
            || (flags & CLONE_PARENT != 0 && self.m.is_ns_init(self.proc()))
        {
            return Err(Errno::EINVAL);
        }
        if self.m.pidns.get(own.pid_kids).is_none_or(|n| n.dead) {
            return Err(Errno::ENOMEM);
        }
        if self.m.tasks.len().max(self.m.procs.len()) + self.m.gone.len() >= self.m.max_procs {
            return Err(Errno::EAGAIN);
        }
        let (uid, mut max) = (self.creds().ruid(), self.proc().rlimits.get(6).map_or(u64::MAX, |r| r.0));
        // The control of a test (PK_NPROC=1): the limit is answered and kept, but not applied.
        if snowglob_flurry::mem::switch("PK_NPROC").is_ok() {
            max = u64::MAX;
        }
        // The machine's user 0 has no limit, with rights or without. Who is root only in a namespace of its own stays under its user's.
        if uid != 0 && !self.capable_in(0, cap::SYS_RESOURCE) && !self.capable_in(0, cap::SYS_ADMIN) && max < self.m.max_procs as u64 {
            // By each thread's own real id.
            let n = self.m.tasks.iter().filter(|t| t.1.creds.ruid() == uid).count();
            if n as u64 >= max {
                return Err(Errno::EAGAIN);
            }
        }
        #[cfg(feature = "native")]
        if flags & CLONE_SETTLS != 0 && tls >= crate::arch::BASE_END {
            return Err(Errno::EPERM);
        }
        // A new process gets a table of its own; a large one has to fit into the machine.
        if flags & CLONE_FILES == 0 && self.fdt().fds.len() > crate::kern::FREE_FDS {
            self.m.room_for(crate::kern::table_bytes(self.fdt().used()))?;
        }
        let (pid, cur) = (self.pid(), self.m.cur);
        let (creds, ns) = self.new_spaces(flags)?;
        let tid = self.m.new_pid().ok_or(Errno::EAGAIN)?;
        let mut regs = regs!(self).clone();
        regs.x[snowglob_flurry::RET] = 0;
        if stack != 0 {
            regs.x[2] = stack;
        }
        if flags & CLONE_SETTLS != 0 {
            regs.x[4] = tls;
        }
        // Descriptors: shared with CLONE_FILES, else a copy, made before a pidfd is given out: the child does not have that one.
        let table = self.task().fdt;
        let copy = (flags & CLONE_FILES == 0).then(|| self.m.copy_fdt(table));
        let me = self.task();
        // The table and the fs context are set below, once what can fail has passed.
        let mut t = Task::new(tid, if thread { pid } else { tid }, regs, me.name, creds, table, me.fsc);
        t.mask = me.saved_mask.unwrap_or(me.mask);
        (t.filters, t.strict) = (me.filters.clone(), me.strict);
        (t.affinity, t.policy, t.ioprio, t.slack) = (me.affinity, me.policy, me.ioprio, (me.slack.0, me.slack.0));
        t.nice = me.nice;
        if !(flags & CLONE_VM != 0 && flags & CLONE_VFORK == 0) {
            t.altstack = me.altstack;
        }
        if flags & CLONE_CHILD_CLEARTID != 0 {
            t.clear_tid = ctid;
        }
        if thread {
            self.m.number(own.pid, tid)?;
            if flags & CLONE_FS != 0 {
                if let Some(f) = self.m.fscs.get_mut(t.fsc) {
                    f.users += 1;
                }
            } else {
                let f = self.fsc().clone();
                t.fsc = self.m.new_fsc(f);
            }
            t.fdt = self.m.child_fdt(table, copy);
            let seen = self.vp(tid);
            if flags & CLONE_PARENT_SETTID != 0 {
                let _ = self.put_u32(ptid, seen);
            }
            if flags & CLONE_CHILD_SETTID != 0 {
                let _ = self.put_u32(ctid, seen);
            }
            self.proc_mut().threads.push(tid);
            self.trace_child(&mut t, flags);
            self.m.tasks.insert(tid, t);
            self.m.line_up(tid, crate::queue::Why::New);
            if flags & CLONE_VFORK != 0 {
                debug_assert_eq!(cur, self.m.cur);
                self.task_mut().vfork = tid;
                return Err(self.block_on(Chan::Vfork(tid)));
            }
            return Ok(seen as u64);
        }
        let mm = if flags & CLONE_VM != 0 {
            self.mm().users += 1;
            self.proc().mm
        } else {
            let id = self.proc().mm;
            let own = self.m.mms.get(id).map_or(0, |m| m.cost());
            if own > self.m.free_frames() {
                return Err(Errno::ENOMEM);
            }
            let c = self.cpu.fork(self.m, id)?;
            let c = self.m.mms.insert(c);
            self.m.space_came(c);
            self.m.recharge(c);
            c
        };
        let mut made = Ok(());
        if flags & CLONE_PIDFD != 0 {
            made = self.new_fd(FileKind::Pidfd(tid), O_RDWR, 0, true).and_then(|fd| {
                self.put_u32(pidfd, fd as u32).inspect_err(|_| {
                    let _ = self.sys_close(fd);
                })
            });
            // The control of a test (PK_CLONEPIDFD=1): a pidfd that couldn't be given is taken for done, and the child runs, as K6
            // of the first outside review found it.
            if made.is_err() && snowglob_flurry::mem::switch("PK_CLONEPIDFD").is_ok() {
                made = Ok(());
            }
            if made.is_err() {
                self.m.close_unborn(ns.pid_kids);
            }
        }
        // Last of all that can fail: the first number in a namespace names its process 1, and that must come to be.
        if let Err(e) = made.and_then(|_| self.m.number(ns.pid_kids, tid)) {
            self.m.drop_mm(mm);
            return Err(e);
        }
        // The number that the child gets here; its own, if it is in a new namespace, is another one.
        let (seen, inner) = (self.vp(tid), self.m.vpid(ns.pid_kids, tid));
        if flags & CLONE_PARENT_SETTID != 0 {
            // As on Linux the child is there, whether we can tell or not.
            let _ = self.put_u32(ptid, seen);
        }
        let now = self.now();
        let p = self.proc();
        let mut c = Proc {
            pid: tid,
            ppid: if flags & CLONE_PARENT != 0 { p.ppid } else { pid },
            mm,
            threads: vec![tid],
            pending: Default::default(),
            itimer: Default::default(),
            cpu_timers: Default::default(),
            sem_undo: vec![],
            timers: Vec::new(),
            stopped: false,
            report: 0,
            // The parent of the caller did not ask for a signal, and may have more rights: it gets the one it gets for the caller.
            exit_sig: if flags & CLONE_PARENT != 0 { p.exit_sig & 0xff } else { (flags & 0xff) as i32 },
            pdeathsig: 0,
            spawned: false,
            did_exec: false,
            subreaper: false,
            started: now,
            cpu: 0,
            child_cpu: 0,
            count: Default::default(),
            child_count: Default::default(),
            left: None,
            ns: Spaces { pid: ns.pid_kids, ..ns },
            ..p.clone()
        };
        if flags & CLONE_CLEAR_SIGHAND != 0 {
            for a in std::sync::Arc::make_mut(&mut c.actions) {
                *a = SigAction { handler: if a.handler == SIG_IGN { SIG_IGN } else { 0 }, ..Default::default() };
            }
        }
        if c.exit_sig > 64 {
            c.exit_sig = 0;
        }
        let exe = c.exe;
        if flags & CLONE_FS != 0 {
            if let Some(f) = self.m.fscs.get_mut(t.fsc) {
                f.users += 1;
            }
        } else {
            let f = self.fsc().clone();
            t.fsc = self.m.new_fsc(f);
            if ns.mnt != own.mnt {
                self.m.move_fsc(t.fsc, own.mnt, ns.mnt);
            }
        }
        t.fdt = self.m.child_fdt(table, copy);
        if exe != 0 {
            self.m.fs.incref(exe);
        }
        self.m.procs.insert(tid, c);
        self.trace_child(&mut t, flags);
        self.m.tasks.insert(tid, t);
        self.m.line_up(tid, crate::queue::Why::New);
        if flags & CLONE_CHILD_SETTID != 0 {
            if flags & CLONE_VM != 0 {
                let _ = self.put_u32(ctid, inner);
            } else {
                let _ = self.m.mm_write(mm, ctid, &inner.to_le_bytes());
            }
        }
        if flags & CLONE_VFORK != 0 {
            debug_assert_eq!(cur, self.m.cur);
            self.task_mut().vfork = tid;
            return Err(self.block_on(Chan::Vfork(tid)));
        }
        Ok(seen as u64)
    }
    pub fn sys_exit(&mut self, code: u64, group: bool) -> Res {
        let st = ((code & 0xff) << 8) as i32;
        self.task_mut().in_sys = true;
        if self.last_look(st) {
            return Err(DONE);
        }
        if group {
            let pid = self.pid();
            self.connects_end();
            self.m.exit_group(pid, st);
        } else {
            let cur = self.m.cur;
            self.m.exit_task(cur, st);
        }
        Err(DONE)
    }
    pub fn sys_wait4(&mut self, which: i32, status: u64, opts: u64, ru: u64) -> Res {
        if opts & 0xffff_ffff & !(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE) != 0 {
            return Err(Errno::EINVAL);
        }
        if which == i32::MIN {
            return Err(Errno::ESRCH);
        }
        let rp = |v: u32| self.rp(v).map_err(|_| Errno::ECHILD);
        let who = match which {
            -1 => Who::Any,
            0 => Who::Group(self.proc().pgid),
            w if w > 0 => Who::Pid(rp(w as u32)?),
            w => Who::Group(rp(w.unsigned_abs())?),
        };
        self.sys_wait(who, status, opts, ru, None)
    }
    fn sys_wait(&mut self, which: Who, status: u64, opts: u64, ru: u64, info: Option<u64>) -> Res {
        let opts = opts & 0xffff_ffff;
        let me = self.pid();
        let opts = if info.is_none() { opts | WEXITED } else { opts };
        let hit = |p: &Proc| match which {
            Who::Any => true,
            Who::Pid(i) => p.pid == i,
            Who::Group(i) => p.pgid == i,
        };
        let kind = |p: &Proc| opts & WALL != 0 || (p.exit_sig != SIGCHLD) == (opts & WCLONE != 0);
        let (mut any, stopped) = self.traced_child(opts & WNOTHREAD != 0, opts & WEXITED != 0, |tid, p| match which {
            Who::Any => true,
            Who::Pid(i) => tid == i,
            Who::Group(_) => p.is_some_and(&hit),
        });
        if let Some((tid, st, uid, cpu, end)) = stopped {
            if status != 0 {
                self.put_u32(status, st as u32)?;
            }
            if let Some(i) = info {
                let (code, val) = if end { crate::ptrace::ended(st) } else { (crate::ptrace::CLD_TRAPPED, st >> 8) };
                self.put_waited(i, [SIGCHLD, 0, code, self.vp(tid) as i32, self.vuid(uid) as i32, val])?;
            }
            if ru != 0 {
                let count = self.m.tasks.get(tid).and_then(|t| self.m.procs.get(t.pid)).map_or(Count::default(), |p| p.count);
                self.put_rusage(ru, cpu, &count)?;
            }
            let seen = self.vp(tid);
            if end && opts & WNOWAIT == 0 {
                self.m.gone.retain(|g| g.tid != tid);
            } else if let Some(t) = self.m.tasks.get_mut(tid).filter(|_| opts & WNOWAIT == 0) {
                t.trace.told = true;
            }
            return Ok(if info.is_some() { 0 } else { seen as u64 });
        }
        let mut found = None;
        for (pid, p) in self.m.procs.iter().filter(|(_, p)| p.ppid == me && hit(p) && kind(p)) {
            // One that has ended has nothing more to tell than that.
            any |= p.exit.is_none();
            if let Some(st) = p.exit.filter(|_| opts & WEXITED != 0) {
                let mut count = p.count;
                count.add(&p.child_count);
                found = Some((pid, st, self.m.creds_of(p).ruid(), p.cpu + p.child_cpu, true, count));
            } else if p.report > 0 && opts & WUNTRACED != 0 {
                found = Some((pid, p.report << 8 | 0x7f, self.m.creds_of(p).ruid(), p.cpu, false, p.count));
            } else if p.report < 0 && opts & WCONTINUED != 0 {
                found = Some((pid, 0xffff, self.m.creds_of(p).ruid(), p.cpu, false, p.count));
            }
            if found.is_some() {
                break;
            }
        }
        let Some((pid, st, uid, cpu, dead, count)) = found else {
            if !any {
                return Err(Errno::ECHILD);
            }
            if opts & WNOHANG != 0 {
                if let Some(i) = info {
                    self.put_waited(i, [0; 6])?;
                }
                return Ok(0);
            }
            return Err(self.block_on(Chan::Child(me)));
        };
        match info {
            None => {
                if status != 0 {
                    self.put_u32(status, st as u32)?;
                }
            }
            Some(i) => {
                let (code, val) = match st {
                    0xffff => (CLD_CONTINUED, SIGCONT),
                    s if s & 0xff == 0x7f => (CLD_STOPPED, s >> 8),
                    s => crate::ptrace::ended(s),
                };
                self.put_waited(i, [SIGCHLD, 0, code, self.vp(pid) as i32, self.vuid(uid) as i32, val])?;
            }
        }
        if ru != 0 {
            self.put_rusage(ru, cpu, &count)?;
        }
        let seen = self.vp(pid);
        if opts & WNOWAIT == 0 {
            if dead {
                self.m.reap_proc(pid);
            } else if let Some(p) = self.m.procs.get_mut(pid) {
                p.report = 0;
            }
        }
        Ok(seen as u64)
    }
    /// What waitid tells: signal, errno, code, pid, uid and status. The rest of a siginfo_t is left alone, as by Linux.
    fn put_waited(&mut self, at: u64, v: [i32; 6]) -> Result<(), Errno> {
        if at == 0 {
            return Ok(());
        }
        for (i, v) in v.into_iter().enumerate() {
            self.put_u32(at.wrapping_add([0, 4, 8, 16, 20, 24][i]), v as u32)?;
        }
        Ok(())
    }
    pub fn sys_waitid(&mut self, ty: u64, id: u64, info: u64, opts: u64, ru: u64) -> Res {
        let r = self.waitid(ty, id, info, opts, ru);
        // A call that fails clears it too.
        if r.is_err_and(|e| e.0 < crate::kern::BLOCK.0) {
            self.put_waited(info, [0; 6])?;
        }
        r
    }
    fn waitid(&mut self, ty: u64, id: u64, info: u64, opts: u64, ru: u64) -> Res {
        let opts = opts & 0xffff_ffff;
        if opts & !(WNOHANG | WUNTRACED | WCONTINUED | WNOTHREAD | WALL | WCLONE | WEXITED | WNOWAIT) != 0
            || opts & (WUNTRACED | WEXITED | WCONTINUED) == 0
        {
            return Err(Errno::EINVAL);
        }
        let rp = |v: u64| self.rp(v as u32).map_err(|_| Errno::ECHILD);
        let which = match ty as u32 {
            0 => Who::Any,
            1 if id as i32 > 0 => Who::Pid(rp(id)?),
            2 if id as i32 == 0 => Who::Group(self.proc().pgid),
            2 if id as i32 > 0 => Who::Group(rp(id)?),
            3 if id as i32 >= 0 => match self.file(id)?.1.kind {
                FileKind::Pidfd(p) => Who::Pid(p),
                _ => return Err(Errno::EBADF),
            },
            _ => return Err(Errno::EINVAL),
        };
        // A descriptor opened with PIDFD_NONBLOCK does not wait.
        let nb = ty == 3 && self.file(id)?.1.flags & O_NONBLOCK != 0;
        if nb && opts & WNOHANG == 0 {
            return match self.sys_wait(which, 0, opts | WNOHANG, ru, Some(info))? {
                0 => Err(Errno::EAGAIN),
                _ => Ok(0),
            };
        }
        self.sys_wait(which, 0, opts, ru, Some(info)).map(|_| 0)
    }
    pub fn put_rusage(&mut self, at: u64, cpu: u64, c: &Count) -> Result<(), Errno> {
        let mut b = [0u8; 144];
        b[..8].copy_from_slice(&(cpu / 1_000_000_000).to_le_bytes());
        b[8..16].copy_from_slice(&(cpu % 1_000_000_000 / 1000).to_le_bytes());
        for (o, v) in [(32, c.peak * 4), (64, c.faults), (128, c.waits), (136, c.turns)] {
            b[o..o + 8].copy_from_slice(&v.to_le_bytes());
        }
        self.put(at, &b)
    }
    pub fn sys_getrusage(&mut self, who: i32, at: u64) -> Res {
        let cpu = match who {
            0 => self.cpu_time(),
            1 => self.thread_time(self.m.cur),
            -1 => self.proc().child_cpu,
            _ => return Err(Errno::EINVAL),
        };
        let p = self.proc();
        let mut c = if who == -1 { p.child_count } else { p.count };
        if who != -1 {
            c.peak = c.peak.max(self.m.mms.get(p.mm).map_or(0, |m| m.most() as u64));
        }
        if who == 1 {
            // Faults are counted for all threads together.
            (c.waits, c.turns) = (self.task().count.waits, self.task().count.turns);
        }
        self.put_rusage(at, cpu, &c)?;
        Ok(0)
    }
    /// CPU time of the current process including the running slice.
    pub fn cpu_time(&self) -> u64 {
        self.cpu_time_of(self.pid())
    }
    /// Slices that run now count on every CPU.
    pub fn cpu_time_of(&self, pid: u32) -> u64 {
        let now = self.cpu.icount;
        let own = |t: u32| self.m.tasks.get(t).is_some_and(|t| t.pid == pid);
        let mut n = self.m.procs.get(pid).map_or(0, |p| p.cpu);
        if own(self.m.cur) {
            n += now.saturating_sub(self.m.slice_start);
        }
        for (t, since) in self.m.on.iter().filter(|o| o.0 != 0 && o.0 != self.m.cur) {
            if own(*t) {
                n += now.saturating_sub(*since);
            }
        }
        n
    }
    pub fn thread_time(&self, tid: u32) -> u64 {
        let since = if tid == self.m.cur { Some(self.m.slice_start) } else { self.m.on.iter().find(|o| o.0 == tid).map(|o| o.1) };
        self.m.tasks.get(tid).map_or(0, |t| t.cpu) + since.map_or(0, |s| self.cpu.icount.saturating_sub(s))
    }

    pub fn all_cpus() -> u64 {
        u64::MAX >> (64 - crate::ncpu())
    }
    /// The thread of a number as the caller sees it, 0 for itself.
    fn some_task(&mut self, tid: u64) -> Result<&mut Task, Errno> {
        if (tid as i32) < 0 {
            return Err(Errno::EINVAL);
        }
        let tid = self.thread(tid)?;
        self.m.tasks.get_mut(tid).ok_or(Errno::ESRCH)
    }
    /// A process that nobody has waited for yet: Linux still tells how it was scheduled. The number is as the caller sees it.
    fn ended(&self, pid: u64) -> bool {
        self.rp(pid as u32).is_ok_and(|p| self.m.procs.get(p).is_some_and(|p| p.exit.is_some()) && self.m.tasks.get(p).is_none())
    }
    fn may_schedule(&mut self, tid: u64) -> Result<(), Errno> {
        let tid = self.some_task(tid).map_err(|_| Errno::ESRCH)?.tid;
        let (me, p) = (self.creds().cred().uid, self.m.creds_for(tid).ok_or(Errno::ESRCH)?);
        if me != p.cred().uid && me != p.ruid() && !self.capable_in(p.cred().ns, cap::SYS_NICE) {
            Err(Errno::EPERM)
        } else {
            self.no_more_rights(tid)
        }
    }
    /// How others are scheduled is not for whoever has fewer rights than they, even as the same user.
    fn no_more_rights(&self, tid: u32) -> Result<(), Errno> {
        let p = self.m.creds_for(tid).ok_or(Errno::ESRCH)?;
        if p.caps().permitted & !self.creds().caps().permitted != 0 {
            self.need_in(p.cred().ns, cap::SYS_NICE)
        } else {
            Ok(())
        }
    }
    pub fn sys_affinity(&mut self, set: bool, tid: u64, len: u64, at: u64) -> Res {
        if !set {
            if len < 8 || len & 7 != 0 {
                return Err(Errno::EINVAL);
            }
            let a = if self.ended(tid) { 0 } else { self.some_task(tid).map_err(|_| Errno::ESRCH)?.affinity };
            self.put_u64(at, if a == 0 { Self::all_cpus() } else { a })?;
            return Ok(8);
        }
        let mut b = [0; 8];
        self.get(at, &mut b[..len.min(8) as usize])?;
        self.may_schedule(tid)?;
        let a = u64::from_le_bytes(b) & Self::all_cpus();
        if a == 0 {
            return Err(Errno::EINVAL);
        }
        self.some_task(tid)?.affinity = if a == Self::all_cpus() { 0 } else { a };
        self.m.pinned |= a != Self::all_cpus();
        // Whoever runs on a CPU it lost leaves at its next stop.
        self.m.attn = true;
        Ok(0)
    }
    /// Policies without effect here are refused, not accepted: real-time ones need a privilege that containers lack.
    pub fn sys_setscheduler(&mut self, tid: u64, policy: Option<u32>, param: u64) -> Res {
        if param == 0 {
            return Err(Errno::EINVAL);
        }
        if (tid as i32) < 0 {
            return Err(Errno::EINVAL);
        }
        let prio = self.get_u32(param)? as i32;
        let policy = policy.unwrap_or(self.some_task(tid)?.policy);
        match policy & !0x4000_0000 {
            1 | 2 if !(1..=99).contains(&prio) => return Err(Errno::EINVAL),
            1 | 2 => return self.may_schedule(tid).and(Err(Errno::EPERM)),
            0 | 3 | 5 if prio == 0 => {}
            _ => return Err(Errno::EINVAL),
        }
        self.may_schedule(tid)?;
        self.some_task(tid)?.policy = policy;
        Ok(0)
    }
    pub fn sys_getscheduler(&mut self, tid: u64, param: Option<u64>) -> Res {
        if (tid as i32) < 0 || param == Some(0) {
            return Err(Errno::EINVAL);
        }
        let p = if self.ended(tid) { 0 } else { self.some_task(tid)?.policy };
        match param {
            Some(at) => self.put_u32(at, 0).map(|_| 0),
            None => Ok(p as u64),
        }
    }

    pub fn sys_priority(&mut self, set: bool, which: u64, who: u64, to: u64) -> Res {
        // The threads that are meant; of a process that ended and that nobody has waited for, its number.
        let ids: Vec<u32> = match (which, who as u32) {
            (0, 0) => vec![self.m.cur],
            (0, p) if self.ended(p as u64) => vec![self.rp(p)?],
            (0, p) => vec![self.m.tasks.get(self.rp(p)?).map(|t| t.tid).ok_or(Errno::ESRCH)?],
            (1 | 2, who) => {
                let of = match (which, who) {
                    (1, 0) => self.proc().pgid,
                    (1, _) => self.rp(who)?,
                    (_, 0) => self.creds().ruid(),
                    _ => self.ruid(who).map_err(|_| Errno::ESRCH)?,
                };
                // Of a user's threads only those that can be seen from here.
                let mut ids = Vec::new();
                for (pid, p) in self.m.procs.iter() {
                    if which == 1 && p.pgid != of || which == 2 && self.vp(p.pid) == 0 {
                        continue;
                    }
                    let gone = [pid];
                    let threads = if p.exit.is_some() { &gone[..] } else { &p.threads[..] };
                    ids.extend(threads.iter().filter(|&&t| which == 1 || self.m.creds_for(t).is_some_and(|c| c.ruid() == of)));
                }
                ids
            }
            _ => return Err(Errno::EINVAL),
        };
        if !set {
            let lowest = ids.iter().filter_map(|&i| self.m.nice_of(i)).min();
            return lowest.map(|n| (20 - n) as u64).ok_or(Errno::ESRCH);
        }
        let mut r = Err(Errno::ESRCH);
        for id in ids {
            r = match (r, self.set_nice(id, to)) {
                (Err(Errno::EPERM | Errno::EACCES), Ok(_)) => r,
                (_, x) => x,
            };
        }
        r
    }
    /// Of one thread, or of a process that ended, by its real number.
    fn set_nice(&mut self, id: u32, to: u64) -> Res {
        let c = self.creds().cred().clone();
        let theirs = self.m.creds_for(id).ok_or(Errno::ESRCH)?.clone();
        let any = self.capable_in(theirs.cred().ns, cap::SYS_NICE);
        let rights = self.no_more_rights(id);
        let now = self.m.nice_of(id).ok_or(Errno::ESRCH)?;
        let to = (to as i32).clamp(-20, 19);
        if !any && c.uid != theirs.cred().uid && c.uid != theirs.ruid() {
            return Err(Errno::EPERM);
        }
        // Lower only with the right, or as far as the target's RLIMIT_NICE says: 20 - nice at most (Linux's can_nice).
        let pid = self.m.tasks.get(id).map_or(id, |t| t.pid);
        let mut limit = self.m.procs.get(pid).and_then(|p| p.rlimits.get(13).map(|r| r.0)).unwrap_or(0);
        // The control of a test (PK_NICEIGNORED=1): the limit is accepted and then ignored, as before.
        if snowglob_flurry::mem::switch("PK_NICEIGNORED").is_ok() {
            limit = 0;
        }
        if !c.has_all(cap::SYS_NICE) && to < now && (20 - to) as u64 > limit {
            return Err(Errno::EACCES);
        }
        rights?;
        if let Some(t) = self.m.tasks.get_mut(id) {
            t.nice = to;
        } else if let Some(p) = self.m.procs.get_mut(id) {
            p.nice = to;
        }
        Ok(0)
    }
    // ---- identity ----
    pub fn sys_setpgid(&mut self, pid: u64, pgid: u64) -> Res {
        let me = self.pid();
        // No group means the process's own, which has to be a possible number as well.
        if (if pgid as u32 == 0 { pid } else { pgid }) as i32 <= -1 {
            return Err(Errno::EINVAL);
        }
        let pid = if pid as u32 == 0 { me } else { self.rp(pid as u32)? };
        let pgid = if pgid as u32 == 0 { pid } else { self.rp(pgid as u32).map_err(|_| Errno::EPERM)? };
        if self.m.tasks.get(pid).is_some_and(|t| t.pid != pid && (t.pid == me || self.m.procs.get(t.pid).is_some_and(|p| p.ppid == me))) {
            return Err(Errno::EINVAL);
        }
        let (my_sid, p) = (self.proc().sid, self.m.procs.get(pid).ok_or(Errno::ESRCH)?);
        if pid != me && p.ppid != me {
            return Err(Errno::ESRCH);
        }
        if p.sid == pid || p.sid != my_sid {
            return Err(Errno::EPERM);
        }
        if pid != me && p.did_exec {
            return Err(Errno::EACCES);
        }
        if pgid != pid && !self.m.procs.iter().any(|(_, q)| q.pgid == pgid && q.sid == my_sid) {
            return Err(Errno::EPERM);
        }
        if let Some(p) = self.m.procs.get_mut(pid) {
            p.pgid = pgid;
        }
        Ok(0)
    }
    pub fn sys_setsid(&mut self) -> Res {
        let me = self.pid();
        if self.m.procs.iter().any(|(_, p)| p.pgid == me) {
            return Err(Errno::EPERM);
        }
        let p = self.proc_mut();
        (p.sid, p.pgid, p.tty) = (me, me, None);
        Ok(self.vp(me) as u64)
    }
    pub fn other_proc(&self, pid: u64) -> Result<&Proc, Errno> {
        if pid == 0 {
            return Ok(self.proc());
        }
        // The number of any of its threads will do.
        let t = self.rp(pid as u32)?;
        self.m.procs.get(self.m.tasks.get(t).map_or(t, |t| t.pid)).ok_or(Errno::ESRCH)
    }
    /// setuid family. `None` leaves an id alone.
    /// The one way the credentials of a process that runs are replaced.
    pub(crate) fn change_creds(&mut self, new: Creds) {
        let (was, now) = (self.creds().facts(), new.facts());
        self.task_mut().creds = Arc::new(new);
        self.proc_mut().raised_from(was, now);
    }
    fn root_here(&self) -> u32 {
        self.m.root_uid(self.creds().cred().ns)
    }
    pub fn sys_setid(&mut self, group: bool, id: u64) -> Res {
        let id = if group { self.rgid(id as u32)? } else { self.ruid(id as u32)? };
        if id == u32::MAX {
            return Err(Errno::EINVAL);
        }
        let new = self.creds().set_id(group, id, self.root_here())?;
        self.change_creds(new);
        Ok(0)
    }
    pub fn sys_setreid(&mut self, group: bool, r: u64, e: u64) -> Res {
        self.set_some(group, [r, e, u64::MAX], true)
    }
    /// setresuid and setresgid; -1 leaves an id alone.
    pub fn sys_setres(&mut self, group: bool, a: [u64; 3]) -> Res {
        self.set_some(group, a, false)
    }
    fn set_some(&mut self, group: bool, a: [u64; 3], two: bool) -> Res {
        let mut v = [None; 3];
        for (v, a) in v.iter_mut().zip(a) {
            let a = a as u32;
            if a != u32::MAX {
                *v = Some(if group { self.rgid(a)? } else { self.ruid(a)? });
            }
        }
        let (old, root, [r, e, s]) = (self.creds(), self.root_here(), v);
        let new = if two { Some(old.set_re(group, r, e, root)?) } else { old.set_res(group, v, root)? };
        debug_assert!(!two || s.is_none());
        if let Some(new) = new {
            self.change_creds(new);
        }
        Ok(0)
    }
    pub fn sys_getres(&mut self, group: bool, a: [u64; 3]) -> Res {
        let v = self.creds().ids(group);
        for (at, v) in a.into_iter().zip(v) {
            let v = if group { self.vgid(v) } else { self.vuid(v) };
            self.put_u32(at, v)?;
        }
        Ok(0)
    }
    pub fn sys_getgroups(&mut self, n: u64, at: u64) -> Res {
        let g = self.creds().cred().groups.clone();
        if n as u32 != 0 {
            if (n as i32) < g.len() as i32 {
                return Err(Errno::EINVAL);
            }
            let b: Vec<u8> = g.iter().flat_map(|v| self.vgid(*v).to_le_bytes()).collect();
            self.put(at, &b)?;
        }
        Ok(g.len() as u64)
    }
    pub fn sys_setgroups(&mut self, n: u64, at: u64) -> Res {
        self.need(cap::SETGID)?;
        let ns = self.creds().cred().ns;
        if ns != 0 && self.m.users.get(ns).is_none_or(|n| !n.setgroups || n.gid.is_empty()) {
            return Err(Errno::EPERM);
        }
        if n > 65536 {
            return Err(Errno::EINVAL);
        }
        let mut b = vec![0u8; n as usize * 4];
        self.get(at, &mut b)?;
        let mut g: Vec<u32> = b.as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]])).collect();
        for g in &mut g {
            *g = self.rgid(*g)?;
        }
        g.sort_unstable();
        let large = g.len() > crate::kern::FREE_GROUPS;
        if large {
            self.m.room_for(g.len() * 4)?;
        }
        let large = large || self.creds().cred().groups.len() > crate::kern::FREE_GROUPS;
        let new = self.creds().with_groups(g.into());
        self.change_creds(new);
        if large {
            self.m.count_tables();
        }
        Ok(0)
    }
    pub fn sys_prlimit(&mut self, pid: u64, res: u64, new: u64, old: u64) -> Res {
        let p = self.other_proc(pid)?;
        // The limits are the process's; who is asked about is the thread that was named.
        let tid = if pid == 0 { self.m.cur } else { self.rp(pid as u32)? };
        let (pid, me, p_creds) = (p.pid, self.creds(), self.m.creds_for(tid).ok_or(Errno::ESRCH)?);
        let same = [p_creds.ruid(), p_creds.cred().uid, p_creds.suid()].iter().all(|v| *v == me.ruid())
            && [p_creds.rgid(), p_creds.cred().gid, p_creds.sgid()].iter().all(|v| *v == me.rgid());
        if pid != self.pid() && !same {
            self.need_in(p_creds.cred().ns, cap::SYS_RESOURCE)?;
        }
        let cur = p.rlimits.get(res as usize).copied().ok_or(Errno::EINVAL)?;
        let set = if new != 0 { Some((self.get_u64(new)?, self.get_u64(new.wrapping_add(8))?)) } else { None };
        if let Some((s, h)) = set {
            if s > h {
                return Err(Errno::EINVAL);
            }
            if (h > cur.1 && !self.creds().cred().has_all(cap::SYS_RESOURCE)) || (res == 7 && h > self.m.nr_open as u64) {
                return Err(Errno::EPERM);
            }
        }
        if let (Some(v), Some(p)) = (set, self.m.procs.get_mut(pid)) {
            if let Some(r) = Arc::make_mut(&mut p.rlimits).get_mut(res as usize) {
                *r = v;
            }
        }
        if pid == self.pid() {
            #[cfg(feature = "native")]
            self.limits_changed()?;
        }
        if old != 0 {
            self.put_u64(old, cur.0)?;
            self.put_u64(old.wrapping_add(8), cur.1)?;
        }
        Ok(0)
    }
    /// Gives the id before the call, changed or not: there is no error.
    pub fn set_fs_id(&mut self, group: bool, id: u32) -> Res {
        let (u, g) = self.creds().fs();
        let old = if group { g } else { u };
        // Both ways through the caller's user namespace: in one of its own everybody has the right to change ids, but only to
        // those it has been given there, and its 0 is not ours.
        let seen = if group { self.vgid(old) } else { self.vuid(old) };
        let Ok(id) = (if group { self.rgid(id) } else { self.ruid(id) }) else { return Ok(seen as u64) };
        if let Some(new) = self.creds().set_fs(group, id, self.ruid(0).ok()) {
            self.change_creds(new);
        }
        Ok(seen as u64)
    }
    /// ioprio_set and ioprio_get. No disk scheduler here looks at it, as with most of Linux's; it is checked, kept and told.
    pub fn sys_ioprio(&mut self, set: bool, which: u64, who: u64, prio: u64) -> Res {
        let (class, level) = (prio as u32 >> 13 & 7, prio as u32 & 0x1fff);
        if set {
            match class {
                1 if !self.capable(cap::SYS_NICE) && !self.capable(cap::SYS_ADMIN) => return Err(Errno::EPERM),
                0 if level != 0 => return Err(Errno::EINVAL),
                0..=3 => {}
                _ => return Err(Errno::EINVAL),
            }
        }
        let (me, who) = (self.proc(), who as u32);
        let (uid, pg) = (if who == 0 { self.creds().ruid() } else { who }, if who == 0 { me.pgid } else { who });
        let tids: Vec<u32> = match which {
            1 => self.m.tasks.get(if who == 0 { self.m.cur } else { who }).map(|t| vec![t.tid]).unwrap_or_default(),
            2 | 3 => self
                .m
                .procs
                .iter()
                .filter(|(_, p)| p.exit.is_none() && if which == 2 { p.pgid == pg } else { self.m.creds_of(p).ruid() == uid })
                .flat_map(|(_, p)| p.threads.clone())
                .collect(),
            _ => return Err(Errno::EINVAL),
        };
        if tids.is_empty() {
            return Err(Errno::ESRCH);
        }
        let mut best = 0;
        for t in tids {
            let owner = self.m.tasks.get(t).map(|t| (t.creds.ruid(), t.creds.cred().uid));
            let me = self.creds();
            let ok = owner.is_some_and(|(r, _)| r == me.cred().uid || r == me.ruid()) || self.capable(cap::SYS_NICE);
            let ok = ok && self.no_more_rights(t).is_ok();
            let Some(t) = self.m.tasks.get_mut(t) else { continue };
            if !set {
                // The highest: a lower class number, a lower level.
                best = if best == 0 || (t.ioprio != 0 && t.ioprio < best) { t.ioprio } else { best };
            } else if ok {
                t.ioprio = prio as u16;
            } else {
                return Err(Errno::EPERM);
            }
        }
        Ok(best as u64)
    }
    pub fn sys_prctl(&mut self, op: u64, [a, b, c, d]: [u64; 4]) -> Res {
        match op {
            1 => {
                if a > 64 {
                    return Err(Errno::EINVAL);
                }
                self.proc_mut().pdeathsig = a as i32;
            }
            2 => {
                let v = self.proc().pdeathsig as u32;
                self.put_u32(a, v)?;
            }
            3 => return Ok(self.proc().dumpable as u64),
            4 | 8 if a > 1 => return Err(Errno::EINVAL),
            4 => self.proc_mut().dumpable = a == 1,
            7 => return Ok(self.creds().caps().keep as u64),
            29 => {
                let t = self.task_mut();
                t.slack.0 = if a as i64 <= 0 { t.slack.1 } else { a };
            }
            30 => return Ok(self.task().slack.0),
            8 => {
                let new = self.creds().keep_caps(a == 1);
                self.change_creds(new);
            }
            15 => {
                let mut n = [0u8; 16];
                let s = self.get_str(a, 14, Errno::E2BIG).or_else(|e| {
                    if e == Errno::E2BIG {
                        self.get_n::<15>(a).map(|b| b.to_vec())
                    } else {
                        Err(e)
                    }
                })?;
                n[..s.len()].copy_from_slice(&s);
                self.task_mut().name = n;
            }
            16 => {
                let n = self.task().name;
                self.put(a, &n)?;
            }
            21 => return Ok(self.filter_mode()),
            22 if a == 1 => return self.go_strict(),
            22 if a == 2 => return self.add_filter(0, b),
            23 | 24 => return self.bounding(op == 24, a),
            // The two ways of counting time: statistical, which is the only one Linux offers, and what a program
            // asks of the TSC, which it may run here. A mode that traps it is not one this kernel has.
            13 => return Ok(0),
            14 => return if a == 0 { Ok(0) } else { Err(Errno::EINVAL) },
            25 => {
                self.put_u32(a, 1)?;
                return Ok(0);
            }
            26 => return if a == 1 { Ok(0) } else { Err(Errno::EINVAL) },
            // PR_SET_MM: we don't change what a process says of its memory. Whoever has no right to it hears that, as on Linux, where it is
            // a right in the first user namespace. 14 (PR_SET_MM_MAP) needs none, and 15 asks how large its structure is; we have none.
            35 => {
                if d != 0 || c != 0 && a != 12 || matches!(a, 14 | 15) {
                    return Err(Errno::EINVAL);
                }
                self.need_in(0, cap::SYS_RESOURCE)?;
                return Err(Errno::EINVAL);
            }
            // Securebits: KEEP_CAPS, which 7 and 8 change too, and NO_CAP_AMBIENT_RAISE with its lock. Others are refused.
            27 => return Ok((self.creds().caps().keep as u64) << 4 | (self.creds().caps().no_raise as u64) << 6),
            28 => {
                self.need(cap::SETPCAP)?;
                let had = self.creds().caps().no_raise;
                if a & !(1 << 4 | 3 << 6) != 0 || (had & 2 != 0 && (a >> 6) as u8 & 3 != had) {
                    return Err(Errno::EPERM);
                }
                let new = self.creds().securebits(a & 1 << 4 != 0, (a >> 6) as u8 & 3);
                self.change_creds(new);
            }
            36 => self.proc_mut().subreaper = a != 0,
            37 => {
                let v = self.proc().subreaper as u32;
                self.put_u32(a, v)?;
            }
            38 | 39 if [b, c, d] != [0; 3] || a != (op == 38) as u64 => return Err(Errno::EINVAL),
            38 => {
                let new = self.creds().no_more_privs();
                self.change_creds(new);
            }
            47 => return self.ambient(a, b, [c, d]),
            39 => return Ok(self.creds().no_new_privs() as u64),
            _ => return Err(Errno::EINVAL),
        }
        Ok(0)
    }
}
