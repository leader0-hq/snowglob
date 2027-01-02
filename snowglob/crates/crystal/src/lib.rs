//! What Linux/amd64 is to its programs, as a value.
//!
//! [`Machine`] is processes, threads, address spaces, files, sockets and timers with no host
//! handles inside, so `clone` is a snapshot. The confined processes that run its programs are a cache beside it (`Procs`).
//!
//! All that touches memory or the host is `snowglob-flurry`; what may be used of it: its CONTRACT.md.
#![forbid(unsafe_code)]
#[cfg(feature = "native")]
#[path = "amd64.rs"]
mod arch;
mod caps;
mod changes;
pub use changes::{Changes, Place};
mod cmsg;
mod codec;
mod creds;
mod dispatch;
mod exec;
#[doc(hidden)]
pub use exec::fuzz_elf;
mod fasync;
mod filter;
mod ifaddr;
mod inotify;
mod io;
mod kern;
mod mcast;
mod memsys;
mod mount;
mod mq;
mod net;
mod netlink;
mod nspace;
mod openssl;
mod pipe;
#[cfg(feature = "native")]
mod pool;
mod ports;
mod proc;
mod procfs;
mod ptrace;
mod queue;
mod queues;
mod seal;
mod signal;
/// The CPUs of a machine of ours.
#[cfg(feature = "native")]
pub mod smp {
    pub use snowglob_flurry::smp::*;
    pub type Smp = snowglob_flurry::smp::Smp<crate::Machine>;
}
mod sockopt;
mod state;
mod sysv;
mod tables;
mod time;
mod tty;
mod turn;
mod vfs;
mod waits;

pub use snowglob_flurry::guest::Memory;
use snowglob_flurry::{codec, guess, guest, mm, slots, util};
pub use snowglob_fs::{Cred, Errno, Fs, Ino, PageSink, PageSource};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use util::Rng;

/// Somebody asked for random bytes. What a program keeps of them is the same in every copy, whatever seed the copy gets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Drawn {
    pub pid: Pid,
    /// How many; 0 when one of the devices was opened.
    pub bytes: u64,
    /// Where the call came from and the top of the stack: candidates for the callers, a guess and no proof.
    pub callers: Vec<u64>,
}

/// Raised by hand when guests get other results or instruction counts on purpose. Names the recorded
/// transcripts in scripts/replay; see docs/RELEASE.md. 2: copies, pages and searches are charged. 3: capabilities.
/// 4: large reads and writes go in steps and may be longer than 128 MiB.
/// 5: files in memory are part of the memory limit, /dev/shm is a file system of its own, other inode numbers.
/// 6: one kernel for both engines, and what the second and third train of repairs changed for guests.
/// 7: F_SETOWN_EX and F_GETOWN_EX, and the floor of oom_score_adj.
/// 8: SIGIO for O_ASYNC on pipes and sockets; F_SETSIG takes SIGIO alone; O_ASYNC is refused on terminals and inotify.
pub const GUEST_VERSION: u32 = 8;

pub type Pid = u32;
pub type ConnId = u64;

#[derive(Clone, Debug)]
pub struct Config {
    pub hostname: String,
    /// Private pages of all address spaces plus filesystem pages.
    pub mem_limit_frames: usize,
    /// Processes and threads together.
    pub max_procs: usize,
    pub seed: [u8; 32],
    /// Realtime clock at guest time zero, ns since the epoch.
    pub wall_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Io {
    /// `/dev/null`.
    Null,
    /// stdin: fed by `write_stdin`; stdout/stderr: reported as `Event::Output`.
    Pipe,
}

#[derive(Clone, Debug)]
pub struct Spawn {
    /// `argv[0]` is looked up in the `PATH` of `env` unless it contains a slash.
    pub argv: Vec<Vec<u8>>,
    pub env: Vec<Vec<u8>>,
    pub cwd: Vec<u8>,
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
    pub stdin: Io,
    pub stdout: Io,
    pub stderr: Io,
    /// stdin, stdout and stderr are one terminal; `Io` fields are ignored, all output is fd 1.
    pub tty: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// `pid` is what `spawn` returned for this pipe, whichever descendant wrote. `fd` is 1 or 2.
    Output {
        pid: Pid,
        fd: u32,
        data: Vec<u8>,
    },
    /// A spawned process ended. `status` is the exit code, or 128 + signal.
    Exit {
        pid: Pid,
        status: i32,
        cwd: Vec<u8>,
    },
    Listen {
        port: u16,
    },
    Unlisten {
        port: u16,
    },
    Accepted {
        conn: ConnId,
    },
    ConnData {
        conn: ConnId,
        data: Vec<u8>,
    },
    /// The guest closed or shut down its sending side.
    ConnClosed {
        conn: ConnId,
    },
    /// The guest closed the connection altogether: it will not take more data either.
    ConnGone {
        conn: ConnId,
    },
    /// The guest connects to an address outside. Answer with [`Machine::dialed`].
    Dial {
        conn: ConnId,
        addr: SocketAddr,
    },
    /// The guest sent a datagram to its DNS server. Answer with [`Machine::reply`], or not at all.
    Datagram {
        id: u64,
        to: SocketAddr,
        data: Vec<u8>,
    },
    /// The guest asked for durability. Everything after this event must not become visible outside
    /// before the state at this point is durable.
    Sync,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Usage {
    pub procs: usize,
    pub threads: usize,
    /// Pages privately owned by address spaces (template layers excluded).
    pub mem_frames: usize,
    pub fs_bytes: u64,
    pub fs_inodes: u64,
    pub open_files: usize,
    pub icount: u64,
    pub syscalls: u64,
}

pub use kern::Machine;
pub use net::{GUEST_IP, RESOLVER};
#[cfg(feature = "native")]
#[cfg(feature = "native")]
/// The CPUs of a worker thread, for machines of ours.
pub type Cpus = snowglob_flurry::smp::Cpus<Machine>;
pub use smp::{ncpu, Run};

/// For profiles, with `IM_CALLS` set: (call, errno) -> how many, ns in our kernel.
pub static CALLS: std::sync::Mutex<std::collections::BTreeMap<(String, i32), (u64, u64)>> =
    std::sync::Mutex::new(std::collections::BTreeMap::new());
pub(crate) fn counting() -> bool {
    static C: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *C.get_or_init(|| snowglob_flurry::mem::switch("IM_CALLS").is_ok())
}
static TRACE: AtomicBool = AtomicBool::new(false);
/// Print every system call to stderr. For debugging; affects all machines.
pub fn set_trace(on: bool) {
    TRACE.store(on, Relaxed);
}
#[inline]
pub(crate) fn tracing() -> bool {
    TRACE.load(Relaxed)
}
#[macro_export]
#[doc(hidden)]
macro_rules! trace {
    ($($t:tt)*) => { if $crate::tracing() { eprintln!($($t)*) } };
}

/// The controls of the tests for secrets in copies: with PK_SAMEID=1 OpenSSL doesn't notice a copy, with PK_SAMEID=all the copy also keeps
/// the random numbers of the original.
pub(crate) fn same_id() -> Option<&'static str> {
    static SAME: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    SAME.get_or_init(|| snowglob_flurry::mem::switch("PK_SAMEID").ok()).as_deref()
}

impl Machine {
    pub fn new(mut fs: Fs, cfg: Config) -> Machine {
        fs.set_time(cfg.wall_ns as i64);
        vfs::populate(&mut fs, &cfg.hostname);
        vfs::populate_sys(&mut fs, &cfg);
        let proc_ino = fs.resolve(snowglob_fs::ROOT, b"/proc", false, &Cred::root()).unwrap_or(0);
        if fs.limits().bytes == u64::MAX {
            let bytes = fs.usage().bytes.saturating_add(cfg.mem_limit_frames as u64 * 4096);
            // An inode takes a few hundred bytes of host memory, which the byte limit does not see.
            let inodes = fs.usage().inodes.saturating_add(cfg.mem_limit_frames as u64);
            fs.set_limits(snowglob_fs::Limits { bytes, inodes: fs.limits().inodes.min(inodes) });
        }
        let mut rng = Rng::new(cfg.seed);
        let mut boot_id = [0; 16];
        rng.fill(&mut boot_id);
        let mut m = Machine {
            users: Default::default(),
            pidns: Default::default(),
            nets: Default::default(),
            utses: Default::default(),
            ipcs: Default::default(),
            cgroups: Default::default(),
            mntns: Default::default(),
            mounts: Default::default(),
            over: Default::default(),
            fscs: Default::default(),
            fdts: Default::default(),
            ns_serial: 0,
            ep_serial: 0,
            seed: cfg.seed,
            fork_salt: 0,
            generator: Default::default(),
            tlb: slots::TlbState::new(),
            fs,
            proc_ino,
            boot_id,
            hostname: cfg.hostname.into_bytes().into(),
            mem_limit: cfg.mem_limit_frames,
            max_procs: cfg.max_procs.clamp(1, 16384),
            icount: 0,
            time_base: 1_000_000_000,
            wall_off: cfg.wall_ns.wrapping_sub(1_000_000_000),
            rng,
            tasks: Default::default(),
            procs: Default::default(),
            mms: Default::default(),
            files: Default::default(),
            pipes: Default::default(),
            socks: Default::default(),
            epolls: Default::default(),
            eventfds: Default::default(),
            inotifies: 0,
            fasync: Vec::new(),
            cookie: 0,
            nameless: Default::default(),
            used: Vec::new(),
            turns: 0,
            load: [0; 3],
            load_was: 0,
            load_at: 0,
            tracing: false,
            gone: vec![],
            timerfds: Default::default(),
            ttys: Default::default(),
            shms: Default::default(),
            sems: Default::default(),
            msgqs: Default::default(),
            posix_msgqs: Default::default(),
            locks: Default::default(),
            seals: Default::default(),
            waiters: Vec::new(),
            futexes: Vec::new(),
            runq: Default::default(),
            clocks: Default::default(),
            clock_ino: 0,
            nr_open: vfs::NR_OPEN_MAX,
            watched: Default::default(),
            drawn: None,
            on: Default::default(),
            driven: Default::default(),
            attn: false,
            #[cfg(feature = "native")]
            busy: 0,
            cur: 0,
            halting: Vec::new(),
            prefer: 0,
            pinned: false,
            turn: 0,
            slice_start: 0,
            slice_end: 0,
            reservation: u64::MAX,
            next_timer: u64::MAX,
            conns: Vec::new(),
            next_conn: 1,
            stdin: Vec::new(),
            host_ttys: Vec::new(),
            next_pid: 1,
            next_port: 32768,
            next_shm: 0,
            xinos: None,
            pinos: None,
            #[cfg(feature = "native")]
            hints: Default::default(),
            freed: 0,
            mem_used: 0,
            swept: 0,
            tables: 0,
            #[cfg(feature = "native")]
            kept: Default::default(),
            syscalls: 0,
            out: Vec::new(),
            out_bytes: 0,
            outbound: false,
            queries: Vec::new(),
            next_query: 1,
        };
        m.first_spaces();
        m.first_mounts();
        m.share_memory();
        m
    }
    /// Start a process (the first one is pid 1). It runs on the next `run`.
    pub fn spawn(&mut self, s: Spawn) -> Result<Pid, Errno> {
        self.tlb.forget();
        self.spawn_proc(s)
    }
    /// Drain pending events, oldest first. Call after every `run`: a machine with much
    /// undelivered output refuses to run.
    pub fn events(&mut self) -> Vec<Event> {
        self.out_bytes = 0;
        std::mem::take(&mut self.out)
    }

    /// Bytes accepted; less than `data.len()` when the pipe is full.
    pub fn write_stdin(&mut self, pid: Pid, data: &[u8]) -> usize {
        if let Some(t) = self.host_ttys.iter().find(|t| t.0 == pid).map(|t| t.1) {
            self.tlb.forget(); // may kill
            return self.tty_input(t, data);
        }
        match self.stdin.iter().find(|s| s.0 == pid).map(|s| s.1) {
            Some(p) => self.pipe_push(p, data),
            None => 0,
        }
    }
    pub fn close_stdin(&mut self, pid: Pid) {
        self.tlb.forget();
        if let Some(i) = self.stdin.iter().position(|s| s.0 == pid) {
            let (_, p) = self.stdin.remove(i);
            self.drop_pipe(p, false, true);
        }
    }
    pub fn resize_tty(&mut self, pid: Pid, rows: u16, cols: u16) {
        if let Some(t) = self.host_ttys.iter().find(|t| t.0 == pid).map(|t| t.1) {
            self.tty_resize(t, rows, cols);
        }
    }
    /// Like kill(2) from root: negative pids address process groups.
    pub fn kill(&mut self, pid_or_group: i32, sig: i32) -> Result<(), Errno> {
        self.tlb.forget();
        self.kill_target(pid_or_group, sig, None)
    }

    /// Whether a connection to `port` has to wait for the guest's `accept`: the listener is there, but its queue is full.
    pub fn connect_waits(&self, port: u16, peer: SocketAddr) -> bool {
        self.host_waits(port, peer)
    }
    /// The same for everybody who wants this port.
    pub fn port_full(&self, port: u16) -> bool {
        self.host_full(port)
    }
    /// Open a TCP connection to a listening guest socket. `EAGAIN` when its backlog is full.
    pub fn connect(&mut self, port: u16, peer: SocketAddr) -> Result<ConnId, Errno> {
        self.host_connect(port, peer)
    }
    /// Bytes accepted; 0 when the receive window is full or the connection is gone.
    pub fn conn_send(&mut self, conn: ConnId, data: &[u8]) -> usize {
        self.host_send(conn, data)
    }
    /// The peer sends no more (FIN).
    pub fn conn_shutdown(&mut self, conn: ConnId) {
        self.host_shutdown(conn, false)
    }
    /// The peer is gone: the guest reads EOF and its writes fail with EPIPE. Like `conn_reset`, it changes no memory and no
    /// address space of the machine, only a socket and who waits for it, so its pages aren't protected again (`tlb.forget`):
    /// that cost 51 faults for each client of a Python service.
    pub fn conn_close(&mut self, conn: ConnId) {
        self.host_shutdown(conn, true)
    }
    /// Whether guests may ask for connections to the outside ([`Event::Dial`]). Off at first; then
    /// every address but our own is unreachable.
    pub fn set_outbound(&mut self, on: bool) {
        self.outbound = on;
    }
    /// The answer to [`Event::Dial`]: 0, or the errno that `connect` reports.
    pub fn dialed(&mut self, conn: ConnId, errno: i32) {
        self.host_dialed(conn, errno)
    }
    /// The answer to [`Event::Datagram`].
    pub fn reply(&mut self, id: u64, data: &[u8]) {
        self.host_reply(id, data)
    }
    /// The peer sent RST: the guest reads what has arrived, then gets ECONNRESET once, then end of
    /// file, or EPIPE for writes. Also ends a connection attempt.
    pub fn conn_reset(&mut self, conn: ConnId) {
        self.host_reset(conn)
    }
    pub fn listening(&self) -> Vec<u16> {
        self.ports()
    }

    /// Guest monotonic time in ns.
    pub fn now(&self) -> u64 {
        self.now_at(self.icount)
    }
    /// Jump guest time forward (no-op if `ns` is in the past), firing timers on the next `run`.
    pub fn advance_to(&mut self, ns: u64) {
        let now = self.now();
        if ns > now && ns < u64::MAX / 2 {
            self.time_base = self.time_base.wrapping_add(ns - now);
        }
    }
    /// Set the realtime clock; monotonic time is unaffected.
    pub fn set_wall(&mut self, ns: u64) {
        self.tlb.forget();
        let off = ns.wrapping_sub(self.now());
        // Absolute realtime timers keep their wall-clock meaning.
        let shift = |t: &mut state::Itimer, old: u64| {
            if t.at != 0 {
                t.at = t.at.wrapping_add(old).saturating_sub(off).max(1);
            }
        };
        let old = std::mem::replace(&mut self.wall_off, off);
        if off != old {
            for id in self.mms.iter().map(|m| m.0).collect::<Vec<_>>() {
                let Some(mm) = self.mms.get_mut(id) else { continue };
                if mm.find(mm::VVAR_VA).is_some_and(|v| v.flags & mm::VDSO != 0) {
                    let page = exec::vvar(off, mm);
                    mm.show(mm::VVAR_VA >> 12, page);
                }
            }
        }
        for id in self.timerfds.iter().filter(|t| t.1.realtime && t.1.t.at != 0).map(|t| t.0).collect::<Vec<_>>() {
            if let Some(t) = self.timerfds.get_mut(id) {
                shift(&mut t.t, old);
            }
        }
        for pid in self.procs.iter().filter(|p| p.1.timers.iter().any(|t| t.realtime)).map(|p| p.0).collect::<Vec<_>>() {
            if let Some(p) = self.procs.get_mut(pid) {
                p.timers.iter_mut().filter(|t| t.realtime).for_each(|t| shift(&mut t.t, old));
            }
        }
        self.next_timer = self.earliest_timer().unwrap_or(u64::MAX);
        self.fs.set_time(ns as i64);
    }
    /// A new machine from this template, with its own randomness: `getrandom`, `/dev/urandom` and
    /// the `AT_RANDOM` bytes of programs started later. Record `seed` with the machine's inputs
    /// ([`Machine::seed`]); it must be secret and unpredictable, and never used twice.
    ///
    /// `Clone` is different: it is the *same* machine at the same moment, for undo, checkpoints and
    /// replay, and repeats every nonce, key and UUID the original will produce.
    ///
    /// **This does not reach generators that running programs keep in their own memory.** OpenSSL,
    /// Python's `random` and others seed themselves once, so instances of a template sealed after
    /// that repeat each other's numbers. Seal before the program seeds itself, make it reseed, or
    /// use a build that reads `getrandom` every time.
    ///
    /// In stock PostgreSQL only the **cancel keys** repeat: the postmaster draws them. SCRAM nonces,
    /// `gen_random_uuid()` and `random()` differ, as each new backend reseeds. Without a patch, seal
    /// with the wall clock more than an hour behind and call [`Machine::set_wall`] in each instance,
    /// which makes OpenSSL reseed too. Measurements in `postgres/forks.md`.
    pub fn instantiate(&self, seed: [u8; 32]) -> Machine {
        let mut m = self.clone();
        m.reseed(seed);
        m
    }
    /// The seed of the current random stream: `Config::seed`, or that of the last reseeding.
    pub fn seed(&self) -> [u8; 32] {
        self.seed
    }
    /// Open connections from the host. When this is 0 and `run` returned `Idle`, the host may let
    /// the machine sleep past `wake_at` until somebody connects. On resume, `advance_to` the present:
    /// timers that expired meanwhile fire then, periodic ones once with the missed count.
    pub fn clients(&self) -> usize {
        self.conns.len()
    }
    /// Replace the random stream; see [`Machine::instantiate`].
    pub fn reseed(&mut self, seed: [u8; 32]) {
        let mut rng = Rng::new(seed);
        let mut b = [0; 4];
        rng.fill(&mut b);
        if same_id() != Some("all") {
            (self.seed, self.rng) = (seed, rng);
        }
        // Never 0 and never the old one.
        let new = u32::from_le_bytes(b) & 0x3fff_ffff | 1;
        self.fork_salt = if new == self.fork_salt { new ^ 2 } else { new };
        self.tell_of_copy();
    }
    /// `/dev/sysgenid` has another number in each copy, for programs that keep random numbers or anything else that must be unique.
    /// AWS-LC and s2n look for a file of this name, map it and compare its first 4 bytes at each use. An ordinary file: a guest that
    /// removes or replaces it deceives only itself.
    fn tell_of_copy(&mut self) {
        let c = snowglob_fs::Cred::root();
        let file = |i: &snowglob_fs::Ino| self.fs.stat(*i).is_ok_and(|s| s.kind == snowglob_fs::Kind::File && s.nlink == 1);
        if let Some(ino) = self.fs.resolve(1, vfs::COPY_NOTICE.as_bytes(), false, &c).ok().filter(file) {
            self.tlb.forget();
            let _ = self.fs.write_at(ino, 0, &self.fork_salt.to_le_bytes());
            self.code_changed(ino);
        }
    }
    /// Processor time of all CPUs for this guest, ns, in this value of the machine and those it was copied from.
    #[cfg(feature = "native")]
    pub fn busy(&self) -> u64 {
        self.busy
    }
    /// Work done since the machine was created: instructions retired plus a fixed, deterministic
    /// charge for system calls, signals and copying. Monotonic; guest time advances with it.
    pub fn icount(&self) -> u64 {
        self.icount
    }

    /// Whoever sees the files can copy them, so that their pages and those of the programs are write-protected before anything runs again: not for
    /// a question that is asked in every slice.
    pub fn fs(&self) -> &Fs {
        self.tlb.share();
        &self.fs
    }
    /// `Fs::is_unread` of its files.
    pub fn is_unread(&self) -> bool {
        self.fs.is_unread()
    }
    /// Everything it may write is write-protected before it runs again, since somebody may have copied it.
    pub fn is_shared(&self) -> bool {
        self.tlb.is_shared()
    }
    pub fn fs_mut(&mut self) -> &mut Fs {
        self.tlb.forget();
        // The caller may change code that is mapped somewhere.
        for id in self.mms.iter().map(|m| m.0).collect::<Vec<_>>() {
            if let Some(mm) = self.mms.get_mut(id) {
                mm.code_changed();
            }
        }
        &mut self.fs
    }
    /// Pages of files in memory.
    pub(crate) fn mem_files(&self) -> usize {
        (self.fs.usage().memory / 4096) as usize
    }
    /// What one kind of object that our kernel keeps for guests may take of our own memory, in bytes: a sixteenth of the machine.
    pub(crate) fn kernel_share(&self) -> usize {
        self.mem_limit.saturating_mul(4096 / 16)
    }
    pub(crate) fn free_frames(&self) -> usize {
        self.mem_limit.saturating_sub(self.mem_used).saturating_sub(self.mem_files() + self.mem_queues() + self.mem_tables())
    }
    /// `mem_used` has changed. Files in memory never get all: nobody ends them when it is full, and a guest needs some to
    /// remove them.
    pub(crate) fn share_memory(&mut self) {
        let most = self.mem_limit.saturating_sub(self.mem_used + self.mem_queues() + self.mem_tables()).min(self.mem_limit / 4 * 3);
        self.fs.set_memory(most as u64 * 4096);
    }
    pub fn usage(&self) -> Usage {
        let u = self.fs.usage();
        Usage {
            procs: self.procs.len(),
            threads: self.tasks.len(),
            mem_frames: self.mem_used + self.mem_files() + self.mem_queues() + self.mem_tables(),
            fs_bytes: u.bytes,
            fs_inodes: u.inodes,
            open_files: self.files.len(),
            icount: self.icount,
            syscalls: self.syscalls,
        }
    }
    /// How many pages it has that `send_away` would take, about: memory of its processes and what it wrote to files. The cost follows the
    /// number of files.
    #[cfg(feature = "native")]
    pub fn own_pages(&self) -> usize {
        self.usage().mem_frames + self.fs.own_frames()
    }
    /// Bytes that the host spends on page tables for it, beside its memory. They go with `send_away`.
    #[cfg(feature = "native")]
    pub fn tables(&self) -> u64 {
        self.tlb.tables()
    }
    /// Live processes: (pid, ppid, command line, NUL separated).
    pub fn processes(&self) -> Vec<(Pid, Pid, Vec<u8>)> {
        self.procs.iter().filter(|p| p.1.exit.is_none()).map(|(i, p)| (i, p.ppid, p.cmdline.to_vec())).collect()
    }
    /// From now on remember who asks for random bytes, until `drawn` takes the list. At most 65,536 between two of these calls.
    /// Not seen: what a program draws from the processor itself (`rdrand`), and what it read from a device it had opened before.
    pub fn watch_random(&mut self) {
        self.tlb.forget();
        self.drawn.get_or_insert_default();
    }
    pub fn drawn(&mut self) -> Vec<Drawn> {
        self.drawn.as_mut().map(|d| std::mem::take(d).1).unwrap_or_default()
    }
    /// Live processes: (pid, path of the program, the environment it was started with, NUL separated).
    pub fn programs(&self) -> impl Iterator<Item = (Pid, &[u8], &[u8])> {
        self.procs.iter().filter(|p| p.1.exit.is_none()).map(|(i, p)| (i, &*p.exe_path, &*p.environ))
    }
    /// File mappings of process `pid` as (address, file offset, path); for profilers.
    pub fn mappings(&self, pid: Pid) -> Vec<(u64, u64, Vec<u8>)> {
        let vmas = self.procs.get(pid).and_then(|p| self.mms.get(p.mm)).map_or(&[][..], |m| m.vmas());
        vmas.iter().filter(|v| v.ino != 0).filter_map(|v| Some((v.start, v.off, self.fs.path_of(v.ino).ok()?))).collect()
    }
    /// Ends the process unless the machine rests: that no thread has it inside `Cpus::run`, where a CPU may begin a guest of it at any
    /// moment. Each door that copies the machine, or reads or moves its pages, asks this first, on whatever thread it is: `may_copy` knows
    /// only what this thread was told, and a thread of the host that believes the machine rests may be wrong about one that another runs.
    #[inline]
    pub fn check_rest(&self) {
        assert!(!self.driven.get() || kern::torn(), "a machine that runs, taken for one at rest");
    }
    /// Freeze memory and files into shared base layers. Call once, then clone cheaply.
    /// The caller must have declared the machine at rest; otherwise `may_copy` refuses the read.
    pub fn seal(&mut self) {
        self.check_rest();
        self.seal_except(&Default::default());
    }
    pub(crate) fn seal_except(&mut self, keep: &std::collections::BTreeSet<snowglob_fs::Ino>) {
        self.tlb.forget();
        // The number in `/dev/sysgenid` is written into each copy, on a full disk too: its page of zeros stays a page.
        let mut keep = keep.clone();
        // The control of a test (PK_NOTICEHOLE=1): the page stays a hole, as it once did.
        if snowglob_flurry::mem::switch("PK_NOTICEHOLE").is_err() {
            keep.extend(self.fs.resolve(snowglob_fs::ROOT, vfs::COPY_NOTICE.as_bytes(), false, &snowglob_fs::Cred::root()));
        }
        self.fs.freeze_except(&keep);
        for id in self.mms.iter().map(|m| m.0).collect::<Vec<_>>() {
            if let Some(mm) = self.mms.get_mut(id) {
                mm.freeze();
                mm.origin = id + 1;
            }
            self.recharge(id);
        }
    }

    /// Clones made from here on can be encoded as what differs from this machine. Cheaper than `seal`: files are compared one by one
    /// anyway, only the memory of processes is not.
    pub fn branch_point(&mut self) {
        self.check_rest();
        self.tlb.forget();
        for id in self.mms.iter().map(|m| m.0).collect::<Vec<_>>() {
            if let Some(mm) = self.mms.get_mut(id) {
                mm.freeze();
                mm.origin = id + 1;
            }
            self.recharge(id);
        }
    }
    /// Guest time of the next timer.
    pub fn next_timer(&self) -> Option<u64> {
        Some(self.next_timer).filter(|&t| t != u64::MAX)
    }

    /// Serialize; page contents go through `sink`, one call per reference. With `base` (the sealed
    /// template this machine was cloned from) the cost follows what changed since.
    pub fn encode(&self, base: Option<&Machine>, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
        self.check_rest();
        base.into_iter().for_each(Machine::check_rest);
        self.tlb.share();
        codec::encode(self, base, out, sink)
    }
    /// Inverse of `encode` with the same `base`. `None` for corrupt input.
    pub fn decode(base: Option<&Machine>, inp: &[u8], src: &mut dyn PageSource) -> Option<Machine> {
        base.into_iter().for_each(Machine::check_rest);
        codec::decode(base, inp, src)
    }
}
