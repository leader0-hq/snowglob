//! Puts the pieces together: listeners, first-run keys, signals and orderly shutdown.
use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsRawFd, FromRawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::api::{serve_socket, Api};
use crate::auth::{Auth, Limits};
use crate::hub::{Cfg, Hub};
use crate::sched::MakeSlot;
use crate::tmpl::BuildRequest;
use crate::util::lock;
use crate::vm::Vm;

pub struct Options {
    /// For a worker, where its front listens.
    pub listen: SocketAddr,
    pub socket: Option<PathBuf>,
    pub limits: Limits,
    pub sandbox: bool,
    pub max_conns: usize,
    /// Set in worker processes: the tenant, and connections come from descriptor 3.
    pub worker: Option<String>,
    /// The operator's rules for connections to the outside, a file, or a directory with one for each tenant that has some.
    /// And who the broker is, if we are root.
    pub network: Option<(PathBuf, Option<(u32, u32)>)>,
}
impl Default for Options {
    fn default() -> Options {
        Options {
            listen: SocketAddr::from(([127, 0, 0, 1], 8787)),
            socket: None,
            limits: Limits { rps: 2000.0, burst: 4000.0, in_flight: 64, max_keys: 20 },
            sandbox: true,
            max_conns: 1024,
            worker: None,
            network: None,
        }
    }
}

/// How many descriptors this process may have open.
pub fn files() -> usize {
    // SAFETY: a plain struct, and a call that fills it.
    unsafe {
        let mut r: libc::rlimit = std::mem::zeroed();
        libc::getrlimit(libc::RLIMIT_NOFILE, &mut r);
        usize::try_from(r.rlim_cur).unwrap_or(usize::MAX)
    }
}
fn tasks_for(live: u64, each: u64) -> u64 {
    live.saturating_mul(each).div_ceil(3).saturating_mul(4)
}

fn tasks_needed() -> u64 {
    let each = snowglob_flurry::host::NCPU.load(std::sync::atomic::Ordering::Relaxed) + 1;
    tasks_for(snowglob_flurry::host::live(), each)
}

pub(crate) fn task_share(current: u64, needed: u64, requested: u64) -> u64 {
    if requested < crate::front::TASK_FLOOR || requested < current && needed > requested {
        current
    } else {
        requested.max(1)
    }
}

/// The number of the last share that `give_tasks` took or refused.
static ANSWERED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn give_tasks(requested: u64, seq: u64) {
    use std::sync::atomic::Ordering::{Relaxed, Release};
    let current = snowglob_flurry::host::TASKS.load(Relaxed);
    snowglob_flurry::host::TASKS.store(task_share(current, tasks_needed(), requested), Relaxed);
    // After the share: a report that names this number has the share that answers it.
    ANSWERED.store(seq, Release);
}

/// The number of the last share answered, read before the share.
fn tasks_answered() -> (u64, u64) {
    use std::sync::atomic::Ordering::{Acquire, Relaxed};
    let seq = ANSWERED.load(Acquire);
    (seq, snowglob_flurry::host::TASKS.load(Relaxed))
}

/// Block termination signals in this thread and all it starts, allow many descriptors, and take
/// orphaned descendants back from the host's PID 1. Call it before starting helpers or confining
/// the process: the setting is not inherited by the helpers, which keep their own wait rules.
pub fn prepare() {
    // SAFETY: plain libc calls on local data.
    unsafe {
        assert_eq!(
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0),
            0,
            "cannot become the reaper of orphaned descendants: {}",
            std::io::Error::last_os_error()
        );
        let s = signals();
        libc::pthread_sigmask(libc::SIG_BLOCK, &s, std::ptr::null_mut());
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) == 0 {
            r.rlim_cur = r.rlim_max;
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
    }
    snowglob_flurry::host::FILES.store(files() as u64, std::sync::atomic::Ordering::Relaxed);
    // Before the process confines itself: later it may not read its control group.
    snowglob_flurry::host::know_tasks();
}
fn signals() -> libc::sigset_t {
    // SAFETY: the set is initialised by sigemptyset.
    unsafe {
        let mut s = std::mem::zeroed();
        libc::sigemptyset(&mut s);
        libc::sigaddset(&mut s, libc::SIGINT);
        libc::sigaddset(&mut s, libc::SIGTERM);
        s
    }
}
/// True if a termination signal arrived within `t`.
pub fn terminated(t: Duration) -> bool {
    let ts = libc::timespec { tv_sec: t.as_secs() as _, tv_nsec: t.subsec_nanos() as _ };
    // SAFETY: valid pointers for the duration of the call.
    unsafe { libc::sigtimedwait(&signals(), std::ptr::null_mut(), &ts) > 0 }
}
pub fn confine(cfg: &Cfg, extra: &[PathBuf]) -> io::Result<()> {
    let mut w: Vec<&std::path::Path> = extra.iter().map(|p| &**p).collect();
    if let Some(d) = &cfg.data {
        std::fs::create_dir_all(d)?;
        w.push(d);
    }
    restrict(crate::sandbox::Role::Server, &w, &[], &[], cfg.landlock_optional)
}
/// `more` may be read, and `run` started.
pub fn restrict(
    role: crate::sandbox::Role,
    writable: &[&std::path::Path],
    more: &[&std::path::Path],
    run: &[&std::path::Path],
    lax: bool,
) -> io::Result<()> {
    // The native engine's workers lock themselves and tell our kernel the Landlock level they reached; it refuses a
    // worker that reached none unless the operator accepted that here, the same choice this function enforces for the
    // server process. Set before any worker starts, so "no Landlock" is refused by default.
    snowglob_flurry::host::ALLOW_NO_LANDLOCK.store(lax, std::sync::atomic::Ordering::Relaxed);
    // State that is made the first time it is asked for, with calls that the threads which run guests or read clients won't have
    // (`sandbox::guest_thread`): made now, for the whole process.
    crate::util::spin_budget();
    crate::api::backend_id();
    let ca = std::env::var_os("SSL_CERT_FILE").map(PathBuf::from);
    // Read while every file still may be: a helper that fetches an image gets them from us (`pull::fetch`).
    snowglob_mold::operator_roots();
    let mut r: Vec<&std::path::Path> = crate::sandbox::host_files(role);
    r.extend(ca.as_deref());
    r.extend(more);
    // Before the walls go up, shut any descriptor inherited across our start that is a regular file outside our data
    // directory. Landlock governs only opens made after it, and our allowlist keeps ftruncate/pwrite/fallocate for our own
    // files, so such an inherited descriptor would otherwise stay writable under both walls. A writable regular file on
    // 0/1/2 (an operator's `snowglob serve > log`) is reopened append-only, not closed.
    match crate::sandbox::Started::at_start().and_then(|at| crate::sandbox::shut_strays(writable, at)) {
        // A starter is forked from the server or the front with the same descriptors, and that one says the same of them for both (#209):
        // neither has its walls yet, so what one could not reopen the other couldn't either. The starter says only what it closed.
        Ok(s) if matches!(role, crate::sandbox::Role::Helpers | crate::sandbox::Role::Starter) && s.closed == 0 => {}
        Ok(s) if s.closed > 0 || !s.appended.is_empty() || !s.left.is_empty() => eprintln!(
            "snowglob: before locking, closed {} inherited file descriptor(s) outside the data directory; reopened append-only {:?}; left {:?}",
            s.closed, s.appended, s.left
        ),
        Ok(_) => {}
        // A descriptor that the walls would leave open is a way around them: without the clean-up, no start (rule 1).
        Err(e) => return Err(io::Error::new(e.kind(), format!("could not shut the descriptors inherited across the start: {e}"))),
    }
    // Asked before the walls go up, after which the call is not allowed: the same version that the rules below are made for.
    let v = snowglob_dome::walls::version()?;
    // Every helper that needs the default handler has been started. Drain and change the handler
    // before the filter goes up: waitpid is not one of the confined server's calls.
    if matches!(role, crate::sandbox::Role::Server | crate::sandbox::Role::Front) {
        reap_children();
    }
    if !crate::sandbox::process_and(role, writable, &r, run)? {
        const WHY: &str = "this kernel has no Landlock, so a bug could expose every file of this user, other tenants' included";
        if !lax {
            return Err(io::Error::other(format!("{WHY}; pass --allow-no-landlock to accept that")));
        }
        if role != crate::sandbox::Role::Starter {
            eprintln!("snowglob: {WHY}");
        }
    } else if matches!(role, crate::sandbox::Role::Server | crate::sandbox::Role::Front) {
        // Only these two have their filter and have given up their capabilities by now; the starters get theirs in pull.rs and front.rs.
        // What the rules that were made handle, all of them together: not what the host's version could (a review of 6c0e5b46).
        let h = snowglob_dome::walls::handled_words(snowglob_dome::walls::handled());
        let who = if role == crate::sandbox::Role::Front { "the front" } else { "the server" };
        eprintln!(
            "snowglob: {who} confined: a filter of system calls, no capabilities, and Landlock version {v} of the host. Its rules: {h}"
        );
    }
    writable.iter().try_for_each(|d| may_write(d))?;
    Ok(())
}

fn drain_children() {
    loop {
        let r = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if r > 0 {
            continue;
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        break;
    }
}

/// Reap children automatically so no zombie stays when a helper ends. The server and the front
/// start helpers (the zygote, the pull-starter, the front-starter, the outbound launcher) and
/// never wait for them: without this, each one that ends stays a zombie until the process ends,
/// and over many restarts the process table fills up until no new process can be started. SIGCHLD
/// to SIG_IGN lets the kernel reap them at once, as stub.c does for the zygote's own children.
/// Children that ended before the signal changed are drained explicitly: SIG_IGN does not reap
/// a zombie that already exists. Call it before confinement, and only where nothing waits for a
/// child: a process that does keeps the default handler.
pub fn reap_children() {
    drain_children();
    // SAFETY: a plain signal call on this process.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_IGN) };
    drain_children();
}
/// Root's right to write anywhere is gone by now. Better a word about it than `Permission denied` from the first file.
fn may_write(d: &std::path::Path) -> io::Result<()> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let name = std::ffi::CString::new(d.as_os_str().as_bytes())?;
    // SAFETY: a valid string. What is not there will be reported by whoever needs it.
    if unsafe { libc::access(name.as_ptr(), libc::W_OK | libc::X_OK) } == 0 {
        return Ok(());
    }
    let Ok(m) = std::fs::metadata(d) else { return Ok(()) };
    let (d, u, g) = (d.display(), m.uid(), m.gid());
    // SAFETY: a plain call.
    let how = match unsafe { libc::geteuid() } {
        0 => format!("snowglob gives up the rights of root before a guest runs. Start it as that user, with this before the same command: setpriv --reuid {u} --regid {g} --clear-groups"),
        me => format!("snowglob runs as user {me}, who may not write there"),
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{d} belongs to user {u}, and {how}")))
}

/// Connections that wait for the thread that accepts them, at most. The kernel takes no more than `net.core.somaxconn` (4096 since
/// Linux 5.4). A full queue drops a new connection, whose client tries again only after a second: that was the wait of clients
/// beside a burst of others, with the 128 of the standard library.
const BACKLOG: i32 = 4096;

pub fn listen(at: SocketAddr) -> io::Result<TcpListener> {
    let l = TcpListener::bind(at)
        .map_err(|e| io::Error::new(e.kind(), format!("cannot listen on {at}: {e}. Choose another address with --listen")))?;
    // SAFETY: a plain call on our own socket, which listens already: this only makes its queue longer.
    if unsafe { libc::listen(l.as_raw_fd(), BACKLOG) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(l)
}
/// The rules for the outside of `tenant`'s server, if it has any: a directory of them has a file for each tenant that has some, and a file
/// is for every tenant. The front's starter asks the same, for the front's count of what a worker holds.
pub(crate) fn rules_of(rules: &std::path::Path, tenant: &str) -> Option<PathBuf> {
    if !rules.is_dir() {
        return Some(rules.to_path_buf());
    }
    let r = rules.join(format!("{tenant}.json"));
    r.exists().then_some(r)
}
/// What the broker of this server needs, if it may have one.
fn network(cfg: &Cfg, o: &Options, port: u16) -> io::Result<Option<crate::outbound::Setup>> {
    let Some((rules, user)) = &o.network else { return Ok(None) };
    let data = cfg.data.as_deref().ok_or_else(|| io::Error::other("--network needs a data directory"))?;
    let tenant = o.worker.as_deref().unwrap_or("local");
    let Some(rules) = rules_of(&std::path::absolute(rules)?, tenant) else { return Ok(None) };
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } == 0 && user.is_none() {
        let why = "the broker of the outbound network does not run as root; give it a user of its own: --network-user UID[:GID]";
        return Err(io::Error::other(why));
    }
    // Not below the directory of the tenant, whose server may write everything there.
    let state = match &o.worker {
        Some(t) => data.parent().and_then(|p| p.parent()).unwrap_or(data).join("network").join(t),
        None => {
            let mut d = std::path::absolute(data)?.into_os_string();
            d.push(".network");
            d.into()
        }
    };
    if let Some(p) = state.parent() {
        std::fs::create_dir_all(p)?;
    }
    Ok(Some(crate::outbound::Setup { rules, state, user: *user, port, lax: cfg.landlock_optional || !o.sandbox }))
}

/// A Unix socket that is made before it listens.
struct Unix(std::os::fd::OwnedFd);
impl Unix {
    fn new(p: &std::path::Path) -> io::Result<Unix> {
        use std::os::unix::ffi::OsStrExt;
        // SAFETY: zeroes are a valid address, and the descriptor is new.
        unsafe {
            let mut a: libc::sockaddr_un = std::mem::zeroed();
            a.sun_family = libc::AF_UNIX as libc::sa_family_t;
            let b = p.as_os_str().as_bytes();
            if b.is_empty() || b.contains(&0) || b.len() >= a.sun_path.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{}: not a path for a socket", p.display())));
            }
            a.sun_path.iter_mut().zip(b).for_each(|(to, b)| *to = *b as libc::c_char);
            let s = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            if s < 0 {
                return Err(io::Error::last_os_error());
            }
            let s: std::os::fd::OwnedFd = std::os::fd::FromRawFd::from_raw_fd(s);
            // Whoever may open it needs no key. bind() gives the file the rights of the socket, less the umask; there is no chmod later.
            if libc::fchmod(s.as_raw_fd(), 0o600) != 0 {
                return Err(io::Error::last_os_error());
            }
            // It takes the place of a socket that is left, and of nothing else: not of one that a server answers on, which is checked
            // before the data directory's lock, so a second start with the same name ends on EADDRINUSE and the first keeps it.
            use std::os::unix::fs::FileTypeExt;
            if std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_socket())
                && std::os::unix::net::UnixStream::connect(p).is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
            {
                let _ = std::fs::remove_file(p);
            }
            // Named now, before the walls, which then need give no right to make files where it is. Until it listens a client is refused.
            let n = std::mem::size_of::<libc::sockaddr_un>() as u32;
            if libc::bind(s.as_raw_fd(), (&raw const a).cast(), n) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Unix(s))
        }
    }
    fn listen(self) -> io::Result<std::os::unix::net::UnixListener> {
        // SAFETY: a socket of ours, with its name.
        if unsafe { libc::listen(self.0.as_raw_fd(), 128) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(self.0.into())
    }
}

/// What the walls let the server make beside its socket: nothing, since it has its name before them. The directory is often /tmp or
/// /run, shared with everybody. The control of a test (PK_SOCKETDIR=1) is the rule of before, the whole directory.
fn socket_rights(socket: Option<&std::path::Path>) -> Vec<PathBuf> {
    match snowglob_flake::switch("PK_SOCKETDIR").is_ok() {
        true => socket.and_then(|p| p.parent()).map(PathBuf::from).into_iter().collect(),
        false => vec![],
    }
}

/// Write the first keys to `path`: a new file of mode 0600 under a temporary name, never one that was there nor a link, then
/// renamed over `path`.
fn write_keys(path: &std::path::Path, data: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = path.with_extension("tmp");
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let write = || {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        crate::wal::sync_dir(path.parent().unwrap_or(std::path::Path::new(".")))
    };
    write().inspect_err(|_| _ = std::fs::remove_file(&tmp))
}

/// Run the API server until a termination signal.
pub fn serve(mut cfg: Cfg, o: Options, make: MakeSlot, kind: Box<dyn Vm>, seed: impl FnOnce(&Arc<Hub>)) -> io::Result<()> {
    prepare();
    snowglob_glint::hook();
    // Asked before the walls go up: the filter of system calls answers the isatty probe with ENOTTY, so after
    // `confine` a terminal would look like a pipe and the first keys would never be shown on one.
    use std::io::IsTerminal;
    let stdout_is_terminal = std::io::stdout().is_terminal();
    // SAFETY: the front passes the link as descriptor 3, and nothing has touched it yet.
    let link = o.worker.is_some().then(|| unsafe { std::os::unix::net::UnixStream::from_raw_fd(3) });
    if let Some(l) = &link {
        // SAFETY: a plain call on a descriptor we own. No program that we start may hold it.
        if unsafe { libc::fcntl(l.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut tag = [0; crate::front::TAG];
        io::Read::read_exact(&mut &*l, &mut tag)?;
        cfg.tag = String::from_utf8_lossy(&tag).into_owned();
        if !crate::front::no_split() {
            let mut part = Default::default();
            match crate::front::recv_link(l, &mut part) {
                Some(crate::front::FromFront::Tasks(n, seq)) => give_tasks(n, seq),
                Some(_) => return Err(io::Error::new(io::ErrorKind::InvalidData, "the first word from the front is not a task share")),
                None => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the front gave no task share")),
            }
        }
    }
    let l = if link.is_none() { Some(listen(o.listen)?) } else { None };
    let at = l.as_ref().map_or(Ok(o.listen), |l| l.local_addr())?;
    if let Some(s) = network(&cfg, &o, at.port())? {
        let out = crate::outbound::Outbound::new(&s)?;
        for a in out.opened() {
            println!("the rules open {a} on this host to machines that ask for it");
        }
        cfg.outbound = Some(out);
        println!("outbound network by {}; log and counters in {}", s.rules.display(), s.state.display());
    }
    // Behind the walls there are no new Unix sockets, and no new files beside this one. It listens below, when there is something to answer.
    let named = o.socket.as_ref().map(|p| Unix::new(p)).transpose()?;
    if o.sandbox {
        // Resolve backtrace symbols before the walls go up: after them, opening /proc/self/exe is refused,
        // and a panic would print no frames. The control of a test (SNOWGLOB_NO_PRIME=1) skips this.
        if snowglob_flake::switch("SNOWGLOB_NO_PRIME").is_err() {
            snowglob_glint::prime_backtrace();
        }
        // A tenant's keys are apart from its data (`keys_of`), and it writes them.
        let keys = cfg.data.as_deref().zip(o.worker.as_deref()).map(|(d, t)| snowglob_base_edge::front::keys_of(d, t));
        let keys = keys.and_then(|k| k.parent().map(PathBuf::from)).filter(|k| Some(&**k) != cfg.data.as_deref());
        if let Some(k) = &keys {
            std::fs::create_dir_all(k)?;
        }
        confine(&cfg, &socket_rights(o.socket.as_deref()).into_iter().chain(keys).collect::<Vec<_>>())?;
    } else {
        reap_children();
    }
    let auth = Auth::open(cfg.data.as_deref(), o.worker.as_deref().unwrap_or("local"), o.limits)?;
    let first = auth.first_start().then(|| {
        let a = auth.add("admin", true, None).0;
        // The operator's own, for everything that a newcomer does: also templates and the console.
        let k = auth.add_with("first run", false, true, None).0;
        (a, k)
    });
    // Otherwise nothing has changed, and a full disk must not keep the server from starting.
    if first.is_some() {
        auth.save()?;
    }
    // Keys go to a terminal only: a pipe or a file (the journal, `docker logs`) is read by others and kept. Elsewhere they go
    // to a file of this user's alone, written now, beside the key set, so that a start that fails below doesn't lose them.
    // Written whole under another name and renamed: a reader never sees half of it. Whatever lies under either name is
    // replaced, not reused: the temporary one is removed and made anew (O_EXCL, O_NOFOLLOW), so it is always a file of
    // mode 0600 and never a link, and the rename replaces `initial-keys` itself, a link too. The control of the test
    // (PK_KEYSINPIPE=1) takes the check away, as before.
    let shown = stdout_is_terminal || snowglob_flake::switch("PK_KEYSINPIPE").is_ok();
    let keys_file = match (&first, cfg.data.as_deref()) {
        (Some((a, k)), Some(d)) if !shown => {
            let path = d.join("initial-keys");
            let text = format!("admin token (console sign-in): {a}\nAPI key: {k}\nDelete this file once they are kept elsewhere.\n");
            write_keys(&path, text.as_bytes()).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "the first keys were made but cannot be written to {}: {e}. 'snowglob keys admin LABEL' and 'snowglob keys manager LABEL' make others",
                        path.display()
                    ),
                )
            })?;
            Some(path)
        }
        _ => None,
    };
    let hub = Hub::open(cfg, auth, make, kind)?;
    let rec = lock(&hub.recovered).clone();
    if rec.sessions > 0 {
        println!("recovered {} sessions in {:.1} ms ({} log records, {} failed)", rec.sessions, rec.ms, rec.records, rec.failed.len());
    }
    seed(&hub);
    if let Ok(t) = hub.template("default") {
        // The same words as after a build, for whoever waits for them. The image, since `--image` doesn't change this one.
        println!("template default is ready, kept from {}", t.image.as_deref().unwrap_or("an earlier start"));
    } else {
        let image = hub.cfg.default_image.clone();
        println!("building the default template from {image}");
        let r = BuildRequest {
            name: "default".into(),
            image,
            size_mib: hub.cfg.largest_image(),
            auth: None,
            samples: vec![],
            size: Default::default(),
        };
        hub.build(r).map_err(io::Error::other)?;
    }
    let api = Api::new(hub.clone())?;
    if let Some(l) = &link {
        api.tell_front(crate::front::ToFront::new(l)?);
    }
    if let Some(u) = named {
        let l = u.listen()?;
        let (a, clients) = (api.clone(), (files() / 16).clamp(1, 128));
        std::thread::Builder::new().name("socket-accept".into()).spawn(move || serve_socket(a, l, clients))?;
    }
    if let Some(l) = &l {
        println!(
            "engine: {}",
            if cfg!(feature = "native") { "native, for linux/amd64 images" } else { "software, for linux/riscv64 images" }
        );
        println!("listening on http://{}", l.local_addr()?);
    }
    match first {
        Some((a, k)) => {
            if shown {
                println!("admin token (console sign-in): {a}\nAPI key: {k}\nThese are shown once.");
            } else if let Some(path) = &keys_file {
                println!(
                    "admin token and API key: in {} (mode 0600, only this user; delete it once read); 'snowglob keys add LABEL' makes a new one",
                    path.display()
                );
            } else {
                println!("admin token and API key were made but not shown: stdout is not a terminal and there is no data directory. Restart with --data DIR; 'snowglob keys add LABEL' then makes a new one.");
            }
        }
        None if l.is_some() => println!("keys as before; 'snowglob keys add LABEL' makes a new one"),
        None => {}
    }
    io::stdout().flush()?;
    let (a, g, quit) = (api.clone(), api.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
    let q = quit.clone();
    // Confined processes may take three quarters. Connections must leave some for logs, files and links.
    let conns = o.max_conns.min(files() / 16).max(1);
    let waiting = files() / 8;
    println!(
        "open files: {}; at most {} confined processes, {conns} requests at once and {waiting} waiting connections",
        files(),
        snowglob_flurry::host::places()
    );
    // Before the first client is let in.
    let h = hub.clone();
    hub.auth.will_watch();
    std::thread::Builder::new().name("keys".into()).spawn(move || h.auth.watch())?;
    let pool = crate::http::serve(conns, waiting, q, move |r, n| g.who(r, n).map(drop), move |r, c| a.handle(r, c))?;
    let orphan = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gone = orphan.clone();
    let given = hub.clone();
    // The control, PK_NOSPLIT=1: as before, it tells nothing, and counts all spare frames that may be.
    if let Some(l) = link.as_ref().filter(|_| !crate::front::no_split()) {
        let (l, h) = (l.try_clone()?, hub.clone());
        std::thread::Builder::new().name("tell".into()).spawn(move || {
            crate::front::tell(l, || {
                let (seq, share) = tasks_answered();
                crate::front::Report { memory: h.holds(), needed: tasks_needed(), seq, share }
            })
        })?;
    }
    std::thread::Builder::new().name("accept".into()).spawn(move || match (l, link) {
        (Some(l), _) => pool.accept(l),
        (_, Some(link)) => {
            let mut part = Default::default();
            while let Some(m) = crate::front::recv_link(&link, &mut part) {
                match m {
                    crate::front::FromFront::Connection(s) => pool.enter(s),
                    crate::front::FromFront::Limit(kib) => given.give(kib),
                    crate::front::FromFront::Tasks(n, seq) => give_tasks(n, seq),
                }
            }
            gone.store(true, std::sync::atomic::Ordering::Relaxed);
        }
        _ => {}
    })?;
    let mut tick = Instant::now();
    while !orphan.load(std::sync::atomic::Ordering::Relaxed) && !terminated(Duration::from_secs(1)) {
        let _ = hub.auth.reload();
        hub.expire();
        snowglob_glint::tick();
        if tick.elapsed() > Duration::from_secs(60) {
            tick = Instant::now();
            let _ = hub.auth.save();
            crate::util::give_back();
        }
    }
    if o.worker.is_none() {
        println!("shutting down");
    }
    quit.store(true, std::sync::atomic::Ordering::Relaxed);
    hub.shutdown();
    snowglob_glint::flush();
    // Behind the walls only where it may remove files (`--no-sandbox`): otherwise the next start takes its place.
    if let Some(p) = &o.socket {
        let _ = std::fs::remove_file(p);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_task_share_never_drops_below_the_current_need() {
        assert_eq!(super::task_share(512, 600, 256), 512, "a reduction below the need is refused");
        assert_eq!(super::task_share(512, 0, 64), 512, "a reduction below the minimum is refused");
        assert_eq!(super::task_share(512, 128, 256), 256, "a safe reduction is applied");
        assert_eq!(super::task_share(128, 128, 256), 256, "an increase is applied");
        for each in 2..=9 {
            for live in 0..1000 {
                let needed = super::tasks_for(live, each);
                let allowed = (needed / 4 * 3 / each).max(1);
                assert!(allowed >= live, "{live} processes of {each} tasks need {needed}, which allows {allowed}");
            }
        }
    }

    /// The worker and the front's starter find the same rules for the outside: in a directory the file of the tenant, if there is
    /// one; a file is everybody's.
    #[test]
    fn the_rules_of_a_tenant_are_its_file_or_everybodys() {
        let dir = std::env::temp_dir().join(format!("snowglob-rules-of-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.json"), "{}").unwrap();
        assert_eq!(super::rules_of(&dir, "a"), Some(dir.join("a.json")));
        assert_eq!(super::rules_of(&dir, "b"), None);
        assert_eq!(super::rules_of(&dir.join("a.json"), "b"), Some(dir.join("a.json")));
        std::fs::remove_dir_all(&dir).unwrap();
    }
    /// Connections that come faster than one thread accepts them wait in the listener's queue. A full queue drops a new one, whose
    /// client tries again only a second later: so the queue holds more than a burst of clients at once.
    #[test]
    fn many_connections_at_once_wait_for_their_turn() {
        use std::os::fd::AsRawFd;
        use std::time::{Duration, Instant};
        const AT_ONCE: usize = 500;
        // The kernel makes no queue longer than this.
        let most = std::fs::read_to_string("/proc/sys/net/core/somaxconn").ok().and_then(|s| s.trim().parse::<usize>().ok());
        if most.is_none_or(|m| m < AT_ONCE) {
            return crate::not_run::not_run(&format!("net.core.somaxconn is {most:?}, less than the {AT_ONCE} connections of the test"));
        }
        let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        // SAFETY: plain calls on our own limit; more descriptors for the test's process, as many as it may have.
        unsafe {
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut r);
            r.rlim_cur = r.rlim_cur.max((AT_ONCE as u64 + 64).min(r.rlim_max));
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
        }
        if r.rlim_cur < AT_ONCE as u64 + 64 {
            return crate::not_run::not_run(&format!("{} descriptors, too few for {AT_ONCE} connections", r.rlim_cur));
        }
        let l = super::listen("127.0.0.1:0".parse().unwrap()).unwrap();
        let to = l.local_addr().unwrap();
        // Nobody accepts: each that finds room is connected, each that doesn't waits for its second try.
        let all: Vec<std::net::TcpStream> = (0..AT_ONCE).map(|_| begin(to)).collect();
        let t = Instant::now();
        let connected = loop {
            let n = all.iter().filter(|s| writable(s.as_raw_fd())).count();
            if n == AT_ONCE || t.elapsed() > Duration::from_millis(500) {
                break n;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(connected, AT_ONCE, "of {AT_ONCE} connections at once only {connected} found room in the queue");
    }
    /// A connection begun without waiting for it.
    fn begin(to: std::net::SocketAddr) -> std::net::TcpStream {
        use std::os::fd::FromRawFd;
        // SAFETY: plain calls on a new descriptor, which the stream then owns.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            let s = std::net::TcpStream::from_raw_fd(fd);
            let std::net::SocketAddr::V4(v4) = to else { unreachable!() };
            let a = libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from(*v4.ip()).to_be() },
                sin_zero: [0; 8],
            };
            let r = libc::connect(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of_val(&a) as u32);
            assert!(r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS));
            s
        }
    }
    /// Its connection is made.
    fn writable(fd: i32) -> bool {
        let mut p = libc::pollfd { fd, events: libc::POLLOUT, revents: 0 };
        // SAFETY: one pollfd.
        unsafe { libc::poll(&mut p, 1, 0) == 1 && p.revents & libc::POLLOUT != 0 }
    }
    /// The socket of `--socket` is named before the walls go up, so the server needs no right to make files where it is, which is often
    /// /tmp or /run, shared with everybody: there it could have put a socket or a file in the place of any other that it may remove.
    #[test]
    fn the_server_may_not_write_where_its_socket_is() {
        // Alone in a process: the child is forked while only this test runs, and the walls are for good.
        const ALONE: &str = "SNOWGLOB_TEST_SOCKET_WALLS";
        if std::env::var_os(ALONE).is_none() {
            let o = alone("the_server_may_not_write_where_its_socket_is").env(ALONE, "1").output().unwrap();
            assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
            return;
        }
        if snowglob_net::walls::version().unwrap() < 1 {
            eprintln!("NOT RUN: serve.rs: the_server_may_not_write_where_its_socket_is: this host has no Landlock");
            return;
        }
        let base = std::env::temp_dir().join(format!("snowglob-socket-walls-{}", std::process::id()));
        let (data, run) = (base.join("data"), base.join("run"));
        std::fs::create_dir_all(&data).unwrap();
        std::fs::create_dir_all(&run).unwrap();
        let (there, p) = (run.clone(), run.join("s"));
        // A client from outside the walls, as a client is.
        let client = move || {
            let t = std::time::Instant::now();
            while std::os::unix::net::UnixStream::connect(&p).is_err() && t.elapsed().as_secs() < 20 {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        };
        // What serve() does, in this order.
        let st = child(client, move || {
            let p = there.join("s");
            let u = super::Unix::new(&p).unwrap();
            let cfg = crate::hub::Cfg { data: Some(data), landlock_optional: true, ..Default::default() };
            super::confine(&cfg, &super::socket_rights(Some(&p))).unwrap();
            let wrote = std::fs::write(there.join("other"), "").is_ok();
            let answers = u.listen().unwrap().accept().is_ok();
            (answers as i32) | (wrote as i32) << 1
        });
        let _ = std::fs::remove_dir_all(&base);
        assert!(st & 1 == 1, "the socket answers: {st}");
        assert!(st & 2 == 0, "the server made a file beside its socket: {st}");
    }
    /// The control of the test above: with the rule of before (PK_SOCKETDIR=1) the server may make files where its socket is.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_server_that_may_write_beside_its_socket_is_noticed() {
        let o = alone("the_server_may_not_write_where_its_socket_is").env("PK_SOCKETDIR", "1").output().unwrap();
        let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && said.contains("made a file beside its socket"), "{said}");
    }
    /// This test program, to run one test alone.
    fn alone(test: &str) -> std::process::Command {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        c.args(["--exact", &format!("serve::tests::{test}"), "--nocapture", "--test-threads=1"]);
        c
    }
    /// What `f` returns in a process of its own, or a negative signal number if it was ended by one; `meanwhile` runs here.
    fn child(meanwhile: impl FnOnce(), f: impl FnOnce() -> i32) -> i32 {
        // SAFETY: only this test's thread runs (`--test-threads=1`), so the child needs no lock that another holds.
        unsafe {
            let pid = libc::fork();
            if pid == 0 {
                libc::alarm(60);
                libc::_exit(std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).unwrap_or(100));
            }
            meanwhile();
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            if libc::WIFSIGNALED(st) {
                -libc::WTERMSIG(st)
            } else {
                libc::WEXITSTATUS(st)
            }
        }
    }
    fn state(pid: i32) -> Option<String> {
        match std::fs::read_to_string(format!("/proc/{pid}/stat")) {
            Ok(s) => Some(s.rsplit_once(") ").expect("a process name in stat").1.split(' ').next().unwrap().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            // Reaped between the open and the read: the file is there, and reading it says the process is gone.
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => None,
            Err(e) => panic!("cannot read /proc/{pid}/stat: {e}"),
        }
    }
    fn zombie(pid: i32) -> bool {
        state(pid).as_deref() == Some("Z")
    }
    fn until(mut done: impl FnMut() -> bool) -> bool {
        let started = std::time::Instant::now();
        while !done() {
            if started.elapsed() >= std::time::Duration::from_secs(5) {
                return false;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        true
    }
    /// `restrict` sets SIGCHLD to SIG_IGN for the server and front roles, so a helper that ends
    /// is reaped by the kernel at once and no zombie stays. Without that, every helper the
    /// server starts and never waits for (the zygote, the pull-starter, the front-starter, the
    /// outbound launcher) stays a zombie after it ends, and over many restarts the process
    /// table fills up until no new process can be started.
    ///
    /// The control takes the setting away and must find a zombie: a test that cannot find one
    /// proves nothing. Both halves run in a process of their own, since the signal handler is
    /// process-wide and the other tests wait for their own children.
    #[test]
    fn the_server_reaps_its_children() {
        const ALONE: &str = "SNOWGLOB_TEST_REAP";
        const CONTROL: &str = "SNOWGLOB_TEST_REAP_CONTROL";
        if std::env::var_os(ALONE).is_some() {
            let control = std::env::var_os(CONTROL).is_some();
            let fork = || {
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    unsafe { libc::_exit(0) };
                }
                assert!(pid > 0, "fork failed: {}", std::io::Error::last_os_error());
                pid
            };
            let before = fork();
            assert!(until(|| zombie(before)), "the child did not become a zombie");
            if !control {
                super::reap_children();
            }
            let after = fork();
            let settled = until(|| if control { zombie(after) } else { state(after).is_none() });
            let (before_state, after_state) = (state(before), state(after));
            for pid in [before, after] {
                unsafe { libc::waitpid(pid, std::ptr::null_mut(), 0) };
            }
            if control {
                assert!(
                    before_state.as_deref() == Some("Z") && settled && after_state.as_deref() == Some("Z"),
                    "the control found no zombie: before={before_state:?}, after={after_state:?}"
                );
            } else {
                assert!(before_state.is_none(), "a child that ended before reap_children stayed: {before_state:?}");
                assert!(settled && after_state.is_none(), "a child that ended after reap_children stayed: {after_state:?}");
            }
            return;
        }
        // The parent: run the test and the control, each in a process of its own.
        for control in [false, true] {
            let mut c = alone("the_server_reaps_its_children");
            c.env(ALONE, "1");
            if control {
                c.env(CONTROL, "1");
            }
            let o = c.output().unwrap();
            let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success(), "control={control} failed:\n{out}");
        }
    }

    #[test]
    fn the_server_reaps_orphaned_descendants() {
        const ROLE: &str = "SNOWGLOB_TEST_REAP_ORPHAN";
        const CONTROL: &str = "SNOWGLOB_TEST_REAP_ORPHAN_CONTROL";
        match std::env::var(ROLE).ok().as_deref() {
            Some("inner") => {
                let control = std::env::var_os(CONTROL).is_some();
                if !control {
                    super::prepare();
                    super::reap_children();
                }
                let mut link = [0; 2];
                assert_eq!(
                    unsafe { libc::pipe2(link.as_mut_ptr(), libc::O_CLOEXEC) },
                    0,
                    "pipe failed: {}",
                    std::io::Error::last_os_error()
                );
                let child = unsafe { libc::fork() };
                if child == 0 {
                    unsafe {
                        libc::close(link[0]);
                        let grandchild = libc::fork();
                        if grandchild == 0 {
                            libc::close(link[1]);
                            libc::_exit(0);
                        }
                        if grandchild < 0 {
                            libc::_exit(1);
                        }
                        let bytes = grandchild.to_ne_bytes();
                        let written = libc::write(link[1], bytes.as_ptr().cast(), bytes.len());
                        libc::close(link[1]);
                        libc::_exit(if written == bytes.len() as isize { 0 } else { 1 });
                    }
                }
                assert!(child > 0, "fork failed: {}", std::io::Error::last_os_error());
                unsafe { libc::close(link[1]) };
                let mut bytes = [0; std::mem::size_of::<i32>()];
                let mut read = 0;
                while read < bytes.len() {
                    let n = unsafe { libc::read(link[0], bytes[read..].as_mut_ptr().cast(), bytes.len() - read) };
                    if n > 0 {
                        read += n as usize;
                        continue;
                    }
                    if n < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    panic!("could not read the grandchild's pid: {n}");
                }
                unsafe { libc::close(link[0]) };
                let grandchild = i32::from_ne_bytes(bytes);
                let settled = until(|| {
                    let (direct, orphaned) = (state(child), state(grandchild));
                    if control {
                        direct.as_deref() == Some("Z") && orphaned.as_deref() == Some("Z")
                    } else {
                        direct.is_none() && orphaned.is_none()
                    }
                });
                assert!(settled, "control={control}: child={:?}, grandchild={:?}", state(child), state(grandchild));
            }
            Some("outer") => {
                unsafe { assert_eq!(libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0), 0) };
                for control in [true, false] {
                    let mut c = alone("the_server_reaps_orphaned_descendants");
                    c.env(ROLE, "inner");
                    if control {
                        c.env(CONTROL, "1");
                    }
                    let o = c.output().unwrap();
                    let mut left = vec![];
                    loop {
                        let pid = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
                        if pid > 0 {
                            left.push(pid);
                            continue;
                        }
                        if pid < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        break;
                    }
                    let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
                    assert!(o.status.success(), "control={control} failed:\n{out}");
                    if control {
                        assert!(!left.is_empty(), "the control found no orphaned child: the test would prove nothing");
                    } else {
                        assert!(left.is_empty(), "orphaned descendants stayed with the supervisor: {left:?}");
                    }
                }
            }
            _ => {
                let o = alone("the_server_reaps_orphaned_descendants").env(ROLE, "outer").output().unwrap();
                let out = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
                assert!(o.status.success(), "{out}");
            }
        }
    }
}
