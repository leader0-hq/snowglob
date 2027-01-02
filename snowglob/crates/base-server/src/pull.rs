//! An image is fetched and unpacked in a process of its own: this starts it and talks to it. What
//! that process and its starter may do is in `sandbox::pull`.
//!
//! A server that has confined itself cannot start a program: `execve` is not in its allowlist
//! and ends the process. So one more process is forked before that, as the front forks its
//! starter, and it may do one thing: start `/proc/self/exe pull-helper` for one image, with no
//! arguments and no environment, and answer with the link to it. Everything the helper needs —
//! the image, the login, the limits, where the page file goes — travels inside that link, and
//! not as an argument or an environment word, where `/proc/PID/cmdline` or `/proc/PID/environ`
//! would show the login to whoever may read it.
//!
//! No new hole is opened by it: the program, its argument and its environment are constants, so
//! no text a client can influence ever becomes a command. What the server gains is "start this
//! one program", which is what the front's starter already is for its workers.
use crate::sandbox::{pull, Role};
use snowglob_mold::remote::{Bounds, Job};
use std::io;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// What the server asks the starter for, and what it takes back.
const START: u8 = b'1';
const STOP: u8 = b'2';

/// How long the starter looks at its child before it looks at the link again.
const TICK: i32 = 20;

/// How long the server waits for the starter to say how a helper ended.
const AFTER: Duration = Duration::from_secs(30);

const READY: Duration = Duration::from_secs(30);

/// The deadline of a pull that names none.
const LONGEST: Duration = Duration::from_secs(900);

/// The link to the starter, if one was started before this process was confined. One image at
/// a time: a pull is heavy and there is one disk, and the hub builds one template at a time
/// besides (`tmpl::Hub::build`).
static STARTER: OnceLock<Mutex<Option<UnixStream>>> = OnceLock::new();

/// Set when the starter stopped answering in the middle of a message: what it says after that
/// cannot be attributed to a pull any more, so none is started.
static BROKEN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Where the files of an image wait while it is unpacked: the one directory a helper may write.
pub fn unpack_of(data: &Path) -> PathBuf {
    data.join("unpack")
}

/// Start the process that starts image helpers. Call it before this process is confined and
/// before any other thread runs. `dir` is the data directory; the starter may write only in
/// [`unpack_of`], which is also the directory a helper puts its page file in. A helper inherits
/// what the starter may do, so giving the starter the whole data directory would give it every
/// session and template of every tenant too.
pub fn start(dir: &Path, lax: bool) -> io::Result<()> {
    start_with(Path::new("/proc/self/exe"), dir, lax)
}

fn stop_start(pid: i32) {
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        let mut status = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid || (r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)) {
            return;
        }
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    unsafe { libc::kill(pid, libc::SIGKILL) };
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut status = 0;
        let r = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if r == pid || (r < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)) {
            return;
        }
        if Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// The same, for a program of its own: `/proc/self/exe` is this program, which in a test is the
/// test's own, and the helper it starts must be the real one.
pub fn start_with(program: &Path, dir: &Path, lax: bool) -> io::Result<()> {
    if STARTER.get().is_some() {
        return Ok(());
    }
    // The three places a pull writes to and reads from, made here: the starter is given rules for
    // all of them, and a rule for a path that is not there yet is left out.
    let unpack = unpack_of(dir);
    for d in [&unpack, &unpack_of(dir).with_file_name("blobs"), &unpack_of(dir).with_file_name("images")] {
        std::fs::create_dir_all(d)?;
    }
    let blobs = unpack_of(dir).with_file_name("blobs");
    pull::share(&[&unpack, &blobs, &blobs.join("sha256"), &blobs.join("sha512")])?;
    let program = program.to_path_buf();
    let (mut ours, theirs) = UnixStream::pair()?;
    // SAFETY: a plain query.
    let server = unsafe { libc::getpid() };
    // SAFETY: no other thread runs yet, so the child may do anything that we may, and it ends
    // without returning here.
    let pid = match unsafe { libc::fork() } {
        -1 => return Err(io::Error::last_os_error()),
        0 => {
            drop(ours);
            let code = match starter(theirs, &unpack, lax, &program, server) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("snowglob: the process that starts image helpers ended: {e}");
                    1
                }
            };
            std::process::exit(code);
        }
        pid => {
            drop(theirs);
            pid
        }
    };
    match await_ready(&mut ours) {
        Ok(b'R') => {
            // A second caller keeps the first: one starter serves the whole server.
            let second = STARTER.set(Mutex::new(Some(ours))).is_err();
            if second {
                stop_start(pid);
            }
            Ok(())
        }
        Ok(_) => {
            drop(ours);
            stop_start(pid);
            Err(io::Error::other("the process that starts image helpers sent an invalid startup answer"))
        }
        Err(e) => {
            drop(ours);
            stop_start(pid);
            Err(io::Error::new(e.kind(), format!("the process that starts image helpers did not start: {e}")))
        }
    }
}

/// The one byte the starter sends once it is confined, within `READY`. The link keeps no deadline after it: the answers of
/// later pulls have their own, and one cut short by this one would leave its rest to be read as the next pull's answer.
fn await_ready(link: &mut UnixStream) -> io::Result<u8> {
    link.set_read_timeout(Some(READY))?;
    let mut ready = [0u8; 1];
    link.read_exact(&mut ready)?;
    link.set_read_timeout(None)?;
    Ok(ready[0])
}

/// Whether a helper can be started at all: without a data directory there is nowhere for one to
/// put the files of an image, and without a starter there is no process to start it.
pub fn ready() -> bool {
    // Not by its lock, which a pull that runs holds: whether there is one never changes once it
    // was started, and one that is gone is said by `fetch`.
    STARTER.get().is_some()
}

/// The starter: one helper at a time, and one answer each. It writes nothing, and it is given
/// the page-file directory rather than the data directory for that reason.
fn starter(mut control: UnixStream, unpack: &Path, lax: bool, program: &Path, server: i32) -> io::Result<()> {
    // Everything else we inherited belongs to the server: listeners, links to its workers, the
    // descriptors of its data. A helper must not inherit them, and neither must we keep them.
    pull::close_all_but(&[0, 1, 2, control.as_raw_fd()])?;
    let mut run = crate::front::ourselves();
    // A program of the test's choosing is what it may start, beside this one.
    run.push(program.to_path_buf());
    let run: Vec<&Path> = run.iter().map(|p| &**p).collect();
    // What a helper gets is what the two of them allow together: Landlock layers stack, and the
    // inner one cannot open what the outer one denies (measured: with the cache only readable
    // here, the helper's own rule for it counts for nothing and the first write fails with
    // `Permission denied`). So the starter is given exactly the three places a pull works in —
    // the page file's directory and the blob cache written, the loaded images read — and the
    // whole of the data directory never: the sessions and templates of every tenant are in it
    // beside them. The starter writes nothing itself; it only starts the helper.
    let data = unpack.parent();
    let (blobs, images) = (data.map(|d| d.join("blobs")), data.map(|d| d.join("images")));
    let writable: Vec<&Path> = [Some(unpack), blobs.as_deref()].into_iter().flatten().collect();
    let readable: Vec<&Path> = images.iter().map(|p| &**p).collect();
    crate::serve::restrict(Role::Helpers, &writable, &readable, &run, lax)?;
    // The rest of its walls: what starting helpers needs and no more, and the places a helper is given.
    let places = pull::confine_starter(unpack, program, server)?;
    control.write_all(b"R")?;
    let mut child: Option<i32> = None;
    loop {
        let mut p = libc::pollfd { fd: control.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        // SAFETY: one valid entry, and a plain timeout. A signal ends it early.
        let n = unsafe { libc::poll(&mut p, 1, TICK) };
        if n < 0 && io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            break;
        }
        if n > 0 && p.revents & libc::POLLIN != 0 {
            let mut b = [0u8; 1];
            match control.read(&mut b) {
                Ok(1) => {}
                // The server is gone: nobody needs another helper.
                _ => break,
            }
            match b[0] {
                START if child.is_none() => match pull::spawn_one(&places) {
                    Ok((link, pid)) => {
                        let sent = crate::front::send(&control, b"+", Some(link.as_raw_fd()));
                        drop(link);
                        if sent.is_err() {
                            pull::end(pid);
                            break;
                        }
                        child = Some(pid);
                    }
                    Err(e) => {
                        if crate::front::send(&control, e.to_string().as_bytes(), None).is_err() {
                            break;
                        }
                    }
                },
                // A second start while one runs is a bug of the server: it is told so.
                START => {
                    if crate::front::send(&control, b"a helper is running", None).is_err() {
                        break;
                    }
                }
                STOP => {
                    if let Some(pid) = child.take() {
                        let st = pull::end(pid);
                        if control.write_all(&(st as u32).to_le_bytes()).is_err() {
                            break;
                        }
                    }
                }
                _ => break,
            }
        }
        if let Some(pid) = child {
            // Looked at without being waited for: while it is not reaped its number, and that of its group, are its own.
            // SAFETY: a child of this process that we have not waited for yet; the structure is valid for the call.
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let r = unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) };
            if r == 0 && unsafe { info.si_pid() } == pid {
                child = None;
                if control.write_all(&(pull::end(pid) as u32).to_le_bytes()).is_err() {
                    break;
                }
            }
        }
    }
    if let Some(pid) = child {
        pull::end(pid);
    }
    Ok(())
}

/// One image, in a process of its own, from a server that is confined and may not start one
/// itself. Only [`ready`] decides whether there is a starter at all; from then on a starter
/// that is gone or that stopped answering is an error and not a reason to pull in the server's
/// own process, which is the thing this exists to avoid.
///
/// `wait` is the time this pull may take, counted from this call: the wait for a pull that runs
/// already, the request and the whole answer together. Nobody waits behind a slow helper longer
/// than their own deadline, and a helper that answers a byte now and then holds nobody longer
/// than that either (a review of pull request 101, B3).
pub fn fetch(job: Job, bounds: &Bounds, wait: Option<Duration>) -> snowglob_mold::Result<snowglob_mold::Image> {
    use snowglob_mold::Error;
    let deadline = Instant::now() + wait.unwrap_or(LONGEST);
    if BROKEN.load(Relaxed) {
        return Err(Error::Io("the process that starts image helpers stopped answering; restart the server".into()));
    }
    let m = STARTER.get().ok_or_else(|| Error::Io("there is no process to start an image helper".into()))?;
    let mut g = turn(m, deadline).ok_or_else(|| Error::Limit("the time for the pull is over: another image was being fetched".into()))?;
    let control = g.as_mut().ok_or_else(|| Error::Io("the process that starts image helpers is gone".into()))?;
    let (unpack, nonce) = (job.unpack.clone(), job.nonce.clone());
    // The helper has no environment and may read no file of the host: it trusts what the operator trusts, and
    // goes through the operator's proxy, only if we say what.
    let mut job = job;
    if job.req.net.roots.is_none() {
        job.req.net.roots = Some(snowglob_mold::operator_roots());
    }
    if job.req.net.proxy.is_none() {
        job.req.net.proxy = Some(snowglob_mold::operator_proxy());
    }
    let r = one(control, job, bounds, deadline);
    // Nothing of a failed or a killed helper stays behind. On success the image has taken the
    // pages and removed the file already.
    if r.is_err() {
        snowglob_mold::remote::forget(&unpack, &nonce);
    }
    r
}

/// The starter, once it is this pull's turn, or nothing if the deadline came first.
fn turn<T>(m: &Mutex<T>, deadline: Instant) -> Option<std::sync::MutexGuard<'_, T>> {
    loop {
        match m.try_lock() {
            Ok(g) => return Some(g),
            Err(std::sync::TryLockError::Poisoned(e)) => return Some(e.into_inner()),
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            Err(std::sync::TryLockError::WouldBlock) => return None,
        }
    }
}

/// The link to a helper, each read and write of which may take only what is left until one
/// deadline: a timeout of the socket alone bounds one read, and a helper that sends a byte a
/// second would hold the pull, and the starter, for as long as it liked.
struct Until<'a> {
    link: &'a UnixStream,
    deadline: Instant,
}

impl Until<'_> {
    fn left(&self) -> io::Result<Duration> {
        match self.deadline.saturating_duration_since(Instant::now()) {
            d if d.is_zero() => Err(io::Error::new(io::ErrorKind::TimedOut, "the time for the pull is over")),
            d => Ok(d),
        }
    }
}

impl Read for Until<'_> {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.link.set_read_timeout(Some(self.left()?))?;
        (&mut &*self.link).read(b)
    }
}

impl Write for Until<'_> {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.link.set_write_timeout(Some(self.left()?))?;
        (&mut &*self.link).write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn one(control: &mut UnixStream, job: Job, bounds: &Bounds, deadline: Instant) -> snowglob_mold::Result<snowglob_mold::Image> {
    use snowglob_mold::Error;
    let gone = || Error::Io("the process that starts image helpers is gone".into());
    control.write_all(&[START]).map_err(|_| gone())?;
    let mut b = [0u8; 256];
    let (n, fd) = crate::front::recv(control, &mut b).ok_or_else(gone)?;
    let Some(fd) = fd else {
        return Err(Error::Io(format!("no image helper was started: {}", String::from_utf8_lossy(&b[..n]))));
    };
    // SAFETY: the descriptor came from the starter and nobody else holds it now.
    let link = unsafe { UnixStream::from_raw_fd(fd.into_raw_fd()) };
    let mut until = Until { link: &link, deadline };
    let reply = match snowglob_mold::remote::write_job(&job, &mut until) {
        Err(e) => Err(Error::Io(format!("cannot ask for the image: {e}"))),
        Ok(()) => snowglob_mold::remote::read_reply(&mut until, bounds.max_entries),
    };
    drop(link);
    // Whatever happened, the helper ends now, with everything of it, and only then is its page file looked at: nobody of it
    // can change the file any more (a review of pull request 101, B1). How it ended tells a limit whose backstop it was
    // from a protocol error.
    let _ = control.write_all(&[STOP]);
    let ended = status(control);
    let mut bounds = bounds.clone();
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } == 0 {
        // The starter gave up root, and so its helpers' files are the overflow user's.
        bounds.owner = Some(pull::NOBODY);
    }
    match reply {
        // The helper's own words count as they are: a signal that the kill sent would otherwise replace the reason it gave.
        Ok(snowglob_mold::remote::Reply::Failed(e)) => Err(e),
        Ok(reply) => snowglob_mold::remote::adopt(reply, &bounds, &job.unpack, &job.nonce),
        Err(_) if Instant::now() >= deadline => Err(Error::Limit("the time for the pull is over".into())),
        Err(e) => Err(match ended {
            // The backstops of the limits, when a helper stopped keeping to them.
            Some(st) if libc::WIFSIGNALED(st) => match libc::WTERMSIG(st) {
                libc::SIGXFSZ => Error::Limit("the image helper wrote more than the disk may hold for one image".into()),
                libc::SIGXCPU | libc::SIGKILL => Error::Limit("the time for the pull is over".into()),
                libc::SIGABRT | libc::SIGSEGV => Error::Limit("the image helper ran out of memory".into()),
                libc::SIGSYS => Error::Io("the image helper made a system call that its walls forbid".into()),
                _ => e,
            },
            _ => e,
        }),
    }
}

/// How the helper ended, if the starter saw it: the status that `waitpid` gave. A starter that
/// does not answer in time leaves its message half read, and nothing after it can be matched to
/// a pull: it is not asked for another, and the pull that waited says why.
fn status(control: &mut UnixStream) -> Option<i32> {
    let _ = control.set_read_timeout(Some(AFTER));
    let mut b = [0u8; 4];
    match control.read_exact(&mut b) {
        Ok(()) => {
            let _ = control.set_read_timeout(None);
            Some(u32::from_le_bytes(b) as i32)
        }
        Err(_) => {
            BROKEN.store(true, Relaxed);
            None
        }
    }
}

/// The helper itself: read the request, put the walls up from what it names, pull, answer. Called
/// by `main` when this program was started with `pull-helper`, with the link on descriptor 3.
pub fn helper_main() -> i32 {
    // SAFETY: descriptor 3 is the link that the starter passed, and nothing has touched it yet.
    let mut link = unsafe { UnixStream::from_raw_fd(3) };
    let _ = link.set_write_timeout(Some(Duration::from_secs(60)));
    // The server writes the request at once; one that never comes leaves this process to its
    // walls and to the `RLIMIT_CPU` of a pull it will not make.
    let _ = link.set_read_timeout(Some(Duration::from_secs(60)));
    let mut job = match snowglob_mold::helper::read_job(&mut link) {
        Ok(j) => j,
        Err(e) => {
            snowglob_mold::helper::tell(&e, &mut link);
            return 1;
        }
    };
    let [unpack, cache, images] = pull::given();
    if let Some(p) = unpack {
        job.unpack = p;
    }
    if job.req.cache_dir.is_some() {
        job.req.cache_dir = cache.or(job.req.cache_dir.take());
    }
    if job.req.images.is_some() {
        job.req.images = images.or(job.req.images.take());
    }
    // The helper's filter refuses netlink, so capture the interface addresses before installing it.
    let own = match snowglob_flake::own_addresses() {
        Ok(addresses) => addresses,
        Err(e) => {
            let e = snowglob_mold::Error::Io(format!("cannot list this host's addresses: {e}"));
            snowglob_mold::helper::tell(&e, &mut link);
            return 1;
        }
    };
    let r = &job.req;
    let limits = pull::Limits {
        // The pull gives up by itself at its own deadline; this is the backstop after it.
        cpu_seconds: r.timeout.map_or(900, |t| t.as_secs()) + 60,
    };
    let walls = pull::confine_helper(&job.unpack, r.cache_dir.as_deref(), r.images.as_deref(), &limits);
    match walls {
        Ok(true) => {}
        // As the broker does: without Landlock a bug in this process could reach every file of
        // the user, other tenants' included. The server already refused to run without it,
        // unless the operator said otherwise.
        Ok(false) if snowglob_flurry::host::ALLOW_NO_LANDLOCK.load(Relaxed) => {}
        Ok(false) => {
            let e = snowglob_mold::Error::Io("this kernel has no Landlock, so the image cannot be fetched in a process of its own".into());
            snowglob_mold::helper::tell(&e, &mut link);
            return 1;
        }
        Err(e) => {
            let e = snowglob_mold::Error::Io(format!("cannot confine the image helper: {e}"));
            snowglob_mold::helper::tell(&e, &mut link);
            return 1;
        }
    }
    snowglob_mold::helper::serve_job_with_own(&job, &mut link, own)
}

#[cfg(test)]
mod tests {
    use super::*;
    /// Control: without the last `set_read_timeout(None)` in `await_ready` the link keeps the deadline of the start.
    #[test]
    fn the_link_keeps_no_deadline_of_the_start() {
        let (mut ours, mut theirs) = UnixStream::pair().unwrap();
        theirs.write_all(b"R").unwrap();
        assert_eq!(await_ready(&mut ours).unwrap(), b'R');
        assert_eq!(ours.read_timeout().unwrap(), None, "the start's deadline stays on the link of every later pull");
    }
}
