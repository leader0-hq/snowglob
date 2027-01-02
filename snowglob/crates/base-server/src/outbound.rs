//! Connections that guests make to the outside: this side of the broker (`snowglob_net`, docs/NETWORK.md).
//!
//! The broker is a process of its own. It has the operator's rules and the sockets, decides and connects; it trusts us no
//! further than the tenant's rules go. Here is what belongs to a machine: which names it was given, which connections it has,
//! and that nothing leaves before the log has what led to it.
//!
//! A small process next to us, the launcher, can start a broker again if one dies: we may not start programs once we are
//! confined. It hears nothing from us but "another one".
use snowglob_glint::say;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use snowglob_net::proto::{Frames, Message, ToBroker, ToWorker, UNSENT_MAX};
use snowglob_net::{Effective, Limits, Name, Operator, Policy, Questions, Target};

use crate::hub::Hub;
use crate::session::{set_env, Cell, Msg};
use crate::util::lock;
use crate::vm::Vm;
use crate::wal::{Dec, Enc};

/// The numbers of connections that guests made have this bit, those of clients (net.rs) do not. The rest counts up and is
/// never used twice, unlike the guest's own numbers, which repeat after an undo.
pub const OURS: u64 = 1 << 63;
/// A machine with this much waiting for one slow server stops until a quarter of it has gone. The kernel cannot make one writer
/// wait yet (crates/net/conn-sent.patch).
const WAITING_MAX: usize = 4 << 20;
const CHUNK: usize = 64 << 10;
/// The same for all connections of a machine together, those it has closed included. Beyond, it gets no new ones either.
const MACHINE_MAX: usize = 8 << 20;
/// The same for all machines together. Beyond, only those go on that have less than a [`CHUNK`] waiting.
const ALL_MAX: usize = 128 << 20;
/// Connections of a machine that the broker has not heard of: they wait for the disk.
const OPENING_MAX: usize = 1024;
/// Lines for the log from one machine that the broker has not taken. Beyond, they are left out.
const NOTES_MAX: usize = 256;
/// Bytes that go to the broker at once. Between two portions comes what cannot wait.
const PORTION: usize = 1 << 20;
/// What a message counts besides its data, or single bytes would make millions of them.
const MESSAGE: usize = 512;
/// How long a broker may take to say hello.
const START: Duration = Duration::from_secs(10);

/// What a session may reach. What it asked for never changes, and forks inherit it.
pub struct Access {
    /// The policies as they were given, the oldest ancestor's first. Each narrows the last.
    texts: Vec<String>,
    /// For a new machine that is not a copy: files it gets. The certificate, if it needs one.
    files: Option<String>,
    /// `None` if this server has no network (any more) or the operator took a secret away.
    rules: Mutex<(u64, Option<Effective>)>,
    /// The policies go to the broker in one message. A session stored before that was checked may have more: it has no network.
    fits: bool,
}
impl Access {
    /// For a session that asks for `wish`, or a copy of one with `parent`.
    pub fn new(out: Option<&Outbound>, parent: Option<&Access>, wish: Option<String>) -> Result<Option<Arc<Access>>, String> {
        let mut texts = parent.map_or(vec![], |p| p.texts.clone());
        let asked = wish.is_some();
        if let Some(w) = wish {
            if out.is_none() {
                return Err("this server has no outbound network (snowglob serve --network RULES.json)".into());
            }
            texts.push(w);
        }
        if texts.is_empty() {
            return Ok(None);
        }
        if !snowglob_net::proto::session_fits(&texts) {
            return Err("the network policies of this session and its ancestors are too large for the broker".into());
        }
        let rules = match out.map(|o| o.rules(&texts)) {
            None => (0, None),
            // The operator took something away since; the copy has no network either, but it can be made.
            Some((version, Err(_))) if !asked => (version, None),
            Some((version, r)) => (version, Some(r?)),
        };
        let secrets = rules.1.as_ref().is_some_and(|r| r.has_secrets());
        let files = parent.is_none().then(|| out.filter(|_| secrets).map_or(String::new(), |o| lock(&o.said).certificate.clone()));
        Ok(Some(Arc::new(Access { texts, files, rules: Mutex::new(rules), fits: true })))
    }
    pub fn knows(&self, out: Option<&Arc<Outbound>>, n: &Name) -> bool {
        let mut g = lock(&self.rules);
        if let Some(o) = out.filter(|o| lock(&o.said).version != g.0) {
            let (version, r) = o.rules(&self.texts);
            *g = (version, r.ok());
        }
        g.1.as_ref().is_some_and(|r| r.knows(n))
    }
    /// For the session's own count of questions. The tenant's is in `Outbound`.
    pub fn questions(&self) -> Questions {
        Questions::new(lock(&self.rules).1.as_ref().map_or(snowglob_net::SESSION, Effective::limits), Instant::now())
    }
    pub fn files(&self) -> Option<&str> {
        self.files.as_deref()
    }
    pub fn encode(a: Option<&Access>, e: &mut Enc) {
        let Some(a) = a else {
            e.u(0);
            return;
        };
        e.u(a.texts.len() as u64);
        a.texts.iter().for_each(|t| _ = e.s(t));
        e.u(a.files.is_some() as u64).s(a.files().unwrap_or(""));
    }
    /// For the start of a new machine that is not a copy. Its files are the image's: what is in the way of ours, a link that leads
    /// elsewhere or nowhere among them, is replaced and not followed.
    pub fn furnish(&self, vm: &mut dyn Vm, env: &mut Vec<(String, String)>) -> Result<(), String> {
        let Some(certificate) = &self.files else { return Ok(()) };
        let why = |path: &str, e: i32| format!("the image has no place for {path}: {}", io::Error::from_raw_os_error(e));
        let place = |vm: &mut dyn Vm, path: &str, data: &[u8]| vm.place(path, data).map_err(|e| why(path, e));
        place(vm, "/etc/resolv.conf", format!("nameserver {}\n", snowglob_net::RESOLVER).as_bytes())?;
        if certificate.is_empty() {
            return Ok(());
        }
        // Next to the image's own roots, for programs that have to trust the broker where it adds a secret.
        const BUNDLE: &str = "/etc/ssl/certs/snowglob.pem";
        // Debian and Alpine, Red Hat, SUSE, and what is left.
        const ROOTS: [&str; 4] =
            ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"];
        let mut own = vec![];
        for p in ROOTS {
            match vm.read_file(p, 4 << 20) {
                Ok(b) => {
                    own = b;
                    break;
                }
                Err(libc::ENOENT) => {}
                Err(e) => return Err(format!("the image's own certificates in {p} cannot be used: {}", io::Error::from_raw_os_error(e))),
            }
        }
        place(vm, BUNDLE, &[&own, &b"\n"[..], certificate.as_bytes()].concat())?;
        snowglob_net::ca::BUNDLE_ENV.iter().for_each(|k| set_env(env, k, BUNDLE));
        Ok(())
    }
    /// `None` is damage. Rules that do not hold any more are not: the session goes on without network.
    pub fn decode(d: &mut Dec, out: Option<&Outbound>) -> Option<Option<Arc<Access>>> {
        let texts: Vec<String> = (0..d.u()?).map(|_| d.s()).collect::<Option<_>>()?;
        if texts.is_empty() {
            return Some(None);
        }
        let (has, files) = (d.yes()?, d.s()?);
        let rules = out.map_or((0, None), |o| {
            let (version, r) = o.rules(&texts);
            (version, r.inspect_err(|e| say!("", "network", "snowglob: a session has no network any more: {e}")).ok())
        });
        let fits = snowglob_net::proto::session_fits(&texts);
        if !fits {
            say!("", "network", "snowglob: a session has no network: its policies are too large for the broker");
        }
        Some(Some(Arc::new(Access { texts, files: has.then_some(files), rules: Mutex::new(rules), fits })))
    }
}

/// A connection, as far as the broker knows it or will.
struct Way {
    cell: Weak<Cell>,
    sid: u64,
    /// Its number at the broker, which wants them in order. `None` until the broker hears of it, and then nobody outside does.
    wire: Option<u64>,
    /// Bytes the broker has and the server has not taken.
    under_way: usize,
    /// What has to wait, with the log position it depends on: until that is stored, or until less is under way.
    held: VecDeque<(u64, ToBroker)>,
    /// What `held` costs us.
    waiting: usize,
    /// Up to here nothing in `held` depends on a lost state.
    checked: u64,
    /// Bytes the guest took. The broker has not heard of these.
    taken: usize,
    /// It is in `Inner::ready`.
    ready: bool,
    /// Its entry in `Inner::gated`.
    gate: Option<u64>,
}
/// What we have of a machine.
#[derive(Default)]
struct Machine {
    announced: bool,
    /// Connections without a number.
    opening: usize,
    /// The sum of its connections' `waiting`.
    waiting: usize,
    notes: usize,
    /// Connections for which it was told to stop.
    clogged: BTreeSet<u64>,
}
/// What is to be said, and to whom. Each connection has a line of its own, so that none waits for what another depends on.
#[derive(Default)]
struct Inner {
    link: Option<Arc<UnixStream>>,
    /// For the broker, depending on nothing.
    first: Vec<ToBroker>,
    machines: HashMap<u64, Machine>,
    /// What waits for all machines together, in bytes.
    waiting: usize,
    /// Machines were stopped at the smaller limit of [`ALL_MAX`]: once all together are below it, each is looked at again.
    crowded: bool,
    ways: BTreeMap<u64, Way>,
    /// From the broker's number to ours.
    wires: HashMap<u64, u64>,
    /// Connections for which something may go now.
    ready: VecDeque<u64>,
    /// Connections that wait for the log: position, connection.
    gated: BTreeSet<(u64, u64)>,
    /// Machines that may go on: the connection they stopped for.
    free: Vec<(u64, Weak<Cell>)>,
    /// Machines with lines for the log in `first`.
    noted: BTreeSet<u64>,
    /// The last position that anything depends on.
    want: u64,
    last: u64,
    last_wire: u64,
}
/// What the writer does next.
#[derive(Default)]
struct Portion {
    out: Vec<ToBroker>,
    /// Connections that end because of a state that was not stored.
    over: Vec<(u64, Weak<Cell>)>,
    free: Vec<(u64, Weak<Cell>)>,
}
/// Wakes the writer. Nothing else is locked while this is.
#[derive(Default)]
struct Bell {
    /// It rang. Something waits for the log.
    m: Mutex<(bool, bool)>,
    c: Condvar,
}
impl Bell {
    fn ring(&self) {
        lock(&self.m).0 = true;
        self.c.notify_one();
    }
    fn wait(&self) {
        let mut g = lock(&self.m);
        while !std::mem::take(&mut g.0) {
            g = self.c.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}
/// What the broker said when it started. A new one may say something else, as it reads the operator's file again.
struct Said {
    /// Counts the changes.
    version: u64,
    text: String,
    operator: Arc<Operator>,
    certificate: String,
}
pub struct Outbound {
    said: Mutex<Said>,
    launcher: Mutex<UnixStream>,
    m: Mutex<Inner>,
    bell: Bell,
    hub: OnceLock<Weak<Hub>>,
    questions: Mutex<Questions>,
}

/// How to start brokers.
#[derive(Clone, Debug)]
pub struct Setup {
    /// The operator's rules.
    pub rules: PathBuf,
    /// Log, counters and certificate authority. Nothing that serves guests may write there.
    pub state: PathBuf,
    /// Who the broker is, if the server is root.
    pub user: Option<(u32, u32)>,
    /// Where we listen, or our front. No rule opens that.
    pub port: u16,
    /// The broker may do without Landlock where the host has none.
    pub lax: bool,
}
/// The first argument of the program that leads to `main`.
pub const COMMAND: &str = "net-broker";
const LAUNCH: &str = "launch";
const LAUNCH_LAX: &str = "launch-without-landlock";

/// Run with the arguments after `COMMAND`. Returns the exit status.
pub fn main(args: &[String]) -> i32 {
    match args {
        [l, rules, state, port, user @ ..] if l == LAUNCH || l == LAUNCH_LAX => {
            let user = match user {
                [u, g] => Some((u.parse().unwrap_or(0), g.parse().unwrap_or(0))),
                _ => None,
            };
            // SAFETY: standard input is open and nothing else uses it.
            let lax = l == LAUNCH_LAX;
            if let Err(e) = confine(Path::new(state), lax) {
                eprintln!("snowglob: the launcher of the outbound network cannot confine itself: {e}");
                return 1;
            }
            let program: &[&str] =
                if lax { &["/proc/self/exe", COMMAND, snowglob_net::process::LAX] } else { &["/proc/self/exe", COMMAND] };
            launcher(UnixStream::from(unsafe { OwnedFd::from_raw_fd(0) }), || {
                snowglob_net::process::start(program, user, port.parse().ok(), Path::new(rules), Path::new(state))
            });
            0
        }
        _ => snowglob_net::process::main(args),
    }
}
/// How many brokers may be started: `MOST` at once, and one more after each `EVERY`.
struct Starts {
    left: u32,
    since: Instant,
}
impl Starts {
    const MOST: u32 = 5;
    const EVERY: Duration = Duration::from_secs(10);
    fn new(now: Instant) -> Starts {
        Starts { left: Self::MOST, since: now }
    }
    fn may(&mut self, now: Instant) -> bool {
        let new = (now.saturating_duration_since(self.since).as_secs() / Self::EVERY.as_secs()).min(Self::MOST as u64) as u32;
        self.left += new;
        self.since += Self::EVERY * new;
        if self.left >= Self::MOST {
            (self.left, self.since) = (Self::MOST, now);
        }
        let may = self.left > 0;
        self.left -= may as u32;
        may
    }
}
/// The launcher reads one byte at a time and never looks at it, but it has the rights to become the broker's user and to read
/// the keys. It gets none beyond those it has, writes below `state` only, and so does all it starts.
fn confine(state: &Path, lax: bool) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::DirBuilder::new().mode(0o700).create(state) {
        Err(e) if e.kind() != io::ErrorKind::AlreadyExists => return Err(e),
        _ => {}
    }
    // Started before the server shuts what it inherited, so it has that as well, and a broker would have it from here.
    crate::sandbox::shut_strays(&[state], crate::sandbox::Started::at_start()?)?;
    // The rules may name files with keys anywhere.
    let run = crate::front::ourselves();
    let run: Vec<&Path> = run.iter().map(|p| &**p).collect();
    if crate::sandbox::process_and(crate::sandbox::Role::Starter, &[state], &[Path::new("/")], &run)? || lax {
        return Ok(());
    }
    Err(io::Error::other("this kernel has no Landlock; --allow-no-landlock accepts that"))
}
/// Each byte from the server asks for a new broker; the answer is a byte with the link to it, or why there is none. A server that
/// was taken over may send anything: that ends or replaces its own broker, and nobody else's.
fn launcher(server: UnixStream, mut start: impl FnMut() -> io::Result<(UnixStream, std::process::Child)>) {
    let mut last: Option<std::process::Child> = None;
    let mut starts = Starts::new(Instant::now());
    while crate::front::recv(&server, &mut [0]).is_some() {
        if !starts.may(Instant::now()) {
            let _ = crate::front::send(&server, b"too many were started in a short time.", None);
            continue;
        }
        // The counters belong to one broker at a time.
        if let Some(mut c) = last.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        // If it cannot be said, the server may be gone, which we hear next, or have too many descriptors under way: it asks again.
        let _ = match start() {
            Ok((link, c)) => {
                last = Some(c);
                crate::front::send(&server, b"+", Some(link.as_raw_fd()))
            }
            Err(e) => crate::front::send(&server, e.to_string().as_bytes(), None),
        };
    }
    // The broker sees the end of its link, writes its counters and ends.
    if let Some(mut c) = last {
        let _ = c.wait();
    }
}

impl Outbound {
    /// Start launcher and broker. For a process that is not confined yet and may have one thread only.
    pub fn new(s: &Setup) -> io::Result<Arc<Outbound>> {
        use std::os::unix::process::CommandExt;
        let (ours, theirs) = UnixStream::pair()?;
        let mut c = Command::new("/proc/self/exe");
        c.arg(COMMAND).arg(if s.lax { LAUNCH_LAX } else { LAUNCH }).arg(&s.rules).arg(&s.state).arg(s.port.to_string());
        if let Some((u, g)) = s.user {
            c.arg(u.to_string()).arg(g.to_string());
        }
        // The environment may hold keys. In a group of its own it does not get the ^C that is meant for us, and so can write
        // its counters when we are done.
        c.env_clear().envs(["SSL_CERT_FILE", "SSL_CERT_DIR"].iter().filter_map(|k| Some((*k, std::env::var_os(k)?))));
        c.process_group(0).stdin(OwnedFd::from(theirs)).stdout(io::stderr()).spawn()?;
        ours.set_read_timeout(Some(START))?;
        let (link, certificate, text) = launch(&ours)?;
        let operator = Operator::without_keys(&text).map_err(io::Error::other)?;
        let total: Limits = operator.total;
        Ok(Arc::new(Outbound {
            said: Mutex::new(Said { version: 0, text, operator: Arc::new(operator), certificate }),
            questions: Mutex::new(Questions::new(total, Instant::now())),
            launcher: Mutex::new(ours),
            m: Mutex::new(Inner { link: Some(Arc::new(link)), last: OURS, ..Default::default() }),
            bell: Bell::default(),
            hub: OnceLock::new(),
        }))
    }
    /// The services of this host that the operator opened.
    pub fn opened(&self) -> Vec<std::net::SocketAddr> {
        lock(&self.said).operator.guard.host.clone()
    }
    pub fn start(self: &Arc<Self>, hub: &Arc<Hub>) -> io::Result<()> {
        let _ = self.hub.set(Arc::downgrade(hub));
        let (a, b) = (self.clone(), self.clone());
        std::thread::Builder::new().name("net-out".into()).spawn(move || a.write())?;
        std::thread::Builder::new().name("net-in".into()).spawn(move || b.read())?;
        Ok(())
    }
    /// The log advanced: what waited for it may go.
    pub fn wake(&self) {
        if lock(&self.bell.m).1 {
            self.bell.ring();
        }
    }
    fn hub(&self) -> Option<Arc<Hub>> {
        self.hub.get()?.upgrade()
    }
    /// What a session with these policies may do, and the version of the operator's rules this follows from.
    fn rules(&self, texts: &[String]) -> (u64, Result<Effective, String>) {
        let (version, operator) = {
            let g = lock(&self.said);
            (g.version, g.operator.clone())
        };
        let all = || {
            let mut l = texts.iter().map(|t| Policy::parse(t));
            let first = l.next().ok_or("no policy")??;
            l.try_fold(Effective::new(operator, first)?, |e, p| e.narrow(p?))
        };
        (version, all())
    }
    /// A new broker works by these rules, so we do too.
    fn renew(&self, certificate: String, text: String) -> Result<(), String> {
        let mut g = lock(&self.said);
        if (&g.certificate, &g.text) == (&certificate, &text) {
            return Ok(());
        }
        let operator = Arc::new(Operator::without_keys(&text)?);
        if g.certificate != certificate {
            say!(
                "",
                "network",
                "snowglob: the broker has another certificate; machines made before don't trust it, and don't reach hosts with a secret by TLS"
            );
        }
        *lock(&self.questions) = Questions::new(operator.total, Instant::now());
        *g = Said { version: g.version + 1, text, operator, certificate };
        Ok(())
    }

    // ---- for sessions ----

    /// Whether one more question to the DNS server may be answered, by the session's own count and the tenant's.
    pub fn ask(all: Option<&Arc<Outbound>>, own: &mut Questions) -> bool {
        let (now, mut all) = (Instant::now(), all.map(|o| lock(&o.questions)));
        let yes = own.may(now) && all.as_mut().is_none_or(|a| a.may(now));
        if yes {
            own.take();
            all.iter_mut().for_each(|a| a.take());
        }
        yes
    }
    /// The number of a new connection; the answer comes as `Msg::NetDialed`. An errno if there is no broker at the moment, or
    /// the machine has too much waiting. Nothing leaves before `gate` is durable, here and below.
    pub fn open(&self, cell: &Arc<Cell>, to: &Target, port: u16, gate: u64) -> Result<u64, i32> {
        let mut g = lock(&self.m);
        if g.link.is_none() {
            return Err(libc::ENETUNREACH);
        }
        if !self.announce(&mut g, cell) {
            return Err(libc::ENETUNREACH);
        }
        let conn = g.open(cell.sid, Arc::downgrade(cell), to.to_string(), port, gate).ok_or(libc::EADDRNOTAVAIL)?;
        drop(g);
        self.bell.ring();
        Ok(conn)
    }
    /// Whether the broker knows the session, now or once it has read what is queued.
    fn announce(&self, g: &mut Inner, cell: &Cell) -> bool {
        let Some(a) = cell.access.as_ref().filter(|a| a.fits) else { return false };
        if !std::mem::replace(&mut g.machines.entry(cell.sid).or_default().announced, true) {
            // The name alone may come again after the session was deleted.
            let label = format!("{} {:x}", cell.name, cell.sid);
            g.first.push(ToBroker::Session { id: cell.sid, label, policies: a.texts.clone() });
        }
        true
    }
    /// True if the machine has to stop until `Msg::NetDrained`.
    #[must_use]
    pub fn data(&self, conn: u64, data: &[u8], gate: u64) -> bool {
        let mut g = lock(&self.m);
        for d in data.chunks(CHUNK) {
            g.put(conn, gate, ToBroker::Data { conn, data: d.into() });
        }
        let stop = g.too_much(conn);
        drop(g);
        self.bell.ring();
        stop
    }
    /// The guest sends no more.
    pub fn fin(&self, conn: u64, gate: u64) {
        lock(&self.m).put(conn, gate, ToBroker::Fin { conn });
        self.bell.ring();
    }
    /// The guest closed it. What it sent before still goes out.
    pub fn close(&self, conn: u64, gate: u64) {
        lock(&self.m).put(conn, gate, ToBroker::Close { conn });
        self.bell.ring();
    }
    /// The machine went another way: the server must not take a part for the whole.
    pub fn cut(&self, conn: u64) {
        lock(&self.m).cut(conn);
        self.bell.ring();
    }
    /// The guest took this much of what came.
    pub fn taken(&self, conn: u64, n: usize) {
        lock(&self.m).taken(conn, n);
        self.bell.ring();
    }
    /// Lines for the operator's log.
    pub fn denied(&self, cell: &Cell, name: String) {
        self.note(cell, ToBroker::Denied { session: cell.sid, name })
    }
    pub fn rewound(&self, cell: &Cell) {
        self.note(cell, ToBroker::Rewind { session: cell.sid, what: "went back".into() })
    }
    /// The session is deleted. Its connections are found by `sid`, which is 0 for every ephemeral machine: that closes nothing of another
    /// one only because an ephemeral machine has no `access` and so no connections here. If it ever gets some, find them by the cell, as
    /// `Net::unbind` does.
    pub fn end(&self, cell: &Cell) {
        lock(&self.m).end(cell.sid);
        self.bell.ring();
    }
    fn note(&self, cell: &Cell, m: ToBroker) {
        let mut g = lock(&self.m);
        if g.link.is_none() || cell.access.is_none() {
            return;
        }
        if !self.announce(&mut g, cell) {
            return;
        }
        let n = &mut g.machines.entry(cell.sid).or_default().notes;
        *n += 1;
        if *n > NOTES_MAX {
            drop(g);
            return say!(&cell.name, "network", "snowglob: the log of connections is behind; lines of {} are missing there", cell.name);
        }
        g.noted.insert(cell.sid);
        g.first.push(m);
        drop(g);
        self.bell.ring();
    }

    // ---- threads ----

    fn write(&self) {
        let mut bytes = vec![];
        loop {
            self.bell.wait();
            let Some(hub) = self.hub() else { return };
            let keep = hub.keep();
            loop {
                // Before the look at the log: what it stores from now on rings.
                lock(&self.bell.m).1 = true;
                let durable = keep.map_or(u64::MAX, |k| k.durable());
                let mut g = lock(&self.m);
                // A new broker gets nothing that was meant for the last one: `down` empties all lines.
                let link = g.link.clone();
                let p = g.portion(durable, |gate| keep.is_some_and(|k| k.lost(gate)));
                let (more, want) = (!g.ready.is_empty(), (!g.gated.is_empty()).then_some(g.want));
                drop(g);
                match (want, keep) {
                    (Some(want), Some(k)) => k.request(want),
                    _ => lock(&self.bell.m).1 = false,
                }
                let t0 = Instant::now();
                p.over.iter().for_each(|(token, cell)| post(&hub, cell, Msg::NetReset { token: *token, t0 }));
                p.free.iter().for_each(|(token, cell)| post(&hub, cell, Msg::NetDrained(*token)));
                bytes.clear();
                p.out.iter().for_each(|m| m.encode(&mut bytes));
                if let Some(link) = link.filter(|_| !bytes.is_empty()) {
                    if (&*link).write_all(&bytes).is_err() {
                        let _ = link.shutdown(std::net::Shutdown::Both);
                    }
                }
                bytes.shrink_to(2 * PORTION);
                if !more {
                    break;
                }
            }
        }
    }
    fn read(&self) {
        let mut b = vec![0; 64 << 10];
        loop {
            let link = lock(&self.m).link.clone();
            let mut frames = Frames::default();
            while let Some(n) = link.as_deref().and_then(|l| hear(l, &mut b).ok()).filter(|n| *n > 0) {
                let Some(hub) = self.hub() else { return };
                frames.push(&b[..n]);
                let ok = loop {
                    match frames.take::<ToWorker>() {
                        Ok(Some(m)) => self.message(&hub, m),
                        Ok(None) => break true,
                        Err(_) => break false,
                    }
                };
                if !ok {
                    break;
                }
            }
            drop(link);
            let Some(hub) = self.hub() else { return };
            self.down(&hub);
            drop(hub);
            let mut wait = Duration::from_millis(100);
            let new = loop {
                std::thread::sleep(wait);
                let new = launch(&lock(&self.launcher));
                match new.and_then(|(l, certificate, text)| self.renew(certificate, text).map(|()| l).map_err(io::Error::other)) {
                    Ok(l) => break l,
                    Err(e) if wait < Duration::from_secs(1) => say!("", "broker", "snowglob: no broker for the outbound network: {e}"),
                    Err(_) => {}
                }
                wait = (wait * 4).min(Duration::from_secs(30));
            };
            lock(&self.m).link = Some(Arc::new(new));
            self.bell.ring();
        }
    }
    /// The broker is gone, and all connections with it.
    fn down(&self, hub: &Arc<Hub>) {
        say!("", "broker", "snowglob: the broker of the outbound network ended; its connections are reset, and another one starts");
        let mut g = lock(&self.m);
        g.link = None;
        let ways = std::mem::take(&mut g.ways);
        *g = Inner { last: g.last, ..Default::default() };
        drop(g);
        let t0 = Instant::now();
        for (token, w) in ways {
            post(hub, &w.cell, Msg::NetReset { token, t0 });
        }
    }
    fn message(&self, hub: &Arc<Hub>, m: ToWorker) {
        let t0 = Instant::now();
        let mut g = lock(&self.m);
        let (wire, over) = match &m {
            ToWorker::Opened { conn, errno } => (*conn, *errno != 0),
            ToWorker::Reset { conn, .. } => (*conn, true),
            ToWorker::Data { conn, .. } | ToWorker::Fin { conn } | ToWorker::Sent { conn, .. } => (*conn, false),
            ToWorker::Ready { error, .. } if !error.is_empty() => {
                return say!("", "network", "snowglob: the broker refuses a session: {error}")
            }
            ToWorker::Ready { .. } | ToWorker::Hello { .. } => return,
        };
        // Both sides may end it at the same time.
        let Some(&token) = g.wires.get(&wire) else { return };
        let cell = if over { g.remove(token).map(|w| w.cell) } else { g.ways.get(&token).map(|w| w.cell.clone()) };
        let m = match m {
            ToWorker::Opened { errno, .. } => Msg::NetDialed { token, errno },
            ToWorker::Data { data, .. } => Msg::NetData { token, data, t0 },
            ToWorker::Fin { .. } => Msg::NetEof(token),
            ToWorker::Reset { .. } => Msg::NetReset { token, t0 },
            ToWorker::Sent { n, .. } => {
                g.sent(token, n as usize);
                drop(g);
                return self.bell.ring();
            }
            ToWorker::Ready { .. } | ToWorker::Hello { .. } => return,
        };
        drop(g);
        if over {
            self.bell.ring();
        }
        if let Some(c) = cell {
            post(hub, &c, m);
        }
    }
}
fn post(hub: &Arc<Hub>, cell: &Weak<Cell>, m: Msg) {
    if let Some(c) = cell.upgrade() {
        c.send_away(hub, m);
    }
}
/// The next bytes of a broker. A signal that arrives meanwhile is neither its end nor a fault.
fn hear(mut link: &UnixStream, b: &mut [u8]) -> io::Result<usize> {
    loop {
        match link.read(b) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            r => return r,
        }
    }
}
/// Ask for a broker and wait until it works: the link, the certificate for guests, the operator's rules.
fn launch(launcher: &UnixStream) -> io::Result<(UnixStream, String, String)> {
    let mut l = launcher;
    // An answer that came too late for somebody who asked before.
    l.set_nonblocking(true)?;
    while crate::front::recv(l, &mut [0; 256]).is_some() {}
    l.set_nonblocking(false)?;
    l.write_all(b"?")?;
    let mut b = [0; 256];
    let (n, fd) = crate::front::recv(l, &mut b).ok_or_else(|| io::Error::other("the launcher does not answer"))?;
    let link = UnixStream::from(fd.ok_or_else(|| io::Error::other(String::from_utf8_lossy(&b[..n]).into_owned()))?);
    link.set_read_timeout(Some(START))?;
    let (mut frames, mut b) = (Frames::default(), vec![0; 4096]);
    loop {
        let garbled = |_| io::Error::other("the broker speaks another language");
        match frames.take::<ToWorker>().map_err(garbled)? {
            Some(ToWorker::Hello { certificate, operator }) => {
                link.set_read_timeout(None)?;
                return Ok((link, certificate, operator));
            }
            Some(_) => return Err(io::Error::other("the broker says something else first")),
            None => {}
        }
        match hear(&link, &mut b)? {
            0 => return Err(io::Error::other("the broker did not start, see above")),
            n => frames.push(&b[..n]),
        }
    }
}
impl Inner {
    fn open(&mut self, sid: u64, cell: Weak<Cell>, host: String, port: u16, gate: u64) -> Option<u64> {
        let most = self.most();
        let m = self.machines.entry(sid).or_default();
        if m.opening >= OPENING_MAX || m.waiting > most {
            return None;
        }
        m.opening += 1;
        self.last += 1;
        let conn = self.last;
        let way =
            Way { cell, sid, wire: None, under_way: 0, held: VecDeque::new(), waiting: 0, checked: 0, taken: 0, ready: false, gate: None };
        self.ways.insert(conn, way);
        self.put(conn, gate, ToBroker::Open { conn, session: sid, host, port });
        Some(conn)
    }
    fn put(&mut self, conn: u64, gate: u64, m: ToBroker) {
        let Some(w) = self.ways.get_mut(&conn) else { return };
        // Nothing follows an end, and once is enough.
        if let (Some((_, ToBroker::Close { .. })), _) | (Some((_, ToBroker::Fin { .. })), ToBroker::Fin { .. }) = (w.held.back(), &m) {
            return;
        }
        let cost = cost(&m);
        w.held.push_back((gate, m));
        w.checked = w.checked.min(gate.saturating_sub(1));
        self.want = self.want.max(gate);
        w.waiting += cost;
        self.waiting += cost;
        self.machines.entry(w.sid).or_default().waiting += cost;
        self.ready(conn);
    }
    fn ready(&mut self, conn: u64) {
        if let Some(w) = self.ways.get_mut(&conn).filter(|w| !w.ready) {
            w.ready = true;
            self.ready.push_back(conn);
        }
    }
    /// How much may wait for one machine now.
    fn most(&self) -> usize {
        if self.waiting > ALL_MAX {
            CHUNK
        } else {
            MACHINE_MAX
        }
    }
    /// Whether its machine has to stop for this connection.
    fn too_much(&mut self, conn: u64) -> bool {
        let most = self.most();
        let Some(w) = self.ways.get(&conn) else { return false };
        let m = self.machines.entry(w.sid).or_default();
        if w.waiting > WAITING_MAX || m.waiting > most {
            m.clogged.insert(conn);
            self.crowded |= most < MACHINE_MAX;
        }
        m.clogged.contains(&conn)
    }
    /// Less waits: the machine may go on. And when all together have less than [`ALL_MAX`] again, so may those that were stopped
    /// because of the others, whose own waiting may not change before they go on.
    fn eased(&mut self, sid: u64) {
        let most = self.most();
        self.ease(sid, most / 2, WAITING_MAX / 4 * 3);
        if self.crowded && self.waiting <= ALL_MAX {
            self.crowded = false;
            // Those stopped because of the others go on within their own limits: half of them would keep one with more of its own
            // waiting stopped for good, while its server waits for it.
            let stopped: Vec<u64> = self.machines.iter().filter(|(_, m)| !m.clogged.is_empty()).map(|(sid, _)| *sid).collect();
            stopped.into_iter().for_each(|sid| self.ease(sid, MACHINE_MAX + 1, WAITING_MAX + 1));
        }
    }
    /// Its connections go on if the machine has less than `below` waiting, and each of them less than `each`.
    fn ease(&mut self, sid: u64, below: usize, each: usize) {
        let Some(m) = self.machines.get_mut(&sid).filter(|m| !m.clogged.is_empty() && m.waiting < below) else { return };
        let ways = &self.ways;
        let free = &mut self.free;
        m.clogged.retain(|c| match ways.get(c) {
            Some(w) if w.waiting < each => {
                free.push((*c, w.cell.clone()));
                false
            }
            w => w.is_some(),
        });
    }
    fn remove(&mut self, conn: u64) -> Option<Way> {
        let w = self.ways.remove(&conn)?;
        w.wire.iter().for_each(|x| _ = self.wires.remove(x));
        w.gate.iter().for_each(|g| _ = self.gated.remove(&(*g, conn)));
        let m = self.machines.entry(w.sid).or_default();
        m.opening -= w.wire.is_none() as usize;
        m.waiting -= w.waiting;
        self.waiting -= w.waiting;
        self.eased(w.sid);
        Some(w)
    }
    fn cut(&mut self, conn: u64) -> Option<Way> {
        let w = self.remove(conn)?;
        // The control of a test (PK_BROKERQUEUE=closed): one whose end waits in line is taken for over, as O1 of the first
        // outside review found it, and the broker keeps the connection open.
        if plant() == Some("closed") && matches!(w.held.back(), Some((_, ToBroker::Close { .. }))) {
            return Some(w);
        }
        w.wire.iter().for_each(|c| self.first.push(ToBroker::Cut { conn: *c }));
        Some(w)
    }
    fn end(&mut self, sid: u64) {
        let l: Vec<u64> = self.ways.iter().filter(|w| w.1.sid == sid).map(|w| *w.0).collect();
        l.into_iter().for_each(|c| _ = self.remove(c));
        if self.machines.remove(&sid).is_some_and(|m| m.announced) {
            self.first.push(ToBroker::End { id: sid });
        }
    }
    fn taken(&mut self, conn: u64, n: usize) {
        if let Some(w) = self.ways.get_mut(&conn) {
            // The control of a test (PK_BROKERQUEUE=taken): each read is a message of its own, outside every count (O2).
            if let (Some("taken"), Some(wire)) = (plant(), w.wire) {
                self.first.push(ToBroker::Taken { conn: wire, n: n as u32 });
                return;
            }
            w.taken += n;
            self.ready(conn);
        }
    }
    /// The server took `n` bytes.
    fn sent(&mut self, conn: u64, n: usize) {
        if let Some(w) = self.ways.get_mut(&conn) {
            w.under_way = w.under_way.saturating_sub(n);
            self.ready(conn);
        }
    }
    /// What may go now that everything up to `durable` is decided: stored, or `lost`.
    fn portion(&mut self, durable: u64, lost: impl Fn(u64) -> bool) -> Portion {
        let mut p = Portion { out: std::mem::take(&mut self.first), ..Default::default() };
        for sid in std::mem::take(&mut self.noted) {
            self.machines.get_mut(&sid).into_iter().for_each(|m| m.notes = 0);
        }
        while let Some((_, conn)) = self.gated.first().filter(|g| g.0 <= durable).copied() {
            self.gated.pop_first();
            self.ways.get_mut(&conn).into_iter().for_each(|w| w.gate = None);
            self.ready(conn);
        }
        let mut n = 0;
        while n < PORTION {
            let Some(conn) = self.ready.pop_front() else { break };
            n += self.go_on(conn, durable, &lost, &mut p);
        }
        p.out.append(&mut self.first);
        p.free = std::mem::take(&mut self.free);
        p
    }
    /// Hand over what may go of one connection. Returns how much that was.
    fn go_on(&mut self, conn: u64, durable: u64, lost: &impl Fn(u64) -> bool, p: &mut Portion) -> usize {
        let Some(w) = self.ways.get_mut(&conn) else { return 0 };
        w.ready = false;
        // All of them, also behind what waits for the server: for how long the log remembers it is limited.
        if w.held.iter().any(|(g, _)| *g > w.checked && *g <= durable && lost(*g)) {
            self.cut(conn).into_iter().for_each(|w| p.over.push((conn, w.cell)));
            return 0;
        }
        w.checked = durable;
        let next = w.held.iter().map(|h| h.0).find(|g| *g > durable);
        if let (None, Some(g)) = (w.gate, next) {
            w.gate = Some(g);
            self.gated.insert((g, conn));
        }
        let (mut n, mut over) = (0, false);
        while let Some((_, mut m)) = w.held.pop_front_if(|(gate, m)| {
            *gate <= durable && !matches!(m, ToBroker::Data { data, .. } if w.under_way + data.len() > UNSENT_MAX)
        }) {
            n += cost(&m);
            let wire = *w.wire.get_or_insert_with(|| {
                self.last_wire += 1;
                self.wires.insert(self.last_wire, conn);
                self.machines.entry(w.sid).or_default().opening -= 1;
                self.last_wire
            });
            match &mut m {
                ToBroker::Open { conn, .. } | ToBroker::Fin { conn } => *conn = wire,
                ToBroker::Data { conn, data } => {
                    *conn = wire;
                    w.under_way += data.len();
                }
                ToBroker::Close { conn } => {
                    *conn = wire;
                    over = true;
                }
                _ => unreachable!("not for a connection"),
            }
            p.out.push(m);
        }
        w.waiting -= n;
        self.waiting -= n;
        let sid = w.sid;
        if let Some(conn) = w.wire.filter(|_| w.taken > 0) {
            p.out.push(ToBroker::Taken { conn, n: std::mem::take(&mut w.taken) as u32 });
        }
        self.machines.entry(sid).or_default().waiting -= n;
        self.eased(sid);
        if over {
            self.remove(conn);
        }
        n
    }
}
/// A fault planted for the controls of the tests below, in builds with the feature hostile only.
fn plant() -> Option<&'static str> {
    static P: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    P.get_or_init(|| snowglob_flake::switch("PK_BROKERQUEUE").ok()).as_deref()
}
fn cost(m: &ToBroker) -> usize {
    // The control of a test (PK_BROKERQUEUE=put): what waits isn't counted, as O2 of the first outside review found it.
    if plant() == Some("put") {
        return 0;
    }
    MESSAGE + if let ToBroker::Data { data, .. } = m { data.len() } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- the launcher ----

    /// Taken for an end, it would reset the connections of all machines; while a broker starts, there would be none for a while.
    #[test]
    fn a_signal_is_not_the_end_of_a_broker() {
        extern "C" fn nothing(_: i32) {}
        // SAFETY: a handler that does nothing, for a signal that no other test uses.
        unsafe {
            let mut a: libc::sigaction = std::mem::zeroed();
            a.sa_sigaction = nothing as extern "C" fn(i32) as usize;
            assert_eq!(libc::sigaction(libc::SIGWINCH, &a, std::ptr::null_mut()), 0);
        }
        for limit in [None, Some(Duration::from_secs(20))] {
            let (ours, theirs) = UnixStream::pair().unwrap();
            ours.set_read_timeout(limit).unwrap();
            let (tell, told) = std::sync::mpsc::channel();
            let t = std::thread::spawn(move || {
                // SAFETY: the number of this thread.
                tell.send(unsafe { libc::pthread_self() } as usize).unwrap();
                let mut b = [0; 8];
                hear(&ours, &mut b).map(|n| b[..n].to_vec())
            });
            let id = told.recv().unwrap();
            for _ in 0..10 {
                std::thread::sleep(Duration::from_millis(20));
                // SAFETY: not joined yet, so its number is still its own.
                unsafe { libc::pthread_kill(id as libc::pthread_t, libc::SIGWINCH) };
            }
            // Nobody reads it if the signal has ended that.
            let _ = (&theirs).write_all(b"hello");
            assert_eq!(t.join().unwrap().expect("a signal ended it"), b"hello", "{limit:?}");
        }
    }
    /// A server that was taken over may ask for anything. Each new broker has fresh limits for what connects per second, and costs
    /// the host work, so there may not be any number of them.
    #[test]
    fn a_server_cannot_have_brokers_without_end() {
        let (server, theirs) = UnixStream::pair().unwrap();
        let n = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let m = n.clone();
        let l = std::thread::spawn(move || {
            launcher(theirs, || {
                m.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (a, b) = UnixStream::pair()?;
                Ok((a, Command::new("cat").stdin(OwnedFd::from(b)).stdout(std::process::Stdio::null()).spawn()?))
            })
        });
        server.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // What it may be sent besides: many bytes at once, and descriptors.
        (&server).write_all(&[b'?'; 40]).unwrap();
        crate::front::send(&server, b"x", Some(0)).unwrap();
        let mut links = vec![];
        let (mut got, mut said) = (0, String::new());
        while got < 41 {
            let mut b = [0; 4096];
            let (n, fd) = crate::front::recv(&server, &mut b).expect("the launcher is gone");
            let t = String::from_utf8_lossy(&b[..n]).into_owned();
            got += t.matches(['+', '.']).count();
            said += &t;
            links.extend(fd);
        }
        assert_eq!((n.load(std::sync::atomic::Ordering::SeqCst), links.len()), (5, 5), "{said}");
        // The last one works, those before it have ended.
        let alive = |l: &OwnedFd| {
            let l = UnixStream::from(l.try_clone().unwrap());
            l.set_nonblocking(true).unwrap();
            (&l).read(&mut [0]).is_err()
        };
        // A test that forks at this moment has copies of all descriptors for a while.
        let t = Instant::now();
        while links.iter().filter(|l| alive(l)).count() > 1 && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(links.iter().map(alive).collect::<Vec<_>>(), [false, false, false, false, true]);
        assert!(!l.is_finished());
        drop((server, links));
        l.join().unwrap();
    }
    #[test]
    fn it_writes_only_where_brokers_keep_their_things() {
        let d = std::env::temp_dir().join(format!("snowglob-launcher-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        // SAFETY: the child has one thread and ends without returning to the test harness.
        let st = unsafe {
            let pid = libc::fork();
            if pid == 0 {
                let ok = confine(&d.join("state"), false).is_ok();
                let write = |p: &str| std::fs::write(d.join(p), "x").is_ok() as i32;
                libc::_exit(if ok { write("state/a") | write("b") << 1 | (std::fs::read("/etc/passwd").is_err() as i32) << 2 } else { 99 });
            }
            let mut st = 0;
            libc::waitpid(pid, &mut st, 0);
            libc::WEXITSTATUS(st)
        };
        std::fs::remove_dir_all(&d).unwrap();
        if snowglob_net::walls::version().unwrap() < 1 {
            return crate::not_run::not_run("this kernel has no Landlock");
        }
        assert_eq!(st, 1);
    }
    #[test]
    fn starts_come_back_slowly() {
        let t = Instant::now();
        let mut s = Starts::new(t);
        let mut may = |secs| (0..99).filter(|_| s.may(t + Duration::from_secs(secs))).count();
        assert_eq!([may(0), may(9), may(10), may(19), may(45), may(1000), may(1000)], [5, 0, 1, 0, 3, 5, 0]);
    }

    // ---- the files a machine gets ----

    /// A machine whose files are made by `f`, and what it gets for the network.
    fn furnished(certificate: &str, f: impl FnOnce(&mut snowglob_fs::Fs)) -> (Result<(), String>, crate::vm::Real, Vec<(String, String)>) {
        let cfg = snowglob_crystal::Config { hostname: "m".into(), mem_limit_frames: 1 << 14, max_procs: 1, seed: [0; 32], wall_ns: 0 };
        let mut fs = snowglob_fs::Fs::new();
        f(&mut fs);
        let (mut vm, mut env) = (crate::vm::Real(snowglob_crystal::Machine::new(fs, cfg)), vec![]);
        let r =
            Access { texts: vec![], files: Some(certificate.into()), rules: Mutex::new((0, None)), fits: true }.furnish(&mut vm, &mut env);
        (r, vm, env)
    }
    fn link(fs: &mut snowglob_fs::Fs, path: &str, to: &str) {
        let root = snowglob_fs::Cred::root();
        crate::vm::mkdirs(fs, path.rsplit_once('/').unwrap().0).unwrap();
        let (dir, name) = fs.resolve_parent(1, path.as_bytes(), &root).unwrap();
        fs.symlink(dir, &name, to.as_bytes(), &root).unwrap();
    }
    fn text(vm: &crate::vm::Real, path: &str) -> String {
        String::from_utf8(vm.read_file(path, 1 << 30).unwrap()).unwrap()
    }
    const NAMES: &str = "nameserver 10.0.2.3\n";
    /// Ubuntu's `/etc/resolv.conf` is a link into /run, where nothing is before systemd has started: no name was ever resolved.
    #[test]
    fn a_link_does_not_lead_the_files_away() {
        for to in ["../run/systemd/resolve/stub-resolv.conf", "/etc/passwd", "/dev", "resolv.conf"] {
            let (r, vm, _) = furnished("CERT", |fs| {
                crate::vm::put(fs, "/etc/passwd", b"root").unwrap();
                crate::vm::mkdirs(fs, "/dev").unwrap();
                link(fs, "/etc/resolv.conf", to);
                link(fs, "/etc/ssl/certs/snowglob.pem", "/etc/passwd");
            });
            assert_eq!((r, text(&vm, "/etc/resolv.conf").as_str()), (Ok(()), NAMES), "{to}");
            assert_eq!((text(&vm, "/etc/ssl/certs/snowglob.pem").as_str(), text(&vm, "/etc/passwd").as_str()), ("\nCERT", "root"));
        }
        // The same file under another name keeps what it has.
        let (r, vm, _) = furnished("", |fs| {
            crate::vm::put(fs, "/etc/resolv.conf", b"mine").unwrap();
            let (root, dir) = (snowglob_fs::Cred::root(), fs.resolve(1, b"/etc", true, &snowglob_fs::Cred::root()).unwrap());
            let ino = fs.lookup(dir, b"resolv.conf", &root).unwrap();
            fs.link(ino, dir, b"other", &root).unwrap();
        });
        assert_eq!((r, text(&vm, "/etc/other").as_str(), text(&vm, "/etc/resolv.conf").as_str()), (Ok(()), "mine", NAMES));
    }
    /// Without its files a machine has a network that doesn't work, and nobody would know why.
    #[test]
    fn who_cannot_get_the_files_is_told() {
        let (r, ..) = furnished("", |fs| crate::vm::mkdirs(fs, "/etc/resolv.conf/x").unwrap());
        assert!(r.is_err_and(|e| e.contains("/etc/resolv.conf")));
        let (r, ..) = furnished("CERT", |fs| crate::vm::put(fs, "/etc/ssl", b"a file").unwrap());
        assert!(r.is_err_and(|e| e.contains("/etc/ssl")));
        let big = vec![b'x'; 5 << 20];
        let (r, ..) = furnished("CERT", |fs| crate::vm::put(fs, "/etc/ssl/certs/ca-certificates.crt", &big).unwrap());
        assert!(r.is_err_and(|e| e.contains("ca-certificates.crt")));
    }
    /// The variables point all programs at our file, so it needs the image's own roots, wherever that has them.
    #[test]
    fn the_images_own_roots_stay() {
        for at in ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/ca-bundle.pem", "/etc/ssl/cert.pem"]
        {
            let (r, vm, env) = furnished("CERT", |fs| {
                crate::vm::put(fs, "/usr/share/roots", b"ROOTS").unwrap();
                link(fs, at, "/usr/share/roots");
            });
            assert_eq!((r, text(&vm, "/etc/ssl/certs/snowglob.pem").as_str()), (Ok(()), "ROOTS\nCERT"), "{at}");
            assert!(env.contains(&("SSL_CERT_FILE".into(), "/etc/ssl/certs/snowglob.pem".into())));
        }
    }

    // ---- what is said when ----

    const NOTHING: fn(u64) -> bool = |_| false;
    fn open(n: &mut Inner, gate: u64) -> u64 {
        n.open(1, Weak::new(), "a.example".into(), 443, gate).unwrap()
    }
    fn data(n: usize) -> ToBroker {
        ToBroker::Data { conn: 1, data: vec![0; n] }
    }
    fn kinds(p: &Portion) -> String {
        let kind = |m: &ToBroker| match m {
            ToBroker::Open { .. } => 'o',
            ToBroker::Data { .. } => 'd',
            ToBroker::Fin { .. } => 'f',
            ToBroker::Close { .. } => 'c',
            ToBroker::Cut { .. } => 'x',
            ToBroker::Taken { .. } => 't',
            ToBroker::End { .. } => 'e',
            _ => '?',
        };
        p.out.iter().map(kind).collect()
    }
    /// The broker cuts a connection with more under way than agreed, and the end must come after the data.
    #[test]
    fn no_more_is_under_way_than_agreed_and_the_order_stays() {
        let mut n = Inner::default();
        let c = open(&mut n, 0);
        let k = UNSENT_MAX / CHUNK;
        (0..k + 3).for_each(|_| n.put(c, 0, data(CHUNK)));
        n.put(c, 0, ToBroker::Close { conn: c });
        let all = |n: &mut Inner| {
            let mut s = String::new();
            while !n.ready.is_empty() {
                s += &kinds(&n.portion(0, NOTHING));
            }
            s
        };
        assert_eq!(all(&mut n), format!("o{}", "d".repeat(k)));
        n.sent(c, CHUNK - 1);
        assert_eq!(all(&mut n), "", "one byte too many");
        n.sent(c, 1);
        assert_eq!(all(&mut n), "d");
        n.sent(c, UNSENT_MAX);
        assert_eq!(all(&mut n), "ddc");
        assert!(n.ways.is_empty() && n.wires.is_empty() && n.machines[&1].waiting == 0);
        n.put(c, 0, data(1));
        assert_eq!(all(&mut n), "", "nothing follows");
    }
    /// The end is in line behind something that depends on a state which then can't be stored. If only the end's own place in the
    /// line were left of the connection, nobody would tell the broker, and the server would wait for the rest of it.
    #[test]
    fn a_connection_that_was_closed_is_cut_if_a_state_before_is_lost() {
        let mut n = Inner::default();
        let c = open(&mut n, 1);
        assert_eq!(kinds(&n.portion(1, NOTHING)), "o");
        n.put(c, 2, data(1));
        n.put(c, 3, ToBroker::Close { conn: c });
        assert_eq!(kinds(&n.portion(1, NOTHING)), "");
        let p = n.portion(2, |g| g == 2);
        assert_eq!((&*kinds(&p), p.over.len()), ("x", 1), "the broker is told");
        // Its data has gone out, and only the end waits at a state that is lost: the broker is told all the same.
        let c = open(&mut n, 4);
        n.put(c, 4, data(1));
        assert_eq!(kinds(&n.portion(4, NOTHING)), "od");
        n.put(c, 5, ToBroker::Close { conn: c });
        let p = n.portion(5, |g| g == 5);
        assert_eq!((&*kinds(&p), p.over.len()), ("x", 1), "the broker is told of the end alone");
        // One that the broker never heard of just ends.
        open(&mut n, 5);
        let p = n.portion(5, |g| g == 5);
        assert_eq!((&*kinds(&p), p.over.len(), n.machines[&1].opening), ("", 1, 0));
    }
    #[test]
    fn nobody_waits_for_what_another_depends_on() {
        let mut n = Inner::default();
        let l: Vec<u64> = (0..5).map(|_| open(&mut n, 0)).collect();
        assert_eq!(kinds(&n.portion(0, NOTHING)), "ooooo");
        n.put(l[0], 9, data(1));
        n.put(l[1], 0, data(1));
        n.taken(l[0], 7);
        n.cut(l[2]);
        assert_eq!(kinds(&n.portion(8, NOTHING)), "xtd");
        n.end(1);
        assert_eq!(kinds(&n.portion(9, NOTHING)), "", "it was never announced");
    }
    /// The disk stalls, and the machine goes on as fast as it can with the smallest pieces.
    /// The limit of each machine alone would be one that a tenant multiplies by starting more.
    #[test]
    fn many_machines_fill_only_so_much_together() {
        let mut n = Inner::default();
        let conns: Vec<u64> = (1..=300).map(|sid| n.open(sid, Weak::new(), String::new(), 1, 0).unwrap()).collect();
        n.portion(0, NOTHING);
        let mut i = 0;
        for c in &conns {
            while !n.too_much(*c) {
                i += 1;
                n.taken(*c, 1);
                n.put(*c, i, data(30_000));
            }
        }
        let all = |n: &Inner| n.machines.values().map(|m| m.waiting).sum::<usize>();
        assert!(all(&n) < ALL_MAX + 300 * 2 * CHUNK, "{} MiB", all(&n) >> 20);
        // Somebody who has little waiting goes on.
        let c = n.open(999, Weak::new(), String::new(), 1, i).unwrap();
        n.put(c, i, data(1000));
        assert!(!n.too_much(c));
        // And everybody, once the disk and the servers outside do.
        while !(n.portion(i, NOTHING).out.is_empty() && n.ready.is_empty()) {
            conns.iter().for_each(|c| n.sent(*c, UNSENT_MAX));
        }
        assert_eq!(all(&n), 0);
        assert!(conns.iter().all(|c| !n.too_much(*c)) && n.machines.values().all(|m| m.clogged.is_empty()));
    }
    /// While all machines together have too much waiting, one with a little is stopped too. Once the others' waiting has gone, it
    /// goes on, even if its own server reads nothing yet: that server may wait for it.
    #[test]
    fn a_machine_stopped_because_all_had_too_much_goes_on_when_they_no_longer_have() {
        let mut n = Inner::default();
        let slow = n.open(1000, Weak::new(), String::new(), 1, 0).unwrap();
        n.portion(0, NOTHING);
        // Its server reads nothing: what is under way stays, and two more chunks wait.
        (0..UNSENT_MAX / CHUNK + 2).for_each(|_| n.put(slow, 0, data(CHUNK)));
        for k in 0.. {
            assert!(k < 100, "handing over does not end");
            if n.ready.is_empty() {
                break;
            }
            n.portion(0, NOTHING);
        }
        assert!(!n.too_much(slow));
        // The disk stalls for many others.
        let conns: Vec<u64> = (1..=300).map(|sid| n.open(sid, Weak::new(), String::new(), 1, 0).unwrap()).collect();
        n.portion(0, NOTHING);
        let mut i = 0;
        for c in &conns {
            while !n.too_much(*c) {
                assert!(i < 100_000, "filling does not end");
                i += 1;
                n.taken(*c, 1);
                n.put(*c, i, data(30_000));
            }
        }
        assert!(n.waiting > ALL_MAX && n.too_much(slow));
        // And catches up.
        let mut free = vec![];
        for k in 0.. {
            assert!(k < 100_000, "catching up does not end: {} ready, {} KiB waiting", n.ready.len(), n.waiting >> 10);
            conns.iter().for_each(|c| n.sent(*c, UNSENT_MAX));
            let p = n.portion(i, NOTHING);
            free.extend(p.free.iter().map(|f| f.0));
            if p.out.is_empty() && n.ready.is_empty() {
                break;
            }
        }
        assert!(n.waiting == n.machines[&1000].waiting && n.waiting > 2 * CHUNK && n.waiting <= ALL_MAX, "only its own waits");
        assert!(!n.too_much(slow) && free.contains(&slow), "stopped with {} KiB waiting", n.machines[&1000].waiting >> 10);
    }
    /// The same for a machine with more of its own waiting, within its own limits (two connections of 2.5 MiB each, 5 MiB of
    /// `MACHINE_MAX`): stopped only because of the others, it goes on when they are done, though half of its limit is less.
    #[test]
    fn a_machine_stopped_because_of_the_others_goes_on_within_its_own_limits() {
        let mut n = Inner::default();
        let slow: Vec<u64> = (0..2).map(|_| n.open(1000, Weak::new(), String::new(), 1, 0).unwrap()).collect();
        n.portion(0, NOTHING);
        for c in &slow {
            (0..(UNSENT_MAX + (5 << 20) / 2) / CHUNK).for_each(|_| n.put(*c, 0, data(CHUNK)));
        }
        for k in 0.. {
            assert!(k < 1000, "handing over does not end");
            if n.ready.is_empty() {
                break;
            }
            n.portion(0, NOTHING);
        }
        let own = n.machines[&1000].waiting;
        assert!(own > MACHINE_MAX / 2 && own <= MACHINE_MAX && slow.iter().all(|c| !n.too_much(*c)), "{} KiB", own >> 10);
        let conns: Vec<u64> = (1..=300).map(|sid| n.open(sid, Weak::new(), String::new(), 1, 0).unwrap()).collect();
        n.portion(0, NOTHING);
        let mut i = 0;
        for c in &conns {
            while !n.too_much(*c) {
                assert!(i < 100_000, "filling does not end");
                i += 1;
                n.taken(*c, 1);
                n.put(*c, i, data(30_000));
            }
        }
        assert!(n.waiting > ALL_MAX && slow.iter().all(|c| n.too_much(*c)));
        let mut free = vec![];
        for k in 0.. {
            assert!(k < 100_000, "catching up does not end");
            conns.iter().for_each(|c| n.sent(*c, UNSENT_MAX));
            let p = n.portion(i, NOTHING);
            free.extend(p.free.iter().map(|f| f.0));
            if p.out.is_empty() && n.ready.is_empty() {
                break;
            }
        }
        assert_eq!(n.waiting, n.machines[&1000].waiting, "only its own waits");
        assert!(slow.iter().all(|c| !n.too_much(*c) && free.contains(c)), "stopped with {} KiB waiting", n.machines[&1000].waiting >> 10);
    }
    #[test]
    fn a_machine_fills_only_so_much_while_the_disk_stalls() {
        let mut n = Inner::default();
        let c = open(&mut n, 0);
        n.portion(0, NOTHING);
        let mut i = 0;
        while !n.too_much(c) {
            i += 1;
            n.taken(c, 1);
            n.put(c, i, data(1));
            assert!(i < 100_000, "what waits is counted");
        }
        assert!((1000..10_000).contains(&i) && n.ready.len() == 1, "{i}");
        // Connections that it closes again count until they are gone.
        i = 200_000;
        while let Some(c) = n.open(1, Weak::new(), String::new(), 1, i) {
            n.taken(c, 1);
            i += 1;
            n.put(c, i, data(30_000));
            n.put(c, i, ToBroker::Close { conn: c });
            assert!(i < 300_000);
        }
        assert!(n.ways.len() < 300 && n.machines[&1].waiting < MACHINE_MAX + (64 << 10));
        assert!(n.open(2, Weak::new(), String::new(), 1, i).is_some(), "another machine");
        // Small ones have their own limit.
        let k = (0..).take_while(|_| n.open(2, Weak::new(), String::new(), 1, i).is_some()).count();
        assert_eq!(k, OPENING_MAX - 1);
        while !(n.portion(i, NOTHING).out.is_empty() && n.ready.is_empty()) {}
        assert_eq!((n.machines[&1].waiting, n.machines[&2].opening), (0, 0));
    }
    /// A program that reads a byte at a time while the disk stalls: the broker hears of it once, not once for each read.
    #[test]
    fn what_was_read_is_said_once() {
        let mut n = Inner::default();
        let c = open(&mut n, 0);
        assert_eq!(kinds(&n.portion(0, NOTHING)), "o");
        (0..100_000).for_each(|_| n.taken(c, 1));
        let p = n.portion(0, NOTHING);
        assert_eq!(kinds(&p), "t", "one message for all reads");
        assert!(matches!(p.out[..], [ToBroker::Taken { n: 100_000, .. }]));
    }
    /// The control of the tests above: with what waits not counted, or each read a message of its own, as O2 of the first
    /// outside review found the queue to the broker, or a closed connection not cut (O1), the tests notice.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn with_the_queue_to_the_broker_uncounted_it_is_noticed() {
        let run = |fault: Option<&str>, test: &str| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if let Some(f) = fault {
                c.env("PK_BROKERQUEUE", f);
            }
            let out = c.args(["--exact", test]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (
                out.status.success() && text.contains("1 passed"),
                ["what waits is counted", "one message for all reads", "the broker is told"].iter().any(|m| text.contains(m)),
            )
        };
        for (f, t) in [
            ("put", "outbound::tests::a_machine_fills_only_so_much_while_the_disk_stalls"),
            ("taken", "outbound::tests::what_was_read_is_said_once"),
            ("closed", "outbound::tests::a_connection_that_was_closed_is_cut_if_a_state_before_is_lost"),
        ] {
            assert_eq!(run(None, t), (true, false), "{t} without the fault");
            assert_eq!(run(Some(f), t), (false, true), "{t} with {f}");
        }
    }
    /// Any order of events: what is under the broker's eyes is what was stored, whole and in order, or it is cut.
    #[test]
    fn whatever_happens_only_stored_things_are_said_in_order() {
        let mut x = 88172645463325252u64;
        let mut rnd = move |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let (mut lost_ones, mut stops) = (0, 0);
        for _ in 0..60 {
            let mut n = Inner::default();
            // The positions of the log, and which are lost.
            let (mut end, mut durable, mut lost) = (0, 0, BTreeSet::new());
            // What each connection said: gate and bytes; whether it is over. What the broker got.
            let mut said: BTreeMap<u64, (Vec<(u64, u8)>, bool)> = BTreeMap::new();
            let mut got: BTreeMap<u64, (Vec<u8>, char)> = BTreeMap::new();
            let (mut wires, mut stopped) = (HashMap::new(), HashMap::new());
            let mut byte = 0u8;
            for step in 0..400 {
                let conns: Vec<u64> = said.iter().filter(|s| !s.1 .1).map(|s| *s.0).collect();
                let pick = (!conns.is_empty()).then(|| conns[rnd(conns.len() as u64) as usize]);
                match (rnd(10), pick) {
                    (0, _) => {
                        end += 1;
                        let sid = 1 + rnd(3);
                        let c = n.open(sid, Weak::new(), String::new(), 1, end).unwrap();
                        said.insert(c, (vec![], false));
                    }
                    (1..=4, Some(c)) => {
                        // Several belong to the same state, which may be decided by now.
                        if rnd(3) > 0 {
                            end += 1;
                            if rnd(20) == 0 {
                                lost.insert(end);
                            }
                        }
                        byte = byte.wrapping_add(1);
                        let most = if rnd(2) == 0 { 10 } else { CHUNK as u64 };
                        let d = vec![byte; 1 + rnd(most) as usize];
                        said.get_mut(&c).unwrap().0.extend(d.iter().map(|b| (end, *b)));
                        n.put(c, end, ToBroker::Data { conn: c, data: d });
                        if n.too_much(c) {
                            stopped.insert(c, step);
                        }
                    }
                    (5, Some(c)) if rnd(4) == 0 => {
                        n.put(c, end, ToBroker::Close { conn: c });
                        said.get_mut(&c).unwrap().1 = true;
                    }
                    (6, Some(c)) if rnd(8) == 0 => {
                        n.cut(c);
                        said.get_mut(&c).unwrap().1 = true;
                    }
                    (7, _) => durable += rnd(end - durable + 1),
                    _ => {}
                }
                let last = step == 399;
                loop {
                    if last {
                        durable = end;
                        got.iter().for_each(|(w, _)| wires.get(w).into_iter().for_each(|c| n.sent(*c, UNSENT_MAX)));
                    }
                    let p = n.portion(durable, |g| lost.contains(&g));
                    lost_ones += p.over.len();
                    p.free.iter().for_each(|f| _ = stopped.remove(&f.0));
                    for (c, _) in &p.over {
                        said.get_mut(c).unwrap().1 = true;
                        stopped.remove(c);
                    }
                    for m in &p.out {
                        match m {
                            ToBroker::Open { conn, .. } => {
                                wires.insert(*conn, *n.wires.get(conn).unwrap_or(&0));
                                assert!(got.last_key_value().is_none_or(|g| g.0 < conn), "numbers go up");
                                got.insert(*conn, (vec![], 'o'));
                            }
                            ToBroker::Data { conn, data } => {
                                let g = got.get_mut(conn).unwrap();
                                assert_eq!(g.1, 'o');
                                g.0.extend(data);
                            }
                            ToBroker::Close { conn } => got.get_mut(conn).unwrap().1 = 'c',
                            ToBroker::Cut { conn } => {
                                let g = got.get_mut(conn).unwrap();
                                assert_eq!(g.1, 'o', "cut once, and only what is open");
                                g.1 = 'x';
                            }
                            _ => {}
                        }
                    }
                    if !last || (n.ready.is_empty() && p.out.is_empty()) {
                        break;
                    }
                }
                let waiting: usize = n.ways.values().map(|w| w.waiting).sum();
                assert_eq!(waiting, n.machines.values().map(|m| m.waiting).sum::<usize>());
                assert_eq!(waiting, n.waiting);
                assert_eq!(n.ways.values().filter(|w| w.wire.is_none()).count(), n.machines.values().map(|m| m.opening).sum::<usize>());
                assert!(
                    n.ways.iter().all(|(c, w)| w.held.is_empty()
                        || w.ready
                        || w.gate.is_some_and(|g| n.gated.contains(&(g, *c)))
                        || w.under_way > 0),
                    "somebody is forgotten"
                );
            }
            // Bytes are numbered by who said them, so this finds the way from the broker's number to ours by itself.
            for (bytes, how) in got.values() {
                let whole = |s: &(Vec<(u64, u8)>, bool)| s.0.len() >= bytes.len() && s.0.iter().zip(bytes).all(|(a, b)| a.1 == *b);
                let from = said.values().find(|s| whole(s)).expect("what was never said");
                assert!(from.0.iter().take(bytes.len()).all(|b| !lost.contains(&b.0)), "a lost state was said");
                if *how == 'c' {
                    assert!(said.values().any(|s| s.1 && s.0.len() == bytes.len() && whole(s)), "a part with a proper end");
                }
                if *how == 'o' {
                    assert!(said.values().any(|s| !s.1 && whole(s)), "over, and the broker does not know");
                }
            }
            assert!(stopped.iter().all(|(c, _)| said[c].1), "somebody waits for ever");
            stops += stopped.len();
        }
        assert!(lost_ones > 20, "{lost_ones} {stops}");
    }
    /// The broker takes a session in one frame of at most 1 MiB, and ends at a larger one, for every session. Forks add their
    /// policy to their parent's, so each may be small and all of them not.
    #[test]
    fn policies_that_the_broker_cannot_take_are_refused() {
        // JSON writes each `"` of a text as two bytes.
        let big = format!("{{\"allow\":[{}]}}", vec![r#"{"host":"a.example.com"}"#; 13_000].join(","));
        let p = Access { texts: vec![big.clone()], files: None, rules: Mutex::new((0, None)), fits: true };
        assert!(Access::new(None, Some(&p), None).is_ok(), "one of them fits");
        let p = Access { texts: vec![big.clone(), big.clone(), big], files: None, rules: Mutex::new((0, None)), fits: true };
        let e = Access::new(None, Some(&p), None).err().expect("three do not");
        assert!(e.contains("too large"), "{e}");
    }
    /// A session stored by a server that did not check the size of its policies still comes back, but without network: sent to the
    /// broker, it would stop it, for every session, at every start.
    #[test]
    fn a_stored_session_too_large_for_the_broker_has_no_network() {
        let big = "x".repeat(snowglob_net::proto::BODY_MAX);
        for (texts, fits) in [(vec!["{}".to_string()], true), (vec![big], false)] {
            let a = Access { texts, files: None, rules: Mutex::new((0, None)), fits: true };
            let mut e = Enc::default();
            Access::encode(Some(&a), &mut e);
            let b = Access::decode(&mut Dec(&e.0), None).unwrap().expect("the session is kept");
            assert_eq!(b.fits, fits);
        }
    }
    #[test]
    fn records() {
        let a = Access {
            texts: vec!["{}".into(), "{\"allow\":[]}".into()],
            files: Some("PEM".into()),
            rules: Mutex::new((0, None)),
            fits: true,
        };
        for a in [None, Some(&a)] {
            let mut e = Enc::default();
            Access::encode(a, &mut e);
            let b = Access::decode(&mut Dec(&e.0), None).unwrap();
            assert_eq!(b.as_ref().map(|b| (b.texts.clone(), b.files.clone())), a.map(|a| (a.texts.clone(), a.files.clone())));
        }
        assert!(Access::decode(&mut Dec(&[1]), None).is_none());
    }
}
