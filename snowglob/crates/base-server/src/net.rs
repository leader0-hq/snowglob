//! Wake-on-TCP: host sockets on behalf of guest ports, multiplexed by one thread.
//!
//! The thread runs no machine: it serves the connections of all sessions, and a machine whose slice takes long (a call
//! that hangs in the host, a read from a slow disk, a checkpoint) would hold up all of them. What comes in goes to the
//! workers (`Cell::send_away`). Whoever holds a machine's output writes it to the socket directly. Output that depends on
//! a guest fsync waits for the log; the log thread releases it.
use std::collections::{HashMap, VecDeque};
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::hub::Hub;
use crate::session::{Cell, Mode, Msg};
use crate::util::{lock, spin_budget, Chan};
use snowglob_base_edge::pace::Pace;

/// Stop reading from a client while this much of its data has not been taken by the guest.
const INBOUND_MAX: usize = 1 << 20;
/// A machine that was stopped for a slow client resumes below this backlog.
const RESUME: usize = 4 << 20;
/// Output that one slow client may leave unsent before its machine has to stop. The kernel cannot hold
/// back a single connection, so stopping hits all clients of the machine: be generous first, but
/// not once all backlogs together exceed `TOTAL`.
const HIGH: usize = 64 << 20;
const HIGH_CROWDED: usize = 8 << 20;
const TOTAL: usize = 256 << 20;
static UNSENT: AtomicUsize = AtomicUsize::new(0);
/// Connections to the services of one session.
const MAX_CLIENTS: usize = 1000;
/// So long a client waits for a guest that does not accept. Linux' clients give up after about two minutes.
const HOLD: Duration = Duration::from_secs(120);
/// A client that takes nothing for this long is disconnected.
const STALL: Duration = Duration::from_secs(60);
/// Ports of one session that can be reached from the host.
const MAX_PORTS: usize = 64;

struct Conn {
    sock: TcpStream,
    cell: Arc<Cell>,
    out: VecDeque<(u64, Vec<u8>)>,
    /// Bytes of the first chunk already written.
    sent: usize,
    backlog: usize,
    /// The guest is done sending, as of this log position.
    fin: Option<u64>,
    fin_done: bool,
    eof: bool,
    inbound: usize,
    clogged: bool,
    /// Since when it waits for the guest to accept it. Until then nothing is read.
    held: Option<Instant>,
    interest: u32,
    progress: Instant,
    /// How its client reads what waits here, and since when it is waited for.
    pace: Pace,
    waits: Option<Instant>,
}
impl Drop for Conn {
    fn drop(&mut self) {
        UNSENT.fetch_sub(self.backlog, Relaxed);
        self.cell.clients.fetch_sub(1, Relaxed);
    }
}
struct Listener {
    l: TcpListener,
    cell: Arc<Cell>,
    port: u16,
}
type BindRequest = (SocketAddr, Arc<Chan<io::Result<TcpListener>>>);

struct Shared {
    ep: OwnedFd,
    next: AtomicU64,
    conns: RwLock<HashMap<u64, Arc<Mutex<Conn>>>>,
    listeners: RwLock<HashMap<u64, Listener>>,
    /// So many of all sessions. The threads that need it may not ask the host.
    max_ports: usize,
    /// Connections holding output that waits for the log.
    gated: Mutex<Vec<u64>>,
    waiting: AtomicUsize,
    hub: std::sync::OnceLock<std::sync::Weak<Hub>>,
}
pub struct Net {
    s: Arc<Shared>,
    bind: Mutex<mpsc::Sender<BindRequest>>,
}
#[derive(Clone)]
pub struct Waker(Arc<Shared>);
impl Waker {
    /// The log advanced: release output that waited for it.
    pub fn wake(&self) {
        if self.0.waiting.load(SeqCst) == 0 {
            return;
        }
        let list = std::mem::take(&mut *lock(&self.0.gated));
        self.0.waiting.fetch_sub(list.len(), SeqCst);
        list.into_iter().for_each(|t| self.0.flush(t));
    }
}

impl Shared {
    /// `false`: the host refuses, and nobody would hear of this descriptor.
    fn ctl(&self, op: i32, fd: i32, token: u64, events: u32) -> bool {
        let mut e = libc::epoll_event { events, u64: token };
        // SAFETY: both descriptors are open and `e` is valid for the call.
        unsafe { libc::epoll_ctl(self.ep.as_raw_fd(), op, fd, &mut e) == 0 }
    }
    fn conn(&self, token: u64) -> Option<Arc<Mutex<Conn>>> {
        self.conns.read().unwrap_or_else(|e| e.into_inner()).get(&token).cloned()
    }
    fn update(&self, token: u64, c: &mut Conn, blocked: bool) {
        let read = !c.eof && c.held.is_none() && c.inbound < INBOUND_MAX;
        let want = (read as u32 * libc::EPOLLIN as u32) | (blocked as u32 * libc::EPOLLOUT as u32);
        if want != c.interest {
            c.interest = want;
            self.ctl(libc::EPOLL_CTL_MOD, c.sock.as_raw_fd(), token, want);
        }
    }
    /// What waited for this position must not be sent, see `Keep::lost`.
    fn lost(&self, gate: u64) -> bool {
        let hub = self.hub.get().and_then(|h| h.upgrade());
        hub.is_some_and(|h| h.keep().is_some_and(|w| w.lost(gate)))
    }
    fn durable(&self) -> u64 {
        let hub = self.hub.get().and_then(|h| h.upgrade());
        hub.and_then(|h| h.keep().map(|w| w.durable())).unwrap_or(u64::MAX)
    }
    /// Write what may be written. Returns the position the rest waits for, if any.
    fn write_out(&self, token: u64, c: &mut Conn) -> Option<u64> {
        let durable = self.durable();
        let (mut blocked, mut gate, mut took) = (false, None, 0);
        while let Some((g, data)) = c.out.front() {
            if *g > durable {
                gate = Some(*g);
                break;
            }
            if *g > 0 && self.lost(*g) {
                // The client sees its connection end, and knows as much as after a loss of power.
                c.out.clear();
                UNSENT.fetch_sub(c.backlog, Relaxed);
                (c.sent, c.backlog) = (0, 0);
                let _ = c.sock.shutdown(Shutdown::Both);
                break;
            }
            match c.sock.write(&data[c.sent..]) {
                Ok(n) => {
                    took += n;
                    c.sent += n;
                    c.backlog -= n;
                    UNSENT.fetch_sub(n, Relaxed);
                    c.progress = Instant::now();
                    if c.sent == data.len() {
                        c.out.pop_front();
                        c.sent = 0;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    blocked = true;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(_) => {
                    c.out.clear();
                    UNSENT.fetch_sub(c.backlog, Relaxed);
                    (c.sent, c.backlog) = (0, 0);
                }
            }
        }
        // Time in which the rest waits for the log isn't the client's.
        let waited = c.waits.take().map_or(Duration::ZERO, |t| t.elapsed());
        c.waits = blocked.then(Instant::now);
        c.pace.waited(waited, took);
        if c.out.is_empty() {
            c.pace = Pace::default();
        }
        if let (true, false, Some(g)) = (c.out.is_empty(), c.fin_done, c.fin) {
            if g <= durable {
                c.fin_done = true;
                let _ = c.sock.shutdown(Shutdown::Write);
            } else {
                gate = Some(g);
            }
        }
        self.update(token, c, blocked);
        gate
    }
    /// Park the connection on the gated list, unless the log got there in the meantime.
    fn gate(&self, token: u64, gate: u64) -> bool {
        let mut g = lock(&self.gated);
        g.push(token);
        // Under the lock: `wake` takes the list under it and counts off what it took after, never before it was counted on.
        self.waiting.fetch_add(1, SeqCst);
        drop(g);
        if self.durable() < gate {
            if let Some(h) = self.hub.get().and_then(|h| h.upgrade()) {
                if let Some(w) = h.keep() {
                    w.request(gate);
                }
            }
            return false;
        }
        true
    }
    fn flush(&self, token: u64) {
        let Some(c) = self.conn(token) else { return };
        loop {
            let mut g = lock(&c);
            let gate = self.write_out(token, &mut g);
            let resume = g.clogged && g.backlog < RESUME;
            g.clogged &= !resume;
            let (cell, over) = (g.cell.clone(), g.fin_done && g.eof);
            drop(g);
            if resume {
                if let Some(h) = self.hub.get().and_then(|h| h.upgrade()) {
                    cell.send_away(&h, Msg::NetDrained(token));
                }
            }
            if over {
                self.remove(token, true);
            }
            match gate {
                Some(g) if self.gate(token, g) => {}
                _ => return,
            }
        }
    }
    fn remove(&self, token: u64, tell: bool) {
        let c = self.conns.write().unwrap_or_else(|e| e.into_inner()).remove(&token);
        if let (Some(c), true) = (c, tell) {
            let cell = lock(&c).cell.clone();
            if let Some(h) = self.hub.get().and_then(|h| h.upgrade()) {
                cell.send_away(&h, Msg::NetGone(token));
            }
        }
    }
}

impl Net {
    pub fn new() -> io::Result<Net> {
        // SAFETY: a fresh descriptor, owned from here on.
        let ep = unsafe {
            let fd = libc::epoll_create1(libc::EPOLL_CLOEXEC);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            OwnedFd::from_raw_fd(fd)
        };
        let s = Shared {
            ep,
            next: AtomicU64::new(1),
            conns: RwLock::default(),
            listeners: RwLock::default(),
            max_ports: crate::serve::files() / 4,
            gated: Mutex::default(),
            waiting: AtomicUsize::new(0),
            hub: Default::default(),
        };
        // Threads that run guests cannot create sockets, so a separate one does.
        let (tx, rx) = mpsc::channel::<BindRequest>();
        std::thread::Builder::new().name("bind".into()).spawn(move || {
            for (addr, reply) in rx {
                reply.send(TcpListener::bind(addr).and_then(|l| l.set_nonblocking(true).map(|_| l)));
            }
        })?;
        Ok(Net { s: Arc::new(s), bind: Mutex::new(tx) })
    }
    pub fn waker(&self) -> Waker {
        Waker(self.s.clone())
    }
    pub fn start(&self, hub: &Arc<Hub>) -> io::Result<()> {
        let _ = self.s.hub.set(Arc::downgrade(hub));
        let (s, hub) = (self.s.clone(), hub.clone());
        std::thread::Builder::new().name("net".into()).spawn(move || run(&s, &hub, crate::sandbox::guest_thread()))?;
        Ok(())
    }
    /// Listen on the host for a guest port; returns the host port (0 if it is not published). The session has `mine` already.
    pub fn bind(&self, cell: &Arc<Cell>, port: u16, mine: usize) -> Result<u16, String> {
        let hub = self.s.hub.get().and_then(|h| h.upgrade()).ok_or("shutting down")?;
        let want = hub.cfg.publish.iter().find(|(g, _)| *g == port).map(|(_, h)| *h);
        if want.is_none() && !hub.cfg.publish.is_empty() {
            return Ok(0);
        }
        // Each takes a descriptor of the server.
        if mine >= MAX_PORTS {
            return Err(format!("a session gets {MAX_PORTS} at most"));
        }
        if self.s.listeners.read().unwrap_or_else(|e| e.into_inner()).len() >= self.s.max_ports {
            return Err("there are too many of all sessions".into());
        }
        let reply = Arc::new(Chan::default());
        let addr = SocketAddr::new(hub.cfg.expose_ip, want.unwrap_or(0));
        lock(&self.bind).send((addr, reply.clone())).map_err(|e| e.to_string())?;
        let l = reply.recv(Duration::from_secs(5)).ok_or("timed out")?.map_err(|e| format!("{addr}: {e}"))?;
        let host = l.local_addr().map_err(|e| e.to_string())?.port();
        let token = self.s.next.fetch_add(1, Relaxed);
        let fd = l.as_raw_fd();
        self.s.listeners.write().unwrap_or_else(|e| e.into_inner()).insert(token, Listener { l, cell: cell.clone(), port });
        if !self.s.ctl(libc::EPOLL_CTL_ADD, fd, token, libc::EPOLLIN as u32) {
            self.s.listeners.write().unwrap_or_else(|e| e.into_inner()).remove(&token);
            return Err("the host refuses to watch it".into());
        }
        Ok(host)
    }
    pub fn unbind(&self, cell: &Arc<Cell>, port: u16) {
        let mut listeners = self.s.listeners.write().unwrap_or_else(|e| e.into_inner());
        if snowglob_flake::switch("PK_UNBIND_SID").is_ok() {
            listeners.retain(|_, l| l.cell.sid != cell.sid || l.port != port);
        } else {
            listeners.retain(|_, l| !Arc::ptr_eq(&l.cell, cell) || l.port != port);
        }
    }
    /// Send guest output. `gate` is the log position it depends on. True if the machine has to
    /// stop until `NetDrained` arrives.
    pub fn send(&self, token: u64, data: Vec<u8>, gate: u64) -> bool {
        let Some(c) = self.s.conn(token) else { return false };
        let mut g = lock(&c);
        g.backlog += data.len();
        let total = UNSENT.fetch_add(data.len(), Relaxed);
        g.out.push_back((gate, data));
        let wait = self.s.write_out(token, &mut g);
        g.clogged |= g.backlog > if total < TOTAL { HIGH } else { HIGH_CROWDED };
        let clogged = g.clogged;
        drop(g);
        if let Some(gate) = wait {
            if self.s.gate(token, gate) {
                self.s.flush(token);
            }
        }
        clogged
    }
    /// The guest finished sending: pass that on once everything before it is out.
    pub fn close(&self, token: u64, gate: u64) {
        if let Some(c) = self.s.conn(token) {
            lock(&c).fin = Some(gate);
            self.s.flush(token);
        }
    }
    /// Drop the connection now.
    pub fn abort(&self, token: u64) {
        if let Some(c) = self.s.conn(token) {
            let _ = lock(&c).sock.shutdown(Shutdown::Both);
            self.s.remove(token, false);
        }
    }
    /// The guest has no room for this client yet (`on`), or now it has.
    pub fn hold(&self, token: u64, on: bool) {
        if let Some(c) = self.s.conn(token) {
            let mut g = lock(&c);
            g.held = on.then(Instant::now);
            let blocked = g.interest & libc::EPOLLOUT as u32 != 0;
            self.s.update(token, &mut g, blocked);
        }
    }
    /// The guest took `n` bytes that came from the client.
    pub fn consumed(&self, token: u64, n: usize) {
        if let Some(c) = self.s.conn(token) {
            let mut g = lock(&c);
            g.inbound = g.inbound.saturating_sub(n);
            let blocked = g.interest & libc::EPOLLOUT as u32 != 0;
            self.s.update(token, &mut g, blocked);
        }
    }
    pub fn connections(&self) -> usize {
        self.s.conns.read().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// It reads what comes from outside for the guests, so it shows its filter.
fn run(s: &Arc<Shared>, hub: &Arc<Hub>, _: crate::foreign::Strict) {
    let mut evs = [libc::epoll_event { events: 0, u64: 0 }; 64];
    let mut buf = vec![0u8; 64 << 10];
    let mut last = Instant::now();
    let mut swept = Instant::now();
    while !hub.sched.quit.load(Relaxed) {
        // Right after some traffic more is likely; polling briefly avoids a wake-up from idle.
        let spin = last.elapsed() < spin_budget();
        // SAFETY: `evs` has room for the number of events given.
        let n = unsafe { libc::epoll_wait(s.ep.as_raw_fd(), evs.as_mut_ptr(), 64, if spin { 0 } else { 500 }) };
        let t0 = Instant::now();
        if n > 0 {
            last = t0;
        }
        for e in &evs[..n.max(0) as usize] {
            let (token, events) = (e.u64, e.events);
            if let Some(c) = s.conn(token) {
                conn_event(s, hub, token, &c, events, &mut buf, t0);
            } else {
                accept(s, hub, token, t0);
            }
        }
        if swept.elapsed() > Duration::from_secs(5) {
            swept = Instant::now();
            let all: Vec<_> = s.conns.read().unwrap_or_else(|e| e.into_inner()).iter().map(|(t, c)| (*t, c.clone())).collect();
            for (t, c) in all {
                // The host says that there is room only once much of its buffer is free, which takes a slow client long.
                if lock(&c).waits.is_some() {
                    s.flush(t);
                }
                let g = lock(&c);
                let stuck = g.pace.late()
                    || g.interest & libc::EPOLLOUT as u32 != 0 && g.progress.elapsed() > STALL
                    || g.held.is_some_and(|t| t.elapsed() > HOLD);
                drop(g);
                if stuck {
                    s.remove(t, true);
                }
            }
        }
    }
}
fn accept(s: &Arc<Shared>, hub: &Arc<Hub>, token: u64, t0: Instant) {
    let mut new = Vec::new();
    {
        let g = s.listeners.read().unwrap_or_else(|e| e.into_inner());
        let Some(l) = g.get(&token) else { return };
        while let Ok((sock, peer)) = l.l.accept() {
            // Anybody may connect here. One session must not take all descriptors.
            if l.cell.clients.load(Relaxed) + new.len() >= MAX_CLIENTS {
                continue;
            }
            if sock.set_nonblocking(true).is_ok() && sock.set_nodelay(true).is_ok() {
                new.push((sock, peer, l.cell.clone(), l.port));
            }
        }
    }
    for (sock, peer, cell, port) in new {
        let token = s.next.fetch_add(1, Relaxed);
        let fd = sock.as_raw_fd();
        cell.clients.fetch_add(1, Relaxed);
        let c = Conn {
            sock,
            cell: cell.clone(),
            out: VecDeque::new(),
            sent: 0,
            backlog: 0,
            fin: None,
            fin_done: false,
            eof: false,
            inbound: 0,
            clogged: false,
            held: None,
            interest: libc::EPOLLIN as u32,
            progress: t0,
            pace: Pace::default(),
            waits: None,
        };
        s.conns.write().unwrap_or_else(|e| e.into_inner()).insert(token, Arc::new(Mutex::new(c)));
        if !s.ctl(libc::EPOLL_CTL_ADD, fd, token, libc::EPOLLIN as u32) {
            // Closed, so that the client sees it. The machine has not heard of it.
            s.remove(token, false);
            continue;
        }
        hand_over(hub, &cell, Msg::NetOpen { token, port, peer, t0 });
    }
}
fn conn_event(s: &Arc<Shared>, hub: &Arc<Hub>, token: u64, c: &Arc<Mutex<Conn>>, events: u32, buf: &mut [u8], t0: Instant) {
    if events & libc::EPOLLOUT as u32 != 0 {
        s.flush(token);
    }
    let mut g = lock(c);
    let cell = g.cell.clone();
    if g.eof || g.interest & libc::EPOLLIN as u32 == 0 {
        // Nothing to read, so an error or hang-up is all this can be.
        let dead = events & (libc::EPOLLHUP | libc::EPOLLERR) as u32 != 0;
        drop(g);
        if dead {
            s.remove(token, true);
        }
        return;
    }
    let m = match g.sock.read(buf) {
        Ok(0) => {
            g.eof = true;
            let blocked = g.interest & libc::EPOLLOUT as u32 != 0;
            s.update(token, &mut g, blocked);
            if g.fin_done {
                drop(g);
                return s.remove(token, true);
            }
            Msg::NetEof(token)
        }
        Ok(n) => {
            g.inbound += n;
            let blocked = g.interest & libc::EPOLLOUT as u32 != 0;
            s.update(token, &mut g, blocked);
            Msg::NetData { token, data: buf[..n].to_vec(), t0 }
        }
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted) => return,
        Err(_) => {
            drop(g);
            return s.remove(token, true);
        }
    };
    drop(g);
    hand_over(hub, &cell, m);
}
/// To a worker, which drives the machine if it sleeps. SNOWGLOB_NET_DRIVES=1, the control of a test: this thread drives it
/// for a slice itself, as it did until January 2027, and whoever stalls there holds up every connection.
fn hand_over(hub: &Arc<Hub>, cell: &Arc<Cell>, m: Msg) {
    static DRIVES: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    if *DRIVES.get_or_init(|| snowglob_flake::switch("SNOWGLOB_NET_DRIVES").is_ok()) {
        cell.send(hub, m, Mode::Net);
    } else {
        // Its client likely waits for the answer, and sends the next message after it: keep a worker from falling asleep.
        hub.sched.warm();
        cell.send_away(hub, m);
    }
}
