//! Sockets: AF_UNIX, loopback TCP/UDP, and TCP connections fed by the host. Here is what all have in common, and the system calls.
mod inet;
mod udp;
mod unix;
use crate::guest::Reach;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use snowglob_fs::{Errno, Kind};

use crate::cmsg::*;
use crate::guest::Iov;
use crate::io::*;
use crate::kern::{regs, Machine, Res, BLOCK, K, MAX_FILES, MORE};
use crate::mcast::group;
use crate::netlink::{nl_addr, NETLINK};
use crate::ports::*;
use crate::sockopt::*;
use crate::state::*;
use crate::vfs::{AT_FDCWD, O_CLOEXEC, O_NONBLOCK, O_RDWR};
use crate::{ConnId, Event};

pub const UNIX: u16 = 1;
pub const INET: u16 = 2;
pub const INET6: u16 = 10;
pub const STREAM: u8 = 1;
pub const DGRAM: u8 = 2;
const SEQPACKET: u8 = 5;
/// What a queued message costs besides its data, as Linux's `truesize` does.
pub const MSG_COST: usize = 640;
/// ENOBUFS: the machine's memory for queues is used up.
const NOBUFS: Errno = Errno(105);
/// Messages that wait in an AF_UNIX datagram socket before senders have to wait: net.unix.max_dgram_qlen, and one.
const QLEN: usize = 11;
/// What a socket may have under way by default, and the most that `SO_SNDBUF` and `SO_RCVBUF` take before they double it: Linux's
/// net.core.wmem_max and rmem_max as they are by default.
pub const SNDBUF: usize = 212_992;
pub struct Recv {
    pub n: usize,
    pub from: Addr,
    pub files: Vec<u32>,
    pub cred: Option<(u32, u32, u32)>,
    pub flags: u32,
    pub way: Way,
}
/// An address as the program wrote it. What it means depends on the socket.
pub struct Raw {
    pub(crate) b: [u8; 128],
    pub(crate) len: usize,
}
impl Raw {
    fn family(&self) -> u16 {
        u16::from_le_bytes([self.b[0], self.b[1]])
    }
    fn is_unspec(&self) -> bool {
        self.len >= 2 && self.family() == 0
    }
    /// The name of an AF_UNIX socket.
    fn unix(&self) -> Result<Arc<[u8]>, Errno> {
        if self.len <= 2 || self.len > 110 || self.family() != UNIX {
            return Err(Errno::EINVAL);
        }
        let p = &self.b[2..self.len];
        Ok(if p[0] == 0 { p } else { p.split(|&c| c == 0).next().unwrap_or(p) }.into())
    }
    /// The address for a socket of `family`. `lax`: also what older programs write, no family for IPv4, and an IPv4 address on an IPv6 socket.
    fn inet(&self, family: u16, lax: bool) -> Result<SocketAddr, Errno> {
        let port = u16::from_be_bytes([self.b[2], self.b[3]]);
        let four = || SocketAddr::from((<[u8; 4]>::try_from(&self.b[4..8]).unwrap(), port));
        let own = self.family();
        if self.len < 16 || family == INET6 && self.len < 24 && !(lax && own == INET) {
            return Err(Errno::EINVAL);
        }
        match own {
            INET if family == INET || lax => Ok(four()),
            0 if family == INET && lax => Ok(four()),
            INET6 if family == INET6 => Ok((<[u8; 16]>::try_from(&self.b[8..24]).unwrap(), port).into()),
            _ => Err(Errno::EAFNOSUPPORT),
        }
    }
}

/// The room a message takes in the sender's buffer, as Linux counts it.
pub fn truesize(len: usize) -> usize {
    if len <= 16064 {
        (len + 320).next_power_of_two().max(512) + 256
    } else {
        16640 + (len - 16064).next_multiple_of(4096)
    }
}
// 3 marked a socket that had listened. Machines stored by earlier versions may still carry it: it says nothing, and isn't given out again.
/// `shutdown` after a connection that was refused: only a disconnect makes it useful again.
const SPENT: i32 = 4;
/// The sender of a message as told to one who had not asked for it when it was sent.
const NOBODY: (u32, u32, u32) = (0, 65534, 65534);
/// It has tried to connect: until that is undone (`disconnect`) Linux does not let it listen.
const CALLED: i32 = 5;
/// An AF_UNIX datagram socket that others than its own partner may have for a partner.
const SOUGHT: i32 = 6;
/// An AF_UNIX socket of a connection that waits in its listener's queue: Linux's has no `struct socket` yet, and whatever is sent
/// to it carries its sender (`maybe_add_creds`). Machines stored by earlier versions lack it on such sockets: their next messages
/// are told without a sender, as before.
const UNACCEPTED: i32 = 8;
/// A TCP socket whose blocking connect waits for room at a full listener: Linux's has sent its SYN and stands in SYN_SENT, where
/// poll says nothing and a connect that may not wait hears EALREADY (#332). Its value: how many calls sleep there (`sleepers`).
const WAITING: i32 = 9;
/// A netlink socket whose opener had no right to change its network. What decides that never changes: who he was then, and whose the
/// network is. Machines stored by earlier versions lack it: there only the sender's rights count for it, as before.
pub(crate) const UNENTITLED: i32 = 10;
/// See `stream_out`.
enum Out {
    /// So many bytes are dealt with.
    Taken(usize),
    To(Peer),
}
const MSG_ERRQUEUE: u64 = 0x2000;
/// The most bytes that wait in the queues for errors.
const QUEUE_MAX: usize = 65536;
/// The largest datagram.
const UDP_MAX: usize = 65507;

pub fn any(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_unspecified(),
        IpAddr::V6(a) => a.is_unspecified() || a.to_ipv4_mapped().is_some_and(|a| a.is_unspecified()),
    }
}
/// The one interface we have is loopback plus the container's own address.
pub fn local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => a.is_loopback() || a.is_unspecified() || a == GUEST_IP,
        IpAddr::V6(a) => a.is_loopback() || a.is_unspecified() || a.to_ipv4_mapped().is_some_and(|a| local(IpAddr::V4(a))),
    }
}
/// Address host-side peers see the guest at.
pub const GUEST_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
/// The guest's DNS server, answered by the host.
pub const RESOLVER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 3);
/// Queries in flight; older ones are forgotten, as if lost.
pub const QUERIES_MAX: usize = 256;
const QUERY_MAX: usize = 512;
/// Linux moves the bytes of a stream in pieces of this size at most (measured on 6.18): see `K::pieces`.
fn piece(family: u16) -> usize {
    if family == UNIX {
        36544
    } else {
        32768
    }
}
/// The largest number that Linux has a name for.
pub const ERRNO_MAX: i32 = 133;

/// The IPv4 address that `ip` is or contains.
pub fn v4(ip: IpAddr) -> Option<Ipv4Addr> {
    match ip {
        IpAddr::V4(a) => Some(a),
        IpAddr::V6(a) => a.to_ipv4_mapped(),
    }
}
/// An IPv4 address inside an IPv6 one is that IPv4 address.
pub fn plain(ip: IpAddr) -> IpAddr {
    v4(ip).map_or(ip, IpAddr::V4)
}
/// 198.18.0.0/15: made-up addresses that stand for names.
fn made_up(a: Ipv4Addr) -> bool {
    a.octets()[0] == 198 && a.octets()[1] & 0xfe == 18
}
/// Sent to no address in particular means to oneself.
fn to_self(a: SocketAddr, mine: Option<IpAddr>) -> SocketAddr {
    if !any(a.ip()) {
        return a;
    }
    let ip = match (mine.filter(|i| !any(*i)), a.ip()) {
        (Some(ip), _) => ip,
        (_, IpAddr::V4(_)) => Ipv4Addr::LOCALHOST.into(),
        (_, IpAddr::V6(i)) if i.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        _ => Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(),
    };
    (ip, a.port()).into()
}
fn as_family(family: u16, ip: Ipv4Addr, port: u16) -> SocketAddr {
    if family == INET6 {
        (ip.to_ipv6_mapped(), port).into()
    } else {
        (ip, port).into()
    }
}

impl Sock {
    /// How far one read of `want` bytes goes, which descriptors come with it, and who sent it.
    /// Descriptors come with the first byte they were sent with, and the read ends behind the last one. Bytes of different senders are not mixed if the reader asks who it was.
    fn piece(&self, want: u64) -> (usize, Vec<u32>, u64, (u32, u32, u32)) {
        let pass = self.flag(1, 16);
        let (mut at, mut cred) = (0, None);
        for a in self.anc.iter().take_while(|a| a.0 < want.max(1)) {
            if a.0 > at {
                if pass && cred.is_some_and(|c| c != NOBODY) {
                    return (at as usize, Vec::new(), 0, cred.unwrap_or(NOBODY));
                }
                cred = Some(NOBODY);
                at = a.0;
            }
            let this = a.3.unwrap_or(NOBODY);
            if pass && cred.is_some_and(|c| c != this) {
                return (at as usize, Vec::new(), 0, cred.unwrap_or(NOBODY));
            }
            cred = Some(this);
            at = a.0.saturating_add(a.2);
            if !a.1.is_empty() {
                return (at as usize, a.1.clone(), a.0, this);
            }
        }
        let end = if pass && cred.is_some_and(|c| c != NOBODY) { at as usize } else { usize::MAX };
        (end, Vec::new(), 0, cred.unwrap_or(NOBODY))
    }
    pub fn own_ip(&self) -> Option<IpAddr> {
        if let Addr::Inet(a) = self.local {
            Some(a.ip())
        } else {
            None
        }
    }
    /// SO_RCVLOWAT, as far as the buffer can hold that much.
    fn low_water(&self, cap: usize) -> usize {
        self.opt(1, crate::sockopt::RCVLOWAT).map_or(1, |v| (v.max(1) as usize).min(cap / 2))
    }
    /// What a stream's unread bytes take, with what came along: that costs memory too.
    fn held(&self) -> usize {
        self.rx.len() + self.anc.len() * 64
    }
    pub fn new(family: u16, ty: u8, cred: (u32, u32, u32), net: u32) -> Sock {
        Sock {
            family,
            net,
            nl_port: 0,
            ty,
            local: Addr::None,
            bound_ino: 0,
            remote: Addr::None,
            peer: Peer::None,
            rx: Default::default(),
            anc: Default::default(),
            rq: Default::default(),
            rq_bytes: 0,
            listening: false,
            backlog: 0,
            accept: Default::default(),
            eof: false,
            wr_shut: false,
            rd_shut: false,
            err: 0,
            rgen: 0,
            wgen: 0,
            cred,
            peer_cred: (0, u32::MAX, u32::MAX),
            opts: Vec::new(),
            rcvtimeo: 0,
            sndtimeo: 0,
            open: true,
            uid: cred.1,
            fixed: 0,
            bound: 0,
            serial: 0,
            wmem: 0,
            qgen: 0,
            errs: Default::default(),
            cork: None,
            drops: 0,
        }
    }
    /// Without a partner: what bind gave stays, what the connection gave goes.
    fn release_name(&mut self) {
        let any: IpAddr = if self.family == INET { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
        match &mut self.local {
            Addr::Inet(l) if self.fixed & FIXED_PORT != 0 => {
                if self.fixed & FIXED_IP == 0 {
                    l.set_ip(any);
                }
            }
            // The port is free for others. TCP still tells its number.
            Addr::Inet(l) => {
                if self.fixed & FIXED_IP == 0 {
                    l.set_ip(any);
                }
                if self.ty == DGRAM {
                    l.set_port(0);
                }
                self.bound = 0;
            }
            _ => {}
        }
    }
    /// After the end of a connection only a port that bind gave stays taken.
    fn leave_port(&mut self) {
        if self.family != UNIX && self.fixed & FIXED_PORT == 0 {
            self.bound = 0;
        }
    }
    fn port(&self) -> u16 {
        if let Addr::Inet(a) = self.local {
            a.port()
        } else {
            0
        }
    }
    /// Nothing more comes in: the other side has ended, or we said so. Linux has one flag for both.
    pub fn rd_done(&self) -> bool {
        self.eof || self.rd_shut
    }
    /// Without a connection: never had one, or it is over in both directions, or was reset.
    pub fn closed(&self) -> bool {
        match self.peer {
            _ if self.listening => false,
            Peer::None => true,
            _ if self.family == UNIX => false,
            // The end of both directions parts them (`part`). Until then it is a connection, also where `shutdown` ended both before it
            // was made: the partner has yet to hear of ours.
            Peer::Sock(_) => false,
            _ => self.opt(PRIVATE, RESET).is_some() || self.eof && self.wr_shut,
        }
    }
}

impl Machine {
    /// A message has left the queue of an AF_UNIX socket `at`: its sender has room again, and so has everyone who waited for this queue.
    pub fn sent_off(&mut self, at: u32, owner: (u32, u64), len: usize) {
        if let Some(s) = self.socks.get_mut(owner.0).filter(|s| s.serial == owner.1 && owner.1 != 0) {
            s.wmem = s.wmem.saturating_sub(truesize(len));
            // Whoever waits for room in that buffer hears of it when it is down to a quarter, as Linux's unix_write_space
            // says: until then a blocked sender stays asleep and an edge-triggered poll is told nothing.
            if self.socks.get(owner.0).is_some_and(|s| s.wmem.saturating_mul(4) <= self.unix_sndbuf(s)) {
                if let Some(s) = self.socks.get_mut(owner.0) {
                    s.wgen += 1;
                }
                self.wake(Chan::SockW(owner.0));
            }
        }
        if let Some(s) = self.socks.get_mut(at) {
            s.qgen += 1;
        }
        // Who waits for room in this queue hears of it at once; who waits for its own buffer waits for the quarter above.
        self.wake(Chan::SockQ(at));
    }
    fn empty_queue(&mut self, id: u32) {
        let Some(s) = self.socks.get_mut(id) else { return };
        s.rq_bytes = 0;
        let mut files = Vec::new();
        for m in std::mem::take(&mut s.rq) {
            self.sent_off(id, m.owner, m.data.len());
            files.extend(m.files);
        }
        self.drop_files(files);
    }
    /// No room for a message from `id` in `to`'s queue. Partners of each other are limited by the send buffer alone.
    fn queue_full(&self, id: u32, to: u32) -> bool {
        self.socks.get(to).is_some_and(|q| id != to && q.peer != Peer::Sock(id) && q.rq.len() >= QLEN)
    }
    /// What fits in the stream from `s` to `q`. A size that was set is given, up to twice `SNDBUF` as on Linux; without one, ours
    /// (`buf_cap`). Either way no more than the machine's share for queues allows (`queue_room`), whose bytes count as its memory.
    fn capacity(&self, s: &Sock, q: &Sock) -> usize {
        let cap = self.buf_cap();
        let room = match (s.opt(1, 7), q.opt(1, 8)) {
            (None, None) => cap,
            // AF_UNIX counts all on the sender's side.
            (None, _) if s.family == UNIX => cap,
            (Some(_), _) if s.family == UNIX => s.sndbuf(),
            (a, b) => a.map_or(16384, |_| s.sndbuf()) + b.map_or(cap, |_| q.rcvbuf()),
        };
        let held = q.held();
        let room = if s.opt(1, 7).is_some() || q.opt(1, 8).is_some() { room } else { cap.min(room) };
        held + self.queue_room(room.saturating_sub(held), held)
    }
    /// The send buffer of an AF_UNIX message socket. With very many sockets it shrinks, except for a single message.
    pub(crate) fn unix_sndbuf(&self, s: &Sock) -> usize {
        let v = s.sndbuf();
        if self.buf_cap() < 65536 {
            v.min(8192)
        } else {
            v
        }
    }
    /// Forget a socket whose last holder is gone. Files it carried go to `todo`.
    pub fn close_sock(&mut self, id: u32, todo: &mut Vec<u32>) {
        self.end_sock(id, todo, false);
    }
    /// `refused`: it waited to be accepted, in vain.
    fn end_sock(&mut self, id: u32, todo: &mut Vec<u32>, refused: bool) {
        if let Some(s) = self.socks.remove(id) {
            let sought = s.opt(PRIVATE, SOUGHT).is_some();
            let linger = (s.opt(1, 13).is_some_and(|v| v != 0), s.opt(1, LINGER_TIME));
            todo.extend(s.anc.into_iter().flat_map(|a| a.1));
            // An empty packet alone does not count, as on Linux.
            let unread = !s.rx.is_empty() || s.rq.len() > 1 || s.rq.front().is_some_and(|m| !m.data.is_empty());
            if s.family == UNIX && s.ty == DGRAM {
                // Only a search among all sockets finds who has it for a partner.
                match s.peer {
                    _ if sought => self.forget_partner(id),
                    Peer::Sock(p) if self.socks.get(p).is_some_and(|q| q.ty == DGRAM && q.peer == Peer::Sock(id)) => {
                        self.lose_partner(p);
                    }
                    _ => {}
                }
            }
            for m in s.rq {
                self.sent_off(id, m.owner, m.data.len());
                todo.extend(m.files);
            }
            for c in s.accept {
                self.end_sock(c, todo, true);
            }
            if s.bound_ino != 0 {
                self.fs.decref(s.bound_ino);
            }
            match s.peer {
                Peer::Sock(p) if s.family == UNIX && s.ty != DGRAM => {
                    if let Some(q) = self.socks.get_mut(p) {
                        (q.peer, q.eof, q.wr_shut) = (Peer::Gone, true, true);
                        if unread || refused {
                            q.err = Errno::ECONNRESET.0;
                        }
                    }
                    self.stir(p);
                }
                Peer::Sock(p) if s.ty != DGRAM => {
                    // Closing with SO_LINGER 0, or with unread data, resets the connection.
                    if unread || refused || linger == (true, Some(0)) {
                        self.reset(p);
                    } else if let Some(q) = self.socks.get_mut(p) {
                        let known = s.wr_shut && q.eof && !q.wr_shut;
                        (q.peer, q.eof) = (Peer::Gone, true);
                        if q.wr_shut {
                            q.rd_shut = true;
                            q.leave_port();
                        }
                        if known {
                            // The end was sent with `shutdown`, and closing sends nothing more.
                            self.wake(Chan::SockR(p));
                            self.wake(Chan::SockW(p));
                        } else {
                            self.stir(p);
                        }
                    }
                }
                Peer::Host(c) => {
                    self.conns.retain(|x| x.0 != c);
                    if !s.wr_shut {
                        self.emit(Event::ConnClosed { conn: c });
                    }
                    self.emit(Event::ConnGone { conn: c });
                }
                Peer::Dialing(c) => {
                    self.conns.retain(|x| x.0 != c);
                    self.emit(Event::ConnGone { conn: c });
                }
                _ => {}
            }
            self.queries.retain(|q| q.1 != id);
            // The number may be reused, so nothing may keep waiting on it.
            self.wake(Chan::SockR(id));
            self.wake(Chan::SockW(id));
            if s.listening {
                self.unlisten(s.family, s.net, &s.local);
            }
        }
    }
    /// A TCP connection is torn down by the other side. After the end of the stream a reset shows in writes only.
    fn reset(&mut self, id: u32) {
        if let Some(q) = self.socks.get_mut(id) {
            q.err = if q.eof { Errno::EPIPE.0 } else { Errno::ECONNRESET.0 };
            (q.peer, q.rd_shut, q.wr_shut) = (Peer::Gone, true, true);
            q.opts.push((PRIVATE, RESET, 1));
            q.leave_port();
        }
        self.stir(id);
    }
    /// TCP lets go of its partner and is as before `connect`, with the address that bind gave.
    fn disconnect(&mut self, id: u32, todo: &mut Vec<u32>) {
        let Some(s) = self.socks.get_mut(id) else { return };
        if s.listening {
            return self.stop_listening(id);
        }
        let (peer, open) = (s.peer, !s.closed());
        s.opts.retain(|o| o.0 != PRIVATE);
        (s.peer, s.remote, s.eof, s.rd_shut, s.wr_shut) = (Peer::None, Addr::None, false, false, false);
        if open {
            s.err = Errno::ECONNRESET.0;
        }
        s.rx.clear();
        s.release_name();
        s.leave_port();
        todo.extend(s.anc.drain(..).flat_map(|a| a.1));
        match peer {
            Peer::Sock(p) if open => self.reset(p),
            Peer::Host(conn) | Peer::Dialing(conn) => {
                self.conns.retain(|x| x.0 != conn);
                self.emit(Event::ConnGone { conn });
            }
            _ => {}
        }
        self.stir(id);
    }
    /// Something about this socket changed: whoever waits looks again.
    pub fn stir(&mut self, id: u32) {
        if let Some(s) = self.socks.get_mut(id) {
            s.rgen += 1;
            s.wgen += 1;
        }
        self.wake(Chan::SockR(id));
        self.wake(Chan::SockW(id));
    }
    /// Of a stored machine: a version before could leave the end of a TCP connection the number of a partner that was gone, which another
    /// socket may have by now. Its partner has closed.
    pub(crate) fn part_lost(&mut self) {
        let lost = |id: u32, s: &Sock| matches!(s.peer, Peer::Sock(p) if self.socks.get(p).is_none_or(|q| q.peer != Peer::Sock(id)));
        let of = self.socks.iter().filter(|&(id, s)| s.family != UNIX && s.ty == STREAM && lost(id, s)).map(|s| s.0);
        for id in of.collect::<Vec<_>>() {
            if let Some(s) = self.socks.get_mut(id) {
                (s.peer, s.eof) = (Peer::Gone, true);
                if s.wr_shut {
                    s.rd_shut = true;
                    s.leave_port();
                }
            }
            self.stir(id);
        }
    }
    /// Both directions of a TCP connection have ended: neither side knows the other any more.
    fn part(&mut self, a: u32, b: u32) {
        for i in [a, b] {
            if let Some(s) = self.socks.get_mut(i) {
                (s.peer, s.rd_shut, s.wr_shut) = (Peer::Gone, true, true);
                s.leave_port();
            }
            self.stir(i);
        }
    }
    /// The socket is as new, but for the address that bind gave: it may listen again, or connect.
    fn stop_listening(&mut self, id: u32) {
        let Some(s) = self.socks.get_mut(id) else { return };
        let (family, net, local, queue) = (s.family, s.net, s.local.clone(), std::mem::take(&mut s.accept));
        (s.listening, s.rd_shut, s.wr_shut) = (false, false, false);
        s.leave_port();
        self.stir(id);
        let mut files = Vec::new();
        for c in queue {
            self.end_sock(c, &mut files, true);
        }
        self.drop_files(files);
        self.unlisten(family, net, &local);
    }
    /// May `id`, at `from`, connect to `to`? Not while an end of a TCP connection between the two is open at `from`. Where only the far
    /// end is left, its partner closed, Linux's SYN resets that one and the connect goes on: `Some` is the socket to reset.
    fn old_end(&self, id: u32, from: SocketAddr, to: SocketAddr) -> Result<Option<u32>, Errno> {
        let Some(net) = self.socks.get(id).map(|s| s.net) else { return Ok(None) };
        let is = |a: &Addr, b: SocketAddr| matches!(a, Addr::Inet(a) if (plain(a.ip()), a.port()) == (plain(b.ip()), b.port()));
        let mut old = None;
        for (i, s) in self.socks.iter() {
            if i == id || s.net != net || s.family == UNIX || s.ty != STREAM || s.listening || s.closed() {
                continue;
            }
            let far = is(&s.local, to) && is(&s.remote, from);
            // One whose partner is the host has its other end there.
            if is(&s.local, from) && is(&s.remote, to) || far && s.peer != Peer::Gone {
                return Err(Errno::EADDRNOTAVAIL);
            }
            if far {
                old = Some(i);
            }
        }
        Ok(old)
    }
    /// Queue a connected socket on listener `l`.
    fn enqueue(&mut self, l: u32, s: u32) {
        if let Some(q) = self.socks.get_mut(l) {
            q.accept.push_back(s);
            q.rgen += 1;
        }
        self.wake(Chan::SockR(l));
    }
    fn accept_room(&self, l: u32) -> bool {
        self.socks.get(l).is_some_and(|s| s.accept.len() <= s.backlog)
    }
    /// A thread ends (`exit_task`, `exit_group`) while its connect may sleep at a full listener: that call waits there no more, and when
    /// no call does the mark goes (#334). The socket is then a fresh one, where Linux's SYN_SENT would go on and connect once there is
    /// room (docs/KNOWN_ISSUES.md); a process that ends lets its threads in first (`connects_end`).
    pub(crate) fn connect_ends(&mut self, tid: u32) {
        let Some(t) = self.tasks.get(tid).filter(|t| t.in_sys) else { return };
        let x = &t.regs.x;
        let (nr, a) = crate::arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
        if nr != 203 {
            return;
        }
        // The file it looked up for the call, or, after a stop let go of that (`stop_calls`), the one its number has now.
        let held = t.held.iter().find(|h| h.0 == a[0]).map(|h| h.1);
        let file = held.or_else(|| self.fdts.get(t.fdt)?.fds.get(a[0] as u32 as usize).copied().flatten().map(|f| f.file));
        let Some(FileKind::Sock(id)) = file.and_then(|f| self.files.get(f)).map(|f| f.kind.clone()) else { return };
        let Some(s) = self.socks.get_mut(id) else { return };
        if let Some(n) = s.opt(PRIVATE, WAITING) {
            s.opts.retain(|o| (o.0, o.1) != (PRIVATE, WAITING));
            if n > 1 {
                s.opts.push((PRIVATE, WAITING, n.saturating_sub(1)));
            }
        }
    }
}

impl Sock {
    /// `n` bytes have come in behind the first `at`, with descriptors and a sender.
    /// Bytes without descriptors join the last piece only if it passed none either: a read ends behind descriptors (`piece`).
    fn came(&mut self, at: u64, n: u64, files: &[u32], cred: Option<(u32, u32, u32)>) {
        let last = self.anc.back_mut().filter(|a| files.is_empty() && a.1.is_empty() && a.3 == cred && a.0.saturating_add(a.2) == at);
        if let (Some(a), true) = (last, cred.is_some()) {
            a.2 += n;
        } else if !files.is_empty() || cred.is_some() && n > 0 {
            self.anc.push_back((at, files.to_vec(), n, cred));
        }
    }
}
impl K<'_> {
    pub fn sock(&self, fd: u64) -> Result<(u32, bool), Errno> {
        let f = self.file(fd)?.1;
        match f.kind {
            FileKind::Sock(s) => Ok((s, f.flags & O_NONBLOCK != 0)),
            FileKind::Path(_) => Err(Errno::EBADF),
            _ => Err(Errno::ENOTSOCK),
        }
    }
    pub fn is_sock(&self, f: u32) -> bool {
        self.m.files.get(f).is_some_and(|f| matches!(f.kind, FileKind::Sock(_)))
    }
    pub fn s(&self, id: u32) -> Result<&Sock, Errno> {
        self.m.socks.get(id).ok_or(Errno::EBADF)
    }
    pub fn s_mut(&mut self, id: u32) -> Result<&mut Sock, Errno> {
        self.m.socks.get_mut(id).ok_or(Errno::EBADF)
    }
    fn check_socket(family: u64, ty: u32, proto: u64) -> Result<(u16, u8), Errno> {
        let t = (ty & 0xf) as u8;
        if ty & !(0xf | O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::EINVAL);
        }
        let f = match family {
            1 => UNIX,
            2 => INET,
            10 => INET6,
            // Route, and kernel events, which never come. One kind of socket for raw and datagram.
            16 if matches!(t, DGRAM | 3) => {
                return if matches!(proto, 0 | 15) { Ok((NETLINK, DGRAM)) } else { Err(Errno::EPROTONOSUPPORT) }
            }
            _ => return Err(Errno::EAFNOSUPPORT),
        };
        match (f, t, proto) {
            // Raw is another word for datagrams there.
            (UNIX, 3, 0 | 1) => Ok((f, DGRAM)),
            (UNIX, _, 2..) => Err(Errno::EPROTONOSUPPORT),
            (UNIX, STREAM | DGRAM | SEQPACKET, _) | (_, STREAM, 0 | 6) | (_, DGRAM, 0 | 17) => Ok((f, t)),
            (_, 3, 1..) if f != UNIX => Err(Errno::EPERM),
            (_, STREAM | DGRAM | 3, _) => Err(Errno::EPROTONOSUPPORT),
            _ => Err(Errno(94)), // ESOCKTNOSUPPORT
        }
    }
    pub fn sys_socket(&mut self, family: u64, ty: u32, proto: u64) -> Res {
        let net = self.proc().ns.net;
        let (f, t) = Self::check_socket(family, ty, proto)?;
        if self.m.no_more_queues() {
            return Err(NOBUFS);
        }
        let c = self.my_cred();
        let mut s = Sock::new(f, t, c, net);
        s.serial = self.m.syscalls * 2;
        if f == NETLINK && !self.may_change_net(net) {
            s.opts.push((PRIVATE, UNENTITLED, 1));
        }
        let s = self.m.socks.insert(s);
        self.new_obj(FileKind::Sock(s), O_RDWR | ty & O_NONBLOCK, ty & O_CLOEXEC != 0)
    }
    pub fn sys_socketpair(&mut self, family: u64, ty: u32, proto: u64, out: u64) -> Res {
        let net = self.proc().ns.net;
        let (f, t) = Self::check_socket(family, ty, proto)?;
        if f != UNIX {
            return Err(Errno::ENOTSUP);
        }
        if self.m.no_more_queues() {
            return Err(NOBUFS);
        }
        let c = self.my_cred();
        let a = self.m.socks.insert(Sock::new(f, t, c, net));
        let b = self.m.socks.insert(Sock::new(f, t, c, net));
        let serial = self.m.syscalls * 2;
        for (x, y) in [(a, b), (b, a)] {
            let s = self.s_mut(x)?;
            s.peer = Peer::Sock(y);
            s.peer_cred = c;
            s.serial = serial + (x < y) as u64;
        }
        let fl = O_RDWR | ty & O_NONBLOCK;
        let x = self.m.new_file(FileKind::Sock(a), fl, 0);
        let y = self.m.new_file(FileKind::Sock(b), fl, 0);
        match (x, y) {
            (Ok(x), Ok(y)) => {
                self.made(x, 0o777);
                self.made(y, 0o777);
                self.install_pair(x, y, out, ty & O_CLOEXEC != 0)
            }
            (x, y) => {
                self.m.drop_files(x.into_iter().chain(y));
                self.m.socks.remove(a);
                self.m.socks.remove(b);
                Err(Errno::ENFILE)
            }
        }
    }

    // ---- addresses ----
    pub fn get_raw(&mut self, va: u64, len: u64) -> Result<Raw, Errno> {
        let len = len as u32 as usize;
        if len > 128 {
            return Err(Errno::EINVAL);
        }
        let mut r = Raw { b: [0; 128], len };
        self.get(va, &mut r.b[..len])?;
        Ok(r)
    }
    /// The address as a socket of `family` shows it: an IPv6 one shows IPv4 peers as mapped, an IPv4 one never shows
    /// a mapped address, also when the other side is a dual stack IPv6 socket.
    fn in_family(a: &Addr, family: u16) -> Addr {
        match a {
            Addr::Inet(SocketAddr::V4(x)) if family == INET6 => Addr::Inet((x.ip().to_ipv6_mapped(), x.port()).into()),
            Addr::Inet(SocketAddr::V6(x)) if family == INET => match x.ip().to_ipv4_mapped() {
                Some(v) => Addr::Inet((v, x.port()).into()),
                None => a.clone(),
            },
            _ => a.clone(),
        }
    }
    pub fn addr_bytes(a: &Addr, family: u16) -> Vec<u8> {
        let mut b = Vec::new();
        match &Self::in_family(a, family) {
            Addr::None if family == UNIX => b.extend(UNIX.to_le_bytes()),
            Addr::None if family == NETLINK => return nl_addr(0, 0),
            Addr::None => {
                return Self::addr_bytes(&Addr::Inet(if family == INET { ([0; 4], 0).into() } else { ([0; 16], 0).into() }), family)
            }
            Addr::Unix(p) => {
                b.extend(UNIX.to_le_bytes());
                b.extend_from_slice(p);
                if p.first() != Some(&0) {
                    b.push(0);
                }
            }
            Addr::Inet(SocketAddr::V4(a)) => {
                b.extend(INET.to_le_bytes());
                b.extend(a.port().to_be_bytes());
                b.extend(a.ip().octets());
                b.resize(16, 0);
            }
            Addr::Inet(SocketAddr::V6(a)) => {
                b.extend(INET6.to_le_bytes());
                b.extend(a.port().to_be_bytes());
                b.extend([0; 4]);
                b.extend(a.ip().octets());
                b.extend([0; 4]);
            }
        }
        b
    }
    fn put_addr(&mut self, a: &Addr, family: u16, va: u64, lenp: u64) -> Result<(), Errno> {
        if va == 0 {
            return Ok(());
        }
        let b = Self::addr_bytes(a, family);
        let n = self.get_u32(lenp)? as i32;
        if n < 0 {
            return Err(Errno::EINVAL);
        }
        self.put(va, &b[..b.len().min(n as usize)])?;
        self.put_u32(lenp, b.len() as u32)
    }
    pub fn sys_bind(&mut self, fd: u64, va: u64, len: u64) -> Res {
        let (id, _) = self.sock(fd)?;
        if self.s(id)?.family == NETLINK {
            return self.nl_bind(id, va, len);
        }
        let a = self.get_raw(va, len)?;
        let s = self.s(id)?;
        let (fam, ty, net, named) = (s.family, s.ty, s.net, s.local != Addr::None);
        let now = self.m.syscalls;
        match fam {
            UNIX if a.len == 2 && a.family() == UNIX => {
                if !named {
                    self.name_unix(id)?;
                }
            }
            UNIX => {
                let p = a.unix()?;
                if p[0] == 0 {
                    if named {
                        return Err(Errno::EINVAL);
                    }
                    // Each type of socket has names of its own.
                    if self
                        .m
                        .socks
                        .iter()
                        .any(|(_, s)| s.net == net && s.bound != 0 && s.ty == ty && matches!(&s.local, Addr::Unix(q) if *q == p))
                    {
                        return Err(Errno::EADDRINUSE);
                    }
                } else {
                    // Linux creates the socket file before it looks for an existing name.
                    let (l, d, n) = self.parent(AT_FDCWD as u64, &p)?;
                    let (c, m) = (self.cred(), 0o777 & !self.fsc().umask);
                    if named {
                        let there = self.m.fs.lookup(d, &n, &c).is_ok();
                        return Err(if there { Errno::EADDRINUSE } else { Errno::EINVAL });
                    }
                    self.m.rw(l.m)?;
                    self.can_own(l.m, d, &n, &c)?;
                    let r = self.fsw().mknod(d, &n, Kind::Sock, m, 0, &c);
                    let i = r.map_err(|e| if e == Errno::EEXIST { Errno::EADDRINUSE } else { e })?;
                    self.m.fs.incref(i);
                    self.s_mut(id)?.bound_ino = i;
                }
                let s = self.s_mut(id)?;
                (s.local, s.bound) = (Addr::Unix(p), now);
                self.renamed(id);
            }
            _ => {
                // For IPv4 no family is as good as the right one if the address is none either.
                let mut a = if fam == INET && a.is_unspec() && a.b[4..8] == [0; 4] { a.inet(fam, true)? } else { a.inet(fam, false)? };
                if !self.here(net, a.ip()) && !s.flag(0, 15) && group(a.ip()).is_none() {
                    return Err(Errno::EADDRNOTAVAIL);
                }
                if s.bound != 0 || ty == STREAM && !s.closed() {
                    return Err(Errno::EINVAL);
                }
                let fixed = if any(a.ip()) { 0 } else { FIXED_IP } | if a.port() == 0 { 0 } else { FIXED_PORT };
                if a.port() == 0 {
                    a.set_port(self.m.free_port(net, ty)?);
                } else if self.m.port_taken(id, a) {
                    return Err(Errno::EADDRINUSE);
                }
                let s = self.s_mut(id)?;
                (s.local, s.fixed, s.bound) = (Addr::Inet(a), fixed, now);
            }
        }
        Ok(0)
    }
    pub fn sys_listen(&mut self, fd: u64, backlog: u64) -> Res {
        let (id, _) = self.sock(fd)?;
        let s = self.s(id)?;
        let net = s.net;
        if s.ty == DGRAM {
            return Err(Errno::ENOTSUP);
        }
        if s.peer != Peer::None || s.opt(PRIVATE, CALLED).is_some() || (s.family == UNIX && s.local == Addr::None) {
            return Err(Errno::EINVAL);
        }
        let (fam, was, cred) = (s.family, s.listening, self.my_cred());
        match s.local {
            Addr::None => self.auto_bind(id)?,
            Addr::Inet(_) if s.bound == 0 => self.auto_bind(id)?,
            Addr::Inet(a) if !was && self.m.port_taken(id, a) => return Err(Errno::EADDRINUSE),
            _ => {}
        }
        let now = self.m.syscalls;
        let s = self.s_mut(id)?;
        let grew = (backlog as u32).min(4096) as usize > s.backlog;
        s.listening = true;
        s.bound = now;
        s.backlog = (backlog as u32).min(4096) as usize;
        s.cred = cred;
        // Who asks the listener itself hears who listens.
        if fam == UNIX {
            s.peer_cred = cred;
        }
        let (port, dev) = (s.port(), s.dev());
        if grew {
            s.wgen = s.wgen.wrapping_add(1);
        }
        if fam != UNIX && !was && net == 0 && dev != LO {
            self.m.emit(Event::Listen { port });
        }
        // A longer queue wakes whoever waits for room in it, as on Linux.
        if grew {
            self.m.wake(Chan::SockW(id));
        }
        Ok(0)
    }
    pub fn sys_connect(&mut self, fd: u64, va: u64, len: u64) -> Res {
        self.connect(fd, va, len, false)
    }
    /// A signal interrupts a connect that sleeps at a full listener. `restarts` (SA_RESTART): it runs again and waits on. Else it ends
    /// with EINTR, and on Linux its SYN_SENT goes on and connects once there is room, as after SO_SNDTIMEO: so, unless another call
    /// still waits there, it is let in now, as a connect that does not wait would be.
    pub fn connect_interrupted(&mut self, fd: u64, va: u64, len: u64, restarts: bool) {
        let Ok((id, _)) = self.sock(fd) else { return };
        let Some(n) = self.s(id).ok().and_then(|s| s.opt(PRIVATE, WAITING)) else { return };
        let _ = self.sleepers(id, n.saturating_sub(1));
        if n == 1 && !restarts {
            let _ = self.connect(fd, va, len, true);
        }
    }
    /// The process ends, by a fatal signal or exit_group, while threads of it sleep in connect at a full listener: as after EINTR,
    /// each socket is let in when the last call there ends, so that its SYN_SENT goes on as Linux's does (#334). But only a socket
    /// that somebody else still has (`kept`): Linux's own closes in SYN_SENT with the process, and the listener never hears of it;
    /// the others only lose the call from their count. Those threads are then out of their calls, and `connect_ends` passes them by.
    /// One with a descriptor table of its own is left to it.
    pub fn connects_end(&mut self) {
        let (me, fdt) = (self.m.cur, self.task().fdt);
        let args = |x: &[u64; 32]| crate::arch::translate(x[17], [x[10], x[11], x[12], x[13], x[14], x[15]]);
        let mut calls = Vec::new();
        if self.task().in_sys {
            calls.push((me, args(&regs!(self).x)));
        }
        for t in self.proc().threads.clone() {
            if let Some(task) = self.m.tasks.get(t).filter(|task| t != me && task.in_sys && task.fdt == fdt) {
                calls.push((t, args(&task.regs.x)));
            }
        }
        for (t, (nr, a)) in calls {
            if nr == 203 {
                let kept = self.kept(a[0]);
                self.connect_interrupted(a[0], a[1], a[2], !kept);
                if let Some(task) = self.m.tasks.get_mut(t) {
                    task.in_sys = false;
                }
            }
        }
    }
    /// Does the file of this descriptor outlive the process that ends: a reference of it that is neither in the descriptor table that
    /// goes with the process, nor held by a call of the process (`Task::held`), nor on its way in a message to a socket that goes
    /// with the process too; such as a descriptor in another process after fork, or one on its way to it. One level of messages
    /// only: a socket that carries the socket that carries it counts as living.
    fn kept(&self, fd: u64) -> bool {
        let fdt = self.task().fdt;
        let Some((file, f)) = self.fd(fd).ok().and_then(|i| Some((i, self.m.files.get(i)?))) else { return false };
        let threads: Vec<&Task> = self.proc().threads.iter().filter_map(|&t| self.m.tasks.get(t)).collect();
        let with_table = threads.iter().filter(|t| t.fdt == fdt).count();
        // A table that threads of another process share stays.
        let table = self.m.fdts.get(fdt).filter(|d| d.users as usize <= with_table);
        // The references of a file that go with the process.
        let own = |file: u32| {
            let here = table.map_or(0, |d| d.fds.iter().flatten().filter(|d| d.file == file).count());
            threads.iter().fold(here, |n, t| n.saturating_add(t.held.iter().filter(|h| h.1 == file).count()))
        };
        let goes = |sock: u32| {
            let mut of = self.m.files.iter().filter(|(_, x)| x.kind == FileKind::Sock(sock)).peekable();
            of.peek().is_some() && of.all(|(i, x)| x.refs as usize <= own(i))
        };
        let on_the_way = self.m.socks.iter().fold(0usize, |n, (id, s)| {
            let count = |files: &[u32]| files.iter().filter(|&&x| x == file).count();
            let here = s.anc.iter().map(|r| count(&r.1)).fold(0usize, usize::saturating_add);
            let here = s.rq.iter().map(|m| count(&m.files)).fold(here, usize::saturating_add);
            if here > 0 && goes(id) {
                n.saturating_add(here)
            } else {
                n
            }
        });
        f.refs as usize > own(file).saturating_add(on_the_way)
    }
    /// How many calls sleep in connect on this socket at a full listener; none takes the mark away.
    fn sleepers(&mut self, id: u32, n: i32) -> Result<(), Errno> {
        let s = self.s_mut(id)?;
        s.opts.retain(|o| (o.0, o.1) != (PRIVATE, WAITING));
        if n > 0 {
            s.opts.push((PRIVATE, WAITING, n));
        }
        Ok(())
    }
    /// `gave_up`: the call waited and may no longer (`connect_interrupted`).
    fn connect(&mut self, fd: u64, va: u64, len: u64, gave_up: bool) -> Res {
        let (id, nb) = self.sock(fd)?;
        let nb = nb || gave_up;
        let a = self.get_raw(va, len)?;
        if a.len < 2 {
            return Err(Errno::EINVAL);
        }
        let s = self.s(id)?;
        let (fam, ty, net) = (s.family, s.ty, s.net);
        if fam == NETLINK {
            return Ok(0); // the only partner is the kernel
        }
        if ty == DGRAM {
            if a.is_unspec() {
                let s = self.s_mut(id)?;
                s.remote = Addr::None;
                let old = std::mem::replace(&mut s.peer, Peer::None);
                if fam == UNIX {
                    self.left_partner(id, old, None);
                } else {
                    s.release_name();
                }
                return Ok(0);
            }
            if fam == UNIX {
                let p = a.unix()?;
                if self.s(id)?.flag(1, 16) && self.s(id)?.local == Addr::None {
                    self.name_unix(id)?;
                }
                let t = self.find_unix(self.s(id)?.net, &p, ty)?;
                if !self.may_send(id, t) {
                    return Err(Errno::EPERM);
                }
                let s = self.s_mut(id)?;
                let old = std::mem::replace(&mut s.peer, Peer::Sock(t));
                s.remote = Addr::Unix(p);
                self.sought(t);
                self.left_partner(id, old, Some(t));
                return Ok(0);
            }
            if self.s(id)?.bound == 0 {
                self.auto_bind(id)?;
            }
            let x = to_self(a.inet(fam, true)?, self.s(id)?.own_ip());
            if v4(x.ip()).is_some() && self.s(id)?.v6only() {
                return Err(Errno::ENETUNREACH);
            }
            let way = match group(x.ip()) {
                Some(_) => Some(self.group_way(id, &Ctl::default())?),
                None => None,
            };
            if way.is_none() {
                self.reach(net, x.ip())?;
                self.by_dev(id, x.ip())?;
            }
            if !self.here(net, x.ip()) && way.is_none() {
                // glibc connects to each address it got, to see which source address it would use.
                if !v4(x.ip()).is_some_and(|a| a == RESOLVER || made_up(a)) {
                    return Err(Errno::ENETUNREACH);
                }
                self.bind_out(id)?;
            }
            let mut mine = self.my_end(id, x.ip())?;
            if let Some((_, ip)) = way {
                mine = as_family(fam, ip, mine.port());
            }
            let s = self.s_mut(id)?;
            // Who listens at a group goes on doing so.
            if !s.own_ip().is_some_and(|i| group(i).is_some()) {
                s.local = Addr::Inet(mine);
            }
            s.remote = Self::in_family(&Addr::Inet(x), fam);
            // What is being put together goes to the new partner.
            if let Some(c) = &mut s.cork {
                (c.to, c.from) = (x, mine);
                (c.way.to, c.way.dev) = (Some(x), way.map_or(0, |w| w.0));
            }
            return Ok(0);
        }
        if fam != UNIX && a.is_unspec() {
            let mut files = Vec::new();
            self.m.disconnect(id, &mut files);
            self.m.drop_files(files);
            return Ok(0);
        }
        if let Peer::Dialing(_) = s.peer {
            return if nb { Err(Errno::EALREADY) } else { self.await_dial(id) };
        }
        if let Some(n) = s.opt(PRIVATE, WAITING) {
            // A call that slept there runs again: it sleeps again or goes on. Of the others, one that may not wait hears that a
            // connect is under way, and one that may waits with it.
            if self.resumed {
                self.sleepers(id, n.saturating_sub(1))?;
            } else if nb {
                return Err(Errno::EALREADY);
            }
        }
        let s = self.s(id)?;
        if s.opt(PRIVATE, CONNECTING).is_some() {
            // The call after EINPROGRESS reports the outcome, and so does one that has waited for it.
            let closed = s.closed();
            let s = self.s_mut(id)?;
            s.opts.retain(|o| (o.0, o.1) != (PRIVATE, CONNECTING));
            if !closed {
                return Ok(0);
            }
            let e = std::mem::take(&mut s.err);
            self.m.disconnect(id, &mut Vec::new());
            return Err(if e == 0 { Errno(103) } else { Errno(e) }); // ECONNABORTED
        }
        if s.opt(PRIVATE, SPENT).is_some() {
            return Err(Errno::EINVAL);
        }
        if fam != UNIX && (s.peer != Peer::None || s.listening) {
            return Err(Errno::EISCONN);
        }
        let mut mine = self.s(id)?.local.clone();
        let a = if fam == UNIX { Addr::Unix(a.unix()?) } else { Addr::Inet(to_self(a.inet(fam, false)?, s.own_ip())) };
        let l = match &a {
            Addr::Unix(p) => {
                if self.s(id)?.flag(1, 16) && mine == Addr::None {
                    self.name_unix(id)?; // whoever wants credentials can be answered
                    mine = self.s(id)?.local.clone();
                }
                let l = self.find_unix(net, p, ty)?;
                if !self.s(l)?.listening || self.s(l)?.rd_done() {
                    return Err(Errno::ECONNREFUSED);
                }
                l
            }
            Addr::Inet(x) => {
                if v4(x.ip()).is_some() && self.s(id)?.v6only() {
                    return Err(Errno::ENETUNREACH);
                }
                let v4 = if let IpAddr::V6(v) = x.ip() { v.to_ipv4_mapped().map_or(x.ip(), IpAddr::V4) } else { x.ip() };
                self.reach(net, v4)?;
                self.by_dev(id, v4)?;
                if !self.here(net, v4) {
                    let IpAddr::V4(to) = v4 else { return Err(Errno::ENETUNREACH) };
                    if to.is_multicast() {
                        return Err(Errno::ENETUNREACH);
                    }
                    // SO_DONTROUTE: no way leads there but through a gateway.
                    if self.s(id)?.flag(1, 5) && to.octets()[..3] != GUEST_IP.octets()[..3] {
                        return Err(Errno::ENETUNREACH);
                    }
                    self.dial(id, a.clone(), (to, x.port()).into())?;
                    self.called(id)?;
                    return if nb { Err(Errno::EINPROGRESS) } else { self.await_dial(id) };
                }
                let from = self.my_end(id, x.ip())?;
                // A port that was only now chosen is in no connection.
                let old = if self.s(id)?.bound != 0 { self.m.old_end(id, from, (v4, x.port()).into())? } else { None };
                self.called(id)?;
                if let Some(old) = old {
                    // Linux connects, or is refused, when it sends the SYN again, some milliseconds later. We do at once (docs/KNOWN_ISSUES.md).
                    self.m.reset(old);
                }
                mine = Addr::Inet(from);
                match self.m.lookup(net, LO, ty, from, (v4, x.port()).into()) {
                    Some(l) => l,
                    None if nb => {
                        let s = self.s_mut(id)?;
                        s.local = mine;
                        (s.err, s.rd_shut, s.wr_shut) = (Errno::ECONNREFUSED.0, true, true);
                        s.leave_port();
                        return self.connecting(id);
                    }
                    None => {
                        // A blocking connect that is refused leaves no mark (`disconnect`): Linux lets listen go on.
                        let s = self.s_mut(id)?;
                        s.local = mine;
                        self.m.disconnect(id, &mut Vec::new());
                        return Err(Errno::ECONNREFUSED);
                    }
                }
            }
            _ => return Err(Errno::EAFNOSUPPORT),
        };
        // TCP that does not wait never hears of a full queue: Linux drops the first packet, sends it again and connects late.
        // We let a bounded number in at once instead.
        // The same goes for one whose patience (SO_SNDTIMEO) ends: it hears EINPROGRESS.
        let mut nb = nb;
        if !self.m.accept_room(l) && !(nb && fam != UNIX && self.s(l)?.accept.len() < 4096) {
            // The listener wakes writers when it accepts, and a shutdown of this socket wakes its own (`sys_shutdown`).
            let t = self.s(id)?.sndtimeo;
            if !nb && !self.sock_deadline(t)? {
                if fam != UNIX {
                    let n = self.s(id)?.opt(PRIVATE, WAITING).unwrap_or(0);
                    self.sleepers(id, n.saturating_add(1))?;
                    self.block_on(Chan::SockW(id));
                }
                return Err(self.block_on(Chan::SockW(l)));
            }
            if fam == UNIX || self.s(l)?.accept.len() >= 4096 {
                return Err(Errno::EAGAIN);
            }
            nb = true;
        }
        if fam == UNIX && (self.s(id)?.peer != Peer::None || self.s(id)?.listening) {
            return Err(if self.s(id)?.listening { Errno::EINVAL } else { Errno::EISCONN });
        }
        if self.m.socks.len() >= MAX_FILES || self.m.no_more_queues() {
            return Err(Errno::ENFILE);
        }
        let me = self.my_cred();
        let ls = self.s(l)?;
        let mut n = Sock::new(ls.family, ty, ls.cred, net);
        n.local = if fam == UNIX { ls.local.clone() } else { Self::in_family(&a, ls.family) };
        n.remote = Self::in_family(&mine, ls.family);
        n.peer = Peer::Sock(id);
        n.peer_cred = me;
        n.opts = ls.opts.clone();
        n.uid = ls.uid;
        n.serial = self.m.syscalls * 2;
        n.opts.push((PRIVATE, CALLED, 1));
        if fam == UNIX {
            n.opts.push((PRIVATE, UNACCEPTED, 1));
        }
        // TCP's new socket is a copy of the listener, with what `shutdown` ended before `listen`: Linux keeps that, and the
        // end goes out with the answer to the call (sockets/seqs, #368 to #370).
        let ended = fam != UNIX && ls.wr_shut;
        if fam != UNIX {
            n.bound = self.m.syscalls;
            (n.rd_shut, n.wr_shut) = (ls.rd_shut, ls.wr_shut);
        }
        let lc = ls.cred;
        let c = self.m.socks.insert(n);
        let now = self.m.syscalls;
        let s = self.s_mut(id)?;
        // Made: whoever else slept here finds it so.
        s.opts.retain(|o| (o.0, o.1) != (PRIVATE, WAITING));
        s.peer = Peer::Sock(c);
        (s.err, s.eof) = (0, ended);
        if s.bound == 0 && fam != UNIX {
            s.bound = now;
        }
        s.local = mine;
        s.remote = a;
        s.peer_cred = lc;
        s.wgen += 1;
        self.m.wake(Chan::SockW(id));
        self.m.enqueue(l, c);
        if nb && fam != UNIX {
            self.connecting(id)
        } else {
            Ok(0)
        }
    }
    pub fn sys_accept(&mut self, fd: u64, va: u64, lenp: u64, flags: u32) -> Res {
        self.fd(fd)?;
        if flags & !(O_CLOEXEC | O_NONBLOCK) != 0 {
            return Err(Errno::EINVAL);
        }
        // The descriptor comes first: without one the connection stays queued.
        self.slot_left()?;
        let (id, nb) = self.sock(fd)?;
        let s = self.s(id)?;
        if !s.listening {
            return Err(if s.ty == DGRAM { Errno::ENOTSUP } else { Errno::EINVAL });
        }
        let Some(&c) = s.accept.front() else {
            // Only an AF_UNIX listener that was shut goes on as one.
            if s.family == UNIX && s.rd_done() && !nb {
                return Err(Errno::EINVAL);
            }
            let t = s.rcvtimeo;
            return Err(if nb || self.sock_deadline(t)? { Errno::EAGAIN } else { self.block_on(Chan::SockR(id)) });
        };
        let (fam, remote, peer) = self.s(c).map(|s| (s.family, s.remote.clone(), s.peer))?;
        self.put_addr(&remote, fam, va, lenp)?;
        let f = self.m.new_file(FileKind::Sock(c), O_RDWR | flags & O_NONBLOCK, 0).and_then(|f| {
            self.made(f, 0o777);
            self.install(f, 0, flags & O_CLOEXEC != 0)
        });
        let f = match f {
            Ok(f) => f,
            Err(e) => {
                // `install` dropped the file and with it the socket.
                if self.m.socks.get(c).is_none() {
                    self.s_mut(id)?.accept.pop_front();
                }
                return Err(e);
            }
        };
        self.s_mut(id)?.accept.pop_front();
        self.s_mut(c)?.opts.retain(|o| (o.0, o.1) != (PRIVATE, UNACCEPTED));
        self.m.wake(Chan::SockW(id));
        if let Peer::Host(conn) = peer {
            self.m.emit(Event::Accepted { conn });
        }
        Ok(f)
    }
    pub fn sys_sockname(&mut self, fd: u64, va: u64, lenp: u64, peer: bool) -> Res {
        let (id, _) = self.sock(fd)?;
        let s = self.s(id)?;
        if s.family == NETLINK {
            let b = if peer { nl_addr(0, 0) } else { nl_addr(s.nl_port, s.news()[0]) };
            let n = self.get_u32(lenp)? as usize;
            self.put(va, &b[..b.len().min(n)])?;
            self.put_u32(lenp, b.len() as u32)?;
            return Ok(0);
        }
        if peer
            && (s.peer == Peer::None && s.remote == Addr::None
                || matches!(s.peer, Peer::Dialing(_))
                || matches!(s.remote, Addr::Inet(a) if a.port() == 0)
                || s.family != UNIX && s.ty == STREAM && s.closed())
        {
            return Err(Errno::ENOTCONN);
        }
        let (a, f) = (if peer { s.remote.clone() } else { s.local.clone() }, s.family);
        if va == 0 && self.get_u32(lenp)? != 0 {
            return Err(Errno::EFAULT);
        }
        self.put_addr(&a, f, va, lenp)?;
        Ok(0)
    }
    pub fn sys_shutdown(&mut self, fd: u64, how: u64) -> Res {
        let (id, _) = self.sock(fd)?;
        if how > 2 {
            return Err(Errno::EINVAL);
        }
        let (rd, wr) = (how != 1, how != 0);
        let s = self.s(id)?;
        let (peer, unix, stream) = (s.peer, s.family == UNIX, s.ty != DGRAM);
        if s.listening && !unix {
            if rd {
                // The end of listening: whoever waits is told, whoever was not accepted yet is turned away, and the socket can be used again.
                self.m.stop_listening(id);
            } else {
                // Linux wakes who waits for news of it (`sk_state_change`): edge-triggered epoll tells what is still there once more.
                // It sends no SIGIO for that, so not `stir`.
                let s = self.s_mut(id)?;
                (s.rgen, s.wgen) = (s.rgen.wrapping_add(1), s.wgen.wrapping_add(1));
                self.m.wake_only(Chan::SockR(id));
                self.m.wake_only(Chan::SockW(id));
            }
            return Ok(0);
        }
        if let Peer::Dialing(conn) = peer {
            self.m.conns.retain(|x| x.0 != conn);
            self.m.emit(Event::ConnGone { conn });
            let s = self.s_mut(id)?;
            (s.peer, s.remote) = (Peer::None, Addr::None);
            self.m.stir(id);
            return Ok(0);
        }
        if s.opt(PRIVATE, WAITING).is_some() {
            // Linux disconnects a socket in SYN_SENT (`inet_shutdown`): the connect that waits hears ECONNRESET, as a connect after
            // EINPROGRESS hears how it ended, and the socket can be used again.
            let s = self.s_mut(id)?;
            s.opts.retain(|o| (o.0, o.1) != (PRIVATE, WAITING));
            s.opts.push((PRIVATE, CONNECTING, 1));
            s.err = Errno::ECONNRESET.0;
            self.m.stir(id);
            return Ok(0);
        }
        if s.opt(PRIVATE, CONNECTING).is_some() {
            let spent = s.closed();
            let s = self.s_mut(id)?;
            s.opts.retain(|o| (o.0, o.1) != (PRIVATE, CONNECTING));
            if spent {
                s.opts.push((PRIVATE, SPENT, 1));
            }
        }
        let s = self.s(id)?;
        let out = if !unix && if stream { s.closed() } else { s.remote == Addr::None } { Err(Errno::ENOTCONN) } else { Ok(0) };
        let s = self.s_mut(id)?;
        let ended = s.wr_shut;
        s.rd_shut |= rd;
        s.wr_shut |= wr;
        if s.listening {
            // Linux wakes who polls an AF_UNIX listener (`sk_state_change`), not who waits in connect for room in its queue
            // (`peer_wait`): that one waits on until the listener accepts or is closed (tests/abi.rs, unix_listener_shutdown).
            s.rgen = s.rgen.wrapping_add(1);
            self.m.wake(Chan::SockR(id));
        } else {
            self.m.stir(id);
        }
        // Does the other side hear of it now? What a TCP socket ended before it had a connection, its partner doesn't know yet.
        let first = wr
            && match peer {
                Peer::Sock(p) if !unix => self.s(p).is_ok_and(|q| !q.eof),
                _ => !ended,
            };
        match peer {
            Peer::Sock(p) if stream && (first || unix) => {
                if let Some(q) = self.m.socks.get_mut(p) {
                    q.eof |= wr;
                    // An AF_UNIX partner learns at once that nobody will read.
                    q.wr_shut |= rd && unix;
                    self.m.stir(p);
                }
                if !unix && self.s(id)?.eof {
                    self.m.part(id, p);
                }
            }
            Peer::Host(conn) if first => self.m.emit(Event::ConnClosed { conn }),
            Peer::Gone if !unix && stream && self.s(id)?.closed() => self.s_mut(id)?.leave_port(),
            _ => {}
        }
        out
    }

    // ---- data ----
    pub fn sock_poll(&self, id: u32) -> (u32, u64, u64) {
        let Some(s) = self.m.socks.get(id) else { return (NVAL, 0, 0) };
        let mut m = 0;
        let rd = s.rd_done();
        if s.err != 0 || !s.errs.is_empty() {
            m |= ERR;
            if !s.errs.is_empty() && s.flag(1, 45) {
                m |= PRI;
            }
        }
        if s.listening && s.family != UNIX {
            return (if s.accept.is_empty() { 0 } else { RD }, s.rgen, s.wgen);
        }
        // Linux's SYN_SENT, while a connect waits at a full listener: neither room nor an end.
        if s.opt(PRIVATE, WAITING).is_some() {
            return (m, s.rgen, s.wgen);
        }
        // TCP is readable when as much is there as the program wants at once.
        let low = if s.family == UNIX { 1 } else { s.low_water(self.m.buf_cap()) };
        if s.rx.len() >= low || !s.rq.is_empty() || !s.accept.is_empty() {
            m |= RD;
        }
        if rd {
            m |= RD | RDHUP;
        }
        if rd && s.wr_shut || s.ty != DGRAM && s.closed() {
            m |= HUP;
        }
        if s.listening {
            return (m, s.rgen, s.wgen);
        }
        let room = match s.peer {
            Peer::Dialing(_) => false,
            Peer::Sock(p) if s.ty == STREAM && (s.family == UNIX || !s.wr_shut) => {
                self.m.socks.get(p).is_none_or(|q| q.held() < self.m.capacity(s, q) / 2)
            }
            Peer::Sock(p) if s.ty == DGRAM && self.m.queue_full(id, p) => false,
            _ => s.family != UNIX || s.wmem <= self.m.unix_sndbuf(s) / 4,
        };
        if room {
            // All but TCP call the same thing by a second name.
            m |= WR | if s.family == UNIX || s.ty == DGRAM { WRBAND } else { 0 };
        }
        // Room in the partner's queue is news too.
        if let (Peer::Sock(p), DGRAM) = (s.peer, s.ty) {
            return (m, s.rgen, s.wgen + self.m.socks.get(p).map_or(0, |q| q.qgen));
        }
        (m, s.rgen, s.wgen)
    }
    fn sock_deadline(&mut self, ns: u64) -> Result<bool, Errno> {
        self.timeout(|k| Ok((ns != 0).then(|| k.now().saturating_add(ns))))?;
        Ok(self.timed_out())
    }
    pub fn sock_recv(&mut self, id: u32, iov: &Iov, flags: u64) -> Result<Recv, Errno> {
        let len = iov.len();
        let peek = flags & MSG_PEEK != 0;
        let s = self.s(id)?;
        let (ty, unix, err, timeo) = (s.ty, s.family == UNIX, s.err, s.rcvtimeo);
        if flags & MSG_ERRQUEUE != 0 && !unix {
            // `sys_recvmsg` tells the details.
            let (t, _) = self.next_error(id, 0)?;
            let n = self.scatter(iov, 0, &t.data[..t.data.len().min(len)])?;
            return Ok(Recv { n, from: Addr::Inet(t.to), files: Vec::new(), cred: None, flags: 0, way: Way::default() });
        }
        let nb = flags & MSG_DONTWAIT != 0;
        // It may come from a damaged snapshot.
        let mut out =
            Recv { n: (self.done as usize).min(len), from: Addr::None, files: Vec::new(), cred: None, flags: 0, way: Way::default() };
        if ty == STREAM {
            if s.listening || unix && s.peer == Peer::None {
                return Err(if unix { Errno::EINVAL } else { Errno::ENOTCONN });
            }
            // There is never urgent data.
            if flags & 1 != 0 {
                return Err(Errno::EINVAL);
            }
            out.cred = Some((0, 0, 0)); // what Linux says at the end
            if out.n > 0 && unix {
                // This call has bytes already and waited for more.
                out.from = s.remote.clone();
                out.cred = Some(s.peer_cred);
            }
            let target = if flags & MSG_WAITALL != 0 { len } else { s.low_water(self.m.buf_cap()) }.min(len).max(1);
            let over = s.err != 0 || s.rd_done() || s.closed();
            // Looking waits for all that was asked, but takes nothing yet.
            let early = peek && s.rx.len() < target && !over && !nb && !self.timed_out();
            if !s.rx.is_empty() && !early {
                let (max, files, lies_at, cred) = s.piece((len - out.n) as u64);
                let (peer, cap, step) = (s.peer, self.m.buf_cap(), piece(s.family));
                let s = self.s_mut(id)?;
                let full = s.rx.len() >= cap / 2;
                let mut rx = std::mem::take(&mut s.rx);
                let r = if flags & MSG_TRUNC != 0 && !unix {
                    // TCP drops what nobody wants to see.
                    let n = rx.len().min(len - out.n);
                    if !peek {
                        rx.drain(..n);
                    }
                    Ok(n)
                } else {
                    self.drain_to(&mut rx, iov, out.n, max, step, peek)
                };
                let n = *r.as_ref().unwrap_or(&0);
                let s = self.s_mut(id)?;
                s.rx = rx;
                let room = full && s.rx.len() < cap / 2;
                if let Err(e) = r {
                    // Nothing was taken: the bytes stay, and what came with them. Earlier ones are the answer.
                    return if out.n > 0 { Ok(out) } else { Err(e) };
                }
                {
                    out.cred = Some(cred);
                    // They are handed out only by the read that also takes them off the queue (below). One that stops
                    // short of their byte, as at a buffer that can't be written, leaves them where they are.
                    out.files = if peek || lies_at < n as u64 || len == 0 && lies_at == 0 { files } else { Vec::new() };
                    if peek {
                        out.files.iter().for_each(|&f| self.m.hold_file(f));
                    }
                }
                if len == 0 && !peek {
                    // Descriptors come even to one who wants no bytes.
                    self.s_mut(id)?.anc.iter_mut().find(|a| !a.1.is_empty()).filter(|a| a.0 == 0).into_iter().for_each(|a| a.1.clear());
                }
                if !peek && n > 0 {
                    let s = self.s_mut(id)?;
                    let n = n as u64;
                    for a in &mut s.anc {
                        if a.0 < n {
                            a.1.clear(); // taken
                            a.2 = a.0.saturating_add(a.2).saturating_sub(n);
                        }
                        a.0 = a.0.saturating_sub(n);
                    }
                    s.anc.retain(|a| a.2 > 0 && !(a.1.is_empty() && a.3.is_none()));
                    if let Peer::Sock(p) = peer {
                        if let Some(q) = self.m.socks.get_mut(p).filter(|_| unix || room) {
                            q.wgen += 1;
                        }
                        self.m.wake(Chan::SockW(p));
                    }
                }
                out.n += n;
                if unix {
                    out.from = match peer {
                        Peer::Sock(p) => self.s(p)?.local.clone(),
                        _ => self.s(id)?.remote.clone(),
                    };
                }
                if out.n >= target || len == 0 || peek || !out.files.is_empty() {
                    return Ok(out);
                }
            }
            let s = self.s(id)?;
            if unix || out.n == 0 && !s.eof {
                let err = s.err;
                if err != 0 {
                    self.s_mut(id)?.err = 0;
                    return if out.n > 0 { Ok(out) } else { Err(Errno(err)) };
                }
            }
            let s = self.s(id)?;
            if out.n > 0 && s.err != 0 || s.rd_done() {
                return Ok(out);
            }
            if s.closed() {
                return if out.n > 0 { Ok(out) } else { Err(Errno::ENOTCONN) };
            }
        } else {
            if ty == SEQPACKET && (s.peer == Peer::None || s.listening) {
                return Err(Errno::ENOTCONN);
            }
            if flags & 1 != 0 && unix {
                return Err(Errno::ENOTSUP);
            }
            if err != 0 {
                self.s_mut(id)?.err = 0;
                return Err(Errno(err));
            }
            if let Some(m) = s.rq.front() {
                let m = m.clone();
                let want = m.data.len().min(len);
                let n = self.scatter(iov, 0, &m.data[..want]).unwrap_or(0);
                if n < m.data.len() {
                    out.flags |= MSG_TRUNC as u32;
                }
                out.n = if flags & MSG_TRUNC != 0 { m.data.len() } else { n };
                if peek {
                    for &f in &m.files {
                        self.m.hold_file(f);
                    }
                } else {
                    let s = self.s_mut(id)?;
                    s.rq.pop_front();
                    s.rq_bytes = s.rq_bytes.saturating_sub(m.data.len() + MSG_COST);
                    if unix {
                        self.m.sent_off(id, m.owner, m.data.len());
                    }
                }
                if self.s(id)?.family == NETLINK {
                    self.nl_go_on(id)?;
                }
                if n < want {
                    // There is no memory for all of it. As on Linux the message is gone, and the caller knows.
                    self.m.drop_files(m.files);
                    return Err(Errno::EFAULT);
                }
                out.from = m.from;
                out.files = m.files;
                out.cred = Some(m.cred);
                out.way = m.way;
                if out.way.time == 0 {
                    out.way.time = self.wall(); // asked for only since it came
                }
                return Ok(out);
            }
            // The end of a datagram socket is told only to those who would wait.
            if s.rd_done() && (ty == SEQPACKET || !nb) {
                return Ok(out);
            }
        }
        if flags & MSG_DONTWAIT != 0 || self.sock_deadline(timeo)? {
            // TCP looks once for nothing, and is content.
            return if out.n > 0 || len == 0 && !nb && ty == STREAM && !unix { Ok(out) } else { Err(Errno::EAGAIN) };
        }
        self.done = out.n as u64;
        Err(self.block_on(Chan::SockR(id)))
    }
    /// Send host bytes on a connected stream; returns how many were taken.
    pub fn sock_push(&mut self, id: u32, data: &[u8], nb: bool) -> Result<usize, Errno> {
        let s = self.s(id)?;
        if s.ty != STREAM {
            return Err(Errno::EINVAL);
        }
        self.m.weigh();
        match self.stream_out(id, 0, data.len())? {
            Out::Taken(n) => Ok(n),
            Out::To(Peer::Host(conn)) => {
                self.m.emit(Event::ConnData { conn, data: data.to_vec() });
                Ok(data.len())
            }
            Out::To(Peer::Sock(p)) => {
                let cred = self.sender(id, p)?;
                let cap = self.m.capacity(self.s(id)?, self.s(p)?);
                let q = self.m.socks.get_mut(p).ok_or(Errno::EPIPE)?;
                let n = data.len().min(cap.saturating_sub(q.held()));
                if n == 0 {
                    return Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::SockW(id)) });
                }
                q.came(q.rx.len() as u64, n as u64, &[], cred);
                q.rx.extend(&data[..n]);
                q.rgen += 1;
                self.m.wake(Chan::SockR(p));
                Ok(n)
            }
            Out::To(_) => Err(if nb { Errno::EAGAIN } else { self.block_on(Chan::SockW(id)) }),
        }
    }
    /// EPIPE, with the signal unless the call or the kind of socket has none.
    fn broken(&mut self, flags: u64) -> Errno {
        if flags & MSG_NOSIGNAL == 0 {
            let _ = self.epipe();
        }
        Errno::EPIPE
    }
    /// Where the next `len` bytes of a stream go, or why they don't.
    fn stream_out(&mut self, id: u32, flags: u64, len: usize) -> Result<Out, Errno> {
        let s = self.s_mut(id)?;
        if s.family == UNIX {
            if s.peer == Peer::None {
                return Err(Errno::ENOTCONN);
            }
            if s.wr_shut {
                return Err(self.broken(flags));
            }
            if len == 0 {
                return Ok(Out::Taken(0));
            }
        }
        let (peer, over) = (s.peer, s.listening || s.wr_shut || s.closed());
        if let Peer::Dialing(_) = peer {
            return Ok(Out::To(peer));
        }
        match std::mem::take(&mut s.err) {
            0 if over => return Err(self.broken(flags)),
            0 => {}
            e if e == Errno::EPIPE.0 => return Err(self.broken(flags)),
            e => return Err(Errno(e)),
        }
        if len == 0 {
            return Ok(Out::Taken(0));
        }
        let q = if let Peer::Sock(p) = peer { self.m.socks.get(p) } else { None };
        // Its end has to have reached us: one that was shut before it connected never told, and goes on receiving.
        let told = self.s(id)?.eof;
        let (deaf, dead) = q.map_or((false, false), |q| (q.rd_shut, q.rd_shut && q.wr_shut && told));
        if self.s(id)?.family == UNIX {
            return if deaf || peer == Peer::Gone { Err(self.broken(flags)) } else { Ok(Out::To(peer)) };
        }
        if peer == Peer::Gone || dead {
            // Nobody will ever read there: the other side takes this and answers with a reset, which the next call sees.
            if let Peer::Sock(p) = peer {
                self.m.reset(p);
            }
            self.m.reset(id);
            // No more than a buffer holds.
            return Ok(Out::Taken(len.min(self.m.buf_cap())));
        }
        Ok(Out::To(peer))
    }
    /// `ctl.files` are references owned by the caller's message; queued messages take their own.
    pub fn sock_send(&mut self, id: u32, iov: &Iov, flags: u64, to: Option<Raw>, ctl: Ctl) -> Res {
        let r = self.sock_send_inner(id, iov, flags, to, &ctl);
        // As on Linux, a datagram that was refused has given its room back, which is news for epoll.
        if let Some(s) = self.m.socks.get_mut(id).filter(|s| s.family == UNIX && s.ty != STREAM) {
            if r.as_ref().is_err_and(|e| matches!(*e, Errno::ENOTCONN | Errno::EPERM | Errno::ECONNREFUSED | Errno::ENOENT)) {
                s.wgen += 1;
                self.m.wake(Chan::SockW(id));
            }
        }
        self.m.drop_files(ctl.files);
        r
    }
    /// The address that a message is for, checked before anything else.
    fn message_to(&self, id: u32, to: Option<&Raw>, len: usize) -> Result<Option<Addr>, Errno> {
        let s = self.s(id)?;
        match to {
            // SOCK_SEQPACKET overlooks it.
            _ if s.ty == SEQPACKET && (s.peer == Peer::None || s.listening) => Err(Errno::ENOTCONN),
            Some(a) if s.family == UNIX && s.ty == DGRAM => Ok(Some(Addr::Unix(a.unix()?))),
            _ if s.family == UNIX => Ok(None),
            _ if len > 65535 => Err(Errno::EMSGSIZE),
            Some(a) => {
                let a = a.inet(s.family, true)?;
                if a.port() == 0 {
                    return Err(Errno::EINVAL);
                }
                if v4(a.ip()).is_some() && s.v6only() {
                    return Err(Errno::ENETUNREACH);
                }
                Ok(Some(Addr::Inet(a)))
            }
            None if s.remote == Addr::None => Err(Errno::EDESTADDRREQ),
            None => Ok(None),
        }
    }
    /// A message socket reports what happened to it before, or that it said it would send no more. There is no signal here.
    fn may_go(&mut self, id: u32) -> Result<(), Errno> {
        let s = self.s_mut(id)?;
        match std::mem::take(&mut s.err) {
            0 if s.wr_shut => Err(Errno::EPIPE),
            0 => Ok(()),
            e => Err(Errno(e)),
        }
    }
    fn sock_send_inner(&mut self, id: u32, iov: &Iov, flags: u64, to: Option<Raw>, ctl: &Ctl) -> Res {
        let files = &ctl.files;
        if self.s(id)?.family == NETLINK {
            return self.nl_send(id, iov, to.is_some());
        }
        // Urgent data would arrive as ordinary data.
        if flags & 1 != 0 && self.s(id)?.ty != STREAM {
            self.udp_name(id)?;
            return Err(Errno::ENOTSUP);
        }
        let nb = flags & MSG_DONTWAIT != 0;
        self.m.weigh();
        let s = self.s_mut(id)?;
        let (ty, fam, peer, timeo) = (s.ty, s.family, s.peer, s.sndtimeo);
        let len = iov.len();
        // It may come from a damaged snapshot.
        let mut done = (self.done as usize).min(len);
        if ty == STREAM {
            // The one byte that is urgent isn't there: said before anything else.
            if fam == UNIX && flags & 1 != 0 && len == 0 {
                return Err(Errno::ENOTSUP);
            }
            if fam == UNIX && to.is_some() {
                return Err(if peer == Peer::None { Errno::ENOTSUP } else { Errno::EISCONN });
            }
            let out = match self.stream_out(id, if done > 0 { MSG_NOSIGNAL } else { flags }, len - done) {
                Err(_) if done > 0 => return Ok(done as u64),
                r => r?,
            };
            if flags & 1 != 0 {
                return Err(Errno::ENOTSUP);
            }
            let step = piece(fam);
            match out {
                Out::Taken(n) => return Ok((done + n) as u64),
                Out::To(Peer::Host(conn)) => {
                    return self.write_host(iov, step, |data| Event::ConnData { conn, data });
                }
                Out::To(Peer::Sock(p)) => {
                    let cred = ctl.cred.or(self.sender(id, p)?);
                    let room = self.m.capacity(self.s(id)?, self.s(p)?);
                    let q = self.m.socks.get_mut(p).ok_or(Errno::EPIPE)?;
                    let room = room.saturating_sub(q.held());
                    if room > 0 {
                        let mut rx = std::mem::take(&mut q.rx);
                        let at = rx.len() as u64;
                        let r = self.gather(iov, done, room, |p| p.push_to_ring(&mut rx));
                        let r = r.and_then(|n| self.pieces(iov, done, n, room.min(len - done), (step, step)));
                        rx.truncate(at as usize + r.unwrap_or(0));
                        let q = self.m.socks.get_mut(p).ok_or(Errno::EPIPE)?;
                        q.rx = rx;
                        q.rgen += 1;
                        let n = match r {
                            Ok(n) => n,
                            Err(e) => return if done > 0 { Ok(done as u64) } else { Err(e) },
                        };
                        q.came(at, n as u64, if done == 0 { files } else { &[] }, cred);
                        if done == 0 {
                            files.iter().for_each(|&f| self.m.hold_file(f));
                        }
                        done += n;
                        self.m.wake(Chan::SockR(p));
                        if n < room.min(len - (done - n)) {
                            return Ok(done as u64);
                        }
                    }
                    if done == len {
                        return Ok(done as u64);
                    }
                    self.m.no_room(id);
                    if nb || self.sock_deadline(timeo)? {
                        return if done > 0 { Ok(done as u64) } else { Err(Errno::EAGAIN) };
                    }
                    self.done = done as u64;
                    return Err(self.block_on(Chan::SockW(id)));
                }
                Out::To(_) => {
                    if nb || self.sock_deadline(timeo)? {
                        return Err(Errno::EAGAIN);
                    }
                    return Err(self.block_on(Chan::SockW(id)));
                }
            }
        }
        if fam != UNIX {
            return self.udp_send(id, iov, flags, to.as_ref(), ctl);
        }
        let to = self.message_to(id, to.as_ref(), len)?;
        let s = self.s_mut(id)?;
        if ty == SEQPACKET && s.err != 0 {
            return Err(Errno(std::mem::take(&mut s.err)));
        }
        if self.s(id)?.flag(1, 16) && self.s(id)?.local == Addr::None {
            self.name_unix(id)?;
        }
        if len > self.s(id)?.sndbuf() - 32 {
            return Err(Errno::EMSGSIZE);
        }
        self.may_go(id)?;
        if self.s(id)?.wmem >= self.m.unix_sndbuf(self.s(id)?) {
            self.m.no_room(id);
            if nb || self.sock_deadline(timeo)? {
                return Err(Errno::EAGAIN);
            }
            return Err(self.block_on(Chan::SockW(id)));
        }
        let target = match (&to, self.s(id)?.peer) {
            (None, Peer::Sock(p)) => p,
            (None, Peer::Gone) if ty == SEQPACKET => return Err(Errno::EPIPE),
            (None, Peer::Gone) => {
                // Said once; from then on there is no partner.
                let s = self.s_mut(id)?;
                (s.peer, s.remote) = (Peer::None, Addr::None);
                self.m.empty_queue(id);
                return Err(Errno::ECONNREFUSED);
            }
            (Some(Addr::Unix(p)), _) => self.find_unix(self.s(id)?.net, p, ty)?,
            _ => return Err(Errno::ENOTCONN),
        };
        if !self.may_send(id, target) {
            return Err(Errno::EPERM);
        }
        if self.s(target)?.rd_done() {
            return Err(Errno::EPIPE);
        }
        if self.m.queue_full(id, target) {
            if nb || self.sock_deadline(timeo)? {
                // As on Linux the refused message gives its room in the send buffer back: news for epoll, and who polls this
                // socket looks again and waits for the queue of the partner that it has by now.
                if self.s(id)?.wmem.saturating_mul(4) <= self.m.unix_sndbuf(self.s(id)?) {
                    let s = self.s_mut(id)?;
                    s.wgen = s.wgen.wrapping_add(1);
                    self.m.wake_only(Chan::SockW(id));
                }
                return Err(Errno::EAGAIN);
            }
            return Err(self.block_on(Chan::SockQ(target)));
        }
        if !self.m.message_fits(len, self.s(target)?.rq_bytes) {
            return Err(NOBUFS);
        }
        let mut data = Vec::with_capacity(len);
        self.gather(iov, 0, len, |p| p.push_to(&mut data))?;
        if data.len() < len {
            return Err(Errno::EFAULT);
        }
        let (me, now) = (self.my_cred(), self.wall());
        let s = self.s_mut(id)?;
        s.wmem += truesize(len);
        let (from, owner, asked) = (s.local.clone(), (id, s.serial), s.flag(1, 16));
        let q = self.s_mut(target)?;
        let cred = ctl.cred.unwrap_or(if asked || q.flag(1, 16) || q.opt(PRIVATE, UNACCEPTED).is_some() { me } else { NOBODY });
        q.rq_bytes += len + MSG_COST;
        q.rq.push_back(Msg { data, from, files: files.to_vec(), cred, way: Way { time: now, ..Way::default() }, owner });
        q.rgen += 1;
        files.iter().for_each(|&f| self.m.hold_file(f));
        self.m.wake(Chan::SockR(target));
        Ok(len as u64)
    }
    pub fn sys_sendto(&mut self, fd: u64, buf: u64, len: u64, flags: u64, va: u64, alen: u64) -> Res {
        let iov = Iov::one(buf, len);
        iov.outside()?;
        let (id, nb) = self.sock(fd)?;
        let to = self.send_to(id, va, alen)?;
        self.sock_send(id, &iov, flags | if nb { MSG_DONTWAIT } else { 0 }, to, Ctl::default())
    }
    pub fn sys_recvfrom(&mut self, fd: u64, buf: u64, len: u64, flags: u64, va: u64, lenp: u64) -> Res {
        let iov = Iov::one(buf, len);
        iov.outside()?;
        let (id, nb) = self.sock(fd)?;
        let r = self.sock_recv(id, &iov, flags | if nb { MSG_DONTWAIT } else { 0 })?;
        self.m.drop_files(r.files);
        let fam = self.s(id)?.family;
        if va != 0 {
            // The kernel itself, port 0, sends what comes from netlink: C libraries drop an answer that does not say so.
            if r.from == Addr::None && fam != NETLINK {
                if (self.get_u32(lenp)? as i32) < 0 {
                    return Err(Errno::EINVAL);
                }
                self.put_u32(lenp, 0)?;
            } else {
                self.put_addr(&r.from, fam, va, lenp)?;
            }
        }
        Ok(r.n as u64)
    }
    /// The address a message is for, if one is named.
    fn send_to(&mut self, id: u32, va: u64, len: u64) -> Result<Option<Raw>, Errno> {
        let fam = self.s(id)?.family;
        if va == 0 || matches!(fam, UNIX | NETLINK) && len as u32 == 0 {
            return Ok(None);
        }
        if fam == NETLINK {
            return self.nl_to(va, len).map(Some);
        }
        self.get_raw(va, len).map(Some)
    }
    /// name, namelen, iov, iovlen, control, controllen of a msghdr.
    fn msghdr(&mut self, va: u64) -> Result<[u64; 6], Errno> {
        // With the flags, which are not looked at here; but all of it has to be there.
        let b: [u8; 56] = self.get_n(va)?;
        let h: [u64; 6] = std::array::from_fn(|i| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().unwrap()));
        if h[1] as u32 as i32 <= -1 {
            return Err(Errno::EINVAL);
        }
        if h[3] > 1024 {
            return Err(Errno::EMSGSIZE);
        }
        Ok(h)
    }
    pub fn sys_sendmsg(&mut self, fd: u64, msg: u64, flags: u64) -> Res {
        self.sendmsg(fd, msg, flags, &mut 0)
    }
    /// `len`: how many bytes the message has, once that is known.
    fn sendmsg(&mut self, fd: u64, msg: u64, flags: u64, len: &mut usize) -> Res {
        let (id, nb) = self.sock(fd)?;
        let h = self.msghdr(msg)?;
        // Longer names are cut here, unlike in sendto.
        let to = if h[1] as u32 != 0 { self.send_to(id, h[0], (h[1] as u32).min(128) as u64)? } else { None };
        if to.is_some() && self.s(id)?.family != NETLINK {
            self.cpu.icount += self.m.socks.len() as u64 / 2;
        }
        let iov = self.iov(h[2], h[3] as u32 as u64)?;
        *len = iov.len();
        // Only AF_UNIX sends wait with anything from the control message. Linux reads it, and takes its files, once.
        let unix = self.s(id)?.family == UNIX;
        let kept = if unix && self.resumed { self.task_mut().sending.take() } else { None };
        let fresh = kept.is_none();
        let mut ctl = kept.map_or_else(Ctl::default, |k| Ctl { files: k.files, cred: k.cred, ..Ctl::default() });
        // A datagram that is being put together takes no more advice.
        if fresh && h[4] != 0 && h[5] > 0 && self.s(id)?.cork.is_none() {
            if h[5] > 65536 {
                return Err(Errno::ENOBUFS);
            }
            let mut c = vec![0u8; h[5] as usize];
            self.get(h[4], &mut c)?;
            self.cpu.icount += c.len() as u64 >> crate::kern::COPY_SHIFT;
            ctl = match self.ctl_read(id, &c) {
                Ok(c) => c,
                Err(e) => {
                    // Where it goes comes first, except that AF_UNIX datagrams look at this before.
                    let s = self.s(id)?;
                    let ty = s.ty;
                    self.udp_name(id)?;
                    let s = self.s(id)?;
                    if flags & 1 != 0 && s.family != UNIX && ty == DGRAM {
                        return Err(Errno::ENOTSUP);
                    }
                    if (s.family, s.ty) != (UNIX, DGRAM) && s.ty != STREAM && s.family != NETLINK {
                        self.message_to(id, to.as_ref(), iov.len())?;
                        let s = self.s_mut(id)?;
                        if ty == SEQPACKET && s.err != 0 {
                            return Err(Errno(std::mem::take(&mut s.err)));
                        }
                    }
                    return Err(e);
                }
            };
        }
        let flags = flags | if nb { MSG_DONTWAIT } else { 0 };
        if !unix {
            return self.sock_send(id, &iov, flags, to, ctl);
        }
        // `sock_send` gives back the references of `ctl`; these are for the next try, if there is one.
        let next = Sending { files: ctl.files.clone(), cred: ctl.cred };
        next.files.iter().for_each(|&f| self.m.hold_file(f));
        let r = self.sock_send(id, &iov, flags, to, ctl);
        if matches!(r, Err(BLOCK | MORE)) {
            self.task_mut().sending = Some(next);
        } else {
            self.m.drop_files(next.files);
        }
        r
    }
    pub fn sys_recvmsg(&mut self, fd: u64, msg: u64, flags: u64) -> Res {
        let (id, nb) = self.sock(fd)?;
        let h = self.msghdr(msg)?;
        let iov = self.iov(h[2], h[3] as u32 as u64)?;
        if flags & MSG_ERRQUEUE != 0 && self.s(id)?.family != UNIX {
            let (t, c) = self.next_error(id, if h[4] == 0 { 0 } else { h[5] as usize })?;
            let n = self.scatter(&iov, 0, &t.data[..t.data.len().min(iov.len())])?;
            if h[0] != 0 {
                let b = Self::addr_bytes(&Addr::Inet(t.to), self.s(id)?.family);
                self.put(h[0], &b[..b.len().min(h[1] as u32 as usize)])?;
                self.put_u32(msg.wrapping_add(8), b.len() as u32)?;
            }
            self.put(h[4], &c.b[..c.end])?;
            self.put_u64(msg.wrapping_add(40), c.b.len() as u64)?;
            let cut = if c.cut { MSG_CTRUNC } else { 0 } | if n < t.data.len() { MSG_TRUNC as u32 } else { 0 };
            self.put_u32(msg.wrapping_add(48), MSG_ERRQUEUE as u32 | cut)?;
            return Ok(n as u64);
        }
        let r = self.sock_recv(id, &iov, flags | if nb { MSG_DONTWAIT } else { 0 })?;
        let (fam, pass) = self.s(id).map(|s| (s.family, s.opt(1, 16) == Some(1)))?;
        let mut mflags = r.flags | (flags & MSG_CMSG_CLOEXEC) as u32;
        if h[0] != 0 {
            let b = if r.from == Addr::None && fam != NETLINK { Vec::new() } else { Self::addr_bytes(&r.from, fam) };
            self.put(h[0], &b[..b.len().min(h[1] as u32 as usize)])?;
            self.put_u32(msg.wrapping_add(8), b.len() as u32)?;
        }
        let mut c = Cmsgs { b: Vec::new(), room: if h[4] == 0 { 0 } else { h[5] as usize }, cut: false, end: 0 };
        self.tell_way(self.s(id)?, &r.way, &mut c);
        if let Some((p, u, g)) = r.cred.filter(|_| pass) {
            let b: Vec<u8> = self.cred_seen((p, u, g)).iter().flat_map(|v| v.to_le_bytes()).collect();
            c.put(1, 2, &b);
        }
        let given = self.take_files(r.files, flags, &mut c);
        let used = self.put_cmsgs(h[4], &mut c, &given)?;
        if c.cut {
            mflags |= MSG_CTRUNC;
        }
        self.put_u64(msg.wrapping_add(40), used as u64)?;
        self.put_u32(msg.wrapping_add(48), mflags)?;
        Ok(r.n as u64)
    }
    /// sendmmsg and recvmmsg. Each message is a call of its own, which begins with nothing that the one before left behind: its
    /// bytes done, its time limit, a control message kept for the next try. sendmmsg waits for every message, as Linux does, and
    /// stops after one that went in part; `Task::mmsg` says how many went before the one that waits. recvmmsg waits only for the
    /// first.
    pub fn sys_mmsg(&mut self, fd: u64, vec: u64, n: u64, flags: u64, send: bool) -> Res {
        let n = (n as u32 as u64).min(1024);
        // Stored with the machine: no further than the call goes.
        let first = if self.resumed { (self.task().mmsg as u64).min(n) } else { 0 };
        let mut done = first;
        for i in first..n {
            let at = vec.wrapping_add(i * 64);
            if i > first {
                (self.done, self.until, self.resumed) = (0, None, false);
            }
            let mut len = 0;
            let r = if send {
                self.sendmsg(fd, at, flags & !0x10000, &mut len)
            } else {
                self.sys_recvmsg(fd, at, flags & !0x10000 | if i > 0 { MSG_DONTWAIT } else { 0 })
            };
            let r = r.and_then(|k| self.put_u32(at.wrapping_add(56), k as u32).map(|_| k));
            match r {
                Err(e @ (BLOCK | MORE)) => {
                    self.task_mut().mmsg = i as u32;
                    return Err(e);
                }
                Err(e) if done == 0 => return Err(e),
                Err(_) => break,
                Ok(k) => {
                    done += 1;
                    if send && (k as usize) < len {
                        break;
                    }
                }
            }
        }
        Ok(done)
    }
    /// A signal ends a sendmmsg or recvmmsg that waits after `went` messages and `done` bytes of the next one: how many messages
    /// the caller is told of. Linux never begins such a call again, once something went. `a`: the call's arguments.
    pub fn mmsg_interrupted(&mut self, a: [u64; 6], went: u32, done: u64, send: bool) -> u64 {
        let went = (went as u64).min((a[2] as u32 as u64).min(1024));
        if done == 0 {
            return went;
        }
        let at = a[1].wrapping_add(went.wrapping_mul(64));
        let k = if send {
            done
        } else {
            // MSG_WAITALL that has a part: the caller is told from whom, and that nothing else came along.
            self.done = done;
            let r = self.sys_recvmsg(a[0], at, a[3] & !0x10000 | MSG_DONTWAIT);
            self.done = 0;
            r.unwrap_or(done)
        };
        let _ = self.put_u32(at.wrapping_add(56), k as u32);
        went.saturating_add(1)
    }
}
