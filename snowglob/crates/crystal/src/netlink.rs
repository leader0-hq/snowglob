//! Route netlink: links, addresses and routes, as `getifaddrs`, `if_nameindex` and `ip` ask for them, and the little that a
//! sandbox needs to bring up the loopback device of its own network namespace. Each request is answered at once into the
//! asking socket's own queue. What a socket sees is its own namespace: the first has loopback and one more device, any
//! other has loopback alone, which is down at first, and whose IPv4 addresses its owner may change (`ifaddr.rs`).
use crate::guest::Iov;
use crate::ifaddr::{IfAddr, NAME};
use crate::kern::*;
use crate::net::{Raw, INET, UNENTITLED};
use crate::sockopt::PRIVATE;
use crate::state::*;
use snowglob_fs::{cap, Errno};

pub const NETLINK: u16 = 16;
const EOPNOTSUPP: Errno = Errno(95);
const NODEV: Errno = Errno(19);
const NEWLINK: u16 = 16;
const DELLINK: u16 = 17;
const SETLINK: u16 = 19;
const NEWADDR: u16 = 20;
const DELADDR: u16 = 21;
const REQUEST: u16 = 1;
const ACK: u16 = 4;
const MULTI: u16 = 2;
const DUMP: u16 = 0x300;
/// Of a request that makes something: refuse what is there; change what is there; make what isn't.
const EXCL: u16 = 0x200;
const REPLACE: u16 = 0x100;
const CREATE: u16 = 0x400;
/// Of a request that removes: many at once.
const BULK: u16 = 0x200;
/// The last type that route netlink has.
const LAST: u16 = 123;
/// The `owner` of the end of a list whose first part nobody has read: it is in the queue, and has its room, but comes after all
/// that is answered until then. No socket has this number.
const LATER: (u32, u64) = (u32::MAX, 0);

fn u32_at(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
fn u16_at(b: &[u8], at: usize) -> u16 {
    b.get(at..at + 2).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}
/// The attributes after a header, as (type, content). As in Linux, they end where none follows, whatever is left.
fn attrs(mut b: &[u8]) -> Vec<(u16, &[u8])> {
    let mut v = vec![];
    while b.len() >= 4 {
        let n = u16_at(b, 0) as usize;
        let Some(a) = b.get(4..n) else { break };
        v.push((u16_at(b, 2), a));
        b = b.get((n + 3) & !3..).unwrap_or(&[]);
    }
    v
}
/// How long the header is that Linux wants of a request for one thing of this kind and family, after the message's own: of links,
/// addresses, routes, neighbours, rules and queueing. 0: there is no such request, and its length doesn't matter.
fn header(ty: u16, family: u8) -> usize {
    match (ty, family) {
        (16..=19, _) => 16,
        (20 | 21, 2) => 8,
        (24..=26, 2) | (28..=30, _) | (32 | 33, _) => 12,
        (36..=46, _) if ty % 4 != 3 => 20,
        _ => 0,
    }
}

/// `struct sockaddr_nl`.
pub fn nl_addr(port: u32, groups: u32) -> Vec<u8> {
    let mut b = vec![NETLINK as u8, 0, 0, 0];
    b.extend(port.to_le_bytes());
    b.extend(groups.to_le_bytes());
    b
}

fn attr(b: &mut Vec<u8>, ty: u16, v: &[u8]) {
    b.extend((v.len() as u16 + 4).to_le_bytes());
    b.extend(ty.to_le_bytes());
    b.extend_from_slice(v);
    b.resize(b.len().next_multiple_of(4), 0);
}
/// index, name, type, flags, hardware address, broadcast, MTU
type Link = (u32, &'static str, u16, u32, [u8; 6], [u8; 6], u32);
const LO: usize = 0;
/// UP and what follows from it: LOWER_UP and RUNNING.
const UP: u32 = 0x10041;
const LINKS: [Link; 2] =
    [(1, "lo", 772, 0x10049, [0; 6], [0; 6], 65536), (2, "eth0", 1, 0x11043, [0x02, 0, 0x0a, 0, 0x02, 0x0f], [0xff; 6], 1500)];
/// The devices of a network namespace.
fn links(net: u32, up: bool) -> Vec<Link> {
    let mut l = LINKS.to_vec();
    if !up {
        l[LO].3 &= !UP;
    }
    l.truncate(if net == 0 { 2 } else { 1 });
    l
}
fn link(l: &Link) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend(l.2.to_le_bytes());
    b.extend(l.0.to_le_bytes());
    b.extend(l.3.to_le_bytes());
    b.extend([0; 4]);
    attr(&mut b, 3, &[l.1.as_bytes(), &[0]].concat());
    attr(&mut b, 13, &1000u32.to_le_bytes());
    attr(
        &mut b,
        16,
        &[if l.3 & 1 == 0 {
            2
        } else if l.0 == 1 {
            0
        } else {
            6
        }],
    );
    attr(&mut b, 4, &l.6.to_le_bytes());
    attr(&mut b, 1, &l.4);
    attr(&mut b, 2, &l.5);
    attr(&mut b, 6, if l.3 & 1 == 0 { b"noop\0" } else { b"noqueue\0" });
    b
}
fn addr(index: u32, ip: &[u8], bits: u8, label: &[u8], secondary: bool) -> Vec<u8> {
    // Permanent; scope host for loopback.
    let flags = 0x80 | secondary as u8;
    let host = if ip.len() == 4 { ip[0] == 127 } else { index == 1 };
    let mut b = vec![if ip.len() == 4 { 2 } else { 10 }, bits, flags, if host { 254 } else { 0 }];
    b.extend(index.to_le_bytes());
    attr(&mut b, 1, ip);
    if ip.len() == 4 {
        attr(&mut b, 2, ip);
        if index != 1 {
            attr(&mut b, 4, &[ip[0], ip[1], ip[2], 255]);
        }
        attr(&mut b, 3, &[label, &[0]].concat());
    }
    attr(&mut b, 8, &u32::from(flags).to_le_bytes());
    b
}
/// The device that a request about a link names: by its number, or else by a name of either kind.
fn named<'a>(links: &'a [Link], p: &[u8]) -> Result<&'a Link, Errno> {
    let index = u32_at(p, 4) as i32;
    let list = attrs(p.get(16..).unwrap_or(&[]));
    let name = |ty: u16| list.iter().rev().find(|a| a.0 == ty).map(|a| a.1.split(|c| *c == 0).next().unwrap_or(a.1));
    let found = if index > 0 {
        links.iter().find(|l| l.0 == index as u32)
    } else {
        // IFLA_IFNAME, IFLA_ALT_IFNAME
        let name = name(3).or_else(|| name(53)).ok_or(Errno::EINVAL)?;
        links.iter().find(|l| l.1.as_bytes() == name)
    };
    found.ok_or(NODEV)
}
/// Replies to one request body: (type, payload), or an error.
fn answer(links: &[Link], addrs: &[IfAddr], ty: u16, flags: u16, p: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, Errno> {
    let family = p.first().copied().unwrap_or(0);
    let dump = flags & DUMP != 0;
    match ty {
        18 if dump => Ok(links.iter().map(|l| (16, link(l))).collect()),
        18 if p.len() >= 16 => Ok(vec![(16, link(named(links, p)?))]),
        22 if dump => {
            let up = |index: u32| links.iter().any(|l| l.0 == index && l.3 & 1 != 0);
            let mut out: Vec<(u16, Vec<u8>)> = vec![];
            if matches!(family, 0 | 2) {
                // As Linux, also those of a device that is down.
                let shown = addrs.iter().filter(|a| links.iter().any(|l| l.0 == a.index));
                out.extend(shown.map(|a| (20, addr(a.index, &a.ip, a.bits, a.label, a.secondary))));
            }
            if matches!(family, 0 | 10) && up(1) {
                out.push((20, addr(1, &std::net::Ipv6Addr::LOCALHOST.octets(), 128, b"lo", false)));
            }
            Ok(out)
        }
        // Routes, neighbours, rules, queueing: none.
        26 | 30 | 34 | 38 | 42 | 46 if dump => Ok(vec![]),
        16..=LAST if ty % 4 != 2 => Err(Errno::EPERM),
        _ if !dump && p.len() < header(ty, family) => Err(Errno::EINVAL),
        _ => Err(Errno::ENOTSUP),
    }
}

impl K<'_> {
    pub fn nl_bind(&mut self, id: u32, va: u64, len: u64) -> Res {
        if (len as u32) < 12 {
            return Err(Errno::EINVAL);
        }
        let b: [u8; 12] = self.get_n(va)?;
        if u16_at(&b, 0) != NETLINK {
            return Err(Errno::EINVAL);
        }
        let had = self.m.socks.get(id).ok_or(Errno::EBADF)?.nl_port;
        if had == 0 {
            self.nl_name(id, u32_at(&b, 4))?;
        } else if u32_at(&b, 4) != had {
            return Err(Errno::EINVAL);
        }
        // News of devices and addresses. In a machine's first network nothing ever changes.
        self.news_bind(id, u32_at(&b, 8))?;
        Ok(0)
    }
    /// Give a socket its number: the one asked for, or that of the process, or any.
    fn nl_name(&mut self, id: u32, want: u32) -> Result<u32, Errno> {
        let s = self.m.socks.get(id).ok_or(Errno::EBADF)?;
        if s.nl_port != 0 {
            return Ok(s.nl_port);
        }
        let net = s.net;
        let taken = |p: u32| self.m.socks.iter().any(|(_, s)| s.family == NETLINK && s.net == net && s.nl_port == p);
        let port = if want != 0 {
            want
        } else {
            std::iter::once(self.vp(self.pid())).chain(0xffff_0000..).find(|&p| p != 0 && !taken(p)).ok_or(Errno::EADDRINUSE)?
        };
        if taken(port) {
            return Err(Errno::EADDRINUSE);
        }
        self.m.socks.get_mut(id).ok_or(Errno::EBADF)?.nl_port = port;
        Ok(port)
    }
    /// The devices that a socket sees.
    fn nl_links(&self, id: u32) -> Result<Vec<Link>, Errno> {
        let net = self.m.socks.get(id).ok_or(Errno::EBADF)?.net;
        Ok(links(net, self.m.nets.get(net).ok_or(Errno::EINVAL)?.up))
    }
    /// The same by `ioctl` on any socket, which is how Java and older programs ask.
    pub fn if_ioctl(&mut self, id: u32, cmd: u32, arg: u64) -> Res {
        let inet = |a: [u8; 4]| [&[2, 0, 0, 0][..], &a, &[0; 8]].concat();
        let entry = |name: &[u8], v: &[u8]| {
            let mut b = [0u8; 40];
            b[..name.len()].copy_from_slice(name);
            b[16..16 + v.len()].copy_from_slice(v);
            b
        };
        let links = self.nl_links(id)?;
        let net = self.s(id)?.net;
        if cmd == 0x8912 {
            // SIOCGIFCONF: a length and a place for all of them; without a place only the length.
            let (room, to) = (self.get_u32(arg)? as usize, self.get_u64(arg.wrapping_add(8))?);
            let addrs = self.m.nets.get(net).ok_or(Errno::EINVAL)?.ifaddrs(net);
            let shown = addrs.iter().filter(|a| links.iter().any(|l| l.0 == a.index));
            let all: Vec<u8> = shown.flat_map(|a| entry(a.label, &inet(a.ip))).collect();
            let n = if to == 0 { all.len() } else { all.len().min(room / 40 * 40) };
            if to != 0 {
                self.put(to, &all[..n])?;
            }
            self.put_u32(arg, n as u32)?;
            return Ok(0);
        }
        let b = self.get_n::<40>(arg)?;
        if cmd == 0x8910 {
            let index = u32::from_le_bytes([b[16], b[17], b[18], b[19]]);
            let l = links.iter().find(|l| l.0 == index).ok_or(NODEV)?;
            self.put(arg, &entry(l.1.as_bytes(), &index.to_le_bytes())[..20])?;
            return Ok(0);
        }
        // As Linux, the last byte counts as the end.
        let name = b[..NAME].split(|c| *c == 0).next().unwrap_or(&[]);
        // A name with a colon is a label; the device is the part before it.
        let device = name.split(|c| *c == b':').next().unwrap_or(name);
        let may = self.capable_in(self.m.nets.get(net).map_or(0, |n| n.user), cap::NET_ADMIN);
        // SIOCSIFADDR: the address of a device, or one more under a label, in a network of the machine's own.
        if cmd == 0x8916 {
            // Those of the first are tied to the host's connection.
            if net == 0 || !may {
                return Err(Errno::EPERM);
            }
            if u16::from_le_bytes([b[16], b[17]]) != INET {
                return Err(Errno::EINVAL);
            }
            links.iter().find(|l| l.1.as_bytes() == device).ok_or(NODEV)?;
            self.m.nets.get_mut(net).ok_or(Errno::EINVAL)?.set_addr(name, [b[20], b[21], b[22], b[23]])?;
            return Ok(0);
        }
        let l = links.iter().find(|l| l.1.as_bytes() == device).ok_or(NODEV)?;
        // SIOCSIFFLAGS: `ifconfig lo up`, which a new network needs. As NEWLINK does it. Of a label, only that it goes when down.
        if cmd == 0x8914 && l.0 == 1 {
            if !may {
                return Err(Errno::EPERM);
            }
            let n = self.m.nets.get_mut(net).ok_or(Errno::EINVAL)?;
            if name != device {
                if b[16] & 1 == 0 {
                    n.remove_label(name)?;
                } else if !n.addrs.iter().any(|a| a.0.as_ref() == name) {
                    return Err(Errno(99)); // EADDRNOTAVAIL
                }
            } else if net == 0 {
                n.up = b[16] & 1 != 0;
            } else {
                n.set_up(b[16] & 1 != 0);
            }
            return Ok(0);
        }
        let v = match cmd {
            0x8913 => (l.3 as u16).to_le_bytes().to_vec(),
            0x8915 | 0x8919 | 0x891b => {
                let addrs = self.m.nets.get(net).ok_or(Errno::EINVAL)?.ifaddrs(net);
                // Of several with one name, the one that the caller names.
                let named = || addrs.iter().filter(|a| a.label == name);
                let a = named().find(|a| b[16] == 2 && a.ip == b[20..24]).or_else(|| named().next()).ok_or(Errno(99))?;
                let mask = u32::MAX.checked_shl(32 - u32::from(a.bits)).unwrap_or(0);
                inet(match cmd {
                    0x8915 => a.ip,
                    0x8919 if a.index == 1 => [0; 4],
                    0x8919 => (u32::from_be_bytes(a.ip) | !mask).to_be_bytes(),
                    _ => mask.to_be_bytes(),
                })
            }
            0x891d => vec![0; 4],
            0x8921 => l.6.to_le_bytes().to_vec(),
            0x8927 => [&l.2.to_le_bytes()[..], &l.4].concat(),
            0x8933 => l.0.to_le_bytes().to_vec(),
            0x8942 => 1000u32.to_le_bytes().to_vec(),
            // Questions to the driver of a network card: there is none.
            0x8946..=0x8948 => return Err(Errno::ENOTSUP),
            _ => return Err(Errno::EPERM),
        };
        self.put(arg.wrapping_add(16), &v)?;
        Ok(0)
    }
    /// May the caller change the links and addresses of this network?
    pub fn may_change_net(&self, net: u32) -> bool {
        self.m.nets.get(net).is_some_and(|n| self.capable_in(n.user, cap::NET_ADMIN))
    }
    /// The address of a message, as far as it is looked at: only the kernel is there.
    pub fn nl_to(&mut self, va: u64, len: u64) -> Result<Raw, Errno> {
        if !(12..=128).contains(&(len as u32)) {
            return Err(Errno::EINVAL);
        }
        let b: [u8; 12] = self.get_n(va)?;
        match (u16_at(&b, 0), u32_at(&b, 4), u32_at(&b, 8)) {
            (NETLINK, 0, 0) => {
                let mut a = Raw { b: [0; 128], len: b.len() };
                a.b[..b.len()].copy_from_slice(&b);
                Ok(a)
            }
            (NETLINK, 0, _) => Err(Errno::EPERM),
            (NETLINK, ..) => Err(Errno::ECONNREFUSED),
            _ => Err(Errno::EINVAL),
        }
    }
    /// `addressed`: the message names its address.
    pub fn nl_send(&mut self, id: u32, iov: &Iov, addressed: bool) -> Res {
        let len = iov.len();
        if len == 0 {
            return Err(Errno::ENODATA);
        }
        let port = self.nl_name(id, 0)?;
        if len > self.s(id)?.sndbuf() - 32 {
            return Err(Errno::EMSGSIZE);
        }
        let mut b = Vec::with_capacity(len);
        // SAFETY: `n` readable bytes, copied once.
        self.gather(iov, 0, len, |p| p.push_to(&mut b))?;
        if b.len() < len {
            return Err(Errno::EFAULT);
        }
        let mut at = 0;
        while at + 16 <= len {
            let n = u32_at(&b, at) as usize;
            if n < 16 || n > len - at {
                break;
            }
            let msg = &b[at..at + n];
            let (ty, flags, seq) = (u16_at(msg, 4), u16_at(msg, 6), u32_at(msg, 8));
            let put = |o: &mut Vec<u8>, ty: u16, flags: u16, p: &[u8]| {
                // With its padding, which only the echo of a request needs.
                o.extend((p.len().next_multiple_of(4) as u32 + 16).to_le_bytes());
                o.extend(ty.to_le_bytes());
                o.extend(flags.to_le_bytes());
                o.extend(seq.to_le_bytes());
                o.extend(port.to_le_bytes());
                o.extend_from_slice(p);
                o.resize(o.len().next_multiple_of(4), 0);
            };
            // Each a datagram of its own, as Linux sends them. Some programs look for the end of a list only at the start of one.
            let (mut reply, mut end, mut state) = (vec![], vec![], vec![]);
            // The third of each kind asks, the others change. Without even a family nothing is done, nor for what is no request.
            let done = if flags & REQUEST == 0 {
                Ok(flags & ACK != 0)
            } else if ty > LAST {
                Err(EOPNOTSUPP)
            } else if n == 16 && ty >= 16 {
                Ok(flags & ACK != 0)
            } else if ty >= 16 && ty % 4 == 2 {
                let net = self.s(id)?.net;
                let addrs = self.m.nets.get(net).ok_or(Errno::EINVAL)?.ifaddrs(net);
                let many = if flags & DUMP != 0 { MULTI } else { 0 };
                match answer(&self.nl_links(id)?, &addrs, ty, flags, &msg[16..]) {
                    // One list at a time.
                    Ok(_) if many != 0 && self.s(id)?.rq.iter().any(|m| m.owner == LATER) => Err(Errno::EBUSY),
                    Ok(v) => {
                        v.iter().for_each(|(t, p)| put(&mut reply, *t, many, p));
                        if many != 0 {
                            put(&mut end, 3, MULTI, &[0; 4]);
                        }
                        Ok(flags & ACK != 0 && many == 0)
                    }
                    Err(e) => Err(e),
                }
            } else {
                self.nl_do(id, msg, addressed).map(|_| flags & ACK != 0)
            };
            match done {
                Ok(false) => {}
                // Its header comes back with a success, the whole request with an error.
                Ok(true) => put(&mut state, 2, 0x100, &[&[0; 4], &msg[..16]].concat()),
                Err(e) => put(&mut state, 2, 0, &[&(-e.0).to_le_bytes()[..], msg].concat()),
            }
            // A list of nothing is over at once.
            let later = if reply.is_empty() { (0, 0) } else { LATER };
            for (o, owner) in [(reply, (0, 0)), (end, later), (state, (0, 0))].into_iter().filter(|o| !o.0.is_empty()) {
                self.m.weigh();
                let fits = self.m.message_fits(o.len(), self.s(id)?.rq_bytes);
                let s = self.m.socks.get_mut(id).ok_or(Errno::EBADF)?;
                if !fits || s.rq_bytes + o.len() + crate::net::MSG_COST > 1 << 20 {
                    return Err(Errno::ENOBUFS);
                }
                s.rq_bytes += o.len() + crate::net::MSG_COST;
                s.rq.push_back(Msg { data: o, from: Addr::None, files: vec![], cred: (0, 0, 0), way: Default::default(), owner });
                s.rgen += 1;
                self.m.wake(Chan::SockR(id));
            }
            at += (n + 3) & !3;
        }
        Ok(len as u64)
    }
    /// A message of a netlink socket was read, or looked at: a list under way goes on, and its end comes behind all that waits.
    pub fn nl_go_on(&mut self, id: u32) -> Result<(), Errno> {
        let Some(at) = self.s(id)?.rq.iter().position(|m| m.owner == LATER) else { return Ok(()) };
        let s = self.m.socks.get_mut(id).ok_or(Errno::EBADF)?;
        if let Some(mut m) = s.rq.remove(at) {
            m.owner = (0, 0);
            s.rq.push_back(m);
            s.rgen += 1;
            self.m.wake(Chan::SockR(id));
        }
        Ok(())
    }
    fn nl_do(&mut self, id: u32, msg: &[u8], addressed: bool) -> Result<(), Errno> {
        let s = self.m.socks.get(id).ok_or(Errno::EBADF)?;
        let (net, entitled) = (s.net, s.opt(PRIVATE, UNENTITLED).is_none());
        let ty = u16_at(msg, 4);
        // Below 16 are messages about messages, which nobody answers.
        if ty < 16 {
            return Ok(());
        }
        // Linux's `netlink_net_capable`: the sender's rights, and those of who opened the socket, unless the message names an address.
        if (ty - 16) % 4 != 2 && !(self.may_change_net(net) && (addressed || entitled)) {
            return Err(Errno::EPERM);
        }
        let (flags, p) = (u16_at(msg, 6), &msg[16..]);
        let family = p.first().copied().unwrap_or(0);
        if ty % 4 == 1 && flags & BULK != 0 {
            return Err(EOPNOTSUPP);
        }
        if p.len() < header(ty, family) {
            return Err(Errno::EINVAL);
        }
        match ty {
            NEWADDR if family == 2 && p.len() >= 8 => {
                let list = attrs(&p[8..]);
                // IFA_LOCAL has to be there.
                if p[1] > 32 || !list.iter().any(|a| a.0 == 2) {
                    return Err(Errno::EINVAL);
                }
                if !self.nl_links(id)?.iter().any(|l| l.0 == u32_at(p, 4)) {
                    return Err(NODEV);
                }
                let lo = |a: &(u16, &[u8])| matches!(a.0, 1 | 2) && a.1 == [127, 0, 0, 1];
                if p[1] != 8 || u32_at(p, 4) != 1 || !list.iter().all(lo) {
                    return Err(EOPNOTSUPP);
                }
                // The device gets this address when it comes up, asked for or not.
                let n = self.m.nets.get(net).ok_or(Errno::EINVAL)?;
                if n.ifaddrs(net).iter().any(|a| a.ip == [127, 0, 0, 1]) {
                    Err(Errno::EEXIST)
                } else {
                    self.m.nets.get_mut(net).ok_or(Errno::EINVAL)?.add_loopback()
                }
            }
            DELADDR if family == 2 && p.len() >= 8 => {
                let index = u32_at(p, 4);
                if !self.nl_links(id)?.iter().any(|l| l.0 == index) {
                    return Err(NODEV);
                }
                let any = self.m.nets.get(net).ok_or(Errno::EINVAL)?.ifaddrs(net).iter().any(|a| a.index == index);
                Err(if any { EOPNOTSUPP } else { Errno(99) }) // EADDRNOTAVAIL: none to remove
            }
            DELLINK | SETLINK if p.len() >= 16 => {
                named(&self.nl_links(id)?, p)?;
                Err(EOPNOTSUPP)
            }
            NEWLINK if p.len() >= 16 => {
                let links = self.nl_links(id)?;
                let l = match named(&links, p) {
                    Ok(l) => l,
                    // There is no making one.
                    Err(_) => return Err(if flags & CREATE != 0 { EOPNOTSUPP } else { NODEV }),
                };
                if flags & EXCL != 0 {
                    return Err(Errno::EEXIST);
                }
                let (up, change) = (u32_at(p, 8), u32_at(p, 12));
                if flags & REPLACE != 0 || l.0 != 1 || !attrs(&p[16..]).is_empty() || up & !1 != 0 || !matches!(change, 0 | 1 | u32::MAX) {
                    return Err(EOPNOTSUPP);
                }
                // Flags without a change are all of them; neither is nothing to do.
                if up == 0 && change == 0 {
                    return Ok(());
                }
                if let Some(n) = self.m.nets.get_mut(net) {
                    if net == 0 {
                        n.up = up & 1 != 0;
                    } else {
                        n.set_up(up & 1 != 0);
                    }
                }
                Ok(())
            }
            _ => Err(EOPNOTSUPP),
        }
    }
}
