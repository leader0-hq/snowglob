//! What goes along with a message besides its data: descriptors, credentials, and what a datagram's header says of its way.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::codec;
use crate::guest::Reach;
use crate::io::MSG_CMSG_CLOEXEC;
use crate::kern::K;
use crate::net::*;
use crate::netlink::NETLINK;
use crate::sockopt::{ETH, LO};
use crate::state::*;
use snowglob_fs::{cap, Errno};

pub const MSG_CTRUNC: u32 = 8;
/// Descriptors in flight per message, as on Linux.
pub(crate) const SCM_MAX: usize = 253;
const SOL_IP: i32 = 0;
const SOL_IPV6: i32 = 41;

/// A datagram's header, as far as a receiver can ask for it.
#[derive(Clone, Default)]
pub struct Way {
    /// The address it was sent to; None for AF_UNIX.
    pub to: Option<SocketAddr>,
    pub ttl: u8,
    pub tos: u8,
    /// When it came, if the receiver wanted to know then.
    pub time: u64,
    /// Several datagrams of this size in one, for a receiver with UDP_GRO; else 0.
    pub seg: u16,
    /// How many had been dropped before it.
    pub drops: u32,
    /// The device, for a datagram to a group. Others came by the one that their address belongs to.
    pub dev: i32,
}
codec!(struct Way { to, ttl, tos, time, seg, drops, dev });

/// An entry of the error queue: what happened to a datagram, and the beginning of it.
#[derive(Clone)]
pub struct Trouble {
    pub errno: i32,
    /// SO_EE_ORIGIN_LOCAL 1, _ICMP 2.
    pub origin: u8,
    pub ty: u8,
    pub code: u8,
    pub info: u32,
    /// Where the datagram was to go, and where from.
    pub to: SocketAddr,
    pub from: SocketAddr,
    pub tos: u8,
    pub data: Vec<u8>,
}
codec!(struct Trouble { errno, origin, ty, code, info, to, from, tos, data });
impl Trouble {
    pub fn cost(&self) -> usize {
        self.data.len() + MSG_COST
    }
}
/// A datagram that waits for its last part. Where it goes was settled with the first.
#[derive(Clone)]
pub struct Cork {
    pub data: Vec<u8>,
    pub to: SocketAddr,
    pub from: SocketAddr,
    pub way: Way,
    pub seg: usize,
}
codec!(struct Cork { data, to, from, way, seg });

/// What a sendmsg that waits took from its control message when it began. It isn't read again.
#[derive(Clone)]
pub struct Sending {
    /// References that belong to the call.
    pub files: Vec<u32>,
    pub cred: Option<(u32, u32, u32)>,
}
codec!(struct Sending { files, cred });

/// The control messages of one sendmsg.
#[derive(Clone, Default)]
pub struct Ctl {
    /// References that belong to this call.
    pub files: Vec<u32>,
    pub cred: Option<(u32, u32, u32)>,
    /// IP_PKTINFO: the address to send from. None in particular (0.0.0.0) means the one that suits the way, whatever the socket is bound to.
    pub src: Option<IpAddr>,
    /// The device named beside it; 0 is none.
    pub dev: i32,
    pub ttl: Option<u8>,
    pub tos: Option<u8>,
    /// UDP_SEGMENT: datagrams of this size are to be made of the data.
    pub seg: Option<u16>,
}
/// Fills a control buffer as Linux's `put_cmsg` does: what does not fit is cut and said so.
pub struct Cmsgs {
    pub b: Vec<u8>,
    pub room: usize,
    pub cut: bool,
    /// Where the last one ends. The gap behind it is counted but, as on Linux, left as it was.
    pub end: usize,
}
impl Cmsgs {
    pub fn put(&mut self, level: i32, ty: i32, data: &[u8]) {
        let left = self.room.saturating_sub(self.b.len());
        if left < 16 {
            self.cut = true;
            return;
        }
        let len = 16 + data.len();
        self.cut |= len > left;
        let len = len.min(left);
        self.b.extend((len as u64).to_le_bytes());
        self.b.extend(level.to_le_bytes());
        self.b.extend(ty.to_le_bytes());
        self.b.extend_from_slice(&data[..len - 16]);
        self.end = self.b.len();
        let end = self.b.len().next_multiple_of(8).min(self.room);
        self.b.resize(end, 0);
    }
}
/// The number of the interface that has this address: loopback or, in the first network, the machine's own.
fn interface(net: u32, ip: IpAddr) -> u32 {
    if net == 0 && plain(ip) == IpAddr::V4(GUEST_IP) {
        2
    } else {
        1
    }
}

impl K<'_> {
    /// Reads the control messages for a socket. Descriptors are held; the caller gives them back.
    pub fn ctl_read(&mut self, id: u32, c: &[u8]) -> Result<Ctl, Errno> {
        let mut out = Ctl::default();
        let (fam, ty) = self.m.socks.get(id).map(|s| (s.family, s.ty)).ok_or(Errno::EBADF)?;
        let mut fds = Vec::new();
        let mut at = 0;
        while at + 16 <= c.len() {
            let int = |i: usize| i32::from_le_bytes(c[i..i + 4].try_into().unwrap());
            let l = u64::from_le_bytes(c[at..at + 8].try_into().unwrap());
            let (lv, name) = (int(at + 8), int(at + 12));
            if l < 16 || l > (c.len() - at) as u64 {
                return Err(Errno::EINVAL);
            }
            let l = l as usize;
            let d = &c[at + 16..at + l];
            let number = |lo: i32| {
                // The control of a test (PK_SHORTCMSG=1): the length isn't looked at, as before the repair.
                if d.len() == 4 || short_is_read() {
                    Ok(int(at + 16)).and_then(|v| if (lo..=255).contains(&v) { Ok(v as u8) } else { Err(Errno::EINVAL) })
                } else {
                    Err(Errno::EINVAL)
                }
            };
            match (lv, name) {
                (1, 1) if fam == UNIX => fds.extend(d.as_chunks::<4>().0.iter().map(|b| u32::from_le_bytes(*b))),
                (1, 2) if fam == UNIX => {
                    if d.len() != 12 {
                        return Err(Errno::EINVAL);
                    }
                    out.cred = Some(self.claimed(int(at + 16) as u32, int(at + 20) as u32, int(at + 24) as u32)?);
                }
                // On other sockets these two mean nothing and do no harm.
                (1, 1 | 2) => {}
                // SO_MARK: nothing here looks at marks, but not everyone may set one.
                (1, 36) if matches!(fam, INET | INET6) && d.len() == 4 => {
                    if !self.capable(cap::NET_ADMIN) && !self.capable(crate::sockopt::NET_RAW) {
                        return Err(Errno::EPERM);
                    }
                }
                (1, _) => return Err(Errno::EINVAL),
                _ if fam == UNIX || fam == NETLINK || ty != DGRAM => {}
                (17, crate::sockopt::UDP_SEGMENT) => {
                    if d.len() != 2 {
                        return Err(Errno::EINVAL);
                    }
                    out.seg = Some(u16::from_le_bytes([d[0], d[1]]));
                }
                (17, _) => return Err(Errno::EINVAL),
                (SOL_IP, 8) => {
                    if d.len() != 12 {
                        return Err(Errno::EINVAL);
                    }
                    self.src(id, &mut out, int(at + 16), Ipv4Addr::new(d[4], d[5], d[6], d[7]).into())?;
                }
                (SOL_IP, 2) => out.ttl = Some(number(1)?),
                (SOL_IP, 1) => out.tos = Some(if d.len() == 1 { d[0] } else { number(0)? }),
                (SOL_IP, _) => return Err(Errno::EINVAL),
                (SOL_IPV6, 50) => {
                    if d.len() != 20 {
                        return Err(Errno::EINVAL);
                    }
                    self.src(id, &mut out, int(at + 32), Ipv6Addr::from(<[u8; 16]>::try_from(&d[..16]).unwrap()).into())?;
                }
                (SOL_IPV6, 52) if fam == INET6 => out.ttl = if d.len() == 4 && int(at + 16) == -1 { None } else { Some(number(0)?) },
                (SOL_IPV6, 67) if fam == INET6 => out.tos = if d.len() == 4 && int(at + 16) == -1 { None } else { Some(number(0)?) },
                (SOL_IPV6, _) if fam == INET6 => return Err(Errno::EINVAL),
                _ => {}
            }
            at += l.next_multiple_of(8);
        }
        if fds.len() > SCM_MAX {
            return Err(Errno::EINVAL);
        }
        let mut files = Vec::new();
        for f in fds {
            files.push(self.fd_now(f as u64)?);
        }
        if !files.is_empty() {
            // Each descriptor in flight takes room although no process has it open.
            let flying = |s: &Sock| s.anc.iter().map(|a| a.1.len()).chain(s.rq.iter().map(|m| m.files.len())).sum::<usize>();
            self.cpu.icount += self.m.socks.len() as u64 / 2 + files.len() as u64 * 8;
            if self.m.socks.iter().map(|(_, s)| flying(s)).sum::<usize>() > crate::kern::MAX_FILES {
                return Err(Errno(109)); // ETOOMANYREFS
            }
        }
        files.iter().for_each(|&f| self.m.hold_file(f));
        out.files = files;
        Ok(out)
    }
    /// The address of IP_PKTINFO must be one of ours, and so must the interface.
    fn src(&mut self, id: u32, out: &mut Ctl, interface: i32, ip: IpAddr) -> Result<(), Errno> {
        let net = self.s(id)?.net;
        if !(0..=if net == 0 { ETH } else { LO }).contains(&interface) {
            return Err(Errno::ENODEV);
        }
        if !any(ip) && !self.here(net, plain(ip)) {
            return Err(if ip.is_ipv4() { Errno::ENETUNREACH } else { Errno::EINVAL });
        }
        (out.src, out.dev) = (Some(ip), interface);
        Ok(())
    }
    /// SCM_CREDENTIALS: the caller says who it is. Only its own ids, or any with the right to take them on.
    fn claimed(&self, pid: u32, uid: u32, gid: u32) -> Result<(u32, u32, u32), Errno> {
        let (u, g) = (self.ruid(uid)?, self.rgid(gid)?);
        if u == u32::MAX || g == u32::MAX {
            return Err(Errno::EINVAL);
        }
        let p = self.proc();
        let over = self.m.pidns.get(p.ns.pid).map_or(0, |n| n.user);
        let ok = (pid == self.vp(p.pid) || self.capable_in(over, cap::SYS_ADMIN))
            && ([self.creds().ruid(), self.creds().cred().uid, self.creds().suid()].contains(&u) || self.capable(cap::SETUID))
            && ([self.creds().rgid(), self.creds().cred().gid, self.creds().sgid()].contains(&g) || self.capable(cap::SETGID));
        if !ok {
            return Err(Errno::EPERM);
        }
        let real = self.rp(pid)?;
        if self.m.procs.get(real).is_none() {
            return Err(Errno::ESRCH);
        }
        Ok((real, u, g))
    }
    /// What this socket asked to be told about a datagram.
    pub fn tell_way(&self, s: &Sock, w: &Way, c: &mut Cmsgs) {
        if let Some((n, b)) = s.stamp(w) {
            c.put(1, n, &b);
        }
        if w.drops > 0 && s.flag(1, 40) {
            c.put(1, 40, &w.drops.to_le_bytes());
        }
        if w.seg > 0 {
            c.put(17, crate::sockopt::UDP_GRO, &(w.seg as i32).to_le_bytes());
        }
        self.tell_header(s, w, c);
    }
    pub fn tell_header(&self, s: &Sock, w: &Way, c: &mut Cmsgs) {
        let Some(to) = w.to else { return };
        let int = |v: u32| (v as i32).to_le_bytes();
        let (ip, port, nr) = (plain(to.ip()), to.port(), if w.dev != 0 { w.dev as u32 } else { interface(s.net, to.ip()) });
        if s.family == INET6 && s.flag(SOL_IPV6, 49) {
            let six = match ip {
                IpAddr::V4(a) => a.to_ipv6_mapped(),
                IpAddr::V6(a) => a,
            };
            c.put(SOL_IPV6, 50, &[&six.octets()[..], &int(nr)].concat());
        }
        match ip {
            IpAddr::V4(a) => {
                if s.flag(SOL_IP, 8) {
                    c.put(SOL_IP, 8, &[&int(nr)[..], &a.octets(), &a.octets()].concat());
                }
                if s.flag(SOL_IP, 12) {
                    c.put(SOL_IP, 2, &int(w.ttl as u32));
                }
                if s.flag(SOL_IP, 13) {
                    c.put(SOL_IP, 1, &[w.tos]);
                }
                if s.flag(SOL_IP, 20) {
                    c.put(SOL_IP, 20, &Self::addr_bytes(&Addr::Inet((a, port).into()), INET));
                }
            }
            IpAddr::V6(a) => {
                if s.flag(SOL_IPV6, 51) {
                    c.put(SOL_IPV6, 52, &int(w.ttl as u32));
                }
                if s.flag(SOL_IPV6, 66) {
                    c.put(SOL_IPV6, 67, &int(w.tos as u32));
                }
                if s.flag(SOL_IPV6, 74) {
                    c.put(SOL_IPV6, 74, &Self::addr_bytes(&Addr::Inet((a, port).into()), INET6));
                }
            }
        }
    }
    /// The header of what this socket sends.
    pub fn way(&self, s: &Sock, to: SocketAddr, ctl: &Ctl) -> Way {
        let set = |l, n| s.opt(l, n).filter(|v| *v >= 0).map(|v| v as u8);
        let (ttl, tos) = if v4(to.ip()).is_some() { (set(SOL_IP, 2), set(SOL_IP, 1)) } else { (set(SOL_IPV6, 16), set(SOL_IPV6, 67)) };
        Way { to: Some(to), ttl: ctl.ttl.or(ttl).unwrap_or(64), tos: ctl.tos.or(tos).unwrap_or(0), ..Way::default() }
    }
    /// recvmsg with MSG_ERRQUEUE: the oldest entry. Gives the datagram's data, where it was to go, and the control messages.
    pub fn next_error(&mut self, id: u32, room: usize) -> Result<(Trouble, Cmsgs), Errno> {
        let s = self.m.socks.get_mut(id).ok_or(Errno::EBADF)?;
        let t = s.errs.pop_front().ok_or(Errno::EAGAIN)?;
        // The error that the next call would report is that of the next entry.
        s.err = s.errs.front().filter(|t| t.origin == 2).map_or(0, |t| t.errno);
        let mut c = Cmsgs { b: Vec::new(), room, cut: false, end: 0 };
        let s = self.m.socks.get(id).ok_or(Errno::EBADF)?;
        if t.origin == 2 {
            self.tell_header(s, &Way { to: Some(t.from), ttl: 64, tos: t.tos | 0xc0, ..Way::default() }, &mut c);
        }
        let four = s.family == INET;
        let mut b = Vec::new();
        b.extend(t.errno.to_le_bytes());
        b.extend([t.origin, t.ty, t.code, 0]);
        b.extend(t.info.to_le_bytes());
        b.extend(0u32.to_le_bytes());
        // Who said so: the machine the datagram was for, or nobody.
        let who = Self::addr_bytes(&Addr::Inet((t.to.ip(), 0).into()), s.family);
        b.extend(if t.origin == 2 { who } else { vec![0; who.len()] });
        if four {
            c.put(SOL_IP, 11, &b)
        } else {
            c.put(SOL_IPV6, 25, &b)
        }
        Ok((t, c))
    }
    /// Writes the control messages to `va` one after the other, as Linux's `put_cmsg` and `scm_detach_fds`, and says how long
    /// they are. One that can't be written whole is left out, and the next goes in its place; the message is received all the
    /// same. SCM_RIGHTS, the last, gets the numbers of `given` one by one: a descriptor whose number can't be written is closed
    /// again, and the header says how many were written.
    pub fn put_cmsgs(&mut self, va: u64, c: &mut Cmsgs, given: &[(usize, u32)]) -> Result<usize, Errno> {
        let rights = given.first().map(|g| g.0 - 16);
        let (mut at, mut cur) = (0, 0);
        while at + 16 <= rights.unwrap_or(c.end) {
            let len = u64::from_le_bytes(c.b[at..at + 8].try_into().unwrap_or_default()) as usize;
            if self.put_partial(va.wrapping_add(cur as u64), &c.b[at..at + len]).ok() == Some(len) {
                cur += len.next_multiple_of(8).min(c.room - cur);
            }
            at = (at + len).next_multiple_of(8).min(c.room);
        }
        if rights.is_none() {
            return Ok(cur);
        }
        let mut kept = 0;
        for &(_, fd) in given {
            if self.put(va.wrapping_add((cur + 16 + 4 * kept) as u64), &fd.to_le_bytes()).is_err() {
                break;
            }
            kept += 1;
        }
        for &(_, fd) in &given[kept..] {
            let _ = self.sys_close(fd.into());
            c.cut = true;
        }
        if kept > 0 {
            let len = 16 + 4 * kept;
            let mut h = (len as u64).to_le_bytes().to_vec();
            h.extend(1i32.to_le_bytes());
            h.extend(1i32.to_le_bytes());
            if self.put(va.wrapping_add(cur as u64), &h).is_ok() {
                cur += len.next_multiple_of(8).min(c.room - cur);
            }
        }
        Ok(cur)
    }
    /// Hands the descriptors of a message to the caller: as many as fit, the others are closed. Says where in `c` the number of
    /// each one given goes, and the number.
    pub fn take_files(&mut self, files: Vec<u32>, flags: u64, c: &mut Cmsgs) -> Vec<(usize, u32)> {
        if files.is_empty() {
            return vec![];
        }
        let n = (c.room.saturating_sub(c.b.len() + 16) / 4).min(files.len());
        c.cut |= n < files.len();
        let mut nums = Vec::new();
        for (i, &f) in files.iter().enumerate() {
            if i < n && nums.len() == i * 4 {
                match self.install(f, 0, flags & MSG_CMSG_CLOEXEC != 0) {
                    Ok(x) => nums.extend((x as u32).to_le_bytes()),
                    Err(_) => c.cut = true,
                }
            } else {
                self.m.drop_file(f);
            }
        }
        let at = c.b.len() + 16;
        if !nums.is_empty() {
            c.put(1, 1, &nums);
        }
        nums.as_chunks::<4>().0.iter().enumerate().map(|(i, n)| (at + i * 4, u32::from_le_bytes([n[0], n[1], n[2], n[3]]))).collect()
    }
}

/// PK_SHORTCMSG=1: a number is read from a control message whatever its length (K1 of the first outside review).
fn short_is_read() -> bool {
    static SHORT: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *SHORT.get_or_init(|| snowglob_flurry::mem::switch("PK_SHORTCMSG").is_ok())
}
