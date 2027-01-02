//! Which socket a port belongs to: who may bind it, who gets what arrives there, and which address answers.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::kern::Machine;
use crate::net::{any, plain, v4, GUEST_IP, INET, STREAM, UNIX};
use crate::sockopt::{ETH, LO};
use crate::state::*;

/// `Sock::fixed`: what the program chose itself with bind; the rest is forgotten when a socket is disconnected.
pub const FIXED_IP: u8 = 1;
pub const FIXED_PORT: u8 = 2;
const REUSEADDR: i32 = 2;
const REUSEPORT: i32 = 15;

impl Sock {
    pub fn flag(&self, level: i32, name: i32) -> bool {
        self.opt(level, name).is_some_and(|v| v != 0)
    }
    /// An IPv6 socket that is not for IPv4.
    pub fn v6only(&self) -> bool {
        self.family != INET && self.flag(41, 26)
    }
    /// May the port be shared with `o` because both said so and belong to the same user? `uid` is the machine's own number of the user, not what a
    /// user namespace makes of it, so two users who are both root in namespaces of their own stay two. As on Linux.
    fn shares(&self, o: &Sock) -> bool {
        !apart(self.net, o.net) && self.flag(1, REUSEPORT) && o.flag(1, REUSEPORT) && (self.uid == o.uid || any_user())
    }
}
/// PK_ANYUSER=1, the control of the tests: a port is shared with whoever asks.
fn any_user() -> bool {
    static BAD: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *BAD.get_or_init(|| snowglob_flurry::mem::switch("PK_ANYUSER").is_ok())
}
/// PK_ANYNET=1, the other control: all networks are one.
pub fn apart(a: u32, b: u32) -> bool {
    static BAD: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    a != b && !*BAD.get_or_init(|| snowglob_flurry::mem::switch("PK_ANYNET").is_ok())
}
/// Do two bound addresses have a destination in common?
fn overlap(a: IpAddr, a_only: bool, b: IpAddr, b_only: bool) -> bool {
    let (a, b) = (plain(a), plain(b));
    match (a, b) {
        (IpAddr::V4(x), IpAddr::V4(y)) => x == y || x.is_unspecified() || y.is_unspecified(),
        (IpAddr::V6(x), IpAddr::V6(y)) => x == y || x.is_unspecified() || y.is_unspecified(),
        (IpAddr::V6(x), _) => x.is_unspecified() && !a_only,
        (_, IpAddr::V6(y)) => y.is_unspecified() && !b_only,
    }
}
/// Spreads connections among the sockets of a group. The same partner always gets the same one.
fn hash(a: SocketAddr, b: SocketAddr) -> u64 {
    let word = |a: SocketAddr| match plain(a.ip()) {
        IpAddr::V4(i) => u32::from(i) as u64,
        IpAddr::V6(i) => i.octets().as_chunks::<8>().0.iter().fold(0, |h: u64, c| h.rotate_left(7) ^ u64::from_le_bytes(*c)),
    };
    let mut h = 0u64;
    for v in [word(a), a.port() as u64, word(b), b.port() as u64] {
        h = (h ^ v).wrapping_add(0x9e37_79b9_7f4a_7c15);
        h = (h ^ h >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h = (h ^ h >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        h ^= h >> 31;
    }
    h
}
/// The address that a packet to `to` leaves from, if the socket has none of its own.
pub fn source(to: IpAddr) -> IpAddr {
    match to {
        IpAddr::V6(i) if i.to_ipv4_mapped().is_none() => Ipv6Addr::LOCALHOST.into(),
        _ => {
            let near = v4(to).is_some_and(|i| i.is_loopback());
            let ip = if near { Ipv4Addr::LOCALHOST } else { GUEST_IP };
            if to.is_ipv6() {
                ip.to_ipv6_mapped().into()
            } else {
                ip.into()
            }
        }
    }
}

impl Machine {
    /// May socket `id` have the address `a`? Asked by bind, and by listen again: two that only said SO_REUSEADDR can be bound together, but not both listen.
    pub fn port_taken(&self, id: u32, a: SocketAddr) -> bool {
        let Some(me) = self.socks.get(id) else { return true };
        self.socks.iter().any(|(i, s)| {
            let Addr::Inet(b) = s.local else { return false };
            if i == id
                || apart(s.net, me.net)
                || s.family == UNIX
                || s.bound == 0
                || s.ty != me.ty
                || b.port() != a.port()
                || !overlap(a.ip(), me.v6only(), b.ip(), s.v6only())
            {
                return false;
            }
            let reuse = me.flag(1, REUSEADDR) && s.flag(1, REUSEADDR) && !(s.ty == STREAM && s.listening);
            !reuse && !me.shares(s)
        })
    }
    /// Who gets what `from` sends to `to`: the socket that names most of it, the address before the partner before the family; of a group with SO_REUSEPORT
    /// the one the sender's address picks; of several with SO_REUSEADDR the last one bound.
    /// `dev`: the device it comes in by; a socket bound to the other one does not hear of it.
    pub fn lookup(&self, net: u32, dev: i32, ty: u8, from: SocketAddr, to: SocketAddr) -> Option<u32> {
        let (src, dst) = (plain(from.ip()), plain(to.ip()));
        let score = |s: &Sock| {
            let Addr::Inet(a) = s.local else { return None };
            // The port first: it rules out nearly all.
            if a.port() != to.port()
                || s.family == UNIX
                || apart(s.net, net)
                || s.dev() == LO + ETH - dev
                || s.ty != ty
                || ty == STREAM && !s.listening
            {
                return None;
            }
            // An IPv6 packet needs an IPv6 socket, an IPv4 packet one that takes both.
            if s.family == INET && dst.is_ipv6() || s.v6only() && dst.is_ipv4() {
                return None;
            }
            let own = plain(a.ip());
            if own != dst && !any(own) {
                return None;
            }
            let partner = match s.remote {
                Addr::Inet(r) if ty != STREAM => {
                    if plain(r.ip()) != src || r.port() != from.port() && r.port() != 0 {
                        return None;
                    }
                    true
                }
                _ => false,
            };
            Some((!any(own) as u32) << 4 | (partner as u32) << 3 | (s.family == INET) as u32)
        };
        let mut best: Option<(u32, u32, &Sock)> = None;
        for (i, s) in self.socks.iter() {
            let Some(n) = score(s) else { continue };
            if best.is_none_or(|b| (n, s.bound) > (b.0, b.2.bound)) {
                best = Some((n, i, s));
            }
        }
        let (n, i, first) = best?;
        if !first.flag(1, REUSEPORT) || n & 8 != 0 {
            return Some(i);
        }
        let group = || self.socks.iter().filter(|(j, s)| *j == i || score(s) == Some(n) && s.shares(first)).map(|(j, _)| j);
        let at = ((hash(from, to) >> 32) * group().count() as u64) >> 32;
        group().nth(at as usize).or(Some(i))
    }
}
