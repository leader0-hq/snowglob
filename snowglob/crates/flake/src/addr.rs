//! Which addresses are this host's: those of its interfaces, and what the kernel says of one.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::os::fd::AsRawFd;

/// Addresses of all interfaces of this host at this moment.
pub fn own_addresses() -> io::Result<Vec<IpAddr>> {
    let mut v = Vec::new();
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: the list is only read between getifaddrs and freeifaddrs, and each address is read as
    // the type its family says.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut p = head;
        while let Some(i) = p.as_ref() {
            p = i.ifa_next;
            match i.ifa_addr.as_ref().map(|a| a.sa_family as i32) {
                Some(libc::AF_INET) => {
                    let a = i.ifa_addr.cast::<libc::sockaddr_in>().read_unaligned();
                    v.push(Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into());
                }
                Some(libc::AF_INET6) => {
                    let a = i.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned();
                    v.push(Ipv6Addr::from(a.sin6_addr.s6_addr).into());
                }
                _ => {}
            }
        }
        libc::freeifaddrs(head);
    }
    Ok(v)
}

/// Whether the kernel takes `ip` for one of this host, public or not: what listens here may take a connection from here for a trusted
/// one. No list of interfaces has an address that is ours by a route alone. Nothing is sent. Ask
/// [`own_addresses`] as well: where `ip_nonlocal_bind` is set, a second address of an interface may be missed here. A public address
/// that a router in front translates to this host is not found out.
pub fn is_own(ip: IpAddr) -> bool {
    // From the documentation, and nobody's.
    let nobody: IpAddr =
        if ip.is_ipv4() { Ipv4Addr::new(192, 0, 2, 1).into() } else { Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).into() };
    match UdpSocket::bind((ip, 0)) {
        // A socket is bound only to an address of ours, unless `ip_nonlocal_bind` is set, where any will do.
        Ok(_) => UdpSocket::bind((nobody, 0)).is_err() || leads_here(ip),
        // IPv6 looks only at the interfaces when it binds.
        Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => ip.is_ipv6() && leads_here(ip),
        // No such protocol here. Anything else is no answer, and so a refusal.
        Err(e) => e.raw_os_error() != Some(libc::EAFNOSUPPORT),
    }
}

/// Whether the way to `ip` ends on this host, by a datagram socket that is connected and sends nothing. Either its own address is
/// `ip`, which only one of ours can be, or the way has the packet size of the loopback device, 65536, that Linux gives each address of
/// ours whatever the interface its route names. None that leads elsewhere has it: the most a packet holds is 65535, which Linux says
/// for loopback with IPv4. Where the loopback device was set to less, only the first sign is left.
fn leads_here(ip: IpAddr) -> bool {
    let any: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let Ok(s) = UdpSocket::bind((any, 0)) else { return true };
    if s.connect((ip, 9)).is_err() {
        // There is no way there, for a connection neither.
        return false;
    }
    let (level, name, least) =
        if ip.is_ipv4() { (libc::IPPROTO_IP, libc::IP_MTU, 65535) } else { (libc::IPPROTO_IPV6, libc::IPV6_MTU, 65536) };
    let (mut size, mut len) = (0 as libc::c_int, size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: `size` is valid for the `len` bytes that the kernel may write, and the socket is open.
    let r = unsafe { libc::getsockopt(s.as_raw_fd(), level, name, (&raw mut size).cast(), &mut len) };
    r != 0 || size >= least || s.local_addr().map_or(true, |a| a.ip() == ip)
}
