//! Addresses of the interfaces of this host.
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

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
