//! From a name to a socket: resolve, check, log, connect, on a thread of its own.
use serde_json::json;
use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::addr::{carried, is_own, own_addresses, plain};
use crate::audit::{object, Audit, Most, No, Sure};
use crate::{Effective, Refused, Target};

/// Turns a name into addresses. The answers are not trusted.
pub trait Resolver: Send + Sync {
    fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>>;
}
/// The host's resolver.
pub struct System;
impl Resolver for System {
    fn lookup(&self, name: &str) -> io::Result<Vec<IpAddr>> {
        // The final dot keeps the host's search domains out.
        Ok((format!("{name}."), 0).to_socket_addrs()?.map(|a| a.ip()).collect())
    }
}

/// How many addresses of one name are tried.
const TRIES: usize = 4;

pub struct Dial {
    pub policy: Effective,
    pub target: Target,
    pub port: u16,
    pub rule: String,
    pub session: String,
    pub timeout: Duration,
    pub most: Most,
}
impl Dial {
    pub fn run(&self, resolver: &dyn Resolver, audit: &Mutex<Audit>) -> Result<(TcpStream, IpAddr), Refused> {
        let end = Instant::now() + self.timeout;
        let all = match &self.target {
            Target::Ip(a) => vec![*a],
            Target::Name(n) if self.policy.pinned(n).is_some() => self.policy.pinned(n).cloned().unwrap_or_default(),
            Target::Name(n) => resolver.lookup(n.as_str()).map_err(|_| Refused::NoSuchHost)?,
        };
        if all.is_empty() {
            return Err(Refused::NoSuchHost);
        }
        // Not being able to tell what is ours counts as not being allowed.
        let own = own_addresses().map_err(|_| Refused::Blocked)?;
        let mut good: Vec<IpAddr> = all.into_iter().filter(|a| self.policy.allows_address(*a, self.port, &with_routed(&own, *a))).collect();
        good.dedup();
        good.truncate(TRIES);
        let mut last = Refused::Blocked;
        for (i, ip) in good.iter().enumerate() {
            let left = end.saturating_duration_since(Instant::now()) / (good.len() - i) as u32;
            if left.is_zero() {
                return Err(Refused::TimedOut);
            }
            let line = object(json!({
                "name": self.target.to_string(), "ip": ip.to_string(), "port": self.port,
                "rule": self.rule, "policy": self.policy.hash(),
            }));
            // On disk before the connection is made, and the log is let go while the disk takes its time: the broker writes to it too.
            let mut a = audit.lock().unwrap_or_else(|e| e.into_inner());
            a.note(Instant::now(), &self.session, "open", line, &[], self.most, Sure::Written).map_err(|e| match e {
                No::Disk => Refused::Audit,
                No::Many => Refused::Many,
            })?;
            // Also when it was only counted: the line it is counted in may be on its way to disk in another thread.
            let pending = a.unsure().then(|| a.to_sync());
            drop(a);
            if let Some(p) = pending {
                let upto = p.as_ref().map_or(0, |p| p.upto);
                let r = p.and_then(|p| p.sync());
                let mut a = audit.lock().unwrap_or_else(|e| e.into_inner());
                if r.is_err() {
                    a.sync_failed();
                    return Err(Refused::Audit);
                }
                a.synced_to(upto);
            }
            let to = SocketAddr::new(*ip, self.port);
            last = match TcpStream::connect_timeout(&to, left) {
                Ok(s) => match s.peer_addr() {
                    Ok(p) if p.ip() == *ip && s.set_nonblocking(true).is_ok() => {
                        let _ = s.set_nodelay(true);
                        return Ok((s, *ip));
                    }
                    _ => Refused::Unreachable,
                },
                Err(e) => match e.kind() {
                    ErrorKind::ConnectionRefused => Refused::Refused,
                    ErrorKind::TimedOut | ErrorKind::WouldBlock => Refused::TimedOut,
                    _ => Refused::Unreachable,
                },
            };
        }
        Err(last)
    }
}

/// `own`, the addresses of the interfaces, and of those that a connection to `ip` may end at the ones that the kernel takes for ours
/// though no interface has them: a route alone makes an address ours, too.
fn with_routed(own: &[IpAddr], ip: IpAddr) -> Vec<IpAddr> {
    let mut all = own.to_vec();
    if snowglob_flake::switch("PK_OWNLISTED").is_err() {
        let ip = plain(ip);
        all.extend([Some(ip), carried(ip).map(IpAddr::from)].into_iter().flatten().filter(|a| is_own(*a)));
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Name, Operator, Policy};
    use std::net::TcpListener;
    use std::sync::Arc;

    #[test]
    fn no_log_no_connection() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.set_nonblocking(true).unwrap();
        let op = Operator::parse(&format!(r#"{{"permit_host":["{}"]}}"#, l.local_addr().unwrap())).unwrap();
        let d = Dial {
            policy: Effective::new(Arc::new(op), Policy::parse("{}").unwrap()).unwrap(),
            target: Target::Ip("127.0.0.1".parse().unwrap()),
            port: l.local_addr().unwrap().port(),
            rule: String::new(),
            session: String::new(),
            timeout: Duration::from_secs(5),
            most: Most::default(),
        };
        assert_eq!(d.run(&System, &Mutex::new(crate::audit::full())).unwrap_err(), Refused::Audit);
        assert!(l.accept().is_err());
        let p = std::env::temp_dir().join(format!("snowglob-net-dial-{}", std::process::id()));
        assert!(d.run(&System, &Mutex::new(Audit::open(&p).unwrap())).is_ok());
        assert!(l.accept().is_ok());
        std::fs::remove_file(p).unwrap();
    }
    #[test]
    fn unresolvable_names() {
        struct None_;
        impl Resolver for None_ {
            fn lookup(&self, _: &str) -> io::Result<Vec<IpAddr>> {
                Ok(vec![])
            }
        }
        let d = Dial {
            policy: Effective::new(Arc::new(Operator::parse("{}").unwrap()), Policy::parse("{}").unwrap()).unwrap(),
            target: Target::Name(Name::parse(b"a.invalid").unwrap()),
            port: 1,
            rule: String::new(),
            session: String::new(),
            timeout: Duration::from_secs(5),
            most: Most::default(),
        };
        assert_eq!(d.run(&None_, &Mutex::new(crate::audit::full())).unwrap_err(), Refused::NoSuchHost);
    }

    /// What listens on this host is not reached by an address that a route alone makes ours: no list
    /// of interfaces has it. Opened by name it is. In a network namespace of its own, as root, and by a thread that is confined as the
    /// broker is, since its filter has to let the kernel be asked. The control is `PK_OWNLISTED`, which goes by the list alone.
    #[test]
    fn an_address_that_is_ours_by_a_route_is_not_dialled() {
        const ROUTED: &str = "SNOWGLOB_TEST_ROUTED";
        if let Ok(all) = std::env::var(ROUTED) {
            return dial_confined(all.split_whitespace().map(|a| a.parse().unwrap()).collect());
        }
        // SAFETY: a plain query.
        if unsafe { libc::geteuid() } != 0 {
            return crate::not_run::not_run("needs root for a network namespace of its own");
        }
        // lo up with 8.7.6.4, a second interface, and the routes. What follows each route: the interface, and the address that it gives
        // to who connects.
        const SETUP: &str = r#"
import os, socket, struct, sys, fcntl
def ask(kind, flags, body):
    n = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0)
    n.send(struct.pack('IHHII', 16 + len(body), kind, 5 | flags, 1, 0) + body)
    return struct.unpack('i', n.recv(4096)[16:20])[0]
def at(t, d):
    return struct.pack('HH', 4 + len(d), t) + d + bytes(-len(d) % 4)
s = socket.socket()
fcntl.ioctl(s, 0x8914, struct.pack('16sh14x', b'lo', 0x49))
fcntl.ioctl(s, 0x8916, struct.pack('16sH2s4s8x', b'lo:0', socket.AF_INET, b'', socket.inet_aton('8.7.6.4')))
if all(ask(16, 0x600, struct.pack('BBHiII', 0, 0, 0, 0, 1, 1) + at(3, b'other\0') + at(18, at(1, k))) for k in [b'dummy', b'bridge', b'veth']):
    sys.exit(77)
def route(net, bits, dev, source=None):
    f = socket.AF_INET6 if ':' in net else socket.AF_INET
    b = struct.pack('BBBBBBBBI', f, bits, 0, 0, 255, 3, 254 if f == socket.AF_INET else 0, 2, 0) + at(1, socket.inet_pton(f, net))
    b += at(4, struct.pack('I', socket.if_nametoindex(dev))) + (at(7, socket.inet_pton(f, source)) if source else b'')
    if e := ask(24, 0x400, b):
        sys.exit(f'{net}: {os.strerror(-e)}')
six = os.path.exists('/proc/net/if_inet6')
route('8.8.4.0', 24, 'lo'); route('8.8.5.0', 24, 'lo', '8.7.6.4'); route('8.8.6.0', 24, 'other')
if six:
    route('2606:4700:1::', 64, 'lo'); route('2606:4700:2::', 64, 'other')
for v in ['ipv4'] + ['ipv6'] * six:
    open(f'/proc/sys/net/{v}/ip_nonlocal_bind', 'w').write(sys.argv[1])
os.environ['SNOWGLOB_TEST_ROUTED'] = '8.8.4.4 8.8.5.4 8.8.6.4' + ' 2606:4700:1::1 2606:4700:2::1' * six
os.execv(sys.argv[2], [sys.argv[2], '--exact', 'dial::tests::an_address_that_is_ours_by_a_route_is_not_dialled', '--nocapture'])
"#;
        let run = |nonlocal: &str, fault: bool| {
            let mut c = std::process::Command::new("unshare");
            c.args(["-rn", "python3", "-I", "-c", SETUP, nonlocal]).arg(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_OWNLISTED", "1");
            }
            let o = c.output().unwrap();
            (o.status.code(), String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr))
        };
        if !std::path::Path::new("/proc/net/if_inet6").exists() {
            crate::not_run::not_run("this kernel has no IPv6, so only routes of IPv4 were tried");
        }
        // With ip_nonlocal_bind every address can be bound, and that it can be says nothing.
        for nonlocal in ["0", "1"] {
            let (code, text) = run(nonlocal, false);
            if code == Some(77) {
                return crate::not_run::not_run("no second interface can be made here (dummy, bridge or veth)");
            }
            assert!(code == Some(0) && text.contains("1 passed"), "ip_nonlocal_bind {nonlocal}: {text}");
            if cfg!(feature = "hostile") {
                let (code, text) = run(nonlocal, true);
                assert!(code == Some(101) && text.contains("was reached"), "the control, ip_nonlocal_bind {nonlocal}: {text}");
            }
        }
    }
    /// Each of these is a public address by its looks and on no interface, and something listens there.
    fn dial_confined(all: Vec<IpAddr>) {
        let own = own_addresses().unwrap();
        let listeners: Vec<_> = all
            .iter()
            .map(|a| {
                assert!(!own.contains(a), "{a} is on an interface");
                let any: IpAddr = if a.is_ipv4() { [0u8; 4].into() } else { [0u16; 8].into() };
                let l = TcpListener::bind((any, 0)).unwrap();
                l.set_nonblocking(true).unwrap();
                (*a, l)
            })
            .collect();
        let dir = std::env::temp_dir().join(format!("snowglob-net-routed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = dir.clone();
        let dialled = std::thread::spawn(move || {
            // No call to accept from here on: the filter ends who makes it.
            crate::sandbox::enter(&state).unwrap();
            let audit = Mutex::new(Audit::open(&state.join("audit")).unwrap());
            let mut reached = vec![];
            for (ip, l) in &listeners {
                let port = l.local_addr().unwrap().port();
                let dial = |target: Target, operator: &str| {
                    struct Says(IpAddr);
                    impl Resolver for Says {
                        fn lookup(&self, _: &str) -> io::Result<Vec<IpAddr>> {
                            Ok(vec![self.0])
                        }
                    }
                    let d = Dial {
                        policy: Effective::new(Arc::new(Operator::parse(operator).unwrap()), Policy::parse("{}").unwrap()).unwrap(),
                        target,
                        port,
                        rule: String::new(),
                        session: String::new(),
                        timeout: Duration::from_secs(5),
                        most: Most::default(),
                    };
                    d.run(&Says(*ip), &audit).map(drop)
                };
                // By its address, by a name, and, for IPv4, in the forms of IPv6 that lead to it.
                let mut ways = vec![Target::Ip(*ip), Target::Name(Name::parse(b"a.example").unwrap())];
                if let IpAddr::V4(a) = ip {
                    ways.push(Target::Ip(a.to_ipv6_mapped().into()));
                }
                for way in ways {
                    let what = format!("{ip} as {way}");
                    let said = dial(way, "{}");
                    if said != Err(Refused::Blocked) {
                        reached.push(format!("{what} was reached: {said:?}"));
                    }
                }
                // The word of the operator for this one service holds.
                let at = SocketAddr::new(*ip, port);
                let said = dial(Target::Ip(*ip), &format!(r#"{{"permit_host":["{at}"]}}"#));
                assert!(said == Ok(()), "{at}, which the operator opened: {said:?}");
            }
            (reached, listeners)
        });
        let (reached, listeners) = dialled.join().unwrap();
        std::fs::remove_dir_all(dir).unwrap();
        assert!(reached.is_empty(), "{reached:#?}");
        // And the listeners say so: each has the one connection that the operator opened.
        for (ip, l) in listeners {
            assert!(l.accept().is_ok() && l.accept().is_err(), "{ip}");
        }
    }
}
