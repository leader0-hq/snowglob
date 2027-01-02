//! HTTP with the network policy applied: every hop is checked, redirects are followed by hand and
//! never carry credentials to another origin.
use crate::error::{Error, Result};
use crate::reference::clip;
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::time::{Duration, Instant};
use ureq::http::{header, Uri};
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::unversioned::resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver};
use ureq::unversioned::transport::{DefaultConnector, NextTimeout};
use ureq::{Agent, Proxy, ProxyProtocol};

pub(crate) type Response = ureq::http::Response<ureq::Body>;

const MAX_REDIRECTS: usize = 5;
/// Registries that are used behind a proxy without a name service of one's own, see [`NetPolicy::proxy_guards`].
const KNOWN: &[&str] = &[
    "docker.io",
    "ghcr.io",
    "quay.io",
    "gcr.io",
    "mirror.gcr.io",
    "registry.k8s.io",
    "public.ecr.aws",
    "mcr.microsoft.com",
    "registry.gitlab.com",
];

/// Which network endpoints a pull may talk to.
#[derive(Clone, Debug, Default)]
pub struct NetPolicy {
    /// If set, only these registries (`docker.io`, `ghcr.io`, `host:port`, ...) may be used as the first registry. A token or
    /// blob-storage host is not allowed merely because a registry named it: each destination is judged separately.
    pub registries: Option<Vec<String>>,
    /// Permit loopback, private, link-local and other non-public addresses, and those of this host, wherever the pull goes.
    pub allow_private: bool,
    /// The hosts (`host[:port]`, as images name them) that may be at such an address: those the operator listed. Not the places they
    /// send a pull to, their blobs or their token servers, unless those are listed too: they are judged as any other.
    pub private_origins: Vec<String>,
    /// The operator's HTTPS proxy refuses such addresses by itself. Without that, a name that only the proxy can look up is
    /// refused, unless it is a well-known registry, or the registry that the pull starts at and the operator named: the mirror, or one
    /// on the list above. Where another registry sends a pull, its blobs and its token server, those two are judged as any other.
    pub proxy_guards: bool,
    /// Talk plain HTTP to the registry. Credentials are then sent in clear text.
    pub plain_http: bool,
    /// Host (and port) that serves copies of Docker Hub's images, asked instead of Docker Hub. It
    /// decides which image a tag means, so it is trusted as Docker Hub is. Pulls with credentials
    /// do not go there.
    pub docker_mirror: Option<String>,
    /// The certificates that TLS trusts, each in DER. `None`: those this process reads ([`operator_roots`]). An image helper
    /// starts with no environment and may read no file of the host, so the server gives it its own (`remote::Job`).
    pub roots: Option<std::sync::Arc<Vec<Vec<u8>>>>,
    /// The proxy for HTTPS and what goes around it. `None`: as this process' environment says ([`operator_proxy`]). An image helper
    /// has none, so the server gives it its own, as with `roots`.
    pub proxy: Option<ProxySettings>,
}

/// A proxy as the environment of the server names it, a login included.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ProxySettings {
    /// `http[s]://[user:password@]host[:port]`; without it everything is reached directly.
    pub url: Option<String>,
    /// The hosts that are reached without it, as in `NO_PROXY`.
    pub except: Option<String>,
}
impl std::fmt::Debug for ProxySettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxySettings").field("url", &self.url.as_ref().map(|_| "***")).field("except", &self.except).finish()
    }
}
impl ProxySettings {
    fn proxy(&self) -> Option<Proxy> {
        let p = connects(self.url.as_deref()?)?;
        let mut b = Proxy::builder(p.protocol()).host(p.host()).port(p.port());
        if let Some(u) = p.username() {
            b = b.username(u);
        }
        if let Some(w) = p.password() {
            b = b.password(w);
        }
        self.except.iter().flat_map(|e| e.split(',')).fold(b, |b, e| b.no_proxy(e)).build().ok()
    }
}
/// A proxy that is asked by CONNECT. Those of SOCKS are not supported, and no proxy.
fn connects(url: &str) -> Option<Proxy> {
    Proxy::new(url).ok().filter(|p| matches!(p.protocol(), ProxyProtocol::Http | ProxyProtocol::Https))
}

/// What the environment of this process says of a proxy: the first of these variables that names one.
pub fn operator_proxy() -> ProxySettings {
    use std::env;
    let all = [
        env::var("ALL_PROXY"),
        env::var("all_proxy"),
        env::var("HTTPS_PROXY"),
        env::var("https_proxy"),
        env::var("HTTP_PROXY"),
        env::var("http_proxy"),
    ];
    ProxySettings {
        url: all.into_iter().flatten().find(|u| connects(u).is_some()),
        except: env::var("NO_PROXY").or_else(|_| env::var("no_proxy")).ok(),
    }
}

/// The certificates that the operator trusts: SSL_CERT_FILE and SSL_CERT_DIR if set, else the system's store, read once for
/// the whole process. A server reads them before its walls go up; empty if none could be read.
pub fn operator_roots() -> std::sync::Arc<Vec<Vec<u8>>> {
    static ROOTS: std::sync::OnceLock<std::sync::Arc<Vec<Vec<u8>>>> = std::sync::OnceLock::new();
    ROOTS
        .get_or_init(|| std::sync::Arc::new(rustls_native_certs::load_native_certs().certs.iter().map(|c| c.as_ref().to_vec()).collect()))
        .clone()
}

pub(crate) struct Http {
    direct: Agent,
    proxied: Option<(Agent, Proxy)>,
    allow_private: bool,
    origins: Vec<(String, u16)>,
    /// The registry this pull starts at, if the operator named it: its name need not be looked up here.
    first: Option<(String, u16)>,
    proxy_guards: bool,
    plain_http: bool,
    own: Option<Vec<IpAddr>>,
    pub deadline: Option<Instant>,
}

/// Resolver that drops non-public addresses, so the address checked is the address connected to.
#[derive(Debug)]
struct Guard {
    inner: DefaultResolver,
    allow_private: bool,
    /// The hosts and ports that may be private.
    origins: Vec<(String, u16)>,
    own: Option<Vec<IpAddr>>,
}
/// The host and port of a registry as images name it (`host[:port]`), for `scheme`.
fn origin_of(registry: &str, plain_http: bool) -> Option<(String, u16)> {
    let u = parse(&format!("{}://{registry}/", if plain_http { "http" } else { "https" })).ok()?;
    let (_, host, port) = origin(&u);
    Some((host, port))
}
/// Whether `u` goes to one of those hosts and ports.
fn is_origin(o: &[(String, u16)], u: &Uri) -> bool {
    let (_, host, port) = origin(u);
    o.iter().any(|(h, p)| (h, *p) == (&host, port))
}

fn canonical_host(host: &str) -> String {
    let host = host.to_ascii_lowercase();
    match host.as_str() {
        "index.docker.io" | "registry-1.docker.io" | "registry.hub.docker.com" => "docker.io".into(),
        _ => host,
    }
}

fn is_known(uri: &Uri) -> bool {
    let (_, host, port) = origin(uri);
    port == 443 && KNOWN.contains(&canonical_host(&host).as_str())
}

impl Resolver for Guard {
    fn resolve(
        &self,
        uri: &Uri,
        config: &ureq::config::Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let all = self.inner.resolve(uri, config, timeout)?;
        let mut ok = self.empty();
        let here = self.allow_private || is_origin(&self.origins, uri);
        for a in all.iter() {
            if here || may_reach(a.ip(), self.own.as_deref()) {
                ok.push(*a);
            }
        }
        if ok.is_empty() {
            return Err(ureq::Error::Io(std::io::Error::new(std::io::ErrorKind::PermissionDenied, PrivateAddress)));
        }
        Ok(ok)
    }
}

#[derive(Debug)]
struct PrivateAddress;
impl std::fmt::Display for PrivateAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("host resolves to a private address or to this host")
    }
}
impl std::error::Error for PrivateAddress {}

fn roots(policy: &NetPolicy) -> RootCerts {
    let found = policy.roots.clone().unwrap_or_else(operator_roots);
    if found.is_empty() {
        return RootCerts::WebPki;
    }
    let v: Vec<_> = found.iter().map(|c| Certificate::from_der(c).to_owned()).collect();
    RootCerts::from(v)
}

impl Http {
    /// `registry`: the host that the pull starts at. `own`: this host's addresses, if they can't be listed any more.
    pub fn new(policy: &NetPolicy, timeout: Option<Duration>, own: Option<Vec<IpAddr>>, registry: &str) -> Http {
        let tls = TlsConfig::builder().root_certs(roots(policy)).build();
        let origins: Vec<_> = policy.private_origins.iter().filter_map(|r| origin_of(r, policy.plain_http)).collect();
        let mut named = policy.registries.iter().flatten().chain(policy.docker_mirror.iter());
        let first = named.any(|n| n.eq_ignore_ascii_case(registry)).then(|| origin_of(registry, policy.plain_http)).flatten();
        let agent = |proxy: Option<Proxy>, guard: bool| {
            let cfg = Agent::config_builder()
                .proxy(proxy)
                .tls_config(tls.clone())
                .max_redirects(0)
                .max_redirects_will_error(false)
                .http_status_as_error(false)
                .timeout_connect(Some(Duration::from_secs(20)))
                .timeout_recv_response(Some(Duration::from_secs(60)))
                .timeout_per_read(Some(Duration::from_secs(60)))
                .user_agent("snowglob-oci/0.1")
                .build();
            let inner = DefaultResolver::default();
            let (allow_private, origins) = (policy.allow_private || !guard, origins.clone());
            Agent::with_parts(cfg, DefaultConnector::default(), Guard { inner, allow_private, origins, own: own.clone() })
        };
        Http {
            direct: agent(None, true),
            // The unguarded resolver here only ever looks up the operator's own proxy.
            proxied: policy.proxy.clone().unwrap_or_else(operator_proxy).proxy().map(|p| (agent(Some(p.clone()), false), p)),
            allow_private: policy.allow_private,
            origins,
            first,
            proxy_guards: policy.proxy_guards,
            plain_http: policy.plain_http,
            own,
            deadline: timeout.map(|t| Instant::now() + t),
        }
    }

    /// GET `url`, following redirects. The caller interprets the status. Also says whether a redirect left the origin
    /// (scheme, host, port) of `url`: then the answer is not that origin's word.
    pub fn get(&self, url: &str, accept: &[&str], auth: Option<&str>) -> Result<(Response, bool)> {
        let mut uri = parse(url)?;
        let (mut auth, mut left) = (auth, false);
        for _ in 0..=MAX_REDIRECTS {
            let agent = self.agent_for(&uri)?;
            let mut req = agent.get(uri.clone());
            if !accept.is_empty() {
                req = req.header(header::ACCEPT, accept.join(", "));
            }
            if let Some(a) = auth {
                req = req.header(header::AUTHORIZATION, a);
            }
            let time = self.remaining()?;
            let resp = req.config().timeout_global(time).build().call().map_err(|e| transport(&uri, e))?;
            if !matches!(resp.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
                return Ok((resp, left));
            }
            let loc = resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok());
            let next = join(&uri, loc.ok_or_else(|| Error::Protocol("redirect without location".into()))?)?;
            if uri.scheme_str() == Some("https") && next.scheme_str() != Some("https") {
                return Err(Error::Policy(format!("redirect from https to {}", show(&next))));
            }
            recycle(resp);
            if origin(&uri) != origin(&next) {
                (auth, left) = (None, true);
            }
            uri = next;
        }
        Err(Error::Protocol("too many redirects".into()))
    }

    pub fn remaining(&self) -> Result<Option<Duration>> {
        match self.deadline {
            None => Ok(None),
            Some(d) => match d.checked_duration_since(Instant::now()) {
                Some(l) if !l.is_zero() => Ok(Some(l)),
                _ => Err(Error::Transport("pull timed out".into())),
            },
        }
    }

    fn agent_for(&self, uri: &Uri) -> Result<&Agent> {
        let https = match uri.scheme_str() {
            Some("https") => true,
            Some("http") if self.plain_http => false,
            _ => return Err(Error::Policy(format!("plain HTTP to {}", show(uri)))),
        };
        // Only HTTPS is proxied (by CONNECT): plain HTTP is for explicitly configured local registries.
        let Some((agent, _)) = self.proxied.as_ref().filter(|(_, p)| https && !p.is_no_proxy(uri)) else {
            return Ok(&self.direct);
        };
        if !self.allow_private && !is_origin(&self.origins, uri) {
            let unseen = self.proxy_guards
                || snowglob_flake::switch("PK_PROXYTRUST").is_ok()
                || is_known(uri)
                || is_origin(self.first.as_slice(), uri);
            let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
            check_for_proxy(host, unseen, self.own.as_deref())?;
        }
        Ok(agent)
    }
}

/// The proxy looks the name up itself and has the last word (it may get another answer than we do); refuse what we can see.
/// No answer is normal behind a proxy, but then nobody has checked the name: `unseen` says whether that will do.
fn check_for_proxy(host: &str, unseen: bool, own: Option<&[IpAddr]>) -> Result<()> {
    let unknown = || {
        Error::Policy(format!(
            "{host} cannot be looked up here, only by the proxy, so nobody checks that it is no private address. \
             SNOWGLOB_PROXY_GUARDS=1 says that the proxy refuses those itself"
        ))
    };
    match (host, 443u16).to_socket_addrs() {
        Ok(a) => {
            let all: Vec<_> = a.collect();
            if all.iter().any(|a| !may_reach(a.ip(), own)) {
                Err(Error::Policy(format!("{host} resolves to a private address or to this host")))
            } else if all.is_empty() && !unseen {
                Err(unknown())
            } else {
                Ok(())
            }
        }
        Err(_) if !unseen => Err(unknown()),
        Err(_) => Ok(()),
    }
}

/// Read the rest of a small body so that its connection can be used again.
pub(crate) fn recycle(resp: Response) {
    let _ = std::io::copy(&mut resp.into_body().into_reader().take(64 << 10), &mut std::io::sink());
}

fn parse(url: &str) -> Result<Uri> {
    let bad = || Error::Protocol(format!("bad URL {:?}", clip(url.split('?').next().unwrap_or(""))));
    let u: Uri = url.parse().map_err(|_| bad())?;
    let a = u.authority().ok_or_else(bad)?;
    if a.as_str().contains('@') || a.host().is_empty() || !matches!(u.scheme_str(), Some("http" | "https")) {
        return Err(bad());
    }
    Ok(u)
}

fn origin(u: &Uri) -> (Option<&str>, String, u16) {
    let port = u.port_u16().unwrap_or(if u.scheme_str() == Some("http") { 80 } else { 443 });
    (u.scheme_str(), u.host().unwrap_or("").to_ascii_lowercase(), port)
}

fn join(base: &Uri, loc: &str) -> Result<Uri> {
    let loc = loc.split('#').next().unwrap_or("");
    let scheme = base.scheme_str().unwrap_or("https");
    let auth = base.authority().map_or("", |a| a.as_str());
    if loc.contains("://") && !loc.starts_with('/') {
        parse(loc)
    } else if loc.starts_with("//") {
        parse(&format!("{scheme}:{loc}"))
    } else if loc.starts_with('/') {
        parse(&format!("{scheme}://{auth}{loc}"))
    } else {
        let dir = base.path().rsplit_once('/').map_or("", |p| p.0);
        parse(&format!("{scheme}://{auth}{dir}/{loc}"))
    }
}

/// URL without its query, which can hold signatures.
pub(crate) fn show(u: &Uri) -> String {
    format!("{}://{}{}", u.scheme_str().unwrap_or(""), u.host().unwrap_or(""), clip(u.path()))
}

fn transport(uri: &Uri, e: ureq::Error) -> Error {
    if let ureq::Error::Io(io) = &e {
        if io.get_ref().is_some_and(|x| x.is::<PrivateAddress>()) {
            return Error::Policy(format!("{} resolves to a private address or to this host", uri.host().unwrap_or("")));
        }
    }
    Error::Transport(format!("{}: {e}", uri.host().unwrap_or("")))
}

/// Whether a pull may go to `ip`, where `own` are the addresses of this host's interfaces, or they are listed now. Listing misses an
/// address that is ours by a route alone, and asking misses a second one on an interface where `ip_nonlocal_bind` is set, so an
/// address is ours if either says so.
fn may_reach(ip: IpAddr, own: Option<&[IpAddr]>) -> bool {
    let listed;
    let own = match own {
        Some(own) => own,
        None => match snowglob_flake::own_addresses() {
            Ok(v) => {
                listed = v;
                &listed
            }
            Err(_) => return false,
        },
    };
    reach(ip, |a| own.contains(&a) || snowglob_flake::is_own(a))
}
fn reach(ip: IpAddr, own: impl Fn(IpAddr) -> bool) -> bool {
    // The address a packet goes to, and the one a tunnel takes it on to, if any.
    let (plain, carried) = (snowglob_seal::addr::plain(ip), snowglob_seal::addr::carried(snowglob_seal::addr::plain(ip)));
    is_public(ip) && !own(ip) && !own(plain) && !carried.is_some_and(|a| own(a.into()))
}

/// Whether `ip` is an address of the internet: the broker's rules for a guest that permits nothing (`snowglob_seal::addr`).
pub fn is_public(ip: IpAddr) -> bool {
    snowglob_seal::addr::public(ip)
}

#[cfg(test)]
mod tests {
    use super::*;
    use snowglob_flake::is_own;

    /// A pull and a guest's connection are judged alike: an address that the broker refuses to a guest is not one a pull may go to,
    /// whatever form it takes. One checker for both (snowglob_seal::addr): two disagreed on 6to4, ISATAP's other identifiers and
    /// the block of documentation.
    #[test]
    fn a_pull_and_a_guest_are_judged_alike() {
        let broker = snowglob_seal::addr::Guard::default();
        for a in [
            "8.8.8.8",
            "10.0.0.1",
            "2606:4700::1111",
            "2002:808:808::1",
            "2002:a9fe:a9fe::1",
            "2606:4700::5efe:10.0.0.1",
            "2606:4700::100:5efe:10.0.0.1",
            "2606:4700::300:5efe:a9fe:a9fe",
            "2001:0:102:304::5601:5601",
            "::ffff:0:10.0.0.1",
            "::10.0.0.1",
            "64:ff9b::8.8.8.8",
            "64:ff9b::10.0.0.1",
            "3fff::1",
            "fd00:ec2::254",
        ] {
            let ip: IpAddr = a.parse().unwrap();
            assert_eq!(is_public(ip), broker.allows(ip, 443, &[]), "{a}");
        }
    }
    #[test]
    fn address_classes() {
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.100.100.200",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::",
            "fe80::1",
            "168.63.129.16",
            "::ffff:168.63.129.16",
            "64:ff9b::a83f:8110",
            "2002:a83f:8110::",
            "2001:470:1::5efe:10.0.0.1",
            "2001:470:1:0:200:5efe:a83f:8110",
            "64:ff9b:1::7f00:1",
            "fc00::1",
            "fd00:ec2::254",
            "ff02::1",
            "2001:db8::1",
            "2001::1",
            "::127.0.0.1",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
        for a in ["1.1.1.1", "54.165.248.33", "172.32.0.1", "2606:4700::1111", "::ffff:1.1.1.1", "2001:4860:4860::8888"] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
    }

    #[test]
    fn own_addresses_are_listed() {
        // 127.0.0.2 is on no list of interfaces, and still it is this host.
        assert!(is_own("127.0.0.1".parse().unwrap()));
        assert!(is_own("127.0.0.2".parse().unwrap()) || std::fs::read("/proc/sys/net/ipv4/ip_nonlocal_bind").is_ok_and(|v| v != b"0\n"));
        let own = snowglob_flake::own_addresses().unwrap();
        assert!(own.contains(&"127.0.0.1".parse().unwrap()));
        assert!(!may_reach("127.0.0.1".parse().unwrap(), None));
        assert!(!may_reach("127.0.0.2".parse().unwrap(), None));
        for a in ["1.1.1.1", "2606:4700::1111"] {
            assert!(!own.contains(&a.parse().unwrap()) && !is_own(a.parse().unwrap()), "{a}");
        }
        // Set by hand for a run in a network namespace of its own, where this host has a public address.
        for a in std::env::var("OWN").unwrap_or_default().split_whitespace() {
            let ip = a.parse().unwrap();
            assert!(is_public(ip) && own.contains(&ip) && !may_reach(ip, None), "{a}");
        }
        // The same for an address that is ours by a route alone: no list of interfaces has it.
        for a in std::env::var("ROUTED").unwrap_or_default().split_whitespace() {
            let ip = a.parse().unwrap();
            assert!(is_public(ip) && !own.contains(&ip) && !may_reach(ip, None) && !may_reach(ip, Some(&own)), "{a}");
        }
    }

    #[test]
    fn captured_addresses_are_used() {
        let captured = vec!["8.7.6.5".parse().unwrap()];
        let http = Http::new(&NetPolicy::default(), None, Some(captured.clone()), "ghcr.io");
        assert_eq!(http.own.as_deref(), Some(captured.as_slice()));
        assert!(!may_reach("8.7.6.5".parse().unwrap(), Some(&captured)));
        assert!(may_reach("1.1.1.1".parse().unwrap(), Some(&captured)));
        assert!(matches!(check_for_proxy("8.7.6.5", false, Some(&captured)), Err(Error::Policy(_))));
        assert!(check_for_proxy("1.1.1.1", false, Some(&captured)).is_ok());
    }

    /// `own_addresses_are_listed` again, in a network namespace of its own that `setup` (Python) prepares: 8.7.6.4 and 8.7.6.5 are on
    /// lo, the second as a second address. As root only.
    fn in_a_namespace(setup: &str, env: &str) {
        // SIOCSIFFLAGS up on lo, SIOCSIFADDR 8.7.6.4 on lo:0 and 8.7.6.5 on lo:1.
        const LO: &str = "import socket,fcntl,struct\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)\n\
            fcntl.ioctl(s,0x8914,struct.pack('16sh14x',b'lo',0x49))\n\
            fcntl.ioctl(s,0x8916,struct.pack('16sH2s4s8x',b'lo:0',socket.AF_INET,b'\\0\\0',socket.inet_aton('8.7.6.4')))\n\
            fcntl.ioctl(s,0x8916,struct.pack('16sH2s4s8x',b'lo:1',socket.AF_INET,b'\\0\\0',socket.inet_aton('8.7.6.5')))\n";
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let uid = status.lines().find_map(|l| l.strip_prefix("Uid:")).and_then(|l| l.split_whitespace().nth(1));
        if uid != Some("0") {
            return crate::not_run::not_run("needs root for a network namespace of its own");
        }
        let exe = std::env::current_exe().unwrap();
        let script = format!("python3 -I -c \"$LO\" && {env} '{}' --exact http::tests::own_addresses_are_listed", exe.display());
        let out = std::process::Command::new("unshare").args(["-rn", "sh", "-c", &script]).env("LO", format!("{LO}{setup}")).output();
        let Ok(out) = out else { return crate::not_run::not_run("unshare is missing") };
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }
    /// A public address of this host is not reached, a second one of an interface either, with ip_nonlocal_bind set (a review:
    /// nothing else asked `may_reach` for an address of this host, and with it always true no test failed).
    #[test]
    fn a_public_address_of_this_host_is_not_reached() {
        in_a_namespace("open('/proc/sys/net/ipv4/ip_nonlocal_bind','w').write('1')\n", "OWN=8.7.6.5");
    }
    /// Nor is one that a route alone makes ours (`ip route add local 8.8.4.0/24 dev lo`), whatever ip_nonlocal_bind says.
    #[test]
    fn an_address_that_is_ours_by_a_route_is_not_reached() {
        const ROUTE: &str = "n=socket.socket(socket.AF_NETLINK,socket.SOCK_RAW,0)\n\
            at=lambda t,d: struct.pack('HH',4+len(d),t)+d\n\
            for f,bits,net,scope in ROUTES:\n\
            \x20b=struct.pack('BBBBBBBBI',f,bits,0,0,255,3,scope,2,0)+at(1,socket.inet_pton(f,net))+at(4,struct.pack('I',socket.if_nametoindex('lo')))\n\
            \x20n.send(struct.pack('IHHII',16+len(b),24,0x405,1,0)+b)\n\
            \x20assert struct.unpack('i',n.recv(4096)[16:20])[0]==0\n\
            \x20open('/proc/sys/net/ipv%d/ip_nonlocal_bind'%(4 if f==2 else 6),'w').write(BIND)\n";
        let six = std::path::Path::new("/proc/net/if_inet6").exists();
        if !six {
            crate::not_run::not_run("this kernel has no IPv6, so only a route of IPv4 was tried");
        }
        let routes = if six { "(2,24,'8.8.4.0',254),(10,64,'2606:4700:1::',0)" } else { "(2,24,'8.8.4.0',254)," };
        let routed = if six { "8.8.4.4 2606:4700:1::1" } else { "8.8.4.4" };
        for bind in ["0", "1"] {
            in_a_namespace(&format!("BIND='{bind}'\nROUTES=[{routes}]\n{ROUTE}"), &format!("OWN=8.7.6.5 ROUTED='{routed}'"));
        }
    }
    /// A public address of this host, by itself and wrapped into others that lead to it. The host knows only the first as its own.
    #[test]
    fn our_own_address_inside_another() {
        for (a, ours) in
            ["8.7.6.5", "::ffff:8.7.6.5", "64:ff9b::8.7.6.5", "2002:807:605::1", "2a00:1::5efe:8.7.6.5", "2a00:1::200:5efe:8.7.6.5"]
                .map(|a| (a, true))
                .into_iter()
                .chain(["8.7.6.4", "64:ff9b::8.7.6.4", "2a00:1::5efe:8.7.6.4", "2a00:1::807:605"].map(|a| (a, false)))
        {
            assert_eq!(reach(a.parse().unwrap(), |a| a == IpAddr::from([8, 7, 6, 5])), !ours, "{a}");
        }
        // 6to4 is reached by no pull, as by no guest, whatever it carries (`a_pull_and_a_guest_are_judged_alike`).
        assert!(!reach("2002:807:604::1".parse().unwrap(), |_| false));
    }

    #[test]
    fn names_that_only_the_proxy_can_look_up() {
        assert!(check_for_proxy("registry.invalid", true, None).is_ok());
        assert!(matches!(check_for_proxy("registry.invalid", false, None), Err(Error::Policy(_))));
        for seen in ["localhost", "127.0.0.1", "169.254.169.254", "168.63.129.16", "::ffff:10.0.0.1"] {
            assert!(matches!(check_for_proxy(seen, true, None), Err(Error::Policy(_))), "{seen}");
        }
        assert!(check_for_proxy("1.1.1.1", false, None).is_ok());
    }

    #[test]
    fn known_destinations_are_exact() {
        let allowed = |registry: &str, url: &str| {
            let policy = NetPolicy {
                registries: Some(vec!["listed.invalid".into(), "ported.invalid:8443".into(), "docker.io".into()]),
                docker_mirror: Some("mirror.invalid".into()),
                ..Default::default()
            };
            let (http, uri) = (Http::new(&policy, None, None, registry), parse(url).unwrap());
            is_known(&uri) || is_origin(http.first.as_slice(), &uri)
        };
        for (registry, url, expected) in [
            ("listed.invalid", "https://listed.invalid/", true),
            ("LISTED.invalid", "https://LISTED.invalid:443/", true),
            ("listed.invalid", "https://listed.invalid:8443/", false),
            ("listed.invalid", "https://other.invalid/", false),
            ("other.invalid", "https://other.invalid/", false),
            ("listed.invalid", "https://registry-1.docker.io/", true),
            ("listed.invalid", "https://registry-1.docker.io:8443/", false),
            ("ported.invalid:8443", "https://ported.invalid:8443/", true),
            ("ported.invalid:8443", "https://ported.invalid/", false),
            ("mirror.invalid", "https://mirror.invalid/", true),
            // Named by the operator, but not where this pull starts: another registry sends it there.
            ("other.invalid", "https://mirror.invalid/", false),
            ("other.invalid", "https://listed.invalid/", false),
            ("registry-1.docker.io", "https://listed.invalid/", false),
            ("listed.invalid", "https://ported.invalid:8443/", false),
        ] {
            assert_eq!(allowed(registry, url), expected, "{registry} {url}");
        }
    }

    #[test]
    fn proxy_destinations_are_checked_individually() {
        use std::io::{BufRead, BufReader, Write};
        use std::net::TcpListener;
        use std::process::Command;
        use std::sync::{Arc, Mutex};

        const CHILD: &str = "SNOWGLOB_TEST_PROXY_DESTINATIONS";
        if std::env::var_os(CHILD).is_some() {
            let policy = NetPolicy { registries: Some(vec!["listed.invalid".into()]), ..Default::default() };
            let http = Http::new(&policy, None, None, "listed.invalid");
            assert!(matches!(http.get("https://unknown.invalid/", &[], None), Err(Error::Policy(_))));
            assert!(matches!(http.get("https://127.0.0.1/", &[], None), Err(Error::Policy(_))));
            let _ = http.get("https://listed.invalid/", &[], None);
            assert!(http.agent_for(&parse("https://other.invalid/").unwrap()).is_err());
            assert!(http.agent_for(&parse("https://listed.invalid:8443/").unwrap()).is_err());
            // A name that the operator listed or a mirror, where another registry sends the pull.
            let mirror = NetPolicy { docker_mirror: Some("mirror.invalid".into()), ..policy.clone() };
            for registry in ["ghcr.io", "mirror.invalid"] {
                let http = Http::new(&mirror, None, None, registry);
                assert!(http.agent_for(&parse("https://listed.invalid/").unwrap()).is_err(), "{registry}");
                assert_eq!(http.agent_for(&parse("https://mirror.invalid/").unwrap()).is_ok(), registry == "mirror.invalid");
            }
            // On the list is no word that it may be this host.
            let mut req = crate::PullRequest::new("localhost/a/b:t".to_string());
            req.net.registries = Some(vec!["localhost".into()]);
            assert!(matches!(crate::pull(&req), Err(Error::Policy(_))));
            let guards = Http::new(&NetPolicy { proxy_guards: true, ..Default::default() }, None, None, "unknown.invalid");
            assert!(guards.agent_for(&parse("https://unknown.invalid/").unwrap()).is_ok());
            return;
        }

        let run = |fault: bool| {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let seen = Arc::new(Mutex::new(Vec::new()));
            let log = seen.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    log.lock().unwrap().push(line.clone());
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                            break;
                        }
                    }
                    let mut stream = stream;
                    let _ = stream.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                }
            });
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args(["--exact", "http::tests::proxy_destinations_are_checked_individually", "--nocapture", "--test-threads=1"])
                .env(CHILD, "1")
                .env("HTTPS_PROXY", format!("http://127.0.0.1:{port}"))
                .env("https_proxy", format!("http://127.0.0.1:{port}"))
                .env("NO_PROXY", "")
                .env("no_proxy", "");
            if fault {
                command.env("PK_PROXYTRUST", "1");
            }
            let out = command.output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            let seen = seen.lock().unwrap().clone();
            (out.status.success(), text, seen)
        };
        let (ok, text, seen) = run(false);
        assert!(ok, "{text} {seen:?}");
        assert!(seen.iter().any(|l| l.contains("listed.invalid")), "{seen:?}");
        assert!(
            !seen.iter().any(|l| l.contains("unknown.invalid")
                || l.contains("other.invalid")
                || l.contains("localhost")
                || l.contains("127.0.0.1")),
            "{seen:?}"
        );
        if cfg!(feature = "hostile") {
            let (ok, text, seen) = run(true);
            assert!(!ok && seen.iter().any(|l| l.contains("unknown.invalid")), "{text} {seen:?}");
        }
    }

    /// The proxy is the one that the environment names, its login and its exceptions too, and no message shows the login.
    #[test]
    fn a_proxy_is_taken_as_it_was_set() {
        let set = |url: &str, except: &str| ProxySettings { url: Some(url.into()), except: Some(except.into()) };
        let s = set("http://guest:p%40s%25s@[::1]:3128", "a.example,.b.example");
        let p = s.proxy().unwrap();
        assert_eq!((p.host(), p.port(), p.username(), p.password()), ("[::1]", 3128, Some("guest"), Some("p@s%s")));
        let around = |u: &str| p.is_no_proxy(&parse(u).unwrap());
        assert!(around("https://a.example/") && around("https://x.b.example/") && !around("https://x.a.example/"));
        assert!(!format!("{s:?}").contains("guest"), "{s:?}");
        let plain = set("proxy.example:3128", "").proxy().unwrap();
        assert_eq!((plain.host(), plain.port(), plain.username()), ("proxy.example", 3128, None));
        assert!(!plain.is_no_proxy(&parse("https://a.example/").unwrap()));
        for none in ["", "socks5://proxy.example:1080", "what://proxy.example"] {
            assert!(set(none, "").proxy().is_none(), "{none}");
        }
        assert!(ProxySettings::default().proxy().is_none());
        // Said to have none, this process doesn't look into its environment.
        let http = Http::new(&NetPolicy { proxy: Some(ProxySettings::default()), ..Default::default() }, None, None, "ghcr.io");
        assert!(http.proxied.is_none());
    }

    #[test]
    fn redirect_targets() {
        let b = parse("https://h.x:8443/a/b?q=1").unwrap();
        let j = |l| join(&b, l).map(|u| u.to_string());
        assert_eq!(j("/z?s=http://q").unwrap(), "https://h.x:8443/z?s=http://q");
        assert_eq!(j("z").unwrap(), "https://h.x:8443/a/z");
        assert_eq!(j("//o.x/z").unwrap(), "https://o.x/z");
        assert_eq!(j("http://o.x/z").unwrap(), "http://o.x/z");
        for l in ["ftp://o.x/", "file:///etc/passwd", "https://u:p@o.x/", "https:///x"] {
            assert!(j(l).is_err(), "{l}");
        }
        assert_eq!(origin(&parse("https://A.x/").unwrap()), origin(&parse("https://a.x:443/q").unwrap()));
    }
}
