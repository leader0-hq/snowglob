//! Distribution-spec client: authentication, manifests and blobs.
use crate::cache::{Blob, BlobWriter, Cache};
use crate::error::{Error, Result};
use crate::http::{Http, NetPolicy, Response};
use crate::reference::{clip, valid_host, Digest, Reference};
use crate::Origin;
use serde_json::Value;
use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const MAX_MANIFEST: u64 = 4 << 20;
const ATTEMPTS: u32 = 4;
const MANIFEST_TYPES: &[&str] = &[
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
];

#[derive(Clone, Default)]
pub enum Auth {
    #[default]
    Anonymous,
    /// Used directly, or exchanged for a bearer token if the registry asks for one.
    Basic { username: String, password: String },
    /// A ready-made registry token.
    Bearer(String),
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Auth::Anonymous => "Anonymous",
            Auth::Basic { .. } => "Basic(..)",
            Auth::Bearer(_) => "Bearer(..)",
        })
    }
}

pub(crate) struct Client<'a> {
    http: Http,
    base: String,
    repo: &'a str,
    creds: &'a Auth,
    /// Current `Authorization` value, once a challenge has been answered.
    auth: Mutex<Option<String>>,
    cache: Cache,
}

#[derive(Debug, PartialEq)]
enum Challenge {
    Basic,
    Bearer { realm: String, service: Option<String>, scope: Option<String> },
}

impl Origin for Client<'_> {
    fn deadline(&self) -> Option<Instant> {
        self.http.deadline
    }

    /// Fetch and verify a manifest. Manifests named by digest are cached.
    fn manifest(&self, tag: Option<&str>, digest: Option<&Digest>) -> Result<(Vec<u8>, Digest)> {
        if let Some(d) = digest {
            if let Some(b) = self.cache.get(d, MAX_MANIFEST)? {
                return Ok((b.to_vec()?, d.clone()));
            }
        }
        let name = match (digest, tag) {
            (Some(d), _) => d.to_string(),
            (None, Some(t)) => t.to_string(),
            (None, None) => return Err(Error::InvalidReference("neither tag nor digest".into())),
        };
        let url = format!("{}/manifests/{name}", self.base);
        self.retry(|| {
            let resp = self.fetch(&url, MANIFEST_TYPES)?;
            let claimed = resp.headers().get("docker-content-digest").and_then(|v| v.to_str().ok()).and_then(|s| Digest::parse(s).ok());
            let body = read_capped(resp, MAX_MANIFEST)?;
            let d = match digest.cloned().or(claimed) {
                Some(d) => {
                    d.verify(&body)?;
                    d
                }
                None => Digest::of(&body),
            };
            self.cache.put(&d, &body)?;
            Ok((body, d))
        })
    }

    fn has(&self, d: &Digest) -> bool {
        self.cache.has(d)
    }

    /// Fetch a blob, verifying its size and digest before returning it. `on_bytes` gets increments,
    /// and a negative correction when a failed attempt is restarted.
    fn blob(&self, d: &Digest, size: u64, abort: &AtomicBool, on_bytes: &(dyn Fn(i64) + Sync)) -> Result<Blob> {
        if let Some(b) = self.cache.get(d, size)? {
            on_bytes(size as i64);
            return Ok(b);
        }
        let url = format!("{}/blobs/{d}", self.base);
        self.retry(|| {
            let mut w = self.cache.writer(d, size)?;
            let r = self.blob_once(&url, &mut w, abort, on_bytes);
            match r {
                Ok(()) => w.finish(),
                Err(e) => {
                    on_bytes(-(w.len() as i64));
                    Err(e)
                }
            }
        })
    }
}

impl<'a> Client<'a> {
    pub fn new(
        r: &'a Reference,
        creds: &'a Auth,
        net: &NetPolicy,
        timeout: Option<Duration>,
        cache: Cache,
        own: Option<Vec<IpAddr>>,
    ) -> Result<Client<'a>> {
        if let Some(list) = &net.registries {
            if !list.iter().any(|h| h.eq_ignore_ascii_case(&r.registry)) {
                return Err(Error::Policy(format!("registry {} is not on the allowlist", r.registry)));
            }
        }
        let auth = match creds {
            Auth::Bearer(t) => Some(format!("Bearer {}", header_safe(t)?)),
            _ => None,
        };
        let host = r.host_for(creds, net.docker_mirror.as_deref());
        if !valid_host(host) {
            return Err(Error::InvalidReference(format!("bad mirror host {host}")));
        }
        let scheme = if net.plain_http && host != "registry-1.docker.io" { "http" } else { "https" };
        Ok(Client {
            http: Http::new(net, timeout, own, host),
            base: format!("{scheme}://{host}/v2/{}", r.repository),
            repo: &r.repository,
            creds,
            auth: Mutex::new(auth),
            cache,
        })
    }

    fn blob_once(&self, url: &str, w: &mut BlobWriter, abort: &AtomicBool, on_bytes: &(dyn Fn(i64) + Sync)) -> Result<()> {
        let mut body = self.fetch(url, &[])?.into_body().into_reader();
        let mut buf = vec![0u8; 128 << 10];
        loop {
            if abort.load(Ordering::Relaxed) {
                return Err(Error::Io("aborted".into()));
            }
            let n = body.read(&mut buf).map_err(|e| Error::Transport(format!("download interrupted: {e}")))?;
            if n == 0 {
                return if w.complete() { Ok(()) } else { Err(Error::Transport("download ended early".into())) };
            }
            w.write(&buf[..n])?;
            on_bytes(n as i64);
        }
    }

    /// Transient failures are retried with backoff; everything else is returned at once.
    fn retry<T>(&self, f: impl Fn() -> Result<T>) -> Result<T> {
        let mut wait = Duration::from_millis(250);
        for attempt in 1.. {
            match f() {
                Err(Error::Transport(_) | Error::Http { status: 429 | 500 | 502 | 503 | 504, .. }) if attempt < ATTEMPTS => {
                    let left = self.http.remaining()?.unwrap_or(wait);
                    std::thread::sleep(wait.min(left));
                    wait *= 3;
                }
                r => return r,
            }
        }
        unreachable!()
    }

    /// GET with authentication. Only a 200 is returned as success.
    fn fetch(&self, url: &str, accept: &[&str]) -> Result<Response> {
        let auth = self.auth.lock().unwrap().clone();
        let (mut resp, left) = self.http.get(url, accept, auth.as_deref())?;
        // Only the registry itself may ask for the credentials, or name the token server that gets them. Whoever a redirect
        // leads to may not; containerd once gave passwords away like that (CVE-2020-15157).
        // The control of a test (PK_ANSWERANY=1): whoever asks after a redirect is answered too, as before the repair.
        if resp.status() == 401 && (!left || snowglob_flake::switch("PK_ANSWERANY").is_ok()) {
            let fresh = {
                // Hold the lock so parallel downloads share one token request.
                let mut cur = self.auth.lock().unwrap();
                if *cur == auth {
                    *cur = Some(self.answer(&resp)?);
                }
                cur.clone()
            };
            crate::http::recycle(resp);
            resp = self.http.get(url, accept, fresh.as_deref())?.0;
        }
        let what = || format!("{} ({})", self.repo, clip(url.rsplit('/').next().unwrap_or("")));
        match resp.status().as_u16() {
            200 => Ok(resp),
            404 => Err(Error::NotFound(what())),
            // Docker Hub also answers 401 for repositories that do not exist. With no credentials configured, a 401
            // most likely means a missing public image, and "access denied" would mislead; with credentials, it means
            // they were refused.
            401 | 403 => {
                let prefix = if matches!(self.creds, Auth::Anonymous) { "" } else { "access denied: " };
                Err(Error::Unauthorized(format!("{prefix}{}: no such repository, or it needs credentials", what())))
            }
            status => Err(Error::Http { status, url: url.to_string() }),
        }
    }

    fn answer(&self, resp: &Response) -> Result<String> {
        let all = resp.headers().get_all("www-authenticate");
        let mut found: Vec<Challenge> = all.iter().filter_map(|v| v.to_str().ok()).filter_map(parse_challenge).collect();
        // Prefer a token over sending the password with every request.
        found.sort_by_key(|c| *c == Challenge::Basic);
        let denied = |s: &str| Error::Unauthorized(format!("access denied: {}: {s}", self.repo));
        let basic = || match self.creds {
            Auth::Basic { username, password } => Some(format!("Basic {}", base64(format!("{username}:{password}").as_bytes()))),
            _ => None,
        };
        match found.into_iter().next() {
            None => Err(denied("registry offers no supported authentication")),
            Some(_) if matches!(self.creds, Auth::Bearer(_)) => Err(denied("token was rejected")),
            Some(Challenge::Basic) => basic().ok_or_else(|| denied("credentials required")),
            Some(Challenge::Bearer { realm, service, scope }) => {
                let mut url = realm;
                url.push(if url.contains('?') { '&' } else { '?' });
                // Some registries leave the scope out of the challenge.
                let scope = scope.unwrap_or_else(|| format!("repository:{}:pull", self.repo));
                url.push_str(&format!("scope={}", percent(&scope)));
                if let Some(s) = service {
                    url.push_str(&format!("&service={}", percent(&s)));
                }
                if self.base.starts_with("https:") && !url.starts_with("https:") {
                    return Err(Error::Policy("the registry names a token server without encryption".into()));
                }
                let (resp, _) = self.http.get(&url, &[], basic().as_deref())?;
                match resp.status().as_u16() {
                    200 => {}
                    401 | 403 => return Err(denied("credentials were rejected")),
                    status => return Err(Error::Http { status, url: url.split('?').next().unwrap_or("").to_string() }),
                }
                let v: Value = serde_json::from_slice(&read_capped(resp, 1 << 20)?)
                    .map_err(|_| Error::Protocol("token response is not JSON".into()))?;
                let t = v["token"].as_str().or(v["access_token"].as_str());
                let t = t.filter(|t| !t.is_empty()).ok_or_else(|| Error::Protocol("token response without token".into()))?;
                Ok(format!("Bearer {}", header_safe(t)?))
            }
        }
    }
}

fn header_safe(s: &str) -> Result<&str> {
    if s.bytes().all(|b| (0x21..0x7f).contains(&b)) {
        Ok(s)
    } else {
        Err(Error::Protocol("token contains invalid characters".into()))
    }
}

fn read_capped(resp: Response, max: u64) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    let mut r = resp.into_body().into_reader().take(max + 1);
    r.read_to_end(&mut v).map_err(|e| Error::Transport(e.to_string()))?;
    if v.len() as u64 > max {
        return Err(Error::Limit(format!("response larger than {max} bytes")));
    }
    Ok(v)
}

fn parse_challenge(s: &str) -> Option<Challenge> {
    let s = s.trim();
    let (scheme, mut rest) = s.split_once(' ').unwrap_or((s, ""));
    if scheme.eq_ignore_ascii_case("basic") {
        return Some(Challenge::Basic);
    }
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let (mut realm, mut service, mut scope) = (None, None, None);
    loop {
        rest = rest.trim_start_matches([' ', ',']);
        let Some((k, r)) = rest.split_once('=') else { break };
        let val;
        if let Some(q) = r.strip_prefix('"') {
            let (v, r) = q.split_once('"')?;
            (val, rest) = (v, r);
        } else {
            (val, rest) = r.split_once(',').unwrap_or((r, ""));
        }
        match k.trim().to_ascii_lowercase().as_str() {
            "realm" => realm = Some(val.to_string()),
            "service" => service = Some(val.to_string()),
            "scope" => scope = Some(val.to_string()),
            _ => {}
        }
    }
    Some(Challenge::Bearer { realm: realm?, service, scope })
}

fn percent(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' | b':' | b',' => (b as char).to_string(),
            _ => format!("%{b:02X}"),
        })
        .collect()
}

fn base64(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(d.len().div_ceil(3) * 4);
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i)) as usize & 63] as char } else { '=' });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn challenges() {
        let c = parse_challenge(r#"Bearer realm="https://auth.x/token",service="reg.x",scope="repository:a/b:pull,push""#);
        assert_eq!(
            c,
            Some(Challenge::Bearer {
                realm: "https://auth.x/token".into(),
                service: Some("reg.x".into()),
                scope: Some("repository:a/b:pull,push".into())
            })
        );
        assert_eq!(parse_challenge("basic realm=x"), Some(Challenge::Basic));
        assert_eq!(parse_challenge("Bearer"), None);
        assert_eq!(parse_challenge("Bearer realm=\"x"), None);
        assert_eq!(parse_challenge("Negotiate"), None);
    }

    #[test]
    fn encodings() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(percent("a b&c=é"), "a%20b%26c%3D%C3%A9");
        assert_eq!(format!("{:?}", Auth::Basic { username: "u".into(), password: "secret".into() }), "Basic(..)");
    }
}
