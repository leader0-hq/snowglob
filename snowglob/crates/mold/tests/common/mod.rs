//! Tar fixtures and a scripted HTTP registry on a loopback port.
#![allow(dead_code)]
use snowglob_mold::{Digest, NetPolicy, PullRequest};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

pub struct T(pub Vec<u8>);

pub fn header(name: &[u8], flag: u8, size: usize, link: &[u8], mode: u32, ids: (u32, u32), mtime: u64) -> [u8; 512] {
    let mut h = [0u8; 512];
    h[..name.len().min(100)].copy_from_slice(&name[..name.len().min(100)]);
    let mut put = |at: usize, s: String| h[at..at + s.len()].copy_from_slice(s.as_bytes());
    put(100, format!("{mode:07o}\0"));
    put(108, format!("{:07o}\0", ids.0));
    put(116, format!("{:07o}\0", ids.1));
    put(124, format!("{size:011o}\0"));
    put(136, format!("{mtime:011o}\0"));
    put(257, "ustar\x0000".into());
    h[156] = flag;
    h[157..157 + link.len().min(100)].copy_from_slice(&link[..link.len().min(100)]);
    seal(&mut h);
    h
}

pub fn seal(h: &mut [u8]) {
    h[148..156].fill(b' ');
    let sum: u32 = h.iter().map(|&b| b as u32).sum();
    h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
}

impl T {
    pub fn new() -> T {
        T(vec![])
    }
    pub fn raw(mut self, h: [u8; 512], data: &[u8]) -> T {
        self.0.extend_from_slice(&h);
        self.0.extend_from_slice(data);
        self.0.resize(self.0.len().next_multiple_of(512), 0);
        self
    }
    pub fn file(self, name: &str, data: &[u8]) -> T {
        self.raw(header(name.as_bytes(), b'0', data.len(), b"", 0o644, (0, 0), 1000), data)
    }
    pub fn dir(self, name: &str, mode: u32) -> T {
        self.raw(header(name.as_bytes(), b'5', 0, b"", mode, (0, 0), 2000), b"")
    }
    pub fn link(self, name: &str, target: &str) -> T {
        self.raw(header(name.as_bytes(), b'1', 0, target.as_bytes(), 0o644, (0, 0), 1000), b"")
    }
    pub fn symlink(self, name: &str, target: &str) -> T {
        self.raw(header(name.as_bytes(), b'2', 0, target.as_bytes(), 0o777, (0, 0), 1000), b"")
    }
    pub fn pax(self, recs: &[(&str, &str)]) -> T {
        let mut d = Vec::new();
        for (k, v) in recs {
            let body = k.len() + v.len() + 3;
            let mut n = body + 1;
            while body + n.to_string().len() != n {
                n += 1;
            }
            d.extend_from_slice(format!("{n} {k}={v}\n").as_bytes());
        }
        let h = header(b"PaxHeaders/x", b'x', d.len(), b"", 0o644, (0, 0), 0);
        self.raw(h, &d)
    }
    pub fn end(mut self) -> Vec<u8> {
        self.0.resize(self.0.len() + 1024, 0);
        self.0
    }
}

pub fn gz(d: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    e.write_all(d).unwrap();
    e.finish().unwrap()
}

pub fn zst(d: &[u8]) -> Vec<u8> {
    ruzstd::encoding::compress_to_vec(d, ruzstd::encoding::CompressionLevel::Fastest)
}

#[derive(Clone, Debug)]
pub struct Req {
    pub path: String,
    pub auth: Option<String>,
}

#[derive(Clone, Default)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    /// Announce this length instead of the real one.
    pub claim: Option<usize>,
}

pub fn ok(body: impl Into<Vec<u8>>) -> Reply {
    Reply { status: 200, body: body.into(), ..Default::default() }
}

/// Serve `f` on a new loopback port for the life of the test process.
pub fn serve(f: impl Fn(&Req) -> Reply + Send + Sync + 'static) -> (String, Arc<Mutex<Vec<Req>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap().to_string();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (f, lg) = (Arc::new(f), log.clone());
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let (f, lg) = (f.clone(), lg.clone());
            std::thread::spawn(move || {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut w = s;
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    return;
                }
                let path = line.split(' ').nth(1).unwrap_or("").to_string();
                let mut auth = None;
                loop {
                    line.clear();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth = Some(v.trim().to_string());
                        }
                    }
                }
                let req = Req { path, auth };
                lg.lock().unwrap().push(req.clone());
                let p = f(&req);
                let mut h =
                    format!("HTTP/1.1 {} X\r\nconnection: close\r\ncontent-length: {}\r\n", p.status, p.claim.unwrap_or(p.body.len()));
                for (k, v) in p.headers {
                    h.push_str(&format!("{k}: {v}\r\n"));
                }
                let _ = w.write_all(format!("{h}\r\n").as_bytes()).and_then(|_| w.write_all(&p.body));
            });
        }
    });
    (host, log)
}

pub type Store = HashMap<String, Vec<u8>>;

/// An image with the given (compressed, plain) layers under tag `t`; returns path-suffix to body.
pub fn image(layers: &[(Vec<u8>, Vec<u8>)], config: serde_json::Value) -> (Store, Digest) {
    let mut st = Store::new();
    let mut add = |kind: &str, b: Vec<u8>| {
        let d = Digest::of(&b);
        let v = serde_json::json!({"mediaType": "x", "digest": d.to_string(), "size": b.len()});
        st.insert(format!("{kind}/{d}"), b);
        v
    };
    let ls: Vec<_> = layers.iter().map(|(z, _)| add("blobs", z.clone())).collect();
    let diffs: Vec<_> = layers.iter().map(|(_, p)| Digest::of(p).to_string()).collect();
    let cfg = serde_json::json!({"os": "linux", "architecture": "amd64", "config": config, "rootfs": {"diff_ids": diffs}});
    let cfg = add("blobs", cfg.to_string().into_bytes());
    let man = serde_json::json!({"schemaVersion": 2, "config": cfg, "layers": ls}).to_string().into_bytes();
    let d = Digest::of(&man);
    let mut e = add("manifests", man);
    e["platform"] = serde_json::json!({"os": "linux", "architecture": "amd64"});
    let mut other = e.clone();
    other["platform"] = serde_json::json!({"os": "linux", "architecture": "arm64", "variant": "v8"});
    let mut att = e.clone();
    att["platform"] = serde_json::json!({"os": "unknown", "architecture": "unknown"});
    let ix = serde_json::json!({"schemaVersion": 2, "manifests": [att, other, e]});
    st.insert("manifests/t".into(), ix.to_string().into_bytes());
    (st, d)
}

pub fn lookup(st: &Store, path: &str) -> Reply {
    match path.strip_prefix("/v2/a/b/").and_then(|p| st.get(p)) {
        Some(b) => ok(b.clone()),
        None => Reply { status: 404, ..Default::default() },
    }
}

pub fn request(host: &str) -> PullRequest {
    let mut r = PullRequest::new(format!("{host}/a/b:t"));
    r.net = NetPolicy {
        registries: None,
        allow_private: true,
        proxy_guards: false,
        plain_http: true,
        docker_mirror: None,
        roots: None,
        proxy: None,
        private_origins: vec![],
    };
    r.timeout = Some(std::time::Duration::from_secs(30));
    r
}
