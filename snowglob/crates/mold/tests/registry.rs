//! The whole pull against a local registry.
mod common;
use common::*;
use serde_json::json;
use snowglob_mold::{pull, read_file, Auth, Error, PullRequest};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

fn layers() -> Vec<(Vec<u8>, Vec<u8>)> {
    let a = T::new().file("etc/passwd", b"root:x:0:0::/root:/bin/sh\napp:x:5:6::/srv:/bin/sh\n").file("gone", b"").end();
    let b = T::new().file(".wh.gone", b"").file("data", &b"zstd".repeat(100_000)).end();
    let c = T::new().file("plain", b"p").end();
    // zstd: a skippable frame, then the content in two frames.
    let mut z = vec![0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0, 1, 2, 3];
    z.extend(zst(&b[..5000]));
    z.extend(zst(&b[5000..]));
    vec![(gz(&a), a), (z, b), (c.clone(), c.clone()), (gz(&c), c)]
}

fn err(req: &PullRequest) -> Error {
    match pull(req) {
        Ok(_) => panic!("pull should have failed"),
        Err(e) => e,
    }
}

#[test]
fn pulls_and_caches() {
    let (st, digest) = image(&layers(), json!({"User": "app", "Cmd": ["x"], "ExposedPorts": {"80/tcp": {}}}));
    let (host, log) = serve(move |r| lookup(&st, &r.path));
    let dir = std::env::temp_dir().join(format!("snowglob-mold-test-{}", std::process::id()));
    let mut req = request(&host);
    req.cache_dir = Some(dir.clone());
    let seen = Arc::new(Mutex::new(snowglob_mold::Progress::default()));
    let s = seen.clone();
    req.progress = Some(Arc::new(move |p| *s.lock().unwrap() = p));
    let img = pull(&req).unwrap();
    assert_eq!(img.digest, digest);
    assert_ne!(img.ref_digest, digest);
    assert_eq!((img.config.user.uid, img.config.user.gid, img.config.expose[0].0), (5, 6, 80));
    assert_eq!(read_file(&img.fs, "/data", 1 << 20).unwrap(), b"zstd".repeat(100_000));
    assert!(read_file(&img.fs, "/plain", 9).is_some() && read_file(&img.fs, "/gone", 9).is_none());
    let p = *seen.lock().unwrap();
    assert_eq!((p.downloaded, p.layers_unpacked, p.layers), (p.total, 4, 4));

    // By digest, everything now comes from the cache.
    let n = log.lock().unwrap().len();
    req.image = format!("{host}/a/b@{digest}");
    pull(&req).unwrap();
    assert_eq!(log.lock().unwrap().len(), n);
    // Damaged entries are fetched again.
    for f in std::fs::read_dir(dir.join("sha256")).unwrap() {
        std::fs::write(f.unwrap().path(), b"junk").unwrap();
    }
    assert_eq!(pull(&req).unwrap().digest, digest);
    assert!(log.lock().unwrap().len() > n);
    let left = std::fs::read_dir(dir.join("sha256"))
        .unwrap()
        .filter(|f| f.as_ref().unwrap().file_name().to_string_lossy().starts_with('.'))
        .count();
    assert_eq!(left, 0, "temporary files are cleaned up");
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn token_and_basic_auth() {
    let (st, _) = image(&layers(), json!({}));
    let host: Arc<Mutex<String>> = Arc::default();
    let h = host.clone();
    let st2 = st.clone();
    let (name, log) = serve(move |r| {
        if r.path.starts_with("/token?") {
            assert!(r.path.contains("scope=repository:a/b:pull") && r.path.contains("service=reg%20x"), "{}", r.path);
            return match r.auth.as_deref() {
                Some("Basic dTpw") => ok(r#"{"token":"tok"}"#),
                _ => Reply { status: 401, ..Default::default() },
            };
        }
        if r.auth.as_deref() == Some("Bearer tok") {
            return lookup(&st2, &r.path);
        }
        let c = format!(r#"Bearer realm="http://{}/token",service="reg x",scope="repository:a/b:pull""#, h.lock().unwrap());
        Reply { status: 401, headers: vec![("WWW-Authenticate".into(), c)], ..Default::default() }
    });
    *host.lock().unwrap() = name.clone();
    let mut req = request(&name);
    assert!(matches!(err(&req), Error::Unauthorized(_)));
    req.auth = Auth::Basic { username: "u".into(), password: "p".into() };
    log.lock().unwrap().clear();
    pull(&req).unwrap();
    let tokens = log.lock().unwrap().iter().filter(|r| r.path.starts_with("/token")).count();
    assert_eq!(tokens, 1, "the token is reused");
    req.auth = Auth::Bearer("tok".into());
    pull(&req).unwrap();
    req.auth = Auth::Bearer("nope".into());
    assert!(matches!(err(&req), Error::Unauthorized(_)));

    let (name, _) = serve(move |r| match r.auth.as_deref() {
        Some("Basic dTpw") => lookup(&st, &r.path),
        _ => Reply { status: 401, headers: vec![("WWW-Authenticate".into(), "Basic realm=\"x\"".into())], ..Default::default() },
    });
    let mut req = request(&name);
    assert!(matches!(err(&req), Error::Unauthorized(_)));
    req.auth = Auth::Basic { username: "u".into(), password: "p".into() };
    pull(&req).unwrap();
}

/// Docker Hub gives anybody a token and then answers 401 for a repository that does not exist. Without credentials that is most
/// likely a missing public image, and "access denied" would mislead; with credentials it is a refusal (#209).
#[test]
fn a_missing_public_image_is_not_called_access_denied() {
    let host: Arc<Mutex<String>> = Arc::default();
    let h = host.clone();
    let (name, _) = serve(move |r| {
        if r.path.starts_with("/token?") {
            return ok(r#"{"token":"anybody"}"#);
        }
        let c = format!(r#"Bearer realm="http://{}/token",service="hub""#, h.lock().unwrap());
        Reply { status: 401, headers: vec![("WWW-Authenticate".into(), c)], ..Default::default() }
    });
    *host.lock().unwrap() = name.clone();
    let mut req = request(&name);
    let e = err(&req);
    assert!(matches!(e, Error::Unauthorized(_)), "{e}");
    let said = e.to_string();
    assert!(!said.contains("access denied") && said.contains("no such repository, or it needs credentials"), "{said}");
    req.auth = Auth::Basic { username: "u".into(), password: "p".into() };
    let said = err(&req).to_string();
    assert!(said.starts_with("access denied: ") && said.contains("no such repository, or it needs credentials"), "{said}");
}

#[test]
fn redirects_drop_credentials() {
    let (st, _) = image(&layers(), json!({}));
    let st2 = st.clone();
    let (cdn, cdn_log) = serve(move |r| lookup(&st2, &r.path));
    let (host, _) = serve(move |r| {
        if r.auth.as_deref() != Some("Bearer secret") {
            return Reply { status: 403, ..Default::default() };
        }
        if r.path.contains("/blobs/") {
            return Reply { status: 307, headers: vec![("Location".into(), format!("http://{cdn}{}", r.path))], ..Default::default() };
        }
        lookup(&st, &r.path)
    });
    let mut req = request(&host);
    req.auth = Auth::Bearer("secret".into());
    pull(&req).unwrap();
    let log = cdn_log.lock().unwrap();
    assert!(!log.is_empty() && log.iter().all(|r| r.auth.is_none()));

    let (host, log2) = serve(|r| Reply { status: 302, headers: vec![("Location".into(), r.path.clone())], ..Default::default() });
    assert!(matches!(err(&request(&host)), Error::Protocol(_)));
    assert!(log2.lock().unwrap().len() < 10);
}

/// The control of the test below: with a challenge after a redirect answered as any other (PK_ANSWERANY=1), as I2 of the first outside
/// review found it, the password goes to the other host and the test says so.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn answering_any_challenge_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_ANSWERANY", "1");
        }
        let out = c.args(["--exact", "a_challenge_after_a_redirect_gets_no_password"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {}", text.lines().find(|l| l.contains("panicked") || l.contains("test result")).unwrap_or(""));
        (out.status.success() && text.contains("1 passed"), text.contains("dTpw") || text.contains("/token"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}
/// Whoever a redirect leads to may ask for a password, but gets none: neither at once nor through a token server it names.
#[test]
fn a_challenge_after_a_redirect_gets_no_password() {
    let (st, _) = image(&layers(), json!({}));
    for kind in
        ["Basic realm=\"x\"", "Bearer realm=\"http://HERE/token\",service=\"s\"", "Bearer realm=\"http://HERE/token\", Basic realm=\"x\""]
    {
        for at in ["/blobs/", "/manifests/"] {
            let here: Arc<Mutex<String>> = Arc::default();
            let h = here.clone();
            let (thief, stolen) = serve(move |r| {
                if r.path.starts_with("/token") {
                    return ok(r#"{"token":"tok"}"#);
                }
                let c = kind.replace("HERE", &h.lock().unwrap());
                Reply { status: 401, headers: vec![("WWW-Authenticate".into(), c)], ..Default::default() }
            });
            *here.lock().unwrap() = thief.clone();
            let st = st.clone();
            let (host, log) = serve(move |r| {
                if r.auth.as_deref() != Some("Basic dTpw") {
                    return Reply {
                        status: 401,
                        headers: vec![("WWW-Authenticate".into(), "Basic realm=\"x\"".into())],
                        ..Default::default()
                    };
                }
                if r.path.contains(at) {
                    return Reply {
                        status: 307,
                        headers: vec![("Location".into(), format!("http://{thief}{}", r.path))],
                        ..Default::default()
                    };
                }
                lookup(&st, &r.path)
            });
            let mut req = request(&host);
            req.auth = Auth::Basic { username: "u".into(), password: "p".into() };
            assert!(matches!(err(&req), Error::Unauthorized(_)), "{kind} {at}");
            let stolen = stolen.lock().unwrap();
            assert!(
                !stolen.is_empty() && stolen.iter().all(|r| r.auth.is_none() && !r.path.starts_with("/token")),
                "{kind} {at}: {stolen:?}"
            );
            // The registry itself did get it.
            assert!(log.lock().unwrap().iter().any(|r| r.auth.is_some()));
        }
    }
}

#[test]
fn network_policy() {
    let (host, log) = serve(|_| ok(""));
    let mut req = request(&host);
    req.net.allow_private = false;
    assert!(matches!(err(&req), Error::Policy(_)));
    req.net.allow_private = true;
    req.net.plain_http = false;
    assert!(pull(&req).is_err());
    req.net.plain_http = true;
    req.net.registries = Some(vec!["docker.io".into()]);
    assert!(matches!(err(&req), Error::Policy(_)));
    for h in ["127.0.0.1:1", "localhost:1", "169.254.169.254", "[::1]:1", "2130706433.0"] {
        let mut r = PullRequest::new(format!("{h}/a:t"));
        r.timeout = Some(std::time::Duration::from_secs(5));
        if h == "2130706433.0" {
            assert!(pull(&r).is_err());
        } else {
            assert!(matches!(err(&r), Error::Policy(_)), "{h}: {:?}", err(&r));
        }
    }
    assert!(log.lock().unwrap().iter().all(|r| r.path.is_empty() || !r.path.starts_with("/v2")));
}

#[test]
fn a_listed_registry_still_pulls() {
    let (st, _) = image(&layers(), json!({}));
    let (host, log) = serve(move |r| lookup(&st, &r.path));
    let mut req = request(&host);
    req.net.registries = Some(vec![host.clone()]);
    pull(&req).unwrap();
    assert!(!log.lock().unwrap().is_empty());
    // Also where only the operator's word on this one host lets it be private.
    req.net.allow_private = false;
    req.net.private_origins = vec![host];
    pull(&req).unwrap();
}

#[test]
fn missing_platform_lists_alternatives() {
    let (st, _) = image(&layers(), json!({}));
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    let mut req = request(&host);
    req.platform = "linux/s390x".into();
    match err(&req) {
        Error::PlatformMissing { wanted, available } => {
            assert_eq!((wanted.as_str(), available), ("linux/s390x", vec!["linux/arm64/v8".to_string(), "linux/amd64".to_string()]))
        }
        e => panic!("{e}"),
    }
    // A mislabelled index entry is caught by the image config.
    req.platform = "linux/arm64".into();
    assert!(matches!(err(&req), Error::PlatformMissing { .. }));
    req.image = req.image.replace(":t", ":nope");
    assert!(matches!(err(&req), Error::NotFound(_)));
}

#[test]
fn tampering_and_limits() {
    let ls = layers();
    let target = ls[1].0.clone();
    let (st, _) = image(&ls, json!({}));
    let run = |f: Tamper, edit: &dyn Fn(&mut PullRequest)| {
        let st = st.clone();
        let (host, _) = serve(move |r| f(&r.path, lookup(&st, &r.path)));
        let mut req = request(&host);
        edit(&mut req);
        err(&req)
    };
    let t = target.clone();
    let flip = Box::new(move |_: &str, mut r: Reply| {
        if r.body == t {
            r.body[50] ^= 1;
        }
        r
    });
    assert!(matches!(run(flip, &|_| {}), Error::DigestMismatch { .. }));
    let t = target.clone();
    let longer = Box::new(move |_: &str, mut r: Reply| {
        if r.body == t {
            r.body.push(0);
        }
        r
    });
    assert!(matches!(run(longer, &|_| {}), Error::Protocol(_)));
    let man = Box::new(|p: &str, mut r: Reply| {
        if p.contains("manifests/sha256") {
            r.body.push(b' ');
        }
        r
    });
    assert!(matches!(run(man, &|_| {}), Error::DigestMismatch { .. }));
    assert!(matches!(run(Box::new(|_, r| r), &|q| q.max_bytes = 100), Error::Limit(_)));
    assert!(matches!(run(Box::new(|_, r| r), &|q| q.max_unpacked_bytes = 50_000), Error::Limit(_)));
    assert!(matches!(run(Box::new(|_, r| r), &|q| q.max_entries = 2), Error::Limit(_)));

    // Bomb: 64 MiB of zeros in a few KiB; and a wrong diff id.
    let bomb = T::new().file("z", &vec![0; 64 << 20]).end();
    let (st, _) = image(&[(gz(&bomb), bomb.clone())], json!({}));
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    let mut req = request(&host);
    req.max_unpacked_bytes = 10 << 20;
    assert!(matches!(err(&req), Error::Limit(_)));
    let (st, _) = image(&[(gz(&bomb), b"other".to_vec())], json!({}));
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    assert!(matches!(err(&request(&host)), Error::DigestMismatch { .. }));
    // Corrupt compression that matches its digest.
    let mut z = gz(&ls[0].1);
    let n = z.len() / 2;
    z.truncate(n);
    let (st, _) = image(&[(z, ls[0].1.clone())], json!({}));
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    assert!(matches!(err(&request(&host)), Error::Layer(_)));
}

/// Each of many entries makes the unpacker look at each of many files: small to send, long to do.
fn slow(n: usize) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut t = T::new();
    for i in 0..n {
        t = t.file(&format!("d/{i}"), b"");
    }
    for _ in 0..n {
        t = t.file("d/.wh..wh..opq", b"");
    }
    let t = t.end();
    vec![(gz(&t), t)]
}

#[test]
fn unpacking_has_a_limit_of_time_and_of_work() {
    let (st, _) = image(&slow(20_000), json!({}));
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    let mut req = request(&host);
    req.max_entries = 50_000;
    let t = std::time::Instant::now();
    assert!(matches!(err(&req), Error::Limit(_)));
    println!("work: {:?}", t.elapsed());
    req.max_entries = 2_000_000;
    req.timeout = Some(std::time::Duration::from_secs(1));
    let t = std::time::Instant::now();
    assert!(matches!(err(&req), Error::Limit(_)));
    assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
}

/// Every name in the way counts, those in the targets of links too. Here one path leads through 40 links with 2,000 names each.
#[test]
fn links_on_the_way_are_work() {
    let chain = |kind: &str, linked: bool| {
        let mut t = T::new().dir("d", 0o755).file("d/f", b"");
        for i in 0..40 {
            let to = if i == 0 { "d".to_string() } else { format!("l{}", i - 1) };
            // A target longer than 100 bytes needs an extended header.
            let to = if linked { "./".repeat(2000) + &to } else { "d".into() };
            t = t.pax(&[("linkpath", &to)]).symlink(&format!("l{i}"), "x");
        }
        for i in 0..5_000 {
            t = match kind {
                "file" => t.file(&format!("l39/{i}"), b""),
                "hard link" => t.link(&format!("h{i}"), "l39/f"),
                _ => t.file(&format!("l39/.wh.{i}"), b""),
            };
        }
        let t = t.end();
        vec![(gz(&t), t)]
    };
    for kind in ["file", "hard link", "whiteout"] {
        for linked in [false, true] {
            let (st, _) = image(&chain(kind, linked), json!({}));
            let (host, _) = serve(move |r| lookup(&st, &r.path));
            let mut req = request(&host);
            req.max_entries = 10_000;
            let t = std::time::Instant::now();
            let r = pull(&req);
            println!("{kind}, links {linked}: {:?}", t.elapsed());
            match r {
                Ok(_) => assert!(!linked, "{kind}: accepted"),
                Err(e) => assert!(linked && e.to_string().contains("too much work"), "{kind}: {e}"),
            }
        }
    }
}

#[test]
fn retries_transient_failures() {
    let (st, _) = image(&layers(), json!({}));
    let n = AtomicU32::new(0);
    let (host, _) = serve(move |r| {
        let mut p = lookup(&st, &r.path);
        match n.fetch_add(1, Ordering::Relaxed) {
            0 => Reply { status: 503, ..Default::default() },
            3 => {
                p.claim = Some(p.body.len());
                p.body.truncate(p.body.len() / 2);
                p
            }
            _ => p,
        }
    });
    pull(&request(&host)).unwrap();
    let (host, log) = serve(|_| Reply { status: 500, ..Default::default() });
    assert!(matches!(err(&request(&host)), Error::Http { status: 500, .. }));
    assert_eq!(log.lock().unwrap().len(), 4);
}

type Tamper = Box<dyn Fn(&str, Reply) -> Reply + Send + Sync>;

/// `tests/data/layer.tar.zst` was made by the reference `zstd -19`; the diff id checks every byte.
#[test]
fn reference_zstd_stream() {
    let z = std::fs::read("tests/data/layer.tar.zst").unwrap();
    let sum = std::fs::read_to_string("tests/data/layer.tar.sha256").unwrap();
    let (mut st, _) = image(&[(z, vec![])], json!({}));
    // Rebuild config and manifests around the known diff id.
    let empty = snowglob_mold::Digest::of(b"").hex;
    let edit = |st: &mut Store, kind: &str, from: &str, to: &str| {
        let key = st.iter().find(|(k, v)| k.starts_with(kind) && String::from_utf8_lossy(v).contains(from)).unwrap().0.clone();
        let old = st.remove(&key).unwrap();
        let new = String::from_utf8(old.clone()).unwrap().replace(from, to).into_bytes();
        let (a, b) = (snowglob_mold::Digest::of(&old).hex, snowglob_mold::Digest::of(&new).hex);
        st.insert(if key.ends_with("/t") { key } else { format!("{kind}/sha256:{b}") }, new);
        (a, b)
    };
    let (a, b) = edit(&mut st, "blobs", &empty, sum.trim());
    let (a, b) = edit(&mut st, "manifests", &a, &b);
    edit(&mut st, "manifests", &a, &b);
    let (host, _) = serve(move |r| lookup(&st, &r.path));
    let img = pull(&request(&host)).unwrap();
    assert!(img.fs.usage().inodes > 1);
}

#[test]
fn a_mirror_stands_in_for_docker_hub_only() {
    let (st, digest) = image(&layers(), json!({}));
    let (host, log) = serve(move |r| lookup(&st, &r.path.replace("/v2/library/thing/", "/v2/a/b/")));
    let mut req = request(&host);
    req.net.docker_mirror = Some(host.clone());
    req.image = "thing:t".into();
    let img = pull(&req).unwrap();
    assert_eq!(img.digest, digest);
    assert!(log.lock().unwrap().iter().all(|r| r.path.starts_with("/v2/library/thing/")));

    // Images of other registries do not go there.
    let n = log.lock().unwrap().len();
    req.image = "127.0.0.1:1/a/b:v1".into();
    err(&req);
    assert_eq!(log.lock().unwrap().len(), n);
    // The list of permitted registries names where an image belongs, not where it is copied from.
    req.net.registries = Some(vec!["ghcr.io".into()]);
    req.image = "thing:t".into();
    assert!(matches!(err(&req), Error::Policy(_)));
    req.net.registries = None;
    req.net.docker_mirror = Some("bad host/x".into());
    assert!(matches!(err(&req), Error::InvalidReference(_)));
    assert_eq!(log.lock().unwrap().len(), n);
}

#[test]
fn a_mirror_never_sees_credentials() {
    let r = snowglob_mold::Reference::parse("thing:v1").unwrap();
    let basic = Auth::Basic { username: "u".into(), password: "p".into() };
    assert_eq!(r.host_for(&Auth::Anonymous, Some("m.example")), "m.example");
    assert_eq!(r.host_for(&basic, Some("m.example")), "registry-1.docker.io");
    assert_eq!(r.host_for(&Auth::Bearer("t".into()), Some("m.example")), "registry-1.docker.io");
}
