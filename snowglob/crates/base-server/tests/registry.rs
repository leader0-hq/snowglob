//! Images from a registry of one's own. Such a registry is usually on a private address, which the server must not visit
//! for just anybody (a client could make it ask the host's neighbours), and it wants a login, which nobody should have to
//! put into a program. So the operator names it once, with `snowglob registry add`.
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};

use snowglob_base_server::util::{hex, sha256};

const SNOWGLOB: &str = env!("CARGO_BIN_EXE_snowglob");
/// `robot:s3cret`.
const LOGIN: &str = "Basic cm9ib3Q6czNjcmV0";

/// An image with one file: its manifest, its configuration and its only layer, each with its digest.
fn image() -> [(String, Vec<u8>); 3] {
    let mut tar = vec![0u8; 512];
    let mut put = |at: usize, s: &str| tar[at..at + s.len()].copy_from_slice(s.as_bytes());
    [(0, "hello"), (100, "0000644\0"), (108, "0000000\0"), (116, "0000000\0"), (124, "00000000003\0"), (136, "00000000000\0")]
        .iter()
        .for_each(|x| put(x.0, x.1));
    [(148, "        "), (156, "0"), (257, "ustar\x0000")].iter().for_each(|x| put(x.0, x.1));
    let sum: u32 = tar.iter().map(|b| *b as u32).sum();
    tar[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    tar.extend(b"hi\n");
    tar.resize(4 * 512, 0);
    let digest = |b: &[u8]| format!("sha256:{}", hex(&sha256(b)));
    let arch = if cfg!(feature = "native") { "amd64" } else { "riscv64" };
    let config =
        format!(r#"{{"os":"linux","architecture":"{arch}","config":{{}},"rootfs":{{"diff_ids":["{}"]}}}}"#, digest(&tar)).into_bytes();
    let item = |b: &[u8]| format!(r#"{{"mediaType":"x","digest":"{}","size":{}}}"#, digest(b), b.len());
    let manifest = format!(r#"{{"schemaVersion":2,"config":{},"layers":[{}]}}"#, item(&config), item(&tar)).into_bytes();
    [manifest, config, tar].map(|b| (digest(&b), b))
}
/// A registry with that image as `team/app:1`. Returns its address and the Authorization headers it saw.
fn registry() -> (String, Arc<Mutex<Vec<String>>>) {
    registry_over(|s, answer| answer(&mut { s }))
}
trait Both: Read + Write {}
impl<T: Read + Write> Both for T {}
/// The same, where `over` makes of each connection the stream that is spoken on.
fn registry_over(over: impl Fn(TcpStream, &dyn Fn(&mut dyn Both)) + Send + 'static) -> (String, Arc<Mutex<Vec<String>>>) {
    let [(_, m), blobs @ ..] = image();
    let mut files = vec![("manifests/1".to_string(), m)];
    files.extend(blobs.map(|(d, b)| (format!("blobs/{d}"), b)));
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let (host, seen) = (l.local_addr().unwrap().to_string(), Arc::new(Mutex::new(vec![])));
    let log = seen.clone();
    let answer = move |s: &mut dyn Both| {
        let mut lines = BufReader::new(&mut *s).lines().map_while(Result::ok).take_while(|l| !l.is_empty());
        let path = lines.next().and_then(|l| l.split(' ').nth(1).map(String::from)).unwrap_or_default();
        let auth =
            lines.filter_map(|l| l.split_once(": ").filter(|h| h.0.eq_ignore_ascii_case("authorization")).map(|h| h.1.to_string())).last();
        log.lock().unwrap().extend(auth.clone());
        let found = path.strip_prefix("/v2/team/app/").and_then(|p| files.iter().find(|f| f.0 == p));
        let (status, more, body) = match found {
            _ if auth.as_deref() != Some(LOGIN) => (401, "www-authenticate: Basic realm=\"x\"\r\n", &[][..]),
            Some(f) => (200, "", &f.1[..]),
            None => (404, "", &[][..]),
        };
        let _ = write!(s, "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n{more}\r\n", body.len())
            .and_then(|_| s.write_all(body))
            .and_then(|_| s.flush());
    };
    std::thread::spawn(move || l.incoming().flatten().for_each(|s| over(s, &answer)));
    (host, seen)
}
/// A registry behind TLS for `name`, and its certificate.
fn registry_with_tls(name: &str) -> (String, Arc<Mutex<Vec<String>>>, String) {
    use rustls::pki_types::{pem::PemObject, PrivateKeyDer};
    let c = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    let key = PrivateKeyDer::from_pem_slice(c.signing_key.serialize_pem().as_bytes()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider).with_safe_default_protocol_versions().unwrap().with_no_client_auth();
    let config = Arc::new(config.with_single_cert(vec![c.cert.der().clone()], key).unwrap());
    let (host, seen) = registry_over(move |s, answer| {
        let mut s = rustls::StreamOwned::new(rustls::ServerConnection::new(config.clone()).unwrap(), s);
        answer(&mut s);
        s.conn.send_close_notify();
        let _ = s.flush();
    });
    (host, seen, c.cert.pem())
}
/// A proxy that takes every CONNECT to `to`. Returns its address and the heads of the requests it saw.
fn proxy(to: String) -> (String, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let (host, seen) = (l.local_addr().unwrap().to_string(), Arc::new(Mutex::new(vec![])));
    let log = seen.clone();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            // Byte by byte: what follows the head belongs to the other end.
            let (mut head, mut b) = (vec![], [0u8; 1]);
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut b).is_ok_and(|n| n == 1) {
                head.push(b[0]);
            }
            log.lock().unwrap().push(String::from_utf8_lossy(&head).into_owned());
            let mut there = TcpStream::connect(&to).unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
            let (mut from, mut back) = (s.try_clone().unwrap(), there.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from, &mut there).and_then(|_| there.shutdown(std::net::Shutdown::Write)));
            std::thread::spawn(move || std::io::copy(&mut back, &mut s).and_then(|_| s.shutdown(std::net::Shutdown::Write)));
        }
    });
    (host, seen)
}
fn snowglob(dir: &PathBuf, args: &[&str], input: &str) -> Output {
    snowglob_with(dir, args, input, &[])
}
/// With these in the environment, and no proxy but one of them.
fn snowglob_with(dir: &PathBuf, args: &[&str], input: &str, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(SNOWGLOB);
    c.args(args).arg("--data").arg(dir).env_remove("SNOWGLOB_ENGINE").env_remove("SNOWGLOB_DOCKER_MIRROR").env("HOME", dir);
    for v in ["ALL_PROXY", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY"] {
        c.env_remove(v).env_remove(v.to_lowercase());
    }
    c.envs(env.iter().copied());
    let mut c = c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    // One that refuses its arguments does not read.
    let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
    c.wait_with_output().unwrap()
}
fn text(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}
fn place(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("snowglob-registry-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn a_registry_of_ones_own() {
    let (dir, (host, seen)) = (place("own"), registry());
    let image = format!("{host}/team/app:1");
    // The control: nobody has allowed it, so it is not even asked, and the message says who can change that.
    let o = snowglob(&dir, &["pull", &image], "");
    assert!(!o.status.success() && text(&o).contains(&format!("snowglob registry add {host}")), "{}", text(&o));
    assert!(seen.lock().unwrap().is_empty());

    // Allowed, but with the wrong password.
    let o = snowglob(&dir, &["registry", "add", &host, "--user", "robot", "--plain-http"], "wrong\n");
    assert!(o.status.success(), "{}", text(&o));
    let o = snowglob(&dir, &["pull", &image], "");
    assert!(!o.status.success() && text(&o).contains("access denied"), "{}", text(&o));

    // Adding it again replaces what was there.
    assert!(snowglob(&dir, &["registry", "add", &host, "--user", "robot", "--plain-http"], "s3cret\n").status.success());
    let o = snowglob(&dir, &["pull", &image], "");
    assert!(o.status.success() && text(&o).contains("files"), "{}", text(&o));

    // The password is readable for this user only, and never shown.
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(dir.join("registries.json")).unwrap().permissions().mode() & 0o777, 0o600);
    let o = snowglob(&dir, &["registry", "list"], "");
    assert!(text(&o).contains(&host) && text(&o).contains("robot") && !text(&o).contains("s3cret"), "{}", text(&o));

    // Another registry gets neither the permission nor the login.
    let (other, seen) = registry();
    let o = snowglob(&dir, &["pull", &format!("{other}/team/app:1")], "");
    assert!(!o.status.success() && seen.lock().unwrap().is_empty(), "{}", text(&o));

    assert!(snowglob(&dir, &["registry", "remove", &host], "").status.success());
    std::fs::remove_dir_all(dir.join("blobs")).unwrap();
    assert!(!snowglob(&dir, &["pull", &image], "").status.success());
    assert!(!snowglob(&dir, &["registry", "remove", &host], "").status.success(), "there is none any more");
    std::fs::remove_dir_all(dir).unwrap();
}

/// The same image, fetched and unpacked in a process of its own (`snowglob pull --helper`, which is how a confined server pulls): the
/// login reaches the registry through the helper, the files are there, and nothing of the helper stays where it worked. Where this
/// runs as root, the helper ran as another user (a review of pull request 101, A), and the server still read what it wrote.
#[test]
fn an_image_of_ones_own_through_the_helper() {
    let (dir, (host, seen)) = (place("helper"), registry());
    let image = format!("{host}/team/app:1");
    assert!(snowglob(&dir, &["registry", "add", &host, "--user", "robot", "--plain-http"], "s3cret\n").status.success());
    let o = snowglob(&dir, &["pull", &image, "--helper"], "");
    assert!(o.status.success() && text(&o).contains("files"), "{}", text(&o));
    assert!(seen.lock().unwrap().iter().any(|h| h == LOGIN), "the login went with the request: {:?}", seen.lock().unwrap());
    assert_eq!(std::fs::read_dir(dir.join("unpack")).unwrap().count(), 0, "the page file stays");
    std::fs::remove_dir_all(dir).unwrap();
}

/// `HTTPS_PROXY` and `NO_PROXY` of the server hold for its pulls, also where a process of its own fetches the image: that one starts
/// with no environment, so it knows them only if the server says them. The registry's name is one that nobody can look up: the image
/// comes through the proxy or not at all.
#[test]
fn the_proxy_of_the_server_is_used_by_the_helper() {
    let dir = place("proxied");
    let (host, seen, pem) = registry_with_tls("registry.invalid");
    let (proxy, asked) = proxy(host);
    let ca = dir.join("ca.pem");
    std::fs::write(&ca, pem).unwrap();
    assert!(snowglob(&dir, &["registry", "add", "registry.invalid", "--user", "robot"], "s3cret\n").status.success());
    let url = format!("http://guest:p%40ss@{proxy}");
    let url = url.as_str();
    let pull = |how: &[&str], env: &[(&str, &str)]| {
        let env = [&[("SSL_CERT_FILE", ca.to_str().unwrap())], env].concat();
        snowglob_with(&dir, &[&["pull", "registry.invalid/team/app:1"], how].concat(), "", &env)
    };
    for how in [&["--helper"][..], &[]] {
        // The controls: without a proxy, and for a host that the operator takes out, nobody asks it.
        for env in [&[][..], &[("HTTPS_PROXY", url), ("NO_PROXY", "other.invalid,registry.invalid")]] {
            let o = pull(how, env);
            assert!(!o.status.success(), "{how:?} {env:?}: {}", text(&o));
            assert!(asked.lock().unwrap().is_empty() && seen.lock().unwrap().is_empty(), "{how:?} {env:?}");
        }
        let o = pull(how, &[("HTTPS_PROXY", url), ("NO_PROXY", "other.invalid")]);
        assert!(o.status.success() && text(&o).contains("files"), "{how:?}: {}", text(&o));
        assert!(!text(&o).contains("p%40ss") && !text(&o).contains("p@ss"), "{}", text(&o));
        let asked = std::mem::take(&mut *asked.lock().unwrap());
        // `guest:p@ss`, and nothing of the login for the registry, which goes through TLS.
        let login = "proxy-authorization: basic z3vlc3q6cebzcw==";
        assert!(!asked.is_empty() && asked.iter().all(|h| h.starts_with("CONNECT registry.invalid:443 ")), "{how:?}: {asked:?}");
        assert!(asked.iter().all(|h| h.to_lowercase().contains(login) && !h.contains(LOGIN)), "{how:?}: {asked:?}");
        assert!(std::mem::take(&mut *seen.lock().unwrap()).iter().any(|h| h == LOGIN), "{how:?}");
        std::fs::remove_dir_all(dir.join("blobs")).unwrap();
    }
    std::fs::remove_dir_all(dir).unwrap();
}

/// The same where the data directory lies in one that only its owner may enter, as root's default does (/root is 0700): the
/// helper of a root server is another user, and is given its places by the starter, which opened them while it was root.
#[test]
fn an_image_through_the_helper_from_a_closed_home() {
    use std::os::unix::fs::PermissionsExt;
    let (top, (host, _)) = (place("closed"), registry());
    let home = top.join("home");
    std::fs::create_dir_all(&home).unwrap();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = home.join("data");
    let image = format!("{host}/team/app:1");
    assert!(snowglob(&dir, &["registry", "add", &host, "--user", "robot", "--plain-http"], "s3cret\n").status.success());
    let o = snowglob(&dir, &["pull", &image, "--helper"], "");
    assert!(o.status.success() && text(&o).contains("files"), "{}", text(&o));
    std::fs::remove_dir_all(top).unwrap();
}

/// A login must never be dropped or sent elsewhere because something was written wrongly.
#[test]
fn what_is_unclear_is_refused() {
    let (dir, (host, seen)) = (place("unclear"), registry());
    for (args, input) in [
        (vec!["add", "https://reg.example"], ""),
        (vec!["add", "reg.example/team"], ""),
        (vec!["add", "user@reg.example"], ""),
        (vec!["add", &host, "--user", "robot"], ""),
        (vec!["add", &host, "--user", "a:b"], "x\n"),
        (vec!["add", &host, "--password", "x"], ""),
        (vec!["add", "docker.io", "--plain-http"], ""),
    ] {
        let o = snowglob(&dir, &[&["registry"], &args[..]].concat(), input);
        assert!(!o.status.success() && !dir.join("registries.json").exists(), "{args:?}: {}", text(&o));
    }
    // Not taken for an empty list: a pull without the login could get another image, or none.
    std::fs::write(dir.join("registries.json"), "{\"regis").unwrap();
    for args in [&["pull", &format!("{host}/team/app:1")][..], &["registry", "list"], &["registry", "add", &host]] {
        let o = snowglob(&dir, args, "");
        assert!(!o.status.success() && text(&o).contains("registries.json"), "{args:?}: {}", text(&o));
    }
    assert_eq!(std::fs::read_to_string(dir.join("registries.json")).unwrap(), "{\"regis");
    assert!(seen.lock().unwrap().is_empty());
    std::fs::remove_dir_all(dir).unwrap();
}

/// With `--multi` a customer's server looks only into its own directory. An image that was put anywhere else would be there, and be found
/// by nobody.
#[test]
fn an_image_from_a_file_can_belong_to_a_tenant() {
    let dir = place("tenant");
    let layout = dir.join("layout");
    std::fs::create_dir_all(layout.join("blobs/sha256")).unwrap();
    let [m, c, l] = image();
    let index = format!(r#"{{"schemaVersion":2,"manifests":[{{"mediaType":"x","digest":"{}","size":{}}}]}}"#, m.0, m.1.len());
    for (d, b) in [m, c, l] {
        std::fs::write(layout.join("blobs").join(d.replace(':', "/")), b).unwrap();
    }
    std::fs::write(layout.join("index.json"), index).unwrap();
    std::fs::write(layout.join("oci-layout"), r#"{"imageLayoutVersion": "1.0.0"}"#).unwrap();
    // As in the instructions: `docker save app | snowglob image load -`.
    let tar = Command::new("tar").arg("-C").arg(&layout).args(["-c", "."]).output().unwrap().stdout;
    let mut c = Command::new(SNOWGLOB)
        .args(["image", "load", "-", "--name", "piped", "--data"])
        .arg(&dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let _ = c.stdin.take().unwrap().write_all(&tar);
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success() && text(&o).contains("local:piped:latest"), "{}", text(&o));
    // A name with a registry (nobody is there): without `local:` it is that registry's image.
    assert!(snowglob(&dir, &["image", "load", layout.to_str().unwrap(), "--name", "127.0.0.1:1/app:1"], "").status.success());
    let o = snowglob(&dir, &["pull", "127.0.0.1:1/app:1"], "");
    assert!(!o.status.success() && text(&o).contains("loaded from a file: local:127.0.0.1:1/app:1"), "{}", text(&o));
    let layout = layout.to_str().unwrap();
    // Too large: which number to change, in the server's words and in those of the API.
    let o = snowglob(&dir, &["image", "load", layout, "--name", "large", "--image-mib", "0"], "");
    assert!(!o.status.success() && ["--image-mib", "size_mib", "0 MiB"].iter().all(|w| text(&o).contains(w)), "{}", text(&o));

    let o = snowglob(&dir, &["image", "load", layout, "--name", "app", "--tenant", "acme"], "");
    assert!(o.status.success() && text(&o).contains("local:app:latest"), "{}", text(&o));
    assert!(snowglob_base_server::front::tenant_dir(&dir, "acme").join("images").is_dir());
    let has = |args: &[&str]| text(&snowglob(&dir, &[&["image", "list"], args].concat(), "")).contains("local:app:latest");
    assert_eq!((has(&["--tenant", "acme"]), has(&["--tenant", "other"]), has(&[])), (true, false, false));
    assert!(!snowglob(&dir, &["image", "rm", "local:app:latest"], "").status.success(), "it is the tenant's");
    assert!(snowglob(&dir, &["image", "rm", "local:app:latest", "--tenant", "acme"], "").status.success());
    assert!(!has(&["--tenant", "acme"]));
    let o = snowglob(&dir, &["image", "load", layout, "--tenant", "../acme"], "");
    assert!(!o.status.success() && text(&o).contains("tenant names are"), "{}", text(&o));
    std::fs::remove_dir_all(dir).unwrap();
}

/// Whoever has the wrong file, or gives the wrong name, reads what is wrong with it and what to do.
#[test]
fn what_holds_no_image_is_said() {
    let dir = place("wrong");
    let file = |n: &str, b: &[u8]| {
        std::fs::write(dir.join(n), b).unwrap();
        dir.join(n).to_str().unwrap().to_string()
    };
    let [_, _, (_, tar)] = image();
    let save = "docker save";
    for (f, words) in [
        (dir.join("nothing.tar").to_str().unwrap().to_string(), ["nothing.tar", "No such file"]),
        (file("text", b"hello\n"), ["neither an archive of", save]),
        (file("noise", &[7; 3000]), ["neither an archive of", save]),
        // What `docker export` writes: the files of a container.
        (file("files.tar", &tar), ["docker export", save]),
        (file("cut.tar", &tar[..514]), ["ends too early", "copied"]),
    ] {
        let o = snowglob(&dir, &["image", "load", &f], "");
        assert!(
            !o.status.success() && words.iter().all(|w| text(&o).contains(w)) && !text(&o).contains("malformed layer"),
            "{f}: {}",
            text(&o)
        );
    }
    let o = snowglob(&dir, &["image", "frob"], "");
    assert!(text(&o).starts_with("snowglob: unknown operation frob: load, list or rm\n"), "{}", text(&o));
    std::fs::remove_dir_all(dir).unwrap();
}
