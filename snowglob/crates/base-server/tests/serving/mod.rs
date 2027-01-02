//! What the end-to-end tests of the server share: a real server process running the scripted guest (examples/fakeserve), its
//! client, and helpers. Each tests/server_*.rs is one subject; they were one file, tests/server.rs, until December 2026.
pub use snowglob_base_server::auth::{Auth, Limits};
pub use snowglob_base_server::run::Client;
pub use snowglob_base_server::session::rec;
pub use snowglob_base_server::util::J;
pub use snowglob_base_server::wal;
pub use std::io::{Read, Write};
pub use std::net::TcpStream;
pub use std::path::PathBuf;
pub use std::process::{Child, Command, Stdio};
pub use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
pub use std::sync::{Arc, Mutex};
pub use std::time::{Duration, Instant};

#[path = "../fail/mod.rs"]
pub mod fail;
pub use fail::{Call, Failing};
#[path = "../ports/mod.rs"]
pub mod ports;
pub use ports::free_port;

#[path = "../../../children.rs"]
pub mod children;
#[path = "../../../not_run.rs"]
pub mod not_run;
pub use not_run::{does_not_apply, not_run};

pub struct Server {
    pub child: Child,
    pub dir: PathBuf,
    pub port: u16,
    pub key: String,
    pub mode: &'static str,
}
impl Server {
    pub fn new(name: &str, mode: &'static str) -> Server {
        Server::new_with(name, mode, |_| ())
    }
    /// The same, with something more for its command.
    pub fn new_with(name: &str, mode: &'static str, more: impl Fn(&mut Command)) -> Server {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let l = Limits { rps: 1e9, burst: 1e9, in_flight: 1000, max_keys: 10 };
        let a = Auth::open(Some(&dir), "local", l).unwrap();
        // The operator's: it may manage the tenant, sign in to the console, see its keys and build templates.
        let key = a.add_with("test", false, true, None).0;
        a.save().unwrap();
        let port = free_port();
        let child = Server::start_with(&dir, port, mode, more);
        Server { child, dir, port, key, mode }
    }
    pub fn start(dir: &PathBuf, port: u16, mode: &str) -> Child {
        Server::start_with(dir, port, mode, |_| ())
    }
    /// The scripted server (examples/fakeserve), built from this code before it is used.
    pub fn binary() -> PathBuf {
        fakeserve()
    }
    pub fn start_with(dir: &PathBuf, port: u16, mode: &str, more: impl Fn(&mut Command)) -> Child {
        // A scripted machine that keeps the pages that didn't change, as a real one does.
        // Not with SNOWGLOB_STORE=tree: these are about checkpoints, and each.rs starts its own servers without it.
        let (mode, kept) = mode.strip_prefix("kept-").map_or((really(mode), false), |m| (m, true));
        let bin = Server::binary();
        let log = std::fs::File::options().create(true).append(true).open(dir.with_extension("log")).unwrap();
        let mut c = Command::new(bin);
        c.arg(dir).arg(port.to_string()).arg(mode).stdout(Stdio::null()).stderr(log);
        if let Some(mode) = mode.strip_prefix("tight-") {
            // Few descriptors, so that a test can use them up.
            let exe = c.get_program().to_owned();
            c = Command::new("sh");
            let log = std::fs::File::options().append(true).open(dir.with_extension("log")).unwrap();
            c.args(["-c", "ulimit -n 1024; exec \"$@\"", "sh"])
                .arg(exe)
                .arg(dir)
                .arg(port.to_string())
                .arg(mode)
                .stdout(Stdio::null())
                .stderr(log);
        }
        if kept {
            // And a checkpoint after nearly each command, so that commands come while one is written.
            c.env("SNOWGLOB_FAKE_KEEPS", "1").env("SNOWGLOB_FAKE_CKPT_WORK", "10");
        }
        more(&mut c);
        let mut c = c.spawn().unwrap();
        let t = Instant::now();
        // An answer, not only an open port: it listens before it has read its data, and if it dies then, all a test sees is a
        // connection that is reset.
        let answers = || -> std::io::Result<bool> {
            let mut c = TcpStream::connect(("127.0.0.1", port))?;
            c.set_read_timeout(Some(Duration::from_secs(1)))?;
            c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")?;
            Ok(c.read(&mut [0; 16])? > 0)
        };
        while !answers().unwrap_or(false) {
            assert!(t.elapsed() < Duration::from_secs(30), "server did not start: {}", log_of(dir));
            assert!(c.try_wait().unwrap().is_none(), "server died at start: {}", log_of(dir));
            std::thread::sleep(Duration::from_millis(5));
        }
        c
    }
    pub fn crash(&mut self) {
        // SIGKILL: no handler, no flush.
        self.child.kill().unwrap();
        self.child.wait().unwrap();
    }
    pub fn restart(&mut self) {
        self.child = Server::start(&self.dir, self.port, self.mode);
    }
    /// The same, with something more for its command.
    pub fn restart_with(&mut self, more: impl Fn(&mut Command)) {
        self.child = Server::start_with(&self.dir, self.port, self.mode, more);
    }
    pub fn client(&self) -> Client {
        Client::new(&format!("127.0.0.1:{}", self.port), &self.key).unwrap()
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        // How it ended by itself, if it did: a server that a signal stopped leaves an empty log.
        let gone = self.child.try_wait();
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!("--- server on port {}, ended before the test: {gone:?}, log ---\n{}", self.port, log_of(&self.dir));
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
            let _ = std::fs::remove_file(self.dir.with_extension("log"));
        }
    }
}
/// With SNOWGLOB_STORE=tree, all of these tests use the other store.
pub fn really(mode: &str) -> &str {
    let tree = std::env::var("SNOWGLOB_STORE").is_ok_and(|s| s == "tree") && mode == "delta";
    if tree {
        "tree"
    } else {
        mode
    }
}
pub fn log_of(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.with_extension("log")).unwrap_or_default()
}
pub fn exec(c: &mut Client, s: &str, cmd: &str) -> std::io::Result<(i64, String)> {
    let q = format!("{{\"command\":{},\"create_if_missing\":true}}", J::from(cmd));
    let (st, b) = c.call("POST", &format!("/v1/sessions/{s}/exec"), q.as_bytes())?;
    let j = J::parse(&b).map_err(std::io::Error::other)?;
    if st != 200 {
        return Err(std::io::Error::other(format!("{st}: {j}")));
    }
    let r = j.get("result");
    Ok((r.get("exit_code").u64().map_or(-1, |v| v as i64), r.get("output").str().unwrap_or("").into()))
}

/// The ports at which this process waits for connections.
pub fn listening(pid: u32) -> Vec<u16> {
    let own: Vec<String> = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .unwrap()
        .filter_map(|f| {
            Some(std::fs::read_link(f.ok()?.path()).ok()?.to_str()?.strip_prefix("socket:[")?.trim_end_matches(']').to_string())
        })
        .collect();
    let mut l = vec![];
    for f in ["tcp", "tcp6"] {
        for line in std::fs::read_to_string(format!("/proc/{pid}/net/{f}")).unwrap_or_default().lines().skip(1) {
            let w: Vec<&str> = line.split_whitespace().collect();
            if w[3] == "0A" && own.iter().any(|i| i == w[9]) {
                l.push(u16::from_str_radix(w[1].rsplit(':').next().unwrap(), 16).unwrap());
            }
        }
    }
    l.sort();
    l
}

pub fn fork(c: &mut Client, s: &str, body: &str) -> (u16, J) {
    let (st, b) = c.call("POST", &format!("/v1/sessions/{s}/fork"), body.as_bytes()).unwrap();
    (st, J::parse(&b).unwrap())
}
pub fn forks(name: &str, mode: &'static str) {
    let mut s = Server::new(name, mode);
    let mut c = s.client();
    let c = &mut c;
    exec(c, "p", "append /work/f 1; cd /tmp; export K v").unwrap();
    c.call("POST", "/v1/sessions/p/branch", b"{\"name\":\"b\"}").unwrap();
    exec(c, "p", "append /work/f 2").unwrap();
    let (st, j) = fork(c, "p", "{\"session_id\":\"a\"}");
    assert!(st == 200 && j.get("created").bool() && j.get("session_id").str() == Some("a") && j.get("cwd").str() == Some("/tmp"), "{j}");
    assert_eq!(fork(c, "p", "{\"session_id\":\"b\",\"branch\":\"b\"}").0, 200);
    for (body, want) in [
        ("{\"session_id\":\"a\"}", 409),
        ("{\"branch\":\"none\"}", 404),
        ("{\"session_id\":\"../x\"}", 400),
        ("{\"session_id\":7}", 400),
        ("{\"exact\":1}", 400),
    ] {
        assert_eq!(fork(c, "p", body).0, want, "{body}");
    }
    assert_eq!(fork(c, "none", "{}").0, 404);
    // Without a name it gets one.
    let anon = fork(c, "p", "{}").1.get("session_id").str().unwrap().to_string();
    // Random bytes: the exact copy repeats the parent's, the others draw their own.
    assert_eq!(fork(c, "p", "{\"session_id\":\"x\",\"exact\":true}").0, 200);
    let mut draw = |n: &str| exec(c, n, "rand").unwrap().1;
    let (p, x, a, b, n) = (draw("p"), draw("x"), draw("a"), draw("b"), draw(&anon));
    assert_eq!(p, x);
    assert!(p != a && p != b && a != b && a != n && p != n);
    // All go their own way, with and without the parent.
    exec(c, "a", "append /work/f a").unwrap();
    exec(c, "p", "append /work/f p").unwrap();
    assert_eq!(c.call("DELETE", "/v1/sessions/p", b"").unwrap().0, 200);
    exec(c, "b", "append /work/f b").unwrap();
    for _ in 0..3 {
        s.crash();
        s.restart();
        let c = &mut s.client();
        for (n, want) in [("a", "12a"), ("b", "1b"), ("x", "12"), (&*anon, "12")] {
            assert_eq!(exec(c, n, "cat /work/f; echo $K").unwrap().1, format!("{want}v\n"), "{n}");
        }
        assert!(exec(c, "p", "cat /work/f").unwrap().1.is_empty(), "the parent stays deleted");
        c.call("DELETE", "/v1/sessions/p", b"").unwrap();
    }
    // While a command runs, it goes on in both.
    let key = s.key.clone();
    let port = s.port;
    let t = std::thread::spawn(move || {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        exec(&mut c, "run", "append /work/f 1; sleep 5000; append /work/f 2").unwrap()
    });
    let c = &mut s.client();
    let within = |mut f: Box<dyn FnMut() -> String + '_>, want: &str| {
        let (t0, mut got) = (Instant::now(), f());
        while got != want {
            assert!(t0.elapsed() < Duration::from_secs(20), "{got:?} instead of {want:?}");
            std::thread::sleep(Duration::from_millis(50));
            got = f();
        }
    };
    // Until it has begun there is nothing to see.
    let begun = || {
        c.call("DELETE", "/v1/sessions/run2", b"").unwrap();
        if fork(c, "run", "{\"session_id\":\"run2\"}").0 != 200 {
            return String::new();
        }
        exec(c, "run2", "cat /work/f").unwrap().1
    };
    within(Box::new(begun), "1");
    // Said without a clock, which would measure the host as well: 516 ms were too much once, beside eight writers to the disk.
    assert!(!t.is_finished(), "the copy and its first command waited for the command that runs");
    c.call("DELETE", "/v1/sessions/run2", b"").unwrap();
    assert_eq!(fork(c, "run", "{\"session_id\":\"run3\"}").0, 200);
    assert!(!t.is_finished(), "the second copy waited");
    t.join().unwrap();
    assert_eq!(exec(c, "run", "cat /work/f").unwrap().1, "12");
    within(Box::new(|| exec(c, "run3", "cat /work/f").unwrap().1), "12");
}
/// The system call filters and names of all threads of a process.
pub fn threads(pid: u32) -> Vec<(String, u32)> {
    let field = |t: &str, k: &str| t.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
    std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .flatten()
        .filter_map(|t| std::fs::read_to_string(t.path().join("status")).ok())
        .map(|t| (field(&t, "Name:"), field(&t, "Seccomp_filters:").parse().unwrap_or(0)))
        .collect()
}

/// A request without a client library: what a stranger sends. The whole answer, without the time of the day.
pub fn raw(port: u16, text: &str) -> String {
    let mut t = TcpStream::connect(("127.0.0.1", port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    t.write_all(text.as_bytes()).unwrap();
    let mut b = vec![];
    let _ = t.read_to_end(&mut b);
    String::from_utf8_lossy(&b).into_owned()
}
/// `GET path` with these header lines.
pub fn get(port: u16, path: &str, more: &str) -> String {
    raw(port, &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{more}\r\n"))
}
pub const LIMITS: Limits = Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys: 10 };
/// A tenant that exists and whose process nobody has started yet. Its key.
pub fn tenant(s: &Server, t: &str) -> String {
    let d = snowglob_base_server::front::tenant_dir(&s.dir, t);
    std::fs::create_dir_all(&d).unwrap();
    let a = Auth::open(Some(&d), t, LIMITS).unwrap();
    let k = a.add_with("test", false, true, None).0;
    a.save().unwrap();
    std::thread::sleep(Duration::from_millis(150));
    k
}
/// Which tenants have a process.
pub fn running(s: &Server) -> Vec<String> {
    let mut l = vec![];
    for e in std::fs::read_dir("/proc").unwrap().flatten() {
        let c = std::fs::read_to_string(e.path().join("cmdline")).unwrap_or_default();
        let a: Vec<&str> = c.split('\0').collect();
        if let Some(i) = a.iter().position(|x| *x == "--worker").filter(|_| c.contains(s.dir.to_str().unwrap())) {
            l.push(a[i + 1].to_string());
        }
    }
    l.sort();
    l.dedup();
    l
}

/// What was acknowledged is there, in order, and nothing that was never asked for.
pub fn right(got: &str, told: &[(u32, bool)], who: &str) {
    let got: Vec<u32> = got.split_terminator(',').map(|n| n.parse().unwrap()).collect();
    assert!(got.windows(2).all(|w| w[0] < w[1]), "{who}: out of order or repeated: {got:?}");
    let lost: Vec<u32> = told.iter().filter(|t| t.1 && got.binary_search(&t.0).is_err()).map(|t| t.0).collect();
    assert!(lost.is_empty(), "{who}: acknowledged and lost: {lost:?}");
}
pub fn services(s: &Server, name: &str) -> J {
    J::parse(&s.client().call("GET", &format!("/v1/sessions/{name}/services"), b"").unwrap().1).unwrap()
}
/// Says `m` to the service of `name` and waits for the echo. Nothing of it is synced.
pub fn tell(s: &Server, name: &str, m: &str) -> TcpStream {
    let port = services(s, name).get("services").arr()[0].get("tap_port").u64().unwrap() as u16;
    let mut t = TcpStream::connect(("127.0.0.1", port)).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let m = format!("unsynced {m}\n");
    t.write_all(m.as_bytes()).unwrap();
    let mut b = vec![0; m.len()];
    t.read_exact(&mut b).unwrap();
    assert_eq!(b, m.as_bytes());
    t
}
pub fn stream(s: &Server, name: &str, cmd: &str) -> TcpStream {
    let body = format!("{{\"command\":\"{cmd}\"}}");
    let q = format!(
        "POST /v1/sessions/{name}/exec/stream HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
        s.key,
        body.len()
    );
    let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    t.write_all(q.as_bytes()).unwrap();
    t
}
/// The cargo target directory that this test is built in: the one above `CARGO_TARGET_TMPDIR` that holds the profile directory
/// (`debug` or `release`) or `CACHEDIR.TAG`. Cargo 1.100 put test programs deeper below it (under `build/`), so a fixed number of
/// `parent()` steps no longer reaches it. `CACHEDIR.TAG` alone is not enough: a restored build cache may not carry it.
pub fn target_dir() -> PathBuf {
    let start = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
    let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
    let mut dir = start.as_path();
    loop {
        if dir.join("CACHEDIR.TAG").is_file() || dir.join(profile).is_dir() {
            return dir.to_path_buf();
        }
        match dir.parent() {
            Some(p) => dir = p,
            None => panic!("no cargo target directory above {}", start.display()),
        }
    }
}

/// The scripted server, built now with this test's profile and features where cargo runs the test: `cargo test --test X` builds no
/// examples, and an older one would test old code. Its place comes from the target directory (target/hostile too), not from this test's
/// own program, which cargo 1.100 put elsewhere. Without cargo, the one that was built.
pub fn fakeserve() -> PathBuf {
    static BUILT: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    BUILT
        .get_or_init(|| {
            let target = target_dir();
            let profile = if cfg!(debug_assertions) { "debug" } else { "release" };
            if let Some(cargo) = std::env::var_os("CARGO") {
                let mut c = Command::new(cargo);
                c.args(["build", "--locked", "-q", "-p", env!("CARGO_PKG_NAME"), "--example", "fakeserve", "--target-dir"]).arg(&target);
                if profile == "release" {
                    c.arg("--release");
                }
                if cfg!(feature = "hostile") {
                    c.args(["--features", "hostile"]);
                }
                assert!(c.status().is_ok_and(|s| s.success()), "examples/fakeserve could not be built");
            }
            target.join(profile).join("examples/fakeserve")
        })
        .clone()
}
