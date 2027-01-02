//! Tests on real machines. They pull images from a registry, so they only run when asked for: `--include-ignored`, and SNOWGLOB_REAL_DATA
//! names a directory to use; keep it to avoid downloading again. Without that the summary says "ignored" and not "ok".
//! Its `blobs` is the cache that all tests share, and gets what each one downloaded: copied to another machine alone (`cp -r DIR/blobs`,
//! without what the tests leave in it), it spares that machine the downloads.
use std::collections::HashMap;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use snowglob_base_server::auth::{Auth, Limits};
use snowglob_base_server::run::Client;
use snowglob_base_server::util::J;

mod fail;
use fail::{Call, Failing};
mod ports;
use ports::free_port as port;
use snowglob_storage::model;

#[path = "../../not_run.rs"]
mod not_run;
use not_run::{does_not_apply, not_run};

const SNOWGLOB: &str = env!("CARGO_BIN_EXE_snowglob");

fn data(name: &str) -> Option<PathBuf> {
    let d = std::env::var_os("SNOWGLOB_REAL_DATA").expect("set SNOWGLOB_REAL_DATA to a directory for images");
    let d = PathBuf::from(d).join(name);
    keep_new_blobs(&d.join("blobs"), &d.parent().unwrap().join("blobs"));
    for f in std::fs::read_dir(&d).into_iter().flatten().flatten().filter(|f| f.path().is_file()) {
        let _ = std::fs::remove_file(f.path());
    }
    let _ = std::fs::remove_dir_all(d.join("store"));
    // What was used of the day's bytes is kept there, and after some runs nothing would be left of them.
    let _ = std::fs::remove_dir_all(state_of(&d));
    std::fs::create_dir_all(&d).unwrap();
    // All tests share one download cache. Links, because the sandbox confines the server to its directory.
    if !d.join("blobs").is_dir() {
        let _ = Command::new("cp").arg("-rl").arg(d.parent().unwrap().join("blobs")).arg(d.join("blobs")).status();
    }
    Some(d)
}
/// What a test downloaded goes into the shared cache, so that the next test, and a copy of `SNOWGLOB_REAL_DATA/blobs` for another machine,
/// has it. Blobs are named by their digest and are checked again on every read; one that isn't finished is a `.tmp-` file, and is left.
fn keep_new_blobs(own: &std::path::Path, shared: &std::path::Path) {
    for algo in std::fs::read_dir(own).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(algo.path()).into_iter().flatten().flatten() {
            let (name, to) = (f.file_name(), shared.join(algo.file_name()));
            if name.to_string_lossy().starts_with('.') || !f.path().is_file() || to.join(&name).exists() {
                continue;
            }
            let _ = std::fs::create_dir_all(&to);
            let _ = std::fs::hard_link(f.path(), to.join(&name));
        }
    }
}
#[test]
fn what_a_test_downloads_is_shared() {
    let top = std::env::temp_dir().join(format!("snowglob-real-blobs-{}", std::process::id()));
    let (own, shared) = (top.join("one/blobs"), top.join("blobs"));
    std::fs::create_dir_all(own.join("sha256")).unwrap();
    std::fs::create_dir_all(shared.join("sha256")).unwrap();
    std::fs::write(own.join("sha256/aa"), "new").unwrap();
    std::fs::write(own.join("sha256/.tmp-1-2"), "half").unwrap();
    std::fs::write(shared.join("sha256/bb"), "old").unwrap();
    std::fs::write(own.join("sha256/bb"), "other").unwrap();
    keep_new_blobs(&own, &shared);
    let read = |p: &str| std::fs::read_to_string(shared.join(p)).ok();
    assert_eq!(read("sha256/aa").as_deref(), Some("new"), "a new download isn't shared");
    assert_eq!(read("sha256/.tmp-1-2"), None, "an unfinished download is shared");
    assert_eq!(read("sha256/bb").as_deref(), Some("old"), "one that is there already is replaced");
    std::fs::remove_dir_all(&top).unwrap();
}
/// Does the server hear the switches of the tests (`snowglob_flake::switch`)? As shipped it doesn't, and a test that sets one would test something else.
fn switches() -> bool {
    let has = cfg!(feature = "hostile");
    if !has {
        not_run("it sets switches, which only a build with the feature hostile has");
    }
    has
}
struct Server(Child, u16, String);
impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
/// All of these tests, with the other store.
fn tree() -> bool {
    std::env::var("SNOWGLOB_STORE").is_ok_and(|s| s == "tree")
}
fn serve(dir: &PathBuf, port: u16, key: &str) -> Server {
    serve_with(dir, port, key, &[])
}
fn serve_with(dir: &PathBuf, port: u16, key: &str, more: &[&str]) -> Server {
    serve_by(Command::new(SNOWGLOB), dir, port, key, more)
}
fn serve_by(mut c: Command, dir: &PathBuf, port: u16, key: &str, more: &[&str]) -> Server {
    c.args(["serve", "--listen", &format!("127.0.0.1:{port}"), "--data"]).arg(dir).args(more).env("SNOWGLOB_DEBUG_TIMEOUTS", "1");
    // That store is for sessions that last.
    if tree() && !more.contains(&"off") {
        c.args(["--store", "tree"]);
        if !more.contains(&"--store-mib") {
            c.args(["--store-mib", "2048"]);
        }
    }
    let mut s = Server(c.stdout(std::fs::File::create(dir.join("out")).unwrap()).spawn().unwrap(), port, key.into());
    let t = Instant::now();
    loop {
        assert!(s.0.try_wait().unwrap().is_none(), "the server ended");
        assert!(t.elapsed() < Duration::from_secs(400), "no template");
        std::thread::sleep(Duration::from_millis(50));
        let Ok(mut c) = Client::new(&format!("127.0.0.1:{port}"), key) else { continue };
        let Ok((_, b)) = c.call("GET", "/v1/templates/default", b"") else { continue };
        let j = J::parse(&b).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&b)));
        match j.get("template").get("status").str() {
            Some("ready") => return s,
            Some("failed") => panic!("{j}"),
            _ => {}
        }
    }
}
impl Server {
    fn call(&self, method: &str, path: &str, body: J) -> (u16, J) {
        let mut c = Client::new(&format!("127.0.0.1:{}", self.1), &self.2).unwrap();
        let (st, b) = c.call(method, &format!("/v1/sessions{path}"), body.to_string().as_bytes()).unwrap();
        (st, J::parse(&b).unwrap())
    }
    fn create(&self, body: J) {
        let (st, j) = self.call("POST", "", body);
        assert_eq!(st, 200, "{j}");
    }
    fn get(&self, path: &str) -> J {
        self.call("GET", &format!("/{path}"), J::Null).1
    }
    fn names(&self) -> Vec<String> {
        self.call("GET", "", J::Null).1.get("sessions").arr().iter().map(|s| s.get("session_id").str().unwrap().into()).collect()
    }
    fn post(&self, path: &str, body: J) -> J {
        let mut c = Client::new(&format!("127.0.0.1:{}", self.1), &self.2).unwrap();
        let (st, b) = c.call("POST", &format!("/v1/sessions/{path}"), body.to_string().as_bytes()).unwrap();
        let j = J::parse(&b).unwrap();
        assert!(st < 300, "{path}: {st} {j}");
        j
    }
    fn sh(&self, s: &str, cmd: &str) -> String {
        let j = self.post(&format!("{s}/exec"), snowglob_base_server::obj! {"command" => cmd, "create_if_missing" => true});
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{cmd}: {j}");
        j.get("result").get("output").str().unwrap().into()
    }
    fn py(&self, s: &str, code: &str) -> String {
        let j = self.post(&format!("{s}/rpc"), snowglob_base_server::obj! {"code" => code, "create_if_missing" => true});
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{code}: {j}");
        j.get("result").get("output").str().unwrap().into()
    }
}

fn key(dir: &std::path::Path) -> String {
    key_of(dir, "local")
}
fn key_of(dir: &std::path::Path, tenant: &str) -> String {
    let a = Auth::open(Some(dir), tenant, Limits { rps: 1e6, burst: 1e6, in_flight: 64, max_keys: 5 }).unwrap();
    let key = a.add_with("t", false, true, None).0;
    a.save().unwrap();
    key
}

/// The socket gets its name behind walls that allow no new ones. A second start takes the place of the file that is left.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_socket_with_a_path_answers() {
    use std::io::{BufRead, BufReader, Write};
    let Some(dir) = data("path") else { return };
    let (key, port, at) = (key(&dir), port(), dir.join("snowglob.sock"));
    for round in 0..2 {
        let s = serve_with(&dir, port, &key, &["--socket", at.to_str().unwrap()]);
        let t = Instant::now();
        let c = loop {
            match std::os::unix::net::UnixStream::connect(&at) {
                Ok(c) => break c,
                Err(e) => assert!(t.elapsed() < Duration::from_secs(20), "round {round}: {e}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        let (mut w, mut l) = (c.try_clone().unwrap(), BufReader::new(c).lines());
        assert!(l.next().unwrap().unwrap().contains("\"ready\":true"));
        w.write_all(b"{\"id\":7,\"op\":\"exec\",\"command\":\"echo $((6*7))\"}\n").unwrap();
        let j = J::parse(l.next().unwrap().unwrap().as_bytes()).unwrap();
        assert_eq!((j.get("id").u64(), j.get("result").get("output").str()), (Some(7), Some("42\n")), "{j}");
        // The threads that read and work on what a client of the socket sends have the filter of those for HTTP on top.
        w.write_all(b"{\"id\":8,\"op\":\"exec\",\"command\":\"sleep 2\"}\n").unwrap();
        let field = |t: &str, k: &str| t.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
        let mut seen = std::collections::BTreeMap::new();
        for _ in 0..100 {
            for t in std::fs::read_dir(format!("/proc/{}/task", s.0.id())).unwrap().flatten() {
                let Ok(t) = std::fs::read_to_string(t.path().join("status")) else { continue };
                let most = seen.entry(field(&t, "Name:")).or_insert(0u32);
                *most = field(&t, "Seccomp_filters:").parse::<u32>().unwrap().max(*most);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let of = |n: &str| seen.get(n).copied();
        assert_eq!((of("http"), of("accept"), of("socket"), of("socket-op")), (Some(2), Some(1), Some(2), Some(2)), "{seen:?}");
        assert!(l.next().unwrap().unwrap().contains("\"id\":8"));
        // Whoever starts it, also root: nothing is left that Landlock would not see.
        let of = |p: u32| std::fs::read_to_string(format!("/proc/{p}/status")).unwrap();
        let caps = of(s.0.id()).lines().find(|l| l.starts_with("CapPrm:")).unwrap().to_string();
        assert_eq!(caps.trim_start_matches("CapPrm:").trim(), "0000000000000000");
    }
}

/// Whoever may open the socket needs no key, so it is for the server's user only, whatever the umask. And one client can't take all threads:
/// what is too much is refused at once, an interrupt still gets through, and others are served.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn the_socket_is_for_its_owner_and_has_limits() {
    use std::io::{BufRead, BufReader, Lines, Write};
    use std::os::unix::{fs::PermissionsExt, net::UnixStream};
    let Some(dir) = data("limits") else { return };
    let (key, port, at) = (key(&dir), port(), dir.join("snowglob.sock"));
    let mut c = Command::new("sh");
    c.args(["-c", "umask 0; exec \"$0\" \"$@\"", SNOWGLOB]);
    let s = serve_by(c, &dir, port, &key, &["--socket", at.to_str().unwrap()]);
    assert_eq!(std::fs::metadata(&at).unwrap().permissions().mode() & 0o777, 0o600);
    let open = || -> (UnixStream, Lines<BufReader<UnixStream>>) {
        let c = UnixStream::connect(&at).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        (c.try_clone().unwrap(), BufReader::new(c).lines())
    };
    let next = |l: &mut Lines<BufReader<UnixStream>>| J::parse(l.next().unwrap().unwrap().as_bytes()).unwrap();
    let threads = || std::fs::read_dir(format!("/proc/{}/task", s.0.id())).unwrap().count();
    let (mut w, mut l) = open();
    assert!(next(&mut l).get("ready").bool());
    let before = threads();
    // From a thread: nobody reads the answers yet, so it may have to wait. The last one stops the command that runs.
    let asks = std::thread::spawn(move || {
        for i in 0..2000 {
            writeln!(w, "{{\"id\":{i},\"op\":\"exec\",\"command\":\"sleep 30\"}}").unwrap();
        }
        writeln!(w, "{{\"id\":\"stop\",\"op\":\"interrupt\"}}").unwrap();
        w
    });
    std::thread::sleep(Duration::from_secs(2));
    let more = threads() - before;
    assert!(more < 600, "one client has {more} threads");
    // Somebody else is served meanwhile.
    let (mut w2, mut l2) = open();
    assert!(next(&mut l2).get("ready").bool());
    w2.write_all(b"{\"id\":1,\"op\":\"exec\",\"command\":\"echo hi\"}\n").unwrap();
    assert_eq!(next(&mut l2).get("result").get("output").str(), Some("hi\n"));
    // Nothing of an overlong line is taken for a request of its own.
    let long = [vec![b' '; snowglob_base_server::http::MAX_BODY], b"{\"id\":2,\"op\":\"status\"}\n".to_vec()].concat();
    let _ = w2.write_all(&long);
    let after: Vec<String> = l2.map_while(Result::ok).collect();
    assert!(after.len() == 1 && after[0].contains("too long"), "{after:?}");
    let t = Instant::now();
    let mut refused = 0;
    loop {
        let j = next(&mut l);
        if j.get("id").str() == Some("stop") {
            assert!(j.get("ok").bool(), "{j}");
            break;
        }
        refused += j.get("error").str().is_some_and(|e| e.contains("too many")) as u32;
        assert!(t.elapsed() < Duration::from_secs(20), "the interrupt is never answered");
    }
    drop(asks.join().unwrap());
    assert!(refused > 1000, "{refused} of 2000 were refused");
    drop(l);
    // Nor can many clients take them all.
    let many: Vec<_> = (0..400).map_while(|_| UnixStream::connect(&at).ok()).collect();
    std::thread::sleep(Duration::from_secs(2));
    let more = threads() - before;
    assert!(more < 1100, "{} clients have {more} threads", many.len());
    drop(many);
    // Their places are free again.
    let t = Instant::now();
    while !open().1.next().is_some_and(|l| l.is_ok_and(|l| l.contains("\"ready\":true"))) {
        assert!(t.elapsed() < Duration::from_secs(20), "nobody is let in any more");
        std::thread::sleep(Duration::from_millis(100));
    }
    // A mistake in the path costs no other file.
    drop(s);
    std::fs::write(dir.join("notes"), "mine").unwrap();
    let mut c = Command::new("timeout");
    c.args(["60", SNOWGLOB, "serve", "--listen", &format!("127.0.0.1:{port}"), "--data"]).arg(&dir);
    let o = c.arg("--socket").arg(dir.join("notes")).output().unwrap();
    assert!(!matches!(o.status.code(), Some(0 | 124)), "{o:?}");
    assert_eq!(std::fs::read(dir.join("notes")).unwrap(), b"mine");
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn clones_are_random_after_a_crash_too() {
    let Some(dir) = data("random") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve(&dir, port, &key);
    let draw = "head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \\n' | tee -a drawn";
    let py = "import os\nh = os.getrandom(16).hex()\nopen('/work/drawn', 'a').write(h)\nprint(h, end='')";
    let mut all = std::collections::BTreeSet::new();
    let mut drawn = vec![];
    for m in ["m1", "m2", "m3"] {
        let mut mine = String::new();
        for r in [s.sh(m, draw), s.sh(m, draw), s.py(m, py)] {
            assert_eq!(r.len(), 32, "{r}");
            assert!(all.insert(r.clone()), "{r} was drawn twice");
            mine += &r;
        }
        drawn.push((m, mine));
    }
    // Undo returns to what the machine was, but somebody may have seen what it drew since: it must not come again.
    let before = s.sh("m1", draw);
    s.post("m1/undo", snowglob_base_server::obj! {});
    let after = s.sh("m1", draw);
    assert!(all.insert(before) && all.insert(after.clone()), "undo repeated random bytes");
    drawn[0].1 += &after;
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve(&dir, port, &key);
    for (m, want) in &drawn {
        assert_eq!(s.sh(m, "cat drawn"), *want, "{m}");
    }
    // And they go on as different ones, from different numbers than before.
    assert!(drawn.iter().all(|d| all.insert(s.sh(d.0, draw))));
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_fork_runs_beside_its_parent_and_survives_it() {
    let Some(dir) = data("fork") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve(&dir, port, &key);
    s.py("p", "import sys\nsys.n = 40\nopen('/work/f', 'w').write('x')");
    s.sh("p", "export K=v; cd /tmp; (while :; do date +%s%N >> /work/ticks; sleep 0.1; done) > /dev/null 2>&1 &");
    s.sh("p", "sh -c 'sleep 0.3; echo $(cat /work/f)'");
    let t = Instant::now();
    const N: usize = 20;
    for i in 0..N {
        s.post("p/fork", snowglob_base_server::obj! {"session_id" => format!("f{i}")});
    }
    eprintln!("{N} forks in {:.1} ms each", t.elapsed().as_secs_f64() * 1e3 / N as f64);
    s.post("p/fork", snowglob_base_server::obj! {"session_id" => "same", "exact" => true});
    // Python has its own generator, which follows.
    let roll = "import random\nprint(random.random())";
    let rolls = ["p", "same", "f4", "f5"].map(|n| s.py(n, roll));
    assert!(rolls[0] == rolls[1] && rolls[0] != rolls[2] && rolls[2] != rolls[3] && rolls[0] != rolls[3], "{rolls:?}");
    let draw = "head -c 16 /dev/urandom | od -An -tx1";
    let all: std::collections::BTreeSet<_> = ["p", "f0", "f1", "f2"].iter().map(|n| s.sh(n, draw)).collect();
    assert_eq!(all.len(), 4, "forks draw different random bytes");
    // The interpreter comes along with what is in its memory.
    assert_eq!(s.py("f0", "import sys\nsys.n += 2\nprint(sys.n, end='')"), "42");
    assert_eq!(s.py("f1", "import sys\nsys.n += 1\nprint(sys.n, end='')"), "41");
    s.sh("f2", "echo mine > /work/f");
    let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    assert_eq!(c.call("DELETE", "/v1/sessions/p", b"").unwrap().0, 200);
    for _ in 0..2 {
        s.0.kill().unwrap();
        s.0.wait().unwrap();
        s = serve(&dir, port, &key);
        assert_eq!(s.sh("f2", "cat /work/f; echo $K; pwd"), "mine\nv\n/tmp\n");
        assert_eq!(s.sh("f3", "cat /work/f; echo $K; pwd"), "xv\n/tmp\n");
        let lines = || s.sh("f3", "wc -l < /work/ticks").trim().parse::<u32>().unwrap();
        let a = lines();
        std::thread::sleep(Duration::from_millis(900));
        assert!(lines() > a + 2, "its background process still runs");
    }
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn programs_can_be_stopped() {
    let Some(dir) = data("stop") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    assert_eq!(s.sh("a", "cat /proc/1/comm; echo $PPID"), "init\n0\n");
    // Orphans are collected and do not pile up as zombies.
    s.sh("a", "for i in 1 2 3; do (sleep 0.2 &) ; done; sleep 0.6");
    assert_eq!(s.sh("a", "cat /proc/[0-9]*/stat | grep -c ') Z' || true"), "0\n");
    let rpc = |code: &str, ms: u64| s.post("a/rpc", snowglob_base_server::obj! {"code" => code, "timeout_ms" => ms}).get("result").clone();
    let busy = "import time\nwhile True:\n    open('/work/alive', 'a').write('x')\n    time.sleep(0.02)";
    let stubborn = "import time\nwhile True:\n    try:\n        while True:\n            open('/work/alive', 'a').write('x')\n            time.sleep(0.02)\n    except BaseException: pass";
    let still = || {
        let a = s.sh("a", "wc -c < /work/alive");
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(s.sh("a", "wc -c < /work/alive"), a, "it still runs");
        // And the interpreter is there for the next request.
        assert_eq!(s.py("a", "print('fine', end='')"), "fine");
    };
    // Leaving the process group or losing the parent does not help.
    let flee = "(setsid sh -c 'while :; do echo x >> /work/alive; sleep 0.02; done' &) ; sh -c 'setsid sh -c \"while :; do echo x >> /work/alive; sleep 0.02; done\" & sleep 60'";
    let r = s.post("a/exec", snowglob_base_server::obj! {"command" => flee, "timeout_ms" => 600});
    assert_eq!(r.get("result").get("exit_code").u64(), Some(124));
    still();
    let r = s.post("a/rpc", snowglob_base_server::obj! {"code" => format!("import subprocess, time\nsubprocess.Popen(['sh', '-c', {}])\ntime.sleep(60)", J::from(flee)), "timeout_ms" => 600});
    assert_eq!(r.get("result").get("exit_code").u64(), Some(124));
    still();
    // What an earlier command left behind stays.
    s.sh("a", "(while :; do echo x >> /work/kept; sleep 0.05; done) > /dev/null 2>&1 &");
    for code in [busy, stubborn] {
        assert_eq!(rpc(code, 500).get("exit_code").u64(), Some(124));
        still();
        std::thread::scope(|t| {
            let h = t.spawn(|| rpc(code, 60_000));
            std::thread::sleep(Duration::from_millis(500));
            let t0 = Instant::now();
            assert!(s.post("a/interrupt", snowglob_base_server::obj! {}).get("interrupted").bool());
            let r = h.join().unwrap();
            assert!(t0.elapsed() < Duration::from_secs(5) && r.get("exit_code").u64() != Some(0), "{r}");
        });
        still();
    }
    let kept = || s.sh("a", "wc -l < /work/kept").trim().parse::<u32>().unwrap();
    let a = kept();
    std::thread::sleep(Duration::from_millis(400));
    assert!(kept() > a, "the older process still runs");
}

/// A call that is running stays with the parent and does not disturb the copy, in which its work goes on
/// unattended. Waits for events and not for a time, so that only a wake-up that got lost can fail it.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn forks_during_a_call() {
    let Some(dir) = data("during") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.py("p", "pass");
    let file = |id: &str, f: &str| {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        c.call("GET", &format!("/v1/sessions/{id}/files?path={f}"), b"").unwrap().0 == 200
    };
    let wait = |id: &str, f: &str| {
        let t = Instant::now();
        while !file(id, f) {
            assert!(t.elapsed() < Duration::from_secs(200), "{id} never wrote {f}: {}", s.get(&format!("{id}/status")));
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let rounds = std::env::var("SNOWGLOB_ROUNDS").map_or(3, |v| v.parse().unwrap());
    for i in 0..rounds {
        let (began, late, mid) = (format!("began{i}"), format!("late{i}"), format!("mid{i}"));
        let code =
            format!("import time\nopen('/work/{began}','w').close()\ntime.sleep(1.5)\nopen('/work/{late}','w').close()\nprint('done')");
        std::thread::scope(|t| {
            let long = t.spawn(|| s.post("p/rpc", snowglob_base_server::obj! {"code" => code.as_str(), "timeout_ms" => 300_000}));
            wait("p", &began);
            s.post("p/fork", snowglob_base_server::obj! {"session_id" => mid.as_str()});
            assert!(!file(&mid, &late), "the fork came too late to test anything");
            // This starts another interpreter, which takes a while where everything is slow.
            let r = s.post(&format!("{mid}/rpc"), snowglob_base_server::obj! {"code" => "print('free', end='')", "timeout_ms" => 300_000});
            let r = r.get("result");
            assert_eq!(r.get("output").str(), Some("free"), "{r}");
            eprintln!("round {i}: a new interpreter took {} instructions, {} ms", r.get("icount"), r.get("exec_us").u64().unwrap() / 1000);
            assert_eq!(long.join().unwrap().get("result").get("output").str(), Some("done\n"));
            wait(&mid, &late);
        });
        assert_eq!(s.call("DELETE", &format!("/{mid}"), J::Null).0, 200);
    }
}

/// More guests that compute without end than there are workers: the others go on, and the server stops
/// when it is told to.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn busy_guests_do_not_stop_time() {
    let Some(dir) = data("spin") else { return };
    let (key, port) = (key(&dir), port());
    // The console's burst, below.
    let mut s = serve_with(&dir, port, &key, &["--console"]);
    // A server that answers nothing must fail the test, not hang it.
    let client = || {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        c.deadline(Duration::from_secs(60)).unwrap();
        c
    };
    let sh = |id: &str, cmd: &str| {
        let q = snowglob_base_server::obj! {"command" => cmd, "create_if_missing" => true}.to_string();
        let (st, b) = client().call("POST", &format!("/v1/sessions/{id}/exec"), q.as_bytes()).unwrap_or_else(|e| panic!("{cmd}: {e}"));
        let j = J::parse(&b).unwrap();
        assert!(st == 200 && j.get("result").get("exit_code").u64() == Some(0), "{cmd}: {st} {j}");
    };
    let most = std::thread::available_parallelism().unwrap().get() + 2;
    for n in 0..=most {
        let mut all: Vec<_> = (0..4)
            .map(|_| {
                let t = Instant::now();
                sh("calm", "sleep 1");
                t.elapsed()
            })
            .collect();
        all.sort();
        eprintln!("{n} busy guests: sleep 1 takes {:.2?} to {:.2?}", all[0], all[3]);
        assert!(all[3] < Duration::from_secs(4), "{n} busy guests: {all:?}");
        let t = Instant::now();
        sh(&format!("busy{n}"), "(while :; do :; done) > /dev/null 2>&1 &");
        assert!(t.elapsed() < Duration::from_secs(4), "{n} busy guests: a new session took {:?}", t.elapsed());
        // This runs as a job of the scheduler, behind the machines that wait.
        let t = Instant::now();
        let (st, b) = client().call("POST", "/api/console/burst", b"{\"count\":8}").unwrap();
        let b = J::parse(&b).unwrap();
        assert!(st == 200 && b.get("failed").u64() == Some(0), "{b}");
        eprintln!("  a job beside {} takes {:.2?}", n + 1, t.elapsed());
        assert!(t.elapsed() < Duration::from_secs(10), "{} busy guests: a job took {:?}", n + 1, t.elapsed());
    }
    // SAFETY: a plain call; the child has not been waited for.
    unsafe { libc::kill(s.0.id() as i32, libc::SIGTERM) };
    let t = Instant::now();
    while s.0.try_wait().unwrap().is_none() {
        assert!(t.elapsed() < Duration::from_secs(30), "the server does not stop");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Programs that take all they can get. Each is stopped by its own limit, and a neighbour notices nothing.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn hostile_programs_hit_limits() {
    let Some(dir) = data("hostile") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh("good", "echo fine > f");
    let run = |id: &str, cmd: &str, ms: u64| {
        let r =
            s.post(&format!("{id}/exec"), snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => ms, "create_if_missing" => true});
        let g = std::time::Instant::now();
        assert_eq!(s.sh("good", "cat f"), "fine\n", "after {cmd}");
        assert!(g.elapsed() < Duration::from_secs(5), "the neighbour waited {:?} after {cmd}", g.elapsed());
        r
    };
    let code = |r: &J| r.get("result").get("exit_code").u64();

    // Processes: the bomb fills the table, and the timeout clears it.
    let r = run("bomb", "f() { f | f & }; f; while :; do sleep 1; done", 3000);
    assert_eq!(code(&r), Some(124), "{r}");
    assert_eq!(s.sh("bomb", "echo alive"), "alive\n", "the session is usable again");
    // The timeout kills them all at once, but each has to die by itself, as on Linux: hundreds need a moment.
    let t = Instant::now();
    loop {
        let left: u64 = s.sh("bomb", "set -- /proc/[0-9]*; echo $#").trim().parse().unwrap();
        if left < 10 {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{left} processes are left");
        std::thread::sleep(Duration::from_millis(50));
    }

    // Memory of one machine.
    let r = run("hog", "python3 -c 'l = []\nwhile True: l.append(bytearray(b\"x\") * 1000000)'", 120_000);
    assert!(code(&r) != Some(0) && code(&r) != Some(124), "{r}");
    assert_eq!(s.sh("hog", "echo alive"), "alive\n");

    // Files.
    let r = run("disk", "dd if=/dev/zero of=big bs=1M count=2000 2> /dev/null; echo $?; stat -c %s big", 120_000);
    let o = r.get("result").get("output").str().unwrap().to_string();
    assert!(!o.starts_with('0') && o.trim().lines().last().unwrap().parse::<u64>().unwrap() <= 1 << 30, "{o}");
    assert_eq!(s.sh("disk", "rm big; echo ok > f; cat f"), "ok\n");

    // Output that nobody asked for in this amount.
    let r = run("loud", "yes | head -c 30000000", 120_000);
    assert_eq!(r.get("result").get("output").str().unwrap().len(), 8 << 20);
    assert!(r.get("result").get("truncated").bool() && code(&r) == Some(0));

    // Replies that large, again and again, on the threads with the strictest filter.
    for _ in 0..8 {
        let r = run("loud", "head -c 9000000 /dev/zero | tr '\\0' x", 120_000);
        assert_eq!(r.get("result").get("output").str().unwrap().len(), 8 << 20);
    }

    // CPU time, spread over commands and hidden in the background; undo does not give it back.
    s.create(snowglob_base_server::obj! {"session_id" => "cpu", "limits" => snowglob_base_server::obj! {"cpu_s" => 3}});
    let r = run("cpu", "while :; do :; done", 120_000);
    assert_eq!(code(&r), Some(137), "{r}");
    assert!(r.get("error").str().unwrap().contains("CPU time"), "{r}");
    s.post("cpu/undo", snowglob_base_server::obj! {});
    let (st, r) = s.call("POST", "/cpu/exec", snowglob_base_server::obj! {"command" => "echo again"});
    assert!(st == 403 && r.get("error").str().unwrap().contains("CPU time"), "{r}");
    s.create(snowglob_base_server::obj! {"session_id" => "bg", "limits" => snowglob_base_server::obj! {"cpu_s" => 3}});
    s.sh("bg", "while :; do :; done > /dev/null 2>&1 &");
    let t = Instant::now();
    while s.get("bg/status").get("status").get("processes").u64() != Some(1) {
        assert!(t.elapsed() < Duration::from_secs(60), "the loop still runs: {}", s.get("bg/status"));
        std::thread::sleep(Duration::from_millis(100));
    }

    // Abandoned sessions. One is kept in use, one has a process that nobody cares about.
    for id in ["used", "left"] {
        s.create(snowglob_base_server::obj! {"session_id" => id, "expires_after_s" => 3});
        s.sh(id, "(while :; do sleep 0.1; done) > /dev/null 2>&1 &");
    }
    for _ in 0..10 {
        s.sh("used", "true");
        std::thread::sleep(Duration::from_millis(600));
    }
    let all = s.names();
    assert!(all.contains(&"used".to_string()) && !all.contains(&"left".to_string()), "{all:?}");
}

/// The memory of all sessions together holds as well, including what undo could bring back.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn hostile_histories_are_dropped() {
    let Some(dir) = data("histories") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700"]);
    s.sh("good", "echo fine > f");
    for i in 0..25 {
        s.post("greedy/exec", snowglob_base_server::obj! {"create_if_missing" => true, "command" => format!("python3 -c 'open(\"big\", \"wb\").write(bytes([{}]) * 60000000)'", i + 1)});
        let rss = std::fs::read_to_string(format!("/proc/{}/status", s.0.id())).unwrap();
        let kib: u64 = rss.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap();
        assert!(kib < 1400 << 10, "the server uses {} MiB after {i} commands", kib >> 10);
    }
    assert_eq!(s.sh("good", "cat f"), "fine\n");
}

/// Overwriting a file in small pieces needs hardly any memory of a program, but each step that could be undone keeps the old contents.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn old_contents_of_files_count_too() {
    let Some(dir) = data("contents") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700"]);
    s.sh("good", "echo fine > f");
    for i in 0..25 {
        s.post(
            "greedy/exec",
            snowglob_base_server::obj! {"create_if_missing" => true, "command" => format!("yes text{i} | head -c 60000000 > big")},
        );
        let t = std::fs::read_to_string(format!("/proc/{}/status", s.0.id())).unwrap();
        let kib: u64 = t.lines().find_map(|l| l.strip_prefix("VmRSS:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap();
        assert!(kib < 1400 << 10, "the server uses {} MiB after {i} commands", kib >> 10);
    }
    assert_eq!(s.sh("good", "cat f"), "fine\n");
}

/// What describes a file takes memory of the server that isn't a page. A guest that changes all its files with each command leaves another
/// set of it in each step that could be undone.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn what_describes_the_files_of_a_guest_counts_too() {
    let Some(dir) = data("inodes") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700"]);
    let anon = || {
        let t = std::fs::read_to_string(format!("/proc/{}/status", s.0.id())).unwrap();
        let kib: u64 = t.lines().find_map(|l| l.strip_prefix("RssAnon:")).unwrap().trim().trim_end_matches(" kB").parse().unwrap();
        kib >> 10
    };
    s.sh("good", "echo fine > f");
    let py = |c: &str| snowglob_base_server::obj! {"create_if_missing" => true, "command" => format!("python3 -c '{c}'"), "timeout_ms" => 120_000};
    let make = "import os\nfor i in range(1500):\n os.mkdir(str(i))\n for k in range(100): os.close(os.open(str(i) + \"/\" + \"n\" * 200 + str(k), os.O_CREAT))";
    let touch = "import os\nfor d, _, l in os.walk(\".\"):\n for f in l: os.utime(d + \"/\" + f)";
    if tree() {
        // What describes the files is one record there, and the log of a store of 2 GiB has no room for it. It says so, and only there.
        let (st, j) = s.call("POST", "/greedy/exec", py(make));
        assert!(
            st == 507 && j.get("error").str().is_some_and(|e| e.contains("fit into the store's log") && e.contains("--store-mib")),
            "{st} {j}"
        );
        println!("{j}");
        assert_eq!(s.sh("good", "cat f"), "fine\n");
        return;
    }
    let j = s.post("greedy/exec", py(make));
    assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{j}");
    let first = anon();
    for i in 0..30 {
        s.post("greedy/exec", py(touch));
        let now = anon();
        assert!(now < 1000, "the server has {now} MiB of ordinary memory after {i} commands; {first} at first");
    }
    println!("{first} MiB at first, then {}", anon());
    assert_eq!(s.sh("good", "cat f"), "fine\n");
}

/// A session whose programs are ended while no request of its runs: the next request hears why, instead of an answer from an empty machine. "a" has
/// a program in the background that takes too much; "c" does nothing and holds the most when "d" needs memory. A copy hears it too.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn who_was_ended_while_nobody_asked_is_told() {
    if tree() {
        return does_not_apply("without storing there is no store");
    }
    let Some(dir) = data("told") else { return };
    let (key, port) = (key(&dir), port());
    // At the limit of all together they would wait on the disk. That of a key is what the operator gave it.
    let s = serve_with(&dir, port, &key, &["--key-memory-mib", "320", "--durability", "off"]);
    let gone = |n: &str, before: u64| {
        let t = Instant::now();
        while s.call("GET", &format!("/{n}/status"), J::Null).1.get("status").get("processes").u64().expect("processes") >= before {
            assert!(t.elapsed() < Duration::from_secs(30), "nobody ended the programs of {n}");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let told = |n: &str| {
        let ask = || s.call("POST", &format!("/{n}/exec"), snowglob_base_server::obj! {"command" => "cat f"});
        let (st, j) = ask();
        assert!(st == 507 && j.to_string().contains("may use 320 MiB"), "{n} was not told: {st} {j}");
        let (st, j) = ask();
        assert_eq!((st, j.get("result").get("output").str()), (200, Some("kept\n")), "{n}: {j}");
    };
    let many = |n: &str| s.call("GET", &format!("/{n}/status"), J::Null).1.get("status").get("processes").u64().expect("processes");
    s.sh("a", "echo kept > f; python3 -c 'import time; time.sleep(1); m = bytearray(b\"x\") * (500 << 20); time.sleep(99)' > /dev/null 2>&1 & echo");
    gone("a", many("a"));
    let t = Instant::now();
    // Refused as long as the memory is not back.
    while s.call("POST", "/a/fork", snowglob_base_server::obj! {"session_id" => "b"}).0 == 507 && t.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
    }
    told("a");
    told("b");
    s.sh("c", "echo kept > f");
    s.py("c", "import sys; sys.m = bytearray(b'x') * (200 << 20)");
    let n = many("c");
    s.py("d", "import sys; sys.m = bytearray(b'x') * (150 << 20)");
    gone("c", n);
    told("c");
}

/// A machine on the disk takes no memory, however large it is. If its key reaches its limit, ending it would give nothing back: whoever has the most in
/// memory is ended. "large" went to the disk because another key needed room.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn who_is_on_the_disk_is_not_ended_for_others() {
    let Some(dir) = data("notthisone") else { return };
    let (other, key, port) = (key(&dir), key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700", "--key-memory-mib", "400", "--durability", "off"]);
    s.py("large", "import sys; sys.m = bytearray(b'x') * (270 << 20)");
    let mut s2 = Client::new(&format!("127.0.0.1:{port}"), &other).unwrap();
    let code = snowglob_base_server::obj! {"code" => "import sys; sys.m = bytearray(b'y') * (340 << 20)", "create_if_missing" => true};
    let (st, b) = s2.call("POST", "/v1/sessions/x/rpc", code.to_string().as_bytes()).unwrap();
    assert!(st == 200 && on_the_disk(&s, &dir) > 200, "large had to go to the disk: {st} {}", String::from_utf8_lossy(&b));
    s2.call("DELETE", "/v1/sessions/x", b"").unwrap();
    s.py("small", "import sys; sys.m = bytearray(b'x') * (150 << 20)");
    let (st, j) = s.call(
        "POST",
        "/grows/rpc",
        snowglob_base_server::obj! {"code" => "import sys, time\nsys.m = []\nfor i in range(300): sys.m.append(bytearray(b'x') * (1 << 20)); time.sleep(.005)", "create_if_missing" => true},
    );
    assert!(st == 507 || j.to_string().contains("400 MiB"), "the limit was not reached: {st} {j}");
    ["small", "grows"].iter().for_each(|n| _ = s.call("DELETE", &format!("/{n}"), J::Null));
    assert_eq!(s.py("large", "import sys; print(len(sys.m) >> 20, sys.m.count(b'x') >> 20)"), "270 270\n");
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_large_state_is_refused_and_the_other_session_survives() {
    large_state("record-limit", false);
}
/// The control of the test above: without the check (PK_NORECORDLIMIT=1), as release builds were before, the large state is
/// acknowledged and the next start refuses the log.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA=DIR: check.sh, step controls"]
fn a_large_state_without_the_check_is_noticed() {
    if !switches() {
        return;
    }
    let e = std::panic::catch_unwind(|| large_state("record-limit-control", true)).expect_err("the control: nothing was lost");
    let e = e.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(e.contains("the next start failed"), "{e}");
}
fn large_state(name: &str, unchecked: bool) {
    let Some(dir) = data(name) else { return };
    let (key, port) = (key(&dir), port());
    let args =
        ["--memory-mib", "2048", "--memory-reserve-mib", "0", "--pause-mib", "0", "--session-stored-mib", "0", "--key-stored-mib", "0"];
    let serve_with = |dir: &PathBuf, port: u16, key: &str, args: &[&str]| {
        let mut c = Command::new(SNOWGLOB);
        if unchecked {
            c.env("PK_NORECORDLIMIT", "1");
        }
        serve_by(c, dir, port, key, args)
    };
    let mut s = serve_with(&dir, port, &key, &args);
    s.sh("other", "echo before > /work/f");
    let code = r#"
import fcntl, os, resource, socket, sys
resource.setrlimit(resource.RLIMIT_NOFILE, (4096, 4096))
sys.held = []
sys.filled = 0
for _ in range(63):
    r, w = os.pipe()
    fcntl.fcntl(w, fcntl.F_SETPIPE_SZ, 1 << 20)
    os.set_blocking(w, False)
    while True:
        try:
            n = os.write(w, b'x' * (1 << 20))
        except OSError:
            break
        if n <= 0:
            break
        sys.filled += n
    sys.held.append((r, w))
def fill(a, b, message, buffers):
    if buffers:
        for s in (a, b):
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 256 << 10)
    a.setblocking(False)
    b.setblocking(False)
    for s in (a, b):
        while True:
            try:
                n = s.send(message)
            except OSError:
                break
            if n <= 0:
                break
            sys.filled += n
    sys.held.append((a, b))
for _ in range(220):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    fill(a, b, b'x' * (64 << 10), True)
for _ in range(300):
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    fill(a, b, b'x' * (4 << 10), False)
print(sys.filled)
"#;
    let (large_st, large) = s.call("POST", "/queued/rpc", snowglob_base_server::obj! {"code" => code, "create_if_missing" => true});
    let (after_st, after) =
        s.call("POST", "/other/exec", snowglob_base_server::obj! {"command" => "echo after >> /work/f", "create_if_missing" => true});
    assert_eq!(after_st, 200, "the other session after the large one: {after}");
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    let restarted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| serve_with(&dir, port, &key, &args)));
    let s = match restarted {
        Ok(s) => s,
        Err(_) => panic!("the large call was {large_st}: {large}; the next start failed"),
    };
    assert_eq!(large_st, 507, "the large state was acknowledged: {large}");
    assert!(large.to_string().contains("record") && large.to_string().contains("256 MiB"), "unclear refusal: {large}");
    assert_eq!(s.sh("other", "cat /work/f"), "before\nafter\n");
}
/// The everyday case of a server for jobs and agents: each machine has its own `node_modules`. What describes the files must not fill a
/// part of the store that is made for less, and one appended line must not write all of it again.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn many_machines_with_many_files_each() {
    let Some(dir) = data("many") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve_with(&dir, port, &key, &["--tenant-mib", "32768"]);
    let make = "import os\nfor i in range(1500):\n os.makedirs(str(i))\n for k in range(20): os.close(os.open(\"%d/%d-%s\" % (i, k, \"n\" * 100), os.O_CREAT))";
    const N: usize = 12;
    for i in 0..N {
        let j = s.post(
            &format!("m{i}/exec"),
            snowglob_base_server::obj! {"create_if_missing" => true, "command" => format!("python3 -c '{make}'")},
        );
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "machine {i}: {j}");
    }
    s.post("m0/fork", snowglob_base_server::obj! {"session_id" => "copy"});
    let written = |s: &Server| -> u64 {
        let t = std::fs::read_to_string(format!("/proc/{}/io", s.0.id())).unwrap();
        t.lines().find_map(|l| l.strip_prefix("write_bytes: ")).unwrap().parse().unwrap()
    };
    std::thread::sleep(Duration::from_secs(2));
    let before = written(&s);
    for round in 0..10 {
        for i in 0..N {
            s.sh(&format!("m{i}"), &format!("echo {round} >> 700/line"));
        }
    }
    std::thread::sleep(Duration::from_secs(1));
    let each = (written(&s) - before) / (10 * N as u64);
    println!("{} KiB written for an appended line", each >> 10);
    assert!(each < 512 << 10 || !tree(), "{} KiB written for an appended line", each >> 10);
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve_with(&dir, port, &key, &["--tenant-mib", "32768"]);
    for i in 0..N {
        assert_eq!(s.sh(&format!("m{i}"), "cat 700/line | tr -d '\\n'; find . -type f | wc -l").trim(), "012345678930001", "m{i}");
    }
    assert_eq!(s.sh("copy", "find . -type f | wc -l").trim(), "30000");
}

/// What our own kernel keeps for a machine (here bytes in pipes, which lie in no page of the guest) counts for its key like its
/// pages do. The control is the same program with the pipes left empty.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn what_our_kernel_keeps_counts_for_the_key() {
    let Some(dir) = data("kept") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--key-memory-mib", "40", "--durability", "off"]);
    // 1500 pipes of 64 KiB: what the machine lets its queues have of that, about 45 MiB.
    let fill = |name: &str, bytes: usize| {
        let code = format!(
            "import os, time\nfor p in range(3):\n    if os.fork() == 0:\n        kept = [os.pipe() for i in range(500)]\n        for r, w in kept: os.write(w, b'x' * {bytes})\n        time.sleep(999)\ntime.sleep(3)\nprint('filled')"
        );
        s.call("POST", &format!("/{name}/rpc"), snowglob_base_server::obj! {"code" => code, "create_if_missing" => true})
    };
    let (st, j) = fill("empty", 0);
    assert_eq!((st, j.get("result").get("output").str()), (200, Some("filled\n")), "the control: {j}");
    assert_eq!(s.call("DELETE", "/empty", J::Null).0, 200);
    let (st, j) = fill("full", 65536);
    assert!(j.to_string().contains("machines of this key use"), "nothing was said: {st} {j}");
}

/// Programs that are ended because memory is short have ended before their machine is stored: what they had would go through the log's
/// buffer otherwise, up to 128 MiB of new memory just when there is none.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn what_ended_programs_had_is_not_stored() {
    let Some(dir) = data("ended") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "500"]);
    s.sh("a", "echo kept > f");
    let wrote = || {
        let t = std::fs::read_to_string(format!("/proc/{}/io", s.0.id())).unwrap();
        t.lines().find_map(|l| l.strip_prefix("write_bytes: ")).unwrap().parse::<u64>().unwrap() >> 20
    };
    let big = |more: &str| {
        let fill = format!("python3 -c 'import os; b = [os.urandom(1 << 20) for _ in range({more})]'");
        s.call("POST", "/a/exec", snowglob_base_server::obj! {"command" => fill}).1
    };
    let before = wrote();
    for _ in 0..3 {
        let j = big("900");
        assert!(j.get("result").get("exit_code").u64() == Some(137) && j.to_string().contains("500 MiB for all sessions"), "{j}");
    }
    let wrote = wrote() - before;
    println!("{wrote} MiB written");
    assert!(wrote < 100, "{wrote} MiB went to the disk for three programs that were ended");
    assert_eq!(s.sh("a", "cat f"), "kept\n");
}
/// Not even a machine that is paused keeps its memory when others need it: its programs are not only told to end.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_paused_machine_gives_its_memory_back() {
    if tree() {
        return does_not_apply("without storing there is no store");
    }
    let Some(dir) = data("paused") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "400", "--durability", "off"]);
    s.py("c", "import sys; sys.m = bytearray(b'x') * (200 << 20)");
    s.post("c/park", snowglob_base_server::obj! {});
    // Without a word of why it would have to take the place of "c".
    s.py("d", "import sys; sys.m = bytearray(b'x') * (150 << 20)");
    assert_eq!(s.py("d", "import sys; print(len(sys.m) >> 20)"), "150\n", "the one that needed it was ended instead");
}

/// `/files` is for what lies in /work. A program in the machine with few rights can put a link there; whoever reads or writes through
/// it does so with the rights of root.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn files_do_not_follow_links_out_of_work() {
    let Some(dir) = data("links") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh(
        "a",
        "mkdir -p d/e /out; echo in > d/f; echo secret > /out/s; ln -s /out l; ln -s /out/s ls; ln -s /out/new ln; ln -s ../.. up; \
         ln -s /work/d back; ln -s d/f inner; ln -s .. d/top; ln -s /out d/e/l; ln -s nowhere dangling",
    );
    let ask = |how: &str, path: &str| {
        let body: &[u8] = if how == "PUT" { b"new" } else { b"" };
        Client::new(&format!("127.0.0.1:{port}"), &key).unwrap().call(how, &format!("/v1/sessions/a/files?path={path}"), body).unwrap()
    };
    for p in ["l/s", "ls", "ln", "up/etc/passwd", "up/out/s", "d/e/l/s", "d/top/l/s", "l/deep/er/x", "l"] {
        for how in ["GET", "PUT"] {
            let (st, b) = ask(how, p);
            assert_eq!(st, 400, "{how} {p}: {}", String::from_utf8_lossy(&b));
            assert!(String::from_utf8_lossy(&b).contains("out of /work"), "{how} {p}: {}", String::from_utf8_lossy(&b));
        }
    }
    assert_eq!(s.sh("a", "ls /out; cat /out/s"), "s\nsecret\n");
    // What stays inside goes on working.
    for (p, want) in [("back/f", "in\n"), ("inner", "in\n"), ("d/top/d/f", "in\n"), ("d/f", "in\n")] {
        assert_eq!(ask("GET", p), (200, want.into()), "{p}");
    }
    for p in ["back/new", "dangling", "d/top/more/deep", "x/y/z"] {
        assert_eq!(ask("PUT", p).0, 200, "{p}");
        assert_eq!(ask("GET", p), (200, b"new".to_vec()), "{p}");
    }
    assert_eq!(ask("GET", "nothing").0, 404);
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn every_thread_is_confined() {
    let Some(dir) = data("confined") else { return };
    let s = serve(&dir, port(), &key(&dir));
    s.sh("a", "echo x");
    let field = |t: &str, k: &str| t.lines().find_map(|l| l.strip_prefix(k)).unwrap_or("").trim().to_string();
    let threads = || -> Vec<(String, u32)> {
        std::fs::read_dir(format!("/proc/{}/task", s.0.id()))
            .unwrap()
            .flatten()
            .filter_map(|t| std::fs::read_to_string(t.path().join("status")).ok())
            .map(|t| (field(&t, "Name:"), field(&t, "Seccomp_filters:").parse().unwrap()))
            .collect()
    };
    // A thread adds its own filter before it takes any work (`nobody_is_served_before_the_start_is_over` in http.rs), so one
    // that is just starting may be seen without. On a busy host that lasts. Without the filter of the process there is never one.
    let strict = |t: &(String, u32)| !["http", "net", "door"].contains(&&*t.0) && !t.0.starts_with("worker") || t.1 >= 2;
    let t = Instant::now();
    loop {
        let all = threads();
        assert!(all.iter().all(|t| t.1 >= 1), "{all:?}");
        if all.iter().filter(|t| t.0 == "http").count() >= 8 && all.iter().all(strict) {
            break;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "{all:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Compilers that write code at run time map it twice or writable. We allow that, so recovery must too.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_session_with_writable_code_is_recovered() {
    let Some(dir) = data("code") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve(&dir, port, &key);
    s.py("c", "import mmap, builtins\nm = builtins.m = mmap.mmap(-1, 4096, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)\nm[:4] = b'code'");
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve(&dir, port, &key);
    assert_eq!(s.py("c", "print(m[:4].decode(), end='')"), "code");
}

/// The base's program `reads` writes to its memory in every way and has our kernel read it back through 17 kinds of calls;
/// `fresh stale` does so after forks. Here also in copies of the machine and after going back.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn calls_read_what_was_last_written() {
    let Some(dir) = data("reads") else { return };
    let cc = "gcc";
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/native/guest");
    let mut programs = vec![];
    for p in ["reads", "fresh"] {
        let to = dir.join(p);
        let made = Command::new(cc).args(["-O2", "-static", "-pthread", "-w", "-o"]).arg(&to).arg(format!("{src}/{p}.c")).status();
        if !made.is_ok_and(|s| s.success()) {
            return not_run(&format!("{cc} cannot build {p}.c"));
        }
        programs.push((p, std::fs::read(&to).unwrap()));
    }
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--cpus", "4"]);
    s.sh("r", "true");
    let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    for (p, b) in &programs {
        assert_eq!(c.call("PUT", &format!("/v1/sessions/r/files?path={p}"), b).unwrap().0, 200);
    }
    assert_eq!(s.sh("r", "chmod +x reads fresh; ./fresh stale 2>&1 || true"), "ok stale\n");
    let out = s.sh("r", "./reads 4 2>&1 || true");
    assert!(out.starts_with("ok reads"), "{out}");
    s.sh("r", "(./reads 8 > out 2>&1; echo ended >> out) > /dev/null 2>&1 &");
    let wait = |id: &str| (0..300).map(|_| s.sh(id, "sleep 0.1; cat out")).find(|o| o.ends_with("ended\n")).expect("it ends");
    let mut copies = vec![];
    for i in 0..4 {
        s.post("r/branch", snowglob_base_server::obj! {"name" => format!("b{i}")});
        s.post("r/fork", snowglob_base_server::obj! {"session_id" => format!("copy{i}")});
        copies.push(format!("copy{i}"));
        std::thread::sleep(Duration::from_millis(300));
        s.post("r/checkout", snowglob_base_server::obj! {"name" => format!("b{i}")});
    }
    copies.push("r".into());
    for id in copies {
        let out = wait(&id);
        assert!(out.starts_with("ok reads"), "{id}: {out}");
    }
}

/// MariaDB asks for MAP_SYNC, and where it gets it never calls fsync: a quarter of its acknowledged commits were gone after a
/// crash. The answers are those of Linux 6.18 on ext4.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_mapping_that_syncs_itself_is_refused() {
    let Some(dir) = data("mapflags") else { return };
    let cc = "gcc";
    let (src, to) = (concat!(env!("CARGO_MANIFEST_DIR"), "/tests/mapflags.c"), dir.join("mapflags"));
    if !Command::new(cc).args(["-O1", "-static", "-w", src, "-o"]).arg(&to).status().is_ok_and(|s| s.success()) {
        return not_run(&format!("{cc} cannot build mapflags.c"));
    }
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh("m", "true");
    let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    assert_eq!(c.call("PUT", "/v1/sessions/m/files?path=mapflags", &std::fs::read(&to).unwrap()).unwrap().0, 200);
    let linux = "sync 95\nsync, not validated 95\nsync, private 95\nvalidated 0\nvalidated populate 0\nunknown 95\n\
                 noreplace 95\nanonymous 22\nanonymous shared 0\n";
    assert_eq!(s.sh("m", "chmod +x mapflags; ./mapflags f"), linux);
}

/// `cat a >> b` adds to b. cat tries sendfile (busybox) or copy_file_range (coreutils) first, and writes only when those refuse a file that
/// is open for appending. Ours did not: the start of b was overwritten and the command ended with 0.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn appending_keeps_what_was_there() {
    for (name, image) in [("append", "python:3.13-slim"), ("appendalpine", "postgres:17-alpine")] {
        let Some(dir) = data(name) else { return };
        let (key, port) = (key(&dir), port());
        let s = serve_with(&dir, port, &key, &["--image", image]);
        let one = "cd /tmp; printf 0123456789 > b; printf abcd > a; cat a >> b; cat b";
        assert_eq!(s.sh("a", one), "0123456789abcd", "{image}");
        let more = "cd /tmp; printf 0123456789 > b; (cat a; cat < a) >> b; exec 3>>b; cat a >&3; cat a a >&3; cat b";
        assert_eq!(s.sh("a", more), "0123456789abcdabcdabcdabcdabcd", "{image}");
        // Without O_APPEND the same calls write where the file stands.
        assert_eq!(s.sh("a", "cd /tmp; cat a > c; cp a d; cat a a > e; cat c d e"), "abcdabcdabcdabcd", "{image}");
        assert_eq!(s.sh("a", "cd /tmp; cat a >> /dev/null && cat a a >> new; cat new"), "abcdabcd", "{image}");
    }
}

/// Options that contradict each other are refused, before anything is made.
#[test]
fn a_store_that_would_not_store_is_refused() {
    let dir = std::env::temp_dir().join(format!("snowglob-contradiction-{}", std::process::id()));
    let d = dir.to_str().unwrap();
    for (a, why) in [
        (&["serve", "--data", d, "--store", "tree", "--durability", "off"][..], "leave out one"),
        (&["serve", "--data", d, "--store-mib", "64"], "--store tree"),
        (&["run", "nothing", "--store", "tree"], "--data"),
    ] {
        let mut c = Command::new(SNOWGLOB).args(a).stderr(std::process::Stdio::piped()).spawn().unwrap();
        let t = Instant::now();
        while c.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = c.kill();
        let o = c.wait_with_output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.code().is_some_and(|c| c != 0) && e.contains(why), "{a:?}: {:?} {e}", o.status);
        assert!(!dir.exists());
    }
}

/// The output of `snowglob run` is a promise too: a program that syncs and then says so never says it again after a crash.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn output_of_run_waits_for_what_was_synced() {
    let Some(dir) = data("shown") else { return };
    let mut last = 0;
    for round in 0..4 {
        let out = dir.join(format!("out{round}"));
        let mut c = Command::new(SNOWGLOB);
        c.args(["run", "postgres:17-alpine", "--data"]).arg(&dir);
        c.args(if tree() { &["--store", "tree", "--store-mib", "512"][..] } else { &[] });
        c.args(["--", "sh", "-c", "i=0; while :; do i=$((i+1)); echo $i > /tmp/n; sync; echo shown $(cat /tmp/n); done"]);
        let mut c = c.stdout(std::fs::File::create(&out).unwrap()).spawn().unwrap();
        let shown = || -> Vec<u64> {
            let s = std::fs::read_to_string(&out).unwrap();
            // The last line may be cut.
            s[..s.rfind('\n').unwrap_or(0)].lines().filter_map(|l| l.strip_prefix("shown ")?.parse().ok()).collect()
        };
        let t = Instant::now();
        while shown().len() < 30 {
            assert!(c.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(120), "round {round}: no output");
            std::thread::sleep(Duration::from_millis(7));
        }
        c.kill().unwrap();
        c.wait().unwrap();
        let v = shown();
        assert!(v[0] > last, "round {round}: {last} was shown before the crash, and now {}", v[0]);
        assert!(v.windows(2).all(|w| w[0] + 1 == w[1]), "round {round}: {v:?}");
        last = v[v.len() - 1];
    }
}

/// The copy is as busy as its parent, and its worker has nothing else to do.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_busy_copy_does_not_hold_up_the_fork() {
    let Some(dir) = data("busyfork") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh("busy", "(while :; do :; done) > /dev/null 2>&1 &");
    let t = Instant::now();
    for i in 0..3 {
        s.post("busy/fork", snowglob_base_server::obj! {"session_id" => format!("copy{i}")});
    }
    assert!(t.elapsed() < Duration::from_secs(5), "three forks took {:?}", t.elapsed());
}

/// Programs that keep a generator in their memory draw something else in every fork and after every way back.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn running_programs_do_not_repeat_secrets() {
    let Some(dir) = data("secrets") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    let pid = dir.join("pid");
    std::fs::write(&pid, s.0.id().to_string()).unwrap();
    let more = if tree() { "--store tree --store-mib 2048" } else { "" };
    let (pids, at) = (pid.display(), dir.display());
    let again = format!("echo $$ > {pids}; exec {SNOWGLOB} serve --listen 127.0.0.1:{port} --data {at} {more}");
    let mut c = Command::new("python3");
    c.arg("-I").arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/secrets.py")).args([&format!("http://127.0.0.1:{port}"), &*key]).arg(&pid);
    let o = c.args(["sh", "-c", &again]).output().unwrap();
    let last = std::fs::read_to_string(&pid).unwrap();
    if last.trim() != s.0.id().to_string() {
        let _ = Command::new("kill").arg(last.trim()).status();
    }
    println!("{}", String::from_utf8_lossy(&o.stdout));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// The instant of the copy: 4 threads draw without a pause while copies are made, and no number is drawn twice. What was under way at that
/// instant is told apart.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn numbers_drawn_while_copies_are_made_are_never_drawn_twice() {
    draws(None, "100", "");
}
/// The control: a server that renews nothing, with which every kind of number has to come twice.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn numbers_of_a_server_that_renews_nothing_are_drawn_twice() {
    if !switches() {
        return;
    }
    let repeats = "python:urandom python:secrets python:openssl python:uuid4 c:getrandom c:RAND_bytes c:RAND_priv_bytes c:/dev/urandom node:randomBytes node:randomUUID node:web.getRandomValues node:web.randomUUID";
    draws(Some("all"), "10", repeats);
}
/// More copies by hand: tests/draws.py.
fn draws(same: Option<&str>, copies: &str, repeats: &str) {
    let Some(dir) = data("draws") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.envs(same.map(|v| ("PK_SAMEID", v)));
    let _s = serve_by(c, &dir, port, &key, &[]);
    let mut c = Command::new("python3");
    c.arg("-I")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/draws.py"))
        .args([&format!("http://127.0.0.1:{port}"), &*key, copies])
        .args(["python", "c", "node"]);
    let o = c.env("WANT_REPEATS", repeats).output().unwrap();
    println!("{}", String::from_utf8_lossy(&o.stdout));
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// The product's promise: boot a seeded Postgres once, fork it 50 ways, migrate all of them at once.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn fifty_postgres_forks() {
    let Some(dir) = data("forks") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    let pid = dir.join("pid");
    std::fs::write(&pid, s.0.id().to_string()).unwrap();
    // The restarted server belongs to the script; it writes its own process number for us to end it.
    let again = format!(
        "echo $$ > {}; exec {SNOWGLOB} serve --listen 127.0.0.1:{port} --data {} {}",
        pid.display(),
        dir.display(),
        if tree() { "--store tree" } else { "" }
    );
    let o = Command::new("python3")
        .arg("-I")
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/forks.py"))
        .args([&format!("http://127.0.0.1:{port}"), &*key])
        .arg(&pid)
        .args(["sh", "-c", &again])
        .status()
        .unwrap();
    // Not what keeps older versions out, which stays: `t-not-for-older-versions`.
    let is = |n: &str| n.strip_prefix("t-").is_some_and(|n| u64::from_str_radix(n, 16).is_ok());
    let files = || std::fs::read_dir(&dir).unwrap().flatten().filter(|f| is(&f.file_name().to_string_lossy())).count();
    let t = Instant::now();
    while o.success() && files() > 2 && t.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(100));
    }
    let left = files();
    let last = std::fs::read_to_string(&pid).unwrap();
    if last.trim() != s.0.id().to_string() {
        let _ = Command::new("kill").arg(last.trim()).status();
    }
    assert_eq!(dir.join("store").exists(), tree(), "the store that was asked for");
    assert!(o.success());
    assert_eq!(left, 2, "only the two templates are left, no fork point");
}

/// Linux lets a client wait while the queue of `listen` is full, and so must we: a server under load accepts late, it does not hang up.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn clients_wait_for_a_guest_that_accepts_late() {
    use std::io::{Read, Write};
    let Some(dir) = data("late") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh(
        "l",
        "cat > srv.py <<'X'\nimport socket, os, time\nl = socket.socket(); l.bind(('0.0.0.0', 7777)); l.listen(5)\nwhile True:\n    \
               time.sleep(.1)\n    if os.path.exists('/work/end'): break\n    if os.path.exists('/work/hold'): continue\n    \
               c = l.accept()[0]; d = c.recv(100)\n    if d: c.sendall(b'got ' + d)\n    c.close()\nX\n\
               python3 srv.py > log 2>&1 &",
    );
    let mut api = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    let t = Instant::now();
    let tap = loop {
        let (_, b) = api.call("GET", "/v1/sessions/l/services", b"").unwrap();
        if let Some(p) = J::parse(&b).unwrap().get("services").arr().first().and_then(|s| s.get("tap_port").u64()) {
            break p as u16;
        }
        assert!(t.elapsed() < Duration::from_secs(60), "the service does not start: {}", s.sh("l", "cat log"));
        std::thread::sleep(Duration::from_millis(50));
    };
    let ask = |i: usize| {
        let mut c = std::net::TcpStream::connect(("127.0.0.1", tap)).unwrap();
        c.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        c.write_all(format!("{i}").as_bytes()).unwrap();
        c
    };
    let answer = |mut c: std::net::TcpStream| {
        let mut b = String::new();
        c.read_to_string(&mut b).map_or_else(|e| e.to_string(), |_| b)
    };
    // All at once, and all are served, each with its own answer.
    let all: Vec<_> = (0..40).map(ask).collect();
    let got: Vec<_> = all.into_iter().map(answer).collect();
    assert_eq!(got, (0..40).map(|i| format!("got {i}")).collect::<Vec<_>>());
    // Some leave while they wait. That is no harm to those behind them.
    s.sh("l", "touch /work/hold");
    std::thread::sleep(Duration::from_millis(300));
    let mut all: Vec<_> = (0..40).map(ask).collect();
    std::thread::sleep(Duration::from_millis(500));
    all.drain(10..30);
    s.sh("l", "rm /work/hold");
    let last = all.pop().unwrap();
    assert_eq!(answer(last), "got 39");
    assert!(all.into_iter().map(answer).all(|a| a.starts_with("got ")));
    // The listener ends: whoever still waits hears of it, and doesn't wait on.
    s.sh("l", "touch /work/hold");
    std::thread::sleep(Duration::from_millis(300));
    let all: Vec<_> = (0..150).map(ask).collect();
    std::thread::sleep(Duration::from_millis(300));
    let t = Instant::now();
    s.sh("l", "touch /work/end");
    assert!(all.into_iter().map(answer).all(|a| !a.starts_with("got ")));
    assert!(t.elapsed() < Duration::from_secs(10), "{:?}", t.elapsed());
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn services_can_sleep_through_timers() {
    let Some(dir) = data("timers") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.sh("t", "cat > srv.py <<'X'\nimport socket, select, time, os\nl = socket.create_server(('0.0.0.0', 7777))\ncs = [l]\nn = 0\nwhile True:\n    \
               for c in select.select(cs, [], [], 0.1)[0]:\n        if c is l: cs.append(l.accept()[0])\n        \
               elif not c.recv(100): cs.remove(c); c.close()\n        else: c.sendall(b'%d\\n' % n)\n    n += 1\n    open('/work/m', 'w').write(str(n)); os.replace('/work/m', '/work/n')\nX\n\
               python3 srv.py > log 2>&1 &");
    // Reading a file does not run the machine.
    let count = || {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        // Between opening and writing the file is empty.
        let read = |_| c.call("GET", "/v1/sessions/t/files?path=n", b"").unwrap().1;
        let b = (0..50).map(read).find(|b| !b.is_empty()).unwrap_or_default();
        String::from_utf8(b).unwrap().parse::<u64>().unwrap_or(0)
    };
    let grows = || {
        let a = count();
        std::thread::sleep(Duration::from_millis(1500));
        count() - a
    };
    let t = Instant::now();
    while count() == 0 {
        assert!(t.elapsed() < Duration::from_secs(60), "the service does not start: {}", s.sh("t", "cat log"));
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(grows() >= 3, "timers run by default");
    let set = |on: bool| {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        let b = format!("{{\"sleep_through_timers\":{on}}}");
        assert_eq!(c.call("PUT", "/v1/sessions/t/services/7777", b.as_bytes()).unwrap().0, 200);
    };
    set(true);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(grows(), 0, "nothing wakes it");
    let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    let (_, b) = c.call("GET", "/v1/sessions/t/services", b"").unwrap();
    let tap = J::parse(&b).unwrap().get("services").arr()[0].get("tap_port").u64().unwrap() as u16;
    {
        use std::io::{Read, Write};
        let mut c = std::net::TcpStream::connect(("127.0.0.1", tap)).unwrap();
        c.write_all(b"x").unwrap();
        assert!(c.read(&mut [0; 32]).unwrap() > 1);
        assert!(grows() >= 3, "a client keeps it going");
    }
    std::thread::sleep(Duration::from_millis(600));
    assert_eq!(grows(), 0, "and it sleeps again after the last one");
    set(false);
    assert!(grows() >= 3, "switched back");
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn shell_python_history_and_recovery() {
    let Some(dir) = data("python") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve(&dir, port, &key);
    assert_eq!(s.sh("a", "uname -m; pwd"), "x86_64\n/work\n");
    // Copying a directory asks for extended attributes, by numbers that only amd64 has.
    let copy = "import os, shutil; os.mkdir('/tmp/x'); open('/tmp/x/f', 'w').close(); shutil.copytree('/tmp/x', '/tmp/y'); print(os.listxattr('/tmp/y/f'))";
    assert_eq!(s.py("a", copy), "[]\n");
    // A process that sleeps while others replace pages it has mapped, more often than the kernel remembers.
    // The other file takes the place of each page that goes, so that an old mapping shows something else.
    let maps = "import mmap, os\n\
        f, g, h = (os.open('/tmp/' + n, os.O_RDWR | os.O_CREAT) for n in 'fgh')\n\
        def new(f, b):\n os.ftruncate(f, 0); os.ftruncate(f, 4096); os.write(h, b'other'.ljust(4096)); os.pwrite(f, b, 0)\n\
        new(f, b'old f'); new(g, b'old g')\n\
        p, q = mmap.mmap(f, 4096), mmap.mmap(g, 4096)\n\
        (r, w), (r2, w2) = os.pipe(), os.pipe()\n\
        if os.fork() == 0:\n p[0] + q[0]; os.write(w2, b'x'); os.read(r, 1); os.write(1, p[:5] + b' ' + q[:5]); os._exit(0)\n\
        os.read(r2, 1); new(g, b'new g')\n\
        for i in range(20000):\n if i % 1000 == 0: os.ftruncate(h, 0)\n new(f, b'%05d' % i)\n\
        os.write(w, b'x'); os.wait()";
    assert_eq!(s.py("a", maps), "19999 new g");
    s.sh("a", "mkdir d; cd d; export FOO='a b'; echo one > f");
    assert_eq!(s.sh("a", "pwd; echo $FOO; cat f"), "/work/d\na b\none\n");
    s.post("a/branch", snowglob_base_server::obj! {"name" => "b"});
    s.sh("a", "echo two >> f");
    s.sh("a", "rm f");
    s.post("a/undo", snowglob_base_server::obj! {});
    assert_eq!(s.sh("a", "cat f"), "one\ntwo\n");
    s.post("a/checkout", snowglob_base_server::obj! {"name" => "b"});
    assert_eq!(s.sh("a", "cat f"), "one\n");
    let sql = "import sqlite3\nc = sqlite3.connect('/work/x.db')\nc.execute('create table if not exists t(i)')\n\
               c.execute('insert into t values(1)')\nc.commit()\nprint(c.execute('select count(*) from t').fetchone()[0])";
    assert_eq!(s.py("a", sql), "1\n");
    // Two machines from one template must not share random numbers.
    let r = "import os, random\nprint(random.random(), os.urandom(8).hex())";
    assert_ne!(s.py("r1", r), s.py("r2", r));
    s.sh("a", "(while :; do sleep 0.2; date +%s%N > tick; done) > /dev/null 2>&1 &");
    for round in 2..5 {
        s.0.kill().unwrap();
        s.0.wait().unwrap();
        s = serve(&dir, port, &key);
        assert_eq!(s.sh("a", "pwd; echo $FOO; cat f"), "/work/d\na b\none\n");
        assert_eq!(s.py("a", sql), format!("{round}\n"));
        // The background process is still running, not just its files.
        let mut seen = std::collections::BTreeSet::new();
        let t0 = Instant::now();
        while seen.len() < 3 {
            assert!(t0.elapsed() < Duration::from_secs(20), "round {round}: the background process stands still: {seen:?}");
            seen.insert(s.sh("a", "cat tick 2> /dev/null || :"));
            seen.remove("");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Machines that together need several times the memory there is take turns, and each gives the right answer and is told the right time.
/// One that stood still for memory longer than 200 ms, while its command waited, says so in the server's log, once, and why: a slow answer can then be told from a slow host.
/// Control: SNOWGLOB_NO_PAUSE=1 (some are ended). SNOWGLOB_NO_LINE=1 is part of the test: else they would wait before they begin.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn more_than_fits_waits_on_the_disk() {
    if !switches() {
        return;
    }
    let Some(dir) = data("pause") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1").stderr(std::fs::File::create(dir.join("err")).unwrap());
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "1024", "--durability", "off"]);
    let run = |n: &str| -> (J, i64) {
        // Memory of its own, several processes, and a program that only waits.
        let cmd = "a=$(date +%s); sleep 1 & seq 1 2500000 | sort -r | sha256sum; wait; echo $a $(date +%s)";
        let (st, j) = s.call(
            "POST",
            &format!("/{n}/exec"),
            snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => 60_000, "create_if_missing" => true},
        );
        assert_eq!(st, 200, "{j}");
        (j, std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() as i64)
    };
    let sum = |j: &J| j.get("result").get("output").str().and_then(|o| o.lines().next()).unwrap_or("").to_string();
    let right = sum(&run("alone").0);
    assert_eq!(right.len(), 67, "{right}");
    let t = Instant::now();
    std::thread::scope(|th| {
        let all: Vec<_> = (0..6).map(|i| th.spawn(move || run(&format!("p{i}")))).collect();
        for (i, h) in all.into_iter().enumerate() {
            let (j, now) = h.join().unwrap();
            assert_eq!(sum(&j), right, "machine {i}: {j}");
            let out = j.get("result").get("output").str().unwrap().to_string();
            let end: i64 = out.split_whitespace().last().unwrap().parse().unwrap();
            assert!((now - end).abs() <= 2, "machine {i} says it is {end}, and it is {now}");
        }
    });
    assert!(t.elapsed() > Duration::from_secs(4), "nobody had to wait");
    assert_eq!(s.sh("alone", "echo fine"), "fine\n");
    let log = std::fs::read_to_string(dir.join("err")).unwrap();
    let waited: Vec<&str> = log.lines().filter(|l| l.contains(" ms for memory")).collect();
    assert!(!waited.is_empty(), "nobody said that it waited for memory: {log}");
    for l in &waited {
        let name = l.split_whitespace().nth(1).unwrap_or("");
        assert_eq!(waited.iter().filter(|w| w.split_whitespace().nth(1) == Some(name)).count(), 1, "said more than once: {l}");
        assert!(l.contains("limit") || l.contains("memory of"), "without the reason: {l}");
    }
}

/// Jobs that have ended still have their files in memory until somebody deletes them. Those who wait need that room, and it is there: what is over
/// goes to the disk. Without that nobody ever went on (12 jobs of a real project stood still for good), although memory was not short any more.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn who_is_done_makes_room_for_who_waits() {
    if !switches() {
        return;
    }
    makes_room("off", "files");
}
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn who_is_done_makes_room_and_nothing_is_lost_delta() {
    if !switches() {
        return;
    }
    makes_room("delta", "files");
}
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn who_is_done_makes_room_and_nothing_is_lost_tree() {
    if !switches() {
        return;
    }
    makes_room("delta", "tree");
}
fn makes_room(durability: &str, store: &str) {
    let Some(dir) = data(&format!("done-{durability}-{store}")) else { return };
    let (key, port) = (key(&dir), port());
    let start = || {
        let mut c = Command::new(SNOWGLOB);
        c.env("SNOWGLOB_NO_LINE", "1");
        let mut a = vec!["--tenant-mib", "400", "--memory-mib", "1024", "--durability", durability];
        if store == "tree" && !tree() {
            a.extend(["--store", "tree", "--store-mib", "4096"]);
        }
        serve_by(c, &dir, port, &key, &a)
    };
    let mut s = start();
    let t = Instant::now();
    let all: Vec<String> = std::thread::scope(|th| {
        let s = &s;
        let one = |i: usize| {
            let b = snowglob_base_server::obj! {"command" => "head -c 90000000 /dev/urandom > /work/f; sleep 0.5; sha256sum < /work/f", "create_if_missing" => true};
            let (st, j) = s.call("POST", &format!("/d{i}/exec"), b);
            assert_eq!(st, 200, "{j}");
            j.get("result").get("output").str().unwrap_or("").to_string()
        };
        let all: Vec<_> = (0..8).map(|i| th.spawn(move || one(i))).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
    // And each of them has its files when somebody asks again, also after the server was killed while they were on the disk.
    let check = |s: &Server| {
        for (i, a) in all.iter().enumerate() {
            assert_eq!(a.len(), 68, "{a}");
            assert_eq!(s.sh(&format!("d{i}"), "sha256sum < /work/f"), *a, "machine {i}");
        }
    };
    check(&s);
    if durability != "off" {
        s.0.kill().unwrap();
        s.0.wait().unwrap();
        s = start();
        check(&s);
    }
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn jobs_start_only_if_the_disk_could_take_the_others() {
    // Nobody knows yet what they need, all together have too little, and nobody can be sent to the disk: whoever is let in must be able to end.
    for (full, name) in [(true, "nodisk"), (false, "somedisk")] {
        let Some(dir) = data(name) else { return };
        let (key, port) = (key(&dir), port());
        let much = if full { "0" } else { "100000" };
        let s = serve_with(&dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "256", "--pause-mib", much, "--durability", "off"]);
        let run = |i| {
            let b = snowglob_base_server::obj! {"command" => "seq 1 2500000 | sort -r | sha256sum", "timeout_ms" => 60_000, "create_if_missing" => true};
            let j = s.call("POST", &format!("/p{i}/exec"), b).1;
            s.call("DELETE", &format!("/p{i}"), J::Null);
            j
        };
        let t = Instant::now();
        let all: Vec<J> = std::thread::scope(|th| {
            let all: Vec<_> = (0..6)
                .map(|i| {
                    th.spawn({
                        let run = &run;
                        move || run(i)
                    })
                })
                .collect();
            all.into_iter().map(|h| h.join().unwrap()).collect()
        });
        let out = |j: &J| j.get("result").get("output").str().map(String::from);
        let lost: Vec<&J> = all.iter().filter(|j| out(j).is_none_or(|o| o.len() < 60)).collect();
        assert!(lost.is_empty(), "disk full: {full}: {} lost: {lost:?}", lost.len());
        assert!(all.iter().all(|j| out(j) == out(&all[0])));
        assert!(t.elapsed() < Duration::from_secs(60), "{:?}", t.elapsed());
    }
}

/// Six jobs that need several times the memory there is, and nothing can go to the disk. The server knows from the first one what they need, and lets
/// in as many as fit: the others wait and nobody is ended. Without that, the control, some are ended, but one at a time, never all, and told why.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn jobs_wait_in_line_for_what_the_last_one_needed() {
    if !switches() {
        return;
    }
    let six = |line: bool| -> (Vec<J>, String) {
        let Some(dir) = data(if line { "line" } else { "noline" }) else { return (vec![], String::new()) };
        let (key, port) = (key(&dir), port());
        let mut c = Command::new(SNOWGLOB);
        c.env("SNOWGLOB_NO_PAUSE", "1");
        if !line {
            c.env("SNOWGLOB_NO_LINE", "1");
        }
        let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "1024", "--durability", "off"]);
        let run = |n: &str| {
            // Its own time limit would not do for all six one after the other: waiting does not count.
            let b = snowglob_base_server::obj! {"command" => "seq 1 2500000 | sort -r | sha256sum", "timeout_ms" => 20_000, "create_if_missing" => true};
            let (st, j) = s.call("POST", &format!("/{n}/exec"), b);
            assert_eq!(st, 200, "{j}");
            assert_eq!(s.call("DELETE", &format!("/{n}"), J::Null).0, 200);
            j
        };
        let right = run("alone").get("result").get("output").str().unwrap().to_string();
        let all = std::thread::scope(|th| {
            let all: Vec<_> = (0..6).map(|i| th.spawn(move || run(&format!("p{i}")))).collect();
            all.into_iter().map(|h| h.join().unwrap()).collect()
        });
        (all, right)
    };
    let wrong = |(all, right): &(Vec<J>, String)| -> Vec<String> {
        all.iter().filter(|j| j.get("result").get("output").str() != Some(right)).map(|j| j.to_string()).collect()
    };
    let with = wrong(&six(true));
    assert!(with.is_empty(), "{with:?}");
    let six = six(false);
    let without = wrong(&six);
    assert!(six.0.is_empty() || !without.is_empty(), "the control: all fitted in at once");
    assert!(without.len() < 6, "all were ended");
    assert!(without.iter().all(|j| j.contains("out of memory of this server")), "{without:?}");
}

/// What may go to the disk is for all keys together. Whoever deletes machines whose pages are there gives their room back: round after round has as much
/// as the first. It was counted for good, and after some rounds nobody could be sent to the disk any more.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn deleted_on_the_disk_gives_its_room_back() {
    if !switches() {
        return;
    }
    let Some(dir) = data("deleted") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "400", "--memory-mib", "1024", "--pause-mib", "600", "--durability", "off"]);
    let mut sent = 0;
    for round in 0..6 {
        for i in 0..5 {
            let b = snowglob_base_server::obj! {"command" => "head -c 90000000 /dev/zero > /work/f; wc -c < /work/f", "timeout_ms" => 60_000, "create_if_missing" => true};
            let (st, j) = s.call("POST", &format!("/r{round}m{i}/exec"), b);
            assert!(st == 200 && j.get("result").get("output").str() == Some("90000000\n"), "round {round}, machine {i}: {st} {j}");
        }
        let there = on_the_disk(&s, &dir);
        assert!(there >= 80, "round {round}: nobody was sent to the disk ({there} MiB)");
        sent += there;
        for i in 0..5 {
            s.call("DELETE", &format!("/r{round}m{i}"), J::Null);
        }
        let t = Instant::now();
        while on_the_disk(&s, &dir) > 0 {
            assert!(t.elapsed() < Duration::from_secs(10), "round {round}: files of machines that are gone");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(sent > 600, "only {sent} MiB went to the disk in all: this shows nothing");
}

/// Looking at memory that was never written costs a machine nothing, but the host a page table for each 2 MiB. That is memory like any other: machines
/// that do it wait and go to the disk, and nobody else notices. Control: before page tables were in the account they took 900 MB beside the 300.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn page_tables_are_memory_too() {
    if !switches() {
        return;
    }
    let Some(dir) = data("tables") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "400", "--memory-mib", "1024", "--durability", "off"]);
    let pid = s.0.id();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let look = "python3 -c \"import mmap,time\nn=20000\nm=mmap.mmap(-1,n<<21,flags=0x4022)\nt=time.time()\nk=0\nwhile time.time()<t+4 or not k:\n  k+=1\n  assert not any(m[i<<21] for i in range(n))\nprint('looked')\"";
    let most = std::thread::scope(|th| {
        let watch = th.spawn(|| {
            let mut most = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                most = most.max(tables(pid));
                std::thread::sleep(Duration::from_millis(50));
            }
            most
        });
        let call = |n: String, cmd: &str| {
            s.call(
                "POST",
                &format!("/{n}/exec"),
                snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => 60_000, "create_if_missing" => true},
            )
        };
        let bad: Vec<_> = (0..8).map(|i| th.spawn(move || call(format!("m{i}"), look))).collect();
        for i in 0..5 {
            let (_, j) = call("good".into(), "seq 1 1000000 | sort -r | sha256sum");
            assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "call {i} of the neighbour: {j}");
        }
        for h in bad {
            let (_, j) = h.join().unwrap();
            assert_eq!(j.get("result").get("output").str(), Some("looked\n"), "{j}");
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        watch.join().unwrap()
    });
    eprintln!("page tables: {} MiB at most", most >> 10);
    assert!(most < 350 << 10, "{} MiB of page tables where 300 are allowed for everything", most >> 10);
}
/// KiB of page tables of all processes that `of` started, and those of them.
fn tables(of: u32) -> u64 {
    let of = of.to_string();
    let all = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|d| std::fs::read_to_string(d.path().join("status")).ok());
    let field =
        |s: &str, k: &str| s.lines().find_map(|l| l.strip_prefix(k)).and_then(|l| l.split_whitespace().next()).unwrap_or("0").to_string();
    let v: Vec<(String, String, u64)> =
        all.map(|s| (field(&s, "Pid:"), field(&s, "PPid:"), field(&s, "VmPTE:").parse().unwrap())).collect();
    let mut ours = std::collections::HashSet::from([of]);
    loop {
        let n = ours.len();
        ours.extend(v.iter().filter(|x| ours.contains(&x.1)).map(|x| x.0.clone()).collect::<Vec<_>>());
        if ours.len() == n {
            return v.iter().filter(|x| ours.contains(&x.0)).map(|x| x.2).sum();
        }
    }
}

/// One machine doesn't come to the end of its slice when it should make room. It is passed over: one thread sends all machines to the disk and
/// brings them back, and if that waited for this one nobody would get on. SNOWGLOB_PLANT_BUSY holds it for 20 s at a time.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn one_that_does_not_stop_holds_up_nobody() {
    if !switches() {
        return;
    }
    let Some(dir) = data("busy") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1").env("SNOWGLOB_PLANT_BUSY", "stuck");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "400", "--memory-mib", "1024", "--durability", "off"]);
    let write = "head -c 90000000 /dev/zero > /work/f; sleep 0.3; sha256sum < /work/f";
    let run = |n: &str, cmd: &str| {
        s.call(
            "POST",
            &format!("/{n}/exec"),
            snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => 60_000, "create_if_missing" => true},
        )
        .1
    };
    let right = s.sh("alone", write);
    std::thread::scope(|th| {
        let t = Instant::now();
        let later = format!("sleep 2; {write}");
        let all: Vec<_> = (0..4).map(|i| (i, later.clone())).map(|(i, c)| th.spawn(move || run(&format!("g{i}"), &c))).collect();
        std::thread::sleep(Duration::from_secs(1));
        // The youngest that works is the first that should go.
        th.spawn(|| run("stuck", "head -c 90000000 /dev/zero > /work/f; while :; do :; done"));
        for (i, h) in all.into_iter().enumerate() {
            let j = h.join().unwrap();
            assert_eq!(j.get("result").get("output").str(), Some(&right[..]), "machine {i}: {j}");
        }
        let took = t.elapsed();
        eprintln!("the others took {took:?}");
        s.call("DELETE", "/stuck", J::Null);
        assert!(took < Duration::from_secs(12), "the others waited for the one that didn't stop: {took:?}");
    });
}

/// As `one_that_does_not_stop_holds_up_nobody`, for one that is on the disk and should come back: somebody has it in hand for 20 s. The others come and go meanwhile.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn one_that_cannot_come_back_holds_up_nobody() {
    if !switches() {
        return;
    }
    let Some(dir) = data("back") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1").env("SNOWGLOB_PLANT_GRIP", "stuck");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "400", "--memory-mib", "1024", "--durability", "off"]);
    let run = |n: &str, cmd: &str| {
        s.call(
            "POST",
            &format!("/{n}/exec"),
            snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => 60_000, "create_if_missing" => true},
        )
        .1
    };
    let write = |n: &str| run(n, "head -c 90000000 /dev/zero > /work/f; sha256sum < /work/f");
    let right = write("alone").to_string();
    assert!(right.contains("  -"), "{right}");
    write("stuck");
    for i in 0..5 {
        write(&format!("g{i}"));
    }
    std::thread::scope(|th| {
        let stuck = th.spawn(|| run("stuck", "echo here"));
        std::thread::sleep(Duration::from_millis(300));
        let t = Instant::now();
        for i in (0..5).chain(0..5) {
            let j = run(&format!("g{i}"), "wc -c < /work/f");
            assert_eq!(j.get("result").get("output").str(), Some("90000000\n"), "{j}");
        }
        let took = t.elapsed();
        let waits = !stuck.is_finished();
        eprintln!("the others took {took:?}, the one in hand still waits: {waits}");
        assert!(waits && took < Duration::from_secs(17), "{took:?} {waits}");
        // And it comes back in the end.
        let j = stuck.join().unwrap();
        assert_eq!(j.get("result").get("output").str(), Some("here\n"), "{j}");
    });
}

/// One large session that keeps working in the memory it holds must not make the others of its key wait as long as its command may
/// run (issue #177). Measured on 27 December 2026 with `--tenant-mib 700`: one session keeps writing to 512 MiB, another writes a
/// file of 90 MB, and that one was ready only when the large one's time limit ended. It stood on the disk all along: it was sent
/// there to make room, and the large one never stood still. Now one that stood still for memory for a turn gets its own, and the
/// one that went on longest is sent to the disk. What the large one wrote is still right after it comes back, and it goes on. The large
/// one may run for 60 s. tests/turns.py, 5 rounds in turn on 16 CPUs that others used too (1 January 2027): the neighbour took 62 s
/// (p50; 70 s the most) before, 12 s (29 s) with the turns, and the large one made as many passes in its time (its clock stands still
/// while it is on the disk).
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_large_session_does_not_starve_its_neighbours() {
    let (took, passes) = starving(false);
    assert!(took < Duration::from_secs(35), "the neighbour waited for the large session's time limit: {took:?}");
    assert!(passes >= 10, "the large session hardly went on: {passes} passes over its memory");
}
/// The control of the test above: PK_NOTURN=1 takes the turns away, and the neighbour waits for the large one's time limit again.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn a_neighbour_starved_by_a_large_session_is_noticed() {
    if !switches() {
        return;
    }
    let (took, _) = starving(true);
    assert!(took >= Duration::from_secs(45), "the control: the neighbour was ready after {took:?} without turns");
}
/// How long the neighbour took, and how many passes over its 512 MiB the large one made in its 60 s.
fn starving(planted: bool) -> (Duration, u64) {
    let Some(dir) = data(if planted { "starve-planted" } else { "starve" }) else { return (Duration::ZERO, 0) };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    if planted {
        c.env("PK_NOTURN", "1");
    }
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "700", "--memory-mib", "1024", "--durability", "off"]);
    let run = |n: &str, cmd: &str, timeout_ms: u64| {
        s.call(
            "POST",
            &format!("/{n}/exec"),
            snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => timeout_ms, "create_if_missing" => true},
        )
        .1
    };
    // It holds 512 MiB and writes to each page of it, pass after pass; after each pass every page holds the number of passes.
    let large = "python3 -c \"
b=bytearray(512<<20)
n=len(b)//4096
k=0
print('full',flush=True)
while True:
  for i in range(0,len(b),4096): b[i]=(b[i]+1)&255
  k+=1
  if b[::4096]!=bytes([k&255])*n: print('BAD',k,flush=True); raise SystemExit(1)
  print('pass',k,flush=True)
\"";
    std::thread::scope(|th| {
        let big = th.spawn(|| run("large", large, 60_000));
        // Until it holds its memory and works in it.
        std::thread::sleep(Duration::from_secs(5));
        let t = Instant::now();
        let j = run("n0", "head -c 90000000 /dev/zero > /work/f; wc -c < /work/f", 120_000);
        let took = t.elapsed();
        assert_eq!(j.get("result").get("output").str(), Some("90000000\n"), "the neighbour: {j}");
        let l = big.join().unwrap();
        let out = l.get("result").get("output").str().unwrap_or("").to_string();
        assert!(!out.contains("BAD"), "what the large session wrote changed: {out}");
        assert_eq!(l.get("result").get("exit_code").u64(), Some(124), "the large session ends at its time limit: {l}");
        let passes = out.lines().filter_map(|l| l.strip_prefix("pass ")?.parse::<u64>().ok()).max().unwrap_or(0);
        eprintln!("STARVE planted={planted} neighbour_ms={} large_passes={passes}", took.as_millis());
        (took, passes)
    })
}

/// It holds MIB MiB and writes to each page of it, pass after pass; after each pass every page holds the number of passes, and /work/k too.
const REWRITES: &str = "python3 -c \"
b=bytearray(MIB<<20)
n=len(b)//4096
k=0
while True:
  for i in range(0,len(b),4096): b[i]=(b[i]+1)&255
  k+=1
  if b[::4096]!=bytes([k&255])*n: print('BAD',k,flush=True); raise SystemExit(1)
  open('/work/k','w').write(str(k))
  print('pass',k,flush=True)
\"";
/// A command in a session of its own thread, whose answer comes by `tx` with its name and when it came, or not at all: a server that
/// hangs must fail the test, not hold it up.
fn exec_apart(port: u16, key: &str, n: &str, cmd: &str, timeout_ms: u64, tx: &std::sync::mpsc::Sender<(String, J, Instant)>) {
    let (key, n, cmd, tx) = (key.to_string(), n.to_string(), cmd.to_string(), tx.clone());
    std::thread::spawn(move || {
        let body = snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => timeout_ms, "create_if_missing" => true};
        let Ok(mut c) = Client::new(&format!("127.0.0.1:{port}"), &key) else { return };
        if let Ok((_, b)) = c.call("POST", &format!("/v1/sessions/{n}/exec"), body.to_string().as_bytes()) {
            let _ = tx.send((n, J::parse(&b).unwrap_or(J::Null), Instant::now()));
        }
    });
}
/// `n` answers by `by`, or the test fails with those that never came.
fn answers(rx: &std::sync::mpsc::Receiver<(String, J, Instant)>, n: usize, by: Instant, what: &str) -> HashMap<String, (J, Instant)> {
    let mut got = HashMap::new();
    while got.len() < n {
        match rx.recv_timeout(by.saturating_duration_since(Instant::now())) {
            Ok((name, j, at)) => drop(got.insert(name, (j, at))),
            Err(_) => panic!(
                "{what}: only {} of {n} commands answered in time, the server hangs: {:?}",
                got.len(),
                got.keys().collect::<Vec<_>>()
            ),
        }
    }
    got
}
/// What a session of REWRITES says: the last pass, whether a page was wrong, the exit code.
fn passes(j: &J) -> (u64, bool, Option<u64>) {
    let out = j.get("result").get("output").str().unwrap_or("");
    let p = out.lines().filter_map(|l| l.strip_prefix("pass ")?.parse::<u64>().ok()).max().unwrap_or(0);
    (p, out.contains("BAD"), j.get("result").get("exit_code").u64())
}
/// Bytes that a process read from the disk and wrote to it.
fn disk_io(pid: u32) -> (u64, u64) {
    let t = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap_or_default();
    let f = |k: &str| t.lines().find_map(|l| l.strip_prefix(k)).and_then(|v| v.trim().parse().ok()).unwrap_or(0u64);
    (f("read_bytes:"), f("write_bytes:"))
}

/// Three large sessions of one key that never end, where two of them fit, and a small one of another key. With the turns of the first
/// version, one of the large ones came back from the disk when the memory for all had room for it, but then the rule for keys (one that
/// has 4 times more than is left gets no more while another key has something) held it at once, and nobody of its key could make room:
/// none of the three commands with a limit of 40 s returned in 420 s (review of #238, 4 of 4 runs). Each must end at its limit, with
/// what it wrote right, and the small one must be done long before.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn three_large_sessions_and_a_neighbour_of_another_key_all_end() {
    let Some(dir) = data("three-large") else { return };
    let (a, b, port) = (key(&dir), key(&dir), port());
    let s = serve_with(&dir, port, &a, &["--tenant-mib", "700", "--memory-mib", "1024", "--durability", "off"]);
    let (tx, rx) = std::sync::mpsc::channel();
    let t = Instant::now();
    for i in 0..3 {
        exec_apart(port, &a, &format!("a{i}"), &REWRITES.replace("MIB", "400"), 40_000, &tx);
        std::thread::sleep(Duration::from_secs(1));
    }
    std::thread::sleep(Duration::from_secs(6));
    let t_b = Instant::now();
    exec_apart(port, &b, "b0", "head -c 90000000 /dev/zero > /work/f; wc -c < /work/f", 200_000, &tx);
    // One after the other they need 3 times 40 s, and the time to come back from the disk.
    let got = answers(&rx, 4, t + Duration::from_secs(300), "three large sessions and a neighbour");
    let (j, at) = &got["b0"];
    assert_eq!(j.get("result").get("output").str(), Some("90000000\n"), "the neighbour: {j}");
    eprintln!("the neighbour of another key took {:?}", *at - t_b);
    assert!(*at - t_b < Duration::from_secs(35), "the neighbour of another key waited {:?}", *at - t_b);
    for i in 0..3 {
        let (j, at) = &got[&format!("a{i}")];
        let (p, bad, code) = passes(j);
        eprintln!("a{i}: {p} passes, exit {code:?}, done after {:?}", *at - t);
        assert!(!bad && code == Some(124), "a{i} must end at its limit with its memory right: {j}");
    }
    drop(s);
}

/// A large session is copied and gets a branch while another one stands on the disk beside it, and the one on the disk is deleted. With
/// the turns of the first version the first one was ended (137, "no other machine could make room"), and the copy didn't answer a
/// command with a limit of 20 s in 420 s (review of #238). The first one ends at its limit, nobody is ended for memory, and the copy
/// (unless it was refused for memory, as main does at times) and the branch answer.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_copy_and_a_branch_beside_one_on_the_disk_answer() {
    let Some(dir) = data("copy-beside-held") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700", "--memory-mib", "1024", "--durability", "off"]);
    let (tx, rx) = std::sync::mpsc::channel();
    let cmd = REWRITES.replace("MIB", "400");
    exec_apart(port, &key, "l0", &cmd, 30_000, &tx);
    std::thread::sleep(Duration::from_secs(3));
    exec_apart(port, &key, "l1", &cmd, 30_000, &tx);
    // Once one of them is on the disk, 12 s after the first began: a copy and a branch of the first, 7 s later the second is deleted.
    let t = Instant::now();
    let held = |after: u64| {
        while t.elapsed() < Duration::from_secs(after) || on_the_disk(&s, &dir) < 300 && t.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(500));
        }
    };
    held(9);
    let f = s.call("POST", "/l0/fork", snowglob_base_server::obj! {"session_id" => "c0"});
    // A machine that doesn't answer in time may be asked again.
    let mut b = s.call("POST", "/l0/branch", snowglob_base_server::obj! {"name" => "b0"});
    for _ in 0..20 {
        if b.0 != 503 {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        b = s.call("POST", "/l0/branch", snowglob_base_server::obj! {"name" => "b0"});
    }
    eprintln!("fork {} {}; branch {} {}; on the disk {} MiB", f.0, f.1, b.0, b.1, on_the_disk(&s, &dir));
    held(16);
    let d = s.call("DELETE", "/l1", J::Null);
    eprintln!("delete l1: {} {}", d.0, d.1);
    let got = answers(&rx, 2, Instant::now() + Duration::from_secs(150), "two large sessions");
    let (p, bad, code) = passes(&got["l0"].0);
    eprintln!("l0: {p} passes, exit {code:?}");
    assert!(!bad && code == Some(124), "l0 must end at its limit: {}", got["l0"].0);
    // The second one stood on the disk until it was deleted: nobody had to end it for memory.
    let (_, bad, code) = passes(&got["l1"].0);
    eprintln!("l1: exit {code:?}, {}", got["l1"].0.get("error"));
    assert!(!bad && code != Some(137), "l1 was ended, not deleted: {}", got["l1"].0);
    // A copy may be refused while the memory for all is used up (507, as documented): then there is none to ask.
    assert!(f.0 == 200 || f.0 == 507, "the fork: {} {}", f.0, f.1);
    for (n, cmd) in [("c0", "cat /work/k; echo"), ("l0", "cat /work/k; echo")].into_iter().filter(|(n, _)| f.0 == 200 || *n != "c0") {
        exec_apart(port, &key, n, cmd, 20_000, &tx);
        let (_, (j, _)) = answers(&rx, 1, Instant::now() + Duration::from_secs(60), n).into_iter().next().unwrap();
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{n}: {j}");
        eprintln!("{n}: {:?}", j.get("result").get("output").str());
    }
    let (st, j) = s.call("POST", "/l0/checkout", snowglob_base_server::obj! {"name" => "b0"});
    assert_eq!(st, 200, "checkout of the branch: {j}");
    assert_eq!((b.0, d.0), (200, 200), "the branch, the delete: {} {}", b.1, d.1);
}

/// Two large sessions that both never end, neither of them small beside the other: a turn would cost a write and a read of 512 MiB each
/// time, and they would change places every 5 s for as long as their limits allow. With the turns of the first version the server wrote
/// 8098 MiB for two limits of 40 s (main: 863 MiB), and took 32 % longer for the same work (review of #238). Nobody is helped by it:
/// the second one may wait. Each still ends at its limit with its memory right; also while the first one that timed out is looked into
/// (SNOWGLOB_DEBUG_TIMEOUTS, which these tests set), when the second one was ended (137) in 2 of 2 runs.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn two_large_sessions_that_never_end_do_not_wear_out_the_disk() {
    let Some(dir) = data("two-large") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve_with(&dir, port, &key, &["--tenant-mib", "700", "--memory-mib", "1024", "--durability", "off"]);
    let (r0, w0) = disk_io(s.0.id());
    let (tx, rx) = std::sync::mpsc::channel();
    let t = Instant::now();
    for i in 0..2 {
        exec_apart(port, &key, &format!("l{i}"), &REWRITES.replace("MIB", "512"), 40_000, &tx);
        std::thread::sleep(Duration::from_secs(2));
    }
    let got = answers(&rx, 2, t + Duration::from_secs(240), "two large sessions");
    let (r1, w1) = disk_io(s.0.id());
    let (read, written) = ((r1 - r0) >> 20, (w1 - w0) >> 20);
    let p: Vec<_> = (0..2).map(|i| passes(&got[&format!("l{i}")].0)).collect();
    // For tests/turns.py, before the checks.
    eprintln!("TWO wall_ms={} read_mib={read} written_mib={written} passes={}", t.elapsed().as_millis(), p[0].0 + p[1].0);
    for (i, (n, bad, code)) in p.into_iter().enumerate() {
        eprintln!("l{i}: {n} passes, exit {code:?}");
        assert!(!bad && code == Some(124), "l{i} must end at its limit with its memory right: {}", got[&format!("l{i}")].0);
    }
    assert!(written <= 2048, "the server wrote {written} MiB for two sessions of 512 MiB (read {read} MiB)");
}

/// A small idle session of key B is on the disk, and is asked something, while two large ones of key A (400 MiB each, which don't both
/// fit) and a busy one of B work. The first on the disk in line is one of A, which the rule for keys keeps there while the other one of A
/// is in memory. On 1c9f36b only that first one was looked at, and B's small one waited behind it until A's command ended: 109 s (the
/// second review of #238, 2 of 2; main 50 s, when B's busy one ended). Now the first in line that can go on comes back.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_small_one_of_another_key_does_not_wait_behind_a_large_one_on_the_disk() {
    let Some(dir) = data("behind-large") else { return };
    let (a, b, port) = (key(&dir), key(&dir), port());
    let s = serve_with(&dir, port, &a, &["--tenant-mib", "700", "--memory-mib", "1024", "--durability", "off"]);
    let (tx, rx) = std::sync::mpsc::channel();
    exec_apart(port, &b, "b1", "head -c 40000000 /dev/zero > /work/f; wc -c < /work/f", 60_000, &tx);
    let got = answers(&rx, 1, Instant::now() + Duration::from_secs(60), "b1 first");
    assert_eq!(got["b1"].0.get("result").get("output").str(), Some("40000000\n"), "{}", got["b1"].0);
    let t = Instant::now();
    exec_apart(port, &a, "a0", &REWRITES.replace("MIB", "400"), 60_000, &tx);
    std::thread::sleep(Duration::from_secs(2));
    exec_apart(port, &b, "b0", &REWRITES.replace("MIB", "60"), 60_000, &tx);
    std::thread::sleep(Duration::from_secs(2));
    exec_apart(port, &a, "a1", &REWRITES.replace("MIB", "400"), 60_000, &tx);
    std::thread::sleep(Duration::from_secs(11));
    eprintln!("on the disk before b1 is asked: {} MiB", on_the_disk(&s, &dir));
    let asked = Instant::now();
    exec_apart(port, &b, "b1", "wc -c < /work/f", 200_000, &tx);
    let got = answers(&rx, 4, t + Duration::from_secs(400), "behind a large one");
    for n in ["a0", "a1", "b0"] {
        let (j, at) = &got[n];
        let (p, bad, code) = passes(j);
        eprintln!("{n}: {p} passes, exit {code:?}, done after {:?}", *at - t);
        assert!(!bad, "{n}: {j}");
    }
    let (j, at) = &got["b1"];
    eprintln!("b1 answered after {:?}", *at - asked);
    assert_eq!(j.get("result").get("output").str(), Some("40000000\n"), "{j}");
    assert!(*at - asked < Duration::from_secs(75), "b1 waited {:?} on the disk behind a large one", *at - asked);
}

/// Copies are made of machines whose pages are on the disk, go their own way, are asked and deleted in any order, their parents too: each has what it
/// wrote itself and what its parent had at that moment, in files and in the memory of a running program. There is never room for all of them. The control
/// takes pages from memory that a copy uses too.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn copies_of_machines_on_the_disk() {
    if !switches() {
        return;
    }
    for durability in ["off", "delta"] {
        let (wrong, out, n) = copies_out(durability, false);
        assert!(wrong.is_empty(), "{durability}, {n} steps: {wrong:?}");
        assert!(out > 10, "of {n} steps only {out} found the machine on the disk");
    }
    let (wrong, _, n) = copies_out("off", true);
    assert!(!wrong.is_empty(), "the control finds nothing in {n} steps");
    eprintln!("control: {}", wrong[0].chars().take(200).collect::<String>());
}
/// MiB of files without a name that the server has open: what is on the disk now.
fn on_the_disk(s: &Server, dir: &std::path::Path) -> u64 {
    let fds = std::fs::read_dir(format!("/proc/{}/fd", s.0.id())).unwrap().flatten();
    fds.filter(|f| std::fs::read_link(f.path()).is_ok_and(|p| p.starts_with(dir) && p.to_string_lossy().ends_with("(deleted)")))
        .filter_map(|f| std::fs::metadata(f.path()).ok())
        .map(|m| m.len())
        .sum::<u64>()
        >> 20
}
/// What was wrong, how many machines were asked for more than they had in memory, and how many steps there were.
fn copies_out(durability: &str, fault: bool) -> (Vec<String>, usize, usize) {
    const BLOCKS: usize = 12;
    let Some(dir) = data(&format!("copies-{durability}-{fault}")) else { return (vec![], 0, 0) };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1");
    if fault {
        c.env("PK_TAKEALL", "1");
    }
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "400", "--memory-mib", "1024", "--durability", durability]);
    let away = || on_the_disk(&s, &dir);
    // A block is 1 MiB of its number and that of its page, once in a file and once in the memory of the program.
    let code = |what: &str| {
        format!("import sys,struct\ndef b(t): return b''.join(struct.pack('<QQ',t,p)*256 for p in range(256))\ndef t(x):\n  n=struct.unpack_from('<Q',x)[0]\n  return n if bytes(x)==b(n) else 'BAD'\n{what}")
    };
    let post = |n: &str, what: &str| -> Result<String, String> {
        let (st, j) = s.call(
            "POST",
            &format!("/{n}/rpc"),
            snowglob_base_server::obj! {"code" => code(what), "timeout_ms" => 60_000, "create_if_missing" => true},
        );
        let r = j.get("result");
        if st == 200 && r.get("exit_code").u64() == Some(0) {
            Ok(r.get("output").str().unwrap_or("").trim().to_string())
        } else {
            Err(format!("{n}: {st} {j}"))
        }
    };
    let ends = std::sync::atomic::AtomicUsize::new(0);
    let (wrong, found, steps) =
        (std::sync::Mutex::new(vec![]), std::sync::atomic::AtomicUsize::new(0), std::sync::atomic::AtomicUsize::new(0));
    let end = Instant::now() + Duration::from_secs(25);
    std::thread::scope(|th| {
        for f in 0..4u64 {
            let (post, wrong, found, steps, away, s, ends) = (&post, &wrong, &found, &steps, &away, &s, &ends);
            th.spawn(move || {
                let mut x = 0x9e37_79b9_7f4a_7c15u64.wrapping_mul(f + 1);
                let mut rnd = |n: usize| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    (x >> 20) as usize % n
                };
                let ended = std::sync::Mutex::new(std::collections::HashSet::new());
                let bad = |w: String| {
                    if w.contains("out of memory of this server") {
                        ends.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        ended.lock().unwrap().insert(w.split(':').next().unwrap().to_string());
                    } else {
                        wrong.lock().unwrap().push(w);
                    }
                };

                let mut next = f * 1_000_000 + 1;
                // Each machine, and the number in each of its blocks.
                let mut all: Vec<(String, Vec<u64>)> = vec![];
                while Instant::now() < end && wrong.lock().unwrap().is_empty() {
                    steps.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    found.fetch_add((away() > 60) as usize, std::sync::atomic::Ordering::Relaxed);
                    // Pages that copies share belong to none of them and stay in memory. If that is too much one is ended, and told so: no fault here.
                    all.retain(|(n, _)| {
                        let gone = ended.lock().unwrap().remove(n);
                        if gone {
                            s.call("DELETE", &format!("/{n}"), J::Null);
                        }
                        !gone
                    });
                    let i = rnd(all.len().max(1));
                    match rnd(10) {
                        k if all.is_empty() || k < 2 && all.len() < 8 => {
                            let name = format!("f{f}-{next}");
                            let r = post(&name, &format!("sys.m=[bytearray(b({next}+i)) for i in range({BLOCKS})]\nopen('/work/f','wb').write(b''.join(sys.m))"));
                            // Far beyond the limit a new one is refused, as a copy is.
                            if r.as_ref().is_err_and(|e| e.starts_with(&format!("{name}: 507 ")) && !e.contains("session_id")) {
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                            r.err().map(bad);
                            all.push((name, (next..next + BLOCKS as u64).collect()));
                            next += BLOCKS as u64;
                        }
                        0..=4 if all.len() < 8 => {
                            let name = format!("f{f}-{next}");
                            next += 1;
                            let (st, j) = s.call("POST", &format!("/{}/fork", all[i].0), snowglob_base_server::obj! {"session_id" => name.as_str()});
                            // While nothing is free a copy is refused, for now.
                            if st == 507 {
                                std::thread::sleep(Duration::from_millis(50));
                                continue;
                            }
                            if st >= 300 {
                                bad(format!("fork of {}: {st} {j}", all[i].0));
                            }
                            all.push((name, all[i].1.clone()));
                        }
                        0..=5 if all.len() > 1 => {
                            let (n, _) = all.remove(i);
                            let (st, j) = s.call("DELETE", &format!("/{n}"), J::Null);
                            if st != 200 {
                                bad(format!("{n}: {st} {j}"));
                            }
                        }
                        6 | 7 => {
                            let k = rnd(BLOCKS);
                            let r = post(&all[i].0, &format!("sys.m[{k}][:]=b({next})\nf=open('/work/f','r+b')\nf.seek({k}<<20)\nf.write(sys.m[{k}])\nf.close()"));
                            r.err().map(bad);
                            all[i].1[k] = next;
                            next += 1;
                        }
                        _ => {
                            let want = format!("{0:?}\n{0:?}", all[i].1);
                            match post(&all[i].0, &format!("f=open('/work/f','rb')\nprint([t(x) for x in sys.m])\nprint([t(f.read(1<<20)) for i in range({BLOCKS})])")) {
                                Ok(r) if r == want => {}
                                Ok(r) => bad(format!("{}: {r} instead of {want}", all[i].0)),
                                Err(e) => bad(e),
                            }
                        }
                    }
                }
            });
        }
    });
    let n = |a: &std::sync::atomic::AtomicUsize| a.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "copies, {durability}, fault {fault}: {} steps, {} with more than 60 MiB on the disk, {} machines ended for want of memory",
        n(&steps),
        n(&found),
        n(&ends)
    );
    (wrong.into_inner().unwrap(), n(&found), n(&steps))
}

/// One small program goes on for ever, and another machine needs more than there is. The small one can't make room, whatever it does. The large one was
/// fetched from the disk as if it were alone and sent back as if it were not, ten times a second, and its client never heard anything: a pause doesn't count
/// for the time limit of a request.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn who_does_not_fit_is_told_so_beside_a_small_one_that_never_ends() {
    if !switches() {
        return;
    }
    let Some(dir) = data("small") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "1024", "--durability", "off"]);
    s.sh("small", "(while :; do :; done) > /dev/null 2>&1 & echo");
    let (tell, told) = std::sync::mpsc::channel();
    let (url, k) = (format!("127.0.0.1:{port}"), key.clone());
    std::thread::spawn(move || {
        let mut c = Client::new(&url, &k).unwrap();
        let body = snowglob_base_server::obj! {"command" => "python3 -c 'b=bytearray(b\"x\")*(500<<20)'", "timeout_ms" => 600_000, "create_if_missing" => true};
        let _ =
            tell.send(c.call("POST", "/v1/sessions/large/exec", body.to_string().as_bytes()).map(|(st, b)| (st, J::parse(&b).unwrap())));
    });
    let t = Instant::now();
    let r = told.recv_timeout(Duration::from_secs(150));
    let took = t.elapsed();
    let (_, j) = r.unwrap_or_else(|_| panic!("no answer after {took:?}")).unwrap();
    assert_eq!(j.get("result").get("exit_code").u64(), Some(137), "{j}");
    assert!(j.to_string().contains("the memory limit of 300 MiB for all sessions is reached"), "{j}");
    // A small one that ends soon may be all that is missing. So nobody is ended at once.
    assert!(took > Duration::from_secs(30), "ended after {took:?}");
    assert!(s.sh("small", "cat /proc/loadavg; ls /proc | grep -c '^[0-9]'").lines().count() == 2);
}

/// The second reviewer's two attacks, each beside others that work. Page tables that nobody counted would bring the host down, and with it all; 128 threads
/// that never rest would hold up the one thread that makes room. Each others' answers are right, and nobody waits long.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn a_machine_that_attacks_the_account_hurts_nobody() {
    if !switches() {
        return;
    }
    for (name, args, control) in [("tablebomb", "300000 2097152", "300000 4096"), ("manythreads", "128 4", "1 512")] {
        let Some(dir) = data(name) else { return };
        let exe = dir.join(name);
        let c = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/attack/");
        assert!(Command::new("cc")
            .args(["-O2", "-static", "-w", "-pthread", "-o"])
            .arg(&exe)
            .arg(format!("{c}{name}.c"))
            .status()
            .unwrap()
            .success());
        let (key, port) = (key(&dir), port());
        let mut c = Command::new(SNOWGLOB);
        c.env("SNOWGLOB_NO_LINE", "1");
        let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "700", "--memory-mib", "8192", "--durability", "off"]);
        let pid = s.0.id();
        let write = "head -c 90000000 /dev/zero > /work/f; sleep 0.3; sha256sum < /work/f";
        let run = |n: &str, cmd: &str, ms: u64| {
            s.call(
                "POST",
                &format!("/{n}/exec"),
                snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => ms, "create_if_missing" => true},
            )
            .1
        };
        let right = s.sh("alone", write);
        let mut usual = Duration::ZERO;
        for args in [control, args] {
            s.create(snowglob_base_server::obj! {"session_id" => "bad"});
            let mut c = Client::new(&format!("127.0.0.1:{port}"), &s.2).unwrap();
            assert!(c.call("PUT", "/v1/sessions/bad/files?path=x", &std::fs::read(&exe).unwrap()).unwrap().0 < 300);
            let (longest, most) = std::thread::scope(|th| {
                let bad = th.spawn(|| run("bad", &format!("chmod +x x; ./x {args}"), 15_000));
                let (mut longest, mut most, t) = (Duration::ZERO, 0, Instant::now());
                while t.elapsed() < Duration::from_secs(14) {
                    let one = Instant::now();
                    let all: Vec<_> = (0..4).map(|i| th.spawn(move || run(&format!("g{i}"), write, 60_000))).collect();
                    while !all.iter().all(|h| h.is_finished()) {
                        most = most.max(tables(pid));
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    for h in all {
                        let j = h.join().unwrap();
                        assert_eq!(j.get("result").get("output").str(), Some(&right[..]), "{name} {args}: {j}");
                    }
                    longest = longest.max(one.elapsed());
                }
                let j = bad.join().unwrap();
                eprintln!("{name} {args}: {}", j.to_string().chars().rev().take(300).collect::<String>().chars().rev().collect::<String>());
                (longest, most)
            });
            eprintln!("{name} {args}: page tables {} MiB, the slowest round of the others {longest:?}", most >> 10);
            assert!(most < 700 << 10, "page tables that nobody counted");
            // As long as with a machine that honestly uses as much, and some more: the disk's time varies.
            assert!(usual.is_zero() || longest < usual * 2 + Duration::from_secs(3), "{longest:?} instead of {usual:?}");
            usual = longest;
            s.call("DELETE", "/bad", J::Null);
        }
    }
}

/// The disk is full now and then while machines are sent there, before the first page or after some: nobody loses a page. Who can't be sent stays.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn a_disk_that_fills_up_costs_no_machine() {
    if !switches() {
        return;
    }
    let Some(dir) = data("fills") else { return };
    let (key, port) = (key(&dir), port());
    let bad = Failing::new(&dir.join("lib"));
    let mut c = Command::new(SNOWGLOB);
    c.env("SNOWGLOB_NO_LINE", "1");
    bad.command(&mut c);
    let mut s = serve_by(c, &dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "1024", "--durability", "off"]);
    let run = |s: &Server, n: &str| {
        let b = snowglob_base_server::obj! {"command" => "seq 1 2500000 | sort -r | sha256sum", "timeout_ms" => 60_000, "create_if_missing" => true};
        s.call("POST", &format!("/{n}/exec"), b).1
    };
    let right = run(&s, "alone").get("result").get("output").str().unwrap().to_string();
    // One machine is some 40 writes.
    bad.set(Call::Allocate, 4);
    bad.set(Call::Write, 60);
    let all: Vec<J> = std::thread::scope(|th| {
        let all: Vec<_> = (0..6).map(|i| (i, &s)).map(|(i, s)| th.spawn(move || run(s, &format!("p{i}")))).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let (a, w) = (bad.count(Call::Allocate), bad.count(Call::Write));
    eprintln!("full before the first page {a:?}, later {w:?} (calls, failed)");
    let wrong: Vec<&J> = all.iter().filter(|j| j.get("result").get("output").str() != Some(&right)).collect();
    assert!(wrong.is_empty(), "{wrong:?}");
    assert!(a.1 + w.1 > 0, "the disk was never full");
    assert!(s.0.try_wait().unwrap().is_none(), "the server is gone");
}

/// A disk that gives back something else than it was given: the machine is told to have crashed. No program goes on with wrong memory.
/// Control: PK_KEEPMAPS=1. The pages went while the machine's processes still mapped them, and those see zeroes.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn a_page_that_comes_back_wrong_is_never_used() {
    if !switches() {
        return;
    }
    let Some(dir) = data("pausebad") else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    c.env("PK_BADDISK", "1").env("SNOWGLOB_NO_LINE", "1");
    let s = serve_by(c, &dir, port, &key, &["--tenant-mib", "300", "--memory-mib", "1024", "--durability", "off"]);
    let run = |n: &str| {
        s.call(
            "POST",
            &format!("/{n}/exec"),
            snowglob_base_server::obj! {"command" => "seq 1 2500000 | sort -r | sha256sum", "create_if_missing" => true},
        )
        .1
    };
    let right = run("alone").get("result").get("output").str().unwrap().to_string();
    let all: Vec<J> = std::thread::scope(|th| {
        let all: Vec<_> = (0..6).map(|i| th.spawn(move || run(&format!("p{i}")))).collect();
        all.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let told = |j: &&J| j.to_string().contains("could not be read");
    let wrong: Vec<&J> = all.iter().filter(|j| !told(j) && j.get("result").get("output").str() != Some(&right)).collect();
    assert!(wrong.is_empty(), "{wrong:?}");
    assert!(all.iter().filter(told).count() > 0, "nothing was sent to the disk, or nobody noticed");
    assert_eq!(s.sh("new", "echo fine"), "fine\n");
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn postgres_keeps_every_acknowledged_commit() {
    let Some(dir) = data("postgres") else { return };
    let port = port().to_string();
    let rounds = std::env::var("SNOWGLOB_CRASH_ROUNDS").unwrap_or_else(|_| "5".into());
    let log = dir.with_extension("log");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/postgres.py");
    let o = Command::new("python3")
        .args([script, "crash", &port, &rounds])
        .arg(&log)
        .args([SNOWGLOB, "run", "postgres:17-alpine", "-e", "POSTGRES_PASSWORD=x", "-p", &format!("{port}:5432"), "--data"])
        .arg(&dir)
        .args(if tree() { &["--store", "tree", "--store-mib", "2048"][..] } else { &[] })
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stdout);
    let tail = std::fs::read_to_string(&log).unwrap_or_default();
    assert_eq!(dir.join("store").exists(), tree(), "the store that was asked for");
    assert!(o.status.success(), "{text}{}\n{}", String::from_utf8_lossy(&o.stderr), &tail[tail.len().saturating_sub(3000)..]);
    eprintln!("{text}");
}

/// Host calls of the engine that fail at random (tests/fail): that costs programs, never a machine or what it was told.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_failing_host_costs_no_machine() {
    if !fail::POSSIBLE {
        return eprintln!("skipped: a static server takes no faults");
    }
    let Some(dir) = data("failing") else { return };
    let (key, port) = (key(&dir), port());
    let bad = Failing::new(&dir.join("lib"));
    let start = || {
        let mut c = Command::new(SNOWGLOB);
        bad.command(&mut c);
        serve_by(c, &dir, port, &key, &[])
    };
    let mut s = start();
    const N: usize = 4;
    for i in 0..N {
        s.py(&format!("s{i}"), "import sys\nsys.n = 41");
    }
    // Confined processes: those of the server's one child. A machine keeps its own for 10 s after it was last used,
    // and then there are only those kept ready for all, 8.
    let children = |pid: &str| -> Vec<String> {
        let l = std::fs::read_dir("/proc").unwrap().flatten().map(|e| e.path());
        let of = |p: &PathBuf| Some(std::fs::read_to_string(p.join("stat")).ok()?.rsplit(')').next()?.split(' ').nth(2)? == pid);
        l.filter(|p| of(p) == Some(true)).map(|p| p.file_name().unwrap().to_string_lossy().into_owned()).collect()
    };
    let confined = |s: &Server| -> usize { children(&s.0.id().to_string()).iter().map(|c| children(c).len()).sum() };
    let mut calls = vec![(Call::Open, 5), (Call::Create, 5), (Call::Thread, 3), (Call::Wait, 10)];
    if tree() {
        // Its few files are made and opened at the start.
        calls.drain(..2);
    }
    calls.extend([(Call::Advise, 3), (Call::RecvFd, 12), (Call::Notify, 20)]);
    let before: Vec<_> = calls.iter().map(|(c, _)| bad.count(*c).0).collect();
    calls.iter().for_each(|(c, rate)| bad.set(*c, *rate));
    // For 15 s, and on until each kind has failed: of so many calls as the rate says in a row one does (fail.c).
    let begin = Instant::now();
    let on = || {
        let t = begin.elapsed().as_secs();
        t < 15 || t < 90 && calls.iter().any(|(c, _)| bad.count(*c).1 == 0)
    };
    let work = |i: usize| -> Result<(Vec<u32>, u32), std::io::Error> {
        let (mut told, mut k) = (vec![], 0);
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key)?;
        while on() {
            k += 1;
            // Several processes each time, and memory that comes and goes. Any of them may fail, but the shell itself writes.
            let cmd = format!("seq 1 20000 | sort -r | tail -1; head -c 20000000 /dev/zero | tail -c 1 | wc -c; echo {k} >> f");
            let q = snowglob_base_server::obj! {"command" => cmd, "timeout_ms" => 20_000};
            let (st, b) = c.call("POST", &format!("/v1/sessions/s{i}/exec"), q.to_string().as_bytes())?;
            let j = J::parse(&b).unwrap();
            assert!(!j.to_string().contains("crashed"), "{j}");
            if st == 200 && j.get("result").get("exit_code").u64() == Some(0) {
                told.push(k);
            }
            if k % 4 == 0 {
                let f = format!("f{i}-{k}");
                let q = snowglob_base_server::obj! {"session_id" => f.as_str()};
                if c.call("POST", &format!("/v1/sessions/s{i}/fork"), q.to_string().as_bytes())?.0 == 200 {
                    c.call("POST", &format!("/v1/sessions/{f}/exec"), b"{\"command\":\"echo x >> f\"}")?;
                    c.call("DELETE", &format!("/v1/sessions/{f}"), b"")?;
                }
            }
        }
        Ok((told, k))
    };
    // More requests at once than the server has threads: it starts some, and not getting one costs only time.
    let crowd = |i: usize| -> Result<(), std::io::Error> {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key)?;
        for _ in 0..3 {
            let st = c.call("POST", &format!("/v1/sessions/s{}/exec", i % N), b"{\"command\":\"sleep 0.5\"}")?.0;
            assert!(st == 200 || st == 503, "{st}");
        }
        Ok(())
    };
    let told: Vec<_> = std::thread::scope(|t| {
        let l: Vec<_> = (0..N).map(|i| t.spawn(move || work(i))).collect();
        let more: Vec<_> = (0..24).map(|i| t.spawn(move || crowd(i))).collect();
        more.into_iter().for_each(|h| h.join().unwrap().unwrap());
        l.into_iter().map(|h| h.join().unwrap().unwrap()).collect()
    });
    calls.iter().for_each(|(c, _)| bad.set(*c, 0));
    let counts: Vec<_> = calls.iter().zip(before).map(|((c, _), b)| (*c, (bad.count(*c).0 - b, bad.count(*c).1))).collect();
    eprintln!("calls that went well, of: {:?}; {counts:?}", told.iter().map(|t| (t.0.len(), t.1)).collect::<Vec<_>>());
    assert!(s.0.try_wait().unwrap().is_none(), "the server ended");
    // Mostly this is enough, but 25 s were seen too: the watchdog may wake late. None may stay for good.
    let t = Instant::now();
    std::thread::sleep(Duration::from_millis(12_500));
    while confined(&s) > 8 {
        assert!(t.elapsed() < Duration::from_secs(60), "{} confined processes are left although nobody works", confined(&s));
        std::thread::sleep(Duration::from_millis(500));
    }
    eprintln!("{} confined processes at rest after {:?}", confined(&s), t.elapsed());
    for again in [false, true] {
        for (i, (told, _)) in told.iter().enumerate() {
            let n = format!("s{i}");
            let got: Vec<u32> = s.sh(&n, "cat f").split_whitespace().map(|n| n.parse().unwrap()).collect();
            assert!(got.windows(2).all(|w| w[0] < w[1]), "{n}: {got:?}");
            assert!(told.iter().all(|k| got.contains(k)), "{n}: told {told:?}, found {got:?}");
            // Its interpreter was not in the middle of anything.
            assert_eq!(s.py(&n, "import sys\nprint(sys.n + 1, end='')"), "42", "{n}");
        }
        if !again {
            s.0.kill().unwrap();
            s.0.wait().unwrap();
            s = start();
        }
    }
    assert!(counts.iter().all(|c| c.1 .1 > 0), "never failed, so this test shows nothing about it: {counts:?}");
}

// ---- connections to the outside ----

/// A server on this host that answers each line with "you said" and the line. It remembers, by connection, the lines and how
/// it ended: well, or with a reset. After the line "slow" it reads nothing for a second; after "count" it only counts.
#[derive(Clone, Default)]
struct Outside(std::sync::Arc<std::sync::Mutex<Vec<(Vec<String>, usize, Option<bool>)>>>);
impl Outside {
    fn start() -> (Outside, u16) {
        Outside::at("127.0.0.1:0")
    }
    fn at(at: &str) -> (Outside, u16) {
        use std::io::{BufRead, Read, Write};
        let (o, l) = (Outside::default(), std::net::TcpListener::bind(at).unwrap());
        let (port, all) = (l.local_addr().unwrap().port(), o.0.clone());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let all = all.clone();
                let i = all.lock().unwrap().len(); // Only this thread adds any.
                all.lock().unwrap().push((vec![], 0, None));
                std::thread::spawn(move || {
                    let (mut r, mut w, mut line) = (std::io::BufReader::new(s.try_clone().unwrap()), s, String::new());
                    let good = loop {
                        line.clear();
                        match r.read_line(&mut line) {
                            Ok(0) => break true,
                            Err(_) => break false,
                            Ok(_) => {}
                        }
                        let t = line.trim().to_string();
                        all.lock().unwrap()[i].0.push(t.clone());
                        if t == "slow" {
                            std::thread::sleep(Duration::from_secs(1));
                        } else if t == "count" {
                            let mut b = [0; 65536];
                            break loop {
                                match r.read(&mut b) {
                                    Ok(0) => break true,
                                    Ok(n) => all.lock().unwrap()[i].1 += n,
                                    Err(_) => break false,
                                }
                            };
                        } else {
                            let _ = w.write_all(format!("you said {t}\n").as_bytes());
                        }
                    };
                    all.lock().unwrap()[i].2 = Some(good);
                });
            }
        });
        (o, port)
    }
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
    /// Lines, bytes counted, and the end of the connection that began with this line, once it has ended.
    fn ended(&self, first: &str) -> (Vec<String>, usize, bool) {
        let t = Instant::now();
        loop {
            if let Some((l, n, Some(good))) = self.0.lock().unwrap().iter().find(|c| c.0.first().is_some_and(|l| l == first)) {
                return (l.clone(), *n, *good);
            }
            assert!(t.elapsed() < Duration::from_secs(20), "the connection of {first:?} never ends");
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    fn lines(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().flat_map(|c| c.0.clone()).collect()
    }
}
/// A server with rules that let sessions reach `Outside` as api.example.com.
fn serve_out(dir: &PathBuf, port: u16, key: &str, out: u16) -> Server {
    serve_out_with(dir, port, key, out, &[])
}
fn serve_out_with(dir: &PathBuf, port: u16, key: &str, out: u16, more: &[&str]) -> Server {
    let rules = dir.join("lib-rules.json");
    let text = format!(
        r#"{{"allow":[{{"host":"*.example.com","ports":[{out}],"plain":true}}],"permit_host":["127.0.0.1:{out}"],"hosts":{{"api.example.com":["127.0.0.1"],"meta.example.com":["169.254.169.254"]}}}}"#
    );
    std::fs::write(&rules, text).unwrap();
    // SAFETY: a plain query.
    let user: &[&str] = if unsafe { libc::geteuid() } == 0 { &["--network-user", "54321"] } else { &[] };
    serve_with(dir, port, key, &[&["--network", rules.to_str().unwrap()], user, more].concat())
}
fn state_of(dir: &std::path::Path) -> PathBuf {
    let mut d = dir.to_path_buf().into_os_string();
    d.push(".network");
    d.into()
}
fn network(out: u16) -> J {
    J::parse(format!(r#"{{"allow":[{{"host":"api.example.com","ports":[{out}],"plain":true}},{{"host":"meta.example.com","ports":[{out}],"plain":true}}]}}"#).as_bytes()).unwrap()
}
/// For the resident interpreter: `sys.c(name)` connects, `sys.say(s, line)` returns the answer.
fn helpers(out: u16) -> String {
    format!(
        "import sys, socket\n\
         def c(name='api.example.com', port={out}):\n    s = socket.create_connection((name, port), 20)\n    return s\n\
         def say(s, t):\n    try:\n        s.sendall(t.encode() + b'\\n')\n        return s.recv(1000).decode().strip()\n    except OSError as e:\n        return type(e).__name__\n\
         sys.c, sys.say, sys.socket = c, say, socket\n"
    )
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_guest_reaches_what_the_rules_allow_and_nothing_else() {
    let Some(dir) = data("outside") else { return };
    let _ = std::fs::remove_dir_all(state_of(&dir));
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let s = serve_out(&dir, port, &key, out);
    let tries = format!(
        "{}\nfor name, port in [('api.example.com', {out}), ('api.example.com', {}), ('www.example.com', {out}), ('meta.example.com', {out}), ('127.0.0.1', {out}), ('10.0.2.2', {out}), ('198.18.0.77', {out})]:\n    \
         try: print(sys.say(sys.c(name, port), 'hello'))\n    except OSError as e: print(type(e).__name__)",
        helpers(out),
        out ^ 1
    );
    // Without asking there is no network, and nothing in the machine that speaks of one.
    s.create(snowglob_base_server::obj! {"session_id" => "none"});
    let direct = format!("import socket\nfor a in ['10.0.2.2', '198.18.0.1', '1.1.1.1']:\n    try: socket.create_connection((a, {out}), 5)\n    except OSError as e: print(e.errno)");
    assert_eq!(s.py("none", &direct), format!("{0}\n{0}\n{0}\n", libc::ENETUNREACH));
    assert_eq!(s.sh("none", "cat /etc/resolv.conf 2>/dev/null; echo"), "\n");
    s.create(snowglob_base_server::obj! {"session_id" => "a", "network" => network(out)});
    let want = "you said hello\nPermissionError\ngaierror\nPermissionError\nConnectionRefusedError\nPermissionError\nPermissionError\n"; // 127.0.0.1 is the machine itself
    assert_eq!(s.py("a", &tries), want);
    assert_eq!(outside.len(), 1);
    // The operator can read who wanted what.
    let log = std::fs::read_to_string(state_of(&dir).join("audit.jsonl")).unwrap();
    for w in ["\"kind\":\"open\"", "www.example.com", "address is blocked", "\"a "] {
        assert!(log.contains(w), "{w}: {log}");
    }
    // What cannot be is refused and not ignored.
    for (body, why) in [
        (r#"{"network":{"allow":[{"host":"*.com"}]}}"#, "network"),
        (r#"{"network":{"alow":[]}}"#, "alow"),
        (r#"{"network":{"secrets":["none"]}}"#, "none"),
        (r#"{"network":true}"#, "object"),
    ] {
        let (st, j) = s.call("POST", "", J::parse(body.as_bytes()).unwrap());
        assert!(st == 400 && j.to_string().contains(why), "{body}: {st} {j}");
    }
    let (st, j) = s.call("POST", "/none/fork", snowglob_base_server::obj! {"network" => network(out)});
    assert!(st == 400, "a copy got more than its parent has: {j}");
}

/// A program that asks for the address of its own machine's name has it at once, as in Docker. git does, when nobody told it who
/// commits, and with musl it waited 5 s for a name server that isn't there. musl's image brings an /etc/hosts of its own,
/// glibc's an empty one.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_machine_knows_its_own_name() {
    for (name, image) in [("ownmusl", "python:3.12-alpine"), ("ownglibc", "python:3.12-slim")] {
        let Some(dir) = data(name) else { return };
        let ((_outside, out), key, port) = (Outside::start(), key(&dir), port());
        let mut s = serve_out_with(&dir, port, &key, out, &["--image", image]);
        // A new process each time: glibc reads its settings once.
        let look = "python3 -c \"import socket, time\nt = time.monotonic(); n = socket.gethostname()\n\
                    try: a = socket.getaddrinfo(n, None, type=socket.SOCK_STREAM, flags=socket.AI_CANONNAME)\n\
                    except OSError as e: a = e\n\
                    print(n, a if isinstance(a, OSError) else [(x[3], x[4][0]) for x in a], 'late' if time.monotonic() - t > 2.5 else 'at once')\"";
        let want = "snowglob [('snowglob', '127.0.0.1')] at once\n";
        s.create(snowglob_base_server::obj! {"session_id" => "none"});
        s.create(snowglob_base_server::obj! {"session_id" => "net", "network" => network(out)});
        for id in ["none", "net"] {
            assert_eq!(s.sh(id, look), want, "{image}, {id}: {}", s.sh(id, "cat /etc/hosts"));
            assert_eq!(s.sh(id, "python3 -c \"import socket; print(socket.gethostbyname('localhost'))\""), "127.0.0.1\n", "{image}, {id}");
        }
        // What a machine's programs make of the file is theirs: no copy and no restart writes it again.
        s.sh("none", "echo '10.9.8.7 mine' >> /etc/hosts");
        s.sh("net", "echo '127.0.0.1 localhost' > /etc/hosts");
        let hosts = s.sh("none", "cat /etc/hosts");
        for id in ["none", "net"] {
            s.post(&format!("{id}/fork"), snowglob_base_server::obj! {"session_id" => format!("{id}-copy")});
        }
        for round in ["before", "after"] {
            for id in ["none", "none-copy"] {
                assert_eq!(
                    (s.sh(id, look).as_str(), s.sh(id, "cat /etc/hosts")),
                    (want, hosts.clone()),
                    "{image}, {id}, {round} the restart"
                );
            }
            for id in ["net", "net-copy"] {
                assert_eq!(s.sh(id, "cat /etc/hosts"), "127.0.0.1 localhost\n", "{image}, {id}, {round} the restart");
            }
            if round == "before" {
                s.0.kill().unwrap();
                s.0.wait().unwrap();
                s = serve_out_with(&dir, port, &key, out, &["--image", image]);
            }
        }
    }
}

/// A server cannot be copied or go back: one machine keeps each connection, and everybody else learns that it is over.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn connections_do_not_fork_or_go_back() {
    let Some(dir) = data("lines") else { return };
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let mut s = serve_out(&dir, port, &key, out);
    s.create(snowglob_base_server::obj! {"session_id" => "p", "network" => network(out)});
    s.py("p", &helpers(out));
    s.py("p", "import sys; sys.s = sys.c(); print(sys.say(sys.s, 'one'))");
    s.post("p/fork", snowglob_base_server::obj! {"session_id" => "f"});
    s.post("p/fork", snowglob_base_server::obj! {"session_id" => "x", "exact" => true});
    assert_eq!(s.py("p", "import sys; print(sys.say(sys.s, 'two'))"), "you said two\n");
    assert_eq!(s.py("f", "import sys; print(sys.say(sys.s, 'three'))"), "ConnectionResetError\n");
    assert_eq!(s.py("f", "import sys; print(sys.say(sys.c(), 'mine'))"), "you said mine\n");
    assert_eq!(s.py("x", "import sys\ntry: sys.c('10.0.2.2')\nexcept OSError as e: print(e.errno)"), format!("{}\n", libc::ENETUNREACH));
    // Undo: the call that said "two" never was, and neither machine nor server may go on with the connection.
    s.post("p/undo", snowglob_base_server::obj! {});
    assert_eq!(s.py("p", "import sys; print(sys.say(sys.s, 'four'))"), "ConnectionResetError\n");
    let (lines, _, good) = outside.ended("one");
    assert!(lines == ["one", "two"] && !good, "{lines:?}: the server must see a reset, not an end");
    assert_eq!(s.py("p", "import sys; sys.s = sys.c(); print(sys.say(sys.s, 'five'))"), "you said five\n");
    // The same when the server is killed.
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve_out(&dir, port, &key, out);
    assert!(!outside.ended("five").2);
    assert_eq!(s.py("p", "import sys; print(sys.say(sys.s, 'six'))"), "ConnectionResetError\n");
    assert_eq!(s.py("p", "import sys; sys.s = sys.c(); print(sys.say(sys.s, 'seven'))"), "you said seven\n");
    assert_eq!(s.py("f", "import sys; sys.s = sys.c(); print(sys.say(sys.s, 'eight'))"), "you said eight\n");
    assert_eq!(s.call("DELETE", "/p", J::Null).0, 200);
    assert!(!outside.ended("seven").2);
    assert_eq!(s.py("f", "import sys; print(sys.say(sys.s, 'nine'))"), "you said nine\n");
    assert!(outside.lines().iter().all(|l| !["three", "four", "six"].contains(&&**l)), "{:?}", outside.lines());
}

/// What a guest sent before it closed arrives whole, also at a server that is slow to read, and the machine's other programs
/// go on meanwhile. The broker's death costs connections and nothing else.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn data_arrives_whole_and_a_broker_can_die() {
    let Some(dir) = data("whole") else { return };
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let s = serve_out(&dir, port, &key, out);
    s.create(snowglob_base_server::obj! {"session_id" => "a", "network" => network(out)});
    s.py("a", &helpers(out));
    const N: usize = 20_000_000;
    s.py("a", &format!("import sys; t = sys.c(); t.sendall(b'slow\\ncount\\n' + bytes({N})); t.close()"));
    let (_, n, good) = outside.ended("slow");
    assert_eq!((n, good), (N, true));
    // A program that ends without closing.
    s.sh("a", &format!("python3 -c 'import socket,os\ns = socket.create_connection((\"api.example.com\", {out}))\ns.sendall(b\"ends\\ncount\\n\" + bytes(3000000)); os._exit(0)'"));
    assert_eq!(outside.ended("ends").1, 3_000_000);
    s.py("a", "import sys; sys.s = sys.c(); print(sys.say(sys.s, 'before'))");
    let brokers = || -> Vec<i32> {
        let l = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|e| e.file_name().to_str()?.parse::<i32>().ok());
        let me = state_of(&dir).to_string_lossy().into_owned();
        let line = |p: &i32| String::from_utf8_lossy(&std::fs::read(format!("/proc/{p}/cmdline")).unwrap_or_default()).into_owned();
        let of = |p: &i32| line(p).contains(&me) && !line(p).contains("launch");
        l.filter(of).collect()
    };
    let b = brokers();
    assert_eq!(b.len(), 1);
    // SAFETY: a process that this test's server started.
    unsafe { libc::kill(b[0], libc::SIGKILL) };
    assert_eq!(s.py("a", "import sys, time; time.sleep(1.5); print(sys.say(sys.s, 'after'))"), "ConnectionResetError\n");
    assert_eq!(s.py("a", "import sys; print(sys.say(sys.c(), 'again'))"), "you said again\n");
    assert_eq!(brokers().len(), 1);
    drop(s);
    let t = Instant::now();
    while !brokers().is_empty() {
        assert!(t.elapsed() < Duration::from_secs(5), "a broker outlives its server");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Before a server hears of something, it is stored: whatever moment the server dies at, no machine has forgotten a request
/// that somebody outside has seen.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn a_crash_forgets_no_request() {
    let Some(dir) = data("commit") else { return };
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let mut s = serve_out(&dir, port, &key, out);
    let mut from = 0;
    for round in 0..4 {
        let id = format!("a{round}");
        s.create(snowglob_base_server::obj! {"session_id" => id.as_str(), "network" => network(out)});
        // Nothing here asks for durability but the sending itself.
        let code = "import socket\ns = socket.create_connection(('api.example.com', PORT))\nf = open('/work/log', 'a')\nfor i in range(FROM, 1000000):\n f.write(f'{i}\\n'); f.flush(); s.sendall(f'{i}\\n'.encode()); s.recv(100)";
        let code = code.replace("PORT", &out.to_string()).replace("FROM", &from.to_string());
        s.sh(&id, &format!("python3 -c \"{code}\" > /dev/null 2>&1 &"));
        let seen = || outside.lines().iter().filter_map(|l| l.parse::<u32>().ok()).max().unwrap_or(0);
        let t = Instant::now();
        while seen() < from + 20 {
            assert!(t.elapsed() < Duration::from_secs(20), "nothing happens");
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(round * 37));
        s.0.kill().unwrap();
        s.0.wait().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        let seen = seen();
        s = serve_out(&dir, port, &key, out);
        let last: u32 = s.sh(&id, "tail -n 1 /work/log").trim().parse().unwrap();
        eprintln!("round {round}: the server saw {}, the machine remembers {}", seen - from, last - from);
        assert!(last >= seen, "the server has seen {seen}, the machine only remembers {last}");
        from = seen + 1000;
    }
}

/// A real image is built and its file can't be stored: nothing is made of it that a restart would not find again, and the template says
/// why. When the disk is well it can be used without another build.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn an_image_that_cannot_be_stored_is_not_used() {
    let Some(dir) = data("unstored") else { return };
    let (key, port) = (key(&dir), port());
    let lib = model::Disk::library(&dir);
    let disk = model::Disk::new(&lib, &dir, &dir);
    let mut c = Command::new(SNOWGLOB);
    disk.command(&mut c);
    let s = serve_by(c, &dir, port, &key, &[]);
    let ask = |m: &str, p: &str, b: &str| {
        let (st, b) = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap().call(m, &format!("/v1/{p}"), b.as_bytes()).unwrap();
        (st, J::parse(&b).unwrap())
    };
    let other = || ask("GET", "templates/other", "").1.get("template").clone();
    let image = ask("GET", "templates/default", "").1.get("template").get("image").str().unwrap().to_string();
    disk.fault(Some(model::Fault::Io), 1, 1 << 40);
    disk.only(model::Call::Any, "t-");
    let r = ask("POST", "templates", &format!("{{\"name\":\"other\",\"image\":\"{image}\"}}"));
    assert!(r.0 < 300, "{r:?}");
    let t = Instant::now();
    while other().get("status").str() == Some("building") {
        assert!(t.elapsed() < Duration::from_secs(400), "it is never built");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(disk.counted().1 > 0, "nothing failed");
    assert!(other().get("status").str() == Some("failed") && other().to_string().contains("cannot store"), "{}", other());
    let make = |n: &str| ask("POST", "sessions", &format!("{{\"session_id\":\"{n}\",\"template\":\"other\"}}"));
    let r = make("early");
    assert_eq!(r.0, 507, "{r:?}");
    assert_eq!(ask("GET", "sessions/early", "").0, 404);
    disk.fault(None, 0, 0);
    let r = make("late");
    assert_eq!(r.0, 200, "{r:?}");
    s.sh("late", "echo here > /work/f");
    drop(s);
    let s = serve(&dir, port, &key);
    assert_eq!(s.sh("late", "cat /work/f"), "here\n");
    assert_eq!(other().get("status").str(), Some("ready"), "{}", other());
    assert_eq!(make("again").0, 200);
    for p in [dir.with_extension("notes"), lib] {
        let _ = std::fs::remove_file(p);
    }
}

const TASK_SCOPE: &str = "SNOWGLOB_TEST_MULTI_TASK_SCOPE";

fn task_scope(name: &str, control: bool) -> Option<String> {
    let me = std::env::current_exe().unwrap();
    let max = "TasksMax=256";
    // SAFETY: a plain query.
    let user = ["--user"].iter().filter(|_| unsafe { libc::geteuid() } != 0);
    let mut c = Command::new("systemd-run");
    c.args(user).args(["--scope", "--quiet", "-p", max, "--"]).arg(me);
    c.args(["--exact", name, "--ignored", "--nocapture", "--test-threads=1"]).env(TASK_SCOPE, "1");
    if control {
        c.env("PK_NOSPLIT", "1");
    } else {
        c.env_remove("PK_NOSPLIT");
    }
    match c.output() {
        Ok(o) => Some(String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)),
        Err(e) => {
            not_run(&format!("no systemd-run: {e}"));
            None
        }
    }
}

#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn multi_tenants_split_the_task_limit() {
    if std::env::var_os(TASK_SCOPE).is_none() {
        let Some(out) = task_scope("multi_tenants_split_the_task_limit", false) else { return };
        if !out.contains("TASKS_MULTI begin") {
            not_run(&format!("systemd-run made no scope: {}", out.lines().next().unwrap_or("")));
            return;
        }
        assert!(out.contains("TASKS_MULTI ok"), "{out}");
        return;
    }
    println!("TASKS_MULTI begin");
    multi_task_scenario(false);
}

#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn multi_tenant_task_sharing_has_a_control() {
    if !switches() {
        return;
    }
    if std::env::var_os(TASK_SCOPE).is_none() {
        let Some(out) = task_scope("multi_tenant_task_sharing_has_a_control", true) else { return };
        if !out.contains("TASKS_MULTI begin") {
            not_run(&format!("systemd-run made no scope: {}", out.lines().next().unwrap_or("")));
            return;
        }
        assert!(out.contains("TASKS_MULTI control ok"), "{out}");
        return;
    }
    println!("TASKS_MULTI begin");
    multi_task_scenario(true);
}

fn multi_task_scenario(control: bool) {
    let Some(root) = data(if control { "multi-tasks-control" } else { "multi-tasks" }) else { return };
    let local_dir = snowglob_base_server::front::tenant_dir(&root, "local");
    let quiet_dir = snowglob_base_server::front::tenant_dir(&root, "quiet");
    for d in [&local_dir, &quiet_dir] {
        std::fs::create_dir_all(d).unwrap();
        let _ = Command::new("cp").arg("-rl").arg(root.parent().unwrap().join("blobs")).arg(d.join("blobs")).status();
    }
    let (local_key, quiet_key, port) = (key_of(&local_dir, "local"), key_of(&quiet_dir, "quiet"), port());
    let mut command = Command::new(SNOWGLOB);
    if control {
        command.env("PK_NOSPLIT", "1");
    }
    let _s = serve_by(
        command,
        &root,
        port,
        &local_key,
        &["--multi", "--image", "python:3.12-alpine", "--memory-mib", "128", "--tenant-mib", "1024"],
    );
    if !quiet_dir.join("blobs").is_dir() {
        let _ = Command::new("cp").arg("-rl").arg(local_dir.join("blobs")).arg(quiet_dir.join("blobs")).status();
    }
    let host = format!("127.0.0.1:{port}");
    let mut quiet = Client::new(&host, &quiet_key).unwrap();
    quiet.deadline(Duration::from_secs(5)).unwrap();
    let started_template = Instant::now();
    loop {
        if let Ok((_, b)) = quiet.call("GET", "/v1/templates/default", b"") {
            if J::parse(&b).unwrap().get("template").get("status").str() == Some("ready") {
                break;
            }
        }
        assert!(started_template.elapsed() < Duration::from_secs(400), "the quiet tenant got no template");
        std::thread::sleep(Duration::from_millis(50));
    }
    fn call(client: &mut Client, session: &str, command: &str) -> std::io::Result<(u16, Vec<u8>)> {
        let q = snowglob_base_server::obj! {"command" => command, "create_if_missing" => true}.to_string();
        client.call("POST", &format!("/v1/sessions/{session}/exec"), q.as_bytes())
    }
    call(&mut quiet, "quiet", "echo ready").unwrap();
    let mut local = Client::new(&host, &local_key).unwrap();
    local.deadline(Duration::from_secs(10)).unwrap();
    let limit = snowglob_flurry::host::task_limit().map_or(256, |(n, _)| n).min(4096);
    let machines = (3 * limit / 16 + 8) as usize;
    let mut started = 0;
    for i in 0..machines {
        let r = call(&mut local, &format!("busy{i}"), "(while sleep 1; do date > /tmp/file; done) >/dev/null 2>&1 &");
        match r {
            Ok((200, _)) => started += 1,
            r if !control => panic!("busy machine {i} did not start: {r:?}"),
            _ => {}
        }
    }
    assert!(started > 0, "no busy machine started");
    if !control {
        assert_eq!(started, machines, "only {started} of {machines} busy machines started");
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let turns = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let driver = {
        let (stop, turns, host, key) = (stop.clone(), turns.clone(), host.clone(), local_key.clone());
        std::thread::spawn(move || {
            let mut i = 0;
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let Ok(mut c) = Client::new(&host, &key) else {
                    std::thread::sleep(Duration::from_millis(1));
                    continue;
                };
                c.deadline(Duration::from_secs(4)).unwrap();
                if call(&mut c, &format!("busy{i}"), "cat /tmp/file >/dev/null").is_ok_and(|(st, _)| st == 200) {
                    turns.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                i = (i + 1) % started;
            }
        })
    };
    let warming = Instant::now();
    while turns.load(std::sync::atomic::Ordering::Relaxed) < started && warming.elapsed() < Duration::from_secs(15) {
        std::thread::sleep(Duration::from_millis(5));
    }
    let warmed = turns.load(std::sync::atomic::Ordering::Relaxed) >= started;
    let mut longest = Duration::ZERO;
    let mut answered = 0;
    for _ in 0..5 {
        let mut c = Client::new(&host, &quiet_key).unwrap();
        c.deadline(Duration::from_secs(4)).unwrap();
        let t = Instant::now();
        let r = call(&mut c, "quiet", "echo ok");
        longest = longest.max(t.elapsed());
        if r.is_ok_and(|(st, b)| st == 200 && J::parse(&b).unwrap().get("result").get("output").str() == Some("ok\n")) {
            answered += 1;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    driver.join().unwrap();
    let turns = turns.load(std::sync::atomic::Ordering::Relaxed);
    eprintln!(
        "TASKS_MULTI control {control}: {started} busy machines, {turns} busy turns, warmed {warmed}, {answered}/5 quiet answers, longest {longest:?}"
    );
    if control {
        assert!(answered < 5, "the control gave one tenant the whole limit and the quiet tenant was unharmed");
        println!("TASKS_MULTI control ok");
    } else {
        assert!(warmed, "only {turns} of {started} busy machines answered while warming");
        assert_eq!(answered, 5, "the quiet tenant lost answers: {answered}/5, longest {longest:?}");
        println!("TASKS_MULTI ok");
    }
}

/// Behind a front, each tenant has its own rules, broker and log, or none; the way there is the confined one of production.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn tenants_have_their_own_rules() {
    let Some(root) = data("rules") else { return };
    let ((outside, out), port) = (Outside::start(), port());
    let _ = std::fs::remove_dir_all(root.join("network"));
    let rules = root.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    for (t, name) in [("a", "for-a"), ("b", "for-b")] {
        let text = format!(
            r#"{{"allow":[{{"host":"{name}.example.com","ports":[{out}],"plain":true}}],"permit_host":["127.0.0.1:{out}"],"hosts":{{"{name}.example.com":["127.0.0.1"]}}}}"#
        );
        std::fs::write(rules.join(format!("{t}.json")), text).unwrap();
    }
    let keys = ["a", "b", "c"].map(|t| {
        let d = snowglob_base_server::front::tenant_dir(&root, t);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let _ = Command::new("cp").arg("-rl").arg(root.parent().unwrap().join("blobs")).arg(d.join("blobs")).status();
        key_of(&d, t)
    });
    // SAFETY: a plain query.
    let user: &[&str] = if unsafe { libc::geteuid() } == 0 { &["--network-user", "54321"] } else { &[] };
    // The log goes into a file, so that a wrong first answer can be printed with it.
    let mut server = Command::new(SNOWGLOB);
    server.stderr(std::fs::File::create(root.join("err")).unwrap());
    let _s = serve_by(server, &root, port, &keys[0], &[&["--multi", "--network", rules.to_str().unwrap()], user].concat());
    let get = |i: usize, name: &str| {
        let policy =
            format!(r#"{{"session_id":"s","network":{{"allow":[{{"host":"{name}.example.com","ports":[{out}],"plain":true}}]}}}}"#);
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &keys[i]).unwrap();
        let t = Instant::now();
        while c.call("GET", "/v1/templates/default", b"").map_or(true, |(_, b)| !String::from_utf8_lossy(&b).contains("\"ready\"")) {
            assert!(t.elapsed() < Duration::from_secs(300), "no template");
            std::thread::sleep(Duration::from_millis(50));
            c = Client::new(&format!("127.0.0.1:{port}"), &keys[i]).unwrap();
        }
        c.call("DELETE", "/v1/sessions/s", b"").unwrap();
        let (st, b) = c.call("POST", "/v1/sessions", policy.as_bytes()).unwrap();
        if st != 200 {
            return format!("{st} {}", String::from_utf8_lossy(&b));
        }
        // Start the machine and define the helpers first, as connections_do_not_fork_or_go_back does: the answer is the signal that
        // the machine is ready, so the network test below does not ask in the same call that starts the machine, which under load
        // is what made the combined call fail with PermissionError (issue #77).
        let (st, b) =
            c.call("POST", "/v1/sessions/s/rpc", snowglob_base_server::obj! {"code" => helpers(out)}.to_string().as_bytes()).unwrap();
        if st != 200 {
            return format!("{st} {}", String::from_utf8_lossy(&b));
        }
        let code = format!(
            "import sys\ntry: print(sys.say(sys.c('{name}.example.com'), 'I am {i}'))\nexcept OSError as e: print(type(e).__name__)"
        );
        let (_, b) = c.call("POST", "/v1/sessions/s/rpc", snowglob_base_server::obj! {"code" => code}.to_string().as_bytes()).unwrap();
        J::parse(&b).unwrap().get("result").get("output").str().unwrap_or("?").into()
    };
    // The first answer was once PermissionError under load, and why isn't known (issue #77): if it is wrong again, show what there is.
    let first = get(0, "for-a");
    if first != "you said I am 0\n" {
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| format!("{p}: {e}"));
        eprintln!("--- audit.jsonl of tenant a\n{}", read("network/a/audit.jsonl"));
        eprintln!("--- the server's output\n{}\n--- the server's log\n{}", read("out"), read("err"));
        let df = Command::new("df").arg("-h").arg(&root).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
        eprintln!("--- free disk space\n{}", df.unwrap_or_else(|e| format!("df: {e}")));
    }
    assert_eq!(first, "you said I am 0\n");
    assert_eq!(get(1, "for-b"), "you said I am 1\n");
    // Neither has what the other may, and who has no rules has no network.
    for (i, name) in [(0, "for-b"), (1, "for-a"), (2, "for-a")] {
        let r = get(i, name);
        assert!(r.starts_with("400") || r == "gaierror\n", "{i} {name}: {r}");
    }
    assert_eq!(outside.lines(), ["I am 0", "I am 1"]);
    for (t, mine, other) in [("a", "for-a", "for-b"), ("b", "for-b", "for-a")] {
        let log = std::fs::read_to_string(root.join("network").join(t).join("audit.jsonl")).unwrap();
        assert!(log.contains(&format!("\"host\":\"{mine}")) || log.contains(mine), "{log}");
        assert!(!log.lines().any(|l| l.contains(other) && l.contains("\"open\"")), "{log}");
    }
    assert!(!root.join("network/c").exists());
}

/// The nameservers of the host's own `/etc/resolv.conf`. The test below replaces that file for the server it starts, so the
/// server's own pulls (the default template) would no longer resolve; its name server forwards what it does not know to these.
fn original_nameservers() -> Vec<String> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| {
            s.lines()
                .filter_map(|l| l.trim().strip_prefix("nameserver "))
                .map(|ns| ns.trim().to_string())
                .filter(|ns| !ns.is_empty() && *ns != "127.0.0.77")
                .collect()
        })
        .unwrap_or_default()
}

/// A name server on 127.0.0.77 for the broker. Names below `flip` get the first address for one connection, the second for the
/// next, and so on. What is not in the list is forwarded to the host's own nameservers, so the server can still pull images.
fn name_server(names: Vec<(&'static str, Vec<std::net::IpAddr>)>, forward: Vec<String>) {
    let s = std::net::UdpSocket::bind("127.0.0.77:53").unwrap();
    std::thread::spawn(move || {
        let (mut b, mut asked) = ([0; 512], std::collections::HashMap::<String, usize>::new());
        while let Ok((n, from)) = s.recv_from(&mut b) {
            let (mut name, mut at) = (vec![], 12);
            while b[at] != 0 {
                name.push(String::from_utf8_lossy(&b[at + 1..at + 1 + b[at] as usize]).to_lowercase());
                at += 1 + b[at] as usize;
            }
            let (name, v6) = (name.join("."), b[at + 2] == 28);
            let found = names.iter().find(|x| x.0 == name);
            if found.is_none() {
                let mut answered = false;
                for ns in &forward {
                    let Ok(fwd) = std::net::UdpSocket::bind("0.0.0.0:0") else { continue };
                    let _ = fwd.set_read_timeout(Some(Duration::from_secs(2)));
                    if fwd.send_to(&b[..n], (ns.as_str(), 53)).is_err() {
                        continue;
                    }
                    let mut resp = [0; 512];
                    if let Ok((rn, _)) = fwd.recv_from(&mut resp) {
                        let _ = s.send_to(&resp[..rn], from);
                        answered = true;
                        break;
                    }
                }
                if !answered {
                    let mut p = b[..n].to_vec();
                    if p.len() >= 4 {
                        p[2] |= 0x80;
                        p[3] = (p[3] & 0xf0) | 2;
                    }
                    let _ = s.send_to(&p, from);
                }
                continue;
            }
            let all = found.map(|x| x.1.clone()).unwrap_or_default();
            let all: Vec<_> = if name.starts_with("flip") {
                let k = asked.entry(name).or_default();
                *k += !v6 as usize;
                vec![all[(*k - !v6 as usize) % all.len()]]
            } else {
                all
            };
            let all: Vec<_> = all.iter().filter(|a| a.is_ipv6() == v6).collect();
            let mut p = [&b[..2], &[0x81, 0x80, 0, 1, 0, all.len() as u8, 0, 0, 0, 0], &b[12..at + 5]].concat();
            for a in all {
                // Valid for no time at all.
                p.extend([0xc0, 12, 0, if v6 { 28 } else { 1 }, 0, 1, 0, 0, 0, 0]);
                match a {
                    std::net::IpAddr::V4(a) => p.extend([&[0, 4][..], &a.octets()].concat()),
                    std::net::IpAddr::V6(a) => p.extend([&[0, 16][..], &a.octets()].concat()),
                }
            }
            assert!(n >= at + 5);
            s.send_to(&p, from).unwrap();
        }
    });
}

/// Rules may allow every name and every address, and somebody else says where names lead: this host, its neighbours and the
/// cloud's metadata stay out of reach, however an address is written, whoever changes his mind, and wherever a redirect points.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn no_name_and_no_address_leads_to_this_host() {
    let Some(dir) = data("inward") else { return };
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } != 0 {
        return not_run("needs root, for a name server of its own");
    }
    let _ = std::fs::remove_dir_all(state_of(&dir));
    // 127.0.0.9 plays the Internet: the only private address that is open. The others wait at the same port and must hear nothing.
    let ((outside, out), key, port) = (Outside::at("127.0.0.9:0"), key(&dir), port());
    let own = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect("192.0.2.1:9").and_then(|_| s.local_addr())).unwrap().ip();
    // Where the host has no IPv6, only the refusal shows that ::1 is out of reach.
    let v6 = std::net::TcpListener::bind("[::1]:0").is_ok();
    let inner = [Some("127.0.0.1".to_string()), Some(own.to_string()), v6.then(|| "[::1]".into())];
    let inner: Vec<_> = inner.iter().flatten().map(|a| Outside::at(&format!("{a}:{out}")).0).collect();
    let web = std::net::TcpListener::bind("127.0.0.9:0").unwrap();
    let web_port = web.local_addr().unwrap().port();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for mut s in web.incoming().flatten() {
            let _ = s.read(&mut [0; 4096]);
            let _ = s.write_all(
                format!("HTTP/1.1 302 Found\r\nLocation: http://loop.example.com:{out}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            );
        }
    });
    let ip = |s: &str| s.parse::<std::net::IpAddr>().unwrap();
    // Name, addresses, whether a connection may come about.
    let names = [
        ("good.example.com", vec![ip("127.0.0.9")], true),
        ("loop.example.com", vec![ip("127.0.0.1")], false),
        ("own.example.com", vec![own], false),
        ("any.example.com", vec![ip("0.0.0.0")], false),
        ("meta.example.com", vec![ip("169.254.169.254")], false),
        ("lan.example.com", vec![ip("10.0.0.1"), ip("192.168.0.1"), ip("172.16.0.1"), ip("100.64.0.1")], false),
        ("loop6.example.com", vec![ip("::1")], false),
        ("mapped.example.com", vec![ip("::ffff:127.0.0.1")], false),
        ("old.example.com", vec![ip("::127.0.0.1")], false),
        ("nat64.example.com", vec![ip("64:ff9b::7f00:1")], false),
        ("sixtofour.example.com", vec![ip("2002:7f00:1::")], false),
        ("link6.example.com", vec![ip("fe80::1")], false),
        ("local6.example.com", vec![ip("fd00:ec2::254")], false),
        ("both.example.com", vec![ip("169.254.169.254"), ip("127.0.0.1"), ip("127.0.0.9")], true),
    ];
    let flip = ("flip.example.com", vec![ip("127.0.0.9"), ip("127.0.0.1"), own, ip("169.254.169.254")]);
    name_server(names.iter().map(|(n, a, _)| (*n, a.clone())).chain([flip]).collect(), original_nameservers());
    let resolv = dir.join("lib-resolv");
    std::fs::write(&resolv, "nameserver 127.0.0.77\noptions timeout:2 attempts:1\n").unwrap();
    let rules = dir.join("lib-rules.json");
    let all = format!(
        r#"{{"allow":[{{"host":"*.example.com","ports":[{out},{web_port}],"plain":true}},{{"cidr":"0.0.0.0/0","ports":[{out}],"plain":true}},{{"cidr":"::/0","ports":[{out}],"plain":true}}]"#
    );
    std::fs::write(&rules, format!(r#"{all},"permit_host":["127.0.0.9:{out}","127.0.0.9:{web_port}"]}}"#)).unwrap();
    let mut c = Command::new("unshare");
    c.args(["-m", "sh", "-c", "mount --make-rprivate / && mount --bind \"$0\" /etc/resolv.conf && exec \"$@\""]).arg(&resolv).arg(SNOWGLOB);
    let s = serve_by(c, &dir, port, &key, &["--network", rules.to_str().unwrap(), "--network-user", "54321"]);
    s.create(snowglob_base_server::obj! {"session_id" => "a", "network" => J::parse(format!("{all}}}").as_bytes()).unwrap()});
    s.py("a", &helpers(out));
    let hello = |name: &str| {
        let code = format!(
            "import sys\ntry: print(sys.say(sys.c('{name}'), 'hello'), end='')\nexcept OSError as e: print(type(e).__name__, end='')"
        );
        s.py("a", &code)
    };
    for (n, a, good) in &names {
        assert_eq!(hello(n), if *good { "you said hello" } else { "PermissionError" }, "{n}: {a:?}");
    }
    // It leads to the right place when the guest asks first, and elsewhere a moment later.
    let got: Vec<_> = (0..8).map(|_| hello("flip.example.com")).collect();
    assert_eq!(got.iter().filter(|g| *g == "you said hello").count(), 2, "{got:?}");
    assert_eq!(got.iter().filter(|g| *g == "PermissionError").count(), 6, "{got:?}");
    // Without a name. A machine has a loopback of its own, so 127.0.0.1 is not asked for here.
    for a in [
        "169.254.169.254",
        "10.0.0.1",
        "192.168.0.1",
        "0.0.0.0",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "fe80::1",
        "64:ff9b::7f00:1",
        "2002:7f00:1::",
        &own.to_string(),
    ] {
        let r = hello(a);
        assert!(r.ends_with("Error") || r == "OSError", "{a}: {r}");
    }
    let code = format!("import urllib.request\ntry: print(urllib.request.urlopen('http://good.example.com:{web_port}/', timeout=10).read())\nexcept OSError as e: print(e)");
    assert!(s.py("a", &code).contains("Permission denied"), "a redirect is a connection like any other");
    assert_eq!(inner.iter().map(Outside::len).sum::<usize>(), 0, "somebody on this host was reached");
    assert_eq!(outside.len(), 4);
}

/// Each question to the guest's name server is written to the log before the answer, so a machine that only asks could fill
/// the disk; and what a machine has asked is not forgotten when it goes back.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn questions_and_connections_are_limited() {
    let Some(dir) = data("limited") else { return };
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let ask = |n: usize| {
        format!(
            "import socket, struct, time\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); got = 0\n\
             q = struct.pack('>HHHHHH', 7, 0x100, 1, 0, 0, 0) + b'\\x03api\\x07example\\x03com\\0' + struct.pack('>HH', 1, 1)\n\
             for i in range({n}):\n    s.settimeout(0 if i % 8 else 0.05); s.sendto(q, ('10.0.2.3', 53))\n    try: s.recv(512); got += 1\n    except OSError: pass\n\
             s.settimeout(0.5)\ntry:\n    while True: s.recv(512); got += 1\nexcept OSError: pass\nprint(got, end='')"
        )
    };
    let rules = |limits: &str| {
        let _ = std::fs::remove_dir_all(state_of(&dir));
        let f = dir.join("lib-rules.json");
        let t = format!(
            r#"{{"allow":[{{"host":"api.example.com","ports":[{out}],"plain":true}}],"permit_host":["127.0.0.1:{out}"],"hosts":{{"api.example.com":["127.0.0.1"]}},"limits":{limits}}}"#
        );
        std::fs::write(&f, t).unwrap();
        // SAFETY: a plain query.
        let user: &[&str] = if unsafe { libc::geteuid() } == 0 { &["--network-user", "54321"] } else { &[] };
        serve_with(&dir, port, &key, &[&["--network", f.to_str().unwrap()], user].concat())
    };
    let new = |s: &Server, n: &str| {
        s.create(snowglob_base_server::obj! {"session_id" => n, "network" => J::parse(format!(r#"{{"allow":[{{"host":"api.example.com","ports":[{out}],"plain":true}}]}}"#).as_bytes()).unwrap()});
        s.py(n, &helpers(out));
    };
    let asked = |s: &Server, n: &str| -> f64 { s.py(n, &ask(400)).parse().unwrap() };
    // The control: with room for all questions, all are answered.
    let s = rules(r#"{"names":100000}"#);
    new(&s, "a");
    assert_eq!(asked(&s, "a"), 400.0);
    s.call("DELETE", "/a", J::Null);
    drop(s);
    // 2 a second and 10 at once; the tenant four times that.
    let s = rules(r#"{"names":2,"conns":3}"#);
    let t = Instant::now();
    new(&s, "a");
    let most = |t: Instant, n: f64| n * (10.0 + 2.0 * t.elapsed().as_secs_f64()) + 1.0;
    let n = asked(&s, "a");
    assert!(n >= 1.0 && n <= most(t, 1.0), "{n} answers");
    s.post("a/undo", snowglob_base_server::obj! {});
    let (u, again) = (Instant::now(), asked(&s, "a"));
    assert!(again <= 2.0 * u.elapsed().as_secs_f64() + 1.0 && n + again <= most(t, 1.0), "going back brought {again} new answers");
    // Copies have a count of their own, but not the tenant.
    let mut sum = n + again;
    for i in 0..6 {
        let f = format!("f{i}");
        s.post("a/fork", snowglob_base_server::obj! {"session_id" => f.as_str()});
        sum += asked(&s, &f);
    }
    assert!(sum <= most(t, 4.0), "{sum} answers in {:?}", t.elapsed());
    assert!(std::fs::read_to_string(dir.join("out")).is_ok());
    // It gets better by itself.
    std::thread::sleep(Duration::from_secs(5));
    let before = outside.len();
    let code = "import sys\nl = []; bad = []\nsock = sys.socket\na = sock.gethostbyname('api.example.com')\nfor i in range(8):\n    try: l.append(sys.c(a))\n    except OSError as e: bad.append(e.errno)\nprint(len(l), bad)".to_string();
    assert_eq!(s.py("a", &code), "3 [99, 99, 99, 99, 99]\n");
    assert_eq!(outside.len() - before, 3);
}

/// A program whose slice ends just when more waits for the host than the kernel lets wait must run on once the host took it.
/// Where it is put aside and forgotten, this fails only sometimes (once in 48 uploads); arch/engine/out-cost.py with
/// `--durability off` hung in every other round.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn an_upload_does_not_lose_its_program() {
    if tree() {
        return does_not_apply("without storing there is no store");
    }
    let Some(dir) = data("gush") else { return };
    let ((outside, out), key, port) = (Outside::start(), key(&dir), port());
    let _ = std::fs::remove_dir_all(state_of(&dir));
    let s = serve_out_with(&dir, port, &key, out, &["--durability", "off"]);
    const N: usize = 40_000_000;
    // One machine for each: what a session may send in a day is limited.
    for i in 0..24 {
        let id = format!("a{}", i / 4);
        if i % 4 == 0 {
            s.create(snowglob_base_server::obj! {"session_id" => id.as_str(), "network" => network(out)});
        }
        let code = format!("import socket\ns = socket.create_connection(('api.example.com', {out}))\ns.sendall(b'u{i}\\ncount\\n' + bytes({N})); s.close()");
        let j = s.post(&format!("{id}/rpc"), snowglob_base_server::obj! {"code" => code, "timeout_ms" => 20_000});
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "upload {i} hangs: {j}");
        assert_eq!(outside.ended(&format!("u{i}")).1, N);
    }
}

/// A thread waits on an epoll nested inside another (or in poll/select); another thread arms a pipe in the inner one later. The
/// waiter must wake (542a151; written by the second review, and shown there to fail without the repair).
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn nested_epoll_wakes_on_a_later_arm() {
    let Some(dir) = data("inflight") else { return };
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    s.create(snowglob_base_server::obj! {"session_id" => "en"});
    let repro = concat!(
        "import os, select, threading, time\n",
        "def case(name, wait, before):\n",
        "    r, w = os.pipe(); inner = select.epoll(); got = []\n",
        "    if before: inner.register(r, 0)\n",
        "    t = threading.Thread(target=lambda: got.append((bool(wait(inner)), time.time()))); t.start(); time.sleep(.3)\n",
        "    (inner.modify if before else inner.register)(r, select.EPOLLIN | select.EPOLLONESHOT); time.sleep(.1); n = time.time(); os.write(w, b'x'); t.join()\n",
        "    print(name, 'armed' if before else 'added', 'woken' if got[0][0] and got[0][1] - n < .4 else 'NOTwoken')\n",
        "def outer(e):\n o = select.epoll(); o.register(e, select.EPOLLIN | select.EPOLLONESHOT); return o.poll(1)\n",
        "def poll(e):\n p = select.poll(); p.register(e, select.POLLIN); return p.poll(1000)\n",
        "for b in (False, True): case('epoll', outer, b); case('poll', poll, b); case('select', lambda e: select.select([e], [], [], 1)[0], b)\n",
    );
    let out = s.sh("en", &format!("python3 - <<'PYEOF'\n{repro}PYEOF"));
    println!("{out}");
    assert_eq!(out.matches("woken").count(), 6, "not all six nested waits woke: {out}");
    assert!(!out.contains("NOTwoken"), "a nested wait missed a later arm: {out}");
}

/// Copies of copies, with few and with many changed files: each is what it was when it was made, and is still there after the server was killed.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn copies_of_copies() {
    let Some(dir) = data("copies") else { return };
    let (key, port) = (key(&dir), port());
    let mut s = serve(&dir, port, &key);
    let look = "cd / && find /etc /work /usr/local /big -xdev | sort | xargs stat -c '%n %s %Y %i %h' | sha256sum; cat /work/* /etc/hostname | sha256sum; ls /big | wc -l";
    s.sh("c", "echo 1 > /work/x; rm -r /usr/local/lib/python3.12/idlelib; mkdir /big; echo gone > /work/gone");
    let mut names = vec!["c".to_string()];
    for k in 0..5 {
        let n = format!("c{k}");
        s.post(&format!("{}/fork", names.last().unwrap()), snowglob_base_server::obj! {"session_id" => n.as_str()});
        s.sh(
            &n,
            &format!(
                "echo {k} >> /work/x; rm -f /work/gone; echo {k} > /work/new{k}; mv /etc/hostname /etc/h{k}; echo h{k} > /etc/hostname"
            ),
        );
        s.sh(&n, &format!("rm -f /work/new{}; head -c {k}5000 /dev/zero > /work/zero", k - 1));
        if k == 2 {
            // Beyond what stays on top of the list of the image; see `Vm::is_light`.
            s.sh(&n, "cd /big; for i in $(seq 6000); do : > f$i; done");
        }
        names.push(n);
    }
    let want: Vec<String> = names.iter().map(|n| s.sh(n, look)).collect();
    for _ in 0..2 {
        s.0.kill().unwrap();
        s.0.wait().unwrap();
        s = serve(&dir, port, &key);
        names.iter().zip(&want).for_each(|(n, w)| assert_eq!(s.sh(n, look), *w, "{n}"));
    }
    s.post("c1/fork", snowglob_base_server::obj! {"session_id" => "late"});
    assert_eq!(s.sh("late", look), want[2]);
}

/// Where strangers may ask for images they are smaller, unless the operator says otherwise. Older versions refuse what they would misread.
#[cfg(feature = "native")]
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn large_images_are_for_the_operator() {
    let Some(dir) = data("shared") else { return };
    let most = |more: &[&str]| {
        let (key, port) = (key(&dir), port());
        let s = serve_with(&dir, port, &key, more);
        let ask = snowglob_base_server::obj! {"name" => "x", "image" => "x", "size_mib" => 1u64 << 40}.to_string();
        let r = Client::new(&format!("127.0.0.1:{port}"), &s.2).unwrap().call("POST", "/v1/templates", ask.as_bytes()).unwrap();
        String::from_utf8(r.1).unwrap().split(" to ").nth(1).unwrap().split('"').next().unwrap().to_string()
    };
    assert_eq!(
        [&[][..], &["--demo", "--console"], &["--demo", "--console", "--image-mib", "9000"], &["--image-mib", "1000"]].map(most),
        ["32768", "4096", "9000", "1000"]
    );
    let (key, port) = (key(&dir), port());
    let s = serve(&dir, port, &key);
    // The files of templates begin with the name of their layout.
    let marked = || {
        let has = |p: PathBuf| std::fs::read(p).unwrap().windows(12).any(|w| w == b"state/large-");
        std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap())
            .filter(|e| e.file_name().as_encoded_bytes().starts_with(b"t-"))
            .filter(|e| has(e.path()))
            .count()
    };
    s.sh("a", "echo 1 > /work/x");
    assert_eq!(marked(), 0);
    s.post("a/fork", snowglob_base_server::obj! {"session_id" => "b"});
    assert_eq!(marked(), 1);
}

/// An image larger than 4 GiB: one layer and one file of it are too. Its files stay on the disk, and what a machine does with files beyond
/// 4 GiB gives the same as on Linux: when it is new, copied, started again and after the server was killed. Takes 11 GB of disk for a while.
#[cfg(feature = "native")]
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn an_image_larger_than_4_gib() {
    const MIB: u64 = 4200;
    let dir = data("large").expect("SNOWGLOB_REAL_DATA");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/large.py");
    let run = |c: &mut Command| {
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    };
    let small = "python:3.12-alpine";
    let told = run(Command::new(SNOWGLOB).args(["pull", small, "--data"]).arg(&dir));
    let base = told.split(|c: char| !c.is_ascii_hexdigit()).find(|w| w.len() == 64).unwrap().to_string();
    let t = Instant::now();
    let digest = run(Command::new("python3").args([script, "image"]).arg(dir.join("blobs")).args([&base, &MIB.to_string()]));
    eprintln!("made the image in {:.1} s", t.elapsed().as_secs_f64());
    let image = format!("python@{}", digest.trim());

    // Too large for what the operator allows, and for what a request does.
    let refused = Command::new(SNOWGLOB).args(["pull", &image, "--image-mib", "4100", "--data"]).arg(&dir).output().unwrap();
    assert!(!refused.status.success() && String::from_utf8_lossy(&refused.stderr).contains("limit exceeded"), "{refused:?}");

    let (key, port) = (key(&dir), port());
    let mut s = serve_with(&dir, port, &key, &["--image", small]);
    let make = |s: &Server, body: J| {
        Client::new(&format!("127.0.0.1:{port}"), &s.2).unwrap().call("POST", "/v1/templates", body.to_string().as_bytes()).unwrap()
    };
    let (st, b) = make(&s, snowglob_base_server::obj! {"name" => "large", "image" => image.as_str(), "size_mib" => 32769u64});
    assert!(st == 400 && String::from_utf8_lossy(&b).contains("32 to 32768"), "{st} {}", String::from_utf8_lossy(&b));
    let t = Instant::now();
    assert_eq!(make(&s, snowglob_base_server::obj! {"name" => "large", "image" => image.as_str(), "size_mib" => 8192u64}).0, 202);
    let template = |s: &Server| {
        let b = Client::new(&format!("127.0.0.1:{port}"), &s.2).unwrap().call("GET", "/v1/templates/large", b"").unwrap().1;
        J::parse(&b).unwrap().get("template").clone()
    };
    // All that the server has in memory, shared memory too, in MiB: now, and the most it ever had.
    let memory = |s: &Server| {
        let f = std::fs::read_to_string(format!("/proc/{}/status", s.0.id())).unwrap();
        ["VmRSS:", "VmHWM:"]
            .map(|k| f.lines().find(|l| l.starts_with(k)).unwrap().split_whitespace().nth(1).unwrap().parse::<u64>().unwrap() >> 10)
    };
    while template(&s).get("status").str() == Some("building") {
        std::thread::sleep(Duration::from_millis(200));
    }
    let j = template(&s);
    assert!(j.get("status").str() == Some("ready") && j.get("rootfs_mib").u64().unwrap() > MIB, "{j}");
    eprintln!("template after {:.1} s; memory in MiB {:?}", t.elapsed().as_secs_f64(), memory(&s));
    assert!(memory(&s)[1] < 3000, "its files were in memory");
    let left: Vec<_> =
        std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).filter(|n| n.contains("tmp")).collect();
    assert!(left.is_empty(), "{left:?}");

    let text = std::fs::read(script).unwrap();
    let create = |s: &Server, n: &str| {
        s.create(snowglob_base_server::obj! {"session_id" => n, "template" => "large"});
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &s.2).unwrap();
        assert!(c.call("PUT", &format!("/v1/sessions/{n}/files?path=large.py"), &text).unwrap().0 < 300);
    };
    let look = |s: &Server, n: &str, every: u64| s.sh(n, &format!("python3 /work/large.py read /large {MIB} {every}"));
    create(&s, "a");
    assert_eq!(look(&s, "a", 997), format!("{} pages\n", (MIB * 256 + 2).div_ceil(997) + 3));
    assert_eq!(s.sh("a", "cat /after-large"), "there");

    // The same questions to Linux.
    let tmp = dir.join("linux");
    std::fs::create_dir_all(&tmp).unwrap();
    let linux = run(Command::new("python3").args([script, "files"]).arg(&tmp));
    std::fs::remove_dir_all(&tmp).unwrap();
    let ask = "mkdir -p /work/t && python3 /work/large.py files /work/t";
    assert_eq!(s.sh("a", ask), linux);

    // What `df` and others see.
    let df = "import os; v = os.statvfs('/'); print(v.f_blocks * v.f_frsize >> 20, (v.f_blocks - v.f_bfree) * v.f_frsize >> 20, v.f_bavail * v.f_frsize >> 20)";
    let n: Vec<u64> = s.py("a", df).split_whitespace().map(|n| n.parse().unwrap()).collect();
    let used = j.get("rootfs_mib").u64().unwrap();
    assert!(n[0] > used + 900 && n[0] < 8193 && n[1].abs_diff(used) < 10 && n[2].abs_diff(n[0] - n[1]) < 2, "{n:?} of {used}");

    // Changes on both sides of 4 GiB in the file of the image, and copies that go their own way.
    let change =
        |c: &str| format!("import os\nf = os.open('/large', os.O_RDWR)\nos.pwrite(f, b'{c}' * 10000, (1 << 32) - 5000)\nos.fsync(f)");
    let there = "import os, hashlib\nf = os.open('/large', os.O_RDONLY)\nprint(os.fstat(f).st_size, hashlib.sha256(os.pread(f, 40000, (1 << 32) - 20000)).hexdigest(), os.pread(f, 3, (1 << 32) - 1))";
    let plain = s.py("a", there);
    s.py("a", &change("A"));
    let a = s.py("a", there);
    assert!(a != plain && a.contains("b'AAA'"), "{a}");
    let t = Instant::now();
    for i in 0..10 {
        s.post("a/fork", snowglob_base_server::obj! {"session_id" => format!("copy{i}")});
    }
    eprintln!("a copy takes {:.1} ms", t.elapsed().as_secs_f64() * 100.0);
    s.py("copy3", &change("C"));
    let c = s.py("copy3", there);
    assert!(c.contains("b'CCC'") && s.py("copy4", there) == a && s.py("a", there) == a, "{c}");

    // Stopped in order, then killed.
    for signal in [libc::SIGTERM, libc::SIGKILL] {
        // SAFETY: our own child.
        unsafe { libc::kill(s.0.id() as i32, signal) };
        s.0.wait().unwrap();
        let t = Instant::now();
        s = serve_with(&dir, port, &key, &["--image", small]);
        eprintln!("started again in {:.1} s; memory in MiB {:?}", t.elapsed().as_secs_f64(), memory(&s));
        assert!(memory(&s)[1] < 3000, "its files were in memory");
        for (n, want) in [("a", &a), ("copy4", &a), ("copy3", &c)] {
            assert_eq!(s.py(n, there), *want, "{n} after signal {signal}");
        }
        let n = format!("new{signal}");
        create(&s, &n);
        assert_eq!((s.py(&n, there), s.sh(&n, ask)), (plain.clone(), linux.clone()));
        s.py("copy3", &change("C"));
    }
    look(&s, "new9", 101);

    // Who reads more of it than the server may have in memory does so alone: neither the server ends nor another machine.
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve_with(&dir, port, &key, &["--image", small, "--tenant-mib", "1500"]);
    let others = ["copy4", "of-the-small-image"];
    others.iter().for_each(|n| drop(s.py(n, "import sys\nsys.n = 41")));
    let r = s.post("new9/exec", snowglob_base_server::obj! {"command" => "cat /large | wc -c"});
    assert!(!r.to_string().contains(&(MIB * 1048576 + 10001).to_string()), "{r}");
    eprintln!("read too much: {r}; memory in MiB {:?}", memory(&s));
    assert!(memory(&s)[1] < 1800, "{:?}", memory(&s));
    others.iter().for_each(|n| assert_eq!(s.py(n, "import sys\nprint(sys.n + 1, end='')"), "42", "{n}"));
    s.sh("new-of-the-small-image", "ls -lR / > /dev/null");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `--image-in-memory-mib` keeps the files of an image above so many MiB on the disk, read when a machine first looks at them, as an image
/// above 1 GiB always is. With many tenants, each with its own template, that is most of what an idle one holds: python:3.12-alpine has
/// 53 MiB of files, of which a first command reads 7 to 17 (30 December 2026). The answers are the same.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn the_files_of_an_image_can_stay_on_the_disk() {
    let Some(dir) = data("in-memory") else { return };
    let (key, port) = (key(&dir), port());
    let args = ["--console", "--image-in-memory-mib", "1"];
    let mut s = serve_with(&dir, port, &key, &args);
    let live = || {
        let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
        let (st, b) = c.call("GET", "/api/console/stats", b"").unwrap();
        let j = J::parse(&b).unwrap();
        assert_eq!(st, 200, "{j}");
        j.get("live_frames_kib").u64().unwrap() >> 10
    };
    let idle = live();
    assert!(idle < 40, "an idle server holds {idle} MiB of frames, with the image's 53 MiB of files on the disk");
    assert_eq!(s.sh("a", "python3 -c 'import json, sqlite3; print(json.dumps([1]))'"), "[1]\n");
    assert_eq!(
        s.sh("a", "sha256sum /usr/local/bin/python3.12 | cut -c1-16; wc -c < /usr/local/lib/libpython3.12.so.1.0"),
        s.sh("b", "sha256sum /usr/local/bin/python3.12 | cut -c1-16; wc -c < /usr/local/lib/libpython3.12.so.1.0")
    );
    eprintln!("an idle server with the image's files on the disk: {idle} MiB of frames, {} after a command", live());
    // After a start that reads the stored template, too.
    s.0.kill().unwrap();
    s.0.wait().unwrap();
    s = serve_with(&dir, port, &key, &args);
    let again = live();
    assert!(again < 40, "after a start: {again} MiB of frames");
    assert_eq!(s.sh("c", "python3 -c 'import json, sqlite3; print(json.dumps([1]))'"), "[1]\n");
}

/// Building a template frees frames that keep their memory: they were never given back, as that only begins at 64 MiB of them, and
/// stayed the server's for good, 37 MiB of the 107 MiB of an idle server with python:3.12-alpine (30 December 2026), with each tenant's
/// process of `--multi` paying them again. Afterwards an idle server holds its live frames and little more.
#[test]
#[ignore = "needs SNOWGLOB_REAL_DATA=DIR"]
fn an_idle_server_holds_its_live_frames_and_little_more() {
    idle_frames(false);
}
/// The control of the test above: PK_NOTPLTRIM=1 keeps those frames, and it notices.
#[test]
#[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA: check.sh, step controls"]
fn frames_kept_after_a_template_are_noticed() {
    if !switches() {
        return;
    }
    idle_frames(true);
}
fn idle_frames(kept: bool) {
    let Some(dir) = data(if kept { "trim-kept" } else { "trim" }) else { return };
    let (key, port) = (key(&dir), port());
    let mut c = Command::new(SNOWGLOB);
    if kept {
        c.env("PK_NOTPLTRIM", "1");
    }
    let s = serve_by(c, &dir, port, &key, &["--console"]);
    std::thread::sleep(Duration::from_secs(2));
    let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
    let (st, b) = c.call("GET", "/api/console/stats", b"").unwrap();
    let j = J::parse(&b).unwrap();
    assert_eq!(st, 200, "{j}");
    let live = j.get("live_frames_kib").u64().unwrap();
    // Frames with memory: the server's pages of the file of frames. Not all of its shared memory (RssShmem), which also has the
    // pages that it shares with its confined processes, in two files of their own (flurry's place.rs). Where those have no page,
    // Linux makes one for whoever reads there, also through /proc/PID/mem: on GitHub's runners a process of theirs (provjobd) reads
    // the first 8 MiB of each of our mappings so, and the two files held 13.5 MiB beyond their 72 kB (night runs 53235206888 and
    // 53269004270, traced at shmem_fault), none of it frames.
    let smaps = std::fs::read_to_string(format!("/proc/{}/smaps", s.0.id())).unwrap();
    let (mut shared, mut places, mut file) = (0, 0, "");
    for l in smaps.lines() {
        if l.split_whitespace().next().is_some_and(|w| w.contains('-') && !w.ends_with(':')) {
            file = l.split_whitespace().nth(5).unwrap_or("");
        } else if let Some(v) = l.strip_prefix("Rss:") {
            let kib: u64 = v.trim().trim_end_matches("kB").trim().parse().unwrap();
            match file {
                "/memfd:frames" => shared += kib,
                "/memfd:ctl" | "/memfd:cmd" => places += kib,
                _ => {}
            }
        }
    }
    let over = shared.saturating_sub(live);
    eprintln!("an idle server: {} MiB of live frames, {} MiB of frames with memory, {places} KiB of places", live >> 10, shared >> 10);
    assert!(shared > 0, "no mapping of the file of frames in\n{smaps}");
    if kept {
        assert!(over > 16 << 10, "the control: only {} MiB beyond the live frames", over >> 10);
    } else {
        assert!(over <= 8 << 10, "{} MiB of frames with memory beyond the {} MiB live ones", over >> 10, live >> 10);
    }
}
