//! End-to-end tests against a real server process running the scripted guest, on one subject:
//! keys, cookies, the console, demo visitors and tenants.
//! What all of them share is in serving/mod.rs. Until December 2026 they were one file, tests/server.rs.
#[allow(dead_code, unused_imports)]
mod serving;
use serving::*;

#[test]
fn access_rules() {
    let s = Server::new("access", "off");
    let host = format!("127.0.0.1:{}", s.port);
    let mut anon = Client::new(&host, "nope").unwrap();
    for p in ["/v1/sessions", "/v1/templates", "/api/console/keys", "/api/console/usage"] {
        assert_eq!(anon.call("GET", p, b"").unwrap().0, 401, "{p}");
    }
    for p in ["/api/nothing", "/dev/check.cjs", "/dev/mock.mjs", "/../Cargo.toml"] {
        assert_eq!(anon.call("GET", p, b"").unwrap().0, 404, "{p}");
    }
    assert_eq!(anon.call("GET", "/", b"").unwrap().0, 200);

    let raw = |m: &str| {
        let mut t = TcpStream::connect(&host).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        t.write_all(m.as_bytes()).unwrap();
        let mut b = String::new();
        t.read_to_string(&mut b).unwrap();
        b
    };
    let login = format!("{{\"token\":\"{}\"}}", s.key);
    let r = raw(&format!(
        "POST /api/console/login HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{login}",
        login.len()
    ));
    assert!(r.contains("HttpOnly") && r.contains("SameSite=Strict"), "{r}");
    let cookie = r.split("snowglob_session=").nth(1).unwrap().split(';').next().unwrap();
    let post = |origin: &str| {
        let o = if origin.is_empty() { String::new() } else { format!("Origin: {origin}\r\n") };
        let r = raw(&format!(
            "POST /v1/sessions HTTP/1.1\r\nHost: {host}\r\n{o}Cookie: snowglob_session={cookie}\r\nConnection: close\r\nContent-Length: 2\r\n\r\n{{}}"
        ));
        r.split(' ').nth(1).unwrap().to_string()
    };
    assert_eq!(post(&format!("http://{host}")), "200");
    assert_eq!(post("http://evil.example"), "403");
    assert_eq!(post(""), "403");

    // Demo tokens reach their own demo sessions and nothing else.
    let token = || {
        let (st, b) = Client::new(&host, "x").unwrap().call("GET", "/api/console/demo-token", b"").unwrap();
        assert_eq!(st, 200);
        J::parse(&b).unwrap().get("token").str().unwrap().to_string()
    };
    let (mut a, mut b) = (Client::new(&host, &token()).unwrap(), Client::new(&host, &token()).unwrap());
    let q = b"{\"command\":\"echo 1\",\"create_if_missing\":true}";
    assert_eq!(a.call("POST", "/v1/sessions/demo-a/exec", q).unwrap().0, 200);
    assert_eq!(b.call("POST", "/v1/sessions/demo-a/exec", q).unwrap().0, 403);
    assert_eq!(a.call("POST", "/v1/sessions/other/exec", q).unwrap().0, 403);
    for (m, p) in [("GET", "/v1/sessions"), ("GET", "/v1/templates"), ("DELETE", "/v1/sessions/demo-a"), ("GET", "/api/console/keys")] {
        assert_eq!(a.call(m, p, b"").unwrap().0, 403, "{m} {p}");
    }
    assert_eq!(a.call("POST", "/api/console/burst", b"{\"count\":1}").unwrap().0, 403);
}

/// The console is published only with `--console` (the rule of the release): without it its pages, the
/// sign-in and every `/api/console/` call answer 404, as if there were none, and what a key does under `/v1` stays. The control is the
/// same server with the console, which serves all of them.
#[test]
fn the_console_is_there_only_when_asked_for() {
    for on in [false, true] {
        let s = Server::new_with(if on { "console-on" } else { "console-off" }, "delta", |c| {
            c.env("SNOWGLOB_FAKE_CONSOLE", if on { "1" } else { "0" });
        });
        let get = |path: &str| raw(s.port, &format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"));
        let status = |r: &str| r.split(' ').nth(1).unwrap_or_default().to_string();
        let key = format!("{{\"key\":\"{}\"}}", s.key);
        let mut c = s.client();
        let asked = [
            ("the page", status(&get("/"))),
            ("a page by name", status(&get("/index.html"))),
            ("a path that is no file", status(&get("/sessions"))),
            ("the sign-in", status(&sign_in(s.port, &key).map(|_| "HTTP/1.1 200 ".to_string()).unwrap_or_else(|r| r))),
            ("an open call", status(&get("/api/console/comparison"))),
            ("a call with a key", c.call("GET", "/api/console/keys", b"").unwrap().0.to_string()),
        ];
        for (what, got) in asked {
            if on {
                assert_ne!(got, "404", "with --console, {what}");
            } else {
                assert_eq!(got, "404", "without --console, {what}");
            }
        }
        assert_eq!(c.call("GET", "/v1/sessions", b"").unwrap().0, 200, "the API, console {on}");
        assert_eq!(status(&get("/healthz")), "200");
        if on {
            // The comparison is answered without a key, so it says nothing of the host. The control: the request got the answer.
            let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim().to_string();
            let r = get("/api/console/comparison");
            assert!(r.contains("\"rows\""), "the control: {r}");
            assert!(host.is_empty() || !r.contains(&format!("\"{host}\"")), "a stranger learns the host's name: {r}");
            // Also from a comparison that `snowglob bench --save` wrote, as an older version did, with the host's name in it.
            let saved = format!(
                "{{\"measured_at\":\"2026-12-28\",\"host\":\"{host}\",\"method\":\"m\",\"rows\":[{{\"id\":\"snowglob\",\"name\":\"snowglob\"}}]}}"
            );
            std::fs::write(s.dir.join("comparison.json"), saved).unwrap();
            let r = get("/api/console/comparison");
            assert!(r.contains("\"method\":\"m\""), "the control: the saved one is served: {r}");
            assert!(host.is_empty() || !r.contains(&format!("\"{host}\"")), "a saved comparison tells a stranger the host's name: {r}");
        }
    }
}

/// The control of the test above: with the console served without `--console` (PK_CONSOLE=always), or a saved comparison served with
/// the host's name in it (PK_CONSOLE=host), as before each was repaired, it notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_console_that_says_too_much_is_noticed() {
    let run = |fault: Option<&str>, said: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env("PK_CONSOLE", f);
        }
        let out = c.args(["--exact", "the_console_is_there_only_when_asked_for"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains(said))
    };
    for (f, said) in [("always", "without --console, the page"), ("host", "a saved comparison tells a stranger the host's name")] {
        assert_eq!(run(None, said), (true, false), "without the fault");
        assert_eq!(run(Some(f), said), (false, true), "with {f}");
    }
}

/// The real program: without `--console` it says at the start that the console is off, and `--demo`, which shows the console to
/// visitors, is refused without it. With `--console` neither (the control).
#[test]
fn the_console_switch_is_said_and_demo_needs_it() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-console-switch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = |more: &[&str]| start_serve(&dir, &[&["--listen", "127.0.0.1:0"][..], more].concat());
    let (_, text) = start(&[]);
    assert!(text.contains("the console is off") && text.contains("--console"), "without: {text}");
    let (code, text) = start(&["--demo"]);
    assert!(code == Some(2) && text.contains("--demo") && text.contains("--console"), "--demo alone: {code:?} {text}");
    let (code, text) = start(&["--console"]);
    assert!(code.is_none() && !text.contains("the console is off"), "control, with --console: {code:?} {text}");
    let (code, text) = start(&["--demo", "--console"]);
    assert!(code.is_none() && !text.contains("needs --console"), "control, --demo with --console: {code:?} {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The real program, `snowglob serve` with `args`, in `dir`: how it ended, if it did, and what it said until it had said whether there
/// is a console; then it is stopped.
fn start_serve(dir: &std::path::Path, args: &[&str]) -> (Option<i32>, String) {
    let data = dir.join("data").to_str().unwrap().to_string();
    let snowglob = std::env::current_exe().unwrap().parent().unwrap().parent().unwrap().join("snowglob");
    let log = dir.join("log");
    let mut c = Command::new(&snowglob);
    c.args(["serve", "--data", &data, "--allow-no-landlock"]).args(args);
    c.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", dir);
    c.stdout(std::fs::File::create(&log).unwrap()).stderr(std::fs::File::options().append(true).open(&log).unwrap());
    let mut c = c.spawn().unwrap();
    let t = Instant::now();
    let said = |s: &str| s.contains("console") || s.contains("confined");
    while !said(&std::fs::read_to_string(&log).unwrap()) && c.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(10));
    }
    // Whatever comes right after it, too.
    std::thread::sleep(Duration::from_millis(300));
    let ended = c.try_wait().unwrap();
    let _ = c.kill();
    c.wait().unwrap();
    (ended.and_then(|e| e.code()), std::fs::read_to_string(&log).unwrap())
}

/// The real program: `--demo` gives keys to visitors, and 1.0 claims no isolation for strangers' code (docs/LIMITS.md, "Whose code"). Where
/// others than this host reach it, the start says so, once. On this host alone, and without `--demo`, it doesn't (the controls).
#[test]
fn a_demo_that_others_reach_is_warned_of() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-demo-warning-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = |more: &[&str]| start_serve(&dir, &[more, &["--console"]].concat());
    let warned = |text: &str| text.matches("not for strangers").count();
    let (here, public) = (["--listen", "127.0.0.1:0"], ["--public-url", "https://snowglob.example.com"]);
    let wide = [&["--listen", "0.0.0.0:0"][..], &["--listen", "127.0.0.1:0", "--proxy", "127.0.0.1"], &here];
    for w in wide.map(|w| [w, &public].concat()) {
        let (code, text) = start(&[&w[..], &["--demo"]].concat());
        assert!(code.is_none() && warned(&text) == 1, "{w:?} with --demo: {code:?} {text}");
        let (code, text) = start(&w);
        assert!(code.is_none() && warned(&text) == 0, "control, {w:?} without --demo: {code:?} {text}");
    }
    for local in
        [&[][..], &["--public-url", "http://localhost:8787"], &["--public-url", "http://127.0.0.1:8787"], &["--public-url", "http://[::1]"]]
    {
        let (code, text) = start(&[&here[..], local, &["--demo"]].concat());
        assert!(code.is_none() && warned(&text) == 0, "control, on this host with {local:?}: {code:?} {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The real program: a console that others can reach, on an address beyond this host or behind a proxy, needs `--public-url`, because
/// only that says from which page a browser may use it; the start is refused without it, and says so. On this host alone it starts as
/// before, and so does a server without the console (the controls).
#[test]
fn a_console_that_others_reach_needs_a_public_url() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-console-public-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let start = |more: &[&str]| start_serve(&dir, more);
    for wide in [&["--listen", "0.0.0.0:0"][..], &["--listen", "127.0.0.1:0", "--proxy", "127.0.0.1"]] {
        let (code, text) = start(&[wide, &["--console"]].concat());
        assert!(code == Some(2) && text.contains("--public-url"), "{wide:?} without --public-url: {code:?} {text}");
        let (code, text) = start(&[wide, &["--console", "--public-url", "https://snowglob.example.com"]].concat());
        assert!(code.is_none() && !text.contains("--public-url"), "control, {wide:?} with --public-url: {code:?} {text}");
        let (code, text) = start(wide);
        assert!(code.is_none() && text.contains("the console is off"), "control, {wide:?} without the console: {code:?} {text}");
    }
    let (code, text) = start(&["--listen", "127.0.0.1:0", "--console"]);
    assert!(code.is_none() && !text.contains("--public-url"), "control, on this host: {code:?} {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn sign_in(port: u16, body: &str) -> Result<String, String> {
    let n = body.len();
    let r = raw(port, &format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {n}\r\n\r\n{body}"));
    r.split("Set-Cookie: ").nth(1).map(|c| c.split(';').next().unwrap().to_string()).ok_or(r)
}
/// The process of this tenant, if it runs.
fn worker_of(s: &Server, tenant: &str) -> Option<i32> {
    let all = std::fs::read_dir("/proc").unwrap().flatten();
    all.filter_map(|e| Some((e.file_name().to_str()?.parse().ok()?, std::fs::read_to_string(e.path().join("cmdline")).ok()?)))
        .find(|(_, c)| c.contains(&format!("--worker\0{tenant}\0")) && c.contains(s.dir.to_str().unwrap()))
        .map(|p| p.0)
}
/// The name of a tenant in a cookie is only believed if the server has written it: otherwise a stranger learns which tenants there are,
/// starts their processes, and reads what is meant for them.
#[test]
fn a_name_in_a_cookie_proves_nothing() {
    let s = Server::new("cookie", "multi");
    let (ka, _kb) = (tenant(&s, "acme"), tenant(&s, "bolt"));
    let ask = |path: &str, cookie: &str| get(s.port, path, &format!("Cookie: {cookie}\r\n"));
    let zeros = "0".repeat(64);
    for path in ["/api/console/stats", "/api/console/me", "/api/console/demo-token", "/v1/sessions", "/healthz", "/"] {
        let said: Vec<String> = ["acme", "nobody"]
            .iter()
            .flat_map(|t| [format!("{t}~00"), format!("{t}~{zeros}~{zeros}"), format!("{t}~~")])
            .map(|c| ask(path, &format!("snowglob_session={c}")).split("\r\n").next().unwrap().to_string())
            .collect();
        assert!(said.iter().all(|r| *r == said[0]), "{path}: {said:?}");
        assert_eq!(running(&s), ["local"], "{path} started somebody's process");
    }
    // The counters of a server are for those who may use it.
    assert!(get(s.port, "/api/console/stats", "").starts_with("HTTP/1.1 401 "));
    // Whoever has signed in is known on every connection.
    let mine = sign_in(s.port, &format!("{{\"token\":\"{ka}\"}}")).unwrap();
    for _ in 0..3 {
        assert!(ask("/api/console/me", &mine).contains("\"tenant_id\":\"acme\""), "{}", ask("/api/console/me", &mine));
        assert!(ask("/api/console/stats", &mine).starts_with("HTTP/1.1 200 "));
    }
    // Now that the tenant's process runs, a name without its tag still tells nothing about it.
    for path in ["/api/console/stats", "/api/console/me", "/api/console/demo-token", "/v1/sessions", "/healthz", "/"] {
        let said: Vec<String> = ["acme", "nobody"]
            .iter()
            .flat_map(|t| [format!("{t}~00"), format!("{t}~{zeros}~{zeros}"), format!("{t}~~")])
            // Under the cookie's name of before 30 December 2026, which is read until 1.0.
            .map(|c| ask(path, &format!("mote_session={c}")))
            // Keys and times that are made new for each answer aside.
            .map(|r| {
                r.split("\r\n").next().unwrap().to_string()
                    + &r.split("\r\n\r\n").nth(1).unwrap_or("").replace(|c: char| c.is_ascii_hexdigit(), "")
            })
            .collect();
        assert!(said.iter().all(|r| *r == said[0]), "{path}, a name alone told something: {said:?}");
    }
    // And can't take the proof along to another name.
    let other = mine.replace("=acme~", "=bolt~");
    assert_ne!(other, mine);
    assert!(ask("/api/console/me", &other).contains("\"authenticated\":false"));
    assert_eq!(running(&s), ["acme", "local"]);
    // Nor does a wrong proof with the right name count.
    let (a, b) = mine.rsplit_once('~').unwrap();
    assert!(ask("/api/console/me", &format!("{a}~{}", b.chars().rev().collect::<String>())).contains("\"authenticated\":false"));
}

/// The control of the test above: with the tag of a cookie not checked (PK_COOKIENAME=1), as S1 of the first outside review found
/// the front, a name alone reaches the process of a tenant that runs, whose answers differ from a stranger's, and the test notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn believing_the_name_in_a_cookie_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_COOKIENAME", "1");
        }
        let out = c.args(["--exact", "a_name_in_a_cookie_proves_nothing"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("a name alone told something"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// What the server says at `path`, without the keys and times that are made new for each answer.
fn lasting(port: u16, path: &str, head: &str) -> String {
    let r = get(port, path, head);
    let body = r.split("\r\n\r\n").nth(1).unwrap_or("").replace(|c: char| c.is_ascii_hexdigit(), "");
    r.split("\r\n").next().unwrap().to_string() + &body
}
/// What is open to everybody, where a stranger hears about the server itself and not about a tenant.
const OPEN: [&str; 5] = ["/healthz", "/", "/api/console/me", "/api/console/demo-token", "/api/console/comparison"];
fn sign_out(port: u16, cookie: &str) -> String {
    raw(
        port,
        &format!("POST /api/console/logout HTTP/1.1\r\nHost: x\r\nConnection: close\r\nCookie: {cookie}\r\nContent-Length: 0\r\n\r\n"),
    )
}
fn revoke(s: &Server, tenant: &str) {
    let d = snowglob_base_server::front::tenant_dir(&s.dir, tenant);
    let id = Auth::open(Some(&d), tenant, LIMITS).unwrap().all()[0].id.clone();
    snowglob_base_server::run::keys(&s.dir, Some(tenant), "revoke", &id).unwrap();
}

/// A cookie that was signed out, or whose key was revoked, is a stranger's: it starts nobody's process, and is answered as a request without
/// any. Logins live in the memory of that process, so a cookie never has a reason to start one.
#[test]
fn a_cookie_that_is_over_starts_nothing() {
    let s = Server::new("cookie-over", "multi");
    let ka = tenant(&s, "acme");
    let ask = |path: &str, cookie: &str| get(s.port, path, &format!("Cookie: {cookie}\r\n"));
    let token = format!("{{\"token\":\"{ka}\"}}");
    let (out, revoked) = (sign_in(s.port, &token).unwrap(), sign_in(s.port, &token).unwrap());
    let mut c = Client::new(&format!("127.0.0.1:{}", s.port), &ka).unwrap();
    exec(&mut c, "mine", "echo x").unwrap();
    // The control: before that they are good, and it is this tenant's process that answers.
    for c in [&out, &revoked] {
        assert!(ask("/healthz", c).contains("\"active_sessions\":1"), "{}", ask("/healthz", c));
    }
    // A connection that was opened while the cookie was good, by a request that shows no key to the server itself.
    let mut kept = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    kept.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(kept, "HEAD / HTTP/1.1\r\nHost: x\r\nCookie: {out}\r\n\r\n").unwrap();
    assert!(kept.read(&mut [0; 4096]).unwrap() > 0);
    assert!(sign_out(s.port, &out).starts_with("HTTP/1.1 200 "));
    assert!(ask("/healthz", &revoked).contains("\"active_sessions\":1"), "the other login goes on");
    let silent = |c: &str| {
        for path in OPEN {
            let (r, none) = (lasting(s.port, path, &format!("Cookie: {c}\r\n")), lasting(s.port, path, ""));
            assert_eq!(r, none, "{path}: not the answer that somebody without a cookie gets");
        }
        assert!(ask("/healthz", c).contains("\"active_sessions\":0"), "{}", ask("/healthz", c));
        assert!(ask("/api/console/me", c).contains("\"authenticated\":false"));
        assert!(ask("/v1/sessions", c).starts_with("HTTP/1.1 401 "));
    };
    silent(&out);
    // Nor does a later request on the connection from before.
    write!(kept, "GET /healthz HTTP/1.1\r\nHost: x\r\nCookie: {out}\r\n\r\n").unwrap();
    let mut r = String::new();
    kept.read_to_string(&mut r).unwrap();
    assert!(r.starts_with("HTTP/1.1 421 ") && !r.contains("active_sessions"), "{r}");
    revoke(&s, "acme");
    let t = Instant::now();
    while ask("/healthz", &revoked).contains("\"active_sessions\":1") {
        assert!(t.elapsed() < Duration::from_secs(5), "a revoked key still counts");
        std::thread::sleep(Duration::from_millis(50));
    }
    silent(&revoked);
    // The process is gone, for whatever reason.
    let pid = || worker_of(&s, "acme");
    // SAFETY: a plain call; the process is a child of our own server.
    unsafe { libc::kill(pid().unwrap(), libc::SIGKILL) };
    let t = Instant::now();
    while pid().is_some() {
        assert!(t.elapsed() < Duration::from_secs(5), "it does not end");
        std::thread::sleep(Duration::from_millis(10));
    }
    // More than the pause that the front makes before it starts one again.
    std::thread::sleep(Duration::from_millis(1100));
    for c in [&out, &revoked] {
        for path in ["/healthz", "/", "/api/console/me", "/api/console/demo-token", "/v1/sessions"] {
            let r = ask(path, c);
            assert!(!r.starts_with("HTTP/1.1 5"), "{path}: {r}");
            assert_eq!(running(&s), ["local"], "{path} started the process of a tenant");
        }
    }
    // Whoever has a key is served, by a new one.
    assert!(sign_in(s.port, &format!("{{\"token\":\"{}\"}}", tenant(&s, "acme"))).is_ok());
    assert_eq!(running(&s), ["acme", "local"]);
    silent(&out);
}

/// A cookie that is over doesn't reach the process of its tenant either, while that runs: it takes none of its threads and can't tell whether
/// it is there. Here the process stands still, so whatever is answered was answered by another. The control: a good cookie waits for it.
#[test]
fn a_cookie_that_is_over_does_not_reach_its_tenant() {
    let s = Server::new("cookie-reach", "multi");
    let ka = tenant(&s, "acme");
    let token = format!("{{\"token\":\"{ka}\"}}");
    let (out, good) = (sign_in(s.port, &token).unwrap(), sign_in(s.port, &token).unwrap());
    assert!(sign_out(s.port, &out).starts_with("HTTP/1.1 200 "));
    let none: Vec<String> = OPEN.iter().map(|p| lasting(s.port, p, "")).collect();
    let pid = worker_of(&s, "acme").unwrap();
    // SAFETY: a plain call; the process is a child of our own server.
    let signal = |n| assert_eq!(unsafe { libc::kill(pid, n) }, 0);
    // A cookie with other bytes in the middle has the same name and proof, and was never given out.
    let (name, rest) = good.split_once('~').unwrap();
    let made_up = format!("{name}~{}~{}", "0".repeat(64), rest.rsplit_once('~').unwrap().1);
    let stands = |cookies: &[&str]| -> Vec<String> {
        signal(libc::SIGSTOP);
        let mut waits = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        write!(waits, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\nCookie: {good}\r\n\r\n").unwrap();
        waits.set_read_timeout(Some(Duration::from_millis(500))).unwrap();
        let waited = waits.read(&mut [0; 1]).is_err();
        let mut wrong = vec![];
        for c in cookies {
            for (path, none) in OPEN.iter().zip(&none) {
                let mut a = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
                a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
                write!(a, "GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nCookie: {c}\r\n\r\n").unwrap();
                let mut b = vec![];
                if a.read_to_end(&mut b).is_err() || !String::from_utf8_lossy(&b).starts_with(none.split(['{', '<']).next().unwrap()) {
                    wrong.push(format!("{path}: a cookie that is over reached the process of its tenant"));
                    break;
                }
            }
        }
        signal(libc::SIGCONT);
        assert!(waited, "the control: the process didn't stand still");
        wrong
    };
    let first = stands(&[&out, &made_up]);
    // Its key is revoked: nobody signed this one out.
    let revoked = good.clone();
    assert!(
        get(s.port, "/api/console/me", &format!("Cookie: {revoked}\r\n")).contains("\"authenticated\":true"),
        "the control: still good"
    );
    revoke(&s, "acme");
    signal(libc::SIGSTOP);
    let mut a = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    a.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    write!(a, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\nCookie: {revoked}\r\n\r\n").unwrap();
    let answered = a.read(&mut [0; 1]).is_ok();
    signal(libc::SIGCONT);
    assert!(first.is_empty(), "{}", first.join("\n"));
    assert!(answered, "a cookie that is over reached the process of its tenant: its key was revoked");
}

/// The control of the test above: with every cookie that has its tag handed on (PK_COOKIEOVER=1), as before, the test notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_cookie_that_is_over_and_handed_on_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_COOKIEOVER", "1");
        }
        let out = c.args(["--exact", "a_cookie_that_is_over_does_not_reach_its_tenant"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("a cookie that is over reached the process of its tenant"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// A connection belongs to the tenant of its first request, `local` for a stranger. Signing in on it with another tenant's key, as a browser
/// does that has just loaded the page, isn't told that the key is wrong, but to come on a new connection, like any other request with such a key.
#[test]
fn a_sign_in_on_the_connection_of_another_tenant_says_so() {
    let s = Server::new("sign-in-kept", "multi");
    let ka = tenant(&s, "acme");
    let token = format!("{{\"token\":\"{ka}\"}}");
    let over = sign_in(s.port, &token).unwrap();
    assert!(sign_out(s.port, &over).starts_with("HTTP/1.1 200 "));
    for cookie in [String::new(), format!("Cookie: {over}\r\n")] {
        let r = raw(
            s.port,
            &format!(
                "HEAD / HTTP/1.1\r\nHost: x\r\n{cookie}\r\nPOST /api/console/login HTTP/1.1\r\nHost: x\r\n{cookie}Content-Length: {}\r\n\r\n{token}",
                token.len()
            ),
        );
        assert!(r.contains("HTTP/1.1 421 ") && r.contains("Connection: close") && !r.contains("not a valid token"), "{r}");
    }
    // On a connection of its own a good key signs in, and a wrong one hears that it is wrong.
    assert!(sign_in(s.port, &token).is_ok());
    assert!(sign_in(s.port, "{\"token\":\"sg_wrong\"}").unwrap_err().starts_with("HTTP/1.1 401 "));
}

/// Whoever tries keys costs the server nothing but the look at them. Nobody else has to wait for that.
#[test]
fn wrong_sign_ins_hold_up_nobody() {
    let s = Server::new("guessing", "off");
    let end = Instant::now() + Duration::from_secs(3);
    let (mut slow, mut refused, mut n) = (vec![], 0, 0);
    std::thread::scope(|t| {
        // More than there are threads for requests.
        for _ in 0..400 {
            t.spawn(|| {
                while Instant::now() < end {
                    let body = "{\"token\":\"snowglob_guess\"}";
                    let Ok(mut c) = TcpStream::connect(("127.0.0.1", s.port)) else { continue };
                    let _ = c.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = write!(
                        c,
                        "POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = c.read_to_end(&mut vec![]);
                }
            });
        }
        std::thread::sleep(Duration::from_millis(500));
        while Instant::now() < end {
            let t = Instant::now();
            // A new connection each time, as from many who have a key.
            match Client::new(&format!("127.0.0.1:{}", s.port), &s.key).and_then(|mut c| c.call("GET", "/v1/sessions", b"")) {
                Ok((200, _)) => slow.push(t.elapsed()),
                _ => refused += 1,
            }
            n += 1;
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    slow.sort();
    // For tests/sign_ins.py: a line it can read, and the same in words.
    let ms = |d: Option<&Duration>| d.map_or(0.0, |d| d.as_secs_f64() * 1e3);
    let (p50, p99, most) = (ms(slow.get(slow.len() / 2)), ms(slow.get(slow.len() * 99 / 100)), ms(slow.last()));
    println!("SIGN_INS requests={n} refused={refused} p50_ms={p50:.1} p99_ms={p99:.1} most_ms={most:.1}");
    println!("{n} requests, {refused} refused, p50 {p50:.1} ms, p99 {p99:.1} ms, most {most:.1} ms");
    assert!(n > 20 && refused == 0, "{refused} of {n} requests with a key were refused");
}

/// A key is given to a program, and programs lose keys. Whoever finds one can use it until it is revoked, but not make another one that lives
/// on after that, or revoke those of the others: this takes the admin token.
#[test]
fn a_key_makes_no_keys() {
    let s = Server::new("makes-keys", "off");
    let c = &mut s.client();
    let cookie = sign_in(s.port, &format!("{{\"token\":\"{}\"}}", s.key)).unwrap();
    let by_cookie = |m: &str, p: &str, b: &str| {
        let head = format!("Host: x\r\nOrigin: http://x\r\nCookie: {cookie}\r\nConnection: close\r\nContent-Length: {}", b.len());
        raw(s.port, &format!("{m} {p} HTTP/1.1\r\n{head}\r\n\r\n{b}")).split(' ').nth(1).unwrap().parse::<u16>().unwrap()
    };
    let l = J::parse(&c.call("GET", "/api/console/keys", b"").unwrap().1).unwrap();
    let id = l.get("keys").arr()[0].get("key_id").str().unwrap().to_string();
    assert_eq!(c.call("POST", "/api/console/keys", b"{\"label\":\"x\"}").unwrap().0, 403);
    assert_eq!(by_cookie("POST", "/api/console/keys", "{\"label\":\"x\"}"), 403);
    assert_eq!(c.call("DELETE", &format!("/api/console/keys/{id}"), b"").unwrap().0, 403);
    assert_eq!(by_cookie("DELETE", &format!("/api/console/keys/{id}"), ""), 403);
    // The operator makes such a token, also for a tenant and while the server runs.
    let a = Auth::open(Some(&s.dir), "local", LIMITS).unwrap();
    let admin = a.add("operator", true, None).0;
    a.save().unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let mut o = Client::new(&format!("127.0.0.1:{}", s.port), &admin).unwrap();
    let (st, b) = o.call("POST", "/api/console/keys", b"{\"label\":\"x\"}").unwrap();
    let made = J::parse(&b).unwrap();
    assert_eq!(st, 200, "{made}");
    let mut new = Client::new(&format!("127.0.0.1:{}", s.port), made.get("api_key").str().unwrap()).unwrap();
    assert_eq!(new.call("GET", "/v1/sessions", b"").unwrap().0, 200);
    assert_eq!(o.call("DELETE", &format!("/api/console/keys/{}", made.get("key_id").str().unwrap()), b"").unwrap().0, 200);
    assert_eq!(new.call("GET", "/v1/sessions", b"").unwrap().0, 401);
}

/// The control of the test above: with the check of `admin` taken out (SNOWGLOB_ANY_OPERATOR=1), a key that isn't one makes a key and
/// revokes the owner's, as the console's endpoints once let it.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn without_the_check_a_key_makes_keys() {
    let mut s = Server::new("makes-keys-control", "off");
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| {
        c.env("SNOWGLOB_ANY_OPERATOR", "1");
    });
    let c = &mut s.client();
    let l = J::parse(&c.call("GET", "/api/console/keys", b"").unwrap().1).unwrap();
    let id = l.get("keys").arr()[0].get("key_id").str().unwrap().to_string();
    assert_eq!(c.call("POST", "/api/console/keys", b"{\"label\":\"x\"}").unwrap().0, 200, "the control: no key was made");
    assert_eq!(c.call("DELETE", &format!("/api/console/keys/{id}"), b"").unwrap().0, 200, "the control: nothing was revoked");
}
/// `snowglob keys` and the server write the same file. What either was told to do is done, whoever else writes at that moment: a key that was
/// revoked and comes back is a hole.
#[test]
fn nobody_undoes_what_another_did_to_the_keys() {
    let s = Server::new("two-writers", "off");
    let a = Auth::open(Some(&s.dir), "local", LIMITS).unwrap();
    let admin = a.add("operator", true, None).0;
    a.save().unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let host = format!("127.0.0.1:{}", s.port);
    let mut o = Client::new(&host, &admin).unwrap();
    let ids = |c: &mut Client| -> Vec<(String, bool)> {
        let l = J::parse(&c.call("GET", "/api/console/keys", b"").unwrap().1).unwrap();
        l.get("keys").arr().iter().map(|k| (k.get("label").str().unwrap().to_string(), k.get("active").bool())).collect()
    };
    std::thread::scope(|t| {
        for w in 0..4 {
            let dir = &s.dir;
            t.spawn(move || {
                // 3 of each are there at once at most. With one round more it was 4, and with those of the API 20, where the server allows no more.
                for i in 0..6 {
                    let label = format!("cli-{w}-{i}");
                    snowglob_base_server::run::keys(dir, None, "add", &label).unwrap();
                    let id = Auth::open(Some(dir), "local", LIMITS).unwrap().all().iter().find(|k| k.label == label).map(|k| k.id.clone());
                    // Every other one is taken back.
                    if let (Some(id), 0) = (id, i % 2) {
                        let _ = snowglob_base_server::run::keys(dir, None, "revoke", &id);
                    }
                }
            });
        }
        for i in 0..4 {
            assert_eq!(o.call("POST", "/api/console/keys", format!("{{\"label\":\"api-{i}\"}}").as_bytes()).unwrap().0, 200, "{i}");
            std::thread::sleep(Duration::from_millis(10));
        }
    });
    std::thread::sleep(Duration::from_millis(2500));
    let all = ids(&mut o);
    let mut wrong = vec![];
    for i in 0..4 {
        if !all.contains(&(format!("api-{i}"), true)) {
            wrong.push(format!("api-{i} was made and is gone"));
        }
    }
    for (w, i) in (0..4).flat_map(|w| (0..6).map(move |i| (w, i))) {
        let label = format!("cli-{w}-{i}");
        match all.iter().find(|k| k.0 == label) {
            None => wrong.push(format!("{label} was made and is gone")),
            Some(k) if k.1 != (i % 2 == 1) => wrong.push(format!("{label}: active is {}", k.1)),
            _ => {}
        }
    }
    assert!(wrong.is_empty(), "{} wrong: {wrong:#?}", wrong.len());
}

/// An operator who is root makes keys for a server that is not. The files stay the server's, or it could neither read nor store keys any more;
/// and root follows nothing that a server which was taken over has laid there.
#[test]
fn keys_made_by_root_belong_to_the_server() {
    use std::os::unix::fs::{chown, symlink, MetadataExt};
    // SAFETY: a plain question.
    if unsafe { libc::geteuid() } != 0 {
        not_run("only root can give a directory to somebody else");
        return;
    }
    let dir = std::env::temp_dir().join(format!("snowglob-owner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("data")).unwrap();
    std::fs::write(dir.join("roots"), "precious").unwrap();
    std::fs::set_permissions(dir.join("roots"), std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    chown(dir.join("data"), Some(54321), Some(54321)).unwrap();
    let add = || Command::new(env!("CARGO_BIN_EXE_snowglob")).args(["keys", "add", "x", "--data"]).arg(dir.join("data")).output().unwrap();
    let o = add();
    assert!(o.status.success(), "{o:?}");
    let owners: Vec<_> =
        std::fs::read_dir(dir.join("data")).unwrap().flatten().map(|f| (f.file_name(), f.metadata().unwrap().uid())).collect();
    assert!(!owners.is_empty() && owners.iter().all(|o| o.1 == 54321), "{owners:?}");
    let _ = std::fs::remove_file(dir.join("data/keys.tmp"));
    symlink(dir.join("roots"), dir.join("data/keys.tmp")).unwrap();
    let o = add();
    assert_eq!(std::fs::read_to_string(dir.join("roots")).unwrap(), "precious", "{o:?}");
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The front looks for keys that it doesn't know on the disk. Whoever has a good one doesn't wait for that, even if it takes for ever: here
/// one tenant's key file is a pipe that nobody writes to.
#[test]
fn good_keys_do_not_wait_for_strangers() {
    let s = Server::new("strangers", "multi");
    let k = tenant(&s, "acme");
    let ask = move |port, k: String| get(port, "/v1/sessions", &format!("Authorization: Bearer {k}\r\n"));
    assert!(ask(s.port, k.clone()).starts_with("HTTP/1.1 200 "));
    let d = snowglob_base_server::front::tenant_dir(&s.dir, "stuck");
    std::fs::create_dir_all(&d).unwrap();
    assert!(Command::new("mkfifo").arg(d.join("keys.json")).status().unwrap().success());
    let port = s.port;
    let (tx, rx) = std::sync::mpsc::channel();
    for bad in [format!("sg_{:048x}", 1), format!("sg_stuck_{:048x}", 1), format!("mote_{:048x}", 1)] {
        let (tx, bad) = (tx.clone(), bad.clone());
        std::thread::spawn(move || tx.send(ask(port, bad)));
    }
    std::thread::sleep(Duration::from_millis(300));
    let (tx2, rx2) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx2.send(ask(port, k)));
    let good = rx2.recv_timeout(Duration::from_secs(5)).expect("a good key waits for a stranger's");
    assert!(good.starts_with("HTTP/1.1 200 "), "{good}");
    for _ in 0..2 {
        let bad = rx.recv_timeout(Duration::from_secs(5)).expect("a stranger holds a thread for ever");
        assert!(bad.starts_with("HTTP/1.1 401 "), "{bad}");
    }
}
/// A key that was revoked is a stranger's: it doesn't start its tenant's process any more, although the front has seen it before.
#[test]
fn a_revoked_key_starts_nothing() {
    let s = Server::new("revoked", "multi");
    let (ka, kb) = (tenant(&s, "acme"), tenant(&s, "bolt"));
    let ask = |k: &str| get(s.port, "/v1/sessions", &format!("Authorization: Bearer {k}\r\n"));
    // The front looks for keys when it sees one that it doesn't know. From then on it knows these too.
    assert!(ask("snowglob_unknown").starts_with("HTTP/1.1 401 "));
    let d = snowglob_base_server::front::tenant_dir(&s.dir, "acme");
    snowglob_base_server::run::keys(&s.dir, Some("acme"), "revoke", &Auth::open(Some(&d), "acme", LIMITS).unwrap().all()[0].id).unwrap();
    assert!(ask(&ka).starts_with("HTTP/1.1 401 "));
    assert_eq!(running(&s), ["local"], "a revoked key started the process of its tenant");
    // The same with a tenant that isn't there any more.
    std::fs::remove_dir_all(snowglob_base_server::front::tenant_dir(&s.dir, "bolt")).unwrap();
    assert!(ask(&kb).starts_with("HTTP/1.1 401 "));
    assert_eq!(running(&s), ["local"]);
    // And a key that comes back, or a new one, is good at once, however often it was refused before.
    let k = tenant(&s, "acme");
    assert!(ask(&k).starts_with("HTTP/1.1 200 "));
    assert_eq!(running(&s), ["acme", "local"]);
}

/// The front chooses the process and the server in it looks at the request again. If they read it differently, one tenant's process
/// is asked about another's key, or somebody is signed in as the wrong one.
#[test]
fn front_and_server_read_a_request_the_same_way() {
    let s = Server::new("same-way", "multi");
    let (ka, kb) = (tenant(&s, "acme"), tenant(&s, "bolt"));
    let me = |cookie: &str| get(s.port, "/api/console/me", &format!("Cookie: {cookie}\r\n"));
    let token = |k: &str| format!("{{\"token\":\"{k}\"}}");
    let post = |path: &str, more: &str, body: &str| {
        raw(s.port, &format!("POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{more}\r\n{body}"))
    };
    let sized = |b: &str| format!("Content-Length: {}\r\n", b.len());
    // The same key, written in every way that JSON and HTTP allow.
    let odd = token(&ka).replace("sg_", "\\u0073g_");
    let b = token(&ka);
    for (what, r) in [
        ("an escaped letter in the key", post("/api/console/login", &sized(&odd), &odd)),
        ("an escaped letter in the path", post("/api/console/%6cogin", &sized(&b), &b)),
        ("a query", post("/api/console/login?x=1", &sized(&b), &b)),
        ("a body in pieces", post("/api/console/login", "Transfer-Encoding: chunked\r\n", &format!("{:x}\r\n{b}\r\n0\r\n\r\n", b.len()))),
        ("another key in the head", post("/api/console/login", &format!("Authorization: Bearer {kb}\r\n{}", sized(&b)), &b)),
    ] {
        let c = r.split("Set-Cookie: ").nth(1).unwrap_or_else(|| panic!("read another way, {what}: {r}")).split(';').next().unwrap();
        assert!(me(c).contains("\"tenant_id\":\"acme\""), "{what}: {}", me(c));
    }
    // Something that looks like a key and stands elsewhere is none.
    let r = post("/api/console/login", &sized(&b), &format!("{{\"tokem\":\"{ka}\"}}"));
    assert!(r.starts_with("HTTP/1.1 400 ") && !r.contains("Set-Cookie"), "a key elsewhere signed in: {r}");
    // What says who somebody is comes once, or not at all.
    let (ca, cb) = (sign_in(s.port, &token(&ka)).unwrap(), sign_in(s.port, &token(&kb)).unwrap());
    let one = Server::new("same-way-one", "off");
    for port in [s.port, one.port] {
        for (x, y) in [
            (format!("Authorization: Bearer {ka}"), format!("authorization: Bearer {kb}")),
            (format!("Cookie: {ca}"), format!("Cookie: {cb}")),
            (format!("Cookie: {ca}"), "cookie: a=b".to_string()),
            ("Origin: http://a".to_string(), "Origin: http://x".to_string()),
            ("X: y".to_string(), "Host: z".to_string()),
        ] {
            let r = get(port, "/v1/sessions", &format!("{x}\r\n{y}\r\n"));
            assert!(r.starts_with("HTTP/1.1 400 "), "a header twice: {x} and {y}: {r}");
        }
    }
    // A sign-in whose body cannot fit in the front's peek can't be given to anybody.
    let big = format!("{{\"token\":\"{ka}\",\"pad\":\"{}\"}}", "x".repeat(20_000));
    let r = post("/api/console/login", &sized(&big), &big);
    assert!(r.starts_with("HTTP/1.1 413 "), "{r}");
}

/// The control of the test below: with a sign-in that isn't whole at the front's first look answered 411 (PK_SIGNIN411=1), as
/// before the front waited for it, the test notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_front_that_does_not_wait_for_a_sign_in_is_noticed() {
    let run = |fault: bool| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("PK_SIGNIN411", "1");
        }
        let out = c.args(["--exact", "sign_in_with_expect_and_chunks_under_multi"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains("411 Length Required"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

/// The control of the test above: with a header that comes twice taken (PK_TWICE=header), or the key searched for in the bytes
/// of the body by the front (PK_TWICE=raw), as S3 of the first outside review found front and server, the test notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn reading_a_request_two_ways_is_noticed() {
    let run = |fault: Option<&str>, said: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env("PK_TWICE", f);
        }
        let out = c.args(["--exact", "front_and_server_read_a_request_the_same_way"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains(said))
    };
    for (f, said) in [("header", "a header twice"), ("raw", "read another way, an escaped letter in the key")] {
        assert_eq!(run(None, said), (true, false), "without the fault");
        assert_eq!(run(Some(f), said), (false, true), "with {f}");
    }
}

/// Under `--multi`, sign-ins sent with `Expect: 100-continue` or in chunks succeed through the real confined front and worker,
/// oversized sign-ins get 413 without `100 Continue`, stalled ones time out at the stranger deadline, and non-sign-in `Expect` stays intact.
#[test]
fn sign_in_with_expect_and_chunks_under_multi() {
    let s = Server::new("signin-expect", "multi");
    let ka = tenant(&s, "acme");
    let body = format!("{{\"token\":\"{ka}\"}}");
    let me = |cookie: &str| get(s.port, "/api/console/me", &format!("Cookie: {cookie}\r\n"));
    let cookie_of =
        |r: &str| r.split("Set-Cookie: ").nth(1).unwrap_or_else(|| panic!("no cookie: {r}")).split(';').next().unwrap().to_string();
    let connect = || {
        let t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        t.set_nodelay(true).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        t
    };
    let read_head = |t: &mut TcpStream| {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            match t.read(&mut b) {
                Ok(0) => break,
                Ok(1) => out.push(b[0]),
                Ok(_) => unreachable!(),
                Err(e) => panic!("reading head failed after {:?}: {e}", String::from_utf8_lossy(&out)),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    let chunked = format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len());

    // Expect: 100-continue (small body, 16 KiB head, and combined with chunked).
    let prefix = format!(
        "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: {}\r\nX-Pad: ",
        body.len()
    );
    let padded = format!("{prefix}{}\r\n\r\n", "a".repeat((16 << 10) - prefix.len() - 4));
    for (name, head, payload) in [
        (
            "expect",
            format!(
                "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            ),
            body.as_str(),
        ),
        ("expect 16kib head", padded, body.as_str()),
        (
            "expect chunked",
            "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                .to_string(),
            chunked.as_str(),
        ),
    ] {
        let mut t = connect();
        t.write_all(head.as_bytes()).unwrap();
        let interim = read_head(&mut t);
        assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{name}: {interim:?}");
        t.write_all(payload.as_bytes()).unwrap();
        let mut rest = String::new();
        t.read_to_string(&mut rest).unwrap();
        let full = interim + &rest;
        assert_eq!(full.matches("100 Continue").count(), 1, "{name}: {full:?}");
        assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"), "{name}: {rest:?}");
        let c = cookie_of(&rest);
        assert!(me(&c).contains("\"tenant_id\":\"acme\""), "{name}: {}", me(&c));
    }

    // Chunked split over three writes with pauses.
    let mut t = connect();
    let head = "POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
    let p1 = chunked.len() / 3;
    let p2 = 2 * chunked.len() / 3;
    t.write_all(head.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    t.write_all(&chunked.as_bytes()[..p1]).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    t.write_all(&chunked.as_bytes()[p1..p2]).unwrap();
    std::thread::sleep(Duration::from_millis(40));
    t.write_all(&chunked.as_bytes()[p2..]).unwrap();
    let mut r = String::new();
    t.read_to_string(&mut r).unwrap();
    assert_eq!(r.matches("100 Continue").count(), 0, "split chunked: {r:?}");
    assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "split chunked: {r:?}");
    let c = cookie_of(&r);
    assert!(me(&c).contains("\"tenant_id\":\"acme\""), "split chunked: {}", me(&c));

    // Oversized sign-in with Expect gets 413 without 100 Continue.
    let r = raw(
        s.port,
        "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 20000\r\n\r\n",
    );
    assert_eq!(r.matches("100 Continue").count(), 0, "oversized: {r:?}");
    assert!(r.starts_with("HTTP/1.1 413 "), "oversized: {r:?}");

    // Stalled Expect sign-in times out with 408 and leaves the server healthy.
    let mut t = connect();
    let t0 = Instant::now();
    t.write_all(b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n").unwrap();
    let interim = read_head(&mut t);
    assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "stall: {interim:?}");
    let mut rest = String::new();
    t.read_to_string(&mut rest).unwrap();
    assert!(t0.elapsed() < Duration::from_secs(5), "stall took {:?}", t0.elapsed());
    assert!(rest.starts_with("HTTP/1.1 408 "), "stall: {rest:?}");
    assert!(get(s.port, "/v1/sessions", &format!("Authorization: Bearer {ka}\r\n")).starts_with("HTTP/1.1 200 "));

    // Non-sign-in with Expect still gets exactly one 100 Continue and succeeds.
    let mut t = connect();
    t.write_all(
        format!(
            "POST /v1/sessions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {ka}\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 2\r\n\r\n"
        )
        .as_bytes(),
    )
    .unwrap();
    let interim = read_head(&mut t);
    assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "non-sign-in: {interim:?}");
    t.write_all(b"{}").unwrap();
    let mut rest = String::new();
    t.read_to_string(&mut rest).unwrap();
    let full = interim + &rest;
    assert_eq!(full.matches("100 Continue").count(), 1, "non-sign-in: {full:?}");
    assert!(rest.starts_with("HTTP/1.1 200 OK\r\n"), "non-sign-in: {rest:?}");
}

/// A demo key is for anybody who asks. It opens what was made with it, whatever a name looks like, and nothing that a customer has.
#[test]
fn a_demo_key_opens_only_what_it_made() {
    let mut s = Server::new("visitors", "delta");
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.env("SNOWGLOB_FAKE_OTHER", "1"));
    let host = format!("127.0.0.1:{}", s.port);
    let visitor = || {
        let (st, b) = Client::new(&host, "x").unwrap().call("GET", "/api/console/demo-token", b"").unwrap();
        assert_eq!(st, 200);
        Client::new(&host, J::parse(&b).unwrap().get("token").str().unwrap()).unwrap()
    };
    let (mut own, mut v) = (s.client(), visitor());
    let status = |c: &mut Client, m: &str, p: &str, b: &str| c.call(m, p, b.as_bytes()).unwrap().0;

    // A customer's session may be called what it likes.
    exec(&mut own, "demo-ours", "append /work/f secret").unwrap();
    for (m, p, b) in [
        ("POST", "exec", "{\"command\":\"cat /work/f\"}"),
        ("POST", "exec", "{\"command\":\"cat /work/f\",\"create_if_missing\":true}"),
        ("POST", "exec/stream", "{\"command\":\"cat /work/f\"}"),
        ("GET", "files?path=f", ""),
        ("POST", "branch", "{\"name\":\"x\"}"),
        ("POST", "undo", ""),
    ] {
        assert_eq!(
            status(&mut v, m, &format!("/v1/sessions/demo-ours/{p}"), b),
            403,
            "a visitor reached a customer's session: {m} {p} {b}"
        );
    }
    assert_eq!(status(&mut v, "POST", "/v1/sessions", "{\"session_id\":\"demo-ours\"}"), 403);
    assert_eq!(exec(&mut own, "demo-ours", "cat /work/f").unwrap().1, "secret");

    // Nor may a visitor look into a template that somebody has prepared for themselves, or learn that there is one.
    for t in ["other", "none"] {
        for b in ["\"ephemeral\":true", "\"create_if_missing\":true"] {
            let q = format!("{{\"command\":\"echo 1\",\"template\":\"{t}\",{b}}}");
            assert_eq!(status(&mut v, "POST", "/v1/sessions/demo-new/exec", &q), 403, "a visitor named a template: {q}");
        }
        assert_eq!(status(&mut v, "POST", "/v1/sessions", &format!("{{\"template\":\"{t}\"}}")), 403);
    }
    assert_eq!(status(&mut own, "POST", "/v1/sessions/x/exec", "{\"command\":\"echo 1\",\"template\":\"other\",\"ephemeral\":true}"), 200);

    // What a visitor made is thrown away soon, so nobody else may take it for theirs.
    exec(&mut v, "demo-v", "echo 1").unwrap();
    assert_eq!(status(&mut own, "POST", "/v1/sessions", "{\"session_id\":\"demo-v\"}"), 409);
    assert!(exec(&mut own, "demo-v", "echo 1").is_err());
    // The name is free once it is gone. Then it opens nothing for the visitor who had it.
    assert_eq!(status(&mut own, "DELETE", "/v1/sessions/demo-v", ""), 200);
    exec(&mut own, "demo-v", "append /work/f ours").unwrap();
    assert_eq!(status(&mut v, "GET", "/v1/sessions/demo-v/files?path=f", ""), 403);
    assert_eq!(status(&mut v, "POST", "/v1/sessions", "{\"session_id\":\"demo-short\",\"expires_after_s\":1}"), 200);
    let t = Instant::now();
    while status(&mut own, "GET", "/v1/sessions/demo-short", "") == 200 {
        assert!(t.elapsed() < Duration::from_secs(20), "it should have expired");
        std::thread::sleep(Duration::from_millis(100));
    }
    exec(&mut own, "demo-short", "append /work/f ours").unwrap();
    assert_eq!(status(&mut v, "POST", "/v1/sessions/demo-short/exec", "{\"command\":\"cat /work/f\"}"), 403);
    assert_eq!(exec(&mut own, "demo-short", "cat /work/f").unwrap().1, "ours");
}

/// The console's playground keeps a session under a name. It is one like any other: of the key that asked, within its share, stored,
/// and never a visitor's. It was nobody's, so no limit of a key held it and a crash took it.
fn the_playground_makes_ordinary_sessions(name: &str, mode: &'static str) {
    let mut s = Server::new(name, mode);
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.args(["--session-stored-mib", "0", "--key-stored-mib", "2"]));
    let c = &mut s.client();
    let play = |c: &mut Client, b: &str| {
        let (st, b) = c.call("POST", "/api/console/playground", b.as_bytes()).unwrap();
        (st, String::from_utf8_lossy(&b).into_owned())
    };
    let get = |c: &mut Client, p: &str| J::parse(&c.call("GET", p, b"").unwrap().1).unwrap();
    assert_eq!(play(c, "{\"code\":\"1\",\"session_id\":\"kept\"}").0, 200);
    exec(c, "usual", "echo x").unwrap();
    let of = |c: &mut Client, n: &str| get(c, &format!("/v1/sessions/{n}")).get("session").get("key_id").str().map(String::from);
    let owner = of(c, "usual");
    assert!(owner.is_some() && of(c, "kept") == owner, "{:?} instead of {owner:?}", of(c, "kept"));
    // Without a name nothing is left.
    assert_eq!(play(c, "{\"code\":\"1\"}").0, 200);
    assert_eq!(get(c, "/v1/sessions").get("sessions").arr().len(), 2);
    assert_eq!(play(c, "{\"code\":\"1\",\"session_id\":\"../x\"}").0, 400);
    // What a visitor made is deleted soon, so it isn't taken for one's own.
    let token = get(c, "/api/console/demo-token").get("token").str().unwrap().to_string();
    let mut v = Client::new(&format!("127.0.0.1:{}", s.port), &token).unwrap();
    exec(&mut v, "demo-v", "echo 1").unwrap();
    assert_eq!(play(c, "{\"code\":\"1\",\"session_id\":\"demo-v\"}").0, 409);
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.args(["--session-stored-mib", "0", "--key-stored-mib", "2"]));
    let c = &mut s.client();
    assert_eq!(of(c, "kept"), owner, "it was acknowledged and is gone");
    // The key's share holds here too. The control is `POST sessions`, which ends the loop.
    let mut n = 0;
    while c.call("POST", "/v1/sessions", format!("{{\"session_id\":\"f{n}\"}}").as_bytes()).unwrap().0 == 200 {
        let _ = c.call("PUT", &format!("/v1/sessions/f{n}/files?path=b"), &vec![n as u8 | 1; 200_000]).unwrap();
        let _ = c.call("POST", &format!("/v1/sessions/f{n}/park"), b"").unwrap();
        std::thread::sleep(Duration::from_millis(20));
        n += 1;
        assert!(n < 60, "the key has no limit");
    }
    let (st, said) = play(c, "{\"code\":\"1\",\"session_id\":\"more\"}");
    assert!(st == 507 && said.contains("on the server's disk"), "{st} {said}");
}
#[test]
fn the_playground_makes_ordinary_sessions_tree() {
    the_playground_makes_ordinary_sessions("play-tree", "tree");
}
#[test]
fn the_playground_makes_ordinary_sessions_delta() {
    the_playground_makes_ordinary_sessions("play-delta", "delta");
}

/// There is room for so many visitors. One who asks again and again leaves some of it to the others.
/// Behind a proxy everybody comes from one address, so one visitor could take the tokens of all. What the proxy says counts, and only its word:
/// of several entries the last, which it added itself.
#[test]
fn visitors_behind_a_proxy_count_one_by_one() {
    let mut s = Server::new("proxied", "off");
    let get = |s: &Server, said: &str| -> u16 {
        let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        t.write_all(format!("GET /api/console/demo-token HTTP/1.1\r\nHost: x\r\n{said}Connection: close\r\n\r\n").as_bytes()).unwrap();
        let mut r = String::new();
        t.read_to_string(&mut r).unwrap();
        r.split(' ').nth(1).unwrap().parse().unwrap()
    };
    let got = |s: &Server, said: &dyn Fn(usize) -> String| (0..300).filter(|i| get(s, &said(*i)) == 200).count();
    // Without the option anybody could write anything there.
    let all = got(&s, &|i| format!("X-Forwarded-For: 10.0.0.{}\r\n", i % 250));
    assert!((8..200).contains(&all), "a stranger's word counted: {all}");
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.env("FAKE_PROXY", "127.0.0.1"));
    // The visitor writes another address each time, and the proxy adds the true one.
    let greedy = got(&s, &|i| format!("X-Forwarded-For: 10.0.0.{}, 203.0.113.5\r\n", i % 250));
    assert!((8..200).contains(&greedy), "{greedy}");
    let next = got(&s, &|_| "X-Forwarded-For: 203.0.113.6\r\n".into());
    assert!(next >= 8, "the next visitor got {next} after {greedy}");
    // A second proxy of the operator's stands before the first: it is passed over, and what is left of it is still only the visitor's word.
    let chain = got(&s, &|i| format!("X-Forwarded-For: 10.0.0.{}, 203.0.113.7, 127.0.0.1\r\n", i % 250));
    let after = got(&s, &|_| "X-Forwarded-For: 203.0.113.8\r\n".into());
    assert!(chain < 200 && after > 0, "{chain}, then {after}");
    // An entry that is no address makes nobody somebody else.
    let odd = got(&s, &|i| format!("X-Forwarded-For: 10.0.0.{}, nonsense\r\n", i % 250));
    assert!(odd < 200 && got(&s, &|_| "X-Forwarded-For: 203.0.113.9\r\n".into()) > 0, "{odd}");
}

/// Over https the cookie of the console never goes over a connection that others can read. Without https a browser would drop such a cookie.
#[test]
fn the_cookie_is_secure_over_https() {
    let s = Server::new("cookie-secure", "off");
    let cookie = |more: &str| -> String {
        let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        let b = format!("{{\"token\":\"{}\"}}", s.key);
        let q = format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\n{more}Connection: close\r\nContent-Length: {}\r\n\r\n{b}", b.len());
        t.write_all(q.as_bytes()).unwrap();
        let mut r = String::new();
        t.read_to_string(&mut r).unwrap();
        r.lines().find_map(|l| l.strip_prefix("Set-Cookie: ")).unwrap_or_else(|| panic!("{r}")).to_string()
    };
    assert!(cookie("X-Forwarded-Proto: https\r\n").contains("; Secure"));
    assert!(!cookie("Origin: http://x\r\n").contains("Secure"));
    assert!(!cookie("").contains("Secure"));
}

/// A page at `http://` of our own name can be anybody's on the way there. The server can't see how a browser came, as TLS ends at the proxy, but if
/// the operator says where it is to be found, only pages from exactly there may use a cookie to change something, or sign somebody in. Without
/// the option only the address that the server itself speaks is ours: `http://` and the `Host` of the request, never `https://`.
#[test]
fn a_page_from_another_scheme_is_another_page() {
    for (public, mode) in [(Some("https://x"), "off"), (Some("https://x"), "multi"), (None, "off")] {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-origin-{mode}-{}-{}", public.is_some(), std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let home = if mode == "multi" { snowglob_base_server::front::tenant_dir(&dir, "local") } else { dir.clone() };
        std::fs::create_dir_all(&home).unwrap();
        let a = Auth::open(Some(&home), "local", LIMITS).unwrap();
        let key = a.add_with("test", false, true, None).0;
        a.save().unwrap();
        let port = free_port();
        let child = Server::start_with(&dir, port, mode, |c| _ = c.envs(public.map(|p| ("FAKE_PUBLIC", p))));
        let s = Server { child, dir, port, key, mode: "off" };
        let post = |path: &str, more: &str, body: &str| {
            raw(
                port,
                &format!("POST {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{more}Content-Length: {}\r\n\r\n{body}", body.len()),
            )
        };
        let token = format!("{{\"token\":\"{}\"}}", s.key);
        let login = |more: &str| post("/api/console/login", more, &token);
        let set = login("");
        let cookie = set.split("Set-Cookie: ").nth(1).unwrap_or_else(|| panic!("{set}"));
        assert_eq!(cookie.lines().next().unwrap().contains("; Secure"), public.is_some(), "{cookie}");
        let cookie = cookie.split(';').next().unwrap();
        let change = |origin: &str| post("/v1/exec", &format!("Cookie: {cookie}\r\n{origin}"), "{}");
        let refused = |r: &str| r.starts_with("HTTP/1.1 403 ");
        // With the option exactly that address is ours; without it the one this server speaks: http, and the name that `Host` says.
        assert_eq!(refused(&change("Origin: https://x\r\n")), public.is_none(), "{public:?}, {mode}");
        assert_eq!(refused(&login("Origin: https://x\r\n")), public.is_none(), "{public:?}, {mode}");
        assert_eq!(refused(&change("Origin: http://x\r\n")), public.is_some(), "{public:?}, {mode}");
        assert_eq!(refused(&login("Origin: http://x\r\n")), public.is_some(), "{public:?}, {mode}");
        for other in ["", "Origin: https://y\r\n", "Origin: null\r\n", "Origin: https://x:444\r\n", "Origin: http://x:444\r\n"] {
            assert!(refused(&change(other)), "{other}: {}", change(other));
        }
        let ours = if public.is_some() { "Origin: https://x\r\n" } else { "Origin: http://x\r\n" };
        assert!(login(ours).contains("Set-Cookie: "), "{public:?}, {mode}");
    }
}
#[test]
fn one_visitor_cannot_take_all_demo_keys() {
    let s = Server::new("many-visitors", "off");
    // Every address of this network is this machine.
    let ask = |from: [u8; 4]| -> u16 {
        // SAFETY: a new socket, bound to a valid address of the length given.
        let mut t = unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let at = |ip: [u8; 4], port: u16| libc::sockaddr_in {
                sin_family: libc::AF_INET as u16,
                sin_port: port.to_be(),
                sin_addr: libc::in_addr { s_addr: u32::from_ne_bytes(ip) },
                sin_zero: [0; 8],
            };
            let (a, b, n) = (at(from, 0), at([127, 0, 0, 1], s.port), std::mem::size_of::<libc::sockaddr_in>() as u32);
            assert_eq!(libc::bind(fd, (&raw const a).cast(), n), 0);
            assert_eq!(libc::connect(fd, (&raw const b).cast(), n), 0);
            <TcpStream as std::os::fd::FromRawFd>::from_raw_fd(fd)
        };
        t.write_all(b"GET /api/console/demo-token HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
        let mut r = String::new();
        t.read_to_string(&mut r).unwrap();
        r.split(' ').nth(1).unwrap().parse().unwrap()
    };
    let got = |ip| (0..300).filter(|_| ask(ip) == 200).count();
    let first = got([127, 0, 0, 2]);
    assert!((8..200).contains(&first), "one visitor took {first} keys");
    // Others still get some, in turn.
    for n in 3..6 {
        let more = got([127, 0, 0, n]);
        assert!(more >= 8, "{n}: {more} after {first}");
    }
    // And all together get only so many: once they are given out, a new visitor hears no too.
    (6..200).for_each(|n| _ = ask([127, 0, 0, n]));
    let late = (200..=250).filter(|n| ask([127, 0, 0, *n]) == 200).count();
    assert_eq!(late, 0, "{late} visitors got a key after all were given out");
}

/// The control of the two tests above: with a visitor's key opening any demo- session, naming any template, or asked for as
/// often as one likes (PK_DEMO=theirs, template, often), as S2 of the first outside review found the demo keys, the tests notice.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn demo_keys_without_their_limits_are_noticed() {
    let run = |fault: Option<&str>, test: &str, said: &str| {
        let mut c = std::process::Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env("PK_DEMO", f);
        }
        let out = c.args(["--exact", test]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains(said))
    };
    for (f, t, said) in [
        ("theirs", "a_demo_key_opens_only_what_it_made", "a visitor reached a customer's session"),
        ("template", "a_demo_key_opens_only_what_it_made", "a visitor named a template"),
        ("often", "one_visitor_cannot_take_all_demo_keys", "one visitor took"),
    ] {
        assert_eq!(run(None, t, said), (true, false), "{t} without the fault");
        assert_eq!(run(Some(f), t, said), (false, true), "{t} with {f}");
    }
}

#[test]
fn tenants_have_their_own_processes() {
    let mut s = Server::new("tenants", "multi");
    let key = |t: &str| {
        let d = snowglob_base_server::front::tenant_dir(&s.dir, t);
        std::fs::create_dir_all(&d).unwrap();
        let a = Auth::open(Some(&d), t, Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys: 10 }).unwrap();
        let k = a.add_with("test", false, true, None).0;
        a.save().unwrap();
        k
    };
    // Created while the server runs.
    let (ka, kb) = (key("acme"), key("bolt"));
    let host = format!("127.0.0.1:{}", s.port);
    let connect = |k: &str| Client::new(&host, k).unwrap();
    std::thread::sleep(Duration::from_millis(150));
    let (mut a, mut b) = (connect(&ka), connect(&kb));
    exec(&mut a, "same", "append /work/f from-acme").unwrap();
    exec(&mut b, "same", "append /work/f from-bolt").unwrap();
    assert_eq!(exec(&mut a, "same", "cat /work/f").unwrap().1, "from-acme");
    assert_eq!(exec(&mut b, "same", "cat /work/f").unwrap().1, "from-bolt");
    assert_eq!(connect("snowglob_wrong").call("GET", "/v1/sessions", b"").unwrap().0, 401);
    assert_eq!(connect(&ka).call("DELETE", "/v1/sessions/none", b"").unwrap().0, 404);

    // A second key on a connection that is already bound to a tenant is not served there.
    let mut t = TcpStream::connect(&host).unwrap();
    t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    for k in [&ka, &kb] {
        write!(t, "GET /v1/sessions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {k}\r\n\r\n").unwrap();
    }
    let mut got = String::new();
    t.read_to_string(&mut got).unwrap();
    assert!(got.starts_with("HTTP/1.1 200") && got.contains("HTTP/1.1 421") && !got.contains("bolt"), "{got}");

    // Every worker is a process, and losing one does not touch the others.
    let front = s.child.id();
    let kids = children::children;
    let [starter] = kids(front)[..] else { panic!("the front has one child: {:?}", kids(front)) };
    let workers = || -> Vec<(u32, String)> {
        let mut all = kids(starter);
        all.sort();
        all.dedup();
        all.into_iter().map(|p| (p, std::fs::read_to_string(format!("/proc/{p}/cmdline")).unwrap_or_default())).collect()
    };
    let w = workers();
    assert_eq!(w.len(), 3, "{w:?}");
    for p in w.iter().map(|w| w.0).chain([front]) {
        let all = threads(p);
        // One of the process, and one more where a thread has to do with strangers.
        let least = |t: &str| if p == front && (t == "http" || t == "door") { 2 } else { 1 };
        assert!(all.iter().all(|t| t.1 >= least(&t.0)), "{p} {all:?}");
    }
    let acme = w.iter().find(|w| w.1.contains("acme")).unwrap().0;
    std::thread::sleep(Duration::from_millis(1100));
    // SAFETY: a process this test started, found among the children of our own server.
    unsafe { libc::kill(acme as i32, libc::SIGKILL) };
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(exec(&mut b, "same", "cat /work/f").unwrap().1, "from-bolt");
    assert_eq!(exec(&mut connect(&ka), "same", "cat /work/f").unwrap().1, "from-acme");

    // Workers do not outlive the front, however it ends, nor the front the process that starts them.
    let gone = |pids: &[u32]| {
        let t = Instant::now();
        while pids.iter().any(|p| std::path::Path::new(&format!("/proc/{p}/exe")).exists()) {
            assert!(t.elapsed() < Duration::from_secs(10), "workers outlived the front");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let mut pids: Vec<u32> = workers().iter().map(|w| w.0).collect();
    // SAFETY: as above.
    unsafe { libc::kill(starter as i32, libc::SIGKILL) };
    gone(&pids);
    assert_eq!(s.child.wait().unwrap().code(), Some(70));
    s.restart();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(exec(&mut connect(&kb), "same", "cat /work/f").unwrap().1, "from-bolt");
    pids = kids(s.child.id());
    pids.extend(kids(pids[0]));
    assert!(pids.len() > 2, "{pids:?}");
    s.crash();
    gone(&pids);
    s.restart();
    std::thread::sleep(Duration::from_millis(150));
    assert_eq!(exec(&mut connect(&kb), "same", "cat /work/f").unwrap().1, "from-bolt");
}
/// Keys that an older version kept in the tenant's directory, where the front could read the tenant's data too, count after the
/// server is started again: it moves them apart (`keys_of`) before the front is confined, and nothing is left beside the data.
#[test]
fn keys_kept_beside_a_tenants_data_count_after_a_start() {
    let mut s = Server::new("older-keys", "multi");
    let k = tenant(&s, "acme");
    s.crash();
    let d = snowglob_base_server::front::tenant_dir(&s.dir, "acme");
    let new = snowglob_base_edge::front::keys_of(&d, "acme");
    std::fs::rename(&new, d.join("keys.json")).unwrap();
    std::fs::remove_dir_all(new.parent().unwrap()).unwrap();
    s.restart();
    let ask = |k: &str| get(s.port, "/v1/sessions", &format!("Authorization: Bearer {k}\r\n"));
    assert!(ask(&k).starts_with("HTTP/1.1 200 "), "the key of an older version");
    assert!(new.is_file() && !d.join("keys.json").exists(), "the key file is apart from the tenant's data");
}

/// What a key may do in its tenant. Its work always: sessions, commands, files, the list of templates. The console, the keys and the
/// building and deleting of templates only if it may manage: a key made as an admin key may, another one only if it was made so.
#[test]
fn only_a_key_that_may_manage_signs_in_and_manages() {
    let s = Server::new("manage", "off");
    let host = format!("127.0.0.1:{}", s.port);
    let a = Auth::open(Some(&s.dir), "local", LIMITS).unwrap();
    let plain = a.add("plain", false, None).0;
    let admin = a.add("operator", true, None).0;
    a.save().unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let token = |k: &str| format!("{{\"token\":\"{k}\"}}");
    let refused = |r: Result<String, String>| r.is_err_and(|r| r.starts_with("HTTP/1.1 403 "));
    assert!(refused(sign_in(s.port, &token(&plain))), "a plain key signs in");
    assert!(sign_in(s.port, &token(&s.key)).is_ok() && sign_in(s.port, &token(&admin)).is_ok());

    let (mut p, mut m) = (Client::new(&host, &plain).unwrap(), s.client());
    assert_eq!(exec(&mut p, "mine", "echo it works").unwrap().1.trim(), "it works");
    assert_eq!(p.call("GET", "/v1/templates", b"").unwrap().0, 200);
    for (method, path, body) in [
        ("GET", "/api/console/keys", ""),
        ("POST", "/api/console/keys", "{\"label\":\"x\"}"),
        ("GET", "/api/console/usage", ""),
        ("GET", "/api/console/stats", ""),
        ("GET", "/api/console/sessions", ""),
        ("POST", "/api/console/playground", "{\"code\":\"1\"}"),
        ("POST", "/api/console/burst", "{\"count\":1}"),
        ("DELETE", "/v1/templates/none", ""),
        ("DELETE", "/api/console/templates/none", ""),
        ("DELETE", "/api/console/sessions/mine", ""),
    ] {
        assert_eq!(p.call(method, path, body.as_bytes()).unwrap().0, 403, "a plain key: {method} {path}");
    }
    assert_eq!(m.call("GET", "/api/console/keys", b"").unwrap().0, 200);
    assert_eq!(m.call("DELETE", "/v1/templates/none", b"").unwrap().0, 404, "a managing key gets as far as the template");

    // An admin key makes keys that manage nothing, unless it asks for it.
    let mut o = Client::new(&host, &admin).unwrap();
    let mut made = |b: &str| {
        let (st, b) = o.call("POST", "/api/console/keys", b.as_bytes()).unwrap();
        (st, J::parse(&b).unwrap().get("api_key").str().unwrap_or("").to_string())
    };
    let (st, k) = made("{\"label\":\"a\"}");
    assert!(st == 200 && refused(sign_in(s.port, &token(&k))), "{st}");
    let (st, k) = made("{\"label\":\"b\",\"manage\":true}");
    assert!(st == 200 && sign_in(s.port, &token(&k)).is_ok(), "{st}");
    assert_eq!(made("{\"label\":\"c\",\"manage\":\"yes\"}").0, 400);
}

/// A key of a file from before keys could manage, and that says nothing about it, keeps what it could do; the operator takes it away
/// by writing `"manage": false` there.
#[test]
fn an_older_key_keeps_its_rights_until_the_operator_changes_them() {
    let s = Server::new("manage-old", "off");
    let a = Auth::open(Some(&s.dir), "local", LIMITS).unwrap();
    let old = a.add("old", false, None).0;
    a.save().unwrap();
    let file = s.dir.join("keys.json");
    let was = std::fs::read_to_string(&file).unwrap();
    assert!(was.contains("\"manage\":false"), "{was}");
    // As a server from before wrote it.
    std::fs::write(&file, was.replace(",\"manage\":false", "").replace(",\"manage\":true", "")).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let token = format!("{{\"token\":\"{old}\"}}");
    assert!(sign_in(s.port, &token).is_ok(), "an older key lost the console");
    let mut c = Client::new(&format!("127.0.0.1:{}", s.port), &old).unwrap();
    assert_eq!(c.call("GET", "/api/console/keys", b"").unwrap().0, 200);
    // The operator takes it away.
    let now = std::fs::read_to_string(&file).unwrap();
    let at = now[..now.find(&old[..old.len() - 40]).unwrap()].rfind('{').unwrap() + 1;
    std::fs::write(&file, format!("{}\"manage\":false,{}", &now[..at], &now[at..])).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    assert!(sign_in(s.port, &token).is_err_and(|r| r.starts_with("HTTP/1.1 403 ")));
}

/// Signing in and out, from a page: only from ours. Without `--public-url` that is a page from the host that the request names, and
/// without a Host header none. Programs send no `Origin`. A cookie never counts for an `Origin` of `null` either.
#[test]
fn sign_in_and_out_only_from_our_own_pages() {
    let s = Server::new("doors", "off");
    let host = format!("127.0.0.1:{}", s.port);
    let login = format!("{{\"token\":\"{}\"}}", s.key);
    let ask = |path: &str, head: &str, body: &str| {
        let r = raw(s.port, &format!("POST {path} HTTP/1.1\r\n{head}Connection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()));
        r.split(' ').nth(1).unwrap().to_string()
    };
    let ours = format!("Host: {host}\r\nOrigin: http://{host}\r\n");
    assert_eq!(ask("/api/console/login", &format!("Host: {host}\r\n"), &login), "200", "a program");
    assert_eq!(ask("/api/console/login", &ours, &login), "200", "our page");
    for o in ["http://evil.example", "null"] {
        let theirs = format!("Host: {host}\r\nOrigin: {o}\r\n");
        assert_eq!(ask("/api/console/login", &theirs, &login), "403", "{o}: sign in");
        assert_eq!(ask("/api/console/logout", &theirs, ""), "403", "{o}: sign out");
    }
    assert_eq!(ask("/api/console/logout", &ours, ""), "200");
    let r = raw(
        s.port,
        &format!("POST /api/console/login HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{login}", login.len()),
    );
    let cookie = r.split("snowglob_session=").nth(1).unwrap().split(';').next().unwrap();
    let made = |head: &str| ask("/v1/sessions", &format!("{head}Cookie: snowglob_session={cookie}\r\n"), "{}");
    assert_eq!(made(&ours), "200");
    // HTTP/1.1 without a Host is refused before anybody looks at the Origin; HTTP/1.0 may come without one.
    assert_eq!(made("Origin: null\r\n"), "400", "no Host");
    let old = |head: &str| {
        let r =
            raw(s.port, &format!("POST /v1/sessions HTTP/1.0\r\n{head}Cookie: snowglob_session={cookie}\r\nContent-Length: 2\r\n\r\n{{}}"));
        r.split(' ').nth(1).unwrap().to_string()
    };
    assert_eq!(old(&ours), "200", "the control: HTTP/1.0 from our page");
    assert_eq!(old("Origin: null\r\n"), "403", "no Host, and an Origin without a host");
}

/// Without `--public-url` the server itself is what browsers reach, and it speaks plain http: a page is ours only if its `Origin` is
/// `http://` and the `Host` of the request, scheme, name and port alike. A page at `https://` of the same name, or at another port, is
/// somebody else's, for signing in and out and for every change that the console's cookie may make. The control: the same requests from
/// our own page pass this check.
#[test]
fn without_a_public_url_only_the_address_we_serve_is_ours() {
    let s = Server::new("exact-origin", "off");
    let host = format!("127.0.0.1:{}", s.port);
    let login = format!("{{\"token\":\"{}\"}}", s.key);
    let ask = |m: &str, path: &str, head: &str, body: &str| {
        raw(
            s.port,
            &format!("{m} {path} HTTP/1.1\r\nHost: {host}\r\n{head}Connection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
        )
    };
    let refused = |r: &str| r.starts_with("HTTP/1.1 403 ") && r.contains("cross-origin request refused");
    let cookie = sign_in(s.port, &login).unwrap();
    let ours = format!("http://{host}");
    let theirs = [
        format!("https://{host}"),
        format!("http://127.0.0.1:{}", s.port.wrapping_add(1).max(1)),
        format!("https://127.0.0.1:{}", s.port.wrapping_add(1).max(1)),
        "https://127.0.0.1".to_string(),
        "http://127.0.0.1".to_string(),
        format!("ftp://{host}"),
        format!("HTTP://{host}"),
        format!("http://{host}/"),
    ];
    // What the console's cookie may change: every endpoint that is not a GET.
    let changes: [(&str, &str, &str); 10] = [
        ("POST", "/api/console/keys", r#"{"label":"x"}"#),
        ("DELETE", "/api/console/keys/none", ""),
        ("DELETE", "/api/console/sessions/none", ""),
        ("POST", "/api/console/templates", r#"{"name":"t","image":"local:x"}"#),
        ("DELETE", "/api/console/templates/none", ""),
        ("POST", "/api/console/playground", "{}"),
        ("POST", "/api/console/burst", r#"{"count":1}"#),
        ("POST", "/v1/sessions", "{}"),
        ("DELETE", "/v1/sessions/none", ""),
        ("POST", "/v1/exec", "{}"),
    ];
    for o in &theirs {
        let r = ask("POST", "/api/console/login", &format!("Origin: {o}\r\n"), &login);
        assert!(refused(&r) && !r.contains("Set-Cookie"), "{o}: sign in: {r}");
        let r = ask("POST", "/api/console/logout", &format!("Origin: {o}\r\nCookie: {cookie}\r\n"), "");
        assert!(refused(&r), "{o}: sign out: {r}");
        for (m, path, body) in changes {
            let r = ask(m, path, &format!("Origin: {o}\r\nCookie: {cookie}\r\n"), body);
            assert!(refused(&r), "{o}: {m} {path}: {r}");
        }
    }
    // The cookie still counts: nobody above signed it out.
    for (m, path, body) in changes {
        let r = ask(m, path, &format!("Origin: {ours}\r\nCookie: {cookie}\r\n"), body);
        assert!(!refused(&r), "control, our page: {m} {path}: {r}");
    }
    let r = ask("POST", "/api/console/logout", &format!("Origin: {ours}\r\nCookie: {cookie}\r\n"), "");
    assert!(r.starts_with("HTTP/1.1 200 "), "control, our page signs out: {r}");
    let r = ask("POST", "/api/console/login", &format!("Origin: {ours}\r\n"), &login);
    assert!(r.starts_with("HTTP/1.1 200 ") && r.contains("Set-Cookie"), "control, our page signs in: {r}");
}

/// A key signs in as often as it likes, and the server keeps the newest of these sign-ins: an older one is signed out, and they take
/// no more room however often it signs in.
#[test]
fn a_key_keeps_its_newest_sign_ins() {
    let s = Server::new("sign-ins", "off");
    let body = format!("{{\"token\":\"{}\"}}", s.key);
    let me = |c: &str| get(s.port, "/api/console/me", &format!("Cookie: {c}\r\n")).contains("\"authenticated\":true");
    let first = sign_in(s.port, &body).unwrap();
    let all: Vec<String> = (0..40).map(|_| sign_in(s.port, &body).unwrap()).collect();
    assert!(all[24..].iter().all(|c| me(c)), "a new sign-in is signed out");
    assert!(!me(&first), "the oldest of 41 sign-ins is still signed in");
}

/// The name of the host the server runs on is not for whoever runs code there: the playground and a burst name it by a number.
#[test]
fn the_playground_does_not_name_the_host() {
    let s = Server::new("hostname", "off");
    let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap().trim().to_string();
    let c = &mut s.client();
    let (st, b) = c.call("POST", "/api/console/playground", b"{\"code\":\"1\"}").unwrap();
    let b = String::from_utf8_lossy(&b).into_owned();
    assert_eq!(st, 200, "{b}");
    let id = J::parse(b.as_bytes()).unwrap().get("backend_id").str().unwrap().to_string();
    assert!(!id.is_empty() && !id.contains(&name), "{id}");
    let (st, b) = c.call("POST", "/api/console/burst", b"{\"count\":1}").unwrap();
    let b = String::from_utf8_lossy(&b).into_owned();
    assert_eq!(st, 200, "{b}");
    assert!(!b.contains(&format!("\"{name}\"")) && b.contains(&format!("\"{id}\"")), "{b}");
}

fn local_key_file(s: &Server) -> PathBuf {
    let data = if s.mode == "multi" { snowglob_base_server::front::tenant_dir(&s.dir, "local") } else { s.dir.clone() };
    snowglob_base_edge::front::keys_of(&data, "local")
}
fn read_key_file(s: &Server) -> J {
    J::parse(&std::fs::read(local_key_file(s)).unwrap()).unwrap()
}
fn write_key_file(s: &Server, j: &J) {
    wal::write_atomic(&local_key_file(s), j.to_string().as_bytes()).unwrap();
}
fn key_field<'a>(j: &'a mut J, name: &str) -> &'a mut J {
    match j {
        J::Obj(o) => {
            let at = o.iter().rposition(|(n, _)| n == name).unwrap();
            &mut o[at].1
        }
        _ => panic!("not an object"),
    }
}
fn key_records(j: &mut J) -> &mut Vec<J> {
    match key_field(j, "keys") {
        J::Arr(a) => a,
        _ => panic!("not an array"),
    }
}
fn key_record<'a>(j: &'a mut J, key: &str) -> &'a mut J {
    let hash = snowglob_base_edge::util::hex(&snowglob_base_edge::util::sha256(key.as_bytes()));
    key_records(j).iter_mut().find(|r| r.get("sha256").str() == Some(hash.as_str())).unwrap()
}
fn key_server(name: &str, mode: &'static str) -> (Server, String) {
    let s = Server::new(name, mode);
    let key = if mode == "multi" { tenant(&s, "local") } else { s.key.clone() };
    wait_for_key(&s, "the test key did not count", || key_status(&s, &key, "/v1/sessions") == 200);
    (s, key)
}
fn key_status(s: &Server, key: &str, path: &str) -> u16 {
    Client::new(&format!("127.0.0.1:{}", s.port), key).and_then(|mut c| c.call("GET", path, b"")).map(|r| r.0).unwrap_or(0)
}
fn sign_in_code(s: &Server, key: &str) -> u16 {
    let body = format!("{{\"token\":\"{key}\"}}");
    let r = raw(
        s.port,
        &format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()),
    );
    r.split(' ').nth(1).and_then(|n| n.parse().ok()).unwrap_or(0)
}
fn wait_for_key(s: &Server, what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(6), "{what}: {}", log_of(&s.dir));
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn stop_key_server(s: &mut Server) {
    // SAFETY: the child is our own server, and this asks it to run its ordinary shutdown save.
    unsafe { libc::kill(s.child.id() as i32, libc::SIGTERM) };
    let start = Instant::now();
    while s.child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(20) {
            let _ = s.child.kill();
            let _ = s.child.wait();
            panic!("the server did not stop: {}", log_of(&s.dir));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn key_file_record(mode: &'static str) {
    let (s, key) = key_server(&format!("key-record-{mode}"), mode);
    let mut j = read_key_file(&s);
    *key_field(key_record(&mut j, &key), "manage") = J::Bool(false);
    key_records(&mut j).push(J::Obj(vec![("id".into(), J::Str("broken".into()))]));
    write_key_file(&s, &j);
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(sign_in_code(&s, &key), 200, "a damaged record changed an earlier one");
    key_records(&mut j).pop();
    write_key_file(&s, &j);
    wait_for_key(&s, "the valid manage edit did not count", || sign_in_code(&s, &key) == 403);
}

fn key_file_hash(mode: &'static str) {
    let (s, key) = key_server(&format!("key-hash-{mode}"), mode);
    let new = format!("sg_{:048x}", 0x1234);
    let mut j = read_key_file(&s);
    let record = key_record(&mut j, &key);
    *key_field(record, "sha256") = J::Str(snowglob_base_edge::util::hex(&snowglob_base_edge::util::sha256(new.as_bytes())));
    *key_field(record, "prefix") = J::Str("sg_".into());
    *key_field(record, "manage") = J::Bool(false);
    write_key_file(&s, &j);
    wait_for_key(&s, "the changed hash did not count", || key_status(&s, &new, "/v1/sessions") == 200);
    assert_eq!(key_status(&s, &key, "/v1/sessions"), 401, "the old hash still counts");
    assert_eq!(sign_in_code(&s, &new), 403, "the changed manage flag did not count");
    *key_field(key_record(&mut j, &new), "manage") = J::Bool(true);
    write_key_file(&s, &j);
    wait_for_key(&s, "a later manage edit did not count", || sign_in_code(&s, &new) == 200);
}

fn key_file_manage_type(mode: &'static str) {
    let (s, key) = key_server(&format!("key-manage-type-{mode}"), mode);
    let mut j = read_key_file(&s);
    *key_field(key_record(&mut j, &key), "manage") = J::Bool(false);
    write_key_file(&s, &j);
    wait_for_key(&s, "the valid manage control did not count", || sign_in_code(&s, &key) == 403);
    *key_field(key_record(&mut j, &key), "manage") = J::Str("false".into());
    write_key_file(&s, &j);
    std::thread::sleep(Duration::from_millis(2500));
    assert_eq!(sign_in_code(&s, &key), 403, "a string manage flag changed the key's rights");
    assert!(log_of(&s.dir).contains("key file is damaged"), "the type error was not logged: {}", log_of(&s.dir));
    *key_field(key_record(&mut j, &key), "manage") = J::Bool(true);
    write_key_file(&s, &j);
    wait_for_key(&s, "the repaired file did not count", || sign_in_code(&s, &key) == 200);
}

fn remove_key_dir(root: &std::path::Path) {
    let start = Instant::now();
    loop {
        match std::fs::remove_dir_all(root) {
            Ok(()) => return,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(_) if start.elapsed() < Duration::from_secs(5) => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => panic!("cannot remove {}: {e}", root.display()),
        }
    }
}
fn key_file_start(mode: &'static str, contents: &str, name: &str) {
    let root = std::env::temp_dir().join(format!("snowglob-e2e-key-empty-{name}-{mode}-{}", std::process::id()));
    remove_key_dir(&root);
    let data = if mode == "multi" { snowglob_base_server::front::tenant_dir(&root, "local") } else { root.clone() };
    std::fs::create_dir_all(&data).unwrap();
    Auth::open(Some(&data), "local", LIMITS).unwrap();
    let file = snowglob_base_edge::front::keys_of(&data, "local");
    std::fs::write(&file, contents).unwrap();
    std::fs::write(data.join("existing-data"), "keep").unwrap();
    let output = root.join("output.log");
    let log = std::fs::File::create(&output).unwrap();
    let mut child = Command::new(Server::binary())
        .arg(&root)
        .arg(free_port().to_string())
        .arg(mode)
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let _ = child.kill();
    let _ = child.wait();
    let said = std::fs::read_to_string(&output).unwrap();
    assert_eq!(std::fs::read(&file).unwrap(), contents.as_bytes(), "the start replaced the existing file with new keys: {said}");
    assert!(!said.contains("admin token"), "an existing file minted a first-run key: {said}");
    remove_key_dir(&root);
}
fn key_file_empty_start(mode: &'static str) {
    key_file_start(mode, "{}", "object");
}
fn key_file_empty_set_start(mode: &'static str) {
    key_file_start(mode, "{\"keys\":[]}", "set");
}

fn key_file_reload_log(mode: &'static str) {
    let (s, key) = key_server(&format!("key-reload-log-{mode}"), mode);
    let mut j = read_key_file(&s);
    key_records(&mut j).push(J::Obj(vec![("id".into(), J::Str("broken".into()))]));
    wal::write_atomic(&local_key_file(&s), j.to_string().as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(2200));
    assert_eq!(sign_in_code(&s, &key), 200, "the old table was not kept");
    key_records(&mut j).pop();
    key_records(&mut j).push(J::Obj(vec![("id".into(), J::Str("broken".into())), ("tenant".into(), J::Int(7))]));
    wal::write_atomic(&local_key_file(&s), j.to_string().as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(2200));
    let log = log_of(&s.dir);
    let lines = log.lines().filter(|l| l.contains("key file is damaged")).count();
    assert_eq!(lines, 2, "one line per changed file was not written: {log}");
    key_records(&mut j).pop();
    write_key_file(&s, &j);
    wait_for_key(&s, "the repaired file did not count", || sign_in_code(&s, &key) == 200);
}

fn key_file_delete(mode: &'static str) {
    let (mut s, key) = key_server(&format!("key-delete-{mode}"), mode);
    let file = local_key_file(&s);
    std::fs::remove_file(&file).unwrap();
    let start = Instant::now();
    while key_status(&s, &key, "/v1/sessions") != 401 && start.elapsed() < Duration::from_secs(4) {
        std::thread::sleep(Duration::from_millis(50));
    }
    let revoked = key_status(&s, &key, "/v1/sessions") == 401;
    stop_key_server(&mut s);
    assert!(revoked, "deleting the file revoked nothing");
    assert!(!file.exists(), "the shutdown save wrote the deleted file back: {}", log_of(&s.dir));
}

macro_rules! both_key_file_modes {
    ($helper:ident, $single:ident, $multi:ident) => {
        #[test]
        fn $single() {
            $helper("off");
        }
        #[test]
        fn $multi() {
            $helper("multi");
        }
    };
}
both_key_file_modes!(key_file_record, key_file_record_single, key_file_record_multi);
both_key_file_modes!(key_file_hash, key_file_hash_single, key_file_hash_multi);
both_key_file_modes!(key_file_manage_type, key_file_manage_type_single, key_file_manage_type_multi);
both_key_file_modes!(key_file_empty_start, key_file_empty_start_single, key_file_empty_start_multi);
both_key_file_modes!(key_file_empty_set_start, key_file_empty_set_start_single, key_file_empty_set_start_multi);
both_key_file_modes!(key_file_reload_log, key_file_reload_log_single, key_file_reload_log_multi);
both_key_file_modes!(key_file_delete, key_file_delete_single, key_file_delete_multi);

fn tenant_key_file(s: &Server, t: &str) -> PathBuf {
    snowglob_base_edge::front::keys_of(&snowglob_base_server::front::tenant_dir(&s.dir, t), t)
}
/// With `--multi` the front reads a tenant's key file too, to find whose a key is. A damaged file changes nothing there either:
/// not a file that isn't JSON, not the records before a damaged one, not a field of the wrong type, not one larger than 16 MiB.
#[test]
fn a_damaged_key_file_changes_nothing_at_the_front() {
    let damage: [(&str, fn(&mut J, &str) -> String); 4] = [
        ("not json", |j, _| format!("{j},")),
        ("a damaged last record", |j, key| {
            *key_field(key_record(j, key), "active") = J::Bool(false);
            key_records(j).push(J::Obj(vec![("id".into(), J::Str("broken".into()))]));
            j.to_string()
        }),
        ("a string for a flag", |j, key| {
            *key_field(key_record(j, key), "active") = J::Str("true".into());
            j.to_string()
        }),
        ("a file larger than 16 MiB", |j, _| {
            let mut text = j.to_string();
            text.push_str(&" ".repeat(snowglob_base_edge::keys::KEYS_MAX as usize + 10 - text.len()));
            text
        }),
    ];
    let s = Server::new("key-front-damage", "multi");
    let key = tenant(&s, "acme");
    let file = tenant_key_file(&s, "acme");
    wait_for_key(&s, "the tenant's key did not count", || key_status(&s, &key, "/v1/sessions") == 200);
    let good = J::parse(&std::fs::read(&file).unwrap()).unwrap();
    for (what, bad) in damage {
        let mut j = good.clone();
        wal::write_atomic(&file, bad(&mut j, &key).as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(1500));
        assert_eq!(key_status(&s, &key, "/v1/sessions"), 200, "{what} changed the tenant's keys: {}", log_of(&s.dir));
    }
    // The control: a good file that revokes the key counts at once.
    let mut j = good.clone();
    *key_field(key_record(&mut j, &key), "active") = J::Bool(false);
    wal::write_atomic(&file, j.to_string().as_bytes()).unwrap();
    wait_for_key(&s, "a good revocation did not count", || key_status(&s, &key, "/v1/sessions") == 401);
}

/// The server never writes a key file that its readers would refuse (larger than 16 MiB): a new key is refused with 507 and a reason,
/// and the file stays as it was. A revocation, which adds a byte, still fits: a new key leaves room for that.
#[test]
fn the_server_writes_no_key_file_larger_than_its_readers_take() {
    let s = Server::new("key-file-full", "off");
    let a = Auth::open(Some(&s.dir), "local", LIMITS).unwrap();
    let admin = a.add("operator", true, None).0;
    a.save().unwrap();
    let file = local_key_file(&s);
    let mut j = read_key_file(&s);
    let max = snowglob_base_edge::keys::KEYS_MAX as usize;
    let filler = |i: usize, label: &str| {
        J::Obj(vec![
            ("id".into(), J::Str(format!("key_{i:012x}"))),
            ("sha256".into(), J::Str(format!("{i:064x}"))),
            ("prefix".into(), J::Str("sg_".into())),
            ("label".into(), J::Str(label.into())),
            ("tenant".into(), J::Str("local".into())),
            ("admin".into(), J::Bool(false)),
            ("manage".into(), J::Bool(false)),
            ("active".into(), J::Bool(false)),
            ("requests".into(), J::Int(0)),
            ("created".into(), J::Int(0)),
        ])
    };
    let one = filler(0, "").to_string().len() + 1;
    let target = max - 100;
    let n = (target - j.to_string().len()) / one - 1;
    for i in 0..n {
        key_records(&mut j).push(filler(i, ""));
    }
    let short = target - j.to_string().len() - one;
    key_records(&mut j).push(filler(n, &"x".repeat(short)));
    let text = j.to_string();
    assert_eq!(text.len(), target);
    wal::write_atomic(&file, text.as_bytes()).unwrap();
    std::thread::sleep(Duration::from_millis(2500));
    let mut o = Client::new(&format!("127.0.0.1:{}", s.port), &admin).unwrap();
    let (st, b) = o.call("POST", "/api/console/keys", b"{\"label\":\"x\"}").unwrap();
    let b = String::from_utf8_lossy(&b).into_owned();
    let size = std::fs::metadata(&file).unwrap().len() as usize;
    assert!(size <= max, "the server wrote a key file of {size} bytes; the answer was {st} {b}");
    assert_eq!(st, 507, "{b}");
    assert!(b.contains("16 MiB"), "the answer does not say why: {b}");
    // The control: a revocation still fits, and counts.
    let l = J::parse(&o.call("GET", "/api/console/keys", b"").unwrap().1).unwrap();
    let hash = snowglob_base_edge::util::hex(&snowglob_base_edge::util::sha256(s.key.as_bytes()));
    let id = read_key_file(&s)
        .get("keys")
        .arr()
        .iter()
        .find(|r| r.get("sha256").str() == Some(hash.as_str()))
        .unwrap()
        .get("id")
        .str()
        .unwrap()
        .to_string();
    assert!(l.to_string().contains(&id));
    let (st, b) = o.call("DELETE", &format!("/api/console/keys/{id}"), b"").unwrap();
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    assert!(std::fs::metadata(&file).unwrap().len() as usize <= max);
    assert_eq!(key_status(&s, &s.key, "/v1/sessions"), 401);
}
