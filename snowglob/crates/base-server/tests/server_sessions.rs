//! End-to-end tests against a real server process running the scripted guest, on one subject:
//! what a client does with sessions: commands, streams, files, forks, services, limits of the API.
//! What all of them share is in serving/mod.rs. Until December 2026 they were one file, tests/server.rs.
#[allow(dead_code, unused_imports)]
mod serving;
use serving::*;

/// Two runs side by side once talked to each other's servers: "invalid API key", or a reset connection.
#[test]
fn two_runs_share_no_port() {
    const ASK: &str = "SNOWGLOB_TEST_PRINT_PORTS";
    let mine = || (0..300).map(|_| free_port().to_string()).collect::<Vec<_>>().join(",");
    if std::env::var_os(ASK).is_some() {
        println!("ports {}", mine());
        // As long as the other one draws its own.
        let _ = std::io::stdin().read(&mut [0]);
        return;
    }
    let mut c = Command::new(std::env::current_exe().unwrap());
    let c = c.args(["--exact", "two_runs_share_no_port", "--nocapture"]).env(ASK, "1").stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut other = c.spawn().unwrap();
    let mut said = String::new();
    let mut out = std::io::BufReader::new(other.stdout.take().unwrap());
    while !said.contains("ports ") {
        said.clear();
        assert!(std::io::BufRead::read_line(&mut out, &mut said).unwrap() > 0, "the other run ended");
    }
    let mine = mine();
    drop(other.stdin.take());
    let _ = other.wait();
    let theirs: Vec<&str> = said.split_once("ports ").unwrap().1.trim().split(',').collect();
    let both: Vec<&str> = mine.split(',').filter(|p| theirs.contains(p)).collect();
    assert!(theirs.len() == 300 && both.is_empty(), "{} of {} ports given out twice", both.len(), theirs.len());
}
fn ephemeral_exec(c: &mut Client, command: &str, timeout_ms: u64) -> std::io::Result<(u16, J)> {
    let q = format!("{{\"command\":{},\"ephemeral\":true,\"timeout_ms\":{timeout_ms}}}", J::from(command));
    let (st, b) = c.call("POST", "/v1/sessions/ephemeral/exec", q.as_bytes())?;
    Ok((st, J::parse(&b).map_err(std::io::Error::other)?))
}

fn extra_listeners(s: &Server, before: &[u16]) -> Vec<u16> {
    listening(s.child.id()).into_iter().filter(|p| !before.contains(p)).collect()
}

fn wait_for_extra_listeners(s: &Server, before: &[u16], count: usize) -> Vec<u16> {
    let t0 = Instant::now();
    loop {
        let extra = extra_listeners(s, before);
        if extra.len() == count {
            return extra;
        }
        assert!(t0.elapsed() < Duration::from_secs(10) && extra.len() < count, "listeners: {extra:?}, before: {before:?}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn echo(port: u16, text: &str) -> std::io::Result<Vec<u8>> {
    let mut t = TcpStream::connect(("127.0.0.1", port))?;
    t.set_read_timeout(Some(Duration::from_secs(2)))?;
    let want = format!("{text}\n");
    t.write_all(want.as_bytes())?;
    let mut got = vec![0; want.len()];
    t.read_exact(&mut got)?;
    Ok(got)
}

#[test]
fn ephemeral_listeners_close_and_named_ports_stay() {
    let s = Server::new("ephemeral-listeners", "delta");
    let mut c = s.client();
    assert_eq!(exec(&mut c, "named", "serve 7000").unwrap().0, 0);
    let named = services(&s, "named").get("services").arr()[0].get("tap_port").u64().unwrap() as u16;
    assert_eq!(echo(named, "named before").unwrap(), b"named before\n");
    let before = listening(s.child.id());
    for _ in 0..100 {
        let (st, j) = ephemeral_exec(&mut c, "serve 7000; sleep 10; echo done", 10_000).unwrap();
        assert_eq!(st, 200, "{j}");
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{j}");
        assert_eq!(j.get("result").get("output").str(), Some("done\n"), "{j}");
    }
    assert_eq!(listening(s.child.id()), before, "ephemeral listeners stayed open");
    assert_eq!(echo(named, "named after").unwrap(), b"named after\n");
}

/// A port that is opened after the command has ended, in the same slice, finds the machine deleted: nobody would close it again.
#[test]
fn a_port_opened_after_the_end_of_an_ephemeral_command_is_not_bound() {
    let s = Server::new("ephemeral-late", "delta");
    let mut c = s.client();
    let before = listening(s.child.id());
    for _ in 0..20 {
        let (st, j) = ephemeral_exec(&mut c, "exit-serve 7000", 10_000).unwrap();
        assert_eq!(st, 200, "{j}");
        assert_eq!(j.get("result").get("exit_code").u64(), Some(0), "{j}");
    }
    // The answer goes out before the rest of the slice's events are taken.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(listening(s.child.id()), before, "a late ephemeral listener stayed open");
}

#[test]
fn a_timed_out_ephemeral_listener_closes() {
    let s = Server::new("ephemeral-timeout", "delta");
    let before = listening(s.child.id());
    let (st, j) = ephemeral_exec(&mut s.client(), "serve 7000; sleep 10000", 250).unwrap();
    assert_eq!(st, 200, "{j}");
    assert_eq!(j.get("result").get("exit_code").u64(), Some(124), "{j}");
    assert!(j.get("error").str().is_some_and(|e| e.contains("timed out")), "{j}");
    assert_eq!(listening(s.child.id()), before, "a timed out ephemeral listener stayed open");
}

#[test]
fn simultaneous_ephemeral_listeners_keep_their_own() {
    let mut s = Server::new("ephemeral-together", "delta");
    let before = listening(s.child.id());
    let spawn = |command: &'static str| {
        let (port, key) = (s.port, s.key.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(&format!("127.0.0.1:{port}"), &key)?;
            ephemeral_exec(&mut c, command, 10_000)
        })
    };
    let first = spawn("serve 7000; sleep 10000");
    let first_port = wait_for_extra_listeners(&s, &before, 1)[0];
    let second = spawn("serve 7000; sleep 10000");
    let both = wait_for_extra_listeners(&s, &before, 2);
    let second_port = *both.iter().find(|p| **p != first_port).unwrap();
    assert_ne!(first_port, second_port);
    assert_eq!(echo(first_port, "first").unwrap(), b"first\n");
    assert_eq!(echo(second_port, "second").unwrap(), b"second\n");
    let mut crash = TcpStream::connect(("127.0.0.1", second_port)).unwrap();
    crash.write_all(b"panic\n").unwrap();
    let second_result = second.join().unwrap();
    drop(crash);
    let after = listening(s.child.id());
    let second_closed = !after.contains(&second_port);
    let first_listed = after.contains(&first_port);
    let first_answered = echo(first_port, "after").is_ok_and(|got| got == b"after\n");
    let second_crashed =
        second_result.as_ref().is_ok_and(|(st, j)| *st == 200 && j.get("error").str().is_some_and(|e| e.contains("crashed")));
    let second_description = match &second_result {
        Ok((st, j)) => format!("{st}: {j}"),
        Err(e) => e.to_string(),
    };
    s.crash();
    let _ = first.join();
    assert!(second_crashed, "the second machine did not crash: {second_description}");
    assert!(second_closed, "the crashed ephemeral listener stayed open");
    assert!(first_listed && first_answered, "an ephemeral crash closed another machine's listener");
}

#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn ephemeral_listener_controls_are_noticed() {
    let run = |name: &str, fault: Option<&str>| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if let Some(fault) = fault {
            c.env(fault, "1");
        }
        let out = c.args(["--exact", name, "--nocapture"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text)
    };
    for (name, fault, needle) in [
        ("ephemeral_listeners_close_and_named_ports_stay", "PK_FINISHKEEPS", "ephemeral listeners stayed open"),
        ("a_port_opened_after_the_end_of_an_ephemeral_command_is_not_bound", "PK_LATELISTEN", "a late ephemeral listener stayed open"),
        ("a_timed_out_ephemeral_listener_closes", "PK_FINISHKEEPS", "a timed out ephemeral listener stayed open"),
        ("simultaneous_ephemeral_listeners_keep_their_own", "PK_UNBIND_SID", "an ephemeral crash closed another machine's listener"),
    ] {
        let (passed, text) = run(name, None);
        assert!(passed, "{name} without {fault}: {text}");
        let (passed, text) = run(name, Some(fault));
        assert!(!passed && text.contains(needle), "{name} with {fault}: {text}");
    }
}

#[test]
#[ignore = "needs SNOWGLOB_SDK_PY=DIR"]
fn published_python_client() {
    let dir = std::env::var_os("SNOWGLOB_SDK_PY").expect("set SNOWGLOB_SDK_PY to the directory of the unpacked client");
    let s = Server::new("sdk", "delta");
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/sdk.py");
    let o = Command::new("python3").arg("-I").arg(script).arg(format!("http://127.0.0.1:{}", s.port)).arg(&s.key).arg(dir).output();
    let o = o.unwrap();
    assert!(o.status.success(), "{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
}

/// Each port that is reachable from the host is a socket and a descriptor of the server, and a guest can listen on 65,535.
#[test]
fn one_guest_does_not_take_all_ports() {
    let s = Server::new("ports", "delta");
    let mut c = s.client();
    let ports = |c: &mut Client, n: &str| -> Vec<u64> {
        let (st, b) = c.call("GET", &format!("/v1/sessions/{n}/services"), b"").unwrap();
        let j = J::parse(&b).unwrap();
        assert_eq!(st, 200, "{j}");
        j.get("services").arr().iter().map(|s| s.get("tap_port").u64().unwrap()).collect()
    };
    for p in 0..150 {
        assert_eq!(exec(&mut c, "greedy", &format!("serve {}", 5000 + p)).unwrap().0, 0);
    }
    let l = ports(&mut c, "greedy");
    assert_eq!((l.len(), l.iter().filter(|p| **p != 0).count()), (150, 64), "listed, and reachable from the host");
    assert_eq!(exec(&mut c, "other", "serve 5000").unwrap().0, 0);
    assert_ne!(ports(&mut c, "other"), [0], "somebody else's");
    // One is given back, so another gets it.
    let first = 5000 + l.iter().position(|p| *p != 0).unwrap();
    let (st, _) = c.call("DELETE", &format!("/v1/sessions/greedy/services/{first}"), b"").unwrap();
    assert_eq!(st, 200);
    let l = ports(&mut c, "greedy");
    assert_eq!((l.len(), l.iter().filter(|p| **p != 0).count()), (149, 64));
    // Said once for each port, not at every look.
    assert!(log_of(&s.dir).matches("cannot expose").count() <= 150);
}

/// At the limit for all sessions together nothing more is made, by whatever way.
#[test]
fn a_full_tenant_makes_nothing_more() {
    let mut s = Server::new("fullmem", "delta");
    assert_eq!(exec(&mut s.client(), "old", "echo x").unwrap().0, 0);
    s.crash();
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.env("FAKE_TENANT_KIB", "0"));
    let ways = [
        ("/v1/sessions", r#"{"session_id":"a"}"#),
        ("/v1/sessions/a/exec", r#"{"command":"echo x","create_if_missing":true}"#),
        ("/v1/sessions/a/exec", r#"{"command":"echo x","ephemeral":true}"#),
        ("/v1/sessions/a/rpc", r#"{"code":"1","ephemeral":true}"#),
        ("/v1/sessions/old/fork", r#"{"session_id":"b"}"#),
        ("/v1/templates", r#"{"name":"t","image":"127.0.0.1:1/nothing"}"#),
        ("/api/console/playground", r#"{"code":"1"}"#),
    ];
    let mut got = ways.map(|(path, b)| (path, b, s.client().call("POST", path, b.as_bytes()).unwrap().0)).to_vec();
    got.push(("PUT files", "", s.client().call("PUT", "/v1/sessions/old/files?path=f", b"x").unwrap().0));
    let open: Vec<_> = got.iter().filter(|g| g.2 != 507).collect();
    assert!(open.is_empty(), "{open:?}");
}

#[test]
fn sleeping_service_wakes_and_survives() {
    let mut s = Server::new("svc", "delta");
    let port = |s: &Server| -> u16 {
        let (st, b) = s.client().call("GET", "/v1/sessions/svc/services", b"").unwrap();
        let j = J::parse(&b).unwrap();
        assert_eq!(st, 200, "{j}");
        j.get("services").arr()[0].get("tap_port").u64().unwrap() as u16
    };
    assert_eq!(exec(&mut s.client(), "svc", "serve 5432").unwrap().0, 0);
    let mut want = String::new();
    for round in 0..3 {
        let mut t = TcpStream::connect(("127.0.0.1", port(&s))).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for i in 0..20 {
            let m = format!("{round}-{i}\n");
            t.write_all(m.as_bytes()).unwrap();
            let mut b = vec![0; m.len()];
            t.read_exact(&mut b).unwrap();
            assert_eq!(b, m.as_bytes());
            want += &m;
        }
        s.crash();
        s.restart();
        let (_, b) = s.client().call("GET", "/v1/sessions/svc/files?path=log", b"").unwrap();
        assert_eq!(String::from_utf8(b).unwrap(), want);
    }
}

/// Clients that will close the connection, and old ones, get the whole stream too.
#[test]
fn streams_run_to_the_end_without_keep_alive() {
    let s = Server::new("stream", "delta");
    let body = "{\"command\":\"echo one; sleep 300; append /work/f x; echo two\",\"create_if_missing\":true}";
    for (i, head) in ["HTTP/1.1\r\nConnection: close", "HTTP/1.0", "HTTP/1.0\r\nConnection: keep-alive"].iter().enumerate() {
        let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        let q = format!(
            "POST /v1/sessions/c{i}/exec/stream {head}\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
            s.key,
            body.len()
        );
        t.write_all(q.as_bytes()).unwrap();
        let mut o = String::new();
        t.read_to_string(&mut o).unwrap();
        assert!(o.contains("one") && o.contains("two") && o.contains("\"exit_code\":0"), "{head}: {o}");
        assert_eq!(o.contains("chunked"), i == 0, "{o}");
        assert_eq!(exec(&mut s.client(), &format!("c{i}"), "cat /work/f").unwrap().1, "x");
    }
    // A client that does leave takes its command along.
    let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    let body =
        "{\"command\":\"echo one; sleep 1000; echo a; sleep 1000; echo b; sleep 1000; append /work/late x\",\"create_if_missing\":true}";
    let q = format!(
        "POST /v1/sessions/gone/exec/stream HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}\r\n\r\n{body}",
        s.key,
        body.len()
    );
    t.write_all(q.as_bytes()).unwrap();
    t.read_exact(&mut [0; 20]).unwrap();
    drop(t);
    let t0 = std::time::Instant::now();
    let (code, _) = exec(&mut s.client(), "gone", "echo free").unwrap();
    assert!(code == 0 && t0.elapsed() < Duration::from_millis(2900), "it was interrupted: {:?}", t0.elapsed());
    assert_ne!(exec(&mut s.client(), "gone", "cat /work/late").unwrap().1, "x");
}

/// A client of a stream that stops reading is found out late: its command has long ended, and somebody else's runs. That one is
/// not interrupted in its place.
#[test]
fn a_client_that_leaves_ends_only_its_own_command() {
    let s = Server::new("leaves", "delta");
    let mut c = s.client();
    assert_eq!(exec(&mut c, "a", "echo made").unwrap().0, 0);
    let (st, _) = c.call("PUT", "/v1/sessions/a/files?path=/work/big", &vec![b'x'; 1 << 20]).unwrap();
    assert_eq!(st, 200);
    let body = format!("{{\"command\":\"{}\"}}", vec!["cat /work/big"; 30].join("; "));
    let head = format!("Host: x\r\nAuthorization: Bearer {}\r\nContent-Length: {}", s.key, body.len());
    let q = format!("POST /v1/sessions/a/exec/stream HTTP/1.1\r\n{head}\r\n\r\n{body}");
    let mut gone = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
    gone.write_all(q.as_bytes()).unwrap();
    // Something of it has come, so it is before the next one.
    gone.read_exact(&mut [0; 100]).unwrap();
    assert_eq!(exec(&mut c, "a", "echo after").unwrap(), (0, "after\n".into()));
    let leave = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(400));
        drop(gone);
    });
    let r = exec(&mut c, "a", "sleep 1500; echo whole").unwrap();
    leave.join().unwrap();
    assert_eq!(r, (0, "whole\n".into()), "the command of another client was interrupted");
}

#[test]
fn forks_are_independent_tree() {
    forks("fork-t", "tree");
}
#[test]
fn forks_are_independent_delta() {
    forks("fork-d", "delta");
}

/// One thread reads the connections to the services of all sessions. A machine whose slice takes long, a call that hangs in the
/// host or a read from a slow disk, holds up its own clients there, not those of other sessions: one session would stop the
/// traffic of all others. The scripted guest holds its slice for MS ms when a client says `stall MS`.
#[test]
fn a_stuck_machine_holds_up_no_other_sessions_clients() {
    const STALL: Duration = Duration::from_secs(5);
    // What a trip of a neighbour's client may take meanwhile, far below the stall. The control looks for these words.
    const BOUND: Duration = Duration::from_millis(1000);
    let s = Server::new("stuck-svc", "delta");
    let c = &mut s.client();
    let mut port = |n: &str| {
        assert_eq!(exec(c, n, "serve 7000").unwrap().0, 0);
        let (_, b) = c.call("GET", &format!("/v1/sessions/{n}/services"), b"").unwrap();
        J::parse(&b).unwrap().get("services").arr()[0].get("tap_port").u64().unwrap() as u16
    };
    let (stuck, calm) = (port("stuck"), port("calm"));
    let connect = |p: u16| {
        let t = TcpStream::connect(("127.0.0.1", p)).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        t
    };
    let trip = |t: &mut TcpStream, m: &str| {
        let at = Instant::now();
        t.write_all(m.as_bytes()).unwrap();
        let mut b = vec![0; m.len()];
        t.read_exact(&mut b).unwrap();
        assert_eq!(b, m.as_bytes());
        at.elapsed()
    };
    let (mut a, mut b) = (connect(stuck), connect(calm));
    trip(&mut a, "first\n");
    trip(&mut b, "first\n");
    let t = Instant::now();
    let said = format!("stall {}\n", STALL.as_millis());
    a.write_all(said.as_bytes()).unwrap();
    // Long enough for the line to be read and the slice to begin, far shorter than the stall.
    std::thread::sleep(Duration::from_millis(300));
    // On a connection that is open, and on one that opens now.
    let mut worst = (0..10).map(|i| trip(&mut b, &format!("calm {i}\n"))).max().unwrap();
    let new = Instant::now();
    trip(&mut connect(calm), "new\n");
    worst = worst.max(new.elapsed());
    let calm_done = t.elapsed();
    // The stall did happen: the stuck machine answers only after it, so a fault that runs nothing can't pass the control.
    let mut back = vec![0; said.len()];
    a.read_exact(&mut back).unwrap();
    let stuck_back = t.elapsed();
    assert_eq!(back, said.as_bytes());
    eprintln!("the neighbour's worst trip {worst:?}, all of them done after {calm_done:?}, the stuck one answered after {stuck_back:?}");
    assert!(stuck_back >= STALL, "the machine did not stall: it answered after {stuck_back:?}");
    assert!(
        worst < BOUND && calm_done < stuck_back,
        "another session's client waited for a stuck machine: a trip took {worst:?}, the stall {STALL:?}"
    );
}

/// The control of the test above: with machines driven by the thread that reads the connections (SNOWGLOB_NET_DRIVES=1), as
/// they were until January 2027, the neighbour waits for the stuck machine, and it is noticed.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn with_machines_on_the_connections_thread_a_stuck_one_is_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("SNOWGLOB_NET_DRIVES", "1");
        }
        let out = c.args(["--exact", "a_stuck_machine_holds_up_no_other_sessions_clients", "--nocapture"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {:?}", text.lines().filter(|l| l.contains("the neighbour's worst trip")).collect::<Vec<_>>());
        (out.status.success() && text.contains("1 passed"), text.contains("waited for a stuck machine"))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

#[test]
fn a_forked_service_has_its_own_port_and_clients() {
    let s = Server::new("fork-svc", "delta");
    let c = &mut s.client();
    exec(c, "p", "serve 7000").unwrap();
    let mut port = |n: &str| {
        let (_, b) = c.call("GET", &format!("/v1/sessions/{n}/services"), b"").unwrap();
        J::parse(&b).unwrap().get("services").arr()[0].get("tap_port").u64().unwrap() as u16
    };
    let say = |t: &mut TcpStream, m: &str| {
        t.write_all(m.as_bytes()).unwrap();
        let mut b = vec![0; m.len()];
        t.read_exact(&mut b).unwrap();
        assert_eq!(b, m.as_bytes());
    };
    let mut open = TcpStream::connect(("127.0.0.1", port("p"))).unwrap();
    say(&mut open, "one\n");
    assert_eq!(fork(&mut s.client(), "p", "{\"session_id\":\"q\"}").0, 200);
    let (p, q) = (port("p"), port("q"));
    assert_ne!(p, q);
    say(&mut open, "two\n");
    say(&mut TcpStream::connect(("127.0.0.1", q)).unwrap(), "three\n");
    let log = |n: &str| String::from_utf8(s.client().call("GET", &format!("/v1/sessions/{n}/files?path=log"), b"").unwrap().1).unwrap();
    assert_eq!((&*log("p"), &*log("q")), ("one\ntwo\n", "one\nthree\n"));
}

/// Unused sessions go away; what counts as use, and when it was, survives a crash.
#[test]
fn unused_sessions_expire() {
    for mode in ["delta", "tree"] {
        let mut s = Server::new(&format!("expiry-{mode}"), mode);
        let c = &mut s.client();
        for (id, after) in [("short", "3"), ("read", "6"), ("long", "3000"), ("never", "null")] {
            let q = format!("{{\"session_id\":\"{id}\",\"expires_after_s\":{after}}}");
            assert_eq!(c.call("POST", "/v1/sessions", q.as_bytes()).unwrap().0, 200);
            exec(c, id, "append /work/f x").unwrap();
        }
        let there = |c: &mut Client, id: &str| c.call("GET", &format!("/v1/sessions/{id}"), b"").unwrap().0 == 200;
        let q = c.call("POST", "/v1/sessions/short/fork", b"{\"session_id\":\"copy\"}").unwrap();
        assert!(String::from_utf8(q.1).unwrap().contains("\"expires_after_s\":null"), "not inherited");
        for _ in 0..8 {
            assert_eq!(c.call("GET", "/v1/sessions/read/files?path=f", b"").unwrap().0, 200);
            std::thread::sleep(Duration::from_millis(600));
        }
        assert!(!there(c, "short") && there(c, "read") && there(c, "copy"), "{mode}");
        s.crash();
        s.restart();
        let c = &mut s.client();
        assert!(!there(c, "short") && there(c, "read") && there(c, "long") && there(c, "never") && there(c, "copy"), "{mode}");
        s.crash();
        std::thread::sleep(Duration::from_secs(6));
        s.restart();
        let c = &mut s.client();
        std::thread::sleep(Duration::from_millis(2500));
        assert!(!there(c, "read"), "{mode}: time without a server counts");
        assert!(there(c, "long") && there(c, "never"), "{mode}");
    }
}

/// A session's age has a limit that use does not reset, a request can lower the server's and not raise it, and a command still running
/// when it is reached ends with the session.
#[test]
fn old_sessions_go_however_busy() {
    // The server's limit, and the one a request asks for, far apart, so that one is reached long before the other on any host.
    const SERVER: u64 = 20;
    let s = Server::new_with("lifetime", "delta", |c| _ = c.args(["--max-lifetime", &SERVER.to_string()]));
    let c = &mut s.client();
    let t = std::time::Instant::now();
    for (id, limits) in [("short", "{\"max_lifetime_s\":2}"), ("more", "{\"max_lifetime_s\":3000}"), ("plain", "{}")] {
        let q = format!("{{\"session_id\":\"{id}\",\"limits\":{limits}}}");
        let (st, b) = c.call("POST", "/v1/sessions", q.as_bytes()).unwrap();
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    }
    let limit = |c: &mut Client, id: &str| {
        let (_, b) = c.call("GET", &format!("/v1/sessions/{id}/status"), b"").unwrap();
        J::parse(&b).unwrap().get("status").get("limits").get("max_lifetime_s").u64()
    };
    assert_eq!([limit(c, "short"), limit(c, "more"), limit(c, "plain")], [Some(2), Some(SERVER), Some(SERVER)], "lowered, not raised");
    let there = |c: &mut Client, id: &str| c.call("GET", &format!("/v1/sessions/{id}"), b"").unwrap().0 == 200;
    // A command that would run for ten minutes, and a client that uses the session all the time (reads: a command would make it again).
    let mut other = s.client();
    let long = std::thread::spawn(move || {
        let c = &mut other;
        let q = b"{\"command\":\"sleep 600000\"}";
        let r = c.call("POST", "/v1/sessions/short/exec", q);
        (r.map(|(st, b)| (st, String::from_utf8_lossy(&b).into_owned())), std::time::Instant::now())
    });
    while there(c, "short") {
        assert!(t.elapsed() < Duration::from_secs(SERVER - 5), "short is still there after {:?}", t.elapsed());
        c.call("GET", "/v1/sessions/short/files?path=f", b"").unwrap();
        std::thread::sleep(Duration::from_millis(200));
    }
    // The control: the others are still there, so it is the session's own limit that took it.
    assert!(there(c, "more") && there(c, "plain"), "after {:?}", t.elapsed());
    let (r, ended) = long.join().unwrap();
    assert!(ended.elapsed() < Duration::from_secs(SERVER - 5) && ended.duration_since(t) < Duration::from_secs(SERVER - 5), "{r:?}");
    assert!(!matches!(r, Ok((200, ref b)) if b.contains("\"exit_code\":0")), "the command went on: {r:?}");
    while there(c, "more") || there(c, "plain") {
        assert!(t.elapsed() < Duration::from_secs(SERVER + 30), "the server's limit did not hold");
        c.call("GET", "/v1/sessions/plain/files?path=f", b"").unwrap();
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(t.elapsed() >= Duration::from_secs(SERVER), "gone after {:?}, before the limit", t.elapsed());
}

/// Guests that never rest, as many as there are workers or more: timers of others still fire, and their
/// own time limits hold.
#[test]
fn busy_guests_do_not_stop_time() {
    // A server that answers nothing must fail the test, not hang it. The control looks for these words.
    const DEADLINE: Duration = Duration::from_secs(20);
    let s = Server::new("spin", "delta");
    let client = || {
        let mut c = s.client();
        c.deadline(DEADLINE).unwrap();
        c
    };
    // Two workers (examples/fakeserve).
    for n in 1..=4 {
        std::thread::scope(|t| {
            for i in 0..n {
                let client = &client;
                t.spawn(move || {
                    let q = b"{\"command\":\"spin\",\"create_if_missing\":true,\"timeout_ms\":4000}";
                    let t = Instant::now();
                    let r = client().call("POST", &format!("/v1/sessions/spin{i}/exec"), q);
                    let r = r.unwrap_or_else(|e| panic!("{n} guests: no answer in {DEADLINE:?} to a command with a limit: {e}")).1;
                    assert!(String::from_utf8(r).unwrap().contains("\"exit_code\":124"));
                    assert!(t.elapsed() < Duration::from_secs(8), "{n} guests: stopped after {:?}", t.elapsed());
                });
            }
            std::thread::sleep(Duration::from_millis(200));
            let c = &mut client();
            for _ in 0..8 {
                let t = Instant::now();
                exec(c, "calm", "sleep 100").unwrap_or_else(|e| panic!("{n} guests: no answer in {DEADLINE:?} to a neighbour: {e}"));
                assert!(t.elapsed() < Duration::from_millis(1500), "{n} guests: 100 ms took {:?}", t.elapsed());
            }
        });
    }
}

/// The control of the test above: with turns that end only when a machine is told to stop (SNOWGLOB_NO_SLICE=1), guests that never rest
/// keep the workers, and it is noticed.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn without_turns_busy_guests_are_noticed() {
    let run = |fault: bool| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if fault {
            c.env("SNOWGLOB_NO_SLICE", "1");
        }
        let out = c.args(["--exact", "busy_guests_do_not_stop_time", "--nocapture"]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        println!("{fault}: {:?}", text.lines().filter(|l| l.contains(" guests: ")).collect::<Vec<_>>());
        (out.status.success() && text.contains("1 passed"), text.contains(" guests: "))
    };
    assert_eq!(run(false), (true, false), "without the fault");
    assert_eq!(run(true), (false, true), "with it");
}

#[test]
fn unknown_fields_are_refused() {
    let s = Server::new("fields", "off");
    let c = &mut s.client();
    exec(c, "a", "append /work/f 1").unwrap();
    exec(c, "a", "append /work/f 2").unwrap();
    for (m, p, b) in [
        ("POST", "/v1/sessions", "{\"nope\":1}"),
        ("POST", "/v1/sessions", "{\"session_id\":\"b\",\"nope\":null}"),
        ("POST", "/v1/sessions", "{\"session_id\":\"b\",\"limits\":{\"nope\":1}}"),
        ("POST", "/v1/sessions/a/exec", "{\"command\":\"append /work/f 3\",\"nope\":1}"),
        ("POST", "/v1/sessions/a/exec/stream", "{\"command\":\"append /work/f 3\",\"nope\":1}"),
        ("POST", "/v1/sessions/a/rpc", "{\"code\":\"1\",\"nope\":1}"),
        ("POST", "/v1/sessions/a/fork", "{\"nope\":1}"),
        ("POST", "/v1/sessions/a/branch", "{\"name\":\"x\",\"nope\":1}"),
        ("POST", "/v1/sessions/a/checkout", "{\"name\":\"x\",\"nope\":1}"),
        ("POST", "/v1/sessions/a/undo", "{\"nope\":17}"),
        ("POST", "/v1/sessions/a/interrupt", "{\"nope\":1}"),
        ("POST", "/v1/sessions/a/park", "{\"nope\":1}"),
        ("PUT", "/v1/sessions/a/services/80", "{\"sleep_through_timers\":true,\"nope\":1}"),
        ("POST", "/v1/templates", "{\"name\":\"t\",\"image\":\"x\",\"nope\":1}"),
        ("POST", "/v1/templates", "{\"name\":\"t\",\"image\":\"x\",\"auth\":{\"nope\":1}}"),
        ("POST", "/api/console/keys", "{\"label\":\"x\",\"nope\":\"agent-\"}"),
        ("POST", "/api/console/login", "{\"token\":\"x\",\"nope\":1}"),
        ("POST", "/api/console/logout", "{\"nope\":1}"),
        ("POST", "/api/console/burst", "{\"count\":1,\"nope\":1}"),
        ("POST", "/api/console/playground", "{\"code\":\"1\",\"nope\":1}"),
    ] {
        let (st, r) = c.call(m, p, b.as_bytes()).unwrap();
        let r = String::from_utf8(r).unwrap();
        let at = if b.contains("auth") {
            "auth."
        } else if b.contains("limits") {
            "limits."
        } else {
            ""
        };
        assert!(st == 400 && r.contains(&format!("\"unknown field '{at}nope'\"")), "{m} {p} {b}: {st} {r}");
    }
    assert_eq!(exec(c, "a", "cat /work/f").unwrap().1, "12", "none of them did anything");
    assert_eq!(c.call("GET", "/v1/sessions/b", b"").unwrap().0, 404);
}

/// Large buffers make the C library adjust its heaps, on threads that may do next to nothing.
#[test]
fn large_replies_and_uploads() {
    let s = Server::new("large", "delta");
    exec(&mut s.client(), "a", "echo x").unwrap();
    std::thread::scope(|t| {
        for i in 0..12 {
            let s = &s;
            t.spawn(move || {
                for round in 0..6usize {
                    // A new connection each time, so that threads come and go.
                    let c = &mut s.client();
                    let data = vec![b'a' + i as u8; (100_000 << (round % 4)) + i];
                    assert_eq!(c.call("PUT", &format!("/v1/sessions/a/files?path=f{i}"), &data).unwrap().0, 200);
                    for _ in 0..3 {
                        assert_eq!(exec(c, "a", &format!("cat /work/f{i}")).unwrap().1.len(), data.len());
                        assert_eq!(c.call("GET", &format!("/v1/sessions/a/files?path=f{i}"), b"").unwrap().1, data);
                    }
                }
            });
        }
    });
}

/// Without a key nobody gets more than a small body read, whatever the framing.
#[test]
fn strangers_cannot_upload() {
    let s = Server::new("strangers", "off");
    for h in ["Content-Length: 8000000", "Transfer-Encoding: chunked"] {
        let mut t = TcpStream::connect(("127.0.0.1", s.port)).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(t, "PUT /v1/sessions/a/files?path=x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer snowglob_no\r\n{h}\r\n\r\n").unwrap();
        if h.starts_with('T') {
            write!(t, "5000\r\n{}\r\n", "x".repeat(0x5000)).unwrap();
        }
        // The rest is not sent, and the answer is there anyway.
        let mut b = [0; 400];
        let n = t.read(&mut b).unwrap();
        assert!(b[..n].starts_with(b"HTTP/1.1 401 "), "{}", String::from_utf8_lossy(&b[..n]));
    }
    let big = vec![b'x'; 900_000];
    let c = &mut s.client();
    c.call("POST", "/v1/sessions", b"{\"session_id\":\"a\"}").unwrap();
    assert_eq!(c.call("PUT", "/v1/sessions/a/files?path=x", &big).unwrap().0, 200);
    let mut wrong = Client::new(&format!("127.0.0.1:{}", s.port), "snowglob_wrong").unwrap();
    assert_eq!(
        wrong.call("PUT", "/v1/sessions/a/files?path=x", &big).unwrap().0,
        401,
        "a client that sends everything first sees the answer too"
    );
}

/// A copy of a Postgres gets new secrets by one connection, after which the copy has to come to rest. How long that takes is up to
/// the host: with more busy threads than CPUs it was more than the 100 ms it got, and the forks shared their cancel keys.
#[test]
fn a_busy_host_does_not_make_forks_share_secrets() {
    let s = Server::new("secrets", "delta");
    let mut c = s.client();
    assert_eq!(exec(&mut c, "pg", "serve 5432").unwrap().0, 0);
    let mut fork_during = |cmd: &str, copy: &str| {
        std::thread::scope(|t| {
            t.spawn(|| {
                let q = format!("{{\"command\":\"{cmd}\",\"timeout_ms\":3000}}");
                s.client().call("POST", "/v1/sessions/pg/exec", q.as_bytes()).unwrap()
            });
            std::thread::sleep(Duration::from_millis(100));
            let t0 = Instant::now();
            let (st, b) = c.call("POST", "/v1/sessions/pg/fork", format!("{{\"session_id\":\"{copy}\"}}").as_bytes()).unwrap();
            let j = J::parse(&b).unwrap();
            assert!(t0.elapsed() < Duration::from_secs(5), "the fork took {:?}", t0.elapsed());
            (st, j)
        })
    };
    // More than the 100 ms it once got, and far less than the second it gets now, or this would measure the host again.
    let (st, j) = fork_during("work 250", "rests");
    assert!(st == 200 && !j.get("shared_secrets").bool(), "the copy had only about 150 ms of work left: {j}");
    // What never rests must not hold up the fork for ever. Nobody saw new secrets in it, so nobody gets it either.
    let (st, j) = fork_during("spin", "busy");
    assert!(st == 503 && j.get("error").str().is_some_and(|e| e.contains("secrets")), "{st} {j}");
    assert_eq!(c.call("GET", "/v1/sessions/busy", b"").unwrap().0, 404, "a copy that was refused is there");
}

/// Some programs repeat their random numbers in every copy, and no document tells that to who doesn't read it: the answer has to,
/// and whoever asks for it gets no such copy at all. In these machines a file named `deno` stands for such a program.
#[test]
fn a_copy_names_the_programs_that_repeat_their_random_numbers() {
    let s = Server::new("repeats", "delta");
    let mut c = s.client();
    let mut post = |path: &str, body: &str| {
        let (st, b) = c.call("POST", &format!("/v1/sessions/{path}"), body.as_bytes()).unwrap();
        (st, J::parse(&b).unwrap())
    };
    let mut d = s.client();
    let field = |j: &J| j.get("repeats_random").to_string();
    exec(&mut d, "a", "write f x").unwrap();
    assert_eq!(post("a/branch", r#"{"name":"without"}"#).0, 200);
    // Nothing is known: no field, which is not the same as an empty list. And `strict` does no harm.
    for (path, body) in [("a/fork", r#"{"session_id":"a1"}"#), ("a/fork", r#"{"session_id":"a2","fresh":"strict"}"#)] {
        let (st, j) = post(path, body);
        assert!(st == 200 && field(&j) == "null", "{st} {j}");
    }
    exec(&mut d, "a", "write deno x").unwrap();
    exec(&mut d, "a", "write g x").unwrap();
    assert_eq!(post("a/branch", r#"{"name":"with"}"#).0, 200);
    let named = r#"[{"pid":7,"program":"deno"}]"#;
    let (_, j) = post("a/fork", r#"{"session_id":"b","count":2}"#);
    let J::Arr(l) = j.get("sessions") else { panic!("{j}") };
    assert!(l.len() == 2 && l.iter().all(|f| field(f) == named), "{j}");
    // Refused, with the name, and nothing has happened.
    for (path, body) in [
        ("a/fork", r#"{"session_id":"c","fresh":"strict"}"#),
        ("a/undo", r#"{"fresh":"strict"}"#),
        ("a/checkout", r#"{"name":"with","fresh":"strict"}"#),
        ("a/fork", r#"{"session_id":"c","branch":"with","fresh":"strict"}"#),
    ] {
        let (st, j) = post(path, body);
        assert!(st == 409 && j.get("error").str().is_some_and(|e| e.contains("'deno'")), "{path}: {st} {j}");
    }
    assert_eq!(exec(&mut d, "a", "cat g").unwrap().1, "x", "an undo that was refused has happened");
    assert_eq!(post("c/undo", "{}").0, 404, "a fork that was refused is there");
    for (path, body) in
        [("a/fork", r#"{"fresh":"yes"}"#), ("a/undo", r#"{"fresh":true}"#), ("a/fork", r#"{"exact":true,"fresh":"strict"}"#)]
    {
        assert_eq!(post(path, body).0, 400, "{path} {body}");
    }
    let (st, j) = post("a/checkout", r#"{"name":"with"}"#);
    assert!(st == 200 && field(j.get("branch")) == named, "{st} {j}");
    let (st, j) = post("a/undo", "{}");
    assert!(st == 200 && j.get("undo").get("reverted").bool(), "{st} {j}");
    // Where the program isn't running, nothing repeats.
    let (st, j) = post("a/checkout", r#"{"name":"without","fresh":"strict"}"#);
    assert!(st == 200 && field(j.get("branch")) == "null", "{st} {j}");
}

/// A machine that went back is a copy of what it was, and what it drew since may be known outside. The control is an exact fork.
#[test]
fn a_way_back_does_not_repeat_random_numbers() {
    let mut s = Server::new("random", "delta");
    let mut c = s.client();
    let mut post = |path: &str, body: &str| {
        let (st, b) = c.call("POST", &format!("/v1/sessions/{path}"), body.as_bytes()).unwrap();
        assert_eq!(st, 200, "{path}: {}", String::from_utf8_lossy(&b));
    };
    let mut d = s.client();
    let mut rand = |id: &str| exec(&mut d, id, "rand").unwrap().1;
    rand("a");
    post("a/branch", r#"{"name":"b"}"#);
    post("a/fork", r#"{"session_id":"same","exact":true}"#);
    let mut seen = vec![rand("a")];
    assert_eq!(rand("same"), seen[0], "the control: these numbers do repeat in the same machine");
    for _ in 0..2 {
        post("a/undo", "{}");
        seen.push(rand("a"));
        post("a/checkout", r#"{"name":"b"}"#);
        seen.push(rand("a"));
    }
    let last = exec(&mut s.client(), "a", "rand; append /work/f kept").unwrap().1;
    // The new numbers belong to what is stored.
    s.crash();
    s.restart();
    assert_eq!(exec(&mut s.client(), "a", "cat /work/f").unwrap().1, "kept");
    seen.push(last);
    seen.push(exec(&mut s.client(), "a", "rand").unwrap().1);
    let n = seen.len();
    let all: std::collections::BTreeSet<_> = seen.iter().collect();
    assert_eq!(all.len(), n, "{seen:?}");
}

/// Whoever sends slowly, or nothing, or does not read, keeps nobody else waiting.
#[test]
fn slow_strangers_hold_up_nobody() {
    for mode in ["tight-delta", "tight-multi"] {
        let mut s = Server::new("slow", mode);
        if mode == "tight-multi" {
            let d = snowglob_base_server::front::tenant_dir(&s.dir, "acme");
            std::fs::create_dir_all(&d).unwrap();
            let a = Auth::open(Some(&d), "acme", Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys: 10 }).unwrap();
            s.key = a.add_with("test", false, true, None).0;
            a.save().unwrap();
            std::thread::sleep(Duration::from_millis(150));
        }
        let host = format!("127.0.0.1:{}", s.port);
        let mut old = s.client();
        exec(&mut old, "a", "append /work/f 0").unwrap();
        let many = |n: usize| "GET / HTTP/1.1\r\nHost: x\r\n\r\n".repeat(n);
        let kinds = [
            ("nothing", String::new()),
            ("half a head", "GET /v1/sessions HTTP/1.1\r\nHost: x\r\n".into()),
            ("half a body", "POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: 50\r\n\r\n{".into()),
            ("an endless body", "POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n{\r\n".into()),
            ("a refused body", "PUT /v1/sessions/a/files?path=x HTTP/1.1\r\nHost: x\r\nContent-Length: 999999\r\n\r\n".into()),
            ("idle after a request", many(1)),
            ("reads nothing", many(300)),
        ];
        for (kind, text) in &kinds {
            let end = std::sync::atomic::AtomicBool::new(false);
            let (mut worst, mut wrong) = (Duration::ZERO, vec![]);
            // What this host makes anybody wait for a CPU and for its disk at the same time: that is not the strangers' doing. A request
            // passes through about ten hands and waits for the write before its own and for its own.
            let (late, sync) = (std::sync::atomic::AtomicU64::new(0), std::sync::atomic::AtomicU64::new(0));
            let mut probe = std::fs::File::create(s.dir.with_extension("probe")).unwrap();
            std::thread::scope(|t| {
                t.spawn(|| {
                    while !end.load(std::sync::atomic::Ordering::Relaxed) {
                        let t0 = Instant::now();
                        std::thread::sleep(Duration::from_millis(2));
                        let us = (t0.elapsed() - Duration::from_millis(2)).as_micros() as u64;
                        late.fetch_max(us, std::sync::atomic::Ordering::Relaxed);
                        let t0 = Instant::now();
                        probe.write_all(&[0; 100]).unwrap();
                        probe.sync_data().unwrap();
                        sync.fetch_max(t0.elapsed().as_micros() as u64, std::sync::atomic::Ordering::Relaxed);
                    }
                });
                for _ in 0..4 {
                    t.spawn(|| {
                        let mut held = std::collections::VecDeque::new();
                        while !end.load(std::sync::atomic::Ordering::Relaxed) {
                            // More than there is room for, and 400 new ones a second. Who comes from the same address
                            // has to send a request before that many have pushed it out.
                            for _ in 0..3 {
                                let Ok(mut c) = TcpStream::connect(&host) else { continue };
                                let _ = c.set_write_timeout(Some(Duration::from_millis(20)));
                                let _ = c.write_all(text.as_bytes());
                                held.push_back(c);
                            }
                            while held.len() > 150 {
                                held.pop_front();
                            }
                            std::thread::sleep(Duration::from_millis(30));
                        }
                    });
                }
                std::thread::sleep(Duration::from_millis(1500));
                for i in 0..40 {
                    let t0 = Instant::now();
                    if let Err(e) = exec(&mut old, "a", "cat /work/f") {
                        wrong.push(format!("{i}: a kept connection: {e}"));
                    }
                    // Made only now: a connection that waits for the other request has not sent one of its own, and the strangers
                    // push it out in a third of a second, as they should.
                    let mut new = s.client();
                    if let Err(e) = exec(&mut new, "a", "cat /work/f") {
                        wrong.push(format!("{i}: a new one: {e}"));
                    }
                    worst = worst.max(t0.elapsed());
                    std::thread::sleep(Duration::from_millis(20));
                }
                end.store(true, std::sync::atomic::Ordering::Relaxed);
            });
            let (late, sync) = (Duration::from_micros(late.into_inner()), Duration::from_micros(sync.into_inner()));
            println!("{mode}, {kind}: slowest {worst:?}; the host: {late:?} for a CPU, {sync:?} for the disk");
            let most = Duration::from_millis(400) + 10 * late + 4 * sync;
            assert!(wrong.is_empty() && worst < most, "{mode}, {kind}: slowest {worst:?} of {most:?}, {wrong:?}");
        }
        let _ = std::fs::remove_file(s.dir.with_extension("probe"));
    }
}

/// More requests than threads, and the host has none to give: they get theirs as soon as it does.
#[test]
fn requests_wait_for_a_thread_no_longer_than_needed() {
    if !fail::POSSIBLE {
        return does_not_apply("a static server takes no faults");
    }
    let mut s = Server::new("fail-t", "delta");
    s.crash();
    let bad = Failing::new(&s.dir.with_extension("lib"));
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| bad.command(c));
    // It accepts connections before it has started completely.
    assert_eq!(s.client().call("GET", "/healthz", b"").unwrap().0, 200);
    bad.set(Call::Thread, 1);
    std::thread::scope(|t| {
        for i in 0..20 {
            let mut c = s.client();
            t.spawn(move || exec(&mut c, &format!("x{i}"), "sleep 3000").unwrap());
        }
        std::thread::sleep(Duration::from_millis(400));
        assert!(bad.count(Call::Thread).1 > 0, "there were enough threads: this shows nothing");
        bad.set(Call::Thread, 0);
        let t0 = Instant::now();
        assert_eq!(s.client().call("GET", "/healthz", b"").unwrap().0, 200);
        assert!(t0.elapsed() < Duration::from_millis(1500), "{:?}", t0.elapsed());
    });
}
/// A build that got no thread has failed, and the next one may start.
#[test]
fn a_build_without_a_thread_is_over() {
    if !fail::POSSIBLE {
        return does_not_apply("a static server takes no faults");
    }
    let mut s = Server::new("fail-b", "delta");
    s.crash();
    let bad = Failing::new(&s.dir.with_extension("lib"));
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| bad.command(c));
    let mut c = s.client();
    assert_eq!(c.call("GET", "/healthz", b"").unwrap().0, 200);
    bad.set(Call::Thread, 1);
    for _ in 0..2 {
        let (st, b) = c.call("POST", "/v1/templates", b"{\"name\":\"t\",\"image\":\"none.invalid/x\"}").unwrap();
        assert!(st < 300, "{st} {}", String::from_utf8_lossy(&b));
        let t0 = Instant::now();
        loop {
            let (_, b) = c.call("GET", "/v1/templates/t", b"").unwrap();
            let j = J::parse(&b).unwrap();
            if j.get("template").get("status").str() == Some("failed") {
                assert!(j.to_string().contains("no thread"), "{j}");
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(5), "{j}");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Copies of a machine that holds most of the memory begin at once: what they share with it is there already. The first command of a new
/// session waits until there is as much memory as its template's last sessions needed, and for a copy that was its parent with all it holds:
/// each copy of a machine that had built a workspace waited for the others, though the host had the room (found by running
/// snowglob's tests in copies of a snowglob machine, scripts/dogfood.sh).
#[test]
fn copies_of_a_large_machine_begin_at_once() {
    // 100 MiB for all beyond what is always set aside; the machine holds 60 of it, and each copy would need as much again if it had to
    // have its own.
    let all = (snowglob_base_server::room::SPARE + (100 << 10)).to_string();
    let s = Server::new_with("copies-at-once", "off", |c| _ = c.env("FAKE_TENANT_KIB", &all));
    let mut c = s.client();
    assert_eq!(exec(&mut c, "big", "hold 61440; echo held").unwrap(), (0, "held\n".into()));
    let (st, j) = fork(&mut c, "big", r#"{"session_id":"big","count":2}"#);
    assert_eq!(st, 200, "{j}");
    // Each works for 3 s. Before, the second began when the first had ended: the first that waits goes in when nobody else works.
    let (tx, rx) = std::sync::mpsc::channel();
    for n in ["big-1", "big-2"] {
        let (tx, mut c) = (tx.clone(), s.client());
        std::thread::spawn(move || {
            let (st, b) = c.call("POST", &format!("/v1/sessions/{n}/exec"), br#"{"command":"work 3000; echo done"}"#).unwrap();
            tx.send((n, st, J::parse(&b).unwrap())).unwrap();
        });
    }
    for _ in 0..2 {
        let (n, st, j) = rx.recv_timeout(Duration::from_secs(30)).expect("a copy that took 30 s");
        let r = j.get("result");
        assert!(st == 200 && r.get("output").str() == Some("done\n"), "{n}: {st} {j}");
        let waited = r.get("summon_us").u64().unwrap();
        assert!(waited < 1_500_000, "{n} waited {} ms for memory that it shares with its parent", waited / 1000);
    }
}

/// The same with four copies of a machine that has rested a moment: what the copies share was counted after the parent had handed its pages
/// to them, so nothing of it was the parent's own any more, and three of the four waited for the one before (seen in the job dogfood).
#[test]
fn four_copies_of_a_machine_at_rest_begin_at_once() {
    let all = (snowglob_base_server::room::SPARE + (100 << 10)).to_string();
    let s = Server::new_with("four-copies", "off", |c| _ = c.env("FAKE_TENANT_KIB", &all));
    let mut c = s.client();
    assert_eq!(exec(&mut c, "big", "hold 61440; echo held").unwrap(), (0, "held\n".into()));
    // Long enough that its count is taken again.
    std::thread::sleep(Duration::from_millis(500));
    let (st, j) = fork(&mut c, "big", r#"{"session_id":"big","count":4}"#);
    assert_eq!(st, 200, "{j}");
    // Each works for 2 s: one after another, the last would wait 6 s, within the 10 s that the client waits for an answer.
    let (tx, rx) = std::sync::mpsc::channel();
    for n in ["big-1", "big-2", "big-3", "big-4"] {
        let (tx, mut c) = (tx.clone(), s.client());
        std::thread::spawn(move || {
            let (st, b) = c.call("POST", &format!("/v1/sessions/{n}/exec"), br#"{"command":"work 2000; echo done"}"#).unwrap();
            tx.send((n, st, J::parse(&b).unwrap())).unwrap();
        });
    }
    for _ in 0..4 {
        let (n, st, j) = rx.recv_timeout(Duration::from_secs(60)).expect("a copy that took 60 s");
        let r = j.get("result");
        assert!(st == 200 && r.get("output").str() == Some("done\n"), "{n}: {st} {j}");
        let waited = r.get("summon_us").u64().unwrap();
        assert!(waited < 1_500_000, "{n} waited {} ms for memory that it shares with its parent", waited / 1000);
    }
}

/// With timeouts explained (SNOWGLOB_DEBUG_TIMEOUTS), the explanation runs a copy of the machine, for which it needs a worker's slot.
/// Guests that never rest hold all of them; when their time is up together, each one's explanation waited for a slot that another
/// one held, for ever. The requests are answered, and the server goes on.
#[test]
fn timeouts_that_are_explained_together_end() {
    let s = Server::new_with("explained", "delta", |c| _ = c.env("SNOWGLOB_DEBUG_TIMEOUTS", "1"));
    let (tx, rx) = std::sync::mpsc::channel();
    for i in 0..2 {
        let (tx, port, key) = (tx.clone(), s.port, s.key.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(&format!("127.0.0.1:{port}"), &key).unwrap();
            let q = b"{\"command\":\"spin\",\"create_if_missing\":true,\"timeout_ms\":2000}";
            let r = c.call("POST", &format!("/v1/sessions/spin{i}/exec"), q).map(|r| String::from_utf8_lossy(&r.1).into_owned());
            let _ = tx.send(r);
        });
    }
    for _ in 0..2 {
        let r = rx.recv_timeout(Duration::from_secs(90)).expect("a request that timed out was never answered");
        assert!(r.as_ref().is_ok_and(|r| r.contains("\"exit_code\":124")), "{r:?}");
    }
    assert_eq!(exec(&mut s.client(), "after", "echo still").unwrap().1.trim(), "still");
}

/// What the server says at its start about confined processes counts the limit for threads too (issue 175, a review of #330):
/// each has a thread for its lane and one for its helper, here with one CPU for each session, and a quarter stays for the
/// server's own. Before, it said 16,384 under any `ulimit -u`, and machines that rest kept processes until no thread was left.
#[test]
fn the_start_says_how_many_confined_processes_the_limit_of_threads_allows() {
    use std::os::unix::process::CommandExt;
    const LIMIT: u64 = 20_000;
    let out = std::env::temp_dir().join(format!("snowglob-e2e-tasks-{}.out", std::process::id()));
    let s = Server::new_with("tasks", "delta", |c| {
        c.stdout(std::fs::File::create(&out).unwrap());
        // SAFETY: a plain system call between fork and exec.
        unsafe {
            c.pre_exec(|| {
                let r = libc::rlimit { rlim_cur: LIMIT, rlim_max: LIMIT };
                libc::setrlimit(libc::RLIMIT_NPROC, &r);
                Ok(())
            });
        }
    });
    let said = std::fs::read_to_string(&out).unwrap();
    drop(s);
    let _ = std::fs::remove_file(&out);
    let n: u64 = said
        .split("at most ")
        .nth(1)
        .and_then(|l| l.split_whitespace().next()?.parse().ok())
        .unwrap_or_else(|| panic!("no number of confined processes: {said}"));
    assert!(n <= LIMIT / 4 * 3 / 2, "at most {n} confined processes under ulimit -u {LIMIT}: {said}");
}
