//! What a trip to a service of a sleeping machine costs the server: `servicetrips TRIPS ROUNDS GAP_US FAKESERVE...`.
//!
//! Each FAKESERVE is examples/fakeserve, built from one of the commits to compare. It runs without a log (`off`), and one
//! session's scripted guest echoes lines on a port (`serve`). One client sends a line and reads it back, TRIPS times; the
//! machine is asleep before each, so each trip wakes it from the thread that reads the connections. GAP_US passes between
//! trips: 0 for trips back to back, some hundreds for a server whose threads have gone to sleep meanwhile. Each round starts every
//! binary afresh, in an order that changes with each round. Every answer is checked. Prints p50 and p99 of a trip in µs for
//! each binary, over all rounds, and the CPU time of the server's threads: per trip, and per second while nobody sends (a second
//! that begins 100 ms after the last trip). Run it on a quiet machine, and say what else ran.
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use snowglob_base_server::auth::{Auth, Limits};
use snowglob_base_server::run::Client;
use snowglob_base_server::util::J;

/// Nanoseconds that all threads of `pid` have run, from /proc/PID/task/*/schedstat.
fn cpu_ns(pid: u32) -> u64 {
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).unwrap();
    let one = |t: std::fs::DirEntry| std::fs::read_to_string(t.path().join("schedstat")).ok()?.split(' ').next()?.parse::<u64>().ok();
    tasks.filter_map(|t| one(t.ok()?)).sum()
}

/// Each trip in ns; the server's CPU time in ns during the trips, and in the idle second after them.
fn trips(bin: &str, n: usize, gap: Duration, round: usize) -> (Vec<u64>, u64, u64) {
    let dir = std::env::temp_dir().join(format!("servicetrips-{}-{round}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let a = Auth::open(Some(&dir), "local", Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys: 1 }).unwrap();
    let key = a.add_with("trips", false, true, None).0;
    a.save().unwrap();
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let mut child =
        Command::new(bin).arg(&dir).arg(port.to_string()).arg("off").stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
    let addr = format!("127.0.0.1:{port}");
    let t = Instant::now();
    let mut c = loop {
        if let Ok(mut c) = Client::new(&addr, &key) {
            if c.call("GET", "/healthz", b"").is_ok_and(|r| r.0 == 200) {
                break c;
            }
        }
        assert!(t.elapsed() < Duration::from_secs(30), "{bin} did not start");
        std::thread::sleep(Duration::from_millis(10));
    };
    let (st, b) = c.call("POST", "/v1/sessions/s/exec", br#"{"command":"serve 7000","create_if_missing":true}"#).unwrap();
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    let (_, b) = c.call("GET", "/v1/sessions/s/services", b"").unwrap();
    let tap = J::parse(&b).unwrap().get("services").arr()[0].get("tap_port").u64().unwrap() as u16;
    let mut s = TcpStream::connect(("127.0.0.1", tap)).unwrap();
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut back = [0u8; 16];
    let mut ns = Vec::with_capacity(n);
    let mut cpu0 = 0;
    for i in 0..n + 100 {
        if i == 100 {
            cpu0 = cpu_ns(child.id());
        }
        std::thread::sleep(gap);
        let line = format!("{:015}\n", i);
        let at = Instant::now();
        s.write_all(line.as_bytes()).unwrap();
        s.read_exact(&mut back).unwrap();
        let took = at.elapsed().as_nanos() as u64;
        assert_eq!(&back, line.as_bytes(), "a wrong answer");
        // The first ones warm up.
        if i >= 100 {
            ns.push(took);
        }
    }
    let busy = cpu_ns(child.id()) - cpu0;
    std::thread::sleep(Duration::from_millis(100));
    let cpu1 = cpu_ns(child.id());
    std::thread::sleep(Duration::from_secs(1));
    let idle = cpu_ns(child.id()) - cpu1;
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    (ns, busy, idle)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (n, rounds, gap): (usize, usize, u64) = (a[1].parse().unwrap(), a[2].parse().unwrap(), a[3].parse().unwrap());
    let bins = &a[4..];
    let mut all: Vec<Vec<u64>> = vec![vec![]; bins.len()];
    let (mut busy, mut idle) = (vec![0u64; bins.len()], vec![0u64; bins.len()]);
    for r in 0..rounds {
        for k in 0..bins.len() {
            let i = (k + r) % bins.len();
            let (got, b, s) = trips(&bins[i], n, Duration::from_micros(gap), r);
            busy[i] += b;
            idle[i] += s;
            let mut one = got.clone();
            one.sort_unstable();
            eprintln!("round {r} {}: p50 {} µs", bins[i], one[one.len() / 2] / 1000);
            all[i].extend(got);
        }
    }
    for (i, (b, v)) in bins.iter().zip(&mut all).enumerate() {
        v.sort_unstable();
        let at = |q: f64| v[((v.len() - 1) as f64 * q) as usize] as f64 / 1000.0;
        let (per_trip, per_s) = (busy[i] as f64 / v.len() as f64 / 1000.0, idle[i] as f64 / rounds as f64 / 1e6);
        println!(
            "{b}: {} trips, p50 {:.1} µs, p99 {:.1} µs; server CPU {per_trip:.1} µs per trip, {per_s:.2} ms per idle second",
            v.len(),
            at(0.5),
            at(0.99)
        );
    }
}
