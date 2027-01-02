//! The pool of threads that serve connections, in a process of its own: it sets the flag of a crowded server, which other tests of
//! the crate read.
use snowglob_base_edge::door::Client;
use snowglob_base_edge::http::Pool;
use snowglob_dome::foreign::{Foreign, Strict};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, Instant};

fn threads(name: &str) -> usize {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .flatten()
        .filter(|t| std::fs::read_to_string(t.path().join("comm")).is_ok_and(|c| c.trim() == name))
        .count()
}
fn start() -> Strict {
    snowglob_dome::sandbox::guest_thread()
}

/// The threads of a pool are at most as many as it serves at once, also when clients come and go all the time: a thread that has
/// just served one and is not yet waiting again is one, not a reason to start another.
#[test]
fn a_pool_has_no_more_threads_than_it_serves_at_once() {
    let max = 4;
    let p = Pool::new_named("pool-test", max, 1000, start, |c: Client, _| {
        c.s.say(b"x");
        None
    })
    .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap();
    let (t, mut served) = (Instant::now(), 0);
    while t.elapsed() < Duration::from_secs(3) {
        let all: Vec<_> = (0..16)
            .map(|_| {
                let mut c = TcpStream::connect(a).unwrap();
                p.enter(Foreign::accept(&l).unwrap());
                c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
                c
            })
            .collect();
        for mut c in all {
            c.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
            let mut b = [0; 200];
            served += (c.read(&mut b).unwrap_or(0) > 0) as usize;
        }
    }
    std::thread::sleep(Duration::from_millis(200));
    let n = threads("pool-test");
    assert!(n <= max, "{n} threads for {max} at once");
    assert!(served > 100, "{served} served");
}
