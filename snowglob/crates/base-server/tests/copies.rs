//! A machine and its copies share every page until one of them writes to it. When our kernel writes for a guest (`read` into its memory), it goes
//! by its own table of pages, not by the mappings of the process: this looks at that way. On 27 December 2026 a planted fault there (each page
//! that was read may be written to) went past all tests that copy machines; only `reads` noticed, which forks processes.
#![cfg(feature = "native")]
use snowglob_crystal::smp::Smp;
use snowglob_crystal::*;
use snowglob_flurry::host as native;
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering::Relaxed;

fn machine() -> Machine {
    let dir = std::env::temp_dir().join(format!("snowglob-copies-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (concat!(env!("CARGO_MANIFEST_DIR"), "/tests/copies/guest.c"), dir.join("g"));
    assert!(Command::new("gcc").args(["-O2", "-static", "-w", src, "-o"]).arg(&exe).status().unwrap().success());
    let mut fs = snowglob_fs::Fs::new();
    let i = fs.create(snowglob_fs::ROOT, b"g", 0o755, &snowglob_fs::Cred::root()).unwrap();
    fs.write_at(i, 0, &std::fs::read(&exe).unwrap()).unwrap();
    std::fs::remove_dir_all(dir).ok();
    let cfg = Config { hostname: "m".into(), mem_limit_frames: 16384, max_procs: 8, seed: [7; 32], wall_ns: 1_750_000_000_000_000_000 };
    let mut m = Machine::new(fs, cfg);
    let (stdin, stdout, stderr) = (Io::Null, Io::Pipe, Io::Pipe);
    m.spawn(Spawn {
        argv: vec![b"/g".to_vec()],
        env: vec![],
        cwd: b"/".to_vec(),
        uid: 0,
        gid: 0,
        groups: vec![],
        stdin,
        stdout,
        stderr,
        tty: false,
    })
    .unwrap();
    m
}
/// Let `s` run for three more rounds, so that it has looked at each page twice and written to it. What it says if it doesn't get there.
fn go(s: &Smp) -> Result<(), String> {
    let (mut out, mut end) = (vec![], false);
    let done = |out: &[u8]| String::from_utf8_lossy(out).matches("round\n").count() >= 3;
    s.drive_for(20_000_000_000, |_, e| {
        match e {
            Event::Output { data, .. } => out.extend_from_slice(data),
            Event::Exit { .. } => end = true,
            _ => {}
        }
        end || done(&out)
    });
    let said = String::from_utf8_lossy(&out);
    if said.contains("WRONG") || end || !done(&out) {
        Err(said.lines().last().unwrap_or("nothing in 20 s").to_string())
    } else {
        Ok(())
    }
}
#[test]
#[ignore = "one case, started by the tests below"]
fn one() {
    native::NCPU.store(2, Relaxed);
    native::start();
    let copy = |s: &Smp| {
        s.freeze();
        let c = Smp::new(s.with(|m, _| m.clone()), 2, None);
        s.thaw();
        c
    };
    let first = Smp::new(machine(), 2, None);
    first.start();
    let mut bad = go(&first).err().map(|e| format!("before any copy: {e}")).into_iter().collect::<Vec<_>>();
    for i in 0..10 {
        // `later` stays as it is while the other two write; then it goes on, and must find what was there when it was made.
        let (now, later) = (copy(&first), copy(&first));
        for (who, s) in [("the original", &first), ("a copy", &now), ("a copy that waited", &later), ("the original, again", &first)] {
            if !std::ptr::eq(s, &first) {
                s.start();
            }
            bad.extend(go(s).err().map(|e| format!("{who}, {i}: {e}")));
        }
        if !bad.is_empty() {
            break;
        }
    }
    println!("COPIES {}", if bad.is_empty() { "ok".into() } else { bad.join("; ") });
    // SAFETY: the guests are still at work, and nothing here is worth an orderly end.
    unsafe { libc::_exit(0) }
}
/// Linux copies the machine while a guest runs, beside its turn: that must end the machine, not give a copy that goes on changing.
#[test]
#[ignore = "one case, started by the test below"]
fn aside() {
    native::NCPU.store(2, Relaxed);
    native::start();
    let s = Smp::new(machine(), 2, None);
    s.start();
    println!("COPIES {:?}", go(&s));
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}
fn run(env: &[(&str, &str)]) -> String {
    let (l, said) = run_one("one", env);
    assert!(!l.is_empty(), "no result: {said}");
    l
}
/// Its result, empty if it didn't come that far, and what it complained of.
fn run_one(what: &str, env: &[(&str, &str)]) -> (String, String) {
    let mut c = Command::new(std::env::current_exe().unwrap());
    c.args(["--exact", what, "--ignored", "--nocapture"]).envs(env.iter().copied()).stdin(Stdio::null());
    let out = c.output().unwrap();
    let all = String::from_utf8_lossy(&out.stdout).into_owned();
    let l = all.lines().find_map(|l| l.find("COPIES").map(|i| l[i..].to_string()));
    let l = l.unwrap_or_default();
    println!("{l}");
    (l, String::from_utf8_lossy(&out.stderr).into_owned())
}
#[test]
fn what_a_call_writes_in_one_machine_no_copy_sees() {
    assert_eq!(run(&[]), "COPIES ok");
}
/// The control: our kernel takes each page that it has read for one that it may write to.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_kernel_that_writes_to_shared_pages_is_noticed() {
    let l = run(&[("PK_ALLWRITE", "1")]);
    assert!(l.contains("WRONG in round"), "the control found nothing: {l}");
    assert!(!l.contains("before any copy"), "not the copies' fault: {l}");
}
/// A review, 27 December 2026: the rule against copies held in the turn of Linux only, not in what else the engine asks it.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_copy_beside_a_turn_ends_the_machine() {
    let (l, said) = run_one("aside", &[("PK_COPYASIDE", "1")]);
    assert_eq!(l, "", "the machine went on: {said}");
    assert!(said.contains("a copy of a machine that may be running"), "{said}");
    assert_eq!(run_one("aside", &[]).0, "COPIES Ok(())", "without the fault");
}
/// As the server runs a machine: slices of `Cpus::run` on one thread, and between them a copy, which the server makes at rest.
#[test]
#[ignore = "one case, started by the test below"]
fn slices() {
    native::NCPU.store(2, Relaxed);
    native::start();
    let (mut cpus, mut m) = (Cpus::new(|| ()), machine());
    let (stop, mut out, t0) = (std::sync::atomic::AtomicBool::new(false), vec![], std::time::Instant::now());
    let mut copies = 0;
    while String::from_utf8_lossy(&out).matches("round\n").count() < 3 && t0.elapsed().as_secs() < 20 {
        cpus.run(&mut m, 5_000_000, &stop);
        for e in m.events() {
            if let Event::Output { data, .. } = e {
                out.extend_from_slice(&data);
            }
        }
        // SAFETY: `run` has returned, and it returns only with every CPU out of the machine.
        drop(unsafe { snowglob_flake::at_rest(|| m.clone()) });
        copies += 1;
    }
    let said = String::from_utf8_lossy(&out);
    let ok = !said.contains("WRONG") && said.matches("round\n").count() >= 3;
    println!(
        "COPIES {}",
        if ok { format!("ok after {copies} slices") } else { said.lines().last().unwrap_or("nothing in 20 s").to_string() }
    );
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}
/// A thread has said that the machine rests, as a thread of the server does before it copies one, and copies it while it is inside a run,
/// where a CPU may enter its guest at any moment. `may_copy` believes the thread, as it knows only what the thread said; no CPU is in guest
/// code just then, so the machine's own list of them says nothing either. The machine knows that it is inside a run, and that must end it.
/// The plant (`PK_COPYRUN`, in the kernel's `news`) copies on the thread that drives the run, after it has said what a thread of the server
/// says: our kernel starts no threads (scripts/surface.py), and no check looks at which thread it is.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_copy_by_a_thread_that_takes_a_running_machine_for_one_at_rest_ends_it() {
    let (l, said) = run_one("slices", &[("PK_COPYRUN", "1")]);
    assert_eq!(l, "", "the machine went on: {said}");
    assert!(said.contains("a copy of a machine while it runs"), "{said}");
    assert!(run_one("slices", &[]).0.starts_with("COPIES ok after "), "without the fault");
}
#[test]
fn copies_between_the_slices_of_a_run_are_at_rest() {
    let l = run_one("slices", &[]).0;
    assert!(l.starts_with("COPIES ok after "), "{l}");
}
/// Processor time of the processes that we and ours have started, in ticks of 10 ms: the guests' own, which our kernel need not hear of.
fn guests() -> u64 {
    let all: Vec<(u32, u32, u64)> = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|e| {
            let pid = e.ok()?.file_name().to_str()?.parse().ok()?;
            let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
            let f: Vec<_> = stat.rsplit(')').next()?.split_whitespace().collect();
            Some((pid, f[1].parse().ok()?, f[11].parse::<u64>().ok()? + f[12].parse::<u64>().ok()?))
        })
        .collect();
    let (mut ours, mut n) = (vec![std::process::id()], 0);
    while n < ours.len() {
        let of = ours[n];
        ours.extend(all.iter().filter(|p| p.1 == of).map(|p| p.0));
        n += 1;
    }
    all.iter().filter(|p| ours[1..].contains(&p.0)).map(|p| p.2).sum()
}
/// While the host works on a machine at rest, no CPU enters a guest, however much two want to: `with` allows a copy because of that.
#[test]
#[ignore = "one case, started by the test below"]
fn still() {
    native::NCPU.store(2, Relaxed);
    native::start();
    let s = Smp::new(machine(), 2, None);
    s.start();
    go(&s).unwrap();
    // As long as they need for 20 ticks while they may, which a busy host decides; then as long again while they may not.
    let (a, t0) = (guests(), std::time::Instant::now());
    let short = std::time::Duration::from_millis(20);
    while guests() < a + 20 && t0.elapsed().as_secs() < 60 {
        std::thread::sleep(short);
    }
    let (b, long) = (guests(), t0.elapsed());
    let pause = || std::thread::sleep(long);
    s.freeze();
    // `thaw` rings for the CPUs, and they come while we are in there.
    let (c, d) = std::thread::scope(|t| {
        let (ready, go) = std::sync::mpsc::channel();
        let s = &s;
        t.spawn(move || {
            go.recv().unwrap();
            s.thaw();
        });
        s.with(|m, _| {
            ready.send(()).unwrap();
            let c = guests();
            pause();
            let d = guests();
            drop(m.clone());
            (c, d)
        })
    });
    let on = go(&s);
    println!("COPIES {} ticks while they may, {} meanwhile, then {on:?}", b - a, d - c);
    // SAFETY: as above.
    unsafe { libc::_exit(0) }
}
#[test]
fn nobody_runs_while_the_host_copies() {
    let l = run_one("still", &[]).0;
    let n: Vec<u64> = l.split_whitespace().filter_map(|w| w.parse().ok()).collect();
    assert!(n[0] >= 20 && n[1] <= 1 && l.ends_with("Ok(())"), "{l}");
}

/// The case for `copies_read_back_share_pages_and_keep_their_writes` and its control: a machine that has worked is
/// stored as a checkpoint is stored, then read back twice, and the two reads share their pages by content, as two
/// copies read back at a start do (issue #176). Both decoded machines then run the guest, which writes its pages
/// and checks them every round: a write in one must not change the other.
#[test]
#[ignore = "one case, started by the tests below"]
fn readback() {
    native::NCPU.store(2, Relaxed);
    native::start();
    let dir = std::env::temp_dir().join(format!("snowglob-copies-readback-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let first = Smp::new(machine(), 2, None);
    first.start();
    // Let it work, so that its pages hold what the guest wrote.
    if let Err(e) = go(&first) {
        println!("COPIES before any read-back: {e}");
        // SAFETY: the guest is still at work, and nothing here is worth an orderly end.
        unsafe { libc::_exit(0) }
    }
    first.freeze();
    // Store the machine as a checkpoint is stored, and read it back twice, as two copies are read at a start.
    let path = dir.join("ckpt");
    let seen = snowglob_base_server::room::Seen::default();
    first.with(|m, _| {
        let mut pager = snowglob_storage::image::Pager::default();
        let recs: Vec<Vec<u8>> = pager.encode(true, |o, s| m.encode(None, o, s)).collect();
        snowglob_storage::image::ImageFile::create(&path).unwrap().append(recs).unwrap();
    });
    let read = || {
        let (_, meta, mut pages) = snowglob_storage::image::ImageFile::read_cold(&path, |_| 0).unwrap();
        snowglob_base_server::room::share_pages(&mut pages, &seen, 0);
        (meta, pages)
    };
    let (m1, mut p1) = read();
    let (m2, mut p2) = read();
    let shared = !p1.0.is_empty() && p1.0.iter().all(|(id, f)| p2.0[id].index() == f.index());
    let (a, b) =
        (Smp::new(Machine::decode(None, &m1, &mut p1).unwrap(), 2, None), Smp::new(Machine::decode(None, &m2, &mut p2).unwrap(), 2, None));
    a.start();
    b.start();
    let mut bad = vec![];
    if !shared {
        bad.push("the two reads share no page".to_string());
    }
    for (who, s) in [("the first read", &a), ("the second read", &b), ("the first read again", &a)] {
        bad.extend(go(s).err().map(|e| format!("{who}: {e}")));
    }
    println!("COPIES {}", if bad.is_empty() { "ok".into() } else { bad.join("; ") });
    // SAFETY: the guests are still at work, and nothing here is worth an orderly end.
    unsafe { libc::_exit(0) }
}

/// Copies that come back from the disk share their pages by content, as a restart makes them, and a write in one
/// must not change another: the frames are one, and the engine's copy-on-write keeps them apart (issue #176).
#[test]
fn copies_read_back_share_pages_and_keep_their_writes() {
    assert_eq!(run_one("readback", &[]).0, "COPIES ok");
}

/// The control: PK_ALLWRITE=1 lets a guest write a page that another machine shares in place, without the
/// copy-on-write, and the other machine's guest notices the other's words.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_write_to_a_page_shared_by_a_read_back_is_noticed() {
    let (l, said) = run_one("readback", &[("PK_ALLWRITE", "1")]);
    assert!(l.contains("WRONG in round"), "the control found nothing: {l} {said}");
    assert_eq!(run_one("readback", &[]).0, "COPIES ok", "without the fault");
}
