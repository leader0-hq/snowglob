//! Each call to the disk fails once, at every place of a commit, a checkpoint, a start and a stop, and then the power fails: at once, and after
//! the server was killed, started again and went on. That order matters: a start reads the page cache, which may hold what never got
//! to the disk, and nobody may build on that.
//!
//! In the suite a part of the places, others in each run. All: `SNOWGLOB_DISK_EACH=1`, every third: 3; one again: `SNOWGLOB_DISK_CASE="Io 17 1"`,
//! or "Io 17 1 first" for the very first start of an empty directory.
use super::model::{copy, Call, Disk, Fault, Lost};
use super::*;
use std::collections::BTreeMap;
use std::path::Path;

/// Of one session: what it was asked to append and whether that was acknowledged or shown, and whether it must, may or must not exist.
#[derive(Clone, Default, Debug)]
struct Said {
    told: Vec<(u32, bool)>,
    made: bool,
    /// Deletion was asked for, and acknowledged.
    gone: (bool, bool),
}
type All = BTreeMap<String, Said>;

pub(super) fn call(addr: (&str, &str), method: &str, path: &str, body: &str) -> Option<(u16, J)> {
    let (st, b) = Client::new(addr.0, addr.1).and_then(|mut c| c.call(method, &format!("/v1/sessions{path}"), body.as_bytes())).ok()?;
    Some((st, J::parse(&b).ok()?))
}
fn one(addr: (&str, &str), s: &str, said: &mut Said, k: u32) {
    let r = Client::new(addr.0, addr.1).and_then(|mut c| exec(&mut c, s, &format!("append /work/f {k},")));
    let ok = r.is_ok_and(|r| r.0 == 0);
    said.made |= ok;
    said.told.push((k, ok));
}
/// So many variables has the machine `a` and its forks: with 120 KB its description is long, and stored in parts (`parts.rs`).
const VARIABLES: u64 = 60;
pub(super) fn make_long(addr: (&str, &str)) {
    let mut n = 1u64;
    let mut text = || {
        let mut l = String::new();
        while l.len() < 2000 {
            n = n.wrapping_mul(0xd134_2543_de82_ef95).wrapping_add(1);
            l += &format!("{:x}", n >> 16);
        }
        l
    };
    let env: Vec<String> = (0..VARIABLES).map(|i| format!("\"V{i}\":\"{}\"", text())).collect();
    let r = call(addr, "POST", "", &format!("{{\"session_id\":\"a\",\"env\":{{{}}}}}", env.join(",")));
    assert!(r.as_ref().is_some_and(|r| r.0 == 200), "{r:?}");
}
/// Commits one at a time and several at once, a checkpoint, a fork, a deletion.
fn work(addr: (&str, &str), all: &mut All, round: u32) {
    let k = round * 100;
    let (a, b, f, d) = ("a".to_string(), "b".to_string(), format!("f{round}"), format!("d{round}"));
    for i in 0..3 {
        one(addr, &a, all.entry(a.clone()).or_default(), k + i);
        one(addr, &b, all.entry(b.clone()).or_default(), k + i);
    }
    call(addr, "POST", "/a/park", "");
    one(addr, &d, all.entry(d.clone()).or_default(), k);
    one(addr, &a, all.entry(a.clone()).or_default(), k + 3);
    // What the fork has is what the original had been asked to do by then.
    let mut fork = all[&a].clone();
    let r = call(addr, "POST", "/a/fork", &format!("{{\"session_id\":\"{f}\"}}"));
    fork.made = r.as_ref().is_some_and(|r| r.0 < 300);
    if std::env::var("SNOWGLOB_DISK_CASE").is_ok() {
        println!("the fork {f}: {r:?}");
    }
    let refused = r.is_some_and(|r| r.0 >= 300);
    fork.told.iter_mut().for_each(|t| t.1 &= fork.made);
    all.insert(f.clone(), fork);
    // If it was refused, a command would make a new machine of that name, which has nothing of the original.
    if !refused {
        one(addr, &f, all.get_mut(&f).unwrap(), k + 4);
    }
    let gone = call(addr, "DELETE", &format!("/{d}"), "").is_some_and(|r| r.0 < 300);
    all.get_mut(&d).unwrap().gone = (true, gone);
    let mut both: Vec<_> = all.iter_mut().filter(|s| *s.0 == a || *s.0 == b).collect();
    std::thread::scope(|t| {
        for (s, said) in &mut both {
            t.spawn(|| (5..9).for_each(|i| one(addr, s, said, k + i)));
        }
    });
    call(addr, "POST", "/b/park", "");
    one(addr, &b, all.get_mut(&b).unwrap(), k + 9);
    // What was shown is as good as acknowledged.
    for s in [a, b] {
        if let Some((200, j)) = call(addr, "POST", &format!("/{s}/exec"), "{\"command\":\"cat /work/f\"}") {
            let seen = j.get("result").get("output").str().unwrap_or("").to_string();
            let seen: Vec<u32> = seen.split_terminator(',').filter_map(|n| n.parse().ok()).collect();
            all.get_mut(&s).unwrap().told.iter_mut().for_each(|t| t.1 |= seen.contains(&t.0));
        }
    }
}
/// What `wrong` says where it can't tell, as the disk of this machine is nearly full: neither right nor wrong.
const NOT_JUDGED: &str = "not judged: ";
/// What a look found.
#[derive(Debug, PartialEq)]
enum Found {
    Wrong(String),
    NotJudged(String),
}
/// Decided on what `wrong` said, and `text` is what is reported: it holds the server's log too.
fn found(w: &str, text: String) -> Found {
    // `wrong` begins so only when nothing but that was found; a wrong goes first, with the marker taken off what comes behind it.
    if w.starts_with(NOT_JUDGED) {
        Found::NotJudged(text)
    } else {
        Found::Wrong(text)
    }
}
/// Every session is looked at: one that can't be judged doesn't hide what is wrong with the next. That one can't be is said only if nothing is.
fn wrong(addr: (&str, &str), all: &All) -> Option<String> {
    let mut not_judged = None;
    match judge(addr, all, &mut not_judged) {
        Some(w) => Some(not_judged.map_or(w.clone(), |n| format!("{w}; before it {}", n.trim_start_matches(NOT_JUDGED)))),
        None => not_judged,
    }
}
fn judge(addr: (&str, &str), all: &All, not_judged: &mut Option<String>) -> Option<String> {
    for (s, said) in all {
        let there = match call(addr, "GET", &format!("/{s}"), "") {
            Some((200, _)) => {
                if (s == "a" || s.starts_with('f')) && all["a"].told[0].0 == 0 {
                    let r = call(addr, "GET", &format!("/{s}/status"), "");
                    let has = r.as_ref().and_then(|r| [&r.1, r.1.get("status")].iter().find_map(|j| j.get("env_vars").u64()));
                    if has.is_none_or(|n| n < VARIABLES) {
                        return Some(format!("{s}: has {has:?} variables: {r:?}"));
                    }
                }
                true
            }
            Some((404, _)) => false,
            r => return Some(format!("{s}: {r:?}")),
        };
        if there && said.gone.1 {
            return Some(format!("{s}: was deleted, and is back"));
        }
        if !there {
            if said.made && !said.gone.0 {
                return Some(format!("{s}: was acknowledged, and is gone"));
            }
            continue;
        }
        // Its creation may be stored without the first command, if neither was acknowledged.
        let got = match call(addr, "POST", &format!("/{s}/exec"), "{\"command\":\"cat /work/f\"}") {
            Some((200, j)) => {
                let r = j.get("result");
                if r.get("exit_code").u64() == Some(0) {
                    r.get("output").str().unwrap_or("").to_string()
                } else {
                    String::new()
                }
            }
            // A disk that is nearly full takes no command, which might store something; a file can still be read.
            Some((507, _)) => {
                match Client::new(addr.0, addr.1).and_then(|mut c| c.call("GET", &format!("/v1/sessions/{s}/files?path=f"), b"")) {
                    Ok((200, b)) => String::from_utf8_lossy(&b).into_owned(),
                    Ok((404, _)) => String::new(),
                    r => {
                        not_judged.get_or_insert(format!(
                            "{NOT_JUDGED}{s}: commands are refused, and the file can't be read: {:?}",
                            r.map(|(c, b)| (c, String::from_utf8_lossy(&b).into_owned()))
                        ));
                        continue;
                    }
                }
            }
            _ => return Some(format!("{s}: does not answer")),
        };
        let Ok(got) = got.split_terminator(',').map(str::parse).collect::<Result<Vec<u32>, _>>() else {
            return Some(format!("{s}: has {got:?}"));
        };
        if !got.windows(2).all(|w| w[0] < w[1]) || got.iter().any(|g| !said.told.iter().any(|t| t.0 == *g)) {
            return Some(format!("{s}: has {got:?}, was asked for {:?}", said.told));
        }
        let lost: Vec<u32> = said.told.iter().filter(|t| t.1 && !got.contains(&t.0)).map(|t| t.0).collect();
        if !lost.is_empty() {
            return Some(format!("{s}: lost {lost:?} of what was acknowledged, has {got:?}"));
        }
    }
    None
}

pub(super) struct Running(Child);
impl Running {
    fn stop(&self) -> bool {
        let of = |id: u32| format!("/proc/{id}/stat");
        let ended = || std::fs::read_to_string(of(self.0.id())).map_or(true, |s| s.rsplit(") ").next().unwrap().starts_with('Z'));
        let _ = Command::new("kill").arg(self.0.id().to_string()).status();
        let t0 = Instant::now();
        while !ended() && t0.elapsed() < Duration::from_secs(40) {
            std::thread::sleep(Duration::from_millis(2));
        }
        ended()
    }
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
/// `None`: it refused to start, or did not answer in time.
pub(super) fn start(dir: &Path, port: u16, mode: &str, disk: Option<&Disk>) -> Option<Running> {
    let log = File::options().create(true).append(true).open(dir.with_extension("log")).unwrap();
    let mut c = Command::new(Server::binary());
    // As in Server::start_with: a scripted machine that keeps the pages that didn't change.
    let (mode, early) = mode.strip_prefix("early-").map_or((mode, false), |m| (m, true));
    let (mode, kept) = mode.strip_prefix("kept-").map_or((mode, false), |m| (m, true));
    if early {
        c.env("SNOWGLOB_PLANT_FORGET_LAST", "1");
    }
    c.arg(dir).arg(port.to_string()).arg(mode).stdout(Stdio::null()).stderr(log);
    if kept {
        c.env("SNOWGLOB_FAKE_KEEPS", "1").env("SNOWGLOB_FAKE_CKPT_WORK", "10");
    }
    if let Some(d) = disk {
        d.command(&mut c);
    }
    let mut r = Running(c.spawn().unwrap());
    let t0 = Instant::now();
    while t0.elapsed() < Duration::from_secs(30) {
        let ask = || -> std::io::Result<usize> {
            let mut c = TcpStream::connect(("127.0.0.1", port))?;
            c.set_read_timeout(Some(Duration::from_secs(5)))?;
            c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")?;
            c.read(&mut [0; 16])
        };
        if ask().is_ok_and(|n| n > 0) {
            return Some(r);
        }
        if r.0.try_wait().unwrap().is_some() {
            return None;
        }
        std::thread::sleep(Duration::from_millis(3));
    }
    None
}
use std::fs::File;

/// Not `with_extension`: that would take away what tells two of them apart.
pub(super) fn beside(p: &Path, id: &str) -> PathBuf {
    p.with_file_name(format!("{}-{id}", p.file_name().unwrap().to_str().unwrap()))
}
struct Case<'a> {
    base: &'a Path,
    lib: &'a Path,
    key: &'a str,
    mode: &'a str,
    before: &'a All,
    /// A file that fills the disk of `base` before each look after a power loss, but not while the work goes on.
    full: Option<&'a Path>,
}
#[derive(Default)]
struct Seen {
    /// Calls that could have failed, and that did.
    calls: (u64, u64),
    wrong: Vec<String>,
    refused: bool,
    /// Killed in the middle of a note: nothing is known.
    void: bool,
    /// Looks after a loss of power that could not tell, with why.
    not_judged: Vec<String>,
}
impl Case<'_> {
    /// `count` calls from number `first` on fail in the way of `how`.
    fn run(&self, id: &str, how: Fault, first: u64, count: u64) -> Seen {
        let dir = beside(self.base, id);
        copy(self.base, &dir);
        let after = beside(self.base, &format!("{id}-after"));
        let disk = Disk::new(self.lib, &dir, self.base);
        let mut said = self.before.clone();
        let mut seen = Seen::default();
        disk.fault(Some(how), first, count);
        // Which read it was, if one was outdated.
        let hit = || log_of(&dir).lines().filter(|l| l.starts_with("disk.c: ")).map(|l| format!("{l}\n")).collect::<String>();
        let look = |said: &All, l: Lost, when: &str| -> Option<Found> {
            disk.model()?.after(l, &after);
            let port = free_port();
            let _ = std::fs::remove_file(after.with_extension("log"));
            let _full = self.full.map(Filler::new);
            let w = match start(&after, port, self.mode, None) {
                None => Some("the server does not start".into()),
                Some(_s) => wrong((&format!("127.0.0.1:{port}"), self.key), said),
            };
            w.map(|w| {
                let text =
                    format!("{how:?} {first} {count}: power lost {when}, {l:?} of what was not flushed: {w}\n{}{}", hit(), log_of(&after));
                found(&w, text)
            })
        };
        // The fault may fall into the first start, the work or the second start.
        for round in 1..4 {
            let port = free_port();
            let mut s = start(&dir, port, self.mode, Some(&disk));
            if s.is_none() {
                // It may refuse a disk that fails, but not for ever.
                seen.refused = true;
                disk.fault(None, 0, 0);
                s = start(&dir, port, self.mode, Some(&disk));
            }
            let Some(s) = s else {
                seen.wrong
                    .push(format!("{how:?} {first} {count}: no start number {round}, with a disk that is well again\n{}", log_of(&dir)));
                break;
            };
            let (addr, end) = (format!("127.0.0.1:{port}"), AtomicBool::new(false));
            std::thread::scope(|t| {
                t.spawn(|| {
                    work((&addr, self.key), &mut said, round);
                    end.store(true, SeqCst);
                });
                // If the disk fails for good, the work would wait.
                let t0 = Instant::now();
                while !end.load(SeqCst) && (disk.counted().1 < 100 || t0.elapsed() < Duration::from_millis(1500)) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                // The second round ends in order: a stop writes too.
                if round == 2 && !s.stop() {
                    seen.wrong.push(format!("{how:?} {first} {count}: it does not stop\n{}", log_of(&dir)));
                }
                drop(s);
            });
            if !disk.killed() {
                seen.void = true;
                break;
            }
            if !seen.refused {
                seen.calls = disk.counted();
            }
            // Old data in every read of a whole start is a disk as it was before: nobody can tell that from one that was never written.
            if count > 100 && (disk.counted().1 > 0 || how == Fault::Stale) {
                disk.fault(None, 0, 0);
            }
            for l in [Lost::All, Lost::Contents, Lost::Some(first * 7 + round as u64)] {
                match look(&said, l, &format!("in round {round}")) {
                    Some(Found::NotJudged(w)) => seen.not_judged.push(w),
                    Some(Found::Wrong(w)) => seen.wrong.push(w),
                    None => {}
                }
            }
            if let Some(d) = disk.model().and_then(|m| m.differs(&dir, &after)) {
                panic!("the notes are wrong: {how:?} {first} {count}: {d}");
            }
        }
        if log_of(&dir).contains("panicked") {
            seen.wrong.push(format!("{how:?} {first} {count}: a panic\n{}", log_of(&dir)));
        }
        for d in [&dir, &after] {
            let _ = std::fs::remove_dir_all(d);
            let _ = std::fs::remove_file(d.with_extension("log"));
        }
        seen
    }
}

fn each(name: &str, mode: &'static str) {
    let mode = really(mode);
    let mut s = Server::new(name, mode);
    let mut before = All::new();
    make_long((&format!("127.0.0.1:{}", s.port), &s.key));
    work((&format!("127.0.0.1:{}", s.port), &s.key), &mut before, 0);
    s.crash();
    let lib = Disk::library(&s.dir);
    let c = Case { base: &s.dir, lib: &lib, key: &s.key, mode, before: &before, full: None };
    // The very first start, which makes everything. How the tree is made has its own test: `power.rs`.
    let first = beside(&s.dir, "first");
    std::fs::create_dir_all(&first).unwrap();
    std::fs::copy(s.dir.join("keys.json"), first.join("keys.json")).unwrap();
    let none = All::new();
    let fresh = Case { base: &first, lib: &lib, key: &s.key, mode, before: &none, full: None };
    if let Ok(l) = std::env::var("SNOWGLOB_DISK_CASE") {
        let l: Vec<&str> = l.split(' ').collect();
        let how = [Fault::Io, Fault::NoSpace, Fault::Short, Fault::Torn, Fault::Stale, Fault::ReadFails]
            .into_iter()
            .find(|h| format!("{h:?}") == l[0])
            .unwrap();
        let c = if l.get(3) == Some(&"first") { &fresh } else { &c };
        let r = c.run("one", how, l[1].parse().unwrap(), l[2].parse().unwrap());
        println!("{:?}, refused: {}\n{}", r.calls, r.refused, r.wrong.join("\n"));
        assert!(r.wrong.is_empty());
        return nearly_full(&r.not_judged);
    }
    // So many calls there are if none fails.
    let (every, mut todo) = (std::env::var("SNOWGLOB_DISK_EACH").ok(), vec![]);
    let faults = [Fault::Io, Fault::NoSpace, Fault::Short, Fault::Torn, Fault::Stale, Fault::ReadFails];
    let faults =
        faults.map(|f| (&c, f)).into_iter().chain([(&fresh, Fault::Io), (&fresh, Fault::NoSpace)].into_iter().filter(|_| mode != "tree"));
    for (c, how) in faults {
        let r = c.run("count", how, 0, 0);
        assert!(r.wrong.is_empty(), "nothing failed, and yet: {}", r.wrong.join("\n"));
        let step = every.as_ref().map_or(r.calls.0 / 3 + 1, |n| n.parse().unwrap());
        let from = 1 + std::process::id() as u64 % step;
        for count in if every.is_some() { vec![1, 3, 1 << 40] } else { vec![1, 1 << 40] } {
            todo.extend((from..=r.calls.0).step_by(step as usize).map(|n| (c, how, n, count)));
        }
        println!("{mode}: {how:?}: {} places", r.calls.0);
    }
    let (n, next, bad, failed, refused) =
        (todo.len(), Mutex::new(todo.into_iter()), Mutex::new(vec![]), AtomicU32::new(0), AtomicU32::new(0));
    let (void, not_judged) = (AtomicU32::new(0), Mutex::new(vec![]));
    std::thread::scope(|t| {
        for id in 0..4 {
            let (next, bad, failed, refused, void, not_judged) = (&next, &bad, &failed, &refused, &void, &not_judged);
            t.spawn(move || loop {
                let Some((c, how, first, count)) = ({ next.lock().unwrap().next() }) else { return };
                let mut r = c.run(&format!("t{id}"), how, first, count);
                // Again if the kill fell into a note. What was wrong until then stays wrong.
                for _ in 0..4 {
                    if r.void {
                        let wrong = r.wrong;
                        r = c.run(&format!("t{id}"), how, first, count);
                        r.wrong.extend(wrong);
                    }
                }
                failed.fetch_add((r.calls.1 > 0 || r.refused) as u32, SeqCst);
                refused.fetch_add(r.refused as u32, SeqCst);
                void.fetch_add(r.void as u32, SeqCst);
                r.wrong.iter().for_each(|w| println!("{w}"));
                bad.lock().unwrap().extend(r.wrong);
                not_judged.lock().unwrap().extend(r.not_judged);
            });
        }
    });
    let bad = bad.into_inner().unwrap();
    println!(
        "{mode}: {n} runs, a call failed in {}, a start was refused in {}, {} given up, wrong {}",
        failed.load(SeqCst),
        refused.load(SeqCst),
        void.load(SeqCst),
        bad.len()
    );
    let _ = std::fs::remove_file(&lib);
    let _ = std::fs::remove_dir_all(&first);
    assert!(bad.is_empty(), "{} are wrong:\n{}", bad.len(), bad.join("\n"));
    nearly_full(&not_judged.into_inner().unwrap());
    // Nothing is wrong then, but nothing is shown either.
    assert!(failed.load(SeqCst) as usize > n / 4, "invalid, not wrong: hardly anything failed");
    assert!((void.load(SeqCst) as usize) < n / 10, "invalid, not wrong: too many runs say nothing");
}
#[test]
fn each_call_to_the_disk_fails_delta() {
    each("each-d", "delta");
}
/// With a machine that hands over only the pages that changed: a checkpoint then has pages under numbers that the log doesn't know.
#[test]
fn each_call_to_the_disk_fails_delta_pages_kept() {
    each("each-k", "kept-delta");
}
#[test]
fn each_call_to_the_disk_fails_tree() {
    each("each-w", "tree");
}

/// Looks that could not tell are not passed: they are said aloud, and `check.sh full` fails on them.
/// What the server's log says decides nothing: a guest can put any words there, those that mark a session that can't be read too.
/// A wrong among them would be filed as not judged, and pass with a skip. A review on #130.
#[test]
fn a_wrong_is_wrong_whatever_the_log_says() {
    let log = format!("snowglob: a guest wrote {NOT_JUDGED}x\n");
    let w = "a: Some((200, \"1\")), it should be 2";
    assert_eq!(found(w, format!("{w}\n{log}")), Found::Wrong(format!("{w}\n{log}")));
    let n = format!("{NOT_JUDGED}a: commands are refused");
    assert_eq!(found(&n, n.clone()), Found::NotJudged(n));
}
fn nearly_full(not_judged: &[String]) {
    if let Some(one) = not_judged.first() {
        let one = one.lines().take(3).collect::<Vec<_>>().join(" / ");
        not_run(&format!(
            "{} looks after a loss of power could not tell, as the disk of this machine is nearly full; the first: {one}",
            not_judged.len()
        ));
    }
}
/// All of a file system but a few MiB, while it lives: the disk of a machine that is nearly full.
struct Filler(PathBuf);
impl Filler {
    fn new(near: &Path) -> Filler {
        let mut f = File::create(near).unwrap();
        while f.write_all(&[1; 1 << 16]).is_ok() {}
        f.set_len(f.metadata().unwrap().len().saturating_sub(4 << 20)).unwrap();
        Filler(near.to_path_buf())
    }
}
impl Drop for Filler {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}
/// The control of the check after a loss of power, where the disk is nearly full and the server refuses new work: what was acknowledged and
/// then lost must still be found. The loss is planted where the store can't see it (SNOWGLOB_PLANT_FORGET_LAST: a start forgets the newest image of every session). On 28 December 2026 every
/// such case said only "does not answer", for commands are refused there: a loss could hide behind it.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn a_loss_on_a_nearly_full_disk_is_found() {
    let mut s = Server::new("each-full", "delta");
    let mut before = All::new();
    make_long((&format!("127.0.0.1:{}", s.port), &s.key));
    work((&format!("127.0.0.1:{}", s.port), &s.key), &mut before, 0);
    // A session that can't be judged there, before the others: its file is larger than a read gives. The loss behind it must still be found.
    let big = format!("append /work/f {}", "x".repeat(70_000));
    for _ in 0..16 {
        assert_eq!(exec(&mut s.client(), "0", &big).unwrap().0, 0);
    }
    before.insert("0".into(), Said { made: true, ..Default::default() });
    s.crash();
    // The cases are made beside the base, so a disk of their own holds them all.
    let disk = s.dir.with_extension("small");
    let _ = std::fs::remove_dir_all(&disk);
    std::fs::create_dir_all(&disk).unwrap();
    let opts = ["-t", "tmpfs", "-o", "size=160m,mode=700", "tmpfs"];
    if !Command::new("mount").args(opts).arg(&disk).status().is_ok_and(|s| s.success()) {
        return not_run("no right to mount a file system that can be full");
    }
    let _off = super::Off(disk.clone());
    let base = disk.join("base");
    copy(&s.dir, &base);
    let lib = Disk::library(&base);
    let filler = disk.join("filler");
    let c = Case { base: &base, lib: &lib, key: &s.key, mode: "early-delta", before: &before, full: Some(&filler) };
    // A run that ended before its first look says nothing, and is done again.
    let r = (0..TRIES).map(|_| c.run("one", Fault::Io, 0, 0)).find(|r| !(r.void && r.wrong.is_empty() && r.not_judged.is_empty()));
    let r = r.unwrap_or_else(|| panic!("{VOID}, {TRIES} times"));
    let all = r.wrong.join("\n");
    println!("{all}\nnot judged:\n{}", r.not_judged.join("\n"));
    assert!(!all.is_empty(), "nothing was found, though each start forgot what was acknowledged last");
    assert!(all.contains("nearly full"), "the disk was not nearly full when it was looked at: {all}");
    assert!(r.not_judged.iter().chain(&r.wrong).any(|w| w.contains("0: commands are refused")), "the large session was judged: {all}");
    let judged = ["of what was acknowledged", "was deleted, and is back", ": has "];
    assert!(judged.iter().any(|j| all.contains(j)), "the loss was not found, only that something was wrong: {all}");
}

/// A checkpoint that could not be flushed, and the next one, which can. The first one is a hole for ever, so the second one may not stand
/// behind it in the same file: a start would read no further than the hole, and the log no longer has what the file should have.
fn checkpoint_after_a_failed_flush(name: &str, mode: &'static str) {
    assert!((0..TRIES).any(|_| one_checkpoint_after_a_failed_flush(name, mode)), "{VOID}, {TRIES} times");
}
/// The server was killed in the middle of a note (`Disk::killed`): that run is neither good nor bad, and is done again, so often at most.
const VOID: &str = "killed while it wrote a note: nothing can be said";
const TRIES: u32 = 5;
/// Whether something can be said of this run.
fn one_checkpoint_after_a_failed_flush(name: &str, mode: &'static str) -> bool {
    let mode = really(mode);
    let mut s = Server::new(name, mode);
    let base = beside(&s.dir, "base");
    let after = beside(&s.dir, "after");
    s.crash();
    copy(&s.dir, &base);
    let lib = Disk::library(&s.dir);
    let disk = Disk::new(&lib, &s.dir, &base);
    s.child = Server::start_with(&s.dir, s.port, mode, |c| disk.command(c));
    let mut told = vec![];
    let mut append = |s: &Server| {
        let k = told.len() as u32;
        assert_eq!(exec(&mut s.client(), "a", &format!("append /work/f {k},")).unwrap().0, 0);
        told.push((k, true));
    };
    let park = |s: &Server| {
        assert_eq!(s.client().call("POST", "/v1/sessions/a/park", b"").unwrap().0, 200);
        std::thread::sleep(Duration::from_millis(300));
    };
    append(&s);
    park(&s);
    append(&s);
    // Longer than a page: what comes behind it in the same page would write it again.
    s.client().call("PUT", "/v1/sessions/a/files?path=y", &[8; 40_000]).unwrap();
    // Its file was opened under this name; the store `tree` has none and has nothing to lose here.
    disk.fault(Some(Fault::Io), 1, 1);
    // Not "new-": the log's segment was opened as new-wal, and its flush would take the one fault.
    disk.only(Call::Flush, "new-#");
    park(&s);
    // The checkpoint may come later than the pause in `park`, and the disk must not be well again before it.
    let t0 = Instant::now();
    while mode != "tree" && disk.counted().1 == 0 {
        assert!(t0.elapsed() < Duration::from_secs(20), "no checkpoint was flushed");
        std::thread::sleep(Duration::from_millis(10));
    }
    let failed = disk.counted().1;
    disk.fault(None, 0, 0);
    append(&s);
    park(&s);
    // The log is cut when nobody needs its first part any more.
    let first =
        || std::fs::read_dir(&s.dir).unwrap().flatten().map(|e| e.file_name()).filter(|n| n.to_str().unwrap().starts_with("wal-0")).min();
    let (was, t0) = (first(), Instant::now());
    while mode != "tree" && first() == was {
        s.client().call("PUT", "/v1/sessions/a/files?path=x", &[7; 40_000]).unwrap();
        park(&s);
        assert!(t0.elapsed() < Duration::from_secs(20), "the log is never cut");
    }
    append(&s);
    s.crash();
    if !disk.killed() {
        let _ = std::fs::remove_dir_all(&base);
        let _ = std::fs::remove_file(&lib);
        return false;
    }
    disk.model().unwrap().after(Lost::Contents, &after);
    s.child = Server::start(&after, s.port, mode);
    println!("{mode}: {failed} flushes of a checkpoint failed");
    right(&exec(&mut s.client(), "a", "cat /work/f").unwrap().1, &told, "a");
    assert!(failed == 1 || mode == "tree", "no flush of a checkpoint failed");
    s.crash();
    for d in [&base, &after] {
        let _ = std::fs::remove_dir_all(d);
    }
    let _ = std::fs::remove_file(after.with_extension("log"));
    let _ = std::fs::remove_file(&lib);
    true
}
#[test]
fn a_checkpoint_after_a_failed_flush_delta() {
    checkpoint_after_a_failed_flush("spoilt-d", "delta");
}

/// A checkpoint that could not be flushed, and then the power fails before another one has worked. The test above stores a good one
/// after the failed one, and that one repairs what a wrong answer to the failure would have spoilt; here nothing comes between.
///
/// After a failed flush nothing is known of what the file has (docs/STORAGE_CONTRACT.md, "What we take from the disk"), so the log
/// has to keep the session's state until a checkpoint of it was flushed. Two cases, each with a fault planted in the engine that must
/// be found:
/// * `Failed::Running`: a checkpoint of a session fails while the server runs, and other work fills and cuts the log. A failed flush
///   taken for one that worked (PK_CKFLUSHLIES) lets the log go behind a file that the loss of power empties.
/// * `Failed::AfterStart`: the start asks for a checkpoint of each session it found, and keeps the log until it has one; that one
///   fails. The server has to store the session again by itself once the disk is well. A failure that isn't marked (PK_CKUNSPOILT)
///   leaves it unstored, and the log is never cut.
///
/// `Err` says what was wrong.
#[derive(Clone, Copy, PartialEq)]
enum Failed {
    Running,
    AfterStart,
}
/// The server again, on a disk that the test controls (`Disk`), from what its directory has now. `first` is done to the disk before the start.
fn on_a_disk(s: &mut Server, lib: &Path, base: &Path, plant: Option<&'static str>, first: impl Fn(&Disk)) -> Disk {
    s.crash();
    copy(&s.dir, base);
    let disk = Disk::new(lib, &s.dir, base);
    first(&disk);
    s.child = Server::start_with(&s.dir, s.port, s.mode, |c| {
        disk.command(c);
        if let Some(p) = plant {
            c.env(p, "1");
        }
    });
    disk
}
fn crash_after_a_failed_checkpoint(name: &str, case: Failed, plant: Option<&'static str>) -> Result<(), String> {
    let mut runs = (0..TRIES).map(|_| one_crash_after_a_failed_checkpoint(name, case, plant));
    runs.find(|r| !r.as_ref().is_err_and(|e| e == VOID)).unwrap_or_else(|| Err(format!("{VOID}, {TRIES} times")))
}
fn one_crash_after_a_failed_checkpoint(name: &str, case: Failed, plant: Option<&'static str>) -> Result<(), String> {
    let mode = "delta";
    let mut s = Server::new(name, mode);
    let (base, after, dir) = (beside(&s.dir, "base"), beside(&s.dir, "after"), s.dir.clone());
    let lib = Disk::library(&s.dir);
    let (a, key) = (format!("127.0.0.1:{}", s.port), s.key.clone());
    let r = (|| {
        let addr = (&*a, &*key);
        let mut all = All::new();
        // The first flush of a session's new file: a checkpoint. Not the log's segment, new-wal.
        let fail = |disk: &Disk| {
            disk.fault(Some(Fault::Io), 1, 1);
            disk.only(Call::Flush, "new-#");
        };
        let failed = |disk: &Disk| {
            let t0 = Instant::now();
            while disk.counted().1 == 0 {
                if t0.elapsed() > Duration::from_secs(20) {
                    return Err(format!("no flush of a checkpoint failed: {}", log_of(&dir)));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            disk.fault(None, 0, 0);
            Ok(())
        };
        let fill = |n: usize| {
            for _ in 0..n {
                let r = Client::new(addr.0, addr.1).and_then(|mut c| c.call("PUT", "/v1/sessions/b/files?path=x", &[7; 40_000]));
                if r.as_ref().map_or(true, |r| r.0 != 200) {
                    return Err(format!("b: x was not stored: {r:?}"));
                }
            }
            Ok(())
        };
        let mut disk = (case == Failed::Running).then(|| on_a_disk(&mut s, &lib, &base, plant, |_| ()));
        // The pages of `y` don't change after this: a later state in the log names them, and only a file or records before it have them.
        // (What changes in `f` is logged with all of `f`.) The command behind it is acknowledged, so `y` is too: the log has one order.
        one(addr, "k", all.entry("k".into()).or_default(), 1);
        let y = |addr: (&str, &str)| Client::new(addr.0, addr.1).and_then(|mut c| c.call("GET", "/v1/sessions/k/files?path=y", b""));
        let put = Client::new(addr.0, addr.1).and_then(|mut c| c.call("PUT", "/v1/sessions/k/files?path=y", &[8; 40_000]));
        one(addr, "k", all.get_mut("k").unwrap(), 2);
        let segments = || {
            let names = std::fs::read_dir(&dir).unwrap().flatten().filter_map(|e| e.file_name().into_string().ok());
            names.filter(|n| n.starts_with("wal-0")).collect::<std::collections::BTreeSet<_>>()
        };
        // `y` is in this one or in one before it.
        let with_y = segments().pop_last();
        if put.as_ref().map_or(true, |r| r.0 != 200) || !all["k"].made {
            return Err(format!("k was not stored before any fault: {put:?} {all:?}"));
        }
        let disk = match (case, disk.take()) {
            (Failed::Running, Some(disk)) => {
                // So much of the log between `y` and the checkpoint that the segments with `y` can be cut.
                one(addr, "b", all.entry("b".into()).or_default(), 1);
                fill(2)?;
                fail(&disk);
                call(addr, "POST", "/k/park", "");
                failed(&disk)?;
                disk
            }
            _ => {
                call(addr, "POST", "/k/park", "");
                std::thread::sleep(Duration::from_millis(300));
                // The start finds only `k`: the checkpoint that fails is its.
                let disk = on_a_disk(&mut s, &lib, &base, plant, fail);
                failed(&disk)?;
                one(addr, "b", all.entry("b".into()).or_default(), 1);
                disk
            }
        };
        one(addr, "k", all.get_mut("k").unwrap(), 3);
        // Another session fills the log and is stored, so that it can be cut: not so much that `k` would be far behind and stored again for
        // that reason alone (`retire`). After a start the log must be cut, once `k` is stored again; while it runs only a wrong
        // checkpoint of `k` lets it go past the one that failed. With that planted, no more is written once the log was cut: on a slow disk
        // it grows more in the same rounds, `k` is stored again, rightly, and nothing is lost that could be found.
        let first = || segments().pop_first();
        let planted = plant.is_some() && case == Failed::Running;
        let cut = |most: Duration| {
            let t0 = Instant::now();
            while first() <= with_y && t0.elapsed() < most {
                std::thread::sleep(Duration::from_millis(10));
            }
            first() > with_y
        };
        let (was, t0) = (first(), Instant::now());
        for round in 0.. {
            if case == Failed::Running && round == 3 || case == Failed::AfterStart && first() != was {
                break;
            }
            if t0.elapsed() > Duration::from_secs(20) {
                return Err(format!("the log is never cut: the session whose checkpoint failed was not stored again\n{}", log_of(&dir)));
            }
            fill(1)?;
            call(addr, "POST", "/b/park", "");
            if planted && cut(Duration::from_secs(3)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(300));
        }
        // The log is cut once a second.
        std::thread::sleep(Duration::from_millis(1500));
        if planted && !cut(Duration::from_secs(20)) {
            return Err(format!("the log is never cut past a wrong checkpoint\n{}", log_of(&dir)));
        }
        one(addr, "k", all.get_mut("k").unwrap(), 4);
        if !all.values().all(|s| s.made && s.told.iter().all(|t| t.1)) {
            return Err(format!("not acknowledged while the disk was well: {all:?}"));
        }
        s.crash();
        if !disk.killed() {
            return Err(VOID.into());
        }
        for l in [Lost::Contents, Lost::All] {
            disk.model().unwrap().after(l, &after);
            let port = free_port();
            let _ = std::fs::remove_file(after.with_extension("log"));
            let there = format!("127.0.0.1:{port}");
            let w = match start(&after, port, mode, None) {
                None => Some("the server does not start".to_string()),
                Some(_up) => wrong((&there, &key), &all).or_else(|| match y((&there, &key)) {
                    Ok((200, b)) if b == [8; 40_000] => None,
                    r => Some(format!(
                        "k: y is not what was stored: {:?}",
                        r.map(|(c, b)| (c, b.len(), b.iter().filter(|&&x| x == 8).count()))
                    )),
                }),
            };
            if let Some(w) = w {
                return Err(format!("after a loss of power, {l:?} of what was not flushed: {w}\n{}", log_of(&after)));
            }
        }
        Ok(())
    })();
    for d in [&base, &after] {
        let _ = std::fs::remove_dir_all(d);
        let _ = std::fs::remove_file(d.with_extension("log"));
    }
    let _ = std::fs::remove_file(&lib);
    r
}
#[test]
fn a_crash_after_a_failed_checkpoint_keeps_what_was_acknowledged_delta() {
    if really("delta") != "delta" {
        return does_not_apply("a checkpoint of the store files, which SNOWGLOB_STORE replaces");
    }
    for (name, case) in [("ckrun-d", Failed::Running), ("ckstart-d", Failed::AfterStart)] {
        if let Err(e) = crash_after_a_failed_checkpoint(name, case, None) {
            panic!("{e}");
        }
    }
}
/// The control: a failed flush of the checkpoint's file counts as one that worked.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn a_failed_checkpoint_taken_for_stored_is_noticed() {
    let e = crash_after_a_failed_checkpoint("ckflush-d", Failed::Running, Some("PK_CKFLUSHLIES")).expect_err("nothing was found");
    println!("{}", e.lines().next().unwrap_or(""));
    assert!(e.starts_with("after a loss of power"), "found, but not the loss: {e}");
}
/// The control: a checkpoint that failed after a start is not marked, so nothing asks for another one.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn a_failed_checkpoint_that_is_not_marked_is_noticed() {
    let e = crash_after_a_failed_checkpoint("ckmark-d", Failed::AfterStart, Some("PK_CKUNSPOILT")).expect_err("nothing was found");
    println!("{}", e.lines().next().unwrap_or(""));
    assert!(e.starts_with("the log is never cut"), "found, but not that it was never stored again: {e}");
}

/// The template that a server makes at its first start can't be stored. Machines depend on it: none may be acknowledged that is gone
/// after the next start, and once the disk is well the server goes on by itself. Their files are found by "t-", which no
/// directory here may have in its name.
fn the_template_is_stored_first(name: &str, mode: &'static str) {
    let mode = really(mode);
    let mut s = Server::new(name, mode);
    s.crash();
    let lib = Disk::library(&s.dir);
    let (base, dir) = (beside(&s.dir, "base"), beside(&s.dir, "first"));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::copy(s.dir.join("keys.json"), base.join("keys.json")).unwrap();
    copy(&base, &dir);
    let disk = Disk::new(&lib, &dir, &base);
    disk.fault(Some(Fault::Io), 1, 1 << 40);
    disk.only(Call::Any, "t-");
    let (addr, mut said) = (format!("127.0.0.1:{}", s.port), All::new());
    let addr = (&*addr, &*s.key);
    let up = start(&dir, s.port, mode, Some(&disk)).unwrap_or_else(|| panic!("it does not start: {}", log_of(&dir)));
    assert!(disk.counted().1 > 0, "nothing failed");
    one(addr, "a", said.entry("a".into()).or_default(), 1);
    let refused = call(addr, "POST", "", "{\"session_id\":\"b\"}");
    disk.fault(None, 0, 0);
    let now = call(addr, "POST", "", "{\"session_id\":\"b\"}");
    one(addr, "c", said.entry("c".into()).or_default(), 2);
    drop(up);
    let _up = start(&dir, s.port, mode, None).unwrap();
    assert_eq!(wrong(addr, &said), None, "{}", log_of(&dir));
    assert_eq!(refused.unwrap().0, 507);
    assert!(said["c"].made, "it did not get well: {now:?} {}", log_of(&dir));
    for d in [&base, &dir] {
        let _ = std::fs::remove_dir_all(d);
        let _ = std::fs::remove_file(d.with_extension("log"));
    }
    let _ = std::fs::remove_file(&lib);
}

/// The template's file is stored, the list of names is not, and the server is killed. The machine has what it needs, and the name is found again.
#[test]
fn a_machine_outlives_a_list_of_templates_that_was_never_stored() {
    let mode = really("delta");
    let mut s = Server::new("nolist", mode);
    s.crash();
    let lib = Disk::library(&s.dir);
    let (base, dir) = (beside(&s.dir, "base"), beside(&s.dir, "first"));
    std::fs::create_dir_all(&base).unwrap();
    std::fs::copy(s.dir.join("keys.json"), base.join("keys.json")).unwrap();
    copy(&base, &dir);
    let disk = Disk::new(&lib, &dir, &base);
    disk.fault(Some(Fault::Io), 1, 1 << 40);
    disk.only(Call::Any, "templates");
    let (addr, mut said) = (format!("127.0.0.1:{}", s.port), All::new());
    let addr = (&*addr, &*s.key);
    let up = start(&dir, s.port, mode, Some(&disk)).unwrap_or_else(|| panic!("it does not start: {}", log_of(&dir)));
    one(addr, "a", said.entry("a".into()).or_default(), 3);
    assert!(said["a"].made && disk.counted().1 > 0, "nothing was made, or nothing failed");
    let names = || std::fs::read_dir(&dir).unwrap().flatten().map(|e| e.file_name().into_string().unwrap());
    assert!(names().any(|n| n.starts_with("t-")) && !names().any(|n| n == "templates.json"), "{:?}", names().collect::<Vec<_>>());
    drop(up);
    for i in 0..2 {
        let _up = start(&dir, s.port, mode, None).unwrap();
        assert_eq!(wrong(addr, &said), None, "{i} {}", log_of(&dir));
        one(addr, &format!("b{i}"), said.entry(format!("b{i}")).or_default(), 1);
        assert!(said[&format!("b{i}")].made, "the template can't be used: {}", log_of(&dir));
    }
    for d in [&base, &dir] {
        let _ = std::fs::remove_dir_all(d);
        let _ = std::fs::remove_file(d.with_extension("log"));
    }
    let _ = std::fs::remove_file(&lib);
}

/// A template that is told to be gone stays gone, and one that can't be replaced on the disk isn't replaced.
#[test]
fn a_template_is_deleted_and_replaced_when_that_is_stored() {
    let mut s = Server::new("other", "delta");
    s.crash();
    let lib = Disk::library(&s.dir);
    let base = beside(&s.dir, "base");
    copy(&s.dir, &base);
    let disk = Disk::new(&lib, &s.dir, &base);
    let go = |bad: &str| {
        disk.fault(Some(Fault::NoSpace), 1, if bad.is_empty() { 0 } else { 1 << 40 });
        disk.only(Call::Any, bad);
        let log = File::options().create(true).append(true).open(s.dir.with_extension("log")).unwrap();
        let mut c = Command::new(Server::binary());
        c.arg(&s.dir).arg(s.port.to_string()).arg("delta").env("SNOWGLOB_FAKE_OTHER", "1").stdout(Stdio::null()).stderr(log);
        disk.command(&mut c);
        let r = Running(c.spawn().unwrap());
        let (addr, t0) = (format!("127.0.0.1:{}", s.port), Instant::now());
        while !Client::new(&addr, &s.key).and_then(|mut c| c.call("GET", "/healthz", b"")).is_ok_and(|r| r.0 == 200) {
            assert!(t0.elapsed() < Duration::from_secs(20), "it does not start: {}", log_of(&s.dir));
            std::thread::sleep(Duration::from_millis(3));
        }
        r
    };
    let ask = |m: &str, p: &str, b: &str| {
        let (st, b) = s.client().call(m, &format!("/v1/{p}"), b.as_bytes()).unwrap();
        (st, String::from_utf8(b).unwrap())
    };
    let first = go("");
    assert!(ask("GET", "templates/other", "").1.contains("\"ready\""));
    drop(first);
    // It is built again, and there is no room for its file, or for the list.
    for (i, bad) in ["t-", "templates"].into_iter().enumerate() {
        let up = go(bad);
        assert!(disk.counted().1 > 0, "nothing failed");
        let e = ask("GET", "templates/other", "").1;
        assert!(e.contains("\"failed\"") && e.contains("cannot store"), "{bad}: {e}");
        let made = ask("POST", "sessions", &format!("{{\"session_id\":\"m{i}\",\"template\":\"other\"}}"));
        assert!(made.0 < 300, "{bad}: the one from before is there: {made:?}");
        drop(up);
        let _up = go("");
        assert_eq!(ask("GET", &format!("sessions/m{i}"), "").0, 200, "{}", log_of(&s.dir));
    }
    let up = go("");
    disk.fault(Some(Fault::Io), 1, 1 << 40);
    disk.only(Call::Any, "templates");
    let r = ask("DELETE", "templates/other", "");
    assert_eq!((r.0, ask("GET", "templates/other", "").0), (507, 200), "{r:?}");
    disk.fault(None, 0, 0);
    assert_eq!(ask("DELETE", "templates/other", "").0, 200);
    drop(up);
    s.restart();
    assert_eq!(s.client().call("GET", "/v1/templates/other", b"").unwrap().0, 404, "it is back");
    let _ = std::fs::remove_file(&lib);
    let _ = std::fs::remove_dir_all(&base);
}
#[test]
fn the_template_is_stored_first_delta() {
    the_template_is_stored_first("new-d", "delta");
}
#[test]
fn the_template_is_stored_first_tree() {
    the_template_is_stored_first("new-tree", "tree");
}
