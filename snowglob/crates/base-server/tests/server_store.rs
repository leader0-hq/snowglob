//! End-to-end tests against a real server process running the scripted guest, on one subject:
//! what the server has stored, damaged or foreign, and a disk that fails or is full.
//! What all of them share is in serving/mod.rs. Until December 2026 they were one file, tests/server.rs.
#[allow(dead_code, unused_imports)]
mod serving;
use serving::*;
mod disk;
mod share;

/// A checkpoint that the decoder chokes on costs that session, not the server.
/// The tests start the scripted server, so it must be there and built from this code: `cargo test --test server_store` builds no
/// examples, and since cargo 1.100 a test's program no longer lies two folders below them (a review, 28 December 2026).
#[test]
fn the_scripted_server_is_found() {
    let bin = Server::binary();
    assert!(bin.is_file(), "no scripted server at {}", bin.display());
}
#[test]
fn deleted_sessions_stay_deleted_after_log_cuts() {
    let mut s = Server::new("deleted-restart", "delta");
    exec(&mut s.client(), "live", "append /work/f start").unwrap();
    for round in 0..6 {
        let gone = format!("gone{round}");
        let body = format!("{{\"session_id\":\"{gone}\"}}");
        assert_eq!(fork(&mut s.client(), "live", &body).0, 200);
        exec(&mut s.client(), &gone, "append /work/f gone").unwrap();
        assert_eq!(s.client().call("DELETE", &format!("/v1/sessions/{gone}"), b"").unwrap().0, 200);
        for n in 0..8 {
            exec(&mut s.client(), "live", &format!("append /work/f {round}-{n},")).unwrap();
        }
        for restart in 0..3 {
            s.crash();
            s.restart();
            let (st, body) = s.client().call("GET", "/v1/sessions", b"").unwrap();
            let listing = J::parse(&body).unwrap();
            assert_eq!(st, 200, "{listing}");
            assert!(listing.get("damaged").arr().is_empty(), "round {round}, restart {restart}: {listing}\n{}", log_of(&s.dir));
            assert!(listing.get("sessions").arr().iter().all(|s| s.get("session_id").str() == Some("live")), "{listing}");
            assert_eq!(s.client().call("GET", &format!("/v1/sessions/{gone}"), b"").unwrap().0, 404);
            assert_eq!(exec(&mut s.client(), "live", "echo alive").unwrap(), (0, "alive\n".into()));
            assert!(!log_of(&s.dir).contains("its template is missing"), "round {round}, restart {restart}: {}", log_of(&s.dir));
        }
    }
    let oldest = || std::fs::read_dir(&s.dir).unwrap().flatten().filter_map(|e| wal::segment_of(e.file_name().to_str()?)).min();
    let started = Instant::now();
    while oldest().is_none_or(|at| at == 0) {
        assert!(started.elapsed() < Duration::from_secs(5), "the log was never cut: {}", log_of(&s.dir));
        std::thread::sleep(Duration::from_millis(20));
    }
    s.crash();
    s.restart();
    let (_, body) = s.client().call("GET", "/v1/sessions", b"").unwrap();
    let listing = J::parse(&body).unwrap();
    assert!(listing.get("damaged").arr().is_empty(), "{listing}\n{}", log_of(&s.dir));
    assert!(listing.get("sessions").arr().iter().all(|s| s.get("session_id").str() == Some("live")), "{listing}");
    assert_eq!(exec(&mut s.client(), "live", "echo alive").unwrap(), (0, "alive\n".into()));
    assert!(!log_of(&s.dir).contains("its template is missing"), "{}", log_of(&s.dir));
}

#[test]
fn one_bad_file_does_not_stop_the_server() {
    for mode in ["delta", "tree"] {
        one_bad_file(mode);
    }
}
fn one_bad_file(mode: &'static str) {
    let mut s = Server::new(&format!("poison-{mode}"), mode);
    exec(&mut s.client(), "good", "append /work/f fine").unwrap();
    exec(&mut s.client(), "bad", "append /work/poison x").unwrap();
    // A clean stop writes checkpoints.
    // SAFETY: our own child.
    unsafe { libc::kill(s.child.id() as i32, libc::SIGTERM) };
    s.child.wait().unwrap();
    for _ in 0..2 {
        s.restart();
        assert_eq!(exec(&mut s.client(), "good", "cat /work/f").unwrap().1, "fine");
        s.crash();
    }
    let kept = std::fs::read_dir(&s.dir).unwrap().flatten().filter(|f| f.path().extension().is_some_and(|e| e == "bad")).count();
    // The other store keeps it inside, and says so at each start.
    let tree = s.mode == "tree" || std::env::var("SNOWGLOB_STORE").is_ok_and(|s| s == "tree");
    assert_eq!(kept, !tree as usize, "the file is kept for inspection");
    if tree {
        assert_eq!(log_of(&s.dir).matches("the decoder failed").count(), 2);
    }
}

/// A machine stored in another layout, as another release may have done, is refused with a word on what to do, and nothing in
/// the data directory changes.
#[test]
fn machines_of_another_layout_are_left_alone() {
    use snowglob_base_server::{hub::state, image::ImageFile, vm::PageSink};
    let everything = |d: &PathBuf| {
        let mut l: Vec<_> = [d.clone(), d.join("store")].iter().filter_map(|d| std::fs::read_dir(d).ok()).flatten().flatten().collect();
        l.retain(|e| e.path().is_file());
        l.sort_by_key(|e| e.path());
        l.iter().map(|e| (e.path().into_os_string(), std::fs::read(e.path()).unwrap())).collect::<Vec<_>>()
    };
    // The same file with another name for the layout.
    let rename = |p: &PathBuf, from: &str, to: &str| {
        let (_, meta, pages) = ImageFile::load(p).unwrap();
        let at = meta.windows(from.len()).position(|w| w == from.as_bytes()).unwrap();
        let recs = snowglob_base_server::image::Pager::from_pages(&pages).restart(|o: &mut Vec<u8>, _: &mut dyn PageSink| {
            o.extend([&meta[..at], to.as_bytes(), &meta[at + from.len()..]].concat());
        });
        let mut f = ImageFile::create(&p.with_extension("tmp")).unwrap();
        f.append(recs).unwrap();
        f.rename(p.clone()).unwrap();
    };
    #[allow(non_snake_case)]
    let STATE = state();
    // Another release, one that names its processor in a way we don't know, and one for RISC-V. The same length, since that comes first in the file.
    let others =
        [STATE.replacen("state/", "older/", 1), format!("{}x", &STATE[..STATE.len() - 1]), STATE.replacen("native-", "1234567", 1)];
    for (mode, other) in [("delta", 0), ("tree", 0), ("delta", 1), ("tree", 1), ("delta", 2), ("tree", 2)] {
        let other = others[other].clone();
        let mut s = Server::new(&format!("layout-{mode}"), mode);
        exec(&mut s.client(), "a", "append /work/f fine").unwrap();
        // SAFETY: our own child.
        unsafe { libc::kill(s.child.id() as i32, libc::SIGTERM) };
        s.child.wait().unwrap();
        let tree = s.dir.join("store").exists();
        if tree {
            // The same store, but made by another release.
            std::fs::rename(s.dir.join("store"), s.dir.join("ours")).unwrap();
            snowglob_storage::tree::Tree::create(&s.dir.join("store"), &other, 64 << 20).unwrap();
        }
        for kind in if tree { ["store", "t-"] } else { ["s-", "t-"] } {
            let files = std::fs::read_dir(&s.dir).unwrap().flatten().map(|e| e.path());
            let p = files.into_iter().find(|p| p.file_name().unwrap().to_str().unwrap().starts_with(kind)).unwrap();
            if kind != "store" {
                rename(&p, STATE, &other);
            }
            let before = everything(&s.dir);
            let bin = fakeserve();
            // It would serve for ever if it accepted them.
            let o = Command::new("timeout")
                .arg("20")
                .arg(bin)
                .arg(&s.dir)
                .arg(s.port.to_string())
                .arg(if tree { "tree" } else { mode })
                .output()
                .unwrap();
            let e = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(!o.status.success() && e.contains(&other) && e.contains(STATE) && e.contains("Nothing was changed. Go on "), "{e}");
            assert!(kind == "store" || e.contains("RISC-V") == !other.contains("native-"), "{e}");
            // The same version on another processor is told apart, but for the store, which knows only one name.
            let version = STATE.split("/registers").next().unwrap();
            assert_eq!(
                e.contains("on a processor of the kind that wrote it"),
                kind != "store" && other.starts_with(&format!("{version}/registers-")),
                "{e}"
            );
            let after = everything(&s.dir);
            let names = |l: &[(std::ffi::OsString, Vec<u8>)]| l.iter().map(|f| f.0.clone()).collect::<Vec<_>>();
            assert_eq!(names(&before), names(&after));
            assert!(before == after, "{kind}: a file has changed");
            if kind == "store" {
                std::fs::remove_dir_all(&p).unwrap();
                std::fs::rename(s.dir.join("ours"), &p).unwrap();
            } else {
                rename(&p, &other, STATE);
            }
        }
        s.restart();
        assert_eq!(exec(&mut s.client(), "a", "cat /work/f").unwrap().1, "fine");
    }
}

/// A data directory that comes from another kind of processor: the server starts and serves new sessions, those of the other
/// kind are listed with the reason, their names stay taken, no byte of theirs changes, and back on the old processor all is there.
/// Also after a crash, when some sessions are in the log only, and with half a record at the end of a file.
#[test]
fn sessions_of_another_processor_wait_unharmed() {
    use snowglob_base_server::{hub::state, image::ImageFile, util::crc32c, vm::PageSink};
    let here = state().to_string();
    let Some((version, registers)) = here.split_once("/registers-") else {
        return does_not_apply("this engine's state is the same on every processor");
    };
    // As long as ours. A processor with one part more or less.
    let (size, parts) = registers.split_once('-').unwrap();
    let there = format!("{version}/registers-{size}-{:x}", u64::from_str_radix(parts, 16).unwrap() ^ 4);
    let exe = |v: &[u8], from: &str, to: &str| -> Vec<u8> {
        let mut v = v.to_vec();
        while let Some(at) = v.windows(from.len()).position(|w| w == from.as_bytes()) {
            v[at..at + from.len()].copy_from_slice(to.as_bytes());
        }
        v
    };
    // Every name of the processor in a directory, as if everything had been made on the other one.
    let moved = |d: &PathBuf, from: &str, to: &str| {
        for p in std::fs::read_dir(d).unwrap().flatten().map(|e| e.path()) {
            let n = p.file_name().unwrap().to_str().unwrap().to_string();
            if n.starts_with("s-") || n.starts_with("t-") {
                let (_, meta, pages) = ImageFile::load(&p).unwrap();
                let recs = snowglob_base_server::image::Pager::from_pages(&pages)
                    .restart(|o: &mut Vec<u8>, _: &mut dyn PageSink| o.extend(exe(&meta, from, to)));
                std::fs::remove_file(&p).unwrap();
                ImageFile::create(&p).unwrap().append(recs).unwrap();
            }
        }
        let sup = d.join("store/SUPER");
        if let Ok(b) = std::fs::read(&sup) {
            let mut b = exe(&b, from, to);
            for half in b.as_chunks_mut::<4096>().0.iter_mut() {
                let end = 56 + u64::from_le_bytes(half[48..56].try_into().unwrap()) as usize;
                if end < 4000 && end > 56 {
                    let c = crc32c(0, &half[..end]);
                    half[end..end + 4].copy_from_slice(&c.to_le_bytes());
                }
            }
            std::fs::write(&sup, b).unwrap();
        }
    };
    fn everything(d: &std::path::Path, all: &mut Vec<(PathBuf, Vec<u8>)>) {
        for p in std::fs::read_dir(d).unwrap().flatten().map(|e| e.path()) {
            let ours = p.file_name().unwrap().to_str().unwrap().starts_with("cpu-");
            if p.is_dir() && !ours {
                everything(&p, all);
            } else if !ours && !p.ends_with("keys.json") {
                // The keys, with what each has used, hold for the whole server.
                all.push((p.clone(), std::fs::read(&p).unwrap()));
            }
        }
        all.sort();
    }
    let list = |c: &mut Client| J::parse(&c.call("GET", "/v1/sessions", b"").unwrap().1).unwrap();
    for (mode, crash) in [("delta", false), ("tree", false), ("delta", true), ("tree", true)] {
        let mut s = Server::new(&format!("moved-{mode}-{crash}"), mode);
        let c = &mut s.client();
        exec(c, "old", "append /work/f there").unwrap();
        exec(c, "gone", "append /work/f x").unwrap();
        assert_eq!(c.call("DELETE", "/v1/sessions/gone", b"").unwrap().0, 200);
        assert_eq!(c.call("POST", "/v1/sessions/old/fork", b"{\"session_id\":\"copy\"}").unwrap().0, 200);
        exec(c, "copy", "append /work/f 2").unwrap();
        let stop = |s: &mut Server| {
            // SAFETY: our own child.
            unsafe { libc::kill(s.child.id() as i32, libc::SIGTERM) };
            s.child.wait().unwrap();
        };
        if crash {
            s.crash()
        } else {
            stop(&mut s)
        }
        moved(&s.dir, &here, &there);
        let half = std::fs::read_dir(&s.dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("s-"));
        let half = half.map(|p| (std::fs::File::options().append(true).open(&p).unwrap(), std::fs::metadata(&p).unwrap().len()));
        if let Some((f, _)) = &half {
            use std::io::Write;
            (&*f).write_all(&[9, 0, 0, 0, 1, 2]).unwrap();
        }
        let mut before = vec![];
        everything(&s.dir, &mut before);
        // Twice, since the second start finds a place of our own.
        for round in 0..2 {
            // A large template is read again as soon as it is stored: from there, and not from where the others' state is.
            s.child = Server::start_with(&s.dir, s.port, s.mode, |c| _ = c.env("FAKE_LARGE", "1"));
            let c = &mut s.client();
            let l = list(c);
            let waiting: Vec<_> = l.get("not_usable_here").arr().iter().map(|e| e.get("session_id").str().unwrap().to_string()).collect();
            assert_eq!(waiting, ["copy", "old"], "{mode}, {crash}: {l}");
            assert!(l.to_string().contains("made on another kind of processor: with"), "{l}");
            assert_eq!(l.get("sessions").arr().len(), round, "{l}");
            for (m, at, b) in [
                ("POST", "/v1/sessions/old/exec", "{\"command\":\"echo a\",\"create_if_missing\":true}"),
                ("POST", "/v1/sessions", "{\"session_id\":\"old\"}"),
                ("GET", "/v1/sessions/old", ""),
                ("DELETE", "/v1/sessions/old", ""),
            ] {
                let (st, b) = c.call(m, at, b.as_bytes()).unwrap();
                assert!(st == 409 && String::from_utf8_lossy(&b).contains("another kind of processor"), "{m} {at}: {st}");
            }
            exec(c, "new", "append /work/f here").unwrap();
            assert_eq!(c.call("POST", "/v1/sessions/new/fork", b"{\"session_id\":\"copy\"}").unwrap().0, 409);
            assert_eq!(exec(c, "new", "cat /work/f").unwrap().1, "here".repeat(round + 1));
            if round == 0 {
                s.crash()
            } else {
                stop(&mut s)
            }
            let mut after = vec![];
            everything(&s.dir, &mut after);
            let names = |l: &[(PathBuf, Vec<u8>)]| l.iter().map(|f| f.0.clone()).collect::<Vec<_>>();
            assert_eq!(names(&before), names(&after));
            let changed: Vec<_> = before.iter().zip(&after).filter(|(a, b)| a != b).map(|(a, _)| &a.0).collect();
            assert!(changed.is_empty(), "{mode}, {crash}: changed: {changed:?}");
        }
        // No version leaves half a record in a file of this name, and a file that isn't whole is refused: this was only about not
        // touching it.
        if let Some((f, len)) = half {
            f.set_len(len).unwrap();
        }
        // Back: what was theirs is ours again, and the other way round.
        moved(&s.dir, &there, &here);
        let ours = std::fs::read_dir(&s.dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| p.file_name().unwrap().to_str().unwrap().starts_with("cpu-"))
            .unwrap();
        moved(&ours, &here, &there);
        s.restart();
        let c = &mut s.client();
        assert_eq!(exec(c, "old", "cat /work/f").unwrap().1, "there", "{mode}, {crash}");
        assert_eq!(exec(c, "copy", "cat /work/f").unwrap().1, "there2");
        let l = list(c);
        assert_eq!(l.get("not_usable_here").arr().len(), 1, "{l}");
        assert_eq!(l.get("sessions").arr().len(), 2, "{l}");
    }
}

/// A session that does not fit into the store costs nobody else anything, and is stored again once it fits.
#[test]
fn a_full_store_costs_only_who_filled_it() {
    let mut s = Server::new("full", "tree");
    let c = &mut s.client();
    let put = |c: &mut Client, id: &str, f: &str, n: usize| {
        let b: Vec<u8> = (0..n).map(|i| (i / 4096) as u8 | 1).collect();
        c.call("PUT", &format!("/v1/sessions/{id}/files?path={f}"), &b).unwrap().0
    };
    exec(c, "good", "append /work/f one").unwrap();
    exec(c, "big", "append /work/f kept").unwrap();
    // The store has 64 MiB. The scripted guest hands over all of its pages each time.
    let mut n = 0;
    while put(c, "big", &format!("b{n}"), 1 << 20) == 200 {
        n += 1;
        assert!(n < 64, "everything fits");
    }
    assert!(n > 20, "only {n} MiB fit");
    let t = Instant::now();
    for i in 0..20 {
        assert_eq!(exec(c, "good", &format!("append /work/g{i} two")).unwrap().0, 0);
    }
    assert!(t.elapsed() < Duration::from_secs(2), "others wait: {:?}", t.elapsed());
    // It goes on in memory, but no answer pretends to be durable.
    assert!(exec(c, "big", "append /work/f more").unwrap_err().to_string().contains("507"));
    // While there is hardly any room, no session is added; deleting works and makes room.
    for i in 0..=n {
        let st = put(c, "big", &format!("b{i}"), 1);
        assert!(st == 200 || (st == 507 && i < n), "{st}");
    }
    assert_eq!(exec(c, "big", "cat /work/f").unwrap().1, "keptmore");
    s.crash();
    s.restart();
    let c = &mut s.client();
    assert_eq!(exec(c, "big", "cat /work/f").unwrap().1, "keptmore");
    assert_eq!(exec(c, "good", "cat /work/g19").unwrap().1, "two");
    // A session that is stored again needs room for its old and its new pages for a moment. So close to the limit "full" comes and
    // goes by itself, and may come with the next session just as well as with the question before it.
    let mut n = 0;
    loop {
        match c.call("POST", "/v1/sessions", format!("{{\"session_id\":\"m{n}\"}}").as_bytes()).unwrap().0 {
            200 => n += 1,
            507 => break,
            st => panic!("{st}"),
        }
        assert!(n < 64, "never full");
        if put(c, &format!("m{}", n - 1), "b", 1 << 20) == 507 {
            break;
        }
    }
    assert!(n > 20, "full with only {n} MiB");
    for i in 0..n {
        assert_eq!(c.call("DELETE", &format!("/v1/sessions/m{i}"), b"").unwrap().0, 200);
    }
    let t = Instant::now();
    while put(c, "good", "b", 1 << 20) != 200 {
        assert!(t.elapsed() < Duration::from_secs(5), "deleting made no room");
    }
    s.crash();
    s.restart();
    let c = &mut s.client();
    assert_eq!(c.call("GET", "/v1/sessions/good/files?path=b", b"").unwrap().1.len(), 1 << 20);
    assert_eq!(c.call("GET", "/v1/sessions/m0", b"").unwrap().0, 404);
}

/// Who still asks for an engine or a durability that is gone gets a sentence that says so, not another behaviour, and nothing is made.
#[test]
fn what_is_gone_is_refused_with_a_word() {
    let dir = std::env::temp_dir().join(format!("snowglob-gone-{}", std::process::id()));
    let d = dir.to_str().unwrap();
    for (a, env, words) in [
        (&["--engine", "jit"][..], "", ["jit", "is gone", "amd64"]),
        (&["--engine", "interp"], "", ["interp", "is gone", "amd64"]),
        (&[], "jit", ["jit", "is gone", "amd64"]),
        (&["--durability", "replay"], "", ["replay", "is gone", "delta"]),
        (&["--durability", "replay", "--store", "tree"], "", ["replay", "is gone", "delta"]),
        (&["--engine", "fast"], "", ["unknown engine", "fast", "native"]),
    ] {
        let mut c = Command::new("timeout");
        c.args(["5", env!("CARGO_BIN_EXE_snowglob"), "serve", "--listen", "127.0.0.1:0", "--data", d])
            .args(a)
            .env_remove("SNOWGLOB_ENGINE");
        if !env.is_empty() {
            c.env("SNOWGLOB_ENGINE", env);
        }
        let o = c.output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr);
        assert!(o.status.code() == Some(2) && words.iter().all(|w| e.contains(w)), "{a:?} {env}: {:?} {e}", o.status);
        assert!(!dir.exists(), "{a:?}");
    }
}
/// `--store tree` is experimental, outside of what the storage contract promises for 1.0 (the owner's decision of 30 December 2026):
/// whoever starts it is told so at the start, and `--help` says it. The control: with `--store files` and without `--store`, it is not
/// said.
#[test]
fn the_tree_store_says_it_is_experimental() {
    let dir = std::env::temp_dir().join(format!("snowglob-tree-says-{}", std::process::id()));
    let warn = "experimental: not covered by the storage contract's promises for 1.0";
    // Also when an assertion fails: a store left behind holds its disk.
    struct Gone(std::path::PathBuf);
    impl Drop for Gone {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _gone = Gone(dir.clone());
    for (store, said) in [(Some("tree"), true), (Some("files"), false), (None, false)] {
        let _ = std::fs::remove_dir_all(&dir);
        let data = dir.join("data");
        let mut c = Command::new("timeout");
        c.args(["3", env!("CARGO_BIN_EXE_snowglob"), "serve", "--listen", "127.0.0.1:0", "--data", data.to_str().unwrap()]);
        if let Some(s) = store {
            c.args(["--store", s]);
        }
        // A tree takes a quarter of the free disk unless told otherwise.
        if store == Some("tree") {
            c.args(["--store-mib", "64"]);
        }
        let o = c.env_clear().env("PATH", "/usr/bin:/bin").env("HOME", &dir).output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr);
        assert_eq!(e.contains(warn) && e.contains("--store tree"), said, "{store:?}: {:?} {e}", o.status);
    }
    let _ = std::fs::remove_dir_all(&dir);
    let o = Command::new(env!("CARGO_BIN_EXE_snowglob")).arg("--help").output().unwrap();
    let help = String::from_utf8_lossy(&o.stdout);
    let line = help.lines().find(|l| l.contains("--store files|tree")).unwrap_or_default();
    assert!(line.contains("tree is experimental"), "--help: {line:?}");
}
/// `--durability replay` kept what went into a machine and ran it again. No engine can do that any more, so such a directory is refused by
/// name and left alone: ignoring its records would lose what was acknowledged. The control: without them it is read.
#[test]
fn a_directory_of_the_replay_kind_is_refused() {
    if really("delta") == "tree" {
        return does_not_apply("the store has no such log");
    }
    // What a session said to its machine, a mark (the state is acknowledged up to here), and nothing.
    for (kind, fine) in [(Some(2u8), false), (Some(8), false), (None, true)] {
        let mut s = Server::new("inputs", "delta");
        assert_eq!(exec(&mut s.client(), "a", "append /work/f 1").unwrap().0, 0);
        s.crash();
        let mut sid = 0;
        let end = wal::scan(&s.dir, |_, b| {
            if b[0] == rec::CREATE {
                sid = wal::Dec(&b[1..]).u().unwrap()
            }
        })
        .unwrap();
        let w = wal::Wal::open(&s.dir, end, 1 << 20).unwrap();
        let mut e = wal::Enc(vec![rec::VERSION]);
        e.s("snowglob-0.1.0/0123456789abcdef");
        let mut last = w.append(&e.0);
        if let Some(k) = kind {
            let mut e = wal::Enc(vec![k]);
            e.u(sid).u(1).u(7);
            last = w.append(&e.0);
        }
        assert!(w.commit(last));
        w.stop();
        let before = log_files(&s);
        let o = Command::new("timeout").arg("3").arg(Server::binary()).arg(&s.dir).arg(s.port.to_string()).arg(s.mode).output().unwrap();
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        // 124: it ran until it was stopped.
        assert_eq!(o.status.code() == Some(124), fine, "{kind:?}: {text}");
        if !fine {
            assert!(text.contains("--durability replay") && text.contains("snowglob-0.1.0/0123456789abcdef"), "{text}");
            assert!(log_files(&s) == before, "it changed the log");
        }
    }
}
/// `wal-id` names the log of this directory; without it, holes in the log would go unnoticed. One that is damaged (a length other than
/// 8) is refused at start and left as it is, as rule 4 says, not replaced by a new number: with a new one, segments of another log, or a
/// hole, would be taken as this log's. The control: the whole number, written back, starts.
#[test]
fn a_damaged_number_of_the_log_is_refused_and_left_alone() {
    let mut s = Server::new("wal-id", "delta");
    assert_eq!(exec(&mut s.client(), "a", "append /work/f 1").unwrap().0, 0);
    s.crash();
    let id = s.dir.join("wal-id");
    let whole = std::fs::read(&id).unwrap();
    assert_eq!(whole.len(), 8, "the number is 8 bytes");
    for (bytes, fine) in [(vec![], false), (whole[..5].to_vec(), false), ([&whole[..], &[0]].concat(), false), (whole.clone(), true)] {
        std::fs::write(&id, &bytes).unwrap();
        let before = log_files(&s);
        let o = Command::new("timeout").arg("3").arg(Server::binary()).arg(&s.dir).arg(s.port.to_string()).arg(s.mode).output().unwrap();
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        // 124: it ran until it was stopped.
        assert_eq!(o.status.code() == Some(124), fine, "{} bytes: {text}", bytes.len());
        assert_eq!(std::fs::read(&id).unwrap(), bytes, "{} bytes: the number was changed", bytes.len());
        if !fine {
            assert!(text.contains("wal-id"), "{} bytes: it doesn't say what is wrong: {text}", bytes.len());
            assert!(log_files(&s) == before, "{} bytes: it changed the log", bytes.len());
        }
    }
}
/// Found by a review: a `wal-id` that is missing while the log has marks, here without `wal-end` as well. A crash can't cause that (`open_after` writes the number
/// before the first segment), only damage can, and a new number would turn off hole detection as one of the wrong length did. The
/// control: there is a log.
#[test]
fn review3_a_missing_number_beside_a_log_is_refused() {
    let mut s = Server::new("wal-id-gone", "delta");
    assert_eq!(exec(&mut s.client(), "a", "append /work/f 1").unwrap().0, 0);
    s.crash();
    let id = s.dir.join("wal-id");
    std::fs::remove_file(&id).unwrap();
    // The second witness gone too: the marks in the segments alone must tell.
    let _ = std::fs::remove_file(s.dir.join("wal-end"));
    let before = log_files(&s);
    assert!(!before.is_empty(), "the control: there is a log");
    let o = Command::new("timeout").arg("3").arg(Server::binary()).arg(&s.dir).arg(s.port.to_string()).arg(s.mode).output().unwrap();
    let text = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.code() != Some(124), "it started and drew a new number over a log that had one: exists {} {text}", id.exists());
    assert!(!id.exists() && log_files(&s) == before, "it changed the directory: {text}");
    assert!(text.contains("wal-id"), "it doesn't say what is wrong: {text}");
}
/// The control of the two tests above: with a damaged number taken for none (PK_WALID=damaged), or a log without its number read as
/// one that never had one (PK_WALID=missing), as before they were repaired, each test notices.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_log_that_loses_its_number_is_noticed() {
    let run = |fault: Option<&str>, test: &str, said: &str| {
        let mut c = Command::new(std::env::current_exe().unwrap());
        if let Some(f) = fault {
            c.env("PK_WALID", f);
        }
        let out = c.args(["--exact", test]).output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
        (out.status.success() && text.contains("1 passed"), text.contains(said))
    };
    for (f, test, said) in [
        ("damaged", "a_damaged_number_of_the_log_is_refused_and_left_alone", "0 bytes: "),
        ("missing", "review3_a_missing_number_beside_a_log_is_refused", "drew a new number over a log that had one"),
    ] {
        assert_eq!(run(None, test, said), (true, false), "{test} without the fault");
        assert_eq!(run(Some(f), test, said), (false, true), "{test} with {f}");
    }
}
/// The images of a machine in the log are read as this version lays them out, so a log that another layout wrote must not be read at
/// all: after a crash and an upgrade they would become a machine that never was. The template alone can't tell, as here it is ours.
#[test]
fn a_page_log_of_another_layout_is_refused() {
    if really("delta") == "tree" {
        return does_not_apply("the store has no such log");
    }
    let ours = snowglob_base_server::hub::state();
    // Engine and layout that the log names, and whether it can be read. Versions until December 2026 named the engine only.
    for (engine, layout, fine) in [
        ("snowglob-0.0/other", Some("state/6/other"), false),
        (snowglob_base_server::hub::ENGINE, Some("state/6/other"), false),
        ("snowglob-0.0/other", Some(ours), true),
        ("snowglob-0.0/other", None, true),
    ] {
        let mut s = Server::new("layout", "delta");
        assert_eq!(exec(&mut s.client(), "a", "append /work/f 1").unwrap().0, 0);
        s.crash();
        let mut images = vec![];
        let end = wal::scan(&s.dir, |_, b| {
            if b[0] == rec::IMAGE {
                images.push(b.to_vec())
            }
        })
        .unwrap();
        assert!(!images.is_empty());
        let w = wal::Wal::open(&s.dir, end, 1 << 20).unwrap();
        let mut e = wal::Enc(vec![rec::VERSION]);
        e.s(engine);
        layout.iter().for_each(|l| _ = e.s(l));
        w.append(&e.0);
        let last = images.iter().fold(0, |_, i| w.append(i));
        assert!(w.commit(last));
        w.stop();
        let before = log_files(&s);
        let o = Command::new("timeout").arg("3").arg(Server::binary()).arg(&s.dir).arg(s.port.to_string()).arg(s.mode).output().unwrap();
        let text = String::from_utf8_lossy(&o.stderr).into_owned();
        // 124: it ran until it was stopped.
        assert_eq!(o.status.code() == Some(124), fine, "{engine} {layout:?}: {text}");
        if !fine {
            assert!(text.contains("state/6/other") && text.contains(ours), "{text}");
            assert!(log_files(&s) == before, "it changed the log");
        }
    }
}

#[test]
fn a_long_log_is_opened_without_being_held_in_memory() {
    if really("delta") == "tree" {
        return does_not_apply("the store has no such log");
    }
    if let Err(e) = long_log_open_memory("long-log-open", false) {
        panic!("{e}");
    }
}

#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn opening_a_whole_long_log_is_noticed() {
    if really("delta") == "tree" {
        return does_not_apply("the store has no such log");
    }
    let e = long_log_open_memory("long-log-open-control", true).expect_err("the control found nothing");
    assert!(e.contains("peak RSS"), "{e}");
}

/// How much more memory a start takes for a long log than the same server takes for a short one. The peak of the whole process is
/// not the measure: it depends on the machine (allocator, kernel, huge pages), 13 MiB here and 40 MiB on CI's runners for the
/// same build, while what recovery holds is the difference. Half of the log is the bound: one segment and its records at a time
/// stay far below it (1.5 MiB more here), the whole log held at once (the control) is all of it more (66 MiB here).
fn long_log_open_memory(name: &str, whole: bool) -> Result<(), String> {
    let mut s = Server::new(name, "delta");
    assert_eq!(exec(&mut s.client(), "a", "append /work/f preserved").unwrap().0, 0);
    s.crash();
    let start = |s: &Server| {
        Server::start_with(&s.dir, s.port, "delta", |c| {
            if whole {
                c.env("PK_WALWHOLE", "1");
            }
        })
    };
    let peak_of = |s: &Server| {
        let status = std::fs::read_to_string(format!("/proc/{}/status", s.child.id())).unwrap();
        status.lines().find_map(|l| l.strip_prefix("VmHWM:")).unwrap().trim().trim_end_matches(" kB").parse::<u64>().unwrap()
    };
    // The same server, the same session, a short log.
    s.child = start(&s);
    let short = peak_of(&s);
    s.crash();
    pad_log(&s, 128);
    let bytes: u64 = std::fs::read_dir(&s.dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_str().and_then(wal::segment_of).is_some())
        .map(|e| e.metadata().map_or(0, |m| m.len()))
        .sum();
    assert!(bytes >= 64 << 20, "only {bytes} bytes of log");
    let opened = Instant::now();
    s.child = start(&s);
    let open_ms = opened.elapsed().as_secs_f64() * 1000.0;
    let peak = peak_of(&s);
    eprintln!("{name}: {bytes} bytes of log, open {open_ms:.1} ms, peak RSS {peak} KiB, {short} KiB with a short log");
    if peak > short + bytes / 2 / 1024 {
        return Err(format!("peak RSS {peak} KiB to open {bytes} bytes of log, {short} KiB with a short one"));
    }
    assert_eq!(exec(&mut s.client(), "a", "cat /work/f").unwrap().1, "preserved");
    Ok(())
}

#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
fn a_log_that_changes_between_recovery_reads_is_refused() {
    if really("delta") == "tree" {
        return does_not_apply("the store has no such log");
    }
    let mut s = Server::new("long-log-change", "delta");
    assert_eq!(exec(&mut s.client(), "a", "append /work/f preserved").unwrap().0, 0);
    s.crash();
    pad_log(&s, 1);
    let before = log_files(&s);
    let o = Command::new("timeout")
        .arg("3")
        .arg(Server::binary())
        .arg(&s.dir)
        .arg(s.port.to_string())
        .arg("delta")
        .env("PK_WALCHANGE", "1")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&o.stderr);
    assert!(!o.status.success() && o.status.code() != Some(124) && text.contains("changed while it was read"), "{text}");
    assert!(before == log_files(&s), "the log changed: {text}");
}

fn pad_log(s: &Server, records: usize) {
    let end = wal::scan(&s.dir, |_, _| ()).unwrap();
    let w = wal::Wal::open(&s.dir, end, 64 << 10).unwrap();
    let mut e = wal::Enc(vec![rec::OVER]);
    e.u(0);
    e.0.resize(512 << 10, 0);
    for _ in 0..records {
        let last = w.append(&e.0);
        assert!(w.commit(last));
    }
    w.stop();
    drop(w);
}

fn log_files(s: &Server) -> Vec<(std::ffi::OsString, Vec<u8>)> {
    let l = std::fs::read_dir(&s.dir).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().starts_with("wal-"));
    let mut l: Vec<_> = l.map(|e| (e.file_name(), std::fs::read(e.path()).unwrap())).collect();
    l.sort();
    l
}

// ---- attacks on stops and on clients that leave ----

// ---- copies of one machine across a restart ----

/// The server's live frames, as the console counts them: frames in use that have memory.
fn live_frames_kib(s: &Server) -> u64 {
    let mut c = s.client();
    let (st, b) = c.call("GET", "/api/console/stats", b"").unwrap();
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    J::parse(&b).unwrap().get("live_frames_kib").u64().unwrap()
}

/// One MiB whose 256 pages all have different contents, so that pages are shared only where they are the same page.
/// ASCII only: the test reads the file back through a JSON answer.
fn mi_b(f: usize) -> Vec<u8> {
    (0..256)
        .flat_map(|j| {
            let mut p = vec![b'a' + ((f + j) % 26) as u8; 4096];
            p[..8].copy_from_slice(format!("{:08}", f * 256 + j).as_bytes());
            p
        })
        .collect()
}

/// One machine with `mib` MiB of files, `n` copies of it, each with its own stored state, and a restart in between.
/// Returns the server's live frames before and after, and how long the start took.
fn copies_across_a_restart(name: &str, n: usize, mib: usize) -> (u64, u64, Duration) {
    let mut s = Server::new(name, "kept-delta");
    let mut c = s.client();
    assert_eq!(exec(&mut c, "p", "echo made").unwrap().0, 0);
    let (st, b) = c.call("PUT", "/v1/sessions/p/files?path=small", b"hello").unwrap();
    assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    for f in 0..mib {
        let (st, b) = c.call("PUT", &format!("/v1/sessions/p/files?path=f{f}"), &mi_b(f)).unwrap();
        assert_eq!(st, 200, "{}", String::from_utf8_lossy(&b));
    }
    // A fork call makes at most 256 copies.
    let mut made = 0;
    for (i, count) in [(0, n.min(256)), (1, n.saturating_sub(256))] {
        if count == 0 {
            continue;
        }
        let name = if i == 0 { "c" } else { "d" };
        let (st, j) = fork(&mut c, "p", &format!("{{\"session_id\":\"{name}\",\"count\":{count}}}"));
        assert_eq!(st, 200, "{j}");
        made += count;
    }
    assert_eq!(made, n);
    // Each copy runs a command, so that its own state is stored, as a copy that worked would have.
    for i in 1..=n {
        let copy = if i <= 256 { format!("c-{i}") } else { format!("d-{}", i - 256) };
        assert_eq!(exec(&mut c, &copy, "echo x").unwrap().0, 0, "copy {i}");
    }
    let before = live_frames_kib(&s);
    s.crash();
    let t0 = Instant::now();
    s.restart();
    let started = t0.elapsed();
    // Every copy is there with its own data, and one that writes changes no other.
    let mut c = s.client();
    for i in 1..=n {
        let copy = if i <= 256 { format!("c-{i}") } else { format!("d-{}", i - 256) };
        assert_eq!(exec(&mut c, &copy, "cat /work/small").unwrap().1, "hello", "copy {i} after the restart");
    }
    for (i, f) in [(1, 0), (n / 2 + 1, mib - 1), (n, 0)] {
        let copy = if i <= 256 { format!("c-{i}") } else { format!("d-{}", i - 256) };
        let got = exec(&mut c, &copy, &format!("cat /work/f{f}")).unwrap().1;
        assert_eq!(got.as_bytes(), &mi_b(f)[..], "copy {i}: its big file after the restart");
    }
    assert_eq!(exec(&mut c, "c-1", "append /work/small y").unwrap().0, 0);
    for other in ["p", "c-2"].into_iter().filter(|o| *o != "c-2" || n >= 2) {
        assert_eq!(exec(&mut c, other, "cat /work/small").unwrap().1, "hello", "a copy that writes changes {other}");
    }
    let after = live_frames_kib(&s);
    println!("COPIES {n} copies of {mib} MiB: {before} KiB before, {after} KiB after, start in {started:?}");
    (before, after, started)
}

/// Copies of one machine share its pages while the server runs, and a restart must keep that sharing. Before the repair
/// every copy read its own pages back at a start, and the server's frames after it were as many times its frames before as
/// there were copies (issue #176: with about 350 copies the server could not start within its memory). The scripted guest
/// keeps the pages of its files, so its frames are what the console counts; a real machine shares them the same way.
#[test]
fn copies_share_their_pages_after_a_restart() {
    let (before, after, _) = copies_across_a_restart("copies-shared", 50, 4);
    assert!(after < before * 2 + (16 << 10), "50 copies: {after} KiB after a restart against {before} KiB before");
}

/// The same with 350 copies, which could not start within their memory before the repair: each still answers, and the
/// frames after the start are those of one machine, not of 350.
#[test]
fn copies_share_their_pages_after_a_restart_350() {
    let (before, after, _) = copies_across_a_restart("copies-shared-350", 350, 1);
    assert!(after < before * 2 + (16 << 10), "350 copies: {after} KiB after a restart against {before} KiB before");
}

/// The measurements behind `copies_share_their_pages_after_a_restart`: the server's frames before and after a
/// restart, and how long the start took, at N = 1, 50 and 350 copies. Run by hand:
/// `cargo test --release -p snowglob-base-server --test server_store -- --ignored copies_across_a_restart_measures --nocapture`.
#[test]
#[ignore = "measures start time and memory at N = 1, 50 and 350; run by hand with --ignored --nocapture"]
fn copies_across_a_restart_measures() {
    for (n, mib) in [(1, 4), (50, 4), (350, 1)] {
        copies_across_a_restart(&format!("copies-measure-{n}"), n, mib);
    }
}
