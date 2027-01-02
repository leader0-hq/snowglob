//! End-to-end tests against a real server process running the scripted guest, on one subject:
//! the host and the walls of the server.
//! What all of them share is in serving/mod.rs. Until December 2026 they were one file, tests/server.rs.
#[allow(dead_code, unused_imports)]
mod serving;
use serving::*;

#[test]
fn every_thread_is_confined() {
    let s = Server::new("confined", "delta");
    exec(&mut s.client(), "a", "echo x").unwrap();
    let mut all = threads(s.child.id());
    assert!(all.len() > 4 && all.iter().all(|t| t.1 >= 1), "{all:?}");
    // A thread takes connections only after it has added its own filter; one that is just starting may be seen before.
    let done =
        |a: &[(String, u32)]| a.iter().filter(|t| t.0 == "http").count() >= 8 && a.iter().filter(|t| t.0 == "http").all(|t| t.1 >= 2);
    let t = Instant::now();
    while !done(&all) && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(20));
        all = threads(s.child.id());
        assert!(all.iter().all(|t| t.1 >= 1), "{all:?}");
    }
    assert!(done(&all), "{all:?}");
}

#[test]
fn the_server_and_front_reap_helpers_with_and_without_the_sandbox() {
    use std::os::unix::process::CommandExt;
    for (name, extra) in [
        ("sandbox", &[][..]),
        ("no-sandbox", &["--no-sandbox"][..]),
        ("multi-sandbox", &["--multi"][..]),
        ("multi-no-sandbox", &["--multi", "--no-sandbox"][..]),
    ] {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-reap-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Command::new(env!("CARGO_BIN_EXE_snowglob"));
        c.args(["serve", "--image", "127.0.0.1:1/x:1", "--listen", "127.0.0.1:0", "--data"]).arg(&dir).args(extra);
        c.stdout(Stdio::null()).stderr(Stdio::null()).process_group(0);
        let mut child = c.spawn().unwrap();
        let ignored = |pid: u32| {
            let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
            let mask = status.lines().find_map(|l| l.strip_prefix("SigIgn:")).and_then(|v| u64::from_str_radix(v.trim(), 16).ok());
            mask.is_some_and(|m| m & (1 << (libc::SIGCHLD - 1)) != 0)
        };
        let start = Instant::now();
        while child.try_wait().unwrap().is_none() && !ignored(child.id()) && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let reaping = ignored(child.id());
        let status = child.try_wait().unwrap();
        unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(reaping, "{name}: SIGCHLD was not ignored (status {status:?})");
    }
}

/// What the server and the front opened themselves before their walls stay theirs: the clean-up that goes before the walls closes
/// only regular files that the process was started with. It closed the server's memory of its guests (`memfd:frames`) and the
/// front's look at the host's memory (`/proc/meminfo`, the cgroup's files), and when the number was not taken again, Rust's close
/// of its own descriptor ended the process with "IO Safety violation: owned file descriptor already closed".
#[test]
fn what_a_server_opened_itself_stays_open_behind_its_walls() {
    let open = |s: &Server| -> Vec<String> {
        let fds = std::fs::read_dir(format!("/proc/{}/fd", s.child.id())).unwrap();
        fds.flatten().filter_map(|e| std::fs::read_link(e.path()).ok()).map(|l| l.display().to_string()).collect()
    };
    for (mode, own) in [("delta", "/memfd:frames"), ("multi", "/proc/meminfo")] {
        let s = Server::new(&format!("own-fds-{mode}"), mode);
        assert!(log_of(&s.dir).contains("confined"), "{mode}: {}", log_of(&s.dir));
        let fds = open(&s);
        assert!(fds.iter().any(|l| l.starts_with(own)), "{mode}: {own} is closed: {fds:?}\n{}", log_of(&s.dir));
    }
}

/// A server whose start was not noted (`Started::at_start`) doesn't know which descriptors it was started with, and so which it
/// must shut before its walls: it doesn't start, rather than go on with one that its walls would leave open. The switch
/// (PK_NOSTARTNOTE=1, hostile builds only) takes the note away.
#[test]
#[cfg_attr(not(feature = "hostile"), ignore = "needs the feature hostile: check.sh, step controls")]
fn a_server_that_does_not_know_what_it_was_started_with_does_not_start() {
    for mode in ["delta", "multi"] {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-nonote-{mode}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Command::new(fakeserve());
        c.arg(&dir).arg(free_port().to_string()).arg(mode).env("PK_NOSTARTNOTE", "1").stdout(Stdio::null()).stderr(Stdio::piped());
        let mut child = c.spawn().unwrap();
        let t = Instant::now();
        while child.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let ran = child.try_wait().unwrap().is_none();
        let _ = child.kill();
        let o = child.wait_with_output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!ran && !o.status.success() && e.contains("were not noted"), "{mode}: started without the note: {e}");
    }
}

/// Where the kernel has no Landlock, only an explicit choice starts the server.
#[test]
fn no_landlock_no_server() {
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-nolandlock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let port = free_port();
    let exe = fakeserve();
    let start = |more: &[&str], mode: &str| {
        let mut c = Command::new(&exe);
        c.arg(&dir).arg(port.to_string()).arg(mode).args(more).stdout(Stdio::null()).stderr(Stdio::piped());
        // SAFETY: plain system calls on local data between fork and exec.
        unsafe {
            c.pre_exec(|| {
                let f = |code: u32, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt: 0, jf, k };
                // landlock_create_ruleset fails with ENOSYS, everything else works.
                let mut p = [f(0x20, 0, 0), f(0x15, 1, 444), f(0x06, 0, 0x0005_0000 | libc::ENOSYS as u32), f(0x06, 0, 0x7fff_0000)];
                let g = libc::sock_fprog { len: 4, filter: p.as_mut_ptr() };
                libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
                match libc::syscall(libc::SYS_seccomp, 1, 0, &g) {
                    0 => Ok(()),
                    _ => Err(std::io::Error::last_os_error()),
                }
            });
        }
        c.spawn().unwrap()
    };
    for mode in ["delta", "multi"] {
        let o = start(&[], mode).wait_with_output().unwrap();
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && e.contains("--allow-no-landlock"), "{mode}: {e}");
    }
    let mut c = start(&["--allow-no-landlock"], "delta");
    let t = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(c.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
    c.kill().unwrap();
    c.wait().unwrap();
    // The broker of the outbound network asks the same question, and gets the operator's answer.
    std::fs::write(dir.join("rules.json"), "{}").unwrap();
    // SAFETY: a plain query.
    let user: &[&str] = if unsafe { libc::geteuid() } == 0 { &["--network-user", "54321"] } else { &[] };
    let (listen, data) = (format!("127.0.0.1:{port}"), dir.join("data").to_str().unwrap().to_string());
    let rules = dir.join("rules.json").to_str().unwrap().to_string();
    // No socket can have such a long name, so the server ends right after its broker started.
    let long = format!("/{}", "x".repeat(200));
    for lax in [true, false] {
        let mut args = vec!["serve", "--listen", &listen, "--data", &data, "--network", &rules, "--socket", &long];
        args.extend(user);
        args.extend(lax.then_some("--allow-no-landlock"));
        let (_, text) = snowglob_without(444, 0, libc::ENOSYS, &args);
        assert_eq!(text.contains("outbound network by"), lax, "{text}");
        assert!(lax || text.contains("--allow-no-landlock"), "{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// The operator's rules are taken only from a file that nobody but its owner may change: one that its group may change stops the
/// start, with the reason, and the same file without that right is taken.
#[test]
fn rules_that_others_may_change_stop_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-rules-mode-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("rules.json");
    std::fs::write(&rules, "{}").unwrap();
    // SAFETY: a plain query.
    let user: &[&str] = if unsafe { libc::geteuid() } == 0 { &["--network-user", "54321"] } else { &[] };
    let (listen, data) = (format!("127.0.0.1:{}", free_port()), dir.join("data").to_str().unwrap().to_string());
    // No socket can have such a long name, so the server ends right after its broker started.
    let long = format!("/{}", "x".repeat(200));
    for (mode, taken) in [(0o664, false), (0o644, true)] {
        std::fs::set_permissions(&rules, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut c = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_snowglob")));
        c.args(["serve", "--listen", &listen, "--data", &data, "--network", rules.to_str().unwrap(), "--socket", &long]);
        let o = c.args(user).arg("--allow-no-landlock").output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert!(!o.status.success(), "mode {mode:o}: {text}");
        assert_eq!(text.contains("outbound network by"), taken, "mode {mode:o}: {text}");
        assert_eq!(text.contains("rules.json: its group or anybody else may change it (mode 664); use chmod go-w"), !taken, "{text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Rules of another user than root or the server's are refused too, and the reason says how to give them to root. This is what an
/// operator meets who mounts the file into the container from a Docker run as a member of the group `docker`: it keeps its owner
/// of outside there.
#[test]
fn rules_of_another_user_stop_the_start_and_say_how_to_give_them_to_root() {
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } != 0 {
        return not_run("only root can give a file to another user");
    }
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-rules-owner-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let rules = dir.join("rules.json");
    std::fs::write(&rules, "{}").unwrap();
    let (listen, data) = (format!("127.0.0.1:{}", free_port()), dir.join("data").to_str().unwrap().to_string());
    let long = format!("/{}", "x".repeat(200));
    for (owner, taken) in [(1000, false), (0, true)] {
        std::os::unix::fs::chown(&rules, Some(owner), Some(owner)).unwrap();
        let mut c = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_snowglob")));
        c.args(["serve", "--listen", &listen, "--data", &data, "--network", rules.to_str().unwrap(), "--socket", &long]);
        let o = c.args(["--network-user", "54321", "--allow-no-landlock"]).output().unwrap();
        let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
        assert_eq!(text.contains("outbound network by"), taken, "user {owner}: {text}");
        let said = text.contains("rules.json: belongs to user 1000, not to root or to user 0")
            && text.contains("chmod go-w FILE && sudo chown root: FILE");
        assert_eq!(said, !taken, "user {owner}: {text}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a server of root leaves of root in the processes around it: all have a filter, the launcher of the broker only the capabilities to
/// make one its own user's and to end it, and the broker none. The starter of servers alone keeps them all, for its servers.
#[test]
fn every_process_of_a_server_has_a_filter_and_the_launcher_few_capabilities() {
    use std::os::unix::process::CommandExt;
    // SAFETY: a plain query.
    if unsafe { libc::geteuid() } != 0 {
        return not_run("only root has capabilities to keep, and can give a broker another user");
    }
    let of = |pid: u32, key: &str| {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        text.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix(':')).map(|v| v.split_whitespace().next().unwrap_or("").to_string())
    };
    let caps =
        |pid: u32| ["CapPrm", "CapBnd", "CapEff", "CapInh", "CapAmb"].map(|k| u64::from_str_radix(&of(pid, k).unwrap_or_default(), 16));
    let (may, bound) = (caps(std::process::id())[0].clone().unwrap(), caps(std::process::id())[1].clone().unwrap());
    // CHOWN, DAC_READ_SEARCH, KILL, SETGID and SETUID.
    let (kept, used) = (0b1110_0101, 1 << 5);
    fn below(pid: u32, all: &mut Vec<u32>) {
        all.push(pid);
        for t in std::fs::read_dir(format!("/proc/{pid}/task")).into_iter().flatten().flatten() {
            let kids = std::fs::read_to_string(t.path().join("children")).unwrap_or_default();
            kids.split_whitespace().for_each(|k| below(k.parse().unwrap(), all));
        }
    }
    for multi in [false, true] {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-launcher-{}-{multi}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rules = dir.join("rules.json");
        std::fs::write(&rules, "{}").unwrap();
        let port = free_port();
        let mut c = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_snowglob")));
        c.args(["serve", "--listen", &format!("127.0.0.1:{port}"), "--data", dir.join("data").to_str().unwrap()]);
        c.args(["--network", rules.to_str().unwrap(), "--network-user", "54321"]).args(multi.then_some("--multi"));
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let mut server = c.stdout(log.try_clone().unwrap()).stderr(log).process_group(0).spawn().unwrap();
        let t = Instant::now();
        let mut wrong = vec!["nothing was looked at".to_string()];
        // A process that has only just been started has its walls a moment later.
        while !wrong.is_empty() && t.elapsed() < Duration::from_secs(30) && server.try_wait().unwrap().is_none() {
            std::thread::sleep(Duration::from_millis(50));
            wrong.clear();
            let (mut all, mut launchers, mut brokers) = (vec![], 0, 0);
            below(server.id(), &mut all);
            for pid in all {
                let args = std::fs::read(format!("/proc/{pid}/cmdline")).unwrap_or_default();
                let args: Vec<_> = args.split(|b| *b == 0).collect();
                let who = String::from_utf8_lossy(&args[..args.len().min(3)].join(&b' ')).into_owned();
                if of(pid, "Seccomp").as_deref() != Some("2") {
                    wrong.push(format!("process {pid} ({who}) has no filter"));
                }
                if args.contains(&&b"net-broker"[..]) {
                    let launcher = args.contains(&&b"launch"[..]);
                    *if launcher { &mut launchers } else { &mut brokers } += 1;
                    let want = if launcher { [may & kept, bound & kept, may & used, 0, 0] } else { [0, bound & kept, 0, 0, 0] };
                    let (got, user) = (caps(pid).map(|c| c.unwrap_or(u64::MAX)), of(pid, "Uid"));
                    if got != want || user.as_deref() != Some(if launcher { "0" } else { "54321" }) {
                        wrong.push(format!("process {pid} ({who}): user {user:?}, permitted, bounding, effective, inheritable, ambient {got:x?}, not {want:x?}"));
                    }
                }
            }
            if (launchers, brokers) != (1, 1) {
                wrong.push(format!("{launchers} launchers and {brokers} brokers"));
            }
        }
        // SAFETY: the group of a child that is not waited for yet.
        unsafe { libc::kill(-(server.id() as i32), libc::SIGTERM) };
        server.wait().unwrap();
        let said = std::fs::read_to_string(dir.join("log")).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(wrong.is_empty(), "--multi {multi}: {wrong:#?}\n{said}");
    }
}

/// A refused Landlock policy is not the same as a kernel without Landlock: the override may not turn that failure into a start.
#[test]
fn a_refused_landlock_policy_stops_even_when_absence_is_allowed() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-landlock-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = dir.join("data").to_str().unwrap().to_string();
    let args = ["serve", "--listen", "127.0.0.1:0", "--data", &data, "--allow-no-landlock"];
    let (code, text) = snowglob_without(libc::SYS_landlock_restrict_self, 0, libc::EPERM, &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(2), "a refused policy did not end at startup: {text}");
    assert!(text.contains("the process that starts image helpers ended: Operation not permitted"), "{text}");
    assert!(!text.contains("panicked"), "a refused policy became a later panic: {text}");
    assert!(!text.contains("listening on"), "a refused policy started: {text}");
}

#[test]
fn a_refused_scope_policy_stops_multi_start() {
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-scope-refused-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = dir.join("data").to_str().unwrap().to_string();
    let args = ["serve", "--multi", "--listen", "127.0.0.1:0", "--data", &data, "--allow-no-landlock"];
    let mut c = snowglob_cmd(false, libc::SYS_landlock_restrict_self, 0, libc::EPERM, &args);
    c.stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let mut child = c.spawn().unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    if child.try_wait().unwrap().is_none() {
        let _ = child.kill();
    }
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    let o = child.wait_with_output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(o.status.code(), Some(2), "a refused scope policy did not stop startup: {text}");
    assert!(text.contains("Operation not permitted"), "{text}");
    assert!(!text.contains("listening on"), "a refused scope policy started: {text}");
}

/// A descriptor inherited across the start is shut before the walls go up, as far as the list of descriptors says. A list that could
/// not be read to its end says nothing: the start stops, and nothing listens with a file of the operator's open for writing.
#[test]
fn an_unread_descriptor_list_stops_the_start() {
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-fd-list-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = dir.join("data").to_str().unwrap().to_string();
    let stray = std::ffi::CString::new(dir.join("stray").to_str().unwrap()).unwrap();
    let args = ["serve", "--multi", "--listen", "127.0.0.1:0", "--data", &data];
    let mut c = snowglob_cmd(false, libc::SYS_getdents64, 0, libc::EPERM, &args);
    // SAFETY: plain calls between fork and exec; `stray` lives until the child has started.
    unsafe {
        c.pre_exec(move || {
            let fd = libc::open(stray.as_ptr(), libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT, 0o600);
            if fd < 0 || libc::dup2(fd, 9) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::close(fd);
            Ok(())
        });
    }
    c.stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0);
    let mut child = c.spawn().unwrap();
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(10));
    }
    // SAFETY: the group of the child, which it leads.
    unsafe { libc::kill(-(child.id() as i32), libc::SIGKILL) };
    let o = child.wait_with_output().unwrap();
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(!text.contains("listening on"), "it listens with an inherited descriptor it could not list: {text}");
    assert_eq!(o.status.code(), Some(2), "{text}");
    assert!(!text.contains("panicked"), "{text}");
}

/// The operator hears at the start how far Landlock guards the files: the host's version decides what it sees (emptying a file from 3 on,
/// ports from 4, signals and sockets of others from 6), and a server without any says so in other words.
/// The control is a host whose Landlock is hidden: there the version may not be named, or the line would be said whatever was reached.
#[test]
fn the_landlock_version_is_told() {
    let v = snowglob_net::walls::version().unwrap();
    if v < 1 {
        eprintln!("NOT RUN: tests/server_walls.rs: the_landlock_version_is_told: this host has no Landlock");
        return;
    }
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-llversion-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let data = dir.join("data").to_str().unwrap().to_string();
    let plain = ["serve", "--listen", "127.0.0.1:0", "--data", &data, "--allow-no-landlock"];
    // What the server says until it is confined and has said what it reached, or ends, or listens; then it is stopped.
    let start_as = |args: &[&str], with: u32, err: i32| {
        let log = dir.join("log");
        let mut c = snowglob_cmd(false, libc::SYS_landlock_create_ruleset, with, err, args);
        c.stdout(std::fs::File::create(&log).unwrap()).stderr(std::fs::File::options().append(true).open(&log).unwrap());
        let mut c = c.spawn().unwrap();
        let t = Instant::now();
        let done = |s: &str| ["Landlock version", "has no Landlock", "listening on"].iter().any(|w| s.contains(w));
        while !done(&std::fs::read_to_string(&log).unwrap()) && c.try_wait().unwrap().is_none() && t.elapsed() < Duration::from_secs(60) {
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = c.kill();
        c.wait().unwrap();
        std::fs::read_to_string(&log).unwrap()
    };
    let start = |with: u32, err: i32| start_as(&plain, with, err);
    // Nothing asks for 1 << 30 bytes: a host as it is.
    let text = start(1 << 30, libc::EINVAL);
    assert!(text.contains(&format!("Landlock version {v}")), "{text}");
    // What is said is what the rules that were made handle, not what the version could (a review): a server reaches any port, for
    // services and images, so its rules leave ports alone. The front's take them (from version 4).
    let line = |t: &str, who: &str| t.lines().find(|l| l.contains(&format!("{who} confined"))).unwrap_or_default().to_string();
    let said = line(&text, "the server");
    assert!(said.contains("files") && said.contains("any port"), "the server: {said}");
    if v >= 4 {
        let multi = ["serve", "--multi", "--listen", "127.0.0.1:0", "--data", &data, "--allow-no-landlock"];
        let said = line(&start_as(&multi, 1 << 30, libc::EINVAL), "the front");
        assert!(said.contains("no port") && !said.contains("any port"), "the front: {said}");
    } else {
        eprintln!("NOT RUN: tests/server_walls.rs: the_landlock_version_is_told: the front's ports need Landlock version 4");
    }
    let text = start(0, libc::ENOSYS);
    assert!(!text.contains("Landlock version") && text.contains("has no Landlock"), "control: {text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// `snowglob` on a host where the system call `nr` fails with `err`, if its second argument has the bits `with`;
/// for mmap and madvise the third, the rights or the advice.
/// 0 instead of a call: another program answers calls of this process already, as some container managers do.
fn snowglob_without(nr: i64, with: u32, err: i32, args: &[&str]) -> (Option<i32>, String) {
    snowglob_as(false, nr, with, err, args)
}
/// The same; `plain`: without any capability, as an ordinary user is.
fn snowglob_as(plain: bool, nr: i64, with: u32, err: i32, args: &[&str]) -> (Option<i32>, String) {
    let o = snowglob_cmd(plain, nr, with, err, args).output().unwrap();
    (o.status.code(), format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
}
/// The same as a command to start.
fn snowglob_cmd(plain: bool, nr: i64, with: u32, err: i32, args: &[&str]) -> Command {
    let arg = if [libc::SYS_mmap, libc::SYS_madvise].contains(&nr) { 2 } else { 1 };
    snowglob_planted(plain, nr, &[(arg, with, with)], err, args)
}
/// `snowglob` where the system call `nr` is answered with `err` (0: as if it had worked, without doing it) if each of `when` holds: the
/// low half of this argument, masked, is this value.
fn snowglob_planted(plain: bool, nr: i64, when: &[(u32, u32, u32)], err: i32, args: &[&str]) -> Command {
    use std::os::unix::process::CommandExt;
    let when = when.to_vec();
    let mut c = Command::new(PathBuf::from(env!("CARGO_BIN_EXE_snowglob")));
    c.args(args);
    // SAFETY: plain system calls on local data between fork and exec.
    unsafe {
        c.pre_exec(move || {
            let f = |code: u32, jt: u8, jf: u8, k: u32| libc::sock_filter { code: code as u16, jt, jf, k };
            let all = f(0x06, 0, 0, 0x7fff_0000);
            // Room for three conditions: nothing is allocated between fork and exec.
            assert!(when.len() <= 3);
            let (mut p, mut n) = ([all; 13], 0);
            if nr != 0 {
                // What doesn't fit goes to the last step, which allows.
                let last = 3 + 3 * when.len();
                (p[0], p[1]) = (f(0x20, 0, 0, 0), f(0x15, 0, (last - 2) as u8, nr as u32));
                n = 2;
                for (arg, mask, value) in &when {
                    p[n] = f(0x20, 0, 0, 16 + 8 * arg);
                    p[n + 1] = f(0x54, 0, 0, *mask);
                    p[n + 2] = f(0x15, 0, (last - n - 3) as u8, *value);
                    n += 3;
                }
                p[n] = f(0x06, 0, 0, 0x0005_0000 | err as u32);
                n += 1;
            }
            let g = libc::sock_fprog { len: n as u16 + 1, filter: p.as_mut_ptr() };
            if plain {
                // exec gives them back to root unless none may be had at all.
                (0..64).for_each(|i| _ = libc::prctl(libc::PR_CAPBSET_DROP, i, 0, 0, 0));
                if libc::syscall(libc::SYS_capset, &[0x2008_0522u32, 0], &[0u32; 6]) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
            match libc::syscall(libc::SYS_seccomp, 1, if nr == 0 { 8 } else { 0 }, &g) {
                -1 => Err(std::io::Error::last_os_error()),
                // Whoever answers has to be there: a copy that outlives exec.
                fd if nr == 0 && libc::dup(fd as i32) < 0 => Err(std::io::Error::last_os_error()),
                _ => Ok(()),
            }
        });
    }
    c
}
/// With `--multi` other tenants' kernels run as the same user. Our filter lets nobody name them; that signals stay at home (Landlock from
/// Linux 6.12 on) is the wall behind it. Where that is missing, the operator hears of it.
#[test]
fn tenants_with_one_wall_of_two_are_told() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-scope-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // The port is taken, so that it ends by itself.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().to_string();
    let told = |hide: u32| {
        let args = ["serve", "--multi", "--listen", &port, "--data", dir.to_str().unwrap()];
        let (code, text) = snowglob_without(libc::SYS_landlock_create_ruleset, hide, libc::EINVAL, &args);
        assert!(code != Some(0) && text.contains("in use"), "{text}");
        text.contains("one wall of two") && text.contains("6.12")
    };
    // A set of rules of 24 bytes is one with scopes.
    assert!(told(24), "nothing was said");
    if snowglob_net::walls::version().unwrap() >= 6 {
        // Nothing asks for 1 << 30 bytes.
        assert!(!told(1 << 30), "said on a host that has it");
    } else {
        eprintln!("SKIPPED the control: this host has no scope for signals");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// What a host lacks is said in words, and nothing starts without it: neither with a panic later, nor without a word.
#[test]
fn the_host_is_checked() {
    let check = |nr, with, err, more: &[&str]| snowglob_without(nr, with, err, &[&["check"], more].concat());
    // A call that nobody makes: this host as it is.
    let (code, text) = check(9999, 0, 0, &[]);
    assert!(code == Some(0) && text.contains("snowglob runs here.\n"), "{text}");
    let (landlock, seccomp) = (libc::SYS_landlock_create_ruleset, libc::SYS_seccomp);
    for err in [libc::ENOSYS, libc::EOPNOTSUPP] {
        let (code, text) = check(landlock, 0, err, &[]);
        assert!(code == Some(1) && text.contains("NO WALL") && text.contains("--allow-no-landlock"), "{text}");
        assert!((err == libc::EOPNOTSUPP) == text.contains("lsm="), "{text}");
    }
    let (code, text) = check(landlock, 0, libc::ENOSYS, &["--allow-no-landlock"]);
    assert!(code == Some(0) && text.contains("WITHOUT a wall"), "{text}");
    // Refused calls are not a kernel without Landlock: a server does not start there with the flag either, and neither says the check.
    for more in [&[][..], &["--allow-no-landlock"]] {
        let (code, text) = check(landlock, 0, libc::EPERM, more);
        let line = text.lines().find(|l| l.contains("(Landlock)")).unwrap_or_default();
        assert!(code == Some(1) && line.starts_with("IMPOSSIBLE") && line.contains("not the fix"), "{more:?}: {text}");
    }
    // Setting a filter at all.
    let (code, text) = check(seccomp, 0, libc::EPERM, &[]);
    assert!(code == Some(1) && text.contains("snowglob cannot run here"), "{text}");
    #[cfg(feature = "native")]
    {
        let dir = std::env::temp_dir().join(format!("snowglob-e2e-check-{}", std::process::id()));
        let port = format!("127.0.0.1:{}", free_port());
        // Notifications, but no other filter; and what the engine needs besides.
        for (nr, with, err, word) in [
            (0, 0, 0, "another program already"),
            (seccomp, 8, libc::EINVAL, "seccomp notifications"),
            // No process can be started any more, so nothing can be tried: the C libraries use different calls.
            (if cfg!(target_env = "musl") { libc::SYS_fork } else { libc::SYS_clone }, 0, libc::EAGAIN, "ulimit -u"),
            (libc::SYS_fcntl, 10, libc::EINVAL, "is interrupted when its time is up"),
            (libc::SYS_pidfd_send_signal, 0, libc::ENOSYS, "pidfd_send_signal"),
            (libc::SYS_close_range, 0, libc::ENOSYS, "close_range"),
            (libc::SYS_madvise, 9, libc::EINVAL, "MADV_REMOVE"),
            (libc::SYS_memfd_create, 0, libc::EACCES, "memfd_create"),
        ] {
            let serve = ["serve", "--listen", &port, "--data", dir.to_str().unwrap()];
            for args in [&["check"][..], &serve] {
                let (code, text) = snowglob_without(nr, with, err, args);
                assert!(code == Some(1) && text.contains(word) && !text.contains("panicked"), "{word}, {args:?}: {code:?} {text}");
            }
        }
        // A service whose filter has no @privileged calls: nothing to give up, so not being allowed to is no harm. Whoever holds
        // capabilities has to be able to.
        let (code, text) = snowglob_as(true, libc::SYS_capset, 0, libc::EPERM, &["check"]);
        assert!(code == Some(0) && text.contains("snowglob runs here"), "{text}");
        // SAFETY: a plain call.
        if unsafe { libc::geteuid() } == 0 {
            let (code, text) = check(libc::SYS_capset, 0, libc::EPERM, &[]);
            assert!(code == Some(1) && text.contains("capset"), "{text}");
            // Root gives up root's rights, and then can't write what belongs to others.
            assert!(check(9999, 0, 0, &[]).1.contains("started as root"));
            std::fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::chown(&dir, Some(54321), Some(54322)).unwrap();
            let (code, text) = snowglob_without(9999, 0, 0, &["serve", "--listen", &port, "--data", dir.to_str().unwrap()]);
            assert!(code == Some(1) && text.contains("setpriv --reuid 54321 --regid 54322"), "{code:?} {text}");
        }
        // What MemoryDenyWriteExecute=yes does to a service: nothing is writable and executable at once.
        let (code, text) = snowglob_without(libc::SYS_mmap, 6, libc::EPERM, &["check"]);
        assert!(code == Some(0) && text.contains("limited") && text.contains("Node and Java"), "{text}");
        // Linux before 6.6 wakes the other side on any processor.
        let (code, text) = check(libc::SYS_ioctl, 0x4008_2104, libc::EINVAL, &[]);
        assert!(code == Some(0) && text.contains("slower "), "{text}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The lines of a check between the kernel's name and the verdict.
fn lines_of(text: &str) -> Vec<&str> {
    let all: Vec<&str> = text.lines().collect();
    assert!(all.len() > 3 && all.last().unwrap().starts_with("snowglob "), "{text}");
    all[1..all.len() - 1].to_vec()
}
/// Each line of the check has a failure of its own planted, by a filter that answers the call behind it. That line must report it, and no
/// other may: an operator who is sent to the wrong wall changes the wrong setting (#274). A line that can't be tried without what failed
/// says "not tried" and no more.
/// Not planted, since no call stands behind them: the processor's fsgsbase, and the clocks' file in /sys.
#[test]
#[cfg(feature = "native")]
fn each_line_of_the_check_reports_its_own_failure_and_no_other() {
    use libc::*;
    let check = |nr, when: &[(u32, u32, u32)], err| {
        let mut c = snowglob_planted(false, nr, when, err, &["check"]);
        // A bell whose signal couldn't be set sends this one, which would end a process just as well.
        // SAFETY: a plain call between fork and exec.
        unsafe { std::os::unix::process::CommandExt::pre_exec(&mut c, || Ok(_ = signal(SIGIO, SIG_IGN))) };
        let o = c.output().unwrap();
        assert!(o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
        (o.status.code(), String::from_utf8(o.stdout).unwrap())
    };
    let (code, sound) = check(9999, &[], 0);
    assert_eq!(code, Some(0), "this host as it is: {sound}");
    let fork = if cfg!(target_env = "musl") { SYS_fork } else { SYS_clone };
    const ALL: &[(u32, u32, u32)] = &[];
    let is = |arg, value| (arg, u32::MAX, value);
    // The C libraries give these numbers different types.
    let limit = |which: i32| is(1, which as u32);
    let (files, signals) = ("(Landlock)", "out of reach of signals");
    let (own, stops, memory) = ("our own process gives up", "are caught and answered by us", "under our control");
    let starts = "a confined process starts";
    let mut wrong = vec![];
    for (name, nr, when, err, state, line) in [
        ("no process", fork, ALL, EAGAIN, "IMPOSSIBLE", "we can start processes"),
        ("address space", SYS_prlimit64, &[limit(RLIMIT_AS as i32)], EPERM, "IMPOSSIBLE", "address space"),
        ("open files", SYS_prlimit64, &[limit(RLIMIT_NOFILE as i32)], EPERM, "IMPOSSIBLE", "open files"),
        ("no notifications", SYS_seccomp, &[is(1, 8)], EINVAL, "IMPOSSIBLE", stops),
        ("notifications wake anywhere", SYS_ioctl, &[is(1, 0x4008_2104)], EINVAL, "slower", stops),
        ("no code from memory files", SYS_mmap, &[is(2, 5), is(3, 1)], EPERM, "IMPOSSIBLE", "guests run code from memory files"),
        ("no code that changes", SYS_mmap, &[is(2, 7)], EPERM, "limited", "Node and Java"),
        ("no bell", SYS_fcntl, &[is(1, 10)], EINVAL, "IMPOSSIBLE", "is interrupted when its time is up"),
        ("clone with a descriptor", SYS_clone, &[(0, 0x1000, 0x1000)], EINVAL, "IMPOSSIBLE", memory),
        ("pidfd_send_signal", SYS_pidfd_send_signal, ALL, ENOSYS, "IMPOSSIBLE", memory),
        ("close_range", SYS_close_range, ALL, ENOSYS, "IMPOSSIBLE", memory),
        ("memfd_create", SYS_memfd_create, ALL, EACCES, "IMPOSSIBLE", memory),
        ("MADV_REMOVE", SYS_madvise, &[is(2, MADV_REMOVE as u32)], EINVAL, "IMPOSSIBLE", memory),
        ("the parent of the confined", SYS_prctl, &[is(0, PR_SET_PDEATHSIG as u32)], EPERM, "IMPOSSIBLE", starts),
        ("a bell that doesn't ring", SYS_fcntl, &[is(1, 10), is(2, SIGKILL as u32)], 0, "IMPOSSIBLE", "we can end the processes of guests"),
        ("nobody says that a process is gone", SYS_clone, &[is(0, (CLONE_FILES | SIGCHLD) as u32)], EPERM, "slower", "we notice when"),
        ("no filter", SYS_seccomp, &[is(0, 1), is(1, 0)], EPERM, "IMPOSSIBLE", own),
        ("a filter that doesn't hold", SYS_seccomp, &[is(0, 1), is(1, 0)], 0, "IMPOSSIBLE", own),
        ("no Landlock", SYS_landlock_create_ruleset, ALL, ENOSYS, "NO WALL", files),
        ("Landlock switched off", SYS_landlock_create_ruleset, ALL, EOPNOTSUPP, "NO WALL", files),
        ("Landlock forbidden", SYS_landlock_create_ruleset, ALL, EPERM, "IMPOSSIBLE", files),
        ("a rule refused", SYS_landlock_add_rule, ALL, EINVAL, "IMPOSSIBLE", files),
        ("a rule forbidden", SYS_landlock_add_rule, ALL, EPERM, "IMPOSSIBLE", files),
        ("rules for programs refused", SYS_landlock_restrict_self, ALL, EPERM, "IMPOSSIBLE", files),
        ("rules that don't hold", SYS_landlock_restrict_self, ALL, 0, "NO WALL", files),
        ("few threads", SYS_prlimit64, &[limit(RLIMIT_NPROC as i32)], EPERM, "limited", "room for many programs"),
        ("started as root", SYS_geteuid, ALL, 0, "limited", "started as root"),
    ] {
        let (code, text) = check(nr, when, err);
        let (sound, got) = (lines_of(&sound), lines_of(&text));
        let found: Vec<_> = got.iter().filter(|l| l.contains(line)).collect();
        if !found.iter().any(|l| l.starts_with(state)) {
            wrong.push(format!("{name}: its own line doesn't say {state}: {found:?}"));
        }
        for l in got.iter().filter(|l| !l.contains(line) && !l.starts_with("not tried ")) {
            if !sound.contains(l) {
                wrong.push(format!("{name}: another line reports it: {l}"));
            }
        }
        // Every line of a sound host is there with some answer, and none is called untried where all that it needs is there.
        for l in &sound {
            let what = l[12..].split(": ").next().unwrap();
            if !got.iter().any(|l| l.contains(what)) {
                wrong.push(format!("{name}: a line is gone: {what}"));
            }
        }
        let bad = ["IMPOSSIBLE", "NO WALL"].contains(&state);
        if code != Some(bad as i32) || state != "IMPOSSIBLE" && text.contains("not tried ") {
            wrong.push(format!("{name}: exit code {code:?}: {text}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    // A signal that gets out is a wall less on hosts that have the scope.
    if snowglob_net::walls::version().unwrap() >= 6 {
        let (code, text) = check(SYS_kill, ALL, 0);
        let (sound, got) = (lines_of(&sound), lines_of(&text));
        let other: Vec<_> = got.iter().filter(|l| !sound.contains(l)).collect();
        assert!(code == Some(0) && other.len() == 1 && other[0].starts_with("limited") && other[0].contains(signals), "{text}");
    } else {
        eprintln!("NOT RUN: tests/server_walls.rs: each_line_of_the_check: the line on signals, which needs Landlock version 6");
    }
    // Only who holds capabilities has to be able to give them up.
    // SAFETY: a plain call.
    if unsafe { geteuid() } == 0 {
        let (code, text) = check(SYS_capset, ALL, EPERM);
        let sound = lines_of(&sound);
        for l in lines_of(&text).iter().filter(|l| !l.contains("capset fails") && !l.starts_with("not tried ")) {
            assert!(sound.contains(l), "capset: another line reports it, {l:?}: {text}");
        }
        assert!(code == Some(1) && text.contains("capset fails"), "{text}");
    } else {
        eprintln!("NOT RUN: tests/server_walls.rs: each_line_of_the_check: the line on capset, which needs root");
    }
}
/// Host settings that narrow what the server relies on (docs/OPERATING.md, "Host settings"): the check gives its advice for each one that
/// is open and stays quiet for each one that is narrow, and neither changes its verdict. What a trial finds is planted by a filter that
/// answers the trial's call: 0 where it worked (without doing it), EPERM or EACCES where it was refused. The narrow answer goes against
/// this host where it is open (kernel.perf_event_paranoid 1 here): the trial decides, not the setting. Without capabilities, since the
/// check tries only then. kernel.kptr_restrict (as the trial reads /proc/kallsyms) and kernel.yama.ptrace_scope are read, not tried:
/// their lines are held against the files as this test reads them.
#[test]
fn the_check_advises_each_open_host_setting_and_is_quiet_for_a_narrow_one() {
    use libc::*;
    use snowglob_base_server::check::settings::{self, PERF_CLOEXEC};
    let args = ["check", "--no-sandbox"];
    let advice = |text: &str| text.lines().filter(|l| l.starts_with("advice ")).map(String::from).collect::<Vec<_>>();
    let (code, text) = snowglob_as(true, 9999, 0, 0, &args);
    let sound = advice(&text);
    let mut wrong = vec![];
    let uprobes = std::path::Path::new("/sys/bus/event_source/devices/uprobe/type").exists();
    let is = |arg, value: usize| (arg, u32::MAX, value as u32);
    for (what, nr, when, refused) in [
        (settings::PERF, SYS_perf_event_open, &[is(4, PERF_CLOEXEC)][..], EACCES),
        (settings::UPROBES, SYS_perf_event_open, &[is(4, 0)], EACCES),
        (settings::USERNS, SYS_unshare, &[], EPERM),
        (settings::BPF, SYS_bpf, &[], EPERM),
        (settings::DMESG, SYS_syslog, &[], EPERM),
        (settings::USERFAULTFD, SYS_userfaultfd, &[], EPERM),
    ] {
        if what == settings::UPROBES && !uprobes {
            eprintln!("NOT RUN: tests/server_walls.rs: the_check_advises_each_open_host_setting: uprobes, which this kernel doesn't have");
            continue;
        }
        let run = |err| {
            let o = snowglob_planted(true, nr, when, err, &args).output().unwrap();
            (o.status.code(), advice(&String::from_utf8_lossy(&o.stdout)))
        };
        let others = |v: &[String]| v.iter().filter(|l| !l.contains(what)).cloned().collect::<Vec<_>>();
        let (open_code, open) = run(0);
        if open.iter().filter(|l| l.contains(what)).count() != 1 || others(&open) != others(&sound) || open_code != code {
            wrong.push(format!("{what}, open: {open_code:?} {open:#?}"));
        }
        let (narrow_code, narrow) = run(refused);
        // /dev/userfaultfd opened to others is advised whatever the trial says.
        let dev = std::fs::metadata("/dev/userfaultfd").is_ok_and(|m| {
            use std::os::unix::fs::MetadataExt;
            m.mode() & 0o006 != 0 || m.uid() != 0
        });
        if what == settings::USERFAULTFD && dev {
            eprintln!("NOT RUN: tests/server_walls.rs: the_check_advises_each_open_host_setting: userfaultfd narrow, /dev/userfaultfd is open here");
        } else if narrow.iter().any(|l| l.contains(what)) || others(&narrow) != others(&sound) || narrow_code != code {
            wrong.push(format!("{what}, narrow: {narrow_code:?} {narrow:#?}"));
        }
    }
    // A kernel without Landlock, or with it switched off.
    let o = snowglob_planted(true, SYS_landlock_create_ruleset, &[], ENOSYS, &args).output().unwrap();
    let missing = advice(&String::from_utf8_lossy(&o.stdout));
    if !missing.iter().any(|l| l.contains(settings::LANDLOCK) && l.contains("no Landlock")) {
        wrong.push(format!("Landlock missing: {missing:#?}"));
    }
    let version = snowglob_net::walls::version().unwrap();
    if sound.iter().any(|l| l.contains(settings::LANDLOCK)) != (version < 6) {
        wrong.push(format!("Landlock version {version}: {sound:#?}"));
    }
    if version < 6 {
        eprintln!("NOT RUN: tests/server_walls.rs: the_check_advises_each_open_host_setting: quiet for Landlock version 6, this host has {version}");
    }
    let read = |p: &str| std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse::<i64>().ok());
    let said = |what| sound.iter().any(|l| l.contains(what));
    let kallsyms =
        std::fs::read_to_string("/proc/kallsyms").ok().and_then(|s| s.split_whitespace().next().map(|a| a.chars().any(|c| c != '0')));
    // The test holds capabilities and reads the addresses as root would; the check without them, as others do. So where kptr_restrict
    // is 0 this can't say which; where it is 1 or more, nobody without capabilities sees them.
    if read("/proc/sys/kernel/kptr_restrict").is_some_and(|k| k > 0) && said(settings::KPTR) {
        wrong.push(format!("kptr_restrict is narrow here: {sound:#?} ({kallsyms:?})"));
    }
    let scope = read("/proc/sys/kernel/yama/ptrace_scope");
    if said(settings::PTRACE) != scope.is_none_or(|s| s == 0) {
        wrong.push(format!("ptrace_scope {scope:?}: {sound:#?}"));
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// The check says "runs here" exactly where a server starts, for each Landlock call and each way to refuse it, with the flags that change
/// what a server needs. Before #274 the check made no rule, so a host that refuses `landlock_add_rule` was fine for it, and for no server.
#[test]
fn the_check_and_a_server_agree_about_landlock() {
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-agree-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut wrong = vec![];
    for nr in [9999, libc::SYS_landlock_create_ruleset, libc::SYS_landlock_add_rule, libc::SYS_landlock_restrict_self] {
        for err in [libc::EINVAL, libc::EPERM, libc::ENOSYS, libc::EOPNOTSUPP] {
            for flags in [&[][..], &["--allow-no-landlock"], &["--no-sandbox"]] {
                let (code, text) = snowglob_without(nr, 0, err, &[&["check"], flags].concat());
                // An image that isn't there: nothing is fetched for a server that only has to start.
                let serve = ["serve", "--listen", "127.0.0.1:0", "--image", "local:none", "--data", dir.to_str().unwrap()];
                let (starts, said) = serves(snowglob_cmd(false, nr, 0, err, &[&serve, flags].concat()));
                if (code == Some(0)) != starts {
                    wrong.push(format!("call {nr}, error {err}, {flags:?}: the check ends with {code:?}, the server starts: {starts}"));
                }
                if code != Some(0) && !text.contains("Landlock") {
                    wrong.push(format!("call {nr}, error {err}, {flags:?}: the check doesn't name Landlock"));
                }
                if nr == 9999 {
                    assert!(starts, "the control, a host as it is: {said}");
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
/// Whether this server comes up, and what it said until then. It is ended.
fn serves(mut c: Command) -> (bool, String) {
    let log = std::env::temp_dir().join(format!("snowglob-e2e-serves-{}", std::process::id()));
    let f = std::fs::File::create(&log).unwrap();
    let mut c = c.stdout(f.try_clone().unwrap()).stderr(f).spawn().unwrap();
    let t = Instant::now();
    loop {
        let said = std::fs::read_to_string(&log).unwrap();
        let ended = c.try_wait().unwrap();
        let up = said.contains("listening on");
        if up || ended.is_some() {
            let _ = c.kill();
            c.wait().unwrap();
            return (up, said);
        }
        assert!(t.elapsed() < Duration::from_secs(60), "neither up nor ended: {said}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// No thread at all at the start: it says why it ends, and has touched nothing.
#[test]
fn no_threads_at_the_start() {
    if !fail::POSSIBLE {
        return does_not_apply("a static server takes no faults");
    }
    let mut s = Server::new("fail-s", "delta");
    assert_eq!(exec(&mut s.client(), "a", "append /work/f 1").unwrap().0, 0);
    s.crash();
    let bad = Failing::new(&s.dir.with_extension("lib"));
    for rate in [1, 2, 2, 2, 2, 3, 3, 3, 3] {
        bad.set(Call::Thread, rate);
        let mut c = Command::new(Server::binary());
        c.arg(&s.dir).arg(s.port.to_string()).arg(s.mode).stdout(Stdio::null());
        c.stderr(std::fs::File::options().append(true).open(s.dir.with_extension("log")).unwrap());
        bad.command(&mut c);
        s.child = c.spawn().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        bad.set(Call::Thread, 0);
        // It ended, or it works.
        if s.child.try_wait().unwrap().is_none() {
            assert_eq!(exec(&mut s.client(), "a", "cat /work/f").unwrap().1, "1", "{}", log_of(&s.dir));
        }
        s.crash();
    }
    assert!(bad.count(Call::Thread).1 > 0, "no thread was refused: this shows nothing");
    assert!(!log_of(&s.dir).contains("panicked"), "a panic");
    s.restart();
    assert_eq!(exec(&mut s.client(), "a", "cat /work/f").unwrap().1, "1");
}

/// The socket of `--socket` answers a server behind its walls, which may make nothing beside it (`serve::tests`): it has its name
/// before them. One that a crash left is taken over by the next start.
#[test]
fn the_socket_answers_behind_the_walls_and_after_a_crash() {
    use std::io::BufRead;
    let mut s = Server::new("socket-walls", "delta");
    let at = s.dir.with_extension("sock");
    let _ = std::fs::remove_file(&at);
    let ready = |at: &std::path::Path| {
        let c = std::os::unix::net::UnixStream::connect(at).unwrap();
        c.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        let mut line = String::new();
        std::io::BufReader::new(c).read_line(&mut line).unwrap();
        line
    };
    for _ in 0..2 {
        s.crash();
        let a = at.clone();
        s.restart_with(|c| {
            c.env("FAKE_SOCKET", &a);
        });
        assert!(ready(&at).starts_with("{\"ready\":true"), "{}", log_of(&s.dir));
    }
}

/// A second start with the same `--socket` and data directory leaves the socket of the server that runs alone: it fails on the data
/// directory, which another server has, and the socket still answers that one. The name of a socket that answers is nobody's to take.
#[test]
fn a_second_start_leaves_the_socket_of_the_server_that_runs() {
    use std::io::BufRead;
    let mut s = Server::new("socket-second", "delta");
    let at = s.dir.with_extension("sock");
    let _ = std::fs::remove_file(&at);
    let ready = |at: &std::path::Path| -> std::io::Result<String> {
        let c = std::os::unix::net::UnixStream::connect(at)?;
        c.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
        let mut line = String::new();
        std::io::BufReader::new(c).read_line(&mut line)?;
        Ok(line)
    };
    s.crash();
    let a = at.clone();
    s.restart_with(|c| {
        c.env("FAKE_SOCKET", &a);
    });
    assert!(ready(&at).unwrap().starts_with("{\"ready\":true"), "{}", log_of(&s.dir));
    // The same data and socket, another port, as a second start by mistake.
    let log = std::fs::File::options().append(true).open(s.dir.with_extension("log")).unwrap();
    let mut second = std::process::Command::new(Server::binary())
        .arg(&s.dir)
        .arg(free_port().to_string())
        .arg("delta")
        .env("FAKE_SOCKET", &at)
        .stdout(std::process::Stdio::null())
        .stderr(log)
        .spawn()
        .unwrap();
    let t = std::time::Instant::now();
    while second.try_wait().unwrap().is_none() {
        // It waits up to 30 s for the other to end.
        assert!(t.elapsed().as_secs() < 60, "a second server on the same data directory runs");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let now = ready(&at);
    assert!(now.as_ref().is_ok_and(|l| l.starts_with("{\"ready\":true")), "the server that runs lost its socket: {now:?}");
}

/// The processes that the server starts before it confines itself (the parent of the confined processes, the starter of image
/// helpers) are started as the server runs: termination signals blocked, which the server waits for and ends by in order, rather
/// than ending at Ctrl-C before it, and as many descriptors as it may have. `run` did it in that order; `serve` started them first.
#[test]
fn what_the_server_starts_first_is_prepared_as_the_server() {
    use std::os::unix::process::CommandExt;
    let dir = std::env::temp_dir().join(format!("snowglob-e2e-prepared-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut c = Command::new(env!("CARGO_BIN_EXE_snowglob"));
    c.args(["serve", "--image", "127.0.0.1:1/x:1", "--listen", "127.0.0.1:0", "--data"]).arg(&dir);
    c.stdout(Stdio::null()).stderr(Stdio::null()).process_group(0);
    // Fewer descriptors at first than it may have, as a login shell gives: the server takes all it may.
    // SAFETY: plain calls on local data between fork and exec.
    unsafe {
        c.pre_exec(|| {
            let mut r = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut r);
            r.rlim_cur = r.rlim_cur.min(r.rlim_max / 2).min(1024);
            libc::setrlimit(libc::RLIMIT_NOFILE, &r);
            Ok(())
        });
    }
    let mut server = c.spawn().unwrap();
    let status = |pid: u32, key: &str| {
        let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
        s.lines().find_map(|l| l.strip_prefix(key)).and_then(|v| u64::from_str_radix(v.trim(), 16).ok())
    };
    let files = |pid: u32| {
        let l = std::fs::read_to_string(format!("/proc/{pid}/limits")).unwrap_or_default();
        l.lines().find(|l| l.starts_with("Max open files")).map(|l| l.split_whitespace().nth(3).unwrap_or("").to_string())
    };
    let children = |pid: u32| -> Vec<(u32, String)> {
        let all = std::fs::read_dir("/proc").unwrap().flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok());
        all.filter_map(|p| {
            let s = std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?;
            let (name, rest) = s.rsplit_once(") ")?;
            (rest.split(' ').nth(1)?.parse::<u32>().ok()? == pid).then(|| (p, name.rsplit_once('(').map_or("", |n| n.1).to_string()))
        })
        .collect()
    };
    // Ready when it ignores SIGCHLD, which it does when it confines itself, after both were started.
    let t = Instant::now();
    while status(server.id(), "SigIgn:").is_none_or(|m| m & (1 << (libc::SIGCHLD - 1)) == 0) && t.elapsed() < Duration::from_secs(20) {
        assert!(server.try_wait().unwrap().is_none(), "the server ended");
        std::thread::sleep(Duration::from_millis(10));
    }
    let (kids, ours) = (children(server.id()), files(server.id()));
    let wrong: Vec<_> = kids
        .iter()
        .map(|(p, n)| (n.clone(), status(*p, "SigBlk:").unwrap_or(0), files(*p)))
        .filter(|(_, blocked, f)| blocked & (1 << (libc::SIGINT - 1)) == 0 || blocked & (1 << (libc::SIGTERM - 1)) == 0 || *f != ours)
        .collect();
    // SAFETY: our own process group.
    unsafe { libc::kill(-(server.id() as i32), libc::SIGKILL) };
    let _ = server.wait();
    let _ = std::fs::remove_dir_all(&dir);
    assert!(kids.len() >= 2, "the parent of the confined processes and the starter of helpers: {kids:?}");
    assert!(wrong.is_empty(), "started otherwise than the server, which may have {ours:?} descriptors: {wrong:?}");
}
