//! API keys and tenants: the key file, which the server and `snowglob keys` share, and what a request shows for its sender. What the
//! keys are and may do is keys.rs, which reads no file.
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use crate::util::lock;
#[cfg(test)]
use std::time::Duration;

pub use crate::keys::{now_s, tenants_in, valid_name, Key, Keys, Limits, Pass};

pub use snowglob_base_edge::api::console::token as login_key;
pub use snowglob_base_edge::auth::{shown, signs_in, Shown, COOKIE};

pub use snowglob_base_edge::auth::{mark, mark_of, Mark};
/// The keys of one tenant, and the file they are kept in.
pub struct Auth {
    keys: Keys,
    path: Option<PathBuf>,
    seen: Mutex<Seen>,
}
#[derive(Default)]
struct Seen {
    mark: Option<Mark>,
    reported: Option<Mark>,
    reported_none: bool,
    existed: bool,
    missing: bool,
}
/// What a stored key may still grow by: `"active":false` is a byte longer than `true`, and its count of requests may get up to 19 digits.
const ROOM_PER_KEY: u64 = 32;
fn read_key_file(p: &Path) -> std::io::Result<(Mark, Vec<u8>)> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(p)?;
    let m = f.metadata()?;
    // The control of a test (PK_ANYKIND=1): what is opened as a key file counts as one, whatever it is.
    if !m.is_file() && snowglob_flake::switch("PK_ANYKIND").is_err() {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "key file is not a plain file"));
    }
    let mark = mark_of(&m).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "key file has no mark"))?;
    let mut b = vec![];
    f.take(snowglob_base_edge::keys::KEYS_MAX + 1).read_to_end(&mut b)?;
    if b.len() as u64 > snowglob_base_edge::keys::KEYS_MAX {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "key file is larger than 16 MiB"));
    }
    Ok((mark, b))
}
fn log_reload_error(e: &std::io::Error) {
    eprintln!("snowglob: key file is damaged; keeping the previous keys: {e}");
}
fn metadata_error(seen: &mut Seen, e: std::io::Error) -> std::io::Result<()> {
    if !seen.reported_none {
        log_reload_error(&e);
        seen.reported_none = true;
    }
    seen.existed = true;
    seen.missing = false;
    Err(e)
}
impl std::ops::Deref for Auth {
    type Target = Keys;
    fn deref(&self) -> &Keys {
        &self.keys
    }
}
impl Auth {
    pub fn open(dir: Option<&Path>, tenant: &str, limits: Limits) -> std::io::Result<Auth> {
        // A tenant's keys are apart from its data, where the front may read them and nothing else (`keys_of`).
        if let Some(d) = dir {
            snowglob_base_edge::front::move_keys(d, tenant)?;
            // Keys of an older tenant of this name are not this one's.
            snowglob_base_edge::front::claim_keys(d, tenant)?;
        }
        let path = dir.map(|d| snowglob_base_edge::front::keys_of(d, tenant));
        let a = Auth { keys: Keys::new(tenant, limits), path, seen: Mutex::new(Seen::default()) };
        a.reload()?;
        Ok(a)
    }
    pub fn first_start(&self) -> bool {
        if !self.keys.all().is_empty() {
            return false;
        }
        if self.path.is_none() {
            return true;
        }
        let seen = lock(&self.seen);
        !seen.existed && seen.missing
    }
    /// Pick up keys changed by `snowglob keys` while the server runs.
    pub fn reload(&self) -> std::io::Result<()> {
        let Some(p) = &self.path else { return Ok(()) };
        let mut seen = lock(&self.seen);
        match std::fs::metadata(p) {
            Ok(m) => {
                let Some(now) = mark_of(&m) else {
                    return metadata_error(&mut seen, std::io::Error::new(std::io::ErrorKind::InvalidData, "key file has no mark"));
                };
                if !seen.missing && seen.mark == Some(now) {
                    seen.reported_none = false;
                    return Ok(());
                }
                seen.reported_none = false;
                seen.existed = true;
                seen.missing = false;
                let loaded = read_key_file(p).and_then(|(mark, b)| self.keys.load(&b).map(|()| mark));
                match loaded {
                    Ok(mark) => {
                        seen.mark = Some(mark);
                        seen.reported = None;
                        Ok(())
                    }
                    Err(e) => {
                        if seen.reported != Some(now) {
                            log_reload_error(&e);
                            seen.reported = Some(now);
                        }
                        Err(e)
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if seen.missing {
                    return Ok(());
                }
                let existed = seen.existed;
                if existed {
                    self.keys.load(br#"{"keys":[]}"#)?;
                }
                *seen = Seen { existed, missing: true, ..Seen::default() };
                Ok(())
            }
            Err(e) => metadata_error(&mut seen, e),
        }
    }
    /// Write the counters, and whatever was added by `add`.
    pub fn save(&self) -> std::io::Result<()> {
        let new = self.keys.all();
        self.change(false, || {
            self.keys.keep_unstored(new);
            Ok(())
        })
    }
    /// A new key that is stored. If that fails there is none. It may manage if it is an admin key.
    pub fn make(&self, label: &str, admin: bool) -> std::io::Result<(String, Arc<Key>)> {
        self.make_with(label, admin, admin)
    }
    /// The same, saying whether it may manage.
    pub fn make_with(&self, label: &str, admin: bool, manage: bool) -> std::io::Result<(String, Arc<Key>)> {
        let mut made = None;
        let r = self.change(true, || {
            let live = self.keys.all().iter().filter(|k| !k.admin && k.expires_unix.is_none() && k.active.load(Relaxed)).count();
            if !admin && live >= self.keys.limits.max_keys {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    format!("limit of {} active keys reached", self.keys.limits.max_keys),
                ));
            }
            made = Some(self.keys.add_with(label, admin, manage, None));
            Ok(())
        });
        if let Err(e) = r {
            if let Some((_, k)) = &made {
                self.keys.forget(&k.id);
            }
            return Err(e);
        }
        made.ok_or_else(|| std::io::Error::other("the key file can't be read"))
    }
    pub fn revoke(&self, id: &str) -> std::io::Result<()> {
        self.change(false, || {
            self.keys.all().iter().filter(|k| k.id == id).for_each(|k| k.end());
            Ok(())
        })
    }
    /// The one way to write the key file. The server and `snowglob keys` both do, so whoever does waits for the other, takes what is there, changes
    /// that and puts it back: nothing that was made or revoked in between is lost. Never a file larger than its readers take (`KEYS_MAX`);
    /// a `new_key` leaves room for each key of the file to be revoked and to count its requests later, so that those still fit.
    fn change(&self, new_key: bool, f: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        let Some(p) = &self.path else {
            return f();
        };
        let mut seen = lock(&self.seen);
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d)?;
        }
        let l = crate::wal::create_private(&p.with_extension("lock"))?;
        // SAFETY: an open descriptor; closing it gives the lock back.
        while unsafe { libc::flock(l.as_raw_fd(), libc::LOCK_EX) } != 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() != std::io::ErrorKind::Interrupted {
                return Err(e);
            }
        }
        match read_key_file(p) {
            Ok((mark, b)) => {
                self.keys.load(&b)?;
                *seen = Seen { mark: Some(mark), existed: true, ..Seen::default() };
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && seen.existed => {
                self.keys.load(br#"{"keys":[]}"#)?;
                *seen = Seen { existed: true, missing: true, ..Seen::default() };
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                *seen = Seen { missing: true, ..Seen::default() };
            }
            Err(e) => return Err(e),
        }
        f()?;
        let body = self.keys.dump();
        let room = if new_key { ROOM_PER_KEY * self.keys.all().len() as u64 } else { 0 };
        if body.len() as u64 + room > snowglob_base_edge::keys::KEYS_MAX {
            return Err(std::io::Error::new(
                std::io::ErrorKind::FileTooLarge,
                format!("the key file would be larger than {} MiB", snowglob_base_edge::keys::KEYS_MAX >> 20),
            ));
        }
        crate::wal::write_atomic(p, body.as_bytes())?;
        self.keys.stored();
        *seen = Seen { mark: mark(p), existed: true, ..Seen::default() };
        Ok(())
    }
    /// Look at the file whenever a client comes with a key that nobody knows. For a thread that may open files.
    pub fn watch(&self) {
        loop {
            let n = self.keys.asked();
            let _ = self.reload();
            self.keys.answered(n);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys_limits_and_persistence() {
        let d = std::env::temp_dir().join(format!("snowglob-auth-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let l = Limits { rps: 10.0, burst: 3.0, in_flight: 2, max_keys: 5 };
        let a = Auth::open(Some(&d), "t", l).unwrap();
        let (s, k) = a.add("x", false, None);
        a.save().unwrap();
        assert!(!std::fs::read_to_string(d.join("keys.json")).unwrap().contains(&s[s.len() - 40..]));
        let p1 = a.admit(&k).unwrap();
        let _p2 = a.admit(&k).unwrap();
        assert_eq!(a.admit(&k).err(), Some(1.0)); // in flight
        drop(p1);
        assert!(a.admit(&k).err().unwrap() <= 0.1); // bucket empty
        let b = Auth::open(Some(&d), "t", l).unwrap();
        let k2 = b.lookup(&s).unwrap();
        assert!(b.lookup("nope").is_none());
        // The same file read for another tenant yields nothing.
        assert!(Auth::open(Some(&d), "other", l).unwrap().lookup(&s).is_none());
        k2.active.store(false, Relaxed);
        assert!(b.lookup(&s).is_none());
        std::fs::remove_dir_all(d).unwrap();
    }
    /// What is no plain file in the place of the key file is refused at once, by the server and by `snowglob keys`, which may be the
    /// operator's: a pipe that nobody writes to would hold both up for ever. The control (PK_ANYKIND=1): read without a look at what it is.
    #[test]
    fn a_key_file_that_is_no_plain_file_is_refused_at_once() {
        let d = std::env::temp_dir().join(format!("snowglob-auth-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        for kind in ["a pipe", "a directory", "a socket"] {
            let p = d.join(kind);
            match kind {
                "a pipe" => assert!(std::process::Command::new("mkfifo").arg(&p).status().unwrap().success()),
                "a directory" => std::fs::create_dir(&p).unwrap(),
                _ => drop(std::os::unix::net::UnixListener::bind(&p).unwrap()),
            }
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || tx.send(read_key_file(&p).map(|_| ())));
            let got = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_else(|_| panic!("{kind} is waited for"));
            assert!(got.is_err(), "{kind} was read as if it were a key file");
        }
        std::fs::remove_dir_all(&d).unwrap();
    }
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_pipe_taken_for_a_key_file_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ANYKIND", "1");
            }
            let o = c.args(["--exact", "auth::tests::a_key_file_that_is_no_plain_file_is_refused_at_once"]).output().unwrap();
            let text = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned();
            (o.status.success() && text.contains("1 passed"), text.contains("a pipe was read as if it were a key file"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// A key that `snowglob keys revoke` ended while the server runs stays ended when the server writes its counters next, also before
    /// it has noticed the change (second outside review, S5). The control: the server's memory written as it is, without the file
    /// read again first, brings the key back.
    #[test]
    fn a_revocation_beside_the_server_stays() {
        let d = std::env::temp_dir().join(format!("snowglob-auth-revoke-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let l = Limits { rps: 10.0, burst: 3.0, in_flight: 2, max_keys: 5 };
        let server = Auth::open(Some(&d), "t", l).unwrap();
        let (s, k) = server.make("x", false).unwrap();
        server.admit(&k).unwrap();
        // The command line, while the server runs.
        Auth::open(Some(&d), "t", l).unwrap().revoke(&k.id).unwrap();
        let file = d.join("keys.json");
        let revoked = std::fs::read(&file).unwrap();
        // The control first: the save reads the revocation into the memory.
        for control in [true, false] {
            std::fs::write(&file, &revoked).unwrap();
            if control {
                crate::wal::write_atomic(&file, server.keys.dump().as_bytes()).unwrap();
            } else {
                server.save().unwrap();
            }
            let again = Auth::open(Some(&d), "t", l).unwrap().lookup(&s).is_some();
            assert_eq!(again, control, "control {control}: the revoked key is good again");
        }
        std::fs::remove_dir_all(d).unwrap();
    }
    /// The server answers clients before every one of its threads has begun.
    #[test]
    fn a_key_names_its_tenant() {
        for t in ["acme", "admin", "admin_x", "a_b-c.d", "local"] {
            for admin in [false, true] {
                let a = Auth::open(None, t, Limits { rps: 1.0, burst: 1.0, in_flight: 1, max_keys: 1 }).unwrap();
                let (s, k) = a.add("x", admin, None);
                let (names, sure) = tenants_in(&s);
                assert!(names.contains(&t), "{s} of {t}: {names:?}");
                assert!(k.prefix.len() + 40 == s.len() && (t == "local" || sure || t == "admin"), "{s}");
                assert!(s.starts_with(if admin { "sg_admin_" } else { "sg_" }), "{s}");
                // A key of before 30 December 2026 has `mote` where a new one has `sg`, and names the same tenant until 1.0.
                let old = s.replacen("sg", "mote", 1);
                assert_eq!(tenants_in(&old), (names.clone(), sure), "{old}");
            }
        }
        // Older ones, and those of others, can be anybody's.
        for s in [
            format!("sg_{:048x}", 1),
            format!("sg_admin_{:048x}", 1),
            "sg_acme_123".into(),
            format!("mote_{:048x}", 1),
            format!("mote_admin_{:048x}", 1),
            "mote_acme_123".into(),
            "mote_../x_".to_string() + &"0".repeat(48),
            "".into(),
        ] {
            assert!(!tenants_in(&s).1, "{s}");
        }
    }
    #[test]
    fn a_new_key_waits_for_the_thread_that_looks() {
        let d = std::env::temp_dir().join(format!("snowglob-auth-look-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let l = Limits { rps: 10.0, burst: 3.0, in_flight: 2, max_keys: 5 };
        let server = Arc::new(Auth::open(Some(&d), "t", l).unwrap());
        let cli = Auth::open(Some(&d), "t", l).unwrap();
        let s = cli.add("x", false, None).0;
        cli.save().unwrap();
        // The control: a server that does not say that somebody will look refuses it.
        assert!(server.lookup(&s).is_none());
        server.will_watch();
        let w = server.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            w.watch()
        });
        assert!(server.lookup(&s).is_some());
        std::fs::remove_dir_all(d).unwrap();
    }

    fn test_dir(name: &str, multi: bool) -> (std::path::PathBuf, std::path::PathBuf) {
        let root = std::env::temp_dir().join(format!("snowglob-auth-{name}-{}-{}", std::process::id(), multi));
        let _ = std::fs::remove_dir_all(&root);
        let data = if multi { crate::front::tenant_dir(&root, "local") } else { root.clone() };
        std::fs::create_dir_all(&data).unwrap();
        (root, data)
    }
    fn test_limits(max_keys: usize) -> Limits {
        Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys }
    }

    #[test]
    fn a_removed_key_file_revokes_and_is_not_written_back() {
        for multi in [false, true] {
            let (root, data) = test_dir("removed", multi);
            let a = Auth::open(Some(&data), "local", test_limits(5)).unwrap();
            let (secret, _) = a.make("one", false).unwrap();
            let file = snowglob_base_edge::front::keys_of(&data, "local");
            std::fs::remove_file(&file).unwrap();
            a.reload().unwrap();
            assert!(a.lookup(&secret).is_none(), "multi {multi}: the removed file left its key active");
            a.save().unwrap();
            assert!(!file.exists(), "multi {multi}: a save wrote the removed file back");
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn the_cli_and_server_read_at_most_sixteen_mib() {
        const MAX: usize = snowglob_base_edge::keys::KEYS_MAX as usize;
        for multi in [false, true] {
            let (root, data) = test_dir("size", multi);
            Auth::open(Some(&data), "local", test_limits(5)).unwrap();
            let file = snowglob_base_edge::front::keys_of(&data, "local");
            let mut bytes = br#"{"keys":[]}"#.to_vec();
            bytes.resize(MAX, b' ');
            std::fs::write(&file, &bytes).unwrap();
            assert!(Auth::open(Some(&data), "local", test_limits(5)).is_ok(), "multi {multi}: the size control was refused");
            bytes.push(b' ');
            std::fs::write(&file, &bytes).unwrap();
            assert!(Auth::open(Some(&data), "local", test_limits(5)).is_err(), "multi {multi}: a larger file was read");
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn a_new_key_is_counted_under_the_file_lock() {
        for multi in [false, true] {
            let (root, data) = test_dir("limit", multi);
            let a = Auth::open(Some(&data), "local", test_limits(1)).unwrap();
            let b = Auth::open(Some(&data), "local", test_limits(1)).unwrap();
            let barrier = Arc::new(std::sync::Barrier::new(3));
            let mut threads = Vec::new();
            for (auth, label) in [(a, "one"), (b, "two")] {
                let barrier = barrier.clone();
                threads.push(std::thread::spawn(move || {
                    barrier.wait();
                    auth.make_with(label, false, false)
                }));
            }
            barrier.wait();
            let results = threads.into_iter().map(|t| t.join().unwrap()).collect::<Vec<_>>();
            assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1, "multi {multi}: both keys passed the limit");
            assert!(results.iter().any(|r| r.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)));
            let stored = Auth::open(Some(&data), "local", test_limits(1)).unwrap();
            assert_eq!(stored.all().len(), 1, "multi {multi}: the file has too many keys");
            std::fs::remove_dir_all(root).unwrap();
        }
    }
}
