//! Which tenant a connection of a server with several tenants is for. The front process looks at the first request of a
//! connection without consuming it, finds the tenant that its key belongs to and hands the connection itself to that tenant's
//! worker (the server's front.rs, which starts and confines the processes). The choice is only a hint: workers check every request.
//!
//! A cookie names its tenant itself, and anybody can write a name. So each worker gets a tag at its start, which only we can
//! make, and puts it into the cookies it gives out. A name without its tag is no name: whoever sends one is served like
//! somebody without a key, and can't tell whether there is such a tenant. A worker that was taken over knows its own tag only.
//! The tag doesn't say that the cookie still counts. That the worker knows, in memory, so without a worker none counts: a cookie
//! finds one that runs and starts none. A worker tells the front of each sign-in, before the cookie is given out, and when it is over (the server's
//! front.rs), with the key it was made with, and the front looks whether that key is good. A cookie that is over, or that nobody was given, is
//! a stranger's and reaches no worker but that of `local`. On a connection from before, its worker tells it nothing (`Api::at_home`).
use snowglob_glint::say;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::api::console::token as login_key;
use crate::auth::{mark_of, shown, signs_in, source, Mark, Shown};
use crate::http::{busy_reply, crowded, error_response, inspect, First, Request, PEEK, STRANGER_TIME};
use crate::json::J;
use crate::keys::KEYS_MAX;
use crate::util::{ct_eq, hex, hmac, lock, sha256};

const CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";

/// Where a tenant's data lives below the data directory of a server with several tenants. No
/// tenant's directory contains another's, because each worker may access all of its own.
pub fn tenant_dir(root: &Path, tenant: &str) -> PathBuf {
    root.join("tenants").join(tenant)
}
/// Where a tenant's keys are below the data directory of a server with several tenants: a directory of their own, apart from its data,
/// so that the front, which reads the keys of all tenants, can read nothing else of theirs. Landlock knows no rule for all files of one
/// name, and tenants come and go while the front runs, so only a directory for all of them can be given to it.
pub fn keys_dir(root: &Path) -> PathBuf {
    root.join("keys")
}
/// The key file of the server whose data is in `data`: in `keys_dir` for a tenant's (`tenant_dir`), beside its data otherwise.
pub fn keys_of(data: &Path, tenant: &str) -> PathBuf {
    match (data.file_name(), data.parent()) {
        (Some(n), Some(t)) if n == tenant && t.file_name().is_some_and(|t| t == "tenants") => match t.parent() {
            Some(root) => keys_dir(root).join(tenant).join("keys.json"),
            None => data.join("keys.json"),
        },
        _ => data.join("keys.json"),
    }
}
/// Beside a tenant's keys: the name of the mark in the tenant's directory that they were made for (`claim_keys`).
fn whose(keys: &Path) -> PathBuf {
    keys.with_file_name("of")
}
/// The mark that `whose` names, if it is one: 32 hex digits, read without following a link.
fn mark_named(keys: &Path) -> Option<String> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(whose(keys)).ok()?;
    let mut s = String::new();
    f.take(64).read_to_string(&mut s).ok()?;
    (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| format!(".keys-{s}"))
}
/// Whether the keys of the server whose data is in `data` are of the directory that is there now: a tenant's are only if the mark they
/// were made with is in it (`claim_keys`), which a directory made again under the same name hasn't, whatever its inode; those of a
/// server without tenants always are. A look at the mark, not into the file: the front may read nothing of the tenant's.
pub fn keys_belong(data: &Path, tenant: &str) -> bool {
    let keys = keys_of(data, tenant);
    keys == data.join("keys.json")
        || std::fs::symlink_metadata(data).is_ok_and(|m| m.is_dir())
            && mark_named(&keys).is_some_and(|m| std::fs::symlink_metadata(data.join(m)).is_ok_and(|m| m.is_file()))
}
/// Make a tenant's keys those of its directory as it is now, before they are read or written: keys made for an older directory of
/// the same name, or for none that is known, are taken away, and a new mark goes into the directory. For whoever writes them: the
/// tenant's server, `snowglob keys`.
pub fn claim_keys(data: &Path, tenant: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let keys = keys_of(data, tenant);
    if keys == data.join("keys.json") || keys_belong(data, tenant) {
        return Ok(());
    }
    if !std::fs::symlink_metadata(data)?.is_dir() {
        return Err(io::Error::other(format!("{}: not a directory", data.display())));
    }
    let dir = keys.parent().ok_or_else(|| io::Error::other("a key file without a directory"))?;
    std::fs::create_dir_all(dir)?;
    match std::fs::remove_file(&keys) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    // Not /dev/urandom: a confined worker may open no such file. The source of the keys' secrets, in the same process.
    let n = crate::keys::random::<16>();
    let nonce: String = n.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::File::options()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(data.join(format!(".keys-{nonce}")))?;
    std::fs::File::open(data)?.sync_all()?;
    let tmp = whose(&keys).with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    {
        let mut t = std::fs::File::options().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).mode(0o600).open(&tmp)?;
        t.write_all(nonce.as_bytes())?;
        t.sync_all()?;
    }
    std::fs::rename(&tmp, whose(&keys))?;
    std::fs::File::open(dir)?.sync_all()
}
/// At the start of a front, before it is confined: the keys of tenants that are gone go too.
pub fn sweep_keys(root: &Path) {
    for e in std::fs::read_dir(keys_dir(root)).into_iter().flatten().flatten() {
        let t = e.file_name();
        if !tenant_dir(root, &t.to_string_lossy()).is_dir() && e.file_type().is_ok_and(|f| f.is_dir()) {
            let _ = std::fs::remove_dir_all(e.path());
        }
    }
}
/// A key file that an older version kept beside a tenant's data goes to `keys_of` once: written whole there first, then taken away here.
/// A crash between the two leaves both, and the new one counts. It runs before the front is confined, with the rights of the whole
/// server, on files that a tenant's process may have made: no link is followed, and only a plain file of a key file's size is read.
pub fn move_keys(data: &Path, tenant: &str) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let (old, new) = (data.join("keys.json"), keys_of(data, tenant));
    if old == new || new.symlink_metadata().is_ok() {
        return Ok(());
    }
    let f = match std::fs::File::options().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&old) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if !(m.is_file() || any_kind()) || m.len() > KEYS_MAX {
        return Err(io::Error::other(format!("{} is not a key file", old.display())));
    }
    let mut b = Vec::new();
    f.take(KEYS_MAX + 1).read_to_end(&mut b)?;
    // They were made for the directory they are in.
    claim_keys(data, tenant)?;
    let dir = new.parent().ok_or_else(|| io::Error::other("a key file without a directory"))?;
    std::fs::create_dir_all(dir)?;
    let tmp = new.with_extension("moving");
    // What a crash left, or what somebody put there: a link is taken away, not followed.
    let _ = std::fs::remove_file(&tmp);
    let mut t = std::fs::File::options().write(true).create_new(true).custom_flags(libc::O_NOFOLLOW).mode(0o600).open(&tmp)?;
    t.write_all(&b)?;
    t.sync_all()?;
    std::fs::rename(&tmp, &new)?;
    std::fs::File::open(dir)?.sync_all()?;
    std::fs::remove_file(&old)?;
    let _ = std::fs::remove_file(old.with_extension("lock"));
    Ok(())
}
/// The control of a test (PK_ANYKIND=1): what is opened as a key file counts as one, whatever it is.
fn any_kind() -> bool {
    snowglob_flake::switch("PK_ANYKIND").is_ok()
}
/// What a worker reads from its link before anything else, and a cookie ends with.
pub const TAG: usize = 64;
/// The proof that we have named this tenant, for as long as this front runs.
pub fn tag(key: &[u8; 32], tenant: &str) -> String {
    hex(&hmac(key, tenant.as_bytes()))
}

/// A key that the front doesn't know, and that doesn't say for sure whose it is, costs a look at the files that it may be of, one each,
/// and if none has it one at the files of all tenants (`Keys::sweep`). That sweep is seldom (`Keys::sweep`), but whoever starts one
/// makes the front read every tenant's file. So each address may start `TURNS` of them at once and one more every `1 / TURNS_RATE`
/// seconds, and no more: one client can't have all files read again whenever that is allowed. The files that a key names are always
/// read, so no key that one of them has is refused.
const TURNS: f64 = 3.0;
const TURNS_RATE: f64 = 0.1;
/// So many addresses are remembered at most, a few hundred KiB. Whoever comes when all places are taken shares one allowance with
/// the others who do; those who had a place keep it.
const ADDRESSES: usize = 4096;
/// The turns that one address has left, and when.
#[derive(Clone, Copy)]
struct Left(f64, Instant);
impl Left {
    /// As many as there are at `now`.
    fn at(self, now: Instant) -> f64 {
        (self.0 + now.saturating_duration_since(self.1).as_secs_f64() * TURNS_RATE).min(TURNS)
    }
}
/// The turns of all addresses.
struct Turns {
    of: HashMap<u64, Left>,
    /// Of those who find no place.
    shared: Left,
    /// When places were last made free: at most once a second, as it takes a look at all.
    freed: Instant,
}
impl Turns {
    fn new(now: Instant) -> Turns {
        Turns { of: HashMap::new(), shared: Left(TURNS, now), freed: now }
    }
    /// One turn of `from`, if it has one left.
    fn take(&mut self, from: u64, now: Instant) -> bool {
        let new = !self.of.contains_key(&from);
        if new && self.of.len() >= ADDRESSES && now.saturating_duration_since(self.freed) >= Duration::from_secs(1) {
            self.freed = now;
            // All of whose turns are back is the same as one that never asked.
            self.of.retain(|_, l| l.at(now) < TURNS);
        }
        let l = if !new || self.of.len() < ADDRESSES { self.of.entry(from).or_insert(Left(TURNS, now)) } else { &mut self.shared };
        *l = Left(l.at(now), now);
        let yes = l.0 >= 1.0;
        if yes {
            l.0 -= 1.0;
        }
        yes
    }
}

/// Which tenant a key belongs to. Strangers may ask as often as they like, so nobody who has a good key waits for the disk on their account,
/// and what they cost doesn't grow with the number of tenants.
struct Keys {
    root: PathBuf,
    known: Mutex<Known>,
    /// When all tenants may be looked through again. Whoever does it holds this.
    due: Mutex<Instant>,
    /// Key files that were looked at, and sweeps over all of them, for the tests.
    looked: AtomicU64,
    swept: AtomicU64,
    /// Of each address, the sweeps it may start.
    turns: Mutex<Turns>,
}
#[derive(Default)]
struct Known {
    /// SHA-256 of a key -> tenant.
    by_hash: HashMap<String, String>,
    /// Tenant -> its key file, and the keys that it brought.
    files: HashMap<String, (Mark, Vec<String>)>,
    /// Tenant -> how often its file was read. Only of tenants that have had one.
    times: HashMap<String, u64>,
}
/// A key file that was read, and how often it had been before.
struct Look {
    times: u64,
    new: Option<(Mark, Vec<String>)>,
}
/// A key file and its mark. Only a plain file: at anything else we might wait for ever, or read what is another tenant's.
fn key_file(f: &Path) -> Option<(Mark, Vec<u8>)> {
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(f).ok()?;
    let m = f.metadata().ok().filter(|m| m.is_file() || any_kind())?;
    let mut b = vec![];
    f.take(KEYS_MAX + 1).read_to_end(&mut b).ok()?;
    Some((mark_of(&m)?, b))
}
impl Keys {
    fn new(root: PathBuf) -> Keys {
        let now = Instant::now();
        Keys {
            root,
            known: Mutex::default(),
            due: Mutex::new(now),
            looked: AtomicU64::new(0),
            swept: AtomicU64::new(0),
            turns: Mutex::new(Turns::new(now)),
        }
    }
    /// Look at this tenant's key file, if it isn't the one that we know. Only keys that are good count.
    fn read(&self, tenant: &str) {
        // Once more only if another one was done meanwhile: it may have seen an older file than we did, or a newer one.
        while self.look(tenant).is_some_and(|l| !self.put(tenant, l)) {}
    }
    fn look(&self, tenant: &str) -> Option<Look> {
        self.looked.fetch_add(1, Relaxed);
        // Before the first look at the file: what others saw until here can't be newer.
        let times = lock(&self.known).times.get(tenant).copied().unwrap_or(0);
        let f = keys_dir(&self.root).join(tenant).join("keys.json");
        // A tenant whose directory was taken away is gone, with its keys, which are kept apart from it (`keys_of`); and one made again
        // under its name is another, which none of them enters (`keys_belong`).
        let there = keys_belong(&tenant_dir(&self.root, tenant), tenant);
        let now = std::fs::symlink_metadata(&f).ok().filter(|m| there && m.is_file()).and_then(|m| mark_of(&m));
        if lock(&self.known).files.get(tenant).map(|f| &f.0) == now.as_ref() {
            return None;
        }
        let new = now.and_then(|_| key_file(&f)).map(|(mark, b)| {
            if b.len() as u64 > KEYS_MAX {
                say!(
                    tenant,
                    "keys",
                    "snowglob: the key file of tenant {tenant} is larger than {} MiB: its keys stay as they were",
                    KEYS_MAX >> 20
                );
                // As for a damaged file, below: its process keeps the keys it had (`Auth::reload`).
                return (mark, lock(&self.known).files.get(tenant).map(|f| f.1.clone()).unwrap_or_default());
            }
            // Only its own: its process skips the others (`Keys::load`), and its owner would get 401 from it.
            // The control of a test (PK_FOREIGNKEY=1): every key of the file counts, also another tenant's, as before.
            let any = snowglob_flake::switch("PK_FOREIGNKEY").is_ok();
            match crate::keys::active_hashes(&b, tenant, any) {
                Ok(good) => (mark, good),
                // Its process keeps the keys it had (`Keys::load`), and so does the front. Said once: this mark is not read again.
                Err(_) => {
                    say!(tenant, "keys", "snowglob: the key file of tenant {tenant} is damaged: its keys stay as they were");
                    (mark, lock(&self.known).files.get(tenant).map(|f| f.1.clone()).unwrap_or_default())
                }
            }
        });
        Some(Look { times, new })
    }
    /// What was seen counts from now on, unless somebody else has read the file since: then false.
    fn put(&self, tenant: &str, l: Look) -> bool {
        let mut k = lock(&self.known);
        if k.times.get(tenant).copied().unwrap_or(0) != l.times {
            return false;
        }
        k.times.insert(tenant.into(), l.times + 1);
        for h in k.files.remove(tenant).map(|f| f.1).unwrap_or_default() {
            if k.by_hash.get(&h).is_some_and(|t| t == tenant) {
                k.by_hash.remove(&h);
            }
        }
        if let Some(f) = l.new {
            for h in &f.1 {
                // A tenant's process writes its own file. It can't take over a key that another one has.
                k.by_hash.entry(h.clone()).or_insert_with(|| tenant.into());
            }
            k.files.insert(tenant.into(), f);
        }
        true
    }
    /// Look at the files of all tenants. That takes the longer the more there are, so it is done for a hundredth of the time at most;
    /// for a client at the address `from`, only if that address has a turn left (`Turns`), which it spends only on a sweep that is done.
    fn sweep(&self, from: Option<u64>) {
        // Whoever comes while another does it doesn't wait: that would be a way to keep all threads busy.
        let Ok(mut due) = self.due.try_lock() else { return };
        let t = Instant::now();
        if t < *due {
            return;
        }
        // The control of a test (PK_ANYTURN=1): anybody may start as many as they like, as before.
        if from.is_some_and(|a| !lock(&self.turns).take(a, t)) && snowglob_flake::switch("PK_ANYTURN").is_err() {
            return;
        }
        self.swept.fetch_add(1, Relaxed);
        for e in std::fs::read_dir(keys_dir(&self.root)).into_iter().flatten().flatten() {
            if let Some(n) = e.file_name().to_str().filter(|n| crate::api::valid_name(n)) {
                self.read(n);
            }
        }
        *due = Instant::now() + (t.elapsed() * 100).max(Duration::from_millis(100));
    }
    /// The tenant of `secret`, asked by the client at the address `from` (`Foreign::source`).
    fn tenant_of(&self, secret: &str, from: u64) -> Option<String> {
        let h = hex(&sha256(secret.as_bytes()));
        // Keys that we make say whose they are, and are nobody else's, whatever another file says and however early it was read.
        let (names, sure) = crate::keys::tenants_in(secret);
        let find = || lock(&self.known).by_hash.get(&h).filter(|t| !sure || names.contains(&t.as_str())).cloned();
        if let Some(t) = find() {
            // It may have been revoked since. Somebody who only has a key like that gets no process started.
            self.read(&t);
            return find();
        }
        // Keys can be new: then one file tells, or if it doesn't say which, at times those of all, as far as its address may.
        for &t in &names {
            self.read(t);
        }
        if !sure && find().is_none() {
            self.sweep(Some(from));
        }
        find()
    }
    /// Whether the key with this SHA-256 is a good one of `tenant` now.
    fn good(&self, tenant: &str, hash: &[u8; 32]) -> bool {
        self.read(tenant);
        let (h, k) = (hex(hash), lock(&self.known));
        k.by_hash.get(&h).is_some_and(|t| t == tenant) || k.files.get(tenant).is_some_and(|f| f.1.contains(&h))
    }
}
/// Which tenant a connection is for.
pub struct Tenants {
    root: PathBuf,
    /// Makes the tags. The starter has it too, nobody else.
    seal: [u8; 32],
    keys: Keys,
    /// The proxies that the operator named (`--proxy`): they say who the client is.
    proxies: Vec<IpAddr>,
}
impl Tenants {
    pub fn new(root: PathBuf, seal: [u8; 32]) -> Tenants {
        Tenants { keys: Keys::new(root.clone()), root, seal, proxies: vec![] }
    }
    /// Whose word on the client's address counts besides the connection's: that of these proxies, as the server's own (`--proxy`).
    pub fn trusting(mut self, proxies: Vec<IpAddr>) -> Tenants {
        self.proxies = proxies;
        self
    }
    /// Look at the key files of all tenants, as far as `Keys::sweep` may now.
    pub fn sweep(&self) {
        self.keys.sweep(None);
    }
    /// Whose request this is, if it shows that, and whether it shows a key that is good now. `from` is the address of the connection
    /// (`Foreign::source`). `signed_in(tenant, cookie)`: the SHA-256 of the key that this cookie was made with, if it counts by the word of
    /// the tenant's worker, one that runs.
    pub fn tenant(&self, r: &Request, from: u64, signed_in: impl Fn(&str, &str) -> Option<[u8; 32]>) -> Option<(String, bool)> {
        let from = source(r, from, &self.proxies);
        if signs_in(r) {
            // The control of a test (PK_TWICE=raw): the key is searched for in the bytes of the body, as S3 of the first outside
            // review found the front, so that the front and the server can read two different keys.
            if snowglob_flake::switch("PK_TWICE").is_ok_and(|v| v == "raw") {
                let b = std::str::from_utf8(&r.body).ok()?;
                let k = &b[["sg_", "mote_"].iter().find_map(|p| b.find(p))?..];
                return Some((self.keys.tenant_of(&k[..k.find('"').unwrap_or(k.len())], from)?, true));
            }
            return Some((self.keys.tenant_of(login_key(&J::parse(&r.body).ok()?)?, from)?, true));
        }
        match shown(r)? {
            Shown::Key(k) => Some((self.keys.tenant_of(k, from)?, true)),
            Shown::Cookie(c) => {
                let (t, proof) = named(c)?;
                // The control of a test (PK_COOKIENAME=1): the name is believed without its tag, as S1 of the first outside review found it.
                let ours = ct_eq(tag(&self.seal, t).as_bytes(), proof.as_bytes()) || snowglob_flake::switch("PK_COOKIENAME").is_ok();
                // The control of a test (PK_COOKIEOVER=1): the tag is enough, as before.
                let any = || snowglob_flake::switch("PK_COOKIEOVER").is_ok() || snowglob_flake::switch("PK_COOKIENAME").is_ok();
                let counts = || signed_in(t, c).is_some_and(|key| self.keys.good(t, &key)) || any();
                // The disk is asked only about names that we have given out. A deleted tenant's worker may still run.
                (ours && tenant_dir(&self.root, t).is_dir() && counts()).then(|| (t.to_string(), false))
            }
        }
    }
    /// Find the tenant of a connection, and `give` it to that tenant's process: `give(tenant, connection, start)` starts one if `start`
    /// and there is none, and otherwise says whether there was one. `signed_in`: see `tenant`.
    pub fn route(
        &self,
        mut s: TcpStream,
        signed_in: impl Fn(&str, &str) -> Option<[u8; 32]>,
        give: impl Fn(&str, &TcpStream, bool) -> io::Result<bool>,
    ) {
        // Bounded by the same deadline an unauthenticated body gets on a pool thread (`http::STRANGER_TIME`).
        let deadline = Instant::now() + STRANGER_TIME;
        let mut buf = vec![0; PEEK];
        let mut continued = false;
        let mut seen = 0;
        let mut pause = Duration::from_millis(1);
        let r = loop {
            let n = match s.peek(&mut buf) {
                Ok(0) => return,
                Ok(n) => n,
                Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {
                    if Instant::now() >= deadline {
                        return refuse(&mut s, &error_response(408, "request timed out", None));
                    }
                    continue;
                }
                Err(_) => return,
            };
            match inspect(&buf[..n]) {
                First::Ready(r) => break Some(r),
                First::Malformed => break None,
                First::TooLarge => return refuse(&mut s, &error_response(413, "request body too large", None)),
                First::Wait { expect } => {
                    // The control of a test (PK_SIGNIN411=1): a sign-in not whole at the first look is refused, as before.
                    if snowglob_flake::switch("PK_SIGNIN411").is_ok() {
                        return refuse(&mut s, &error_response(411, "length required", None));
                    }
                    if crowded() {
                        return refuse(&mut s, busy_reply());
                    }
                    if expect && !continued {
                        if s.write_all(CONTINUE).is_err() {
                            return;
                        }
                        continued = true;
                    }
                    if n > seen {
                        seen = n;
                        pause = Duration::from_millis(1);
                    }
                    let Some(left) = deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()) else {
                        return refuse(&mut s, &error_response(408, "request timed out", None));
                    };
                    if peer_gone(&s, left.min(pause)) {
                        // One last peek in case the body arrived together with the peer's FIN.
                        let Ok(m) = s.peek(&mut buf) else { return };
                        if m == 0 {
                            return;
                        }
                        match inspect(&buf[..m]) {
                            First::Ready(r) => break Some(r),
                            First::Malformed => break None,
                            First::TooLarge => return refuse(&mut s, &error_response(413, "request body too large", None)),
                            First::Wait { .. } => return,
                        }
                    }
                    pause = (pause * 2).min(Duration::from_millis(20));
                }
            }
        };
        // Without a usable credential there is still the site, and somebody has to say 400 or 401.
        let local = || ("local".to_string(), true);
        let from = s.peer_addr().map_or(0, |a| snowglob_dome::foreign::number(a.ip()));
        let (mut tenant, start) = r.and_then(|r| self.tenant(&r, from, signed_in)).unwrap_or_else(local);
        let mut given = give(&tenant, &s, start);
        if let Ok(false) = given {
            tenant = local().0;
            given = give(&tenant, &s, true);
        }
        if let Err(e) = given {
            say!(&tenant, "refused", "snowglob: tenant {tenant}: {e}");
            // Too little memory for another tenant is no secret of anybody's, and the client should know why it waits.
            if e.kind() == io::ErrorKind::OutOfMemory {
                return refuse(&mut s, &error_response(503, &e.to_string(), Some(1)));
            }
            refuse(&mut s, busy_reply());
        }
    }
}

/// The tenant a cookie names, and what is to prove it.
fn named(cookie: &str) -> Option<(&str, &str)> {
    let (t, proof) = (cookie.split_once('~')?.0, cookie.rsplit_once('~')?.1);
    crate::api::valid_name(t).then_some((t, proof))
}
/// Write a final refusal and drain unread bytes briefly so the client reads the reply instead of a reset.
fn refuse(s: &mut TcpStream, reply: &[u8]) {
    let _ = s.write_all(reply);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let mut tmp = [0u8; 4096];
    if crowded() {
        let _ = s.set_nonblocking(true);
        let _ = s.read(&mut tmp);
        return;
    }
    let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
    let end = Instant::now() + Duration::from_millis(200);
    let mut left = 2 * PEEK;
    while left > 0 && Instant::now() < end {
        let want = left.min(tmp.len());
        match s.read(&mut tmp[..want]) {
            Ok(0) => break,
            Ok(n) => left -= n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}
/// Wait up to `wait` for the peer to hang up without waking on unread peeked bytes.
fn peer_gone(s: &TcpStream, wait: Duration) -> bool {
    use std::os::fd::AsRawFd;
    let timeout = (wait.as_millis().min(i32::MAX as u128) as i32).max(1);
    let mut p = libc::pollfd { fd: s.as_raw_fd(), events: libc::POLLRDHUP, revents: 0 };
    // SAFETY: one valid pollfd entry referring to an open socket.
    let r = unsafe { libc::poll(&mut p, 1, timeout) };
    r > 0 && p.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::first;
    /// `n` tenants with a key file each, below a directory of its own.
    /// A tenant's keys are apart from its data, and a key file of an older version, beside the data, goes there once, whole.
    #[test]
    fn a_tenants_keys_are_apart_from_its_data() {
        let root = std::env::temp_dir().join(format!("snowglob-front-apart-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let d = tenant_dir(&root, "acme");
        assert_eq!(keys_of(&d, "acme"), root.join("keys/acme/keys.json"));
        // A server of one tenant, and a directory that is not that tenant's, keep the file beside the data.
        assert_eq!(keys_of(&root, "local"), root.join("keys.json"));
        assert_eq!(keys_of(&d, "other"), d.join("keys.json"));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("keys.json"), "older").unwrap();
        move_keys(&d, "acme").unwrap();
        assert_eq!(std::fs::read_to_string(keys_of(&d, "acme")).unwrap(), "older");
        assert!(!d.join("keys.json").exists(), "the old file stays beside the data");
        // Once there, a file beside the data (a crash after the copy) is not taken over the one that counts.
        std::fs::write(d.join("keys.json"), "stale").unwrap();
        move_keys(&d, "acme").unwrap();
        assert_eq!(std::fs::read_to_string(keys_of(&d, "acme")).unwrap(), "older");
        // A link that a tenant's process put where its key file was is not followed by the front, which may still read everything.
        let (e, secret) = (tenant_dir(&root, "bolt"), root.join("secret"));
        std::fs::create_dir_all(&e).unwrap();
        std::fs::write(&secret, "another tenant's").unwrap();
        std::os::unix::fs::symlink(&secret, e.join("keys.json")).unwrap();
        assert!(move_keys(&e, "bolt").is_err());
        assert!(!keys_of(&e, "bolt").exists(), "what the link pointed at was copied where the tenant may read it");
        // Nor one at the name it writes first.
        let c = tenant_dir(&root, "cove");
        std::fs::create_dir_all(&c).unwrap();
        std::fs::write(c.join("keys.json"), "cove's").unwrap();
        std::fs::create_dir_all(keys_of(&c, "cove").parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&secret, keys_of(&c, "cove").with_extension("moving")).unwrap();
        move_keys(&c, "cove").unwrap();
        assert_eq!(std::fs::read_to_string(&secret).unwrap(), "another tenant's", "written through a link");
        assert_eq!(std::fs::read_to_string(keys_of(&c, "cove")).unwrap(), "cove's");
        let _ = std::fs::remove_dir_all(&root);
    }
    /// A tenant's process may put anything where its key file is. What is no plain file is refused at once, by who moves an older file and
    /// by who reads the keys, without a byte of it taken for one: a pipe that nobody writes to would hold up the start of the front, and
    /// with it every tenant.
    #[test]
    fn a_key_file_that_is_no_plain_file_is_refused_at_once() {
        let root = std::env::temp_dir().join(format!("snowglob-front-kinds-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (i, kind) in ["a pipe", "a directory", "a socket"].into_iter().enumerate() {
            let t = format!("t{i}");
            let d = tenant_dir(&root, &t);
            std::fs::create_dir_all(&d).unwrap();
            let old = d.join("keys.json");
            match kind {
                "a pipe" => assert!(std::process::Command::new("mkfifo").arg(&old).status().unwrap().success()),
                "a directory" => std::fs::create_dir(&old).unwrap(),
                _ => drop(std::os::unix::net::UnixListener::bind(&old).unwrap()),
            }
            let (tx, rx) = std::sync::mpsc::channel();
            let (at, file) = (d.clone(), old.clone());
            std::thread::spawn(move || tx.send((move_keys(&at, &t).is_err(), key_file(&file).is_none())));
            let (left, unread) = rx.recv_timeout(Duration::from_secs(10)).unwrap_or_else(|_| panic!("{kind} is waited for"));
            assert!(left, "{kind} was moved as if it were a key file");
            assert!(unread, "{kind} was read as if it were a key file");
            assert!(old.symlink_metadata().is_ok_and(|m| !m.is_file()), "{kind} is gone or was replaced");
            assert!(!keys_of(&d, &format!("t{i}")).exists(), "{kind}: a key file was made of it");
        }
        std::fs::remove_dir_all(&root).unwrap();
    }
    /// The control of the test above: without a look at what was opened (PK_ANYKIND=1), a pipe is an empty key file.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_pipe_taken_for_a_key_file_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ANYKIND", "1");
            }
            let o = c.args(["--exact", "front::tests::a_key_file_that_is_no_plain_file_is_refused_at_once"]).output().unwrap();
            let text = String::from_utf8_lossy(&[o.stdout, o.stderr].concat()).into_owned();
            (o.status.success() && text.contains("1 passed"), text.contains("a pipe was moved as if it were a key file"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// A whole record of a key file, as `Keys::dump` writes it: the front refuses a file with fields missing, as the tenant's process does.
    fn record(hash: &str, tenant: &str) -> String {
        format!(
            "{{\"id\":\"key_{}\",\"sha256\":\"{hash}\",\"prefix\":\"sg_\",\"label\":\"test\",\"tenant\":\"{tenant}\",\"admin\":false,\"manage\":false,\"active\":true,\"requests\":0,\"created\":0}}",
            &hash[..12]
        )
    }
    fn tenants(name: &str, n: usize) -> PathBuf {
        let root = std::env::temp_dir().join(format!("snowglob-front-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for i in 0..n {
            let (t, d) = (format!("t{i}"), tenant_dir(&root, &format!("t{i}")));
            std::fs::create_dir_all(keys_of(&d, &t).parent().unwrap()).unwrap();
            std::fs::create_dir_all(&d).unwrap();
            claim_keys(&d, &t).unwrap();
            std::fs::write(keys_of(&d, &t), format!("{{\"keys\":[{}]}}", record(&hex(&sha256(format!("sg_{i:048x}").as_bytes())), &t)))
                .unwrap();
        }
        root
    }
    /// A tenant that is taken away (its directory, as the front sees it) goes with its keys: one made later under the same name is
    /// somebody else, whom none of them may enter. Before the keys were apart from the data they went with the directory.
    #[test]
    fn a_new_tenant_of_an_old_name_has_none_of_its_keys() {
        let root = tenants("same-name", 1);
        let key = format!("sg_{:048x}", 0);
        assert_eq!(Keys::new(root.clone()).tenant_of(&key, 1).as_deref(), Some("t0"));
        std::fs::remove_dir_all(tenant_dir(&root, "t0")).unwrap();
        assert_eq!(Keys::new(root.clone()).tenant_of(&key, 1), None, "a tenant that was taken away");
        // Another one, under the same name.
        std::fs::create_dir_all(tenant_dir(&root, "t0")).unwrap();
        assert_eq!(Keys::new(root.clone()).tenant_of(&key, 1), None, "a key of the tenant that was taken away enters the new one");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// Who read a key file before a key in it was revoked, and is slow, doesn't bring the key back when others know better.
    #[test]
    fn an_old_look_brings_no_revoked_key_back() {
        let root = tenants("old-look", 1);
        let (k, file) = (Keys::new(root.clone()), keys_of(&tenant_dir(&root, "t0"), "t0"));
        let key = format!("sg_{:048x}", 0);
        for known in [false, true] {
            if known {
                k.read("t0");
                assert_eq!(k.tenant_of(&key, 1).as_deref(), Some("t0"));
                // Another mark, so that the slow one has something to bring.
                std::fs::write(&file, std::fs::read_to_string(&file).unwrap() + " ").unwrap();
            }
            let good = std::fs::read(&file).unwrap();
            let slow = k.look("t0").expect("a file that isn't known");
            std::fs::write(&file, "{\"keys\":[]}").unwrap();
            k.read("t0");
            assert!(!k.put("t0", slow), "what is older than what we know counts");
            assert!(lock(&k.known).by_hash.is_empty(), "the revoked key is good again");
            assert_eq!(k.tenant_of(&key, 1), None);
            std::fs::write(&file, good).unwrap();
        }
        std::fs::remove_dir_all(root).unwrap();
    }
    /// Keys that nobody has cost the same with few tenants and with many: looking at every tenant's file for each would let a stranger keep
    /// the front busy. A key that names its tenant is looked for there and nowhere else.
    #[test]
    fn strangers_do_not_have_all_tenants_looked_through() {
        const N: usize = 3000;
        let root = tenants("strangers", N);
        let k = Keys::new(root.clone());
        k.sweep(None);
        let all = |since: u64| k.looked.load(Relaxed) - since;
        assert_eq!(all(0), N as u64);
        let (t, mut asked) = (Instant::now(), 0);
        while t.elapsed() < Duration::from_secs(1) {
            asked += 1;
            assert_eq!(k.tenant_of(&format!("sg_{:048x}", u64::MAX - asked), asked), None);
        }
        // Without a limit that knows how long it takes it was ten times in this second.
        // Each from an address of its own, as the turns of one would stop them before the sweep does (`Turns`).
        assert!(asked > 1000 && all(N as u64) <= asked + 3 * N as u64, "{asked} keys had {} files looked at", all(N as u64));
        let before = k.looked.load(Relaxed);
        for i in 0..1000 {
            assert_eq!(k.tenant_of(&format!("sg_t{i}_{:048x}", 7), 1), None);
        }
        assert!(all(before) <= 2000);
        // Those that are good are known, also without a name in them, and end with their file.
        assert_eq!(k.tenant_of(&format!("sg_{:048x}", 17), 1).as_deref(), Some("t17"));
        std::fs::remove_file(keys_of(&tenant_dir(&root, "t17"), "t17")).unwrap();
        assert_eq!(k.tenant_of(&format!("sg_{:048x}", 17), 1), None);
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A tenant's process writes its key file itself: what it puts there is no way to another's keys, nor to the front's memory.
    #[test]
    fn only_a_plain_key_file_of_a_sensible_size_counts() {
        let root = tenants("plain", 2);
        let (mine, other) = (keys_of(&tenant_dir(&root, "t0"), "t0"), keys_of(&tenant_dir(&root, "t1"), "t1"));
        std::fs::remove_file(&mine).unwrap();
        std::os::unix::fs::symlink(&other, &mine).unwrap();
        let k = Keys::new(root.clone());
        k.read("t0");
        assert_eq!(lock(&k.known).by_hash.len(), 0, "read another tenant's keys as its own");
        std::fs::remove_file(&mine).unwrap();
        let mut b = std::fs::read_to_string(&other).unwrap().replace("\"t1\"", "\"t0\"").into_bytes();
        b.resize(KEYS_MAX as usize + 1, b' ');
        std::fs::write(&mine, &b).unwrap();
        k.read("t0");
        assert_eq!(lock(&k.known).by_hash.len(), 0);
        // The control: one byte less counts.
        b.truncate(KEYS_MAX as usize);
        std::fs::write(&mine, &b).unwrap();
        k.read("t0");
        assert_eq!(lock(&k.known).by_hash.len(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A damaged key file changes nothing of what the front knew, as its tenant's process keeps the keys it had (`Keys::load`): not a
    /// file that isn't JSON, nor the records before a damaged one. The control: a good file that revokes the key counts.
    #[test]
    fn a_damaged_key_file_keeps_what_the_front_knew() {
        let root = tenants("damaged", 1);
        let mine = keys_of(&tenant_dir(&root, "t0"), "t0");
        let good = std::fs::read_to_string(&mine).unwrap();
        let key = format!("sg_{:048x}", 0);
        let k = Keys::new(root.clone());
        assert_eq!(k.tenant_of(&key, 1).as_deref(), Some("t0"));
        let revoked = good.replace("\"active\":true", "\"active\":false");
        for bad in
            [format!("{good},"), revoked.replace("]}", ",{\"id\":\"broken\"}]}"), good.replace("\"active\":true", "\"active\":\"true\"")]
        {
            std::fs::write(&mine, &bad).unwrap();
            k.read("t0");
            assert_eq!(k.tenant_of(&key, 1).as_deref(), Some("t0"), "{bad} changed the keys");
        }
        std::fs::write(&mine, &revoked).unwrap();
        k.read("t0");
        assert_eq!(k.tenant_of(&key, 1), None, "the control: a good revocation did not count");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A key file larger than 16 MiB is refused like a damaged one: the front keeps what it knew, as the tenant's process keeps the
    /// keys it had. The control: a good file of exactly 16 MiB that revokes the key counts.
    #[test]
    fn a_key_file_too_large_keeps_what_the_front_knew() {
        let root = tenants("too-large", 1);
        let mine = keys_of(&tenant_dir(&root, "t0"), "t0");
        let key = format!("sg_{:048x}", 0);
        let k = Keys::new(root.clone());
        assert_eq!(k.tenant_of(&key, 1).as_deref(), Some("t0"));
        let mut b = std::fs::read(&mine).unwrap();
        b.resize(KEYS_MAX as usize + 1, b' ');
        std::fs::write(&mine, &b).unwrap();
        k.read("t0");
        assert_eq!(k.tenant_of(&key, 1).as_deref(), Some("t0"), "a file too large dropped the keys");
        let mut b = String::from_utf8(std::fs::read(&mine).unwrap()).unwrap().replace("\"active\":true", "\"active\":false").into_bytes();
        b.truncate(KEYS_MAX as usize);
        std::fs::write(&mine, &b).unwrap();
        k.read("t0");
        assert_eq!(k.tenant_of(&key, 1), None, "the control: a good revocation of 16 MiB did not count");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A key counts for the tenant whose file has it only if it is that tenant's: its process skips the others (`Keys::load`), so the
    /// front would hand their owner's connections to a process that can only say 401. Here a copy of t1's key in t0's file, read
    /// first. The control: t1's key is t1's.
    #[test]
    fn a_key_of_another_tenant_in_a_file_does_not_count() {
        let root = tenants("copied", 2);
        let (mine, other) = (keys_of(&tenant_dir(&root, "t0"), "t0"), keys_of(&tenant_dir(&root, "t1"), "t1"));
        std::fs::write(&mine, std::fs::read(&other).unwrap()).unwrap();
        let k = Keys::new(root.clone());
        k.read("t0");
        k.read("t1");
        assert_eq!(k.tenant_of(&format!("sg_{:048x}", 1), 1).as_deref(), Some("t1"), "t0 took t1's key");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// The control of the test above: with every key of a file counted (PK_FOREIGNKEY=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_key_counted_for_another_tenant_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_FOREIGNKEY", "1");
            }
            let out = c.args(["--exact", "front::tests::a_key_of_another_tenant_in_a_file_does_not_count"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("t0 took t1's key"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// A key in our own format names its tenant, and goes nowhere else: also when another tenant's file has its hash and says that the
    /// key is its own, and is read first. The control: a key without a name in it goes to whoever has it.
    #[test]
    fn a_key_that_names_its_tenant_goes_only_there() {
        let root = tenants("named", 2);
        let mine = keys_of(&tenant_dir(&root, "t0"), "t0");
        let (named, plain) = (format!("sg_t1_{:048x}", 5), format!("sg_{:048x}", 6));
        let line = |k: &str| record(&hex(&sha256(k.as_bytes())), "t0");
        std::fs::write(&mine, format!("{{\"keys\":[{},{}]}}", line(&named), line(&plain))).unwrap();
        let k = Keys::new(root.clone());
        k.read("t0");
        assert_eq!(k.tenant_of(&named, 1), None, "t0 took a key that names t1");
        assert_eq!(k.tenant_of(&plain, 1).as_deref(), Some("t0"), "the control");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A tenant's own tag proves its own name only: renamed in the cookie, it would open another tenant's process (S1 by another
    /// road, found by a review with a tag that ignored the name).
    #[test]
    fn a_tag_counts_only_for_its_own_name() {
        let root = tenants("tag-name", 2);
        let t = Tenants::new(root.clone(), [7; 32]);
        // By the word of both workers every cookie counts, made with the tenant's own key.
        let word = |t: &str, _: &str| Some(sha256(format!("sg_{:048x}", t[1..].parse::<u32>().unwrap()).as_bytes()));
        let ask = |c: String| {
            t.tenant(&first(format!("GET / HTTP/1.1\r\nHost: x\r\nCookie: snowglob_session={c}\r\n\r\n").as_bytes()).unwrap().0, 1, word)
        };
        let own = tag(&[7; 32], "t0");
        assert_eq!(ask(format!("t0~00~{own}")), Some(("t0".into(), false)), "the control: its own name with its tag");
        assert_eq!(ask(format!("t1~00~{own}")), None, "t0's tag opened t1");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// A cookie with its tag counts only if the tenant's worker says so, and only while the key it was made with is a good one of that tenant:
    /// a worker's word opens no other tenant, and none once the key is revoked.
    #[test]
    fn a_cookie_counts_while_its_sign_in_and_its_key_do() {
        let root = tenants("signed-in", 2);
        let t = Tenants::new(root.clone(), [7; 32]);
        let cookie = format!("t0~00~{}", tag(&[7; 32], "t0"));
        let r = first(format!("GET / HTTP/1.1\r\nHost: x\r\nCookie: snowglob_session={cookie}\r\n\r\n").as_bytes()).unwrap().0;
        let key = |i: usize| sha256(format!("sg_{i:048x}").as_bytes());
        let word = |k: Option<[u8; 32]>| {
            let cookie = &cookie;
            move |t: &str, c: &str| k.filter(|_| t == "t0" && c == cookie)
        };
        let yes = Some(("t0".to_string(), false));
        assert_eq!(t.tenant(&r, 1, word(Some(key(0)))), yes, "the control: signed in with a good key");
        assert_eq!(t.tenant(&r, 1, word(None)), None, "signed out");
        assert_eq!(t.tenant(&r, 1, word(Some(key(1)))), None, "a key of another tenant");
        assert_eq!(t.tenant(&r, 1, word(Some(key(9)))), None, "a key that nobody has");
        let file = keys_of(&tenant_dir(&root, "t0"), "t0");
        let revoked = std::fs::read_to_string(&file).unwrap().replace("\"active\":true", "\"active\":false");
        std::fs::write(&file, revoked).unwrap();
        assert_eq!(t.tenant(&r, 1, word(Some(key(0)))), None, "its key was revoked");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// For tests without a worker: nobody has signed in.
    fn nobody(_: &str, _: &str) -> Option<[u8; 32]> {
        None
    }
    /// Give `tenant` (made if it isn't there) a key file with one key, `secret`: a new file, not the old one changed, as the front knows a
    /// file by its mark.
    fn one_key(root: &Path, tenant: &str, secret: &str) {
        let d = tenant_dir(root, tenant);
        std::fs::create_dir_all(keys_of(&d, tenant).parent().unwrap()).unwrap();
        std::fs::create_dir_all(&d).unwrap();
        claim_keys(&d, tenant).unwrap();
        let (f, tmp) = (keys_of(&d, tenant), keys_of(&d, tenant).with_extension("tmp"));
        std::fs::write(&tmp, format!("{{\"keys\":[{}]}}", record(&hex(&sha256(secret.as_bytes())), tenant))).unwrap();
        std::fs::rename(tmp, f).unwrap();
    }
    /// A key of a tenant named `admin` looks like an admin token of `local` (`sg_admin_...`), so it doesn't say for sure whose it is. One
    /// look at each of the two files finds it, and no limit of its client's address keeps that look from it.
    #[test]
    fn a_key_of_the_tenant_admin_is_found_however_busy_its_address() {
        let root = tenants("admin-name", 2);
        one_key(&root, "local", &format!("sg_{:048x}", 1000));
        one_key(&root, "admin", &format!("sg_admin_{:048x}", 1));
        let k = Keys::new(root.clone());
        k.sweep(None);
        // Its address has no turn left, as after many keys that nobody has, or behind the same address as those who sent them.
        while lock(&k.turns).take(A, Instant::now()) {}
        // A new key in a file that the front hasn't seen since its sweep.
        let new = format!("sg_admin_{:048x}", 2);
        one_key(&root, "admin", &new);
        assert_eq!(k.tenant_of(&new, A).as_deref(), Some("admin"), "a new key of the tenant admin was refused for its address");
        std::fs::remove_dir_all(root).unwrap();
    }
    const A: u64 = 0x0a00_0001;
    const B: u64 = 0x0a00_0002;
    /// A key that names no tenant and that nobody has makes the front read the files of all tenants, as often as `Keys::sweep` may. One
    /// address that asks for such keys as fast as it can starts few of those sweeps, and no other address starts fewer for it: a key
    /// that is new in a file is found for B while A has used up its own turns. A key that is known is found for A, too.
    #[test]
    fn one_address_asking_for_keys_nobody_has_holds_up_no_other() {
        let root = tenants("turns", 50);
        let k = Keys::new(root.clone());
        let t = Instant::now();
        let mut i = 0;
        // Long enough for a sweep every 100 ms.
        while t.elapsed() < Duration::from_millis(1200) {
            i += 1;
            assert_eq!(k.tenant_of(&format!("sg_{:048x}", u64::MAX - i), A), None);
        }
        let (swept, spent) = (k.swept.load(Relaxed), t.elapsed().as_secs_f64());
        let most = TURNS + TURNS_RATE * spent;
        println!("{i} keys of one address in {spent:.3} s had all files read {swept} times, at most {most:.1} allowed");
        assert!(swept as f64 <= most, "one address had all files read {swept} times for {i} keys in {spent:.3} s");
        // A new key, in a file that the front hasn't seen, and a sweep that may be done.
        one_key(&root, "t3", &format!("sg_{:048x}", 5003));
        std::thread::sleep(Duration::from_millis(150));
        let new = format!("sg_{:048x}", 5003);
        assert_eq!(k.tenant_of(&new, A), None, "A, whose turns are used up, had all files read");
        assert_eq!(k.tenant_of(&new, B).as_deref(), Some("t3"), "B found no new key beside A");
        assert_eq!(k.tenant_of(&new, A).as_deref(), Some("t3"), "a key that is known needs no turn");
        std::fs::remove_dir_all(root).unwrap();
    }
    /// The control of the test above: with sweeps not counted for the address that starts them (PK_ANYTURN=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn lookups_not_counted_for_their_address_are_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_ANYTURN", "1");
            }
            let out = c.args(["--exact", "front::tests::one_address_asking_for_keys_nobody_has_holds_up_no_other"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("had all files read"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    fn sign_in(key: &str, head: &str) -> Request {
        let b = format!("{{\"token\":\"{key}\"}}");
        first(format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\n{head}Content-Length: {}\r\n\r\n{b}", b.len()).as_bytes()).unwrap().0
    }
    /// Behind a proxy that the operator named, everybody comes from its address: each client has turns of its own by what the proxy
    /// says. A client that is no such proxy says what it likes in the same header, and it doesn't count.
    #[test]
    fn behind_a_proxy_each_client_has_its_own_turns() {
        let root = tenants("proxy-turns", 2);
        let proxy: IpAddr = "127.0.0.1".parse().unwrap();
        let p = snowglob_dome::foreign::number(proxy);
        let (trusting, not) = (Tenants::new(root.clone(), [7; 32]).trusting(vec![proxy]), Tenants::new(root.clone(), [7; 32]));
        // The proxy's own turns for the one, the first client's for the other: used up.
        for (t, a) in [(&trusting, snowglob_dome::foreign::number("10.0.0.1".parse().unwrap())), (&not, p)] {
            while lock(&t.keys.turns).take(a, Instant::now()) {}
        }
        // A key that only a sweep finds; the first of each is due.
        let new = format!("sg_{:048x}", 5001);
        one_key(&root, "t1", &new);
        let second = "X-Forwarded-For: 10.0.0.2\r\n";
        assert_eq!(not.tenant(&sign_in(&new, second), p, nobody), None, "an address in the header of somebody who is no proxy counted");
        assert_eq!(trusting.tenant(&sign_in(&new, "X-Forwarded-For: 10.0.0.1\r\n"), p, nobody), None, "the first client had more turns");
        assert_eq!(
            trusting.tenant(&sign_in(&new, second), p, nobody),
            Some(("t1".into(), true)),
            "the second client had the first one's turns"
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    /// The places for addresses are bounded: whoever comes when all are taken shares one allowance with the others who do, and an
    /// address whose turns are all back is forgotten, as if it had never asked.
    #[test]
    fn the_turns_of_many_addresses_take_bounded_memory() {
        let t0 = Instant::now();
        let mut t = Turns::new(t0);
        for a in 0..ADDRESSES as u64 {
            assert!(t.take(a, t0));
        }
        assert_eq!(t.of.len(), ADDRESSES);
        // All places are taken and none is free yet: the others share one.
        let shared = (0..).take_while(|a| t.take(ADDRESSES as u64 + a, t0)).count();
        assert_eq!((shared, t.of.len()), (TURNS as usize, ADDRESSES));
        // Those that had a place still have their own turns.
        assert!(t.take(0, t0));
        // Once the turns are back, the places are free again.
        let later = t0 + Duration::from_secs_f64(TURNS / TURNS_RATE + 1.0);
        assert!(t.take(u64::MAX, later));
        assert_eq!(t.of.len(), 1);
    }
    /// How long a good key's sign-in takes at the front, alone and beside one address that asks for keys nobody has, 160,000 a second
    /// from 8 threads; and what one of those costs, in time and in looks at key files. Printed for the pull request (the control
    /// PK_ANYTURN=1 gives the numbers without turns); the bound only catches a great loss.
    #[test]
    fn a_good_sign_in_beside_one_busy_address() {
        let root = tenants("busy-address", 500);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        t.sweep();
        let good = sign_in(&key_of(17), "");
        let ask = |n: usize| {
            let mut v: Vec<Duration> = (0..n)
                .map(|_| {
                    let s = Instant::now();
                    assert_eq!(t.tenant(&good, B, nobody), Some(("t17".into(), true)));
                    let d = s.elapsed();
                    std::thread::sleep(Duration::from_millis(1));
                    d
                })
                .collect();
            v.sort();
            (v[n / 2], v[n * 99 / 100])
        };
        let quiet = ask(500);
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let looked = t.keys.looked.load(Relaxed);
        let busy: Vec<_> = (0..8u64)
            .map(|j| {
                let (t, stop) = (t.clone(), stop.clone());
                std::thread::spawn(move || {
                    let (mut i, mut spent) = (0u64, Duration::ZERO);
                    while !stop.load(Relaxed) {
                        for _ in 0..20 {
                            i += 1;
                            let r = sign_in(&format!("sg_{:048x}", 1 << 63 | j << 40 | i), "");
                            let s = Instant::now();
                            assert_eq!(t.tenant(&r, A, nobody), None);
                            spent += s.elapsed();
                        }
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    (i, spent)
                })
            })
            .collect();
        std::thread::sleep(Duration::from_millis(200));
        let beside = ask(500);
        stop.store(true, Relaxed);
        let (asked, spent) = busy.into_iter().map(|h| h.join().unwrap()).fold((0, Duration::ZERO), |a, b| (a.0 + b.0, a.1 + b.1));
        let looked = t.keys.looked.load(Relaxed) - looked;
        println!(
            "a good sign-in p50 {:?} p99 {:?} alone, p50 {:?} p99 {:?} beside {asked} keys of one address, which took {:?} each and had {looked} files looked at",
            quiet.0,
            quiet.1,
            beside.0,
            beside.1,
            spent / asked.max(1) as u32
        );
        assert!(beside.0 < quiet.0 * 20 + Duration::from_millis(5), "alone {quiet:?}, beside one busy address {beside:?}");
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn finds_credentials() {
        let f = |s: &str| {
            let Some((r, whole)) = first(s.as_bytes()) else { return "nothing".into() };
            if signs_in(&r) {
                return format!("signs in {whole} {:?}", J::parse(&r.body).ok().and_then(|b| login_key(&b).map(String::from)));
            }
            match shown(&r) {
                Some(Shown::Key(k)) => format!("key {k}"),
                Some(Shown::Cookie(c)) => format!("cookie {:?}", named(c)),
                None => "none".into(),
            }
        };
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nauthorization: Bearer sg_1\r\n\r\n"), "key sg_1");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nauthorization: Bearer mote_1\r\n\r\n"), "key mote_1");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nauthorization: Basic sg_1\r\n\r\n"), "key ");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nCookie: a=b; snowglob_session=acme~00~11\r\n\r\n"), "cookie Some((\"acme\", \"11\"))");
        // The name of before 30 December 2026 is read until 1.0; the new one first, when a browser sends both.
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nCookie: a=b; mote_session=acme~00~11\r\n\r\n"), "cookie Some((\"acme\", \"11\"))");
        assert_eq!(
            f("GET / HTTP/1.1\r\nHost: x\r\nCookie: mote_session=old~00~11; snowglob_session=acme~00~11\r\n\r\n"),
            "cookie Some((\"acme\", \"11\"))"
        );
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nCookie: snowglob_session=../x~00\r\n\r\n"), "cookie None");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nCookie: mote_session=../x~00\r\n\r\n"), "cookie None");
        let key = "{\"token\":\"sg_admin_7\"}";
        let yes = "signs in true Some(\"sg_admin_7\")";
        assert_eq!(f(&format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{key}", key.len())), yes);
        assert_eq!(
            f(&format!(
                "POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{key}\r\n0\r\n\r\n",
                key.len()
            )),
            yes
        );
        assert_eq!(
            f(&format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{key}", key.len() + 1)),
            "signs in false None"
        );
        assert_eq!(f("POST /v1/sessions HTTP/1.1\r\nHost: x\r\nContent-Length: 18\r\n\r\n{\"x\":\"sg_admin_7\"}"), "none");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nauthorization: Bearer sg_1\r\n"), "nothing");
        assert_eq!(f("GET / HTTP/1.1\r\nHost: x\r\nCookie: a=b\r\nCookie: a=b\r\n\r\n"), "nothing");
    }

    const FREE: usize = 16 << 10;

    fn key_of(i: usize) -> String {
        format!("sg_{i:048x}")
    }
    fn login_body(i: usize) -> String {
        format!("{{\"token\":\"{}\"}}", key_of(i))
    }
    fn chunked(b: &[u8]) -> Vec<u8> {
        let mut out = format!("{:x}\r\n", b.len()).into_bytes();
        out.extend_from_slice(b);
        out.extend_from_slice(b"\r\n0\r\n\r\n");
        out
    }
    fn padded_login_head(extra: &str, total: usize) -> String {
        let prefix = format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\n{extra}X-Pad: ");
        let suffix = "\r\n\r\n";
        let pad = "a".repeat(total - prefix.len() - suffix.len());
        format!("{prefix}{pad}{suffix}")
    }
    fn read_head(s: &mut TcpStream) -> String {
        let mut out = Vec::new();
        let mut b = [0u8; 1];
        while !out.ends_with(b"\r\n\r\n") {
            match s.read(&mut b) {
                Ok(0) => break,
                Ok(1) => out.push(b[0]),
                Ok(_) => unreachable!(),
                Err(e) => panic!("reading head failed after {:?}: {e}", String::from_utf8_lossy(&out)),
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }
    fn assert_error(resp: &str, status: u16, retry: bool) {
        let (head, body) = resp.split_once("\r\n\r\n").unwrap();
        assert!(head.starts_with(&format!("HTTP/1.1 {status} ")), "{resp:?}");
        assert!(head.contains("Content-Type: application/json\r\n"), "{resp:?}");
        let j = J::parse(body.as_bytes()).unwrap();
        assert_eq!(j.get("ok"), &J::Bool(false), "{resp:?}");
        assert!(j.get("error").str().is_some_and(|e| !e.is_empty()), "{resp:?}");
        if retry {
            let after = j.get("retry_after_s").u64().unwrap();
            assert!(after > 0 && head.contains(&format!("Retry-After: {after}\r\n")), "{resp:?}");
        } else {
            assert!(!head.contains("Retry-After:") && j.get("retry_after_s") == &J::Null, "{resp:?}");
        }
    }

    fn start_worker_pool() -> std::sync::Arc<crate::http::Pool> {
        crate::http::serve(
            16,
            16,
            std::sync::Arc::default(),
            |r, _| {
                if r.header("authorization") == Some(format!("Bearer {}", key_of(1)).as_str()) {
                    Ok(())
                } else {
                    Err((401, "unauthorized".into()))
                }
            },
            |r, c| {
                c.close();
                c.reply(200, "text/plain", &[], &r.body);
            },
        )
        .unwrap()
    }
    fn route_with(
        t: std::sync::Arc<Tenants>,
        pool: Option<std::sync::Arc<crate::http::Pool>>,
    ) -> (TcpStream, std::sync::Arc<Mutex<Vec<(String, bool)>>>, std::thread::JoinHandle<()>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        client.set_nodelay(true).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let (server, _) = l.accept().unwrap();
        server.set_nodelay(true).unwrap();
        server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        server.set_write_timeout(Some(Duration::from_secs(1))).unwrap();
        let routed = std::sync::Arc::new(Mutex::new(Vec::new()));
        let seen = routed.clone();
        let h = std::thread::spawn(move || {
            t.route(server, nobody, |tenant, s, start| {
                lock(&seen).push((tenant.to_string(), start));
                if let Some(p) = &pool {
                    p.enter(snowglob_dome::foreign::Foreign::new(s.try_clone().unwrap()));
                } else {
                    let _ = s.shutdown(std::net::Shutdown::Write);
                    let _ = s.set_nonblocking(true);
                    let _ = s.try_clone().map(|mut c| c.read(&mut [0; 4096]));
                }
                Ok(true)
            });
        });
        (client, routed, h)
    }

    /// A sign-in with `Expect: 100-continue` receives exactly one `100 Continue` from the front, never a second one from the worker,
    /// including when the header fills the old 16 KiB read buffer or when the body is also chunked.
    #[test]
    fn sign_in_with_expect_100_continue_routes_and_sends_one_continue() {
        let root = tenants("expect", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        let pool = start_worker_pool();
        let body = login_body(1);
        let cases = [
            (
                "small",
                format!(
                    "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    body.len()
                ),
                body.as_bytes().to_vec(),
            ),
            (
                "16kib head",
                padded_login_head(&format!("Expect: 100-continue\r\nConnection: close\r\nContent-Length: {}\r\n", body.len()), 16 << 10),
                body.as_bytes().to_vec(),
            ),
            (
                "expect and chunked",
                "POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
                    .to_string(),
                chunked(body.as_bytes()),
            ),
        ];
        for (name, head, payload) in cases {
            let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
            c.write_all(head.as_bytes()).unwrap();
            let interim = read_head(&mut c);
            assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{name}: got {interim:?}");
            c.write_all(&payload).unwrap();
            let mut rest = String::new();
            c.read_to_string(&mut rest).unwrap();
            h.join().unwrap();
            let full = interim + &rest;
            assert_eq!(full.matches("100 Continue").count(), 1, "{name}: {full:?}");
            assert!(rest.starts_with("HTTP/1.1 200 OK\r\n") && rest.ends_with(&body), "{name}: {rest:?}");
            assert_eq!(*lock(&routed), vec![("t1".to_string(), true)], "{name}");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Chunked sign-ins work whether sent in one write or split across several writes with pauses, and the door waits for incomplete ones.
    #[test]
    fn sign_in_chunked_in_one_write_and_split_with_pauses() {
        let root = tenants("chunked", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        let pool = start_worker_pool();
        let body = login_body(1);
        let head = "POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
        let payload = chunked(body.as_bytes());

        // One write.
        let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
        let mut all = head.as_bytes().to_vec();
        all.extend_from_slice(&payload);
        c.write_all(&all).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        h.join().unwrap();
        assert_eq!(resp.matches("100 Continue").count(), 0, "one write: {resp:?}");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with(&body), "one write: {resp:?}");
        assert_eq!(*lock(&routed), vec![("t1".to_string(), true)]);

        // Split over three writes with pauses.
        let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
        let p1 = payload.len() / 3;
        let p2 = 2 * payload.len() / 3;
        c.write_all(head.as_bytes()).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        c.write_all(&payload[..p1]).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        c.write_all(&payload[p1..p2]).unwrap();
        std::thread::sleep(Duration::from_millis(30));
        c.write_all(&payload[p2..]).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        h.join().unwrap();
        assert_eq!(resp.matches("100 Continue").count(), 0, "split: {resp:?}");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with(&body), "split: {resp:?}");
        assert_eq!(*lock(&routed), vec![("t1".to_string(), true)]);

        // Door readiness checks via `http::whole`.
        let mut seen = 0;
        assert!(!crate::http::whole(format!("{head}10\r\n{{").as_bytes(), &mut seen), "incomplete chunked sign-in should wait at door");
        seen = 0;
        assert!(crate::http::whole(&all, &mut seen), "complete chunked sign-in should pass door");
        seen = 0;
        assert!(crate::http::whole(format!("{head}4001\r\n").as_bytes(), &mut seen), "chunk > FREE_BODY should pass door");
        seen = 0;
        let mut huge = head.as_bytes().to_vec();
        huge.resize(crate::http::PEEK, b'a');
        assert!(crate::http::whole(&huge, &mut seen), "chunked sign-in filling PEEK should pass door");
        seen = 0;
        assert!(
            crate::http::whole(
                b"PUT /v1/sessions/a/files?path=x HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n1\r\n",
                &mut seen
            ),
            "non-sign-in chunked request stays unchanged"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A sign-in whose body cannot fit in `FREE_BODY` or `PEEK` gets `413 Payload Too Large` (never `411` or `100 Continue`), and is not routed.
    #[test]
    fn sign_in_too_large_gets_413_without_100_continue() {
        let root = tenants("large", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        let many_small = b"1\r\na\r\n".repeat(6000);
        let over_free = format!("4001\r\n{}\r\n0\r\n\r\n", "x".repeat(FREE + 1)).into_bytes();
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "content-length > FREE_BODY",
                format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n", FREE + 1).into_bytes(),
            ),
            (
                "content-length > FREE_BODY with expect",
                format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: {}\r\n\r\n", FREE + 1)
                    .into_bytes(),
            ),
            (
                "content-length > MAX_BODY",
                b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 999999999\r\n\r\n".to_vec(),
            ),
            (
                "chunk > FREE_BODY",
                [b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), &over_free].concat(),
            ),
            (
                "chunks past PEEK",
                [b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n".as_slice(), &many_small].concat(),
            ),
        ];
        for (name, req) in cases {
            let (mut c, routed, h) = route_with(t.clone(), None);
            let _ = c.write_all(&req);
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            h.join().unwrap();
            assert_eq!(resp.matches("100 Continue").count(), 0, "{name}: {resp:?}");
            assert!(resp.starts_with("HTTP/1.1 413 "), "{name}: {resp:?}");
            assert_error(&resp, 413, false);
            assert!(lock(&routed).is_empty(), "{name}: should not be routed");
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A client that sends `Expect: 100-continue` and stalls, or drips chunks, is cut off with `408` at the stranger deadline.
    #[test]
    fn stalled_or_dripping_sign_in_ends_at_deadline_and_frees_thread() {
        let root = tenants("deadline", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));

        // Case A: Expect: 100-continue, then stall.
        let (mut c, routed, h) = route_with(t.clone(), None);
        let t0 = Instant::now();
        c.write_all(b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 50\r\n\r\n").unwrap();
        let interim = read_head(&mut c);
        assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "expect stall: {interim:?}");
        let mut rest = String::new();
        c.read_to_string(&mut rest).unwrap();
        h.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(4), "expect stall took {:?}", t0.elapsed());
        assert!(rest.starts_with("HTTP/1.1 408 "), "expect stall: {rest:?}");
        assert_error(&rest, 408, false);
        assert!(lock(&routed).is_empty());

        // Case B: Chunked drip every 250ms.
        let (mut c, routed, h) = route_with(t.clone(), None);
        let mut reader = c.try_clone().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_w = stop.clone();
        let t0 = Instant::now();
        c.write_all(b"POST /api/console/login HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap();
        let writer = std::thread::spawn(move || {
            while !stop_w.load(Relaxed) && t0.elapsed() < Duration::from_secs(10) {
                if c.write_all(b"1\r\na\r\n").is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        let mut resp = String::new();
        let _ = reader.read_to_string(&mut resp);
        stop.store(true, Relaxed);
        let _ = writer.join();
        h.join().unwrap();
        assert!(t0.elapsed() < Duration::from_secs(4), "chunked drip took {:?}", t0.elapsed());
        assert!(resp.starts_with("HTTP/1.1 408 "), "chunked drip: {resp:?}");
        assert_error(&resp, 408, false);
        assert!(lock(&routed).is_empty());

        std::fs::remove_dir_all(root).unwrap();
    }

    /// A connection to `to` from the address `from` of this host.
    fn connect_from(from: std::net::Ipv4Addr, to: std::net::SocketAddr) -> TcpStream {
        use std::os::fd::FromRawFd;
        let std::net::SocketAddr::V4(to) = to else { panic!("{to}") };
        let addr = |a: std::net::Ipv4Addr, port: u16| libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: port.to_be(),
            sin_addr: libc::in_addr { s_addr: u32::from(a).to_be() },
            sin_zero: [0; 8],
        };
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: a new socket of ours, and addresses on the stack of the size given.
        unsafe {
            let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            assert!(fd >= 0);
            let s = TcpStream::from_raw_fd(fd);
            assert_eq!(libc::bind(fd, (&addr(from, 0) as *const libc::sockaddr_in).cast(), len), 0);
            assert_eq!(libc::connect(fd, (&addr(*to.ip(), to.port()) as *const libc::sockaddr_in).cast(), len), 0);
            s
        }
    }
    /// The front counts sweeps for the address that the connection comes from: one whose turns are used up starts none, and another
    /// address still has its own.
    #[test]
    fn the_front_counts_sweeps_by_the_address_of_the_connection() {
        let root = tenants("route-turns", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let ask = |from: &str, i: u64| {
            let mut c = connect_from(from.parse().unwrap(), l.local_addr().unwrap());
            let (s, _) = l.accept().unwrap();
            let body = format!("{{\"token\":\"sg_{:048x}\"}}", u64::MAX - i);
            write!(c, "POST /api/console/login HTTP/1.1\r\nHost: x\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            let routed = Mutex::new(vec![]);
            t.route(s, nobody, |tenant, _, start| {
                lock(&routed).push((tenant.to_string(), start));
                Ok(true)
            });
            assert_eq!(*lock(&routed), [("local".to_string(), true)]);
        };
        let two = snowglob_dome::foreign::number("127.0.0.2".parse().unwrap());
        while lock(&t.keys.turns).take(two, Instant::now()) {}
        // The first sweep is due.
        ask("127.0.0.2", 1);
        assert_eq!(t.keys.swept.load(Relaxed), 0, "an address without turns had all files read");
        ask("127.0.0.3", 2);
        assert_eq!(t.keys.swept.load(Relaxed), 1, "another address had no turn beside it");
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn a_tenant_that_cannot_start_gets_a_json_503() {
        for kind in [io::ErrorKind::OutOfMemory, io::ErrorKind::Other] {
            let root = tenants("start-error", 2);
            let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let mut c = TcpStream::connect(l.local_addr().unwrap()).unwrap();
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let (server, _) = l.accept().unwrap();
            let h = std::thread::spawn(move || t.route(server, nobody, |_, _, _| Err(io::Error::from(kind))));
            c.write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
            let mut resp = String::new();
            c.read_to_string(&mut resp).unwrap();
            h.join().unwrap();
            assert_error(&resp, 503, true);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    /// Normal sign-ins and non-sign-in `Expect: 100-continue` requests keep working unchanged.
    #[test]
    fn normal_sign_in_and_non_sign_in_expect_are_unchanged() {
        let root = tenants("unchanged", 2);
        let t = std::sync::Arc::new(Tenants::new(root.clone(), [7; 32]));
        let pool = start_worker_pool();
        let body = login_body(1);

        // Normal sign-in.
        let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
        let req =
            format!("POST /api/console/login HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
        c.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        h.join().unwrap();
        assert_eq!(resp.matches("100 Continue").count(), 0, "{resp:?}");
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with(&body), "{resp:?}");
        assert_eq!(*lock(&routed), vec![("t1".to_string(), true)]);

        // Non-sign-in with Expect: front writes 0 bytes and hands off immediately.
        let non_signin = format!(
            "POST /v1/sessions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 2\r\n\r\n",
            key_of(1)
        );
        let (mut c, routed, h) = route_with(t.clone(), None);
        c.write_all(non_signin.as_bytes()).unwrap();
        let mut front_bytes = String::new();
        c.read_to_string(&mut front_bytes).unwrap();
        h.join().unwrap();
        assert!(front_bytes.is_empty(), "front should not write anything for non-sign-in: {front_bytes:?}");
        assert_eq!(*lock(&routed), vec![("t1".to_string(), true)]);

        // Non-sign-in with Expect through worker pool: worker sends exactly one 100 Continue.
        let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
        c.write_all(non_signin.as_bytes()).unwrap();
        let interim = read_head(&mut c);
        assert!(interim.starts_with("HTTP/1.1 100 Continue\r\n\r\n"), "{interim:?}");
        c.write_all(b"{}").unwrap();
        let mut rest = String::new();
        c.read_to_string(&mut rest).unwrap();
        h.join().unwrap();
        let full = interim + &rest;
        assert_eq!(full.matches("100 Continue").count(), 1, "{full:?}");
        assert!(rest.starts_with("HTTP/1.1 200 OK\r\n") && rest.ends_with("{}"), "{rest:?}");
        assert_eq!(*lock(&routed), vec![("t1".to_string(), true)]);

        // Non-sign-in without key, Expect, large body -> routed to local, worker refuses with 401 and no 100 Continue.
        let (mut c, routed, h) = route_with(t.clone(), Some(pool.clone()));
        c.write_all(
            b"PUT /v1/sessions/a/files?path=x HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nConnection: close\r\nContent-Length: 99999\r\n\r\n",
        )
        .unwrap();
        // No body follows: saying so lets the worker close after its 401 instead of lingering for it, however busy the machine.
        c.shutdown(std::net::Shutdown::Write).unwrap();
        let mut resp = String::new();
        c.read_to_string(&mut resp).unwrap();
        h.join().unwrap();
        assert_eq!(resp.matches("100 Continue").count(), 0, "{resp:?}");
        assert!(resp.starts_with("HTTP/1.1 401 "), "{resp:?}");
        assert_eq!(*lock(&routed), vec![("local".to_string(), true)]);

        std::fs::remove_dir_all(root).unwrap();
    }
}
