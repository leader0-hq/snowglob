//! The keys of one tenant and what they may do: which key a secret is, and whether a request of it may go now. Keys are 192 random
//! bits; only their SHA-256 is kept, and an id that has nothing to do with them. Nothing here reads or writes a file: the key file is the server's (auth.rs), which gives
//! what it read to `Keys::load` and writes what `Keys::dump` says.
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use crate::json::J;
use crate::obj;
use crate::util::{ct_eq, hex, lock, sha256, unix_ns};

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub rps: f64,
    pub burst: f64,
    pub in_flight: usize,
    pub max_keys: usize,
}

pub struct Key {
    pub id: String,
    pub hash: [u8; 32],
    /// How its secret begins, up to the random part: what kind of key it is and whose. Which key it is, says `id`.
    pub prefix: String,
    pub label: String,
    pub tenant: String,
    pub active: AtomicBool,
    pub admin: bool,
    /// It may manage its tenant: sign in to the console, and see, make and revoke keys and build and delete templates as far as its
    /// other rights go. Admin keys may; new keys don't unless they are made so; keys of a file from before this existed do.
    manage: AtomicBool,
    /// Demo keys expire and only reach `demo-` sessions.
    pub expires_unix: Option<u64>,
    pub created_unix: u64,
    pub requests: AtomicU64,
    pub limits: Limits,
    /// Revoked here. The file may not say so yet, or never if it can't be written.
    ended: AtomicBool,
    /// It has been in the key file. If it isn't there any more, somebody took it out.
    stored: AtomicBool,
    flying: AtomicUsize,
    bucket: Mutex<(f64, Instant)>,
}
impl Key {
    /// On whose account its machines are. Strangers get any number of keys for the demo, so all of them are one party when memory and
    /// disk are shared out.
    pub fn owner(&self) -> &str {
        match self.expires_unix {
            Some(_) => "demo",
            None => &self.id,
        }
    }
    /// Whether it may manage its tenant now: the operator can change it in the key file.
    pub fn may_manage(&self) -> bool {
        self.manage.load(Relaxed)
    }
    /// Good for nothing from now on, in this process.
    pub fn end(&self) {
        self.ended.store(true, Relaxed);
        self.active.store(false, Relaxed);
    }
}
/// Counts one request against the key's in-flight limit until dropped.
pub struct Pass(Arc<Key>);
impl Drop for Pass {
    fn drop(&mut self) {
        self.0.flying.fetch_sub(1, Relaxed);
    }
}
pub fn now_s() -> u64 {
    unix_ns() / 1_000_000_000
}
/// Bytes for a new key's secret and id, from the system's source (getrandom, below aws-lc). Keys are made seldom: no pool is needed.
pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    aws_lc_rs::rand::fill(&mut b).expect("no randomness");
    b
}

/// What a tenant, a session or a template may be called (api.rs).
pub use crate::api::valid_name;

/// Looks at the key file that were asked for and done. One serves all who asked before it began.
#[derive(Default)]
struct Looks {
    watched: bool,
    asked: u64,
    done: u64,
    waiting: usize,
}
/// So many wait for a look at a time. Others hear at once that their key is unknown; a new one is known at the latest with the next regular look.
const WAITING: usize = 4;

/// How a key begins: `sg_` and `sg_admin_` since 30 December 2026. Keys made before begin with `mote_` and `mote_admin_`, the project's
/// earlier name; they are read until 1.0. A key is found by the hash of all of it, so the beginning only says whose it may be.
pub const PREFIXES: [&str; 4] = ["sg_", "sg_admin_", "mote_", "mote_admin_"];

/// Whose key this may be by its own words, and whether it can't be anybody else's. A new key names its tenant (`sg_TENANT_...`), so that the
/// front of a server with several finds it in one file. It proves nothing: only the hash in that file does. Keys of a server with one tenant
/// and those made before December 2026 have no name in them.
pub fn tenants_in(secret: &str) -> (Vec<&str>, bool) {
    let name = |p: &str| {
        let (t, random) = secret.strip_prefix(p)?.rsplit_once('_')?;
        (random.len() == 48 && random.bytes().all(|c| c.is_ascii_hexdigit()) && valid_name(t)).then_some(t)
    };
    // `admin` in it can also be the name of a tenant, or the beginning of one.
    let mut all: Vec<&str> = PREFIXES.into_iter().filter_map(name).collect();
    let sure = !all.is_empty() && all != ["admin"];
    if !sure {
        all.push("local");
    }
    (all, sure)
}

/// The beginning of a secret, or of what an older key file has of one, without anything of the random part. Files from before
/// January 2027 have the first 8 characters of that, too.
fn kind(s: &str) -> &str {
    &s[..s.rfind('_').map_or(0, |i| i + 1)]
}

/// A key file has some 300 bytes for each key. A tenant's process writes its own, and the front has its memory for all.
pub const KEYS_MAX: u64 = 16 << 20;

struct StoredKey {
    id: String,
    hash: [u8; 32],
    prefix: String,
    label: String,
    tenant: String,
    active: bool,
    admin: bool,
    manage: bool,
    created_unix: u64,
    requests: u64,
}
fn bad_key_file() -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, "key file is damaged")
}
impl StoredKey {
    fn read(j: &J) -> std::io::Result<StoredKey> {
        let J::Obj(fields) = j else { return Err(bad_key_file()) };
        let get = |name: &str| fields.iter().rev().find(|(n, _)| n == name).map(|(_, v)| v);
        let string = |name: &str| match get(name) {
            Some(J::Str(s)) => Ok(s.clone()),
            _ => Err(bad_key_file()),
        };
        let boolean = |name: &str| match get(name) {
            Some(J::Bool(b)) => Ok(*b),
            _ => Err(bad_key_file()),
        };
        let number = |name: &str| match get(name) {
            Some(J::Int(n)) => u64::try_from(*n).map_err(|_| bad_key_file()),
            _ => Err(bad_key_file()),
        };
        let h = string("sha256")?;
        if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(bad_key_file());
        }
        let mut hash = [0; 32];
        for (i, b) in hash.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).map_err(|_| bad_key_file())?;
        }
        let admin = boolean("admin")?;
        let manage = match get("manage") {
            None => true,
            Some(J::Bool(b)) => *b,
            Some(_) => return Err(bad_key_file()),
        };
        Ok(StoredKey {
            id: string("id")?,
            hash,
            prefix: kind(&string("prefix")?).into(),
            label: string("label")?,
            tenant: string("tenant")?,
            active: boolean("active")?,
            admin,
            manage: admin || manage,
            created_unix: number("created")?,
            requests: number("requests")?,
        })
    }
}

/// Every record of a key file, or an error if any of them is damaged: then nothing of it counts.
fn read_key_file(json: &[u8]) -> std::io::Result<Vec<StoredKey>> {
    let j = J::parse(json).map_err(|_| bad_key_file())?;
    if !matches!(&j, J::Obj(_)) {
        return Err(bad_key_file());
    }
    let J::Arr(records) = j.get("keys") else { return Err(bad_key_file()) };
    records.iter().map(StoredKey::read).collect()
}
/// The hashes of the active keys of a key file that are `tenant`'s (or anybody's, if `any`), as the front finds tenants by them. By
/// the same rules as `Keys::load`: a damaged file is an error, never a part of it.
pub fn active_hashes(json: &[u8], tenant: &str, any: bool) -> std::io::Result<Vec<String>> {
    let all = read_key_file(json)?;
    Ok(all.into_iter().filter(|k| k.active && (any || k.tenant == tenant)).map(|k| hex(&k.hash)).collect())
}

/// The keys of one tenant. Keys of other tenants are never loaded, so they cannot match here.
pub struct Keys {
    tenant: String,
    pub limits: Limits,
    keys: RwLock<Vec<Arc<Key>>>,
    looks: Mutex<Looks>,
    turn: Condvar,
    pub denied: AtomicU64,
}
impl Keys {
    pub fn new(tenant: &str, limits: Limits) -> Keys {
        Keys {
            tenant: tenant.into(),
            limits,
            keys: RwLock::default(),
            looks: Mutex::default(),
            turn: Condvar::new(),
            denied: AtomicU64::new(0),
        }
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    /// Replace the key set. Counters of keys that stay are kept.
    pub fn load(&self, json: &[u8]) -> std::io::Result<()> {
        let parsed = read_key_file(json)?;
        let old = self.all();
        // By id, not by searching the list for each record: a file of 16 MiB has some 60,000 keys.
        let mut by_id = std::collections::HashMap::<&str, &Arc<Key>>::new();
        for o in old.iter().filter(|o| o.expires_unix.is_none()) {
            // The first of an id, as a search would find it.
            by_id.entry(o.id.as_str()).or_insert(o);
        }
        let mut v = Vec::with_capacity(parsed.len());
        for k in parsed {
            if k.tenant != self.tenant {
                continue;
            }
            let previous = by_id.get(k.id.as_str()).copied();
            if let Some(o) = previous.filter(|o| o.hash == k.hash) {
                o.active.store(k.active && !o.ended.load(Relaxed), Relaxed);
                o.manage.store(k.manage, Relaxed);
                v.push(o.clone());
                continue;
            }
            let ended = previous.is_some_and(|o| o.ended.load(Relaxed));
            v.push(Arc::new(Key {
                id: k.id,
                tenant: k.tenant,
                hash: k.hash,
                prefix: k.prefix,
                label: k.label,
                active: AtomicBool::new(k.active && !ended),
                admin: k.admin,
                manage: AtomicBool::new(k.manage),
                expires_unix: None,
                created_unix: k.created_unix,
                requests: AtomicU64::new(k.requests),
                limits: self.limits,
                ended: AtomicBool::new(ended),
                stored: AtomicBool::new(true),
                flying: AtomicUsize::new(0),
                bucket: Mutex::new((self.limits.burst, Instant::now())),
            }));
        }
        v.extend(old.into_iter().filter(|k| k.expires_unix.is_some()));
        *self.keys.write().unwrap_or_else(|e| e.into_inner()) = v;
        Ok(())
    }
    pub fn all(&self) -> Vec<Arc<Key>> {
        self.keys.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
    /// New key, in memory; the secret is returned once and never stored. `make` stores it too, `save` whatever was added. It may
    /// manage if it is an admin key.
    pub fn add(&self, label: &str, admin: bool, ttl: Option<(Duration, Limits)>) -> (String, Arc<Key>) {
        self.add_with(label, admin, admin, ttl)
    }
    /// The same, saying whether it may manage. An admin key always may.
    pub fn add_with(&self, label: &str, admin: bool, manage: bool, ttl: Option<(Duration, Limits)>) -> (String, Arc<Key>) {
        let limits = ttl.map_or(self.limits, |t| t.1);
        let whose = if self.tenant == "local" { String::new() } else { format!("{}_", self.tenant) };
        let secret = format!("{}_{whose}{}", if admin { "sg_admin" } else { "sg" }, hex(&random::<24>()));
        let k = Arc::new(Key {
            id: format!("key_{}", hex(&random::<6>())),
            hash: sha256(secret.as_bytes()),
            prefix: kind(&secret).into(),
            label: label.into(),
            tenant: self.tenant.clone(),
            active: AtomicBool::new(true),
            admin,
            // Demo keys never.
            manage: AtomicBool::new((admin || manage) && ttl.is_none()),
            expires_unix: ttl.map(|t| now_s().saturating_add(t.0.as_secs())),
            created_unix: now_s(),
            requests: AtomicU64::new(0),
            limits,
            ended: AtomicBool::new(false),
            stored: AtomicBool::new(false),
            flying: AtomicUsize::new(0),
            bucket: Mutex::new((limits.burst, Instant::now())),
        });
        let mut g = self.keys.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|k| k.expires_unix.is_none_or(|e| e > now_s()));
        g.push(k.clone());
        (secret, k)
    }
    pub fn dump(&self) -> String {
        let keys = self
            .all()
            .iter()
            .filter(|k| k.expires_unix.is_none())
            .map(|k| {
                obj! {
                    "id" => k.id.as_str(), "sha256" => hex(&k.hash), "prefix" => k.prefix.as_str(),
                    "label" => k.label.as_str(), "tenant" => k.tenant.as_str(), "admin" => k.admin, "manage" => k.may_manage(),
                    "active" => k.active.load(Relaxed), "requests" => k.requests.load(Relaxed), "created" => k.created_unix,
                }
            })
            .collect::<Vec<_>>();
        obj! {"keys" => keys}.to_string()
    }
    /// Keep the keys of `new` that `add` made and that the file did not have: it has just been read, and they are to be written.
    pub fn keep_unstored(&self, new: Vec<Arc<Key>>) {
        let mut g = self.keys.write().unwrap_or_else(|e| e.into_inner());
        for k in new {
            if k.expires_unix.is_none() && !k.stored.load(Relaxed) && g.iter().all(|o| o.id != k.id) {
                g.push(k);
            }
        }
    }
    /// The key of this id is not there after all: the file could not be written.
    pub fn forget(&self, id: &str) {
        self.keys.write().unwrap_or_else(|e| e.into_inner()).retain(|o| o.id != id);
    }
    /// All keys are in the file now.
    pub fn stored(&self) {
        self.all().iter().for_each(|k| k.stored.store(true, Relaxed));
    }
    /// The key of this secret. One that we don't know may have been made by `snowglob keys` a moment ago.
    pub fn lookup(&self, secret: &str) -> Option<Arc<Key>> {
        self.known(secret).or_else(|| {
            self.look();
            self.known(secret)
        })
    }
    /// Have the file looked at. Threads that talk to clients may not open files, so `watch` does it.
    fn look(&self) {
        let mut g = lock(&self.looks);
        // Whoever guesses keys may not hold up the threads that serve others.
        if g.watched && g.waiting < WAITING {
            (g.asked, g.waiting) = (g.asked + 1, g.waiting + 1);
            let n = g.asked;
            self.turn.notify_all();
            let (mut g, _) = self.turn.wait_timeout_while(g, Duration::from_secs(1), |g| g.done < n).unwrap_or_else(|e| e.into_inner());
            g.waiting -= 1;
        }
    }
    /// From now on wait for `watch`. To be said before the first client is let in: one that comes before the thread runs would
    /// otherwise be told that its key is wrong.
    pub fn will_watch(&self) {
        lock(&self.looks).watched = true;
    }
    /// For the thread that looks at the file: wait until somebody asks, and say up to which question.
    pub fn asked(&self) -> u64 {
        let g = lock(&self.looks);
        self.turn.wait_while(g, |g| g.asked == g.done).unwrap_or_else(|e| e.into_inner()).asked
    }
    /// The file has been looked at for all questions up to `n`.
    pub fn answered(&self, n: u64) {
        lock(&self.looks).done = n;
        self.turn.notify_all();
    }
    fn known(&self, secret: &str) -> Option<Arc<Key>> {
        let h = sha256(secret.as_bytes());
        let g = self.keys.read().unwrap_or_else(|e| e.into_inner());
        // Compare against every key so that timing does not depend on which one matches.
        let mut hit = None;
        for k in g.iter() {
            if ct_eq(&k.hash, &h) {
                hit = Some(k);
            }
        }
        hit.filter(|k| k.active.load(Relaxed) && k.expires_unix.is_none_or(|e| e > now_s())).cloned()
    }
    /// Charge one request; `Err` is the number of seconds to wait.
    pub fn admit(&self, key: &Arc<Key>) -> Result<Pass, f64> {
        let l = &key.limits;
        {
            let mut b = lock(&key.bucket);
            let now = Instant::now();
            b.0 = (b.0 + (now - b.1).as_secs_f64() * l.rps).min(l.burst);
            b.1 = now;
            if b.0 < 1.0 {
                self.denied.fetch_add(1, Relaxed);
                return Err((1.0 - b.0) / l.rps);
            }
            b.0 -= 1.0;
        }
        if key.flying.fetch_add(1, Relaxed) >= l.in_flight {
            key.flying.fetch_sub(1, Relaxed);
            self.denied.fetch_add(1, Relaxed);
            return Err(1.0);
        }
        key.requests.fetch_add(1, Relaxed);
        Ok(Pass(key.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// A new key's secret is 192 bits nobody else gets, and whose it is shows in it; its id is new, too.
    #[test]
    fn new_keys_are_unguessable_and_say_whose() {
        let k = Keys::new("acme", Limits { rps: 1.0, burst: 1.0, in_flight: 1, max_keys: 0 });
        let (mut secrets, mut ids) = (std::collections::HashSet::new(), std::collections::HashSet::new());
        for _ in 0..200 {
            let (s, key) = k.add("t", false, None);
            let random = s.strip_prefix("sg_acme_").expect("whose it is");
            assert!(random.len() == 48 && random.bytes().all(|c| c.is_ascii_hexdigit()), "{s}");
            assert_eq!(tenants_in(&s).0, ["acme"]);
            assert!(secrets.insert(s) && ids.insert(key.id.clone()));
        }
    }

    /// Nothing of a secret's random part is kept: neither in memory, where the lists take it from, nor in the file.
    #[test]
    fn nothing_random_of_a_secret_is_kept() {
        for (tenant, admin) in [("local", false), ("local", true), ("acme", false), ("a_b-c.d", true)] {
            let k = Keys::new(tenant, limits());
            let (secret, key) = k.add_with("one", admin, true, None);
            let (kind, random) = secret.split_at(secret.len() - 48);
            let kept = k.dump();
            for at in 0..=random.len() - 8 {
                assert!(!kept.contains(&random[at..at + 8]), "the file has characters {at} to {} of the random part: {kept}", at + 8);
            }
            assert_eq!(key.prefix, kind, "what is shown says whose key it is and no more");
        }
    }

    /// Files written before have the first 8 characters of the random part. Such a file is read, its keys go on, and nobody is shown
    /// them any more; the next time the file is written they are gone from it.
    #[test]
    fn an_older_file_is_read_and_its_random_characters_are_dropped() {
        for (kind, tenant) in [("sg_", "local"), ("mote_admin_", "local"), ("sg_a_b-c.d_", "a_b-c.d")] {
            let (random, k) = ("0123456789abcdef".repeat(3), Keys::new(tenant, limits()));
            let secret = format!("{kind}{random}");
            k.add_with("one", false, true, None);
            let mut j = J::parse(k.dump().as_bytes()).unwrap();
            *field(&mut records(&mut j)[0], "sha256") = J::Str(hex(&sha256(secret.as_bytes())));
            *field(&mut records(&mut j)[0], "prefix") = J::Str(secret[..secret.len() - 40].into());
            k.load(j.to_string().as_bytes()).unwrap();
            let key = k.lookup(&secret).expect("the key of an older file is refused");
            assert_eq!(key.prefix, kind);
            assert!(!k.dump().contains(&random[..8]), "{}", k.dump());
        }
    }

    fn limits() -> Limits {
        Limits { rps: 100.0, burst: 100.0, in_flight: 10, max_keys: 10 }
    }
    fn field<'a>(j: &'a mut J, name: &str) -> &'a mut J {
        match j {
            J::Obj(o) => {
                let at = o.iter().rposition(|(n, _)| n == name).unwrap();
                &mut o[at].1
            }
            _ => panic!("not an object"),
        }
    }
    fn records(j: &mut J) -> &mut Vec<J> {
        match field(j, "keys") {
            J::Arr(a) => a,
            _ => panic!("not an array"),
        }
    }

    #[test]
    fn a_damaged_record_changes_no_existing_key() {
        let k = Keys::new("local", limits());
        let (secret, _) = k.add_with("one", false, true, None);
        let before = k.dump();
        let mut j = J::parse(before.as_bytes()).unwrap();
        *field(&mut records(&mut j)[0], "manage") = J::Bool(false);
        records(&mut j).push(J::Obj(vec![("id".into(), J::Str("broken".into()))]));
        assert!(k.load(j.to_string().as_bytes()).is_err());
        assert_eq!(k.dump(), before, "a record before the damaged one was applied");
        assert!(k.lookup(&secret).is_some_and(|k| k.may_manage()));
    }

    #[test]
    fn a_changed_hash_and_manage_are_loaded() {
        let k = Keys::new("local", limits());
        let (old, _) = k.add_with("one", false, true, None);
        let new = format!("sg_{:048x}", 0x1234);
        let mut j = J::parse(k.dump().as_bytes()).unwrap();
        *field(&mut records(&mut j)[0], "sha256") = J::Str(hex(&sha256(new.as_bytes())));
        *field(&mut records(&mut j)[0], "prefix") = J::Str("sg_".into());
        *field(&mut records(&mut j)[0], "manage") = J::Bool(false);
        k.load(j.to_string().as_bytes()).unwrap();
        assert!(k.lookup(&old).is_none(), "the old hash still counts");
        assert!(k.lookup(&new).is_some_and(|k| !k.may_manage()), "the new hash or manage flag did not count");
    }

    #[test]
    fn a_string_manage_flag_is_damage() {
        let k = Keys::new("local", limits());
        k.add_with("one", false, false, None);
        let before = k.dump();
        let mut j = J::parse(before.as_bytes()).unwrap();
        *field(&mut records(&mut j)[0], "manage") = J::Str("false".into());
        assert!(k.load(j.to_string().as_bytes()).is_err());
        assert_eq!(k.dump(), before);
    }

    #[test]
    fn an_empty_object_is_not_an_empty_key_set() {
        let k = Keys::new("local", limits());
        let (secret, _) = k.add_with("one", false, true, None);
        let before = k.dump();
        assert!(k.load(b"{}").is_err());
        assert_eq!(k.dump(), before);
        assert!(k.lookup(&secret).is_some());
    }

    #[test]
    fn key_file_fields_have_strict_types() {
        for (name, value) in [
            ("active", J::Str("true".into())),
            ("admin", J::Int(0)),
            ("created", J::Str("0".into())),
            ("requests", J::Bool(true)),
            ("manage", J::Null),
        ] {
            let k = Keys::new("local", limits());
            k.add_with("one", false, true, None);
            let before = k.dump();
            let mut j = J::parse(before.as_bytes()).unwrap();
            *field(&mut records(&mut j)[0], name) = value;
            assert!(k.load(j.to_string().as_bytes()).is_err(), "{name} had the wrong type");
            assert_eq!(k.dump(), before, "{name} changed the table");
        }
        let k = Keys::new("local", limits());
        k.add_with("one", false, true, None);
        let mut j = J::parse(k.dump().as_bytes()).unwrap();
        *field(&mut j, "keys") = J::Obj(vec![]);
        assert!(k.load(j.to_string().as_bytes()).is_err(), "an object counted as the key array");
        let mut j = J::parse(k.dump().as_bytes()).unwrap();
        if let J::Obj(o) = &mut records(&mut j)[0] {
            o.retain(|(n, _)| n != "manage");
        }
        assert!(k.load(j.to_string().as_bytes()).is_ok(), "the older optional manage field is refused");
    }
}
