//! The HTTP API: routing, authentication and the JSON shapes described in docs/HTTP_API.md.
use snowglob_glint::say;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use snowglob_base_edge::api::exec::{Call as Asked, Command, Exec, Target};
use snowglob_base_edge::api::fork::Fork;
use snowglob_base_edge::api::routes::{open_at_home, NOT_YOURS};
use snowglob_base_edge::api::sessions::{Create, Limit, LimitAsk, TemplateWish};
use snowglob_base_edge::api::socket::Op as SocketOp;
use snowglob_base_edge::api::{self as door, fail, route, Console, Fail, Route, Templates, V1};

use crate::auth::{now_s, shown, Key, Shown, COOKIE};
use crate::foreign::Foreign;
use crate::http::{Conn, Request};
use crate::hub::Hub;
use crate::obj;
use crate::outbound::Access;
use crate::session::{Cell, Done, FileOut, Limits, Mode, Msg, Op, OpKind, Out};
use crate::share::no_more;
use crate::tmpl::{BuildRequest, Template};
use crate::util::{hex, lock, random, sha256, unix_ns, Chan, J};

include!(concat!(env!("OUT_DIR"), "/console.rs"));

const MAX_FILE: usize = door::files::MAX_FILE;
const MAX_TEMPLATES: usize = 32;
const COOKIE_LIFE: u64 = 7 * 86_400;
/// Sign-ins of one key that are kept; a newer one signs the oldest out.
const SIGN_INS: usize = 16;
const NOT_THIS_CONNECTION: &str = "this connection belongs to another key; use a new connection";
/// Visitors with a demo key at one time.
const DEMO_KEYS: usize = 256;
const DEMO_LIFE: Duration = Duration::from_secs(300);
const DEMO: crate::auth::Limits = crate::auth::Limits { rps: 12.0, burst: 40.0, in_flight: 6, max_keys: 0 };
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; \
                   connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

type Reply = Result<(u16, J), Fail>;

pub struct Api {
    pub hub: Arc<Hub>,
    /// SHA-256 of a console cookie -> key id, expiry.
    /// Of a cookie's hash: the key, until when, and the number of the sign-in, which grows.
    logins: Mutex<HashMap<[u8; 32], (String, u64, u64)>>,
    signed_in: AtomicU64,
    /// Behind the front, which hands on a cookie only while it counts: where it hears that.
    front: std::sync::OnceLock<crate::front::ToFront>,
    /// Name of a demo session -> id of the token that made it, and of the session: the name can be somebody else's by now.
    demo: Mutex<HashMap<String, (String, u64)>>,
    /// Id of a demo token -> where it was asked for.
    visitors: Mutex<HashMap<String, u64>>,
    last_burst: Mutex<Option<Instant>>,
    /// Who waits for the comparison that the clerk will read next (`comparison`).
    comparison_for: Arc<Mutex<Vec<mpsc::Sender<Arc<Option<J>>>>>>,
}

/// How often who waits for a machine looks whether the server stops.
const LOOK: Duration = Duration::from_millis(500);
/// A key that was lost must end when it is revoked. If it could make others, or revoke those of the owner, it would not.
fn operator(k: &Key) -> Result<(), Fail> {
    // The control of a test (SNOWGLOB_ANY_OPERATOR=1): any key may.
    if k.admin || snowglob_flake::switch("SNOWGLOB_ANY_OPERATOR").is_ok_and(|v| v == "1") {
        Ok(())
    } else {
        fail(403, "only an admin token makes and revokes keys; `snowglob keys admin LABEL` makes one")
    }
}
/// Keys and templates of a tenant, and its console, are for keys that may manage it.
fn manager(k: &Key) -> Result<(), Fail> {
    if k.may_manage() {
        Ok(())
    } else {
        fail(403, "this key may not manage its tenant: the console, keys and changes of templates are for keys made with \"manage\"")
    }
}
/// Building and deleting templates manages the tenant; listing and reading them doesn't.
fn template_change(t: &Templates, k: &Key) -> Result<(), Fail> {
    match t {
        Templates::Delete(_) | Templates::DeleteDefault | Templates::Build => manager(k),
        Templates::List | Templates::Get(_) | Templates::NotAllowed => Ok(()),
    }
}
/// Whether the browser came over https, which ends at a proxy: the operator says so, or the proxy. Who lies harms only themselves. A page at
/// `https://` signs in only where `--public-url` says so (`page_is_ours`).
fn secure(r: &Request, public: Option<&str>) -> &'static str {
    let https = public.is_some_and(|p| p.starts_with("https://")) || r.header("x-forwarded-proto") == Some("https");
    if https {
        "; Secure"
    } else {
        ""
    }
}
/// The address in `--public-url` as browsers write it in `Origin` (crates/base-edge).
pub use snowglob_base_edge::api::console::public_origin;

thread_local! {
    /// When to try again, in seconds, for the refusal that this thread sends next.
    static RETRY: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}
/// A machine that crashes in a loop has to wait before it works again.
fn calm(cell: &Cell) -> Result<(), Fail> {
    let Some(d) = lock(&cell.crashes).rest(Instant::now()) else { return Ok(()) };
    let s = d.as_secs() + 1;
    RETRY.set(s);
    fail(429, format!("this session crashed again and again; it rests for {s} s more. Undo goes back at once"))
}

/// One command, ready to be sent to a machine.
struct Call {
    kind: OpKind,
    timeout: Duration,
}

mod console;
mod exec;
mod fork;
mod sessions;
mod socket;
mod templates;
mod v1;

pub use console::{burst, pick, Burst};
pub use socket::serve_socket;

impl Api {
    pub fn new(hub: Arc<Hub>) -> std::io::Result<Arc<Api>> {
        let a = Arc::new(Api {
            hub,
            logins: Mutex::default(),
            signed_in: AtomicU64::new(0),
            front: Default::default(),
            demo: Mutex::default(),
            visitors: Mutex::default(),
            last_burst: Mutex::default(),
            comparison_for: Arc::default(),
        });
        let w = Arc::downgrade(&a);
        std::thread::Builder::new().name("janitor".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(10));
            let Some(a) = w.upgrade() else { return };
            a.sweep();
        })?;
        Ok(a)
    }
    /// From now on the front is told who signs in and out. To be said before the first client is let in.
    pub fn tell_front(&self, to: crate::front::ToFront) {
        let _ = self.front.set(to);
    }
    /// This sign-in is over. The front hears it while the sign-ins are held, so that it hears of all in their order.
    fn sign_out(&self, logins: &mut HashMap<[u8; 32], (String, u64, u64)>, cookie: &[u8; 32]) {
        if logins.remove(cookie).is_some() {
            if let Some(f) = self.front.get() {
                f.signed_out(cookie);
            }
        }
    }
    /// Remove sessions of expired demo tokens; keep the key file's counters fresh.
    fn sweep(&self) {
        let live: Vec<String> =
            self.hub.auth.all().iter().filter(|k| k.expires_unix.is_some_and(|e| e > now_s())).map(|k| k.id.clone()).collect();
        lock(&self.visitors).retain(|k, _| live.contains(k));
        let dead: Vec<(String, u64)> =
            lock(&self.demo).iter().filter(|(_, o)| !live.contains(&o.0)).map(|(s, o)| (s.clone(), o.1)).collect();
        for (s, sid) in dead {
            // Under its name there may be a customer's session by now.
            if self.hub.cell(&s).is_some_and(|c| c.sid == sid) {
                let _ = self.delete_session(&s);
            }
            lock(&self.demo).remove(&s);
        }
        let mut l = lock(&self.logins);
        let over: Vec<[u8; 32]> = l.iter().filter(|(_, l)| l.1 <= now_s()).map(|(c, _)| *c).collect();
        over.iter().for_each(|c| self.sign_out(&mut l, c));
    }
    pub fn handle<S: Read + Write>(&self, req: Request, c: &mut Conn<S>) {
        let t0 = Instant::now();
        self.hub.stats.requests.fetch_add(1, Relaxed);
        let segs = req.segments();
        let s: Vec<&str> = segs.iter().map(String::as_str).collect();
        if open_at_home(&s) {
            if let Err(e) = self.at_home(&req, c) {
                c.close();
                return self.finish(c, Err(e));
            }
        }
        // The control of a test (PK_CONSOLE=always): the console is served also without --console, as before.
        let console = self.hub.cfg.console || snowglob_flake::switch("PK_CONSOLE").is_ok_and(|v| v == "always");
        let r = match route(&req.method, &s) {
            // Without --console there is none: its pages, the sign-in and its calls are answered as paths that don't exist.
            Route::Console(_) if !console => fail(404, "no such endpoint"),
            Route::Asset if !console => return c.error(404, "not found"),
            Route::Health => Ok((200, self.health())),
            Route::V1(v) => match self.data_plane(&req, &s[1..], v, c, t0) {
                Some(r) => r,
                None => return,
            },
            Route::Console(k) => match self.console(&req, k, c, t0) {
                Some(r) => r,
                None => return,
            },
            Route::NoEndpoint => fail(404, "no such endpoint"),
            Route::Asset => return self.asset(&req, c),
        };
        self.finish(c, r);
    }
    /// Behind the front strangers are served by the tenant `local`. Who gets to another one without a good key, with a cookie that is over,
    /// hears nothing there, also of what is open to everybody.
    fn at_home<S: Read + Write>(&self, req: &Request, c: &Conn<S>) -> Result<(), Fail> {
        let open = !self.hub.cfg.behind_front || self.hub.auth.tenant() == "local" || c.known;
        if open {
            Ok(())
        } else {
            self.who(req, c.served).map(|_| ())
        }
    }
    fn finish<S: Read + Write>(&self, c: &mut Conn<S>, r: Reply) {
        match r {
            Ok((code, mut j)) => {
                if j.get("ok") == &J::Null {
                    if let J::Obj(o) = &mut j {
                        o.insert(0, ("ok".into(), true.into()));
                    }
                }
                c.json(code, &j)
            }
            Err((code, m)) => {
                self.hub.stats.errors.fetch_add(1, Relaxed);
                let mut j = obj! {"ok" => false, "error" => m};
                if code == 429 {
                    j.push("retry_after_s", RETRY.take().max(1));
                }
                c.json(code, &j)
            }
        }
    }
    fn health(&self) -> J {
        obj! {
            "status" => "ok", "active_sessions" => self.hub.cells.read().unwrap_or_else(|e| e.into_inner()).len(),
            "healthy_backends" => 1, "total_backends" => 1, "version" => env!("CARGO_PKG_VERSION"),
            "storage" => self.hub.keep().and_then(|k| k.trouble()).map_or(J::Null, J::from),
            "features" => vec![J::from("expiry"), J::from("strict_fields"), J::from("fresh")],
        }
    }
    fn asset<S: Read + Write>(&self, req: &Request, c: &mut Conn<S>) {
        if req.method != "GET" && req.method != "HEAD" {
            return c.error(405, "method not allowed");
        }
        let p = req.path.trim_start_matches('/');
        let p = if p.is_empty() { "index.html" } else { p };
        let find = |n: &str| FILES.iter().find(|f| f.0 == n);
        let f = find(p).or_else(|| find(&format!("{p}.html"))).or_else(|| if p.contains('.') { None } else { find("index.html") });
        let Some((name, mime, data)) = f else { return c.error(404, "not found") };
        let cache = if name.ends_with(".woff2") { "public, max-age=31536000" } else { "no-cache" };
        let h = [
            ("Content-Security-Policy", CSP.to_string()),
            ("X-Content-Type-Options", "nosniff".into()),
            ("Referrer-Policy", "no-referrer".into()),
            ("Cache-Control", cache.into()),
        ];
        c.reply(200, mime, &h, data)
    }

    // ---- who is asking ----
    /// The key behind a bearer token or console cookie. A cookie only counts for requests that
    /// come from our own pages.
    fn identify(&self, req: &Request) -> Result<Arc<Key>, Fail> {
        let auth = &self.hub.auth;
        let cookie = match shown(req) {
            Some(Shown::Key(k)) => return auth.lookup(k).ok_or((401, "invalid API key".into())),
            Some(Shown::Cookie(c)) => c,
            None => return fail(401, "missing API key: send 'Authorization: Bearer <key>'"),
        };
        let id = lock(&self.logins).get(&sha256(cookie.as_bytes())).filter(|l| l.1 > now_s()).map(|l| l.0.clone());
        let key = id.and_then(|id| auth.all().into_iter().find(|k| k.id == id && k.active.load(Relaxed)));
        let key = key.ok_or((401, "signed out".to_string()))?;
        if req.method != "GET" && req.method != "HEAD" && !self.page_is_ours(req) {
            return fail(403, "cross-origin request refused");
        }
        Ok(key)
    }
    /// Whether the `Origin` of a request is one of our pages.
    fn page_is_ours(&self, req: &Request) -> bool {
        let origin = req.header("origin");
        match &self.hub.cfg.public {
            Some(p) => origin == Some(p),
            // Then browsers reach this server itself, which speaks plain http: ours is `http://` and the host and port that `Host` names,
            // as browsers write them in `Origin`. Without a host on either side, nothing is ours. `serve` asks for `--public-url` where
            // others reach the console.
            None => {
                origin.is_some_and(|o| req.header("host").and_then(|h| public_origin(&format!("http://{h}")).ok()).is_some_and(|h| h == o))
            }
        }
    }
    /// Whose request this is, `served` being how many this connection has had before it.
    pub fn who(&self, req: &Request, served: u64) -> Result<Arc<Key>, Fail> {
        self.identify(req).map_err(|e| {
            if e.0 == 401 && self.hub.cfg.behind_front && served > 0 {
                // Connections are bound to the tenant of their first request.
                return (421, NOT_THIS_CONNECTION.into());
            }
            e
        })
    }
    /// Identify, then charge the request to the key's limits.
    fn admit<S: Read + Write>(&self, req: &Request, c: &mut Conn<S>) -> Option<(Arc<Key>, crate::auth::Pass)> {
        let key = match self.who(req, c.served) {
            Ok(k) => {
                c.known = true;
                k
            }
            Err(e) => {
                if e.0 == 421 {
                    c.close();
                }
                self.finish(c, Err(e));
                return None;
            }
        };
        match self.hub.auth.admit(&key) {
            Ok(p) => Some((key, p)),
            Err(wait) => {
                let s = wait.ceil().max(1.0) as u64;
                c.json(429, &obj! {"ok" => false, "error" => "rate limit exceeded", "retry_after_s" => s});
                None
            }
        }
    }

    // ---- /v1 ----
    /// The demo token that this very session was made with.
    fn visitor(&self, c: &Cell) -> Option<String> {
        lock(&self.demo).get(&c.name).filter(|o| o.1 == c.sid).map(|o| o.0.clone())
    }
    /// The session, for somebody with this key: a demo token opens what it made, and nothing by its name alone.
    fn cell_for(&self, name: &str, demo: Option<&Arc<Key>>) -> Result<Arc<Cell>, Fail> {
        let c = self.cell(name)?;
        // The control of a test (PK_DEMO=theirs): any demo- session is a visitor's, as S2 of the first outside review found it.
        let any = snowglob_flake::switch("PK_DEMO").is_ok_and(|v| v == "theirs");
        if demo.is_some_and(|k| self.visitor(&c).as_ref() != Some(&k.id)) && !any {
            return fail(403, NOT_YOURS);
        }
        Ok(c)
    }
    fn cell(&self, name: &str) -> Result<Arc<Cell>, Fail> {
        self.hub.free(Some(name))?;
        self.hub.cell(name).ok_or(()).or_else(|_| {
            self.hub.sound(name)?;
            self.stored(None, self.hub.left(Some(name)))?;
            fail(404, format!("no session named '{name}'"))
        })
    }
    fn template(&self, w: &TemplateWish) -> Result<Arc<Template>, Fail> {
        self.hub.template(w.name())
    }
    /// That something is not there is an answer too, and waits until the disk has what took it away.
    fn missing(&self, cell: &Cell, e: Fail) -> Fail {
        let lsn = if e.0 == 404 { cell.last_lsn.load(Relaxed) } else { 0 };
        self.commit(cell, lsn).map_or_else(|e| e, |_| e)
    }
    fn commit(&self, cell: &Cell, lsn: u64) -> Result<(), Fail> {
        self.stored(Some(cell), lsn)
    }
    fn stored(&self, cell: Option<&Cell>, lsn: u64) -> Result<(), Fail> {
        match self.hub.keep() {
            Some(w) if lsn > 0 && !w.commit(lsn) => {
                // Whose share it was: then there is something to be done about it.
                let why = cell.and_then(|c| c.share.why()).filter(|_| w.lost(lsn)).map_or(String::new(), |why| format!(": {why}"));
                fail(507, format!("this could not be stored; nothing was acknowledged{why}"))
            }
            _ => Ok(()),
        }
    }
    /// What a machine answers, or why it doesn't: once the server stops it runs no more.
    fn wait<T>(&self, ch: &Chan<T>) -> Result<T, Fail> {
        for _ in 0..60 {
            let stops = self.hub.sched.quit.load(Relaxed);
            // What was running then may just be done.
            match ch.recv(if stops { LOOK / 20 } else { LOOK }) {
                Some(v) => return Ok(v),
                None if stops => return fail(503, "shutting down"),
                None => {}
            }
        }
        fail(503, "the machine did not answer")
    }
    /// Send a message that is answered with a value.
    fn ask(&self, cell: &Arc<Cell>, m: impl FnOnce(Arc<Chan<Out>>) -> Msg) -> Result<J, Fail> {
        let ch = Arc::new(Chan::default());
        cell.send(&self.hub, m(ch.clone()), Mode::Request);
        match self.wait(&ch)? {
            Out::Val { r, lsn } => {
                let j = r.map_err(|e| self.missing(cell, e))?;
                self.commit(cell, lsn)?;
                Ok(j)
            }
            _ => fail(503, "the machine did not answer"),
        }
    }
    /// Run on the thread that may use the file system, and wait.
    fn on_clerk<T: Send + 'static>(&self, f: impl FnOnce(&Arc<Hub>) -> T + Send + 'static) -> Result<T, Fail> {
        self.on_clerk_for(f, Duration::from_secs(60))
    }
    fn on_clerk_for<T: Send + 'static>(&self, f: impl FnOnce(&Arc<Hub>) -> T + Send + 'static, timeout: Duration) -> Result<T, Fail> {
        let (tx, rx) = mpsc::channel();
        self.hub.defer(move |h| {
            let _ = tx.send(f(h));
        });
        rx.recv_timeout(timeout).map_err(|_| (503, "the clerk did not answer".into()))
    }
}

/// Which host answered, for those who compare: the same on one host, different on others. The name of the host itself is not for
/// whoever runs code there, so it is a number made of it.
pub fn backend_id() -> String {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        let mut b = [0u8; 256];
        // SAFETY: the buffer is valid and one byte longer than the length given.
        unsafe { libc::gethostname(b.as_mut_ptr().cast(), 255) };
        hex(&sha256(&b[..b.iter().position(|c| *c == 0).unwrap_or(0)])[..6])
    })
    .clone()
}
fn expires(c: &Cell) -> Option<u64> {
    Some(c.limits.idle_s).filter(|s| *s > 0)
}
fn last_used_first<T>(v: &mut [T], used: impl Fn(&T) -> &AtomicU64) {
    // Looked at once each: a machine that runs changes it at any moment.
    v.sort_by_cached_key(|c| std::cmp::Reverse(used(c).load(Relaxed)));
}
/// What a crash may take back of the session, by the name of `--durability` (docs/HTTP_API.md, "What a crash can take back"):
/// `off` for one that isn't stored, ephemeral ones included.
fn durability(hub: &Hub, c: &Cell) -> &'static str {
    match () {
        _ if !c.durable => "off",
        _ if hub.cfg.acked => "acked",
        _ => "delta",
    }
}
fn session_json(c: &Arc<Cell>, durability: &'static str) -> J {
    let now = unix_ns();
    // One look, since a second one in the same expression would wait for the first for ever.
    let (crashes, rest) = {
        let k = lock(&c.crashes);
        (k.all, k.rest(Instant::now()))
    };
    let ram = c.ram_kib.load(Relaxed);
    let cwd = c.core.try_lock().map(|g| g.s.cwd.clone()).unwrap_or_else(|_| c.template.cwd.clone());
    obj! {
        "session_id" => c.name.as_str(), "template" => c.template.name.as_str(), "cwd" => cwd, "mode" => c.mode(), "durability" => durability,
        "age_s" => now.saturating_sub(c.created_ns) / 1_000_000_000,
        "idle_secs" => now.saturating_sub(c.used_ns.load(Relaxed)) / 1_000_000_000, "expires_after_s" => expires(c),
        "snapshot_ram_kib" => ram, "ram_delta_kib" => ram,
        "disk_delta_kib" => c.disk_kib.load(Relaxed).saturating_sub(c.template.disk_kib), "stored_kib" => c.share.all() / 1024,
        "crashes" => crashes, "rests_for_s" => rest.map(|d| d.as_secs() + 1),
        "key_id" => Some(c.share.key_id()).filter(|k| !k.is_empty()),
    }
}
/// The limits a request asked for (checked at the door), on top of `have`.
fn limits(ask: &LimitAsk, mut have: Limits) -> Limits {
    // Not inherited: a copy is often made to be kept.
    have.idle_s = ask.idle_s();
    for &(which, v) in ask.set() {
        *match which {
            Limit::CpuS => &mut have.cpu_s,
            Limit::LifeS => &mut have.life_s,
            Limit::OutputKib => &mut have.output_kib,
            Limit::StoredMib => &mut have.stored_mib,
        } = v;
    }
    have
}
/// A command as the door let it through, as the machine takes it.
fn call(c: Asked) -> Call {
    let timeout = c.timeout();
    let kind = match c.into_command() {
        Command::Exec { cmd, env } => OpKind::Exec { cmd, env: env.into_pairs() },
        Command::Rpc { code, payload, env } => OpKind::Rpc { code, payload, env: env.into_pairs() },
    };
    Call { kind, timeout }
}

// ---- Unix socket ----

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    /// The standard library ends a sort whose order contradicts itself: the list of 50 busy machines was an internal error now and then.
    #[test]
    fn machines_can_be_listed_while_they_run() {
        let all: Vec<AtomicU64> = (0..200).map(AtomicU64::new).collect();
        let over = AtomicBool::new(false);
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in (0..u64::MAX).take_while(|_| !over.load(Relaxed)) {
                    all[(i * 7919 % 200) as usize].store(i * 104_729 % 1000, Relaxed);
                }
            });
            let r = std::panic::catch_unwind(|| (0..20_000).for_each(|_| last_used_first(&mut all.iter().collect::<Vec<_>>(), |c| c)));
            over.store(true, Relaxed);
            assert!(r.is_ok());
        });
    }
    #[test]
    fn a_failed_clerk_task_does_not_panic_its_caller() {
        let (a, _) = served();
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            a.on_clerk_for(|_| -> () { panic!("planted clerk failure") }, Duration::from_millis(10))
        }));
        assert!(answer.is_ok(), "the clerk's panic reached its caller");
        assert_eq!(answer.unwrap().unwrap_err().0, 503);
    }

    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn a_template_that_is_gone_after_a_build_is_not_indexed() {
        if snowglob_flake::switch("PK_TEMPLATE_GONE").is_err() {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            c.args(["--exact", "api::tests::a_template_that_is_gone_after_a_build_is_not_indexed", "--nocapture", "--test-threads=1"]);
            let o = c.env("PK_TEMPLATE_GONE", "1").output().unwrap();
            let said = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            assert!(o.status.success(), "{said}");
            return;
        }
        let (a, _) = served();
        let mut req = Request::default();
        req.body = br#"{"name":"new","image":"local:x"}"#.to_vec();
        let answer = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.templates(Templates::Build, &req)));
        assert!(answer.is_ok(), "a missing template panicked the response");
        assert_eq!(answer.unwrap().unwrap_err().0, 404);
    }

    /// The comparison is there for anybody, without a key, and is read on the one thread that does the file work of all: a crowd that
    /// asks for it holds up whoever comes after them by one reading of the file, not by one for each of them. What each gets is the
    /// file as it was after they asked.
    #[test]
    fn a_crowd_that_asks_for_the_comparison_is_one_piece_of_file_work() {
        const CROWD: usize = 40;
        let d = std::env::temp_dir().join(format!("snowglob-comparison-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (a, _) = served_from(Some(d.clone()));
        // Large, so that reading it takes long beside everything else here.
        let write = |method: &str| {
            let rows = (0..100_000).map(|i| format!("{{\"id\":\"{i}\"}}")).collect::<Vec<_>>().join(",");
            std::fs::write(d.join("comparison.json"), format!("{{\"method\":\"{method}\",\"rows\":[{rows}]}}")).unwrap();
        };
        let ask = |a: &Api| {
            let j = a.comparison().unwrap();
            j.as_ref().as_ref().expect("the file is there").get("method").to_string()
        };
        write("old");
        let one = (0..3).map(|_| (Instant::now(), ask(&a)).0.elapsed()).min().unwrap();
        // The thread is busy while the crowd comes, and then somebody with other work for it.
        let (go, busy) = mpsc::channel::<()>();
        a.hub.defer(move |_| _ = busy.recv());
        let waited = std::thread::scope(|s| {
            let crowd: Vec<_> = (0..CROWD).map(|_| s.spawn(|| ask(&a))).collect();
            std::thread::sleep(Duration::from_millis(300));
            write("new");
            let (done, other) = mpsc::channel();
            a.hub.defer(move |_| _ = done.send(()));
            let t = Instant::now();
            go.send(()).unwrap();
            other.recv_timeout(Duration::from_secs(60)).unwrap();
            let waited = t.elapsed();
            for c in crowd {
                assert_eq!(c.join().unwrap(), "\"new\"", "an answer older than the question");
            }
            waited
        });
        std::fs::remove_dir_all(&d).unwrap();
        assert!(waited < one * CROWD as u32 / 4, "{CROWD} who asked held up the next by {waited:?}; one reading takes {one:?}");
    }

    /// A server without files whose template is the scripted machine, and a key of it.
    fn served() -> (Arc<Api>, Arc<Key>) {
        served_from(None)
    }
    /// The same with a directory for its data.
    fn served_from(data: Option<std::path::PathBuf>) -> (Arc<Api>, Arc<Key>) {
        use crate::vm::{fake::Fake, Slot, Vm};
        let l = crate::auth::Limits { rps: 1e9, burst: 1e9, in_flight: 100, max_keys: 10 };
        let auth = crate::auth::Auth::open(None, "local", l).unwrap();
        let key = auth.add("test", false, None).1;
        let cfg = crate::hub::Cfg { slots: 1, data, ..Default::default() };
        let hub = Hub::open(cfg, auth, Box::new(Slot::plain), Box::new(Fake::default())).unwrap();
        let mut vm = Fake::default();
        let w =
            crate::vm::Input::Spawn { argv: vec!["python3".into()], env: vec![], cwd: "/work".into(), user: (0, 0, vec![]), stdin: true };
        let pid = vm.apply(&w);
        // SAFETY: the scripted fake has no guest CPUs.
        let mut t = unsafe { Template::from_vm("default", Box::new(vm), vec![], "/work") };
        (t.python, t.rpc) = (Some("python3".into()), Some(pid as u32));
        // SAFETY: the scripted fake has no guest CPUs.
        unsafe { hub.add_template(t) }.unwrap();
        (Api::new(hub).unwrap(), key)
    }
    /// What the console starts takes memory like anything else. On nobody's account it was outside of `--key-memory-mib`.
    #[test]
    fn what_the_console_starts_is_on_the_account_of_its_key() {
        for (path, body) in
            [("playground", "{\"code\":\"1\"}"), ("playground", "{\"code\":\"1\",\"session_id\":\"a\"}"), ("burst", "{\"count\":1}")]
        {
            let (a, key) = served();
            let r = if path == "burst" {
                a.burst(door::console::burst(body.as_bytes(), 1000).unwrap(), &key)
            } else {
                a.playground(door::console::playground(body.as_bytes()).unwrap(), &key, Instant::now())
            };
            assert!(r.is_ok(), "{path} {body}: {r:?}");
            assert!(a.hub.has_number(key.owner()), "{path} {body}: nobody was charged");
        }
    }
    /// Asking for a name that is taken costs a look at it, not a copy of a machine each time.
    #[test]
    fn a_name_that_is_taken_copies_no_machine() {
        let (a, key) = served();
        let copies = || crate::vm::fake::COPIES.get();
        let before = copies();
        let named = || Create::parse(br#"{"session_id":"a"}"#, false).unwrap();
        let (one, new) = a.create(named(), Some(&key)).unwrap();
        assert!(new && copies() > before, "the control: a new one is a copy");
        let before = copies();
        let (two, new) = a.create(named(), Some(&key)).unwrap();
        assert!(!new && Arc::ptr_eq(&one, &two));
        assert_eq!(copies(), before, "a machine was copied and thrown away");
    }
}
