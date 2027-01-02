//! Templates: images pulled, started, warmed up and sealed, so that a session is a clone of a
//! machine whose interpreter is already waiting for work.
use snowglob_glint::say;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::*};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::hub::{state, state_since_large, Hub};
use crate::image::{ImageFile, Pager};
use crate::obj;
use crate::registry::Registry;
use crate::room::{count_on, Seen, Shared, Whose};
use crate::session::Cell;
use crate::session::{Carried, Env, Snap, State};
use crate::share::Share;
use crate::util::{lock, random, unix_ns, J};
use crate::vm::{Event, Input, PageSink, PageSource, Pid, Run, Vm};
use crate::wal::{self, Dec, Enc};

/// Resident interpreter behind `/rpc`: one JSON request per line on stdin; the end of a run is
/// reported on stderr as NUL, nonce, exit code and working directory.
pub const WORKER: &str = include_str!("worker.py");

/// A prepared machine and its publication data. Every public constructor is unsafe: its caller keeps the machine at rest whenever it is
/// copied or read through `Vm`'s unsafe methods. Safe operations on a published template rely on that invariant.
pub struct Template {
    pub id: u64,
    pub name: String,
    pub image: Option<String>,
    pub shell: String,
    pub python: Option<String>,
    pub env: Env,
    pub cwd: String,
    pub rpc: Option<Pid>,
    pub disk_kib: u64,
    pub size_mib: u64,
    /// Preferred execution slot, so that code and data caches stay warm.
    pub affinity: usize,
    /// Entrypoint and user, for machines made by `snowglob run`.
    pub main: Option<Main>,
    /// Whether services sleep through timers unless told otherwise, see `Core::deep`.
    pub sleep_through: bool,
    /// Sealed with `Vm::seal_lightly`. Only fork points are.
    light: bool,
    /// Shell commands that show what machines will typically do, see `warm_code`.
    pub samples: Vec<String>,
    /// Set for fork points: what they were forked from. Their files hold only the difference.
    pub base: Option<Arc<Template>>,
    pub carried: Carried,
    /// The key that made this copy point, if it is one, and what it holds on the disk.
    pub owner: String,
    pub share: Share,
    /// Whether its file is there. No machine of it is stored before, see `Hub::stored`.
    on_disk: AtomicBool,
    /// And its name in the list.
    listed: AtomicBool,
    /// Private so safe outside callers cannot run this machine or begin a guest through it.
    vm: Box<dyn Vm>,
}
pub type Main = (Vec<String>, (u32, u32, Vec<u32>));
impl Template {
    pub fn vm(&self) -> &dyn Vm {
        &*self.vm
    }
    fn samples(&self) -> Vec<String> {
        [SAMPLE_SHELL.to_string()].into_iter().chain(self.samples.iter().cloned()).collect()
    }
    pub(crate) fn is_light(&self) -> bool {
        self.light
    }
    /// Make disposable work from this template.
    ///
    /// # Safety
    /// No guest of the template machine may run or begin while the copy is made.
    pub unsafe fn warm_up_job(&self) -> WarmUp {
        WarmUp {
            // SAFETY: the caller keeps the template machine at rest; only this new copy will run.
            vm: unsafe { self.vm.dup() },
            env: self.env.clone(),
            cwd: "/work".into(),
            shell: self.shell.clone(),
            rpc: self.rpc,
            samples: self.samples(),
        }
    }
    /// A template around an already prepared machine.
    ///
    /// # Safety
    /// No guest of `vm` may run or begin while this template is copied or read through `Vm`'s unsafe methods, stored, or published.
    /// Direct mutable use before publication must stop every guest before any of those operations.
    ///
    /// ```compile_fail,E0133
    /// use snowglob_base_server::{tmpl::Template, vm::fake::Fake};
    /// let _ = Template::from_vm("default", Box::new(Fake::default()), vec![], "/");
    /// ```
    pub unsafe fn from_vm(name: &str, vm: Box<dyn Vm>, env: Vec<(String, String)>, cwd: &str) -> Template {
        let disk_kib = vm.usage().disk_kib;
        let id = u64::from_le_bytes(random()) >> 1 | 1;
        Template {
            id,
            name: name.into(),
            image: None,
            shell: "/bin/sh".into(),
            python: None,
            env: Arc::new(env),
            cwd: cwd.into(),
            rpc: None,
            disk_kib,
            size_mib: disk_kib / 1024,
            affinity: id as usize,
            main: None,
            sleep_through: false,
            light: false,
            samples: vec![],
            base: None,
            carried: Carried::default(),
            owner: String::new(),
            share: Share::default(),
            on_disk: AtomicBool::new(false),
            listed: AtomicBool::new(false),
            vm,
        }
    }
    /// A nameless template for the forks of a session.
    ///
    /// # Safety
    /// No guest of `s.vm` or its base may run or begin while the template is made and sealed.
    unsafe fn fork_point(parent: &Arc<Template>, s: State, carried: Carried) -> Template {
        let usage = s.vm.usage();
        let id = u64::from_le_bytes(random()) >> 1 | 1;
        Template {
            id,
            name: parent.name.clone(),
            image: parent.image.clone(),
            shell: parent.shell.clone(),
            python: parent.python.clone(),
            env: s.env,
            cwd: s.cwd,
            rpc: s.rpc,
            // Sessions report what they added to the image.
            disk_kib: parent.disk_kib.min(usage.disk_kib),
            size_mib: parent.size_mib,
            affinity: parent.affinity,
            main: None,
            sleep_through: parent.sleep_through,
            light: s.vm.is_light(),
            samples: vec![],
            base: Some(parent.clone()),
            carried,
            owner: String::new(),
            share: Share::default(),
            // Whoever makes one stores it first, or drops it.
            on_disk: AtomicBool::new(true),
            listed: AtomicBool::new(true),
            vm: s.vm,
        }
    }
    /// Whether it is `t` or was made of it.
    pub fn stands_on(self: &Arc<Template>, t: &Arc<Template>) -> bool {
        std::iter::successors(Some(self), |x| x.base.as_ref()).any(|x| Arc::ptr_eq(x, t))
    }
    /// The inner `Err` names the base that has to be loaded first. `None`: damaged.
    fn load(
        kind: &dyn Vm,
        p: &Path,
        known: &HashMap<u64, Arc<Template>>,
        number: &dyn Fn(&str) -> u16,
        seen: &Seen,
    ) -> io::Result<Option<Result<Template, u64>>> {
        match ImageFile::read(p) {
            // SAFETY: the only callers pass the hub's unused factory and sealed templates from `known`.
            Ok((_file, meta, mut pages)) => Ok(unsafe { Template::decode(kind, &meta, &mut pages, known, number, seen) }),
            Err(e) if wal::from_host(&e) => Err(wal::cannot_read(p, &e)),
            Err(_) => Ok(None),
        }
    }
    /// Decode a template beside a stopped base machine. Its pages are shared with what else its key has in `seen`.
    ///
    /// # Safety
    /// No guest of `base` may run or begin while its pages are read; the decoded machine has not run. `kind` supplies the decoder under
    /// `Vm::decode`'s contract, which does not require the factory itself to be stopped.
    pub(crate) unsafe fn decode(
        kind: &dyn Vm,
        meta: &[u8],
        pages: &mut dyn PageSource,
        known: &HashMap<u64, Arc<Template>>,
        number: &dyn Fn(&str) -> u16,
        seen: &Seen,
    ) -> Option<Result<Template, u64>> {
        let mut d = Dec(meta);
        let format = d.s()?;
        if format != state() && format != state_since_large() {
            return None;
        }
        let (id, name, image, shell, python) = (d.u()?, d.s()?, d.s()?, d.s()?, d.s()?);
        let some = |s: String| (!s.is_empty()).then_some(s);
        let (env, cwd, rpc) = (Arc::new(d.pairs()?), d.s()?, d.u()?.checked_sub(1).map(|p| p as Pid));
        let (disk_kib, size_mib) = (d.u()?, d.u()?);
        let argv = (0..d.u()?).map(|_| d.s()).collect::<Option<Vec<_>>>()?;
        let (uid, gid) = (d.n()?, d.n()?);
        let groups = (0..d.u()?).map(|_| d.n()).collect::<Option<_>>()?;
        // Older versions wrote 0 or 1, and folded all fork points.
        let (sleep_through, light) = match d.u()? {
            n @ 0..=3 => (n & 1 != 0, n & 2 != 0),
            _ => return None,
        };
        let samples = (0..d.u()?).map(|_| d.s()).collect::<Option<_>>()?;
        let main = (!argv.is_empty()).then_some((argv, (uid, gid, groups)));
        let carried = Carried::decode(&mut d)?;
        let base = match d.u()? {
            0 => None,
            b => match known.get(&b) {
                Some(t) => Some(t.clone()),
                None => return Some(Err(b)),
            },
        };
        let owner = d.s()?;
        let number = number(&owner);
        let _counted = count_on(number);
        let mut shared = Shared { from: pages, seen, number };
        // SAFETY: the caller keeps the base at rest; the decoded machine has not run.
        let mut vm = unsafe { kind.decode(base.as_ref().map(|b| b.vm()), d.b()?, &mut Whose { from: &mut shared, number }) }?;
        // The pages of a fork point stay where they are shared with its base.
        // SAFETY: the decoded machine has no CPUs, and the caller keeps its base at rest.
        unsafe {
            if light {
                vm.seal_lightly();
            } else if base.is_some() {
                vm.seal();
            } else {
                vm.seal_template();
            }
        }
        let (image, python, affinity) = (some(image), some(python), id as usize);
        Some(Ok(Template {
            id,
            name,
            image,
            shell,
            python,
            env,
            cwd,
            rpc,
            disk_kib,
            size_mib,
            affinity,
            main,
            sleep_through,
            light,
            samples,
            base,
            carried,
            owner,
            share: Share::default(),
            on_disk: AtomicBool::new(true),
            listed: AtomicBool::new(true),
            vm,
        }))
    }
    /// Encode this template.
    ///
    /// # Safety
    /// No guest of this template or its base may run or begin while their pages are read.
    pub(crate) unsafe fn encode(&self, out: &mut Vec<u8>, sink: &mut dyn PageSink) {
        let mut e = Enc::default();
        e.s(if self.light || self.disk_kib > 4 << 20 { state_since_large() } else { state() })
            .u(self.id)
            .s(&self.name)
            .s(self.image.as_deref().unwrap_or(""))
            .s(&self.shell);
        e.s(self.python.as_deref().unwrap_or("")).pairs(&self.env).s(&self.cwd);
        e.u(self.rpc.map_or(0, |p| p as u64 + 1)).u(self.disk_kib).u(self.size_mib);
        let (argv, (uid, gid, groups)) = self.main.clone().unwrap_or_default();
        e.u(argv.len() as u64);
        argv.iter().for_each(|a| {
            e.s(a);
        });
        e.u(uid as u64).u(gid as u64).u(groups.len() as u64);
        groups.iter().for_each(|g| {
            e.u(*g as u64);
        });
        e.u(self.sleep_through as u64 | (self.light as u64) << 1).u(self.samples.len() as u64);
        self.samples.iter().for_each(|s| {
            e.s(s);
        });
        self.carried.encode(&mut e);
        // Numbers are random and never 0.
        e.u(self.base.as_ref().map_or(0, |b| b.id)).s(&self.owner);
        let mut vm = Vec::new();
        // SAFETY: the caller keeps this template and its base at rest while their pages are read.
        unsafe { self.vm.encode(self.base.as_ref().map(|b| b.vm()), &mut vm, sink) };
        e.b(&vm);
        out.extend_from_slice(&e.0);
    }
    /// Returns the length of the file.
    ///
    /// # Safety
    /// No guest of this template or its base may run or begin while their pages are read.
    pub(crate) unsafe fn store(&self, p: &Path) -> io::Result<u64> {
        let tmp = p.with_extension("tmp");
        let write = || {
            // SAFETY: the caller keeps this template and its base at rest while their pages are read.
            let recs = Pager::default().encode(true, |o, s| unsafe { self.encode(o, s) });
            let mut f = ImageFile::create(&tmp)?;
            f.append(recs)?;
            std::fs::rename(&tmp, p)?;
            wal::sync_dir(p.parent().unwrap())?;
            Ok(f.len())
        };
        // A page that cannot be read is a panic.
        let r = catch_unwind(AssertUnwindSafe(write)).unwrap_or_else(|_| Err(io::Error::other("a page of the image could not be read")));
        if r.is_err() {
            // A full disk needs the room.
            let _ = std::fs::remove_file(&tmp);
        }
        r
    }
}

/// Building a template frees frames that keep their memory, and they would stay the server's for good: they are given back only from 64 MiB of
/// them on, and building one leaves less (37 MiB of 107 for python:3.12-alpine), each tenant's process paying them again. The next machine
/// takes its frames from the host instead, which costs nothing measurable (exec-cost.py, 30 December 2026). PK_NOTPLTRIM=1, the control: kept.
fn give_back_after_building() {
    #[cfg(feature = "native")]
    if snowglob_flake::switch("PK_NOTPLTRIM").is_err() {
        snowglob_flake::trim_all(0, usize::MAX);
    }
}

#[derive(Clone)]
pub struct Entry {
    pub image: Option<String>,
    pub status: &'static str,
    pub error: Option<String>,
    pub size_mib: u64,
    pub t: Option<Arc<Template>>,
}
impl Entry {
    fn ready(t: Arc<Template>) -> Entry {
        Entry { image: t.image.clone(), status: "ready", error: None, size_mib: t.size_mib, t: Some(t) }
    }
    pub fn json(&self, name: &str) -> J {
        obj! {
            "name" => name, "image" => self.image.clone(), "status" => self.status, "error" => self.error.clone(),
            "size_mib" => self.size_mib, "built_in" => name == "default",
            "rootfs_mib" => self.t.as_ref().map(|t| t.disk_kib / 1024),
        }
    }
}
pub struct BuildRequest {
    pub name: String,
    pub image: String,
    pub size_mib: u64,
    /// Registry user and password. Never logged or stored.
    pub auth: Option<(String, String)>,
    /// Sample commands besides the usual ones.
    pub samples: Vec<String>,
    pub size: Size,
}
/// Limits of the machines of a template, where they are to be lower than the server's.
#[derive(Clone, Copy, Default)]
pub struct Size {
    pub memory_mib: Option<u64>,
    pub processes: Option<u64>,
    /// Image and additions together.
    pub disk_mib: Option<u64>,
}
const NOT_FOR_OLDER: &str = "t-not-for-older-versions";
/// Says that a directory has something older versions would misread where they don't look for a name: with `--store tree` fork points are
/// in the store. They read all files `t-*` first. It stays.
pub(crate) fn refuse_older(dir: &Path) -> io::Result<()> {
    let p = dir.join(NOT_FOR_OLDER);
    if p.exists() {
        return Ok(());
    }
    let mut e = Enc::default();
    e.s(state_since_large());
    let tmp = p.with_extension("tmp");
    ImageFile::create(&tmp)?.append(Pager::default().encode(true, |o, _| o.extend_from_slice(&e.0)))?;
    std::fs::rename(&tmp, &p)?;
    wal::sync_dir(dir)
}
pub(crate) fn template_file(dir: &Path, id: u64) -> PathBuf {
    dir.join(format!("t-{id:016x}"))
}

impl Hub {
    pub fn template(&self, name: &str) -> Result<Arc<Template>, (u16, String)> {
        let g = lock(&self.templates);
        match g.get(name) {
            None => Err((404, format!("no template named '{name}'"))),
            Some(Entry { t: Some(t), .. }) => Ok(t.clone()),
            Some(Entry { error: Some(m), .. }) => Err((503, format!("template '{name}' failed to build: {m}"))),
            Some(_) => Err((503, format!("template '{name}' is still building"))),
        }
    }
    /// Known by its name from now on, and stored. If that fails the one it would replace stays; a first one can be used as soon as `stored`
    /// has been able to store it.
    ///
    /// # Safety
    /// No guest of this template or its base may run or begin while it is stored, published, or later copied or read through `Vm`'s unsafe methods.
    pub unsafe fn add_template(&self, t: Template) -> Result<Arc<Template>, String> {
        // Storing reads the pages of the image, and behind a front it may wait for room as a guest does: no lock is held of more than this
        // template until the list of templates, below. Not the clerk (`store_late`), which others wait for.
        #[cfg(feature = "native")]
        let waits = snowglob_flake::cold::Guest::enter();
        let t = Arc::new(self.onto_disk(t)?);
        if self.cfg.data.is_some() {
            lock(&self.forks).push(t.clone());
        }
        let file = self.store_file(&t);
        #[cfg(feature = "native")]
        drop(waits);
        let mut g = lock(&self.templates);
        let old = g.get(&t.name).filter(|e| e.t.is_some()).cloned();
        g.insert(t.name.clone(), Entry::ready(t.clone()));
        let r = match file.and_then(|()| self.save_catalog(&g)) {
            Ok(()) => {
                t.listed.store(true, Release);
                Ok(t)
            }
            Err(m) => {
                let m = format!("cannot store template {}: {m}", t.name);
                say!("", "template", "snowglob: {m}");
                let e = Entry { status: "failed", error: Some(m.clone()), ..old.unwrap_or_else(|| Entry::ready(t.clone())) };
                g.insert(t.name.clone(), e);
                Err(m)
            }
        };
        // Not while others wait for the list of templates: giving back takes a while.
        drop(g);
        give_back_after_building();
        r
    }
    /// A large one is stored at once, and what is used from then on is what a start of the server would find: its pages are in that file, and
    /// in memory once somebody has looked at them.
    fn onto_disk(&self, t: Template) -> Result<Template, String> {
        let large = cfg!(feature = "native") && t.base.is_none() && t.disk_kib > crate::image::in_memory() >> 10;
        let Some(d) = self.dir.as_ref().filter(|_| large) else { return Ok(t) };
        let (name, p) = (t.name.clone(), template_file(d, t.id));
        self.store_file(&t).map_err(|m| format!("cannot store template {name}: {m}"))?;
        // It goes first: both together would need twice the memory.
        drop(t);
        let r = Template::load(&*self.kind, &p, &HashMap::new(), &|k| self.number(k), &Seen::default());
        r.map_err(|e| e.to_string())?.and_then(Result::ok).ok_or_else(|| {
            let _ = std::fs::remove_file(&p);
            format!("template {name} cannot be read right after it was stored")
        })
    }
    fn store_file(&self, t: &Template) -> Result<(), String> {
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _g = lock(&ONE);
        if let Some(d) = self.dir.as_ref().filter(|_| !t.on_disk.load(Acquire)) {
            // SAFETY: publication requires rest; later calls hold an `Arc<Template>` whose private machine cannot be run mutably through the public API.
            unsafe { t.store(&template_file(d, t.id)) }.map_err(|e| e.to_string())?;
            t.on_disk.store(true, Release);
        }
        Ok(())
    }
    /// Before a machine of it is stored: without its template nothing of the machine could be read again.
    pub(crate) fn stored(&self, t: &Arc<Template>) -> Result<(), (u16, String)> {
        if t.listed.load(Acquire) {
            return Ok(());
        }
        // Threads that answer requests may not use the file system.
        let (t, ch) = (t.clone(), Arc::new(crate::util::Chan::default()));
        let c2 = ch.clone();
        self.defer(move |h| c2.send(h.store_late(&t)));
        ch.recv(Duration::from_secs(60)).unwrap_or_else(|| Err((507, "storing the template takes too long".into())))
    }
    fn store_late(&self, t: &Arc<Template>) -> Result<(), (u16, String)> {
        self.store_file(t).map_err(|e| (507, format!("template '{}' could not be stored: {e}", t.name)))?;
        let mut g = lock(&self.templates);
        // Without the list its machines are safe too. It is made again at the next start.
        if self.save_catalog(&g).is_ok() {
            t.listed.store(true, Release);
            if let Some(e) = g.get_mut(&t.name).filter(|e| e.t.as_ref().is_some_and(|x| Arc::ptr_eq(x, t))) {
                *e = Entry::ready(t.clone());
            }
        }
        Ok(())
    }
    fn save_catalog(&self, g: &BTreeMap<String, Entry>) -> Result<(), String> {
        let Some(d) = &self.dir else { return Ok(()) };
        let there = |e: &Entry| e.t.as_ref().filter(|t| t.on_disk.load(Acquire)).map(|t| t.id);
        let l = g.iter().filter_map(|(n, e)| Some(obj! {"name" => n.as_str(), "id" => there(e)?}));
        wal::write_atomic(&d.join("templates.json"), J::Arr(l.collect()).to_string().as_bytes()).map_err(|e| e.to_string())
    }
    pub(crate) fn load_templates(&self, dir: &Path, seen: &Seen) -> io::Result<HashMap<u64, Arc<Template>>> {
        let mut by_id = HashMap::new();
        let mut files = vec![];
        for e in std::fs::read_dir(dir)? {
            let p = e?.path();
            let n = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if n.ends_with(".tmp") {
                let _ = std::fs::remove_file(&p);
            } else if n.starts_with("t-") && n != NOT_FOR_OLDER {
                files.push(p);
            }
        }
        // Fork points come after what they are based on.
        while !files.is_empty() {
            let mut later = vec![];
            let n = files.len();
            for p in files {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    Template::load(&*self.kind, &p, &by_id, &|k| self.number(k), seen)
                }));
                // Without it its sessions would count as damaged.
                match r.unwrap_or(Ok(None)).or_else(|e| if self.cfg.accept_loss { Ok(None) } else { Err(e) })? {
                    Some(Ok(mut t)) => {
                        t.share = self.share_of(&t.owner, t.base.as_ref(), 0);
                        if t.base.is_some() {
                            t.share.set(std::fs::metadata(&p)?.len());
                        }
                        by_id.insert(t.id, Arc::new(t));
                    }
                    Some(Err(_)) => later.push(p),
                    None => {
                        crate::hub::same_state(&p)?;
                        eprintln!("snowglob: template {} is damaged", p.display());
                    }
                }
            }
            if later.len() == n {
                later.iter().for_each(|p| eprintln!("snowglob: {} depends on a template that is missing", p.display()));
                break;
            }
            files = later;
        }
        let list = dir.join("templates.json");
        let b = match std::fs::read(&list) {
            Err(e) if e.kind() != io::ErrorKind::NotFound && !self.cfg.accept_loss => return Err(wal::cannot_read(&list, &e)),
            r => r.unwrap_or_default(),
        };
        let j = J::parse(&b).unwrap_or(J::Null);
        for e in j.arr() {
            if let (Some(n), Some(t)) = (e.get("name").str(), e.get("id").u64().and_then(|i| by_id.get(&i))) {
                lock(&self.templates).insert(n.into(), Entry::ready(t.clone()));
            }
        }
        Ok(by_id)
    }
    pub(crate) fn drop_unused_templates(&self, dir: &Path, by_id: HashMap<u64, Arc<Template>>) {
        *lock(&self.forks) = by_id.into_values().collect();
        self.drop_unused(dir);
    }
    /// Delete files of templates that nothing refers to any more: `forks` has all of them, others are the catalogue, sessions and copies.
    fn drop_unused(&self, dir: &Path) {
        // A damaged session may need it when its file is put back.
        if !lock(&self.damaged).is_empty() {
            return;
        }
        loop {
            let mut gone = vec![];
            lock(&self.forks).retain(|t| {
                let unused = Arc::strong_count(t) == 1;
                if unused {
                    gone.push(t.clone());
                }
                !unused
            });
            if gone.is_empty() {
                return;
            }
            // Dropping one may free its base.
            gone.iter().for_each(|t| match self.keep() {
                Some(k) => k.drop_template(t),
                None => {
                    let _ = std::fs::remove_file(template_file(dir, t.id));
                }
            });
        }
    }
    /// Fork points whose sessions are all deleted, and templates that were deleted or replaced, too. A session is held until its deletion is durable.
    pub(crate) fn drop_forks(&self) {
        if let Some(d) = &self.dir {
            self.drop_unused(d);
        }
    }
    /// Make a Postgres in the copy forget the state of its random number generator, or all forks would
    /// give their clients the same cancel keys. OpenSSL seeds itself again when the clock is behind the
    /// last time it did so, or more than an hour after it (`ossl_prov_drbg_generate`). So one connection,
    /// for which the postmaster draws a key as soon as it accepts it, happens two hours ago;
    /// each fork then gets the right time and seeds itself from its own system. Going back
    /// rather than ahead makes no timer expire. Runs guest code: call it on a guest thread.
    /// An error if nobody saw it happen: then there must be no copy.
    pub(crate) fn renew_secrets(&self, parent: &Cell, s: &mut Snap) -> Result<(), (u16, String)> {
        const BACK: u64 = 7200 * 1_000_000_000;
        // Reading the length from a client's first message, any Postgres answers this with one byte, S or N. It is the new process for
        // the connection that does so, hence the postmaster has drawn the key by then.
        const ASK_FOR_TLS: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
        let (vm, by_image) = (&mut s.state.vm, s.state.env.iter().any(|e| e.0 == "PG_MAJOR"));
        let ports = s.carried.postgres(by_image);
        if ports.is_empty() {
            return Ok(());
        }
        let seed = |vm: &mut Box<dyn Vm>, wall| vm.apply(&Input::Identity { wall, seed: random() });
        seed(vm, s.carried.wall(&**vm).saturating_sub(BACK));
        let mut slot = self.sched.slot(parent.template.affinity, true).unwrap();
        // Runs until the machine answers or sleeps. A busy one is left alone after 50 slices and `long`. The native engine counts the
        // time of the host, whoever has the CPU: 50 slices alone, 100 ms, were too few beside more busy threads than CPUs.
        let mut settle = |vm: &mut Box<dyn Vm>, s: &mut Carried, long: Duration| {
            let (mut accepted, mut answered, mut n, t0) = (false, false, 0, Instant::now());
            while n < 50 || t0.elapsed() < long {
                n += 1;
                // More than one turn of the guest's own scheduler, 2 ms on native, or a program that never rests gets every one.
                let r = vm.run(&mut slot, crate::session::SLICE, &self.sched.quit);
                for e in vm.events() {
                    match e {
                        Event::Accepted { .. } => accepted = true,
                        Event::ConnData { data, .. } => answered |= matches!(data[..], [b'S' | b'N']),
                        Event::Listen { port } => s.service(port, true),
                        Event::Unlisten { port } => s.service(port, false),
                        // It is nobody's session yet.
                        Event::Dial { conn, .. } => _ = vm.apply(&Input::Reset { conn }),
                        _ => {}
                    }
                }
                if let Run::Idle { .. } = r {
                    return accepted || answered;
                }
                if answered {
                    return true;
                }
            }
            false
        };
        for port in ports {
            let conn = vm.apply(&Input::Connect { port, peer: ([10, 0, 2, 2], 1).into() });
            if conn >= 0 {
                vm.apply(&Input::Send { conn: conn as u64, data: ASK_FOR_TLS.to_vec() });
            }
            let ok = conn >= 0 && settle(vm, &mut s.carried, Duration::from_secs(1));
            if conn >= 0 {
                vm.apply(&Input::Close { conn: conn as u64 });
                // Nothing depends on this one.
                settle(vm, &mut s.carried, Duration::ZERO);
            }
            if !ok {
                let why = "did not answer in time, so the copy would have the secrets of the original; try again";
                let why = format!("the Postgres on port {port} {why}");
                return Err((503, why));
            }
        }
        let wall = s.carried.wall(&**vm);
        seed(vm, wall);
        Ok(())
    }
    /// Turn a copy of `parent` into a template and store it.
    ///
    /// # Safety
    /// No guest of the snapshot or its base may run or begin while the template is made, stored, sealed, or later copied or read through
    /// `Vm`'s unsafe methods.
    pub(crate) unsafe fn fork_point(&self, parent: &Cell, s: Snap, owner: &str) -> Result<Arc<Template>, (u16, String)> {
        // SAFETY: the caller keeps the snapshot and its base at rest.
        let mut t = unsafe { Template::fork_point(&parent.template, s.state, s.carried) };
        t.owner = owner.into();
        t.share = self.share_of(owner, t.base.as_ref(), 0);
        // SAFETY: the caller keeps the snapshot and its base at rest while the fork point is stored.
        if self.keep().is_some_and(|k| parent.durable && !unsafe { k.fork_point(&t, parent, s.lsn) }) {
            return Err((507, "the copy could not be stored".into()));
        }
        // Only now: the difference to the base is known before sealing.
        // SAFETY: the caller keeps the snapshot and its base at rest while their pages are read.
        unsafe {
            if t.light {
                t.vm.seal_lightly();
            } else {
                t.vm.seal();
            }
        }
        let t = Arc::new(t);
        lock(&self.forks).push(t.clone());
        Ok(t)
    }
    /// The file stays until no session depends on it, see `drop_forks`.
    /// Nobody sees that it is gone before that is stored. Needs the file system, as `fork`.
    pub fn delete_template(&self, name: &str) -> Result<bool, (u16, String)> {
        let mut g = lock(&self.templates);
        let Some(e) = g.remove(name) else { return Ok(false) };
        if let Err(m) = self.save_catalog(&g) {
            g.insert(name.into(), e);
            return Err((507, format!("the deletion could not be stored: {m}")));
        }
        Ok(true)
    }
    /// Start building in the background. `Err` when another build is running.
    pub fn build(self: &Arc<Hub>, r: BuildRequest) -> Result<(), &'static str> {
        if self.building.swap(true, AcqRel) {
            return Err("another template is being built");
        }
        let old = lock(&self.templates).get(&r.name).and_then(|e| e.t.clone());
        let e = Entry { image: Some(r.image.clone()), status: "building", error: None, size_mib: r.size_mib, t: old };
        lock(&self.templates).insert(r.name.clone(), e);
        self.defer(move |h| {
            let t0 = Instant::now();
            let end = move |h: &Hub, name: &str, failed: Option<String>| {
                match &failed {
                    Some(m) => say!(name, "template", "snowglob: template {name} failed: {m}"),
                    None => {
                        let s = snowglob_glint::text(
                            name,
                            "built",
                            format_args!("template {name} is ready after {:.1} s", t0.elapsed().as_secs_f64()),
                        );
                        print!("{}", s.unwrap_or_default())
                    }
                }
                if let (Some(m), Some(e)) = (failed, lock(&h.templates).get_mut(name)) {
                    (e.status, e.error) = ("failed", Some(m));
                }
                h.building.store(false, Release);
            };
            let (h2, name) = (h.clone(), r.name.clone());
            // A thread of its own: pulls are slow and the clerk has other work.
            let started = std::thread::Builder::new().name("build".into()).spawn(move || {
                let t = catch_unwind(AssertUnwindSafe(|| h2.pull_template(&r)));
                // SAFETY: a successful build returns only after `warm_up` has sealed the machine and parked its CPUs.
                let t = t.unwrap_or_else(|_| Err("the build crashed".into())).and_then(|t| unsafe { h2.add_template(t) });
                end(&h2, &r.name, t.err());
            });
            if let Err(e) = started {
                end(h, &name, Some(format!("the host has no thread for the build: {e}")));
            }
        });
        Ok(())
    }
    fn pull_template(self: &Arc<Hub>, r: &BuildRequest) -> Result<Template, String> {
        let known = self.cfg.data.as_deref().map(crate::registry::list).transpose()?.unwrap_or_default();
        let room = self.room_mib();
        if room == 0 {
            return Err("no memory is left for another template".into());
        }
        // What is left, or an image could take more than all sessions may. A larger one lies on the disk, except for its beginning.
        let on_disk = cfg!(feature = "native") && self.cfg.data.is_some() && room << 20 > crate::image::in_memory();
        let most = if on_disk { r.size_mib } else { room.min(r.size_mib) };
        let img = pull(&r.image, r.auth.clone(), &known, most, room, self.cfg.data.as_deref())?;
        let cwd = if img.config.workdir == "/" { "/work" } else { &img.config.workdir };
        // SAFETY: this image was just pulled and no machine made from it has run.
        let vm = Box::new(crate::vm::Real(unsafe { self.machine(&img, &r.size) }?));
        // SAFETY: the new machine has not run; `warm_up` stops every guest before any copy, seal, or publication.
        let mut t = unsafe { Template::from_vm(&r.name, vm, env_with_home(&img, "0"), cwd) };
        (t.image, t.size_mib) = (Some(r.image.clone()), r.size_mib);
        t.sleep_through = is_postgres(&img);
        t.samples = r.samples.clone();
        // Guest code runs on confined threads only, also here.
        let (h, ch) = (self.clone(), Arc::new(crate::util::Chan::default()));
        let c2 = ch.clone();
        self.sched.job(Box::new(move || {
            let r = catch_unwind(AssertUnwindSafe(|| h.warm_up(&mut t).map(|_| t)));
            c2.send(r.unwrap_or_else(|_| Err("the machine crashed".into())));
        }));
        let t = ch.recv(Duration::from_secs(900)).unwrap_or_else(|| Err("starting the template took too long".into()))?;
        // SAFETY: `warm_up` sealed the template and returned with every confined CPU parked; the disposable source is not run.
        if let Ok(h) = unsafe { self.warm_code(vec![t.warm_up_job()]) } {
            let _ = h.join();
        }
        Ok(t)
    }
    /// A machine with the image's files and nothing running.
    ///
    /// # Safety
    /// No guest of any machine sharing `img.fs` may run or begin while its filesystem is cloned and initialised.
    ///
    /// ```compile_fail,E0133
    /// use snowglob_base_server::{hub::Hub, tmpl::Size};
    /// fn f(hub: &Hub, image: &snowglob_mold::Image, size: &Size) { let _ = hub.machine(image, size); }
    /// ```
    pub unsafe fn machine(&self, img: &snowglob_mold::Image, size: &Size) -> Result<snowglob_crystal::Machine, String> {
        // SAFETY: the caller keeps every machine sharing this image filesystem at rest.
        let mut fs = unsafe { snowglob_flake::at_rest(|| img.fs.clone()) };
        let cred = snowglob_fs::Cred::root();
        for (d, mode) in [("work", 0o755), ("tmp", 0o1777), ("run", 0o755)] {
            let _ = fs.mkdir(1, d.as_bytes(), mode, &cred);
        }
        img.config.ensure_workdir(&mut fs).map_err(|e| e.to_string())?;
        for v in &img.config.volumes {
            let _ = crate::vm::mkdirs(&mut fs, v.trim_end_matches('/'));
        }
        if is_postgres(img) {
            tune_postgres(&mut fs, var(img, "PG_MAJOR").unwrap_or_default())
                .map_err(|e| format!("cannot install the Postgres settings: {e:?}"))?;
        }
        for (_, _, path, text) in fresh_uuids(img) {
            crate::vm::install(&mut fs, path, text).map_err(|e| format!("cannot install {path}: {e:?}"))?;
        }
        let (used, inodes) = (fs.usage().bytes, fs.usage().inodes);
        let bytes = disk_bytes(size.disk_mib, used, self.cfg.disk_mib);
        // An inode takes host memory of its own.
        fs.set_limits(snowglob_fs::Limits { bytes, inodes: inodes + 200_000 });
        let memory = memory_kib(size.memory_mib, self.cfg.machine_kib);
        let cfg = snowglob_crystal::Config {
            hostname: "snowglob".into(),
            mem_limit_frames: (memory / 4) as usize,
            max_procs: size.processes.map_or(self.cfg.max_procs, |p| (p as usize).min(self.cfg.max_procs)),
            seed: random(),
            // Behind, so that generators seeded before the template is sealed do it again in every session,
            // which gets the right time; see `renew_secrets`.
            wall_ns: unix_ns() - 7200 * 1_000_000_000,
        };
        crate::vm::install(&mut fs, INIT, &init_program()).map_err(|e| format!("cannot install init: {e:?}"))?;
        let ino = fs.resolve(1, INIT.as_bytes(), false, &cred).map_err(|e| format!("{e:?}"))?;
        fs.chmod(ino, 0o755, &cred).map_err(|e| format!("{e:?}"))?;
        let mut m = snowglob_crystal::Machine::new(fs, cfg);
        let io = || snowglob_crystal::Io::Null;
        let (argv, env, cwd) = (vec![INIT.as_bytes().into()], vec![], b"/".as_slice().into());
        let init =
            snowglob_crystal::Spawn { argv, env, cwd, uid: 0, gid: 0, groups: vec![], stdin: io(), stdout: io(), stderr: io(), tty: false };
        match m.spawn(init) {
            Ok(1) => Ok(m),
            r => Err(format!("cannot start init: {r:?}")),
        }
    }
    /// Start the resident interpreter, let it import its modules, touch the shell, then freeze.
    fn warm_up(&self, t: &mut Template) -> Result<(), String> {
        let path = t.env.iter().find(|(k, _)| k == "PATH").map_or("/usr/bin:/bin", |(_, v)| v);
        let exists = |p: &String| t.vm.read_file(p, 0) != Err(libc::ENOENT);
        let find = |n: &str| path.split(':').map(|d| format!("{d}/{n}")).find(exists);
        let (py, sh) = (find("python3"), find("sh"));
        let env = (*t.env).clone();
        let spawn = |argv: &[&str], stdin| Input::Spawn {
            argv: argv.iter().map(|a| a.to_string()).collect(),
            env: env.clone(),
            cwd: "/work".into(),
            user: (0, 0, vec![]),
            stdin,
        };
        if let Some(py) = py {
            let pid = t.vm.apply(&spawn(&[&py, "-u", "-c", WORKER], true));
            let (evs, idle) = self.settle(&mut *t.vm, Duration::from_secs(300));
            let died = evs.iter().any(|e| matches!(e, Event::Exit { pid: p, .. } if *p as i64 == pid));
            if pid <= 0 || died || !idle {
                let out = evs.iter().filter_map(|e| if let Event::Output { data, .. } = e { Some(&data[..]) } else { None });
                let out: Vec<u8> = out.flatten().copied().take(2000).collect();
                return Err(format!("python3 did not start ({pid}): {}", String::from_utf8_lossy(&out)));
            }
            (t.python, t.rpc) = (Some(py), Some(pid as Pid));
        }
        match sh {
            Some(sh) => {
                t.vm.apply(&spawn(&[&sh, "-c", ":"], false));
                self.settle(&mut *t.vm, Duration::from_secs(60));
                t.shell = sh;
            }
            None if t.python.is_none() => return Err("the image has neither a shell nor python3".into()),
            None => {}
        }
        // SAFETY: every `settle` above has returned and parked the confined CPUs before the template is sealed.
        unsafe { t.vm.seal_template() };
        t.disk_kib = t.vm.usage().disk_kib;
        Ok(())
    }
    /// Run until nothing is runnable or `limit` has passed.
    pub fn settle(&self, vm: &mut dyn Vm, limit: Duration) -> (Vec<Event>, bool) {
        let mut slot = self.sched.slot(0, true).unwrap();
        let (t0, never, mut evs) = (Instant::now(), AtomicBool::new(false), vec![]);
        while t0.elapsed() < limit {
            let r = vm.run(&mut slot, 50_000_000, &never);
            evs.extend(vm.events());
            if let Run::Idle { wake_at } = r {
                match wake_at.filter(|w| *w < vm.now() + 1_000_000_000) {
                    Some(w) => vm.apply(&Input::Advance(w)),
                    None => return (evs, true),
                };
            }
        }
        (evs, false)
    }
}

/// KiB of memory for the machines of a template: what its client asked for, at most what the server gives one. A number the client
/// gives is checked only from below (at least 16 MiB): more than the server gives is the most, also where it doesn't fit in KiB.
fn memory_kib(asked_mib: Option<u64>, most_kib: u64) -> u64 {
    asked_mib.map_or(most_kib, |m| m.saturating_mul(1 << 10).min(most_kib))
}
/// Bytes that the files of a template's machines may take: what is there, and what its client asked for beyond it, at most what the
/// server gives one (`--disk-mib`) beyond it.
fn disk_bytes(asked_mib: Option<u64>, used: u64, most_mib: u64) -> u64 {
    let most = used.saturating_add(most_mib.saturating_mul(1 << 20));
    asked_mib.map_or(most, |d| d.saturating_mul(1 << 20).clamp(used, most))
}
/// `known` are the registries that the operator trusts, `room_mib` the memory that may be used for it.
pub fn pull(
    image: &str,
    auth: Option<(String, String)>,
    known: &[Registry],
    size_mib: u64,
    room_mib: u64,
    data: Option<&Path>,
) -> Result<snowglob_mold::Image, String> {
    let req = request(image, auth, known, size_mib, room_mib, data)?;
    let r = pulled(&req).map_err(|e| match (e, snowglob_mold::Reference::parse(image)) {
        (e @ snowglob_mold::Error::Policy(_), Ok(r)) if !req.net.allow_private && !req.net.private_origins.contains(&r.registry) => {
            format!("{e}. If {0} is a registry you trust, the operator allows it with: snowglob registry add {0}", r.registry)
        }
        (e, _) => said(e, size_mib, data),
    });
    // The same name without the prefix is the easiest mistake.
    let r = r.map_err(|e| {
        let loaded = data.and_then(|d| images(d).list().ok()).unwrap_or_default();
        let asked = snowglob_mold::Reference::parse(image).ok().map(|r| r.to_string());
        let same = loaded.keys().find(|n| asked.is_some() && snowglob_mold::Reference::parse(n).ok().map(|r| r.to_string()) == asked);
        same.map_or(e.clone(), |n| format!("{e}. An image of that name was loaded from a file: local:{n}"))
    });
    if let Some(d) = &req.cache_dir {
        trim_cache(d, 4 << 30);
    }
    r
}
/// The pull itself, in a process of its own when there is one to start: a server that is confined
/// may not start programs, so the starter it forked before that starts one image's helper, and the
/// contents of the image come back as pages in a file that the server opens and checks.
///
/// In our own process otherwise: `snowglob pull`, the tests and `--no-sandbox` have no starter, and an
/// image loaded from a file (`local:`) has no registry to reach.
fn pulled(req: &snowglob_mold::PullRequest) -> Result<snowglob_mold::Image, snowglob_mold::Error> {
    let dir = match !req.image.starts_with(snowglob_mold::LOCAL) && crate::pull::ready() {
        true => unpack_dir(req),
        false => None,
    };
    let Some(dir) = dir else { return snowglob_mold::pull(req) };
    let nonce = crate::util::hex(&crate::util::random::<16>());
    let job = snowglob_mold::remote::Job::new(req.clone(), dir, nonce);
    let bounds = snowglob_mold::remote::Bounds::of(req, crate::image::in_memory());
    crate::pull::fetch(job, &bounds, req.timeout)
}

/// Where the files of an image are while it is unpacked: beside the cache and the loaded images,
/// which are the only paths a pull knows of.
fn unpack_dir(req: &snowglob_mold::PullRequest) -> Option<PathBuf> {
    let dir = crate::pull::unpack_of(req.cache_dir.as_deref()?.parent()?);
    // The helper may write in these and nowhere else, and it makes no directory of its own but the
    // one per algorithm inside the cache.
    for d in [Some(&dir), req.cache_dir.as_ref(), req.images.as_ref()].into_iter().flatten() {
        std::fs::create_dir_all(d).ok()?;
    }
    Some(dir)
}

/// Images that were loaded from files. They are not in the cache: nobody could fetch them again.
pub fn images(data: &Path) -> snowglob_mold::Images {
    snowglob_mold::Images::new(data.join("images"))
}
/// Take the images in a file of `docker save`, or in an OCI layout.
pub fn load(file: &Path, name: Option<&str>, size_mib: u64, data: &Path) -> Result<Vec<snowglob_mold::Loaded>, String> {
    images(data).load(file, name, &request("", None, &[], size_mib, u64::MAX, Some(data))?).map_err(|e| said(e, size_mib, Some(data)))
}
fn said(e: snowglob_mold::Error, size_mib: u64, data: Option<&Path>) -> String {
    match (e, data) {
        (e @ snowglob_mold::Error::Limit(_), _)
            if ["too large (at", "bytes compressed", "decompresses to more"].iter().any(|w| e.to_string().contains(w)) =>
        {
            format!("{e}. It may have {size_mib} MiB unpacked: `size_mib` of the template says how many, up to `--image-mib` of the server")
        }
        (snowglob_mold::Error::Io(m), Some(d)) if m.contains("os error 28") => {
            format!(
                "the disk is full: there was no room left in {} for the parts of the image; nothing of it was kept but whole layers",
                d.display()
            )
        }
        (e, _) => e.to_string(),
    }
}
fn request(
    image: &str,
    auth: Option<(String, String)>,
    known: &[Registry],
    size_mib: u64,
    room_mib: u64,
    data: Option<&Path>,
) -> Result<snowglob_mold::PullRequest, String> {
    if let Some(d) = data {
        tidy(d);
    }
    let mut req = snowglob_mold::PullRequest::new(image);
    req.platform = "linux/amd64".into();
    req.net.docker_mirror = std::env::var("SNOWGLOB_DOCKER_MIRROR").ok().filter(|m| !m.is_empty());
    req.net.proxy_guards = std::env::var("SNOWGLOB_PROXY_GUARDS").is_ok_and(|v| v == "1");
    req.max_unpacked_bytes = size_mib << 20;
    // An inode takes about as much memory as a small page; images have 100,000 at most.
    req.max_entries = 500_000.min(room_mib.saturating_mul(1 << 20 >> 9));
    // A layer that was not compressed at all.
    req.max_bytes = req.max_bytes.max(size_mib << 20);
    if data.is_none() {
        // They wait in memory until they are unpacked.
        req.max_bytes = size_mib << 20;
    }
    // 15 minutes for 4 GiB.
    req.timeout = req.timeout.map(|t| t * size_mib.div_ceil(4096).max(1) as u32);
    #[cfg(feature = "native")]
    if let Some(d) = data {
        let s = std::fs::create_dir_all(d)
            .and_then(|()| crate::image::disk::Unpacked::new(d))
            .map_err(|e| format!("cannot use {}: {e}", d.display()))?;
        req.spill = Some((Arc::new(s), crate::image::in_memory()));
    }
    req.cache_dir = data.map(|d| d.join("blobs"));
    req.images = data.map(|d| d.join("images"));
    crate::registry::apply(&mut req, known, auth);
    Ok(req)
}

/// What a process left that was killed while it fetched or loaded an image. One that is alive writes all the time.
fn tidy(data: &Path) {
    let old = |p: &Path| p.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|t| t > Duration::from_secs(600)));
    for algo in std::fs::read_dir(data.join("blobs")).into_iter().flatten().flatten() {
        for f in std::fs::read_dir(algo.path()).into_iter().flatten().flatten() {
            if f.file_name().as_encoded_bytes().starts_with(b".tmp-") && old(&f.path()) {
                let _ = std::fs::remove_file(f.path());
            }
        }
    }
    images(data).tidy();
    // The page file of a helper whose server was killed: it has its own name and nothing else refers
    // to it, so what is older than the longest pull is nobody's.
    for f in std::fs::read_dir(data.join("unpack")).into_iter().flatten().flatten() {
        let name = f.file_name();
        let hex = name.as_encoded_bytes();
        if hex.len() == 32 && hex.iter().all(u8::is_ascii_hexdigit) && old(&f.path()) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}
/// Delete the blobs unused for longest until the cache fits in `max` bytes.
fn trim_cache(dir: &Path, max: u64) {
    fn files(d: &Path, out: &mut Vec<(std::time::SystemTime, u64, PathBuf)>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            match e.metadata() {
                Ok(m) if m.is_dir() => files(&e.path(), out),
                Ok(m) => out.push((m.accessed().or(m.modified()).unwrap_or(std::time::UNIX_EPOCH), m.len(), e.path())),
                Err(_) => {}
            }
        }
    }
    let mut v = Vec::new();
    files(dir, &mut v);
    let mut total: u64 = v.iter().map(|f| f.1).sum();
    v.sort();
    for (_, n, p) in v {
        if total <= max {
            break;
        }
        if std::fs::remove_file(p).is_ok() {
            total -= n;
        }
    }
}

// ---- warm-up samples ----

/// A machine and work to run on a disposable copy, to warm pages and host caches shared with its future copies.
pub struct WarmUp {
    pub vm: Box<dyn Vm>,
    pub env: Env,
    pub cwd: String,
    pub shell: String,
    pub rpc: Option<Pid>,
    pub samples: Vec<String>,
}
const SAMPLE_SHELL: &str =
    "echo hello; x=$(ls / | wc -l); for i in 1 2 3; do test -d /tmp && cat /etc/hostname; done; cd /tmp; export A=$x";
const SAMPLE_PYTHON: &str = "\
import json, re, math
print('hello')
d = {str(i): [i, i * i, math.sqrt(i)] for i in range(200)}
s = json.dumps(d)
assert json.loads(s) == json.loads(s)
print(sum(len(w) for w in re.findall(r'[0-9]+', s)), sorted(d)[:3])
with open('/tmp/sample', 'w') as f:
    f.write(s)
print(len(open('/tmp/sample').read()))
";
/// One session with what applications send most.
pub const SAMPLE_POSTGRES: &str = "\
u=${POSTGRES_USER:-postgres}; PGPASSWORD=$POSTGRES_PASSWORD psql -Xqt -o /dev/null -U \"$u\" -d \"${POSTGRES_DB:-$u}\" <<'SQL'
SELECT 1;
SELECT 1;
CREATE TABLE snowglob_sample(id serial PRIMARY KEY, name text, at timestamptz DEFAULT now(), n numeric);
INSERT INTO snowglob_sample(name, n) SELECT 'name ' || g, g FROM generate_series(1, 300) g;
INSERT INTO snowglob_sample(name, n) VALUES ('a', 1) RETURNING id;
INSERT INTO snowglob_sample(name, n) VALUES ('b', 2) RETURNING id;
SELECT * FROM snowglob_sample WHERE id = 7;
SELECT * FROM snowglob_sample WHERE id = $1 \\bind 8 \\g
SELECT * FROM snowglob_sample WHERE id = $1 \\bind 9 \\g
BEGIN;
UPDATE snowglob_sample SET n = n + 1 WHERE id = 7;
UPDATE snowglob_sample SET n = n + 1 WHERE id = 8;
COMMIT;
SELECT count(*), sum(n), max(at) FROM snowglob_sample;
SELECT name, n FROM snowglob_sample ORDER BY name DESC LIMIT 10;
SELECT a.name, b.n FROM snowglob_sample a JOIN snowglob_sample b USING (id) WHERE a.n > 290;
DELETE FROM snowglob_sample WHERE id = 9;
SQL
";

impl Hub {
    /// Run `jobs`' samples on disposable copies to warm their shared file pages and the host caches used by the shell and
    /// resident Python; no guest state is kept. The host caches live in this process only, so this is repeated after a restart.
    /// On a 5-vCPU Intel Xeon Platinum 8581C KVM guest with Linux 6.18.62, two alternating five-round sets of fresh
    /// `python:3.12-alpine` builds gave p50/p99 summon times of 155/216 µs here and 418/737 µs with the template-build call disabled.
    /// Build wall times were 1.618/1.726 s and 1.586/1.700 s. The first HTTP command was `uname -a; python3 --version` on a fresh
    /// ephemeral session with the image cached; execution p99 was noisy and did not improve.
    ///
    /// # Safety
    /// No guest of any `job.vm` may run or begin until the returned worker has finished making disposable copies.
    ///
    /// ```compile_fail,E0133
    /// use std::sync::Arc;
    /// use snowglob_base_server::{hub::Hub, tmpl::WarmUp};
    /// fn f(hub: &Arc<Hub>, jobs: Vec<WarmUp>) { let _ = hub.warm_code(jobs); }
    /// ```
    pub unsafe fn warm_code(self: &Arc<Hub>, jobs: Vec<WarmUp>) -> io::Result<std::thread::JoinHandle<()>> {
        let h = self.clone();
        std::thread::Builder::new().name("warm".into()).spawn(move || {
            let mut slot = h.sched.spare();
            // SAFETY: a plain call; it affects this thread only. Requests come first.
            unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, 10) };
            crate::sandbox::guest_thread();
            for j in jobs {
                let r = catch_unwind(AssertUnwindSafe(|| {
                    h.sample(&j, &mut slot);
                }));
                if r.is_err() {
                    say!("", "template", "snowglob: a sample run crashed");
                    slot = h.sched.spare();
                }
            }
        })
    }
    fn sample(&self, j: &WarmUp, slot: &mut crate::vm::Slot) {
        // SAFETY: the warm-up source is not run here; only the disposable copy made from it receives guest turns.
        let mut vm = unsafe { j.vm.dup() };
        vm.apply(&Input::Identity { wall: unix_ns(), seed: random() });
        for s in &j.samples {
            let argv = [&*j.shell, "-c", crate::session::WRAP, "sh", s].map(String::from).to_vec();
            let pid = vm.apply(&Input::Spawn { argv, env: (*j.env).clone(), cwd: j.cwd.clone(), user: (0, 0, vec![]), stdin: false });
            self.finish_sample(&mut *vm, slot, |e| matches!(e, Event::Exit { pid: p, .. } if *p as i64 == pid));
        }
        if let Some(pid) = j.rpc {
            for _ in 0..2 {
                let env = J::Obj(j.env.iter().map(|(k, v)| (k.clone(), v.as_str().into())).collect());
                let q = obj! {"n" => "sample", "cwd" => j.cwd.as_str(), "sid" => 0, "env" => env, "code" => SAMPLE_PYTHON};
                vm.apply(&Input::Stdin { pid, data: (q.to_string() + "\n").into_bytes() });
                self.finish_sample(
                    &mut *vm,
                    slot,
                    |e| matches!(e, Event::Output { fd: 2, data, .. } if data.windows(7).any(|w| w == b"\0sample")),
                );
            }
        }
    }
    fn finish_sample(&self, vm: &mut dyn Vm, slot: &mut crate::vm::Slot, done: impl Fn(&Event) -> bool) {
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(20) && !self.sched.quit.load(Relaxed) {
            let r = vm.run(slot, 4_000_000, &self.sched.quit);
            if vm.events().iter().any(&done) {
                return;
            }
            if let Run::Idle { wake_at } = r {
                match wake_at.filter(|w| *w < vm.now() + 2_000_000_000) {
                    Some(w) => vm.apply(&Input::Advance(w)),
                    None => return,
                };
            }
        }
    }
}

// ---- init ----

const INIT: &str = "/etc/snowglob/init";
/// Process 1 of every machine. Linux exempts it from `kill(-1)` and from signals it has no handler
/// for, and gives it all orphans, so it must not be a program of the user. This one sleeps until a child
/// has ended and collects it.
pub(crate) fn init_program() -> Vec<u8> {
    #[rustfmt::skip]
    const CODE: [u32; 20] = [
        0x10ec8348, 0x2404c748, 0x00010000, 0x8948ff31, 0x41d231e6,
        0x000008ba, 0x000eb800, 0x050f0000, 0x31e78948, 0x41d231f6,
        0x000008ba, 0x0080b800, 0x050f0000, 0x31ffcf83, 0x0001baf6,
        0x31450000, 0x003db8d2, 0x050f0000, 0xe87fc085, 0x9090d2eb,
    ];
    const MACHINE: u8 = 62;
    const FLAGS: u32 = 0;
    const BASE: u64 = 0x10000;
    let size = 120 + 4 * CODE.len() as u64;
    // ELF header: 64-bit little-endian executable with one program header.
    let mut b = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0".to_vec();
    b.extend([MACHINE, 0, 1, 0, 0, 0]);
    [BASE + 120, 64, 0].iter().for_each(|v| b.extend(v.to_le_bytes()));
    b.extend(FLAGS.to_le_bytes());
    [64u16, 56, 1, 64, 0, 0].iter().for_each(|v| b.extend(v.to_le_bytes()));
    // One segment, readable and executable, with the whole file.
    [1u32, 5].iter().for_each(|v| b.extend(v.to_le_bytes()));
    [0, BASE, BASE, size, size, 4096].iter().for_each(|v| b.extend(v.to_le_bytes()));
    CODE.iter().for_each(|v| b.extend(v.to_le_bytes()));
    b
}
/// The image's variables, and HOME from the entry of `user` in its /etc/passwd, unless it has one.
/// Like `docker run`, which leaves USER and LOGNAME alone. For Node and Bun a module, see `fresh_uuids`.
pub fn env_with_home(img: &snowglob_mold::Image, user: &str) -> Vec<(String, String)> {
    let mut env = img.config.env.clone();
    if !env.iter().any(|(k, _)| k == "HOME") {
        let u = snowglob_mold::resolve_user(&img.fs, user);
        env.push(("HOME".into(), u.map(|u| u.home).ok().filter(|h| !h.is_empty()).unwrap_or_else(|| "/".into())));
    }
    for (name, flag, path, _) in fresh_uuids(img) {
        let load = format!("{flag}={path}");
        match env.iter_mut().find(|e| e.0 == name) {
            Some(e) => e.1 = format!("{load} {}", e.1),
            None => env.push((name.into(), load)),
        }
    }
    env
}
type Module = (&'static str, &'static str, &'static str, &'static [u8]);
/// The name of a program that is known to hand out the same random numbers in every copy, from its path and the environment it was
/// started with.
pub(crate) fn repeats(exe: &[u8], env: &[u8]) -> Option<&'static str> {
    // The first one counts, as for the program. The guest can still fake it, and deceives itself.
    let without = |name: &[u8], load: &[u8]| {
        let options = env.split(|b| *b == 0).find_map(|v| v.strip_prefix(name));
        !options.is_some_and(|o| o.split(|b| *b == b' ').any(|w| w == load))
    };
    match exe.rsplit(|b| *b == b'/').next()? {
        b"deno" => Some("deno"),
        b"redis-server" => Some("redis-server"),
        // Started with options of its own, in place of those that load our module.
        // Machines made before 30 December 2026 load it from /etc/mote, the project's earlier name; read until 1.0.
        b"node"
            if without(b"NODE_OPTIONS=", b"--require=/etc/snowglob/node.js")
                && without(b"NODE_OPTIONS=", b"--require=/etc/mote/node.js") =>
        {
            Some("node")
        }
        b"bun"
            if without(b"BUN_OPTIONS=", b"--preload=/etc/snowglob/bun.js") && without(b"BUN_OPTIONS=", b"--preload=/etc/mote/bun.js") =>
        {
            Some("bun")
        }
        _ => None,
    }
}
/// Node and Bun keep a stock of random numbers in the program's memory, which copies would share. For each that the image has: the variable
/// and flag by which it loads a module that does without, and that module.
fn fresh_uuids(img: &snowglob_mold::Image) -> impl Iterator<Item = Module> + '_ {
    const ALL: [(&str, Module); 2] = [
        ("node", ("NODE_OPTIONS", "--require", "/etc/snowglob/node.js", include_bytes!("../../../node/node.js"))),
        ("bun", ("BUN_OPTIONS", "--preload", "/etc/snowglob/bun.js", include_bytes!("../../../node/bun.js"))),
    ];
    let path = var(img, "PATH").unwrap_or("/usr/local/bin:/usr/bin:/bin");
    let has =
        move |p: &str| path.split(':').any(|d| img.fs.resolve(1, format!("{d}/{p}").as_bytes(), true, &snowglob_fs::Cred::root()).is_ok());
    ALL.into_iter().filter(move |m| has(m.0)).map(|m| m.1)
}

// ---- Postgres ----

fn var<'a>(img: &'a snowglob_mold::Image, k: &str) -> Option<&'a str> {
    img.config.env.iter().find(|e| e.0 == k).map(|e| &*e.1)
}
/// The official images, and those built on them.
pub fn is_postgres(img: &snowglob_mold::Image) -> bool {
    // The settings use names that exist since version 13.
    var(img, "PG_MAJOR").and_then(|v| v.parse::<u32>().ok()).is_some_and(|v| v >= 13) && var(img, "PGDATA").is_some()
}
/// Settings for a database that sleeps. They go into the sample that `initdb` copies, so that they
/// apply to new databases, and both the user's edits and command line still win.
fn tune_postgres(fs: &mut snowglob_fs::Fs, major: &str) -> Result<(), snowglob_fs::Errno> {
    const CONF: &str = "/etc/snowglob/postgresql.conf";
    crate::vm::install(fs, CONF, include_bytes!("../../../postgres/snowglob.conf"))?;
    let paths = ["/usr/local/share/postgresql".into(), format!("/usr/share/postgresql/{major}"), "/usr/share/postgresql".into()];
    // The control of a test (PK_PGLINK=1): a link is followed and the file it names tuned, as before.
    let follow = snowglob_flake::switch("PK_PGLINK").is_ok();
    for p in paths.iter().map(|d| format!("{d}/postgresql.conf.sample")) {
        if let Ok(ino) = fs.resolve(1, p.as_bytes(), follow, &snowglob_fs::Cred::root()) {
            // Only a file of its own: a link is another file's name, which the image chooses.
            let st = fs.stat(ino)?;
            if !follow && (st.kind != snowglob_fs::Kind::File || st.nlink != 1) {
                return Err(snowglob_fs::Errno::EINVAL);
            }
            // The real one has 30 KiB.
            let size = Some(st.size as usize).filter(|s| *s < 1 << 20).ok_or(snowglob_fs::Errno::EFBIG)?;
            let mut b = vec![0; size];
            let n = fs.read_at(ino, 0, &mut b)?;
            b.truncate(n);
            b.extend_from_slice(format!("\ninclude '{CONF}'\n").as_bytes());
            return crate::vm::put(fs, &p, &b);
        }
    }
    Err(snowglob_fs::Errno::ENOENT)
}

#[cfg(test)]
mod tests {
    /// A client that asks for more memory or disk than a number of KiB or bytes can hold gets the most the server gives, as for any
    /// other number above it: the shift wrapped, and 2^54 MiB were 0 KiB, a machine without memory.
    #[test]
    fn a_size_too_large_for_its_unit_is_the_most() {
        use super::{disk_bytes, memory_kib};
        let most = 512 << 10;
        assert_eq!(memory_kib(Some(1 << 54), most), most);
        assert_eq!(memory_kib(Some((1 << 54) + 16), most), most);
        assert_eq!(memory_kib(Some(64), most), 64 << 10);
        assert_eq!(memory_kib(None, most), most);
        let used = 10 << 20;
        assert_eq!(disk_bytes(Some(1 << 44), used, 1024), used + (1024 << 20));
        assert_eq!(disk_bytes(Some(u64::MAX), used, 1024), used + (1024 << 20));
        assert_eq!(disk_bytes(Some(100), used, 1024), 100 << 20);
        assert_eq!(disk_bytes(None, used, 1024), used + (1024 << 20));
    }
    /// What comes from a registry must not take more memory than there is, whatever its manifest says: neither as it is fetched nor as files
    /// without contents. With a data directory layers wait on the disk, and may be larger.
    #[test]
    fn an_image_may_take_the_memory_there_is() {
        let r = super::request("x", None, &[], 100, 100, None).unwrap();
        assert_eq!((r.max_bytes >> 20, r.max_unpacked_bytes >> 20, r.max_entries), (100, 100, 204_800));
        let dir = std::env::temp_dir().join(format!("snowglob-request-{}", std::process::id()));
        let r = super::request("x", None, &[], 8192, 2000, Some(&dir)).unwrap();
        assert_eq!((r.max_bytes >> 20, r.max_unpacked_bytes >> 20, r.max_entries), (8192, 8192, 500_000));
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// The settings of Postgres in an image are read into memory of the host, and the image says how long they are: a hole costs it nothing.
    #[test]
    fn an_image_says_not_how_much_is_read_for_postgres() {
        let root = snowglob_fs::Cred::root();
        const SAMPLE: &str = "/usr/share/postgresql/postgresql.conf.sample";
        let tuned = |size: u64| {
            let mut fs = snowglob_fs::Fs::new();
            crate::vm::put(&mut fs, SAMPLE, b"port = 1").unwrap();
            let ino = fs.resolve(1, SAMPLE.as_bytes(), true, &root).unwrap();
            fs.truncate(ino, size).unwrap();
            let r = super::tune_postgres(&mut fs, "");
            let ino = fs.resolve(1, SAMPLE.as_bytes(), true, &root).unwrap();
            (r, fs.stat(ino).unwrap().size)
        };
        let (r, size) = tuned(8);
        assert!(r.is_ok() && size > 8, "{r:?}");
        assert_eq!(tuned(1 << 30), (Err(snowglob_fs::Errno::EFBIG), 1 << 30));
    }
    /// The sample of Postgres's settings is changed only if it is a file of its own: as a symbolic or hard link it is another file's
    /// name, which an image can choose (`/etc/passwd`, say), and that file stays as it was. The control: a plain sample is tuned.
    #[test]
    fn tuning_postgres_changes_no_other_file() {
        let root = snowglob_fs::Cred::root();
        const DIR: &str = "/usr/share/postgresql";
        let other = |fs: &mut snowglob_fs::Fs| {
            let ino = fs.resolve(1, b"/etc/passwd", true, &root).unwrap();
            let mut b = vec![0; 64];
            let n = fs.read_at(ino, 0, &mut b).unwrap();
            b.truncate(n);
            b
        };
        for how in ["plain", "symlink", "hardlink"] {
            let mut fs = snowglob_fs::Fs::new();
            crate::vm::put(&mut fs, "/etc/passwd", b"root:x:0:0::/root:/bin/sh\n").unwrap();
            crate::vm::put(&mut fs, &format!("{DIR}/x"), b"").unwrap();
            let dir = fs.resolve(1, DIR.as_bytes(), true, &root).unwrap();
            match how {
                "plain" => crate::vm::put(&mut fs, &format!("{DIR}/postgresql.conf.sample"), b"port = 1").unwrap(),
                "symlink" => drop(fs.symlink(dir, b"postgresql.conf.sample", b"/etc/passwd", &root).unwrap()),
                _ => {
                    let ino = fs.resolve(1, b"/etc/passwd", true, &root).unwrap();
                    fs.link(ino, dir, b"postgresql.conf.sample", &root).unwrap();
                }
            }
            let r = super::tune_postgres(&mut fs, "");
            assert_eq!(other(&mut fs), b"root:x:0:0::/root:/bin/sh\n", "{how}: /etc/passwd was changed");
            assert_eq!(r.is_ok(), how == "plain", "{how}: {r:?}");
        }
    }
    /// The control of the test above: with a link followed (PK_PGLINK=1), as before, it notices.
    #[test]
    #[cfg_attr(not(feature = "hostile"), ignore = "a control, in builds with the feature hostile: check.sh, step controls")]
    fn tuning_through_a_link_is_noticed() {
        let run = |fault: bool| {
            let mut c = std::process::Command::new(std::env::current_exe().unwrap());
            if fault {
                c.env("PK_PGLINK", "1");
            }
            let out = c.args(["--exact", "tmpl::tests::tuning_postgres_changes_no_other_file"]).output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            (out.status.success() && text.contains("1 passed"), text.contains("symlink: /etc/passwd was changed"))
        };
        assert_eq!(run(false), (true, false), "without the fault");
        assert_eq!(run(true), (false, true), "with it");
    }
    /// Only the variable that Node reads loads the module. Another one that has its path in it says nothing.
    #[test]
    fn a_node_is_fresh_only_if_its_options_load_the_module() {
        let of = |exe: &str, env: &str| super::repeats(exe.as_bytes(), env.as_bytes());
        // Machines made before 30 December 2026 have the module in /etc/mote, and are as fresh.
        for dir in ["/etc/snowglob", "/etc/mote"] {
            assert_eq!(of("/usr/local/bin/node", &format!("A=1\0NODE_OPTIONS=--require={dir}/node.js --no-warnings\0")), None);
            assert_eq!(of("/usr/local/bin/bun", &format!("BUN_OPTIONS=--preload={dir}/bun.js\0")), None);
            for env in [
                "".into(),
                format!("X={dir}/node.js\0"),
                format!("X=--require={dir}/node.js\0NODE_OPTIONS=--no-warnings\0"),
                format!("NODE_OPTIONS=\0NODE_OPTIONS=--require={dir}/node.js\0"),
                format!("NODE_OPTIONS=--require={dir}/node.js.old\0"),
                format!("BUN_OPTIONS=--preload={dir}/bun.js\0"),
            ] {
                assert_eq!(of("/usr/local/bin/node", &env), Some("node"), "{env:?}");
            }
            assert_eq!(of("/bin/deno", &format!("NODE_OPTIONS=--require={dir}/node.js\0")), Some("deno"));
        }
        assert_eq!(of("/usr/local/bin/bun", "BUN_OPTIONS=--preload=/etc/elsewhere/bun.js\0"), Some("bun"));
        assert_eq!(of("/bin/sh", ""), None);
    }
}
