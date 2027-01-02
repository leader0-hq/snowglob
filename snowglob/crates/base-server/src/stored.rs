//! Sessions as references to stored pages (`snowglob_storage::tree`): the other way to make them durable.
//!
//! What a machine did is handed over as metadata and the pages that are new since the last time. A few threads write what
//! has come together, in one go and with one wait for the disk. If a session is ahead of them, only its newest state is
//! written. Forking shares the stored pages of the parent, and a start reads the last state of each session: there is no log
//! of what happened, so nothing has to be checkpointed.
use snowglob_glint::say;
use std::collections::{HashMap, HashSet};
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::sync::atomic::Ordering::*;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use snowglob_flake::Frame;
use snowglob_storage::contract::{Order, Place, Room};
use snowglob_storage::staged::{contents, Machine, On, Payer, Slot, Staged, Todo};
use snowglob_storage::tree::{Account, Op, Put, State, Tree};

use crate::elsewhere::stored_name;
use crate::hub::{invalid, state, Damaged, Hub, Recovered};
use crate::image::Pages;
use crate::keep::{Files, Holdings, Keep};
use crate::outbound::Access;
use crate::parts::{self, Parts};
use crate::room::{count_on, Seen, Whose};
use crate::session::{rec, Cell, Core, Limits};
use crate::share::{Share, PAGE};
use crate::tmpl::{refuse_older, template_file, Template};
use crate::util::lock;
use crate::vm::PageSink;
use crate::wal::{self, Dec, Enc};

/// What this file writes around machines: the name of the format has it, so that another one is refused. Change it with them.
const LAYOUT: &str = "kept/3 create:record image(name,template,created,limits,access,core) fork(template) long(name,len,crc,(step,len)*)";
/// An empty file beside the store, there as long as it.
const MADE: &str = "has-store";
const FORK: u8 = b'F';

fn session_key(sid: u64) -> u64 {
    sid << 1
}
fn fork_key(id: u64) -> u64 {
    id << 1 | 1
}
/// Pages by frame. Holding the frames makes "same frame index" mean "same contents".
type Ids = HashMap<u32, (u64, Frame)>;

/// What the pages of a session are; what the store knows of it is in `at`. Locked before `at.m`.
#[derive(Default)]
struct Inner {
    /// Pages of the state handed over last.
    ids: Ids,
    /// And of what describes it, if that was long.
    parts: Parts,
    /// The highest number given to a page. Never used twice.
    last_id: u64,
}
struct Ses {
    m: Mutex<Inner>,
    at: Arc<Machine>,
}
impl Ses {
    fn new(key: u64, share: &Arc<Share>, inner: Inner, slot: Slot) -> Arc<Ses> {
        Arc::new(Ses { m: Mutex::new(inner), at: Machine::with(key, share.clone() as Arc<dyn Payer>, slot) })
    }
}
impl Payer for Share {
    fn fits(&self, size: u64, fresh: u64, gone: u64) -> bool {
        Share::fits(self, size, fresh, gone).map_err(|why| self.refused(why)).is_ok()
    }
    fn set(&self, size: u64) {
        Share::set(self, size)
    }
    fn account(&self) -> Option<&Arc<Account>> {
        self.key.as_ref()
    }
    fn refused(&self, e: &io::Error) {
        if e.kind() == io::ErrorKind::QuotaExceeded {
            Share::refused(self, self.key_full());
        } else if e.raw_os_error().is_none() {
            // The host's own words have a number: that the store is full is said elsewhere, and isn't this machine's doing.
            Share::refused(self, format!("{e}. It grows with the number of files; so does the log with --store-mib"));
        }
    }
}
pub struct Stored {
    tree: Arc<Tree>,
    dir: std::path::PathBuf,
    sessions: Mutex<HashMap<u64, Arc<Ses>>>,
    staged: Arc<Staged>,
}

struct Sink<'a> {
    old: &'a Ids,
    /// Whether a page known by this number is there to refer to.
    has: &'a dyn Fn(u64) -> bool,
    new: Ids,
    last: &'a mut u64,
    fresh: HashMap<u64, Frame>,
}
impl PageSink for Sink<'_> {
    fn page(&mut self, f: &Frame) -> u64 {
        if let Some((id, _)) = self.new.get(&f.index()) {
            return *id;
        }
        let id = self.old.get(&f.index()).map(|x| x.0).filter(|id| (self.has)(*id)).unwrap_or_else(|| {
            *self.last += 1;
            self.fresh.insert(*self.last, f.clone());
            *self.last
        });
        self.new.insert(f.index(), (id, f.clone()));
        id
    }
}

impl Keep for Stored {
    fn hold_at_most(&self, bytes: usize) {
        self.staged.hold_at_most(bytes)
    }
    fn holding(&self, cell: &Cell, f: &mut dyn FnMut(&[u32])) -> bool {
        let Some(s) = self.session(cell) else {
            f(&[]);
            return true;
        };
        let i = lock(&s.m);
        // Threads that write have pages of their own accord, and shall not wait for this lock while others wait for them.
        if lock(&s.at.m).busy() {
            return false;
        }
        f(&i.ids.keys().copied().collect::<Vec<u32>>());
        true
    }
    /// Everything is on its way already.
    fn request(&self, _: u64) {}
    fn commit(&self, lsn: u64) -> bool {
        Order::commit(&*self.staged, lsn)
    }
    fn trouble(&self) -> Option<String> {
        Order::trouble(&*self.staged)
    }
    fn lost(&self, lsn: u64) -> bool {
        self.staged.lost(lsn)
    }
    fn durable(&self) -> u64 {
        Order::durable(&*self.staged)
    }
    fn set_hook(&self, f: Box<dyn Fn() + Send>) {
        self.staged.on_durable(f)
    }
    fn holdings(&self) -> Holdings {
        let mut h = Holdings { room: Some(self.tree.usage()), ..Default::default() };
        for (k, n) in self.tree.holdings() {
            if k & 1 == 1 { &mut h.points } else { &mut h.sessions }.insert(k >> 1, n);
        }
        h
    }
    fn full(&self) -> bool {
        let (used, all) = self.tree.usage();
        used > all - all / 16
    }
    fn room(&self) -> Room {
        self.staged.wait_for_room()
    }
    fn create(&self, room: Room, cell: &Cell, body: &[u8]) -> u64 {
        let s = Ses::new(session_key(cell.sid), &cell.share, Inner::default(), Slot::default());
        lock(&self.sessions).insert(cell.sid, s.clone());
        let mut g = lock(&s.at.m);
        self.staged.take(
            room,
            On { last: &cell.last_lsn, machine: &s.at, slot: &mut g },
            Todo::state(body.into(), HashMap::new(), vec![], 0),
        )
    }
    unsafe fn mark(&self, cell: &Cell, core: &Core, _: u64) -> u64 {
        let Some(s) = self.session(cell) else { return 0 };
        let mut g = lock(&s.m);
        let mut slot = lock(&s.at.m);
        if slot.deleted {
            return cell.last_lsn.load(Relaxed);
        }
        let i = &mut *g;
        let mut e = Enc(vec![rec::IMAGE]);
        e.s(&cell.name).u(cell.template.id).u(cell.created_ns);
        cell.limits.encode(&mut e);
        e.s(cell.share.key_id());
        Access::encode(cell.access.as_deref(), &mut e);
        let mut sink = Sink {
            old: &i.ids,
            has: &|_| true,
            new: HashMap::with_capacity(i.ids.len() + 64),
            last: &mut i.last_id,
            fresh: HashMap::new(),
        };
        // SAFETY: the caller keeps this core and its published template at rest while their pages are read.
        unsafe { core.encode(cell.template.vm(), &mut e.0, &mut sink) };
        let (new, mut fresh) = (sink.new, sink.fresh);
        let mut gone: Vec<u64> = i.ids.iter().filter(|(f, x)| new.get(f).is_none_or(|n| n.0 != x.0)).map(|x| x.1 .0).collect();
        let (meta, parts) = parts_of(&cell.name, e.0, &i.parts, |_| true, &mut i.last_id, &mut fresh);
        gone.extend(i.parts.iter().filter(|(h, _)| !parts.contains_key(*h)).map(|x| x.1));
        (i.ids, i.parts) = (new, parts);
        // As counted after a start: the parts of the description are contents too.
        let size = (i.ids.len() + i.parts.len()) as u64 * PAGE;
        slot.icount = Some(core.s.vm.icount());
        // tree has no room to wait for: what is beyond a share is refused by the writers (E1).
        self.staged.take(
            self.staged.wait_for_room(),
            On { last: &cell.last_lsn, machine: &s.at, slot: &mut slot },
            Todo::state(meta, fresh, gone, size),
        )
    }
    fn delete(&self, cell: &Cell, _: &[u8]) -> u64 {
        let Some(s) = self.session(cell) else { return 0 };
        let mut g = lock(&s.m);
        let mut slot = lock(&s.at.m);
        if slot.deleted {
            return cell.last_lsn.load(Relaxed);
        }
        slot.deleted = true;
        g.ids.clear();
        // tree has no room to wait for: what is beyond a share is refused by the writers (E1).
        self.staged.take(self.staged.wait_for_room(), On { last: &cell.last_lsn, machine: &s.at, slot: &mut slot }, Todo::default())
    }
    fn delete_damaged(&self, sid: u64) -> Option<u64> {
        self.tree.apply(&[Op::Drop(session_key(sid))]).ok()?;
        // Durable already.
        Some(0)
    }
    fn erase(&self, cell: &Cell) {
        // One that crashed for good was not deleted by anybody.
        let lsn = self.delete(cell, &[]);
        // Not `commit`: this may be what makes room for others.
        self.staged.over(lsn);
        lock(&self.sessions).remove(&cell.sid);
    }
    unsafe fn fork_point(&self, t: &Template, parent: &Cell, lsn: u64) -> bool {
        let Some(s) = self.session(parent) else { return false };
        // Then its pages are there to be shared.
        if !self.commit(lsn) {
            return false;
        }
        let mut g = lock(&s.m);
        let i = &mut *g;
        let Some(head) = lock(&s.at.m).head.clone() else { return false };
        if let Err(e) = if t.is_light() { refuse_older(&self.dir) } else { Ok(()) } {
            say!("", "fork", "snowglob: cannot store a fork: {e}");
            return false;
        }
        let mut sink = Sink { old: &i.ids, has: &|id| head.has(id), new: HashMap::new(), last: &mut i.last_id, fresh: HashMap::new() };
        let mut meta = vec![FORK];
        // SAFETY: the caller keeps this fork point and its base at rest while their pages are read.
        unsafe { t.encode(&mut meta, &mut sink) };
        let (mut used, mut fresh) = (sink.new.values().map(|x| x.0).collect::<HashSet<u64>>(), sink.fresh);
        let (meta, parts) = parts_of("", meta, &i.parts, |id| head.has(id), &mut i.last_id, &mut fresh);
        used.extend(parts.values());
        drop(g);
        let gone = head.pages().map(|p| (p.0, None)).filter(|p| !used.contains(&p.0));
        let size = used.len() as u64 * PAGE;
        let changes: Vec<_> = match contents(&fresh) {
            Ok(v) => v.into_iter().chain(gone).collect(),
            Err(e) => {
                say!("", "fork", "snowglob: cannot store a fork: {e}");
                return false;
            }
        };
        let put = Put { machine: fork_key(t.id), parent: Some(&head), changes: &changes, meta: &meta, account: t.share.key.as_ref() };
        let r = self.tree.apply(&[Op::Put(put)]).map_err(|e| say!("", "fork", "snowglob: cannot store a fork: {e}"));
        t.share.set(size);
        r.is_ok()
    }
    fn drop_template(&self, t: &Template) {
        if t.base.is_none() {
            let _ = std::fs::remove_file(template_file(&self.dir, t.id));
        } else if self.tree.head(fork_key(t.id)).is_some() {
            if let Err(e) = self.tree.apply(&[Op::Drop(fork_key(t.id))]) {
                say!("", "fork", "snowglob: cannot drop a fork: {e}");
            }
        }
    }
    /// The last state of a machine is all that a start needs.
    unsafe fn checkpoint(&self, _: &Arc<Cell>, _: &mut Core) {}
    fn start(self: Arc<Self>, hub: Arc<Hub>) -> io::Result<()> {
        self.staged.start()?;
        std::thread::Builder::new().name("forks".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            hub.drop_forks();
        })?;
        Ok(())
    }
    unsafe fn finish(&self, cells: &[Arc<Cell>]) {
        for c in cells.iter().filter(|c| c.durable) {
            // A machine still in a slice finishes it first; the lock waits for that.
            let core = lock(&c.core);
            let known = self.session(c).and_then(|s| lock(&s.at.m).icount);
            if !core.deleted && known != Some(core.s.vm.icount()) {
                // SAFETY: the caller stopped every slice, and this lock holds the core between turns.
                crate::keep::alone(&c.name, || unsafe { self.mark(c, &core, 0) });
            }
        }
        self.staged.finish(|lost| {
            // Told to nobody else: a service's clients were not promised a durable answer, but whoever stops us has to know.
            for c in cells.iter().filter(|c| c.durable && lost(c.last_lsn.load(Relaxed))) {
                eprintln!("snowglob: the last state of {} could not be saved: the store is full", c.name);
            }
        });
    }
}

/// The description as it is, or a list of its parts if it is long.
fn parts_of(
    name: &str,
    meta: Vec<u8>,
    old: &Parts,
    has: impl Fn(u64) -> bool,
    last: &mut u64,
    fresh: &mut HashMap<u64, Frame>,
) -> (Vec<u8>, Parts) {
    if meta.len() < parts::SHORT {
        return (meta, Parts::new());
    }
    parts::split(name, &meta, old, has, last, fresh)
}

impl Stored {
    fn session(&self, cell: &Cell) -> Option<Arc<Ses>> {
        lock(&self.sessions).get(&cell.sid).cloned()
    }
    // ---- recovery ----

    /// The sessions stored in `dir`, ready to go on.
    pub fn recover(
        hub: &Arc<Hub>,
        dir: &Path,
        by_id: &mut HashMap<u64, Arc<Template>>,
        info: &mut Recovered,
    ) -> io::Result<(Vec<Arc<Cell>>, Option<Arc<dyn Keep>>)> {
        let (at, made, format) = (dir.join("store"), dir.join(MADE), format!("{LAYOUT} {}", state()));
        if !Tree::exists(&at) {
            // Without this a directory that lost all of its store would look like a new one.
            if made.exists() && !hub.cfg.accept_loss {
                return Err(invalid(format!(
                    "the store in {} is missing, and {} says that there was one. Nothing was changed. Restore the directory from a copy, or \
                     start once with --accept-loss to begin with an empty one",
                    at.display(),
                    made.display()
                )));
            }
            if Files::has_sessions(dir)? {
                return Err(io::Error::other(format!(
                    "{} has sessions kept with --store files, which --store tree does not read",
                    dir.display()
                )));
            }
            let size = hub.cfg.store_mib.map_or_else(|| default_size(dir), |n| Ok(n << 20))?;
            Tree::create(&at, &format, size).map_err(|e| {
                io::Error::new(e.kind(), format!("cannot make a store of {} MiB in {} (see --store-mib): {e}", size >> 20, at.display()))
            })?;
        }
        let tree = Tree::open_with(&at, &format, hub.cfg.accept_loss).map_err(|e| match e.raw_os_error() {
            Some(_) => {
                io::Error::new(e.kind(), format!("cannot open the store in {}: {e}. Nothing is lost by that; try again", at.display()))
            }
            None => e,
        })?;
        if !made.exists() {
            std::fs::File::create(&made)?.sync_all()?;
            std::fs::File::open(dir)?.sync_all()?;
        }
        // What can't be used, by its key in the store.
        let mut lost_forks = vec![];
        let mut forks = vec![];
        let mut sessions = vec![];
        for (k, s) in tree.heads() {
            if k & 1 == 1 {
                forks.push((k >> 1, s))
            } else {
                sessions.push((k >> 1, s))
            }
        }
        // What describes it, the pages of the machine, and the parts of the description with the highest number of all.
        let load = |s: &State| -> io::Result<(Vec<u8>, Pages, Parts, u64)> {
            let mut p = Pages::default();
            tree.load(
                s,
                |_| true,
                |k, b| {
                    p.0.insert(k, Frame::from_slice(b));
                },
            )?;
            let last = p.0.keys().copied().max().unwrap_or(0);
            let (meta, parts) = parts::join(s.meta(), &mut p.0).ok_or_else(|| invalid("a part of its description is missing"))?;
            Ok((meta, p, parts, last))
        };
        // Sessions first: what a copy point shares with its session was the session's.
        let mut paid = vec![];
        // Fork points come after what they are based on.
        while !forks.is_empty() {
            let (n, mut later) = (forks.len(), vec![]);
            for (id, s) in forks {
                // SAFETY: the hub's factory is unused and every template in `by_id` has a private machine with no guest CPUs; decoded machines have not run.
                let read = || {
                    load(&s).map(|(m, mut p, ..)| unsafe {
                        Template::decode(&*hub.kind, m.get(1..)?, &mut p, by_id, &|k| hub.number(k), &Seen::default())
                    })
                };
                match catch_unwind(AssertUnwindSafe(read)) {
                    Ok(Ok(Some(Ok(mut t)))) => {
                        t.share = hub.share_of(&t.owner, t.base.as_ref(), 0);
                        t.share.set(s.len() as u64 * PAGE);
                        paid.extend(t.share.key.clone().map(|k| (k, s)));
                        by_id.insert(id, Arc::new(t));
                    }
                    Ok(Ok(Some(Err(_)))) => later.push((id, s)),
                    // It may be over at the next try. Going on without them would hide what is stored, and give their names away.
                    Ok(Err(e)) if wal::from_host(&e) && !hub.cfg.accept_loss => return Err(wal::cannot_read(&at, &e)),
                    r => {
                        lost_forks.push(fork_key(id));
                        info.failed.push(match r {
                            Ok(Err(e)) => format!("fork {id:x}: {e}"),
                            _ => format!("fork {id:x} is damaged"),
                        });
                    }
                }
            }
            if later.len() == n {
                info.failed.extend(later.iter().map(|f| format!("fork {:x} depends on a template that is missing", f.0)));
                lost_forks.extend(later.iter().map(|f| fork_key(f.0)));
                break;
            }
            forks = later;
        }
        info.sessions = sessions.len();
        // Threads that decode are confined like those that run guests, and may not read files.
        let (work, read, found, failed) = (Mutex::new(sessions), Mutex::new(vec![]), Mutex::new(vec![]), Mutex::new(vec![]));
        let slots = hub.sched.slots();
        let broken = Mutex::new(None);
        crate::util::crew("load", slots, |_| loop {
            let Some((sid, s)) = lock(&work).pop() else { return };
            match load(&s) {
                Ok(p) => lock(&read).push((sid, s, p)),
                Err(e) if wal::from_host(&e) && !hub.cfg.accept_loss => *lock(&broken) = Some(wal::cannot_read(&at, &e)),
                Err(e) => lock(&failed).push((sid, s, e.to_string())),
            }
        })?;
        if let Some(e) = lock(&broken).take() {
            return Err(e);
        }
        crate::util::crew("start", slots, |_| {
            crate::sandbox::guest_thread();
            loop {
                let Some((sid, s, (meta, mut pages, parts, last))) = lock(&read).pop() else { return };
                let one = || session(hub, sid, &meta, &mut pages, by_id);
                match catch_unwind(AssertUnwindSafe(one)).unwrap_or_else(|_| Err(invalid("the decoder failed"))) {
                    Ok(cell) => lock(&found).push((cell, s, pages, parts, last)),
                    Err(e) => lock(&failed).push((sid, s, e.to_string())),
                }
            }
        })?;
        let failed = failed.into_inner().unwrap_or_else(|e| e.into_inner());
        for (sid, s, why) in &failed {
            let name = stored_name(s.meta()).unwrap_or_else(|| format!("{sid:x}"));
            info.failed.push(format!("session {name} is damaged: {why}"));
            // Its name stays taken, or an empty one would be made in its place at the next request.
            if !hub.cfg.accept_loss {
                lock(&hub.damaged).insert(name, Damaged { sid: *sid, at: 0, why: why.clone() });
            }
        }
        if hub.cfg.accept_loss {
            // From now on what is left is all there is.
            let gone: Vec<Op> = failed.iter().map(|f| session_key(f.0)).chain(lost_forks).map(Op::Drop).collect();
            if !gone.is_empty() {
                tree.apply(&gone)?;
            }
        }
        let mut map = HashMap::new();
        let mut cells = vec![];
        for (cell, s, pages, parts, last_id) in found.into_inner().unwrap() {
            let ids = pages.0.into_iter().map(|(id, f)| (f.index(), (id, f))).collect();
            let icount = Some(lock(&cell.core).s.vm.icount());
            cell.share.set(s.len() as u64 * PAGE);
            if let Some(k) = &cell.share.key {
                tree.charge(&s, k);
            }
            map.insert(cell.sid, Ses::new(session_key(cell.sid), &cell.share, Inner { ids, parts, last_id }, Slot::stored(s, icount)));
            cells.push(cell);
        }
        paid.iter().for_each(|(k, s)| tree.charge(s, k));
        let k = Stored { staged: Staged::new(tree.clone(), hub.cfg.lost_max), tree, dir: dir.into(), sessions: Mutex::new(map) };
        Ok((cells, Some(Arc::new(k))))
    }
}
fn session(hub: &Hub, sid: u64, meta: &[u8], pages: &mut Pages, by_id: &HashMap<u64, Arc<Template>>) -> io::Result<Arc<Cell>> {
    let mut d = Dec(meta.get(1..).unwrap_or(&[]));
    if meta.first() == Some(&rec::CREATE) {
        d.u();
        return hub.recreate(sid, 0, &mut d, by_id).ok_or_else(|| invalid("its template is missing"));
    }
    let mut head = || Some((d.s()?, d.u()?, d.u()?, Limits::decode(&mut d)?, d.s()?, Access::decode(&mut d, hub.cfg.outbound.as_deref())?));
    let (name, tid, created, limits, owner, access) = head().filter(|_| meta[0] == rec::IMAGE).ok_or_else(|| invalid("damaged header"))?;
    let t = by_id.get(&tid).ok_or_else(|| invalid(format!("the template of '{name}' is missing")))?;
    let number = hub.number(&owner);
    let _counted = count_on(number);
    // SAFETY: the template's private machine has no guest CPUs and the decoded core has not run.
    let core = unsafe { Core::decode(t.vm(), d.0, &mut Whose { from: pages, number }) }
        .ok_or_else(|| invalid(format!("damaged machine state of '{name}'")))?;
    let mut cell = Cell::new(sid, name, t.clone(), true, core, limits);
    let c = Arc::get_mut(&mut cell).ok_or_else(|| invalid("in use"))?;
    (c.created_ns, c.access, c.number) = (created, access, number);
    c.share = Arc::new(hub.share_of(&owner, Some(t), limits.stored_mib));
    Ok(cell)
}
/// A quarter of what is free, 64 GiB at most.
fn default_size(dir: &Path) -> io::Result<u64> {
    Ok((crate::image::free(dir)? / 4).clamp(64 << 20, 64 << 30))
}
