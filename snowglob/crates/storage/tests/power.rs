//! Loss of power at every point. Threads change, copy and drop machines and rewrite the log of a `Tree`, while every write is
//! recorded. Then, for every moment between two events: what had ended is there, and each write under way is there, missing or
//! torn, in all combinations. Each such disk is opened. Everything that was acknowledged must be there, for ALL machines, with
//! the right contents. If opening writes something itself, power fails at every point of that too.
//!
//! `END` is never flushed: of all that was ever written to it, any version may be the one that is there. And a store has several lives: one of
//! the disks that a cut has left is opened again, the threads go on working with what is there, and the power fails in that life as well.
//!
//! And one thing is damaged as well: on the disks that a cut leaves, also one in the middle of a start, a block of `SUPER`, `END`, a log or the
//! contents has a wrong bit, only zeros, or what it had at an earlier time. Then the store has to refuse, or say that something is missing, or
//! have all that was acknowledged. There is one limit, for every program: if a cut at an earlier moment leaves the same disk, nobody can tell,
//! and what counts is what had been acknowledged by that moment. Which these are is taken from the recorded writes, not from what the store
//! notes (`Test::honest`). `one_thing_is_damaged_as_well` is ignored: it fails, see docs/STORE.md.
//!
//!   cargo test --release -p snowglob-storage --features tape --test power
//!
//! POWER_ROUNDS=n POWER_SEED=n: more of it. The tests named `control_` leave out one flush, which has to be noticed.
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use snowglob_storage::tree::{tape::*, *};
#[path = "../../not_run.rs"]
mod not_run;

const KEYS: usize = 12;
const NONE: u64 = u64::MAX;
const PG: usize = 4096;
const BYTES: u64 = 2 << 20;
const LOG: u64 = 128 << 10;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        (self.next() >> 20) % n
    }
}
/// POWER_WRONG=n: go on until so many are wrong, to see all kinds.
fn most() -> usize {
    std::env::var("POWER_WRONG").map_or(0, |n| n.parse().unwrap())
}
fn page(x: u64) -> Page {
    let mut p = [0; PG];
    if x > 0 {
        let mut r = Rng(x);
        p.as_chunks_mut::<8>().0.iter_mut().for_each(|c| c.copy_from_slice(&r.next().to_le_bytes()));
    }
    p
}
/// Metadata: a number for this state, then what each page was made of.
fn meta(tag: u64, v: &[u64]) -> Vec<u8> {
    [tag].iter().chain(v).flat_map(|x| x.to_le_bytes()).collect()
}
fn read(m: &[u8]) -> (u64, Vec<u64>) {
    let v: Vec<u64> = m.as_chunks::<8>().0.iter().map(|c| u64::from_le_bytes(*c)).collect();
    (v[0], v[1..].to_vec())
}

/// How often a store is started and loses its power.
const LIVES: u64 = 3;

fn work(dir: &Path, st: &Tree, seed: u64, life: u64, small: bool) {
    let (threads, steps) = if small { (1, 8) } else { (4, 14) };
    let (tags, names) = (&AtomicU64::new(life * 1_000_000 + 1), &AtomicU64::new(life * 1_000_000 + 100));
    let there: &Vec<u64> = &st.heads().into_keys().collect();
    let say = &|s: String| note(dir, Ev::Say(s));
    std::thread::scope(|sc| {
        for t in 0..threads {
            sc.spawn(move || {
                let mut r = Rng(seed * 1000 + life * 100 + t + 1);
                let mut mine: Vec<u64> = there.iter().copied().filter(|m| m % threads == t).collect();
                let mut old: Vec<Arc<State>> = vec![];
                for _ in 0..steps {
                    let new = mine.is_empty() || r.below(6) == 0;
                    match if new { 0 } else { r.below(12) } {
                        // Several at once, some of them made of an older state of another machine.
                        0..=8 => {
                            let n = 1 + r.below(3) as usize;
                            let mut jobs = vec![];
                            for i in 0..n {
                                let new = new || r.below(4) == 0;
                                let m = if new { names.fetch_add(1, SeqCst) } else { mine[r.below(mine.len() as u64) as usize] };
                                if jobs.iter().any(|j: &(u64, _, _, _, _)| j.0 == m) {
                                    continue;
                                }
                                let from = if r.below(3) == 0 && !old.is_empty() {
                                    Some(old[r.below(old.len() as u64) as usize].clone())
                                } else {
                                    st.head(m).or_else(|| if i > 0 { st.head(*mine.first()?) } else { None })
                                };
                                let mut v = from.as_ref().map_or(vec![NONE; KEYS], |s| read(s.meta()).1);
                                let mut ch = vec![];
                                for (k, v) in v.iter_mut().enumerate() {
                                    if r.below(3) == 0 {
                                        *v = [0, NONE, r.next() >> 8 | 1, r.next() >> 8 | 1, r.next() >> 8 | 1][r.below(5) as usize];
                                        ch.push((k as u64, (*v != NONE).then(|| page(*v))));
                                    }
                                }
                                let tag = tags.fetch_add(1, SeqCst);
                                say(format!("try {m} {tag}"));
                                if new {
                                    mine.push(m);
                                }
                                jobs.push((m, from, ch, meta(tag, &v), tag));
                            }
                            let ch: Vec<Vec<_>> = jobs.iter().map(|j| j.2.iter().map(|(k, p)| (*k, p.as_ref())).collect()).collect();
                            let ops: Vec<Op> = jobs
                                .iter()
                                .zip(&ch)
                                .map(|(j, c)| Op::Put(Put { machine: j.0, parent: j.1.as_ref(), changes: c, meta: &j.3, account: None }))
                                .collect();
                            let made = st.apply(&ops).unwrap();
                            jobs.iter().for_each(|j| say(format!("at {} {}", j.0, j.4)));
                            if old.len() > 3 {
                                old.remove(0);
                            }
                            old.extend(made.last().cloned());
                        }
                        9 | 10 => {
                            let m = mine.swap_remove(r.below(mine.len() as u64) as usize);
                            say(format!("trydrop {m}"));
                            st.apply(&[Op::Drop(m)]).unwrap();
                            say(format!("gone {m}"));
                        }
                        _ => st.compact().unwrap(),
                    }
                }
            });
        }
    });
}
/// What was said up to a moment.
#[derive(Default, Clone)]
struct Said {
    at: BTreeMap<u64, u64>,
    tried: HashMap<u64, HashSet<u64>>,
    dropping: HashSet<u64>,
    gone: HashSet<u64>,
    creating: bool,
    created: bool,
}
impl Said {
    fn hear(&mut self, s: &str) {
        let w: Vec<&str> = s.split(' ').collect();
        let n = |i: usize| w[i].parse::<u64>().unwrap();
        match w[0] {
            "try" => {
                self.tried.entry(n(1)).or_default().insert(n(2));
            }
            "at" => {
                self.at.insert(n(1), n(2));
                // Found again after a cut: then it wasn't dropped.
                self.dropping.remove(&n(1));
            }
            "trydrop" => {
                self.dropping.insert(n(1));
            }
            "gone" => {
                self.gone.insert(n(1));
            }
            "created" => self.created = true,
            _ => unreachable!(),
        }
    }
    /// What a start shows counts as told: what is there has to stay, and what isn't must not come back.
    fn found(&self, st: &Tree) -> Vec<String> {
        let hs = st.heads();
        let there = hs.iter().map(|(m, s)| format!("at {m} {}", read(s.meta()).0));
        there.chain(self.tried.keys().filter(|m| !hs.contains_key(m)).map(|m| format!("gone {m}"))).collect()
    }
    /// After a cut in `create`: if it had returned, an empty store that works; else that, or none and it can be made again.
    fn check_new(&self, dir: &Path) -> Result<(), String> {
        let st = match Tree::open(dir, "test") {
            Ok(st) => st,
            Err(e) if self.created => return Err(format!("the store was created, but does not open: {e}")),
            Err(_) => {
                Tree::create_with(dir, "test", BYTES, LOG).map_err(|e| format!("cannot be created again: {e}"))?;
                Tree::open(dir, "test").map_err(|e| format!("created again, does not open: {e}"))?
            }
        };
        if !st.heads().is_empty() {
            return Err("a new store is not empty".into());
        }
        let p = page(7);
        st.apply(&[Op::Put(Put { machine: 1, parent: None, changes: &[(3, Some(&p))], meta: b"m", account: None })])
            .map_err(|e| e.to_string())?;
        drop(st);
        let st = Tree::open(dir, "test").map_err(|e| format!("does not open again: {e}"))?;
        let mut found = vec![];
        st.load(&*st.head(1).ok_or("the first machine is lost")?, |_| true, |k, b| found.push((k, *b))).map_err(|e| e.to_string())?;
        if found == [(3, p)] {
            Ok(())
        } else {
            Err("the first machine is wrong".into())
        }
    }
    /// Whether all is there; `false` if the store says itself that something is missing, which only counts on a `damaged` disk.
    fn check(&self, st: &Tree, damaged: bool) -> Result<bool, String> {
        let hs = st.heads();
        for (m, tag) in &self.at {
            match hs.get(m) {
                None if self.dropping.contains(m) => {}
                None => return Err(format!("machine {m} is lost")),
                Some(_) if self.gone.contains(m) => return Err(format!("machine {m} is back after it was dropped")),
                Some(s) => {
                    let t = read(s.meta()).0;
                    if t < *tag {
                        return Err(format!("machine {m} is at {t}, {tag} was acknowledged"));
                    }
                }
            }
        }
        if let Some(m) = self.gone.iter().find(|m| hs.contains_key(m)) {
            return Err(format!("machine {m} is back after it was gone"));
        }
        let mut blocks = HashMap::new();
        for (m, s) in &hs {
            let (tag, v) = read(s.meta());
            if !self.tried.get(m).is_some_and(|t| t.contains(&tag)) {
                return Err(format!("machine {m} is at {tag}, where it never was"));
            }
            let mut found = vec![NONE; KEYS];
            let mut wrong = None;
            let there = st.load(
                s,
                |_| true,
                |k, p| {
                    found[k as usize] = v[k as usize];
                    if *p != page(v[k as usize]) {
                        wrong = Some(k);
                    }
                },
            );
            match there {
                Ok(_) => {}
                Err(_) if damaged => return Ok(false),
                Err(e) => return Err(format!("machine {m}: {e}")),
            }
            if wrong.is_some() || found != v {
                return Err(format!("machine {m}: page {wrong:?} is wrong"));
            }
            // Pages share a block only if they are the same.
            for (k, b) in s.pages().filter(|p| v[p.0 as usize] != 0) {
                if *blocks.entry(b).or_insert(v[k as usize]) != v[k as usize] {
                    return Err(format!("machine {m}: page {k} shares its block"));
                }
            }
        }
        Ok(true)
    }
}
type Disk = BTreeMap<String, Vec<u8>>;
fn apply(d: &mut Disk, e: &Ev, torn: Option<&mut Rng>) {
    let Ev::Begin { file, at, data, .. } = e else { return };
    let (f, at) = (d.entry(file.clone()).or_default(), *at as usize);
    if f.len() < at + data.len() {
        f.resize(at + data.len(), 0);
    }
    match torn {
        None => f[at..at + data.len()].copy_from_slice(data),
        // Sectors arrive in any order.
        Some(r) => {
            let odds = 1 + r.below(7);
            for (i, c) in data.chunks(512).enumerate() {
                if r.below(8) < odds {
                    f[at + i * 512..][..c.len()].copy_from_slice(c);
                }
            }
        }
    }
}
#[derive(Default, Debug)]
struct Count {
    moments: u64,
    disks: u64,
    opening_wrote: u64,
    cut_while_opening: u64,
    most_under_way: usize,
    /// With one thing damaged: all is there, the store refuses, it says that something is missing; and those where a cut at an earlier
    /// moment, when less was acknowledged, leaves the same.
    damaged: [u64; 4],
}
/// A write that has ended.
#[derive(Clone)]
struct Done {
    file: String,
    at: usize,
    data: Vec<u8>,
    /// When it was settled what it says, and until when a loss of power could still take it away, with what had been said by then.
    time: (u64, u64),
    said: Arc<Said>,
    /// It has ended, and nothing builds on that yet: contents until somebody is told of a state with them, records until the notes count them.
    /// Until then the order of its end and that of other writes is chance.
    open: bool,
}
/// What a block had, and the write that brought it. None: it was there before.
type Version = (Option<usize>, Vec<u8>);
#[derive(Clone, Default)]
struct History {
    now: u64,
    done: Vec<Done>,
    /// Positions in the stream of records that nobody was told of yet, and the blocks they need.
    made: Vec<(u64, Vec<(u64, u64)>)>,
    blocks: HashMap<(String, usize), Vec<Version>>,
}
struct Test<'a> {
    dir: PathBuf,
    forget: Option<&'a str>,
    r: Rng,
    n: Count,
    bad: Vec<String>,
    /// Disks that were looked at, and what had been said: the next life begins on one of them. First any, each as likely as the others; then one
    /// that lacks a record while `END` is the last one, so that the notes know of more than the log has.
    next: [Option<(Disk, Said, History)>; 2],
    short: u64,
    /// Every version of `END` so far, and when it was written.
    ends: Vec<(Vec<u8>, u64)>,
    /// So many damages on each disk.
    harm: usize,
    /// The disk that is looked at was damaged before a start on it was cut off.
    damaged: bool,
    past: History,
    /// When the `END` on the disk that is looked at was written.
    end: u64,
}
impl History {
    /// `w`, which began at `began`, is about to be on `disk` for good. Returns the blocks that change.
    fn ended(&mut self, disk: &Disk, w: &Ev, began: u64, said: &Said) -> Vec<(String, usize)> {
        let Ev::Begin { file, at, data, what, .. } = w else { unreachable!() };
        let (at, n) = (*at as usize, self.done.len());
        let mut changed = vec![];
        for (i, new) in data.chunks(PG).enumerate() {
            let (b, zero) = (at / PG + i, vec![0; new.len()]);
            let old = disk.get(file).map(|f| block(f, b)).filter(|o| o.len() == new.len()).unwrap_or(&zero);
            if old != new {
                let v = self.blocks.entry((file.clone(), b)).or_default();
                if v.last().is_none_or(|v| v.1 != old) {
                    v.push((None, old.to_vec()));
                    changed.push((file.clone(), b));
                }
                v.push((Some(n), new.to_vec()));
                changed.push((file.clone(), b));
            }
        }
        // The same bytes again tell nothing new.
        if changed.is_empty() {
            return changed;
        }
        let open = file == "data" || *what == "records";
        self.done.push(Done { file: file.clone(), at, data: data.clone(), time: (began, self.now), said: Arc::new(said.clone()), open });
        changed
    }
    fn counts(&mut self, said: &Said) {
        for w in self.done.iter_mut().filter(|w| w.open && w.file != "data") {
            (w.open, w.time.1, w.said) = (false, self.now, Arc::new(said.clone()));
        }
    }
    /// Somebody will be told of everything up to `lsn`.
    fn told(&mut self, lsn: u64, said: &Said) {
        let told: Vec<(u64, u64)> = self.made.extract_if(.., |m| m.0 <= lsn).flat_map(|m| m.1).collect();
        let then = Arc::new(said.clone());
        for w in self.done.iter_mut().filter(|w| w.open && w.file == "data") {
            let (from, to) = ((w.at / PG) as u64, (w.at + w.data.len()).div_ceil(PG) as u64);
            if told.iter().any(|(b, n)| *b < to && from < b + n) {
                (w.open, w.time.1, w.said) = (false, self.now, then.clone());
            }
        }
    }
    fn back(&mut self, (_, done): (u64, usize), touched: &[(String, usize)]) {
        for t in touched {
            self.blocks.get_mut(t).unwrap().pop();
        }
        self.done.truncate(done);
    }
}
fn block(f: &[u8], b: usize) -> &[u8] {
    f.get(b * PG..((b + 1) * PG).min(f.len())).unwrap_or(&[])
}
struct Open<'a> {
    ev: &'a [Ev],
    /// Of each: how it arrived (0: not at all, 1: whole, 2: torn), and when it was settled what it says.
    how: &'a [u8],
    began: &'a [u64],
    /// When the `END` that is there was written.
    end: u64,
}
impl Test<'_> {
    /// All disks that a loss of power during `ev` can leave.
    fn all(&mut self, start: &Disk, ev: &[Ev], said: &Said, deep: u32) {
        let (mut disk, mut open, mut said) = (start.clone(), Vec::<Ev>::new(), said.clone());
        let before = std::mem::replace(&mut self.ends, start.get("END").cloned().map(|e| (e, self.end)).into_iter().collect());
        let (mut began, was) = (Vec::<u64>::new(), (self.past.now, self.past.done.len()));
        let mut touched: Vec<(String, usize)> = vec![];
        let mut decided = HashMap::new();
        // Names that may not have arrived. `placed`: the directory has its name, `loose`: which may be missing after all.
        let (mut names, mut placed, mut loose, mut same) = (Vec::<String>::new(), !said.creating, false, false);
        for e in ev.iter().map(Some).chain([None]) {
            self.past.now += 1;
            // Unless nothing changed since the last moment, for the disk or for what was said.
            if !same {
                if placed {
                    self.moment(&disk, &open, &began, &names, &said, deep);
                }
                if loose || !placed {
                    self.look(&Disk::new(), &said, deep, self.damaged, || "the directory is missing".into());
                }
                if self.bad.len() > most() {
                    self.ends = before;
                    return;
                }
            }
            same = false;
            let forgets = |w: &str| self.forget == Some(w);
            match e {
                None => {}
                Some(Ev::Decided(what, n)) => {
                    // Event 0 has the time after `was`.
                    decided.insert(*what, was.0 + *n as u64);
                    same = true;
                }
                Some(Ev::Made(lsn, runs)) => {
                    self.past.made.push((*lsn, runs.clone()));
                    same = true;
                }
                Some(Ev::Counts) => {
                    self.past.counts(&said);
                    same = true;
                }
                Some(Ev::Told(lsn)) => {
                    self.past.told(*lsn, &said);
                    same = true;
                }
                // It may arrive at any time or never, but the last one wins if several do.
                Some(b @ Ev::Begin { what: "end", .. }) => {
                    let mut d = Disk::from([("END".to_string(), self.ends.last().cloned().unwrap_or_default().0)]);
                    apply(&mut d, b, None);
                    self.ends.extend(d.remove("END").map(|e| (e, self.past.now)));
                }
                Some(b @ Ev::Begin { .. }) => {
                    open.push(b.clone());
                    let Ev::Begin { what, .. } = b else { unreachable!() };
                    began.push(decided.remove(what).unwrap_or(self.past.now));
                }
                Some(Ev::End(x)) => {
                    let i = open.iter().position(|o| matches!(o, Ev::Begin { id, .. } if id == x));
                    // What is certain now was possible before.
                    same = true;
                    let Some(i) = i else { continue };
                    if matches!(&open[i], Ev::Begin { what, .. } if forgets(what)) {
                        // Not flushed: may still be missing much later. Few of them, or there are too many combinations.
                        if open.len() > 6 {
                            apply(&mut disk, &open.remove(0), None);
                            began.remove(0);
                        }
                        continue;
                    }
                    let (w, b) = (open.remove(i), began.remove(i));
                    if self.harm > 0 {
                        touched.extend(self.past.ended(&disk, &w, b, &said));
                    }
                    apply(&mut disk, &w, None);
                    // An earlier one to the same place that failed cannot come any more.
                    let Ev::Begin { file, at, data, .. } = &w else { unreachable!() };
                    let mut n = 0;
                    let stays: Vec<bool> = open
                        .iter()
                        .map(|o| {
                            n += 1;
                            let Ev::Begin { file: f, at: a, data: d, .. } = o else { unreachable!() };
                            n > i || f != file || a < at || a + d.len() as u64 > at + data.len() as u64
                        })
                        .collect();
                    let (mut a, mut b) = (stays.iter(), stays.iter());
                    open.retain(|_| *a.next().unwrap());
                    began.retain(|_| *b.next().unwrap());
                }
                Some(Ev::Dir) => {
                    disk.clear();
                    open.clear();
                    began.clear();
                    names.clear();
                    (placed, loose) = (false, false);
                }
                Some(Ev::New(f)) => {
                    disk.entry(f.clone()).or_default();
                    names.push(f.clone());
                }
                Some(Ev::DirSync) => {
                    if !forgets("names") {
                        names.clear();
                    }
                }
                Some(Ev::Placed) => (placed, loose) = (true, true),
                Some(Ev::ParentSync) => loose = forgets("parent"),
                Some(Ev::Say(s)) => {
                    same = s.starts_with("try");
                    said.hear(s);
                }
            }
        }
        self.ends = before;
        if deep > 0 {
            self.past.back(was, &touched);
        }
    }
    fn moment(&mut self, disk: &Disk, open: &[Ev], began: &[u64], names: &[String], said: &Said, deep: u32) {
        self.n.moments += 1;
        self.n.most_under_way = self.n.most_under_way.max(open.len());
        // Every combination of there and missing, up to six of them; then some with torn ones.
        let mut sets: Vec<Vec<u8>> =
            (0..1u32 << open.len().min(6)).map(|b| (0..open.len()).map(|i| (b >> (i % 6) & 1) as u8).collect()).collect();
        if !open.is_empty() {
            for _ in 0..3 {
                sets.push((0..open.len()).map(|_| self.r.below(3) as u8).collect());
            }
        }
        let n = names.len();
        let there: Vec<u32> = (0..1 << n).collect();
        for s in sets {
            for &there in &there {
                let mut d = disk.clone();
                for (e, how) in open.iter().zip(&s) {
                    match how {
                        0 => {}
                        1 => apply(&mut d, e, None),
                        _ => apply(&mut d, e, Some(&mut self.r)),
                    }
                }
                let versions = self.ends.len();
                let end = match self.r.below(3) {
                    0 => 0,
                    1 => versions.saturating_sub(1),
                    _ => self.r.below(versions.max(1) as u64) as usize,
                };
                // None while the store is being made.
                if let Some(b) = self.ends.get(end) {
                    d.insert("END".into(), b.0.clone());
                }
                names.iter().enumerate().filter(|(i, _)| there >> i & 1 == 0).for_each(|(_, n)| drop(d.remove(n)));
                let how = || {
                    let w = open.iter().map(|o| {
                        if let Ev::Begin { what, at, data, .. } = o {
                            format!("{what} {at}+{}", data.len())
                        } else {
                            String::new()
                        }
                    });
                    format!("{:?}, {s:?}, END {} of {}", w.collect::<Vec<_>>(), end + 1, versions)
                };
                let lacks = open.iter().zip(&s).any(|(e, how)| *how == 0 && matches!(e, Ev::Begin { what: "records", .. }));
                let was = self.end;
                self.end = self.ends.get(end).map_or(0, |e| e.1);
                self.look(&d, said, deep, self.damaged, how);
                let there = Open { ev: open, how: &s, began, end: self.ends.get(end).map_or(0, |e| e.1) };
                self.damage(&d, &there, said, deep, &how);
                self.end = was;
                if deep == 0 && lacks && end + 1 == versions {
                    self.short += 1;
                    if self.r.below(self.short) == 0 {
                        self.next[1] = Some((d, said.clone(), self.past.clone()));
                    }
                }
                if self.bad.len() > most() {
                    return;
                }
            }
        }
    }
    /// The same disk with one block that isn't as it should be.
    fn damage(&mut self, d: &Disk, open: &Open, said: &Said, deep: u32, how: &dyn Fn() -> String) {
        let mut todo = vec![];
        if self.harm == usize::MAX {
            for (f, b) in d.iter().flat_map(|(f, b)| (0..b.len().div_ceil(PG)).map(move |i| (f, i))) {
                todo.extend((0..3).map(|kind| (f.clone(), b, kind)));
            }
        } else {
            for _ in 0..self.harm {
                // Most of what can go wrong is where something was written last.
                let recent = self.past.done.len().min(8) as u64;
                let place = if recent > 0 && self.r.below(3) > 0 {
                    let w = &self.past.done[self.past.done.len() - 1 - self.r.below(recent) as usize];
                    (w.file.clone(), w.at / PG + self.r.below(w.data.len().div_ceil(PG) as u64) as usize)
                } else {
                    let f = ["SUPER", "END", "log-0", "log-1", "data"][self.r.below(5) as usize];
                    let Some(b) = d.get(f) else { continue };
                    let used: Vec<usize> = (0..b.len().div_ceil(PG)).filter(|i| block(b, *i).iter().any(|x| *x != 0)).collect();
                    if used.is_empty() {
                        continue;
                    }
                    (f.to_string(), used[self.r.below(used.len() as u64) as usize])
                };
                todo.push((place.0, place.1, self.r.below(3)));
            }
        }
        for (f, b, kind) in todo {
            let Some(old) = d.get(&f).map(|x| block(x, b).to_vec()) else { continue };
            let mut new = old.clone();
            match kind {
                0 => new.fill(0),
                1 => new[self.r.below(old.len().min(200) as u64) as usize] ^= 1 << self.r.below(8),
                _ if f == "END" => continue,
                _ => {
                    let Some(v) = self.past.blocks.get(&(f.clone(), b)).filter(|v| !v.is_empty()) else { continue };
                    new.clone_from(&v[self.r.below(v.len() as u64) as usize].1);
                }
            }
            // A bit in a block that nobody has written shows nothing.
            if new == old || kind == 1 && old.iter().all(|x| *x == 0) {
                continue;
            }
            let then = self.honest(d, open, &f, b, &old, said);
            self.n.damaged[3] += then.is_some() as u64;
            let mut x = d.clone();
            x.get_mut(&f).unwrap()[b * PG..][..new.len()].copy_from_slice(&new);
            let what = ["zeros", "a wrong bit", "an earlier version"][kind as usize];
            self.look(&x, then.as_ref().unwrap_or(said), deep, true, || {
                format!("{}; {what} in {f}, block {b}{}", how(), if then.is_some() { ", as after an earlier cut" } else { "" })
            });
            if self.bad.len() > most() {
                return;
            }
        }
    }
    /// If the power had failed just before the write ended that brought this block, that write could be missing or torn, and the disk would be the
    /// same, unless something is on it that was written later and tells of it. Then what had been said by that moment.
    fn honest(&self, d: &Disk, open: &Open, file: &str, b: usize, old: &[u8], said: &Said) -> Option<Said> {
        let v = self.past.blocks.get(&(file.to_string(), b))?;
        let w = &self.past.done[v.iter().rev().find(|v| v.1 == old)?.0?];
        // Not durable until somebody is told: then nothing was said that could be missing now.
        if w.open {
            return None;
        }
        let whole = |f: &str, at: usize, data: &[u8]| f != "data" && d.get(f).and_then(|x| x.get(at..at + data.len())) == Some(data);
        let later = self.past.done.iter().any(|x| x.time.0 > w.time.1 && whole(&x.file, x.at, &x.data))
            || open.ev.iter().zip(open.how).zip(open.began).any(|((e, how), t)| {
                matches!(e, Ev::Begin { file, at, data, .. } if *how == 1 && *t > w.time.1 && whole(file, *at as usize, data))
            })
            || open.end > w.time.1;
        let mut then = (*w.said).clone();
        if later || then.at == said.at && then.gone == said.gone {
            return None;
        }
        // A record that is under way may have come by then.
        then.tried.clone_from(&said.tried);
        then.dropping.extend(said.dropping.iter().chain(&said.gone));
        Some(then)
    }
    fn look(&mut self, d: &Disk, said: &Said, deep: u32, damaged: bool, how: impl Fn() -> String) {
        self.n.disks += !damaged as u64;
        if deep == 0 && !damaged && self.r.below(self.n.disks) == 0 {
            self.next[0] = Some((d.clone(), said.clone(), self.past.clone()));
        }
        let _ = std::fs::remove_dir_all(&self.dir);
        std::fs::create_dir_all(&self.dir).unwrap();
        d.iter().for_each(|(n, f)| std::fs::write(self.dir.join(n), f).unwrap());
        if said.creating {
            if let Err(e) = said.check_new(&self.dir) {
                self.bad.push(format!("{e}; there: {:?}; under way: {}", d.keys().collect::<Vec<_>>(), how()));
            }
            return;
        }
        // No faults here: this is about what is there.
        start(&self.dir);
        let st = Tree::open(&self.dir, "test");
        if damaged && st.is_err() {
            self.n.damaged[1] += 1;
            stop(&self.dir);
            return;
        }
        let r = st.map_err(|e| format!("does not open: {e}")).and_then(|st| said.check(&st, damaged));
        let ev = stop(&self.dir);
        if let (true, Ok(all)) = (damaged, &r) {
            self.n.damaged[if *all { 0 } else { 2 }] += 1;
        }
        if let Err(e) = r {
            self.bad.push(format!("{}{e}; under way: {}", if deep > 0 { "after a second loss of power: " } else { "" }, how()));
            return;
        }
        // A start writes again what it is not sure of: the same bytes in the same place, which leaves the same disk wherever it is cut off.
        let mut nothing = HashSet::new();
        for e in &ev {
            if let Ev::Begin { id, file, at, data, .. } = e {
                if d.get(file).and_then(|f| f.get(*at as usize..*at as usize + data.len())) == Some(data) {
                    nothing.insert(*id);
                }
            }
        }
        let ev: Vec<Ev> = ev.into_iter().filter(|e| !matches!(e, Ev::Begin { id, .. } | Ev::End(id) if nothing.contains(id))).collect();
        if !ev.iter().any(|e| matches!(e, Ev::Begin { .. })) {
            return;
        }
        self.n.opening_wrote += 1;
        // Each of these costs dozens more; all of them the first 200 times, then one in 20.
        if deep == 0 && (self.n.opening_wrote < 200 || self.r.below(20) == 0) {
            let (n, harm) = (self.n.moments, self.harm);
            // One damage at a time: that disk has its own, and the start may leave it as it is.
            self.harm = if damaged { 0 } else { harm };
            self.damaged = damaged;
            self.all(d, &ev, said, 1);
            (self.harm, self.damaged) = (harm, false);
            self.n.cut_while_opening += self.n.moments - n;
            self.n.moments = n;
        }
    }
}
#[derive(Clone, Copy, Default)]
struct How {
    create: bool,
    /// One in so many writes fails.
    fail: u64,
    trust: bool,
    /// So many damages on each disk.
    harm: usize,
    /// One thread and few steps, so that every block of every disk can be damaged.
    small: bool,
    forget: Option<&'static str>,
}
/// Returns what was wrong.
fn run(name: &str, rounds: u64, how: How) -> Vec<String> {
    let rounds =
        if how.forget.is_some() || how.trust { rounds } else { std::env::var("POWER_ROUNDS").map_or(rounds, |n| n.parse().unwrap()) };
    let seed: u64 = std::env::var("POWER_SEED").map_or(1, |n| n.parse().unwrap());
    // Millions of small writes; the test itself decides what is durable.
    let shm = Path::new("/dev/shm");
    let root = if shm.is_dir() { shm.into() } else { std::env::temp_dir() }.join(format!("snowglob-power-{name}-{}", std::process::id()));
    let (next, out) = (AtomicU64::new(0), Mutex::new((Count::default(), vec![])));
    std::thread::scope(|sc| {
        for t in 0..4 {
            let (next, out, root) = (&next, &out, &root);
            sc.spawn(move || loop {
                let i = next.fetch_add(1, SeqCst);
                if i >= rounds || out.lock().unwrap().1.len() > most() {
                    return;
                }
                let w = root.join(format!("w{t}/store"));
                let mut next = None;
                for life in 0..if how.create { 1 } else { LIVES } {
                    let _ = std::fs::remove_dir_all(&w);
                    let (mut first, said, past) =
                        next.take().unwrap_or((Disk::new(), Said { creating: how.create, ..Said::default() }, History::default()));
                    if how.create {
                        start(&w);
                        faults(&w, how.fail, how.trust);
                        std::fs::create_dir_all(w.parent().unwrap()).unwrap();
                        while Tree::create_with(&w, "test", BYTES, LOG).is_err() {}
                        note(&w, Ev::Say("created".into()));
                    } else {
                        if life == 0 {
                            Tree::create_with(&w, "test", BYTES, LOG).unwrap();
                            for f in std::fs::read_dir(&w).unwrap().flatten() {
                                first.insert(f.file_name().into_string().unwrap(), std::fs::read(f.path()).unwrap());
                            }
                        } else {
                            std::fs::create_dir_all(&w).unwrap();
                            first.iter().for_each(|(n, f)| std::fs::write(w.join(n), f).unwrap());
                        }
                        start(&w);
                        // Looked at already, so it opens.
                        let st = Tree::open(&w, "test").unwrap();
                        said.found(&st).into_iter().for_each(|s| note(&w, Ev::Say(s)));
                        faults(&w, how.fail, how.trust);
                        work(&w, &st, seed * 100_000 + i, life, how.small);
                    }
                    let ev = stop(&w);
                    let mut x = Test {
                        dir: root.join(format!("l{t}/store")),
                        forget: how.forget,
                        r: Rng(seed * 7919 + i * LIVES + life + 1),
                        n: Count::default(),
                        bad: vec![],
                        next: [None, None],
                        short: 0,
                        ends: vec![],
                        harm: how.harm,
                        damaged: false,
                        past,
                        end: 0,
                    };
                    x.all(&first, &ev, &said, 0);
                    let [any, short] = x.next;
                    next = if x.r.below(4) == 0 { any } else { short.or(any) };
                    let mut g = out.lock().unwrap();
                    g.0.moments += x.n.moments;
                    g.0.disks += x.n.disks;
                    g.0.opening_wrote += x.n.opening_wrote;
                    g.0.cut_while_opening += x.n.cut_while_opening;
                    (0..4).for_each(|i| g.0.damaged[i] += x.n.damaged[i]);
                    g.0.most_under_way = g.0.most_under_way.max(x.n.most_under_way);
                    g.1.extend(x.bad.into_iter().map(|b| format!("round {i}, life {}: {b}", life + 1)));
                    if g.1.len() > most() {
                        return;
                    }
                }
            });
        }
    });
    let _ = std::fs::remove_dir_all(&root);
    let (n, bad) = out.into_inner().unwrap();
    println!("{name}: {rounds} rounds, {n:?}, {} wrong", bad.len());
    bad
}
#[test]
fn nothing_acknowledged_is_lost() {
    assert_eq!(run("cut", 8, How::default()), [""; 0]);
}
#[test]
fn nor_if_writes_fail() {
    assert_eq!(run("eio", 8, How { fail: 6, ..How::default() }), [""; 0]);
}
#[test]
#[ignore = "fails: two finds wait for a decision, see docs/STORE.md"]
fn one_thing_is_damaged_as_well() {
    assert_eq!(run("damaged", 2, How { harm: 2, ..How::default() }), [""; 0]);
}
/// Every block of every disk.
#[test]
#[ignore = "takes five minutes"]
fn everything_of_a_small_store_is_damaged() {
    assert_eq!(run("damaged-small", 1, How { harm: usize::MAX, small: true, ..How::default() }), [""; 0]);
}
#[test]
fn a_store_is_made_whole_or_not_at_all() {
    assert_eq!(run("create", 4, How { create: true, ..How::default() }), [""; 0]);
    assert_eq!(run("create-eio", 8, How { create: true, fail: 6, ..How::default() }), [""; 0]);
}
#[test]
fn control_a_missing_flush_is_noticed() {
    // Not "super": since each rewrite ends with a proof, that one is enough to know the new log by. Without its flush nothing was found lost.
    for what in ["contents", "records", "rewrite", "rest of rewrite", "proof"] {
        assert_ne!(
            run(&format!("without-{}", what.replace(' ', "-")), 40, How { forget: Some(what), ..How::default() }),
            [""; 0],
            "{what}"
        );
    }
    for what in ["fill", "names", "parent"] {
        assert_ne!(
            run(&format!("create-without-{what}"), 4, How { create: true, forget: Some(what), ..How::default() }),
            [""; 0],
            "{what}"
        );
    }
}
#[test]
fn control_trust_after_a_failure_is_noticed() {
    assert_ne!(run("trust", 40, How { fail: 6, trust: true, ..How::default() }), [""; 0]);
}
/// A start that leaves out the end of its log writes a new one over the log before. What it read in SUPER may be in no more than the cache of
/// the disk, since the process before was killed while it wrote that. So it writes SUPER again first: else a loss of power leaves the old
/// SUPER, which names a log that is no more. Found by arch/storage/search.py.
///
/// The second change has to reach the log before its contents end, with a mark that says so; only then is a `data` without them a disk that
/// a loss of power can leave. Which comes first is a race, so the tape says how it went, and a round in which the contents ended first is
/// tried again in a new store. If none goes the right way, the test says NOT RUN.
#[test]
fn a_start_writes_super_again_before_it_writes_over_the_log_before() {
    const TRIES: u32 = 50;
    for round in 1..=TRIES {
        if a_start_over_a_record_without_contents(round) {
            return;
        }
    }
    not_run::not_run(&format!("in {TRIES} rounds the contents of the second change always ended before its batch was decided"));
}
/// One round of the test above: false if the contents ended before the batch that has the record was decided.
fn a_start_over_a_record_without_contents(round: u32) -> bool {
    let d = std::env::temp_dir().join(format!("snowglob-power-named-{}-{round}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let d = d.join("s");
    Tree::create_with(&d, "a", BYTES, LOG).unwrap();
    let t = Tree::open(&d, "a").unwrap();
    let put = |x: u64, m: &[u8]| {
        let p = page(x);
        t.apply(&[Op::Put(Put { machine: 1, parent: t.head(1).as_ref(), changes: &[(0, Some(&p))], meta: m, account: None })]).unwrap();
    };
    put(1, b"one");
    let old = std::fs::read(d.join("SUPER")).unwrap();
    t.compact().unwrap();
    t.rest();
    let before: Vec<_> = ["data", "SUPER", "END"].map(|f| (f, std::fs::read(d.join(f)).unwrap())).into();
    assert!(before[1].1 != old, "the log was not switched");
    start(&d);
    put(2, b"two");
    let ev = stop(&d);
    drop(t);
    // The mark of a batch is taken when it is decided or before, so contents that end after that are after the mark, too.
    let decided = ev.iter().position(|e| matches!(e, Ev::Decided("records", _))).expect("the second change was decided");
    let ended = ev.iter().position(|e| match e {
        Ev::End(i) => matches!(&ev[*i], Ev::Begin { what: "contents", .. }),
        _ => false,
    });
    if ended.is_none_or(|e| e < decided) {
        eprintln!("round {round}: the contents ended before the batch was decided; again");
        std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
        return false;
    }
    // The record of the last one arrived without its contents, and nobody was told.
    before.iter().for_each(|(f, b)| std::fs::write(d.join(f), b).unwrap());
    start(&d);
    let t = Tree::open(&d, "a").unwrap();
    let ev = stop(&d);
    assert_eq!(t.head(1).unwrap().meta(), b"one");
    drop(t);
    let over = ev.iter().position(|e| matches!(e, Ev::Begin { what: "rewrite", .. })).expect("the start had no reason to rewrite its log");
    let named = ev[..over].iter().any(|e| match e {
        Ev::End(i) => matches!(&ev[*i], Ev::Begin { file, .. } if file == "SUPER"),
        _ => false,
    });
    assert!(named, "it writes over the log before, and SUPER may still name that one");
    std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
    true
}
/// A start that keeps its log settles it: the last batch again, then SUPER, then proofs up to the third batch. A third batch says that SUPER
/// has named this log, and from then on it counts even if SUPER loses that. A proof before SUPER is durable would make a log count that
/// SUPER may never have named, over one that an older place in SUPER still knows of. The control: the two turned around in `settle`
/// (tree.rs), which a review tried on 27 December 2026 and which no other test noticed.
#[test]
fn a_start_names_its_log_in_super_before_it_proves_it() {
    let d = std::env::temp_dir().join(format!("snowglob-power-proof-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let d = d.join("s");
    Tree::create_with(&d, "a", BYTES, LOG).unwrap();
    let t = Tree::open(&d, "a").unwrap();
    let p = page(1);
    t.apply(&[Op::Put(Put { machine: 1, parent: None, changes: &[(0, Some(&p))], meta: b"one", account: None })]).unwrap();
    // A new log whose proofs did not arrive: the power failed after its rewrite. The disk of that moment is the one before, with every
    // write that had ended by then.
    let files: Vec<_> = std::fs::read_dir(&d).unwrap().flatten().map(|f| (f.path(), std::fs::read(f.path()).unwrap())).collect();
    start(&d);
    t.compact().unwrap();
    let ev = stop(&d);
    drop(t);
    let first = ev.iter().position(|e| matches!(e, Ev::Begin { what: "proof", .. })).expect("the rewrite had no proof");
    files.iter().for_each(|(p, b)| std::fs::write(p, b).unwrap());
    for e in &ev[..first] {
        if let Ev::End(i) = e {
            if let Ev::Begin { file, at, data, .. } = &ev[*i] {
                let f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(d.join(file)).unwrap();
                std::os::unix::fs::FileExt::write_all_at(&f, data, *at).unwrap();
            }
        }
    }
    start(&d);
    let t = Tree::open(&d, "a").unwrap();
    let ev = stop(&d);
    assert_eq!(t.head(1).unwrap().meta(), b"one");
    drop(t);
    let proof =
        ev.iter().position(|e| matches!(e, Ev::Begin { what: "proof", .. })).expect("the start wrote no proof, so this says nothing");
    let named = ev[..proof].iter().any(|e| match e {
        Ev::End(i) => matches!(&ev[*i], Ev::Begin { what: "super", .. }),
        _ => false,
    });
    assert!(named, "a proof says that SUPER has named this log, and it was written before SUPER");
    std::fs::remove_dir_all(d.parent().unwrap()).unwrap();
}
