//! What a confined process and we both see: control pages for each lane, and the page of commands. A [`Place`] is all of it for
//! one process. Nobody else knows where a part begins or how long it is, and there is one list of the parts: a new one is
//! made, wiped and checked with the others, or it does not exist. The sizes are those that the other side was compiled with.
use super::*;
use std::time::Duration;
#[cfg(verus_keep_ghost)]
include!("../../../verify/place/spec.rs");

/// The numbers in stub/abi.h.
#[allow(dead_code)]
pub mod abi {
    include!(concat!(env!("OUT_DIR"), "/abi.rs"));
}
use abi::*;

/// Name and bytes per place. The confined process maps them in stub.c, `child`, from the descriptors 4, 5, ...
#[cfg_attr(verus_keep_ghost, verus_verify)]
const PARTS: usize = 2;
const NAMES: [&str; PARTS] = ["ctl", "cmd"];
#[cfg_attr(verus_keep_ghost, verus_verify)]
const CTL: usize = 0;
/// What only we write: the commands.
#[cfg_attr(verus_keep_ghost, verus_verify)]
const CMD: usize = 1;
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires part < PARTS ensures r == size(part as int)))]
const fn part_len(part: usize) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { small(LANES as int); }
    if part == CTL {
        LANES as usize * CTL_SIZE as usize
    } else {
        CMD_SIZE as usize
    }
}
/// Where the control pages of a lane begin in their part.
#[cfg_attr(verus_keep_ghost, verus_spec(r => requires i < LANES ensures r == lane_at(i as int)))]
fn lane_off(i: usize) -> usize {
    #[cfg(verus_keep_ghost)]
    proof! { small(i as int); }
    i * CTL_SIZE as usize
}
const _: () = assert!(CTL_SIZE.is_power_of_two() && LANES.is_power_of_two() && CMD_SIZE.is_power_of_two());
const _: () = assert!(abi::VA_LIMIT == crate::VA_LIMIT);
/// Places that can exist at once. Costs address space only.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) const MOST: usize = PLACES as usize;

/// Memory that the other side may write at any time, so it is read word by word and never borrowed.
#[cfg_attr(verus_keep_ghost, verus_verify)]
#[derive(Clone, Copy)]
pub(crate) struct Pages {
    at: *mut u8,
    len: usize,
}
// SAFETY: the memory is mapped for as long as we live, and no method gives a reference to it but to an atomic (`ours` is for tests, and
// unsafe to call). The other side writes at any time, so what is read is never trusted to stay. Of ours, one thread at a time uses what is
// no atomic: the CPU of a lane its control pages, whoever holds `Stub::helper` the commands.
unsafe impl Send for Pages {}
unsafe impl Sync for Pages {}
impl Pages {
    #[inline]
    fn range(&self, at: usize, len: usize) -> *mut u8 {
        assert!(snowglob_seal::place::inside(at, len, self.len), "outside of a place");
        // SAFETY: just checked.
        unsafe { self.at.add(at) }
    }
    /// Whether a word is there (crates/seal).
    #[inline]
    fn has(&self, at: usize) -> bool {
        snowglob_seal::place::has_word(at, self.len)
    }
    #[inline]
    fn one(&self, at: usize) -> *mut u64 {
        assert!(self.has(at), "outside of a place");
        // SAFETY: `len` is a power of two, so this is a word inside.
        unsafe { self.at.add(at).cast() }
    }
    #[inline]
    pub(crate) fn word(&self, at: usize) -> u64 {
        // SAFETY: inside, aligned, and mapped for as long as we live.
        unsafe { self.one(at).read_volatile() }
    }
    #[inline]
    pub(crate) fn set(&self, at: usize, v: u64) {
        // SAFETY: as above.
        unsafe { self.one(at).write_volatile(v) }
    }
    pub(crate) fn read(&self, at: usize, to: &mut [u8]) {
        // SAFETY: inside; `to` is ours and cannot overlap. The other side may write there at the same time.
        unsafe { snowglob_flake::raw::copy(self.range(at, to.len()), to.as_mut_ptr(), to.len()) }
    }
    pub(crate) fn write(&self, at: usize, from: &[u8]) {
        // SAFETY: as above.
        unsafe { snowglob_flake::raw::copy(from.as_ptr(), self.range(at, from.len()), from.len()) }
    }
    pub fn len(&self) -> usize {
        self.len
    }
    /// A word that both sides change.
    pub(crate) fn atomic(&self, at: usize) -> &'static AtomicU64 {
        // SAFETY: inside, aligned, and our mapping stays.
        unsafe { &*self.one(at).cast() }
    }
    /// Bytes to work on, for tests.
    /// # Safety
    /// The other side must not be able to write them, and nobody else of ours may use them meanwhile.
    #[cfg(any(test, debug_assertions, feature = "hostile"))]
    #[allow(clippy::mut_from_ref)]
    pub(crate) unsafe fn ours(&self, at: usize, len: usize) -> &mut [u8] {
        std::slice::from_raw_parts_mut(self.range(at, len), len)
    }
}

/// For `native::fuzz_frame`: control pages of a lane that nobody else has, between two pages that cannot be touched. They stay.
#[cfg(feature = "hostile")]
pub(crate) fn guarded() -> Pages {
    let len = CTL_SIZE as usize;
    // SAFETY: a mapping of our own; what is made accessible lies inside.
    unsafe {
        let p = libc::mmap(std::ptr::null_mut(), len + 8192, libc::PROT_NONE, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS, -1, 0);
        assert_ne!(p, libc::MAP_FAILED);
        let at = p.cast::<u8>().add(4096);
        assert_eq!(libc::mprotect(at.cast(), len, libc::PROT_READ | libc::PROT_WRITE), 0);
        Pages { at, len }
    }
}

/// For `pk estate`: look at each place before it is used again. Counts places, and words left in control pages and commands.
pub static CHECK_WIPE: AtomicBool = AtomicBool::new(false);
pub static WIPED: [AtomicU64; 3] = [const { AtomicU64::new(0) }; 3];

/// Memory that reads as zeros: given back to the host, and nobody has had it since. Only `erase` makes one.
#[cfg_attr(verus_keep_ghost, verus_verify)]
struct Empty {
    at: *mut u8,
    #[allow(dead_code)]
    len: usize,
}
/// What was there, registers and signal stacks too, is gone afterwards. `None`: the host refuses.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => ensures r matches Some(e) ==> e.at == at && e.len == len && erased(e)))]
fn erase(at: *mut u8, len: usize) -> Option<Empty> {
    // SAFETY: whoever calls has the place for himself.
    (unsafe { libc::madvise(at.cast(), len, libc::MADV_REMOVE) } == 0).then_some(Empty { at, len })
}
/// `by` bytes behind `at`, in the same mapping.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => requires at@.addr + by <= usize::MAX ensures r@.addr == at@.addr + by))]
fn behind(at: *mut u8, by: usize) -> *mut u8 {
    // SAFETY: the callers stay inside of a mapping of ours.
    unsafe { at.add(by) }
}

/// The right to use one place. There is no second one for it: a place that is dropped is never used again, which is right when
/// its process may still live.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Place {
    n: usize,
    at: [*mut u8; PARTS],
    #[cfg(verus_keep_ghost)]
    right: Tracked<Right>,
}
// SAFETY: the pointers are into mappings that stay.
unsafe impl Send for Place {}
// SAFETY: by reference a place tells its number and gives out `Pages`; to wipe it or to pass it on takes the place itself.
unsafe impl Sync for Place {}
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Place {
    /// What the confined side is told, and what it maps.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r == self.nr()))]
    pub(crate) fn number(&self) -> u64 {
        self.n as u64
    }
    /// The control pages of a lane, and where the other side has them.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires self.wf(), i < LANES
        ensures r.0.begin() == self.base(0) + lane_at(i as int), r.0.size() == CTL_SIZE, r.1 == CTL_VA + lane_at(i as int)))]
    pub(crate) fn lane(&self, i: usize) -> (Pages, u64) {
        assert!(i < LANES as usize);
        (Pages { at: behind(self.at[CTL], lane_off(i)), len: CTL_SIZE as usize }, CTL_VA + lane_off(i) as u64)
    }
    /// The other side can only read this.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures r.begin() == self.base(1), r.size() == CMD_SIZE))]
    pub(crate) fn commands(&self) -> Pages {
        Pages { at: self.at[CMD], len: CMD_SIZE as usize }
    }
    /// All of it, or `Err` with the place: the host refuses.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures
        r matches Ok(c) ==> c.whole() && c.is(self),
        r matches Err(p) ==> p == self))]
    fn wipe(self) -> Result<Clean, Place> {
        let Some(ctl) = erase(self.at[CTL], part_len(CTL)) else { return Err(self) };
        let Some(cmd) = erase(self.at[CMD], part_len(CMD)) else { return Err(self) };
        Ok(Clean {
            n: self.n,
            ctl,
            cmd,
            #[cfg(verus_keep_ghost)]
            right: self.right,
        })
    }
}
/// For tests: not under proof, and not in the product.
#[cfg(any(test, debug_assertions, feature = "hostile"))]
impl Place {
    #[cfg(feature = "hostile")]
    fn pretend(self) -> Clean {
        let [ctl, cmd] = std::array::from_fn(|i| Empty { at: self.at[i], len: part_len(i) });
        Clean {
            n: self.n,
            ctl,
            cmd,
            #[cfg(verus_keep_ghost)]
            right: self.right,
        }
    }
    fn parts(&self) -> [Pages; PARTS] {
        std::array::from_fn(|i| Pages { at: self.at[i], len: part_len(i) })
    }
    /// Words that are not zero: of the control pages and the commands.
    fn left(&self) -> [usize; PARTS] {
        // SAFETY: the place belongs to nobody.
        self.parts().map(|p| unsafe { p.ours(0, p.len) }.chunks_exact(8).filter(|w| **w != [0; 8]).count())
    }
}
/// A place that nobody has used since all of it was wiped. This is what a new process gets.
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Clean {
    n: usize,
    ctl: Empty,
    cmd: Empty,
    #[cfg(verus_keep_ghost)]
    right: Tracked<Right>,
}
// SAFETY: as for `Place`.
unsafe impl Send for Clean {}
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Clean {
    /// From now on it counts as used.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => ensures self.is(r)))]
    pub fn begin(self) -> Place {
        Place {
            n: self.n,
            at: [self.ctl.at, self.cmd.at],
            #[cfg(verus_keep_ghost)]
            right: self.right,
        }
    }
}

/// Places whose process was told to end. Each can be used again once that is really gone.
static GRAVE: Mutex<Vec<(Place, OwnedFd, Weight)>> = Mutex::new(Vec::new());
/// The process of `p`, behind the bell `process`, is ending. Until it has, the host still has everything that was mapped there.
pub(crate) fn bury(p: Place, process: OwnedFd, mut w: Weight) {
    w.leave();
    GRAVE.lock().unwrap().push((p, process, w));
}
/// Those that are gone weigh nothing any more.
pub fn settle() {
    let mut g = GRAVE.lock().unwrap();
    for (_, fd, w) in g.iter_mut().filter(|g| g.2.get() > 0) {
        if gone(fd, 0) {
            w.set(0, 0);
        }
    }
}
/// A place of `all` whose process is gone. It leaves the list, so nobody else gets it. A place of other files, as tests have them,
/// would be pages that the process it is given to never sees.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => ensures r matches Some(p) ==> all.has(p)))]
fn dig(all: &Places) -> Option<Place> {
    let mut g = GRAVE.lock().unwrap();
    // Every entry is looked at, not only the first few: one whose process is slow to die must not
    // stop the places behind it from being taken back. Each kept entry holds its process' bell
    // descriptor open, so entries that are never looked at accumulate until no descriptor is left.
    let ours = |p: &Place| (p.at[CTL] as usize).wrapping_sub(all.at[CTL] as usize) < MOST * part_len(CTL);
    let i = (0..g.len()).find(|&i| ours(&g[i].0) && gone(&g[i].1, 0))?;
    Some(g.remove(i).0)
}
/// Wait a little for a process to end. `false`: none is ending.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
fn mourn() -> bool {
    if GRAVE.lock().unwrap().is_empty() {
        return false;
    }
    std::thread::sleep(Duration::from_millis(1));
    true
}

#[cfg_attr(verus_keep_ghost, verus_verify)]
pub(crate) struct Places {
    at: [*mut u8; PARTS],
    next: usize,
    /// Of processes that did not start.
    free: Vec<Place>,
    stuck: Stuck,
    /// Who may have which place: one right for each number that was given out.
    #[cfg(verus_keep_ghost)]
    rights: Tracked<Rights>,
}
/// Those that the host would not wipe, and when it was last asked.
#[cfg_attr(verus_keep_ghost, verus_verify(external_body))]
struct Stuck(Vec<(Place, Instant)>);
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Stuck {
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(ensures
        forall|q: Place| #[trigger] final(self).all().contains(q) ==> old(self).all().contains(q) || q == p))]
    fn push(&mut self, p: Place) {
        self.0.push((p, Instant::now()));
    }
    /// The first has waited longest.
    #[cfg_attr(verus_keep_ghost, verus_verify(external_body), verus_spec(r => ensures
        forall|p: Place| #[trigger] final(self).all().contains(p) ==> old(self).all().contains(p), r matches Some(p) ==> old(self).all().contains(p)))]
    fn rested(&mut self) -> Option<Place> {
        self.0.first().is_some_and(|s| s.1.elapsed() >= AGAIN).then(|| self.0.remove(0).0)
    }
}
/// How many there are now.
pub static UNWIPED: AtomicU64 = AtomicU64::new(0);
/// So long a place rests that could not be wiped.
const AGAIN: Duration = Duration::from_millis(500);
// SAFETY: as for `Place`.
unsafe impl Send for Places {}
impl Places {
    /// Also the files, one for each part, for the confined side.
    pub fn new() -> (Places, [OwnedFd; PARTS]) {
        let files = std::array::from_fn(|i| memfd(NAMES[i], MOST * part_len(i)));
        let at = std::array::from_fn(|i| map(&files[i], MOST * part_len(i)));
        let all = Places {
            at,
            next: 0,
            free: vec![],
            stuck: Stuck(vec![]),
            #[cfg(verus_keep_ghost)]
            rights: no_rights(),
        };
        (all, files)
    }
    /// One that is empty and whose process, if it had one, is gone.
    pub(crate) fn take(&mut self) -> Option<Clean> {
        let c = self.clean();
        UNWIPED.store(self.stuck.0.len() as u64, Relaxed);
        #[cfg(any(debug_assertions, feature = "hostile"))]
        let c = self.look(c?);
        c
    }
    /// Every test on a debug build looks at every place, whatever parts it has. Looking gives it pages.
    #[cfg(any(debug_assertions, feature = "hostile"))]
    fn look(&mut self, c: Clean) -> Option<Clean> {
        let count = CHECK_WIPE.load(Relaxed);
        // Without a look there is no second wipe either: it would hide from `pk heir` that the first was missing.
        if !cfg!(debug_assertions) && !count {
            return Some(c);
        }
        let p = c.begin();
        let left = p.left();
        assert!(count || left == [0; PARTS], "words of the last guest in a place: {left:?}");
        if count {
            WIPED[0].fetch_add(1, Relaxed);
            (0..PARTS).for_each(|i| _ = WIPED[i + 1].fetch_add(left[i] as u64, Relaxed));
        }
        p.wipe().map_err(|p| self.stuck.push(p)).ok()
    }
}
#[cfg_attr(verus_keep_ghost, verus_verify)]
impl Places {
    /// No process ever used it.
    #[cfg_attr(verus_keep_ghost, verus_spec(requires old(self).wf(), old(self).has(p) ensures final(self).wf()))]
    pub(crate) fn give_back(&mut self, p: Place) {
        self.free.push(p);
    }
    /// For tests: how many taken places were handed back to be taken again (rather than buried with a process).
    #[cfg(test)]
    pub fn freed(&self) -> usize {
        self.free.len()
    }
    /// The first place that nobody ever had. Only this makes one: all others go from hand to hand.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).wf(), old(self).next < MOST
        ensures final(self).wf(), final(self).same(*old(self)), final(self).has(r), r.n == old(self).next))]
    fn first(&mut self) -> Place {
        let n = self.next;
        #[cfg(verus_keep_ghost)]
        proof! { place_fits(n as int); }
        self.next += 1;
        Place {
            n,
            at: [behind(self.at[CTL], n * part_len(CTL)), behind(self.at[CMD], n * part_len(CMD))],
            #[cfg(verus_keep_ghost)]
            right: new_right(&mut self.rights, n),
        }
    }
    /// All of `take` that is in the product, but for a counter.
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).wf()
        ensures final(self).wf(), final(self).same(*old(self)), r matches Some(c) ==> c.whole() && final(self).owns(c)))]
    fn clean(&mut self) -> Option<Clean> {
        // Mostly one place is hard to wipe and the next is not. If the host has no memory at all, others wait for our answer.
        let mut tries = 4;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant self.wf(), self.same(*old(self)) decreases tries))]
        while tries > 0 {
            let p = self.find()?;
            // PK_NOWIPE=1: the control of `pk heir` and `pk estate`. Not in the product.
            #[cfg(feature = "hostile")]
            if snowglob_flake::switch("PK_NOWIPE").is_ok_and(|v| v == "1") {
                return Some(p.pretend());
            }
            match p.wipe() {
                Ok(c) => return Some(c),
                Err(p) => self.stuck.push(p),
            }
            tries -= 1;
        }
        None
    }
    #[cfg_attr(verus_keep_ghost, verus_spec(r => requires old(self).wf()
        ensures final(self).wf(), final(self).same(*old(self)), r matches Some(p) ==> final(self).has(p)))]
    fn find(&mut self) -> Option<Place> {
        if let Some(p) = self.free.pop() {
            return Some(p);
        }
        if let Some(p) = self.stuck.rested() {
            return Some(p);
        }
        let mut tries = 100;
        #[cfg_attr(verus_keep_ghost, verus_spec(invariant self.wf(), self.same(*old(self)) decreases tries))]
        while tries > 0 {
            if let Some(p) = dig(self) {
                return Some(p);
            }
            if self.next < MOST {
                return Some(self.first());
            }
            if !mourn() {
                break;
            }
            tries -= 1;
        }
        None
    }
}

/// For the proofs in `native`: this memory as control pages.
#[cfg(kani)]
pub(crate) fn whole(m: &mut [u8]) -> Pages {
    Pages { at: m.as_mut_ptr(), len: m.len() }
}
/// Proofs with Kani, for all values: see verify/edges/README.md.
#[cfg(kani)]
mod proofs {
    use super::*;
    /// Any address that passes `one` is a whole word inside, whatever multiple of 8 the length is.
    #[kani::proof]
    fn a_word_lies_inside() {
        // Seen without going through `Pages`: a fault that `set` and `word` share would hide otherwise.
        let mut m: [u64; 32] = kani::any();
        let before = m;
        let words: usize = kani::any();
        kani::assume(words >= 1 && words <= 32);
        let p = Pages { at: m.as_mut_ptr().cast(), len: words * 8 };
        let (at, v, other): (usize, u64, usize) = (kani::any(), kani::any(), kani::any());
        kani::assume(other < 32);
        // With a length that is a power of two, as in the product, every whole word inside is let through as well.
        assert!(p.has(at) || at % 8 != 0 || at >= p.len || !words.is_power_of_two());
        if p.has(at) {
            assert!(at % 8 == 0 && at <= p.len - 8);
            assert!(p.word(at) == before[at / 8]);
            p.set(at, v);
            assert!(m[other] == if other == at / 8 { v } else { before[other] });
            kani::cover!(at > 8);
        }
    }
    /// Bytes go to and come from the place that was named, and no other changes.
    #[kani::proof]
    #[kani::unwind(66)]
    fn bytes_go_to_their_place() {
        let mut m: [u8; 64] = kani::any();
        let (before, from): ([u8; 64], [u8; 16]) = (m, kani::any());
        let (p, at, n, i) = (whole(&mut m), kani::any::<usize>(), kani::any::<usize>(), kani::any::<usize>());
        kani::assume(n <= 16 && at <= 64 - n && i < 64);
        let mut to = [0; 16];
        p.read(at, &mut to[..n]);
        assert!(i >= n || to[i] == before[at + i]);
        p.write(at, &from[..n]);
        assert!(m[i] == if i >= at && i < at + n { from[i - at] } else { before[i] });
        kani::cover!(at + n == 64 && n > 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    /// The host refuses to give back the memory of one place, for good: that costs this place and not the starts of a tenant.
    #[test]
    fn a_place_that_cannot_be_wiped_stops_nobody() {
        let mut all = Places::new().0;
        let stuck = all.take().unwrap().begin();
        // The host answers ENOMEM for memory that is not there.
        // SAFETY: nobody uses it.
        unsafe { libc::munmap(stuck.at[CTL].cast(), part_len(CTL)) };
        all.give_back(stuck);
        let l: Vec<_> = (0..20).map(|i| all.take().unwrap_or_else(|| panic!("no place for start {i}"))).collect();
        assert!(l.iter().all(|c| c.n != 0));
        // One for which it works again comes back.
        let last = l.into_iter().last().unwrap().begin();
        let n = last.number();
        all.stuck.push(last);
        all.next = MOST;
        assert_eq!(all.take().map(|c| c.begin().number()), None, "too early to try again");
        std::thread::sleep(AGAIN);
        assert_eq!(all.take().map(|c| c.begin().number()), Some(n));
        assert_eq!(UNWIPED.load(Relaxed), 1);
    }
    #[test]
    fn a_place_used_again_shows_nothing() {
        let (mut all, _files) = Places::new();
        let p = all.take().unwrap().begin();
        // Every word of the files that belongs to it, also what no part would mention.
        for (i, len) in (0..PARTS).map(|i| (i, part_len(i))) {
            // SAFETY: the first place.
            (0..len / 8).for_each(|w| unsafe { all.at[i].cast::<u64>().add(w).write_volatile(!0) });
        }
        assert_eq!((p.number(), p.left().iter().sum::<usize>()), (0, (0..PARTS).map(|i| part_len(i) / 8).sum()));
        all.give_back(p);
        let p = all.take().unwrap().begin();
        assert_eq!((p.number(), p.left()), (0, [0; PARTS]));
        // Neighbours do not share a word.
        let q = all.take().unwrap().begin();
        // SAFETY: nobody uses it.
        q.parts().iter().for_each(|x| unsafe { x.ours(0, x.len()) }.fill(1));
        assert_eq!(p.left(), [0; PARTS]);
        // What is handed out is all of it, and nothing twice.
        let all = (0..LANES as usize).map(|i| p.lane(i).0).chain([p.commands()]);
        let mut all: Vec<_> = all.map(|x| (x.at as usize, x.len)).collect();
        all.sort();
        assert_eq!(all.iter().map(|x| x.1).sum::<usize>(), (0..PARTS).map(part_len).sum::<usize>());
        assert!(all.windows(2).all(|w| w[0].0 + w[0].1 <= w[1].0));
    }
    /// As long as a process lives, the host lets it write its place. Afterwards one gets the place, and not two.
    #[test]
    fn a_place_waits_for_the_end_of_its_process() {
        let (mut all, _files) = Places::new();
        let p = all.take().unwrap().begin();
        let n = p.number();
        let mut child = std::process::Command::new("sleep").arg("60").stdin(std::process::Stdio::piped()).spawn().unwrap();
        // As with a confined process, it alone has the other end.
        let fd = OwnedFd::from(child.stdin.take().unwrap());
        bury(p, fd, Weight::default());
        // Every place was given out, so only this one can come. The others are not in any list.
        all.next = MOST;
        assert!(dig(&all).is_none(), "its process still lives");
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(all.take().map(|c| c.begin().number()), Some(n));
        assert!(dig(&all).is_none(), "the same place twice");
    }
    /// A place behind others whose processes still live is taken back once its own is gone. With the old bound of four
    /// entries looked at, the gone one behind four living ones was never found, and its bell descriptor stayed open until
    /// every place had been given out (`all.next == MOST`): the control plants that bound and must find the descriptor kept.
    #[test]
    fn a_gone_place_behind_living_ones_is_taken_back() {
        let (mut all, _files) = Places::new();
        // Five places whose processes are buried; the first four still live, the fifth is gone.
        let mut children = vec![];
        for i in 0..5 {
            let p = all.take().unwrap().begin();
            let mut child = std::process::Command::new("sleep").arg("60").stdin(std::process::Stdio::piped()).spawn().unwrap();
            let fd = OwnedFd::from(child.stdin.take().unwrap());
            if i == 4 {
                child.kill().unwrap();
                child.wait().unwrap();
            }
            bury(p, fd, Weight::default());
            children.push(child);
        }
        // Not every place was given out: the old bound looked at four entries only and found none.
        assert!(all.next < MOST);
        let taken = dig(&all).expect("the fifth place, whose process is gone, behind four that live");
        assert_eq!(taken.number(), 4);
        assert!(dig(&all).is_none(), "the four that still live are not taken");
        for mut c in children {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
    #[test]
    #[should_panic(expected = "outside of a place")]
    fn nobody_reads_behind_a_part() {
        let (mut all, _files) = Places::new();
        let l = all.take().unwrap().begin().lane(0).0;
        l.word(CTL_SIZE as usize - 8);
        l.word(CTL_SIZE as usize);
    }
}
