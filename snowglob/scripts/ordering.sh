#!/usr/bin/env bash
# Model-check the memory ordering of the page reference counts, cold pages, CPU table and clock page, the machine's lock, bells and
# freeze, the scheduler's slots and idle worker, and the watchdog's turns and sleep (see scripts/ordering/src/main.rs).
#   scripts/ordering.sh [--lines]    --lines: only check that the modelled code is as it was; tests/ordering-test.py plants changes
set -euo pipefail
. "$(dirname "$0")/lib.sh"
has() {
    local src=$SNOWGLOB/crates/$1; shift
    for want in "$@"; do
        grep -qF "$want" "$src" || { echo "ordering: $src no longer has '$want': update the model"; exit 1; }
    done
}
has flake/src/slab.rs 'self.rc(i).store(1, Relaxed)' 'self.rc(i).fetch_add(1, Relaxed)' 'self.rc(i).load(Acquire) == 1' \
    'self.rc(i).fetch_sub(1, AcqRel) == 1'
has flake/src/cold.rs 'COLD.load(Acquire) != 0 && bits()[i as usize / 64].load(Acquire)' \
    'bits()[i as usize / 64].fetch_and(!(1 << (i % 64)), Release);' 'COLD.fetch_sub(1, Release);'
has flurry/src/watchdog.rs 'KNOWN[c / 64].fetch_or(1 << (c % 64), Release);' 'KNOWN[c / 64].load(Acquire) & 1 << (c % 64)' \
    'std::array::from_fn(|i| KNOWN[i].load(Acquire))' 'any |= kick(&r, now, false, &|| {}, &mut ring);'
# These lines in this order, each after the one before.
in_order() {
    local src=$SNOWGLOB/crates/$1; shift
    python3 -I - "$src" "$@" <<'PY' || { echo "ordering: $src no longer has these lines in this order: $*: update the model"; exit 1; }
import sys
lines, at = [l.strip() for l in open(sys.argv[1])], 0
for want in sys.argv[2:]:
    at = next((i + 1 for i in range(at, len(lines)) if want in lines[i]), None)
    if at is None:
        sys.exit(1)
PY
}
in_order flurry/src/watchdog.rs 'OFF[c].store(off, Relaxed);' 'SKEWED.store(true, Relaxed);' 'KNOWN[c / 64].fetch_or(1 << (c % 64), Release);'
in_order crystal/src/vdso/amd64.c '*m=CTL[3];' 'bit=*m&&c<CPUS?CTL[32+c/64]>>(c%64)&1:0;o=bit?CTL[96+c]:0;' \
    '}while(z!=CTL[1]||b!=CTL[0]||r!=CTL[2]||*m!=CTL[3]);'
in_order flurry/src/native.rs 'let (n, known, off) = table();' 'page.atomic(280).fetch_max(mode(), Relaxed);' 'if page.word(288) < n {' \
    '.filter(|(c, _)| known[c / 64] >> (c % 64) & 1 != 0)' 'page.atomic(512 + 8 * i).fetch_or(*k, Release);' \
    'page.atomic(288).fetch_max(n, Relaxed);'
in_order flurry/src/smp.rs 'let seen = self.bells[i].now();' 'self.lock();' 'st.parked |= 1 << i;' 'self.unlock();' \
    'self.bells[i].wait(seen, Some(nap.unwrap_or(u64::MAX).min(tune().linger)));' \
    'self.bells[i].wait(seen, Some(tune().linger.max(50_000)));'
# These lines, all of them and nothing else in between, once: a protocol's whole step. Comments and indentation don't count.
block() {
    local src=$SNOWGLOB/crates/$1 want
    want=$(cat)
    python3 -I - "$src" "$want" <<'PY' || { echo "ordering: $src no longer has this step as it was modelled: update the model"; echo "$want"; exit 1; }
import sys
code = lambda text: [l for l in map(str.strip, text.splitlines()) if l and not l.startswith("//")]
have, want = code(open(sys.argv[1]).read()), code(sys.argv[2])
sys.exit(sum(have[i:i + len(want)] == want for i in range(len(have))) != 1)
PY
}
block flurry/src/smp.rs <<'RS'
fn futex(w: &AtomicU32, op: i32, val: u32, ns: Option<u64>) {
    let t = ns.map(|n| libc::timespec { tv_sec: (n / 1_000_000_000) as i64, tv_nsec: (n % 1_000_000_000) as i64 });
    let p = t.as_ref().map_or(std::ptr::null(), |t| t as *const _);
    unsafe { libc::syscall(libc::SYS_futex, w.as_ptr(), op | 128, val, p) };
}
RS
block flurry/src/smp.rs <<'RS'
impl Bell {
    fn now(&self) -> u32 {
        self.0.load(Acquire)
    }
    fn wait(&self, seen: u32, ns: Option<u64>) {
        futex(&self.0, 0, seen, ns);
    }
    fn ring(&self) {
        self.0.fetch_add(1, Release);
        futex(&self.0, 1, 64, None);
    }
}
RS
# `held` is no step of the model: nothing in the product, and in builds for tests a number that only who has the lock writes.
block flurry/src/smp.rs <<'RS'
fn lock(&self) {
    if self.lock.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
        HELD.with(|h| h.set(h.get() + 1));
        self.st.held(true);
        crate::trace!("L");
        return;
    }
    let t = clock();
    self.lock_slow();
    HELD.with(|h| h.set(h.get() + 1));
    self.st.held(true);
    crate::trace!("L");
    native::add(&self.times.contended, 1);
    native::add(&self.times.wait, clock() - t);
}
RS
block flurry/src/smp.rs <<'RS'
fn lock_slow(&self) {
    for _ in 0..tune().spin {
        if self.lock.load(Relaxed) == 0 && self.lock.compare_exchange(0, 1, Acquire, Relaxed).is_ok() {
            return;
        }
        std::hint::spin_loop();
    }
    while self.lock.swap(2, Acquire) != 0 {
        futex(&self.lock, 0, 2, Some(100_000_000));
        self.check();
    }
}
RS
block flurry/src/smp.rs <<'RS'
fn unlock(&self) {
    crate::trace!("N");
    HELD.with(|h| h.set(h.get() - 1));
    self.st.held(false);
    if self.lock.swap(0, Release) == 2 {
        futex(&self.lock, 1, 1, None);
    }
}
RS
block flurry/src/smp.rs <<'RS'
Next::Park => {
    st.parked |= 1 << i;
    self.host.ring();
}
RS
block flurry/src/smp.rs <<'RS'
    self.bells[i].wait(seen, Some(tune().linger.max(50_000)));
}
if self.bells[i].now() == seen {
    self.lock();
    let st = unsafe { &mut *self.st.get() };
    if st.park {
RS
block flurry/src/smp.rs <<'RS'
pub fn freeze(&self) -> u64 {
    let t = clock();
    self.host_lock();
    let st = unsafe { &mut *self.st.get() };
    st.park = true;
    st.run.iter().flatten().for_each(|r| r.go.kick());
    self.unlock();
    self.bells.iter().for_each(Bell::ring);
    loop {
        let seen = self.host.now();
        self.host_lock();
        let n = unsafe { (*self.st.get()).parked | (*self.st.get()).away | (*self.st.get()).queued };
        self.unlock();
        if n.count_ones() as usize == self.n {
            return clock() - t;
        }
        self.host.wait(seen, None);
    }
}
RS
block flurry/src/smp.rs <<'RS'
pub fn thaw(&self) {
    self.host_lock();
    let st = unsafe { &mut *self.st.get() };
    (st.park, st.parked) = (false, 0);
    let wake = self.plan_wakes(st);
    self.unlock();
    self.bells.iter().for_each(Bell::ring);
    self.do_wakes(wake);
}
RS
block base-sched/src/sched.rs <<'RS'
impl<M: Machine> Drop for SlotGuard<'_, M> {
    fn drop(&mut self) {
        if let Some(mut g) = self.g.take() {
            if std::thread::panicking() {
                *g = None;
            }
        }
        fence(SeqCst);
        if self.of.waiting.load(Relaxed) > 0 {
            drop(lock(&self.of.line));
            self.of.freed.notify_one();
        }
    }
}
RS
block base-sched/src/sched.rs <<'RS'
if self.waiting.load(Relaxed) == 0 {
    if let Some(s) = self.free_slot(affinity) {
        return Some(s);
    }
}
if !block {
    return None;
}
let mut line = lock(&self.line);
self.waiting.fetch_add(1, Relaxed);
self.queued.fetch_add(1, Relaxed);
fence(SeqCst);
let s = loop {
    if let Some(s) = self.free_slot(affinity) {
        break s;
    }
    line = self.freed.wait(line).unwrap_or_else(|e| e.into_inner());
};
self.waiting.fetch_sub(1, Relaxed);
self.queued.fetch_sub(1, Relaxed);
Some(s)
RS
block base-sched/src/sched.rs <<'RS'
pub fn enqueue(&self, c: Arc<M>) {
    let mut q = lock(&self.q);
    q.ready.push(c);
    self.queued.fetch_add(1, Relaxed);
    drop(q);
    self.wake_one();
}
RS
block base-sched/src/sched.rs <<'RS'
pub fn job(&self, j: Job) {
    let mut q = lock(&self.q);
    q.jobs.push_back(j);
    self.queued.fetch_add(1, Relaxed);
    drop(q);
    self.wake_one();
}
RS
block base-sched/src/sched.rs <<'RS'
fn wake_one(&self) {
    if self.spin.compare_exchange(SPIN, CLAIMED, SeqCst, Relaxed).is_ok() {
        return;
    }
    if self.spin.compare_exchange(DOZE, CLAIMED, SeqCst, Relaxed).is_ok() {
        lock(&self.dozer).iter().for_each(std::thread::Thread::unpark);
        return;
    }
    self.cv.notify_one();
}
RS
block base-sched/src/sched.rs <<'RS'
fn spin(&self) {
    let start = self.since_born(Instant::now());
    let credit = self.credit(start);
    let mut dozed = 0;
    loop {
        for _ in 0..64 {
            if self.spin.load(Relaxed) != SPIN {
                break;
            }
            std::hint::spin_loop();
        }
        std::thread::yield_now();
        let now = self.since_born(Instant::now());
        if self.spin.load(Relaxed) != SPIN
            || !self.is_warm(now)
            || now - start - dozed >= credit
            || now >= self.due.load(Relaxed)
            || self.quit.load(Relaxed)
        {
            break;
        }
        let wake = self.next_message().saturating_sub(LEAD).min(self.due.load(Relaxed));
        if wake > now + LEAD {
            *lock(&self.dozer) = Some(std::thread::current());
            if self.spin.compare_exchange(SPIN, DOZE, SeqCst, Relaxed).is_err() {
                break;
            }
            std::thread::park_timeout(Duration::from_nanos(wake - now));
            let back = self.since_born(Instant::now());
            dozed += back - now;
            if self.spin.compare_exchange(DOZE, SPIN, SeqCst, Relaxed).is_err() {
                break;
            }
        }
    }
    let end = self.since_born(Instant::now());
    self.credit.store(credit.saturating_sub(end - start - dozed), Relaxed);
    self.credit_at.store(end, Relaxed);
    self.spin.store(IDLE, SeqCst);
}
RS
block base-sched/src/sched.rs <<'RS'
if self.is_warm(at) && self.credit(at) >= MIN_SPIN && self.spin.compare_exchange(IDLE, SPIN, SeqCst, Relaxed).is_ok() {
    drop(q);
    self.spin();
    q = lock(&self.q);
    continue;
}
let until = q.timers.next().unwrap_or(now + Duration::from_secs(1));
*q.watch.entry(until).or_default() += 1;
q = self.cv.wait_timeout(q, until.saturating_duration_since(now)).unwrap_or_else(|e| e.into_inner()).0;
RS
block flurry/src/watchdog.rs <<'RS'
ASLEEP.store(1, SeqCst);
quiet = 0;
if !look() {
    if plant().0 > 0 {
        std::thread::sleep(std::time::Duration::from_millis(plant().0));
    }
    let t = libc::timespec { tv_sec: 1, tv_nsec: 0 };
    let t = if sweep() { &t as *const _ } else { std::ptr::null() };
    swept = Instant::now();
    let r = unsafe { libc::syscall(libc::SYS_futex, ASLEEP.as_ptr(), 128, 1, t) };
    if r < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ETIMEDOUT) {
        quiet = 200;
    }
}
ASLEEP.store(0, SeqCst);
RS
block flurry/src/watchdog.rs <<'RS'
pub(super) fn kick(r: &Turn, now: u64, early: bool, pause: &dyn Fn(), ring: &mut dyn FnMut(RawFd)) -> bool {
    let end = r.end.load(SeqCst);
    let seen = early.then(|| r.bell.load(Acquire));
    pause();
    if now > end && r.bell.load(Acquire) >= 0 {
        r.act(end, now + 1_000_000, || {
            let bell = seen.unwrap_or_else(|| r.bell.load(Acquire));
            if r.missed.fetch_add(1, Relaxed) < MISSED_MAX {
                ring(bell);
            } else {
                add(&STATS.killed, 1);
                ring(r.end_bell.load(Acquire));
            }
        });
    }
    end != u64::MAX
}
RS
block flurry/src/watchdog.rs <<'RS'
pub(super) fn act(&self, end: u64, next: u64, f: impl FnOnce()) {
    if self.end.compare_exchange(end, ACTING, SeqCst, Relaxed).is_ok() {
        f();
        self.end.store(next, SeqCst);
    }
}
RS
block flurry/src/watchdog.rs <<'RS'
pub(super) fn over(&self) {
    loop {
        let end = self.end.load(Relaxed);
        if end != ACTING && self.end.compare_exchange_weak(end, u64::MAX, AcqRel, Relaxed).is_ok() {
            return;
        }
        if end == ACTING {
            std::thread::yield_now();
        }
    }
}
RS
block flurry/src/native.rs <<'RS'
w.bell.store(l.bell.as_raw_fd(), Relaxed);
w.missed.store(0, Relaxed);
w.end_bell.store(self.stub.end.as_ref().map_or(-1, |f| f.as_raw_fd()), Relaxed);
w.end.store(end, SeqCst);
if ASLEEP.load(SeqCst) == 1 {
    if plant().1 == 0 {
        ASLEEP.store(0, SeqCst);
    }
    unsafe { libc::syscall(libc::SYS_futex, ASLEEP.as_ptr(), 129, 1) };
}
#[cfg(feature = "hostile")]
snowglob_flake::book::enter(self.stub.pid, self.stub.home.get().map_or(0, |h| h.as_ptr() as usize));
let ok = {
    let mut guest = l.guest();
    guest.resume().then(|| guest.wait().is_some())
};
#[cfg(feature = "hostile")]
snowglob_flake::book::leave(self.stub.pid);
w.over();
RS
# For every pull request: whether the models still follow the code, without running them.
[ "${1:-}" != --lines ] || { echo "ordering: the modelled lines are as they were"; exit 0; }
cd "$SNOWGLOB/scripts/ordering"
cargo run -q --release --target-dir "$SNOWGLOB/target/ordering"
