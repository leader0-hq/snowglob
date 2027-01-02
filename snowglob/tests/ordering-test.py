#!/usr/bin/env python3
"""Whether `scripts/ordering.sh --lines` notices when code that the Loom models follow changes: it passes on a copy of the sources as
they are, and refuses each change planted here, for the file that it was planted in."""
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SMP, SCHED, DOG, NATIVE = (f"crates/{f}.rs" for f in ("flurry/src/smp", "base-sched/src/sched", "flurry/src/watchdog", "flurry/src/native"))
CAS = "self.lock.compare_exchange(0, 1, Acquire, Relaxed)"
# What changes, where, the text, what takes its place, and which occurrence of it.
PLANTS = [
    ("the lock's first try is relaxed", SMP, CAS, CAS.replace("Acquire", "Relaxed"), 1),
    ("the lock's try while spinning is relaxed", SMP, CAS, CAS.replace("Acquire", "Relaxed"), 2),
    ("the lock's try before sleeping is relaxed", SMP, "self.lock.swap(2, Acquire)", "self.lock.swap(2, Relaxed)", 1),
    ("a sleeper leaves no mark in the lock", SMP, "self.lock.swap(2, Acquire)", "self.lock.swap(1, Acquire)", 1),
    ("unlock is relaxed", SMP, "self.lock.swap(0, Release)", "self.lock.swap(0, Relaxed)", 1),
    ("unlock wakes without a mark only", SMP, "self.lock.swap(0, Release) == 2", "self.lock.swap(0, Release) == 1", 1),
    ("a bell rings relaxed", SMP, "self.0.fetch_add(1, Release)", "self.0.fetch_add(1, Relaxed)", 1),
    ("a parked CPU does not ring", SMP, "self.host.ring();\n                }", "}", 1),
    ("a CPU looks at its bell after the machine", SMP, "            let seen = self.bells[i].now();\n", "", 1),
    ("freeze rings nobody", SMP, "self.bells.iter().for_each(Bell::ring);\n        loop", "loop", 1),
    ("freeze looks at its bell last", SMP, "self.host.wait(seen, None);", "self.host.wait(self.host.now(), None);", 1),
    ("freeze waits for one CPU", SMP, "if n.count_ones() as usize == self.n {", "if n != 0 {", 1),
    ("thaw rings nobody", SMP, "self.bells.iter().for_each(Bell::ring);\n        self.do_wakes(wake);", "self.do_wakes(wake);", 1),
    ("no fence after returning a slot", SCHED, "fence(SeqCst);", "", 1),
    ("no fence after joining the line", SCHED, "fence(SeqCst);", "", 2),
    ("a slot's giver passes the line by", SCHED, "drop(lock(&self.of.line));", "", 1),
    ("a slot's waiter lets go of the line", SCHED, "line = self.freed.wait(line)", "drop(line); line = self.freed.wait(lock(&self.line))", 1),
    ("an idle worker is claimed by a look", SCHED, "self.spin.compare_exchange(SPIN, CLAIMED, SeqCst, Relaxed).is_ok()", "self.spin.load(SeqCst) == SPIN", 1),
    ("a dozing worker is not woken", SCHED, "lock(&self.dozer).iter().for_each(std::thread::Thread::unpark);", "", 1),
    ("a worker dozes unnamed", SCHED, "*lock(&self.dozer) = Some(std::thread::current());", "", 1),
    ("no look at the queue after a spin", SCHED, "self.spin();\n                q = lock(&self.q);\n                continue;", "self.spin();\n                q = lock(&self.q);", 1),
    ("act's claim is relaxed", DOG, "compare_exchange(end, ACTING, SeqCst, Relaxed)", "compare_exchange(end, ACTING, Relaxed, Relaxed)", 1),
    ("act's closing store is relaxed", DOG, "self.end.store(next, SeqCst);", "self.end.store(next, Relaxed);", 1),
    ("over is relaxed", DOG, "u64::MAX, AcqRel, Relaxed)", "u64::MAX, Relaxed, Relaxed)", 1),
    ("over does not wait for act", DOG, "if end != ACTING && ", "if ", 1),
    ("kick always reads the bell early", DOG, "early.then(|| r.bell.load(Acquire))", "Some(r.bell.load(Acquire))", 1),
    ("the watchdog asks for an early bell", DOG, "kick(&r, now, false,", "kick(&r, now, true,", 1),
    ("the watchdog's word is relaxed", DOG, "ASLEEP.store(1, SeqCst);", "ASLEEP.store(1, Relaxed);", 1),
    ("the watchdog sleeps without a look", DOG, "ASLEEP.store(1, SeqCst);\n                quiet = 0;\n                if !look() {", "ASLEEP.store(1, SeqCst);\n                quiet = 0;\n                {", 1),
    ("the lane's end is relaxed", NATIVE, "w.end.store(end, SeqCst);", "w.end.store(end, Relaxed);", 1),
    ("the lane leaves ASLEEP", NATIVE, "ASLEEP.store(0, SeqCst);", "", 1),
    ("the lane's turn is never over", NATIVE, "w.over();", "", 1),
]


def planted(text, old, new, nth):
    parts = text.split(old)
    if len(parts) <= nth:
        return None
    return old.join(parts[:nth]) + new + old.join(parts[nth:])


def main():
    script = (ROOT / "scripts/ordering.sh").read_text()
    wrong = 0
    with tempfile.TemporaryDirectory() as d:
        tree = Path(d)
        for f in ["scripts/ordering.sh", "scripts/lib.sh"] + sorted({f"crates/{f}" for f in re.findall(r"^(?:has|in_order|block) (\S+)", script, re.M)}):
            (tree / f).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(ROOT / f, tree / f)

        def lines():
            r = subprocess.run(["bash", str(tree / "scripts/ordering.sh"), "--lines"], capture_output=True, text=True)
            return r.returncode, r.stdout + r.stderr

        rc, log = lines()
        if rc:
            sys.exit(f"FAIL  the tree as it is: {log}")
        for what, file, old, new, nth in PLANTS:
            text = (tree / file).read_text()
            changed = planted(text, old, new, nth)
            if changed is None:
                print(f"WRONG {what}: nothing to change in {file}: update this test")
                wrong += 1
                continue
            (tree / file).write_text(changed)
            rc, log = lines()
            (tree / file).write_text(text)
            ok = rc != 0 and f"{file} no longer has" in log
            print(f"{'ok   ' if ok else 'WRONG'} {what}: {'refused' if ok else 'not noticed'}")
            wrong += not ok
    print("ALL FOUND" if not wrong else f"{wrong} NOT FOUND")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main())
