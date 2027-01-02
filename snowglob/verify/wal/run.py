#!/usr/bin/env python3
"""The model of the log's writes, checkpoints and recovery (README.md), searched by TLC.

  run.py               no fault, in each of SEARCHES: nothing may be violated. Then what must be reached, and each planted
                       fault, which its own invariant must find
  run.py --quick       the same with the first search only
  run.py --one K=V ..  one search with these sizes, and its trace, e.g. --one Faults='{"flushagain"}' INV=NoLostAck
  run.py --long S      no fault, in the larger sizes, at most S seconds each

A search whose model, sizes and TLC are those of an earlier run isn't run again (../proven.py),
except with --one; --no-cache runs it.
Needs Java and TLC as ../tools.sh installs it; without them: exit status 77.
"""
import functools
import inspect
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import proven

TOOLS = Path(os.environ.get("SNOWGLOB_VERIFY_TOOLS") or Path.home() / ".cache/snowglob-verify")
HOLD = "NoLostAck Shown NoInvented NoFalseRefusal WitnessHonest Witnessed OneNumber Monotonic"
ALL = '{"segment", "block", "end", "id"}'
SIZES = dict(Session="{1}", MaxPos="6", SegSize="2", MaxCrash="1", MaxFail="1", Damages=ALL, Faults="{}")
# What is searched without a fault: each is the small size but for what it names.
SEARCHES = [
    ("one of everything", {}),
    ("batches in one file, damage", dict(SegSize="6", MaxPos="7", MaxFail="0")),
    ("two sessions", dict(Session="{1, 2}", Damages="{}")),
    ("repeated crashes", dict(MaxPos="7", MaxCrash="2", MaxFail="0", Damages="{}")),
    ("repeated failures", dict(MaxFail="3", Damages="{}")),
    ("a segment lost between crashes", dict(MaxCrash="2", Damages='{"segment"}')),
]
LONG = [
    ("any damage between crashes", dict(MaxCrash="2")),
    ("repeated crashes, one place more", dict(MaxPos="8", MaxCrash="2", MaxFail="0", Damages="{}")),
]
# What the search must come to, or "nothing violated" says nothing: the invariant says it never does, and must be violated.
REACHED = [
    ("NeverRefused", "a start refuses", {}),
    ("NeverCut", "the log is cut, with something acknowledged", {}),
    ("NeverKilledSettle", "a start that was cut short is made again", dict(MaxCrash="2")),
    ("NeverStarted3", "a third start runs", dict(MaxPos="8", MaxCrash="2", MaxFail="0", Damages="{}")),
    ("NeverRenewed", "a failed segment is replaced under its own name", dict(MaxPos="8", MaxCrash="0", MaxFail="3", Damages="{}")),
    ("NeverExcused", "damage takes what nothing else tells of (D2.1)", {}),
]
# Names in Faults, what goes wrong, sizes, the one invariant that must notice; no other is asked.
FAULTS = [
    ("ackbeforeflush", "a record is acknowledged before its flush (`flusher`)", {}, "NoLostAck"),
    ("flushagain", "after a failed flush the same file is flushed again, not a new one written (`insist`)", {}, "NoLostAck"),
    ("retireearly", "the log is cut before every session's checkpoint covers it (`cut_at`)", {}, "NoLostAck"),
    ("failedckpt", "a failed checkpoint counts as good, and the log is cut by it (`write_checkpoint`)", {}, "NoLostAck"),
    ("ckptahead", "a checkpoint gets its name before the log is durable that far (`store_in_order`)", {}, "NoFalseRefusal"),
    ("resumeearly", "a start goes on without writing back what it read (`settle`)", {}, "NoLostAck"),
    ("settleflush", "a start only flushes what it read (`settle`)", {}, "NoLostAck"),
    ("segmentreturns", "the last segment goes on though the new one may come back (`no_segment`)", {}, "NoLostAck"),
    ("cutunsure", "a segment is deleted though the one before it may come back (`retire`)", dict(MaxFail="2", Damages="{}"), "NoFalseRefusal"),
    ("beginunsaid", "the log is cut, and wal-end doesn't say that it begins later (`retire`)", {}, "NoFalseRefusal"),
    ("witnesslie", "wal-end says more than was durable (`note`)", {}, "WitnessHonest"),
    ("newsegnowitness", "records in a new segment are acknowledged without a witness (`witness`)", {}, "Witnessed"),
    ("nowitness", "a start ignores wal-end (`read_end`)", {}, "Shown"),
    ("nomark", "a start ignores the marks behind the damage (`find_mark`)", dict(SegSize="6", MaxFail="0"), "Shown"),
    ("norefuse", "a start goes on though acknowledged records are missing (`whole`)", {}, "Shown"),
    ("shortread norefuse", "a start stops too early, and goes on", {}, "Shown"),
    ("shortread norefuse nowitness", "the same, and it ignores wal-end", {}, "Shown"),
    ("newnumber", "a log without its number gets a new one, as before #263 (`read_inner`)", {}, "OneNumber"),
]


def config(sizes, inv):
    return "SPECIFICATION Spec\nCONSTANTS\n" + "".join(f"  {k} = {v}\n" for k, v in (SIZES | sizes).items()) \
        + f"CHECK_DEADLOCK FALSE\nINVARIANTS {inv}\n"


@functools.cache
def prover():
    java = subprocess.run(["java", "-version"], capture_output=True, text=True, check=True).stderr
    return proven.tool(TOOLS / "tlc") + java


def search(sizes, inv, limit, right):
    """What tlc() found, from an earlier run if there was one of the same search. `right` says whether it is as expected: only that is kept."""
    k = proven.key({"Wal.tla": (HERE / "Wal.tla").read_bytes(), "Wal.cfg": config(sizes, inv)}, prover=prover(), how=inspect.getsource(tlc))
    if (old := proven.get(k)) and right(old[0]):
        return old[0], old[1] + " (as before)"
    said = tlc(sizes, inv, limit)
    if right(said[0]):
        proven.put(k, said)
    return said


def tlc(sizes, inv, limit, show=False):
    """What was found: the name of a violated invariant, "" for none, None if it did not end; then states, depth, seconds."""
    with tempfile.TemporaryDirectory(prefix="wal.") as d:
        (Path(d) / "Wal.cfg").write_text(config(sizes, inv))
        shutil.copy(HERE / "Wal.tla", d)
        cmd = ["java", f"-Xmx{os.environ.get('SNOWGLOB_TLC_HEAP', '4g')}", "-XX:+UseParallelGC", "-cp", f"{TOOLS}/tlc/classes:{TOOLS}/tlc/lib/*", "tlc2.TLC",
               "-nowarning", "-noGenerateSpecTE", "-difftrace", "-metadir", d + "/meta", "-workers", os.environ.get("J", "auto"), "-config", "Wal.cfg", "Wal.tla"]
        t = time.time()
        p = subprocess.Popen(cmd, cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        try:
            out, late = p.communicate(timeout=limit)[0], False
        except subprocess.TimeoutExpired:
            p.kill()
            out, late = p.communicate()[0], True
        t = time.time() - t
    if show:
        print(out)
    bad = re.search(r"Invariant (\w+) is violated", out)
    n = re.findall(r"([\d,]+) distinct states found", out)
    depth = re.findall(r"(?:Progress\(|state graph search is )(\d+)", out)
    facts = f"{n[-1] if n else 0} states, {depth[-1] if depth else 0} steps deep, {t:.0f} s"
    if bad:
        return bad[1], facts
    if "No error has been found" in out:
        return "", facts
    if late:
        return None, facts
    sys.exit("TLC failed:\n" + out[max(out.find("Error:"), 0):][:1200])


def say(ok, text):
    print(f"{'ok   ' if ok else 'WRONG'} {text}", flush=True)
    return not ok


def main():
    if not shutil.which("java") or not (TOOLS / "tlc/classes/tlc2/TLC.class").exists():
        print("skipped: Java or TLC is missing, see verify/tools.sh")
        return 77
    proven.ANEW |= "--no-cache" in sys.argv
    a = [x for x in sys.argv[1:] if x != "--no-cache"]
    if a[:1] == ["--one"]:
        found, facts = tlc(dict(x.split("=", 1) for x in a[1:] if not x.startswith("INV=")), next((x[4:] for x in a if x.startswith("INV=")), HOLD), None, True)
        print(found or "nothing found", facts)
        return bool(found)
    bad = 0

    def whole(name, s, limit):
        found, facts = search(s, HOLD, limit, lambda found: found == "")
        return say(found == "" or found is None and a[:1] == ["--long"], f"no fault, {name}: {found or ('nothing violated' if found == '' else 'nothing violated so far, NOT COMPLETE')}: {facts}")

    def one(name, inv, s, text, missed):
        found, facts = search(s, inv, 900, lambda found: found == inv)
        return say(found == inv, f"{name}, {text}: {(inv if name == 'planted' else 'yes') if found == inv else missed}: {facts}")

    if a[:1] == ["--long"]:
        return sum(whole(name, s, int(a[1])) for name, s in LONG) > 0
    for name, s in SEARCHES[:1] if a == ["--quick"] else SEARCHES:
        bad += whole(name, s, 3600)
    for inv, what, s in REACHED:
        bad += one("reached", inv, s, what, "NEVER")
    for names, what, s, inv in FAULTS:
        planted = "{" + ", ".join(f'"{n}"' for n in names.split()) + "}"
        bad += one("planted", inv, s | {"Faults": planted}, what, "NOT NOTICED")
    return bad > 0


if __name__ == "__main__":
    sys.exit(main())
