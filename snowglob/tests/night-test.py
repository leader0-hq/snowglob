#!/usr/bin/env python3
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "night.yml"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
CHOWN = 'sudo chown -R "$(id -u):$(id -g)" target'
SCORE = "echo 0 > /proc/self/oom_score_adj"
SETUP = "sh packaging/public-ci/setup.sh"
TO_ROOT = "sudo chown -R 0:0 target/real-data"
HOSTILE_RUN = "-p snowglob-base-server --features hostile --test real"
HOSTILE_COUNT = 'grep -qx "running $n tests" "$RUNNER_TEMP/real-hostile.log"'
MODELS = {"TLC (the model of pages)": "verify/pages/run.py", "TLC (the model of the log)": "verify/wal/run.py"}
NOT_RUN_SHIPPED = "grep '^NOT RUN' \"$RUNNER_TEMP/real.log\" | grep -v"
NOT_RUN_HOSTILE = "if grep '^NOT RUN' \"$RUNNER_TEMP/real-hostile.log\"; then"


def job(text, name):
    m = re.search(rf"(?ms)^  {re.escape(name)}:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", text)
    if not m:
        raise ValueError(f"no job {name}")
    return m.group(1)


def step(text, name):
    m = re.search(rf"(?ms)^      - name: {re.escape(name)}\n(.*?)(?=^      - |^  [a-z][a-z0-9-]*:\n|\Z)", text)
    if not m:
        raise ValueError(f"no step {name}")
    return m.group(1)


def problems(text):
    out = []
    # Without Java or TLC a model's script ends with 77, which must not pass for a search.
    proofs = job(text, "proofs")
    for name, script in MODELS.items():
        try:
            model = step(proofs, name)
        except ValueError:
            model = ""
        if f"python3 -I {script} || rc=$?" not in model or "[ $rc = 77 ] && {" not in model or "exit $rc" not in model:
            out.append(f"proofs: {script} is not run, or passes when TLC is missing")
    ordering = step(job(text, "ordering"), "The ordering models and their controls")
    if "scripts/ordering.sh" not in ordering or "ulimit -c 0" not in ordering:
        out.append("ordering: the night job does not run the models and their controls with core dumps disabled")
    perf = step(job(text, "perf-gate"), "Keep this night's commit for the next")
    if CHOWN not in perf or perf.index(CHOWN) > perf.index("mkdir -p target/last-night-sha"):
        out.append("perf-gate: target is not handed back before the cache directory is written")
    memory = step(job(text, "memory"), "The memory tests")
    if SCORE not in memory or memory.index(SCORE) > memory.index("packaging/memory.py"):
        out.append("memory: the server does not inherit oom_score_adj 0")
    if f"{SCORE} || exit 1" not in memory:
        out.append("memory: a failed score write does not stop the job")
    if not re.search(r"(?m)^\s*sudo env .* sh -c '\n", memory):
        out.append("memory: the score is not set in the shell that starts every server")
    # The server gives up root's capabilities and can't go through the runner's home (mode 750) to the data directory;
    # setup.sh opens it. It also makes the host Linux as the reference, which "walls" in native-full compares with.
    for name, where in (("real-images", "The machine"), ("native-full", "The machine"), ("perf-gate", "The containers")):
        if SETUP not in step(job(text, name), where):
            out.append(f"{name}: the runner is not set up as the reference (packaging/public-ci/setup.sh)")
    # The data directories that a cache brought back are the runner user's; the server, root without capabilities, refuses them.
    tests = step(job(text, "real-images"), "The tests")
    if TO_ROOT not in tests or tests.index(TO_ROOT) > tests.index("cargo test"):
        out.append("real-images: the data directory is not root's before the tests")
    # A test that says NOT RUN counts as passed for cargo: those that need switches run in a build with the feature hostile, and
    # any other NOT RUN fails the job.
    if HOSTILE_RUN not in tests:
        out.append("real-images: the tests that set switches are not run in a build with the feature hostile")
    if HOSTILE_COUNT not in tests:
        out.append("real-images: nothing checks that the build with the feature hostile ran its tests")
    if NOT_RUN_SHIPPED not in tests:
        out.append("real-images: a test that did not run as shipped passes")
    if NOT_RUN_HOSTILE not in tests:
        out.append("real-images: a test that did not run in the build with the feature hostile passes")
    native = step(job(text, "native-full"), "The full set")
    if "tests/native/runner.sh native.log" not in native:
        out.append("native-full: the host's results are not judged by runner.sh")
    if 'grep -q "ALL AS EXPECTED" native.log' in native:
        out.append("native-full: the host-independent summary is still required")
    return out


def ci_problems(text):
    selections = re.findall(r"scripts/check\.sh fast --only ([^\s\\]+)", text)
    needed = {"night", "native-runner", "ordering-lines"}
    if not any(needed <= set(s.split(",")) for s in selections):
        return ["ci: lint does not run night, native-runner and ordering-lines"]
    return []


def remove_last(text, needle):
    head, found, tail = text.rpartition(needle)
    return head + tail if found else text


def remove_setup(text, name):
    start = text.index(job(text, name))
    at = text.index(f"          {SETUP}\n", start)
    return text[:at] + text[at + len(f"          {SETUP}\n"):]


def controls(text):
    return [
        ("the model of pages", text.replace("python3 -I verify/pages/run.py", "true", 1)),
        ("the model of the log", text.replace("python3 -I verify/wal/run.py", "true", 1)),
        ("ordering", text.replace("scripts/ordering.sh", "true", 1)),
        ("perf-gate", remove_last(text, f"          {CHOWN} 2> /dev/null || true\n")),
        ("memory", remove_last(text, f"          {SCORE} || exit 1\n")),
        ("memory fail-closed", text.replace(f"{SCORE} || exit 1", SCORE, 1)),
        ("real-images", remove_setup(text, "real-images")),
        ("native-full setup", remove_setup(text, "native-full")),
        ("perf-gate setup", remove_setup(text, "perf-gate")),
        ("real-images owner", text.replace(f"          {TO_ROOT}\n", "", 1)),
        ("real-images hostile", text.replace(HOSTILE_RUN, "-p snowglob-base-server --test real", 1)),
        ("real-images hostile count", text.replace(HOSTILE_COUNT, "true", 1)),
        ("real-images not run", text.replace(NOT_RUN_SHIPPED, "grep '^NOT RUN' /dev/null | grep -v", 1)),
        ("real-images not run hostile", text.replace(NOT_RUN_HOSTILE, "if false; then", 1)),
        ("native-full", text.replace("tests/native/runner.sh native.log", 'grep -q "ALL AS EXPECTED" native.log')),
    ]


def main(argv):
    text = WORKFLOW.read_text()
    if not argv:
        bad = problems(text) + ci_problems(CI_WORKFLOW.read_text())
        for p in bad:
            print(f"FAIL  {p}")
        print("ALL AS EXPECTED" if not bad else f"{len(bad)} FAILED")
        return bool(bad)
    if argv != ["--plant"]:
        sys.exit("usage: night-test.py [--plant]")
    bad = problems(text) + ci_problems(CI_WORKFLOW.read_text())
    if bad:
        print("NOT RUN: the tree itself has problems")
        return 1
    wrong = 0
    for name, planted in controls(text):
        found = problems(planted)
        print(f"{'ok   ' if found else 'WRONG'} {name}: {found[0] if found else 'not found'}")
        wrong += not found
    for gone in (",night,native-runner", ",ordering-lines"):
        found = ci_problems(CI_WORKFLOW.read_text().replace(gone, "", 1))
        print(f"{'ok   ' if found else 'WRONG'} ci lint without {gone[1:]}: {found[0] if found else 'not found'}")
        wrong += not found
    print("ALL FOUND" if not wrong else f"{wrong} NOT FOUND")
    return bool(wrong)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
