#!/usr/bin/env python3
import contextlib
import importlib.util
import io
import itertools
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
REPO = ROOT.parent
SCRIPT = ROOT / "scripts" / "sanitizers.py"
WORKFLOW = REPO / ".github" / "workflows" / "night.yml"
CHECK = ROOT / "scripts" / "check.sh"


def load():
    spec = importlib.util.spec_from_file_location("sanitizers", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def static_problems(workflow, check):
    out = []
    match = re.search(r"(?ms)^  sanitizers:\n(.*?)(?=^  [a-z][a-z0-9-]*:\n|\Z)", workflow)
    if not match:
        out.append("night.yml: no sanitizers job")
    else:
        job = match.group(1)
        for needle, why in [
            ("scripts/sanitizers.py --toolchain", "the pinned nightly does not come from the runner"),
            ("--component rust-src", "the nightly has no Rust source for -Zbuild-std"),
            ("timeout -k 20 230m scripts/sanitizers.py", "the runner is not run with its timeout"),
            ("[ $rc = 77 ]", "a missing toolchain does not fail the night job"),
        ]:
            if needle not in job:
                out.append(f"night.yml: {why}")
    for needle, why in [
        ("sanitizers() { python3 -I scripts/sanitizers.py; }", "check.sh has no sanitizers function"),
        ('step sanitizers "$cores" miri,perf sanitizers', "check.sh full has no sanitizers step that runs after the others"),
        ("tests/sanitizers-test.py", "the sanitizers runner tests are not run"),
    ]:
        if needle not in check:
            out.append(f"check.sh: {why}")
    return out


def unit_problems(module):
    out = []

    def check(ok, why):
        if not ok:
            out.append(why)

    names = module.parse_tests("one::test: test\ntwo::test: test\n2 tests, 0 benchmarks\n")
    check(names == ["one::test", "two::test"], f"parse_tests returned {names!r}")
    check(module.parse_tests("not a test\n") == [], "parse_tests accepted output that is not a test list")
    good = "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 8 filtered out; finished in 1s"
    check(module.passed(good), "passed rejected one passing test")
    check(not module.passed(good + "\n" + good), "passed accepted duplicate harness results")
    failed = "test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out"
    check(not module.passed(good + "\n" + failed), "passed accepted a mixed nested harness result")
    check(not module.passed(good.replace("1 passed", "0 passed")), "passed accepted zero tests")
    check(not module.passed(good.replace("0 ignored", "1 ignored")), "passed accepted an ignored test")
    check(not module.passed(good + "\nNOT RUN: crate: test: reason"), "passed accepted NOT RUN")
    for report in [
        "ERROR: AddressSanitizer: heap-use-after-free",
        "WARNING: ThreadSanitizer: data race",
        "==42==ThreadSanitizer: starting new threads after multi-threaded fork is not supported",
        "runtime error: signed integer overflow",
    ]:
        check(module.reported(report), f"reported missed {report!r}")
    check(not module.reported("test result: ok"), "reported rejected a normal test result")

    def with_discovery(call, discovery, result):
        with mock.patch.object(module, "execute", side_effect=itertools.chain([discovery], itertools.repeat(result))), contextlib.redirect_stdout(io.StringIO()):
            return call()

    address_discovery = (0, False, "one::test: test\nERROR: AddressSanitizer: heap-use-after-free\n")
    address_result = with_discovery(lambda: module.rust_suite("address", "fs"), address_discovery, (0, False, good))
    check(address_result[0] != 0, "an ASan report during test discovery was accepted")
    undefined_discovery = (0, False, "stub::tests::one: test\nruntime error: signed integer overflow\n")
    undefined_result = with_discovery(module.undefined_suite, undefined_discovery, (0, False, good))
    check(undefined_result[0] != 0, "a UBSan report during test discovery was accepted")
    control_name, _, control_report = module.CONTROLS["address"]
    control_discovery = (0, False, f"{control_name}: test\n{control_report}\nsanitizer.rs\n")
    control_result = with_discovery(lambda: module.control("address"), control_discovery, (1, False, f"{control_report}\nsanitizer.rs\n"))
    check(control_result != 0, "an ASan report during control discovery was accepted")

    (crate, name), reason = next(iter(module.CONDITIONAL_SKIPS.items()))
    notice = f"NOT RUN: crates/{crate}/src/lib.rs: {name}: host does not support it"
    check(module.conditional_skip(crate, name, notice), "a declared host skip was not accepted")
    check(module.conditional_skip(crate, name, notice) != reason, "the test's own NOT RUN reason was not preserved")
    check(module.conditional_skip(crate, name + "_other", notice) is None, "a host skip was accepted for another test")
    check(module.conditional_skip(crate, name, good) is None, "a host skip was accepted without NOT RUN")
    check(set(module.ASAN_CRATES) == {"flake", "fs", "storage", "base-sched", "base-server"}, "wrong ASan crate set")
    check(set(module.TSAN_CRATES) == {"base-sched", "base-server"}, "wrong TSan crate set")
    control_source = ROOT / "crates/base-server/tests/sanitizer.rs"
    check(control_source.is_file(), "the planted faults are not in the integration-test target")
    check(control_source.read_text().startswith('#![cfg(feature = "hostile")]'), "the control target is not gated by hostile")
    check(not (ROOT / "crates/base-server/src/sanitizer.rs").exists(), "the planted faults are in shipped src")

    # Ignored tests: only the harness's own word that a test is a control of check.sh's step leaves it out; any other fails.
    reason = "a control, in builds with the feature hostile: check.sh, step controls"
    none_ran = "test result: ok. 0 passed; 0 failed; 1 ignored; 0 measured; 8 filtered out; finished in 0s"

    def suite(why):
        def execute(command, env, log, timeout):
            if "--list" in command:
                return 0, False, "t::control: test\n" + ("" if "--ignored" in command else "t::plain: test\n")
            if "t::control" in command:
                return 0, False, f"test t::control ... ignored{why}\n{none_ran}"
            return 0, False, good

        with mock.patch.object(module, "execute", execute), contextlib.redirect_stdout(io.StringIO()):
            return module.rust_suite("address", "fs")

    found = suite(", " + reason)
    check(found[:2] == (0, 1) and [entry[1] for entry in found[2]] == ["t::control"], f"a control the harness names is not left out: {found!r}")
    for why in ["", ", needs SNOWGLOB_REAL_DATA=DIR", ", " + reason + " and more", ", not " + reason]:
        check(suite(why)[0] == 1, f"a test ignored for another reason was accepted: {why!r}")
    for name in ["keep::tests::a_checkpoint_too_large_for_a_file_leaves_the_state_before"]:
        check(name not in module.SKIPS[("thread", "base-server")], f"TSan leaves out {name}, which it can run")
    for crate, name in [
        ("base-server", "keep::tests::a_copy_whose_first_state_is_over_the_record_limit_is_not_made"),
        ("storage", "valid::tests::one_thing_from_earlier_is_refused_or_does_no_harm"),
    ]:
        check(name not in module.SKIPS[("address", crate)], f"ASan leaves out {name}, which it can run")
    with mock.patch.object(module.shutil, "which", return_value=None):
        check(bool(module.toolchain_missing({"address"})), "a missing toolchain was not reported")
    with mock.patch.dict(module.os.environ, {"CC": "false", "CFLAGS": "bad", "SNOWGLOB_STUB_CFLAGS": "bad", "RUSTFLAGS": "bad"}):
        for sanitizer in ["address", "thread", "undefined"]:
            env = module.environment(sanitizer)
            check("CC" not in env and "CFLAGS" not in env, f"{sanitizer} inherited C flags")
            check(env.get("SNOWGLOB_STUB_CFLAGS") != "bad", f"{sanitizer} inherited flags for the stub")
        check("-fsanitize=undefined" in module.environment("undefined").get("SNOWGLOB_STUB_CFLAGS", ""), "the stub is built without UBSan")
        check(module.environment("undefined")["RUSTFLAGS"] == "", "UBSan inherited Rust flags")
    release_tests = (ROOT / "scripts/release-tests.txt").read_text()
    for name, _, _ in module.CONTROLS.values():
        check(name.startswith("tests::"), f"wrong integration-test path: {name}")
        check(f"- sanitizer tests/sanitizer.rs {name} #" in release_tests, f"the release list does not leave out {name}")
    for (sanitizer, crate), skips in module.SKIPS.items():
        check(sanitizer in {"address", "thread"}, f"unknown sanitizer in skip list: {sanitizer}")
        check(bool(skips), f"empty skip list for {sanitizer}/{crate}")
        for name, reason in skips.items():
            check(bool(name and reason.strip()), f"skip without a name or reason for {sanitizer}/{crate}")
    return out


def stub_problems():
    """The stub that ships is the same whatever CC and CFLAGS a distribution sets; only the runner's own variable adds flags."""
    out = []
    with tempfile.TemporaryDirectory() as tmp:

        def built(name, **extra):
            env = {k: v for k, v in os.environ.items() if k not in {"CC", "CFLAGS", "SNOWGLOB_STUB_CFLAGS"}}
            path = Path(tmp) / name
            run = subprocess.run([ROOT / "crates/dome/stub/build.sh", path], env={**env, **extra}, capture_output=True, text=True)
            return path.read_bytes() if run.returncode == 0 and path.exists() else None

        plain = built("plain")
        if plain is None:
            return ["the stub does not build"]
        if built("flags", CFLAGS="-O0 -fstack-protector-all -fcf-protection=full") != plain:
            out.append("CFLAGS of the environment change the stub that ships")
        if built("compiler", CC="false") != plain:
            out.append("CC of the environment changes the compiler of the stub that ships")
        if built("private", SNOWGLOB_STUB_CFLAGS="-fsanitize=undefined -fsanitize-undefined-trap-on-error") in (None, plain):
            out.append("SNOWGLOB_STUB_CFLAGS does not reach the stub")
    watched = set(re.findall(r"rerun-if-env-changed=(\w+)", (ROOT / "crates/dome/build.rs").read_text()))
    if watched != {"SNOWGLOB_STUB_CFLAGS"}:
        out.append(f"dome's build script watches {sorted(watched)}, not the one variable that changes the stub")
    return out


def planted_problems(module, workflow, check):
    job = re.search(r"(?ms)^  sanitizers:\n.*?(?=^  [a-z][a-z0-9-]*:\n|\Z)", workflow).group(0)
    no_toolchain_check = job.replace("[ $rc = 77 ]", "[ $rc = 0 ]", 1)

    def regex_plant(name, replacement, expected):
        original = getattr(module, name)
        setattr(module, name, replacement)
        try:
            return any(expected in problem for problem in unit_problems(module))
        finally:
            setattr(module, name, original)

    return [
        ("workflow job removed", static_problems(workflow.replace(job, "", 1), check)),
        ("rust-src removed", static_problems(workflow.replace("--component rust-src", "--component rustfmt", 1), check)),
        ("runner removed", static_problems(workflow.replace("timeout -k 20 230m scripts/sanitizers.py", "true", 1), check)),
        ("missing toolchain accepted", static_problems(workflow.replace(job, no_toolchain_check, 1), check)),
        ("check step removed", static_problems(workflow, check.replace('    step sanitizers "$cores" miri,perf sanitizers\n', "", 1))),
        ("zero tests accepted", regex_plant("RESULT", re.compile(r"(?m)^test result: ok\. (?:0|1) passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;"), "passed accepted zero tests")),
        ("any ignored test left out", regex_plant("HOSTILE_CONTROL", re.compile(r"(?m)^test (\S+) \.\.\. ignored.*$"), "ignored for another reason")),
        ("ASan report missed", regex_plant("REPORTS", re.compile(r"WARNING: ThreadSanitizer|runtime error:"), "AddressSanitizer")),
        ("TSan report missed", regex_plant("REPORTS", re.compile(r"ERROR: (?:Address|Leak)Sanitizer|runtime error:"), "ThreadSanitizer")),
    ]


def main(argv):
    if argv not in ([], ["--plant"]):
        sys.exit("usage: sanitizers-test.py [--plant]")
    if not SCRIPT.exists():
        print(f"FAIL  {SCRIPT} does not exist")
        return 1
    module = load()
    workflow = WORKFLOW.read_text()
    check = CHECK.read_text()
    bad = static_problems(workflow, check) + unit_problems(module) + stub_problems()
    for problem in bad:
        print(f"FAIL  {problem}")
    if argv == ["--plant"]:
        if bad:
            print("NOT RUN: the tree itself has problems")
            return 1
        wrong = 0
        for name, found in planted_problems(module, workflow, check):
            print(f"{'ok   ' if found else 'WRONG'} {name}")
            wrong += not found
        print("ALL FOUND" if not wrong else f"{wrong} NOT FOUND")
        return bool(wrong)
    print("ALL AS EXPECTED" if not bad else f"{len(bad)} FAILED")
    return bool(bad)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
