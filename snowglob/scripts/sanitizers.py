#!/usr/bin/env python3
"""Run the unit tests under ASan and TSan, and dome's C stub under UBSan.

usage: sanitizers.py [--toolchain | --list | --only address,thread,undefined]

Every test runs by its exact name in a fresh process. A zero-test result, an ignored test, an unexpected NOT RUN line, a timeout,
or a sanitizer report fails the run. SKIPS names every exception and why; a stale name fails too. Besides those, only the tests that
the harness itself lists as ignored controls of check.sh's step `controls` are left out. The two controls must fail with the planted
report. Exit 77 means the pinned nightly, its rust-src component, or the C compiler is not installed.
"""
import argparse
import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOLCHAIN = "nightly-2027-01-02"
TARGET_TRIPLE = "x86_64-unknown-linux-gnu"
ASAN_CRATES = ("flake", "fs", "storage", "base-sched", "base-server")
TSAN_CRATES = ("base-sched", "base-server")
TEST_TIMEOUT = 600
BUILD_TIMEOUT = 1200
TARGET = Path(os.environ.get("SNOWGLOB_SANITIZER_TARGET_DIR", ROOT / "target" / "sanitizers"))
LOGS = TARGET / "logs"
REPORTS = re.compile(
    r"ERROR: (?:Address|Leak)Sanitizer|SUMMARY: (?:Address|Leak)Sanitizer|"
    r"ThreadSanitizer:|runtime error:|UndefinedBehaviorSanitizer"
)
RESULT = re.compile(
    r"(?m)^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out;"
)
HARNESS_RESULT = re.compile(r"(?m)^test result:")
# A control of the step `controls`, in the harness's own words. A test that is ignored for any other reason is not left out: it fails.
HOSTILE_CONTROL = re.compile(r"(?m)^test (\S+) \.\.\. ignored, a control, in builds with the feature hostile: check\.sh, step controls$")
CONTROL_REASON = "a hostile control owned by check.sh's controls step, not a shipped-build unit test"
SKIPS = {
    ("address", "storage"): {
        "image::tests::pages_are_copied_as_they_are_written": "it measures process memory, and ASan's shadow changes that measurement",
    },
    ("address", "base-server"): {
        "util::tests::freed_memory_goes_back_to_the_host": "it measures immediate return of freed memory, which ASan's allocator quarantine deliberately retains",
    },
    ("thread", "base-server"): {
        "front::tests::the_front_and_the_starter_may_do_only_their_work": "it forks after TSan has started runtime threads, and the child refuses to wait for locks held by threads that did not fork",
        "keep::tests::a_copy_whose_first_state_is_over_the_record_limit_is_not_made": "several near-256 MiB states and TSan's shadow exceed the sanitizer job's memory budget",
        "keep::tests::a_state_over_the_record_limit_is_refused_without_a_state_before": "near-256 MiB states and TSan's shadow exceed the sanitizer job's memory budget",
        "outbound::tests::it_writes_only_where_brokers_keep_their_things": "it starts threads after a multi-threaded fork, which TSan refuses",
        "serve::tests::the_server_may_not_write_where_its_socket_is": "its server child starts threads after a multi-threaded fork, which TSan refuses",
        "util::tests::freed_memory_goes_back_to_the_host": "it measures immediate return of freed memory, which TSan's allocator quarantine deliberately retains",
    },
}
CONDITIONAL_SKIPS = {
    ("storage", "wal::tests::a_file_that_cannot_be_deleted_costs_no_records"): "the host filesystem may not support the chattr flags this test needs",
}
CONTROLS = {
    "address": (
        "tests::address_sanitizer_finds_a_use_after_free",
        "PK_SANITIZER_UAF",
        "ERROR: AddressSanitizer: heap-use-after-free",
    ),
    "thread": (
        "tests::thread_sanitizer_finds_a_data_race",
        "PK_SANITIZER_RACE",
        "WARNING: ThreadSanitizer: data race",
    ),
}


def parse_tests(output):
    return [line[:-6] for line in output.splitlines() if line.endswith(": test") and line[:-6]]


def completed(output):
    return len(HARNESS_RESULT.findall(output)) == 1 and bool(RESULT.search(output)) and not reported(output)


def passed(output):
    return completed(output) and "NOT RUN" not in output


def reported(output):
    return bool(REPORTS.search(output))


def discovery_failed(result):
    code, timed_out, output = result
    return code != 0 or timed_out or reported(output)


def conditional_skip(crate, name, output):
    reason = CONDITIONAL_SKIPS.get((crate, name))
    if reason is None:
        return None
    for line in output.splitlines():
        if line.startswith("NOT RUN: ") and f": {name}:" in line:
            return f"{reason}; the test reported: {line}"
    return None


def execute(command, env, log, timeout):
    LOGS.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    process = subprocess.Popen(
        command,
        cwd=ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    )
    timed_out = False
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        output, _ = process.communicate()
    text = output.decode("utf-8", errors="replace")
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("$ " + " ".join(command) + f"\n\nexit {process.returncode}; {time.monotonic() - started:.1f} s\n{text}")
    return process.returncode, timed_out, text


def environment(sanitizer):
    env = os.environ.copy()
    env.update(CARGO_INCREMENTAL="0", CARGO_TERM_COLOR="never", RUST_BACKTRACE="1")
    for name in ("CC", "CFLAGS", "SNOWGLOB_STUB_CFLAGS"):
        env.pop(name, None)
    if sanitizer == "address":
        env.update(RUSTFLAGS="-Zsanitizer=address", ASAN_OPTIONS="detect_leaks=0:halt_on_error=1")
    elif sanitizer == "thread":
        env.update(RUSTFLAGS="-Zsanitizer=thread", TSAN_OPTIONS="halt_on_error=1")
    else:
        env.update(
            RUSTFLAGS="",
            SNOWGLOB_STUB_CFLAGS="-fsanitize=undefined -fsanitize-undefined-trap-on-error -fno-sanitize-recover=undefined",
            UBSAN_OPTIONS="halt_on_error=1:print_stacktrace=1",
        )
    return env


def cargo(sanitizer, crate, target, hostile=False, test_target=None):
    command = ["cargo", f"+{TOOLCHAIN}", "test", "--locked", "--jobs", os.environ.get("J", str(os.cpu_count() or 1))]
    if sanitizer in {"address", "thread"}:
        command += ["-Zbuild-std"]
    command += ["--target", TARGET_TRIPLE, "--target-dir", str(target), "-p", f"snowglob-{crate}"]
    if hostile:
        command += ["--features", "hostile"]
    command += ["--test", test_target] if test_target else ["--lib"]
    return command


def show_failure(label, result):
    code, timed_out, output = result
    print(f"FAILED {label}: " + ("timeout" if timed_out else f"exit {code}"), flush=True)
    print(output[-12000:], flush=True)


def hostile_controls(sanitizer, crate, base, env):
    """The names of the controls that this build ignores, or None where the harness didn't answer."""
    log = LOGS / f"{sanitizer}-{crate}-ignored.log"
    listed = execute(base + ["--", "--list", "--ignored"], env, log, BUILD_TIMEOUT)
    if discovery_failed(listed):
        show_failure(f"{sanitizer}/{crate} discovery of ignored tests", listed)
        return None
    names = parse_tests(listed[2])
    if not names:
        return set()
    # The list has no reasons. Asked to run them without --ignored, the harness runs none and says why.
    reasons = execute(base + ["--", "--exact", "--test-threads=1", *names], env, log, TEST_TIMEOUT)
    if discovery_failed(reasons):
        show_failure(f"{sanitizer}/{crate} reasons of ignored tests", reasons)
        return None
    return set(HOSTILE_CONTROL.findall(reasons[2])) & set(names)


def rust_suite(sanitizer, crate):
    target = TARGET / sanitizer
    env = environment(sanitizer)
    base = cargo(sanitizer, crate, target)
    discovered = execute(base + ["--", "--list"], env, LOGS / f"{sanitizer}-{crate}-list.log", BUILD_TIMEOUT)
    if discovery_failed(discovered):
        show_failure(f"{sanitizer}/{crate} test discovery", discovered)
        return 1, 0, []
    tests = parse_tests(discovered[2])
    if not tests:
        show_failure(f"{sanitizer}/{crate} test discovery", discovered)
        print("FAILED: no unit tests were discovered", flush=True)
        return 1, 0, []
    if len(tests) != len(set(tests)):
        print(f"FAILED {sanitizer}/{crate}: duplicate test names", flush=True)
        return 1, 0, []
    skips = SKIPS.get((sanitizer, crate), {})
    conditional_names = {name for (owner, name) in CONDITIONAL_SKIPS if owner == crate}
    stale = sorted((set(skips) | conditional_names) - set(tests))
    if stale:
        for name in stale:
            print(f"FAILED {sanitizer}/{crate}: stale skip {name}", flush=True)
        return 1, 0, []
    controls = hostile_controls(sanitizer, crate, base, env)
    if controls is None:
        return 1, 0, []
    skips = {**dict.fromkeys(controls, CONTROL_REASON), **skips}
    failed = 0
    ran = 0
    skipped = []
    for index, name in enumerate(tests):
        if name in skips:
            skipped.append((crate, name, skips[name]))
            continue
        label = f"{sanitizer}/{crate}/{name}"
        print(f"RUN {label}", flush=True)
        result = execute(
            base + ["--", "--exact", "--nocapture", "--test-threads=1", name],
            env,
            LOGS / f"{sanitizer}-{crate}-{index}.log",
            TEST_TIMEOUT,
        )
        host_skip = conditional_skip(crate, name, result[2])
        done = completed(result[2])
        if result[0] != 0 or result[1] or not done or ("NOT RUN" in result[2] and host_skip is None):
            show_failure(label, result)
            failed += 1
        elif host_skip is not None:
            skipped.append((crate, name, host_skip))
        else:
            ran += 1
    print(f"{sanitizer}/{crate}: {ran} passed, {len(skipped)} named skips, {failed} failed", flush=True)
    return failed, ran, skipped


def control(sanitizer):
    name, switch, expected = CONTROLS[sanitizer]
    target = TARGET / f"{sanitizer}-control"
    env = environment(sanitizer)
    env[switch] = "1"
    base = cargo(sanitizer, "base-server", target, hostile=True, test_target="sanitizer")
    label = f"{sanitizer} planted control"
    discovered = execute(base + ["--", "--list"], env, LOGS / f"{sanitizer}-control-list.log", BUILD_TIMEOUT)
    if discovery_failed(discovered) or name not in parse_tests(discovered[2]):
        show_failure(label + f" (test discovery did not find {name})", discovered)
        return 1
    print(f"RUN {label}", flush=True)
    result = execute(
        base + ["--", "--exact", "--ignored", "--nocapture", "--test-threads=1", name],
        env,
        LOGS / f"{sanitizer}-control.log",
        BUILD_TIMEOUT,
    )
    code, timed_out, output = result
    if code == 0 or timed_out or expected not in output or "sanitizer.rs" not in output:
        show_failure(label + f" (wanted {expected} in sanitizer.rs)", result)
        return 1
    for line in output.splitlines():
        if expected in line:
            print(line, flush=True)
            break
    print(f"{label}: the planted fault was found", flush=True)
    return 0


def undefined_suite():
    sanitizer = "undefined"
    crate = "dome"
    target = TARGET / sanitizer
    env = environment(sanitizer)
    base = cargo(sanitizer, crate, target)
    discovered = execute(base + ["--", "--list"], env, LOGS / "undefined-dome-list.log", BUILD_TIMEOUT)
    if discovery_failed(discovered):
        show_failure("undefined/dome test discovery", discovered)
        return 1, 0, []
    tests = [name for name in parse_tests(discovered[2]) if name.startswith("stub::tests::")]
    if not tests:
        show_failure("undefined/dome test discovery", discovered)
        print("FAILED: no C stub tests were discovered", flush=True)
        return 1, 0, []
    failed = 0
    ran = 0
    for index, name in enumerate(tests):
        label = f"undefined/dome/{name}"
        print(f"RUN {label}", flush=True)
        result = execute(
            base + ["--", "--exact", "--nocapture", "--test-threads=1", name],
            env,
            LOGS / f"undefined-dome-{index}.log",
            TEST_TIMEOUT,
        )
        if result[0] != 0 or result[1] or not passed(result[2]):
            show_failure(label + " (a trapping UBSan report fails the probe and its test)", result)
            failed += 1
        else:
            ran += 1
    print(f"undefined/dome: {ran} passed, 0 named skips, {failed} failed", flush=True)
    return failed, ran, []


def toolchain_missing(selected):
    if shutil.which("cargo") is None or shutil.which("rustup") is None:
        return "cargo and rustup are required"
    try:
        probe = subprocess.run(["rustup", "run", TOOLCHAIN, "rustc", "--print", "sysroot"], capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return f"rustup did not answer for {TOOLCHAIN} within 30 s"
    if probe.returncode != 0:
        return f"{TOOLCHAIN} is not installed: rustup toolchain install {TOOLCHAIN} --profile minimal --component rust-src"
    source = Path(probe.stdout.strip()) / "lib" / "rustlib" / "src" / "rust" / "library"
    if not source.is_dir():
        return f"rust-src for {TOOLCHAIN} is not installed: rustup component add rust-src --toolchain {TOOLCHAIN}"
    if "undefined" in selected and shutil.which("gcc") is None:
        return "gcc is required for dome's C stub"
    return None


def listed():
    print(f"toolchain: {TOOLCHAIN}")
    print("address: " + " ".join(ASAN_CRATES))
    print("thread: " + " ".join(TSAN_CRATES))
    print("undefined: dome stub::tests (GCC -fsanitize=undefined -fsanitize-undefined-trap-on-error)")
    print("controls: " + ", ".join(f"{key}={value[0]}" for key, value in CONTROLS.items()))
    for (sanitizer, crate), skips in sorted(SKIPS.items()):
        for name, reason in sorted(skips.items()):
            print(f"NAMED SKIP: {sanitizer}: {crate}: {name}: {reason}")
    print(f"HARNESS SKIP: every test that the harness lists as ignored with check.sh's step controls: {CONTROL_REASON}")
    for (crate, name), reason in sorted(CONDITIONAL_SKIPS.items()):
        print(f"CONDITIONAL SKIP: {crate}: {name}: {reason}; only when the test reports NOT RUN")


def main(argv):
    parser = argparse.ArgumentParser(add_help=True)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--toolchain", action="store_true")
    group.add_argument("--list", action="store_true")
    parser.add_argument("--only", default="address,thread,undefined")
    args = parser.parse_args(argv)
    if args.toolchain:
        print(TOOLCHAIN)
        return 0
    if args.list:
        listed()
        return 0
    selected = args.only.split(",")
    if not selected or any(name not in {"address", "thread", "undefined"} for name in selected) or len(selected) != len(set(selected)):
        parser.error("--only takes each of address,thread,undefined at most once")
    missing = toolchain_missing(selected)
    if missing:
        print(missing)
        return 77
    started = time.monotonic()
    failed = 0
    ran = 0
    skipped = []
    for sanitizer in selected:
        if sanitizer == "undefined":
            bad, count, left = undefined_suite()
        else:
            crates = ASAN_CRATES if sanitizer == "address" else TSAN_CRATES
            bad = count = 0
            left = []
            for crate in crates:
                crate_bad, crate_ran, crate_left = rust_suite(sanitizer, crate)
                bad += crate_bad
                count += crate_ran
                left += crate_left
            if sanitizer in CONTROLS:
                bad += control(sanitizer)
        failed += bad
        ran += count
        skipped += [(sanitizer, *entry) for entry in left]
    print("\nNamed skips at the end of the run:", flush=True)
    for sanitizer, crate, name, reason in skipped:
        print(f"NAMED SKIP: {sanitizer}: {crate}: {name}: {reason}", flush=True)
    if "address" in selected:
        print("ASan leak detection is off: arenas intentionally live until their process exits; this run is AddressSanitizer, not LeakSanitizer.")
    print(f"sanitizers: {ran} passed, {len(skipped)} named skips, {failed} failed in {time.monotonic() - started:.1f} s")
    if failed:
        print("sanitizers: FAILED")
        return 1
    controls = [name for name in selected if name in CONTROLS]
    print("sanitizers: ALL PASSED" + (", and every planted control was found" if controls else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
