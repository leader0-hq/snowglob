#!/usr/bin/env python3
"""The proofs about values that confined processes and helpers hand us (README.md), on the files that are shipped.

  kani.py [--jobs N] [--cache-dir DIR] [--no-cache] [--crate CRATE]...
  kani.py --plant [WORD] [--jobs N] [--cache-dir DIR] [--no-cache]

Needs `cargo kani` (VERSION below) in PATH; without it: exit status 77.
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import tomllib
from pathlib import Path

SNOWGLOB = Path(__file__).resolve().parent.parent.parent
VERSION = "0.69.0"
Z3_VERSION = "4.16.0"
LIMIT = 1200  # seconds for one crate; a harness that needs more must be split
# Measured peak RSS on 4 CPUs / 15 GiB RAM: cbmc on mote-cpu registers_are_written_inside peaked at 1511 MiB (ps RSS);
# snowglob-fs (all) 587 MiB, snowglob-net 558 MiB, mote-cpu registers_are_read_inside 455 MiB, snowglob-store 273 MiB.
MEM_PER_JOB_MIB = 2048
RESERVE_MIB = 2048
CACHE_VERSION = "kani-cache-v1"
CRATES = {"snowglob-flurry": [], "snowglob-base-edge": [], "snowglob-net": [], "snowglob-storage": [], "snowglob-seal": [], "snowglob-crystal": ["--solver", "z3"]}
CPU, PROCS, PLACE, CALLS, NET = "flurry/src/native.rs", "flurry/src/procs.rs", "flurry/src/place.rs", "seal/src/calls.rs", "net/src/proto.rs"
GUEST, RANGES = "flurry/src/guest.rs", "seal/src/guest.rs"
WPLACE = "seal/src/place.rs"
UTIL, FS = "flurry/src/util.rs", "seal/src/varint.rs"
VALID = "storage/src/valid.rs"
HEAD = "base-edge/src/http.rs"
FAULTS = [
    # name, file, code, what stands there instead, proof that must notice
    ("a filter shift without the modulo", "crystal/src/filter.rs", "0x64 | 0x6c => s.a = s.a.wrapping_shl(v),", "0x64 | 0x6c => s.a = s.a.checked_shl(v).unwrap_or(0),", "filter_alu_lsh"),
    ("a filter conditional jump one instruction too far", "crystal/src/filter.rs", "*at += if yes { jt } else { jf };", "*at += if yes { jt + 1 } else { jf + 1 };", "filter_jump_eq"),
    ("a filter unconditional jump one instruction too far", "crystal/src/filter.rs", "0x05 => s.at += k as usize,", "0x05 => s.at += k as usize + 1,", "filter_jump_always"),
    ("a filter conditional jump allowed one instruction too far", "crystal/src/filter.rs", "jt < left && jf < left", "jt <= left && jf <= left", "filter_load_checks_jumps"),
    ("a filter unconditional jump allowed one instruction too far", "crystal/src/filter.rs", "0x05 => (k as usize) < left,", "0x05 => (k as usize) <= left,", "filter_jump_always"),
    ("a filter load that counts one instruction too many behind a jump", "crystal/src/filter.rs", "let left = n - at - 1;", "let left = n - at;", "filter_load_checks_jumps"),
    ("the old check of the frame, which comes out small again", CPU, "fp <= self.ctl.len() - len &&", "fp.wrapping_add(len) <= self.ctl.len() &&", "a_frame_lies_inside"),
    ("a frame without alignment", CPU, " || !uc.is_multiple_of(8) {", " {", "a_frame_lies_inside"),
    ("registers without alignment", CPU, " && fp.is_multiple_of(64)).then_some", ").then_some", "a_frame_lies_inside"),
    ("a length one word too long", CPU, "fp <= self.ctl.len() - len &&", "fp <= self.ctl.len() + 64 - len &&", "a_frame_lies_inside"),
    ("a word read twice, checked once", CPU, ".then_some((uc, fp))", ".then_some((uc, self.word(uc + UC_FP).wrapping_sub(base) as usize))", "a_frame_lies_inside"),
    ("registers larger than our copy", CPU, "(512..=FP_BYTES as u64)", "(512..=FP_BYTES as u64 + 8)", "registers_are_read_inside"),
    ("a lane number not checked", PROCS, "(i <= lanes).then_some(i)", "Some(i)", "a_lane_number_lies_in_the_list"),
    ("a lane number one too large", PROCS, "(i <= lanes).then_some(i)", "(i <= lanes + 1).then_some(i)", "a_lane_number_lies_in_the_list"),
    ("half a word at the end of the pages", WPLACE, "at & !(len - 8) == 0", "at & !(len - 1) == 0", "a_word_is_whole_and_inside"),
    ("a byte beyond the end of the pages", WPLACE, "n <= len - at", "n <= len + 1 - at", "bytes_are_inside"),
    ("a word at the next place", PLACE, "        unsafe { self.at.add(at).cast() }", "        unsafe { self.at.add((at + 8) & (self.len - 1)).cast() }", "a_word_lies_inside"),
    ("bytes to the next place", PLACE, "snowglob_flake::raw::copy(from.as_ptr(), self.range(at, from.len()), from.len())", "snowglob_flake::raw::copy(from.as_ptr(), self.range((at + 1).min(self.len - from.len()), from.len()), from.len())", "bytes_go_to_their_place"),
    ("the upper half of an address forgotten", CPU, "let uc = self.word(16).wrapping_sub(base) as usize;", "let uc = self.word(16).wrapping_sub(base) as u32 as usize;", "a_frame_lies_inside"),
    ("registers next to where they are said to lie", CPU, ".then_some((uc, fp))", ".then_some((uc, fp ^ 64))", "a_frame_lies_inside"),
    ("honest frames refused", CPU, "uc > self.ctl.len() - 512", "uc >= self.ctl.len() - 512", "a_frame_lies_inside"),
    ("two registers changed over", CPU, "    (14, 40),\n    (15, 48),", "    (15, 40),\n    (14, 48),", "registers_are_read_inside"),
    ("the same, seen by the writing", CPU, "    (14, 40),\n    (15, 48),", "    (15, 40),\n    (14, 48),", "registers_are_written_inside"),
    ("the base of another thread's data", CPU, "regs.x[FS] = self.word(32);", "regs.x[FS] = self.word(40);", "registers_are_read_inside"),
    ("a wrong reason for a stop", CPU, "trap: self.word(uc + UC_TRAP)", "trap: self.word(uc + UC_ERR)", "registers_are_read_inside"),
    ("signals held back in the guest", CPU, "self.set(uc + UC_MASK, 0);", "self.set(uc + UC_MASK, 1);", "registers_are_written_inside"),
    ("the host's layout written over", CPU, "self.ctl.write(fp, &f[..464]);", "self.ctl.write(fp, &f[..512]);", "registers_are_written_inside"),
    ("commands counted from the wrong end", CALLS, "all - (left as usize).min(all)", "(left as usize).min(all)", "a_refused_command_is_one_of_ours"),
    ("an id cut to its half", NET, "Ok(Some((b[0], id, &b[9..])))", "Ok(Some((b[0], id as u32 as u64, &b[9..])))", "a_frame_lies_in_what_came"),
    ("a body from the wrong place", NET, "Ok(Some((b[0], id, &b[9..])))", "Ok(Some((b[0], id, &b[8..len - 1])))", "a_frame_lies_in_what_came"),
    ("bytes for the wrong connection", NET, "3 => ToWorker::Data { conn: id, data: b.into() }", "3 => ToWorker::Data { conn: id ^ 1, data: b.into() }", "any_message_of_the_broker"),
    ("the end taken for a cut", NET, "5 => ToBroker::Fin { conn: id }", "5 => ToBroker::Cut { conn: id }", "any_message_of_the_worker"),
    ("a number read the other way round", NET, "Ok(u32::from_le_bytes(", "Ok(u32::from_be_bytes(", "any_message_of_the_broker"),
    ("a number of commands not checked", CALLS, "(left as usize).min(all)", "(left as usize)", "a_refused_command_is_one_of_ours"),
    ("a frame shorter than its head", NET, "(9..=BODY_MAX + 9)", "(8..=BODY_MAX + 9)", "a_frame_lies_in_what_came"),
    ("a frame longer than allowed", NET, "(9..=BODY_MAX + 9)", "(9..=usize::MAX)", "a_frame_lies_in_what_came"),
    ("a frame that is not all there", NET, "let Some(b) = b.get(..len) else { return Ok(None) };", "let b = &b[..len];", "a_frame_lies_in_what_came"),
    ("a number that may be missing", NET, "ToWorker::Sent { conn: id, n: num(b)? }", "ToWorker::Sent { conn: id, n: num(b).unwrap() }", "any_message_of_the_broker"),
    ("a length that wraps to nothing", RANGES, "len.checked_add(PAGE - 1)? &", "len.wrapping_add(PAGE - 1) &", "a_length_becomes_whole_pages"),
    ("a length beyond all addresses", RANGES, "(l <= VA_LIMIT).then_some(l)", "(l <= VA_LIMIT + PAGE).then_some(l)", "a_length_becomes_whole_pages"),
    ("a length one page too short", RANGES, "len.checked_add(PAGE - 1)? &", "len.checked_add(PAGE - 2)? &", "a_length_becomes_whole_pages"),
    ("a range from the middle of a page", RANGES, "if va & 0xfff != 0 {", "if va & 0x7ff != 0 {", "a_range_is_what_was_asked_for"),
    ("a range of the length asked for, not rounded", RANGES, "let e = end(va, l, VA_LIMIT)", "let e = end(va, len, VA_LIMIT)", "a_range_is_what_was_asked_for"),
    ("start + len without a check", RANGES, "start.checked_add(len).filter(", "Some(start.wrapping_add(len)).filter(", "an_end_lies_below_the_top"),
    ("the last byte refused", RANGES, "filter(|&e| e <= top)", "filter(|&e| e < top)", "an_end_lies_below_the_top"),
    ("each buffer by itself within the limit", RANGES, "    *left -= n;\n", "", "entries_stay_below_what_one_call_moves"),
    ("a negative length", RANGES, "if len > i64::MAX as u64 {", "if len == u64::MAX {", "entries_stay_below_what_one_call_moves"),
    ("a cursor behind the end of a buffer", RANGES, "if at < s.1 {", "if at <= s.1 {", "a_cursor_stands_at_that_byte"),
    ("a chunk over the end of a page", RANGES, "(len - cur.1).min(4096 - (va & 0xfff))", "(len - cur.1).min(4096)", "a_chunk_is_the_next_bytes_of_one_page"),
    ("each chunk from the start of the buffer", RANGES, "let va = va.wrapping_add(cur.1);", "", "a_chunk_is_the_next_bytes_of_one_page"),
    ("a byte left out between two chunks", RANGES, "cur.1 += n;", "cur.1 += n + 1;", "a_chunk_is_the_next_bytes_of_one_page"),
    ("a piece over the end of its page", GUEST, "most.min(4096 - (va & 0xfff) as usize)", "most.min(4096)", "a_piece_lies_in_its_page"),
    ("a piece from the start of the page", GUEST, "p: page.add((va & 0xfff) as usize)", "p: page", "a_piece_lies_in_its_page"),
    ("bytes written one place further on", GUEST, "snowglob_flake::raw::copy(data.as_ptr(), self.p, self.n)", "snowglob_flake::raw::copy(data.as_ptr(), self.p.add(1), self.n)", "a_piece_is_written_whole"),
    ("one byte less read", GUEST, "snowglob_flake::raw::copy(self.p, out.as_mut_ptr(), self.n)", "snowglob_flake::raw::copy(self.p, out.as_mut_ptr(), self.n.saturating_sub(1))", "a_piece_is_read_whole"),
    ("bytes that count but were not written", GUEST, "v.set_len(v.len() + self.n);", "v.set_len(v.capacity());", "a_piece_goes_to_the_end_of_a_list"),
    ("a port that may be missing", NET, "rest.split_first_chunk::<2>().ok_or(Garbled)?", "rest.split_first_chunk::<2>().unwrap()", "any_message_of_the_worker"),
    # The tenth byte of the machine's numbers is checked by wire's `get` since the machine's codec calls it: planted there, as FS below.
    ("a stored number cut to a smaller kind", UTIL, "(x as i64 as u64 == v).then_some(x)", "Some(x)", "a_number_is_never_cut"),
    ("a list with one entry less", UTIL, "let mut v = Vec::new();\n        for _ in 0..n {", "let mut v = Vec::new();\n        for _ in 1..n {", "a_list_is_as_long_as_it_says"),
    ("the same bit without room, in the files", FS, "if shift == 63 && part > 1 {", "if shift == 63 && part > 3 {", "any_bytes_are_a_number_or_refused"),
    ("more bytes taken than there are", FS, "filter(|&n| n <= inp.len())?", "filter(|&n| n <= inp.len() + 1)?", "bytes_are_taken_in_order"),
    ("a loop that goes on when nothing is taken", "net/src/filter.rs", " || data.len() >= had {", " {", "feeding_ends"),
    ("a loop that forgets to ask whether to go on", "net/src/filter.rs", "if !take(&mut data)? || data.len()", "if take(&mut data).is_err() || data.len()", "feeding_ends"),
    ("a log that SUPER doesn't name yet is taken", VALID, "l.gen > n.gen && l.third", "l.gen > n.gen", "an_honest_crash_is_right"),
    ("a log that SUPER lost sight of is not looked for", VALID, "l.gen > n.gen && l.third", "false", "one_older_thing_is_never_silent"),
    ("how far the log had come is forgotten", VALID, "nonce: l.nonce, at: n.at, unnamed: false", "nonce: l.nonce, at: 0, unnamed: false", "one_older_thing_is_never_silent"),
    ("the older of the two places counts", VALID, "if a.seq > b.seq { a } else { b }", "if a.seq < b.seq { a } else { b }", "an_honest_crash_is_right"),
    ("what END says is not asked", VALID, "(c.at.max(e.at), mark.max(e.mark))", "(c.at, mark)", "one_older_thing_is_never_silent"),
    ("END of another log counts", VALID, "(e.gen, e.nonce) == (c.gen, c.nonce)", "e.at > 0", "an_honest_crash_is_right"),
    ("a log of the same number that is another one", VALID, "l.gen == n.gen && l.nonce == n.nonce", "l.gen == n.gen", "what_is_chosen_stands_there"),
    ("the same, on a disk", VALID, "l.gen == n.gen && l.nonce == n.nonce", "l.gen == n.gen", "one_older_thing_is_never_silent"),
    ("a log in the file of the other", VALID, "logs[i].filter(|l| l.gen % 2 == i as u64)", "logs[i]", "what_is_chosen_stands_there"),
    ("HTTP: the last bytes of the time before not looked at again", HEAD, "let from = seen.saturating_sub(3);", "let from = seen.saturating_sub(2);", "a_head_ends_at_its_first_empty_line"),
    ("HTTP: a place counted from where the look began", HEAD, "== b\"\\r\\n\\r\\n\").map(|p| from + p)", "== b\"\\r\\n\\r\\n\")", "a_head_ends_at_its_first_empty_line"),
    ("HTTP: a line that an LF alone ends", HEAD, "b.windows(2).position(|w| w == b\"\\r\\n\")", "b.windows(2).position(|w| w[1] == b'\\n')", "a_line_ends_at_its_first_cr_lf"),
    ("HTTP: a header with an LF in it", HEAD, "(*c < 0x20 && *c != b'\\t') || *c == 0x7f", "(*c < 0x20 && *c != b'\\t' && *c != b'\\n') || *c == 0x7f", "a_header_is_a_name_and_a_value"),
    ("HTTP: a space before the colon", HEAD, "!token(&line[..colon]) ||", "!token(line[..colon].trim_ascii_end()) ||", "a_header_is_a_name_and_a_value"),
    ("HTTP: a value with the space behind it", HEAD, "while from < to && blank(line[to - 1]) {", "while false && blank(line[to - 1]) {", "a_header_is_a_name_and_a_value"),
    ("HTTP: a length with a plus", HEAD, "v.iter().try_fold(0, |n, c|", "v.strip_prefix(b\"+\").unwrap_or(v).iter().try_fold(0, |n, c|", "a_length_is_made_of_digits"),
    ("HTTP: a length of no digits", HEAD, "if v.is_empty() || v.len() > 15 {", "if v.len() > 15 {", "a_length_is_made_of_digits"),
    ("HTTP: the digits of a length the other way round", HEAD, "v.iter().try_fold(0, |n, c|", "v.iter().rev().try_fold(0, |n, c|", "a_length_is_the_number_of_its_digits"),
    ("an older log in the file of the one that is named", VALID, "l.gen == n.gen && l.nonce == n.nonce", "true", "one_older_thing_is_never_silent"),
]


def available_mib():
    try:
        info = {}
        for line in Path("/proc/meminfo").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0].endswith(":"):
                info[parts[0][:-1]] = int(parts[1]) // 1024
        return info.get("MemAvailable") or info.get("MemTotal") or 0
    except OSError:
        return 0


def job_limit(requested):
    avail = available_mib()
    if avail > 0:
        mem_jobs = max(1, (avail - RESERVE_MIB) // MEM_PER_JOB_MIB)
    else:
        mem_jobs = requested
    jobs = max(1, min(requested, mem_jobs))
    if jobs < requested:
        print(f"note: capping --jobs {requested} to {jobs} for available memory ({avail} MiB, {MEM_PER_JOB_MIB} MiB/job + {RESERVE_MIB} MiB reserve)", flush=True)
    return jobs


def crate_closure(root, crate):
    """Transitive local workspace dependencies (directory names under crates/) for `crate`."""
    ws_data = tomllib.loads((root / "Cargo.toml").read_text())
    ws_deps = {}
    for dep, spec in ws_data.get("workspace", {}).get("dependencies", {}).items():
        if isinstance(spec, dict) and "path" in spec:
            ws_deps[dep] = (root / spec["path"]).resolve().name
    seen = set()
    queue = [crate.split("-", 1)[1]]
    while queue:
        name = queue.pop()
        if name in seen:
            continue
        seen.add(name)
        manifest = root / "crates" / name / "Cargo.toml"
        if not manifest.exists():
            continue
        data = tomllib.loads(manifest.read_text())
        tables = [data.get("dependencies", {}), data.get("dev-dependencies", {}), data.get("build-dependencies", {})]
        for t in data.get("target", {}).values():
            tables += [t.get("dependencies", {}), t.get("dev-dependencies", {}), t.get("build-dependencies", {})]
        for table in tables:
            for dep, spec in table.items():
                if isinstance(spec, dict) and spec.get("workspace") and dep in ws_deps:
                    queue.append(ws_deps[dep])
                elif isinstance(spec, dict) and "path" in spec:
                    p = (manifest.parent / spec["path"]).resolve()
                    if p.parent == (root / "crates").resolve():
                        queue.append(p.name)
    return sorted(seen)


# What rustc reads besides the crate's own folder: a file named by include!, include_str!, include_bytes! or #[path], relative to the
# file that names it (a review: two crates include their specifications from verify/, and a changed one got the old "ok" back).
INCLUDED = re.compile(r'\binclude(?:_str|_bytes)?!\s*\(\s*"([^"]+)"|#\[\s*path\s*=\s*"([^"]+)"')
# What a build script reads: what it names for cargo, and any path it builds from `..`.
BUILT = re.compile(r'rerun-if-changed=([^"{}\s]+)|"(/?\.\./[^"]+)"')
# What changes how cargo builds, besides the files.
ENV = ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC", "RUSTC_WRAPPER", "RUSTUP_TOOLCHAIN", "CARGO_BUILD_RUSTFLAGS", "CARGO_TARGET_DIR")


def outside(root, closure, overrides):
    """Files that the crates in `closure` read from outside their folders, followed through what those include in turn."""
    dirs = [(root / "crates" / c).resolve() for c in closure]
    inside = lambda p: any(p == d or d in p.parents for d in dirs)
    read = lambda p: overrides[p] if p in overrides else p.read_bytes()
    found, todo = set(), []
    for d in dirs:
        todo += sorted(d.rglob("*.rs"))
    seen = set()
    while todo:
        f = todo.pop()
        if f in seen or not f.is_file():
            continue
        seen.add(f)
        text = read(f).decode(errors="replace")
        names = [a or b for a, b in INCLUDED.findall(text)]
        base = [f.parent]
        if f.name == "build.rs":
            names += [(a or b).lstrip("/") for a, b in BUILT.findall(text)]
            base = [f.parent]
        for n in names:
            # #[path] is relative to the file's folder, or for a module inside a file to the folder named after it.
            for b in base + [f.with_suffix("")]:
                t = (b / n).resolve()
                if t.exists():
                    break
            else:
                continue
            for x in sorted(t.rglob("*")) if t.is_dir() else [t]:
                if x.is_file() and not inside(x) and ".git" not in x.parts and "target" not in x.relative_to(root.resolve()).parts[:1]:
                    found.add(x)
                if x.suffix == ".rs":
                    todo.append(x)
    return sorted(found)


def cache_key(mode, kani_ver, crate, harness, root, closure, fault=None, overrides=None):
    h = hashlib.sha256()
    meta = {
        "v": CACHE_VERSION,
        "mode": mode,
        "kani": kani_ver,
        "arch": os.uname().machine,
        "crate": crate,
        "flags": [*CRATES[crate], "-Z", "stubbing"],
        "harness": harness,
        "env": {k: os.environ.get(k) for k in ENV},
        # How this file runs and judges a proof: any change to it is a change of the verdict.
        "judge": hashlib.sha256((root / "verify/edges/kani.py").read_bytes()).hexdigest(),
    }
    if fault is not None:
        meta["fault"] = list(fault)
    h.update(json.dumps(meta, sort_keys=True).encode() + b"\0")
    for top_file in ("Cargo.toml", "Cargo.lock"):
        p = root / top_file
        data = p.read_bytes()
        h.update(top_file.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    overrides = overrides or {}
    for p in sorted((root / "crates").glob("*.rs")):
        rel = str(p.relative_to(root))
        data = overrides[p] if p in overrides else p.read_bytes()
        h.update(rel.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    for p in outside(root, closure, {Path(k).resolve(): v for k, v in overrides.items()}):
        rel = str(p.relative_to(root.resolve()))
        data = overrides.get(p, p.read_bytes())
        h.update(rel.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    for dep in closure:
        base = root / "crates" / dep
        for dirpath, dirnames, filenames in os.walk(base):
            dirnames[:] = sorted(d for d in dirnames if d not in ("target", ".git"))
            for fn in sorted(filenames):
                p = Path(dirpath) / fn
                rel = str(p.relative_to(root))
                data = overrides[p] if p in overrides else p.read_bytes()
                h.update(rel.encode() + b"\0" + str(len(data)).encode() + b"\0" + data)
    return h.hexdigest()


def cache_get(cache_dir, key):
    if cache_dir is None:
        return None
    p = cache_dir / f"{key}.json"
    try:
        return json.loads(p.read_text())
    except (OSError, json.JSONDecodeError):
        return None


def cache_put(cache_dir, key, value):
    if cache_dir is None:
        return
    cache_dir.mkdir(parents=True, exist_ok=True)
    dst = cache_dir / f"{key}.json"
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=cache_dir)
    try:
        with os.fdopen(fd, "w") as f:
            json.dump(value, f)
        os.replace(tmp, dst)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass


_ACTIVE_LOCK = threading.Lock()
_ACTIVE_PIDS = set()


def _kill_active(_sig=None, _frame=None):
    with _ACTIVE_LOCK:
        pids = list(_ACTIVE_PIDS)
    for pid in pids:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    if _sig is not None:
        sys.exit(128 + _sig)


def kani(root, crate, target, harnesses=None, exact=False, jobs=None, output_files=False):
    cmd = ["cargo", "kani", "-p", crate, *CRATES[crate], "--target-dir", str(target), "-Z", "stubbing"]
    if jobs and jobs > 1:
        cmd += ["-Z", "unstable-options", "-j", str(jobs), "--output-format=terse"]
        if output_files:
            cmd += ["--output-into-files"]
    elif output_files:
        cmd += ["-Z", "unstable-options", "--output-into-files"]
    for h in harnesses or ():
        cmd += ["--harness", h]
    if harnesses and exact:
        cmd += ["--exact"]
    p = subprocess.Popen(cmd, cwd=root, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    with _ACTIVE_LOCK:
        _ACTIVE_PIDS.add(p.pid)
    try:
        return (p.communicate(timeout=LIMIT)[0], p.returncode)[::-1]
    except subprocess.TimeoutExpired:
        # The solver is a grandchild.
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        p.communicate()
        return 124, f"more than {LIMIT} s"
    finally:
        with _ACTIVE_LOCK:
            _ACTIVE_PIDS.discard(p.pid)


def proof_names(crate):
    """Return (short_name, fully_qualified_name) for every #[kani::proof] in `crate`, following mod declarations."""
    src = SNOWGLOB / "crates" / crate.split("-", 1)[1] / "src"
    root_file = src / "lib.rs" if (src / "lib.rs").exists() else src / "main.rs"
    out = []
    seen_files = set()

    def scan_file(path, mod_prefix):
        if path in seen_files or not path.exists():
            return
        seen_files.add(path)
        text = path.read_text()
        lines = text.splitlines()
        stack, depth = [], 0
        pending_path = None
        for i, line in enumerate(lines):
            code = re.sub(r'"(\\.|[^"\\])*"', '""', re.sub(r"//.*", "", line))
            raw = re.sub(r"//.*", "", line)
            pm = re.match(r'\s*#\[path\s*=\s*"([^"]+)"\]', raw)
            if pm:
                pending_path = pm.group(1)
            m_inline = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*\{", code)
            if m_inline:
                stack.append((m_inline.group(1), depth))
                pending_path = None
            m_decl = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+(\w+)\s*;", code)
            if m_decl:
                name = m_decl.group(1)
                if pending_path:
                    child = path.parent / pending_path
                    pending_path = None
                else:
                    sub_dir = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
                    child = sub_dir / f"{name}.rs"
                    if not child.exists():
                        child = sub_dir / name / "mod.rs"
                scan_file(child, [*mod_prefix, *(n for n, _ in stack), name])
            if re.match(r"\s*#\[kani::proof\]", code):
                j = i + 1
                while j < len(lines) and (lines[j].lstrip().startswith(("#[", "//")) or not lines[j].strip()):
                    j += 1
                if j < len(lines):
                    fm = re.match(r"\s*(?:pub(?:\([^)]*\))?\s+)?fn\s+(\w+)", lines[j])
                    if fm:
                        short = fm.group(1)
                        fq = "::".join([*mod_prefix, *(n for n, _ in stack), short])
                        out.append((short, fq))
            depth += code.count("{") - code.count("}")
            while stack and depth <= stack[-1][1]:
                stack.pop()
            if not pm and not raw.lstrip().startswith("#["):
                pending_path = None

    scan_file(root_file, [])
    return out


def prove(crates, jobs, cache_dir, kani_ver):
    closures = {c: crate_closure(SNOWGLOB, c) for c in crates}
    plan = []
    pending = []
    for crate in crates:
        harnesses = proof_names(crate)
        entry = {"crate": crate, "harnesses": harnesses, "results": {}, "misses": [], "secs": 0.0}
        for idx, (short, fq) in enumerate(harnesses):
            key = cache_key("prove", kani_ver, crate, fq, SNOWGLOB, closures[crate])
            hit = cache_get(cache_dir, key)
            if hit and hit.get("ok"):
                entry["results"][idx] = (True, hit["line"] + " (cached)")
            else:
                entry["misses"].append((idx, short, fq, key))
        plan.append(entry)
        if entry["misses"]:
            pending.append(entry)

    def run_crate(entry, crate_jobs):
        t0 = time.monotonic()
        crate = entry["crate"]
        misses = entry["misses"]
        target = SNOWGLOB / "target/kani" / crate
        out_dir = target / "result_output_dir"
        if out_dir.exists():
            shutil.rmtree(out_dir)
        code, out = kani(
            SNOWGLOB,
            crate,
            target,
            [fq for _, _, fq, _ in misses],
            exact=True,
            jobs=min(crate_jobs, len(misses)),
            output_files=True,
        )
        parts = None
        seen_fq = None
        seen_short = None
        for idx, short, fq, key in misses:
            rf = out_dir / fq
            if rf.exists():
                p = rf.read_text(errors="replace")
                ok = "VERIFICATION:- SUCCESSFUL" in p
                reached = re.search(r"\*\* (\d+) of (\d+) cover properties satisfied", p)
                ok = ok and (not reached or reached[1] == reached[2])
                cover = f": {reached[1]} of {reached[2]} covers" if reached else ""
                line = f"{'ok   ' if ok else 'WRONG'} {crate} {short}{cover}"
            else:
                if parts is None:
                    parts = re.split(r"Checking harness ([\w:]+)\.\.\.", out)
                    seen_fq = {}
                    seen_short = {}
                    for n, body in zip(parts[1::2], parts[2::2]):
                        seen_fq[n] = body
                        seen_fq[n.split("::", 1)[1] if "::" in n else n] = body
                        seen_short[n.split("::")[-1]] = body
                p = seen_fq.get(fq) or seen_short.get(short, "")
                if p:
                    ok = "VERIFICATION:- SUCCESSFUL" in p
                    reached = re.search(r"\*\* (\d+) of (\d+) cover properties satisfied", p)
                    ok = ok and (not reached or reached[1] == reached[2])
                    cover = f": {reached[1]} of {reached[2]} covers" if reached else ""
                    line = f"{'ok   ' if ok else 'WRONG'} {crate} {short}{cover}"
                else:
                    ok = False
                    line = f"WRONG {crate} {short}: status {code}\n{out[-3000:]}"
            if ok:
                cache_put(cache_dir, key, {"ok": True, "line": line})
            entry["results"][idx] = (ok, line)
        entry["secs"] = time.monotonic() - t0

    if pending:
        weight = {"snowglob-flurry": 0, "snowglob-seal": 1, "snowglob-net": 2, "snowglob-storage": 3, "snowglob-crystal": 4}
        ordered = sorted(pending, key=lambda e: weight.get(e["crate"], 9))
        if jobs <= 1 or len(ordered) == 1:
            for entry in ordered:
                run_crate(entry, jobs)
        elif len(ordered) <= jobs:
            base, rem = divmod(jobs, len(ordered))
            with concurrent.futures.ThreadPoolExecutor(max_workers=len(ordered)) as ex:
                futs = [ex.submit(run_crate, entry, base + (1 if i < rem else 0)) for i, entry in enumerate(ordered)]
                for fut in futs:
                    fut.result()
        elif jobs >= 4:
            def run_rest():
                with concurrent.futures.ThreadPoolExecutor(max_workers=jobs - 2) as rest_ex:
                    futs = [rest_ex.submit(run_crate, entry, 1) for entry in ordered[1:]]
                    for fut in futs:
                        fut.result()

            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                f_heavy = ex.submit(run_crate, ordered[0], 2)
                f_rest = ex.submit(run_rest)
                f_heavy.result()
                f_rest.result()
        else:
            with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as ex:
                futs = [ex.submit(run_crate, entry, 1) for entry in ordered]
                for fut in futs:
                    fut.result()

    bad = 0
    # A crate that begins to have proofs has to stand in CRATES, or nobody would run them.
    for f in sorted((SNOWGLOB / "crates").glob("*/src/**/*.rs")):
        crate = "snowglob-" + f.relative_to(SNOWGLOB / "crates").parts[0]
        if crate not in CRATES and "#[kani::proof]" in f.read_text():
            bad += 1
            print(f"WRONG {crate}: {f.name} has proofs, and CRATES doesn't name it")
    for entry in plan:
        for idx in range(len(entry["harnesses"])):
            ok, line = entry["results"][idx]
            bad += not ok
            print(line, flush=True)
        print(f"      {entry['crate']}: {entry['secs']:.0f} s", flush=True)
    return bad


def plant(word, jobs, cache_dir, kani_ver):
    selected = [(i, f) for i, f in enumerate(FAULTS) if word in f[0]]
    fq_map = {c: dict(proof_names(c)) for c in CRATES}
    closures = {c: crate_closure(SNOWGLOB, c) for c in CRATES}
    results = {}
    misses = []
    for pos, (_, fault) in enumerate(selected):
        name, file, old, new, proof = fault
        f = SNOWGLOB / "crates" / file
        whole = f.read_text()
        if whole.count(old) != 1:
            results[pos] = (False, f"WRONG {name}: the code to change is there {whole.count(old)} times")
            continue
        mutated = whole.replace(old, new)
        crate = "snowglob-" + file.split("/")[0]
        fq = fq_map[crate].get(proof, proof)
        key = cache_key("plant", kani_ver, crate, fq, SNOWGLOB, closures[crate], fault=fault, overrides={f: mutated.encode()})
        hit = cache_get(cache_dir, key)
        if hit and hit.get("ok"):
            results[pos] = (True, hit["line"] + " (cached)")
        else:
            misses.append((pos, fault, crate, fq, key))

    bad = 0
    next_print = [0]

    def flush_ready():
        nonlocal bad
        while next_print[0] in results:
            ok, line = results[next_print[0]]
            bad += not ok
            print(line, flush=True)
            next_print[0] += 1

    if misses:
        weight = {"snowglob-flurry": 0, "snowglob-net": 1, "snowglob-storage": 2, "snowglob-seal": 3, "snowglob-crystal": 4}
        misses.sort(key=lambda t: (weight.get(t[2], 9), t[0]))
        lock = threading.Lock()
        cursor = [0]

        def worker(_slot):
            with tempfile.TemporaryDirectory(prefix="plant.") as d:
                root = Path(d) / "snowglob"
                root.mkdir()
                shutil.copy(SNOWGLOB / "Cargo.toml", root)
                shutil.copy(SNOWGLOB / "Cargo.lock", root)
                shutil.copytree(SNOWGLOB / "crates", root / "crates", symlinks=True)
                target = Path(d) / "target"
                while True:
                    with lock:
                        if cursor[0] >= len(misses):
                            return
                        pos, (name, file, old, new, proof), crate, fq, key = misses[cursor[0]]
                        cursor[0] += 1
                    f = root / "crates" / file
                    whole = f.read_text()
                    f.write_text(whole.replace(old, new))
                    code, out = kani(root, crate, target, [fq], exact=True)
                    f.write_text(whole)
                    # It must be the proof that fails, not the compiler.
                    why = re.findall(r"^Failed Checks: (.*)", out, re.M)
                    ok = "VERIFICATION:- FAILED" in out and bool(why)
                    line = f"{'ok   ' if ok else 'WRONG'} {name}: {proof} " + (f"fails: {why[0]}" if ok else f"does not notice, status {code}\n{out[-1500:]}")
                    if ok:
                        cache_put(cache_dir, key, {"ok": True, "line": line})
                    with lock:
                        results[pos] = (ok, line)
                        flush_ready()

        n_workers = min(jobs, len(misses))
        with concurrent.futures.ThreadPoolExecutor(max_workers=n_workers) as ex:
            list(ex.map(worker, range(n_workers)))

    flush_ready()
    return bad


def parse_args(argv):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--plant", nargs="?", const="", default=None, metavar="WORD")
    p.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1)
    p.add_argument("--cache-dir", default=os.environ.get("SNOWGLOB_KANI_CACHE") or str(Path.home() / ".cache/snowglob-kani"))
    p.add_argument("--no-cache", action="store_true")
    p.add_argument("--crate", action="append", choices=list(CRATES))
    return p.parse_args(argv)


def main():
    signal.signal(signal.SIGTERM, _kill_active)
    signal.signal(signal.SIGINT, _kill_active)
    a = parse_args(sys.argv[1:])
    v = shutil.which("cargo-kani") and subprocess.run(["cargo", "kani", "--version"], capture_output=True, text=True).stdout.strip()
    if not v:
        print("skipped: `cargo kani` is not installed")
        return 77
    if not re.search(rf"\b{re.escape(VERSION)}\b", v):
        print(f"skipped: this needs cargo kani {VERSION}, here is {v}")
        return 77
    selected = a.crate or list(CRATES)
    if a.plant is not None:
        selected = list({"snowglob-" + f[1].split("/")[0] for f in FAULTS if a.plant in f[0]})
    z3 = shutil.which("z3") and subprocess.run(["z3", "--version"], capture_output=True, text=True).stdout.strip()
    if "snowglob-crystal" in selected:
        if not z3:
            print("skipped: `z3` is not installed")
            return 77
        if not re.search(rf"\b{re.escape(Z3_VERSION)}\b", z3):
            print(f"skipped: crystal's proofs need z3 {Z3_VERSION}, here is {z3}")
            return 77
    cache_v = v + (f" z3 {z3}" if z3 else "")
    os.environ["CARGO_TERM_COLOR"] = "never"
    jobs = job_limit(max(1, a.jobs))
    cache_dir = None if a.no_cache else Path(a.cache_dir)
    try:
        if a.plant is not None:
            return bool(plant(a.plant, jobs, cache_dir, cache_v))
        return bool(prove(selected, jobs, cache_dir, cache_v))
    finally:
        _kill_active()


sys.exit(main())
