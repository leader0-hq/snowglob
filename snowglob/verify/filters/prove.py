#!/usr/bin/env python3
"""That the filters of a running snowglob are table.txt, for every call (README.md).

  prove.py GOT           GOT is the output of capture.py
  prove.py GOT --plant   the controls: faults put into the programs that the host gave back, each must be found

Needs z3-solver and bitwuzla (requirements.txt)."""
import ast
import errno
import json
import re
import sys
import time
from pathlib import Path

import bitwuzla
import z3

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bpf

X86_64 = 0xC000003E
RESULTS = {"allow": 0x7FFF0000, "notify": 0x7FC00000, "trap": 0x00030000, "kill": 0x80000000}
WIDE = 72  # numbers of 64 bits and their sums, without wrapping


def numbers():
    """Linux' own list of the names of calls."""
    for p in ("/usr/include/x86_64-linux-gnu/asm/unistd_64.h", "/usr/include/asm/unistd_64.h"):
        if Path(p).exists():
            return {n: int(v) for n, v in re.findall(r"#define __NR_(\w+)\s+(\d+)", Path(p).read_text())}
    raise SystemExit("skipped: no asm/unistd_64.h (linux-libc-dev)")


def term(e, names):
    """A condition of the table as a formula. Only what is listed here has a meaning."""
    wide = lambda x: z3.ZeroExt(WIDE - x.size(), x) if isinstance(x, z3.BitVecRef) else z3.BitVecVal(x, WIDE)
    t = lambda x: term(x, names)
    match e:
        case ast.BoolOp(ast.And(), v):
            return z3.And(*map(t, v))
        case ast.BoolOp(ast.Or(), v):
            return z3.Or(*map(t, v))
        case ast.Compare(l, [op], [r]):
            l, r = t(l), t(r)
            return {ast.Eq: l == r, ast.NotEq: l != r, ast.LtE: z3.ULE(l, r), ast.Lt: z3.ULT(l, r), ast.GtE: z3.UGE(l, r), ast.Gt: z3.UGT(l, r)}[type(op)]
        case ast.BinOp(l, ast.Add(), r):
            return t(l) + t(r)
        case ast.BinOp(l, ast.BitAnd(), r):
            return t(l) & t(r)
        case ast.BinOp(l, ast.BitOr(), r):
            return t(l) | t(r)
        case ast.Call(ast.Name("low"), [x], []):
            return t(x) & z3.BitVecVal(0xFFFFFFFF, WIDE)
        case ast.Constant(int(v)):
            return wide(v)
        case ast.Name(n) if n in names:
            return wide(names[n])
    raise SystemExit(f"table.txt: no meaning for: {ast.unparse(e)}")


ELSEWHERE = set()
# What starts threads under a name that somebody else chose, and how those are called with it.
# No part of a server: programs for tests and measurements, one that prepares machines, one that runs in the guest.
TOOLS = {"agent", "pk"}
NAMED = ("thread", "spawn", "spawn_sure", "crew", "ask", "new_named")


def names_in_code(root):
    """The names that our code gives to threads, and how many places take one from their caller."""
    out, open_ = {}, []
    # Every crate but these: one that is new or has another name must not drop out of the search without a word.
    crates = {p.parent.name: p for p in (root / "crates").glob("*/src")}
    assert TOOLS <= crates.keys(), f"{TOOLS - crates.keys()}: gone, take it out of TOOLS"
    for f in sorted(p for c, d in crates.items() if c not in TOOLS for p in d.rglob("*.rs")):
        text = re.split(r"^#\[cfg\(test\)\]\nmod ", f.read_text(), flags=re.M)[0]
        got = re.findall(r"Builder::new\(\)\s*\.name\(([^;]*?)\)\s*\.(?:spawn|stack_size)", text)
        # One without a name has that of the thread which started it, and its filter.
        assert len(re.findall(r"Builder::new\(\)\s*\.name\(", text)) == len(got), f"{f}: this search doesn't understand a name"
        for x in got:
            m = re.match(r'(?:format!\()?"([\w-]+?)(?:\{\w+\})?"', x)
            if m:
                out[m[1]] = f.name
            else:
                open_.append(f"{f.name}: {x}")
        for m in re.finditer(r'\b(?:' + "|".join(NAMED) + r')\("([\w-]+)",', text):
            out[m[1]] = f.name
    return out, open_


def unnamed(whose, root):
    """Every name of a thread in the code has a line in the table: one that was not alive in the capture would be missed otherwise."""
    out, open_ = names_in_code(root)
    known = {t for _, t in whose} | ELSEWHERE
    wrong = [f"{f} starts a thread `{n}` that the table does not know: which calls may it make?" for n, f in out.items() if n not in known]
    # The first threads have the name of their program.
    gone = known - set(out) - {"snowglob", "exe", "stub", "lane", "helper"}
    wrong += [f"nobody starts a thread `{n}` any more, or NAMED does not find who does" for n in sorted(gone)]
    # watchdog.rs `thread`, smp.rs `ask`, util.rs `crew`, http.rs `new_named`: with whose names is found above.
    if len(open_) != 4:
        wrong.append(f"names from elsewhere: {open_}, 4 expected; can NAMED find who gives them?")
    return wrong, len(out)


def table():
    calls, lets, roles, cur, whose, held = numbers(), {}, {}, None, {}, {}
    ELSEWHERE.clear()
    for n, line in enumerate((HERE / "table.txt").read_text().splitlines(), 1):
        line = line.split("#")[0].strip()
        if not line:
            continue
        if m := re.fullmatch(r"let (\w+) = (\w+)", line):
            lets[m[1]] = int(m[2], 0)
        elif m := re.fullmatch(r"role ([\w-]+): ([\w-]+)((?: [\w-]+)+)", line):
            cur = roles[m[1]] = {"name": m[1], "rules": [], "otherwise": None}
            for t in m[3].split():
                whose.setdefault((m[2], t), []).append(m[1])
        elif m := re.fullmatch(r"holds ([\w-]+):((?: (?:\d+|\*)=\w+)+)", line):
            held[m[1]] = {a: b for a, b in (x.split("=") for x in m[2].split())}
        elif m := re.fullmatch(r"elsewhere ([\w -]+): .+", line):
            ELSEWHERE.update(m[1].split())
        elif line.startswith("unasked "):
            continue  # kernel.py reads it
        elif m := re.fullmatch(r"as ([\w-]+)", line):
            cur["rules"], cur["otherwise"] = list(roles[m[1]]["rules"]), roles[m[1]]["otherwise"]
        elif m := re.fullmatch(r"otherwise (\w+)(?: (E\w+))?", line):
            cur["otherwise"] = 0x00050000 | getattr(errno, m[2]) if m[1] == "refuse" else RESULTS[m[1]]
        elif m := re.fullmatch(r"(\w+)(?: (E\w+))?: ([\w ]+?)(?: if (.+))?", line):
            r = 0x00050000 | getattr(errno, m[2]) if m[1] == "refuse" else RESULTS[m[1]]
            nrs = [int(c) if c.isdigit() else calls[c] for c in m[3].split()]
            assert len(nrs) == len(set(nrs)), f"table.txt:{n}: a call twice"
            cur["rules"].append((nrs, ast.parse(m[4], mode="eval").body if m[4] else None, r))
        else:
            raise SystemExit(f"table.txt:{n}: not understood: {line}")
    # A line that can never decide is a mistake of whoever wrote it.
    for role in roles.values():
        done = set()
        for nrs, cond, _ in role["rules"]:
            assert not done & set(nrs), f"table.txt: {role['name']}: a line behind one that always decides: {done & set(nrs)}"
            done |= set(nrs) if cond is None else set()
    return lets, roles, whose, {v: k for k, v in calls.items()}, held


def meaning(role, names):
    """What the table says, for every call."""
    r = z3.BitVecVal(role["otherwise"], 32)
    for nrs, cond, result in reversed(role["rules"]):
        # Bitwuzla does not take an `or` of one.
        c = z3.Or(*[bpf.NR == n for n in nrs]) if len(nrs) > 1 else bpf.NR == nrs[0]
        c = z3.And(c, term(cond, names)) if cond is not None else c
        r = z3.If(c, z3.BitVecVal(result, 32), r)
    return z3.If(bpf.ARCH == X86_64, r, z3.BitVecVal(role["otherwise"], 32))


def both(claim_fails):
    """None if there is no such call, for two solvers that share no code; else one."""
    s = z3.SolverFor("QF_BV")
    s.add(claim_fails)
    first = s.check()
    opts = bitwuzla.Options()
    opts.set(bitwuzla.Option.PRODUCE_MODELS, False)
    p = bitwuzla.Parser(bitwuzla.TermManager(), opts)
    p.parse("(set-logic QF_BV)\n" + s.to_smt2(), True, False)
    second = p.bitwuzla().check_sat()
    if {str(first), str(second).split(".")[-1].lower()} not in ({"sat"}, {"unsat"}):
        raise SystemExit(f"Z3 says {first}, Bitwuzla {second}")
    return s.model() if first == z3.sat else None


def differs(role, filters, names):
    """A call for which the host does something else than the table says. What comes with an `allow` has no meaning."""
    got = bpf.together([bpf.answer(f) for f in filters])
    want = meaning(role, names)
    whole = lambda x: z3.If(x & bpf.ACTION == RESULTS["allow"], z3.BitVecVal(RESULTS["allow"], 32), x)
    m = both(whole(got) != want)
    if m is None:
        return None
    v = lambda x: m.eval(x, model_completion=True).as_long()
    return {"nr": v(bpf.NR), "arch": v(bpf.ARCH), "ip": v(bpf.IP), "args": [v(a) for a in bpf.ARGS], "host": v(got), "table": v(want)}


def show(d, calls):
    word = lambda r: next((k for k, x in RESULTS.items() if x == r & bpf.ACTION), f"refuse {errno.errorcode.get(r & 0xffff, r & 0xffff)}" if r >> 16 == 5 else hex(r))
    who = calls.get(d["nr"], hex(d["nr"])) if d["arch"] == X86_64 else f"number {d['nr']} of architecture {d['arch']:#x}"
    return f"{who}({', '.join(hex(a) for a in d['args'])}) from {d['ip']:#x}: the host says {word(d['host'])}, the table {word(d['table'])}"


def consequences(lets, roles, calls):
    """What the lines about the helper are for. The host rounds a length up to whole pages, and the table does not say so."""
    names = lets | dict(zip(("a0", "a1", "a2", "a3", "a4", "a5"), bpf.ARGS)) | {"ip": bpf.IP}
    may = meaning(roles["helper"], names) == RESULTS["allow"]
    a, n = (z3.ZeroExt(WIDE - 64, x) for x in bpf.ARGS[:2])
    end = a + ((n + 4095) & ~z3.BitVecVal(4095, WIDE))
    host_takes = a & 4095 == 0
    yield "what the helper changes ends below LIMIT, also with the length rounded up", both(z3.And(may, host_takes, z3.UGT(end, lets["LIMIT"])))
    yield "the helper asks for nothing but mmap, munmap and mprotect", both(z3.And(may, *[bpf.NR != n for n, c in calls.items() if c in ("mmap", "munmap", "mprotect")]))


def threads(got, whose):
    """Which role each thread has: a name that the table does not know is an error."""
    out = {}
    for t in got:
        # capture.py leaves out only threads that ended; one without a name lived, and no line is for it. Not even in a confined process.
        if not t["thread"]:
            raise SystemExit(f"thread {t['tid']} of a process `{t['process']}` has no name: which calls may it make?")
        name = "stub" if "memfd" in t["thread"] else re.sub(r"\d+$", "", t["thread"]).rstrip("-")
        if t["process"] == "stub":
            # All threads of a confined process have one name. Which filter a thread has decides which line it must meet, so what is
            # checked here is that there is exactly one helper, and that it is not the first thread, which runs guest code.
            name = part(t)
        rs = whose.get((t["process"], name))
        if not rs:
            raise SystemExit(f"the table does not know the thread `{t['thread']}` of a process `{t['process']}`: which calls may it make?")
        assert len(rs) == 1, rs
        out.setdefault((rs[0], json.dumps(t["filters"]), t["pid"] if t["process"] != "stub" else 0, json.dumps(t["places"])), []).append(t)
    for pid in {t["pid"] for t in got if t["process"] == "stub"}:
        helpers = [t for k, v in out.items() for t in v if k[0] == "helper" and t["pid"] == pid]
        assert len(helpers) == 1 and helpers[0]["tid"] != pid, f"process {pid} has {len(helpers)} helpers"
    return out


def part(t):
    """Which thread of a confined process `t` is, by its filters: the helper's is the only one that stops at 111. With `--multi` the starter's is below these."""
    return "helper" if len(t["filters"]) >= 3 and any(i[3] == 111 for i in t["filters"][1]) else "lane"


def descriptors(got, held):
    """That each thread of the confined processes holds what the table says, that all threads of one have a pipe in common, and that no two
    tenants have a file in common. Nor two processes a pipe."""
    files, pipes, common = {}, {}, {}
    for t in got:
        what = f"stub-{part(t)}" if t["process"] == "stub" else t["process"]
        if what in held:
            may, has = held[what], {k: v[0] for k, v in t["holds"].items()}
            if {k: v for k, v in has.items() if v != may.get("*")} != {k: v for k, v in may.items() if k != "*"}:
                yield f"thread {t['tid']} of process {t['pid']}, {what}, holds {has}"
            if t["process"] == "stub":
                mine = {inode for name, inode in t["holds"].values() if name == "pipe"}
                common[t["pid"]] = common.get(t["pid"], mine) & mine
            for name, inode in t["holds"].values():
                if name in ("pipe", "pidfd") and pipes.setdefault((name, inode), t["pid"]) != t["pid"]:
                    yield f"process {t['pid']}, {t['process']}, has a {name} in common with {pipes[name, inode]}"
            # The parent of the confined processes is one per server.
            files.setdefault(t["pid"] if t["process"] == "stub-parent" else t["parent"], set()).update(v[1] for v in t["holds"].values())
    for pid, both in common.items():
        # procs.rs, `gone`: that this pipe is closed says that no thread is left, so the process' place may be used again.
        if len(both) != 1:
            yield f"process {pid}: {len(both)} pipes that all of its threads have, 1 expected"
    seen = [f for fs in files.values() for f in fs]
    if len(files) < 2 or len(seen) != len(set(seen)):
        yield f"files of {len(files)} servers, {len(seen) - len(set(seen))} of them shared"


def prove(got):
    lets, roles, whose, calls, held = table()
    bad, seen, t0 = 0, set(), time.time()
    for (name, filters, pid, places), ts in threads(got, whose).items():
        role, filters = roles[name], json.loads(filters)
        seen.add(name)
        if not filters:
            ok, why = False, "has no filter"
        else:
            names = lets | dict(zip(("a0", "a1", "a2", "a3", "a4", "a5"), bpf.ARGS)) | {"ip": bpf.IP, "OWN": pid or ts[0]["pid"]} | json.loads(places)
            d = differs(role, filters, names)
            ok, why = d is None, f"{' and '.join(str(len(f)) for f in filters)} instructions" if d is None else show(d, calls)
        bad += not ok
        print(f"{'ok   ' if ok else 'WRONG'} {name}: {len(ts)} threads ({' '.join(sorted({t['thread'] for t in ts}))[:60]}): {why}", flush=True)
    for name in roles.keys() - seen:
        bad += 1
        print(f"WRONG {name}: no such thread was there")
    for what, m in consequences(lets, roles, calls):
        bad += m is not None
        print(f"{'ok   ' if m is None else 'WRONG'} {what}{'' if m is None else f': {m}'}")
    wrong = list(descriptors(got, held))
    bad += len(wrong)
    print("ok    confined processes hold the descriptors of the table, and none of another server's" if not wrong else "\n".join(f"WRONG {w}" for w in wrong))
    wrong, n = unnamed(whose, HERE.parent.parent)
    bad += len(wrong)
    print(f"ok    all {n} names that the code gives to threads have a line" if not wrong else "\n".join(f"WRONG {w}" for w in wrong))
    there = {(t["process"], re.sub(r"\d+$", "", t["thread"]).rstrip("-")) for t in got}
    print("      in the table by reading only, as none lived:", " ".join(sorted(t for p, t in whose if (p, t) not in there and "stub" not in p)))
    print(f"      {time.time() - t0:.0f} s")
    return bad


def plant(got):
    """The three faults of the plan and more, in the programs as the host had them; for the first ones README.md says how they were
    built into the product as well."""
    lets, roles, whose, calls, held = table()
    groups = threads(got, whose)
    JEQ, JGE, RET = 0x15, 0x35, 0x06

    def put(f, i, *new):
        f[i:i + len(new)] = [list(x) for x in new]

    def first(f, *want):
        return next(i for i in range(len(f)) if all(w is None or w == g for w, g in zip(want, f[i])))

    def call(f, nr):
        return first(f, JEQ, None, None, nr)

    def jump(f, nr):
        """In a filter that halves: the place where the calls from `nr` on are told from those before."""
        return first(f, JGE, None, None, nr)

    def more(f, nr):
        i = call(f, at["getcpu"])
        f[i:i] = [[JEQ, 0, 1, nr], [RET, 0, 0, RESULTS["allow"]]]

    at = {v: k for k, v in calls.items()}
    faults = [
        ("helper", "the end of a range not looked at, only start and length", lambda f: put(f[0], 9, (0x05, 0, 0, 18))),
        ("helper", "no carry from the lower halves", lambda f: put(f[0], 15, (0x00, 0, 0, 0))),
        ("helper", "a range one byte longer", lambda f: put(f[0], 27, (JEQ, 0, 0, 0))),
        ("helper", "any descriptor", lambda f: put(f[0], 38, (0x05, 0, 0, 0))),
        ("helper", "the upper half of the rights not looked at", lambda f: put(f[0], 40, (0x05, 0, 0, 0))),
        ("helper", "the architecture forgotten", lambda f: put(f[0], 1, (0x05, 0, 0, 0))),
        ("lane", "the architecture forgotten", lambda f: [put(x, 1, (0x05, 0, 0, 1)) for x in (f[0], f[2])]),
        ("lane", "our stop from another address", lambda f: put(f[0], 8, (JEQ, 3, 2, f[0][8][3] + 2))),
        ("lane", "the upper half of the address not looked at", lambda f: put(f[0], 13, (0x05, 0, 0, 1))),
        ("lane", "the return from a signal allowed anywhere", lambda f: put(f[0], 10, (0x05, 0, 0, 1))),
        ("lane", "a stop that goes to the host", lambda f: put(f[1], 4, (RET, 0, 0, RESULTS["allow"]))),
        ("zygote", "the architecture forgotten", lambda f: put(f[0], 1, (0x05, 0, 0, 1))),
        ("zygote", "one call more", lambda f: put(f[0], call(f[0], at["wait4"]), (JEQ, 0, 1, at["openat"]))),
        ("zygote", "processes with namespaces of their own", lambda f: put(f[0], call(f[0], at["clone"]) + 1, (0x05, 0, 0, 3))),
        ("zygote", "any signal", lambda f: put(f[0], call(f[0], at["pidfd_send_signal"]) + 2, (0x05, 0, 0, 0))),
        ("server", "the architecture forgotten", lambda f: put(f[0], 1, (0x05, 0, 0, 1))),
        ("server", "one call more", lambda f: more(f[0], at["ptrace"])),
        ("server", "code from files", lambda f: put(f[0], call(f[0], at["mmap"]) + 2, (0x05, 0, 0, 3))),
        ("image-starter", "the architecture forgotten", lambda f: put(f[0], 1, (0x05, 0, 0, 1))),
        ("image-starter", "one call more", lambda f: more(f[0], at["ptrace"])),
        # The next two are of a reviewer (a review of f9f3c543), planted without the author's knowledge.
        ("image-starter", "every call it doesn't name is allowed", lambda f: put(f[0], max(i for i in range(len(f[0])) if f[0][i][0] == RET and f[0][i][3] == RESULTS["kill"]), (RET, 0, 0, RESULTS["allow"]))),
        ("image-starter", "clone3 refused with another errno", lambda f: put(f[0], next(i for i in range(len(f[0])) if f[0][i][0] == RET and f[0][i][3] == 0x50000 | errno.ENOSYS), (RET, 0, 0, 0x50000 | errno.EPERM))),
        # Without its own filter it would have only the starter's, which allows new processes and any signal.
        ("image-helper", "its own filter missing", lambda f: f.pop(0)),
        # Of the reviewer, too (a review of c32eea30).
        ("image-helper", "its own filter lets through what it would kill", lambda f: [put(f[0], i, (RET, 0, 0, RESULTS["allow"])) for i in range(len(f[0])) if f[0][i][0] == RET and f[0][i][3] == RESULTS["kill"]]),
        ("image-helper", "one call more", lambda f: [more(x, at["ptrace"]) for x in f]),
        ("launcher", "one call more", lambda f: more(f[0], at["ptrace"])),
        ("launcher", "any signal", lambda f: put(f[0], call(f[0], at["kill"]) + 2, (0x05, 0, 0, 0))),
        ("launcher", "processes with namespaces of their own", lambda f: put(f[0], call(f[0], at["clone"]) + 2, (0x05, 0, 0, 1))),
        ("starter", "the architecture forgotten", lambda f: put(f[0], 1, (0x05, 0, 0, 1))),
        ("starter", "the number before a range", lambda f: put(f[0], jump(f[0], at["execve"]), (JGE, *f[0][jump(f[0], at["execve"])][1:3], at["execve"] - 1))),
        ("starter", "what it doesn't name ends the process", lambda f: [put(f[0], i, (RET, 0, 0, RESULTS["kill"])) for i in range(len(f[0])) if f[0][i][0] == RET and f[0][i][3] == 0x50000 | errno.ENOSYS]),
        ("front", "a connection to somebody", lambda f: more(f[0], at["connect"])),
        ("server", "clocks of another process", lambda f: put(f[0], call(f[0], at["clock_gettime"]) + 2, (0x05, 0, 0, 1))),
        ("server-guest", "the processors of another process", lambda f: [put(x, call(x, at["sched_getaffinity"]) + 2, (0x05, 0, 0, 1)) for x in f]),
        ("server", "one call more, by its number for x32", lambda f: more(f[0], at["getcpu"] | 1 << 30)),
        ("server", "signals to a neighbour", lambda f: put(f[0], call(f[0], at["tgkill"]) + 2, (0x05, 0, 0, 1))),
        ("server", "a descriptor for any process", lambda f: more(f[0], at["pidfd_open"])),
        ("server", "signals by such a descriptor", lambda f: more(f[0], at["pidfd_send_signal"])),
        ("server-guest", "who is at the other end of a socket", lambda f: [put(x, call(x, at["getsockopt"]) + 2, (0x05, 0, 0, 1)) for x in f]),
        ("server", "new processes", lambda f: put(f[0], call(f[0], at["clone"]) + 2, (0x05, 0, 0, 1))),
        ("server-guest", "opening files not refused", lambda f: f.pop(0)),
        ("server-guest", "another errno", lambda f: put(f[0], next(i for i in range(len(f[0])) if f[0][i][0] == JEQ and f[0][i][3] == at["lseek"]) + 1, (RET, 0, 0, 0x50000 | 1))),
        # In both filters: a fault in one is caught by the other, and that is not one.
        ("front-door", "code in memory", lambda f: [put(x, call(x, at["mprotect"]) + 2, (0x05, 0, 0, 1)) for x in f]),
        ("broker", "any kind of netlink", lambda f: put(f[0], call(f[0], at["socket"]) + 6, (0x05, 0, 0, 0))),
        ("broker", "who is at the other end of a socket", lambda f: put(f[0], call(f[0], at["getsockopt"]) + 2, (0x05, 0, 0, 1))),
        ("broker", "code from files", lambda f: put(f[0], call(f[0], at["mmap"]) + 2, (0x05, 0, 0, 1))),
        ("broker", "the limits of another process", lambda f: put(f[0], call(f[0], at["prlimit64"]) + 2, (0x05, 0, 0, 0))),
        ("broker", "an owner for a descriptor", lambda f: put(f[0], call(f[0], at["fcntl"]) + 2, (JEQ, 0, 1, 8))),
    ]
    bad = 0
    for name, what, change in faults:
        # Of those of both runs the last: without the starter's filter below, where there is one without.
        (_, filters, pid, places), ts = [(k, v) for k, v in groups.items() if k[0] == name][-1]
        f = json.loads(filters)
        change(f)
        assert f != json.loads(filters), what
        names = lets | dict(zip(("a0", "a1", "a2", "a3", "a4", "a5"), bpf.ARGS)) | {"ip": bpf.IP, "OWN": pid or ts[0]["pid"]} | json.loads(places)
        d = differs(roles[name], f, names)
        bad += d is None
        print(f"{'ok   ' if d else 'WRONG'} {name}, {what}: {show(d, calls) if d else 'not found'}", flush=True)
    helpers, lanes = ([t for t in got if t["process"] == "stub" and part(t) == p] for p in ("helper", "lane"))
    one, other, lane = helpers[0], helpers[-1], next(t for t in lanes if t["pid"] == helpers[0]["pid"])
    ends = {v[1] for v in one["holds"].values()} & {v[1] for v in lane["holds"].values()}
    for what, of, h in (
        ("a descriptor more", one, one["holds"] | {"4": ["ctl", 0]}),
        ("the frames of another tenant", one, one["holds"] | {"3": other["holds"]["3"]}),
        ("the bells of another process", one, other["holds"] | {"3": one["holds"]["3"]}),
        ("the frames in a thread that runs guests", lane, lane["holds"] | {"3": one["holds"]["3"]}),
        ("a thread without the pipe that ends the process", lane, {k: v for k, v in lane["holds"].items() if v[1] not in ends}),
    ):
        w = list(descriptors([t | {"holds": h} if t["tid"] == of["tid"] else t for t in got], held))
        bad += not w
        print(f"{'ok   ' if w else 'WRONG'} {what}: {w[0] if w else 'not found'}")
    # A living thread without a name, as capture.py keeps it: it must not pass for any. A confined one's role comes from its filters.
    for kind in ("stub", "server"):
        i = next(i for i, t in enumerate(got) if t["process"] == kind)
        try:
            threads([dict(t, thread="") if j == i else t for j, t in enumerate(got)], whose)
            print(f"WRONG a thread without a name, of a {kind}: taken")
            bad += 1
        except SystemExit as e:
            print(f"ok    a thread without a name, of a {kind}: {e}")
    for what, w in ("a thread without a line", {k: v for k, v in whose.items() if k[1] != "socket-op"}), ("a line without a thread", whose | {("server", "ghost"): []}):
        w = unnamed(w, HERE.parent.parent)[0]
        bad += len(w) != 1
        print(f"{'ok   ' if len(w) == 1 else 'WRONG'} {what}: {w[0] if w else 'not found'}")
    return bad


if __name__ == "__main__":
    got = json.loads(Path(sys.argv[1]).read_text())
    sys.exit(bool(plant(got) if "--plant" in sys.argv else prove(got)))
