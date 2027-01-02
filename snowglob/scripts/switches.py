#!/usr/bin/env python3
"""No switch that takes a protection away is in the product: PK_NOLIMBO=1 in the environment of a server must do nothing.

usage: switches.py [--plant | --program FILE]

Such switches are for the controls of the tests and for measurements. Only `snowglob_flake::switch` reads them, and only in builds with the feature
`hostile`. As a name doesn't tell what it does (SNOWGLOB_NO_PAUSE got past a check that looked for PK_), everything the product reads from its
environment in another way has to be in the list SETTINGS below, with its reason. Without arguments: no source reads anything else, or hides a
name from this check. --plant is the control: each way of asking, put into a copy, must be found. --program looks into a program that was
built: no name that the door is asked for may be in it.
"""
import glob, os, re, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Not the product: tools for tests and measurements, never delivered. They have switches of their own.
TOOLS = {"pk", "agent", "lab"}
DOOR = ("crates/flake/src/lib.rs", "std::env::var(name)")
NAME = r'"(?:PK|NK|IM)_[A-Z0-9_]+"'
# How a name may stand in the code: in the hand of the door, or of a function that does nothing but ask the door (`slots::fault`, `v` in `tune`).
# Or a test gives it to a program that it starts.
ASKS = re.compile(r'\b(?:switch|fault|v)\(\s*$|\.env\(\s*$')
ASKED = re.compile(r'\b(?:switch|fault|v)\(\s*"([A-Za-z0-9_]+)"')
# What whoever runs a server or the command line may set, and why it takes no protection from anybody.
SETTINGS = {
    "HOME": "where the data lies if nothing says so",
    "XDG_DATA_HOME": "the same",
    "LISTEN_PID": "the socket that systemd hands over",
    "LISTEN_FDS": "the same",
    "SSL_CERT_FILE": "the certificates that count, as for other programs",
    "RUST_BACKTRACE": "more words after a fault",
    "SNOWGLOB_ENGINE": "as --engine",
    "SNOWGLOB_URL": "the server that `snowglob run` talks to",
    "SNOWGLOB_API_KEY": "the key for it",
    "SNOWGLOB_DOCKER_MIRROR": "where images come from",
    "SNOWGLOB_PROXY_GUARDS": "the operator's word that a proxy of theirs refuses private addresses (OPERATING.md): theirs to give",
    "SNOWGLOB_DEBUG_TIMEOUTS": "more words about calls that end",
}
READS = re.compile(r'\benv::(?:var|var_os)\s*\(\s*"([^"]*)"')
# Reading by a name that isn't written there would go around the check.
OTHER = re.compile(r'\benv::(?:var|var_os|vars|vars_os)\s*\(\s*(?!")|\bgetenv\b|\b(?:self|curproc)/environ\b|\blibc::environ\b|\bsnowglob_flake::switch\b(?!\(\s*")')
# Another name for the function would, too.
ALIAS = re.compile(r'\benv::\{[^}]*\bvars?(?:_os)?\b|\benv::vars?(?:_os)?\b(?!\s*\()|\benv\s+as\b|\benv::\*')
# Where that is right, and why. A constant of the same file is seen: a switch there is found as a name.
CERTS = 'c.env_clear().envs(["SSL_CERT_FILE", "SSL_CERT_DIR"].iter().filter_map(|k| Some((*k, std::env::var_os(k)?))));'
FREE = {
    DOOR: "the door itself",
    ("crates/flurry/src/slots_native.rs", "snowglob_flake::switch(name).is_ok()"): "`fault`, whose callers are looked at",
    ("crates/storage/src/shared.rs", 'cfg!(feature = "hostile") && *on.get_or_init(|| snowglob_flake::switch(name).is_ok())'): "`fault`, the same",
    ("crates/flurry/src/smp.rs", "let v = |n: &str, d: u64| snowglob_flake::switch(n).ok().and_then(|v| v.parse().ok()).unwrap_or(d);"): "`v`, the same",
    ("crates/noise.rs", "std::env::var(name).ok().map(|v| v.parse().unwrap_or_else(|_| panic!(\"{name} is no number\")))"): "how much noise a test makes: every crate compiles it in for tests only (`OUTSIDE`)",
    # Two names are in the same line.
    ("crates/net/src/process.rs", CERTS): "the certificates",
    ("crates/base-server/src/outbound.rs", CERTS): "the certificates",
}


# A crate compiles in a file that lies beside the crates. Those files are for tests, so a program may not have them.
OUTSIDE = re.compile(r'#\[path = "(?:\.\./)+(\w+\.rs)"\]')


def code(text):
    """Without comments, each line in its place."""
    return "\n".join(re.sub(r"(^|\s)//.*", "", l) for l in text.split("\n"))


def shipped(text):
    """Without modules of tests, which no program has in it: each line in its place. rustfmt sets their end."""
    out, end = [], None
    lines = text.split("\n")
    for i, l in enumerate(lines):
        if end is None and re.match(r"\s*(pub )?mod \w+ \{$", l) and lines[i - 1].strip() == "#[cfg(test)]":
            end = re.match(r"\s*", l)[0] + "}"
        out.append(l if end is None else "")
        if l == end:
            end = None
    return "\n".join(out)


def sources(root):
    """The product's sources: those of the crates, and the files beside them, which crates compile in by `#[path]`."""
    for f in sorted(glob.glob(os.path.join(root, "crates/*/src/**/*.rs"), recursive=True) + glob.glob(os.path.join(root, "crates/*.rs"))):
        f = os.path.relpath(f, root)
        if f.split("/")[1] not in TOOLS:
            yield f, open(os.path.join(root, f)).read()


def wrong(files):
    bad = []
    for f, text in files:
        text = code(text)
        line = lambda at: text.count("\n", 0, at) + 1
        for m in re.finditer(NAME, text):
            if not ASKS.search(text[: m.start()]):
                bad.append((f, line(m.start()), f"{m[0]} isn't asked for through snowglob_flake::switch"))
        text = shipped(text)
        for m in [*OTHER.finditer(text), *ALIAS.finditer(text)]:
            l = text.split("\n")[line(m.start()) - 1].strip()
            if (f, l) not in FREE:
                bad.append((f, line(m.start()), f"reads the environment by a name that this check can't see: {l}"))
        for m in OUTSIDE.finditer(text):
            l = text.split("\n")
            if l[line(m.start()) - 2].strip() != "#[cfg(test)]":
                bad.append((f, line(m.start()), f"{m[1]} is for tests, and a program would have it: put #[cfg(test)] in the line above"))
        for m in READS.finditer(text):
            if m[1] not in SETTINGS:
                bad.append((f, line(m.start()), f"{m[1]} is read from the environment: through snowglob_flake::switch if it is for tests, else name it in SETTINGS"))
    return bad


def program(path):
    """The names in a built program. Debug symbols count, too: a name there is a name in the code."""
    texts = [code(t) for _, t in sources(ROOT)]
    known = {m[1:-1] for t in texts for m in re.findall(NAME, t)} | {m for t in texts for m in ASKED.findall(t)}
    if len(known) < 40:
        sys.exit(f"only {len(known)} switches in the sources: this check looks for the wrong thing")
    data = open(path, "rb").read()
    return sorted(n for n in known if n.encode() in data)


if "--program" in sys.argv:
    path = sys.argv[sys.argv.index("--program") + 1]
    if got := program(path):
        sys.exit(f"{path} has {len(got)} switches of tests in it: {' '.join(got)}")
    print(f"{path}: no switch of the tests is in it")
elif "--plant" in sys.argv:
    ways = [
        'fn a() -> bool { std::env::var("PK_NOWALL").is_ok() }',
        'fn a() -> bool { std::env::var_os("NK_NOWALL").is_some() }',
        'fn a() -> bool { std::env::var_os("SNOWGLOB_NO_WALL").is_some() }',
        'fn a() -> bool { std::env::var("NOWALL").is_ok() }',
        'const N: &str = "PK_NOWALL";',
        'const N: &str = "SNOWGLOB_NO_WALL";\nfn a() -> bool { std::env::var_os(N).is_some() }',
        'fn a() -> bool { ["SNOWGLOB_NO_WALL"].map(std::env::var_os)[0].is_some() }',
        'use std::env::var_os;\nfn a() -> bool { var_os("SNOWGLOB_NO_WALL").is_some() }',
        'use std::env::{args, var_os as v};',
        'use std::env as e;',
        'fn a() -> bool { ["SNOWGLOB_NO_WALL"].map(|n| snowglob_flake::switch(n))[0].is_ok() }',
        '#[cfg(test)]\nmod t {\n}\nfn a() -> bool { std::env::var("SNOWGLOB_NO_WALL").is_ok() }',
        'fn a(n: &str) -> bool { std::env::var(n).is_ok() }',
        'fn a() -> bool { std::env::vars().any(|v| v.0.starts_with("PK")) }',
        "fn a() -> bool { unsafe { !libc::getenv(N.as_ptr()).is_null() } }",
        '#[path = "../../noise.rs"]\nmod planted;',
    ]
    clean = wrong(sources(ROOT))
    # In a copy of the sources, so that the search for the files is tried and not only the patterns: a file beside the crates,
    # which several of them compile in (`#[path = "../../noise.rs"]`), and one of a crate.
    for f in ("crates/noise.rs", "crates/planted.rs", "crates/flake/src/arena.rs"):
        with tempfile.TemporaryDirectory() as d:
            for g, text in sources(ROOT):
                os.makedirs(os.path.dirname(os.path.join(d, g)), exist_ok=True)
                open(os.path.join(d, g), "w").write(text)
            old = open(os.path.join(ROOT, f)).read() if os.path.exists(os.path.join(ROOT, f)) else ""
            open(os.path.join(d, f), "w").write(old + "\n" + ways[2] + "\n")
            if f not in {b[0] for b in wrong(sources(d)) if b not in clean}:
                sys.exit(f"the control: not found in {f}, which was changed on disk: {ways[2]}")
    for w in ways:
        for f, text in sources(ROOT):
            if f in ("crates/flake/src/arena.rs", "crates/base-server/src/main.rs") and len(wrong([(f, text + "\n" + w + "\n")])) <= len([b for b in clean if b[0] == f]):
                sys.exit(f"the control: not found in {f}: {w}")
    print(f"the control: each of {len(ways)} ways to ask is found")
else:
    bad = wrong(sources(ROOT))
    for f, l, why in bad:
        print(f"{f}:{l}: {why}")
    if bad:
        sys.exit("see scripts/switches.py")
    print("only snowglob_flake::switch reads switches of the tests")
