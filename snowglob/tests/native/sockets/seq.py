#!/usr/bin/env python3
"""seq.py SEED COUNT [-j N] [-k KIND] [-m MAX]: random sequences of socket calls, natively and in snowglob, compared; differences are shrunk to the shortest sequence that still shows them.
seq.py -f FILE: the sequences of a file, both outputs side by side. PK: the program under test, ROOT: a root with bin/seq, NSRUN: the native runner. SEQ_LATE=1, a control: snowglob always gives the answer that Linux gives rarely (see `either`). Differences allowed for a reason: `allowed`."""
import argparse, collections, errno, functools, os, pathlib, random, re, socket, subprocess, sys, tempfile, time
from concurrent.futures import ThreadPoolExecutor
S = pathlib.Path(os.environ.get("WORK", "/tmp/snowglob-sockets")); H = pathlib.Path(__file__).resolve().parent
PK = os.environ.get("PK", str(H.parent.parent.parent / "target/release/pk")); ROOT = os.environ.get("ROOT", str(S / "root")); NSRUN = os.environ.get("NSRUN", str(S / "nsrun"))
KINDS = ["tcp", "udp", "stream", "dgram", "seqpacket", "mixed", "wait"]
IN, PRI, OUT, RDHUP, ET, ONESHOT = 1, 2, 4, 0x2000, 1 << 31, 1 << 30
PEEK, WAITALL, TRUNC, DONTWAIT, NOSIGNAL, MORE, ERRQ = 2, 0x100, 0x20, 0x40, 0x4000, 0x8000, 0x2000
OPTS, CHANCE = 27, 0
def gen(rnd, kind):
    """One sequence: a list of lines."""
    o = []; w = rnd.choice; R = rnd.random; add = lambda *a: o.append(" ".join(map(str, a)))
    waits = kind == "wait"; k = w(KINDS[:5]) if waits else kind if kind != "mixed" else None; nb = lambda: int(R() < .8)
    fam = lambda k: {"tcp": (2, 1), "udp": (2, 2), "stream": (1, 1), "dgram": (1, 2), "seqpacket": (1, 5)}[k]
    pick = lambda: k or w(KINDS[:5])
    def addr(f=None):
        if f is None: f = 1 if k in ("stream", "dgram", "seqpacket") else 2 if k else w((1, 2))
        x = R()
        if x < .04: return (w(range(10)), rnd.randrange(3))
        if x < .3: return (w((10, 10, 11)), slot())
        return (w((0, 0, 0, 0, 1, 1, 2, 3, 4, 5)), rnd.randrange(3)) if f == 2 else (w((6, 7, 7, 7, 9)), rnd.randrange(3))
    live = set()
    def slot(): return w(sorted(live)) if live and R() < .97 else rnd.randrange(10)
    def sock(s, k): add("sock", s, *fam(k), nb()); live.add(s)
    def setup():
        q = pick(); f, t = fam(q); x = R()
        if q == "udp" or q == "dgram":
            for s in (0, 1, 2)[:w((2, 2, 3))]: sock(s, q)
            if f == 1: add("bind", 0, w((6, 7)), 0); R() < .5 and add("bind", 1, 7, 1)
            else: add("bind", 0, w((0, 1)), 0); R() < .4 and add("bind", 1, 0, 1)
            if R() < .6: add("connect", 1, 10, 0)
            if R() < .2: add("connect", 0, 10, 1)
        elif f == 1 and x < .5: add("pair", 0, 1, t, nb()); live.update((0, 1))
        else:
            sock(0, q); add("bind", 0, *((w((0, 1)), 0) if f == 2 else (w((6, 7)), 0))); add("listen", 0, w((0, 1, 5, 5, 5))); sock(1, q); add("connect", 1, 10, 0)
            if R() < .8: add("accept", 0, 2, nb()); live.add(2)
    if not waits and R() < .9: setup()
    if R() < .15: sock(3, pick())
    size = lambda: w((0, 1, 10, 100, 100, 1000, 3000)) if R() < .97 else w((9000, 60000, 65507, 65508, 70000))
    def one():
        s = slot(); x = R() * 100
        if x < 22:
            fl = 0
            if R() < .15: fl |= w((DONTWAIT, NOSIGNAL, NOSIGNAL, MORE, 1 if R() < .1 else 0))
            v = w((0, 0, 0, 0, 1, 2, 3, 3, 4, 5, 6, 7, 8)); a = addr() if R() < (.4 if k in ("udp", "dgram", None) else .07) else (-1, 0)
            e = {4: slot(), 5: rnd.randrange(4), 6: w((0, 100, 500, 1000)), 7: w((1, 2, 33, 64, 100)), 8: w((0, 0, 5))}.get(v, 0); add("send", s, v, size(), fl, *a, e)
        elif x < 44:
            fl = 0
            if R() < .3: fl |= w((PEEK, PEEK, WAITALL, TRUNC, DONTWAIT, ERRQ, ERRQ, PEEK | TRUNC, 1 if R() < .1 else 0))
            keep = rnd.randrange(4, 8) if R() < .5 else -1; live.add(keep) if keep >= 0 else 0; add("recv", s, w((0, 0, 1, 2, 3, 3, 3, 4)), w((0, 1, 5, 50, 100, 2000, 100000)), fl, keep)
        elif x < 50: add("shutdown", s, w((0, 1, 1, 2, 2)) if R() < .97 else 3)
        elif x < 56: add("close", s); live.discard(s)
        elif x < 58: t = rnd.randrange(10); add("dup", s, t); live.add(t)
        elif x < 60: t = rnd.randrange(8); sock(t, pick())
        elif x < 61: a, b = rnd.sample(range(8), 2); add("pair", a, b, w((1, 2, 5)), nb()); live.update((a, b))
        elif x < 64: add("bind", s, *addr())
        elif x < 66: add("listen", s, w((0, 1, 5, -1)))
        elif x < 71: add("connect", s, *addr())
        elif x < 74: t = rnd.randrange(8); add("accept", s, t, nb()); live.add(t)
        elif x < 80: add("ep", w((1, 1, 1, 2, 3)), s, hex(w((IN, IN | OUT, IN | OUT | RDHUP, IN | PRI | RDHUP, OUT, 0)) | w((0, ET, ET, ONESHOT))))
        elif x < 86: add("epwait", 0 if R() < .9 else 3)
        elif x < 88: add("fill", s, w((100, 1000, 5000)) if R() < .8 else 1)
        elif x < 90: add("drain", s, w((-1, slot(), slot())))
        elif x < 92: add("set", s, rnd.randrange(OPTS), w((0, 1, 1, 1, 100, 1000, 5000)))
        elif x < 94: add("get", s, rnd.randrange(OPTS) if R() < .5 else 20)
        elif x < 95: add("linger", s, w((0, 1)), 0)
        elif x < 97: add("name", s, w((0, 1)))
        elif x < 98: add("inq", s)
        elif x < 98.3: add("unlink", 0, rnd.randrange(3))
        elif x < 98.8: add("nb", s, w((0, 1)))
        else:
            add("bg", *w((("recv", s, 0, 100, 0), ("recv", s, 3, 100, 0), ("accept", s, 9, 1), ("poll", s, w((IN, IN | RDHUP, OUT, 0)), 1000), ("epwait", 1000), ("connect", s, 10, 0), ("send", s, 0, 100, 0))))
            for _ in range(w((1, 1, 2))): one()
            add("join")
    if waits:
        # Somebody waits, and somebody else does what ends the waiting: whether the wake-up comes. (With PK_LOSTWAKE=1 the other kinds hardly notice that none does.)
        setup(); con = k not in ("udp", "dgram"); tcp = fam(k)[0] == 2
        for _ in range(w((2, 3, 4))):
            for _ in range(w((0, 0, 1))): one()
            a, b = w(((0, 1), (1, 0), (1, 2), (2, 1))); x = R(); give = lambda: add("send", a, 0, w((1, 10, 100)), 0, *((10, b) if not con and R() < .7 else (-1, 0)), 0)
            if x < .3: add("bg", "recv", b, w((0, 0, 3)), 100, w((0, 0, 0, PEEK, WAITALL)), -1); w((give, give, give, lambda: add("shutdown", a, w((1, 2))), lambda: add("shutdown", b, w((0, 2))), lambda: add("close", a)))()
            elif x < .5: add("bg", "poll", b, w((IN, IN | RDHUP, IN | OUT, RDHUP, 0)), 1000); w((give, give, lambda: add("shutdown", a, w((1, 2))), lambda: add("close", a)))()
            elif x < .7: add("ep", 1, b, hex(w((IN, IN | RDHUP, IN | OUT)) | w((0, ET, ONESHOT)))); add("epwait", 0); add("bg", "epwait", 1000); w((give, give, lambda: add("shutdown", a, w((1, 2))), lambda: add("close", a)))()
            elif x < .85 and con: add("bg", *w((("accept", 0, 9, 1), ("poll", 0, IN, 1000)))); sock(4, k); w((lambda: add("connect", 4, 10, 0), lambda: add("connect", 4, 10, 0), lambda: add("shutdown", 0, w((0, 2)))))()
            else: add("nb", a, 1); add("fill", a, 1000); add("bg", *w((("send", a, 0, 100, 0), ("poll", a, OUT, 1000)))); w((lambda: add("drain", b, -1), lambda: add("drain", b, -1), lambda: add("close", b), lambda: add("shutdown", b, 2)))()
            add("join")
        return o
    for _ in range(rnd.randrange(3, 22)): one()
    return o
def text(seqs): return "".join(f"#{i}\n" + "".join(l + "\n" for l in s) + ".\n" for i, s in seqs)
def norm(kind, l): return l
def run(seqs, cpu=0, sides=("native", "snowglob"), secs=60):
    """{number: lines} for each side."""
    d = pathlib.Path(tempfile.mkdtemp(dir=f"{ROOT}/in")); (d / "f").write_text(text(seqs)); out = []; rel = f"/in/{d.name}/f"
    for side in sides:
        c = ["taskset", "-c", str(cpu)] + ([NSRUN, ROOT] if side == "native" else [PK, "run", ROOT, "1", "--"]) + ["/bin/seq", rel, "late" if side == "snowglob" and os.environ.get("SEQ_LATE") else "flush"]
        with open(d / side, "wb") as f, open(d / "err", "wb") as e:
            try: p = subprocess.run(c, stdout=f, stderr=e, timeout=secs); rc = p.returncode
            except subprocess.TimeoutExpired: rc = "timeout"
        r = {}; cur = None
        for l in (d / side).read_text(errors="replace").splitlines():
            if l.startswith("#"): cur = r[int(l[1:])] = []
            elif cur is not None and " -> " in l: cur.append(l)
        if rc: print(f"{side}: {rc}", (d / "err").read_text(errors="replace")[-300:], "last sequence", max(r, default=None), file=sys.stderr)
        out.append(r)
    for f in d.iterdir(): f.unlink()
    d.rmdir(); return out
def differ(a, b): return next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), None if len(a) == len(b) else min(len(a), len(b)))
@functools.cache
def one_way():
    """Does this host refuse connect on a socket that has listened? Linux doesn't (6.8.0 and 7.0.0 tried, 6.18 by its source), but a 6.18.44 of a cloud machine did (#278). `main` says it aloud; elsewhere nothing is allowed for it."""
    with socket.socket() as l, socket.socket() as s:
        l.bind(("127.0.0.1", 0)); l.listen(); s.listen(); s.shutdown(socket.SHUT_RDWR); no = s.connect_ex(l.getsockname()) == errno.EINVAL
    return no
def sockets(lines):
    """Which socket each slot holds after these lines, as numbers that only a copy (`dup`) shares. One that a message may have put in
    a slot (recv with a slot to keep it in) is a new one."""
    at, n = {}, 0
    for l in lines:
        w = l.split(" -> ")[0].split()
        w, ok = (w[1:] if w[0] == "bg" else w), " -> " in l and l.split(" -> ")[1].split(" |")[0].split()[:1] == ["0"]
        if w[0] == "dup" and ok and w[1] in at: at[w[2]] = at[w[1]]
        elif w[0] in ("sock", "accept") and (ok or l.startswith("bg ")) or w[0] == "recv" and len(w) > 5 and w[5] != "-1":
            n += 1; at[w[1] if w[0] == "sock" else w[2] if w[0] == "accept" else w[5]] = n
        elif w[0] == "pair" and ok: at[w[1]], at[w[2]], n = n + 1, n + 2, n + 2
        elif w[0] == "close": at.pop(w[1], None)
    return at


def own_port(a, i):
    """Whether the connect of line i goes to the address of loopback and port that its socket is bound to: to itself, as a
    connect to its own name (address 10) does. seq.c's addresses 0 and 1 are 127.0.0.1 and 0.0.0.0, the port base + v % 3."""
    s, k, v = a[i].split()[1:4]
    if k not in ("0", "1"): return False
    for l in reversed(a[:i]):
        w = l.split()
        # Another socket takes the number, or this one is gone.
        if w[0] in ("close", "sock") and w[1] == s or w[0] in ("accept", "dup") and w[2] == s or w[0] == "pair" and s in w[1:3]: return False
        if w[0] == "bind" and w[1] == s and " -> 0 " in l: return w[2] in ("0", "1") and int(w[3]) % 3 == int(v) % 3
    return False


def let_in(lines):
    """The sockets that a connect at a full listener may have been let into when a signal ended it (see `allowed`), since the last join."""
    f, bg = set(), None
    for l in lines:
        w = l.split()
        if w[0] == "join" or w[0] == "bg": f = set()
        if w[0] == "bg": bg = w[1:3] if " -> waits" in l else None
        elif w[0] == "join": f, bg = ({bg[1]} if bg and bg[0] == "connect" and l.startswith(("join -> back: EINTR ", "join -> asleep ")) else set()), None
        elif w[0] == "connect" and " -> EINTR " in l: f.add(w[1])
    return f
def near_end_closed(a, far):
    """Was the partner of socket `far` closed in the lines a? The partner is the one whose close or shutdown let `far` hear of the end
    (POLLRDHUP). It must be gone with all its copies: one that is only shut down stays in Linux's way for good."""
    near, gone = set(), set()
    hup = lambda l, at: any(at.get(k) == far and int(v, 16) & 0x2000 for k, v in (t.split(":") for t in l.split(" |")[-1].split()))
    for j, l in enumerate(a):
        w, was, at = l.split(), sockets(a[:j]), sockets(a[:j + 1])
        # A recv or an accept in the background only may have put something in a slot (`sockets`).
        ended = set() if w[0] in ("recv", "bg") else set(was.values()) - set(at.values())
        gone |= ended
        if j and far in was.values() and hup(l, at) and not hup(a[j - 1], was): near = {was.get(w[1])} if w[0] == "shutdown" else ended
    return bool(near & gone)
def resets(a, x, y):
    """Directly after a close, until the other side has acknowledged the end, Linux still counts the closed end and refuses a connect
    between the same addresses, changing nothing; snowglob's goes on and resets the far end (`old_end`). Does just that happen here, to a far end whose partner was closed?"""
    me, at = x.split()[1], sockets(a); was, p, q = (dict(t.split(":") for t in l.split(" |")[-1].split()) for l in (a[-1], x, y))
    other = {k for k in p if at.get(k) != at.get(me)}; d = {k for k in other if p[k] != q.get(k)}
    return p == was and p.keys() == q.keys() and any(p[k] == "2005" and q[k] == "201d" and near_end_closed(a, at.get(k)) for k in d) and all(q[k] == "201d" or (p[k], q[k]) == ("0", "1") for k in d)
def over_old_end(a, x, y):
    """Is this a connect whose SYN reset the far end of an old connection (x natively, y in snowglob, after the lines a)? Linux sends it
    again some milliseconds later and stays in SYN_SENT until then (0); snowglob connects, or is refused, at once (crates/crystal/src/net.rs,
    `old_end`). The reset itself must show alike on both sides, and nothing else may differ but the socket and the listener it reached."""
    m = re.match(r"(bg )?connect (\d) ", x)
    if not m or not a: return False
    at = sockets(a); me = at.get(m[2]); was, p, q = (dict(t.split(":") for t in l.split(" |")[-1].split()) for l in (a[-1], x, y))
    r, s = (l.split(" |")[0].split(" -> ")[1] for l in (x, y))
    if (r != "waits" or s != "at once") if m[1] else r != "EINPROGRESS" or s not in ("EINPROGRESS", "ECONNREFUSED", "0"): return False
    if me is None or p.keys() != q.keys() or p[m[2]] != "0": return False
    if not any(at.get(k) != me and p[k] == q[k] == "201d" != was.get(k) for k in p): return False
    made = q[m[2]] == "4"
    return all(p[k] == q[k] or at.get(k) == me and q[k] in ("4", "14", "201d") or made and (p[k], q[k]) == ("0", "1") for k in p)
def allowed(seq, a, b, i):
    """Why this difference is no fault, or None."""
    if i >= min(len(a), len(b)): return None
    x, y = a[i], b[i]; op = x.split()[0]
    # Urgent data: refused, as unix sockets did before 5.15; a TCP program that needs it hears so.
    if op == "send" and int(x.split()[4], 0) & 1 and "EOPNOTSUPP" in y.split(" |")[0]: return "urgent data"
    # Streams buffer less than Linux's, which grow to megabytes: after one was filled, when it has room again and what still fits differs.
    if any("some~" in l for l in a[:i + 1]) and any("some~" in l for l in b[:i + 1]): return "buffers"
    # SO_SNDBUF on a stream counts bytes here, not Linux's bookkeeping around them, so it says "room" at another moment.
    if any(re.match(r"set \d 3 ", l) for l in a[:i + 1]) and x.split(" |")[0] == y.split(" |")[0]:
        no = lambda l: re.sub(r":([0-9a-f]+)\b", lambda m: ":%x" % (int(m[1], 16) & ~4), l.split(" |")[-1])
        if no(x) == no(y): return "send buffer"
    # A connection that ended on one side only holds its port on Linux; here only until it is closed.
    # A socket also ends when another one takes its number.
    ends = lambda l, before: l.startswith(("close", "shutdown")) or l.startswith("sock ") and any(re.match(rf"(sock {l.split()[1]}|accept \d {l.split()[1]}) ", o) for o in before)
    if op in ("listen", "bind") and "EADDRINUSE" in x and " -> 0" in y and any(ends(l, a[:j]) for j, l in enumerate(a[:i])): return "old connection's port"
    # Times of a TCP stream: refused rather than made up.
    if re.match(r"set \d (13|14) ", x) and "ENOPROTOOPT" in y: return "stream times"
    # Peeking at a few bytes before others that carry descriptors: Linux 6.18 hands out copies of those too, ahead of their bytes.
    if op == "recv" and int(x.split()[4], 0) & 2 and "[1,1," in x and "[1,1," not in y: return "peeked descriptors"
    # Linux lets a TCP socket connect to its own port and then talk to itself; that surprises more programs than it helps.
    if op == "connect" and "EINPROGRESS" in x and "EINPROGRESS" in y and not re.search(rf" {x.split()[1]}:201d", x) and re.search(rf" {x.split()[1]}:201d", y): return "self-connection"
    if op == "connect" and "ECONNABORTED" in x and "ECONNREFUSED" in y and (x.split()[2:4] == ["10", x.split()[1]] or own_port(a, i)): return "self-connection"
    # A blocking one in the background to the socket's own name (`connect F 10 F`, or a copy of it) or its own port (`own_port`; the
    # name of a slot that is not open is 127.0.0.1 and the first port, seq.c's `mkaddr`): Linux's is connected to itself (POLLOUT), ours
    # refused (POLLOUT|POLLHUP), each at once. Only on that line, with the same answers, and only that socket's slots.
    if (m := re.match(r"bg connect (\d) (\d+) (\d+) ", x)) and x.split(" |")[0] == y.split(" |")[0]:
        at = sockets(a[:i]); p, q = (dict(t.split(":") for t in l.split(" |")[-1].split()) for l in (x, y))
        d, me = {k for k in p if p[k] != q[k]}, at.get(m[1])
        to_me = own_port(a[:i] + [x[3:]], i) or m[2] == "10" and (at.get(m[3]) == me if m[3] in p else own_port(a[:i] + [f"connect {m[1]} 0 0"], i))
        if me is not None and to_me and p.keys() == q.keys() and d and all(at.get(k) == me and (p[k], q[k]) == ("4", "14") for k in d): return "self-connection"
    if op == "connect" and " -> 0 |" in x and "ECONNREFUSED" in y and re.search(rf" {x.split()[1]}:(4|2005)\b", x) and re.search(rf" {x.split()[1]}:14", y): return "self-connection"
    # A host whose kernel was changed to refuse what Linux allows (`one_way`): it can't be the reference there.
    if y.split(" |")[0].split()[-1] != "EINVAL" and " -> EINVAL" in x and op in ("connect", "listen") and any(l.startswith({"connect": "listen", "listen": "connect"}[op]) for l in a[:i]) and one_way(): return "this host's kernel"
    if over_old_end(a[:i], x, y): return "SYN sent again"
    if op == "connect" and "EADDRNOTAVAIL" in x and i and resets(a[:i], x, y): return "close not acknowledged yet"
    # Nothing asked for of a TCP socket without data: whether a signal or the time ends it first.
    if op == "recv" and x.split()[3] == "0" and "EINTR" in y: return "nothing asked for"
    # How many messages a queue holds when somebody reads while it is filled depends on who runs first.
    if any("EAGAIN some" in l for l in a[:i]) and any(l.startswith("bg ") for l in a[:i]) and op in ("send", "epwait", "fill", "drain"): return "buffers"
    # The smallest SO_RCVBUF: whether a second datagram still fits depends on Linux's bookkeeping around each (2,304 bytes and more).
    if any(re.match(r"set \d 4 ", l) for l in a[:i]) and op in ("send", "recv", "drain", "fill", "epwait", "poll", "join"): return "buffers"
    # A listener with a full queue: Linux drops the first packet of a call that does not wait, and connects a second later; snowglob lets it in.
    no = lambda l: re.sub(r":([0-9a-f]+)\b", lambda m: ":%x" % (int(m[1], 16) & ~4), l.split(" |")[-1])
    if no(x) == no(y) and any(re.match(r"connect .* EINPROGRESS", l) for l in a[:i + 1]) and any(l.startswith("listen") for l in a): return "full listener"
    # The same for a blocking connect there that a signal ended (EINTR: the itimer in the foreground, `join` in the background, which
    # says "asleep" when it had to send the signal) while no other call waited on that socket: Linux's SYN_SENT goes on and connects
    # later, snowglob lets it in at once (crates/crystal/src/net.rs, `connect_interrupted`). So that socket alone may have POLLOUT here
    # and not on Linux, with the calls' answers the same, up to the next join. The cases: seq-test.py.
    if x.split(" |")[0] == y.split(" |")[0] and (f := let_in(a[:i + 1])):
        p, q = (dict(t.split(":") for t in l.split(" |")[-1].split()) for l in (x, y))
        if p.keys() == q.keys() and (d := {k for k in p if p[k] != q[k]}) and d <= f and all(int(q[k], 16) == int(p[k], 16) | 4 != int(p[k], 16) for k in d): return "full listener"
    # Linux forgets the address of a connected UDP socket's partner over one datagram that was put together (MSG_MORE) for somebody else: what follows without an address goes there. Here it goes to the partner.
    if any((m := re.match(r"send \d \d \d+ (\d+) (-?\d+)", l)) and int(m[1]) & 0x8000 and (m[2] != "-1" or l.split()[2] == "5") for l in a[:i]) and any(re.match(r"connect .* -> 0", l) for l in a[:i]) and op in ("send", "recv", "drain", "fill", "epwait"): return "Linux's lost partner"
    # Edge-triggered epoll that says "there is room": Linux says it again after any news, also news that was read since; snowglob when there is new room, and once more than needed on a stream.
    if op == "bg" and "at once" in x and "waits" in y and any(re.match(r"ep 1 \d 0x8", l) for l in a[:i]): return "one edge more or less"
    if op in ("epwait", "join") and x.split(" |")[1:] == y.split(" |")[1:]:
        got = [set(re.findall(r"\d:[0-9a-f]+", l.split(" |")[0])) for l in (x, y)]
        if all(t.endswith(":4") for t in got[0] - got[1]) and all(int(t.split(":")[1], 16) & 0x14 for t in got[1] - got[0]) and any("0x8000" in l for l in a[:i]): return "one edge more or less"
        if op == "epwait" and got[0] < got[1] and all(f":{int(t.split(':')[1], 16) & ~4:x}" in x.split(" |")[1] or t.split(":")[0] + ":" in x.split(" |")[1] for t in got[1] - got[0]) and any("0x8000" in l for l in a[:i]): return "one edge more or less"
    # A listener that waits in its own queue: Linux finds such circles after a while and frees them; here they stay, counted, until the machine ends.
    if any(re.match(r"send \d 4", l) for l in a[:i]) and (op == "recv" and "ECONNRESET" in x and "EAGAIN" in y or op == "epwait" or re.search(r":20[01][5d]", x.split(" |")[-1]) and x.split(" |")[0] == y.split(" |")[0]): return "circle"
    if op == "join" and "back: 0 " in x and "asleep" in y and any(re.match(r"send \d 4", l) for l in a[:i]): return "circle"
    # The same with a pair, one end of which lies in the other's queue and is closed.
    if any(re.match(r"send \d 4", l) for l in a[:i]) and any(l.startswith("close") for l in a[:i]) and ":2015" in x.split(" |")[-1] and " -> 0" in x and re.search("EAGAIN|EINTR", y): return "circle"
    # Set-up of the native side: without TIME_WAIT (nsrun.c) an old connection answers a late FIN with a reset.
    if re.sub(":201d\\b", ":2015", x) == re.sub(":201d\\b", ":2015", y) and any(l.startswith("listen") for l in a): return "no TIME_WAIT"
    # Who waits for room at a datagram partner that then stops reading: Linux lets it sleep, though each new send says EPIPE. Here it wakes.
    if op == "join" and "asleep" in x and "back: EPIPE" in y and any(l.startswith(("bg send", "bg poll")) for l in a[:i]): return "woken from what never comes"
    # A thread closes what another one polls: Linux goes on with the old file, snowglob says POLLNVAL (as before; not a matter of sockets).
    if op == "join" and "back: 1 20" in y: return "closed while polled"
    if op == "join" and "back: EBADF" in y: return "closed while it waits"
    # IP_PKTINFO that was asked for after the datagram came: Linux has forgotten the interface by then, snowglob knows it.
    if op == "recv" and re.sub(r"\[0,8,12 \d [0-9.]+", "[0,8,12 0 0.0.0.0", y) == x: return "asked late"
    # The size of TCP's buffers is told as it is, and here it does not grow.
    if op == "get" and x.split()[2] in "34" and x.count("/") == y.count("/") == 1: return "buffers"
    return None
WHY = collections.Counter()
def compare(seqs, cpu=0, count=None):
    n, m = run(seqs, cpu); bad = []
    for i, s in seqs:
        a, b = n.get(i, []), m.get(i, []); d = differ(a, b)
        why = d is not None and allowed(s, a, b, d)
        if why and count is not None: count[why] += 1
        if d is not None and not why: bad.append((i, s, a, b, d))
    return bad
def steady(seqs, cpu=0):
    """Those that differ, and still do when only they run: what natively depends on the moment is no finding."""
    bad = compare(seqs, cpu, WHY)
    for _ in range(2):
        again = {x[0]: x for x in compare([(i, s) for i, s, *_ in bad], cpu)} if bad else {}; global CHANCE; CHANCE += len(bad) - len(again); bad = list(again.values())
    return [x for x in bad if not either(x, cpu)]
def waited(s, a, b, d):
    """Do the two answers differ only in what poll says of sockets on which somebody waits in the background at that moment, or of the one that a waiting accept makes?"""
    if d >= min(len(a), len(b)): return False
    (x, p), (y, q) = ((l.split(" |") + [""])[:2] for l in (a[d], b[d])); on = set()
    for l in s[:d]: w = l.split(); on = set() if l == "join" else on if w[0] != "bg" else set(w[2:3] if w[1] == "recv" else w[2:4] if w[1] == "accept" else [])
    return x == y and {t.split(":")[0] for t in set(p.split()) ^ set(q.split())} <= on
def either(x, cpu):
    """Somebody waits in the background (bg) on a socket, and whether they were there first when the next line looks is decided anew each time: a message that a reader took is no
    longer seen by poll. So Linux is asked 100 times more. What it says itself in a fifth of them, up to the end or to an allowed difference, is no finding: it is most of the time what snowglob says (96 of 100 and more). What Linux says rarely may be a fault of ours that it hides, and stays one: the control is SEQ_LATE."""
    i, s, a, b, d = x
    if not waited(s, a, b, d): return False
    n, = run([(k, s) for k in range(100)], cpu, ("native",)); same = sum((e := differ(v, b)) is None or e > d and bool(allowed(s, v, b, e)) for v in n.values())
    if same >= 20: WHY["Linux says both"] += 1
    return same >= 20
def shrink(i, s, cpu=0):
    """Fewer lines, as long as the outputs differ in a line that looks like the first one: the same call, the same two answers."""
    n, m = run([(i, s)], cpu); a, b = n.get(i, []), m.get(i, []); d = differ(a, b)
    if d is None: return None
    want = key(a, b); s = s[:d + 1]; k = max(1, len(s) // 2)
    while True:
        c = [s[:j] + s[j + k:] for j in range(0, len(s), k)]; bad = {x[0]: x for x in compare([(10 * i + j, q) for j, q in enumerate(c)] if len(c) < 10 else [(j, q) for j, q in enumerate(c)], cpu)}
        hit = next((x for x in bad.values() if key(x[2], x[3]) == want), None)
        if hit: s = hit[1][:hit[4] + 1]; k = min(k, max(1, len(s) // 2)); continue
        if k == 1: break
        k //= 2
    n, m = run([(i, s)], cpu); return s, n.get(i, []), m.get(i, [])
def key(a, b):
    d = differ(a, b)
    if d is None: return "gone"
    g = lambda x: re.sub(r"\b[0-9a-f]{8}\b", "#", re.sub(r"[ep]\d\b", "P", (x[d] if d < len(x) else "nothing"))); x, y = g(a), g(b); cut = lambda z: z.split(" -> ")[-1].split(" |"); u, v = cut(x), cut(y)
    if u[0] != v[0]: return f"{x.split()[0]}: {u[0][:60]} // {v[0][:60]}"
    p = lambda z: [t.split(":")[1] for t in z.split()] if z else []; q = [f"{f}/{h}" for f, h in zip(p(u[-1]), p(v[-1])) if f != h]; return f"poll after {x.split()[0]}: {' '.join(q[:1])}"
def main():
    p = argparse.ArgumentParser(); p.add_argument("seed", nargs="?", type=int, default=1); p.add_argument("count", nargs="?", type=int, default=1000); p.add_argument("-j", type=int, default=1); p.add_argument("-k", choices=KINDS); p.add_argument("-m", type=int, default=25); p.add_argument("-f"); p.add_argument("-o"); a = p.parse_args(); (pathlib.Path(ROOT) / "in").mkdir(exist_ok=True)
    if a.f:
        cur, seqs = [], []
        for l in open(a.f):
            l = l.split(" -> ")[0].strip()
            if l == ".": seqs.append((len(seqs), cur)); cur = []
            elif l and l[0] not in "#=": cur.append(l)
        if cur: seqs.append((len(seqs), cur))
        n, m = run(seqs); bad = 0
        for i, s in seqs:
            for x, y in zip(n.get(i, []) or s, (m.get(i, []) + ["nothing"] * 99)): print(("   " if x == y else "N: ") + x + ("" if x == y else "\nM: " + y)); bad += x != y
            print(".")
        sys.exit(bad > 0)
    t = time.time(); size = 500
    def job(b):
        r = random.Random(f"{a.seed}/{b}"); seqs = [(b * size + i, gen(r, a.k or KINDS[(b * size + i) % len(KINDS)])) for i in range(min(size, a.count - b * size))]; return steady(seqs, b % a.j)
    with ThreadPoolExecutor(a.j) as e: bad = [x for l in e.map(job, range((a.count + size - 1) // size)) for x in l]
    print(f"seed {a.seed}: {a.count} sequences, {len(bad)} differ, {CHANCE} differed once, {time.time() - t:.0f} s"); groups = collections.OrderedDict()
    for x in bad: groups.setdefault(key(x[2], x[3]), []).append(x)
    # A sequence with an allowed difference is compared up to there only.
    print("allowed: " + ", ".join(f"{k} {n}" for k, n in WHY.most_common()))
    if n := WHY["this host's kernel"]: print(f"NOT JUDGED from there on, {n} sequences: this host's kernel refuses connect after listen, or listen after connect, which Linux doesn't")
    with ThreadPoolExecutor(a.j) as e:
        todo = sorted(groups.items(), key=lambda g: -len(g[1]))[:a.m]
        for (k, g), r in zip(todo, e.map(lambda t: shrink(*min(t[1][1], key=lambda x: x[4])[:2], cpu=t[0] % a.j), enumerate(todo))):
            print(f"\n=== {len(g)} x {k}" + ("" if r else "   (not seen again alone)"))
            if r:
                s, n, m = r
                for x, y in zip(n + ["nothing"] * (len(m) - len(n)), m + ["nothing"] * (len(n) - len(m))): print("   " + x if x == y else f"N: {x}\nM: {y}")
    len(groups) > a.m and print(f"\nand {len(groups) - a.m} more kinds"); sys.exit(bool(bad))
if __name__ == "__main__": main()
