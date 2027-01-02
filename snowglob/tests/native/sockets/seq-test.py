#!/usr/bin/env python3
"""seq-test.py [--plant]: what seq.py's `allowed` excuses, on made-up pairs of outputs (Linux, snowglob). An excuse that grows hides the
faults the random sequences are there to find. --plant, the control: each excuse as broad as it once was (#334, #342) must fail it."""
import importlib.util, pathlib, re, sys

spec = importlib.util.spec_from_file_location("seq", pathlib.Path(__file__).resolve().parent / "seq.py")
seq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(seq)

# A listener with a full queue (backlog 0, one in it), and a blocking connect there in the background.
FULL = ["sock 0 2 1 0 -> 0 | 0:14", "listen 0 0 -> 0 | 0:0", "sock 1 2 1 0 -> 0 | 0:0 1:14", "connect 1 10 0 -> 0 | 0:1 1:4",
        "sock 2 2 1 0 -> 0 | 0:1 1:4 2:14", "bg connect 2 10 0 -> waits | 0:1 1:4 2:0"]
# A connect on the same socket that the itimer ends: Linux's SYN_SENT goes on, snowglob lets it in (crystal's `connect_interrupted`).
EINTR = "connect 2 10 0 -> EINTR | 0:1 1:4 2:0"
# A socket bound to 127.0.0.1 and the port of 1, shut down; a connect from it to 0.0.0.0 and the port of 4, which is the same (seq.c: % 3).
# States with neither POLLOUT alone (4) nor 14: after a `bg connect`, those take an older "self-connection" excuse of seq.py.
P = "0:1 1:5 2:0 3:10"
SELF = ["sock 3 2 1 0 -> 0 | " + P, "bind 3 0 1 -> 0 | " + P, "shutdown 3 2 -> 0 | " + P]
CONN = "connect 3 1 4 -> "
# (what, the lines after FULL natively, in snowglob, the excuse or None)
FULL_CASES = [
    ("the socket that still waits is writable, with no EINTR (#332)",
     ["poll 2 4 0 -> 0 0 | 0:1 1:4 2:0"], ["poll 2 4 0 -> 0 0 | 0:1 1:4 2:4"], None),
    ("another socket loses POLLOUT", ["name 2 1 -> ENOTCONN | 0:1 1:4 2:0"], ["name 2 1 -> ENOTCONN | 0:1 1:0 2:0"], None),
    ("the listener gains POLLOUT", ["name 2 1 -> ENOTCONN | 0:1 1:4 2:0"], ["name 2 1 -> ENOTCONN | 0:5 1:4 2:0"], None),
    ("POLLOUT differs after the join",
     ["shutdown 2 2 -> 0 | 0:1 1:4 2:1c", "join -> back: ECONNRESET | 0:1 1:4 2:14", "sock 3 2 1 0 -> 0 | 0:1 1:4 2:14 3:14"],
     ["shutdown 2 2 -> 0 | 0:1 1:4 2:1c", "join -> back: ECONNRESET | 0:1 1:4 2:14", "sock 3 2 1 0 -> 0 | 0:1 1:0 2:14 3:14"], None),
    ("a call's result differs", [EINTR], ["connect 2 10 0 -> EALREADY | 0:1 1:4 2:0"], None),
    ("after EINTR the socket is writable here only", [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:4"], "full listener"),
    ("after EINTR it is writable on Linux only", [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:4"],
     [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"], None),
    ("after EINTR another socket differs", [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:0 2:4"], None),
    ("after EINTR a call's result differs", [EINTR, "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     [EINTR, "name 2 1 -> 127.0.0.1 | 0:1 1:4 2:4"], None),
    ("EINTR on another socket than the one that waits", ["connect 1 10 0 -> EINTR | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     ["connect 1 10 0 -> EINTR | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:4"], None),
    ("after EINTR, a join that ended nothing with EINTR",
     [EINTR, "join -> back: ECONNREFUSED | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     [EINTR, "join -> back: ECONNREFUSED | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:4"], None),
    # The join's signal ends the connect in the background, the last one that waited there.
    ("the join ends the connect in the background with EINTR", ["join -> back: EINTR | 0:1 1:4 2:0"], ["join -> back: EINTR | 0:1 1:4 2:4"],
     "full listener"),
    ("the join has to end it, with EINTR", ["join -> asleep | 0:1 1:4 2:0"], ["join -> asleep | 0:1 1:4 2:4"], "full listener"),
    ("and the next join", ["join -> back: EINTR | 0:1 1:4 2:0", "join -> - | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:0"],
     ["join -> back: EINTR | 0:1 1:4 2:0", "join -> - | 0:1 1:4 2:0", "name 2 1 -> ENOTCONN | 0:1 1:4 2:4"], None),
    ("the join ends something else with EINTR", ["bg recv 1 10 0 -> waits | 0:1 1:4 2:0", "join -> back: EINTR | 0:1 1:4 2:0"],
     ["bg recv 1 10 0 -> waits | 0:1 1:4 2:0", "join -> back: EINTR | 0:1 1:4 2:4"], None),
    # A TCP socket that connects to the port it is bound to connects to itself on Linux, which we refuse (`own_port`).
    ("a connect after shutdown to the socket's own port", SELF + [CONN + "ECONNABORTED | " + P], SELF + [CONN + "ECONNREFUSED | " + P],
     "self-connection"),
    ("to another port", SELF[:-1] + ["connect 3 1 5 -> ECONNABORTED | " + P], SELF[:-1] + ["connect 3 1 5 -> ECONNREFUSED | " + P], None),
    ("to an address other than loopback's", SELF + ["connect 3 2 4 -> ECONNABORTED | " + P], SELF + ["connect 3 2 4 -> ECONNREFUSED | " + P], None),
    ("after a bind that failed", [SELF[0], "bind 3 0 1 -> EADDRINUSE | " + P, SELF[2], CONN + "ECONNABORTED | " + P],
     [SELF[0], "bind 3 0 1 -> EADDRINUSE | " + P, SELF[2], CONN + "ECONNREFUSED | " + P], None),
    ("from a socket that took the number since", SELF + ["close 3 -> 0 | " + P, SELF[0], CONN + "ECONNABORTED | " + P],
     SELF + ["close 3 -> 0 | " + P, SELF[0], CONN + "ECONNREFUSED | " + P], None),
]
# A TCP socket with a name, and another one.
BOUND = ["sock 0 2 1 0 -> 0 | 0:14", "bind 0 0 0 -> 0 | 0:14", "sock 1 2 1 0 -> 0 | 0:14 1:14"]
# (what, the lines before, the last line natively, in snowglob, the excuse or None)
# (what, the lines before, the last line natively, in snowglob, the excuse or None)
SELF_CASES = [
    # A blocking connect to its own name, in the background: Linux's connects to itself, ours is refused (#342).
    ("a socket connects to itself", BOUND, "bg connect 0 10 0 -> at once | 0:4 1:14", "bg connect 0 10 0 -> at once | 0:14 1:14",
     "self-connection"),
    ("and a copy of it says the same", BOUND + ["dup 0 5 -> 0 | 0:14 1:14 5:14"], "bg connect 0 10 0 -> at once | 0:4 1:14 5:4",
     "bg connect 0 10 0 -> at once | 0:14 1:14 5:14", "self-connection"),
    ("through its copy", BOUND + ["dup 0 5 -> 0 | 0:14 1:14 5:14"], "bg connect 5 10 0 -> at once | 0:4 1:14 5:4",
     "bg connect 5 10 0 -> at once | 0:14 1:14 5:14", "self-connection"),
    ("to its own port", BOUND, "bg connect 0 0 0 -> at once | 0:4 1:14", "bg connect 0 0 0 -> at once | 0:14 1:14", "self-connection"),
    # Seed 169893984: the name of a slot that is not open is 127.0.0.1 and the first port, the socket's own here.
    ("to the name of a slot that is not open", ["sock 3 2 1 1 -> 0 | 3:14", "bind 3 0 0 -> 0 | 3:14"], "bg connect 3 10 0 -> at once | 3:4",
     "bg connect 3 10 0 -> at once | 3:14", "self-connection"),
    ("the same, bound to another port", ["sock 3 2 1 1 -> 0 | 3:14", "bind 3 0 1 -> 0 | 3:14"], "bg connect 3 10 0 -> at once | 3:4",
     "bg connect 3 10 0 -> at once | 3:14", None),
    ("to another port", BOUND, "bg connect 0 0 1 -> at once | 0:4 1:14", "bg connect 0 0 1 -> at once | 0:14 1:14", None),
    ("another socket differs too", BOUND, "bg connect 0 10 0 -> at once | 0:4 1:4", "bg connect 0 10 0 -> at once | 0:14 1:14", None),
    ("a copy that was closed and its number used again", BOUND + ["dup 0 5 -> 0 | 0:14 1:14 5:14", "close 5 -> 0 | 0:14 1:14",
     "sock 5 2 1 0 -> 0 | 0:14 1:14 5:14"], "bg connect 0 10 0 -> at once | 0:4 1:14 5:4",
     "bg connect 0 10 0 -> at once | 0:14 1:14 5:14", None),
    ("a connect to another socket's name", BOUND, "bg connect 1 10 0 -> at once | 0:14 1:4", "bg connect 1 10 0 -> at once | 0:14 1:14",
     None),
    # What #342 found: any ":4" against any ":14" after any background connect.
    ("a recv that answers otherwise after it", BOUND[:1] + ["sock 1 2 1 0 -> 0 | 0:14 1:14", "bg connect 1 10 0 -> at once | 0:14 1:4",
     "join -> back: 0 | 0:14 1:4"], "recv 1 100 0 0 -> 5 hello | 0:4 1:4", "recv 1 100 0 0 -> EAGAIN | 0:14 1:14", None),
    ("the answers differ", BOUND, "bg connect 0 10 0 -> at once | 0:4 1:14", "bg connect 0 10 0 -> waits | 0:14 1:14", None),
    ("the other way round", BOUND, "bg connect 0 10 0 -> at once | 0:14 1:14", "bg connect 0 10 0 -> at once | 0:4 1:14", None),
    ("another state", BOUND, "bg connect 0 10 0 -> at once | 0:5 1:14", "bg connect 0 10 0 -> at once | 0:14 1:14", None),
    ("a line after it", BOUND + ["bg connect 0 10 0 -> at once | 0:14 1:14"], "name 0 1 -> ENOTCONN | 0:4 1:14",
     "name 0 1 -> ENOTCONN | 0:14 1:14", None),
    # Seed 204158284 on main: a connect that waits at a full listener polled as a fresh socket here (#332), which the old rule hid.
    ("a connect that waits at a full listener", ["sock 0 2 1 1 -> 0 | 0:14", "listen 0 0 -> 0 | 0:0", "sock 1 2 1 0 -> 0 | 0:0 1:14",
     "connect 1 10 0 -> 0 | 0:1 1:4", "sock 3 2 1 1 -> 0 | 0:1 1:4 3:14"], "bg connect 3 10 0 -> waits | 0:1 1:4 3:0",
     "bg connect 3 10 0 -> waits | 0:1 1:4 3:14", None),
]
# The former listener 0 calls its old client 1, whose partner is closed (#366): the SYN resets 1, and is sent again some milliseconds later.
# One that doesn't wait and is refused here at once (EINPROGRESS, 201d) is excused before that, as a "self-connection", whomever it calls.
OLD = ["sock 0 2 1 1 -> 0 | 0:14", "sock 1 2 1 0 -> 0 | 0:0 1:14", "sock 3 2 1 0 -> 0 | 0:14 1:2005 3:0"]
# The same with the accepted end 2 in sight: closed just now, or only shut down, which leaves it in Linux's way for good.
ACCEPTED = OLD[:-1] + ["accept 0 2 1 -> 0 127.0.0.1:e0 | 0:14 1:4 2:4", "sock 3 2 1 0 -> 0 | 0:14 1:4 2:4 3:0"]
ENDED = ACCEPTED + ["close 2 -> 0 | 0:14 1:2005 3:0"]
SHUT = ACCEPTED + ["shutdown 2 1 -> 0 | 0:14 1:2005 2:4 3:0"]
REFUSED, RESET = "connect 0 10 1 -> EADDRNOTAVAIL | 0:14 1:2005", "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d"
SYN_CASES = [
    ("refused at once", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0",
     "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d 3:0", "SYN sent again"),
    ("connected at once", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0", "connect 0 10 1 -> 0 | 0:4 1:201d 3:1", "SYN sent again"),
    ("in the background", OLD, "bg connect 0 10 1 -> waits | 0:0 1:201d 3:0", "bg connect 0 10 1 -> at once | 0:14 1:201d 3:0",
     "SYN sent again"),
    ("directly after the close", ENDED,
     "connect 0 10 1 -> EADDRNOTAVAIL | 0:14 1:2005 3:0", "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d 3:0", "close not acknowledged yet"),
    ("the same, and nothing was closed", OLD, "connect 0 10 1 -> EADDRNOTAVAIL | 0:14 1:2005 3:0",
     "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d 3:0", None),
    ("the same, and nothing is reset here", ENDED,
     "connect 0 10 1 -> EADDRNOTAVAIL | 0:14 1:2005 3:0", "connect 0 10 1 -> ECONNREFUSED | 0:14 1:2005 3:0", None),
    ("the near end is only shut down", SHUT, REFUSED + " 2:4 3:0", RESET + " 2:4 3:0", None),
    ("shut down, and another socket closed", SHUT + ["close 3 -> 0 | 0:14 1:2005 2:4"], REFUSED + " 2:4", RESET + " 2:4", None),
    ("shut down, and one of its two copies closed", SHUT + ["dup 2 5 -> 0 | 0:14 1:2005 2:4 3:0 5:4", "close 2 -> 0 | 0:14 1:2005 3:0 5:4"],
     REFUSED + " 3:0 5:4", RESET + " 3:0 5:4", None),
    ("shut down, and its slot named for a descriptor that didn't come",
     ACCEPTED[:-1] + ["dup 2 5 -> 0 | 0:14 1:4 2:4 5:4", "close 2 -> 0 | 0:14 1:4 5:4", "shutdown 5 1 -> 0 | 0:14 1:2005 5:4",
                      "recv 5 3 100 0 5 -> EAGAIN | 0:14 1:2005 5:4"], REFUSED + " 5:4", RESET + " 5:4", None),
    ("shut down, then closed", SHUT + ["close 2 -> 0 | 0:14 1:2005 3:0"], REFUSED + " 3:0", RESET + " 3:0", "close not acknowledged yet"),
    ("another socket took the near end's number", ACCEPTED + ["sock 2 2 1 0 -> 0 | 0:14 1:2005 2:14 3:0"], REFUSED + " 2:14 3:0",
     RESET + " 2:14 3:0", "close not acknowledged yet"),
    ("not let out at all (#366)", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0", "connect 0 10 1 -> EADDRNOTAVAIL | 0:14 1:2005 3:0",
     None),
    ("the old end is not reset here", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0",
     "connect 0 10 1 -> ECONNREFUSED | 0:14 1:2005 3:0", None),
    ("nothing was reset", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:2005 3:0", "connect 0 10 1 -> ECONNREFUSED | 0:14 1:2005 3:0", None),
    ("it was reset before", OLD + ["inq 1 -> 0 0 | 0:14 1:201d 3:0"], "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0",
     "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d 3:0", None),
    ("a listener hears of a connect that was refused", OLD, "connect 0 10 1 -> EINPROGRESS | 0:0 1:201d 3:0",
     "connect 0 10 1 -> ECONNREFUSED | 0:14 1:201d 3:1", None),
]
CASES = [(w, FULL, n, m, want) for w, n, m, want in FULL_CASES] + [(w, before, [n], [m], want) for w, before, n, m, want in SELF_CASES + SYN_CASES]


def full_listener(seq_, a, b, i):
    """The excuse of #334's first version: any POLLOUT, anywhere, after any `bg connect … waits`."""
    x, y = a[i], b[i]
    no = lambda l: re.sub(r":([0-9a-f]+)\b", lambda m: ":%x" % (int(m[1], 16) & ~4), l.split(" |")[-1])
    if no(x) == no(y) and x.split(" |")[0] == y.split(" |")[0] and any(re.match(r"bg connect .* waits", l) for l in a[:i + 1]):
        return "full listener"
    return real(seq_, a, b, i)


def self_connection(seq_, a, b, i):
    """The excuse as it was before #342: any ":4" against any ":14" after any background connect."""
    if any(l.startswith("bg connect") for l in a[:i + 1]) and re.search(r":4\b", a[i]) and re.search(r":14\b", b[i]):
        return "self-connection"
    return real(seq_, a, b, i)


def sent_again(seq_, a, b, i):
    """An excuse for #366 that would have hidden the fault itself: whatever snowglob says where Linux's connect is under way."""
    if a[i].startswith("connect") and "EINPROGRESS | " in a[i] and " 0:0 " in a[i]:
        return "SYN sent again"
    return real(seq_, a, b, i)


def any_end(seq_, a, b, i):
    """"close not acknowledged yet" after any close or shutdown of any socket, as it was first."""
    if a[i].startswith("connect") and "EADDRNOTAVAIL" in a[i] and ":201d" in b[i] and any(l.startswith(("close", "shutdown")) for l in a[:i]):
        return "close not acknowledged yet"
    return real(seq_, a, b, i)


def wrong():
    bad = 0
    for what, before, n, m, want in CASES:
        a, b = before + n, before + m
        d = seq.differ(a, b)
        got = seq.allowed(before, a, b, d) if d is not None else "no difference"
        if got != want:
            bad += 1
            print(f"FAIL  {what}: allowed says {got!r}, not {want!r}")
    return bad


real = seq.allowed
if sys.argv[1:] == ["--plant"]:
    missed = []
    for plant in (full_listener, self_connection, sent_again, any_end):
        seq.allowed = plant
        if not wrong():
            missed.append(plant.__name__)
    print("the control: the broad excuses " + (f"were NOT all found: {missed}" if missed else "were found"))
    sys.exit(1 if missed else 0)
elif sys.argv[1:]:
    sys.exit("usage: seq-test.py [--plant]")
bad = wrong()
print(f"seq-test: {len(CASES)} cases, {bad} wrong")
sys.exit(bad > 0)
