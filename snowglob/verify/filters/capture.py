#!/usr/bin/env python3
"""The seccomp filters of a running snowglob as the host kernel has them: every filter of every thread of every process.

  capture.py SNOWGLOB IMAGE STORE > got.json     as root, x86-64 (PTRACE_SECCOMP_GET_FILTER needs both)

Starts `snowglob serve --network`, once with `--multi` and once without but with `--socket`, with the image from STORE (a directory with `blobs`), makes a session with four CPUs
that may use the network and lets it work, has an image fetched from a registry of its own that never finishes, and then looks at that process, everything below it, and all their threads. So a new
process or thread shows up here without anybody having thought of it."""
import ctypes
import errno
import hashlib
import http.server
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_ulong, ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
# Threads of one server that may end while the capture looks (look-test.py).
GONE_MAX = 4
SEIZE, INTERRUPT, DETACH, GET_FILTER, WALL = 0x4206, 0x4207, 17, 0x420C, 0x40000000


def ptrace(op, tid, addr=0, data=None):
    r = libc.ptrace(op, tid, addr, data)
    if r < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return r


def filters(tid):
    """All filters of a thread, the newest first as the host runs them, each a list of (code, jt, jf, k). The host counts from the oldest."""
    ptrace(SEIZE, tid)
    try:
        ptrace(INTERRUPT, tid)
        os.waitpid(tid, WALL)
        out = []
        while True:
            try:
                n = ptrace(GET_FILTER, tid, len(out), None)
            except OSError as e:
                if e.errno == 2:  # there are no more
                    break
                raise
            b = (ctypes.c_uint64 * n)()
            ptrace(GET_FILTER, tid, len(out), ctypes.byref(b))
            out.append([[w & 0xFFFF, w >> 16 & 0xFF, w >> 24 & 0xFF, w >> 32] for w in b])
        return out[::-1]
    finally:
        ptrace(DETACH, tid)


def read(p):
    try:
        return Path(p).read_text(errors="replace")
    except OSError:
        return ""


def gone(pid, t):
    """Thread `t` is no longer one of process `pid`: looked at again, after what made us ask."""
    return not os.path.exists(f"/proc/{pid}/task/{t}")


def look(pid, t):
    """The name and the filters of thread `t` of process `pid`, or None if it is gone. Only then: a thread that is there and has no
    name, or one that cannot be read for another reason, is answered for, or ends the capture."""
    st = read(f"/proc/{t}/status")
    if not st and gone(pid, t):
        return None
    comm = read(f"/proc/{t}/comm").strip()
    n = int(re.search(r"^Seccomp_filters:\s*(\d+)", st, re.M)[1])
    try:
        f = filters(t) if n else []
    except OSError as e:
        # ESRCH, or EPERM from a thread that is being torn down (seen on 6.18): that it ended is shown by looking again.
        if e.errno in (errno.ESRCH, errno.EPERM) and gone(pid, t):
            return None
        raise
    # What a thread that ends while we look leaves: an empty name, or filters of a thread that was there.
    if not comm and gone(pid, t):
        return None
    assert len(f) == n, f"{n} filters, got {len(f)}"
    return comm, f


def below(pid):
    kids = [int(k) for t in Path(f"/proc/{pid}/task").iterdir() for k in read(t / "children").split()]
    return [pid] + [p for k in kids for p in below(k)]


# In stub/enter.h: `stop` and `restorer`, up to behind their `syscall`.
PLACES = {"STOP": bytes.fromhex("b86e0000000f05"), "BACK": bytes.fromhex("b80f0000000f05")}


def places(pid):
    """Where in the code of a confined process its two ways to the host are: found by their bytes, and not taken from the filter."""
    out = {k: [] for k in PLACES}
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for line in read(f"/proc/{pid}/maps").splitlines():
            span, rights = line.split()[:2]
            a, b = (int(x, 16) for x in span.split("-"))
            if "x" in rights and a >= 0x700000000000 and a < 1 << 47:
                mem.seek(a)
                code = mem.read(b - a)
                for k, v in PLACES.items():
                    out[k] += [a + m.end() for m in re.finditer(re.escape(v), code)]
    assert all(len(v) == 1 for v in out.values()), f"process {pid}: {out}"
    return {k: v[0] for k, v in out.items()}


class Registry(http.server.BaseHTTPRequestHandler):
    """An image whose only layer begins and never ends: who fetches it is there to be looked at, and has long put up its walls."""
    protocol_version = "HTTP/1.1"
    config = json.dumps({"architecture": "amd64", "os": "linux", "config": {}, "rootfs": {"type": "layers", "diff_ids": ["sha256:" + "0" * 64]}}).encode()
    layer = "sha256:" + "1" * 64

    def do_GET(self):
        name = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
        kinds = "application/vnd.oci.image."
        manifest = json.dumps({
            "schemaVersion": 2, "mediaType": kinds + "manifest.v1+json",
            "config": {"mediaType": kinds + "config.v1+json", "digest": name(self.config), "size": len(self.config)},
            "layers": [{"mediaType": kinds + "layer.v1.tar+gzip", "digest": self.layer, "size": 1000}],
        }).encode()
        body = manifest if "/manifests/" in self.path else self.config if self.path.endswith(name(self.config)) else b""
        slow = self.path.endswith(self.layer)
        self.send_response(200)
        self.send_header("Content-Type", kinds + "manifest.v1+json")
        self.send_header("Content-Length", "1000" if slow else str(len(body)))
        self.end_headers()
        self.wfile.write(b"\x1f\x8b" if slow else body)
        self.wfile.flush()
        if slow:
            self.server.asked.set()
            self.server.over.wait(120)

    def log_message(self, *_):
        pass


def kind(pid, parent, exe, args):
    """What this process is, by what it was started as."""
    if "memfd:stub" in exe:
        return "stub-parent" if "memfd:stub" not in os.readlink(f"/proc/{parent}/exe") else "stub"
    if "net-broker" in args:
        return "launcher" if "launch" in args else "broker"
    if "pull-helper" in args:
        return "image-helper"
    # What a server forks from itself without starting a program keeps its words: the starter of the image helpers. Nothing else does that.
    if ("--worker" in args or "--multi" not in args) and args == read(f"/proc/{parent}/cmdline").split("\0")[:-1]:
        return "image-starter"
    if "--worker" in args:
        return "server"
    if "--multi" not in args:
        return "server"
    return "starter" if "--multi" in read(f"/proc/{parent}/cmdline").split("\0") else "front"


def holds(t):
    """The descriptors of thread `t`: the name of the file, and which file it is. Threads may have tables of their own, as a worker's do."""
    out = {}
    for x in Path(f"/proc/{t}/fd").iterdir():
        name = os.readlink(x)
        out[int(x.name)] = ["pidfd" if "pidfd" in name else re.sub(r"^/memfd:(\w+).*|:\[.*", r"\1", name) if "memfd" in name else name.split(":")[0], os.stat(x).st_ino]
    return out


def main():
    print(json.dumps(run(["--multi"]) + run([])))


def run(multi):
    snowglob, image, store = sys.argv[1:]
    port, w = 18000 + os.getpid() % 2000, Path(tempfile.mkdtemp(prefix="filters."))
    data = w / "data"
    shutil.copytree(Path(store) / "blobs", data / "blobs")
    (w / "rules.json").write_text(json.dumps({"allow": [{"host": "example.com"}]}))
    env = {"PATH": os.environ["PATH"], "HOME": str(w)}
    # Without `--multi` there are no tenants.
    add = subprocess.run([snowglob, "keys", "manager", "x", "--data", str(data), *(["--tenant", "one"] if multi else [])], env=env, capture_output=True, text=True, check=True).stdout
    key = re.search(r"(?:sg|mote)_\w+|[\w-]{24,}", add)[0]
    registry = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Registry)
    registry.daemon_threads, registry.asked, registry.over = True, threading.Event(), threading.Event()
    threading.Thread(target=registry.serve_forever, daemon=True).start()
    host = f"127.0.0.1:{registry.server_port}"
    subprocess.run([snowglob, "registry", "add", host, "--plain-http", "--data", str(data), *(["--tenant", "one"] if multi else [])], env=env, input="", capture_output=True, text=True, check=True)
    log = open(w / "log", "w")
    user = ["--network-user", "54321"]
    path = w / "snowglob.sock"
    server = subprocess.Popen([snowglob, "serve", *(multi or ["--socket", str(path)]), "--image", image, "--cpus", "4", "--listen", f"127.0.0.1:{port}", "--data", str(data),
                               "--network", str(w / "rules.json"), *user], env=env, stdout=log, stderr=log, start_new_session=True)

    def ask(path, body):
        r = urllib.request.Request(f"http://127.0.0.1:{port}{path}", json.dumps(body).encode(), {"Authorization": f"Bearer {key}", "Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=60) as f:
            return json.loads(f.read())

    try:
        for i in range(60):
            try:
                s = ask("/v1/sessions", {"session_id": "a", "network": {"allow": [{"host": "example.com"}]}})
                break
            except (urllib.error.URLError, OSError) as e:
                why = e.read().decode() if hasattr(e, "read") else e
                if server.poll() is not None or i == 59:
                    sys.exit(f"the server did not make a session: {why}\n{read(w / 'log')}")
                time.sleep(1)
        busy = "for i in 1 2 3; do (while :; do :; done) & done; sleep 0.5; (wget -T 1 -O /dev/null http://example.com/ || true) 2>/dev/null; echo done"
        r = ask("/v1/sessions/a/exec", {"command": busy})
        print(f"session {s}, command {r}", file=sys.stderr)
        if not multi:
            # A client of the socket whose command still runs when we look.
            c = socket.socket(socket.AF_UNIX)
            c.connect(str(path))
            c.settimeout(60)
            assert b'"ready":true' in c.recv(4096)
            c.sendall(b'{"id":1,"op":"exec","command":"sleep 50"}\n')
            time.sleep(1)
        ask("/v1/templates", {"name": "slow", "image": f"{host}/slow:1"})
        if not registry.asked.wait(60):
            sys.exit(f"no image helper asked for the layer\n{read(w / 'log')}")
        got, left = [], 0
        for pid in below(server.pid):
            exe, cmd = os.readlink(f"/proc/{pid}/exe"), read(f"/proc/{pid}/cmdline").split("\0")[:-1]
            parent = int(re.search(r"^PPid:\s*(\d+)", read(f"/proc/{pid}/status"), re.M)[1])
            what = kind(pid, parent, exe, cmd)
            at = places(pid) if what == "stub" else {}
            for t in sorted(int(x.name) for x in Path(f"/proc/{pid}/task").iterdir()):
                seen = look(pid, t)
                if seen is None:
                    left += 1
                    print(f"gone while we looked: thread {t} of {what} {pid}", file=sys.stderr)
                    continue
                comm, f = seen
                has = holds(t) if what.startswith("stub") else {}
                # A helper is started through a descriptor, whose number is its name then.
                comm = "exe" if what == "image-helper" and comm.isdigit() else comm
                got.append({"pid": pid, "tid": t, "parent": parent, "process": what, "places": at, "holds": has, "thread": comm, "filters": f})
        # A thread that ended is not judged; more than a few, and what is judged is too little.
        if left > GONE_MAX:
            sys.exit(f"{left} threads ended while we looked, of {len(got) + left}: more than {GONE_MAX}, too few are left to judge")
        print(f"{len(got)} threads, {left} of them gone while we looked", file=sys.stderr)
        return got
    finally:
        os.killpg(server.pid, signal.SIGTERM)
        try:
            server.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(server.pid, signal.SIGKILL)
        shutil.rmtree(w, ignore_errors=True)


if __name__ == "__main__":
    main()
