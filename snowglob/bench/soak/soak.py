#!/usr/bin/env python3
"""One server that works for a long time: load over the real HTTP API, known answers, and what the host has left.

  setup.py IN                                                            once: programs for the machines
  soak.py --snowglob BIN --inputs IN --data DIR --out DIR --minutes 60       DIR holds the store, OUT the results

Faults: --kill S       about every S seconds the server is killed (kill -9, one time in three SIGTERM) and started again
        --files N      descriptors the server may have
        --store tree --store-mib N    a store with a limit; one more worker writes until it is full
Controls, each must be found: --plant wrong     changes a file of a machine behind the back of its worker
                              --plant machine   makes machines that nobody owns
                              --plant answer    takes acknowledged state back after a crash (with --kill)
                              leak.patch        a server that leaks 256 KiB with every 20th command

OUT: samples.jsonl (every --every seconds), failures.jsonl, go-test.jsonl (the whole output of each Go round that did not
end as wanted, the known flake of TestVersion6 included: load.py), server.log, summary.json. `report` is printed at the end.
The exit code is 0 only if nothing was wrong, lost, left over or growing. Starts the server with an empty environment."""
import argparse, collections, json, os, random, signal, statistics, subprocess, sys, threading, time, traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import load
from client import Box, Client, Gone, Ledger, Refused, Wrong, stats

MIB = 1 << 20
IMAGES = {"pg": "postgres:17-alpine", "go": "golang:1.25-alpine"}
WORKERS = "agent_xml*2 agent_go*1 suite*2 short*2 rude*2 killer*1"


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return ""


def processes():
    """pid -> (parent, start time)."""
    out = {}
    for p in filter(str.isdigit, os.listdir("/proc")):
        s = read(f"/proc/{p}/stat").rpartition(")")[2].split()
        if s:
            out[int(p)] = (int(s[1]), s[19])
    return out


def tree(pid):
    kids, all_ = collections.defaultdict(list), processes()
    for p, (up, _) in all_.items():
        kids[up].append(p)
    out, todo = {}, [pid]
    while todo:
        p = todo.pop()
        if p in all_:
            out[p] = all_[p][1]
        todo += kids[p]
    return out


class Server:
    def __init__(self, a, w):
        self.a, self.w, self.p, self.log = a, w, None, open(a.out + "/server.log", "ab")
        self.epoch, self.down, self.starts = 0, True, []

    def start(self):
        a = self.a
        env = {"PATH": "/usr/bin:/bin", "HOME": a.data, "SNOWGLOB_DOCKER_MIRROR": "mirror.gcr.io"}
        env |= {k: os.environ[k] for k in ("HTTPS_PROXY", "SSL_CERT_FILE") if k in os.environ}
        env |= dict(e.split("=", 1) for e in a.env)
        cmd = [a.snowglob, "serve", "--listen", f"127.0.0.1:{a.port}", "--data", a.data, "--tenant-mib", str(a.tenant_mib)]
        if a.store == "tree":
            cmd += ["--store", "tree", "--store-mib", str(a.store_mib)]
        sh = f"ulimit -c 0; ulimit -n {a.files}; exec taskset -c {a.cpus} \"$@\""
        t = time.time()
        self.log.flush()
        self.p = subprocess.Popen(["bash", "-c", sh, "sh", *cmd], env=env, stdout=self.log, stderr=self.log, stdin=subprocess.DEVNULL, start_new_session=True)
        while True:
            if self.p.poll() is not None:
                raise SystemExit(f"the server ended with {self.p.returncode}, see server.log")
            try:
                self.w.c.call("GET", "/healthz", timeout=5)
                break
            except (Gone, Wrong):
                time.sleep(0.02)
            if time.time() - t > 300:
                raise SystemExit("the server does not answer")
        self.starts.append(round(time.time() - t, 2))
        self.down = False

    def end(self, sig):
        """(seconds until it was gone, processes of it that were still there 2 s later)"""
        mine, t = tree(self.p.pid), time.time()
        self.p.send_signal(sig)
        try:
            self.p.wait(120)
        except subprocess.TimeoutExpired:
            self.w.fail("server", Wrong(f"it still runs 120 s after signal {sig}"))
            self.p.kill()
            self.p.wait()
        took = time.time() - t
        time.sleep(2)
        now = processes()
        left = [p for p, s in mine.items() if now.get(p, (0, ""))[1] == s]
        if left:
            self.w.fail("server", Wrong(f"{len(left)} of {len(mine)} processes outlive it: {[read(f'/proc/{p}/cmdline')[:60] for p in left[:3]]}"))
        return took


class Soak:
    """What load.py sees as `w`."""

    def __init__(self, a):
        self.a, self.ledger, self.stats, self.sums = a, Ledger(), stats(), {}
        self.c = Client(a.port, "", self.ledger, self.stats)
        self.server = Server(a, self)
        self.tolerant = a.files < 4096 or a.store == "tree"
        self.gate, self.stop = threading.Event(), False
        self.m, self.active, self.failures, self.kept = threading.Lock(), 0, 0, 0
        self.took = collections.defaultdict(list)
        self.probes = collections.defaultdict(list)
        self.last_down = 0
        self.why = None

    epoch = property(lambda self: self.server.epoch)

    def input(self, name):
        with open(f"{self.a.inputs}/{name}", "rb") as f:
            return f.read()

    def base(self, name):
        return Box(self.c, name, make=False)

    def think(self, r, much=1.0):
        time.sleep(r.uniform(0.02, 0.5) * much * self.a.think)

    def crashing(self, since=None):
        return self.server.down or time.time() - self.last_down < 20 or (since is not None and since != self.epoch)

    def wait_up(self):
        while self.server.down and not self.stop:
            time.sleep(0.05)

    def fail(self, who, e):
        with self.m:
            self.failures += 1
            if self.failures > 10 * self.a.max_failures:
                return
            line = {"t": round(time.time() - self.t0, 1), "who": who, "kind": type(e).__name__, "what": str(e)[:3000]}
            if not isinstance(e, (Wrong, Gone, Refused)):
                line["trace"] = "".join(traceback.format_exception(e))[-3000:]
            with open(self.a.out + "/failures.jsonl", "a") as f:
                f.write(json.dumps(line) + "\n")
            print(f"FAIL {line['t']:.0f}s {who}: {line['kind']} {line['what'][:300]}", flush=True)
            if self.failures >= self.a.max_failures:
                self.why = self.why or "too many failures"

    # ---- threads ----

    def rounds(self, kind, i):
        r, k = random.Random(f"{self.a.seed}/{kind}/{i}"), 0
        time.sleep(r.uniform(0, 3))
        while not self.stop:
            if not self.gate.wait(1):
                continue
            with self.m:
                self.active += 1
            try:
                k += 1
                self.round(kind, f"{kind.replace('_', '-')}{i}-{k}", r)
            finally:
                with self.m:
                    self.active -= 1

    def round(self, kind, name, r):
        names, boxes, epoch, t, bad = [], [], self.epoch, time.time(), False

        def box(fork=None, count=1):
            n = f"{name}.{len(names)}"
            if not fork:
                names.append(n)
                boxes.append(Box(self.c, n, tolerant=self.tolerant))
                return boxes[-1]
            names.extend(f"{n}-{j}" for j in range(1, count + 1))
            out = []
            for s in self.c.fork(fork, n, count):
                b = Box(self.c, s["session_id"], make=False, tolerant=self.tolerant)
                b.fork_ports, b.unknown = {p["port"]: p["tap_port"] for p in s["services"]}, True
                out.append(b)
            boxes.extend(out)
            return out

        try:
            load.KINDS[kind](self, r, box)
            self.stats[f"rounds {kind}"] += 1
            self.took[kind].append(time.time() - t)
        except (Gone, Refused, Wrong) as e:
            refusal = isinstance(e, Refused) and e.status in (0, 429, 503, 507)
            if self.crashing(epoch) and (isinstance(e, Gone) or refusal):
                self.stats["rounds cut by a crash"] += 1
                self.after_crash(kind, boxes)
            elif self.tolerant and (refusal or isinstance(e, Gone)):
                self.stats[f"refused {str(e)[:60]}"] += 1
                time.sleep(1)
            else:
                bad = True
                self.fail(name, e)
        except Exception as e:
            bad = True
            self.fail(name, e)
        # The first few that were wrong stay for whoever looks into it.
        if bad and self.kept < 5:
            self.kept += 1
            return
        try:
            for n in names:
                self.c.delete(n)
        except Wrong as e:
            self.fail(name, e)

    def after_crash(self, kind, boxes):
        self.wait_up()
        for b in boxes:
            try:
                b.after_crash()
            except (Gone, Refused) as e:
                if not self.crashing(None):
                    self.fail(b.name, e)
            except Wrong as e:
                self.fail(b.name, e)

    def sleepers(self, part, parts):
        r, a = random.Random(f"{self.a.seed}/sleepers/{part}"), self.a
        n, all_, gen = a.sleepers // parts, [], 0
        most = max(60, a.minutes * 60 / 3)

        def make():
            nonlocal gen
            gen += 1
            # One in five waits until the end.
            wait = (a.minutes * 60 * 0.8, a.minutes * 60 * 0.9) if gen % 5 == 1 and gen <= n else (15, min(most, 1800))
            self.names.add(f"sleep{part}-{gen}")
            return load.Sleeper(self, r, f"sleep{part}-{gen}", wait)

        while not self.stop:
            if not self.gate.wait(1):
                continue
            with self.m:
                self.active += 1
            epoch, s = self.epoch, None
            try:
                if len(all_) < n:
                    all_.append(make())
                    continue
                s = min(all_, key=lambda x: x.due)
                if s.due > time.time():
                    time.sleep(0.2)
                    continue
                s.check()
                if s.n >= 5 or r.random() < 0.3:
                    all_.remove(s)
                    s.b.delete()
            except Exception as e:
                known = isinstance(e, Gone) or isinstance(e, Refused) and e.status in (0, 429, 503, 507)
                if known and self.crashing(epoch):
                    self.wait_up()
                    if s is None:  # half made
                        self.c.delete(f"sleep{part}-{gen}")
                elif known and self.tolerant:
                    self.stats[f"refused {str(e)[:60]}"] += 1
                    (s.b if s else Box(self.c, f"sleep{part}-{gen}", make=False)).delete()
                    if s in all_:
                        all_.remove(s)
                    time.sleep(1)
                else:
                    self.fail("sleeper", e)
                    if s in all_:
                        all_.remove(s)
            finally:
                with self.m:
                    self.active -= 1

    def prober(self):
        """The same small things again and again, beside the load: a command, a machine of its own, and a program of the host to compare with."""
        i, b = 0, None
        while not self.stop:
            i += 1
            epoch = self.epoch
            try:
                if b is None:
                    self.c.delete("probe")
                    b = Box(self.c, "probe", tolerant=self.tolerant)
                t = time.perf_counter()
                b.ex(f"echo probe {i}", f"probe {i}")
                self.probes["command"].append(time.perf_counter() - t)
                b.hist = []
                if i % 10 == 0:
                    t = time.perf_counter()
                    p = Box(self.c, f"probe-{i}", tolerant=self.tolerant)
                    p.ex("echo hi", "hi")
                    p.delete()
                    self.probes["machine"].append(time.perf_counter() - t)
                    t = time.perf_counter()
                    os.waitpid(os.posix_spawn("/bin/true", ["true"], {}), 0)
                    self.probes["host"].append(time.perf_counter() - t)
            except (Gone, Refused, Wrong) as e:
                if self.crashing(epoch) and not isinstance(e, Wrong):
                    self.wait_up()
                    try:
                        b and b.after_crash()
                    except (Gone, Refused):
                        pass
                    except Wrong as e:
                        self.fail("probe", e)
                    b = None
                    self.c.delete(f"probe-{i}")
                elif self.tolerant and not isinstance(e, Wrong):
                    self.stats[f"refused {str(e)[:60]}"] += 1
                    self.c.delete(f"probe-{i}")
                    b = None
                    time.sleep(1)
                else:
                    self.fail("probe", e)
                    b = None
            time.sleep(0.25)

    def killer(self):
        r = random.Random(f"{self.a.seed}/kill")
        end = time.time() + r.uniform(0.7, 1.3) * self.a.kill
        while not self.stop:
            time.sleep(0.2)
            if time.time() < end or not self.gate.is_set():
                continue
            self.crash(signal.SIGTERM if r.random() < 1 / 3 else signal.SIGKILL)
            end = time.time() + r.uniform(0.7, 1.3) * self.a.kill

    def crash(self, sig):
        s = self.server
        if self.a.plant == "answer":
            self.plant_answer()
        s.down, self.last_down = True, time.time()
        self.stats["crashes" if sig == signal.SIGKILL else "stops"] += 1
        took = s.end(sig)
        s.epoch += 1
        here, may = self.ledger.both()
        s.start()
        self.last_down = time.time()
        there = self.listed()
        now, may2 = self.ledger.both()
        if lost := (here & now) - there - may - may2:
            self.fail("server", Wrong(f"{len(lost)} machines are gone after the crash: {sorted(lost)[:5]}"))
        print(f"{time.time() - self.t0:.0f}s signal {sig}: gone after {took:.2f} s, answers after {s.starts[-1]} s, {len(there)} machines", flush=True)

    def plant(self):
        """Controls: something is wrong on purpose."""
        r, i = random.Random(1), 0
        while not self.stop:
            time.sleep(r.uniform(5, 15))
            if not self.gate.is_set():
                continue
            i += 1
            try:
                if self.a.plant == "machine":
                    self.c.ok("POST", "/v1/sessions/stray-%d/exec" % i, {"command": "head -c 2000000 /dev/urandom > f", "create_if_missing": True})
                elif self.a.plant == "wrong":
                    for n in sorted(self.ledger.both()[0]):
                        if n.startswith("agent-xml"):
                            self.c.ok("POST", f"/v1/sessions/{n}/exec", {"command": "echo >> /work/xmltodict.py"})
                            self.stats["planted"] += 1
                            break
            except (Gone, Refused, Wrong):
                pass

    def plant_answer(self):
        """What every machine has counted is taken back, as if its answers had not been stored. Whoever looks after the crash must see it."""

        def back(n):
            try:
                self.c.call("POST", f"/v1/sessions/{n}/exec", {"command": "echo -1 > /tmp/.n"})
                self.stats["planted"] += 1
            except Gone:
                pass

        ts = [threading.Thread(target=back, args=(n,), daemon=True) for n in self.ledger.both()[0] if not n.startswith("base")]
        for x in ts:
            x.start()
        for x in ts:
            x.join(2)

    # ---- what the host has left ----

    def listed(self):
        return {s["session_id"] for s in self.c.ok("GET", "/v1/sessions")["sessions"]}

    def names_right(self):
        """Machines that nobody owns, or that are gone. Only those that were settled before and after count."""
        try:
            here, may = self.ledger.both()
            there = self.listed()
            here2, may2 = self.ledger.both()
        except (Gone, Refused):
            return
        if extra := there - here - may - here2 - may2 - self.strays:
            self.strays |= extra
            self.fail("ledger", Wrong(f"{len(extra)} machines that nobody owns: {sorted(extra)[:5]}"))
        if lost := (here & here2) - there - may - may2:
            self.fail("ledger", Wrong(f"{len(lost)} machines are gone: {sorted(lost)[:5]}"))
            self.ledger.gone(*lost)

    strays = frozenset()
    names = set()

    def sample(self, kind):
        d = {"t": round(time.time() - self.t0, 1), "kind": kind}
        mem = {l.split(":")[0]: int(l.split()[1]) / 1024 for l in read("/proc/meminfo").splitlines()}
        for k in ("MemAvailable", "PageTables", "Slab", "Shmem", "KernelStack", "SUnreclaim"):
            d["host " + k] = round(mem.get(k, 0), 1)
        pid = self.server.p.pid
        procs = tree(pid)
        got = collections.Counter()
        for p in procs:
            s = dict(l.split(":", 1) for l in read(f"/proc/{p}/status").splitlines() if ":" in l)
            who = "server" if p == pid else "children"
            for k in ("RssAnon", "RssFile", "RssShmem", "VmPTE"):
                got[f"{who} {k}"] += int(s.get(k, "0").split()[0]) / 1024
            got[f"{who} threads"] += int(s.get("Threads", "0"))
        d["processes"] = len(procs)
        d |= {k: round(v, 1) for k, v in got.items()}
        fds, memfd = collections.Counter(), {}
        try:
            for f in os.listdir(f"/proc/{pid}/fd"):
                try:
                    to = os.readlink(f"/proc/{pid}/fd/{f}")
                    fds[to.split(":")[0] if ":" in to else "files"] += 1
                    if to.startswith("/memfd:"):
                        s = os.stat(f"/proc/{pid}/fd/{f}")
                        memfd[s.st_ino] = s.st_blocks * 512 / MIB
                except OSError:
                    pass
        except OSError:
            pass
        d["fds"], d["memfd"] = sum(fds.values()), round(sum(memfd.values()), 1)
        d["fds of"] = dict(fds.most_common(6))
        d["sockets"] = fds["socket"]
        sizes, count = collections.Counter(), collections.Counter()
        for top, _, files in os.walk(self.a.data):
            for f in files:
                try:
                    s = os.stat(f"{top}/{f}")
                except OSError:
                    continue
                k = "blobs" if "/blobs" in top else {"wal": "log", "s": "sessions", "t": "templates", "new": "unfinished"}.get(f.split("-")[0], "tree" if "store" in f or "/store" in top else "other")
                sizes[k] += s.st_blocks * 512 / MIB
                count[k] += 1
        d["store"] = {k: [count[k], round(v, 1)] for k, v in sizes.items()}
        d["store files"] = sum(count.values()) - count["blobs"]
        d["store MiB"] = round(sum(sizes.values()) - sizes["blobs"], 1)
        try:
            s = self.c.ok("GET", "/api/console/stats")
            d["frames"] = round(s["live_frames_kib"] / 1024, 1)
            d["machines"] = s["sessions"]
        except (Gone, Refused, KeyError):
            pass
        v = os.statvfs(self.a.data)
        d["disk free"] = round(v.f_bavail * v.f_frsize / MIB)
        t = read(f"/proc/{pid}/stat").rpartition(")")[2].split()
        d["server cpu"] = (int(t[11]) + int(t[12])) / 100 if t else 0
        for k in list(self.probes):
            v, self.probes[k] = sorted(self.probes[k]), []
            if v:
                d[f"{k} n"], d[f"{k} p50"], d[f"{k} p99"] = len(v), round(v[len(v) // 2] * 1e3, 2), round(v[min(len(v) - 1, len(v) * 99 // 100)] * 1e3, 2)
                d.setdefault("raw", {})[k] = [round(x * 1e3, 2) for x in v[:: max(1, len(v) // 100)]]
        d["took"] = {}
        for k in list(self.took):
            v, self.took[k] = self.took[k], []
            if v:
                d["took"][k] = [len(v), round(statistics.median(v), 2), round(max(v), 2)]
        d["done"] = {k: v for k, v in sorted(self.stats.items())}
        d["failures"] = self.failures
        with open(self.a.out + "/samples.jsonl", "a") as f:
            f.write(json.dumps(d) + "\n")
        self.samples.append(d)
        pick = ("host MemAvailable", "server RssAnon", "memfd", "frames", "server VmPTE", "children VmPTE", "processes", "fds", "machines", "store MiB", "command p50", "command p99", "failures")
        print(f"{d['t']:6.0f}s {kind:6} " + "  ".join(f"{k.replace('host ', '').replace('server ', '')} {d.get(k, '-')}" for k in pick), flush=True)
        if d["disk free"] < self.a.keep_disk:
            self.why = self.why or f"only {d['disk free']} MiB of the disk are free"
        if d["host MemAvailable"] < self.a.keep_memory:
            self.why = self.why or f"only {d['host MemAvailable']} MiB of memory are available"
        return d

    def quiet(self, kind):
        """Everybody ends the round and deletes its machines; those that wait, the bases and the probe stay."""
        self.gate.clear()
        t = time.time()
        while self.active:
            time.sleep(0.2)
            if time.time() - t > 900:
                self.fail("quiet", Wrong(f"{self.active} rounds have not ended after 900 s"))
                break
        # Processes are kept for 10 s after use, connections for a while, and freed memory goes back once a minute.
        time.sleep(self.a.rest)
        self.names_right()
        return self.sample(kind)

    # ---- all together ----

    def run(self):
        a = self.a
        self.t0, self.samples, self.strays, self.names = time.time(), [], set(), set()
        out = subprocess.run([a.snowglob, "keys", "manager", "soak", "--data", a.data], env={"PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=True).stdout
        self.c.key = next(x for x in out.split() if x.startswith(("sg_", "mote_")))
        self.server.start()
        for name, image in {"default": None, **IMAGES}.items():
            if image:
                self.c.ok("POST", "/v1/templates", {"name": name, "image": image})
            while (t := self.c.ok("GET", f"/v1/templates/{name}")["template"])["status"] != "ready":
                if t["status"] == "failed":
                    raise SystemExit(f"template {name}: {t['error']}")
                time.sleep(0.5)
        self.sample("empty")
        load.prepare(self)
        self.sample("ready")
        kinds = [(k.split("*")[0], int(k.split("*")[1])) for k in a.workers.split()]
        if a.store == "tree":
            kinds.append(("filler", 1))
        ts = [threading.Thread(target=self.rounds, args=(k, i), daemon=True) for k, n in kinds for i in range(n)]
        if a.sleepers:
            ts += [threading.Thread(target=self.sleepers, args=(i, 2), daemon=True) for i in range(2)]
        ts.append(threading.Thread(target=self.prober, daemon=True))
        if a.kill:
            ts.append(threading.Thread(target=self.killer, daemon=True))
        if a.plant in ("wrong", "machine"):
            ts.append(threading.Thread(target=self.plant, daemon=True))
        begin = time.time()
        self.gate.set()
        for t in ts:
            t.start()
        end, floor = begin + a.minutes * 60, begin + a.floor * 60
        while time.time() < end and not self.why:
            if floor + a.floor * 20 > end:
                floor = end + 1  # the last quiet moment is the one after the load
            time.sleep(max(0, min(a.every, floor - time.time(), end - time.time())))
            if self.server.p.poll() is not None and not self.server.down:
                self.fail("server", Wrong(f"it ended by itself with {self.server.p.returncode}"))
                self.why = "the server ended"
            elif time.time() >= floor:
                self.quiet("floor")
                self.gate.set()
                floor = time.time() + a.floor * 60
            else:
                self.names_right()
                self.sample("load")
        last = self.quiet("floor") if self.why != "the server ended" else None
        self.stop = True
        for t in ts:
            t.join(60)
        if last:
            for n in sorted(self.listed()):
                self.c.delete(n)
            time.sleep(a.rest)
            last = self.sample("end")
            took = self.server.end(signal.SIGTERM)
            self.server.start()
            again = self.sample("again")
            print(f"stopped in {took:.1f} s, started in {self.server.starts[-1]} s")
            self.server.end(signal.SIGTERM)
        elif self.server.p.poll() is None:
            self.server.end(signal.SIGTERM)
        return judge(self.samples, self.failures, self.why, self.stats, a.out)


# What may be added between the second quiet moment and the last, in MiB or pieces. The first is still warming up.
# Freed memory lies between memory in use and goes back in steps, over minutes: without a leak quiet moments differ by up to 90 MiB
# and lie 100 to 150 above the start. The planted leak has to be above these limits, and a small one needs a long run.
GROWTH = {"server RssAnon": 60, "server VmPTE": 6, "memfd": 64, "frames": 24, "children RssAnon": 8, "children VmPTE": 6, "processes": 12,
          "server threads": 4, "fds": 12, "sockets": 8, "store files": 8, "store MiB": 100, "host Slab": 60, "host PageTables": 12}


def judge(samples, failures, why, done, out):
    bad = [f"{failures} wrong answers or lost requests"] if failures else []
    if why:
        bad.append(f"stopped early: {why}")
    floors = [s for s in samples if s["kind"] == "floor"]
    table = {}
    for k, limit in GROWTH.items():
        v = [s.get(k, 0) for s in floors]
        if len(v) < 3:
            continue
        pairs = [(x < y) - (x > y) for i, x in enumerate(v) for y in v[i + 1 :]]
        trend, more = sum(pairs) / len(pairs), v[-1] - v[1]
        table[k] = {"floors": v, "more": round(more, 1), "trend": round(trend, 2)}
        # A long run gets no more room than a short one: what grows by a little each hour is what we look for.
        if more > limit and trend >= 0.5:
            bad.append(f"{k} grows: {v}")
    first, last = (next((s for s in seq if s["kind"] == k), None) for seq, k in ((samples, "empty"), (reversed(samples), "end")))
    if last:
        # A confined process leaves one descriptor until its place is used again, so there may be as many as there were at most
        # processes at a time; and a few threads for requests stay.
        most = max(s["processes"] for s in samples)
        for k, limit in {"processes": 24, "fds": 24 + 2 * most, "store files": 6, "memfd": 80, "server RssAnon": 180, "server threads": 16}.items():
            if last.get(k, 0) - first.get(k, 0) > limit:
                bad.append(f"after everything was deleted {k} is {last[k]}, before the load {first[k]}")
        if last.get("machines") or last["store"].get("sessions", [0])[0] or last["store"].get("templates", [0])[0] > 3:
            bad.append(f"left after everything was deleted: {last.get('machines')} machines, {last['store']}")
    busy = [s for s in samples if s["kind"] == "load" and "command p50" in s and "machine p50" in s]
    if len(busy) >= 6:
        third = len(busy) // 3
        for k in "command", "machine":
            a, b, ha, hb = (statistics.median(s[f"{n} p50"] for s in part) for n in (k, "host") for part in (busy[:third], busy[-third:]))
            table[f"{k} p50, first and last third, host the same"] = [a, b, ha, hb]
            if b / a > 1.3 * max(1, hb / ha):
                bad.append(f"{k} gets slower: p50 {a} ms, then {b} ms (a program of the host: {ha}, {hb})")
    s = {"clean": not bad, "bad": bad, "growth": table, "done": dict(sorted(done.items())), "empty": first, "end": last}
    with open(out + "/summary.json", "w") as f:
        json.dump(s, f, indent=1)
    print("\n" + "\n".join(f"{k:22} {v}" for k, v in table.items()))
    print("done: " + ", ".join(f"{k} {v}" for k, v in s["done"].items()))
    print("CLEAN" if not bad else "NOT CLEAN\n  " + "\n  ".join(bad))
    return not bad


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    for n in "snowglob", "inputs", "data", "out":
        p.add_argument("--" + n, required=True)
    for n, d in {"minutes": 10.0, "floor": 0.0, "every": 60.0, "rest": 62.0, "think": 1.0, "kill": 0.0}.items():
        p.add_argument("--" + n, type=float, default=d)
    for n, d in {"port": 8950, "files": 20000, "store-mib": 2048, "tenant-mib": 5000, "sleepers": 24, "seed": 1, "keep-disk": 5000, "keep-memory": 5000, "max-failures": 30}.items():
        p.add_argument("--" + n, type=int, default=d)
    p.add_argument("--store", default="files", choices=["files", "tree"])
    p.add_argument("--plant", choices=["wrong", "machine", "answer"])
    p.add_argument("--env", action="append", default=[], help="K=V for the server")
    p.add_argument("--cpus", default="0-2")
    p.add_argument("--workers", default=WORKERS)
    a = p.parse_args()
    a.floor = a.floor or a.minutes / 6
    a.data, a.out, a.snowglob, a.inputs = map(os.path.abspath, (a.data, a.out, a.snowglob, a.inputs))
    os.makedirs(a.out, exist_ok=True)
    if os.path.exists(a.out + "/samples.jsonl"):
        raise SystemExit(f"{a.out} has the results of another run")
    s = Soak(a)
    try:
        good = s.run()
    finally:
        if s.server.p and s.server.p.poll() is None:
            s.server.p.kill()
    sys.exit(0 if good else 1)
