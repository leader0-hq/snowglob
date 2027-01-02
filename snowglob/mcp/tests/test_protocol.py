"""Revision 2026-07-28 and the ones before it, over both transports."""
import http.client
import json
import re
import socket
import time
import unittest

from harness import TODAY, P, SECRET, VERSION, Case, Failure, Remote, events, meta, token, until

LEGACY = "2025-11-25"


class OverStdio(Case):
    def test_discover_and_list(self):
        a = self.stdio()
        d = a.request("server/discover")
        self.assertEqual((d["resultType"], d["supportedVersions"], d["capabilities"]), ("complete", [VERSION], {"tools": {}}))
        self.assertEqual(d["_meta"][P + "serverInfo"]["name"], "snowglob")
        self.assertIn("Call start first", d["instructions"])
        tools = a.request("tools/list")
        self.assertEqual([t["name"] for t in tools["tools"]], ["start", "run", "read_file", "write_file", "sql", "checkpoint",
                                                               "rewind", "branch", "compare", "keep"])
        self.assertTrue(tools["ttlMs"] > 0 and tools["cacheScope"] == "private")
        for t in tools["tools"][1:]:
            self.assertEqual(t["inputSchema"]["required"][0], "machine")
        self.assertEqual(tools, a.request("tools/list"))
        # What a model pays for having these tools, in characters.
        self.assertLess(len(json.dumps(tools["tools"])) + len(d["instructions"]), 10_800)

    def test_errors(self):
        a = self.stdio()
        for method, params, code in (("nonesuch", {}, -32601), ("initialized", {}, -32601), ("tools/call", {"name": "x"}, -32602),
                                     ("tools/call", {}, -32602), ("tools/list", {"cursor": "x"}, -32602), ("ping", {}, -32601)):
            with self.assertRaises(Failure) as e:
                a.request(method, params)
            self.assertEqual(e.exception.code, code, method)
        with self.assertRaises(Failure) as e:
            a.finish(a.begin("tools/list", version="2030-01-01"))
        self.assertEqual((e.exception.code, e.exception.data), (-32022, {"supported": [VERSION], "requested": "2030-01-01"}))
        for raw, code, id in ((b"{nope\n", -32700, None), (b"[]\n", -32600, None), (b'{"jsonrpc":"2.0","id":null,"method":"x"}\n', -32600, None),
                              (b'{"jsonrpc":"2.0","id":"q","method":"tools/list"}\n', -32602, "q"),
                              (b'{"jsonrpc":"2.0","id":"r","method":"tools/list","params":[]}\n', -32602, "r"),
                              (b"[" * 100_000 + b"\n", -32700, None), (b"x" * (17 << 20) + b"\n", -32600, None)):
            a.write(raw)
            m = a.inbox.get(timeout=10)
            self.assertEqual((m["error"]["code"], m.get("id")), (code, id), raw[:50])
        a.write(b"\n")
        self.assertEqual(a.request("server/discover")["resultType"], "complete")

    def test_missing_capabilities(self):
        a = self.stdio()
        m = meta()
        del m[P + "clientCapabilities"]
        a.write({"jsonrpc": "2.0", "id": "a", "method": "tools/list", "params": {"_meta": m}})
        self.assertEqual(a.inbox.get(timeout=5)["error"]["code"], -32602)

    def test_subscription_ends_at_once(self):
        a = self.stdio()
        id = a.begin("subscriptions/listen", {"notifications": {"toolsListChanged": True}})
        self.assertEqual(a.finish(id)["_meta"][P + "subscriptionId"], id)
        self.assertEqual(a.notes, [{"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged",
                                    "params": {"_meta": {P + "subscriptionId": id}, "notifications": {}}}])

    def test_old_client(self):
        a = self.stdio(modern=False)
        for asked, got in ((LEGACY, LEGACY), ("2025-06-18", "2025-06-18"), ("2024-01-01", LEGACY)):
            r = a.request("initialize", {"protocolVersion": asked, "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}})
            self.assertEqual((r["protocolVersion"], r["serverInfo"]["name"]), (got, "snowglob"))
        a.write({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual(a.request("ping"), {})
        self.assertEqual(len(a.request("tools/list")["tools"]), 10)
        a.start()
        self.assertEqual(a.run("echo hi"), "hi")
        with self.assertRaises(Failure) as e:
            a.request("server/discover")
        self.assertEqual(e.exception.code, -32601)

    def test_cancel(self):
        a = self.stdio().start()
        id = a.begin("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "touch begun; sleep 30; touch done"}})
        time.sleep(1)
        t0 = time.monotonic()
        a.write({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": id}})
        self.assertIn("begun", a.run("ls"))
        self.assertLess(time.monotonic() - t0, 5)
        self.assertTrue(a.waiting[id].empty())
        self.assertIn("before `touch begun", a.call("rewind"))
        a.write({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": "unknown"}})
        a.write({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {}})
        a.run("true")

    def test_parallel_calls(self):
        a = self.stdio().start()
        a.call("branch", names=["b"])
        call = lambda br: a.begin("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "sleep 1", "branch": br}})
        t0 = time.monotonic()
        for id in [call("main"), call("b")]:
            self.assertFalse(a.finish(id)["isError"])
        self.assertLess(time.monotonic() - t0, 1.8)
        # On one branch they queue, and each knows its own checkpoint.
        ids = [a.begin("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": f"echo {i} >> f", "branch": "b"}}) for i in range(8)]
        undos = [re.search(r"undo: (#\w+)", a.finish(i)["content"][0]["text"])[1] for i in ids]
        a.call("rewind", to=undos[5], branch="b")
        self.assertEqual(a.run("cat f", branch="b"), "0\n1\n2\n3\n4")

    def test_progress(self):
        a = self.stdio().start()
        id = a.begin("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "sleep 6"}}, progressToken="p")
        a.finish(id)
        self.assertEqual([(n["method"], n["params"]["progressToken"]) for n in a.notes], [("notifications/progress", "p")])

    def test_end_of_input_stops_the_command(self):
        a = self.stdio().start()
        a.begin("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "sleep 30"}})
        m = until(lambda: next((m for m in self.fake.machines.values() if m.proc), None))
        code, err = a.close()
        self.assertEqual((code, err), (0, ""))
        until(lambda: m.proc is None, 5)


class OverHTTP(Case):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        from harness import Web
        cls.w = Web(cls.fake.url, cls.fake.secret, "--allow-origin", "https://app.example")
        cls.addClassCleanup(cls.w.close)

    def client(self, name="alice"):
        return Remote(self.w.port, token(name))

    def test_calls(self):
        a = self.client()
        self.assertEqual(a.request("server/discover")["supportedVersions"], [VERSION])
        a.start()
        self.assertEqual(a.run("echo hi"), "hi")
        self.assertIn("exit 0 after 1.", a.call("run", command="sleep 1.5"))  # as an event stream

    def test_progress_and_streams(self):
        a = self.client().start()
        a.request("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "sleep 5.5"}}, progressToken=7)
        self.assertEqual([n["params"]["progressToken"] for n in a.notes], [7])
        r = a.request("subscriptions/listen", {"notifications": {}})
        self.assertEqual(a.notes[0]["method"], "notifications/subscriptions/acknowledged")
        self.assertEqual(a.notes[0]["params"]["_meta"], {P + "subscriptionId": r["_meta"][P + "subscriptionId"]})

    def test_headers_must_match(self):
        a = self.client()
        body = a.body("tools/call", {"name": "start", "arguments": {}})
        good = a.headers("tools/call", "start")
        before = len(self.sessions())
        for change in ({"Mcp-Method": "tools/list"}, {"Mcp-Method": None}, {"Mcp-Name": "run"}, {"Mcp-Name": None}, {"Mcp-Name": "=?base64?!?="},
                       {"MCP-Protocol-Version": None}, {"MCP-Protocol-Version": LEGACY}, {"Mcp-Method": "TOOLS/CALL"}):
            h = {k: v for k, v in {**good, **change}.items() if v}
            status, _, raw = a.post(body, h)
            self.assertEqual((status, json.loads(raw)["error"]["code"], json.loads(raw)["id"]), (400, -32020, body["id"]), change)
        self.assertEqual(len(self.sessions()), before)
        status, _, _ = a.post(body, {**good, "Mcp-Name": "=?base64?c3RhcnQ=?="})
        self.assertEqual(status, 200)

    def test_statuses(self):
        a = self.client()
        with self.assertRaises(Failure) as e:
            a.request("nonesuch")
        self.assertEqual((e.exception.code, e.exception.status), (-32601, 404))
        with self.assertRaises(Failure) as e:
            a.request("tools/call", {"name": "nonesuch"})
        self.assertEqual((e.exception.code, e.exception.status), (-32602, 200))
        body = a.body("tools/list", version="2030-01-01")
        status, _, raw = a.post(body, a.headers("tools/list", version="2030-01-01"))
        self.assertEqual((status, json.loads(raw)["error"]["code"]), (400, -32022))
        body = a.body("tools/list")
        del body["params"]["_meta"][P + "clientCapabilities"]
        status, _, raw = a.post(body, a.headers("tools/list"))
        self.assertEqual((status, json.loads(raw)["error"]["code"]), (400, -32602))
        status, _, raw = a.post(b"{nope", a.headers("tools/list"))
        self.assertEqual((status, json.loads(raw)["error"]["code"]), (400, -32700))
        status, h, _ = a.post(b"", a.headers("x"), method="GET")
        self.assertEqual((status, h["allow"]), (405, "POST"))
        self.assertEqual(a.post(b"", a.headers("x"), method="DELETE")[0], 405)
        self.assertEqual(a.post(b"{}", a.headers("x"), path="/")[0], 404)
        note = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}}
        self.assertEqual(a.post(note, a.headers("notifications/cancelled"))[::2], (202, b""))

    def test_who_may_call(self):
        a, body = self.client(), None
        body, h = a.body("tools/list"), a.headers("tools/list")
        good = h["Authorization"]
        name, expires, mac = good.split(".")[1:]
        for t in (None, "Bearer x", good + "0", "Basic " + good[7:], "Bearer " + token("alice", -1), f"Bearer mmcp.bob.{expires}.{mac}",
                  f"Bearer mmcp.{name}.{int(expires) + 9}.{mac}", "Bearer ", "Bearer mmcp...", "Bearer \xff"):
            status, r, _ = a.post(body, {k: v for k, v in {**h, "Authorization": t}.items() if v is not None})
            self.assertEqual((status, r["www-authenticate"][:6]), (401, "Bearer"), t)
        self.assertEqual(a.post(body, {**h, "Origin": "https://evil.example"})[0], 403)
        self.assertEqual(a.post(body, {**h, "Origin": "null"})[0], 403)
        self.assertEqual(a.post(body, {**h, "Host": "evil.example"})[0], 403)
        self.assertEqual(a.post(body, {**h, "Host": "localhost:1234"})[0], 200)
        status, r, _ = a.post(body, {**h, "Origin": "https://app.example"})
        self.assertEqual((status, r["access-control-allow-origin"]), (200, "https://app.example"))
        status, r, _ = a.post(b"", {"Origin": "https://app.example"}, method="OPTIONS")
        self.assertEqual(status, 204)

    def test_leaving_cancels(self):
        a = self.client().start()
        body = json.dumps(a.body("tools/call", {"name": "run", "arguments": {"machine": a.machine, "command": "sleep 30"}})).encode()
        for wait in (0.3, 1.5):  # before and after the stream has begun
            s = socket.create_connection(("127.0.0.1", self.w.port))
            head = "".join(f"{k}: {v}\r\n" for k, v in {**a.headers("tools/call", "run"), "Host": "localhost", "Content-Length": len(body)}.items())
            s.sendall(f"POST /mcp HTTP/1.1\r\n{head}\r\n".encode() + body)
            until(lambda: any(m.proc for m in self.fake.machines.values()))
            time.sleep(wait)
            s.close()
            until(lambda: not any(m.proc for m in self.fake.machines.values()), 5)
        self.assertEqual(a.run("echo ok"), "ok")

    def test_old_client(self):
        a = self.client()
        h = {k: v for k, v in a.headers("x").items() if k not in ("Mcp-Method", "MCP-Protocol-Version")}
        status, r, raw = a.post({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "x", "version": "0"}}}, h)
        self.assertEqual((status, json.loads(raw)["result"]["protocolVersion"]), (200, LEGACY))
        self.assertNotIn("mcp-session-id", r)
        h["MCP-Protocol-Version"] = LEGACY
        self.assertEqual(a.post({"jsonrpc": "2.0", "method": "notifications/initialized"}, h)[0], 202)
        call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "start", "arguments": {}}}
        machine = re.search(rb"m-\w{24}", a.post(call, h)[2])[0].decode()
        call["params"] = {"name": "run", "arguments": {"machine": machine, "command": "sleep 1.2; echo hi"}}
        status, r, raw = a.post(call, h)
        self.assertEqual((r["content-type"], events(raw)[-1]["result"]["content"][0]["text"][-2:]), ("text/event-stream", "hi"))
        status, _, raw = a.post({"jsonrpc": "2.0", "id": 2, "method": "nonesuch"}, h)
        self.assertEqual((status, json.loads(raw)["error"]["code"]), (200, -32601))

    def raw(self, data):
        s = socket.create_connection(("127.0.0.1", self.w.port), timeout=5)
        s.sendall(data)
        out = b""
        while piece := s.recv(65536):
            out += piece
            if data.endswith(b"KEEP"):
                break
        s.close()
        return out

    def test_malformed_http(self):
        ours = f"POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token('alice')}\r\n".encode()
        for data in (b"nonsense\r\n\r\n", b"POST /mcp HTTP/1.1\r\nbad header\r\n\r\n", b"POST /mcp HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
                     ours + b"Content-Length: -1\r\n\r\n", ours + b"Transfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
                     ours + b"Transfer-Encoding: chunked\r\n\r\nzz\r\n"):
            self.assertTrue(self.raw(data).startswith(b"HTTP/1.1 400 "), data)
        self.assertTrue(self.raw(ours + b"Content-Length: 99999999\r\n\r\n").startswith(b"HTTP/1.1 413"))
        self.assertTrue(self.raw(b"GET / HTTP/1.1\r\nX: " + b"x" * 200_000 + b"\r\n\r\n").startswith(b"HTTP/1.1 431"))

    def test_lines_end_in_cr_lf(self):
        """A line of a chunked body ends where HTTP says and holds no control bytes but tab, nor does a header's value: whoever passes our
        requests on must read the same end of each. The same rules as the server's own (crates/base-edge/src/http.rs)."""
        a = self.client()
        body = json.dumps(a.body("tools/list")).encode()
        fields = {**a.headers("tools/list"), "Host": "localhost", "Connection": "close"}
        head = b"POST /mcp HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in fields.items()).encode()
        size = b"%x" % len(body)

        def chunked(line=size + b"\r\n", end=b"0\r\n\r\n"):
            return head + b"Transfer-Encoding: chunked\r\n\r\n" + line + body + b"\r\n" + end

        def valued(value):
            return head + b"X-Note: " + value + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body

        taken = {"plain": chunked(), "an extension": chunked(size + b";x=y\r\n"), "space before it": chunked(size + b" \t;x=\"a\tb\"\r\n"),
                 "a trailer": chunked(end=b"0\r\nx: a\tb\r\n\r\n"), "a tab in a value": valued(b"a\tb")}
        refused = {"LF after a size": chunked(size + b"\n"), "LF after an extension": chunked(size + b";x\n"),
                   "LF after the last size": chunked(end=b"0\n\r\n"), "LF as the last line": chunked(end=b"0\r\n\n"),
                   "LF after a trailer": chunked(end=b"0\r\nx: y\n\r\n"), "a trailer of spaces": chunked(end=b"0\r\n \r\n"),
                   "space before a size": chunked(b" " + size + b"\r\n"), "space after a size": chunked(size + b" \r\n")}
        for c in [*range(0x20), 0x7f]:
            if c != 9:
                refused[f"{c:#x} in an extension"] = chunked(size + b";x" + bytes([c]) + b"y\r\n")
                refused[f"{c:#x} in a trailer"] = chunked(end=b"0\r\nx: a" + bytes([c]) + b"b\r\n\r\n")
                refused[f"{c:#x} in a value"] = valued(b"a" + bytes([c]) + b"b")
        got = {what: self.raw(data).split(b"\r\n")[0] for what, data in {**taken, **refused}.items()}
        self.assertEqual({w: got[w] for w in taken}, {w: b"HTTP/1.1 200 OK" for w in taken})
        self.assertEqual({w: got[w] for w in refused}, {w: b"HTTP/1.1 400 Bad Request" for w in refused})

    def status(self, head, more=b"", port=None):
        """The status of the answer to this head, and how long it took; the body never comes unless given."""
        t = time.monotonic()
        with socket.create_connection(("127.0.0.1", port or self.w.port), timeout=5) as s:
            s.sendall(head.replace("\n", "\r\n").encode() + b"\r\n" + more)
            line = s.recv(65536).split(b"\r\n")[0]
        return int(line.split()[1]), time.monotonic() - t

    def test_who_calls_comes_before_the_body(self):
        """Nobody without a token makes us keep 16 MiB or wait for them."""
        key = f"Authorization: Bearer {token('alice')}\n"
        for size in ("Content-Length: 16000000\n", "Transfer-Encoding: chunked\n"):
            for expect in ("", "Expect: 100-continue\n"):
                for head, status in ((f"Host: localhost\n", 401), ("Host: localhost\nAuthorization: Bearer mmcp.alice.99999999999.00\n", 401),
                                     (f"Host: evil.example\n{key}", 403), (f"Host: localhost\nOrigin: https://evil.example\n{key}", 403)):
                    got, took = self.status("POST /mcp HTTP/1.1\n" + head + size + expect)
                    self.assertEqual(got, status, (head, size, expect))
                    self.assertLess(took, 2)
        # The control: with a token the body is asked for, and the same request is answered.
        a = self.client()
        body = json.dumps(a.body("tools/list")).encode()
        h = "".join(f"{k}: {v}\n" for k, v in {**a.headers("tools/list"), "Host": "localhost", "Content-Length": len(body), "Connection": "close"}.items())
        self.assertEqual(self.status(f"POST /mcp HTTP/1.1\n{h}Expect: 100-continue\n")[0], 100)
        self.assertEqual(self.status(f"POST /mcp HTTP/1.1\n{h}", body)[0], 200)
        # What will not be read is not asked for.
        self.assertEqual(self.status(f"POST /mcp HTTP/1.1\nHost: localhost\n{key}Expect: 100-continue\nContent-Length: 99999999\n")[0], 413)

    def test_trailers_have_an_end(self):
        head = f"POST /mcp HTTP/1.1\nHost: localhost\nAuthorization: Bearer {token('alice')}\nTransfer-Encoding: chunked\n"
        for more in (b"0\r\n" + b"x: y\r\n" * 100_000, b"1;" + b"x" * 1000 + b"\r\n{\r\n" + (b"1;" + b"x" * 1000 + b"\r\n \r\n") * 1000,
                     b"1;" + b"x" * 200_000):
            self.assertEqual(self.status(head, more)[0], 431)

    def test_connections_have_a_limit(self):
        """Those who have not shown a token don't keep out those who have one, and one caller not another."""
        from harness import Web
        w = Web(self.fake.url, self.fake.secret, "--max-connections", "4")
        self.addCleanup(w.close)
        strangers = [socket.create_connection(("127.0.0.1", w.port), timeout=5) for _ in range(40)]
        bob = Remote(w.port, token("bob"))
        body = b"{}"
        head = f"POST /mcp HTTP/1.1\nHost: localhost\nAuthorization: Bearer {token('alice')}\nContent-Length: 2\n".replace("\n", "\r\n").encode() + b"\r\n"
        try:
            until(lambda: self.answers(bob), 15)
            alice = []
            for _ in range(6):
                s = socket.create_connection(("127.0.0.1", w.port), timeout=5)
                strangers.append(s)
                alice.append(s)
                s.sendall(head)  # and no body
                time.sleep(0.05)
            closed = [s for s in alice if self.over(s)]
            self.assertEqual(len(closed), 2, "one caller has at most four connections")
            self.assertTrue(self.answers(bob))
            alice[0].sendall(body)
            self.assertTrue(alice[0].recv(65536).startswith(b"HTTP/1.1 400"), "those that are there go on")
        finally:
            for s in strangers:
                s.close()

    def test_large_bodies_have_a_limit(self):
        """One caller can't fill our memory with requests that never end, and others are still served."""
        head = f"POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token('carol')}\r\nContent-Length: 16000000\r\n\r\n"
        waiting = [socket.create_connection(("127.0.0.1", self.w.port), timeout=5) for _ in range(5)]
        try:
            for s in waiting:
                s.sendall(head.encode())
                time.sleep(0.05)
            self.assertEqual([self.over(s) for s in waiting], [False] * 4 + [True])
            self.assertTrue(self.answers(self.client()))
            waiting.pop(0).close()
            time.sleep(0.2)
            waiting.append(socket.create_connection(("127.0.0.1", self.w.port), timeout=5))
            waiting[-1].sendall(head.encode())
            self.assertFalse(self.over(waiting[-1]), "one that left gives its bytes back")
        finally:
            for s in waiting:
                s.close()

    def answers(self, who):
        try:
            return bool(who.request("tools/list"))
        except (OSError, http.client.HTTPException):
            return False

    def over(self, s):
        s.settimeout(0.3)
        try:
            return s.recv(65536).startswith(b"HTTP/1.1 429")
        except socket.timeout:
            return False
        finally:
            s.settimeout(5)

    def test_one_connection_and_chunks(self):
        a = self.client()
        body = json.dumps(a.body("tools/list")).encode()
        h = {**a.headers("tools/list"), "Host": "localhost"}
        lines = "".join(f"{k}: {v}\r\n" for k, v in h.items())
        one = f"POST /mcp HTTP/1.1\r\n{lines}Transfer-Encoding: chunked\r\n\r\n".encode() + b"5\r\n" + body[:5] + b"\r\n%x\r\n" % (len(body) - 5) + body[5:] + b"\r\n0\r\n\r\n"
        two = f"POST /mcp HTTP/1.1\r\n{lines}Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body
        self.assertEqual(self.raw(one + two).count(b"HTTP/1.1 200 OK"), 2)


class Walls(Case):
    """No way to another session."""

    apart = True

    def test_machines_of_others(self):
        w = self.web()
        a, b = Remote(w.port, token("alice")).start(), Remote(w.port, token("bob")).start()
        a.run("echo secret > f")
        mine, b.machine = b.machine, a.machine
        for tool, args in (("run", {"command": "cat f"}), ("read_file", {"path": "f"}), ("rewind", {}), ("branch", {}),
                           ("keep", {"branch": "main"}), ("compare", {"a": "main", "b": "main"}), ("read_file", {"path": "out:123456"})):
            t = b.fails(tool, **args)
            self.assertNotIn("secret", t)
        self.assertIn("There is no such machine", b.fails("run", command="ls"))
        b.machine = mine
        self.assertEqual(b.run("ls"), "(no output)")
        # The same token elsewhere, and a new process, reach the same machine.
        c = Remote(self.web().port, token("alice"))
        c.machine = a.machine
        self.assertEqual(c.run("cat f"), "secret")

    def test_sessions_that_are_not_ours(self):
        self.fake.make("victim", {})
        a = self.stdio().start()
        ours = next(s for s in self.sessions() if s != "victim")
        for m in ("victim", ours, ours.partition(".")[0], "../victim", "m-" + "0" * 24):
            a.machine = m
            self.assertRegex(a.fails("run", command="ls"), "not valid|no such machine")
        self.assertEqual(self.sessions(), sorted([ours, "victim"]))

    def test_errors_do_not_name_sessions(self):
        a = self.stdio().start()
        id = next(s for s in self.sessions() if s.endswith(".main"))
        a.run("true")
        self.fake.remove(id)
        t = a.fails("run", command="ls")
        self.assertIn("was deleted", t)
        self.assertNotIn("mcp-", t)
        self.assertIn("Call start", a.fails("run", command="ls"))

    def test_one_machine(self):
        a = self.stdio("--machine", "work")
        tools = a.request("tools/list")["tools"]
        self.assertNotIn("start", [t["name"] for t in tools])
        self.assertNotIn("machine", tools[0]["inputSchema"]["properties"])
        t = a.call("run", command="echo 1 > f")
        self.assertIn("This is a new machine", t)
        self.assertNotIn("new machine", a.call("run", command="ls"))
        self.assertEqual(self.stdio("--machine", "work").run("cat f"), "1")
        self.assertEqual(self.stdio("--machine", "other").call("run", command="ls").splitlines()[-1], "(no output)")
        w = self.web("--one-machine")
        x, y = Remote(w.port, token("x")), Remote(w.port, token("y"))
        x.call("run", command="echo x > f")
        self.assertIn("(no output)", y.call("run", command="ls"))
        self.assertEqual(x.run("cat f"), "x")

    def test_from(self):
        m, _ = self.fake.make("seeded", {})
        (__import__("pathlib").Path(m.work) / "data").write_text("rows")
        a = self.stdio("--from", "seeded").start()
        self.assertEqual(a.run("cat data; rm data"), "rows")
        self.assertEqual(self.stdio("--from", "seeded").start().run("cat data"), "rows")
        self.assertIn("tell the user", self.stdio("--from", "nope").fails("start"))

    def test_limits_and_expiry(self):
        a = self.stdio("--max-machines", "2")
        a.start(), a.start()
        self.assertIn("the most allowed", a.fails("start"))
        for i, m in self.fake.machines.items():
            if i.startswith("mcp-"):
                m.used -= 80 * 3600
        a.start()
        self.assertEqual(a.run("echo hi"), "hi")

    def test_templates(self):
        self.fake.templates["py"] = {**self.fake.templates["default"], "name": "py"}
        a = self.stdio("--template", "default", "--template", "py")
        self.assertEqual(a.request("tools/list")["tools"][0]["inputSchema"]["properties"]["template"]["enum"], ["default", "py"])
        a.start(template="py")
        self.assertIn("one of: default, py", a.fails("start", template="x"))
        self.assertIn("tell", self.stdio("--template", "gone").fails("start").replace("ask the user", "tell"))


@unittest.skipIf(TODAY, "needs keys that are limited to a prefix")
class Limited(Case):
    def test_a_key_that_reaches_only_our_sessions(self):
        from harness import Stdio
        from snowglob import Snowglob
        with Snowglob(self.fake.url, self.fake.secret) as snowglob:
            snowglob.machine("mcp-prepared").write("f", "1")
            snowglob.machine("other")
        key = self.fake.key("mcp", "mcp-")
        self.fake.keys.append(key)
        a = Stdio(self.fake.url, key.secret, "--from", "mcp-prepared")
        self.addCleanup(a.close)
        a.start()
        a.call("branch", names=["b"])
        a.run("echo 2 > f", branch="b")
        self.assertIn("changed: /work/f", a.call("compare", a="main", b="b"))
        a.call("keep", branch="b")
        self.assertEqual(a.run("cat f"), "2")
        c = Stdio(self.fake.url, key.secret, "--from", "other")
        self.addCleanup(c.close)
        self.assertIn("does not exist", c.fails("start"))


class Trouble(Case):
    apart = True

    def test_no_server(self):
        from harness import Stdio
        a = Stdio("http://127.0.0.1:9", "k")
        self.addCleanup(a.close)
        self.assertIn("cannot be reached. Nothing was done", a.fails("start"))

    def test_wrong_key(self):
        from harness import Stdio
        a = Stdio(self.fake.url, "wrong")
        self.addCleanup(a.close)
        self.assertIn("SNOWGLOB_API_KEY", a.fails("start"))

    def test_unavailable(self):
        """Only the first of these is sure to have done nothing."""
        from snowglob import ServerError
        from snowglob_mcp.workspace import explain
        self.assertRegex(explain(ServerError(503, "template 'default' is still building")), "Nothing was done. Try again in 10 s")
        text = explain(ServerError(503, "the machine did not answer"), "#k7q2")
        self.assertRegex(text, "may or may not have happened.*to='#k7q2'")
        self.assertNotIn("Nothing was done", text)

    def test_server_without_fork(self):
        from fake_server import Handler
        fork = Handler.op_post_fork
        del Handler.op_post_fork
        self.addCleanup(setattr, Handler, "op_post_fork", fork)
        a = self.stdio().start()
        self.assertIn("one variant at a time", a.fails("branch", names=["b"]).replace("Try one variant", "one variant"))
        a.run("echo ok")

    def test_lost_connection(self):
        """The server may have acted, and says nothing."""
        from fake_server import Machine
        real = Machine.exec

        def broken(self, b, emit, t0):
            real(self, b, emit, t0)
            raise ConnectionError

        a = self.stdio().start()
        Machine.exec = broken
        try:
            t = a.fails("run", command="echo 1 > f")
        finally:
            Machine.exec = real
        self.assertIn("may or may not", t)
        self.assertEqual(a.run("cat f"), "1")
        # Without ids from the server we know which step it was; with them, the list tells.
        a.call("rewind", to=re.search(r"to='(#\w+)'", t)[1] if TODAY else re.search(r"(#\d+)  before `echo 1", a.call("rewind"))[1])
        self.assertEqual(a.run("ls"), "(no output)")

    def test_no_token_in_a_pipe(self):
        """Without a secret the HTTP server makes a token. A pipe or a log (the journal, `docker logs`) is kept and read by others:
        it must not get the token. The control: on a terminal it is shown, and the same search finds it there."""
        import os
        import shutil
        import subprocess
        from harness import MCP
        env = {k: v for k, v in os.environ.items() if k != "SNOWGLOB_MCP_SECRET"}
        env.update(SNOWGLOB_URL=self.fake.url, SNOWGLOB_API_KEY=self.fake.secret)
        argv = [str(MCP / "snowglob-mcp"), "http", "--port", "0"]

        def said(cmd):
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env)
            try:
                lines = [p.stdout.readline().decode(errors="replace") for _ in range(2)]
            finally:
                p.terminate()
                p.wait(10)
                p.stdout.close()
            return "".join(lines)

        text = said(argv)
        self.assertIn("/mcp", text)
        self.assertNotRegex(text, r"mmcp\.\w+\.\d+\.", "a token in a pipe")
        self.assertIn("snowglob-mcp token NAME", text)
        if not shutil.which("script"):
            self.skipTest("NOT RUN: the control needs `script` (util-linux) for a terminal")
        self.assertRegex(said(["script", "-qc", " ".join(argv), "/dev/null"]), r"mmcp\.\w+\.\d+\.", "no token on a terminal")


if __name__ == "__main__":
    unittest.main()
