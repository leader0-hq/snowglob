import http.client
import json
import time

from .base import HOST, KEY, PORT, Case, dial, head, read_all, request


def body(command: str) -> tuple[bytes, str]:
    b = json.dumps({"command": command, "timeout_ms": 20_000}).encode()
    return b, f"Content-Length: {len(b)}"


class Protocol(Case):
    def status(self, raw: bytes) -> int:
        self.assertTrue(raw.startswith(b"HTTP/1.1 "), raw[:100])
        return int(raw[9:12])

    def talk(self, raw: bytes) -> bytes:
        with dial() as c:
            c.sendall(raw)
            return read_all(c)

    def test_connection_is_kept(self):
        c = http.client.HTTPConnection(HOST, PORT, timeout=10)
        self.addCleanup(c.close)
        self.ok(request("GET", "/healthz", conn=c))
        sock = c.sock
        for _ in range(20):
            self.ok(request("GET", "/v1/sessions", conn=c))
            self.refused(request("GET", "/v1/sessions/ct-none", conn=c), 404)
            self.refused(request("GET", "/v1/sessions", conn=c, key="wrong"), 401)
        self.assertIs(c.sock, sock)

    def test_connection_close(self):
        raw = self.talk(head("GET", "/healthz", "Connection: close"))
        self.assertEqual(self.status(raw), 200)
        self.assertIn(b"\r\nconnection: close\r\n", raw.lower())

    def test_http_1_0(self):
        self.assertEqual(self.status(self.talk(head("GET", "/healthz", version="1.0"))), 200)

    def test_pipelined_requests_are_answered_in_order(self):
        raw = self.talk(head("GET", "/v1/sessions/ct-a") + head("GET", "/healthz") + head("GET", "/v1/sessions/ct-b", "Connection: close"))
        self.assertEqual(raw.count(b"HTTP/1.1 "), 3)
        self.assertLess(raw.index(b"ct-a"), raw.index(b"active_sessions"))
        self.assertLess(raw.index(b"active_sessions"), raw.index(b"ct-b"))

    def test_request_in_tiny_pieces(self):
        s = self.session()
        b, n = body("echo pieces")
        with dial() as c:
            for x in head("POST", f"{s.path}/exec", n, "Connection: close") + b:
                c.sendall(bytes([x]))
            self.assertIn(b"pieces\\n", read_all(c))

    def test_header_names_are_case_insensitive(self):
        raw = f"GET /v1/sessions HTTP/1.1\r\nhOST: x\r\naUTHORIZATION:Bearer {KEY}\r\nCONNECTION: close\r\n\r\n".encode()
        self.assertEqual(self.status(self.talk(raw)), 200)

    def test_expect_continue(self):
        s = self.session()
        with dial() as c:
            c.sendall(head("PUT", s.file("f"), "Expect: 100-continue", "Content-Length: 3", "Connection: close"))
            self.assertTrue(c.recv(100).startswith(b"HTTP/1.1 100 "))
            c.sendall(b"abc")
            self.assertEqual(self.status(read_all(c)), 200)
        self.assertEqual(s.get("f").raw, b"abc")

    def test_head_has_no_body(self):
        for path in ("/", "/healthz"):
            with self.subTest(path):
                raw = self.talk(head("HEAD", path, "Connection: close"))
                self.assertEqual(raw.partition(b"\r\n\r\n")[2], b"", "a body here is taken for the next reply")

    def test_malformed_requests(self):
        for raw, want in [(b"nonsense\r\n\r\n", (400,)), (b"GET / HTTP/9.9\r\n\r\n", (400, 505)),
                          (b"GET /healthz HTTP/1.1\r\nHost: x\r\nContent-Length: x\r\n\r\n", (400,)),
                          (head("GET", "/healthz", "X: " + "x" * 70_000), (400, 431)),
                          (head("POST", "/v1/sessions", "Transfer-Encoding: chunked") + b"zz\r\n", (400,))]:
            with self.subTest(raw[:30]):
                r = self.talk(raw)
                self.assertIn(self.status(r), want)
                self.assertIs(json.loads(r.partition(b"\r\n\r\n")[2])["ok"], False)

    def test_oversized_body(self):
        self.assertEqual(self.status(self.talk(head("POST", "/v1/sessions", "Content-Length: 99999999"))), 413)
        self.assertEqual(self.status(self.talk(head("POST", "/v1/sessions", "Transfer-Encoding: chunked") + b"7ffffff\r\n")), 413)

    def test_clients_that_vanish(self):
        s = self.session()
        b, n = body("sleep 1; echo done >> log")
        for raw in [b"", b"GET /hea", head("POST", f"{s.path}/exec", n), head("POST", f"{s.path}/exec", n) + b[:10]]:
            with dial() as c:
                c.sendall(raw)
        with dial() as c:
            c.sendall(head("POST", f"{s.path}/exec", n) + b)
            self.eventually(lambda: s.status()["mode"] == "running", "the command runs")
        # Whether an abandoned command is stopped is not specified, but the session has to go on.
        t = time.monotonic()
        self.assertEqual(s.out("echo alive"), "alive\n")
        self.assertLess(time.monotonic() - t, 10)
        self.assertLessEqual(s.out("cat log 2>/dev/null; true").count("done"), 1)

    def test_idle_connections_do_not_block_others(self):
        idle = [dial() for _ in range(50)]
        for c in idle:
            self.addCleanup(c.close)
            c.sendall(b"GET /healthz HT")
        t = time.monotonic()
        self.ok(self.call("GET", "/healthz"))
        self.assertLess(time.monotonic() - t, 2)
