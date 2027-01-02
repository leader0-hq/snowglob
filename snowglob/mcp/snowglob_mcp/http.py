# SPDX-License-Identifier: Apache-2.0
"""Streamable HTTP: every message is a POST to one path and answered with JSON, or with an event stream if it
takes longer. The caller is whoever the bearer token names; see `Tokens`."""
from __future__ import annotations

import asyncio
import asyncio.base_events
import base64
import binascii
import hashlib
import hmac
import json
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from .protocol import (INVALID, LEGACY, MISMATCH, MODERN, PARSE, Json, Refusal, Reply, Server, envelope, request_id,
                       version_of)

MAX_HEAD, MAX_BODY = 64 << 10, 16 << 20
#: Bodies of one caller that we hold at a time.
MAX_BODIES = 4 * MAX_BODY
#: Answers that take longer than this become event streams.
PATIENCE = 1.0
#: Seconds between comments that keep a stream open.
KEEPALIVE = 15.0
IDLE = 120.0
#: Seconds in which a new connection must have sent its first request's header.
HELLO = 10.0
#: What may stand in no line of a request (RFC 9110, 5.5): the control bytes but tab. Whoever is in front of us might end the line there.
CONTROL = re.compile(rb"[\x00-\x08\x0a-\x1f\x7f]")
REASONS = {200: "OK", 202: "Accepted", 204: "No Content", 400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found",
           405: "Method Not Allowed", 411: "Length Required", 413: "Content Too Large", 429: "Too Many Requests", 431: "Request Header Fields Too Large"}


class Tokens:
    """Bearer tokens that name their owner. Nothing is stored: a token is a name, an expiry time and a MAC."""

    def __init__(self, secret: str) -> None:
        if len(secret) < 32:
            raise ValueError("the secret must have at least 32 characters")
        self._key = secret.encode()

    def _mac(self, body: str) -> str:
        return hmac.new(self._key, b"mote-mcp token\0" + body.encode(), hashlib.sha256).hexdigest()

    def make(self, owner: str, days: float) -> str:
        if not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", owner):
            raise ValueError("a token's name must have 1 to 64 letters, digits, '-' or '_'")
        body = f"{owner}.{int(time.time() + days * 86400)}"
        return f"mmcp.{body}.{self._mac(body)}"

    def owner(self, token: str) -> Optional[str]:
        kind, _, rest = token.partition(".")
        body, _, mac = rest.rpartition(".")
        if kind != "mmcp" or not hmac.compare_digest(self._mac(body).encode(), mac.encode("utf-8", "replace")):
            return None
        name, _, expires = body.partition(".")
        return name if int(expires) > time.time() else None


class Stop(Exception):
    """Answer with this status and nothing else."""

    def __init__(self, status: int, message: str, **headers: str) -> None:
        super().__init__(message)
        self.status, self.message, self.headers = status, message, headers


class Preflight(Exception):
    """A browser asks whether a page may call us."""


class HTTP:
    def __init__(self, server: Server, tokens: Tokens, hosts: Set[str], origins: Set[str], path: str = "/mcp",
                 most: int = 100) -> None:
        self.server, self.tokens, self.hosts, self.origins, self.path = server, tokens, hosts, origins, path
        #: Connections of one caller, and of all who have not shown a token yet.
        self.most = most
        self.strangers: Dict[asyncio.StreamWriter, None] = {}
        self.callers: Dict[str, Set[asyncio.StreamWriter]] = {}
        self.bodies: Dict[str, int] = {}

    async def listen(self, host: str, port: int) -> asyncio.base_events.Server:
        return await asyncio.start_server(self.connection, host, port, limit=MAX_HEAD)

    async def connection(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.strangers[w] = None
        if len(self.strangers) > self.most:
            # The one that was silent the longest goes. Whoever has a token shows it at once, so they can't be kept out.
            next(iter(self.strangers)).transport.abort()
            del self.strangers[next(iter(self.strangers))]
        try:
            patience = HELLO
            while await Exchange(self, r, w).run(patience):
                patience = IDLE
            # Closing with unread input would reset the connection before the client has read our answer.
            w.write_eof()
            await asyncio.wait_for(discard(r), 1)
        except (ConnectionError, asyncio.IncompleteReadError, asyncio.TimeoutError, TimeoutError):
            pass
        finally:
            self.forget(w)
            w.close()

    def forget(self, w: asyncio.StreamWriter) -> None:
        self.strangers.pop(w, None)
        for owner in [o for o, theirs in self.callers.items() if w in theirs]:
            self.callers[owner].discard(w)
            if not self.callers[owner]:
                del self.callers[owner]

    def known(self, w: asyncio.StreamWriter, owner: str) -> None:
        """This connection showed a valid token of `owner`."""
        if w in self.callers.get(owner, ()):
            return
        if len(self.callers.get(owner, ())) >= self.most:
            raise Stop(429, "too many connections of this caller")
        self.forget(w)
        self.callers.setdefault(owner, set()).add(w)


async def discard(r: asyncio.StreamReader) -> None:
    for _ in range(64):
        if not await r.read(MAX_HEAD):
            return


class Exchange:
    """One request and its answer."""

    def __init__(self, http: HTTP, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        self.http, self.r, self.w = http, r, w
        self.streaming = False
        self.keep = True
        self.owner, self.held = "", 0

    async def run(self, patience: float) -> bool:
        """Returns whether the connection can be used again."""
        try:
            head = await asyncio.wait_for(self.r.readuntil(b"\r\n\r\n"), patience)
        except asyncio.LimitOverrunError:
            self.keep = False
            self.reply(431, {"error": "request header too large"})
            return False
        try:
            method, path, self.headers = self.parse(head)
            # Before a byte of the body is asked for or kept.
            self.admit(method, path)
            self.owner = self.who()
            self.http.known(self.w, self.owner)
            await self.answer(self.owner, await self.body())
        except Preflight:
            self.reply(204, None, Access_Control_Allow_Methods="POST", Access_Control_Max_Age="600",
                       Access_Control_Allow_Headers="authorization, content-type, mcp-protocol-version, mcp-method, mcp-name")
        except Stop as e:
            self.reply(e.status, Refusal(INVALID, e.message).reply(None), **e.headers)
        finally:
            self.hold(-self.held)
        await self.w.drain()
        return self.keep

    def parse(self, head: bytes) -> Tuple[str, str, Dict[str, str]]:
        self.keep = False  # until the request turns out to be well-formed
        first, *rest = head.decode("latin-1")[:-4].split("\r\n")
        m = re.fullmatch(r"([A-Z]+) (/[!-~]*) HTTP/1\.([01])", first)
        headers: Dict[str, str] = {}
        for line in rest:
            k, colon, v = line.partition(":")
            k = k.lower()
            if not colon or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", k) or CONTROL.search(v.encode("latin-1")):
                raise Stop(400, "malformed header")
            if k in headers and k in ("host", "origin", "authorization", "content-length", "transfer-encoding", "mcp-method",
                                      "mcp-name", "mcp-protocol-version"):
                raise Stop(400, f"repeated header {k}")
            v = v.strip(" \t")
            headers[k] = f"{headers[k]}, {v}" if k in headers else v
        if not m:
            raise Stop(400, "malformed request")
        self.again = m[3] == "1" and "close" not in headers.get("connection", "").lower()
        return m[1], m[2].partition("?")[0], headers

    def hold(self, n: int) -> None:
        """Count these bytes of a body as the caller's; negative gives them back."""
        if not self.owner:
            return
        sum = self.http.bodies.pop(self.owner, 0) + n
        self.held += n
        if sum:
            self.http.bodies[self.owner] = sum
        if n > 0 and sum > MAX_BODIES:
            raise Stop(429, "too many large requests of this caller at a time")

    def go_on(self) -> None:
        if self.headers.get("expect", "").lower() == "100-continue":
            self.w.write(b"HTTP/1.1 100 Continue\r\n\r\n")

    async def line(self) -> bytes:
        """The next line of a chunked body, without its CR LF: nothing else ends one."""
        try:
            line = await asyncio.wait_for(self.r.readline(), IDLE)
        except ValueError:  # longer than the reader's limit
            raise Stop(431, "line too long") from None
        if not line.endswith(b"\r\n") or CONTROL.search(line, 0, len(line) - 2):
            raise Stop(400, "malformed chunked body")
        return line[:-2]

    async def body(self) -> bytes:
        h = self.headers
        if "transfer-encoding" in h:
            if h["transfer-encoding"].lower() != "chunked" or "content-length" in h:
                raise Stop(400, "unsupported Transfer-Encoding")
            self.go_on()
            out = bytearray()
            extra = 0  # what is neither the body nor its lengths
            while True:
                line, semicolon, extension = (await self.line()).partition(b";")
                # Space and tab may stand before the `;` of an extension (RFC 9112, 7.1.1), nowhere else beside the size.
                if semicolon:
                    line = line.rstrip(b" \t")
                extra += len(extension)
                if extra > MAX_HEAD:
                    raise Stop(431, "too much between the chunks")
                if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", line):
                    raise Stop(400, "malformed chunked body")
                n = int(line, 16)
                if len(out) + n > MAX_BODY:
                    raise Stop(413, "request body too large")
                if n == 0:
                    while trailer := await self.line():
                        extra += len(trailer)
                        if extra > MAX_HEAD:
                            raise Stop(431, "trailers too large")
                        # Nobody reads them, but a line of spaces is no end.
                        if not re.match(rb"[!#$%&'*+.^_`|~0-9a-zA-Z-]+:", trailer):
                            raise Stop(400, "malformed chunked body")
                    break
                self.hold(n)
                out += await asyncio.wait_for(self.r.readexactly(n), IDLE)
                if await asyncio.wait_for(self.r.readexactly(2), IDLE) != b"\r\n":
                    raise Stop(400, "malformed chunked body")
            data = bytes(out)
        else:
            n_text = h.get("content-length", "0")
            if not re.fullmatch(r"\d{1,12}", n_text):
                raise Stop(400, "malformed Content-Length")
            if int(n_text) > MAX_BODY:
                raise Stop(413, "request body too large")
            self.hold(int(n_text))
            self.go_on()
            data = await asyncio.wait_for(self.r.readexactly(int(n_text)), IDLE)
        self.keep = self.again
        return data

    def admit(self, method: str, path: str) -> None:
        # A page that a browser shows must not reach us, not even by pointing its own name at this address.
        host = re.sub(r":\d+$", "", self.headers.get("host", "")).lower()
        if "*" not in self.http.hosts and host not in self.http.hosts:
            raise Stop(403, "unknown Host; start the server with --allow-host to accept it")
        origin = self.headers.get("origin")
        if origin is not None and origin not in self.http.origins:
            raise Stop(403, "unknown Origin; start the server with --allow-origin to accept it")
        if path != self.http.path:
            raise Stop(404, f"the MCP endpoint is {self.http.path}")
        if method == "OPTIONS" and origin is not None:
            raise Preflight
        if method != "POST":
            raise Stop(405, "only POST is supported", Allow="POST")

    def who(self) -> str:
        kind, _, token = self.headers.get("authorization", "").partition(" ")
        owner = self.http.tokens.owner(token.strip()) if kind.lower() == "bearer" else None
        if owner is None:
            raise Stop(401, "a valid bearer token is required", WWW_Authenticate='Bearer realm="snowglob-mcp"'
                       + (', error="invalid_token"' if token else ""))
        return owner

    async def answer(self, owner: str, body: bytes) -> None:
        msg = None
        try:
            try:
                msg = json.loads(body)
            except (ValueError, RecursionError):
                raise Refusal(PARSE, "not valid JSON") from None
            is_request = envelope(msg)
            modern = self.check(msg, is_request)
        except Refusal as e:
            return self.reply(400, e.reply(request_id(msg)))
        if not is_request:
            return self.reply(202, None)

        async def notify(m: Json) -> None:
            if "text/event-stream" in self.headers.get("accept", ""):
                self.event(m)
                await self.w.drain()

        work = asyncio.ensure_future(self.http.server.handle(msg, "token:" + owner, "main", notify, not modern))
        await self.wait(work, modern)
        reply = work.result()
        if self.streaming:
            self.event(reply)
            self.w.write(b"0\r\n\r\n")
        else:
            self.reply(reply.status if modern else 200, reply)

    def check(self, msg: Json, is_request: bool) -> bool:
        """Compare the headers with the body. True if the client speaks a current revision."""
        h, method = self.headers, msg["method"]
        declared, inside = h.get("mcp-protocol-version"), version_of(msg)
        if inside is None and (method == "initialize" or declared in LEGACY):
            return False
        if declared is None:
            raise Refusal(MISMATCH, "Header mismatch: the MCP-Protocol-Version header is missing")
        if not is_request:
            return True
        if inside is not None and declared != inside:
            raise Refusal(MISMATCH, f"Header mismatch: MCP-Protocol-Version is {declared!r} but the body says {inside!r}")
        if inside is not None and inside not in MODERN:
            return True  # `handle` lists the versions we know
        want: List[Tuple[str, object]] = [("Mcp-Method", method)]
        if method == "tools/call":
            want.append(("Mcp-Name", msg.get("params", {}).get("name")))
        for name, value in want:
            got = h.get(name.lower())
            if got is None:
                raise Refusal(MISMATCH, f"Header mismatch: the {name} header is missing")
            if not re.fullmatch(r"[\t -~]*", got) or decoded(got) != value:
                raise Refusal(MISMATCH, f"Header mismatch: {name} header value {got!r} does not match body value {value!r}")
        return True

    async def wait(self, work: asyncio.Future[Reply], modern: bool) -> None:
        """Wait for the answer while watching for the client to leave. In the current revision that cancels the
        request; before, clients could leave and expect it to go on."""
        gone = asyncio.ensure_future(self.closed())
        timeout = PATIENCE
        try:
            while not work.done():
                watch: Set[asyncio.Future[Any]] = {work, gone} if modern and not gone.done() else {work}
                await asyncio.wait(watch, timeout=timeout, return_when=asyncio.FIRST_COMPLETED)
                if work.done():
                    break
                if modern and gone.done():
                    raise ConnectionError("the client left")
                if "text/event-stream" in self.headers.get("accept", "") and not self.w.is_closing():
                    if self.streaming:
                        self.w.write(b"3\r\n:\n\n\r\n")
                    else:
                        self.begin()
                    await self.w.drain()
                timeout = KEEPALIVE
        except BaseException:
            if modern:
                work.cancel()
                await asyncio.wait([work], timeout=10)
            raise
        finally:
            gone.cancel()
            await asyncio.wait([gone])

    async def closed(self) -> None:
        # Reads nothing: a client that sends the next request early keeps its bytes in the buffer.
        while not self.r.at_eof() and not self.w.is_closing():
            await asyncio.sleep(0.1)

    # output
    def send_head(self, status: int, headers: Dict[str, str]) -> None:
        lines = [f"HTTP/1.1 {status} {REASONS.get(status, '')}", *(f"{k.replace('_', '-')}: {v}" for k, v in headers.items())]
        origin = self.headers.get("origin") if hasattr(self, "headers") else None
        if origin in self.http.origins:
            lines += [f"Access-Control-Allow-Origin: {origin}", "Vary: Origin"]
        lines += ["Cache-Control: no-store", "Connection: " + ("keep-alive" if self.keep else "close")]
        self.w.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))

    def reply(self, status: int, body: Optional[Json], **headers: str) -> None:
        data = b"" if body is None else json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace")
        kind = {"Content-Type": "application/json"} if data else {}
        self.send_head(status, {**kind, "Content-Length": str(len(data)), **headers})
        self.w.write(data)

    def begin(self) -> None:
        self.streaming = True
        self.send_head(200, {"Content-Type": "text/event-stream", "X-Accel-Buffering": "no", "Transfer-Encoding": "chunked"})

    def event(self, m: Json) -> None:
        if not self.streaming:
            self.begin()
        data = b"data: " + json.dumps(m, ensure_ascii=False, separators=(",", ":")).encode("utf-8", "replace") + b"\n\n"
        self.w.write(b"%x\r\n%s\r\n" % (len(data), data))


def decoded(v: str) -> Optional[str]:
    if v.startswith("=?base64?") and v.endswith("?="):
        try:
            return base64.b64decode(v[9:-2], validate=True).decode()
        except (binascii.Error, ValueError):
            return None
    return v
