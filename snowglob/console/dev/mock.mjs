// Development server for the console. Node 20+, no dependencies.   node dev/mock.mjs [port]
// It invents every number it returns and says so: X-Snowglob-Mock on each response, which the page shows as a banner.
// Shapes follow docs/HTTP_API.md. Extra and optional: GET /api/console/comparison, done_us in the burst reply.
// Faults, for testing: MOCK_FAIL=429|500|empty|nodemo|signedout.   Sign-in token: mock
import http from "node:http";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";
import { extname, join, normalize } from "node:path";

const root = fileURLToPath(new URL("..", import.meta.url)), port = Number(process.argv[2] || 8790), fault = process.env.MOCK_FAIL || "";
const types = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".txt": "text/plain" };
const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
const r = (a, b) => Math.round(a + Math.random() * (b - a));

const sessions = new Map(); // id -> {state, branches: Map, undo: [], seen}
const blank = () => ({ files: new Map(), cwd: "/work" });
const clone = (s) => ({ files: new Map(s.files), cwd: s.cwd });
const make = (id, template = "default") => { const s = { id, template, state: blank(), branches: new Map(), undo: [], seen: Date.now() }; sessions.set(id, s); return s; };
const demo = make("agent-42"); demo.state.files.set("notes.txt", "saved by an earlier run\n"); demo.branches.set("before-refactor", blank());
make("db", "pg");
let keys = [{ key_id: "k1", prefix: "sg_", label: "laptop", active: true, requests_total: 1204, rate_limit_rps: 25, max_in_flight: 8 }, { key_id: "k0", prefix: "sg_", label: "old ci", active: false, requests_total: 88 }];
let templates = [{ name: "default", image: null, status: "ready", size_mib: 64, built_in: true }, { name: "pg", image: "postgres:17-alpine", status: "ready", size_mib: 268, built_in: false }];
let authed = fault !== "signedout", pgAwake = false, pgTimer, burstAt = 0;
const pg = { port: 5432, tap_port: 15432, bind_addr: "127.0.0.1:15432", label: "postgres", ram_kib: 21440, disk_kib: 40210, wake_count: 17, last_wake_us: 412, last_sleep_us: 95 };

function shell(s, cmd) { // just enough shell for the tree demo
  const f = s.state.files, w = (p) => p.replace(/^\/work\//, "");
  let m;
  if ((m = cmd.match(/^echo "?(.*?)"? >> (\S+)$/))) { f.set(w(m[2]), (f.get(w(m[2])) || "") + m[1] + "\n"); return ["", 0]; }
  if ((m = cmd.match(/^sort -r (\S+) -o/))) { if (!f.has(w(m[1]))) return [`sort: ${m[1]}: No such file or directory\n`, 2]; f.set(w(m[1]), f.get(w(m[1])).trimEnd().split("\n").sort().reverse().join("\n") + "\n"); return ["", 0]; }
  if (/^rm -rf \/work/.test(cmd)) { f.clear(); return ["", 0]; }
  if (/^ls/.test(cmd)) return [[...f.keys()].join("\n") + (f.size ? "\n" : ""), 0];
  if ((m = cmd.match(/^cat (\S+)/))) return f.has(w(m[1])) ? [f.get(w(m[1])), 0] : [`cat: ${m[1]}: No such file or directory\n`, 1];
  return [`mock server: "${cmd.split(" ")[0]}" is not simulated\n`, 127];
}
const python = (code, s) => {
  if (code.includes("visits.db")) { const n = Number(s.state.files.get("visits.db") || 0) + 1; s.state.files.set("visits.db", String(n)); return [`visits so far: ${n}\n`, 0]; }
  if ((code.match(/"/g) || []).length % 2) return ["  File \"<rpc>\", line 1\nSyntaxError: unterminated string literal (mock)\n", 1];
  return [`(mock server: this is not real Python output)\n${code.split("\n").length} lines received\n`, 0];
};
const timing = (extra) => { const n = r(3100, 9800); return { summon_us: Math.round(n / 1000), summon_ns: n, exec_us: r(900, 5200), vanish_us: 1, vanish_ns: 700, wal_sync_us: 0, ...extra }; };

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, "http://x"), p = url.pathname, chunks = [];
  for await (const c of req) chunks.push(c);
  const raw = Buffer.concat(chunks);
  const base = { "Content-Security-Policy": CSP, "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store" };
  const send = (status, body, h = {}) => { res.writeHead(status, { ...base, "Content-Type": "application/json", "X-Snowglob-Mock": "1", ...h }); res.end(JSON.stringify(body)); };
  const err = (status, error, h) => send(status, { ok: false, error }, h);

  if (!p.startsWith("/api/") && !p.startsWith("/v1/")) {
    let file = normalize(p === "/" ? "/index.html" : p); if (["/docs", "/console"].includes(file)) file += ".html";
    try { const b = await readFile(join(root, file)); res.writeHead(200, { ...base, "Content-Type": types[extname(file)] || "application/octet-stream" }); res.end(b); }
    catch { res.writeHead(404, base); res.end("not found"); }
    return;
  }
  let body = {};
  if (raw.length && String(req.headers["content-type"]).includes("json")) { try { body = JSON.parse(raw); } catch { return err(400, "invalid JSON"); } }
  await new Promise((f) => setTimeout(f, r(4, 25)));
  const M = req.method, seg = p.split("/").map(decodeURIComponent);
  if (fault === "429" && (M === "POST")) return err(429, "rate limited", { "Retry-After": "3" });
  if (fault === "500") return err(500, "mock failure <img src=x onerror=alert(1)>");

  if (p === "/api/console/login") { if (body.token !== "mock") return err(401, "bad token"); authed = true; return send(200, { ok: true }); }
  if (p === "/api/console/logout") { authed = false; return send(200, { ok: true }); }
  if (p === "/api/console/me") return send(200, authed ? { authenticated: true, user: { name: "Mock Operator", tenant_id: "t_mock", tier: "free", limits: { rate_limit_rps: 25, burst_capacity: 50, max_in_flight: 8, max_active_keys: 5 } } } : { authenticated: false });
  if (p === "/api/console/demo-token") return fault === "nodemo" ? err(404, "no demo") : send(200, { token: "mock", expires_at_unix: Math.floor(Date.now() / 1000) + 300 });
  if (p === "/api/console/comparison") return fault === "empty" || fault === "signedout" ? err(404, "none") : send(200, { measured_at: "2000-01-01", host: "a mock host", method: "Invented numbers for layout work.", rows: [
    { id: "snowglob", name: "snowglob", cold_p50_us: 4.9, cold_p95_us: 11, warm_p50_us: 2.2, idle_bytes: 48200, sample_count: 512 },
    { id: "native", name: "Native process", cold_p50_us: 610, cold_p95_us: 940, warm_p50_us: null, idle_bytes: null, sample_count: 100 },
    { id: "docker", name: "Docker container", cold_p50_us: 312000, cold_p95_us: 402000, warm_p50_us: null, idle_bytes: null, sample_count: 50 }] });
  if (["/api/console/burst", "/api/console/playground", "/api/console/stats"].includes(p) && !authed) return err(401, "sign in first");
  if (p === "/api/console/stats") return send(200, { boots_per_sec: r(20, 90), capacity_per_sec: 210000, boots_total: 91822, sessions: sessions.size, machines_asleep: sessions.size, machines_running: pgAwake ? 1 : 0, live_frames_kib: 81920, workers: 4, burst: { max_count: fault === "empty" ? 0 : 1000, cooldown_s: 5 } });
  if (p === "/api/console/burst") {
    const wait = Math.ceil((burstAt + 5000 - Date.now()) / 1000); if (wait > 0) return err(429, "cooling down", { "Retry-After": String(wait) });
    burstAt = Date.now(); const n = Math.min(1000, body.count | 0), boot = Array.from({ length: n }, () => r(2900, 14000) / 1000), done = boot.map((b, i) => Math.round((i / n) * 5200) + b + r(100, 900)), s = [...boot].sort((a, b) => a - b);
    return send(200, { count: n, failed: 0, wall_us: Math.max(...done), samples_us: boot, done_us: done, summon_us: { p50: s[n >> 1], p95: s[Math.floor(n * 0.95)], p99: s[Math.floor(n * 0.99)], max: s[n - 1] }, hosts: { "mock-host": n } });
  }
  if (p === "/api/console/playground") { const s = sessions.get(body.session_id) || make(body.session_id || "demo-x"); const [output, exit_code] = python(body.code, s); return send(200, { ok: true, session_id: s.id, output, exit_code, ...timing() }); }
  if (p.startsWith("/api/console/")) {
    if (!authed) return err(401, "sign in first");
    if (seg[3] === "keys") {
      if (M === "GET") return send(200, { keys });
      if (M === "DELETE") { const k = keys.find((x) => x.key_id === seg[4]); if (!k) return err(404, "no such key"); k.active = false; return send(200, { ok: true }); }
      const k = { key_id: `k${Date.now()}`, prefix: "sg_", label: body.label, active: true, requests_total: 0, rate_limit_rps: 25, max_in_flight: 8 }; keys = [k, ...keys];
      return send(200, { ...k, api_key: "sg_live_c0de_mock_key_that_opens_nothing" });
    }
    if (seg[3] === "usage") return send(200, { usage: { requests_total: 1292, errors_total: 3, rate_limited_total: 14, avg_summon_us: 5, avg_summon_ns: 5120, avg_exec_us: 2400, avg_wal_us: 310, active_keys: keys.filter((k) => k.active).length } });
    if (seg[3] === "templates") {
      if (M === "GET") return send(200, { templates });
      if (M === "DELETE") { templates = templates.filter((t) => t.name !== seg[4]); return send(200, { ok: true }); }
      const t = { name: body.name, image: body.image, status: "building", size_mib: body.size_mib, built_in: false }; templates.push(t);
      setTimeout(() => { if (body.image.includes("bad")) { t.status = "failed"; t.error = "no linux/amd64 build of this image"; } else t.status = "ready"; }, 4000);
      return send(202, { template: t });
    }
    if (seg[3] === "sessions") {
      if (M === "DELETE") { sessions.delete(seg[4]); return send(200, { ok: true }); }
      return send(200, { sessions: [...sessions.values()].slice(0, 30).map((s) => ({ session_id: s.id, template: s.template, mode: "asleep", cwd: s.state.cwd, idle_secs: Math.round((Date.now() - s.seen) / 1000), snapshot_ram_kib: 47 + s.state.files.size })) });
    }
    return err(404, "no such endpoint");
  }
  if (seg[1] === "v1" && seg[2] === "sessions") {
    if (seg.length === 3 && !authed) return err(req.headers.authorization ? 403 : 401, "not allowed");
    if (seg.length === 3 && M === "POST") { const s = make(body.session_id || `s${Date.now()}`, body.template); return send(200, { ok: true, session_id: s.id, cwd: "/work", template: s.template }); }
    const bearer = req.headers.authorization === "Bearer mock";
    if (!authed && !(bearer && seg[4] === "rpc" && seg[3].startsWith("demo-"))) return err(bearer ? 403 : 401, "not allowed");
    const op = seg[4]; let s = sessions.get(seg[3]);
    if (!s && op === "rpc" && body.create_if_missing) s = make(seg[3]);
    if (!s) return err(404, "no such session");
    s.seen = Date.now();
    if (op === "rpc") { const [output, exit_code] = python(body.code, s); if (body.ephemeral) sessions.delete(s.id); return send(200, { ok: true, session_id: s.id, cwd: "/work", result: { output, exit_code, ...timing({ wal_sync_us: body.ephemeral ? 0 : r(90, 400) }) } }); }
    if (op === "exec" && s.id === "db") { const t = timing({ summon_us: pgAwake ? 3 : r(300, 600), summon_ns: undefined }); if (!pgAwake) { pg.wake_count++; pg.last_wake_us = t.summon_us; } pgAwake = true; clearTimeout(pgTimer); pgTimer = setTimeout(() => { pgAwake = false; }, 5000); return send(200, { ok: true, result: { ...t, exit_code: 0, output: "        now         |   version\n--------------------+--------------------------------\n 2000-01-01 00:00:00 | mock: no database ran this\n(1 row)\n" } }); }
    if (op === "exec") { s.undo.push(clone(s.state)); const [output, exit_code] = shell(s, String(body.command)); return send(200, { ok: true, cwd: "/work", result: { output, exit_code, ...timing() } }); }
    if (op === "branch") { s.branches.set(body.name, clone(s.state)); return send(200, { ok: true, branch: { name: body.name, durable_fs: true, elapsed_us: 0, elapsed_ns: r(300, 1900), cwd: "/work" } }); }
    if (op === "checkout") { const b = s.branches.get(body.name); if (!b) return err(404, "no such branch"); s.undo.push(clone(s.state)); s.state = clone(b); return send(200, { ok: true, branch: { name: body.name, durable_fs: true, elapsed_us: 0, elapsed_ns: r(300, 1900), cwd: "/work" } }); }
    if (op === "undo") { const u = s.undo.pop(); if (u) s.state = u; return send(200, { ok: true, undo: { reverted: !!u, elapsed_us: 0, elapsed_ns: r(300, 1900), cwd: "/work", checkpoints_remaining: s.undo.length } }); }
    if (op === "status") return send(200, { ok: true, status: { mode: "asleep", cwd: "/work", checkpoints: s.undo.length, branches: [...s.branches.keys()], vms_alive: s.id === "db" && pgAwake ? 1 : 0 } });
    if (op === "services") return send(200, { ok: true, services: s.id === "db" && fault !== "empty" ? [pg] : [] });
    if (op === "files" && M === "GET") { const f = s.state.files.get(url.searchParams.get("path")); if (f === undefined) return err(404, "no such file"); res.writeHead(200, { ...base, "Content-Type": "application/octet-stream", "X-Snowglob-Mock": "1" }); return res.end(f); }
  }
  err(404, "no such endpoint");
});
server.listen(port, "127.0.0.1", () => console.log(`mock snowglob console on http://127.0.0.1:${port}  (all numbers invented)`));
