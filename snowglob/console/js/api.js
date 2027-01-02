// HTTP client for docs/HTTP_API.md. dev/mock.mjs implements the same contract.
export class ApiError extends Error {
  constructor(message, status, retryAfterS = null, reply = null) {
    super(message);
    this.name = "ApiError";
    this.status = status; // 0 means the server could not be reached
    this.retryAfterS = retryAfterS;
    this.reply = reply;
  }
}

let inFlight = 0;
const emit = (name, detail) => document.dispatchEvent(new CustomEvent(name, { detail }));

async function send(path, opts = {}) {
  let res;
  // Only calls that involve a machine light the lamp; polling statistics does not.
  const machine = opts.method === "POST" && /^\/v1\/sessions|\/(playground|burst)$/.test(path);
  if (machine) emit("snowglob:busy", ++inFlight);
  try {
    res = await fetch(path, {
      credentials: "same-origin",
      cache: "no-store",
      signal: AbortSignal.timeout(opts.timeout || 35000),
      ...opts,
    });
    const body = await res.arrayBuffer();
    emit("snowglob:online");
    if (res.headers.get("X-Snowglob-Mock")) emit("snowglob:mock");
    if (!res.ok) {
      let msg = `The server answered HTTP ${res.status}.`, wait = Number(res.headers.get("Retry-After")), reply = null;
      try {
        const j = reply = JSON.parse(new TextDecoder().decode(body));
        const e = j.error && typeof j.error === "object" ? j.error.message : j.error;
        if (e) msg = String(e).slice(0, 400);
        if (Number(j.retry_after_s) > 0) wait = Number(j.retry_after_s);
      } catch { /* not JSON */ }
      throw new ApiError(msg, res.status, wait > 0 && Number.isFinite(wait) ? wait : null, reply);
    }
    return { body, headers: res.headers };
  } catch (e) {
    if (e instanceof ApiError) throw e;
    if (e.name === "TimeoutError") throw new ApiError("The server did not answer in time.", 0);
    emit("snowglob:offline");
    throw new ApiError("The snowglob server cannot be reached.", 0);
  } finally {
    if (machine) emit("snowglob:busy", --inFlight);
  }
}

async function json(path, opts = {}) {
  const { data, ...rest } = opts;
  if (data !== undefined) {
    rest.method = rest.method || "POST";
    rest.body = JSON.stringify(data);
    rest.headers = { "Content-Type": "application/json", ...rest.headers };
  }
  const { body } = await send(path, rest);
  if (!body.byteLength) return {};
  try { return JSON.parse(new TextDecoder().decode(body)); }
  catch { throw new ApiError("The server sent a reply this page does not understand.", 502); }
}
const enc = encodeURIComponent;

export const consoleApi = {
  me: () => json("/api/console/me"),
  logout: () => json("/api/console/logout", { method: "POST" }),
  // With several tenants a connection belongs to the one of its first request: 421 closes it, and another may be free. A browser keeps 6.
  login: async (token) => {
    for (let left = 6; ; left--) {
      try { return await json("/api/console/login", { data: { token } }); }
      catch (e) { if (e.status !== 421 || !left) throw e; }
    }
  },
  stats: () => json("/api/console/stats", { timeout: 5000 }),
  // Optional: 404 until a side-by-side run is published.
  comparison: () => json("/api/console/comparison", { timeout: 5000 }),
  burst: (n) => json("/api/console/burst", { data: { count: n } }),
  keys: () => json("/api/console/keys"),
  createKey: (label) => json("/api/console/keys", { data: { label } }),
  revokeKey: (id) => json(`/api/console/keys/${enc(id)}`, { method: "DELETE" }),
  usage: () => json("/api/console/usage"),
  templates: () => json("/api/console/templates"),
  createTemplate: (t) => json("/api/console/templates", { data: t }),
  deleteTemplate: (name) => json(`/api/console/templates/${enc(name)}`, { method: "DELETE" }),
  sessions: () => json("/api/console/sessions"),
  deleteSession: (id) => json(`/api/console/sessions/${enc(id)}`, { method: "DELETE" }),
};

/* Demo credentials: a short-lived bearer for /v1. A null result means "use the playground proxy". */
let demo; // undefined = never asked, null = not offered
export async function demoAuth() {
  if (demo === null) return null;
  if (demo && demo.exp - Date.now() > 15000) return demo.headers;
  try {
    const t = await json("/api/console/demo-token", { timeout: 5000 });
    if (typeof t.token !== "string") throw new ApiError("no token", 404);
    demo = { headers: { Authorization: `Bearer ${t.token}` }, exp: Number(t.expires_at_unix) * 1000 || Date.now() + 300000 };
    return demo.headers;
  } catch (e) {
    if (e.status === 0 || e.status === 429) throw e;
    demo = null;
    return null;
  }
}
const forgetDemo = (e) => { if (e.status === 401) demo = undefined; throw e; };

export function randomId(prefix) {
  const b = crypto.getRandomValues(new Uint8Array(8));
  return prefix + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
}

function unwrap(r) {
  if (r.ok === false) throw new ApiError(String(r.error || "The run failed."), 502);
  return r;
}

/** A timeout is ok:false but still has a result with the partial output; show that instead of failing. */
const timedOut = (e) => { if (e.reply?.result) return e.reply; throw e; };
function ran(r) {
  if (!r.result) return unwrap(r);
  return r.error ? { ...r.result, output: `${r.result.output || ""}\n[${r.error}]` } : r.result;
}

/** Run Python in a machine. Returns {session_id, output, exit_code, summon_us, exec_us, wal_sync_us}. */
export async function runPython(code, { keep, sessionId }) {
  const headers = await demoAuth();
  const id = keep ? sessionId || randomId("demo-p-") : randomId("demo-e-");
  if (!headers) return ran(await json("/api/console/playground", { data: { code, ...(keep ? { session_id: id } : {}) } }));
  const data = { create_if_missing: true, hot_grace_ms: 0, code, ...(keep ? {} : { ephemeral: true }) };
  return { session_id: id, ...ran(await json(`/v1/sessions/${id}/rpc`, { data, headers }).catch(forgetDemo).catch(timedOut)) };
}

/** A handle on one session through /v1. `auth` returns request headers. */
export function sessionApi(id, auth) {
  const base = `/v1/sessions/${enc(id)}`;
  const post = async (op, data = {}) => unwrap(await json(base + op, { data, headers: await auth() }).catch(forgetDemo));
  return {
    id,
    create: async () => unwrap(await json("/v1/sessions", { data: { session_id: id }, headers: await auth() })),
    exec: async (command, env) => ran(await json(`${base}/exec`, { data: { command, timeout_ms: 10000, ...(env ? { env } : {}) }, headers: await auth() }).catch(timedOut)),
    branch: async (name) => (await post("/branch", { name })).branch || {},
    checkout: async (name) => (await post("/checkout", { name })).branch || {},
    undo: async () => (await post("/undo")).undo || {},
    status: async () => (await json(`${base}/status`, { headers: await auth() })).status || {},
    services: async () => (await json(`${base}/services`, { headers: await auth() })).services || [],
    /** null when the file does not exist in this machine */
    read: async (path) => {
      try {
        const r = await send(`${base}/files?path=${enc(path)}`, { headers: await auth() });
        return new TextDecoder().decode(r.body.slice(0, 65536));
      } catch (e) { if (e.status === 404) return null; throw e; }
    },
  };
}

export const cookieAuth = async () => ({});

/** Every service of the most recently used sessions, with the address and state worked out from documented fields. */
export async function listServices() {
  const { sessions = [] } = await consoleApi.sessions();
  const recent = [...sessions].sort((a, b) => (a.idle_secs ?? 0) - (b.idle_secs ?? 0)).slice(0, 16);
  const found = await Promise.all(recent.map((s) => sessionServices(s.session_id).catch((e) => { if (e.status === 404) return []; throw e; })));
  return found.flat();
}
export async function sessionServices(id) {
  const api = sessionApi(id, cookieAuth);
  const list = await api.services();
  if (!list.length) return [];
  const st = await api.status();
  return list.map((s) => {
    const bind = String(s.bind_addr || ""), port = s.tap_port || s.port;
    const wild = /^(0\.0\.0\.0|\[?::\]?)(:|$)/.test(bind) || !bind;
    const host = wild ? location.hostname : bind.replace(/:\d+$/, "");
    const postgres = s.port === 5432 || /postgres/i.test(String(s.label));
    return { ...s, session_id: id, postgres, address: postgres ? `postgres://postgres@${host}:${port}/postgres` : `${host}:${port}`,
      state: typeof st.vms_alive !== "number" ? "unknown" : st.vms_alive > 0 ? "awake" : "asleep" };
  });
}
