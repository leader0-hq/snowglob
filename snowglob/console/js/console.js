import "./chrome.js";
import { consoleApi, listServices, cookieAuth } from "./api.js";
import { $, el, time, kib, ago, count, copy, notice, setReadout, splitUs, isNum } from "./ui.js";
import { mountTree } from "./tree.js";
import { serviceFacts, stateOf } from "./postgres.js";

const note = $("#console-note"), signin = $("#signin"), account = $("#account");
let secret = null; // the newest key, held in memory only
const confirmed = (btn, text, fn) => { // two-step destructive button, no modal
  if (btn.dataset.armed) return fn();
  const old = btn.textContent;
  btn.dataset.armed = "1"; btn.textContent = text;
  setTimeout(() => { if (btn.isConnected) { delete btn.dataset.armed; btn.textContent = old; } }, 3500);
};
const td = (label, ...kids) => el("td", { "data-label": label }, ...kids);
const code = (t) => el("code", {}, String(t ?? ""));
function table(target, heads, rows, empty) {
  target.replaceChildren(rows.length
    ? el("table", { class: "list" }, el("thead", {}, el("tr", {}, heads.map((h) => el("th", { scope: "col" }, h || el("span", { class: "sr-only" }, "Actions"))))), el("tbody", {}, rows))
    : el("p", { class: "quiet" }, empty));
}
const fail = (what) => (e) => {
  if (e.status === 401) { showSignin(); return; }
  notice(note, e.status === 429 ? `Too many requests. Try again in ${Math.ceil(e.retryAfterS ?? 5)} s.` : `${what} ${e.message}`);
};
async function act(btn, what, fn) {
  btn.disabled = true; notice(note, "");
  try { await fn(); } catch (e) { fail(what)(e); } finally { btn.disabled = false; }
}

async function keys() {
  const { keys: list = [] } = await consoleApi.keys();
  table($("#keys"), ["Key", "Label", "Requests", "Limits", ""], list.map((k) => el("tr", { class: k.active ? null : "gone" },
    td("Key", code(k.key_id)), td("Label", k.label || "unnamed"), td("Requests", count(k.requests_total)),
    td("Limits", isNum(k.rate_limit_rps) ? `${count(k.rate_limit_rps)}/s, ${count(k.max_in_flight)} at once` : "server default"),
    td("", k.active ? el("button", { type: "button", class: "btn small", "aria-label": `Revoke ${k.label || k.key_id}`, onclick: (e) => confirmed(e.currentTarget, "Really revoke?", () => act(e.target, "The key was not revoked.", async () => { await consoleApi.revokeKey(k.key_id); if (secret?.key_id === k.key_id) { secret = null; $("#secret").replaceChildren(); } await keys(); })) }, "Revoke") : "revoked"))),
  "No keys yet. Name one above to create it.");
}
async function usage() {
  const { usage: u = {} } = await consoleApi.usage();
  const n = (v) => (isNum(v) ? { value: count(v) } : null);
  setReadout($("#u-req"), n(u.requests_total)); setReadout($("#u-err"), n(u.errors_total)); setReadout($("#u-lim"), n(u.rate_limited_total));
  setReadout($("#u-boot"), splitUs(time(u, "avg_summon"))); setReadout($("#u-exec"), splitUs(time(u, "avg_exec"))); setReadout($("#u-save"), splitUs(time(u, "avg_wal")));
}
let tplTimer;
async function templates() {
  clearTimeout(tplTimer);
  const { templates: list = [] } = await consoleApi.templates();
  table($("#templates"), ["Name", "Image", "State", "Size", ""], list.map((t) => el("tr", {},
    td("Name", code(t.name)), td("Image", code(t.image || "built in")),
    td("State", el("span", { class: `tag tag-${["ready", "building", "failed"].includes(t.status) ? t.status : "other"}` }, String(t.status || "unknown")), t.error ? el("span", { class: "quiet" }, ` ${t.error}`) : ""),
    td("Size", isNum(t.size_mib) ? `${count(t.size_mib)} MiB` : "unknown"),
    td("", t.built_in ? "" : el("button", { type: "button", class: "btn small", "aria-label": `Delete template ${t.name}`, onclick: (e) => confirmed(e.currentTarget, "Really delete?", () => act(e.target, "The template was not deleted.", async () => { await consoleApi.deleteTemplate(t.name); await templates(); })) }, "Delete")))),
  "No templates.");
  if (list.some((t) => t.status === "building")) tplTimer = setTimeout(() => (document.hidden ? (tplTimer = setTimeout(() => templates().catch(() => {}), 2000)) : templates().catch(() => {})), 2000);
}
async function sessions() {
  const { sessions: list = [] } = await consoleApi.sessions();
  table($("#sessions"), ["Session", "Template", "State", "Directory", "Idle", "Stored", ""], list.map((s) => el("tr", {},
    td("Session", code(s.session_id)), td("Template", code(s.template || "default")), td("State", s.mode || "unknown"), td("Directory", code(s.cwd || "/work")), td("Idle", ago(s.idle_secs)), td("Stored", kib(s.snapshot_ram_kib)),
    td("", el("span", { class: "row-actions" },
      el("button", { type: "button", class: "btn small", "aria-label": `Open the tree of ${s.session_id}`, onclick: () => openTree(s.session_id) }, "Open tree"),
      el("button", { type: "button", class: "btn small", "aria-label": `Delete session ${s.session_id}`, onclick: (e) => confirmed(e.currentTarget, "Really delete?", () => act(e.target, "The session was not deleted.", async () => { await consoleApi.deleteSession(s.session_id); if (openId === s.session_id) closeTree(); await sessions(); })) }, "Delete"))))),
  "No sessions. A session appears here after its first call and stays until you delete it.");
}
async function services() {
  const box = $("#services");
  const list = await listServices();
  box.replaceChildren(...(list.length ? list.map((s) => {
    const b = el("button", { type: "button", class: "copy", onclick: () => copy(s.address, b) }, "Copy");
    return el("article", { class: "service", "data-state": stateOf(s) },
      el("h3", {}, el("span", { class: "state-dot" }), `${s.label || `Port ${s.port}`} in ${s.session_id}, ${stateOf(s) === "unknown" ? "state not reported" : stateOf(s)}`),
      el("div", { class: "code" }, el("pre", { tabindex: "0" }, s.address), b), serviceFacts(s));
  }) : [el("p", { class: "quiet" }, "No services. Start a server inside a session and it is listed here.")]));
}

let openId = null;
const treeBox = $("#session-tree");
function closeTree() { openId = null; treeBox.hidden = true; $("#session-tree-root").replaceChildren(); }
function openTree(id) {
  openId = id; treeBox.hidden = false;
  mountTree($("#session-tree-root"), { sessionId: id, existing: true, auth: cookieAuth });
  treeBox.scrollIntoView({ block: "start" }); $("#session-tree-title").focus({ preventScroll: true });
}
$("#close-tree").addEventListener("click", closeTree);

const sections = [[keys, "Your keys could not be loaded."], [usage, "Usage could not be loaded."], [templates, "Templates could not be loaded."], [sessions, "Sessions could not be loaded."], [services, "Services could not be loaded."]];
async function refresh() {
  notice(note, "");
  const done = await Promise.allSettled(sections.map(([fn]) => fn()));
  done.forEach((r, i) => { if (r.status === "rejected") fail(sections[i][1])(r.reason); });
}
$("#refresh").addEventListener("click", (e) => act(e.currentTarget, "", refresh));

$("#key-form").addEventListener("submit", (e) => {
  e.preventDefault();
  act($("button", e.target), "The key was not created.", async () => {
    secret = await consoleApi.createKey($("#key-label").value.trim());
    const b = el("button", { type: "button", class: "copy", onclick: () => copy(secret.api_key, b) }, "Copy");
    const curl = `curl -sS -X POST ${location.origin}/v1/sessions/first/rpc \\\n  -H "Authorization: Bearer ${secret.api_key}" \\\n  -H "Content-Type: application/json" \\\n  -d '{"create_if_missing": true, "code": "print(6 * 7)"}'`;
    const c = el("button", { type: "button", class: "copy", onclick: () => copy(curl, c) }, "Copy");
    $("#secret").replaceChildren(el("div", { class: "secret", role: "status" },
      el("p", {}, el("strong", {}, "Copy this key now. "), "It is shown once and cannot be read back later."),
      el("div", { class: "code" }, el("pre", { tabindex: "0" }, String(secret.api_key)), b),
      el("p", {}, "Try it:"), el("div", { class: "code" }, el("pre", { tabindex: "0" }, curl), c)));
    $("#key-label").value = "";
    await keys();
  });
});
$("#tpl-form").addEventListener("submit", (e) => {
  e.preventDefault();
  act($("button", e.target), "The template was not created.", async () => {
    const size = Number($("#tpl-size").value);
    await consoleApi.createTemplate({ name: $("#tpl-name").value.trim(), image: $("#tpl-image").value.trim(), ...(size >= 32 ? { size_mib: Math.round(size) } : {}) });
    e.target.reset();
    await templates();
  });
});

function showSignin() {
  account.hidden = true; signin.hidden = false; $("#loading").hidden = true;
}
$("#token-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const b = $("button", e.target), msg = $("#login-note");
  b.disabled = true; notice(msg, "");
  consoleApi.login($("#token").value).then(() => { $("#token").value = ""; return start(); })
    .catch((err) => notice(msg, err.status === 401 || err.status === 403 ? "That token was not accepted." : err.message))
    .finally(() => { b.disabled = false; });
});
$("#logout").addEventListener("click", () => consoleApi.logout().then(() => { secret = null; $("#secret").replaceChildren(); closeTree(); showSignin(); }).catch(fail("You are still signed in.")));

async function start() {
  let me;
  try { me = await consoleApi.me(); }
  catch (e) {
    if (e.status === 401) return showSignin();
    $("#loading").replaceChildren(el("p", { class: "notice notice-bad" }, e.message), el("button", { type: "button", class: "btn", onclick: start }, "Try again"));
    return;
  }
  if (!me.authenticated || !me.user) return showSignin();
  const u = me.user, l = u.limits || {};
  $("#who").textContent = u.name || u.login || u.github_login || u.tenant_id || "Your account";
  $("#who-more").textContent = [u.tenant_id && `Tenant ${u.tenant_id}`, isNum(l.rate_limit_rps) && `${count(l.rate_limit_rps)} requests a second`, isNum(l.max_in_flight) && `${count(l.max_in_flight)} machines at once`].filter(Boolean).join(", ");
  $("#loading").hidden = signin.hidden = true; account.hidden = false;
  await refresh();
}
start();
