# HTTP API

The API of `snowglob serve`, on `http://127.0.0.1:8787` unless you say otherwise. Python and TypeScript have a client: [SDK.md](SDK.md).

A machine is called a *session* here. Make one, run a command in it, copy it while it runs, delete it:

```sh
H="Authorization: Bearer $SNOWGLOB_API_KEY" U=http://127.0.0.1:8787/v1/sessions
curl -s -H "$H" $U -d '{"session_id":"a"}'
curl -s -H "$H" $U/a/exec -d '{"command":"echo hello > f; cat f"}'
curl -s -H "$H" $U/a/fork -d '{"session_id":"b"}'
curl -s -H "$H" -X DELETE $U/a
```

| Looking for | Section |
|---|---|
| a status code and what to do about it | [Error responses](#error-responses) |
| every operation under `/v1` | [Data plane](#data-plane-v1) |
| what survives a crash | [What a crash can take back](#what-a-crash-can-take-back) |
| limits, and what happens at each | [Limits](#limits) |
| what a fork copies, timers, stream events, the times in a result | [How sessions behave](#how-sessions-behave) |
| keys and tokens that repeat in copies | [Random numbers in copies](#random-numbers-in-copies) |
| the console's API, tenants, the Unix socket | [Console](#console-apiconsole), [Several tenants](#several-tenants), [Unix socket](#unix-socket) |

All bodies are JSON unless stated.
A body has to be valid JSON (RFC 8259) of at most 64 levels: numbers such as `01`, `1.` or `1e999` and half a surrogate pair (`"\ud83d"`, which Python's `json.dumps` writes for
a name that is not UTF-8) are refused with 400. If a name comes twice in an object, the last one counts.

## Error responses

Every HTTP error, including one made by the HTTP parser, the front or the connection door, has status >= 400, `Content-Type: application/json`, a correct `Content-Length`, and the same envelope, `E`:
`{"ok":false,"error":"text"}`. `R` below means that `E` also has `"retry_after_s":N`, an integer of at least 1, and that the reply has `Retry-After: N` with the same N. Other errors have neither retry field.
Framing, front and door refusals, and a 421, close the connection; other errors can reuse it unless the request or server says `Connection: close`.

| status | what is refused | body | headers beyond `Content-Type` and `Content-Length` |
|---|---|---|---|
| 400 | malformed HTTP or JSON, an invalid field, path or network rule | E | none |
| 401 | a missing or invalid key, token or login | E | none |
| 403 | an origin, key or demo-token permission | E | none |
| 404 | an unknown route, session, template, file, branch, key or service | E | none |
| 405 | an unknown operation or method | E | none |
| 408 | a request head or body that timed out | E | none |
| 409 | duplicate, incompatible, damaged or in-use state | E | none |
| 413 | an HTTP body or file over its limit | E | none |
| 421 | reuse of a connection for another key or tenant | E | `Connection: close` |
| 429 | a rate, session, demo or build limit, or a session resting after crashes | E + R | `Retry-After: N` |
| 431 | an HTTP head over its limit | E | none |
| 500 | a handler panic or no reply | E | none |
| 501 | an unsupported `Transfer-Encoding` | E | none |
| 503 | temporary capacity, shutdown, or a machine, template or fork that is unavailable | E + R | `Retry-After: N` |
| 505 | an unsupported HTTP version | E | none |
| 507 | a storage or resource limit | E | none |

A 429 can mean too many requests of a key, or a session that crashed more than three times in a row and rests: `crashes` and `rests_for_s` (or null) of a session say so. A 503 can be retried after its delay. A command that ran and failed is instead a 200 response with its `Result`, not an HTTP error.

## Authentication

Authenticate with `Authorization: Bearer <api key>`. Console pages may instead use the `snowglob_session`
cookie set by `POST /api/console/login`; requests that use it to change something must carry an `Origin`
header of this server (403 otherwise; with `--public-url` exactly that address, without it exactly `http://` and the host and port that `Host` names). `login` and `logout` refuse an `Origin` of another page the same way; programs, which send none, may sign in. `Authorization`, `Cookie`, `Host` and `Origin` may each come once (400 otherwise).
**Within one tenant every key has all rights over all sessions**, whichever key made them, those of `--demo` visitors included. Customers who
must not see each other are separated by `--multi`, not by keys.
Unknown paths under `/api` and `/v1` give a JSON 404. Times end in `_us` or `_ns` and are measured, never estimated.

## Data plane (`/v1`)

| method and path | body | reply |
|---|---|---|
| `GET /healthz` (no auth) | | `{ok, status:"ok", active_sessions, healthy_backends:1, total_backends:1, version, features:[name], storage}`. `storage` is null, or says why nothing can be stored at the moment, see [below](#when-the-disk-fails-or-is-full). `features` lists `expiry`, `strict_fields` and `fresh`; others are planned, see the end |
| `POST /v1/sessions` | `{session_id?, template?, env?, expires_after_s?, limits?, network?}` | `{ok, session_id, cwd, template, fs_disk, created}` |
| `GET /v1/sessions` | | `{ok, sessions:[Session]}`, and `not_usable_here:[{session_id, why}]` if the data directory has sessions made on another kind of processor. Their names stay taken: everything about them answers 409 with the reason. And `damaged:[name]` if there are any, see [below](#when-the-disk-fails-or-is-full) |
| `GET /v1/sessions/:id` | | `{ok, session:Session}` |
| `DELETE /v1/sessions/:id` | | `{ok, deleted}` |
| `POST /v1/sessions/:id/fork` | `{session_id?, branch?, exact?, fresh?, count?, expires_after_s?, limits?, network?}` | as `POST /v1/sessions` plus `services:[{port, tap_port, bind_addr}]` and `shared_secrets`, `created:true` (409 if `session_id` exists). With `count` (1 to 256) that many forks of the same moment, named `<session_id>-1` and so on, all or none: `{ok, sessions:[...]}`. A new, independent session cloned from the current state or from the named branch, durable like any other. It gets a fresh random seed; `exact:true` keeps the random stream, so both sides repeat the same random bytes. Forks run in parallel; see below. |
| `POST .../exec` | `{command, timeout_ms?, env?}` | `{ok, session_id, cwd, result:Result, error?}` |
| `POST .../exec/stream` | same | NDJSON, or SSE when `Accept: text/event-stream`. Output that follows a `sync` or `fsync` of the program is sent once that state is durable; without one, a crash of the server may take back what was shown, as on Linux |
| `POST .../rpc` | `{code \| payload, timeout_ms?, env?, create_if_missing?, ephemeral?, hot_grace_ms?, template?}` | like exec |
| `GET .../files?path=p` | | raw bytes, rooted at `/work`; 400 if a link leads out of it, for `PUT` too |
| `PUT .../files?path=p` | raw bytes, at most 1 MiB | `{ok, path, bytes, vms_summoned:0}` |
| `POST .../branch`, `.../checkout` | `{name}`, `checkout` also `fresh?` | `{ok, branch:{name, durable_fs, elapsed_us, elapsed_ns, cwd, mode, fs_disk}}` |
| `POST .../undo` | `{fresh?}` | `{ok, undo:{reverted, elapsed_us, elapsed_ns, cwd, mode, checkpoints_remaining}}` |
| `POST .../interrupt` | | `{ok, interrupted}` |
| `POST .../park` | | `{ok, parked, vms_alive:0}` |
| `GET .../services` | | `{ok, services:[Service]}` |
| `PUT .../services/:port` | `{sleep_through_timers}` | `{ok, port, sleep_through_timers}` |
| `DELETE .../services/:port` (`all` too) | | `{ok, stopped, target, cwd}` |
| `GET .../status` | | `{ok, session_id, cwd, status:Status}` |
| `GET /v1/disk` | | who holds what on the server's disk, the largest first: `{ok, keys:[{key_id, stored_kib, limit_kib}], sessions:[{session_id, key_id, stored_kib, alone_kib, limit_kib}], copy_points:[{stored_kib, alone_kib, used_by}], store}`. `alone_kib` is what nobody else has: deleting that session frees it. A copy point is the state that forks share, and stays as long as one of them. `store` is `{used_kib, size_kib}` with `--store tree`, otherwise null. It looks at every page, so don't ask every second |
| `GET /v1/templates`, `GET /v1/templates/:name` | | `{ok, templates:[Template]}`, `{ok, template:Template}` |
| `POST /v1/templates` | `{name, image, size_mib?, memory_mib?, max_processes?, auth?:{username,password}, force_rebuild?, samples?}` | 202 (or 200 if ready) `{ok, template}`. Only for a key that may manage (403 otherwise; see the console's keys) |
| `DELETE /v1/templates/:name` | | `{ok, deleted}`. Only for a key that may manage |

`image` is a reference like `docker run` takes, or `local:NAME` for an image that the operator loaded on the server: `snowglob image load FILE` takes the
archives of `docker save` and `podman save`, OCI layouts packed or not, and `-` for the standard input (`docker save app | snowglob image load - --data DIR`).
Everybody who uses this data directory can use loaded images; with `--multi` each tenant has a directory of its own, and `snowglob image` takes `--tenant NAME`. An image in a registry is never replaced by a loaded one of the same name.

`size_mib` is the most that the unpacked image may have: 32 to 32768, 2048 if it is missing. The operator sets the upper end with `--image-mib`;
with `--multi` and with `--demo` it is 4096 unless that option says more, and
without a data directory it is 4096. The files of an image with more than 1 GiB (or what `--image-in-memory-mib` says) stay on the server's disk and
are read when a machine first looks at them. While its template is made such an image needs its unpacked size twice, and its layers, in the data directory;
without that room the template fails and says so. What was read stays in memory until the template is deleted. Once the server has used seven eighths of
`--tenant-mib`, a machine that wants more of such an image is rolled back (`"error":"the machine crashed and was rolled back: a page of the machine could not
be read"`); machines of smaller images go on.

```
Result   {exit_code, output, summon_us, exec_us, vanish_us, wal_sync_us, summon_ns, exec_ns, vanish_ns,
          wal_sync_ns, activation_epoch, disk_delta_kib, ram_delta_kib, transition, mode_label, icount}
Session  {session_id, template, cwd, mode, durability, age_s, idle_secs, snapshot_ram_kib, ram_delta_kib, disk_delta_kib}
Status   {mode, cwd, env_vars, checkpoints, branches:[name], disk_delta_kib, ram_delta_kib, fs_disk,
          services_count, vms_alive}
Service  {port, tap_port, bind_addr, label, ram_kib, disk_kib, wake_count, last_wake_us, last_sleep_us,
          last_wake_ns, last_sleep_ns, sleep_through_timers}
Template {name, image|null, status:"building"|"ready"|"failed", error?, size_mib, built_in, rootfs_mib}
```

Connect to a service at `bind_addr` (an IP address) and `tap_port`; `port` is the guest's. `vms_alive` is 1
while the machine has something to run and 0 while it sleeps, services included.
Of one session 64 ports can be reached from the host; others are listed with `tap_port` 0 and get one when another is closed.

Clients on the host itself appear to the guest as `10.0.2.2`, never as loopback, because images commonly trust
loopback without a password.

`samples` lists up to 16 shell commands that sessions of the template will often run. The server runs them on
copies of the machine that it throws away, to warm shared file pages and host caches before similar client work.
The shell and Python always get some samples. This happens again in the background after a restart, because those
host caches are not stored.

## Random numbers in copies

Forks have their own random numbers, and so has a session after `undo` and `checkout`: what it drew in the time that was taken back
may be known outside and does not come again. Only `exact` forks repeat everything; they answer `shared_secrets: true`.
A generator that a running program keeps in its memory is part of the copy, though. OpenSSL is told of the copy and starts afresh,
as a library of its own (Python, Postgres and most others) and inside a program that exports its functions (Node). For Postgres (port
5432, or any port in a Postgres image) the server also makes one connection inside the copy that the original never sees. If Postgres
does not answer it within about a second, there is no copy but 503; try again.

**Node and Bun** draw UUIDs, and Bun also `crypto.getRandomValues`, from a stock in memory. In images with one of them a small module goes
without the stock, visible in the environment: `NODE_OPTIONS=--require=/etc/snowglob/node.js` and `BUN_OPTIONS=--preload=/etc/snowglob/bun.js`. It reaches threads and
child processes, but not a child that is given an environment without the variable; that one's copies then share numbers. A UUID costs about 1 µs more, and starting Bun about 10 ms.

**What nobody can tell repeats its numbers in all copies:**

* **Deno: `crypto.getRandomValues`, `crypto.randomUUID` and `randomBytes`.** Its keys (`crypto.subtle.generateKey`) are new in each copy.
* Redis' `ACL GENPASS`, and Java's `SecureRandom.getInstance("DRBG")` (the default one is fine).
* `rand::rng()` of Rust (0.9), `thread_rng` (0.8) (`uuid`, `ring` and `getrandom` are fine), and OpenSSL inside a program without a table of its functions.
* Generators that are not meant for secrets, such as Python's `random` and `Math.random`.

A program can notice a copy by itself: the first 4 bytes of **`/dev/sysgenid`** are another number in each copy, and after `undo`, `checkout` and the
return after a crash. It can be read or mapped (one page). AWS-LC and s2n look for a file of this name by themselves; not tested here.

```js
const fs = require('fs'), now = () => fs.readFileSync('/dev/sysgenid').readUInt32LE(); // Node
let seen = now();
if (now() !== seen) { seen = now(); /* draw new secrets, open connections again */ }
```
```java
var f = new RandomAccessFile("/dev/sysgenid", "r").getChannel().map(FileChannel.MapMode.READ_ONLY, 0, 4); // costs one read of memory
if (f.getInt(0) != seen) { seen = f.getInt(0); drbg.reseed(); }
```
```go
b, _ := os.ReadFile("/dev/sysgenid")
if n := binary.LittleEndian.Uint32(b); n != seen { seen = n /* draw new secrets */ }
```

A program that does none of this has to be started again in the copy if its secrets matter.

**An answer that names no program does not say that all are fine, nor does a copy that `"fresh":"strict"` let through:** nobody can see that one uses Rust's `rand`, and its copies repeat. Known are Deno,
`redis-server`, and a Node or Bun that was started without the module. `fork`, `undo` and `checkout` name these in `repeats_random:[{pid, program}]` (for `fork`
in each session, for the others inside `undo` or `branch`); the field is absent if none is known. With `"fresh":"strict"` such a copy is refused with 409 and the
name, and nothing happens. Servers that can do this have `fresh` in the `features` of `/healthz`. What works for every program: start it in the copy, see [SECRETS_IN_COPIES.md](SECRETS_IN_COPIES.md).

**What was drawn before the copy is in every copy**: keys, tokens, session ids, and also the key with which nginx seals TLS session tickets, drawn at its
start. Whoever has one copy could open the tickets of connections to the others. Where copies serve different people, start nginx again in each.

## What a crash can take back

A machine is stored when a request of this API ends, and the reply is sent after that: **what was acknowledged with `ok` is there after a crash
of the server or a loss of power.** Not everything that somebody saw is acknowledged that way. A client that talks to a **service** of a machine
(`tap_port`), or reads a stream, sees what a program sends, as on Linux without a `sync`:

| `--durability` | answers of a service that did not `fsync` before | the same after an `fsync`, `fdatasync` or `sync` |
|---|---|---|
| `delta` (default), also `--store tree` | a crash can take back the last **30 s**, and the last **300 s** of a machine that has used less than 10 ms of CPU since it was stored | kept: the answer is sent only when that state is stored |
| `acked` | as with `delta` | usually the last **1 s**, more while the store is busy, but never more than without the `fsync`: the answer is sent at once, before that state is stored |
| `off` | everything since the server started | everything since the server started |

`--store tree` is experimental: outside of the promises for 1.0, and it may be removed (`docs/STORAGE_CONTRACT.md` of the source). The server says so at the
start; `--store files`, the default, is what is promised.

`acked` is for services that are rebuilt or retried after a crash anyway, a web app, a cache, a test's database: a commit of a
database that syncs before it answers, Postgres with its defaults, took 0.06 ms instead of 2.2 ms with `delta` (native 0.11 to 0.35 ms;
on one host with 4 CPUs, 29 December 2026, `bench/syncs.py` in the repository). What the API answers waits for the store as with `delta`, an `exec` or `rpc`, the end of a stream and a read of a file included. Streamed output before that
end goes out at once, and so does what a machine sends to a server outside: after a crash that server may have heard from a machine
that has forgotten it said so. A session says which durability it runs with in `durability` (`GET /v1/sessions/:id`); one that isn't stored, an ephemeral one too, says `off`.

So a service that says "saved" without `fsync` can forget it, up to five minutes back: Redis with `appendfsync everysec`, SQLite with
`synchronous=OFF`, a program that only writes files. Postgres with its defaults syncs before it answers. The whole machine goes back to one
moment, memory, files and processes together, never only a part. To have a moment stored at once, end any command in the machine, `exec` with `true` for example.

A server that is **stopped in order** (SIGTERM or SIGINT, wait until it has ended) takes nothing back, except with `off`, or if the disk or the store is full: then it
says so on stderr. All machines are saved first, and only then the checkpoints written that make the next start faster: 10 machines with 200 MB each took 4 s in all, and a
server killed one second after the signal had lost nothing. Give it time all the same (`docker stop -t 60`).

## Unknown fields

Every request whose JSON body has a field that the operation does not know is refused with 400 and `unknown field 'name'`, or
`unknown field 'auth.name'` inside another field, before anything has happened. The value does not matter, null included. This goes for operations
without fields too, like `park`. So an option that this version lacks is never mistaken for one that worked. Keys of `env` and the contents of files are not fields.
Clients recognise the refusal by the words `unknown field` and the quoted name, and the behaviour by `strict_fields` in the `features` of `/healthz`.

One field is accepted without having an effect, because existing clients send it: `hot_grace_ms` of `rpc`, the time to keep the interpreter loaded. Here it
always stays loaded.

## Network

A session reaches nothing outside unless it asks with `network`, a policy as in [NETWORK.md](NETWORK.md): `{"allow":[{"preset":"pypi"},{"host":"api.example.com"}]}`. It gets what both this and the operator's
rules allow; 400 if the server has no rules, or for a policy that does not load. A fork has its parent's policy and can only narrow it (400 if the parent has none); one with `exact` has none unless it asks. Only for `POST /v1/sessions` and
`.../fork`; demo sessions get 403.

## Limits

What a session can use is limited, whatever runs in it. A request can lower the server's limits, not raise them; a
session that exists keeps its own, and a fork has those of its parent, except for `expires_after_s`, unless the request says otherwise.

| limit | default | set by | when it is reached |
|---|---|---|---|
| memory of a machine | 512 MiB | `--memory-mib`; `memory_mib` of the template | the kernel ends the process, as Linux does. `/dev/shm`, memfd and shared memory are part of it, up to three quarters: then "no space left" |
| files beyond the image | 1024 MiB | `--disk-mib`; `size_mib` of the template (image included) | `ENOSPC` |
| processes and threads | 1024 | `--max-processes`; `max_processes` of the template | `fork` fails with `EAGAIN` |
| output of a command | 8 MiB, 64 MiB for streams | `--output-kib`; `limits.output_kib` | the rest is dropped and `result.truncated` is true |
| a client that reads slowly | 60 s behind 16 KiB/s | fixed | it is disconnected, see [Connections](#connections) |
| CPU time of a session | none | `--cpu-seconds`; `limits.cpu_s` | all its processes end (exit code 137, `ok:false`), new commands get 403; files can still be read |
| time without requests or clients | none | `--idle-timeout`; `expires_after_s`, see below | the session is deleted |
| age | none | `--max-lifetime`; `limits.max_lifetime_s` | the session is deleted |
| disk of a session: its files, memory and named checkpoints, and what it was forked from | 4 times memory and files of a machine | `--session-stored-mib`; `limits.stored_mib` | see below |
| disk of all sessions that a key made | none | `--key-stored-mib` | see below |
| memory of all sessions, their undo histories and branches | 8192 MiB; with `--multi` for each tenant, at most half of the host's, and what the front gives it of the host (OPERATING.md) | `--tenant-mib` | see below |
| memory of all sessions of a key | none | `--key-memory-mib` | see below |
| memory that stays free on the host, or in the server's control group | a tenth, 128 to 2048 MiB | `--memory-reserve-mib`; 0: don't look | see below |

**Memory.** Pages count that are really used. One that several copies share counts once, for the key that wrote it. What the machine's kernel keeps counts too (data in pipes and sockets, large tables), as of the end of each run. Each running process counts too, with 192 KiB and its page tables: that is what the host spends on it. If a limit is reached, new sessions, forks and uploads are refused with the reason: 507 for the
limits of the server and of a key, 503 if the host is short, which passes by itself. If a session still grows, it depends on the limit:

* That of the **key**: the session of the key that holds the most gives something back, first its undo history, then its processes (exit code 137, the reason in `error`).
* That of **all**, or the host is short: whoever wants more stands still until there is some. Sessions that do nothing go to the disk, then the youngest that works; the oldest goes on. One that stood still for 5 s gets a turn if it has at most a quarter of what the one that went on longest holds: that one, gone on for 5 s at least, goes to the disk for it, so one large session that never ends doesn't keep a small one waiting until its time limit. Two large ones don't change places: each change would write one to the disk and read it back, and the second waits for the first as before. One on the disk comes back only if it can go on then, the limits of its key counted too: of those on the disk, the first in the order they stood still that can. Its programs don't notice, and its time limit stands still too, but
  the time of day jumps. One is ended, as above, only if nobody can make room (after a minute if small ones still work), if the disk takes nothing for a minute, or if half of what the host keeps free is gone. `--pause-mib` limits what they take on the disk, and 1 GiB always stays free there.
  Programs that measure with the time of day can fail because of it. Without `--data` there is no disk to wait on, and the largest is ended.
* The first command of a new session can wait before it begins: until there is as much as the last sessions of its template needed, or `--job-mib`; for a copy, less what it shares with its parent from the start, as the parent held it then. `GET /v1/stats` (admin) shows `pause`: how many went to the disk, came back, were ended, and wait in line.

If no request of it runs then, the next one is refused with 507 and the reason, once, and does nothing (not after a restart of the server). If hardly anything is left, it is the one that grows. What describes files counts too: about 300 bytes and the name for each.

Nobody takes everything where others are: a key gets nothing more once it has more than four times what is left, of the host's memory and, if several keys have machines, of `--tenant-mib`. So a single greedy one stops at
four fifths, and there is always room for one that has little. That is between keys, not between customers: who has 20 keys counts 20 times, so several customers need `--multi`. All demo
tokens together count as one key, for memory and for the disk.

**The share of the disk.** What was changed since the image counts, in pages of 4 KiB as they are stored; the image doesn't. Pages that several forks share count fully for each session, because each would keep
them, and once for the key that wrote them. Sessions made on the server's command line count for no key.

* In the last fifth of a share `fork`, `branch`, uploads and new sessions get 507 with the reason. Commands still run, so that a session can delete files.
* Beyond it nothing more is stored: commands get 507 with `this could not be stored`. The machine goes on in memory, and is stored again as soon as it needs less. After a crash it is as it was last
  acknowledged. The first command of a session is no exception: if what it leaves is too much, the session is kept as it was made.
* Sessions of others, and of other keys, go on. `GET /v1/disk` says who holds what. A server started with a higher limit gives it to existing sessions too.

**The size of a state** (`--store files`). What a machine holds besides the pages of its memory and files (its processes and descriptors, and what its
programs left unread in pipes, sockets and message queues) is stored in one record of at most 256 MiB, with the session's own details. A larger one is not
stored, whatever the share: commands get 507 with `this could not be stored` and the size, as beyond the share. The machine goes on in memory and is stored
again once its state is smaller; after a crash it is as it was last acknowledged. Sessions of others go on. A `fork` whose copies could not be stored for
that reason, with their own names and network policies, gets 507 and makes none.

**Expiry.** A session is deleted, like by `DELETE`, once it has not been used for `expires_after_s` seconds (an integer from 1 to 31,536,000, otherwise 400; null or
missing: never). Everything that resets `idle_secs` is use: a command, file access, `branch`, `checkout`, `undo`, being forked, a connection to a service. While a command
runs or a client is connected, it does not expire. Reading `status`, `checkpoints`, `services` or the session itself is not use. The setting is made at creation, has
no effect on a session that exists, and is not inherited by forks. It survives a restart, and time while the server was down counts.

One second of CPU time is a billion guest instructions, so that the limit means the same on every host. Undoing a command
does not give its time back. `GET .../status` shows `limits`, and `instructions` used so far. Processes running in the
background without clients do not keep a session from expiring. Replies to creating and forking, and the session itself, have
`expires_after_s`, null without one.

## How sessions behave

A timeout or an interrupt ends everything the command started, also processes that left its process group or lost
their parent. What earlier commands left running is not touched. An interrupt sends SIGINT first and SIGKILL after
2 seconds; when the command has ended, its remaining children are killed.

A fork copies files, processes, environment, working directory and services, but not the undo history or
the branches. A command that is running goes on in both sessions. In the fork nobody waits for it: its output is
discarded, its timeout does not apply, and `export` or `cd` in it do not reach later commands. Connections to
services stay with the parent, and the guest in the fork sees them closed. The fork's services get host ports
of their own, which the reply lists and which accept connections by then. The reply is sent once the fork is stored completely, so deleting or losing
the parent does not affect it. `exact` repeats random bytes, including keys and session tokens made by both
sides; use it for reproducing something, not for production.

A session counts as used while a client is connected to one of its services: it keeps its timers and does not expire. The client is gone
once its connection is reset, or closed by both sides. If only the client closes, TCP cannot tell that from a client that has finished sending and still reads, so
a guest program that never closes such connections keeps its machine from sleeping through timers.

While the queue of the guest's `listen` is full, new clients wait, as on Linux: nothing is read from them, and they are served in their order once the guest
accepts. Whoever has waited for two minutes is disconnected. A session has at most 1,000 clients, those who wait included.

With `sleep_through_timers` the guest's timers do not wake the machine while no client is connected; those
that expired fire at the next wake. It is on by default for Postgres images and off for everything else.
Switch it off if something in the guest has to happen on time: `pg_cron`, `archive_timeout`, logical
replication. A machine with several services sleeps through timers only if all of them allow it.

Stream events: `{"type":"stdout"|"stderr","data":"..."}`, then
`{"type":"exit","ok":true,"cwd":"...","result":Result}`. SSE sends each as `event: <type>` + `data: <json>`.

* `summon`: from the moment the parsed request is dispatched to the moment the machine has been cloned
  or woken, handed to a worker, and its first guest instruction is about to execute.
* `exec`: from there until the guest command has exited (or was stopped). `vanish`: putting the machine
  value away; memory of discarded machines is freed after the reply and not included. `wal_sync`: waiting for the log to reach the disk.
* `ok` means the machine ran the command; check `exit_code`. A timeout gives `ok:false`,
  `error`, and a `result` with `exit_code` 124 and the partial output.
* `cwd` and exported variables persist between execs. `undo` steps back one exec, rpc or file write.
* `/rpc` runs `code` in the template's resident Python process with fresh globals. `payload` is passed as
  a string to `handler(payload)`, taken from the last `code` that defined it, or from `/work/handler.py`.

## When the disk fails or is full

Nothing is acknowledged before it is stored, with every durability but `off`. A server that can't write answers **507** and goes on by
itself as soon as it can write again; nobody has to restart it.

* A request that is under way waits up to 5 seconds for the disk. A 507 with `this could not be stored` means that the command may
  have run, and may still be stored later. A 507 with `nothing was done` means what it says. Reads that would show something
  not stored yet are refused too. A deletion that got a 507 may be repeated: it is stored when the answer is 200 or 404.
* **Templates:** a machine is stored after its template. If the server could not store the one it made at its first start, it tries again with each
  new machine and answers 507 until then. A build that could not be stored is `failed` with the reason, and the template from before stays.
* `/healthz` keeps answering 200, with the reason in `storage`; the server's log says when it began and when it was over.
* **A full disk** (`--store files`): new work is refused with 507 while less than 5% (at most 256 MiB) are free, and begins again at one and a
  half times that. Work that stores nothing (`ephemeral`) goes on. Deletions are accepted to the end, for which 4 to 64 MiB are set aside
  (a 32nd of the disk), and they make room. If more than that
  has to be written first, the log says `deleting sessions does not help. Make room`: then only the operator can. With `--store tree`
  the room is taken when the store is made, and a disk that somebody else fills does not matter to it.
* **A slow disk** makes answers slow and nothing else; the server itself stays responsive.
* **A disk that lost what it had confirmed**: if later writes show that something acknowledged is missing, the server does not start,
  names the place and changes nothing. Restore the data directory from a copy. Or save a copy and start once with `--accept-loss`: every
  session then has the beginning of what it did, up to the hole. With `--store files` a loss at the very end is noticed too, by a second
  file (`wal-end`), except for what was acknowledged in the last half second before a crash; after a stop in order nothing is excepted. With
  `--store tree` the last milliseconds before a loss of power are excepted, and nothing after a kill (how, in `docs/STORE.md` of the source).
  If the end of the log can't be read and nothing proves that somebody was told, the server starts and says so in its log.
  Versions before 26 December 2026 could make such a gap themselves: an old file `wal-...` that could not be deleted stayed, and later ones were
  deleted. The message then says "There is a gap", up to where the file before it can be read, and which file comes next. The server never puts
  such a log together by itself, since it can't tell a file that was left over from one that was lost. If the old file could not be deleted (its
  rights, `lsattr`, or messages of the host say so) and nothing else speaks for a fault of the disk:
  1. Copy the whole data directory.
  2. Move the files `wal-...` that come before the one named as the next out of the directory.
  3. Start. What stands in the files behind the gap is read. What stood only in the files between is lost; if this fault made the gap, that is nothing,
     since a file is deleted only when all of it is stored elsewhere.

  Don't start the old version on such a directory before: it deletes what lies behind the gap.
* **A single session that can't be read** (`--store files`: its file or its template is lost, damaged or an older one; `--store tree`: its contents or its template are damaged): the server starts, the others
  work, and every request to that one is answered with 409 and the reason. Its name stays taken, so nobody gets an empty machine instead. Put the file
  or the directory back from a copy, `DELETE` the session, or start once with `--accept-loss`, which goes on with what is left of it (`--store tree`: without that session).
  Until then, with `--store files`, the log keeps what came after the session's file, so that a file put back opens with everything it was told was stored;
  the log can't get shorter than that meanwhile.
* **Copies of the data directory:** stop the server first, or take a snapshot of the file system. A copy of the files one after the other while the
  server runs does not fit together, and is refused as above.
* **A file that can't be read at the start**, because the disk or the host reports an error: the server does not start, names the file and
  changes nothing, since the error may be gone at the next try. If it stays, `--accept-loss` starts without what can't be read; a session
  file is then renamed to `*.bad`. A start also writes the end of the log again, so it needs a disk that can be written.

## Console (`/api/console`)

Only with `snowglob serve --console`. Without it every path here, the sign-in included, and the console's pages answer 404, as paths that
don't exist; `/v1` is the same either way.

The first start makes an admin token (also stored hashed) and shows it on a terminal, or writes it to `initial-keys` in the data directory (mode 0600) when stdout is not one; `snowglob keys admin LABEL` makes another. There is no external sign-in.

A key **may manage** its tenant, or not. One that may signs in here, sees the tenant's keys, and builds and deletes templates; making and revoking keys also needs the admin token. Admin tokens may. So may the API key that the server makes at its first start. Other keys may only if they were made so: `"manage": true` in `POST keys`, or `snowglob keys manager LABEL`; `snowglob keys add LABEL` and `POST keys` without it make keys that may not, which do everything else as before (sessions, commands, files, the list of templates) and get 403 here and for template changes. Keys in a key file from before this existed may, until the operator writes `"manage": false` into their entry.

| method and path | body | reply |
|---|---|---|
| `POST login` | `{token}` | `{ok}` and an `HttpOnly` cookie, `Secure` too if `--public-url` begins with `https://` or `X-Forwarded-Proto` is `https`. An API key that may manage works as well as the admin token, but makes and revokes no keys; one that may not gets 403. A key keeps its 16 newest sign-ins, and all keys of a tenant together 4096; a newer one signs the oldest out. With `--multi`, 421 on a connection that has had another request and isn't this key's tenant's (below) |
| `POST logout` | | `{ok}` |
| `GET me` (no auth) | | `{authenticated:false}` or `{authenticated:true, user:{name, tenant_id, tier:"local", limits:{rate_limit_rps, burst_capacity, max_in_flight, max_active_keys}}}` |
| `GET keys` | | `{keys:[{key_id, prefix, label, active, rate_limit_rps, max_in_flight, requests_total, created_unix}]}`. `key_id` says which key it is; `prefix` is how the key begins (`sg_`, `sg_TENANT_`), with nothing of its random part. Only for a key that may manage |
| `POST keys` | `{label, manage?}` | `{api_key, key_id}`; the key is shown once. It may manage only with `"manage": true`. Admin token only, else 403: a key that was lost must end when it is revoked |
| `DELETE keys/:id` | | `{ok}`. Admin token only, else 403 |
| `GET usage` | | `{usage:{requests_total, errors_total, rate_limited_total, active_keys, avg_summon_us, avg_exec_us, avg_wal_us, avg_summon_ns, undeleted}}`. `undeleted` counts deleted sessions of which a file is still there because the disk refuses to delete it; the server goes on trying, and they don't come back; with the native engine also `places_unwiped`, places for guest processes whose memory the host would not give back yet: above 0 for long, it is short of memory. Only for a key that may manage |
| `GET sessions`, `DELETE sessions/:id` | | as `/v1`. Only for a key that may manage |
| `GET templates`, `POST templates`, `DELETE templates/:name` | | as `/v1` |
| `GET demo-token` (no auth, only with `--demo`) | | `{token, expires_at_unix, api_base:""}`; 404 when off. See below |
| `POST playground` | `{code, session_id?}` | `{session_id, backend_id, output, exit_code, summon_us, exec_us, wal_sync_us, summon_ns}`, `backend_id` a number made of the host's name, not the name; without `session_id` the machine is thrown away afterwards, with one it is a session of the key that asks, made like any other if there is none (same limits, same 409 and 507). Only for a key that may manage |
| `POST burst` | `{count}` | `{count, failed, wall_us, samples_us:[..], samples_ns:[..], done_us:[..], hosts:{"<name>":count}, summon_us:{p50,p95,p99,max}, summon_ns:{p50,p95,p99,max}}`. Only for a key that may manage |
| `GET comparison` (no auth) | | `{measured_at, host, method, rows:[{id, name, cold_p50_us, cold_p95_us, warm_p50_us, idle_bytes, sample_count}]}`; only what `snowglob bench --save` measured on this machine, unmeasured fields are null |
| `GET stats` | | `{boots_per_sec, capacity_per_sec, boots_total, sessions, machines_asleep, machines_running, live_frames_kib, processes_kib, memory_left_kib, workers, burst:{max_count, cooldown_s}}`. Only for a key that may manage |

`burst` clones the default template `count` times; each clone runs a one-line program to completion and its
output is checked. `samples` hold each machine's summon latency, `done_us` the time from the start of the
burst until that machine's result; `summon_us` values may be fractional.
`capacity_per_sec` is the best rate this process has measured so far.

Demo tokens last five minutes. They may create sessions, exec, rpc, branch, checkout, undo and read files,
only in sessions named `demo-*` that the same token made, with the template `default`, 5 s per command and a low request rate.
That holds for demo tokens only: every key of the tenant can list, read, use and delete the sessions of visitors, so a visitor should not enter
anything secret. A key with full rights that asks for a visitor's session by `POST sessions` or `create_if_missing` gets 409, since it is deleted soon.
At most 256 tokens are valid at one time, and one address gets at most half of those that are left (429). Behind a proxy all visitors share one, unless the server is
told whose word counts: `--proxy ADDR,...` names the proxies, and of `X-Forwarded-For` the last entry that is none of them is the visitor.
An IPv6 address stands for its /64. Name only proxies that add the entry themselves. How many connections one visitor may hold open is for the proxy to limit.
Such sessions are never written to disk and disappear with the token.

Static files come from `snowglob/console/` and are embedded at build time. `/` serves `index.html`;
unknown paths without a dot also serve `index.html`.

## Planned

Not in the server yet. The fake server in `sdk/conformance` implements all of it, the SDKs use it, and the conformance suite
tests each part as soon as `/healthz` announces it.

**Announce a feature only when it is complete.** A server without `strict_fields` ignores fields it does not know: one
without `checkpoints` answers `undo {"to":17}` by undoing a single step, one without `key_prefix` makes a key without limits. Clients therefore
look at `features` first.

| feature | method and path | body | reply |
|---|---|---|---|
| `checkpoints` | `POST .../exec`, `.../exec/stream`, `.../rpc` | + `label?` | + `checkpoint`: the id of the state before this step (in streams in the `exit` event) |
| | `PUT .../files?path=p` | | + `checkpoint` |
| | `GET .../checkpoints` | | `{ok, checkpoints:[Checkpoint]}`, oldest first |
| | `POST .../undo` | `{to?}` | as before, + `undo.to`: the id gone back to, null if there was nothing to undo |
| `delete_branch` | `DELETE .../branches/:name` | | `{ok, deleted}`; 404 if there is none |
| `fork_history` | `POST .../fork` | + `history?` | + `history:true` if asked for |
| `list_prefix` | `GET /v1/sessions?prefix=p` | | only sessions whose id starts with `p` |
| `key_prefix` | `POST /api/console/keys` | + `session_prefix?` | + `session_prefix` |

```
Checkpoint {id, op:"exec"|"rpc"|"write", label, at_unix_ms}
```

**Checkpoints.** Every entry of the undo history has an id, a positive integer that grows with each step and is never used twice in a
session, not after `undo` or `checkout` and not after a restart of the server. `label` is the text given by the caller, otherwise the command, the code or
payload, or the path; at most 80 characters, cut without an ellipsis. `label` must be a string (400).
A step that was refused (status >= 400) leaves no checkpoint; a command that failed or ran out of time does.
`undo {"to":id}` returns to the state before that step in one atomic operation and drops it and all later entries. 404 if there is no such entry, and
nothing changes; 400 unless it is a positive integer. `checkout` leaves the history alone, as today.

**Deleting a named state** gives its place among the 64 free. The name is percent-encoded in the path, `/` included.

**Forking with history** copies the undo history with its ids, labels and times, and the named states; new ids continue after the last one of the parent. With
`branch`, the present state comes from there and the history is copied all the same. `history` must be a boolean (400).

**Keys limited to a prefix** see only sessions whose id starts with it. For the others every operation gives 404, the same as if they did not exist, and lists leave them out.
Creating or forking to an id without the prefix gives 403 whether that id exists or not; without an id, the server chooses one with the prefix. `rpc` with `ephemeral:true` works
with any id, since it touches no session. The key may read templates but not build or delete them (403), and has no access to the console, nor can it log in there
(403 and 401). `session_prefix` is 1 to 40 characters that can start a session id (400), and is shown in `GET /api/console/keys` (null for keys without limits).

## Unix socket

`snowglob serve --socket PATH` accepts one JSON object per line. The server first sends
`{"ready":true,"session_id":"...","fs_disk":null}`. Requests carry `op`
(`exec`, `interrupt`, `branch`, `checkout`, `undo`, `services`, `stop_service`, `status`), an integer `id`,
and the fields of the matching HTTP body. Replies echo `id` and may arrive out of order.
Closing the socket deletes its session.
It needs no key, so only the user the server runs as can open it. It takes the place of a socket that is left there, not of another file. It is made before the server confines itself, which therefore may make or remove nothing else in that directory (often `/tmp` or `/run`): a server behind its walls leaves the socket when it stops, and the next start takes its place.
There is room for 128 clients (fewer with few descriptors). Of one client 64 requests are worked on at a time, and 8 interrupts more;
beyond that the answer is `too many requests at once`. A request longer than 8 MiB ends the connection.

## Connections
Up to 4096 new connections wait for the server to take them (fewer if `net.core.somaxconn` is lower). Requests without a valid key
(none in the head, no `Authorization: Bearer` and no session cookie, or one that isn't valid), signing in to the console included,
get at most half of the threads, and 503 beyond that, also behind another request on the same connection: the other half is for
those with a key.

A connection takes a thread only while a request runs. It must send a whole request, or its head if the body is over
16 KiB, within 10 s, and may stay idle for 120 s. When there is no room for more, those without a valid key end first,
from the address that has the most. When half of the threads are busy, requests without a valid key get 503; signing in
to the console does not. Closed idle connections are normal: open a new one.

**A client must read what it asked for**, at 16 KiB/s or more while the server waits for it. One that falls more than 60 s behind that
is disconnected. Only time in which the server has something to send and the client doesn't take it counts, and it is made up for by
reading faster again, so a stream or a download may last as long as it likes if the client keeps up. `n` bytes can keep the server
waiting for about `60 + n / 16384` seconds at most. This holds for replies, streams, published ports (from when output begins to wait until none
does) and answers on the Unix socket. Answers on one connection that follow each other at once count together. A client that takes nothing at all is disconnected sooner from the HTTP API, after 20 s; after
60 s from a published port. An answer that was cut lacks its end (the rest of `Content-Length`, the last chunk, the `exit` event), the
command of a stream is stopped as if the client had left, and on the Unix socket the session ends with the connection. The limits are fixed.

## Several tenants

`snowglob serve --multi` runs one process per tenant, each with its own directory, log and limits, below
`DATA/tenants/<name>`, and its keys apart from them, in `DATA/keys/<name>`: the front, which finds the tenant of a key, may read
those and nothing of the tenants' data. A key file that an older version kept in the tenant's directory is moved there when the
server starts. `snowglob keys --tenant NAME add LABEL` makes a key; a running server notices it.
Run by root, it goes on as the owner of `DATA`, so the files stay the server's.
A connection belongs to the tenant of its first request. A key of another tenant on the same connection
gets 421; repeat the request on a new connection. That holds for signing in to the console too: a connection on which its page was
loaded without a cookie that counts belongs to no tenant with a key. A cookie that was signed out or whose key was revoked is
answered as if there were none, and its tenant's process doesn't see it. The same holds for an expired cookie once that process has
swept its sign-ins, which it does every 10 seconds; until then the cookie may still be handed to it. Signing out closes the connection.
