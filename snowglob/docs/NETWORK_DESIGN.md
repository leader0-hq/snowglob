# Outbound networking: the design

How the parts behind `--network` are built and why, for whoever changes them. How to use it, the format of the rules, the limits and the audit log
are in [NETWORK.md](NETWORK.md). Status: works in the server, off unless the operator gives rules. Not reviewed by anybody but its author yet.

Goal: `pip install`, `git clone` and HTTPS APIs work inside a machine, to hosts the operator allows, and nothing else does.
This note continues the design from the runtime study; "Changes from the first design" at the end lists what moved and why.

## Decisions

1. **Off by default.** A session without a `network` policy behaves exactly as today.
2. **Sockets, not packets.** The guest kernel ends TCP itself and reports "guest wants to connect". The host opens an
   ordinary socket. No TAP device, no root, and no packet made by a guest ever reaches a host interface.
3. **A separate broker process**, one per tenant, owns policy, name resolution, limits, host sockets, the audit log and
   the secrets. The worker, which runs guests, gets no outbound socket and never sees a secret.
4. **Names are the unit of policy.** The guest's resolver gives out made-up addresses, each standing for one name. The
   broker is told the name, never a real address, and resolves, checks and connects in one step.
5. **What enters the machine is stored with it**, before anybody outside sees an answer to it. (First designed for exact replay, which is gone since
   December 2026 with the engines that could do it; what follows about replay and hashes is history.)
6. **Connections do not rewind and do not fork.** One line of history keeps them; everywhere else they are reset.

## Threat model

The guest is hostile. It must not reach the host, private networks, cloud metadata or other tenants, learn internal names
or addresses, relay spam or scans, exhaust the host, act without trace, or read an operator's secret. The remote server
may be hostile too, and may work together with the guest. So may whoever controls the DNS of an allowed name.

The worker may be compromised (SECURITY_REVIEW.md, section 1: the guest kernel is host code). The broker then still
enforces the **tenant's maximum**, which it reads from the operator's file itself. It cannot enforce the narrower policy of
one *session*, because only the worker says which session is asking. Operators who need a hard line between two
policies put them in two tenants.

What is not solved is in [NETWORK.md](NETWORK.md#what-an-allowlist-cant-do).

## Parts

```
guest ── connect/send ──▶ kernel ── Event ──▶ worker ══ unix socket ══▶ broker ──▶ Internet
              ▲                                 │ names (DNS stub)        policy, resolver, address check,
              └──────────── Input ◀── log ──────┘ ◀═══════════════════     limits, audit, secrets
```

* **Kernel**: three events, `Dial { conn, addr }`, `Datagram { id, to, data }` (DNS only) and `ConnGone { conn }` (closed for reading too, which
  `ConnClosed` does not say), and four inputs, `dialed(conn, errno)`, `reply(id, data)`, `conn_sent(conn, n)` (the server's side took `n` bytes) and `conn_reset(conn)`. Data uses the events and
  inputs that connections from outside use already. A dialled socket holds at most 64 KiB that the network has not taken, so a slow server blocks the process that writes to it and nothing else.
* **Worker**: answers DNS from a table (below), forwards everything else to the broker, writes inputs to the log.
* **Broker**: relays bytes. It does not hand sockets to the worker, or limits and audit would depend on the process we do not
  trust. That costs one copy and one wake-up per chunk, small against a WAN round trip.

The broker is a program, `snowglob-broker [--user UID[:GID]] OPERATOR.json STATE-DIR`, with the link on its standard input. It refuses to run as root. Started by root it reads the operator's file and
the secrets, becomes the given user, and then confines itself: a list of system calls (no `execve`, no new processes, no Unix sockets, no memory both writable and executable; anything else kills it), Landlock
with the state directory as the only place it may write, no core dumps, no tracing by others. The state directory holds the audit log, the counters and the certificate authority. As a second layer, give that uid
nftables rules that drop the blocked ranges. The broker's first message, `Hello`, carries the certificate and the operator's file without the keys, so that the worker need not open either.

## From name to connection

For each `open`, the broker, in this order:

1. checks the name and port against the policy;
2. checks the limits;
3. resolves the name itself, as an absolute name, so that no search domain of the host applies;
4. drops every address that is blocked; if none is left, refuses;
5. writes the audit line and waits until it is on disk; if that fails, refuses;
6. connects to **one of the addresses just checked**, not to the name, and compares the socket's peer address;
7. for a TLS rule, holds back the guest's first bytes until they form a complete ClientHello (at most 16 KiB, 10 s) whose server name is
   the name asked for. Otherwise it resets the connection, and the server never receives a byte.

Between check and use there is no second lookup, so DNS that changes its answer (rebinding) gains nothing: each connection checks the address it uses.

The ranges are in [NETWORK.md](NETWORK.md#blocked-addresses).

## Rewind, fork and replay

Who keeps the connections and what a guest sees of a reset is in [NETWORK.md](NETWORK.md#copies-undo-and-restarts).

Rules for the implementation:

* **Never identify a connection to the broker by `ConnId`.** The counter is machine state, so after a rewind the guest's next connection gets a number that was
  used before, and late bytes for the old one would reach the new one. The broker's tokens are never reused, and the server maps one to the other.
* The old line's sockets are closed with RST, not FIN. A server must not take half an upload for a whole one.
* **Seeds.** A clone gets its fresh seed before it runs. Programs that seeded themselves earlier (OpenSSL, Python's `random`) still repeat their random numbers in each
  fork, so two forks can offer the same TLS key share. The server's share differs, so keys do, but forward secrecy is weaker. `exact` forks repeat all of it
  and get no network unless the caller asks for it.
* **Output commit.** Before bytes leave the host, all inputs before them must be durable. Otherwise a crash brings back a machine that has forgotten a `POST` the server has seen.
  Today only output after a guest `fsync` waits for the log. For outbound connections *all* output must: one group commit per flight, against a round trip of 10 ms or more.
* **Log what was delivered, as delivered.** Chunk sizes and order change what `read` and `epoll` return. Everything else the guest can see of a connection (ports, `TCP_INFO`, buffer
  sizes) is constant or machine state.
* **On replay** no broker is attached: `Dial`, `Datagram` and data events are dropped, and inputs come from the log. Outbound bytes are not logged, because the guest
  makes them again; the log holds their length and hash per connection, and a mismatch stops the replay.
* **The log grows by every byte received.** Checkpoint after large downloads, cut the log there, and count it against the session's quota.
* **Logs are secrets.** Seed plus ciphertext gives the TLS keys of the *guest's* connections to anyone who can replay it. (Operator secrets are not in there.)
* **Sleep.** `deep` in `base-server/src/session.rs` lets a machine sleep past its timers when no client is connected. Outbound connections, pending ones too, must count as connected,
  or a 30 s timeout may never fire. The kernel itself never skips time.

Networked machines can time themselves against outside clocks, so machines of different tenants never share a process (RESEARCH.md, section 8).

## In the server

* **Processes.** Before the server confines itself it starts a *launcher*, which starts the broker, and another one if that dies. The launcher gives up new rights and can write
  only in the state directory (with `--multi` it is under the starter's rules besides); it needs the right to become the broker's user and to read the keys, and of root's capabilities it keeps
  those for that alone; a filter leaves it the system calls that starting a broker takes. It reads one byte at a time from the server, which
  only means "start another", and takes no path, name or argument from it. It starts five at once and then one every 10 s, since each has fresh limits per second. Log, counters and CA are in `DATA.network`, or `ROOT/network/TENANT`, outside
  what the server of a tenant may write. A broker holds a lock on that directory, so that a new one does not count beside an old one.
* **Order.** The server marks a machine as stored whenever it dials, sends or closes, and hands these to the broker after that state is durable. Whatever moment the server dies at, no machine has forgotten a request that
  somebody outside has seen (`a_crash_forgets_no_request`). With `--durability off` nothing is promised and nothing waits. With `--durability acked`
  nothing waits either: after a crash a machine may have forgotten a request that somebody outside has seen.
  Each connection has a line of its own, so one machine's wait for the disk holds up nobody else, and a reset waits for nothing. If a state turns out not to fit on the disk, what hangs on it isn't said and the connection is reset,
  also if the machine has closed it since (`packaging/outside.py`).
* **Stored with the session**: what it asked for, as text. The operator's file is read again at every start, of the server or of a broker alone, so a rule taken away there holds for old sessions too; they then have no network.
* **A closed connection** still sends what was written before. If a secret was added, its answer is read and thrown away.
* Deep sleep is off while a machine has such connections, since a timeout for an answer has to fire. Their traffic does not count as use of the session.

### What it costs

Same program in a machine and natively against a server on the same host, medians of 7 alternating rounds, 4 CPUs of a shared virtual machine (`arch/engine/out-cost.py`, which checks the answers). Preliminary: one run each.

| | round trip p50 | p99 | connect p50 | up | down |
|---|---|---|---|---|---|
| natively | 54 µs | 241 µs | 30 µs | 593 MB/s | 1,367 MB/s |
| native engine, `delta` (`fsync` of this disk about 3 ms) | 3,464 µs | 6,119 µs | 11,049 µs | 73 MB/s | 145 MB/s |
| JIT engine (gone since), `off` | 241 µs | 685 µs | 1,905 µs | 313 MB/s | 412 MB/s |

The native engine with `off` had round trips of 175 to 280 µs. There about every other upload of 64 MB hung after 256 KiB: the kernel lost a program whose time slice ended just while too much output waited
(`next` in `crates/flurry/src/smp.rs`; fixed). On the joined kernel 10 of 40 uploads hung without the fix and 0 of 40 with it. With `delta` it was not seen in 40. The table is from before the kernels were joined.

### Tried

`crates/base-server/tests/real.rs`: rules, refused addresses, forks, undo, crash, deletion, a broker that is killed, tenants with rules of their own. Real package managers against the real registries
(`crates/base-server/tests/packages.py`, native engine, amd64 images; from this machine through an HTTPS proxy):

| | installed and run | time |
|---|---|---|
| pip | requests, numpy | 8.9 s |
| npm | express | 10.5 s |
| git | shallow clone from github.com | 1.1 s |
| apt | jq from deb.debian.org over HTTPS | 5.7 s |
| cargo | itoa from crates.io, compiled | 1.5 s |

## Tried with the engines that are gone

Tried before December 2026, with an engine that is gone and unmodified riscv64 images on the patched kernel, joined to the confined broker by the example in `crates/net/guest-demo.patch` (a release build; a debug build checks all translated code again and again, and is
too slow for npm and apt):

| image | done in the guest | result |
|---|---|---|
| `python:3.12-alpine` | `pip install six` from PyPI; a request with a secret to a local TLS server, through the CA and through `http://` | works |
| `alpine/git` | over HTTPS from a local server: clone of 21 MB, `git fsck`, push of 3 MB | works, 9 s in all |
| `python:3.12-alpine` | `apk add npm`, `npm install express@4` (68 packages, 16 connections) | works, 54 s in all; `apk` then ended with "failed to write database" (the `linkat` it needed works now; `apk` was not run again) |
| `debian:trixie-slim` | `apt-get update`, `apt-get install python3-pip`, `pip install requests`, a request with it | works, 82 s in all |

Unlisted names, ports, literal, private and metadata addresses were refused, as were a path outside `paths` and a reply that repeated the key. A `git clone` from a public host was not tried; the server above is ours.

```sh
git apply snowglob/crates/net/{kernel,conn-sent,guest-demo}.patch   # in this order, at the top of the repository
cd snowglob
cargo build --release -p snowglob-net -p snowglob-crystal --bins --example net
# as root: the broker gets a user of its own. -j translates code instead of interpreting it
target/release/examples/net -j target/release/snowglob-broker OPERATOR.json SESSION.json STATE-DIR LAYER-DIR pip install six
cargo run -p snowglob-net --example proxy -- OPERATOR.json SESSION.json STATE-DIR   # the policy alone, with clients on the host
```

## Package mirror (later)

A read-only HTTP service at a fixed guest name, for example `PIP_INDEX_URL=http://mirror.snowglob.internal/pypi/simple`. The broker fetches over HTTPS, checks the index's hashes, caches by content and serves plain HTTP
inside the host. The log then says "chunk = blob H, range R", so a 100 MB install costs a few KB of log, repeated installs cost no traffic, and policy can work on package names.

## What clients need from the kernel

From the traces of the `net = true` tests in `runtimes/smoke.toml`: non-blocking `connect` with `EINPROGRESS`, `EPOLLOUT` and `SO_ERROR`; `getsockname` and `getpeername`; `TCP_NODELAY` and keep-alive options; `sendmmsg` and `recvmsg` on the
DNS socket; `IP_RECVERR`; UDP `connect` that may be repeated and undone with `AF_UNSPEC`.

Sizes seen there, through a proxy: a small npm install read 0.35 MB over 3 connections, a shallow git clone 1.4 MB over one.

## Steps

1. `crates/net`: policy, addresses, DNS stub, ClientHello check, limits, audit, secrets, broker. A test for every refusal above.
2. Kernel: `kernel.patch`, for the kernel's owner to take, change or reject, and on top of it `conn-sent.patch`, the send window per connection. Tested with a scripted host.
   Steps 1 and 2 are done as far as this repository can go without the kernel's owner.
3. Server: `network` in the API, a broker per tenant, output gate, resets on fork, undo and recovery, replay with hashes, CA and `resolv.conf` in the guest.
4. `smoke.py --net` on snowglob, and once more with an empty policy: every test must fail quickly, and a packet capture must show nothing.
5. `kill -9` during uploads: after recovery, no server may have seen bytes that the machine does not remember.

## Hooks in the server (the plan for step 3)

Written before step 3, which is done since: "In the server" above has what was built. All code goes into a new file, `crates/base-server/src/outbound.rs`; existing files get only this:

1. `Cargo.toml`: the dependency on `snowglob-net`.
2. `main.rs`: the subcommand `net-broker`, which calls `snowglob_net::process::main`; the options `--network PATH` (the operator's file, or a directory with `TENANT.json`), `--network-state DIR`,
   `--network-user UID[:GID]`. The front passes such options to its workers already.
3. `serve.rs`: one call before `confine`, because the worker cannot `exec` afterwards. It starts a small launcher that can start a dead broker again. Without a file for the tenant it starts nothing.
4. `hub.rs`: one field on `Hub`, empty without a policy file; the log's waker also wakes the outbound queue; `create` and `fork` take the session's policies and log them; the number in `STATE` goes up.
5. `session.rs`: `outbound` as a child module; a record type for the policies; one field on `State` (dialled connections and the table of names, copied, encoded and decoded with it) and one on `Core`; one variant of
   `Msg`; one call each in `take_events`, `drive` (next to `pump`), `restore`, `go_live`, replay, `Msg::Fork` and `Msg::Delete`.
6. `vm.rs`: five variants of `Input` with their encoding: `Network`, `Dialed`, `Reply`, `Sent`, `Reset`.
7. `api.rs`: `"network"` as a known field in the bodies of create and fork only. Not for a one-off `exec`, which answers 400.

What must hold:

* A session without `"network"`: no message to a broker, outbound off in the kernel, no `resolv.conf`, `connect` gives `ENETUNREACH`. A tenant without a policy file: no broker process either.
* A fork inherits and can only narrow. An `exact` fork gets no network unless asked.
* Undo, checkout, fork, a crash and recovery reset connections. Outbound connections, pending ones too, keep `deep` from skipping timers.
* Every byte to the broker waits until the log is durable.
* The operator's file and the broker's state lie outside the data directory, because the worker may write there.

## Changes from the first design

* The DNS table belongs to the machine, not to the broker, where it would have been wrong after a fork, a rewind or a restart. Answering needs no lookup, so guests cannot use DNS as a channel at all.
* A compromised worker gets the tenant's maximum, not the session's policy. The first design left this open.
* Tokens instead of `ConnId` between server and broker, RST instead of FIN for cut connections, and the exact guest view after a rewind.
* Metadata addresses cannot be permitted by configuration. The NAT address of a cloud host has to be named by the operator.
* The hash chain of the audit log promises less.
* The kernel does not skip idle time; the server's deep sleep is what needs care.
* Secrets, which were left for later, are designed here.
