# Outbound networking

A machine reaches nothing outside until two sides agree: the operator writes down what is allowed, and the client asks for what it needs of that. A machine gets
what both allow. `pip install`, `git clone` and HTTPS APIs then work, to those hosts and to nothing else.

**Experimental.** Nobody but its author has reviewed it yet. Read [what an allowlist can't do](#what-an-allowlist-cant-do) and the [known limits](#known-limits) before you rely on it.
Why it is built this way: `docs/NETWORK_DESIGN.md` in the repository.

## Turn it on

The operator's `rules.json`:

```json
{"allow": [{"preset": "pypi"}, {"host": "api.example.com"}]}
```

```sh
snowglob serve --network rules.json
snowglob serve --network rules.json --network-user 54321       # only if the server is started as root: a user for the process that connects
snowglob serve --multi --network DIRECTORY                     # DIRECTORY/TENANT.json for each tenant that may have a network
```

The client, over HTTP or from Python:

```sh
curl http://127.0.0.1:8787/v1/sessions -H "Authorization: Bearer $SNOWGLOB_API_KEY" \
    -d '{"session_id":"a","network":{"allow":[{"preset":"pypi"}]}}'
```

```python
with snowglob.machine(network={"allow": [{"preset": "pypi"}]}) as m:
    m.exec("pip install -q requests", timeout=120, check=True)
```

Rules are read when the server starts. Restart it after a change; the change counts for machines that exist, too.

## What an allowlist can't do

* **An allowed host is a way out for data.** Whoever may reach `github.com` can push to a repository of their own there.
  An allowlist limits where data goes, not what it is.
* **A shared CDN is wider than its name.** Inside TLS a guest can ask an allowed CDN address for another customer's site
  (`Host` header, or an encrypted ClientHello). We check the visible server name only. Whether it works is up to the CDN.
* **A package index is a way in for code.** `pypi` lets the guest run anything anyone uploaded there.

If two policies must never mix, put them in two tenants. A server process that a guest had broken into would still be held to its tenant's maximum, but not to
the narrower policy of one session.

## Policy

Two words that come back below: the **broker** is the process that makes the connections, one for each tenant; the **worker** is the server process that runs the machines and has no socket to the outside.

The operator's file, readable by the broker and not writable by the worker, sets the tenant's maximum. The comments here are for you: the file is plain JSON, and one with comments is refused.
The broker takes it only as a plain file (not a link, a FIFO or a directory) of root or of the user that starts the server, which neither its group nor anybody else may change (`chmod go-w`); anything else stops the start with the reason. A file mounted into a container keeps the owner it has outside: give it to root (`chmod go-w rules.json && sudo chown root: rules.json`: the mode first, while it is still yours) unless the container maps your user to root, as rootless Docker and Podman do. It opens the file once, looks at it, and reads what it looked at. The directories above it are not looked at: keep them where only you may write.

```jsonc
{
  "allow": [
    { "host": "pypi.org" },                          // port 443, TLS
    { "host": "*.example-cdn.com", "ports": [443] },    // exactly one extra label
    { "host": "github.com", "ports": [22], "plain": true }, // not TLS: nothing is checked after connecting
    { "cidr": "203.0.113.7/32", "ports": [5432] },   // literal addresses; always plain
    { "preset": "npm" }
  ],
  "deny": ["198.51.100.7/32"],                       // refused whatever a name resolves to: put the host's NAT address here
  "permit_private": ["10.1.2.0/24"],                 // the only way to reach a private range; never this host
  "permit_host": ["10.1.2.3:5000"],                  // the only way to reach this host: address and port of one service
  "limits": { "bytes_in": 1073741824 },              // most a session can have
  "total": { "conns": 512 },                         // the tenant's sessions together
  "hosts": { "git.internal.example": ["10.1.2.9"] }, // instead of DNS; the addresses are checked like any other
  "audit": { "file_bytes": 67108864, "files": 20 },  // rotation; without "files" nothing is ever removed. "again_ms": see below
  "secrets": [ /* see below */ ]
}
```

A session asks for a policy of the same form when it is created (`"network"` in `POST /v1/sessions` or in the template), without `deny`,
`permit_private`, `permit_host` or secret values. What applies is the **intersection** of the two, for hosts, ports and limits. Forks and branches inherit it
and can only narrow it. The guest can neither see nor change it. A policy is at most 64 KiB of JSON; a session whose policies, its ancestors'
included, would not fit in one message to the broker (1 MiB) is refused with 400.

* Names are compared as lower-case ASCII (A-labels) without the trailing dot. Unicode, empty labels, and names that look like addresses
  (`127.1`, `0x7f000001`) are refused when the policy is loaded and again when a guest asks. No regular expressions.
* A wildcard needs a suffix of at least two labels, so `*.com` is refused; `*.co.uk` cannot be told apart and is the operator's care.
* Ports 25, 465 and 587 are refused in any rule. A rule without `plain` requires TLS with the right server name.
* Unknown fields are errors. A policy that does not load means no network, not a default.
* Presets: `pypi` = pypi.org, files.pythonhosted.org; `npm` = registry.npmjs.org; `github` = github.com, codeload.github.com,
  objects.githubusercontent.com, release-assets.githubusercontent.com; `rise` = pypi.riseproject.dev plus `github`, because that riscv64 wheel
  index points to GitHub release files. Upload hosts such as upload.pypi.org are separate names and stay out.
* **Redirects need no rule of their own.** The client makes a new connection, and that is checked like any other.

What a session asked for is stored with it, as text.

## Names

`/etc/resolv.conf` in the guest says `nameserver 10.0.2.3`. If the image has a link there, as Ubuntu's do, the file takes its place; an image with a directory
there is refused. The worker answers, from the policy alone:

| query | answer |
|---|---|
| A, name allowed | one address in 198.18.0.0/15 that stands for this name, TTL 60 |
| AAAA, HTTPS, SVCB or other type, name allowed | no data |
| name not allowed, or not a valid name | NXDOMAIN |
| anything malformed, or not one question of class IN | no answer, or FORMERR if it has a header |

* **No DNS query ever leaves because of a guest's lookup**, allowed or not, so lookups cannot carry data out. The broker resolves only when
  the guest connects. The price: an allowed name that does not exist fails at `connect` with `EHOSTUNREACH`, not at the lookup.
  With a wildcard rule, the zone's owner still sees the label of each *connection*.
* The table from address to name is a plain value that belongs to the machine: cloned, rewound and logged with it. A guest that cached an address
  before a fork or a rewind can go on using it. It holds at most 4,096 names; after that, new names get SERVFAIL.
* `NXDOMAIN` and not `REFUSED`: a refusal makes resolvers try again and report a temporary failure.
* An address in 198.18.0.0/15 that stands for nothing is refused. Any other address is a literal and needs a `cidr` rule.
* glibc connects a UDP socket to each address it got, to sort them. That must succeed and cause no traffic. All other UDP, ICMP, raw sockets and IPv6
  give `ENETUNREACH`, so QUIC clients fall back to TCP.

## Blocked addresses

Never reachable, whatever is permitted: 0.0.0.0/8; link-local 169.254.0.0/16 and fe80::/10; multicast and 240.0.0.0/4; and the metadata services outside
those ranges: 100.100.100.200 (Alibaba), 168.63.129.16 (Azure, looks public), 192.0.0.192 (Oracle), fd00:ec2::254 (AWS).

Blocked unless the operator permits the range:

* IPv4: 10/8, 100.64/10, 127/8, 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15, 198.51.100/24, 203.0.113/24.
* IPv6: everything outside 2000::/3, and 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20.
* The operator's `deny` list, which wins over everything. A cloud host behind NAT does not know its public address; the operator must name it here.

**The host's own addresses**, public ones and all of 127/8 included, are blocked even inside a range of `permit_private`: who opens a network for the guests
doesn't mean the services on this host, snowglob's own API among them. `permit_host` opens one service by its address and port. An address without a port, one that
nothing opens (`169.254.169.254` and its like) and the port where snowglob itself listens are errors at the start; the start prints each service that is open.
What is ours is asked anew for each connection: the addresses of the interfaces, and of the one that is dialled whether the kernel takes it for ours, as it does
with one that only a route makes ours. In a container that is the container's own address: the machine around it counts as any private host, blocked
unless a range opens it. A range of `permit_private` inside 127/8 is an error at the start.

IPv4 inside IPv6 (::ffff:0:0/96 and 64:ff9b::/96) is judged as the IPv4 address; other embedded forms are blocked. The NAT64 prefix for local use, 64:ff9b:1::/48, is one that nothing opens, `::/0` included: where its IPv4 address is depends on the
length of prefix the translator was given.

## What the guest sees

| case | result |
|---|---|
| no policy | `ENETUNREACH` |
| name not allowed | "Name or service not known", at once |
| port or literal address not allowed, or the name resolves only to blocked addresses | `EACCES` |
| allowed name does not exist | `EHOSTUNREACH` |
| server refuses, does not answer | `ECONNREFUSED`, `ETIMEDOUT` |
| wrong or missing TLS server name | `ECONNRESET` |
| limit: new connection, open connection | `EADDRNOTAVAIL`, as if the machine had no port left, `ECONNRESET` |

"Permission denied" tells an agent not to retry, and differs from a dead server. It does not say *which* address a name had. The reply to
`exec` should list what was refused, so that people can fix a policy.

## Copies, undo and restarts

A server cannot be rewound, and a TLS connection continued by two machines would reuse keys and record numbers. So each open connection
belongs to exactly one line of history:

| operation | who keeps the connections | who gets resets |
|---|---|---|
| `fork`, also with `exact` | the original | the new session |
| `branch` | the current line | the saved copy, when it is checked out |
| `undo`, `checkout` | nobody | the restored machine; the old line's connections are cut |
| crash recovery, move to another host | nobody | the recovered machine |
| sleep and wake | the machine | nobody; the broker holds the connection and buffers up to its window |

The reset is the first input of the restored or new machine, before any guest instruction. For the guest it looks like a peer that sent RST:

| the guest was | it now sees |
|---|---|
| connected, with received bytes not yet read | it can read those bytes, then as below |
| blocked in `read`, or reads later | `ECONNRESET` once, then end of file |
| blocked in `write`, or writes later | `ECONNRESET` once, then `EPIPE` and `SIGPIPE` |
| in `poll` or `epoll` | `IN`, `OUT`, `ERR`, `HUP`, `RDHUP`; `SO_ERROR` is `ECONNRESET` |
| in `connect`, not finished | `ECONNRESET` |
| waiting for a DNS answer | nothing, as when a datagram is lost: the resolver asks again |
| holding a cached address | it still works |

Then the guest may connect again at once, under the same policy. Programs see what they see when a NAT box restarts: `pip` and `npm` retry, `git clone` fails and
must be run again. A connection nobody used in between, such as a pooled keep-alive, usually goes unnoticed because clients replace it.

What does *not* come back:

* **Undo does not undo the world.** What a server received stays received, and a command that runs again after `undo` sends its `POST` twice. The replies to
  `undo` and `checkout` should state how many bytes left since the restored point.
* **Limits are not refunded.** They count in the broker, outside the machine. A fork starts with counters of its own, so only the tenant's totals
  bound someone who forks in a loop.
* **The audit log is not rewound.** It gets a line for the rewind itself.

A fork inherits the policy and may only narrow it. An `exact` fork gets none unless it asks, as it would repeat its parent's random numbers, and with them the keys of its connections. Connections stay with the parent; the copy, a
  machine after undo or checkout, and one after a restart see `ECONNRESET`, and the server outside sees a reset where the machine went back.

## Limits

Enforced in the broker, but for the questions to the DNS server: the worker answers those itself. A session can only lower them.

The broker also limits what the worker, which runs guests, can make it keep: 100,000 sessions, and 64 MiB of labels and policies of all
sessions together. What is beyond has no network, and the server's log says why (`the broker refuses a session`). While 4 MiB of answers
wait for the worker, the broker reads nothing from it. It makes 256 connections at once, and one session has at most 64 of those
whatever its limits, so that the tenant's other sessions keep room.

| limit | field | default per session |
|---|---|---|
| open connections, pending ones included | `conns` | 64 |
| new connections per second, burst | `rate`, `burst` | 10, 50 |
| questions to the DNS server per second; five times that at once | `names` | 50 |
| bytes from / to the network in 24 h | `bytes_in`, `bytes_out` | 2 GiB / 256 MiB |
| connect timeout, all addresses together | `connect_ms` | 10 s |
| idle connection | `idle_ms` | 5 min |
| data the guest has not taken, per connection | | 1 MiB, then the broker stops reading |
| different destinations (name, address, port) and different requests with a secret in a minute, refused ones included | `different` | 300; what is more is refused |

The tenant has totals of the same kind, by default four times a session's. A connection that reaches a byte limit is reset, because a clean end would make a cut file
look whole.

Nothing is looked up for a question, but every answer is written to the worker's log, so without a limit a machine could fill the disk with them. A question too many gets no
answer, and the server's output says so once a minute. Neither going back nor a fork refunds any to the tenant.

The byte counters survive the broker, also `kill -9`: it books a portion ahead on disk (1/64 of the limit, between 256 KiB and 16 MiB) before it uses it, so a crash can cost a session the rest of a portion and never
refunds one. A clean end writes the exact numbers. Counters belong to the session's label and go when the session is deleted, not when it sleeps.

## Audit log

One JSON object per line, written by the broker, separate from the replay log:

`seq, time_ms, session, kind, name, ip, port, rule, policy, method, path, status, bytes_in, bytes_out, ms, error, more, first_ms, last_ms, prev`; each kind has those that apply.

* `kind`: `open`, `deny`, `close`, `limit`, `request` (secrets only), `rewind`, `removed` (old files, by rotation), `stop` (a clean end), `start` (the end before was not clean).
* **What is the same within a minute is one entry**, and nothing is left out: the first gets its line at once. What a session does after it with the same kind, name, address, port and result is counted, and gets
  one line when the minute is over: `more` is how many, `first_ms` and `last_ms` when, and `bytes_in`, `bytes_out` and `ms` are their sums. So the number of connections is the number of `open` lines without `more`
  plus the sum of `more`. `"audit": {"again_ms": 0}` gives a line for each, as much as a guest likes.
* **What limits the log is what causes it**: `different`, above. A connection beyond is refused with `EADDRNOTAVAIL`, and those are one entry (`too many different destinations in a minute`) with a count. 400
  connections to one place cost 1.3 KB (218 KB with a line for each). The most a session can cause, 300 places a minute with the longest names, is by calculation below 0.7 MB in a minute, for all sessions of a
  tenant four times that. That is still 1 GB in a day: set `files`.
* If the broker is killed, the counts of its last minute are missing (the first lines are there). The next one says so with `start`. If the broker is 16,384 messages behind, the server leaves out
  names that were asked for and refused, and rewinds; connections fail then.
* `open` is on disk *before* the socket connects, once for each address tried. No log, no network: a full disk stops it, and so does one with less than a tenth
  free (at most 512 MiB), also for places the guest has been to a moment ago. snowglob's commands stop at half of that, so the log can't take their room.
* `policy` is a hash of the policy that decided. `prev` is the SHA-256 of the previous line. That shows accidents and careless edits. It does not stop somebody who can rewrite the whole file or cut its
  end; ship the lines to another machine for that.
* A full file is put away as `audit.NNNNNNNNNNNN.jsonl`, named after its first line, and the chain goes on in the next. `snowglob-broker verify STATE-DIR/audit.jsonl` checks all of them.
* No payload. Names can be sensitive by themselves: access is for the tenant's admin only. The guest chooses the names it asks for, so they are escaped and cut to 253 bytes.

## Secrets that never enter the machine

The operator stores a key for a host. The broker adds it to allowed requests to that host. Guest code can use the key and cannot read it: it is not in the machine's memory, files,
environment, snapshots, forks or logs, and not in the worker.

```jsonc
"secrets": [{
  "name": "openai",
  "host": "api.openai.com",             // exact name, no wildcard
  "file": "/etc/snowglob/secrets/openai",      // never inline
  "header": "authorization",
  "format": "Bearer {}",                 // or "basic": "x-access-token" for git over HTTPS
  "port": 443,                          // the default
  "methods": ["POST"],                   // default: any but CONNECT and TRACE
  "paths": ["/v1/chat/completions"]         // exact path, or a prefix if it ends in "/"; default: any
}]
```

The broker takes a key file only as a plain file (not a link, a FIFO or a directory) that others, neither its owner nor its group, may not read, write or run (`chmod 600`, or `640` for a group of readers); its owner is not asked about. Anything else stops the start with the reason. It opens the file once, looks at it, and reads what it looked at. The directories above it are not looked at: keep them where only you may write.

A session opts in by name: `"secrets": ["openai"]`. That also allows the host, on port 443 and, for the variant below, port 80. For such a session *every* connection to the host goes this way, so a rule for the same host cannot be used to get
around `methods` and `paths`.

### TLS

A header can only be added where the request is readable, so the broker ends the guest's TLS and opens its own:

```
guest ══ TLS, certificate from the tenant's own CA ══▶ broker ══ TLS, checked against public roots ══▶ api.openai.com
```

* Each tenant has a CA whose key stays with the broker. The guest gets the certificate only. It is used for hosts with a secret and nothing else; all other TLS passes
  through untouched and is not readable for us.
* The broker checks the server's certificate itself, because the guest no longer can. It never sends a secret without TLS or to an unverified server.
* Only HTTP/1.1. A client that insists on HTTP/2 (gRPC) or pins certificates fails; it does not fall back to something weaker.
* The guest has to trust the CA. The server writes the image's own roots and it to `/etc/ssl/certs/snowglob.pem` (not through a link either) and sets the variables that tools with a bundle of their own read: `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`,
  `CURL_CA_BUNDLE`, `PIP_CERT`, `NODE_EXTRA_CA_CERTS`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO`, `AWS_CA_BUNDLE`, `DENO_CERT`. Java keystores are not covered.
* **Without a CA:** the guest uses `http://api.openai.com/...`. The unencrypted part never leaves the host; the broker speaks TLS to the server as above. This suits
  any client with a configurable base URL.

### What the guest sees

* No key. Clients that refuse to start without one get a placeholder, `OPENAI_API_KEY=provided-by-snowglob`. The broker removes whatever the guest put into that header.
* A certificate issued by "snowglob", if it looks.
* One request per connection: each response says `Connection: close`.
* `403` with a one-line reason if method, path or form of the request is not allowed; `502` if the real server cannot be reached or verified.
* No `Set-Cookie`, no trailers, and uncompressed responses: `Accept-Encoding: identity` is asked for, and a server that compresses all the same gives `502`.
* Whole answers: `Range` is removed from the request, and a `206` gives `502`, since two parts could each hold a part of the key.
* A chunked answer with other chunks than the server sent, and nothing after the end that its head announced. An answer that stops before it resets the connection.

### How it could be abused, and what we do

| attack | answer |
|---|---|
| Use the key for something else on the host: delete data, spend money, **create another key and read it in the reply** | `methods` and `paths`, and above all a key with few rights. *We cannot recognise a minted token.* Never store a key that can make keys |
| Make the host repeat the header (debug endpoints, `TRACE`, error pages) | `TRACE` refused; heads and bodies of responses are searched for the key and for what was sent, across chunks and packets, each character plain or as `%2F`, `%2f`, `\/`, `\u002f`, `\x2f`, `\57`, `&#47;`, `&#x2f;` or `&amp;` (also `&AMP;`), with zeros in front, and any part of these written again in any of these ways, as often as a text was passed on (`%252F`, `\\/`, `%5Cu002f`, `%26%2347%3B`); what is too long to read to its end (more than 64 bytes for one character, layers included) is cut as well, as an escape too long to read; for `basic`, also its base64 in the URL-safe alphabet; the connection is cut when it appears. What can't be searched (compressed, a part, unknown framing) doesn't pass. A net with holes: a host that encodes it otherwise (base64, reversed) or shows it in two answers gets past. An answer that pauses after what could be the start of the key arrives without these few bytes until it goes on: who controls the host and the time could tell a start that way. Do not store keys for hosts that echo requests |
| Send the key elsewhere: redirect, `Host` header, absolute URL, other server name | added only on connections the broker opened to that verified host, with exactly that `Host`; a redirect is a new connection without the key |
| Get DNS to point the name at another server | the certificate check fails, and nothing is sent |
| Ask for a placeholder to be filled in elsewhere, such as in a body stored under the guest's account | there is no substitution: one fixed header, nowhere else |
| Request smuggling past `methods` and `paths` | the request is parsed strictly and *written anew*; both lengths, bare LF, folded lines, odd chunking are refused; one request per upstream connection |
| Path tricks (`/v1/x/../admin`, `%2e`, `//`) | refused whenever `paths` is set |
| Headers with which some servers take another method or path (`X-HTTP-Method-Override`, `X-Original-URL`, `X-Rewrite-URL`, also with `_` for `-`) | refused whenever `methods` or `paths` is set |
| Name the header in `Connection:` so that a proxy drops it, or send a look-alike (`X_Api_Key`) | hop-by-hop headers and look-alikes are removed |
| Switch protocols (`Upgrade`, WebSocket) to leave the checked format | refused |
| Session cookies as a second credential | `Set-Cookie` removed |
| Take a copy to a fork | forks use the same policy; there is nothing to copy. The operator can withdraw a secret for all of them by removing it |
| Use the host as a drop for data under *the guest's own* key | the guest's header is overwritten, so requests are always the operator's |

Remaining: whoever controls the guest acts with the key's rights for as long as the session has it. "Never read" protects the key after the session, not the account during it. Each use is in the audit
log: `open` has the secret's name as its rule, `request` the method and the path without the query, `close` the status.

Not covered: request signing (AWS SigV4), client certificates, SSH keys, keys in the query string. Each needs its own mechanism on the broker's side.

Keep the state directory: with `ca.key` and `ca.crt` gone, the next broker makes new ones, new machines trust those, and older machines no longer reach hosts with a secret by TLS. The log says so. The two are replaced together or not at all: a broker refuses to start with a `ca.key` and a `ca.crt` that don't belong together, or with either file as a link.

## Known limits

* **A slow server outside stops the whole machine.** The kernel cannot make one writer wait yet (`crates/net/conn-sent.patch`), so once 4 MiB of a connection wait, or 8 MiB of all
  connections of the machine, it stops until a quarter of that, or half, is gone. What waits for the disk counts too. Once 128 MiB wait for all machines of a
  tenant, those stop that have more than 64 KiB.
* **Every exchange waits for the disk.** The price of the order above, see the table.
* A machine with 8 MiB waiting, or 1,024 connections that wait for the disk, gets no new ones (`EADDRNOTAVAIL`). If the broker is 256 lines behind with one machine, further refused names are left out of the log of connections; the
  server's own log says so.
* The search for a key in replies finds it plain, as sent, and split over reads; not when the server encodes it in another way. The end of a reply that looks like the start of
  the key is held back until more arrives or the server closes.
* After a HelloRetryRequest the client sends a second ClientHello, and its server name is not compared. TLS 1.3 forbids changing it and servers may refuse, but we do not check.
* On a kernel without Landlock only the broker's uid would protect other files. It doesn't start there, unless the server was told `--allow-no-landlock`; then it says so.
* It loads the C library's modules for looking up names (`hosts:` in `/etc/nsswitch.conf`) before it confines itself, and no code after that. A module that itself loads others later on finds nothing.
* Two live sessions with one label would share counters; the server must keep labels unique.
