# Running snowglob

For whoever keeps a server alive. Installing is in [INSTALL.md](INSTALL.md); what snowglob cannot do is in [LIMITS.md](LIMITS.md).

| Now | Later |
|---|---|
| [The disk is full](#the-disk-is-full) | [What to watch](#what-to-watch), [memory](#memory) |
| [A machine hangs](#a-machine-hangs) or [crashes](#a-machine-crashes) | [Update](#update) |
| [The server hangs or crashes](#the-server-hangs-or-crashes) | [Backup](#backup) |
| [A key is lost or has leaked](#keys-and-access) | [Numeric flags](#numeric-flags) |
| | [Host settings](#host-settings) |

Below, `DATA` is the data directory: `~/.local/share/snowglob` if you started `snowglob serve` yourself, `/var/lib/snowglob` as a service,
`/data` in the container. Stop and start with `systemctl stop snowglob`, `docker stop -t 90 snowglob` or Ctrl-C.

## Update

Machines live on in the store, running programs included, so an update has to read what the older version wrote. It either
does, or it refuses the directory with the reason and leaves every file as it was. Then the older version goes on.

1. **Compare first.** `snowglob version` prints a line that begins with `data`. If it is the same in both versions, the machines move over.
   If not, they don't: finish with them on the old version, or start the new one with an empty directory (`--data`).
2. **Stop the server** (SIGTERM). It saves its machines first; give it up to 90 s.
3. **Copy `DATA`** while nothing runs. See [Backup](#backup).
4. Install the new version and start it. It says how many sessions it recovered.

**Back to the older version:** the same steps. If the `data` line is the same, it reads what the newer one wrote, with all changes
since. Otherwise put the copy of step 3 back; what happened since then is lost.

Three refusals that you may see, all of which leave the data alone:

| message | meaning |
|---|---|
| `was written as ..., but here it would have to be ...; use it with the version that wrote it` | the `data` lines differ |
| the same, `on a processor of the kind that wrote it` | machines hold registers of this processor type. They can't move to a different one |
| `kept with --durability replay`, or `ran programs for RISC-V` | sessions of the engines that are gone since December 2026. Fetch files out of them with the old version |

The Debian package restarts nothing: the old server runs on until `systemctl restart snowglob`. Until then it starts its helpers from its own, old program, for tenants who come for the first time too.
(Versions before format ..0015 can't, with `--multi` and `--network`: such a tenant gets no answer until the restart.) `packaging/update.sh OLD NEW` in the
repository tries all this with two programs.

## Backup

* **Stop, copy, start:** `cp -a DATA BACKUP`. Everything is in there: machines, templates, images, keys, logins of registries. Keep it as
  secret as the server. You may leave out the file `wal-reserve`. With `--network` there is a second directory beside it, `DATA.network`, with the log of
  connections, the counters and a certificate that machines trust: copy both.
* **Without a stop:** a snapshot of the file system (LVM, btrfs, ZFS, a cloud disk) that is taken at one moment is as good as a power
  cut, which the store survives. Copying the files of a running server one after another is **not** a backup.
* **Restore:** stop the server, move `DATA` away, put the copy in its place with the same owner, start. All machines are what
  they were at that moment; the outside world is not, so a database client may have seen commits that are gone.
* Only the same `data` line and the same type of processor can read it. Keep the program with the backup.
* `snowglob inspect --data DATA` lists what a directory holds, for a copy or a stopped server.

Is there something in a machine that you could not make again? Then get it out of there, too: a dump of the database or a push
to a repository. A backup of machines needs snowglob to be read.

## What to watch

| what | how | act when |
|---|---|---|
| alive | `GET /healthz` without a key; 200 and `"status":"ok"` | no answer within 5 s |
| free disk | the disk of `DATA` | below 15%. Below 5% (at most 256 MiB) commands get 507 |
| memory | of the whole service, confined processes included: `systemctl status snowglob` | near `--tenant-mib` (8 GiB unless you set it) plus 1 GiB. `memory_left_kib` in `GET /api/console/stats` is what machines may still take; at 0 new ones get 503 |
| machines | `GET /v1/sessions` | the number only grows: somebody never deletes. `--idle-timeout S` deletes unused ones |
| work | `GET /api/console/stats` and `GET /api/console/usage`, both with a key that may manage (`snowglob keys manager LABEL`) | `errors_total` or `rate_limited_total` jump |
| connections of the host | `nf_conntrack_count` and `nf_conntrack_max` in `/proc/sys/net/netfilter`, if they are there; `table full` in `dmesg` | above 80%. With a firewall (Docker brings one) Linux remembers each connection for two minutes. When that table is full, new clients wait 1, 2 or 4 s for a connection, `/healthz` included, and snowglob never hears of them. Have clients keep connections (our SDKs do) or raise the limit |
| machines that crash | `crashes_total` in `GET /api/console/stats`, `crashes` of each in `GET /v1/sessions`, both since the start | one machine again and again: somebody attacks, or has found a fault of ours. Please report the line `machine NAME crashed: ...` |
| the log of the service | lines that begin with `snowglob:` | any. `template ... failed`, `nearly full`, `cannot be written`, `recovered ... failed` need you |

### The log

What machines and clients cause in this log is limited: the first 5 lines of a kind for each machine, about 1 MB in an hour for all together. The rest is counted once a
minute (`snowglob: NAME: 1,234 more of this kind in 60 s: crash`); warnings about the disk have room of their own. With `--multi` each tenant's process has this limit by itself.

With `--network`, `DATA.network` holds a log of every connection and every refused name; the same within a minute is one line with a count ([how to read it](NETWORK.md#audit-log)). A machine that
connects in a loop costs a few KB in a minute, one that always finds new places up to 0.7 MB, so **it grows without end** unless the rules limit it: `"audit": {"file_bytes": 67108864, "files": 20}` keeps
20 full files, which you may put away in between. When less than a tenth of its disk is free (at most 512 MiB), connections to the outside are refused.
Rules are read at the start: restart after a change, which holds for old machines too.

## Memory

**Set `MemoryMax=` for the service.** Without it a busy server competes with everything else on the host. snowglob sees this limit and keeps a tenth of it free (at least
128 MiB, at most 2 GiB; `--memory-reserve-mib N`).

**When memory runs short,** new machines are refused before Linux would have to end processes, and the machine that holds the most gives back: its undo history first, then its processes. If hardly anything
is left, it is the one that grows. [HTTP_API.md](HTTP_API.md#limits) has the exact order. If memory runs out all the same, because something else on the host took it, Linux ends a guest's process first, and with
`--multi` the largest tenant's server; the others go on.

**Machines that do nothing keep their memory:** snowglob doesn't move them to the disk yet.

**A slow answer or a slow host?** A machine whose command stood still for memory longer than 200 ms, because it waited for more or went to a file to make room, says so once in the log, with how long, why, and how
much of it was in a file (`stood still N ms for memory`).

### Several teams or customers

* Memory is shared out between keys, and one customer may have 20 of them: so with several customers each needs a tenant (`--multi`), which gets half of the host at most.
  Within one team `--key-memory-mib N` limits each key. All visitors of `--demo` count as one key.
* `--multi --no-sandbox` no longer starts where a library loaded into the server has started threads: the front refuses to `fork` its processes while other threads run.
* The front splits the host among the tenants' processes (`crates/base-sched/src/split.rs`): each says what it holds every 20 ms and gets a limit back. One that holds little may always grow up to an even part, while those that hold
  the most give back.
* The front splits the service's limit for threads too: the lower of `ulimit -u` and the nearest `pids.max`, including `TasksMax` of the service. `--multi` refuses to start where that limit can't be read. Each worker reports what its
  confined processes need and gets a share every 20 ms; three quarters of the share bounds those processes, and the rest stays for the servers, the front and their helpers. A worker keeps at least 128 tasks of share and may ask for 128
  more at a time. When the whole limit allows it, 128 tasks stay unallocated for the next tenant.
* A new worker gets its share before it recovers sessions or builds a template: up to 256 tasks of what is unallocated, and at least 128, otherwise its requests get 503 and may be tried again. An existing share is never reduced below
  what that worker last reported needing; the worker refuses a reduction below its current need, and the front gives the freed share to another tenant only after the reduction is acknowledged. A stopped worker's share returns to the
  pool at the next round. Raise `TasksMax` when the tenants' reported needs and the 128-task minimum for another tenant fill it.
* So the limit for threads also bounds how many tenants `--multi` holds at once: at most about the limit divided by 128, 32 with `TasksMax=4096`, and fewer when some need more than the minimum. Further ones get 503 until a share is free.
* A tenant whose process isn't running yet is started only if the host has room for what one holds at least (for `python:3.12-alpine` about 136 MiB with its spare frames). Otherwise its requests get 503,
  "the server is short of memory for another tenant", until there is. With 1.5 GiB that is ten tenants at once.
* What is left of a tenant's part for its machines is small when many share a host: with 1.5 GiB and eight tenants each part is about 150 MiB, and an idle `python:3.12-alpine` tenant holds about 77 MiB of it (its template,
  70 MiB, of which 53 MiB are the image's files, and 6 MiB of the server's own). A command that needs more than the rest, such as one that writes 96 MiB, can't finish there in any order: it is ended with 137 and
  "out of memory of this server: ... no other machine could make room". The other tenants notice nothing. Give such tenants a larger host, or fewer tenants beside them.
* `--image-in-memory-mib N` keeps the files of an image above N MiB on the disk, read when a machine first looks at them. An idle tenant of `python:3.12-alpine` then holds 33 MiB of frames instead of 70.
  **Not yet with `--multi`:** under memory.py's attack with eight tenants Linux ended a worker in three runs of five, as each tenant's log kept 64 MiB waiting for the disk beyond its part (30 December 2026), and the
  pages of images that are read still count on nobody, also beyond the part. Until both are repaired, keep the default with many tenants.

## The disk is full

Commands, writes and new machines get HTTP 507 with the reason before the disk is really full. Reading files and deleting go on. Programs that run
in a machine go on too, in memory: nothing of them is stored, nothing they send leaves, and connections that wait for that are cut. A restart works on a disk
without one free byte. With `--network` nothing is connected then, until there is room.

1. Delete machines (`DELETE /v1/sessions/ID`, or the console), or make room on the disk in another way. Work goes on by itself, without a
   restart, when one and a half times the threshold is free; the log says `new work is accepted again`.
2. If the log says `cannot be written: No space left`, one command wrote more than was left. Nothing acknowledged is lost. Up to 64 MiB
   are set aside for this moment (`DATA/wal-reserve`, less on a small disk), for deletions alone. Only if the log also
   says `deleting sessions does not help` does somebody have to make room outside of snowglob.
   Who holds how much: `curl -H "Authorization: Bearer KEY" http://HOST:PORT/v1/disk`, the largest first. `alone_kib` is what deleting that machine frees.
3. Images that no template needs stay in `DATA/blobs`. With the server stopped you may delete that directory; images are fetched again.

So that one machine or one team can't fill the disk for all: a machine may hold four times its memory and files (`--session-stored-mib N`), and
`--key-stored-mib N` limits all machines of one key. Choose it so that all keys together fit on the disk. Whoever has used up their share gets 507 and the reason, nobody
else notices. Raising it needs a restart and helps existing machines too.

`--store tree` is **experimental** (the owner's decision of 30 December 2026): it is outside of what the storage contract (`docs/STORAGE_CONTRACT.md` of the source) promises for 1.0, it may be
removed, and the server says so at the start. New work, such as fairness between tenants and limits of memory, is for `--store files`, the default, only.
With `--store tree` the machines have a file of fixed size (`--store-mib`, a quarter of the free disk). `the store is full` means that
file, whatever `df` says: delete machines. It cannot be enlarged yet; move to a new directory.
What describes the files of a machine, about 40 bytes and the name for each, lies in a log of a 64th of `--store-mib`. A machine for which that is too small, 150,000 files with
names of 200 characters in a store of 2 GiB, gets 507 with `doesn't fit into the store's log`; the others go on.

A disk that is only slow delays who has something to store: a new machine, a command, a connection to the outside. `/healthz`, lists and files answer all the
same. (Tried with 5 s for each write: 50 machines made and used in 25 s, everybody else within 20 ms.)

## A machine hangs

Others don't notice; each machine has its own turn and its own memory limit.

1. A command has a time limit (30 s unless the client asks for another), after which everything it started is ended.
2. `POST /v1/sessions/ID/interrupt` ends the command that runs now. The machine stays.
3. What earlier commands left running: `POST /v1/sessions/ID/exec` with `pkill`, or `undo`, which goes back to before a command.
4. `DELETE /v1/sessions/ID` always works.

A machine that computes for ever takes one of the server's places; `--cpu-seconds N` ends such machines, `--slots N` sets the number of places.

## A machine crashes

A crash of our kernel in one machine undoes the command that caused it and is answered with the reason; no other machine notices. After three in a row the machine
rests, from a quarter of a second up to 30 s, and commands get 429 with the time to wait (`rests_for_s`). Undo and checkout go on, reading too. 90 s without a crash end the row.
With `--multi`, a tenant whose whole process ends gets a new one after 1 s, 2 s, 4 s and so on up to 32 s, as long as it keeps ending within 2 minutes.

## The server hangs or crashes

Restart it; `kill -9` is allowed. What a client got an answer for is there again, running programs as well (they see closed connections).
The service does this by itself after a crash. A session that can't be recovered is counted as `failed` in the first line and its file is kept
with the ending `.bad`. Before you restart a server that hangs, please save the output of
`ps -eLo pid,tid,stat,wchan:32,comm | grep -i snowglob` for the report.

## Keys and access

### Making and ending keys

All of these take `--data DATA` and run as the same user as the server:

| command | the key |
|---|---|
| `snowglob keys add LABEL` | does the work of its tenant (sessions, commands, files), but may not manage it: no console (sign-in, `stats` and `usage` included), no keys, no building or deleting of templates |
| `snowglob keys manager LABEL` | may manage, too |
| `snowglob keys admin LABEL` | an admin token; may manage, too |
| `snowglob keys list` | lists them and says which is which |
| `snowglob keys revoke ID` | ends one |

* New keys count at once, revoked ones within 1 s.
* A lost key can't be shown again. Make another one. The admin token is a key as well.
* With `--multi` a new key names its tenant (`sg_acme_...`; until 1.0 one made before 30 December 2026, `mote_acme_...`, too), which is how the front finds it; older keys go on as they are.
  When the front doesn't know a key, it reads the key files that the key may be of: the one its name says, or `local`'s (and `admin`'s for
  `sg_admin_...`). Only an older key of another tenant, which names none, is found by reading all tenants' files, which the front does at most
  a hundredth of the time. Each client address may start 3 of those at once and one more every 10 s (behind `--proxy` the address that the
  proxy names); until then such a key gets 401, unless the front has found it meanwhile.
* A key that was in the key file before keys could manage may, until you write `"manage": false` into its entry there (or `true` to let another key manage); that counts like a new key, within 1 s.

### Who can do what

* Tenants and `--demo` separate who sees what. They don't make it a place for strangers' code: 1.0 claims isolation for your own code only ([LIMITS.md](LIMITS.md#whose-code)).
* Whoever has a key can use, copy and delete every machine of the server. For teams that must not see each other use `--multi` and
  `snowglob keys add LABEL --tenant TEAM`: each gets a process and a directory of its own.
* A published port of a machine is open to everybody who reaches the address in `--expose` (127.0.0.1 unless you set it).
* The server speaks plain HTTP and listens on this host only. For others put a proxy with TLS before it. All clients then have the proxy's
  address, so let it take in whole requests before it passes them on (nginx does by default) and limit connections there.
* `--demo` gives visitors a token without a key, in the console, so it needs `--console` and is refused without it. A visitor reaches only what that token made. **The other way there is no wall:** every key of
  the same tenant lists, reads, uses and deletes the sessions of visitors like all others. Tell visitors not to type in secrets, or give the
  demo a server of its own to which nobody else has a key. Don't open it to the internet: whoever reaches it runs programs on your host, and
  1.0 claims no isolation for strangers' code. The start says so when `--listen`, `--proxy` or `--public-url` says that
  others than this host reach it; a proxy or tunnel that none of them names isn't seen.

### The web console

* The web console is off unless `snowglob serve --console` asks for it: without the option its pages, the sign-in and `/api/console/` answer 404,
  and the server says so at the start. The API under `/v1` is the same either way.
* Say with `--public-url https://snowglob.example.com` where browsers find the console. A page may then use the console's cookie, or sign somebody in,
  only if it comes from exactly there: scheme, host and port. **Pass it whenever others reach the console**: `serve --console` refuses to start
  without it when `--listen` is an address beyond this host (`0.0.0.0`, a LAN address, also inside a container) or `--proxy` names a proxy. Give
  the address that browsers type, e.g. `--public-url http://127.0.0.1:8787` for a container published on `127.0.0.1:8787`.
* Without the option, on 127.0.0.1, a page is ours only at `http://` and the host and port that the request's `Host` names, as the server speaks
  plain http; a page at `https://` or at another port is not. Programs with a key in `Authorization` don't notice the option.

### The key file

* A key file that you put there by hand counts after 100 ms, with thousands of tenants after some seconds.
* Revoked keys stay in the file; remove their entries by hand if it fills up. The server never writes a key file larger than 16 MiB: it refuses a new key instead (507, with the reason).
* Deleting the file revokes its keys within 1 s, and the server doesn't write it back; `snowglob keys add LABEL` starts a new one. A start never makes new first keys where a key file exists, also an empty one.
* A damaged file (not JSON, a field missing or of the wrong type, `"manage": "false"`, larger than 16 MiB) changes nothing, not even the keys before the damage: the server keeps the keys it had, and the log says so
  once for each change of the file. With `--multi` the front reads a tenant's file only when it needs to, and keeps what it last read; so a key added just before the file was damaged may get 401 until the file is
  repaired, but no key counts there that the tenant's process refused.

## Host settings

These are host settings that narrow what the server relies on. The server builds its own walls (a filter of system calls, Landlock, no
capabilities); each setting below narrows the part of the kernel that every process of the host can reach, beyond those walls. The server
needs none of them open. `snowglob check` gives an `advice` line for each one that leaves more open than that, and is quiet for the
others. Advice never changes its verdict or stops a server.

Where it runs without capabilities, as its own user should, the check also tries what it asks about, each in a child process: a kernel
or a security module can differ from what its settings say. As root it reads the settings only, since root may do all of it anyway.

| setting | set it to | what snowglob needs | why | kernel documentation |
|---|---|---|---|---|
| `kernel.perf_event_paranoid` | 2, or 3 and more where the kernel knows them (Debian, Ubuntu) | nothing: it doesn't use perf | below 2, users without capabilities may watch the kernel with perf; 2 keeps them to their own processes, 3 and more (distribution patches) forbid perf to them | [sysctl/kernel](https://docs.kernel.org/admin-guide/sysctl/kernel.html), [perf security](https://docs.kernel.org/admin-guide/perf-security.html) |
| who may place uprobes: `uprobe_events` in tracefs (`/sys/kernel/tracing`) and the capability `CAP_SYS_ADMIN` | the file writable by root alone (600 or 640, owner root); the capability only for administrators | nothing: it doesn't use uprobes | a uprobe acts in a process that its placer chooses, this server's too. On recent kernels the two system calls of uprobes (`uretprobe`, `uprobe`) pass every seccomp filter (`seccomp_uprobe_exception` in [kernel/seccomp.c](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/tree/kernel/seccomp.c)), so a guest can't use them: they do something only where a probe was placed. Whoever may place probes on the host is what counts | [uprobe tracer](https://docs.kernel.org/trace/uprobetracer.html) |
| Landlock | version 6 or later (Linux 6.12) | at least version 1 (Linux 5.13), switched on in the boot parameter `lsm=`: without it the server doesn't start unless `--allow-no-landlock` | from version 6 it also keeps the server's signals and abstract sockets to itself, a second wall behind the filter for other tenants who run as the same user. The check says which version it found | [Landlock](https://docs.kernel.org/userspace-api/landlock.html) |
| user namespaces for users without capabilities: `user.max_user_namespaces`, `kernel.apparmor_restrict_unprivileged_userns` (Ubuntu), `kernel.unprivileged_userns_clone` (Debian) | 0, 1, 0 respectively, if nothing else on the host needs them | nothing: the server makes none. Its test suite `tests/native` does, and so do rootless containers and the sandboxes of some browsers | in a namespace of their own, users without capabilities hold capabilities, which reaches parts of the kernel that are otherwise for root | [sysctl/user](https://docs.kernel.org/admin-guide/sysctl/user.html) |
| `kernel.unprivileged_bpf_disabled` | 2 (1 can't be undone until the next boot) | nothing: its filters of system calls are classic BPF, which this setting leaves alone | at 0 users without capabilities may load BPF programs into the kernel | [sysctl/kernel](https://docs.kernel.org/admin-guide/sysctl/kernel.html) |
| `kernel.kptr_restrict` | 1 (2 hides them from root too) | nothing | at 0 the kernel may show its addresses, in `/proc/kallsyms` for example, to users without capabilities | [sysctl/kernel](https://docs.kernel.org/admin-guide/sysctl/kernel.html) |
| `kernel.dmesg_restrict` | 1 | nothing: the `dmesg` in "What to watch" is for the operator, as root | at 0 users without capabilities may read the kernel's log | [sysctl/kernel](https://docs.kernel.org/admin-guide/sysctl/kernel.html) |
| `kernel.yama.ptrace_scope` | 1, or 2 where nobody debugs on the host | nothing: it attaches to no process and runs with 1, 2 and 3. A kernel without Yama is advised too | at 0 every process may attach to the others of its user. 3 forbids ptrace to everybody and can't be undone until the next boot | [Yama](https://docs.kernel.org/admin-guide/LSM/Yama.html) |
| `vm.unprivileged_userfaultfd`, and `/dev/userfaultfd` | 0, and the file to root (600) | nothing: it doesn't use userfaultfd | at 1, or through the file, users without capabilities may handle faults that the kernel takes in their memory. At 0 they keep faults in their own code (`UFFD_USER_MODE_ONLY`) | [sysctl/vm](https://docs.kernel.org/admin-guide/sysctl/vm.html), [userfaultfd](https://docs.kernel.org/admin-guide/mm/userfaultfd.html) |

What snowglob does need from the host, the check tests and names when it is missing: seccomp with notifications, memory files with code
(`vm.memfd_noexec` 0 or 1), Landlock, and limits of processes, files and address space. As a file in `/etc/sysctl.d/`, loaded with `sysctl --system`
(leave out what something else on the host needs: `user.max_user_namespaces = 0` holds for root too, so Docker's `userns-remap` and rootless containers stop working; a setting that the kernel doesn't know is refused with a message and the others still count):

```
kernel.perf_event_paranoid = 2
kernel.unprivileged_bpf_disabled = 2
kernel.kptr_restrict = 1
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
vm.unprivileged_userfaultfd = 0
user.max_user_namespaces = 0
```

## Branch speculation, with several tenants

On a processor that guesses where a branch goes, what one process has taught the guesser can affect what another does on the same
core. `snowglob serve --restrict-branch-speculation` starts the processes that run guest code with that guessing restricted
(Linux's `PR_SPEC_INDIRECT_BRANCH`, force-disabled, so that a guest can't turn it back). The server's own processes are not
changed. It is off by default, and the server doesn't start with it where the host refuses the restriction.

It is slower. Measured on one virtual machine with 4 CPUs and no hyper-threading (2 January 2027, Linux 6.18, 20 rounds, 10 for
Postgres, alternating with and without): a loop of file lookups and a ping-pong between two processes took about twice as long,
starting programs about 65% longer, Postgres transactions (`pgbench`) about 45 to 55% longer; Python that mostly computes showed
no clear difference. Measure your own work on your own processor before you switch it on. It narrows one way in which tenants
on a core can affect each other; it does not cover timing through caches, and it isn't core scheduling.

## Numeric flags

`snowglob serve` refuses a numeric value outside its range with exit status 2, before it checks the host or changes the data directory. The error names the flag and its range. A zero is refused unless the table says what it disables. Here 1,048,576 MiB is 1 TiB and 1,048,576 KiB is 1 GiB.

| flag | accepted range | meaning of 0 |
|---|---:|---|
| `--slots` | 1 to 1024 | refused |
| `--store-mib` | 1 to 1048576 | refused |
| `--memory-mib` | 1 to 1048576 | refused |
| `--tenant-mib` | 1 to 1048576 | refused |
| `--pause-mib` | 0 to 1048576 | no disk pause |
| `--job-mib` | 0 to 1048576 | no memory reservation for a new session |
| `--image-mib` | 1 to 1048576 | refused |
| `--image-in-memory-mib` | 0 to 1024 | keep all image files on disk |
| `--disk-mib` | 0 to 1048576 | allow no files beyond the image |
| `--max-processes` | 1 to 16384 | refused |
| `--output-kib` | 1 to 1048576 | refused; a command must be allowed some output |
| `--key-memory-mib` | 0 to 1048576 | no per-key memory limit |
| `--memory-reserve-mib` | 0 to 1048576 | do not inspect and reserve host memory |
| `--session-stored-mib` | 0 to 1048576 | no per-session storage limit |
| `--key-stored-mib` | 0 to 1048576 | no per-key storage limit |
| `--cpu-seconds` | 0 to 4294967295 | unlimited CPU time |
| `--idle-timeout` | 0 to 31536000 | no idle expiry |
| `--max-lifetime` | 0 to 4294967295 | no lifetime expiry |
| `--cpus` | 1 to 8 | refused |
| `--rps` | 0.1 to 1000000 | refused |
| `--in-flight` | 1 to 100000 | refused |
| `--network-user` | each UID and GID is 1 to 4294967294 | refused |
