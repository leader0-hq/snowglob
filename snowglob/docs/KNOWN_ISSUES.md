# Known issues

Found by use and not fixed. Security problems are in [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) instead. Each entry says what happens, how to reproduce it, and on which commit;
where no second reproduction is recorded, start by reproducing. Remove an entry when its fix is pushed.

## With `--multi`, each busy tenant's server may spin a quarter of a core, charged to nobody (2 January 2027, PR #345, open)

**What happens.** Since PR #345 (issue #335), a worker that has nothing to do stays awake while the clients of a service
send messages less than 1 ms apart, so that the next message needn't wait for a thread to wake up. If the next message is
still far off, the worker dozes, then spins briefly before it arrives. The spinning is bounded per server by a token bucket:
`SPIN_BUDGET` (25 ms) in each `SPIN_WINDOW` (100 ms) in `crates/base-sched/src/sched.rs`, so at most a quarter of one core.

* With `--multi` every tenant is a server of its own, with its own budget. N tenants whose services' clients all send faster
  than every 1 ms may take N quarters of a core host-wide.
* The spin is not charged to a tenant or a key. Any client that reaches a published port can start it. It costs less than the
  traffic that causes it, which already costs the server about a third of a core at 500 µs gaps (`examples/servicetrips.rs`).

**Until it is fixed:** an operator who can't afford this can build with a smaller `SPIN_BUDGET`, or set 0 to turn the spin
off. Alternatively, limit the CPU of the server's service unit (for example systemd's `CPUQuota=`) or of its cgroup.

**What would close it:** one spin token for the whole host, held by one tenant's server at a time, or the spin charged to the
key whose message warmed the scheduler, with warming stopped for a key over its share.

**A minor case:** a timer armed with an earlier time while the only free worker dozes is not seen by that worker. `wake_at`
wakes a sleeper, not the dozer. The timer then waits until the doze ends, at most about 1 ms after the last message, unless
another worker sleeps and is woken for it.

To reproduce: `servicetrips 2000 5 500 FAKESERVE` prints the server's CPU per trip. The test
`a_client_cannot_make_the_workers_spin_beyond_the_budget` measures the workers' CPU against the budget, with a control that
lifts it.

## Store `tree` is experimental (30 December 2026, by decision)

The owner's decision of 30 December 2026: `--store tree` is outside of what [STORAGE_CONTRACT.md](STORAGE_CONTRACT.md) promises for 1.0 and may be
removed. The server says so at the start, and `--help` says it. Its entries below stay open; new work, such as fairness between tenants and limits of
memory, is for `--store files` only. Test: `the_tree_store_says_it_is_experimental` in `crates/base-server/tests/server_store.rs`.

## Differences from Linux that the upstream suites found (29 December 2026, main 4e64370, open)

`tests/upstream/run.py` runs the same tests natively and in snowglob. Each case below passes natively and fails in snowglob. None of them answers
with data that differs from Linux: each one is refused openly or differs in a field or a signal. To reproduce, run `run.py --suite SUITE
--case CASE` (gVisor cases are subtests of the program named). Repaired on the same day, and so not listed: getdents on `O_PATH` and with a
count above an int, and `mmap` with every bit of the flags set (`upstream_suites_differences_are_gone` in `crates/crystal/tests/abi.rs`).
Repaired later (`issue168_differences`, `issue168_nr_open_is_writable`, `issue168_chdir_survives_a_store` and `epoll_nested` in
`crates/crystal/tests/abi.rs`): an `epoll` set in a set in a set was refused with `ELOOP` one level before Linux would
(`EpollTest.CycleOfThreeDisallowed`); `getdents` into a buffer shorter than the count said gave `EFAULT`, where Linux returns
the entries that fit (`GetdentsTest/*.PartialBuffer`); `/proc/sys/fs/nr_open` could not be written (`EROFS`,
`RlimitTest.DupLimitedByNROpenSysctl`); `chdir` into `/proc/self/fd/N/..` or `/proc/self/fd/N/../..`, where `N` is a deleted
directory whose parent was deleted too, gave `ENOENT`, where Linux goes there (`UnlinkTest.ChdirProcSelfFdParentDeleted`):
a folder now stays while a live inode names it as its parent, as a dentry holds its parent on Linux.
`rangetypes` and `multirangetypes` of `postgres-regress` came from the setup (`random_page_cost`, see `tests/upstream/README.md`).

* **Refused otherwise:**
  * `clone3` with `set_tid` (a child with a chosen number): `EINVAL`.
  * `clone3` with `CLONE_INTO_CGROUP` (a child born in a given cgroup): `EINVAL`, also where the descriptor is bad and Linux says
    `EBADF`.
  * `clone` and `clone3` with `CLONE_PIDFD` and `CLONE_THREAD` (a pidfd of a thread, Linux 6.9): `EINVAL`, as older kernels say.
  * `CLONE_PARENT` from the machine's own process 1 is allowed, where Linux refuses it to an init (`EINVAL`).
  * `CLONE_PARENT`: `CloneTest.CloneParent*` in `fork`. Basic `CLONE_PARENT` works (test `clone3_and_clone_parent` in
    `crates/crystal/tests/abi.rs`); what the upstream cases ask for beyond it is not yet identified.
  * `/proc/sys/fs/nr_open` takes at most 65536, the most descriptors a process may have here (`EINVAL` above); it starts there.
* **A field or a signal differs:**
  * **Bytes written through a mapping beyond the end of a file** are seen again through a mapping of it (not by `read`, also not after the
    file grows), as on Linux's tmpfs; open-posix `mmap_11-4` skips itself on tmpfs but sees a file system of another kind here.

## Socket buffers: what differs (1 January 2027, issue #223, open)

A size set by `SO_SNDBUF` or `SO_RCVBUF` is told and given as on Linux with its default limits: doubled, at least 4608 or 2304, at most
twice 212992 (`net.core.wmem_max`, `rmem_max`). Their bytes count as the machine's memory, and all queues share a quarter of it. What differs:

* **A stream without a size set** holds 65536 bytes (4096 once a machine has 512 pipes and sockets), and `SO_SNDBUF` says so; Linux says
  212992 for AF_UNIX and lets TCP's grow by itself up to `net.ipv4.tcp_wmem` (4 MiB).
* **When the queues' quarter of the machine is used up**, a stream takes less than its size before `EAGAIN`, at least 4096 bytes when it is
  empty; `getsockopt` still tells the size.
* **`SO_SNDBUFFORCE` and `SO_RCVBUFFORCE`** keep to the same limit; Linux lets a holder of `CAP_NET_ADMIN` go beyond it (by reading
  `sock_setsockopt`, not run).
* The limits can't be changed: there is no `/proc/sys/net/core/wmem_max`.

Reproduce: `crates/crystal/tests/guest/sndbuf.c` compares the sizes with Linux (`a_send_buffer_is_told_as_it_is_given`); `bigbufs.c`
fills 96 streams with the largest buffers (`large_socket_buffers_are_memory`, control `with_queues_uncounted_large_socket_buffers_are_noticed`).

## A TCP connect at a full listener connects at once (2 January 2027, issue #332, open in part)

Linux drops the SYN of a connect to a listener whose accept queue is full, and sends it again after a second, then two, then four:
the connection is made at the first of those after `accept` made room. snowglob makes it as soon as there is room. What is the same
since #332: while a blocking connect waits, the socket polls as Linux's in SYN_SENT (nothing); a second connect that may not wait hears
`EALREADY`; `shutdown` ends the wait with `ECONNRESET`; closing the listener ends it with `ECONNREFUSED`; SO_SNDTIMEO ends it with
`EINPROGRESS`; a signal with `EINTR`, or with SA_RESTART the wait goes on. What differs:

* **A connect that doesn't wait**, one whose SO_SNDTIMEO ended, one that a signal ended, and one whose process ended (a fatal signal,
  `exit_group`) on a socket that somebody else still has is let in at once (`EINPROGRESS`, and `poll` says `POLLOUT`); Linux's stays
  in SYN_SENT until its next SYN finds room. (A socket that was the dying process's alone goes with it, and the listener hears
  nothing, as on Linux; so does one on its way in a message to a socket of the process only. One on its way to such a socket inside a
  message of another counts as somebody else's, and is let in.) `seq.py` allows this difference for the signal ("full listener"), and
  only on the socket whose connect it ended, up to the next join.
* **A thread that ends otherwise while its connect waits there**: the other threads at `execve`; a process ended by our kernel (out of
  memory, a seccomp filter, the end of its PID namespace); a thread with a descriptor table of its own. Its wait ends, and when no
  other call waits there, the socket is a fresh one again (`poll` says `POLLOUT|POLLHUP`, and the next connect starts anew). Linux's
  SYN_SENT goes on and connects once there is room.
* **When room is made**, a connect that waits returns at once; Linux's a second or more later.

Reproduce: `crates/crystal/tests/guest/tcp_connect_full.c` (`tcp_connect_full` in `tests/abi.rs`) compares each way the wait ends with
Linux, giving Linux's SYNs time; sequences #374 and #375 of `tests/native/sockets/seqs` were recorded on Linux.

## A TCP connect that resets an old connection's far end is decided at once (2 January 2027, issue #366, open in part)

Where one end of a TCP connection is closed and the other is still open, a connect from the closed end's address to the other one resets
that one, as on Linux; until #366 it was refused with `EADDRNOTAVAIL`. What differs:

* Linux stays in SYN_SENT (`poll` says nothing) until it sends its SYN again after some milliseconds, and then connects or is refused.
  snowglob does so at once. `seq.py` allows that ("SYN sent again") where the reset shows alike on both sides.
* Directly after the close, until the other side has acknowledged the end (some milliseconds), Linux still says `EADDRNOTAVAIL`.
  snowglob has no such moment. `seq.py` allows that ("close not acknowledged yet") only where snowglob resets the other end and
  that one's partner was closed, not only shut down.

Reproduce: `crates/crystal/tests/guest/connect_over_closed.c` (`connect_over_closed` in `tests/abi.rs`) gives Linux time for both.

## A thread can't leave a namespace alone (31 December 2026, open)

A thread of several can unshare `CLONE_FS` and `CLONE_FILES`. `unshare` of a namespace or of `CLONE_SYSVSEM` in a process with several
threads is refused with `EINVAL`: they belong to a process here.

## cgroups: what is left out (1 January 2027, open)

* /sys/fs/cgroup is a read-only `cgroup2` mount with only the files that runtimes read to size themselves (`cgroup.controllers`,
  `cpu.max`, `memory.max`, `memory.high`, `memory.swap.max`, `pids.max`). The limits are the machine's, whatever they say.
  There is no `cgroup.procs`: moving a process gives `ENOENT`, where Linux says `EROFS`. `clone3` with `CLONE_INTO_CGROUP`: see above.
* The machine's root may remount it writable, as root of a privileged container may on Linux; what is written there then
  changes no limit.
* A new `cgroup2` mount is refused with `EPERM`, also in a cgroup namespace of its own, where Linux mounts one. `cgroup` (version 1)
  gives `ENODEV`; `/proc/filesystems` names neither.

## POSIX message queues: what is left out (31 December 2026, open)

* There is no `mqueue` file system to mount (`/dev/mqueue`): the queues are reachable only through their calls. `/proc/sys/fs/mqueue` shows Linux's default limits, read-only.
* A namespace has at most 256 queues also for a process with `CAP_SYS_RESOURCE`, which Linux lets have more.
* `RLIMIT_MSGQUEUE` is counted for each real user, not also for the users that made its user namespace.
* Messages take of the quarter of the machine that all queues share, 640 bytes each and their data: `mq_send` gets `ENOMEM` there, also
  where the queue has room.
* The cookie of `SIGEV_THREAD` takes room in the netlink socket when it is sent, not when `mq_notify` registers it as on Linux: when that
  quarter is used up and the socket already holds a message, the cookie is dropped and the thread is not started. Linux makes
  `mq_notify` wait instead while the socket's receive buffer is full.

## An edge-triggered set watching a set hears of an item taken away that had news (1 January 2027, issue #218, open)

An outer set that watches an inner one with `EPOLLET` is told once more, while the inner set has something ready, when an item
is taken out of the inner set (`EPOLL_CTL_DEL`, or its file closed) that had an event since it was added, or when an item is
changed with `EPOLL_CTL_MOD` and had one; Linux says nothing then. An item taken away with no event since it was added, and one
added that is not ready, are no news, as on Linux. A program that reads until `EAGAIN` sees one more wake-up and nothing to read.
To reproduce: the inner set holds pipes A and B; B is written and read empty, A is written, and the outer set reports once;
`EPOLL_CTL_DEL` of B, and `epoll_wait` on the outer set gives 1, Linux 0. The outer set compares the sum of what each item of the inner set has had since it was added (`ep_news` in
`crates/crystal/src/io.rs`), and an item taken away takes its part with it.

## What was opened in `/proc/PID` follows the number to another process (31 December 2026, open)

Found by review. A pidfd, and the folder `/proc/PID` itself, stay those of their process once it has been reaped. A file or folder below it
that was opened before (`status`, `fd`), an `O_PATH` descriptor of it and a working directory in it are named by the number alone: once
another process has it, they show that one, where Linux answers that the process is gone. What may be seen is checked against the new
process. Reproduce: as `crates/crystal/tests/guest/pidfdreused.c`, with `/proc/PID/status` opened before the process ends and read after its
number came again.

## snowglob doesn't run inside its own machine (29 December 2026, main 0bf8889, open)

So the CI job `dogfood` runs only tests that start no machine and confine no process. `snowglob check` in a machine says what is missing,
and each is needed:

* seccomp filters (`SECCOMP_SET_MODE_FILTER`): refused, so neither a worker nor the server can give up system calls;
* their notifications (`SECCOMP_FILTER_FLAG_NEW_LISTENER`, `EINVAL`): how system calls of a guest come to our kernel;
* a confined process that stops at a system call and hands its registers over, which rests on the two above;
* a signal for each write to a pipe (`F_SETSIG` with `SIGURG`: only plain `SIGIO` is sent, another signal is refused with `EINVAL`): how a guest is
  stopped when its time is up;
* Landlock: "not implemented" (`--allow-no-landlock` would go without it).

Also refused for want of them: the walls of `crates/dome` (its unit tests), the broker of `crates/net` (`tests/broker.rs`), and every test that
starts a machine (`crates/base-server`, `crystal` but its unit tests, `pk`, `flurry`). Reproduce: in a machine with snowglob's
build, `target/debug/snowglob check`.

## `check.sh fast` fails at clippy on toolchains newer than the pinned one (27 December 2026, fc97ac4)

Only on toolchains newer than the pinned one (packaging/toolchain, 1.97.0): with 1.97.0 the step `clippy` passes on fc97ac4 and on
d87413a. With rustc 1.100.1 it finds 20 places, new lints of that version (`clippy::chunks_exact_to_as_chunks`, `deprecated` for
`fetch_update`). Reproduce: `RUSTUP_TOOLCHAIN=$(cat packaging/toolchain) scripts/check.sh fast --only clippy`.

## `a_program_that_cuts_its_memory_to_pieces_lives` could miss its 40 s limit on a slow host (29 December 2026, main 5c33b720; the limit replaced)

The guest of `crates/base-server/tests/mapped.rs` maps 22 areas of 24 MiB and unmaps every other page until it is refused, about 67,000 calls. It had a fixed limit of 40 s. On a 4-CPU host running as root it took 36 to 40 s and failed in some runs on every commit tried, back to before the watchdog change 2bce97c2; on another 4-CPU host without root it takes about 7 s, on GitHub's ubuntu-latest (4 CPUs, as root) 10 to 13 s in six runs of one commit. A failing run ended at 40.3 s with the guest silent (`...; 40.0 s; ""`). The case now runs until the guest ends and gives up only once the machine has made no system call for 20 s, so a slow host no longer fails it; it still has to end with `ok cuts: ... then refused`. Why the first host is five times slower is not found yet (open). To see it: `cargo test --release -p snowglob-base-server --test mapped a_program_that_cuts_its_memory_to_pieces_lives -- --nocapture`, which prints the time in its line `MAPPED cuts`.

## A TCP listener that was shut down before `listen` gave connections that weren't shut (28 and 29 December 2026, repaired with fb1cae47)

In the random sequences of `tests/native/test.sh`, about 1 in several thousand sequences differed: `shutdown` on a TCP socket that has no connection yet, then `listen`, then a nonblocking `connect` to it. The entry said 2005 on ours and 4 on Linux; it is the other way round (in `seq.py`'s output `N:` is Linux): Linux gives each new connection the listener's ended directions. With the sending side ended the caller reads its end at once (`poll` 2005), and the accepted socket refuses to send (EPIPE); with both ended, what the caller then sends is answered with a reset. Ours gave a whole connection. It isn't rare and doesn't depend on time: every such sequence differed, but the generator seldom makes one. Repaired in `sys_connect` (`crates/crystal/src/net.rs`), with sequences #368 to #370 of `sockets/seqs` recorded on Linux; seeds 233083114 and 7, 20000 sequences each, now differ in none. The sequence of 28 December (`poll after send`) wasn't kept, so whether it was the same isn't known. Not changed: a connection from outside the machine to such a listener still comes as a whole one; no test sends one.

## Machines stored before their answer can still hold every slot (28 December 2026, store-turns, open)

Since `may_store` (crates/base-sched/README.md), a machine that ran unseen is stored with at most every slot but one, and a neighbour
of another key waited 471 to 618 ms in `memory.py` instead of 6.8 s. A machine that somebody asks about is stored before the answer
(`show`, and the end of a command), in the request of whoever asked, and doesn't wait for a turn: the answer may not come before
its state is on the disk (`a_store_that_waits_for_its_turn_loses_nothing_answered`). So one key with as many requests at once as
there are slots, each for a large machine that was not stored yet and whose pages were sent to the disk, could still hold all slots
for seconds. Tried once and not reproduced: `memory.py --seconds 90` with the attacker's copies ending at once after writing,
without `sleep 60` (974 commands ended): the neighbour's slowest command took 460 ms. Those copies are thrown away at the end, and
nothing of them is stored then. Still to try: copies that stay (`fork` with names, then `exec` on each, four clients at once)
while their pages are on the disk. What would close it: let a request that has to store wait for a turn without holding
its slot, or store unseen machines before they are sent to the disk.

## Store `tree`: a cut and one damaged block give an older state three times as often as on 26 December (28 December 2026, main c4f9cabc, open)

`tests/power.rs`'s `one_thing_is_damaged_as_well` (ignored in the suite): 1,216 of 607,327 disks came up in an older state without a word, seeds 1 to 3
(340, 493, 383). [STORE.md](STORE.md) gave 172 of about 337,000 for d69efc8. The damaged block was always in `data` or the log,
never `SUPER` or `END`; at the cut a rewrite of the log was under way in 904, a write of `SUPER` in 284. Not known why it is more: `tree.rs` and
`power.rs` changed since d69efc8 (among them 9f0268ff and 830af164), and the old run's number of rounds isn't written down. The test doesn't build on
older main, so there is no comparison on main. `tree` isn't the default store. Reproduce, from `snowglob/`, about 6 minutes a seed:
`POWER_ROUNDS=20 POWER_WRONG=1000000 POWER_SEED=1 cargo test --release -p snowglob-storage --features tape,native --test power -- --include-ignored one_thing_is_damaged_as_well`.
Next: the same on d69efc8, and between it and c4f9cabc by halves.

## The power-cut search counts what D2.1 excuses as wrong (27 December 2026, 5a369f5)

`SNOWGLOB_SEARCH=40` with `disk::search::power_fails_at_any_moment_delta` (and `_delta_pages_kept`) fails: in the cases "cut and one thing damaged"
12 of 8457 are wrong in `delta` (the run with pages kept was stopped before its end). Each is a change that was told and is missing, or a deleted session that is back,
without a refusal, with the damage in the newest pages of the log; the first of what is missing was told 0 to 30 ms before the cut. The contract's D2.1
([STORAGE_CONTRACT.md](STORAGE_CONTRACT.md)) says that damage with a crash can't be noticed before a witness is durable, which the engine writes at most
half a second after a change was told. So these are D2.1's cases, and the search expects D1 of them. With only a cut, and with only damage, 0 are wrong.
As many with three faults planted in files.rs, which don't touch this: 6 to 11 in `delta`, 11 to 18 with pages kept. On main itself not run with 40 rounds; without `SNOWGLOB_SEARCH` (a few rounds) the test passes. "0 ms old" is the search's own measure (from the first told change of what is missing to the cut); nobody has
yet checked in a recording that no witness was durable. Reproduce: from crates/base-server, `SNOWGLOB_SEARCH=40 SNOWGLOB_SEARCH_SEED=1` and the test by its exact name,
after `cargo build --release --workspace --bins --examples`; round 19 of `delta` is one: "g1003 is older: without [1013]", zeros in wal-000000000015f1ca, page 4,
0 ms old. Repair in the search: excuse a loss younger than the witness, or look at the witness, and count those cases apart.

## What a crash takes back (25 December 2026, commit 84e90c5)

**What a crash takes back from clients of a service** that doesn't call `fsync`, in the default `delta`: up to 30 s of a busy machine's work, up
to 300 s of a quiet one (less than 10 ms of CPU time). Reproduce: not written down.

## Damaged files in the data directory are often not noticed (25 December 2026, commit 65f517c6)

(`replay`, a third way to store, is gone since.) Files of a stopped server were damaged on purpose, 20 times for each kind. Bad end: it starts without acknowledged work and doesn't say so, or with a
deleted session back, or refuses but leaves new files behind. After 60 honest crashes, killed again during the start, everything was right.

| Kind of damage | `delta` (default) | store `tree` | `replay` |
|---|---|---|---|
| a flipped bit | 16 of 20 | 1 of 20 | 6 of 20 |
| a file cut short | 12 of 20 | 10 of 20 | 4 of 20 |
| 4 KiB of zeros | 12 of 20 | 5 of 20 | 6 of 20 |
| two blocks exchanged | 12 of 16 | 2 of 2 | 4 of 14 |
| one block, or a whole file, of an earlier state | 40 of 40 | 32 of 40 | 9 of 40 |
| a file missing | 11 of 20 | 5 of 20 | 2 of 20 |
| two damages at once | 11 of 17 | 5 of 17 | 8 of 17 |
| **All** | **114 of 153** | **60 of 139** | **39 of 151** |

The table is from before the repair. With it: `delta` 0 of 480, store `tree` 30 of 139 (the state of 65f517c6 with the first part of the repair), `replay`
3 of 148. What the start can't read is refused by name, and a session whose file is lost answers 409 instead of being an empty machine.
Since then `tree` is as good as the default, with the same damage for both and three kinds more: arch/hosts/damage. Still: keep the data directory on storage that checks its own data (ZFS, btrfs, a checked RAID), and restore a backup
as a whole, never single files. Method: `snowglob/arch/faults/report.md` on a branch since removed.

## Many copies on one server (25 December 2026, commit 2890a88)

Found with idle Postgres servers of 1 GB each on 4 CPUs and 16 GB, store `tree` (the restart also with the default store: 10.5 GiB and 14.5 s); scripts in `snowglob/bench/demos/pg100` on a branch since removed.

* **A restart loses the sharing of copies.** Repaired on 2 January 2027 (issue #176, store `files`, #363): pages read at a start are shared by
  their contents — one frame for each distinct page of a key, however many of its sessions and copy points name it, and compared byte by
  byte before a page is shared; never between keys, as a page counts on one — so copies keep across the restart what they shared while running, with the usual copy-on-write when one of them writes.
  Before, each file read gave its pages frames of their own. Since 31 December 2026 a session of the default store keeps its pages on the
  disk until they are looked at (`ImageFile::read_cold`); a template file larger than `--image-in-memory-mib` still does, a smaller one is
  read whole. A page that two sessions' files have is read from one of them; when that one is deleted or replaced, it is read from the
  other, so the deleted file is gone at once. Pages of a template file that stay on the disk are not shared by their contents. The next checkpoint takes those pages over into its file and
  closes the one before, all of them or none. None, where a copy has one that is in no newer file (the original changed it since or was
  deleted, and it belongs to the copy point, which no session stores again): then the old file stays open without a name until such pages
  were read or nobody needs them, and a later checkpoint takes the rest. However many checkpoints follow, that is at most one such file
  for each session that was read back at the last start: one descriptor, and its size on the disk, which counts on the key's share
  (`--key-stored-mib`), not on the session's own (`--session-stored-mib`).
  The figures of the introduction above are from before the repair. Measured after it, with the scripted guest that keeps its files' pages
  (`copies_across_a_restart_measures` in `crates/base-server/tests/server_store.rs`, one run each, 5 CPUs): 50 copies of one machine
  with 4 MiB of files, 4352 KiB of live frames while running against 4356 KiB after the restart (213,660 KiB before the repair); 350
  copies with 1 MiB, 1280 KiB against 1284 KiB (364,548 KiB before); the start took 1.4 s and 2.0 s against 1.3 s and 2.2 s before. With
  real images the saving is the same mechanism but was not measured again (needs `SNOWGLOB_REAL_DATA`). The `tree` store has its own
  reading path and is unchanged.
* **More running guest processes in all machines together than the host allows confined processes, and everything gets slow.** Each needs a confined
  process of the host. Machines that rest keep theirs up to three quarters of what the host allows (the server says how many at its start: `at most N
  confined processes`, fewer with a low `ulimit -n`, `ulimit -u` or `pids.max` of the control group, such as `TasksMax` of
  packaging/snowglob.service: each takes a thread for each CPU of a session and one more, and a quarter stays for the rest; where
  a limit can't be read, 1,024 as before); beyond that the one that rested longest gives way, so when more take turns than fit, all are rebuilt
  all the time. Until the repair of issue 175 that was at most 1,024, whatever the host allowed: with 5 sleeping processes per machine a command took 14 ms
  at 200 machines, 520 ms at 250 and 6.4 s at 300, with 12.8 GiB free (one run each, 25 December). On 2 January that didn't show any more, on main before
  the repair either: 300 such machines on 4 CPUs of a 16-core host, commands to each in turn, 7 ms (p50) and 14 ms (p99) on both sides (one run each).
  Nothing is lost; commands and connections may run into their time limits. Count processes, not machines.

## Tests with time limits of their own can fail with many jobs at once (26 December 2026, commit not recorded)

Memory for 20 jobs on 4 CPUs is not CPU time for 20. A project whose tests allow a program 10 s to start had one test fail in 6 of 20 jobs, none in Docker: with 20 at once a start costs 1.5 times as much processor time here.
With 8 at once none failed. snowglob can't know such limits: start no more jobs at once than they allow, about 2 for each CPU.

## Steps of `check.sh full` that fail on main as well (27 December 2026, 2df64cb0, open)

Another step fails on main (31 December 2026):

* `restricted`: the case "no /proc: stops and says why" expects "/proc is needed"; the server says "could not shut the
  descriptors inherited across the start: ... No such file or directory". It still stops with status 1, so the message is wrong,
  not the refusal. 3 runs of 3. Reproduce, as root: `scripts/restricted.sh target/release/snowglob`.

One more step of `check.sh full` failed on another host (4 CPUs, 15 GB), the same way on main 8667aff7 and on
797ff74e, run alone on both:
* `memory`, case "one fill": "Linux had to end nobody FAILED", "and was told why FAILED", "Linux would end a guest's process before the
  server FAILED". Reproduce: `scripts/check.sh full --only memory`. (28 December: the first two hold in every run since; the second
  was the check's, see below.)

## One customer who fills the memory could cost another one a command (26 December 2026, commit 51f7cdaf; repaired with dea16571)

On a host of 1,536 MiB, 50 machines of one key wrote 96 MiB each as fast as they could. In 4 of 11 runs one small command of another key ended with 137 and
"the server is short of memory at the moment"; in one run Linux ended 48 processes. The server itself and the neighbour's programs went on. Before this commit
the same attack ended the server. `--key-memory-mib` lowers the risk: a key with a limit of its own can't get that far. After the repair 10 of 10 runs pass (see below, "Under an attack on the host's memory").
Test: `packaging/memory.py SNOWGLOB`, several times, with 6 GB free in `/tmp`.

## Store `files`: a whole session could be lost after a power cut (until 26 December 2026; repaired with b9cd85f7)

A checkpoint is frozen at one position and written later. If the power failed when its file was durable but the log ended with a state that still named a page
the checkpoint had renumbered, the start found no page of that number and reported the session as damaged: lost, with all that was ever acknowledged. Loud, not
silent. Found by the search in arch/storage, 2 times in 200 recordings with 30 cuts. Now a checkpoint gets its name only once the log is durable up to the
newest state of the session. Test `a_checkpoint_counts_only_with_the_log_that_goes_with_it` in `crates/base-server/src/keep.rs`.

## Store `tree`: many files needed a large store (26 December 2026; repaired the same day, commit not recorded)

What describes the files of all machines went through the log, which has a 64th of the store and must hold it twice. With a store of 7 GiB the 14th machine with 100,000 files of its own got
`507 this could not be stored`, and then the others too; with 5.5 GiB, three machines and five copies. Nothing acknowledged was lost. Now a description of 64 KiB or more is cut into parts that are kept as pages, and only the parts that
changed are written ([STORE.md](STORE.md)). Repeat with many.py; tests `many_machines_with_many_files_each` and `what_describes_the_files_of_a_guest_counts_too` in `crates/base-server/tests/real.rs`.

## Store `tree`: one outdated read could cost acknowledged data (25 December 2026, commit f9de542c; repaired on 26 December)

Simulated disk only (`tests/disk/each.rs`): if a single read returned what was there before the last write and the power failed later, a session lost
acknowledged records or a copy was gone, at 3 of 261 places in one sweep and 3 of 126 in another. The cause: at a start the contents of the last stored
states are read, since a loss of power may have cut them off. If one answer was the old one, the last batch was taken for such an interrupted write and left out
without a word, and what was stored next was written over it. Now `SUPER` and `END` say which contents were there, and bad news is read twice ([STORE.md](STORE.md)).
Repeat with `SNOWGLOB_DISK_CASE="Stale N 1"` for N from 1 to 480 and the test `each_call_to_the_disk_fails_tree`.
This and other faults that lost acknowledged data after a crash or with a damaged block are repaired; the search for more goes on. Until it has ended,
**don't choose `--store tree` for data that matters**. The default, `files`, was looked through for the same faults and doesn't have them. (It had another one, found on 26 December and repaired with b9cd85f7: see "Store `files`" above.)

## A program with several threads can get memory that is still in use (24 to 26 December 2026; repaired with ff783107)

If one thread makes many small areas of memory while another gives back a wide range, the kernel's pool for small mappings can hand out memory that another thread still uses. Nothing is reported: data can be overwritten. A test made for it
(`poolstale`) finds it in every run on 2 and 4 CPUs, and not with the repair. Versions from 92b72187 (24 December) to before ff783107 have the fault. It needs a program with threads that calls
`madvise` (`DONTNEED` or `FREE`) over a range that also covers memory next to its own. **The memory is always the program's own:** in 5 runs of `pk whose` no word of another process or another machine, neither old nor in use; with pages that
aren't wiped, planted, the same test finds both. Not covered by a planted fault: two machines on one page at the same moment.
**Correction:** until 05:35 UTC this entry spoke of a crash (5 of about 34 runs). Those crashes came from the test, which gave back its own thread's stack; Linux crashes there too.

## Under an attack on the host's memory a neighbour could lose a command (26 December 2026; repaired with dea16571)

Machines that fill all memory on purpose (`memory.py`, fill): in 4 of 11 runs one command of a neighbour was ended for lack of memory, in 1 of 11 Linux itself ended 48 processes. On 344f0815 the same attack ended the server in 3 of 3.
With the repair 10 of 10 runs pass and no neighbour lost anything; the server's memory reached 1,176 to 1,273 MiB. Ten runs without a loss still leave room for a rate of up to 26 % (95 %), so this is "not seen any more", not "impossible".

## PostgreSQL may write a little slower than before the big step (26 December 2026, against 344f0815)

Two measurements said 5 % (0.949 and 0.952 of the speed of 344f0815, 15 and 25 rounds). **Correction:** two later ones, with twins of the same build beside it, don't confirm that: 0.999 (0.972 to 1.025), and for the four
builds since then together 0.985 (0.959 to 1.000). A twin of the old build itself came out at 1.026 and at 0.971. So the loss is somewhere between nothing and 4 %, and no part of the step stands out.

## `memory.py`: in 20 s no attacker is told why (the check was wrong, repaired); in 90 s a neighbour waited up to 7.5 s (repaired with 38ac5f7d)

**28 December 2026, later (by us):** the check "and was told why" asked that some attacker hear "memory", but the server
promises less and keeps that: a machine that grows waits, and gets its memory once others are done; only whoever is refused or
ended hears the reason. Over 140 s (`packaging/memory.py`, 40 s and then 70 s for the last answers) all attackers' commands that
answered wrote their 96 MiB ("full"), none was refused. The check now asks what is promised: whoever was refused or ended was told
why ("whoever was refused or ended was told why", ok). The control without limits fails it too: 83 "Killed", 49 connections the
server closed. The first reading below took the check's window for the reason; it was the check's expectation.

`packaging/memory.py`, 28 December 2026, 4 CPUs, a group of 1,536 MiB as the host, 50 copies writing 96 MiB each, `fill`.
The same on main 43aeb77a and on 1daa7f72, alternating.

* **With the script's 20 s** every check holds but one: the server lives, Linux ends nobody, the neighbour is right and
  answered within 1 s (7 runs of all kinds, with and without `--multi`). "The attacker was told why" fails in every run,
  on main too. The 50 forks all succeed at once, then all 50 commands stand still for memory, as HTTP_API.md ("Memory")
  promises, and the answers are read while they still wait.
* **With `--seconds 90`** (3 runs on each side): the attackers are told, 507 "the server is short of memory, and the machines of
  this key use N MiB of it", in 4 of 6 runs (2 to 158 times); in the other two none was, one on each side. And **in every one
  of the 6 runs a command of the neighbour took 6.2 to 7.5 s** (main: 7.5, 6.2, 7.2 s; walls: 7.3, 7.2, 6.9 s), against the
  script's 3 s. Its answers were all right, and Linux ended nobody.

**Which side is wrong, in our reading:** for the first, the check's timing. The server keeps what it promises,
a machine that grows waits, and the 20 s are shorter than its rule of about a minute before it ends one. The 90 s runs
confirm that the reason comes, though not in every run. For the second, the server. A neighbour with a key of its own
waiting 7 s is what rule 5 forbids ("one guest or client can't stop its neighbours"). The 20 s runs never see it, because the
waiting only begins to bite later. It was the slot of a worker: at 30 s all copies are stored together, `late` after they ran
unseen, and storing them held all four slots (crates/base-sched/README.md). Repaired with 38ac5f7d: storing leaves one slot
free. memory.py now runs 40 s and allows a neighbour 1 s; after the repair 471 to 618 ms, and 504 ms over 90 s.

## A large session makes another large one wait as long as its command may run (open; 1 January 2027, #238)

When `--tenant-mib` is reached, one that stood still for memory for 5 s gets a turn against the one that went on longest, but only if it has at most a quarter
of what that one holds ([HTTP_API.md](HTTP_API.md)). So a small one beside a large session that never ends is done soon (#177): with `--tenant-mib 700`, one
session that rewrites 512 MiB with a limit of 60 s, and one that writes a file of 90 MB after 5 s, the small one took 12.2 s (p50 of 5, 13.2 s the most) instead
of 62.1 s (`crates/base-server/tests/turns.py`). Two large ones don't change places: each change would write one of them to the disk and read it back, 512 MiB
every 5 s for as long as their limits allow, and neither would be done sooner (the first version of the turns wrote 8098 MiB for two limits of 40 s, main 863 MiB).
So the second of two large ones still waits until the first one's time limit ends, and whoever sends the command chooses that. One that grew large only after
it got its turn is not sent away again for the other. A machine on the disk comes back only if its key may have more once it is back: while another key has
anything in memory, a key may hold at most 4 times what is left, so beside another key a large one can stay on the disk longer than the memory for all
would need; after a minute with nobody else working it comes back all the same, as before.

## A socket whose connect was refused says it has a port, once under load (repaired; see below)

`getsockname` of a TCP socket that was never bound, after a `connect` that was refused and a `listen` that failed: Linux says `0.0.0.0:0`, we said
`0.0.0.0:` with a port (0xe0), so a field invented. Seen once on 27 December 2026 by the random sequences (`SEED=100219516`, 3,000 of them) in a
hostile quick run on a branch since removed, while filter captures and builds ran beside it. Not reproduced in 8 runs on main e6eaa011 and on that
branch, 4 each, alternating: so maybe a race between the refused connect and its answer, and nothing that the branch changed. The sequence, as input for
`tests/native/sockets/seq.c`: `sock 3 2 1 0`, `connect 3 0 1` (ECONNREFUSED), `listen 3 0` (EINVAL), `name 3 0`.

**Investigation (issue #229):** On Linux 6.18.62 the `getsockname` part does not reproduce: after a refused blocking connect Linux also reports
`0.0.0.0:` with the ephemeral port of the attempt, not port 0; snowglob already matched that. What did differ is `listen`: snowglob refused it with
`EINVAL` after any `connect` attempt because the `CALLED` flag was set before the listener lookup, where Linux 6.18.62 lets `listen` succeed after a
refused blocking connect and after a non-blocking connect whose refusal has been reported (by a second `connect`; reading `SO_ERROR` alone isn't
enough), and refuses it while a connect is under way (`EINPROGRESS`) or is connected. Repaired in `sys_connect` (`crates/crystal/src/net.rs`): the
`CALLED` flag is cleared when a blocking connect is refused and when a non-blocking connect's refusal is reported. Test: `refused_connect_port` in
`crates/crystal/tests/abi.rs`, which runs the same program natively and in snowglob. The eight lines of sequences #8 to #12 of
`tests/native/sockets/seqs.want` that recorded `listen -> EINVAL` after `connect -> ECONNREFUSED` weren't what Linux says: Linux 6.18.62 and 6.8.0
both let `listen` go on there, so the lines are updated, checked line by line against `seq.c` run natively (with `nsrun`) on both.

After a connect that **succeeded** and a `connect` with `AF_UNSPEC` that ends it, `listen` was still refused: repaired with #278 (test:
`listen_then_connect`), and sequences #13, #21 and #24 of `seqs.want`, which recorded `EINVAL`, corrected. They came from a host whose kernel was
changed to refuse both turns (found on a cloud machine's 6.18.44): Linux 6.8.0 and 7.0.0 let both go on. On such a host `refused_connect_port` fails.

## Buffers that end early: bytes sent too many, or lost, without a word (repaired on 25 December 2026 with 1c3ddfb0)

* `sendto` with a length of -1 on a pair of unix sockets returns 5 for a buffer of 4 bytes and sends what lies behind the buffer; Linux answers EFAULT. The
  bytes are the program's own, nothing of others is reached.
* A datagram that is read into a buffer whose end isn't mapped gives its first bytes, and the rest is lost; Linux answers EFAULT.
* `read` and `pread` of a file just opened had a fault of the same kind (fa42ddce).

Only programs that pass a wrong length or buffer meet these. All three are repaired; versions before that have them.

## A limit on the size of files doesn't hold for every call (repaired on 25 December 2026 with 1c3ddfb0)

Before 1c3ddfb0 `RLIMIT_FSIZE` (`ulimit -f`) held for `write` only: `sendfile`, `splice` and `copy_file_range` write past it, and the program gets no SIGXFSZ. The limits of the
machine and its disk aren't touched by this.

## Not all memory counts towards the limits (25 December 2026, most of it repaired with 1c3ddfb0)

* Before 1c3ddfb0 a guest could make our kernel remember signals, timers, filters, watches of files and the text of `/proc` files without a limit in bytes; by calculation up to 20 GB for
  one kind. Now each kind may take 1/16 of the machine's memory on top of its limit.
* Descriptor tables, long group lists, mappings, processes' long arguments, undo entries, waits and terminals are charged to the machine since 26 December 2026. **Measured: a
  hostile guest that holds all it can of every kind at once, in a machine of 64 MiB with the default of 1,024 processes, makes our process grow by 99 to 105 MB and the host by 109 to
  115 MB** (five runs, 60 MB counted against the limit; `arch/conformance/results/outside-review/k2/k2-everything.c`). The largest part that nobody is charged for is the sources of
  mounts: 8,156 of 4,000 bytes each in that run. `--tenant-mib` still counts guest pages only. **Give the server a memory limit of its own** (cgroup, `MemoryMax`).

## Signal-driven I/O is there in part (31 December 2026, issue #221, open)

`O_ASYNC` by `F_SETFL` or `FIOASYNC` on a pipe, a FIFO or a socket sends `SIGIO` to the owner of `F_SETOWN` or `F_SETOWN_EX` as on Linux,
plain or, after `F_SETSIG(SIGIO)`, with `si_fd`, `si_code` and `si_band`; who may be told is as Linux's `sigio_perm`. What differs:

* `F_SETSIG` with any other signal is refused with `EINVAL` (Linux queues it once for each event, and falls back to `SIGIO` when the queue is full).
* On a terminal, its master, inotify or what the host takes in, turning it on is refused with `EINVAL`; Linux tells them.
* Sockets: the reason is `POLL_HUP` when the socket is shut in both directions and `POLL_IN` for anything else that it can read; a peer's
  `shutdown(SHUT_RD)` gives a `SIGIO` where Linux sends none; a TCP connect that completes sends no `POLL_OUT`; a reader blocked in `recv` is
  told too, where Linux leaves it out (`SOCKWQ_ASYNC_WAITDATA`).
* The owner is kept by number: after it ended, a process that gets its number is told, if it may be. Linux keeps the process itself.

Reproduce: `crates/crystal/tests/guest/sigio.c` compares what is done with Linux; `sigio_refused.c` shows what is refused.

## Differences from Linux that nothing says (26 December 2026, commit not recorded)

* `TCP_CORK` does not hold data back, and there is no `TIME_WAIT`: a port is free at once.

Reproduce: not written down.

## Pausing the server kills busy programs (25 December 2026, commit 2890a88)

Native engine: stopping snowglob's processes and letting them go on (`docker pause`, Ctrl-Z and `fg`, `SIGSTOP`) ended every program that was busy, and in
rare cases a call was done twice. Repaired. What is left: whoever stops only
the confined child processes for longer than about 300 ms, while the server itself runs on, ends their programs with 137. Versions before
train 3b of 25 December 2026 have the fault; don't pause them while programs run.

## The server keeps memory after a peak (25 December 2026, commit f5560c4d with three repairs that are on main since 8092d712)

After a few minutes of mixed load, and after every machine had been deleted, the server still had 138 to 140 MiB of private memory (4 minutes, 3 runs); 20 MiB
after a restart. It is free memory that the C library keeps at the end of each thread's heap and that `malloc_trim` doesn't return; the next peak uses it again.
The limit by calculation is 32 heaps of 64 MiB, 2 GiB; never seen. Fixed limits help but cost 7 to 13 % on copies or uploads. Until then: plan for it, or
restart the server. Everything that was tried: `heap/README.md` in `snowglob/arch/realrepos` on a branch since removed.

## Large images: what wasn't tried (25 December 2026, e8f5570d)

Images may have up to 32 GiB unpacked, and `snowglob image load` takes them from a file (4 GiB is the limit with `--multi` and `--demo`). One of 4,200 MiB is in the
tests. Not tried: 32 GiB, 2,000,000 files, a disk that fails or memory that runs out while a running server reads one, power loss, store `tree` after a kill.
`docker save app | snowglob image load -` works since 1c3ddfb0.
With `--multi` each customer has a server and a data directory of its own: load an image with `--tenant NAME`. One loaded without it is seen by nobody.

## A damaged stored machine that hung our kernel, once (25 December 2026, before 5d1c0e0)

A record with one byte changed (0 to 1) was accepted, and what followed didn't end. Seen once in about 60,000 damaged records, with the native engine, on
the state before 5d1c0e0 (`SEED=1798187626876481665 FUZZ=160`; the seed alone doesn't repeat it, since the machine is a little different each time). Cause not
proven. Suspected: process 1 got a parent that didn't exist, its next child got that number, and following the parents went round in a circle. That is
refused now, and a circle would end the process with a message. Since the parents are looked at it was not seen in 290,000 records.

## The probe of a worker's walls ended early, once in a while (27 December 2026, on main d7df8cc; repaired with cc5cd266)

`mote-cpu`'s `native::tests::a_worker_cannot_reach_the_host_or_another_tenant` failed once in `cargo test --release --workspace` on main d7df8cc,
with every other suite running beside it: "the probe reported seven errnos: ... UnexpectedEof" (crates/cpu/src/native.rs:3118). The probe
ended before it wrote its answer, so the test saw no answer, not a wall that gave way: a wall that gave way is a wrong errno in a whole
answer. The same test passed in the next whole run (on 3b4eb6f), and three times alone. It is in `snowglob-dome` now
(`stub::tests`, crates/dome/src/stub.rs). The cause was the test: its child puts a socket on
descriptors 1 and 6, and when a test beside it held one more descriptor, 6 was the probe's own program. To reproduce it without the repair: `3</dev/null` for the test program.

## The server's tests don't find their programs with cargo 1.100 (27 December 2026, on main d7df8cc)

Under cargo 1.100, whose test programs lie in a new build directory, 113 tests of the server failed on main d7df8cc, all because they
could not find `examples/fakeserve` and the other programs they start. With the toolchain the repository names (packaging/toolchain,
1.97.0) all pass. Use that toolchain (`rustup override set 1.97.0` in snowglob/) until the tests look for their programs where cargo puts them.

## Others

| Where | What | Seen |
|---|---|---|
| files written by an agent | Python runs the **old** code if a `.py` file changes to another text of the same length within one second (27 of 30 tries, natively too): `.pyc` files are checked by whole seconds and size. Fast edits hit this; `write_file` could delete the matching `.pyc` | worker "agent" |

`python/kernel.patch` (keeping a started Python as an image inside the machine) is not applied on purpose: it changes the format of saved state, and the
architecture is not settled.

## Route netlink: what is refused or answered with less than Linux (1 January 2027, issue #298, by decision)

Requests that are too short, lack what names their object, or name a device that isn't there get the error numbers of Linux (`nl_errors.c`
in `crates/crystal/tests/guest`). Not matched:

* The contents of attributes aren't checked. One of a wrong size gets `ERANGE` on Linux; here it gets another error, or none where a
  link is asked for. A type with the flag for nested attributes isn't recognised.
* `RTM_NEWLINK` with a negative index gets `ENODEV` or `EOPNOTSUPP`, where Linux gives `EINVAL`.

These would take the feature behind them, not another number:

* A well-formed change that ours doesn't make (any but lo up or down and 127.0.0.1/8 on lo) gets `EOPNOTSUPP`, where Linux makes it or
  names what is wrong with its contents. So do all kinds above 47 (neighbour tables, rules of other families, name spaces, statistics), IPv6
  addresses, and asking for one route or neighbour.
* Lists of routes, neighbours, rules and queueing are empty. Linux has the routes of lo once it is up, and its three default rules.
* An answer that finds the queue full ends the send with `ENOBUFS`. Linux takes the send, drops the answer, and says `ENOBUFS` to the next `recv`.
