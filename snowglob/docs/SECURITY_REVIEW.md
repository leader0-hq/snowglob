# Brief for an independent security review

For a reviewer who has not seen snowglob before. It says what the system is now, what it must protect, what each boundary
rests on, and where we think it is weak. It replaces the earlier brief, which described the RISC-V engines, the compiler and
its verifier — all removed in December 2026.

**How this was written.** First by reading the code of 25 December 2026. Then, on 29 December 2026, every point of §3 and
§5 was checked again against the code and tests of the main branch at 4e64370: each says whether it is open or repaired, and
names the test that shows it, and its control where it has one (a switch `PK_*` that takes the protection away, with which the
test must fail). Every claim is *by reading* unless it says otherwise, and "covered" means a test exists, not that it passed.
Where something was run for this page it says so; a point that the code and its tests don't decide says that too. Paths are
relative to `snowglob/`. Symbols drift; search for them.

**Status.** No full review has been done. Two outside reviews of December 2026 have been worked off point by point; §5 says
what of them is still open, and agrees with the open rows of `SECURITY_FINDINGS.md`. Strangers' code is not to be run until a review
is done and its findings fixed. Our present advice is to run only trusted code on the native build; §1 fact 1 and §5 say on what
that advice rests, and that it is advice, not a proven limit.

## 1. The system in one page

snowglob runs **unmodified amd64 Linux programs directly on the processor**, at close to native speed, without a hypervisor,
without KVM, and without root. Each program runs in a **confined host process**; every system call it makes is caught and
answered by **snowglob's own Linux kernel, written in safe Rust, running in user space** — never by the host. A machine (its
processes, memory, files, sockets) is an ordinary Rust value whose whole state can be copied in milliseconds, so a
session can be forked, checkpointed or rewound cheaply. The two uses are sandboxes for AI agents and databases
forked for tests.

```
HTTP client -> [front] -> broker (one per tenant): snowglob's kernel, safe Rust
                            |  shared 32 KiB page  ^  syscalls caught (SIGSYS / seccomp notify)
                            v                      |
                       worker processes (one per guest process): the guest's own machine code
                            |                      |
                            +-- host page table as TLB (Shadow) --+--> frames in one memfd (copy-on-write)
```

| Crate | Role |
|---|---|
| `flurry` | the native engine: runs guest machine code in a confined process, `Shadow` keeps the host page table as a large TLB |
| `dome` | the walls: the system-call filters and Landlock (`sandbox.rs`, `walls.rs`, `broker.rs`, `zygote.rs`), the list of calls that name another process (`others.rs`), and `stub/`, the code inside a confined process |
| `flake` | 4 KiB frames in one memfd; reference counts; copy-on-write `PageMap`, the basis of cheap copies |
| `crystal` | snowglob's Linux: system calls, address spaces, signals, sockets. Safe Rust, few `unsafe`, inside the broker |
| `fs` | in-memory filesystem and its on-disk encoding |
| `mold` | pulls and unpacks container images |
| `net` | the outbound-network broker (egress to operator-allowed hosts) |
| `base-edge` | the HTTP parser, keys, the door that waits for whole requests, and the `--multi` front |
| `base-server` | HTTP API, console, log, checkpoints, admission of sessions to memory (`pause.rs`), the outbound plumbing |
| `base-sched` | the scheduler of guests' turns |
| `storage` | the durable store, its contract (`docs/STORAGE_CONTRACT.md`) and a model of the disk for tests |
| `glint` | the server's log lines, with a limit |
| `seal`, `agent`, `pk` | sealed templates; the agent/CLI; process management and test programs |

**Three facts matter most.**

1. **The native engine's isolation rests entirely on the host kernel — by design.** A guest runs its own machine code beside
   snowglob's kernel and reaches the host directly through `mmap`, `futex`, `rt_sigreturn` and page faults. Both walls — the
   process boundary with its seccomp filter, and Landlock — are enforced by the host kernel, so **one fault in the host kernel
   defeats both**. Native code has never had a wall of
   snowglob's own in front of it: an instruction-rewriter that would strip every host-calling instruction was tried and stays out,
   because its rewriter changed results silently. The RISC-V software engine was a
   *separate execution path for another instruction set*, not a wall around native code; it and exact replay were removed in
   December 2026 — their removal did not take away any wall that native guests had. **Present advice: run only trusted code on
   the native build.** This is advice, not a proven limit, and it rests on two causes kept apart in §5: one **by design** — the
   host kernel is the sole backstop, and co-tenant timing is not covered — and one **open and fixable** — the open
   findings of §5.
2. **snowglob's kernel is host code.** A memory-safety or logic error in it is an error in the host process. It is safe Rust with
   few exceptions, and everything a guest hands it (registers, counts, the 32 KiB shared page, stored bytes) is hostile input.
3. **One broker process per tenant; one worker process per guest process.** The broker holds snowglob's kernel and is never
   shared between tenants. Without `--multi` there is a single tenant and no boundary between its keys.

## 2. Assets and attackers

Assets, by value: code execution in a broker or the front; host memory (keys, other machines, the broker's secrets); other
tenants' data; other sessions' data in the same tenant; API keys and sign-in cookies; durability and integrity of
acknowledged work; availability.

| Attacker | Controls |
|---|---|
| Guest program | all guest code, registers, memory and system-call arguments; files; the 32 KiB page it shares with the broker |
| Image author or registry | manifests, layers, archives, ELF files |
| Network client without a key | bytes on the API port and on exposed service ports |
| Key holder | everything the API offers in its tenant, including which image to pull and which hosts egress may reach |
| Another tenant | a guest and a key of their own on the same host |
| A server the guest talks to (egress) | the bytes of an answer, which a best-effort scan checks for the operator's secret |
| Someone who can write the data directory | out of scope as an attacker, but damaged files must fail cleanly |

## 3. Trust boundaries and what they rest on

### 3.1 Guest process to the host kernel — the two walls *(run for this brief)*

- **Seccomp.** The confined processes may make only the host calls on their lists (`dome/src/sandbox.rs`, lists `GUEST` and
  `PROCESS`, 37 and 62 names at 4e64370; the helper inside a worker has a filter of its own in `dome/stub/calls.h`, and `net`
  too). Everything else is killed or refused with the errno Linux would give.
- **No call names another process.** `kill`, `tkill`, `tgkill`, the `rt_*sigqueueinfo` calls, `pidfd_*`, `process_vm_*`,
  `ptrace`, `setpriority`, `sched_set*`, `perf_event_open`, `fcntl(F_SETOWN/F_SETOWN_EX/F_SETSIG)`, the owner `ioctl`s,
  `SO_PEERPIDFD`/`SO_PASSPIDFD`, and a `pidfd` opened through `/proc/<pid>` are all refused — processes of the same user are
  other tenants' kernels. `fcntl` is a six-command allow-list that excludes the signal-owner commands by name. Workers are
  interrupted and ended by writing to pipes, not by signalling a pid. The enumeration lives in `dome/src/others.rs::ways()`
  and the walls are checked by `nothing_is_done_to_others_by_the_back_door` and `no_other_by_number_call_reaches_a_neighbour`
  (`dome/src/sandbox.rs`), with controls (without the walls both a neighbour and the test's own child are reached). Both
  pass on Linux 6.18, run again for this page at 4e64370 (with `each_part_takes_its_own`, Landlock version 7). `sched_getaffinity` and `sched_getscheduler`, once a gap (F1 of the first outside review), are in the
  enumeration now (`others.rs`), and the filters allow them only with pid 0 (`sandbox.rs`, `broker.rs`).
- **Landlock** is the second wall and, from ABI 6 (Linux 6.12), also scopes signals and abstract sockets; `/proc` is narrowed
  so a confined server sees nothing about other processes. Below ABI 6 only seccomp covers signals and abstract sockets.
  Without Landlock the server refuses to start unless `--allow-no-landlock` says otherwise. The flag covers only a kernel
  without it or with it switched off (`ENOSYS`, `EOPNOTSUPP`); rules that the kernel refuses, or a refused question for its
  version, stop the start with the flag too.
- **Known holes in the host kernel itself** (not snowglob's): calls 335/336 (`uprobe`/`uretprobe`) pass any seccomp filter on
  Linux 6.18; outside a probe they fault. A hole in `mmap` or `futex` reaches the host directly (fact 1).

### 3.2 Guest process to host memory

- The guest runs real instructions; its page table **is** the TLB. `Shadow` (`flurry/src/shadow.rs`) records what is mapped, the
  broker invalidates it exactly where it would invalidate a software TLB, and a fault fills it. A page may be writable only
  while its frame has one reference; every step that shares a frame (fork, clone, encode) clears write tags.
- Frame contents are overwritten at allocation, not at free (`flake/`): a reused frame is wiped before anyone else sees it.
- The guest can write its own shared pages directly; snowglob's kernel treats them as hostile and bounds every access.

### 3.3 Copies never affect each other

- All frames live in one memfd; a copy of a machine shares them copy-on-write until one side writes (`flake/`). A machine is a
  small record plus the pages unlike its template. Sealed templates are shared **within a tenant only** — a cache line a
  neighbour touched is measurable, so templates are never shared across tenants.
- Random seeds and clocks: forks of a template sealed after a program seeded its own generator repeat its randomness by
  design for `exact` forks; this is a documented property, not a bug, but worth a reviewer's eye.

### 3.4 Guest to its tenant's broker

- The worker and the broker share control pages of 32 KiB for each lane. **The broker reads a word once and never trusts it**
  (AGENTS.md rule 1): every offset and word there is hostile input checked at use. In this layout a guest cannot falsify
  its machine's log, because the log is the broker's and the guest never holds it.

### 3.5 Tenant to tenant

- One broker per tenant, each as the same host user, kept apart by seccomp (no call names a foreign process) and Landlock.
  The `--multi` front routes a connection to the right tenant's broker and the broker checks the key again.
- Memory (rule 5): a new session's first command waits until the host has about what its template's last sessions needed
  (`base-server/src/pause.rs`). Since 29 December 2026 a copy waits only for that less what it shares with its parent,
  counted in the parent just before the copy is taken (`Cell::expects`, `Msg::Fork`; tests
  `copies_of_a_large_machine_begin_at_once`, `four_copies_of_a_machine_at_rest_begin_at_once`). That is only the estimate for
  admission: what a copy then takes beyond it is held back as before (it stands still, or goes to the disk), and the shared
  pages stay counted once, for the parent. With `--multi` the tenants' limits together can still exceed the host (§5).
- Timing is **not** covered (N9): a guest reads the host clock and cycle counter and shares caches with co-tenants on a core.
  The per-tenant process is the unit; cross-tenant speculation cover beyond process isolation is out of scope for now. An operator can restrict indirect branch
  speculation for the processes that run guest code (`--restrict-branch-speculation`, off by default, OPERATING.md).

### 3.6 HTTP clients, keys and the front

- The HTTP parser is snowglob's own (`base-edge/src/http.rs`): bounded head, header count and body. Bodies above a small bound need a
  valid key first; all held bodies are bounded together; chunked bodies are decoded as they arrive.
- Keys are random, stored as SHA-256, compared in constant time (`base-server/src/auth.rs`); cookies count for changes only with a
  matching `Origin`. The front believes a tenant name in a cookie only with its own signed tag (outside review S1).
- Under `--multi` the front waits for a sign-in whose body comes in chunks or after `Expect: 100-continue`: up to
  `STRANGER_TIME` (2 s), only while fewer than half of its threads are busy, with one `100 Continue`, and 413 for a body too
  large (`base-edge/src/front.rs`, `http.rs`). Chunked sign-ins without `Expect` wait in the door, not on a thread. Tests
  `sign_in_with_expect_and_chunks_under_multi` and `front_and_server_read_a_request_the_same_way`; control `PK_SIGNIN411`
  (`a_front_that_does_not_wait_for_a_sign_in_is_noticed`). `slow_strangers_hold_up_nobody` (`server_sessions.rs`) keeps
  others' waits short under slow strangers, but sends no `Expect` sign-ins; run once with two such kinds added, a client with a
  key waited at most 3 ms.
- Unauthenticated endpoints exist (`healthz`, parts of the console); the optional `--socket` rests on file permissions.

### 3.7 Images and registries

- Digests are checked on every blob, manifest and layer; limits cover bytes, entries, layers and ranges, and unpacking has a
  time limit (`mold/`). Private and host-metadata addresses are refused after name resolution; credentials do not follow a
  redirect to another origin. Archives unpack into the in-memory filesystem only.

### 3.8 Durable state and damaged files

- What was acknowledged must survive a crash of the machine, the server and the host in the modes that promise it (AGENTS.md
  rule 3). The server's log and the store (`storage`) carry this; the store was cut at every point between writes over
  230,000 simulated disks with nothing acknowledged lost (real disks untested; not run again for this page).
- `--durability acked` (since 29 December 2026; chosen explicitly, never the default) stores as `delta` does, but what programs
  send (a service's answers, a stream's output, data to a server outside) goes out before it is stored, also after the guest's
  `fsync`: a crash can take back what a program's clients saw, usually the last second (`docs/HTTP_API.md`, "What a crash can
  take back"). What the API answers still waits for the store, a read of a file included (`acked_reads_only_what_is_stored`,
  `acked_shows_what_was_synced_before_it_is_stored`, `kill_9_loses_nothing_acked`; `a_store_that_waits_for_its_turn_loses_nothing_answered`
  runs with `acked` as well). A session says its mode in `durability`.
- Damaged or foreign stored bytes are refused and left alone, costing at most one session, not the server (outside review
  M1/K1). Checksums detect damage, not tampering; nothing on disk is encrypted or authenticated.

## 4. Every `unsafe` area

`crystal`'s logic, `fs`, `mold` and `net` are (almost) all safe Rust and treat their input as hostile. The concentration of
`unsafe` is the native engine and the memory arena.

| Area | Where | Stated invariant |
|---|---|---|
| **native engine** | `flurry/src/{native,shadow,procs,watchdog}.rs`, `flurry/src/{enter,place,regs,calls}.rs`, `dome/stub/*` | the worker's registers and pages are exclusively the engine's during a run; `Shadow` matches the real page table; the stub makes only the calls on its list |
| **mem: arena, slab, map** | `flake/src/*` | indices come from `alloc`; contents change only at reference count 1; nodes change only when exclusively owned |
| **kernel: guest copies** | `crystal/src/{kern,io}.rs` | the page is live and the length stays inside it; when a file is also mapped, data goes through a buffer so no slice overlaps (a copy that would overlap its page of the file stops: `apart` in `fs/src/lib.rs`) |
| **server: libc, descriptors, processes, sandbox** | `base-server/src/{serve,front,net,run}.rs`, `dome/src/{sandbox,walls,zygote}.rs` | async-signal-safe between fork and exec; structures match the kernel ABI |
| **store: buffers** | `storage/src/*` | owns its allocation; reserved before writing |

Under Miri (since 2 January 2027; `scripts/miri.sh`, step `miri` of `check.sh full` and the job `miri` of the night): the tests of
the `unsafe` code that makes no host call, with Stacked Borrows and with Tree Borrows, and faults planted that Miri must find: a
second reference to a CPU, and in storage's buffer an allocation of nothing, writes past its end, a byte read that was not written,
a layout given back that was not allocated, two buffers that own one allocation and a read through `&self` that writes while
another thread reads; the checksum instruction used without asking the processor; and getrandom asked for more than its array.
That is flake's frames, page map and slab on a heap backing, fs's codec, storage's buffer, checksums and log
records, and flurry's CPU slots, guest memory copies, address spaces and page tracking without a confined process; the script
lists each part it leaves out and why: system calls, memfd arenas, mmap and seccomp (all of dome), files, and tests too large
for an interpreter. Where an instruction has no meaning for Miri (`rep movsb` in `flake/src/raw.rs`, the cycle counter), Miri
runs a stand-in, and what the instruction does itself is not checked. Under AddressSanitizer, `scripts/sanitizers.py` (step
`sanitizers` of `check.sh full` and the night job `sanitizers`) runs the unit tests of flake, fs, storage, base-sched and
base-server, each by its exact name in a fresh process. ThreadSanitizer runs those of base-sched and base-server. Every skip is
named with its reason and printed at the end; a zero-test result, an unexpected `NOT RUN`, or any report fails the run. Leak
detection is off because arenas intentionally live until their process exits. AddressSanitizer sees what the compiler writes, not
what an assembler instruction does: the copies and clears by `rep movsb` and `rep stosb` in `flake/src/raw.rs` run under it
unchecked, so a wrong length or a freed page there is not reported. Planted use-after-free and data-race controls must
be found. GCC's trapping UndefinedBehaviorSanitizer instruments dome's freestanding C stub, whose own tests then run it. These
sets check the paths they execute, not every host call or every `unsafe` site. Each site of these areas, with the invariant it
rests on and where that is checked: [UNSAFE.md](UNSAFE.md); the boundaries and entry points: [THREAT_MODEL.md](THREAT_MODEL.md),
[ATTACK_SURFACE.md](ATTACK_SURFACE.md).

## 5. Known weaknesses and open findings

Two kinds of thing are kept apart here (per fact 1). **By design** bounds what the native build is *for*; it does not close.
**Open** findings are faults to fix. The open rows of `SECURITY_FINDINGS.md` are the same list, with what each can reach; the
letters (A, B, C) are the severities of the first outside review, where "A" is reachable by a stranger or customer, or loses
acknowledged work. Checked against main at 4e64370 on 29 December 2026.

**By design (not faults; do not expect these to close):**

- **The host kernel is the whole trust base of the process wall** (fact 1). Native guests touch `mmap`, `futex`, `rt_sigreturn`
  and page faults directly; a bug there defeats both walls. gVisor makes the
  same choice; it is accepted (N6), and it is the first of the two reasons the present advice is "trusted code only".
- **Timing between co-tenants** (N9). A guest reads the host clock and cycle counter and shares caches on a core with
  co-tenants; the per-tenant process is the unit, and no cover beyond it is claimed.
- **What a cooperating server outside can carry.** A server that cooperates with the guest can still pass a secret through
  the outbound network (`docs/NETWORK.md`).

**Open now** (faults; this is the second reason for the "trusted code only" advice, and unlike the first it is meant to go
away). Of the severity-A points that the 25 December version of this page named, none is open any more (see "Repaired"
below); points of the outside reviews that this page never named were not checked again for it. In 1.0, strangers
get neither `--multi` nor `--demo` (decided on 2 January 2027, for the two reasons named here).

- **Rows 1 to 8 of `SECURITY_FINDINGS.md`:** with `--multi` the tenants' limits together can exceed the host's memory (1); one
  log buffer for the whole server, without a share per session (2); the tree store's check of a change by instruction count
  (3) and its compaction on a full disk under its lock (4); a log whose first record is torn and whose `wal-end` is empty gets a
  new number (5); without `--public-url` the console's `Origin` check compares the host and not the scheme (6); a flood of
  unknown keys slows other tenants' sign-in of a new key (7); behind a proxy without a name service of its own, a well-known
  registry's redirects aren't checked locally (8).
- **Not decided by the code and its tests** (points of the first outside review that no test compares with Linux, and that
  were not run for this page):
  - K4, in part: the shifts by 32 and more in a filter program given in the X register (a shift by a constant of 32 or more is
    refused when the program is loaded, as Linux's checker does; by X the shift wraps at 32, `crystal/src/filter.rs`), and
    strict mode, which knows only amd64's numbers.
  - K8, in part: `boot_id` in copies of a machine.
  - K9, in part: mounts on `/proc/1`, a read-only remount while writable mappings are left, `dev` after 2^32 mounts, and
    `TIOCGPTPEER` with a private devpts.

**Repaired** (what the 25 December version of this page listed as open, and what shows it now):

- **Server** (S1 to S11 of the first review): repaired, with the tests of `base-server/tests/server_walls.rs` and
  `server_access.rs`; controls `PK_COOKIENAME` (S1), `PK_DEMO` (S2), `PK_TWICE` (S3), `PK_LANDLOCK3` (S11,
  `each_part_takes_its_own` in `dome/src/walls.rs`). The server and the front use what the host's Landlock has, and say at the
  start which version that is and what their rules handle (`the_front_and_the_starter_may_do_only_their_work`).
- **Filters** (F1, F2, F3, F5): repaired; `verify/filters/run.sh` and its planted faults, and the process-wall tests of
  `dome/src/sandbox.rs` (§3.1). What stays: the server's `connect` and `bind` reach any port, which it needs for services and
  images.
- **Outbound network** (O1 to O7): repaired; controls `PK_BROKERQUEUE` (O1, O2), and the five decisions of O6 planted once and
  each found (`SECURITY_FINDINGS.md` names the tests).
- **Storage.** D1 (the list of lost states forgot the oldest after 100,000, so `commit()` could say yes to one never stored):
  repaired, beyond the limit the two oldest stretches become one (`storage/src/staged.rs`, `Lost::add`); tests
  `a_lost_position_is_never_forgotten`, `a_state_that_was_never_stored_is_not_forgotten`,
  `neighbours_of_lost_states_lose_nothing`; control `PK_LOSTFORGETS`. D2 (`SNOWGLOB_STATE_ID` didn't cover `outbound.rs` and
  `dns.rs`): repaired, every writer of stored bytes counts without a list (`base-server/layout.rs`); test
  `base-server/tests/layout.rs`, which changes a writer in `outbound.rs` and in `net/src/dns.rs` and sees the number change.
- **snowglob's kernel.**
  - K2 (memory not counted): signals and timers, inotify's watches and queue, and filter programs are charged to shares of
    the machine (`crystal/src/kern.rs`, `filter.rs`); every other collection of a machine is either charged or bounded by a
    number, and `a_plain_collection_in_the_machine_does_not_pass` fails for one that is neither. Bounded by number and not
    charged, on purpose: open files, locks, semaphores, processes and threads.
  - K4, in part: `TSYNC` answers with the thread's number as the caller's pid namespace sees it (`self.vp`, `filter.rs`). By
    reading; no test compares a nested pid namespace with Linux.
  - K5: an event that a read can't deliver is lost, and nobody is woken for one dropped (`inotify_events` against Linux,
    control `PK_NOTEWAKE`); numbers of watches never shared (`numbers_of_watches_are_never_shared`). Closing an open file that
    was unlinked is reported to a watch on its directory as on Linux (`unlinked_close` against Linux, also with two descriptors;
    control `PK_NAMELESSQUIET`).
  - K6 (`clone`) and K1 (control messages): repaired, with controls (K6: `PK_CLONEPIDFD`, `PK_SPLITFULL`, `PK_MOVEFULL`, see
    `SECURITY_FINDINGS.md`; K1: `with_the_length_unchecked_a_short_control_message_is_noticed`, `PK_SHORTCMSG`).
  - K7: `MADV_DONTNEED`, `FREE` and `REMOVE` claim what they change; `follow.rs` (`flurry/src/follow.rs`) compares the mapping's
    rights before it keeps a translation (`allows`; `a_right_goes_that_the_mapping_does_not_give`,
    `a_right_that_is_gone_stays_gone_when_another_page_changes`).
  - K8, the rest: `mlockall(0)` (EINVAL), `utimes` with a million microseconds or with -1 (EINVAL), `ioprio_get` and
    `ioprio_set`, and `futex` wake with 0 (wakes one, as Linux): `odd_arguments` against Linux, control `PK_WAKEZERO`. Ports
    below 1024 and `setfsuid` are decisions.
  - K9, the set-id bits: a refused `write` (bad address), `truncate` to -1, `ftruncate` of a read-only descriptor, `chown` without
    the right, `fallocate` with an unknown mode and `pwrite` at -1 leave or drop the bits as Linux does, and so do a `chown` to
    the file's own ids, a write of 0 bytes, one of 1 byte and a `truncate` (`set_id_bits_after_calls` against Linux, control
    `PK_SETIDKEPT`).
- **Native engine and memory.**
  - N3, the watchdog that could ring the bell of the turn before: repaired (`the_watchdog_rings_the_bell_of_the_turn_it_holds`,
    with a control).
  - N5, `arch_prctl` with a bad address: four bad bases for `ARCH_SET_GS` and for `ARCH_SET_FS` are refused with EPERM and leave
    the base as it was, and `ARCH_GET_FS` and `ARCH_GET_GS` to a bad address say EFAULT, as on Linux
    (`arch_prctl_with_bad_addresses` against Linux; control `PK_ANYBASE`, with which the guest ends at the first bad base).
  - E1 to E4, the double hand-out of frames 0 and 1 and a full arena ending a tenant's other machines: repaired; tests in
    `flake/src/bits.rs` (`a_tiny_arena_gives_each_cell_to_one`, `a_full_arena_stops_only_who_asks`,
    `an_extent_on_an_empty_arena_is_counted_once`, the last with the control `PK_EXTENTLOW`).

## 6. Assumptions to challenge

1. **The host kernel as sole backstop.** Is one process per tenant, with 9–37 host calls and direct page faults, an acceptable
   wall for the code snowglob is meant to run? Where exactly does guest code reach `mmap`/`futex`, and what does a bug there give?
2. **Write tags and copy-on-write.** Is there a path from "frame has one owner" to "frame shared" that leaves a write tag? Look
   at every host call that changes memory without clearing tags, and at `Shadow` invalidation on fork/clone/encode.
3. **The control pages.** Is every field the broker reads from it bounded and never trusted on a second read?
4. **Tenants.** Do the front and broker read the same credential from the same bytes? Is template sharing really confined to
   one tenant, and is the timing leak between co-tenants acceptable?
5. **Images and snapshots.** Can an archive exceed its limits through holes, hard links or whiteouts? What does a decoder
   allocate before it refuses nonsense? Does ELF parsing cover what later code indexes without checks?
6. **Durability.** Can a crash between two writes, or a torn write, lose something acknowledged, in each promised mode?

## 7. Out of scope

- Hardware faults, physical access, the host's administrator or a host-kernel compromise **as an attacker** (but a host-kernel
  *bug* is in scope as the thing the walls cannot catch).
- A malicious writer of the data directory (but not clean failure on damaged files).
- A guest slowing its own machine; correctness of guest results unless it breaks isolation.
- `crates/lab`, `bench/`, examples and the client SDKs.
- Internals of dependencies (rustls, zstd, flate2, …); how snowglob uses them is in scope.
- Strangers' untrusted code at full speed: not claimed for the present state (fact 1).

## 8. Building and testing

Rust per `packaging/toolchain`, Linux, **amd64** (no RISC-V cross-compiler or qemu is needed any more; there is no JIT, no
verifier and no replay). From `snowglob/`:

```sh
cargo build --release --locked -p snowglob-base-server
cargo test --locked --workspace
scripts/check.sh fast            # formatting, lint, unit tests, licences, links
scripts/check.sh full            # all tests; --list shows the steps
```

Tests skip themselves when something is missing and say `SKIPPED` or `ignored`; `check.sh full` fails if a test could not run.
Most relevant to a wall: `dome/src/sandbox.rs` unit tests (the process wall and its controls, run for this brief);
`base-server/tests/server_access.rs` (`access_rules`, tenant isolation), `base-server/tests/server_crash.rs` (a crashing guest harms nobody); `crystal/tests/{abi,hostile}.rs`;
`mold/tests/*`; `net` broker tests; `fuzz/memmodel`. `SNOWGLOB_REAL_DATA` (server) and `SNOWGLOB_IMAGES` (kernel) enable the real-image paths.

## 9. Suggested order of work

| # | Area | Files | Why here |
|---|---|---|---|
| 1 | Host sandbox and start-up order | `base-server/src/{serve,main,front}.rs`, `dome/src/{sandbox,walls,zygote}.rs`, `dome/stub/` | the walls, and how much a later bug costs; start-up ordering (F3, O4) |
| 2 | Native engine and the page table as TLB | `flurry/src/{native,procs,shadow,watchdog,enter,place,regs}.rs` | the first wall now; `Shadow`, faults, write tags |
| 3 | Memory | `flake/` | small, mostly `unsafe`, the basis of copy isolation |
| 4 | Guest copies and the control pages | `flurry/src/guest.rs`, `crystal/src/{kern,io}.rs`, `dome/stub/{stub.c,pool.h}` | every guest→kernel transfer |
| 5 | HTTP, keys, front, egress | `base-edge/src/{http,door,auth,keys,front}.rs`, `base-server/src/{api,auth,front,net,outbound}.rs`, `net/` | reachable without a key; secret handling |
| 6 | Images | `mold/` | hostile input, safe Rust |
| 7 | Snapshots, log and store | `fs/src/codec.rs`, `crystal/src/codec.rs`, `base-server/src/{image,hub,stored,keep}.rs`, `storage/` | durability and damaged-file handling |
| 8 | Rest of snowglob's kernel and filesystem | `crystal/`, `fs/` | largest; sample `io`, `net`, `exec`, `signal` first |
