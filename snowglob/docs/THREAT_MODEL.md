# Threat model

For the independent review of snowglob, with [ATTACK_SURFACE.md](ATTACK_SURFACE.md) (where hostile bytes come in) and
[UNSAFE.md](UNSAFE.md) (every `unsafe` of the server and what it rests on). [SECURITY_REVIEW.md](SECURITY_REVIEW.md) is the brief that
these three pages serve; where they disagree, the code is right and the page is to be corrected. What is open is listed in
[SECURITY_FINDINGS.md](SECURITY_FINDINGS.md), and nowhere else. State of 1 January 2027, main at 670b5a8; paths are those below `snowglob/crates/`, as in SECURITY_REVIEW.md.

## What 1.0 claims

1.0 claims isolation for **your own code**, not for strangers' ([LIMITS.md](LIMITS.md#whose-code), the repository's `SECURITY.md`). The
code treats every guest as hostile all the same, and a break of a boundary below is a fault whoever wrote the program that breaks it.
The claim is smaller than the design for two reasons that [SECURITY_REVIEW.md](SECURITY_REVIEW.md) §5 keeps apart: by design, the host
kernel is the only backstop of the process walls and timing between co-tenants isn't covered; and the open findings.

## Assets

In the order of what their loss costs:

1. **Code execution in a process of the server**: the front, a tenant's broker (snowglob's kernel), the starter of image helpers, the
   outbound network's broker. Whoever runs code there holds what that process holds.
2. **The host beyond the server**: its files, processes, network and kernel, and the operator's network behind it (metadata services,
   private addresses).
3. **Other tenants' data** under `--multi`: their machines, files, sessions, keys and stored states.
4. **Other sessions' data within a tenant**: one copy's memory, files, descriptors, random numbers and time, as seen by another copy or
   by what it was copied from.
5. **Secrets**: API keys (stored as SHA-256), sign-in cookies and the front's key that signs tenant names, a registry's credentials, the
   operator's secret for outbound answers ([NETWORK.md](NETWORK.md)).
6. **Acknowledged work**: what the API acknowledged survives a crash of the machine, the server and the host, in each durability mode
   that promises it ([STORAGE_CONTRACT.md](STORAGE_CONTRACT.md)).
7. **Availability**: one guest or client can't stop its neighbours; what a guest can use up is counted and limited (rule 5 of
   CONTRIBUTING.md).

## Who the attacker is

| Attacker | Holds | Wants, typically |
|---|---|---|
| **A guest program** | all its machine code, registers and memory; every system call and its arguments; the pages it shares with the broker (control pages, 32 KiB for each lane) and the words of its helper; its files; the host calls that its filter lets through (`mmap`, `futex`, `rt_sigreturn`, page faults) | the host, the broker's memory, other machines; more than its share |
| **A tenant** (with `--multi`) | a key of its own, machines of its own, the API within its tenant | another tenant's data or keys; the front; more than its part of the host |
| **An API client without a key** | bytes on the API port (or `--socket`), and on the ports that guests expose; slow or half requests; many connections | a key, a tenant's name or existence, the host's name; the server's threads and memory |
| **An API client with a key** | all the API offers in its tenant: which image to pull, which hosts egress may reach (as the operator allows), files in and out, programs to run | what the above want, from the inside |
| **A registry, or whoever is on the way to one** | manifests, layers, archives, ELF files, redirects, a token server's answers | private addresses through the pull; the unpacking's memory and time; files outside the image |
| **A server outside that a guest talks to** | the bytes of an answer | the operator's secret in an answer it shouldn't see; the outbound broker's memory |
| **A damaged disk** | any bytes in the data directory: logs, stores, templates, key files | a wrong state taken for a right one; a crash of the whole server |

Not an attacker here: the operator, the host's administrator, whoever can write the data directory on purpose (damage must still fail
cleanly), hardware faults and physical access, the client SDKs. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) §7.

## Trust boundaries

Each boundary says who is on each side, what carries the bytes across, and what keeps it. The entry points themselves, with their
files, functions and tests, are in [ATTACK_SURFACE.md](ATTACK_SURFACE.md).

| Boundary | Across it | What keeps it | Rests on |
|---|---|---|---|
| **Guest → crystal** (snowglob's kernel in the broker) | system calls caught in the worker (SIGSYS, or seccomp's notification) and answered by `crystal`; guest memory read and written by the broker; words of the control pages | every argument and word is hostile and checked where it is used (rule 1); guest memory only through `flurry/src/guest.rs`; each word of the control pages read once (`Pages`); `crystal` has no `unsafe` | safe Rust and its checks; the proofs of `verify/edges`; `scripts/places.py` |
| **Guest → host kernel** | the host calls that the worker's filters let through, page faults, `rt_sigreturn` | seccomp (`dome/src/sandbox.rs`, `GUEST` and `PROCESS`; the helper's own filter `dome/stub/calls.h`), Landlock, one process per guest process, no call that names another process (`dome/src/others.rs`) | **the host kernel alone** (by design, [SECURITY_REVIEW.md](SECURITY_REVIEW.md) §1 fact 1) |
| **Worker → broker** | the control pages, the helper's answers to commands, messages on the link with the broker, the worker's pid | each word is hostile; a start comes from the process that the parent named (`SO_PASSCRED`); a worker that lies is ended alone; the pages a worker may map come from the broker | `flurry/src/{native,place,procs,enter}.rs`, `seal/src/calls.rs`; the helper's filter |
| **Front → worker** (with `--multi`) | connections handed over with their first bytes; what a worker says of its memory | a worker's words are clamped and take nothing of the front's; descriptors that come cut short are none; a gone worker is noticed | `base-server/src/front.rs`, `base-edge/src/front.rs`, `base-sched` (`split`) |
| **Tenant → tenant** | the front's routing of a request to a tenant; the host's memory; the data directory | one broker process per tenant (never shared); the front believes a tenant name only with its own signed tag; keys only in their tenant's file and apart from its data; the host's memory split among tenants; templates shared within a tenant only | the process wall and Landlock; `base-edge/src/front.rs`; `base-sched/src/split.rs` |
| **Copy → copy** (fork, branch, checkpoint, undo) | frames shared copy-on-write; places (confined processes) used again; random numbers, clocks, connections | a frame is written only while one holds it; every step that shares one takes write rights away; places are wiped before reuse; each copy is seeded anew | `flake` (`PageMap`, `Frame`), `flurry/src/{follow,mm,place,pagestate}.rs`; the Verus proofs of `place.rs` and `pagestate.rs`, the model of `verify/pages`, the book |
| **API client → server** | HTTP requests, cookies, uploads, the `--socket` file, connections to exposed ports | snowglob's own parser with bounds on head, headers and bodies; larger bodies only with a valid key; keys compared in constant time; cookies count for changes only with a matching `Origin` | `base-edge/src/{http,door,keys,auth}.rs`, `base-server/src/api/` |
| **Registry and network → mold** | HTTP answers of registries and token servers, redirects, archives | digests on every blob; limits on bytes, entries, layers, ranges and time; private and host addresses refused after name resolution; unpacking into the in-memory file system only, in a confined helper | `mold/src/{http,registry,remote,tar,unpack}.rs`, `dome/src/sandbox.rs` (`pull`) |
| **Network → net** (egress) | answers of servers outside to a guest's connections; DNS answers | the operator's list of hosts; addresses judged after resolution (`seal/src/addr.rs`); the answer filter for the operator's secret | `net/src/{dial,filter,http,dns,proto}.rs`; the Kani proofs of `net` |
| **Disk → storage** | the server's log, the stores, templates, key files | checksums; layouts named by a number and refused when foreign; damaged bytes refused and left alone, at the cost of one session, not the server | `storage/`, `fs/src/codec.rs`, `crystal/src/codec.rs`, `base-server/layout.rs`, `base-server/src/{stored,keep,tmpl}.rs` |

## In scope and out of scope for 1.0

**In scope:** snowglob's own code, as the program `snowglob` is built from it: everything above, the start-up order of the server and its
walls, the use it makes of its dependencies, and clean failure on damaged stored data. A fault of the host kernel is in scope as what the
walls can't catch, not as an attacker.

**Out of scope:**

- **Strangers' code.** 1.0 claims isolation for your own code only. The reason is [SECURITY_REVIEW.md](SECURITY_REVIEW.md) §1 fact 1:
  a native guest reaches the host kernel directly, and the host kernel is the only backstop of both walls. No wall of snowglob's own
  stands in front of native code. That holds for `--multi` and `--demo` too: in 1.0, strangers get neither (decided on 2 January 2027).
- **Timing between co-tenants** (caches, the clock and the cycle counter): the process per tenant is the unit, and no cover beyond it is
  claimed.
- **What a cooperating server outside can carry** out of a guest through the outbound network.
- The host's administrator, physical access, hardware faults; a malicious writer of the data directory (but not clean failure).
- Internals of dependencies (rustls, zstd, flate2, ...); `pk`, `agent`, `snowglob/bench/`, the client SDKs.
- The hosted service across many hosts ([HOSTING.md](HOSTING.md)); denial of service of a tenant against its own quota.

## What the reviewer is asked to look at first

[SECURITY_REVIEW.md](SECURITY_REVIEW.md) §6 lists the assumptions to challenge and §9 an order of work. In terms of this page: the
guest → host kernel boundary (which rests on nothing of ours), the worker → broker boundary (every word of the control pages), copy →
copy (write rights and reuse), and the paths without a key (the HTTP parser, the front).

## What is not done

No full review has been done. Miri, AddressSanitizer, ThreadSanitizer and UndefinedBehaviorSanitizer cover only the explicit sets in
[SECURITY_REVIEW.md](SECURITY_REVIEW.md) §4; most host-call paths still rest on reading and tests of their results. Coverage-guided
fuzzing covers the decoders (`snowglob/fuzz/targets/`: stored files, ELF headers, tar, HTTP, the logs' records and others), not
system calls, the file system's operations or image unpacking as a whole; `snowglob/scripts/noise.py` runs random damages with
fixed seeds. [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md) ("Not done") keeps this list.
