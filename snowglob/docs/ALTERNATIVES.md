# Alternatives: what snowglob must beat

Newer, and right where the two differ: [COMPETITION.md](COMPETITION.md).

Compiled 2026-12-24. Two use cases: (A) sandboxes for agents that run untrusted code, (B) branching databases for
tests and migrations. Firecracker, gVisor, Vers/Burst and the research systems are covered in
[RESEARCH.md](RESEARCH.md); only new facts about them are repeated here.

**Tags.** **[M]** measured by someone other than the vendor. **[M\*]** measured by a third party with a commercial
interest in the market. **[C]** the vendor's own claim or documentation. **[U]** not confirmed at the source.
**[I]** our inference. All pages were read on 2026-12-24 unless the row gives another date; the date shown is that of the
measurement or publication. Numbers from different rows were taken on different hardware and must not be divided by each other.

No number here comes from snowglob.

## 1. Conclusions

1. **Forking a live machine with its memory is no longer a differentiator.** E2B, Daytona (VM class), Modal (alpha), Beam,
   Freestyle, Isorun, Morph, Vers, Microsandbox and CubeSandbox all document it. What none of them shows is a fork
   in microseconds; the ones we found quote or measure roughly 10 ms to several seconds.
2. **Fork latency is rarely the user's bottleneck.** An agent waits seconds for its model. The published benchmark closest to
   agent work takes 31-162 s, of which 19-114 s is one CPU-bound type check (section 2.3). We expect snowglob to lose that badly [I]; it has not been run.
3. **"No KVM needed" is a real but shrinking advantage.** EC2 has offered nested virtualization on C8i/M8i/R8i since February 2026,
   GitHub's Linux runners expose `/dev/kvm`, and gVisor already runs without KVM, natively fast, with memory checkpoints.
4. **For tests, the opponent is not Neon. It is `CREATE DATABASE ... TEMPLATE`**: free, built in, native speed, 10-90 ms
   on a RAM disk. snowglob has to win on what a template cannot do (section 3.4), not on milliseconds.
5. **Security is the entry ticket.** Researchers got root on Daytona's shared servers this autumn. snowglob has had no independent review, and
   without one it does not qualify for use case A at all.

## 2. A: sandboxes for AI agents

### 2.1 Isolation, fork and self-hosting

"Memory" means that running processes survive in the copy.

| Product | Isolation | What a fork or snapshot copies | Self-host, and hardware |
|---|---|---|---|
| **E2B** | Firecracker microVM | **Memory + disk.** `fork(count)`, up to 20 per call; the original pauses and its open connections drop ([docs](https://e2b.dev/docs/sandbox/fork)) [C] | Yes: "E2B Embed", Apache-2.0, one node, **needs KVM**; more nodes through a paid BYOC or your own work ([guide](https://github.com/e2b-dev/infra/blob/main/self-host.md)) [C] |
| **Daytona** | Containers by default; Linux VM class | Containers: disk only. **VM class: memory**, pause and fork ([docs](https://www.daytona.io/docs/en/sandboxes/)) [C] | Core went closed-source in June 2026; public repo archived 2026-10-03 ([repo](https://github.com/daytonaio/daytona)) [C]. BYOC is an enterprise offer |
| **Modal** | gVisor, or a VM runtime | Disk by default. **Memory in alpha**: ends the source sandbox, expires after 7 days, same instance type only, no GPU ([docs](https://modal.com/docs/guide/sandbox-snapshots)) [C] | None found |
| **Vercel Sandbox** | Firecracker microVM | **Disk only**; taking a snapshot stops the session ([docs](https://vercel.com/docs/vercel-sandbox/concepts/snapshots)) [C] | None found |
| **Cloudflare Containers / Sandboxes** | Each instance in its own VM [U] | **Disk only**, "not its memory or running processes"; public beta ([docs](https://developers.cloudflare.com/containers/guides/snapshots/), 2026-12-11) [C] | None found |
| **Fly Sprites** | Hardware-isolated VM | **Disk only**; up to 10,000 live forks per checkpoint ([site](https://sprites.dev/)) [C] | None found |
| **Fly Machines** | Firecracker | Suspend and resume of the same machine with memory; no fork; advised only up to 2 GB ([docs](https://fly.io/docs/reference/suspend-resume/)) [C] | None found |
| **AWS Lambda MicroVMs** (new, 2026-06-22) | Firecracker | Suspend and resume with memory; 8 h lifetime limit ([review](https://newsletter.simpleaws.dev/p/aws-lambda-microvm)) [M]. Fork: not found | AWS only |
| **Blaxel** | microVM | Standby keeps memory; snapshots and forking in private preview ([docs](https://docs.blaxel.ai/Sandboxes/Overview)) [C] | None found |
| **Freestyle** | Full Linux VM, nested virtualization | **Memory**, "copy a running VM" ([site](https://www.freestyle.sh/)) [C] | Dedicated "Metal" offer, from about $20k/year ([pricing](https://www.freestyle.sh/pricing)) [C] |
| **Morph Cloud** | VM | **Memory** ([docs](https://cloud.morph.so/docs/developers)) [C] | None found |
| **CodeSandbox SDK** | Firecracker | **Memory** ([2022 post](https://dev.to/codesandboxio/how-we-clone-a-running-vm-in-2-seconds-39m3)) [C]; current SDK docs unreachable [U] | None found |
| **Beam** | Container or microVM | Sandboxes: **memory** snapshot, many copies; the docs' example ends the source. VMs: fork copies the disk only ([comparison](https://www.beam.cloud/blog/modal-sandbox-alternatives)) [C] | beta9, AGPL-3.0; VMs not covered by the guides |
| **Vers** | Cloud Hypervisor VM on bare metal | **Memory**, processes, sockets ([site](https://vers.sh/)) [C]. Burst: section 1 of RESEARCH.md | Dedicated node, $3,000/month ([pricing](https://vers.sh/pricing)) [C] |
| **CubeSandbox** (Tencent, open source) | KVM microVM | **Memory + disk**, rollback, clone; E2B-compatible API ([README](https://github.com/TencentCloud/CubeSandbox)) [C] | Yes, **needs KVM** |
| **Microsandbox** | libkrun microVM, on the laptop | **Memory**, `msb fork` ([README](https://github.com/superradcompany/microsandbox)) [C] | Yes, Apache-2.0, beta. KVM, Apple Silicon or Windows Hypervisor Platform |
| **gVisor** | User-space kernel, no KVM needed (systrap) | **Memory** through `runsc checkpoint/restore` ([docs](https://gvisor.dev/docs/user_guide/checkpoint_restore/)) [C] | Yes, any Linux host. CPU code runs natively |
| **DeltaBox** (research, open source) | OS-level sandbox; own checkpoint mechanism | **Memory + disk**, incremental ([paper](https://arxiv.org/abs/2605.22781), v3 2026-11-13) | Yes; kernel changes likely [U] |

Research is moving the same way: BunshinFork forks whole container workspaces with a kernel module
([Nov 2026](https://arxiv.org/abs/2611.10453)), Yucca forks across hosts in 40-90 ms over CXL
([Dec 2026](https://arxiv.org/abs/2612.14394)), Shale shares layered disks and memory between forked microVMs ([Dec 2026](https://arxiv.org/abs/2612.20824)).

### 2.2 Time to start and fork

**Independent or third-party measurements**

| What | Result | Who, when, conditions |
|---|---|---|
| Create to first command, median of **100 started at once** | Isorun 0.11 s, Blaxel 0.37, Vercel 0.39, Beam 0.58, Cloudflare 0.66, Modal 0.67, **E2B 1.17**, Freestyle 1.36, **Daytona 1.75**, Microsandbox 4.31, Sprites 7.56, CodeSandbox 16.2 | [ComputeSDK](https://www.computesdk.com/benchmarks/sandboxes/burst-tti), 2026-12-18 [M\*]: sells a sandbox router and testing plans to providers. Vers and Morph not listed |
| Create to first command, one at a time | E2B 756 ms, Vercel 853, Blaxel 1,011, Modal 1,283, Daytona 1,426, Runloop 2,697 (medians, N=10) | [kodeine/sandboxes](https://github.com/kodeine/sandboxes), 2026-04-17 [M]: one laptop far from the servers; author says subtract about 150 ms |
| Create / resume | E2B 717 / 662 ms; Daytona 742 / 1,254; Vercel 1,852 / 3,333; Modal 2,437 / 2,347 (from snapshot); Blaxel 2,824 / 1,924 | [LogRocket](https://blog.logrocket.com/comparing-ai-agent-sandbox-platforms-e2b-modal-daytona-and-more/), 2026-08-04 [M] |
| Sprites | create 398 ms, checkpoint 1,133 ms, restore 227 ms (disk) | kodeine, 2026-04-17 [M]. Far from ComputeSDK's 7.56 s: load and date matter |
| Lambda MicroVM | launch under 2 s; resume under 0.5 s | simpleaws, 2026 [M]; the second is the author's own test |
| **Firecracker, own build** | cold boot 642 ms; **restore 24.5 ms**; resume from pause 1.5 ms; four forks at once ready in about 23 ms each | [Antonau](https://antonau.tech/posts/2026/11/agents-microvm-firecracker/), 2026-11-06, bare metal, 1 vCPU/512 MiB [M]. Nested on a Mac mini M4: restore 247 ms, forks about 0.9 s |
| **Microsandbox fork** | **2.80 s** until the child is usable | [AgentConnect](https://dev.to/agentconnect/agent-sandboxes-benchmarked-process-sandboxes-gvisor-and-microvms-n7b), 2026-12-21, nested KVM on Xeon 8168, process with 512 MiB of data, 2-3 runs [M\*] |
| **gVisor, no KVM** | checkpoint 0.93 s, restore 0.11 s, same process | same [M\*] |
| Firecracker snapshot / restore | 1.6 s / 0.07 s (2 GiB, page cache warm) | same [M\*] |
| DeltaBox | checkpoint 10.8 ms, rollback mean 1.86 ms on SWE-bench | paper, peer-reviewed, authors' own system [C] |

**Vendors' claims**

| Vendor | Claim | Comment |
|---|---|---|
| E2B | Pause about 4 s per GiB of RAM; resume about 1 s ([docs](https://e2b.dev/docs/sandbox/persistence)) | Fork docs give no time, only that the pause grows with changed disk data |
| Daytona | "Under 90 ms from code to execution" ([README](https://github.com/daytonaio/daytona)) | Third parties saw 0.5 to 1.75 s, network included ([lowest, 2026-04-16](https://github.com/kodeine/sandboxes/blob/main/LEARNINGS.md)) |
| Blaxel | Resume from standby under 25 ms ([docs](https://docs.blaxel.ai/Sandboxes/Overview)) | LogRocket measured 1,924 ms from the client |
| Morph | Snapshot, branch and restore under 250 ms ([docs](https://cloud.morph.so/docs/developers)) | No percentile or conditions |
| Freestyle | VM ready in 65 ms ([site](https://www.freestyle.sh/)) | 1.36 s in ComputeSDK's burst |
| Isorun | Ready in 10 ms ([site](https://isorun.ai/)) | 110 ms in the burst, still among the fastest |
| CubeSandbox | Create under 60 ms; snapshot and clone "hundred-millisecond" | Bare metal |
| Vercel | Median disk snapshot under 0.4 s, restore 250 ms ([2026-11-09](https://vercel.com/changelog/vercel-sandbox-snapshot-creation-is-now-up-to-10x-faster)) | After LogRocket's test |
| PandaStack | Homepage "fork in ~400 ms" | Its own [benchmark page](https://www.pandastack.ai/benchmarks) (2026-06-17): 750 ms API answer per child, "the child then boots (~4 s)" |
| Cloudflare | Cold start often 1-3 s ([FAQ](https://developers.cloudflare.com/containers/faq/), 2026-12-03) | Faster in the burst test |

**Lesson.** Vendors stop the clock at the server; users wait for the network and the first command. Our microsecond fork is a
server-side figure of the same kind. Publish "request sent to first command's output" next to it, always.

### 2.3 CPU work: where the alternatives are far better

ComputeSDK's [DAX workload](https://www.computesdk.com/benchmarks/sandboxes/dax) (2026-12-18, [M\*]) installs packages,
clones a real repository, runs `bun install` and a type check. Median totals: Isorun 36.9 s, Modal 51.5, Blaxel 55.1,
Daytona 59.9, Cloudflare 67.0, E2B 93.8, Vercel 94.2, Freestyle 103.3; Sprites and CodeSandbox did not complete it. The type check alone takes 20.7-48.5 s on those that finished.

[I] If snowglob is three times slower on such code, a 20 s type check becomes 60 s. Against a one-second start, the advantage of an instant fork is used
up after half a second of native CPU time; against a 25 ms Firecracker restore, after about 13 ms. snowglob fits
steps that are short, mostly waiting, or tried in many variants, and should say so.

gVisor is slow in another place: a loop of one-byte reads and writes took 4 times as long as on the host, process creation 4.6 times,
`git add` + `commit` 12.7 s against 4.1 s (AgentConnect, 2026-12-21, [M\*]). System calls and process creation are snowglob's best chance to
beat a no-KVM rival. This must be measured on the same machine.

### 2.4 Limits and price

Cost of 1 vCPU + 2 GiB for an hour, calculated from list prices [I]. "Active" means that CPU is billed only while used.

| Product | Per hour | Limits |
|---|---|---|
| E2B | $0.083 | Free: 1 h sessions, 10 at once. Pro $150/month: 24 h, 100 at once, then $500 per 500 more ([pricing](https://e2b.dev/pricing)) |
| Daytona | $0.083 | $200 credit; stops after 15 idle minutes by default (per Beam) ([pricing](https://www.daytona.io/pricing)) |
| Modal | $0.119 | 24 h; sandbox rate is three times the function rate ([pricing](https://modal.com/pricing)) |
| Vercel | $0.042 memory + $0.128 per active CPU-hour | 45 min free, 24 h Pro per session; 10 / 10,000 at once ([pricing](https://vercel.com/docs/vercel-sandbox/pricing)) |
| Cloudflare | $0.018 memory + $0.072 per active CPU-hour, plus disk | $5/month plan; at most 4 vCPU/12 GiB in the predefined sizes ([pricing](https://developers.cloudflare.com/containers/pricing/), 2026-12-07) |
| Fly Sprites | $0.0385 per CPU-hour used + $0.0219 per GB-hour used | Free plan: 10 creates a minute |
| Lambda MicroVMs | about $0.126, plus snapshot traffic and storage | 8 h, 4 vCPU/8 GB peak (simpleaws, prices of 2026-07-31) |
| Freestyle | $0.066 | 10 / 40 / 400 VMs at once |
| Morph | $0.05 (one unit) | [pricing](https://cloud.morph.so/web/pricing) |
| Vers | $0.06 | No fee per branch; idle costs disk only |
| Isorun | $0.04 (with 1 GB) | Public beta |

Prices are falling: on [Hacker News](https://news.ycombinator.com/item?id=50059096) (2026-10-12) a new provider offered sandboxes "at under 10% of the cost" of
others, and commenters called the market a "race to the bottom". Selling snowglob on price alone will not work.

### 2.5 What users complain about

A sample of public threads, not a count. GitHub's API was not available, so issues were read as web pages.

1. **Lost or confusing state after pause and resume.** E2B [#884](https://github.com/e2b-dev/E2B/issues/884) (2025-08-29 to 2026-05-15, 15 comments): files vanished after the second
   resume; the maintainers found a race condition; another report followed the day after closing. [#1031](https://github.com/e2b-dev/E2B/issues/1031), open since 2025-11-23: after resume the
   server still holds its port but is missing from the process list.
2. **Hangs, timeouts and vanished sandboxes.** E2B [#1017](https://github.com/e2b-dev/E2B/issues/1017) (Nov-Dec 2025, "Unstable service"; fixed by rebuilding templates). Cloudflare
   [sandbox-sdk #794](https://github.com/cloudflare/sandbox-sdk/issues/794) (closed 2026-08-07): concurrent creation fails and leaves orphans; #345: `keepAlive` does not prevent eviction.
3. **Broken isolation.** One Daytona account gave researchers root on servers shared by over 100 organisations, with customers'
   environment variables in plain text ([The Next Web](https://thenextweb.com/news/daytona-sandbox-exploit-syncjack-sysbox-root-codeant), 2026-12-21; fixed 2026-10-05).
4. **Secrets copied into forks.** E2B's snapshot carries `/dev/shm` into every child; Modal's, Vercel's and Runloop's (disk) did not (kodeine, April 2026, [M]). *snowglob copies
   all memory, so it has the same problem.*
5. **Building custom images.** Four of E2B's ten most-discussed issues are about template builds (#450, #1036, #1018, #35).
6. **Network rules and proxies.** Three of Microsandbox's most-discussed issues: DNS with outbound proxies (#1773), large HTTPS uploads failing (#791), hangs under a domain rule (#894).
   Users also want ["more functionality"](https://news.ycombinator.com/item?id=48835097) from the firewall (2026-07-08).
7. **Not a real computer.** Missing Docker, sudo, packages, services ([HN](https://news.ycombinator.com/item?id=46699324), Jan 2026; a competitor makes the
   [same case](https://www.freestyle.sh/blog/opinion/why-ai-sandboxes-suck)). Microsandbox's most-discussed open issue is GPU support (#291).
8. **Price, session limits and tiers** (HN [45619235](https://news.ycombinator.com/item?id=45619235), [47268583](https://news.ycombinator.com/item?id=47268583), written by people building
   rivals), and **the vendor closing the source** (Daytona; a community fork, [Nightona](https://github.com/nightona-co/nightona), carries on).

### 2.6 Must-haves: nobody switches without these

1. **Isolation someone else has checked.** An independent review, a threat model, a disclosure address. *Open.*
2. **Outbound network that works, off by default,** with an allowlist by domain and secrets added outside the machine. Vercel, Cloudflare, Sprites and Freestyle document this. *Open:
   planned; credential injection is not on the roadmap.*
3. **The tools agents use:** `git`, `pip`, `npm`/Node, `pytest`, compilers, a browser. Any OCI image for amd64. *Done as far as tried.*
4. **State that never gets lost:** fork, pause and undo that survive a server crash and show the same processes before and after.
5. **Hard limits and clean interrupts** for memory, processes, disk, output and time. *Open.*
6. **Fresh identity in every fork:** new random seed (exists by default), and a documented way to rotate or withhold secrets.
7. **An SDK that fits existing agents.** E2B's API is becoming the common interface (CubeSandbox and [OpenDsec](https://dev.to/kernflux/forking-a-running-ai-agent-sandbox-without-losing-its-memory-54p3) copy it). An E2B-compatible endpoint would turn a
   trial into a change of one variable. *Not on the roadmap.*
8. **CPU speed that does not ruin the run,** or a way to hand heavy steps to a native machine. *Programs run natively; what remains is the price of system calls and page faults.*

Docker inside the sandbox and GPUs are often requested. We should decline both openly rather than leave them unclear.

## 3. B: branching databases for tests and migrations

### 3.1 Mechanism and self-hosting

No product in this table forks a *running* Postgres with its memory. Sandboxes from section 2 can (E2B, Freestyle, Vers...).
PandaStack already recommends "fork a VM with a seeded Postgres per test" ([post](https://www.pandastack.ai/blog/testcontainers-vs-microvm-integration-tests/), 2026-08-17).

| Product | Isolation between copies | What a branch copies | Self-host, and hardware |
|---|---|---|---|
| **`CREATE DATABASE ... TEMPLATE`** | Database inside one server; roles, settings, WAL and CPU shared | Data. Whole files by default; shared blocks in PG 18 with `file_copy_method = clone` on XFS, Btrfs, ZFS, APFS ([docs](https://www.postgresql.org/docs/18/sql-createdatabase.html)) | Free, anywhere |
| **pgtestdb, IntegreSQL** | Same | Same; IntegreSQL keeps a pool ready in advance ([README](https://github.com/allaboutapps/integresql), [README](https://github.com/peterldowns/pgtestdb)) | Free, anywhere |
| **Testcontainers** | One container per instance; Postgres `Snapshot`/`Restore` uses a template inside it ([docs](https://golang.testcontainers.org/modules/postgres/)) | Data | Free; needs a Docker daemon |
| **Neon** | Own compute per branch | Schema + data, copy-on-write; also from a past moment | Open-source storage; the managed service is the product |
| **Xata** | Own Postgres per branch | Schema + data, copy-on-write | Apache-2.0 on Kubernetes ([README](https://github.com/xataio/xata)). Joining ClickHouse; its pricing page now says "get in touch" |
| **Database Lab Engine** | Own Postgres container per clone | Data, ZFS or LVM thin clone | Apache-2.0; own Linux machine with a ZFS pool; no KVM ([README](https://github.com/postgres-ai/database-lab-engine)) |
| **Supabase branching** | New project per branch | Schema from migrations; data only with "Include data" ([docs](https://supabase.com/docs/guides/deployment/branching), 2026-12-04) | Branching: hosted only, as far as found [U] |
| **PlanetScale Postgres** | New cluster per branch | Nothing, or a restored backup ([docs](https://planetscale.com/docs/postgres/branching)) | None found |
| **Aurora branching** (new, preview, Dec 2026) | Own serverless compute | Data, copy-on-write, with expiry; PG 17+, three regions ([AWS](https://aws.amazon.com/about-aws/whats-new/2026/12/aurora-postgresql-branching-preview/)) | AWS only |
| **Ardent** (new, May 2026) | Own compute | Copy-on-write from a replica of any Postgres ([HN](https://news.ycombinator.com/item?id=48124436)) | BYOC on a paid tier |

### 3.2 Time to a usable copy

| What | Result | Who, when, conditions |
|---|---|---|
| **Template copy, RAM disk** | **35-40 ms** (340-560 ms on disk) | [al-workbench PR](https://github.com/mtaanquist/al-workbench/pull/1558), merged 2026-10-31, real CI suite; full suite 29.4 to 16.0 min together with parallel tests [M] |
| Template copy, RAM disk | 87 ms (2.0 s on disk) | [Contra](https://gajus.com/blog/setting-up-postgre-sql-for-running-integration-tests), discussed 2024-04 [M] |
| Template copy, small schema | 28 ms (1 table) | [pgdbtemplate](https://dev.to/andrei-polukhin/pgdbtemplate-fast-postgresql-test-databases-in-go-using-templates-138n), Sept 2025, library's author [C] |
| pgtestdb | "~20 ms", elsewhere "~10 ms to clone" | README [C]; the author says on HN he made no formal measurement |
| **Template copy, PG 18 clone** | **212 ms for 6.3 GB** (67 s with the default) | [boringSQL](https://boringsql.com/posts/instant-database-clones/), 2025-12-22, hardware not stated [M] |
| Own container per test file | 69 s for 33 files; 10.5 s after sharing one server | [N. Lewis](https://natelewis.dev/blog/ci-485-to-108-seconds), 2026-09-17, one worker [M] |
| **Neon**, create to first query | **1.49 s at 5 GB**, 1.92 s at 40 MB (medians, 10 each) | [DevOps Daily](https://dev.to/devopsdaily/best-branching-databases-in-2027-what-a-branch-copies-how-fast-it-is-and-what-100-branches-cost-515j), 2026-12-09, client outside AWS, about 330 ms per connection included [M] |
| Neon, wake from idle / reset to parent | 0.96 s / 3.05 s at 5 GB | same [M] |
| DBLab | 1.67 s (2.7 GiB demo); 10 TiB under 2 s alone, up to 30 s with 15 at once | [PostgresAI](https://postgres.ai/compare/dblab-vs-postgres-template-cloning), 2026-11-18 [C]. Its README still says about 10 s for 1 TiB |
| Ardent | Under 6 s | [site](https://www.tryardent.com/) [C] |
| Xata | "Seconds", any size | README [C]; no measurement found |
| Supabase, PlanetScale, Aurora | Not published | Supabase's workflow waits up to 2 minutes for health |

### 3.3 Limits and price

| Product | Limits | Price |
|---|---|---|
| Template | No session may be connected to the source; copies of one template take turns | Free |
| Neon | 10 branches per project (Free, Launch), 25 (Scale), at most 5,000 paid ([plans](https://neon.com/docs/introduction/plans)) | $1.50 per extra branch-month; compute $0.106 or $0.222 per CU-hour |
| Supabase | Pro plan; branches cannot pause | $0.01344 an hour each; data copies need the $100/month recovery add-on |
| PlanetScale | 100 branches by default | From $5/month each, no expiry |
| DBLab | RAM of one machine; "dozens" of clones | Free, or cloud from $49/month + $0.15/GiB |
| Aurora | Preview | Compute used + changed data |

100 preview branches a month, 48 h each: Neon $11.60, Xata $7.29, PlanetScale $32.88, Supabase $64.51 (DevOps Daily's model, list prices of
2026-12-09; the Supabase and PlanetScale rows above come from it too). Nobody will switch to save this money.

### 3.4 Where snowglob can win, and where it cannot

[I] Fifty template copies on a RAM disk cost about 2 s in total, and 17-28 s on an ordinary disk (at 35-40 and 340-560 ms each). An instant fork saves at most that,
and then every query runs slower. Even [PandaStack](https://www.pandastack.ai/blog/top-5-scratch-postgres-platforms-for-ci/), which sells ephemeral Postgres, tells readers that a tuned container plus one template
"is faster and cheaper than every platform in this post, including mine" for unit and most integration tests.

What a template cannot do, and a whole-machine fork can:

* Copy a database **while clients are connected**, in the middle of a transaction or migration, and go back a step (to be proven by a test).
* Isolate **server-wide state**: roles, `ALTER SYSTEM`, extensions, replication slots, crashes, a different schema per test.
* Copy **the application, queue and cache with the database**, at the same moment.
* Keep a **warm buffer cache** in every copy; Neon's and DBLab's copies start a new Postgres.
* Run without a Docker daemon, root or KVM.

Where the alternatives are better: native query speed; production-sized data (snowglob holds the filesystem in memory; Neon, Xata, DBLab and Aurora branch terabytes); refreshing from
production; any extension and version; managed backups; a familiar tool already in the project. **snowglob's timings must not be used to judge query plans or migration duration.**

### 3.5 What users complain about

1. **Template copies are refused or queue up.** One stray connection blocks them. This cost [Mergify](https://mergify.com/blog/postgres-database-per-test-sqlalchemy) 20-minute CI hangs (2026-07-31). An [HN user](https://news.ycombinator.com/item?id=48127051) (2026-05-13) found
   that having to end all connections "seemed a bit harsh".
2. **Too slow by default at thousands of tests:** 2 s per copy meant 33 extra minutes per 1,000 tests before the RAM disk (Contra). "A few hundred ms on my machine" ([HN](https://news.ycombinator.com/item?id=37360671), 2023).
3. **A container per test wastes most of the run** (N. Lewis; [HN](https://news.ycombinator.com/item?id=39543188), 2024). Docker inside CI containers needs a privileged setup.
4. **Neon's branch limit breaks CI.** With 10 branches and three permanent ones, the seventh open pull request fails ([example](https://github.com/Tristan578/project-forge/issues/10016), 2026-09-14). Several other projects report the same.
5. **Supabase branches fail to set up:** migrations, seeds, settings and secrets not carried over ([discussion](https://github.com/orgs/supabase/discussions/18937), 2024-2026).
6. **Real data in a third party's hands.** "If it's production data I probably don't trust a random startup with it" (Ardent's launch, 2026-05-13). People ask for masking and self-hosting.
7. **Forgotten branches cost money** where nothing expires.

### 3.6 Must-haves: nobody switches without these

1. **A plain connection URL per fork** that works with every driver, `psql` and migration tool. *50 parallel forks over TCP: open.*
2. **Total suite time lower than template + RAM disk,** shown on a real suite with real queries. If this fails, the pitch must be the list in 3.4.
3. **One-line setup** in GitHub Actions and on a laptop: `pytest`, Jest/Vitest, Go, JUnit helpers. The Python SDK exists; test-framework plugins are not on the roadmap.
4. **Fork a busy database safely**, with committed data intact and every fork cleaned up on test failure or cancelled CI job (expiry).
5. **The Postgres version and extensions people run:** 14-18, `pgvector`, PostGIS. *We ship 17; any amd64 image can be used.*
6. **Load a real dump**, seed once, refresh the template when migrations change (pgtestdb and IntegreSQL do this by hash), with a hook for masking.
7. **Enough capacity:** many forks and several GB of data in the memory of a CI runner. Publish the memory per fork after a real migration.

## 4. What this means for priorities [I]

1. Security review and hard limits before any claim about untrusted code.
2. Outbound allowlist with secrets kept outside, then `git`, `pip`, Node. Without network, an agent can't do its first step.
3. An honest benchmark against the strongest simple rival in each case: a Firecracker restore plus one command, and a template copy on tmpfs plus a real test suite. Include runs that snowglob loses.
4. An E2B-compatible endpoint, and a pytest plugin that hands out one forked Postgres per test.
5. Say "no KVM" third, not first. Lead with what rivals lack: fork at any point including mid-transaction, undo after every step.

On point 5, the evidence: [EC2 nested virtualization](https://aws.amazon.com/about-aws/whats-new/2026/02/amazon-ec2-nested-virtualization-on-virtual/) (Feb 2026, C8i/M8i/R8i);
[GitHub runners](https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/) (2-vCPU Linux, April 2024). KVM is still missing in most containers, many
cheap virtual servers and older instance types, and nesting makes it slower: 247 ms against 24.5 ms for a restore in Antonau's test, on different machines.

## 5. Not confirmed

* Fork latency of E2B, Daytona, Modal, Beam, Freestyle, Morph and Isorun: no independent figure found. ComputeSDK publishes scores (not times) for snapshot
  [fan-out](https://www.computesdk.com/benchmarks/sandboxes/snapshot-fanout) and [pause/resume](https://www.computesdk.com/benchmarks/sandboxes/pause-resume).
* "None found" under self-hosting means that the pages we read offer none, not that the vendor has ruled it out.
* CodeSandbox's current SDK, limits and prices (pages refused access). Morph's and Vers's figures have no third-party check.
* Cloudflare's per-instance VM is from memory. The size of Contra's database is unknown.
* A widely repeated claim that gVisor takes 48 s for a test suite that Firecracker runs in 16 s: seen in a search summary only, method unknown. Do not quote.
* Lambda MicroVM prices and limits come from a newsletter, not from AWS's own page.
* Complaints come from the most-commented issues and a few threads. They show what hurts, not how often.
