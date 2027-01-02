# Which hosts snowglob runs on

**Linux on amd64 (x86-64), and nothing else.** Guest programs run natively, so images are `linux/amd64` too. On another processor the build stops
with a message that says so. arm64 was tried under emulation only: the engine carries over with about 800 added lines, 4 KiB pages only;
nothing of it is in the product. Until December 2026 an interpreter for RISC-V programs also ran on arm64
hosts; it is gone, and with it every test on such a host.

| target | status |
|---|---|
| `x86_64-unknown-linux-gnu` | development target |
| `x86_64-unknown-linux-musl` | released, static |

`snowglob check` says on the host itself what works.

## Checking
| script | checks |
|---|---|
| `snowglob check` | whether this host can run guests, what is slower or limited here. A line "not tried" needs what another line calls IMPOSSIBLE: mend that one first |
| `scripts/restricted.sh BINARY` | as nobody without capabilities and W+X memory, with 256 descriptors and 84 GiB of address space, a guest runs; with 64 descriptors, 8 GiB or no /proc, snowglob says what is missing and stops. Inside Docker, under its default seccomp profile, where Docker runs. Needs root |
| `scripts/ordering.sh` | memory ordering of page reference counts, of cold pages and of the table of measured CPUs, and the hand-offs of a machine's CPUs, the scheduler and the watchdog, under the C11 model, the larger ones within 2 or 3 preemptions; with `--lines` only that the models still follow the code |
| `scripts/check.sh full` | all of these and each test suite |

Build needs beyond Rust: `gcc`, and `musl-tools` for the static program (`ring`, a dependency of the TLS library, contains C code).

## Host assumptions

| assumption | effect | where |
|---|---|---|
| seccomp filters that notify, `memfd`, and a kernel that lets a user confine itself | without them no guest runs; `snowglob check` and the start of the server name what is missing | `crates/flurry/src/native.rs` |
| 130 GiB of address space can be reserved | with `ulimit -v`, `LimitAS=` or `vm.overcommit_memory=2` the arena is smaller; snowglob says so once | `affordable` in `crates/flake/src/slab.rs` |
| a full arena is fatal | after shrinking to fit a limit, guests can exhaust it: `out of 4096-byte cells` panics. Keep the sum of `--memory-mib` below the size printed at start | `crates/flake/src/slab.rs` |
| `posix_fallocate` works | without it (some network filesystems, musl does not emulate it) commits are slower, nothing else | `crates/storage/src/wal.rs` |
| huge pages | without THP only slower: the `madvise` result is ignored | `crates/flake/src/slab.rs` |
| Landlock (Linux 5.13) | without it `snowglob serve` refuses to start, unless `--allow-no-landlock` accepts that files are guarded by the system call filter alone | `crates/dome/src/walls.rs` |

Memory ordering in `crates/flake`: counts are taken with `Relaxed`, dropped with `AcqRel`, and in-place writes follow an `Acquire` load of 1; the
free list is under a mutex. A page that another thread read in is seen through its cold bit or, once no page is cold, through the count of cold
pages: both are cleared with `Release` and looked at with `Acquire`. The offset of a measured CPU (`crates/flurry/src/watchdog.rs`) and, where it
is not 0, that the host is skewed are stored before its bit, which is set with `Release` and read with `Acquire`; `Go::load` reads the table
before the mode, and the guest's reader takes a bit only with the mode that was there after it. `scripts/ordering.sh` checks every execution the C11 model allows of these protocols (the one with two writers of the clock page
within 3 preemptions), and shows that each weaker ordering or other order would be caught.

Every other atomic access of the workspace was read once for a processor that reorders (January 2027): the rest are counters and switches
that publish nothing but their own value, are read under the lock that wrote them, or are `SeqCst`. Two things are outside the C11 model and
were only read: words shared with the confined processes, which are handed over by system calls (a wake of a futex, a notification of seccomp)
that order memory in the kernel; and the clock page, whose mode and offsets `Go::load` writes before the bits, which it sets with `Release`. Lanes write that page
without the machine's lock, one perhaps with an older table than another, so the mode, the bits and the table's number only grow there
(`fetch_max`, `fetch_or`), and offsets are written only for CPUs of the writer's table. The guest's
reader, `vdso/amd64.c`, reads the mode, then the bit and the offset, then the mode again, and reads all again if it changed; the model in
`scripts/ordering.sh` checks that order with amd64's loads, each of which acquires. A port's reader needs an acquire between these loads.
