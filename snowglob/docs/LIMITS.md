# Limits

What snowglob cannot do yet, or does worse than what you use now. State of 25 December 2026. If you meet one
that is not here, please tell us: that is what the beta is for.

**In short:**

| | |
|---|---|
| Strangers' code | no; 1.0 claims isolation for your own code only: [Whose code](#whose-code) |
| Hosts | Linux on x86-64, tried on Intel only: [Hosts](#hosts) |
| The network | off until you allow it, then HTTPS and TCP to the names you list: [Network](#network) |
| A database under load | no: saving a commit is 9 to 16 times slower than in Docker: [Speed](#speed) |
| Containers, `gdb`, GPUs, virtual machines inside a machine | no: [Programs](#programs) |
| More than one host | machines stay where they are: [Operation](#operation) |

## Whose code

**Run your own code in it, not strangers'.** For now, 1.0 claims isolation for your own code only. A program runs directly on the processor, inside a host process
that may do almost nothing (seccomp, Landlock) and is served by a kernel of our own. That stops mistakes and curious programs. But a
single fault in the host's kernel, or one of ours, may let a hostile program out, and nobody outside has reviewed it.

**Neither `--multi` nor `--demo` changes that.** `--multi` separates teams who trust each other's code, and `--demo` is for visitors whose code you trust.
Customers who don't know each other get a host or a virtual machine of their own each. `serve --demo` warns at the start when `--listen`, `--proxy` or
`--public-url` says that others than this host reach it. A proxy or tunnel that none of them names isn't seen, and then there is no warning.

## Network

* **Off until you allow it** ([how](INSTALL.md#machines-that-may-reach-the-internet)). Without it `pip install`, `git clone` and calls to an API fail, some only after a long wait: `pip` gives up after about 45 s.
* With it, a machine reaches the names you list over HTTPS, other TCP ports and private addresses only if you say so. No UDP, so no QUIC, and no IPv6. It is the newest part, and nobody but its author has reviewed it.
* **An answer after an `fsync` waits for the disk**: a database's commit took 2.2 ms (p50) instead of 0.11 to 0.35 natively; with
  `--durability acked` 0.06 ms, at the cost of what a crash can take back ([HTTP_API.md](HTTP_API.md#what-a-crash-can-take-back)). A round
  trip without one took 0.05 ms (native 0.03), a new connection 0.34 to 0.50 ms (native 0.07 to 0.10; 1.4 to 1.9 ms until 29 December 2026), in either mode. One host with 4 CPUs, 29 December 2026,
  `bench/syncs.py` in the repository. Earlier, on another host, a round trip was 3.5 ms and a new connection 11 ms: not measured again there.
* **A server outside that reads slowly stops the whole machine**, once 4 MiB of a connection wait, or 8 MiB of all connections of the machine.
* Copies, and a machine that goes back, lose their connections to outside; the server there sees a reset. The original keeps them.
* From outside you reach the ports that programs in a machine listen on (TCP only). Within a machine localhost works. Machines don't reach each other.
* A machine is called `snowglob`, and `/etc/hosts` leads that name to 127.0.0.1, as Docker does for a container's name. The line is added to what the image
  has in the file, unless that names the machine already, is above 4 MiB or is a directory. A link there gives its place to a file. This is done when a template is built:
  templates and sessions stored by a version before 2 January 2027 keep their file, and there a program with musl waits 5 s for the name. That is so for
  `default`, too, which is built once per data directory. For new sessions make a template of another name, or one that is there again with `force_rebuild`
  ([HTTP_API.md](HTTP_API.md)); in a session that is there, run `echo "127.0.0.1 snowglob" >> /etc/hosts`.
* `ping` does not work, not even to localhost.

## Speed

Measured on one virtual machine (4 CPUs, Xeon at 2.60 GHz, Linux 6.18, no KVM). Yours will differ, the ratios less.

| | snowglob | for comparison |
|---|--:|--:|
| Plain computing | as fast as Docker | |
| `echo` in a machine over the API | 2 to 5 ms | |
| **A commit in Postgres that a client waits for**, one client | **7 to 8 ms; p99 14 (store `tree`) to 108 (`files`)** | 0.5 to 0.9 ms, p99 1.4 to 2.6, in Docker |
| Starting 200 small programs | 202 to 238 ms | 75 to 78 ms in Docker |
| `stat` of 20,000 files | 125 to 155 ms | 29 to 30 ms in Docker |
| A copy of an idle machine with a shell | 17 to 20 ms | |
| **A copy of a machine with a running Postgres** | **0.1 to 0.2 s**, and the same for 32 copies at once | |

* **Saving commits is 9 to 16 times slower than in Docker**, since each answer waits until the changes of the whole machine are stored. Good for tests
  and for agents, not for a database under load. What was answered survives a crash, and that is what the time is for. (`arch/install/commits.py`)
* **Take many copies in one request** (`m.fork(16)`, or `count` in the API): the state is stored once for all.
* Programs that make very many small system calls or processes (`git status`, large builds with many short compilers) take 1.5 to 3 times as long as without snowglob.
* One machine has 1 CPU unless you start the server with `--cpus N`. All machines of a server share one lock in our kernel, which is full at about 6 CPUs of Postgres
  or 13 of `make` (calculated).
* Tests that isolate themselves by rolling back transactions do not get faster. Copies pay where tests commit, change the schema or break the server.

## Programs

Ordinary Linux programs for amd64 run unchanged: of 131 tried, 6 behaved differently because of us (services and tools), and 12 of 14
real projects gave the right answers after repairs. What we know not to work:

| | |
|---|---|
| Docker, Podman and other containers in a machine | no overlay file system, no FUSE |
| Debuggers: `gdb`, `strace`, anything with `ptrace`; `perf`, eBPF | tracing calls (`strace`) work; writes to registers or memory (`gdb` breakpoints) are refused; `perf`, eBPF are refused |
| Virtual machines, GPUs, USB, `/dev/fuse`, `/dev/net/tun`, loop devices | there is no hardware |
| `io_uring`, `userfaultfd`, Landlock, kernel keyrings | "not implemented"; most programs fall back to other ways |
| systemd as the first process, kernel modules, changing most of `/proc/sys` | |
| Programs for 32 bits, images for arm64 only | as on a Linux built without 32-bit support: such a program is not started (`ENOEXEC`), and a 32-bit call in a 64-bit program (`int $0x80`) ends in `SIGSEGV`. Where that Linux differs: an `int $0x80` with prefixes is reported 2 bytes before its end, not at its first prefix; in a 32-bit code segment, `syscall` on AMD ends in `SIGSEGV` where it returns `-ENOSYS`, and `sysenter` on Intel reports error 0x402 at another address where it gives error 0 at the instruction |

A call that we don't support fails with the error Linux would give; it does not pretend. If a program behaves in another way than under Docker, that is
a fault of ours: please report it with the image and the command. The list of open ones: `docs/KNOWN_ISSUES.md` in the repository.

By default a machine has 512 MiB of memory, 1 GiB of files beyond its image, and 1,024 processes. `--memory-mib`, `--disk-mib` and `--max-processes`
change that for the server, and all machines together have `--tenant-mib` (8 GiB), those of one key `--key-memory-mib` (no limit unless you set one). A file sent or fetched over the API has at most 1 MiB; use the network
port of a program, or several files, for more. A command's output is cut at 8 MiB.

**CPU time and age have no limit unless you set one.** `--cpu-seconds N` (or `limits.cpu_s` of a session) ends all of a session's
processes once they have computed N seconds together, and refuses its commands after that; undo does not give the time back.
`--max-lifetime S` (or `limits.max_lifetime_s`) deletes a session S seconds after it was made, however busy it is: a command still
running ends with it. A request can lower the server's limits, not raise them. All the limits: [HTTP_API.md](HTTP_API.md#limits).

## Hosts

* **Tried on real hardware (a cloud machine) with one kernel: Linux 6.18.** Under emulation it also passed on 5.14 (AlmaLinux 9), 5.15 and 6.8 (Ubuntu 22.04 and 24.04) and 6.12
  (Debian 13), part of the tests on each. Older ones than 5.14 are not claimed. `snowglob check` tries what your host offers.
* Only x86-64, and only Intel processors so far. No AMD processor was tried.
* Not where Landlock is missing or switched off, unless you accept that (`--allow-no-landlock`); not with `vm.memfd_noexec=2`; not without `/proc`.
* No macOS, no Windows. In a Linux virtual machine it runs, since it needs no KVM.
* Long operation is untested: the longest run under load on record took a few minutes. Nor did we cut the power of a real disk; that was simulated.

## Operation

* Machines stay on one host. They cannot be moved to a host with another type of processor, and often not to another version: see [OPERATING.md](OPERATING.md).
* One full disk stops the commands of all machines on it. A machine's share is limited, that of a key only if you say so (`--key-stored-mib`). The server's log and the images are in no share, and
  nothing is set aside for a key: limits that add up to more than the disk can still fill it.
* A machine that does nothing keeps its memory. When memory is short, new machines are refused; sleeping ones aren't moved to the disk.
* If the server fails, all its machines stop, and come back from the store when it is started again. No second server takes over.
* Random numbers differ between copies, and Postgres gets new secrets. A program that made its key or its random seed **before** the copy has the same one in all copies.
* Connections from outside do not survive a copy, a return to an earlier state, or a restart.
* Nothing is signed yet. `SHA256SUMS` tells you that a download is complete, not who made it.
