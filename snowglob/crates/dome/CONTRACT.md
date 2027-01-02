# What snowglob-dome promises

Everything that confines a process of snowglob is in this crate, and only that. A change to it needs the filter checks (`verify/filters`, both
`filters` and `filters-planted`) and an attack by somebody else; a change outside it doesn't, as long as it calls the doors below as they
say. What it trusts is the host kernel and the CPU, as [verify/ASSUMPTIONS.md](../../verify/ASSUMPTIONS.md) lists under "The walls".

## The walls of each process, in the order they go up

What a filter doesn't name ends the process (`KILL`) unless a line says it gets an error. No process may make memory that is writable
and executable at once, start a program it wasn't given, name another process, or open a Unix socket by name. The exact lists are the
code ([sandbox.rs](src/sandbox.rs), [broker.rs](src/broker.rs), [stub.c](stub/stub.c)) and the proven table
([verify/filters/table.txt](../../verify/filters/table.txt)); a list that changes changes the table in the same commit.

| Role | Door | Order |
|---|---|---|
| server | `sandbox::process(Role::Server, ..)` | no new privileges, not dumpable, the C library settled, name libraries loaded (`walls::libraries`), alone (no other thread), Landlock (its data written, host files read, no program), every capability given up, filter `PROCESS` + `SERVER` |
| a server's thread that runs guests or reads a client | `sandbox::guest_thread()` | filter `GUEST` (plain memory, no file, no socket of its own; library probes get `REFUSED`'s errors); returns `Strict`, the only proof that a thread may read a `Foreign` |
| front | `process(Role::Front, ..)`, then `route_thread()` per reading thread | as the server, with the tenants' keys read only, no port, no connection, no socket; threads `GUEST` + `ROUTE` |
| starter of servers | `process(Role::Starter, ..)` | Landlock (the tenants' data written, host files read, our program run, signals and abstract Unix sockets kept to what it starts), filter `servers_filter`: what all that lives below it needs, and an error for the rest, since confined processes can't live under a filter that kills. Keeps its capabilities, for its servers' brokers |
| launcher of the broker | `process_and(Role::Launcher { .. }, ..)` | Landlock (the broker's state directory written, every file read, since the operator's rules may name a key anywhere, our program run, others out of reach), capabilities, filter `launcher_filter`. Of root's capabilities, where a broker gets a user of its own, it keeps CHOWN, DAC_READ_SEARCH, KILL, SETGID and SETUID for that, and has only KILL at work itself; otherwise none |
| starter of image helpers | `process(Role::Helpers, ..)`, then `pull::confine_starter` | Landlock (the unpack directory and blob cache written, images read, our program run, others out of reach), the places held open, root given up for user and group 65534, every capability given up, ends with its server, `starter_filter` |
| image helper | `pull::confine_helper` | root and capabilities given up, no new privileges, not dumpable, no core, its CPU limit, libraries, Landlock (its three places, host files read, no port, others out of reach), alone, the server's filter. Nothing of it outlives it: `pull::end` ends its group |
| broker | `broker::become_user` (if root started it), `broker::enter` | no new privileges, not dumpable, no core, libraries, Landlock (its state directory written, name resolution read, no port, others out of reach), filter `ALLOWED` |
| zygote and workers | `zygote::spawn`, stub/stub.c `wall` and `fence`, then the guest filter per thread | no new privileges, not dumpable, every capability and the bounding set, Landlock with every right handled and none given (no file, no port, others out of reach), the zygote's filter, then each worker thread's filter that traps every call of the guest. Each thread of a worker has a descriptor table of its own: one that runs guests holds only ends of pipes, and the memory of the tenant's guests only the helper. It reports the Landlock level it reached; the engine runs no guest at level 0 unless the operator allowed it |
| any parent of tenants' processes | `sandbox::only_our_own()` | Landlock scope (ABI 6): signals and abstract Unix sockets stay with what it starts from now on |

## Who may call what

* `process`, `confine_helper` and `broker::enter` once per process, while it has one thread: `alone` refuses otherwise. Before them
  `shut_strays`, for a server that may have inherited descriptors.
* `guest_thread` and `route_thread` on each thread before it runs a guest or reads a client; `Strict` can't go to another thread.
* `pull::spawn_one` only in the starter of image helpers, after `confine_starter`: the helper gets its link on 3 and its places on 4 to 6,
  no argument but `pull::COMMAND`, an empty environment and a group of its own.
* `zygote::spawn` once per server, before the server confines itself, from a thread that lasts as long as the process. It gives the
  zygote exactly the arena, the two pages of places and its link, and nothing else of ours. The engine checks what the zygote then
  says (its hello, the sender the kernel names).
  Where the operator asks (`--restrict-branch-speculation`), the zygote and all that it starts run with indirect branch speculation
  restricted for good, or the zygote doesn't run.
* Every host call here that can fail returns the error: a failed fork refuses the zygote, and with it the machines that wanted a
  process, and never ends the server (issue 100, 7.7). Two answers are a panic on purpose, as going on would be going on without
  the wall: a thread whose filter can't go up (`guest_thread`, `route_thread`), and a filter longer than a jump reaches.

## What it doesn't do

It decides no policy: which directories a server writes, which hosts a guest reaches and which programs a starter runs are its callers'.
It doesn't check what crosses the wall later (that is `verify/edges/places.txt`). The engine's side of a stop (`crates/flurry/src/enter.rs`)
stays in the engine, with the proofs that use it; it is still reviewed as a wall (scripts/risk.txt).
