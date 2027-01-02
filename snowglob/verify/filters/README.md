# The system call filters

What each thread of a running snowglob may ask of the host is written down in [table.txt](table.txt), for people; this page says how it is shown that the host does just that.

**Statement.** For every thread that the captured snowglob had, and for every call there can be (any number, any architecture, any place it is made from, any six arguments of 64 bits), what its filters answer together is what the table says: made, not made and given to our kernel, refused with that errno, or the end of the process. In both directions: nothing more is allowed, and nothing that the table allows is refused. For x86-64, on the host kernel that it runs on.

## How

1. [capture.py](capture.py) starts `snowglob serve --network` with a real image, once with `--multi` and once with `--socket` and a client there, lets a session with four CPUs run and use the network, and reads the filters of **every** thread of every process back from the host kernel (`PTRACE_SECCOMP_GET_FILTER`). So this is about the program that was built and not about the code that writes filters. A thread that the table doesn't name is an error; nobody has to think of it. For those that don't live just then, prove.py looks for every name that the code gives to a thread, and wants a line for each.
2. [bpf.py](bpf.py) turns each filter into a formula, and several filters of one thread into one: the strictest answer wins, and of equal ones that of the newest.
3. [prove.py](prove.py) asks Z3 for a call where that and the table differ. There is none. Bitwuzla gets the same question and must agree; the two share no code.
4. [kernel.py](kernel.py) checks step 2 against the host kernel. Each filter runs in a process of its own with its answers replaced by numbers, so that the way through it shows and no call is made: about 3,200 calls for each, with the 32-bit entry of the host too. The solver picks calls for each answer and for each jump that would come out otherwise if that jump were wrong. Every answer is reached, or cannot be. Then all 100 pairs of 10 kinds of answers, for the rule that joins two filters. Where the checker fails in its own child before the filter is asked (its code can't be put at a place, Python raises), it says `Harness` and "not a result of the filter": that is not an answer, either way; [kernel-test.py](kernel-test.py) checks that, and that the heap of a Python that is not PIE can't grow over the fixed places 0x10000000 to 0x10010000, which it did once in a long run; where it lies over them already when kernel.py is imported, the program starts once more.

The addresses from which a confined process may stop are found in its code by their bytes, not taken from its filter. Two consequences of the table are proven as well, as it takes some thought to see them: what the helper changes ends below the limit also after the host has rounded the length up to pages, and it asks for nothing but `mmap`, `munmap` and `mprotect`.

[run.sh](run.sh) does all of it in about a minute, as the step `filters` of `scripts/check.sh full`. It needs root, x86-64, an image, and the two solvers, whose versions and hashes are in [requirements.txt](requirements.txt); without them it is skipped, and says so.

## Controls

* **Built into the product** ([planted.patch](planted.patch), by hand): a helper that looks at start and length but not at their sum, filters that forget the architecture (`Filter::default` in crates/dome/src/walls.rs, since the walls were one crate), a stop that is let through from any address. Captured and proven like the real one, all three are found, each with a call that shows it.
* **`run.sh plant`** (step `filters-planted`): 41 faults in the captured programs, five in the descriptors, two in the names of threads, seven in the translation, two in the list of calls that no filter sees. All are found.
* The table is checked as well: a line behind one that always decides is an error.

## What came out

* The filters did what the table says at the first try, except that the table was wrong once: it allowed the helper a range of length 0 exactly at the limit.
* **Two calls never reach a filter.** Linux makes 335 (`uretprobe`) and 336 (`uprobe`) without asking (`seccomp_uprobe_exception`). So the filters see every call except these two. kernel.py tries the numbers 0 to 2047, those with the bit for x32, and -1, on whatever kernel it runs; found on 6.18. It fails if there is a third that table.txt doesn't name. Called from elsewhere than the host's own page for probes, the first ends in SIGILL and the second in ENXIO; neither does anything. A guest that calls them gets that answer from the host and not from our kernel, as it would on Linux.
* `msync` and `mincore` should get an errno on threads that run guests or read from clients, as a library may try them, but the filter of the whole process didn't know them, and they ended the server. Nothing we ship calls them: the program doesn't contain them, and in glibc and musl only the functions of that name do. Now all filters refuse them; `what_is_refused_ends_nobody` failed first, for these two and no other.

* **The threads that read the socket of `serve --socket` had only the filter of the process**, and those for HTTP both. The other lane saw it by reading, and the test (`a_socket_with_a_path_answers`) on the real server. Now they have both. A client there is a program of the host that the operator lets in, and no guest.
* **13 names of threads had no line**, as none of them lived when we looked.
* **Four things were allowed that nobody needs**, seen by the other lane in the table; none was a way out by itself. A broker could make a pair of datagram sockets, of which one can be connected to another daemon's name. A server and the front could take back that others of their user don't see their memory (`PR_SET_DUMPABLE`). The front's threads could open key files to write them, and an address family was checked but not the kind of socket. All are refused now, and `nobody_asks_for_more_than_it_needs` and `forbidden_calls` failed first.
* The helper of a confined process said that it was ready before it had its filter. By reading that was no hole, as it does nothing for a guest before; it says so afterwards now. No test shows the difference.

**A thread that reads a client before it has its filter** is nothing that a capture can see: it shows one moment. So this doesn't compile ([foreign.rs](../../crates/dome/src/foreign.rs)): a connection of a client is a `Foreign`, and to read from it one has to show a `Strict`, which only the functions that install the filter return and which can't go to another thread. This holds for HTTP, for the front and for the socket. For ports of guests (`net.rs`) and the threads that run guests it is by reading that the filter comes first.

## Assumptions

* The host kernel runs the filter that it shows, for every call except 335 and 336, tested on 6.18. If a newer one leaves out a third, the step `filters` fails there, provided that its number is below 2048.
* Python, Z3, Bitwuzla, and the names and numbers of `asm/unistd_64.h`.
* An argument that the table takes as `low(...)` is an int for the host, so its upper half has no effect. For the rights in `mmap` and `mprotect`, where Linux takes 64 bits, it is by reading that no bit above 32 means anything.
* The filter of a thread that did not live during the capture was not looked at. Its line in the table is by reading, and prove.py prints which these are. The same for one second filter that is installed only in a case that did not come up, for example.
* In a confined process the filter says which thread is a helper; checked is that there is exactly one and that it isn't the first thread.

## Not covered

* **New code** is allowed to nobody but the confined processes and the three programs that start others: neither in memory nor from a file. Until 25 December a server that was taken over could map a memory file twice, once to write and once to run.
* **What an allowed call does.** For files that is Landlock's part, tested by `nothing_is_done_to_others_by_the_back_door` and its neighbours in `crates/dome/src/sandbox.rs`, by the test of the second lock in `crates/dome/src/stub.rs`; not proven.
* **Descriptors.** Of the threads of a confined process only the helper holds the memory of its tenant's guests. One that runs guests holds ends of pipes and nothing else, one pipe is held by all threads of the process, no two servers have a file in common, and no two processes a pipe. That is looked at in the captured processes and not proven for others.
* **Whose the pipes are.** No call that the table allows a server names another process. It ends its confined processes by writing to pipes, and that such a pipe signals the process that made it, and no other, is by reading `bell` in `crates/dome/stub/stub.c` and by a test (`a_worker_that_lies_is_ended_and_nobody_else`).
* **What the starter and the launcher of the broker may do besides.** Each has a filter since January 2027, but what starts others needs what
  these do before their own filters are up, as root where the server is root's: change its user, give a directory to another. The starter
  keeps root's capabilities for that, and the launcher five of them (`a_launcher_keeps_what_a_broker_of_its_own_user_needs`).
* **Whom `F_SETOWN_EX` names in the parent of the confined processes**, and which program `seccomp` installs there: both lie in memory, which no filter reads. It has never seen a guest, and Landlock keeps its signals in its own domain from Linux 6.12 on.
* **An image helper before its own filter.** While it reads the request of the server and puts up its walls it has the starter's filter only. It is captured while it fetches a layer, from a registry in `capture.py` that never finishes one.
* arm64: other numbers, and `capture.py` doesn't know them.
