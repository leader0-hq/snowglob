# Every `unsafe` in the server, and what it rests on

For the independent review of snowglob ([SECURITY_REVIEW.md](SECURITY_REVIEW.md) §4 names the areas; [THREAT_MODEL.md](THREAT_MODEL.md)
says what they guard). One row for each `unsafe` in the code that the program `snowglob` is built from: what must be true for it to
be sound, and where that is checked.

**What is listed.** `src/` and `build.rs` of the crates of this workspace that `snowglob-base-server` depends on, however far away:
base-edge, base-sched, base-server, crystal, dome, flake, flurry, fs, glint, mold, net, seal and storage. The script reads this from the
manifests and fails when its list differs. It also fails on a module of the program taken from outside its crate's `src/` by `#[path]` or
`include!`; the two files that build scripts generate (the console's file table and the constants of `dome/stub/abi.h`) are named in the
script, and it fails if their `build.rs` has the word `unsafe`. A `mod x;` of the program whose file it can't find fails too, as does
one whose path is set under `cfg_attr` (which file that is depends on the build). Not listed: tests (items under `#[cfg(test)]`, `#[cfg(kani)]` or
`#[cfg(verus_keep_ghost)]`, files that only a test module names, `tests/` folders), `pk` and `agent` (programs
for tests and measurements, not shipped), `fuzz/`, `bench/`, and the C code of the helper inside a worker (`crates/dome/stub/`), which
has no `unsafe` keyword and is covered by its own filter (`crates/dome/stub/calls.h`) and the tests of `crates/dome/src/stub.rs`.
`crystal`, `glint`, `mold`, `seal` and `base-sched` have none; `crystal`, `mold` and `seal` forbid it (`#![forbid(unsafe_code)]`), and for
`crystal` `scripts/surface.py` also checks that no macro of another crate brings it in.
Code behind the feature `hostile` (builds for tests) is listed with the rest.

**How a row is kept.** [scripts/unsafe-list.py](../scripts/unsafe-list.py) finds each site (a block, an `unsafe fn`, an `unsafe impl`,
an `unsafe trait`, an `unsafe extern` block, an `#[unsafe(..)]` attribute) and names it by its file, the items around it and a mark: the
first 8 hex digits of SHA-256 of its text without comments. `scripts/check.sh` (step `unsafe`) fails when a site has no row, a row no site,
a row says TODO, or a name in the last column is found nowhere in the sources. A new site, one moved to another function and one whose
text changed need a row that a person wrote; `unsafe-list.py --update` adds it as TODO and keeps the old text beside it.

**What the script can't see.** It reads the text, not what the compiler builds:
- `cfg` is understood only as the test, proof and Verus conditions above. Code behind any other condition (a feature, a target) is listed
  as if it were built; a `#[cfg(test)]` written in another form (`cfg_attr`, `any(test, ..)`) is listed too, which errs on the side of
  listing.
- The list of crates counts every dependency in the manifests, optional ones and those of other targets too, so it can only be too long.
- `unsafe` that a macro of a crate outside the list brings in (a dependency's macro that expands to it) is not seen here; `crystal`,
  `mold` and `seal` forbid it at compile time, the other crates don't.
- Inside `macro_rules!`, a site is marked by the whole macro: any change in that macro asks for the row to be read again.
- A file that both a test module and a module of the program name is listed whole; its test-only items are still left out by their `cfg`.

**How to read the last column.** It names a test, a proof or a switch (`PK_...`, the control of a test) that fails when the invariant
is broken, or the process of the test ends. A test that only runs the code without looking at what the invariant protects is named after
"exercised by", and the row counts as **by reading only**; so does a row whose check covers one part of the invariant (the bounds of a
piece, say) and not another (that its page is live): the row names the check for the part it covers. Until 2 January 2027 nothing here
had run under Miri; since then the tests in the set of `scripts/miri.sh` do ([SECURITY_REVIEW.md](SECURITY_REVIEW.md) §4), and a row that
says "under Miri" names undefined behaviour that Miri would report. `scripts/sanitizers.py` likewise names the exact unit tests that
run under AddressSanitizer and ThreadSanitizer and the C-stub tests under UndefinedBehaviorSanitizer; its named skips are part of that
boundary. Any other row "covered" by a test says that the test would notice a wrong result, not undefined behaviour that happens to
give the right one. "Not settled by reading" marks a row whose invariant the reading for this page could not confirm either way.

**How this was written.** On 1 January 2027, at 670b5a8 of main: each site's `SAFETY` comment or `# Safety` section, where there is one,
was read against the lines around it, and the invariant written here is what the code needs, not always the comment's words. Where a
site has no such comment, the row says so. Whether each caller of an `unsafe fn` keeps its condition was read at the callers named in
the rows of their blocks, not traced through every path. The names in the last column were checked to exist by the script, not run for
this page, except `fuzz/memmodel` (below). After the first independent review, each row that named a check was read again against
what that check looks at, and moved to "by reading only" where the check doesn't fail when the invariant is broken.

**What most rows rest on**, in a few kinds:

| Kind | What must hold | Where it is checked |
|---|---|---|
| Calls of the C library and the kernel (`libc::...`) | pointers name live memory of ours of the length given; structures match the kernel's ABI; a descriptor is open and owned once | mostly by reading; the walls' tests where the call makes a wall (`dome`) |
| Between `fork` and `exec` | only async-signal-safe calls in the child; or no other thread runs yet | that the child allocates nothing: `a_new_process_allocates_nothing_before_its_program`, one for each such child, with the control `PK_CARELESS`. That no other thread runs: `before_fork` looks, and the server doesn't start otherwise (`a_thread_before_the_first_processes_keeps_the_server_from_starting`). Any other call that isn't async-signal-safe: by reading |
| The rest of a machine (`at_rest`, `Vm::dup`, `encode`, `decode`, `seal`, `Keep::*`) | no guest of the machine runs or begins while its pages are copied or read | by reading at the callers: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run (what `Real` holds meanwhile is a stand-in that never ran), a session is reached through its `Mutex<Core>`, and `Cpus::run` returns only when every CPU is parked (`settle`). So no server thread can name a machine that runs, and the server's rows stay by reading. What is checked: a door of the machine (copy, `encode`, `decode` for the base, `seal`, `branch_point`) called on the engine's own machine inside a run, by code that believes it rests, ends the process (`Driven`, `check_rest`; control `PK_COPYRUN`, `a_copy_by_a_thread_that_takes_a_running_machine_for_one_at_rest_ends_it`); `may_copy` ends a copy made on a thread that works for a running machine (`a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE`); the engine keeps guests out while the host copies (`nobody_runs_while_the_host_copies`) |
| Frames of the arena (`flake`) | an index comes from `alloc`; a page is written only while its reference count is 1; a page mapped by a confined process is not freed | `fuzz/memmodel` (`threads_share_and_drop_maps`), the unit tests of `flake`, and the book of the native tests with its controls ([verify/book](../verify/book/README.md)) |
| Guest pages and control pages (`flurry/src/guest.rs`, `place.rs`, `native.rs`) | a piece of memory stays inside one live page; a word of the shared pages is read once and stays inside | the bounds by Kani proofs ([verify/edges](../verify/edges/README.md)), and the Verus proofs of `place.rs` and `pagestate.rs`; that the page is live and, for a write, this machine's alone, mostly by reading |
| `Send` and `Sync` of types with raw pointers or `UnsafeCell` | what is shared is reached under a lock, by atomics, or by one thread only | the `unsafe impl`s are on the smallest types, so the compiler checks what is built from them (`Stub`, `Smp`, `Slab`). The lock of a machine: builds for tests look at each use (`Locked::get`). A lane: a lock that never waits. References counted in `flake`: Miri, which also finds data races. The pages shared with a confined process: by reading |

**Fixed while this was written:** `fuzz/memmodel` no longer compiled, as `Frame::bytes` and `PageMap::get_mut` had become `unsafe fn`
(#250), so `check.sh full`'s step `fuzz` could not have passed since. It compiles again, and `threads_share_and_drop_maps` passed for
5 s on 1 January 2027.

<!-- counts: written by scripts/unsafe-list.py -->
**514 sites** in 68 files: 79 with a test, a proof or a switch named beside them, 435 by reading only or not settled by reading.

## crates/base-edge/src/door.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Door::open` | block | `63636a5e` | a plain call and a new descriptor | by reading only |
| `Door::look` | block | `a008709e` | `evs` has room for as many events as the call is told: its own length (`evs.len()`) | by reading only |

## crates/base-edge/src/front.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `peer_gone` | block | `4ad3b69a` | one valid pollfd entry referring to an open socket | by reading only |

## crates/base-server/src/api/mod.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `backend_id` | block | `a822dc62` | the buffer is valid and one byte longer than the length given | by reading only |

## crates/base-server/src/api/socket.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `write` | block | `416ed71f` | the bytes are there | by reading only |
| `write` | block | `5876eb94` | one entry, ours. Not for longer than a second: there may be room before the host says so | by reading only |

## crates/base-server/src/auth.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Auth::change` | block | `1fc335cf` | an open descriptor; closing it gives the lock back | by reading only; exercised by `a_revocation_beside_the_server_stays` |

## crates/base-server/src/bench.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `bench` | block | `feeb0ccb` | `Template`'s constructors require rest for every copy; only the short-lived copy is mutable | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |

## crates/base-server/src/check.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `ask_inner` | block | `5181a4fa` | a copy of a process with one thread may do what the original may. 20 s are plenty even on an emulated host | by reading only |
| `signals_stay_at_home` | block | `a136a336` | plain calls; signal 0 only asks | by reading only |
| `give_up_capabilities` | block | `b649debd` | both live across the calls and have the size of this version | by reading only |
| `landlock_tried` | block | `66d77eed` | as in `walls::version` | by reading only |
| `landlock_tried` | block | `b8155b18` | a constant path | by reading only |
| `walls` | block | `42fa4036` | ends this child, if the filter holds | by reading only |
| `walls` | block | `4dc371e4` | a plain call | by reading only |
| `engine::listener` | block | `4281443f` | the program outlives the call | by reading only |
| `engine::child_with_handle` | block | `b6502d61` | the child ends at once | by reading only |
| `engine::calls` | block | `7c215bfd` | plain calls on descriptors and memory of this child | by reading only |
| `engine::needs` | block | `04a689ab` | a plain call. HWCAP2_FSGSBASE | by reading only |
| `engine::needs` | block | `77954e24` | a call without pointers | by reading only |
| `engine::needs` | block | `8a340962` | new mappings of a file of this child | by reading only |
| `engine::trial` | block | `d6dbf0a8` | a plain call; what the child prints about its failure would only repeat us | by reading only |
| `engine::trial` | block | `3fe4dd58` | a plain call | by reading only |
| `limit` | block | `f9576818` | fills a local structure | by reading only |
| `limits` | block | `e0ec65f4` | fills a local structure | by reading only |
| `command` | block | `8b620454` | fills a local structure | by reading only |
| `command` | block | `2d2eac0b` | the kernel ends these strings with a zero | by reading only |

## crates/base-server/src/check/settings.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `call` | block | `29666c1f` | its callers in `tried` pass numbers, or pointers to their own arrays and strings (perf's and BPF's attributes, the instructions, the licence) that live across the call; each call is made in a child of `ask` | by reading only |

## crates/base-server/src/front.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `hear_some` | block | `8f41ae59` | a valid descriptor and a buffer of `HEARD` bytes of ours; descriptors sent along are closed by the kernel | by reading only; exercised by `a_worker_that_ends_with_messages_unread_is_gone`, `what_a_worker_says_of_sign_ins_is_counted_and_bounded` |
| `spawn` | block | `31c8046c` | only async-signal-safe calls between `fork` and `exec` | by reading only but for the allocator: `a_new_process_allocates_nothing_before_its_program`, whose control (`PK_CARELESS`) allocates once; it can't see another call that isn't async-signal-safe |
| `starter` | block | `99bd1653` | a child we have not waited for, so its id is still its own | by reading only |
| `send_frame` | block | `442f1c1b` | a valid descriptor and buffer | by reading only |
| `send_frame` | block | `407c9a35` | a valid descriptor | by reading only |
| `send` | block | `a1918711` | the message refers only to locals that live across the call, and the control buffer holds one descriptor | by reading only; exercised by `of_descriptors_cut_short_none_is_taken` |
| `recv` | block | `9bfcf126` | as in `send`; a descriptor received is new and owned once | by reading only; exercised by `of_descriptors_cut_short_none_is_taken`, `a_gone_workers_descriptors_are_closed` (they look at descriptors that leak, not at one owned twice) |
| `say_word` | block | `b847d231` | a valid descriptor and a buffer of `REPORT` bytes | by reading only |
| `run` | block | `6fbfa3c0` | no other thread runs yet, so the child may do anything the parent may | by reading only |
| `run` | block | `dfd676eb` | one valid entry. Without events it reports only that the other side is gone | by reading only |

## crates/base-server/src/hub.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `own` | block | `a54e0bd0` | a plain call on a descriptor we own | by reading only |
| `Hub::open` | block | `e57a4b75` | these published templates' private machines have no guest CPUs; only disposable copies run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::clone_template` | block | `feeb0ccb` | `Template`'s constructors require rest for every copy; only this new copy will run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::fork` | block | `edca0351` | `Snap` can be made only between guest turns; optional secret renewal settles again before this call | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::checkpoint` | fn | `03d395e4` | to the callers: no guest of `core` or its history may run or begin while the frozen copy is made | by reading only: kept by each caller |
| `Hub::checkpoint` | block | `825bbbe4` | the caller keeps this core and its history at rest | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::recover` | block | `0be7dc1b` | recovery decoded this core and has not given it a guest turn; `go_live` only repairs host-side state | by reading only |
| `Hub::shutdown` | block | `d7491f07` | `sched.stop` has finished every running slice before final states are written | by reading only |

## crates/base-server/src/keep.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Keep::mark` | fn | `6ef32f04` | a method of the trait, unsafe to call: no guest of `core` or its template may run or begin while their pages are read | by reading only: kept by each caller |
| `Keep::fork_point` | fn | `5a36eae8` | a method of the trait, unsafe to call: no guest of `t` or its base may run or begin while their pages are read | by reading only: kept by each caller |
| `Keep::checkpoint` | fn | `297f2b87` | a method of the trait, unsafe to call: no guest of `core` or its history may run or begin while the frozen copy is made | by reading only: kept by each caller |
| `Keep::finish` | fn | `5a48258f` | a method of the trait, unsafe to call: no guest of any listed machine or its template may run or begin while final states are written | by reading only: kept by each caller |
| `Files::mark` | fn | `d647e8ca` | an implementation of the trait's unsafe method: reads the pages of `core` and its template, which the caller keeps at rest (the condition of `Keep::mark`); the callers keep the trait's condition | by reading only |
| `Files::fork_point` | fn | `b859f0d2` | an implementation of the trait's unsafe method: stores the fork point, which the caller keeps at rest with its base (`Keep::fork_point`); the callers keep the trait's condition | by reading only |
| `Files::fork_point` | block | `d5c21787` | the caller keeps this fork point and its base at rest while their pages are stored | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Files::can_store` | block | `b7a4635e` | the copy has not run, nobody else knows it, and its fork point is sealed and never runs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Files::checkpoint` | fn | `e86d74ac` | an implementation of the trait's unsafe method: freezes a copy of `core`, which the caller keeps at rest (`Keep::checkpoint`); the callers keep the trait's condition | by reading only |
| `Files::checkpoint` | block | `687772e6` | the caller keeps this core and its history at rest for the frozen copy | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Files::finish` | fn | `9d9976da` | an implementation of the trait's unsafe method: writes the final states, whose machines the caller keeps at rest (`Keep::finish`); the callers keep the trait's condition | by reading only |
| `Files::log_state` | block | `bc970197` | callers hold the core lock between turns or own a frozen copy; the template's private machine has no guest CPUs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Files::write_checkpoint` | block | `bc970197` | this core is the frozen copy handed to the checkpoint thread; the template's private machine has no guest CPUs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `load_session` | block | `d8907cb8` | the template's private machine has no guest CPUs and the decoded core has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `count` | block | `6cb43d3b` | callers hold a decoded or locked core between turns; the template's private machine has no guest CPUs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `newest` | block | `f9de130c` | the template's private machine has no guest CPUs and the decoded replacement has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |

## crates/base-server/src/main.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `main` | block | `7abf6cfb` | before other threads run | by reading only |

## crates/base-server/src/net.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Shared::ctl` | block | `58591dad` | both descriptors are open and `e` is valid for the call | by reading only |
| `Net::new` | block | `e6f4857b` | a fresh descriptor, owned from here on | by reading only |
| `run` | block | `e761e532` | `evs` has room for the number of events given | by reading only |

## crates/base-server/src/outbound.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `main` | block | `ee8ad1f7` | standard input is open and nothing else uses it (the `SAFETY` comment stands some lines above) | by reading only |

## crates/base-server/src/pause.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `send` | block | `4209887f` | acquiring the core lock waits for `drive` to park the guest; the storage layer holds every listed frame | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `send` | block | `4dc3efcb` | acquiring the core lock waits for `drive` to park the guest; the storage layer holds every listed frame | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `fetch` | block | `30b7e186` | this lock is acquired only between guest turns, and the storage layer holds every listed frame | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `disk_room` | block | `7e2fd4b6` | a structure of numbers that the call fills | by reading only |
| `disk_room` | block | `66a4ee7e` | valid for the call | by reading only |

## crates/base-server/src/pull.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `stop_start` | block | `dce3a422` | our own child, not yet reaped, and a status of ours (no `SAFETY` comment) | by reading only |
| `stop_start` | block | `25de4278` | our own child, not yet reaped, so its pid is still its own (no `SAFETY` comment) | by reading only |
| `stop_start` | block | `dce3a422` | as above (no `SAFETY` comment) | by reading only |
| `start_with` | block | `c5b3ebf1` | a plain query | by reading only |
| `start_with` | block | `6fbfa3c0` | no other thread runs yet, so the child may do anything that we may, and it ends without returning here | by reading only |
| `starter` | block | `6ecab0a1` | one valid entry, and a plain timeout. A signal ends it early | by reading only |
| `starter` | block | `7e2fd4b6` | a child of this process that we have not waited for yet; the structure is valid for the call | by reading only |
| `starter` | block | `305ea1bc` | a child of this process that we have not waited for yet; the structure is valid for the call | by reading only |
| `starter` | block | `dbd61253` | a child of this process that we have not waited for yet; the structure is valid for the call | by reading only |
| `one` | block | `378088b9` | the descriptor came from the starter and nobody else holds it now | by reading only |
| `one` | block | `3b9d84e7` | a plain query | by reading only |
| `helper_main` | block | `81b7a510` | descriptor 3 is the link that the starter passed, and nothing has touched it yet | by reading only |

## crates/base-server/src/registry.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `password` | block | `7e2fd4b6` | all zeroes is a valid value, which the first call replaces; descriptor 0 is open | by reading only |
| `password` | block | `57b64cda` | all zeroes is a valid value, which the first call replaces; descriptor 0 is open | by reading only |
| `password` | block | `b2523750` | all zeroes is a valid value, which the first call replaces; descriptor 0 is open | by reading only |

## crates/base-server/src/run.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `run` | block | `d33e11e5` | this image was just pulled and no machine made from it has run | by reading only |
| `run` | block | `2cfe860a` | this machine was just made from the image and has never run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `run` | block | `c9e8042e` | the sealed machine has never run and is stopped before publication and every later copy | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `run` | block | `f23ed8e4` | the machine was sealed above and has never run; publication stores only this stopped template | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `run` | block | `e6481ca9` | acquiring the core lock waits for `drive` to park the guest between turns | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `run` | block | `0d524eef` | the source is a stopped copy made between guest turns; only its disposable copies run in the worker | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `run` | block | `f6131074` | acquiring the core lock waits for `drive` to park the guest between turns | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `as_owner` | block | `a5c7cc60` | no pointers are used, and the C library does it for all threads | by reading only |

## crates/base-server/src/serve.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `files` | block | `fc6619e5` | a plain struct, and a call that fills it | by reading only |
| `prepare` | block | `f7bdd704` | plain calls on local data | by reading only; exercised by `what_the_server_starts_first_is_prepared_as_the_server` |
| `signals` | block | `73645b65` | the set is initialised by sigemptyset | by reading only |
| `terminated` | block | `79bb49b0` | valid pointers for the duration of the call | by reading only |
| `drain_children` | block | `a3875817` | reaps any child without a status pointer (no `SAFETY` comment) | by reading only; exercised by `the_server_reaps_orphaned_descendants` |
| `reap_children` | block | `8ba44d2a` | a signal disposition of this process, no pointer | by reading only; exercised by `the_server_reaps_orphaned_descendants` |
| `may_write` | block | `9b2a7d3a` | a valid string. What is not there will be reported by whoever needs it | by reading only |
| `may_write` | block | `3b9d84e7` | a plain call | by reading only |
| `listen` | block | `72314207` | a plain call on our own socket, which listens already: this only makes its queue longer | by reading only |
| `network` | block | `3b9d84e7` | a plain query | by reading only |
| `Unix::new` | block | `deccb8a1` | zeroes are a valid address; the descriptor is new and owned once | by reading only; exercised by `the_socket_answers_behind_the_walls_and_after_a_crash` |
| `Unix::listen` | block | `c515be8e` | a socket of ours, with its name | by reading only |
| `serve` | block | `eda49b9e` | the front passes the link as descriptor 3, and nothing has touched it yet | by reading only |
| `serve` | block | `686c8926` | a plain call on a descriptor we own. No program that we start may hold it | by reading only |

## crates/base-server/src/session.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `State::dup` | fn | `b0ccfec6` | to the callers: no guest of `self.vm` may run or begin while the copy is made | by reading only: kept by each caller |
| `State::dup` | block | `6051e2c4` | the caller keeps this machine at rest for the copy | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `State::encode` | fn | `4cb121bb` | to the callers: no guest of `self.vm` or `base` may run or begin while their pages are read | by reading only: kept by each caller |
| `State::encode` | block | `7770c2bd` | the caller keeps this machine and the base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `State::decode` | fn | `bfafc249` | to the callers: no guest of `base` may run or begin while its pages are read; the decoded machine has not run | by reading only: kept by each caller |
| `State::decode` | block | `ad418c72` | the caller keeps the base at rest; the decoded machine has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::mark` | block | `a972890d` | marks run between guest turns under the core lock, and the template's private machine has no guest CPUs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::encode` | fn | `71e8b215` | to the callers: no guest of any of these machines or `base` may run or begin while their pages are read | by reading only: kept by each caller |
| `Core::encode` | block | `f4c4867b` | the caller keeps every machine and the base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::decode` | fn | `31aec274` | to the callers: no guest of `base` may run or begin while its pages are read; the decoded machines have not run | by reading only: kept by each caller |
| `Core::decode` | block | `99185b00` | the caller keeps the base at rest; none of the decoded machines has run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::decode` | block | `99185b00` | the caller keeps the base at rest; none of the decoded machines has run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::decode` | block | `99185b00` | as the two above: the caller keeps the base at rest; none of the decoded machines has run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::freeze` | fn | `be08104f` | to the callers: no guest of this session or its history may run or begin while the copies are made | by reading only: kept by each caller |
| `Core::freeze` | block | `fd10076a` | the caller keeps every source machine at rest for these copies | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::freeze` | block | `bffa3635` | the caller keeps every source machine at rest for these copies | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::freeze` | block | `d6d9141c` | the caller keeps every source machine at rest for these copies | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::drive` | block | `0dd39883` | `drive` holds the core lock between guest turns, and the storage layer holds the listed frames | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::drive` | block | `4822f598` | the slice and `settle` have returned with every guest parked, under the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::leave` | fn | `87011070` | to the callers: no guest may run or begin, and the caller holds every frame passed to the storage layer and keeps other users away from it | by reading only: kept by each caller |
| `Core::leave` | block | `63e2858f` | the caller keeps the machine at rest and holds every frame handed to the storage layer | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::come_back` | fn | `0bc650fa` | to the callers: no guest may run or begin, and the caller holds every frame passed to the storage layer and keeps other users away from it | by reading only: kept by each caller |
| `Core::come_back` | block | `b3359f7f` | the caller keeps the machine at rest and holds every listed frame | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::rest` | block | `4822f598` | `settle` has parked every guest and `drive` holds the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::explain` | block | `1aadb989` | deadline checks run between guest turns while `drive` holds the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::message` | block | `4822f598` | messages run between guest turns under the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::message` | block | `fca05b57` | messages run between guest turns under the core lock; this is the only construction of a `Snap` | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::message` | block | `4822f598` | messages run between guest turns under the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::push` | block | `4bd5f4af` | operations run between guest turns while `drive` holds the core lock; these copies have no CPUs of their own | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::copy` | block | `fd10076a` | operations run between guest turns while `drive` holds the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::start` | block | `64babc96` | this stopped copy has no CPUs; the operation runs between guest turns under the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Core::start` | block | `bffa3635` | saved branches have no CPUs, and checkout runs between guest turns under the core lock | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Nothing::dup` | fn | `85d3f0dd` | an implementation of the trait's unsafe method: a machine without guests; the copy needs no rest; the callers keep the trait's condition | by reading only |
| `Nothing::seal` | fn | `f8784e43` | an implementation of the trait's unsafe method: does nothing; the callers keep the trait's condition | by reading only |
| `Nothing::encode` | fn | `a3649264` | an implementation of the trait's unsafe method: does nothing; the callers keep the trait's condition | by reading only |
| `Nothing::decode` | fn | `ab65fb6e` | an implementation of the trait's unsafe method: a machine without guests; the callers keep the trait's condition | by reading only |

## crates/base-server/src/stored.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Stored::mark` | fn | `550291a9` | an implementation of the trait's unsafe method: reads the pages of `core` and its template, which the caller keeps at rest; the callers keep the trait's condition | by reading only |
| `Stored::mark` | block | `ac329bea` | the caller keeps this core and its published template at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Stored::fork_point` | fn | `000b3858` | an implementation of the trait's unsafe method: stores the fork point, which the caller keeps at rest with its base; the callers keep the trait's condition | by reading only |
| `Stored::fork_point` | block | `01293da3` | the caller keeps this fork point and its base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Stored::checkpoint` | fn | `1ca714ea` | an implementation of the trait's unsafe method: does nothing; the callers keep the trait's condition | by reading only |
| `Stored::finish` | fn | `81167412` | an implementation of the trait's unsafe method: writes the final states, whose machines the caller keeps at rest; the callers keep the trait's condition | by reading only |
| `Stored::finish` | block | `e9a1bebd` | the caller stopped every slice, and this lock holds the core between turns | by reading only |
| `Stored::recover` | block | `b8c8cf33` | the hub's factory is unused and every template in `by_id` has a private machine with no guest CPUs; decoded machines have not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `session` | block | `587b81ee` | the template's private machine has no guest CPUs and the decoded core has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |

## crates/base-server/src/tmpl.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Template::warm_up_job` | fn | `aa118b15` | to the callers: no guest of the template machine may run or begin while the copy is made | by reading only: kept by each caller |
| `Template::warm_up_job` | block | `6051e2c4` | the caller keeps the template machine at rest; only this new copy will run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Template::from_vm` | fn | `2b4fb2ad` | to the callers: no guest of `vm` may run or begin while this template is copied or read through `Vm`'s unsafe methods, stored, or published. Direct mutable use before publication must stop every guest before any of those operations | by reading only: kept by each caller |
| `Template::fork_point` | fn | `0b6966c9` | to the callers: no guest of `s.vm` or its base may run or begin while the template is made and sealed | by reading only: kept by each caller |
| `Template::load` | block | `d092a290` | the only callers pass the hub's unused factory and sealed templates from `known` | by reading only |
| `Template::decode` | fn | `d989a17d` | to the callers: no guest of `base` may run or begin while its pages are read; the decoded machine has not run. `kind` supplies the decoder under `Vm::decode`'s contract, which does not require the factory itself to be stopped | by reading only: kept by each caller |
| `Template::decode` | block | `1d237a87` | the caller keeps the base at rest; the decoded machine has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Template::decode` | block | `2ff084de` | the decoded machine has no CPUs, and the caller keeps its base at rest | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Template::encode` | fn | `41132000` | to the callers: no guest of this template or its base may run or begin while their pages are read | by reading only: kept by each caller |
| `Template::encode` | block | `5c524ea6` | the caller keeps this template and its base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Template::store` | fn | `57e00749` | to the callers: no guest of this template or its base may run or begin while their pages are read | by reading only: kept by each caller |
| `Template::store` | block | `bd55a8f3` | the caller keeps this template and its base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::add_template` | fn | `3e1cd14a` | to the callers: no guest of this template or its base may run or begin while it is stored, published, or later copied or read through `Vm`'s unsafe methods | by reading only: kept by each caller |
| `Hub::store_file` | block | `0be43847` | publication requires rest; later calls hold an `Arc<Template>` whose private machine cannot be run mutably through the public API | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::fork_point` | fn | `765130cd` | to the callers: no guest of the snapshot or its base may run or begin while the template is made, stored, sealed, or later copied or read through `Vm`'s unsafe methods | by reading only: kept by each caller |
| `Hub::fork_point` | block | `fb672ca3` | the caller keeps the snapshot and its base at rest | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::fork_point` | block | `13e2803b` | the caller keeps the snapshot and its base at rest while the fork point is stored | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::fork_point` | block | `861d73b2` | the caller keeps the snapshot and its base at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::build` | block | `d743a087` | a successful build returns only after `warm_up` has sealed the machine and parked its CPUs | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::pull_template` | block | `9d1f66dd` | this image was just pulled and no machine made from it has run | by reading only |
| `Hub::pull_template` | block | `237af54a` | the new machine has not run; `warm_up` stops every guest before any copy, seal, or publication | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::pull_template` | block | `078ea60c` | `warm_up` sealed the template and returned with every confined CPU parked; the disposable source is not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::machine` | fn | `75cfc7d0` | to the callers: no guest of any machine sharing `img.fs` may run or begin while its filesystem is cloned and initialised | by reading only: kept by each caller |
| `Hub::machine` | block | `e0a44012` | the caller keeps every machine sharing this image filesystem at rest | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::warm_up` | block | `34ca9af3` | every `settle` above has returned and parked the confined CPUs before the template is sealed | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Hub::warm_code` | fn | `e6225157` | to the callers: no guest of any `job.vm` may run or begin until the returned worker has finished making disposable copies | by reading only: kept by each caller |
| `Hub::warm_code` | block | `e72f8a9d` | a plain call; it affects this thread only. Requests come first | by reading only |
| `Hub::sample` | block | `cabfeb99` | the warm-up source is not run here; only the disposable copy made from it receives guest turns | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |

## crates/base-server/src/util.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `give_back` | block | `49071fde` | a call that only looks at the allocator's own lists | by reading only |

## crates/base-server/src/vm.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Vm::dup` | fn | `c784ea36` | a method of the trait, unsafe to call: no guest of this machine may run or begin while the copy is made | by reading only: kept by each caller |
| `Vm::seal` | fn | `06ff836e` | a method of the trait, unsafe to call: no guest of this machine may run or begin while its pages are read | by reading only: kept by each caller |
| `Vm::seal_lightly` | fn | `14b45bb3` | to the callers: no guest of this machine may run or begin while its pages are read | by reading only: kept by each caller |
| `Vm::seal_lightly` | block | `15b96ce4` | the caller upholds this method's identical rest contract | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Vm::send_away` | fn | `a6365081` | to the callers: no guest may run or begin, and the caller holds every listed frame and keeps other users away from them | by reading only: kept by each caller |
| `Vm::fetch_back` | fn | `c3ee6aef` | to the callers: no guest may run or begin, and the caller holds every listed frame and keeps other users away from them | by reading only: kept by each caller |
| `Vm::seal_template` | fn | `745e0dee` | to the callers: no guest of this machine may run or begin while its pages are read | by reading only: kept by each caller |
| `Vm::seal_template` | block | `15b96ce4` | the caller upholds this method's identical rest contract | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Vm::expect_return` | fn | `2289a448` | to the callers: no guest of this machine may run or begin while the copy is prepared | by reading only: kept by each caller |
| `Vm::encode` | fn | `116b2506` | a method of the trait, unsafe to call: no guest of this machine or `base` may run or begin while their pages are read | by reading only: kept by each caller |
| `Vm::decode` | fn | `f0867386` | a method of the trait, unsafe to call: no guest of `base` may run or begin while its pages are read; the decoded machine has not run | by reading only: kept by each caller |
| `Real::dup` | fn | `ebd9c08c` | an implementation of the trait's unsafe method: copies the machine inside `at_rest`; the callers keep the trait's condition | by reading only |
| `Real::dup` | block | `d03b9bbf` | the caller upholds this method's rest contract | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::seal` | fn | `b122b8c6` | an implementation of the trait's unsafe method: seals the machine inside `at_rest`; the callers keep the trait's condition | by reading only |
| `Real::seal` | block | `1162eef9` | the caller upholds this method's rest contract | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::seal_lightly` | fn | `f780e17b` | to the callers: the caller upholds this method's rest contract | by reading only: kept by each caller |
| `Real::seal_lightly` | block | `ddae233b` | the caller upholds this method's rest contract | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::send_away` | fn | `97db5ebf` | an implementation of the trait's unsafe method: sends frames away inside `at_rest`; `only_mine` picks frames that no other machine holds; the callers keep the trait's condition | by reading only: kept by each caller (`&mut`, the swap into the engine and `Mutex<Core>` keep a running machine out of reach; `check_rest` is asked first) |
| `Real::send_away` | block | `4b7b001f` | the caller upholds the rest contract; `only_mine` selects frames no other machine holds | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::fetch_back` | fn | `ab29b0b4` | to the callers: the caller upholds the rest contract and holds the listed frames | by reading only: kept by each caller (`&mut`, the swap into the engine and `Mutex<Core>` keep a running machine out of reach; `check_rest` is asked first) |
| `Real::fetch_back` | block | `890d442a` | the caller upholds the rest contract and holds the listed frames | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::seal_template` | fn | `502bb047` | to the callers: the caller upholds this method's rest contract | by reading only: kept by each caller (`&mut`, the swap into the engine and `Mutex<Core>` keep a running machine out of reach; `check_rest` is asked first) |
| `Real::seal_template` | block | `30fe3e53` | the caller upholds this method's rest contract | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::expect_return` | fn | `db7d43ea` | to the callers: the caller upholds this method's rest contract. Whoever runs it would end it too, but the caller goes on with it before that | by reading only: kept by each caller (`&mut`, the swap into the engine and `Mutex<Core>` keep a running machine out of reach; `check_rest` is asked first) |
| `Real::expect_return` | block | `eee112f3` | the caller upholds this method's rest contract | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::encode` | fn | `6d04ace5` | to the callers: the caller upholds this method's rest contract | by reading only: kept by each caller |
| `Real::encode` | block | `987d6727` | the caller keeps both machines at rest while their pages are read | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Real::decode` | fn | `35543d95` | to the callers: the caller keeps both machines at rest while their pages are read | by reading only: kept by each caller |
| `Real::decode` | block | `7f954938` | the caller keeps the base at rest; the decoded machine has not run | by reading only (the caller's rest: `Vm::run` takes the machine by `&mut`, `Smp::host` moves it into the engine for the run, and a session is reached through its `Mutex<Core>`, so no server thread can name a machine that runs; `check_rest` at the door would see only the stand-in that `Real` holds meanwhile); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `fake::Fake::dup` | fn | `9dc7c281` | an implementation of the trait's unsafe method: a scripted machine of the tests, without guest code; the callers keep the trait's condition | by reading only |
| `fake::Fake::seal` | fn | `f8784e43` | an implementation of the trait's unsafe method: does nothing; the callers keep the trait's condition | by reading only |
| `fake::Fake::encode` | fn | `fdc7eaf1` | an implementation of the trait's unsafe method: a scripted machine without guest code; the callers keep the trait's condition | by reading only |
| `fake::Fake::decode` | fn | `4909428a` | an implementation of the trait's unsafe method: a scripted machine without guest code; the callers keep the trait's condition | by reading only |
| `fake::Fake::decode` | block | `9bb4f5d4` | a page of the source that only this decoder holds; nobody writes it meanwhile | by reading only |

## crates/dome/src/broker.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `filter` | block | `7d76730f` | `getpid` takes no pointer | by reading only (nothing to check: no pointer) |
| `become_user` | block | `e6437d70` | plain system calls; an empty group list needs no pointer | by reading only |
| `enter` | block | `f57ace56` | `prctl` and `setrlimit` with structures that live across the calls | by reading only; exercised by `a_confined_broker_has_no_capability_and_no_raw_socket` |

## crates/dome/src/foreign.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Foreign::peek` | block | `1cf2e82b` | the buffer `to` of `len` bytes is ours | by reading only |
| `Foreign::say` | block | `fa34a242` | the bytes live across the call | by reading only |
| `Foreign::watch` | block | `0eb458ab` | both descriptors are open; the event lives across the call | by reading only |
| `Foreign::forget` | block | `8f3e3b49` | as above; no event is needed for a delete | by reading only |

## crates/dome/src/sandbox.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `install` | block | `7d76730f` | `getpid` takes no pointer | by reading only (nothing to check: no pointer) |
| `no_capabilities` | block | `9a7bf70a` | the header and data structures live across the calls and have the size of this version of `capset` | `a_confined_broker_has_no_capability_and_no_raw_socket` |
| `shut_strays` | block | `7e2fd4b6` | `stat` is plain numbers, all zeros valid | by reading only |
| `shut_strays` | block | `5b0889ef` | a descriptor number read from `/proc/self/fd`, a buffer of ours | by reading only; exercised by `inherited_writable_descriptors_are_shut` |
| `shut_strays` | block | `8b59f0af` | the descriptor is not used again by this process | by reading only; exercised by `inherited_writable_descriptors_are_shut` (it looks at what is shut, not at what must stay open) |
| `shut_strays` | block | `eecef197` | `fcntl(F_GETFL)` on an open descriptor, no pointer | by reading only (nothing to check: no pointer) |
| `shut_strays` | block | `f1c4158d` | a valid C string, and `dup2` onto a standard stream number that we own | by reading only; exercised by `inherited_writable_descriptors_are_shut` |
| `Started::now` | block | `7e2fd4b6` | `stat` is plain numbers, all zeros valid | by reading only |
| `Started::now` | block | `5b0889ef` | `fstat` of a number into a buffer of ours; one that is gone fails | by reading only; exercised by `what_was_opened_after_the_start_is_kept` |
| `process_and` | block | `0c698956` | `prctl` with numbers only | by reading only (nothing to check: no pointer) |
| `pull::share` | block | `3b9d84e7` | `geteuid` takes no pointer | by reading only |
| `pull::lose_root` | block | `5bdc2f95` | calls on this process's own credentials with arrays that live | by reading only; exercised by `the_image_helper_keeps_to_its_own` |
| `pull::die_with` | block | `8760d379` | `prctl` with numbers only | by reading only |
| `pull::spawn_one` | block | `07205594` | `fcntl` with numbers only | by reading only |
| `pull::spawn_one` | block | `c5b3ebf1` | `getpid` takes no pointer | by reading only |
| `pull::spawn_one` | block | `be024286` | between `fork` and `exec` only `before`, which makes async-signal-safe calls only and allocates nothing | by reading only but for the allocator: `a_new_process_allocates_nothing_before_its_program`, whose control (`PK_CARELESS`) allocates once; it can't see another call that isn't async-signal-safe |
| `pull::before` | block | `9f87527a` | plain calls without pointers (`prctl`, `getppid`, `dup2`), run between `fork` and `exec`: no allocation, also where it fails | by reading only but for the allocator: `a_new_process_allocates_nothing_before_its_program`, also for both ways to fail, and whose control (`PK_CARELESS`) allocates once; it can't see another call that isn't async-signal-safe |
| `pull::high` | block | `db31bbe6` | a valid descriptor; the copy is new and ours | by reading only |
| `pull::high` | block | `ef3ba456` | `n` is a new descriptor (checked above), owned once | by reading only |
| `pull::given` | block | `7e2fd4b6` | `stat` is plain numbers, all zeros valid | by reading only |
| `pull::given` | block | `5b0889ef` | `fstat` of a number that may be no descriptor at all; the error is the answer | by reading only |
| `pull::end` | block | `3229f8f9` | our own child, not yet waited for: its pid and its group are still its own | by reading only |
| `pull::close_all_but` | block | `ddd48fd0` | a constant C string (no `SAFETY` comment) | by reading only; exercised by `descriptor_directory_errors_are_reported` |
| `pull::close_all_but` | block | `2cedc452` | `dir` is not null (checked) (no `SAFETY` comment) | by reading only; exercised by `descriptor_directory_errors_are_reported` (it doesn't reach the error of `dirfd`) |
| `pull::close_all_but` | block | `7a893eb2` | `dir` is open and closed once on this path (no `SAFETY` comment) | by reading only; exercised by `descriptor_directory_errors_are_reported` (it reaches the read error, not the error of `dirfd`, and doesn't look at whether `dir` is closed once) |
| `pull::close_all_but` | block | `8caf0071` | the thread's own `errno` (no `SAFETY` comment) | by reading only |
| `pull::close_all_but` | block | `618463b9` | `dir` is open (no `SAFETY` comment) | by reading only |
| `pull::close_all_but` | block | `5959c515` | `entry` is not null (checked) and its name ends with a zero byte, valid until the next `readdir` (no `SAFETY` comment) | by reading only |
| `pull::close_all_but` | block | `7a893eb2` | `dir` is open and closed once on this path (no `SAFETY` comment) | by reading only; exercised by `descriptor_directory_errors_are_reported` (it reaches the read error, not the error of `dirfd`, and doesn't look at whether `dir` is closed once) |
| `pull::close_all_but` | block | `7a893eb2` | `dir` is open and closed once on this path (no `SAFETY` comment) | by reading only; exercised by `descriptor_directory_errors_are_reported` (it reaches the read error, not the error of `dirfd`, and doesn't look at whether `dir` is closed once) |
| `pull::close_all_but` | block | `8b59f0af` | a descriptor of this process that is not used again: called where a helper starts, before anything of its own is open | by reading only |
| `pull::confine_helper` | block | `493c296d` | `prctl` and `setrlimit` with structures valid for each call | by reading only; exercised by `the_image_helper_keeps_to_its_own` |

## crates/dome/src/walls.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Filter::install` | block | `66410877` | the filter program outlives the call and its length is right | `filters_kill`; `verify/filters/run.sh` and its planted faults |
| `Lock::close` | block | `8d7fed2b` | the Landlock structures match the kernel ABI and live across the calls; the descriptor is a new one of ours | `each_part_takes_its_own` with the control `PK_LANDLOCK3`; `a_lock_that_cannot_be_closed_is_an_error` |
| `version` | block | `3309706c` | asks for the version, no pointer | by reading only (nothing to check: no pointer) |
| `libraries` | block | `2deb0959` | a valid C string; these are libraries the C library would load by itself, and they stay loaded | by reading only; exercised by `libraries_get_along` |

## crates/dome/src/zygote.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `memory_file` | block | `bea64127` | a constant name | by reading only |
| `memory_file` | block | `68045d99` | a constant name; before Linux 6.3 the flag is unknown | by reading only |
| `restrict_own_branches` | block | `156c8c73` | a system call that takes numbers only, no pointer | `the_zygote_has_restricted_branches_only_when_asked_or_does_not_run` |
| `spawn` | block | `d9913b34` | a new descriptor (checked above), owned once | by reading only |
| `spawn` | block | `f1ee8b23` | the bytes live across the call | by reading only |
| `spawn` | block | `11182062` | the call fills two numbers of a live array | by reading only |
| `spawn` | block | `21ec4e7a` | two new descriptors, owned once from here on, and closed on every way out | by reading only |
| `spawn` | block | `47417d62` | the option is read from `on`, which lives | by reading only |
| `spawn` | block | `6fbfa3c0` | the child makes only async-signal-safe calls between `fork` and `exec` | by reading only; exercised by `the_zygote_gets_nothing_else_of_ours_or_does_not_run` (it can't see a call that isn't async-signal-safe) |
| `spawn` | block | `39bfb0c7` | as above; the child ends here, in the program or in `_exit` | by reading only but for the allocator: `a_new_process_allocates_nothing_before_its_program`, whose control (`PK_CARELESS`) allocates once; it can't see another call that isn't async-signal-safe |

## crates/flake/src/arena.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Frame::zeroed` | block | `bd125da6` | a frame just allocated is referenced by nobody else, and `ptr` points at one whole page of the arena | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `Frame::run` | fn | `eb5f5355` | callers overwrite every page before it is shared, read or mapped (its contents are another machine's) | proof `verify/pagestate` (`Pages::renew` fills every page of a run) |
| `Frame::extent` | fn | `1581c281` | as `run`: every page is overwritten before use | proof `verify/pagestate` (`Pages::renew`) |
| `Frame::from_slice` | block | `72729b2e` | a slice is `len` readable bytes; `from_raw` asserts `len <= PAGE_SIZE` | by reading only |
| `Frame::from_raw` | fn | `8a2f6003` | `src` has `len` readable bytes (may be guest memory that changes: read once by `raw::copy`); the new frame is unique; `len <= PAGE_SIZE` is asserted | by reading only; exercised by `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `Frame::read` | fn | `a9345354` | nobody writes the page while the returned reference lives (a machine at rest, or a page in nobody's page map) | by reading only: at each caller |
| `Frame::read` | block | `eb192843` | as `Frame::read`: the frame is live, the caller keeps it unchanged | by reading only |
| `Frame::copy` | block | `ec53abf7` | `ready` gives one live page of the arena, `PAGE_SIZE` readable bytes | by reading only |
| `Frame::bytes` | fn | `ed4bdd6e` | the page is in memory and nobody writes it while the reference lives | by reading only: at each caller; `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) reads through it |
| `Frame::bytes` | block | `a57a71a2` | as `Frame::bytes` | by reading only |
| `Frame::peek` | block | `16d4ac6c` | both pointers name one whole page each; the source may be written by a guest, which `raw::copy` tolerates (one read of each byte) | by reading only for the pointers; that a guest may write the source meanwhile: `a_page_that_a_guest_writes` |
| `Frame::make_mut` | fn | `9532bbe7` | the page is in memory and, once `own_ptr` copied a shared one, referenced by this handle alone; nobody else reads or writes it while the reference lives | by reading only: at each caller |
| `Frame::make_mut` | block | `bf54876f` | as `Frame::make_mut` | by reading only |

## crates/flake/src/bits.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Slab::note` | block | `d0c273ef` | `i` is a cell index below the slab's size (from `alloc`); the bits' lock is held, as the `&mut Bits` shows | by reading only; exercised by `each_cell_is_counted_on_who_took_it`, `a_tiny_arena_gives_each_cell_to_one` (an index out of range would not be seen) |
| `Slab::assign` | block | `45148c9b` | as `note`; the caller holds a reference to cell `i`, and the lock is held | by reading only; exercised by `each_cell_is_counted_on_who_took_it` |
| `Slab::nobody` | block | `ffe29d6e` | as `note`; the caller holds references to the cells, and the lock is held | by reading only; exercised by `free_cells_with_memory_are_counted` |
| `Slab::free_bit` | block | `45148c9b` | as `note`; the lock is held | by reading only; exercised by `each_cell_is_counted_on_who_took_it` |
| `Slab::empty` | block | `258e65c5` | the range lies in the slab's own shared mapping, and the caller owns those cells: nobody else sees them lose their contents | by reading only |
| `Slab::empty` | block | `87729216` | the caller owns the `n` cells from `i`, inside the mapping | by reading only |
| `Slab::trim` | block | `0d284640` | the words given back are wholly free under the lock: no cell of them is referenced | `trim_gives_back_only_what_is_free`, `free_cells_between_others_give_their_memory_back` (the contents of cells in use are checked after each trim) |
| `Slab::shred` | block | `e4f821e9` | the cells are free under the lock and lie inside the mapping | `free_cells_between_others_give_their_memory_back` (the contents of the cells that stay are checked after the shreds) |
| `back` | block | `fc9ce121` | `at` and `bytes` name reserved address space that nobody uses yet; `MAP_FIXED` replaces only it | by reading only |

## crates/flake/src/cold.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Source::read_many` | block | `ab4130cd` | each pointer names one page that the caller gives to this read alone | by reading only; exercised by `pages_taken_over_are_the_same_pages` |
| `bits` | block | `e6540655` | `AtomicU64` and `u64` have the same size, alignment and validity; the vector is new and not shared | by reading only |
| `warm` | block | `15bb6081` | the caller holds the frame, and until its bit is cleared every other reader waits, so this write is the only access | `pages_taken_over_are_the_same_pages`, `a_page_in_no_place_while_it_moves_is_noticed`; the book (`PK_BOOK`: no frame mapped by a confined process is free, one that may be written is mapped by nobody else), with and `PK_COLDMAP`, controls `PK_NOLIMBO`, `PK_NOCOW`, `PK_NOSHARE` |
| `send` | fn | `ab50c176` | the caller holds every reference to these frames, nobody has them mapped, and nobody reads or writes them meanwhile | `cold_pages`, `mixed_ages`; the book (d) with control `PK_COLDMAP` |

## crates/flake/src/limbo.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `at_rest` | fn | `217c6247` | no guest of the machine runs or begins while `f` runs (a promise of the caller; the flag only records it) | the book (c) with control `PK_NOSHARE` |
| `working` | fn | `1e3972f9` | with `still`, no guest of the machine runs until the `Said` is dropped: the caller holds the engine lock | the book (c) with control `PK_NOSHARE` |
| `seen_to` | fn | `6a0bec45` | the copy was made at rest, or every guest that may write the shared pages was told before it runs again | the book (c) with control `PK_NOSHARE` |

## crates/flake/src/map.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `slots` | block | `b16fe156` | the caller holds a reference to node `n` (or `n` is 0, the empty node), and nobody changes a node it does not own alone | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed); `matches_model`, `clone_isolates_writes` |
| `slots_mut` | fn | `0b1fa269` | the caller has node `n` alone, and the tree that holds it borrowed alone | by reading only: at each caller, of which `set_child` is under proof `verify/map`; `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `slots_mut` | block | `2e6ee696` | as the caller says: `n` is a node of the slab, ours alone | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `set_child` | fn | `4e5916d3` | the caller has node `n` alone; a reference that the slot held has been taken over, and one that `v` is moves in | proof `verify/map` (`own`, `leaf_mut`, `put`: every caller, counts exact and the node ours alone); `unmapped_places_leave_no_nodes` |
| `set_child` | block | `2c26bb86` | as the caller says | proof `verify/map` (`leaf_mut`, `put`) |
| `new_node` | block | `5836a82a` | the node was just allocated, so nobody else has it, and it has room for 64 slots | by reading only: that the slab gives a cell nobody has is assumed by the proof (`verify/map`, ASSUMPTIONS.md); `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `own` | fn | `e20c9d13` | `slot` owns its reference and the caller has the tree alone; a shared node is copied first, so the node is this tree's alone afterwards (its `# Safety` section) | proof `verify/map` (`own`: the node has one reference afterwards and every count is exact); `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed); `clone_isolates_writes` |
| `Tree::slot_mut` | block | `ee2ebe0d` | `leaf_mut` made the leaf and every node above it this tree's alone, and the tree is borrowed alone | proof `verify/map` (`leaf_mut`); `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed); `clone_isolates_writes` |
| `Tree::clear` | block | `a74776cf` | the tree is borrowed alone (`&mut self`), so `own`'s condition holds for the root | `unmapped_places_leave_no_nodes` |
| `Tree::leaf_mut` | block | `8942856b` | a local slot, the root or a copy of a slot goes to `own`, and a node that `own` made ours alone to `set_child`, with the tree borrowed alone; each call's condition is what the proof needs of it | proof `verify/map` (`leaf_mut`: every node on the way down has one reference, and `own`'s counts are exact) |
| `Tree::leaf_mut` | block | `55680f8f` | a local slot, the root or a copy of a slot goes to `own`, and a node that `own` made ours alone to `set_child`, with the tree borrowed alone; each call's condition is what the proof needs of it | proof `verify/map` (`leaf_mut`: every node on the way down has one reference, and `own`'s counts are exact) |
| `Tree::leaf_mut` | block | `0dedf286` | a local slot, the root or a copy of a slot goes to `own`, and a node that `own` made ours alone to `set_child`, with the tree borrowed alone; each call's condition is what the proof needs of it | proof `verify/map` (`leaf_mut`: every node on the way down has one reference, and `own`'s counts are exact) |
| `Tree::leaf_mut` | block | `861b6a45` | a local slot, the root or a copy of a slot goes to `own`, and a node that `own` made ours alone to `set_child`, with the tree borrowed alone; each call's condition is what the proof needs of it | proof `verify/map` (`leaf_mut`: every node on the way down has one reference, and `own`'s counts are exact) |
| `Tree::leaf_mut` | block | `a7d2defa` | a local slot, the root or a copy of a slot goes to `own`, and a node that `own` made ours alone to `set_child`, with the tree borrowed alone; each call's condition is what the proof needs of it | proof `verify/map` (`leaf_mut`: every node on the way down has one reference, and `own`'s counts are exact) |
| `Tree::put` | fn | `85e419d8` | `f` is a frame of which the caller gives up one reference (its `# Safety` section) | proof `verify/map` (`insert`, the one caller, passes `into_raw` of a `Frame`) |
| `Tree::put` | block | `5435d8d9` | the leaf is ours alone (`leaf_mut`); what the slot held goes to the caller, `f` comes in with its reference | proof `verify/map` (`put`) |
| `clear` | fn | `24e86c71` | as `own`: `slot` owns its reference and the caller has the tree alone (no `# Safety` section states it) | `unmapped_places_leave_no_nodes`; `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `pick` | block | `89ed0e69` | `Frame` is `#[repr(transparent)]` over `u32`, and a slot above `HOLE` owns one reference, so the reference lives as long as the slot | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `PageMap::get_mut` | fn | `02ad2865` | the page is in memory and nobody else reads or writes it while the reference lives (no guest writes it) | by reading only: at each caller; `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) writes through it |
| `PageMap::get_mut` | block | `4d23cbfe` | `own_ptr` made the page this map's alone; the caller keeps other readers and writers away | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed) |
| `PageMap::own_ptr` | block | `99268121` | the slot holds a frame (filled just above), `Frame` is a transparent `u32`, and writing the handle through `own_ptr` keeps the slot's one reference | `threads_share_and_drop_maps` (`fuzz/memmodel`: a page map against a model, a recycled or torn page is noticed); `a_copy_of_a_fork_point_owns_only_what_it_writes` |
| `PageMap::insert` | block | `a4a7f78e` | `f` was a `Frame`, whose reference `into_raw` hands over | proof `verify/map` (`insert`) |

## crates/flake/src/raw.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `copy` | fn | `670d28b6` | `n` bytes at `src` are readable and `n` at `dst` writable; overlap gives unspecified bytes but no fault. One `rep movsb`, so each source byte is read once, also while a guest writes it. Under Miri and Kani a loop of one-byte atomic accesses stands in for it; Miri's goes through the raw pointers, as a `&AtomicU8` would ask for the right to write at `src` | by reading only for the caller's pointers and for the instruction; that each byte is read once while a guest writes: `a_page_that_a_guest_writes`, also under Miri (`scripts/miri.sh`), with the loop in place of the instruction |
| `clear` | fn | `730fa476` | `n` bytes at `dst` are writable | by reading only |

## crates/flake/src/slab.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `host_page` | block | `e478079f` | `sysconf` takes no pointer | by reading only |
| `unsafe impl<T> Send for Stays<T>` | impl | `40590e93` | only an address in a mapping that lives as long as the process; each use says at its own place why it may read or write there | by reading only that each use is allowed; for pages and the counts of references under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `the_last_of_two_threads_writes_after_the_other_has_read`, whose control (`snowglob_miri_control`) takes the order out of `decref`, and Miri reports the data race |
| `unsafe impl<T> Sync for Stays<T>` | impl | `a46cae36` | as `Send`; cells are handed out under a lock and by atomic counts | as `Send` |
| `try_reserve` | block | `d9ec56a6` | under Miri only: the layout is never of size 0 | by reading only |
| `try_reserve` | block | `b5e14f21` | a new anonymous mapping aliases nothing; the result is checked for `MAP_FAILED` | by reading only |
| `affordable` | block | `f6660916` | the range was mapped just before and never used | by reading only |
| `Slab::new` | block | `3f9231d9` | the three ranges (guard, counts, cells) lie inside the mapping just made | by reading only |
| `Slab::new` | block | `32cde12a` | `raw + guard` lies inside the mapping just made | by reading only |
| `Slab::new` | block | `32cde12a` | inside the mapping | by reading only |
| `Slab::ptr` | block | `c79689d7` | `i` comes from `alloc` or is below `first`, so it is below the number of cells | by reading only; exercised by `a_tiny_arena_gives_each_cell_to_one`, `cells_below_the_first_go_to_nobody` (an index out of range would not be seen) |
| `Slab::rc` | block | `cd548a11` | as `ptr`: `i` is in range | by reading only; exercised by `a_tiny_arena_gives_each_cell_to_one` |
| `Slab::give_back` | block | `a5f98280` | whole host pages of the private mapping whose every cell is free and ours; contents are unspecified until `alloc` | by reading only |

## crates/flurry/src/ahead.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Space::write_ahead` | block | `1c38f6c2` | every frame of the run is filled by `renew` with a copy or zeroes before its place is given out; one it refuses is dropped unread | proof `verify/pagestate` (`Pages::renew`) |
| `Space::near` | block | `08a1f18f` | as in `write_ahead`: `renew` fills every frame before anybody sees it | proof `verify/pagestate` (`Pages::renew`) |
| `Space::near` | block | `03bfe50f` | a run of `count` frames is consecutive in the arena, so `d` pages past its first stay inside it | by reading only |

## crates/flurry/src/away.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `flat` | block | `1fa0bbc0` | the blocks are plain bytes, and each is as long as its alignment, so the slice covers them exactly | `there_and_back` |
| `flat_mut` | block | `302787a3` | as `flat`; every byte pattern is a valid block | `there_and_back` |
| `Store::new` | block | `096223a2` | a call on our own file without pointers | by reading only |
| `Store::read_many` | block | `61f96d8e` | each pointer names a page that the caller gives to this read alone; `b` is our buffer | by reading only; exercised by `there_and_back`, `damage_is_noticed` |
| `Away::put` | fn | `a95fe6cc` | the caller holds every frame, nobody else does or has them mapped, and nobody reads or writes them meanwhile | by reading only that the frames are unmapped and nobody reads or writes them; that only frames held alone are chosen: `only_what_nobody_else_has`, `what_the_caller_holds_goes_too` |
| `Away::put_in` | block | `383fc88d` | a live frame that nobody writes (the condition of `put`) | by reading only that nobody writes the frame; that it is held alone: `only_what_nobody_else_has` |
| `Away::put_in` | block | `94558567` | as `put`: the frames are exclusive and unmapped; the chunks sent are not read or written again | by reading only; exercised by `there_and_back`, `cold_pages` |

## crates/flurry/src/calls.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Calls::run` | block | `1b563d0c` | the command words are plain numbers; the slice covers exactly them | by reading only |

## crates/flurry/src/enter.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `learn` | block | `aec941f0` | between `fork` and `_exit` the child makes only plain system calls (async-signal-safe); the page is shared with nobody else | by reading only but for the allocator: `a_new_process_allocates_nothing_before_its_program`, whose control (`PK_CARELESS`) allocates once; it can't see another call that isn't async-signal-safe |
| `Door::anybody` | block | `dfd676eb` | one valid `pollfd` | by reading only |
| `Door::wait` | block | `f2e11c62` | `n` is the structure of 80 bytes that `SECCOMP_IOCTL_NOTIF_RECV` fills | by reading only; exercised by `a_wait_ends_with_the_process_at_any_moment` |
| `Door::gone` | block | `9882c177` | one valid `pollfd` | by reading only |
| `Door::answer` | block | `c87f9843` | `r` is the structure of 24 bytes that `SECCOMP_IOCTL_NOTIF_SEND` reads | by reading only; exercised by `a_call_that_the_host_makes_again_is_not_a_new_one` |

## crates/flurry/src/guest.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Piece::new` | fn | `b30cd4ef` | `page` is a live page of 4096 bytes; `in_page` keeps the piece inside it | by reading only that the page is live; that the piece stays inside it: Kani `a_piece_lies_in_its_page` |
| `Piece::copy_to` | block | `24b1f839` | `n` bytes inside the piece's page (as `Piece::new` made it, whose condition is that the page lives); `out` is ours and as long (asserted) | Kani `a_piece_is_read_whole` |
| `Piece::push_to` | block | `3c26c35a` | the piece's bytes as `copy_to`; the room was just reserved, and all of it is written before `set_len` counts it | Kani `a_piece_goes_to_the_end_of_a_list` |
| `Piece::copy_from` | fn | `ab369665` | the page was asked for with `Access::Write`, so it is this machine's alone (no copy shares it) | `a_write_after_a_read_leaves_the_copy_alone`; the bytes: Kani `a_piece_is_written_whole` |
| `Piece::copy_from` | block | `4e0dd768` | as `copy_from` | `a_write_after_a_read_leaves_the_copy_alone`; the bytes: Kani `a_piece_is_written_whole` |
| `Memory::mm_read` | block | `88f87e99` | `mm_page` gives a live page of 4096 bytes | by reading only that `mm_page` gives a live page; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Memory::mm_write` | block | `11b76fae` | a live page of 4096 bytes, this machine's alone as it was asked for writing | by reading only that the page lives and is this machine's alone; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Memory::mm_write` | block | `2d8e19e2` | as above | by reading only |
| `Memory::mm_update` | block | `cb3e920e` | a page of this machine alone, and a word aligned to 4 (checked above) inside it | by reading only |
| `word` | block | `cb24d03f` | aligned to 4 (checked above), inside a live page; for reading the word may be a copy's too, and only `load` is used then | by reading only; exercised by `what_is_given_for_reading_is_a_copys_too` |
| `Reach::piece` | block | `33a4abd0` | `page` gives a live page | by reading only that `page` gives a live page; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Reach::load_file` | block | `95c350ca` | a live page of this machine alone; the file system was only read since | by reading only |
| `Reach::load_file` | block | `4d35252e` | a live page, this machine's alone as it was asked for writing | by reading only that the page lives and is this machine's alone; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Reach::load_file` | block | `194ac38d` | as above: `n` writable bytes of that page from `p`, which are a piece's; the page may be the file's own only if this address space maps the file, and then the branch above takes a buffer | by reading only that the page lives and is this machine's alone; the piece's bounds: Kani `a_piece_lies_in_its_page`; the overlap with the file's page: `a_read_into_the_files_own_page_stops`, and the branch by `reads_and_writes_through_the_files_own_mapping`, control `PK_ALIASDIRECT` |
| `Reach::store_file` | block | `4d35252e` | a live page; nothing changed since | by reading only |
| `Reach::store_file` | block | `4d35252e` | a live page | by reading only that the page lives; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Reach::store_file` | block | `d0dad5d2` | as above: `n` readable bytes of that page from `p`, which are a piece's; none of the file's, as in `load_file` | by reading only that the page lives; the piece's bounds: Kani `a_piece_lies_in_its_page`; the overlap: `a_write_from_the_files_own_page_stops`, and the branch by `writes_from_the_files_own_mapping`, control `PK_ALIASDIRECT` |
| `Reach::put` | block | `06dc51d9` | a live page, this machine's alone as it was asked for writing | by reading only that the page lives and is this machine's alone; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Reach::put` | block | `083715b8` | as above | by reading only; the bytes: Kani `a_piece_is_written_whole` |
| `Reach::put_partial` | block | `a839c8c8` | a live page, this machine's alone as it was asked for writing | by reading only that the page lives and is this machine's alone; the piece's bounds: Kani `a_piece_lies_in_its_page` |
| `Reach::put_partial` | block | `9fdf1b42` | as above | by reading only; the bytes: Kani `a_piece_is_written_whole` |
| `Reach::words` | block | `820a33b8` | a live page of this machine alone, aligned; whoever else writes it does so atomically | by reading only |

## crates/flurry/src/layout.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Layout::send_away` | fn | `aa086959` | no guest runs or begins, and `let_go` gives up every confined process that maps these pages before they are sent | by reading only; the book (a) notices a frame that is mapped and freed |
| `Layout::send_away` | block | `17e86063` | the caller keeps the machine at rest; `let_go` and `only_mine` leave the frames exclusive and unmapped | by reading only |
| `Layout::lay_out` | block | `50e2da29` | every frame of the extent is zeroed (a gap) or filled with a whole page (a copy) below before it is shared | by reading only |
| `Layout::lay_out` | block | `aa53f7cf` | `g` is new and this function's alone | by reading only |
| `Layout::lay_out` | block | `e3e22576` | two live frames, the new one this function's alone; one whole page each | by reading only |

## crates/flurry/src/lib.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Cpu::new` | block | `a93f0e87` | `p` is valid for writes, and every field is written before `assume_init` | by reading only |

## crates/flurry/src/mm.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Mm::fork` | block | `9436896d` | `seen_to`: the copy is made at rest, or every guest that may write is told before it runs again (the caller, `fork`, takes write rights first) | `no_copy_is_made_in_the_middle_of_a_turn`; the book (b) with control `PK_NOCOW` |
| `Mm::poke` | block | `ee3f58d1` | `n` bytes from `o` lie within one page, which `own_ptr` made this map's alone | by reading only |

## crates/flurry/src/native.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `ring` | block | `c1891a51` | one byte that lives; an error (the process gone) is of no interest | by reading only; exercised by `the_watchdog_rings_the_bell_of_the_turn_it_holds` |
| `rings` | block | `db676693` | plain calls on descriptors and memory of ours | by reading only |
| `Lane::load` | block | `a45c13ac` | the register state is plain numbers; the slice covers exactly it | Kani `registers_are_written_inside` |
| `Lane::store` | block | `1c8e3cd2` | as above; every byte pattern is valid | Kani `registers_are_read_inside` |
| `fuzz_frame` | block | `b34edf81` | in builds with `hostile` only: the descriptor is new, and owned once | by reading only |
| `Go::run` | block | `ffaff27e` | a private futex wake of a static | by reading only |

## crates/flurry/src/pagestate.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `filled` | block | `b892b973` | `f` is new and nobody else has it | proof `verify/pagestate` |

## crates/flurry/src/place.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `unsafe impl Send for Pages` | impl | `951a67bf` | the memory is mapped as long as the process lives, and no safe method gives a plain reference to it | by reading only |
| `unsafe impl Sync for Pages` | impl | `fd33ce74` | what both sides or two of our threads change is reached by atomics; the rest by one thread of ours at a time: the CPU of a lane its control pages, whoever holds `Stub::helper` the commands | by reading only but for two CPUs on one lane, which end the machine (`a_lane_has_one_cpu_at_a_time`, control `PK_TWOONLANE`) |
| `Pages::range` | block | `a4bc1917` | `at + len` was just checked against the length of the pages | Kani `bytes_go_to_their_place` |
| `Pages::one` | block | `1f3b5863` | `len` is a power of two and `at` was checked, so this is an aligned word inside | Kani `a_word_lies_inside` |
| `Pages::word` | block | `ddfc722c` | inside, aligned, and mapped as long as we live | by reading only that the mapping lives; inside and aligned: Kani `a_word_lies_inside` |
| `Pages::set` | block | `0892e90f` | as above | by reading only that the mapping lives; inside and aligned: Kani `a_word_lies_inside` |
| `Pages::read` | block | `8f87fbbe` | inside; `to` is ours and can't overlap; the other side may write there meanwhile, which `raw::copy` tolerates | Kani `bytes_go_to_their_place` |
| `Pages::write` | block | `cc21c18c` | as above | Kani `bytes_go_to_their_place` |
| `Pages::atomic` | block | `bad2cd46` | inside, aligned, and our mapping stays | by reading only that the mapping lives; inside and aligned: Kani `a_word_lies_inside` |
| `Pages::ours` | fn | `5bc78d2f` | the other side can't write these bytes, and nobody else of ours uses them meanwhile | proof `verify/place` (shared pages are wiped before a process gets them); `a_place_used_again_shows_nothing` |
| `guarded` | block | `c37d4b9c` | a mapping of our own; what is made accessible lies inside it | by reading only |
| `erase` | block | `25f32324` | whoever calls holds the place alone | by reading only; exercised by `a_place_that_cannot_be_wiped_stops_nobody` |
| `behind` | block | `8ec8042b` | the callers stay inside a mapping of ours | by reading only |
| `unsafe impl Send for Place` | impl | `4b5b03d1` | the pointers are into mappings that live as long as the place | by reading only |
| `unsafe impl Sync for Place` | impl | `75848c9a` | by `&Place` only its number and `Pages` can be had; to wipe or pass on a place takes the place itself | by reading only |
| `Place::left` | block | `f8103ca8` | the place belongs to nobody, so nobody writes it | by reading only; exercised by `a_place_used_again_shows_nothing` |
| `unsafe impl Send for Clean` | impl | `04982408` | as for `Place` | by reading only |
| `unsafe impl Send for Places` | impl | `386c0815` | as for `Place` | by reading only |

## crates/flurry/src/procs.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `gone` | block | `74a61e9e` | one valid `pollfd` | by reading only |
| `ancillary` | fn | `4682c4b1` | `h` was filled by a successful `recvmsg`; its control buffer is read only through the `CMSG_*` macros, within `msg_controllen` | by reading only |
| `memfd` | block | `fd6e98f8` | a C string that lives, and a descriptor that `memfd_create` just returned (checked by `cvt`), owned once (no `SAFETY` comment) | by reading only |
| `map` | block | `0b834ea0` | a new shared mapping of our own file; the result is checked for `MAP_FAILED` (no `SAFETY` comment) | by reading only |
| `lasting` | block | `e47301ce` | two calls without pointers | by reading only (nothing to check: no pointer) |
| `open_host` | block | `0136482f` | plain calls on our end of the link; the kernel fills the message no further than the lengths given | by reading only |
| `know_files` | block | `7e2fd4b6` | `rlimit` is plain numbers, all zeros valid | by reading only |
| `know_files` | block | `8635ebda` | the call fills a struct of ours | by reading only |
| `task_limit` | block | `7e2fd4b6` | `rlimit` is plain numbers, all zeros valid | by reading only |
| `task_limit` | block | `db847cc0` | the call fills a struct of ours | by reading only; its result is read in `a_low_ulimit_u_bounds_the_confined_processes` |
| `Host::hear` | block | `6cc27006` | the kernel fills no more than the lengths given | by reading only; exercised by `a_start_comes_from_the_process_that_the_parent_named` |
| `Host::end` | block | `453aebaf` | 4 bytes of a live array | by reading only |
| `Host::start` | block | `57fb3ed5` | 16 bytes of a live array | by reading only; exercised by `a_start_comes_from_the_process_that_the_parent_named` |
| `Host::start` | block | `f256062d` | an `ioctl` with a number, no pointer | by reading only |
| `Host::start` | block | `4ca863ab` | a valid mask of 8 bytes; the thread id comes from the control page and is only a number to the host, which checks it | by reading only |
| `orphaned` | block | `85d70267` | `_exit` ends the process | by reading only |

## crates/flurry/src/regs.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Regs::fp_bytes` | block | `d7320d9d` | `f` is plain numbers of as many bytes as the array returned | by reading only |
| `Regs::fp_bytes_mut` | block | `90fa4c30` | as above; every byte pattern is valid | by reading only |

## crates/flurry/src/slots_native.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Slots::all` | block | `b1d1729c` | `K` holds the reference to the CPU of slot `cur`; `Slots` reaches only the others through the raw pointer. The `&mut` to the whole list that reaching them makes covers the boxes' pointers, not the CPUs behind them | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `the_current_cpu_stays_valid_while_the_others_are_reached`, whose control (`snowglob_miri_control`) writes through a second reference to the current CPU |
| `Slots::keys` | block | `bfeee948` | nothing else refers to the keys while `Slots` lives | by reading only |
| `Slots::at` | block | `96ac1363` | `i` is not the current slot, whose CPU `K` holds | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `the_current_cpu_stays_valid_while_the_others_are_reached`, whose control (`snowglob_miri_control`) writes through a second reference to the current CPU |
| `Slots::at` | block | `96ac1363` | planted, built only with `cfg(snowglob_miri_control)`: a second reference to the current CPU, written while `cpu` lives. Undefined behaviour on purpose | the control of `the_current_cpu_stays_valid_while_the_others_are_reached` in `scripts/miri.sh`, which fails unless Miri reports it under both models |
| `Slots::bind` | block | `4f058b5f` | nothing else refers to these fields while `Slots` lives | by reading only |
| `Slots::look` | block | `4d5d2933` | nothing else refers to the field | by reading only |
| `Slots::looks` | block | `c0a07854` | nothing else refers to the field | by reading only |
| `Slots::switch` | block | `49c0595f` | adding a slot moves no CPU: they are boxed, so references to them stay valid | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `the_current_cpu_stays_valid_while_the_others_are_reached`, whose control (`snowglob_miri_control`) writes through a second reference to the current CPU (the list grows twenty times while one CPU is handed out) |
| `Slots::switch` | block | `96ac1363` | the CPU moves from slot `cur` to slot `i`, and nobody else holds either | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `the_current_cpu_stays_valid_while_the_others_are_reached`, whose control (`snowglob_miri_control`) writes through a second reference to the current CPU |
| `Slots::switch` | block | `12d95226` | nothing else refers to the field | by reading only |

## crates/flurry/src/smp.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `futex` | block | `c966bdd2` | a private futex wait or wake on a live word of ours; the timeout, if any, lives | by reading only |
| `prompt` | block | `4a414410` | `prctl` with numbers only | by reading only |
| `unsafe impl<T: Send> Sync for Locked<T>` | impl | `0bf6094c` | one thread at a time reaches what is inside: the one that holds the lock of the machine. The bound `T: Send` is the compiler's to check | `Locked::get` looks at it in builds for tests (`who_reaches_a_machine_has_its_lock`, control `PK_LOCKLESS`), and so in all hostile runs; in the product by reading |
| `Smp::vcpu` | block | `3d6e54c8` | `working(false)` marks this thread busy and claims no rest | by reading only |
| `Smp::vcpu` | block | `e3666416` | a system call with numbers only | by reading only |
| `Smp::vcpu` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::vcpu` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::vcpu` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::alarm` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::rest` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::shared` | block | `70c1df5b` | an aligned word of a page of the machine's own, written by its processes only atomically; with the lock held nothing of ours moves or frees the page | by reading only |
| `Smp::with` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::with` | block | `81fb5e92` | with the lock held, no guest runs when `st.run` says all are absent; else the thread is marked busy | the book (c) with control `PK_NOSHARE` |
| `Smp::freeze` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::freeze` | block | `f04ad6b1` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::thaw` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::drive_for` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::finish` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Cpus::new` | block | `eaea41f6` | the `Smp` was just made; nobody else has it | by reading only |
| `Cpus::run` | block | `3d6e54c8` | `working(false)` marks this thread busy and claims no rest | by reading only |
| `Cpus::drop` | block | `c9d10930` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::host` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |
| `Smp::host` | block | `ec951968` | the engine's lock is held, so `st` is reached by this thread alone | by reading only |

## crates/flurry/src/util.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `own` | block | `b19ee1b9` | `Copied` takes every write right from the process before it runs again, so `seen_to`'s condition holds | `table_clones_diverge`; the book (c) with control `PK_NOSHARE` |
| `own` | block | `3ea6a5e8` | this is the only strong reference, borrowed mutably, and no `Weak` exists to make another | `table_clones_diverge` |

## crates/flurry/src/watchdog.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `relook` | block | `c5b3ebf1` | `getpid` takes no pointer | by reading only |
| `cpus` | block | `7e2fd4b6` | `cpu_set_t` is plain bits, all zeros valid | by reading only |
| `cpus` | block | `1ff19973` | the call writes at most the size given into a set of ours | by reading only |
| `cpus` | block | `0b205192` | `CPU_ISSET` reads a set of ours at an index below `CPU_SETSIZE` | by reading only |
| `ordered` | block | `751da9ac` | amd64 always has `lfence` and `rdtsc`; the fence keeps the read after what came before | by reading only |
| `turns` | block | `c15097a5` | a system call into memory of ours, no more than the size given | by reading only |
| `counter` | block | `87a1ceb6` | `rdtscp` is used only where `mode` found it on this processor | by reading only; exercised by `a_look_that_was_not_finished_counts_as_skewed` |
| `thread` | block | `85d70267` | `_exit` ends the process | by reading only |
| `watch` | block | `192e0437` | a private futex wait on a static word, with a timeout of ours | by reading only |
| `tsc` | block | `83d27ee2` | amd64 always has `rdtsc` | by reading only |

## crates/flurry/src/weigh.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `most` | block | `99f647df` | all zeros is a valid value of the struct, and the call fills it | by reading only; exercised by `a_process_weighs_what_it_has_until_the_host_took_it_away` |

## crates/fs/src/codec.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Fs::encode` | block | `ed580849` | `may_copy` above refuses a machine whose guests may write these pages, so nobody writes the frame while it is read | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |

## crates/fs/src/lib.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `Fs::read_at` | block | `c33e93d3` | a slice is `len` writable bytes of ours, disjoint from the file's frames | the slice by its type (no `&mut` to a frame of the file lives while `self` is borrowed); each copy that would overlap the page of the file it reads stops (`apart`): `a_read_into_the_files_own_page_stops` |
| `Fs::read_raw` | fn | `86e37aaf` | `dst` has `len` writable bytes. That none of them lies in the page of the file that a copy reads is no longer the caller's to keep: `apart` stops such a copy. Still, a caller whose address space maps the file (`maps_ino`) goes through a buffer | by reading only that flurry's page is live (`Reach::load_file`). The length is a slice's at `read_at` and a piece's at `load_file` (Kani `a_piece_lies_in_its_page`). The overlap is checked: `apart` stops it (`a_read_into_the_files_own_page_stops`), and crystal's choice of the buffer is tested by `reads_and_writes_through_the_files_own_mapping`, whose control `PK_ALIASDIRECT` leaves the buffer out and is stopped there (`with_the_buffer_left_out_a_copy_onto_the_files_own_page_is_noticed`) |
| `Fs::write_at` | block | `d959aca0` | a slice is `len` readable bytes of ours | the slice by its type; a copy from a page of the file into that page stops (`apart` in `write_raw`): `a_write_from_the_files_own_page_stops` |
| `Fs::write_raw` | fn | `8e25fa7c` | `src` has `len` readable bytes. That none of them lies in the page of the file that a copy writes is no longer the caller's to keep: `apart` stops such a copy (a whole page goes to a new frame, `Frame::from_raw`). Still, a caller whose address space maps the file goes through a buffer and `write_at` | by reading only that flurry's page is live (`Reach::store_file`). The length is a slice's at `write_at` and a piece's at `store_file` (Kani `a_piece_lies_in_its_page`). The overlap is checked: `apart` stops it (`a_write_from_the_files_own_page_stops`), and crystal's choice of the buffer is tested by `writes_from_the_files_own_mapping`, whose control `PK_ALIASDIRECT` leaves the buffer out and is stopped there (`with_the_buffer_left_out_a_copy_onto_the_files_own_page_is_noticed`) |
| `Fs::freeze_except` | block | `acb2b198` | `may_copy` above refuses a machine whose guests may write these pages | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Fs::freeze_except` | block | `f1b8ec2b` | as above | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Fs::freeze_except` | block | `9db698d6` | both frames are of a machine that `may_copy` let through: no guest may write them while they are compared (the `SAFETY` comment stands above, at the first call) | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `Fs::freeze_except` | block | `f1b8ec2b` | both frames are of a machine that `may_copy` let through: no guest may write them while they are compared (the `SAFETY` comment stands above, at the first call) | by reading only (the caller's rest); `may_copy` ends a copy, or a read of its pages, made on a thread that works for a running machine: `a_copy_beside_a_turn_ends_the_machine`, control `PK_COPYASIDE` |
| `clear` | block | `74c309ed` | within one page | an `assert!` in `clear` before the copy: `a_piece_across_a_page_is_not_cleared`; the random sequences of `tests/props.rs` (`hostile_arguments`, `epoch_tracks_moved_pages`) cut and punch holes at any offset through it, and stop there when a caller's arithmetic crosses a page (tried once by hand, with `punch_hole` given one byte more) |
| `clear` | block | `df0f9f5d` | as above, and the page belongs to this map alone | the bound as above; that `own_ptr` gives a page of this map alone, `clone_isolates_writes` in flake (also under Miri, `scripts/miri.sh`), which fails if a write through it reaches the copy it came from |

## crates/net/src/addr.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `own_addresses` | block | `9a9035f7` | the list is read only between `getifaddrs` and `freeifaddrs`, and each address as the type its family says | by reading only; exercised by `own_addresses_are_asked`, `a_private_range_does_not_open_this_host` |

## crates/net/src/audit.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `has_room` | block | `4d9f2eee` | a plain struct, filled by the call; the descriptor is open | by reading only |

## crates/net/src/broker.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `reset` | block | `a49ac5b8` | the option value is a valid `linger` of the size given | by reading only |
| `Loop::run` | block | `99f6448b` | `fds` is a valid array of its length, of descriptors that stay open meanwhile | by reading only |

## crates/net/src/policy.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `operator_file` | block | `3b9d84e7` | a plain query | by reading only |

## crates/net/src/process.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `run` | block | `3b9d84e7` | a plain query | by reading only |
| `run` | block | `7a1276be` | plain queries | by reading only |
| `run` | block | `ee8ad1f7` | standard input is open and nothing else uses it: Rust's runtime opens `/dev/null` on 0, 1 and 2 if they are closed, so no file of ours can be taken for the link | by reading only |
| `raise_descriptor_limit` | block | `18d1ec04` | `l` is valid for both calls. If it fails, fewer connections fit; that is not an error | by reading only |

## crates/storage/src/image.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `free` | block | `80da400e` | plain system call, all zeroes is valid for the result | by reading only |

## crates/storage/src/io.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `unsafe impl Send for Buf` | impl | `dc7ac62b` | `Buf` owns its allocation alone; no reference to it escapes but through `&`/`&mut self` | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `it_goes_to_another_thread_and_is_read_by_two` makes a buffer on one thread, grows it, and reads and drops it on another; its control `PK_BUFTWICE` lets a second buffer own the allocation for a moment, and Miri finds the use after it was given back |
| `unsafe impl Sync for Buf` | impl | `b13ee91c` | as `Send`: shared access is through `&self` and reads only | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): the same test reads one buffer on two threads at once; its control `PK_BUFRACY` writes in `deref`, and Miri reports the data race |
| `Buf::with_capacity` | block | `57ee98a4` | non-zero size | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `an_empty_buffer_has_a_page`, whose control `PK_BUFEMPTY` asks for no bytes |
| `Buf::extend` | block | `2e5fa2fb` | just reserved; the regions belong to different objects (`&mut self` and `d` can't be the same) | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `it_grows_and_keeps_what_it_has`, whose control `PK_BUFSHORT` never grows, so that the copy goes past the end |
| `Buf::zeroes` | block | `0ce04634` | just reserved | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `zeroes_make_it_grow`, control `PK_BUFSHORT` |
| `Buf::deref` | block | `c44fc5bd` | planted, only in builds with the feature hostile and with the switch `PK_BUFRACY`: a write through `&self`. Undefined behaviour on purpose when another thread reads | the control of `it_goes_to_another_thread_and_is_read_by_two` in `scripts/miri.sh`, which fails unless Miri reports the data race under both models |
| `Buf::deref` | block | `ed596568` | the first `len` bytes are initialised | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `what_it_shows_was_written`, which reads every byte; its control `PK_BUFUNWRITTEN` counts one byte that was not written |
| `Buf::deref_mut` | block | `295ddf2f` | as above, and unique (`&mut self`) | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `what_it_shows_can_be_changed`, control `PK_BUFUNWRITTEN` |
| `Buf::drop` | block | `cade9bd1` | allocated with this layout | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): every test of io.rs ends with it; the control `PK_BUFHALF` remembers half the capacity, and Miri refuses the layout given back (`it_grows_and_keeps_what_it_has`) |

## crates/storage/src/shared.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `register_fork_handler` | block | `ce9579bf` | `pthread_atfork` with a function of ours that lives as long as the program: an item, `'static` by its type | that it was taken and runs in each child: `random_pool_is_not_shared_after_fork`, whose control switches the reset off (`RESET_ON_FORK`) and must see the child draw the parent's numbers |
| `random` | block | `00f2d626` | the pointer and length are those of the rest of a live array (`rest`) | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `random_never_repeats`, whose control `PK_RANDLONG` asks for 64 bytes more: Miri's getrandom writes them, and Miri refuses the access past the pool |
| `crc32c` | block | `a48d33a6` | the feature was just checked | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): Miri's processor has no SSE4.2 and calls the use of the instruction there undefined behaviour: `a_checksum_uses_the_instruction_only_where_the_processor_has_it`, whose control `PK_CRCBLIND` uses it without asking |
| `page_sum` | block | `f936d098` | just checked | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): as `crc32c`: `a_page_sum_uses_the_instruction_only_where_the_processor_has_it`, control `PK_CRCBLIND` |

## crates/storage/src/staged.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `contents` | block | `bfcb1997` | nobody writes these frames while `fresh` is borrowed: each came from the encode of a state at rest, and `fresh` holds a reference of its own, so a machine that goes on copies before it writes | by reading only |

## crates/storage/src/tree.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `forget` | block | `57e3501b` | plain call on a descriptor we own. It is advice: if it fails, the page cache answers again | by reading only |
| `Tree::create_with` | block | `c5d65485` | plain call on a descriptor we own | by reading only |

## crates/storage/src/util.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `crc_hard` | fn | `255cc0b0` | `#[target_feature(enable = "sse4.2")]`: callers check that the processor has it | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): its one caller, `crc32c`, in `crc_vectors_and_agreement`; Miri's processor has none, and the control `PK_CRCBLIND` calls it without asking |
| `crc_hard` | fn | `a4d4f0ab` | `#[target_feature(enable = "crc")]` on aarch64 (not a host that snowglob claims): callers check that the processor has it | by reading only |
| `crc32c` | block | `89b542de` | the feature was just detected (the first: SSE4.2 on x86-64) | under Miri, with Stacked and with Tree Borrows (`scripts/miri.sh`): `crc_vectors_and_agreement`, control `PK_CRCBLIND`, as for `crc_hard` |
| `crc32c` | block | `89b542de` | the feature was just detected (the second: `crc` on aarch64, not a host that snowglob claims; nothing here builds for it) | by reading only |

## crates/storage/src/wal.rs

| Where | Kind | Mark | Invariant | Checked by |
|---|---|---|---|---|
| `room` | block | `8990c5ae` | plain system call, all zeroes is valid for the result | by reading only |
| `Wal::new_segment` | block | `78925dbd` | plain syscall on a descriptor we own. Failure only costs speed | by reading only |
| `Wal::reserve` | block | `06fe3642` | plain syscall on a descriptor we own | by reading only |
