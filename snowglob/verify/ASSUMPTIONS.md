# What our proofs take for granted

Checked by [cheats.py](cheats.py) in `scripts/check.sh fast`: everything that a proof doesn't show but believes has a line here, with the file, the function or type, the kind, how often it is there, and why it holds. One that is new, gone, or there more often is an error.
`cheats.py --new` prints the missing lines. The kinds: *not looked at* (Verus believes what is written above it), *claimed* (`assume`, `admit`, axioms), *not defined* (a value that only an assumption gives a meaning), *values left out* (`kani::assume`), *replaced* (`kani::stub`).

## For all proofs

* The provers are right, and so are the Rust versions that they bring. The product is compiled with another Rust (1.97) than Verus (1.100.1) and Kani use, and the same source means the same in each.
* The host kernel and the CPU do what they promise.
* Code that is not under proof keeps to the types: no `unsafe` elsewhere makes a value that a type rules out, or writes over ours.

## Faults that the proofs pass

Four of the 24 that the other lane planted lie inside functions that no proof looks at. Each planted again on 25 December 2026; the test named here failed:

| Planted | Function | Test |
|---|---|---|
| the answer of `madvise` is ignored | `erase` | `a_place_that_cannot_be_wiped_stops_nobody` |
| only half a place is wiped | `erase` | `a_place_used_again_shows_nothing` |
| a process that lives counts as ended | `dig` | `a_place_waits_for_the_end_of_its_process` |
| only half a page is copied | `filled` | `a_renewed_page_holds_all_of_the_old_one` |

## What callers of `Pages` owe

| Duty | Whose | What looks at it |
|---|---|---|
| who says `all_know` has changed our own translation **and** the process's mapping of just these pages | `near` in `ahead.rs` (its `out`), `entered` in `guest.rs` and `native.rs`, `forget` and `fork` in `hands.rs` | `heart.py` counts them; `reads`, the book, the trace |
| `catch_up` forgets what is on the list in both tables | follow.rs | its unit tests; `reads blocks` with the control `PK_OLDREAD` |
| an address space that runs while another CPU, or our kernel, moves a page hears of it before the lock is given up | `Hands::flush` and `wrote_to` | the program `told`, control `PK_UNTOLD` |
| who copies a whole machine takes the rights to write | `TlbState::share` | `reads` in copies, control `PK_NOSHARE` |

**Open:** the list is worked off after the lock is given up, so another process can hear of a change some microseconds (more on a busy host) before a running thread has lost the old page. Linux waits. Seen with `told`; it was so before the list. It shows a process its own old memory only.

`alone` holds for what a call does. If another address space gives up its share in the same moment, a page can become alone meanwhile; that is harmless, as nobody then has the right to write who shouldn't.

## The walls

What [crates/dome](../crates/dome/CONTRACT.md) believes of the host kernel, beyond that it does what it promises. Nothing here is proven;
each is tested where a host can show it, and the test is skipped aloud where it can't.

* A seccomp filter holds for the thread that installs it and everything it starts, can't be taken back, and of several the stricter answer
  counts. With `no_new_privs` nothing a program starts gains a right.
* Landlock refuses what a ruleset handles and no rule allows, from the ABI version on that `walls::version` reports; layers only narrow.
  Before ABI 3 it doesn't see `O_TRUNC`, before 4 no port, before 6 no signal or abstract socket: the filters cover what they can of that.
* A capability given up, and the bounding set emptied, don't come back; a process of user 65534 owns nothing of ours.
* `SCM_CREDENTIALS` names the process that sent a message, whatever the message says; `PR_SET_PDEATHSIG` ends a child with the thread
  that started it.
* `/proc/self/task` lists every thread of the process, so `alone` sees one that would stay unconfined.

## One by one

| File | Item | Kind | Times | Why it holds, and what if not |
|---|---|---|--:|---|
| `crates/flurry/src/place.rs` | `erase` | not looked at | 1 | `madvise(MADV_REMOVE)` with 0 as answer: the range of a memfd reads as zeros afterwards (man page). Tested by `a_place_used_again_shows_nothing`, which writes every word first, and with a host that refuses by `a_place_that_cannot_be_wiped_stops_nobody` |
| `crates/flurry/src/place.rs` | `behind` | not looked at | 1 | adds to a pointer; that the sum stays in the address space is shown at each caller |
| `crates/flurry/src/place.rs` | `dig` | not looked at | 1 | gives a place only when `gone` says that its process has ended (the pipe that it alone holds the other end of, in the descriptor table of each of its threads, is closed, which Linux does after the last of them has given up the memory), and takes it out of the list. What is in the list went in through `bury`, unchanged; places of another `Places` (tests) are told apart by their address. Tested by `a_place_waits_for_the_end_of_its_process` |
| `crates/flurry/src/place.rs` | `mourn` | not looked at | 1 | waits; nothing is said about it |
| `crates/flurry/src/place.rs` | `Stuck` | not looked at | 1 | a list with times, which Verus doesn't know |
| `crates/flurry/src/place.rs` | `push` | not looked at | 1 | puts one place into that list |
| `crates/flurry/src/place.rs` | `rested` | not looked at | 1 | takes the first out of that list |
| `verify/place/root.rs` | `Weight` | not looked at | 2 | stands for the one in weigh.rs; no proof uses it |
| `verify/place/root.rs` | `memfd` | not looked at | 1 | stands for the one in native.rs; no proof uses it |
| `verify/place/root.rs` | `map` | not looked at | 1 | as `memfd` |
| `verify/place/root.rs` | `gone` | not looked at | 1 | stands for the one in native.rs; only `dig` and `settle` call it, which aren't looked at either |
| `verify/place/root.rs` | `raw` | not looked at | 1 | the shipped copy of crates/flake/src/raw.rs; `read` and `write` of place.rs, which use it, are not proven here but by Kani (edges), and there it is a loop instead of `rep movsb` |
| `verify/place/root.rs` | `wire_place` | not looked at | 1 | the shipped crates/seal/src/place.rs; `range` and `has` of place.rs, which ask it, are not proven here. What it answers is shown by Kani (`bytes_are_inside`, `a_word_is_whole_and_inside`) |
| `verify/place/spec.rs` | `erased` | not defined | 1 | "wiped, and nobody has had it since". Only `erase` says so of anything, and what it is said of can't be copied and ends with `begin` |
| `verify/place/spec.rs` | `all` | not defined | 1 | the places in the list `Stuck`; `push` and `rested` say how it changes |
| `crates/flurry/src/pagestate.rs` | `mine` | not looked at | 1 | `PageMap::own_ptr`: the page at a frame that only this map has, copied before if need be; other pages stay, and each is ours alone if and only if it was (`a_change_leaves_whose_the_other_pages_are` in crates/flake/src/map.rs). If it can't be read the pages, their number and `has_alone` of each are as before, though shared nodes may have been copied: a page below a shared node was nobody's alone, and the copy makes that no different. The same test asks `is_owned` before and after |
| `crates/flurry/src/pagestate.rs` | `count` | not looked at | 1 | counts with `for_each`, which visits each page once |
| `crates/flurry/src/pagestate.rs` | `twin` | not looked at | 1 | `PageMap::clone`: both have the same root node afterwards, so `is_owned` is false for every page of both |
| `crates/flurry/src/pagestate.rs` | `layer` | not looked at | 1 | `PageMap::freeze`: the same pages, all in the layer below, and `is_owned` asks only the one above. The unit tests of `snowglob-flake` compare it with a plain map |
| `crates/flurry/src/pagestate.rs` | `filled` | not looked at | 1 | copies or clears 4096 bytes in a frame that nobody else has. Tested by `a_renewed_page_holds_all_of_the_old_one` (crates/flurry/src/follow.rs), which fails if one byte is missing |
| `verify/pagestate/root.rs` | `at` | not defined | 1 | where a frame lies |
| `verify/pagestate/root.rs` | `Frame` | not looked at | 1 | stands for the one in crates/flake |
| `verify/pagestate/root.rs` | `page` | not defined | 1 | number and content of a frame. The content is that at the time of the call: a program that runs may change a page that it can write to |
| `verify/pagestate/root.rs` | `new` | not defined | 1 | nobody else has the frame. The callers of `renew` and `put` pass one that they have just made, by reading |
| `verify/pagestate/root.rs` | `raw` | not looked at | 1 | stands for crates/flake/src/raw.rs. Used only in `filled`, which isn't looked at either |
| `verify/pagestate/root.rs` | `ptr` | not looked at | 1 | gives where the frame lies |
| `verify/pagestate/root.rs` | `ready` | not looked at | 1 | gives where the frame lies, or that its disk doesn't give it; then nothing is known about it. Tested by `a_page_that_cannot_be_read_is_not_shown` (crates/flurry/src/mm.rs) |
| `verify/pagestate/root.rs` | `index` | not looked at | 1 | gives the number of the frame |
| `verify/pagestate/root.rs` | `PageMap` | not looked at | 2 | stands for the one in crates/flake/src/map.rs, whose test `matches_model` compares it with a plain map. **Other pages stay alone** (since 26 December 2026): `insert` and `remove_range` leave every page ours alone that was, and `insert` makes none so. By reading: only nodes that somebody shares are copied, and no page below one was ours alone. Tested by `a_change_leaves_whose_the_other_pages_are`, not proven. Not so if one frame stands in a map twice: when one goes, the other is ours alone, and rightly |
| `verify/pagestate/root.rs` | `pages` | not defined | 1 | what is in the map |
| `verify/pagestate/root.rs` | `has_alone` | not defined | 1 | the frame has one reference, and so has every node above it: `Store::alone` in verify/map/spec.rs says the same of the store that the proof of map.rs follows; that the two mean one thing is by reading. Another CPU may make this true at any time by giving up what it kept, never false: a reference is only added under the kernel lock. The map itself may be shared one level up, unseen by this: the callers have it as `&mut`, from a table that copies it before (`Table::get_mut`). For files `Fs::page_alone` looks at that level too |
| `verify/pagestate/root.rs` | `frames` | not defined | 1 | the count `own` of the map |
| `verify/pagestate/root.rs` | `own_frames` | not looked at | 1 | gives that count |
| `verify/pagestate/root.rs` | `get` | not looked at | 1 | gives what is there |
| `verify/pagestate/root.rs` | `is_owned` | not looked at | 1 | true only if the page is there and `has_alone`. **Proven** on map.rs (verify/map, `Tree::alone`): a `true` means that the page has a frame, and it and every node above it have one reference, in the store that `entry` gives. That it is asked at the right time is for the model |
| `verify/pagestate/root.rs` | `insert` | not looked at | 1 | replaces one page, adds at most one to the count, and refuses numbers from `MAX_PAGES` on with a panic. **Proven** on map.rs (verify/map, `PageMap::insert` and `Tree::put`): the panic, the count, and that the page is ours alone afterwards if nobody else had `f` (every node on the way down has one reference, and so has the frame), in the store that `entry` gives. Not proven: that the other pages are as before and stay ours alone (`a_change_leaves_whose_the_other_pages_are`, row `PageMap`) |
| `verify/pagestate/root.rs` | `remove_range` | not looked at | 1 | takes out these pages and no others |
| `verify/pagestate/root.rs` | `Clone` | not looked at | 1 | as `twin`; no proof uses it |
| `crates/flake/src/map.rs` | `child` | not looked at | 1 | slot `i` of a node in use, read from the slab of nodes, is what the store says; node 0 is the empty node, all zeros, which no call writes (the slab never hands out 0). Of a node not in use it says nothing |
| `crates/flake/src/map.rs` | `set_child` | not looked at | 1 | writes slot `i` of node `n` and nothing else |
| `crates/flake/src/map.rs` | `kids` | not looked at | 1 | the 64 slots of node `n`, as the store says |
| `crates/flake/src/map.rs` | `new_node` | not looked at | 1 | the slab of nodes gives a cell that is not in use, never 0, and counts one reference on it (`Slab::alloc`, index from `first` = 1 on); the slots written are those given. That a cell is never handed out twice is what is left of the slab, not proven (verify/map/README.md) |
| `crates/flake/src/map.rs` | `node_unique` | not looked at | 1 | `Slab::unique`: the count is 1. Another thread may give up a reference meanwhile, which can only make a shared node ours later, never the other way: a node with one reference is named by this tree alone, so nobody else can add one |
| `crates/flake/src/map.rs` | `node_incref` | not looked at | 1 | `Slab::incref` adds one to the count; it panics before the count could wrap |
| `crates/flake/src/map.rs` | `node_decref` | not looked at | 1 | `Slab::decref`: true if the count was 1, and then the caller frees the cell; else one less. On the last reference the ghost store is either unchanged (the unique fast path) or has count 0 (the atomic path) until `free`. Another thread may give up its reference at the same time: then one of the two sees the last, as the count is atomic |
| `crates/flake/src/map.rs` | `node_free` | not looked at | 1 | `Slab::free` takes the cell out of use; no proof says anything of what is in it afterwards |
| `crates/flake/src/map.rs` | `frame_incref` | not looked at | 1 | `retain_raw`: one more on the count of the frame |
| `crates/flake/src/map.rs` | `frame_decref` | not looked at | 1 | `release_raw`: one less on the count of the frame, or, while this thread is in `limbo`, the reference goes to its list and the count stays (crates/flake/src/limbo.rs) |
| `crates/flake/src/map.rs` | `frame_unique` | not looked at | 1 | `is_unique_raw`: the count of the frame is 1; nobody can add one to a frame that one leaf of ours alone names, as for `node_unique` |
| `crates/flake/src/map.rs` | `in_range` | not looked at | 1 | an `assert!` that `idx` is below `MAX_PAGES`: it panics otherwise |
| `verify/map/root.rs` | `slab` | not looked at | 1 | stand-ins for the slab, named only in the functions of map.rs above, whose bodies are not looked at |
| `verify/map/root.rs` | `arena` | not looked at | 1 | stand-ins for the frames' functions, as `slab` |
| `verify/map/root.rs` | `Unread` | not looked at | 1 | stands for the one in crates/flake/src/arena.rs; no proof uses it |
| `verify/map/root.rs` | `Frame` | not looked at | 2 | stands for the one in crates/flake/src/arena.rs; only `into_raw` is used |
| `verify/map/root.rs` | `into_raw` | not looked at | 1 | gives the number of the frame, with its reference, never 0 or 1: the slab of frames begins at 2 (`frames()` in arena.rs) |
| `verify/map/root.rs` | `Clone` | not looked at | 1 | as `Frame`; no proof uses it |
| `verify/map/root.rs` | `switch` | not looked at | 1 | stands for the one in crates/flake/src/lib.rs; no proof uses it |
| `verify/map/spec.rs` | `entry` | not looked at | 1 | **the one claim of verify/map**, in three parts. (1) The store is the real state of the two slabs: each node in use and its count, slots and level, and each frame's count, are what the store says. (2) Every count is exact: it equals the number of references that exist, in the slots of nodes in use, in the roots of trees, in `Frame`s and in the lists of `limbo`; so one reference means one owner, which is what `is_owned` and `has_alone` are for. The proof can't say this yet: the store doesn't know the holders outside of this call. (3) The store is whole (every node in use has a count, 64 slots and a level, and names nodes in use one level below), the tree hangs in it, and the count of frames is below `usize::MAX`. What the proof shows of `own`, `leaf_mut` and `put` keeps (2) and (3), but the other functions that change the tree or a count (`clear`, `release` of a last reference to a node with outgoing references, `Tree::clone` and `Drop`, `freeze`, `own_ptr`, `limbo`) aren't proven yet. `release` of a last reference to an empty node is proven (verify/map, `Store::empty` and `lemma_remove_last`): it removes exactly that node and changes no other count; preservation of `wf` with incoming holders is still not claimed. Tested by `matches_model`, `a_change_leaves_whose_the_other_pages_are`, `unmapped_places_leave_no_nodes` and `fuzz/memmodel` |
| `crates/flurry/src/native.rs` | `lane` | values left out | 1 | a lane that exists: we choose it, no guest does |
| `crates/flurry/src/native.rs` | `fp_len` | values left out | 1 | the sizes of the register state that `fp_size` lets through when snowglob starts, 512 to 2816 bytes |
| `crates/flurry/src/native.rs` | `a_frame_lies_inside` | replaced | 2 | `enter::once`, a switch set by the environment, by any answer; `Pages::word` by a check of the offset and any value, as the other side may write at any time |
| `crates/flurry/src/native.rs` | `any_frame` | values left out | 1 | frames that `frame` accepts; which those are is what `a_frame_lies_inside` shows |
| `crates/flurry/src/native.rs` | `registers_are_read_inside` | replaced | 3 | the switch by any answer; `Pages::word` and `read` by a check and a note of the place. What they really do is shown by the two proofs in place.rs |
| `crates/flurry/src/native.rs` | `registers_are_written_inside` | replaced | 3 | the same for `Pages::set` and `write` |
| `crates/net/src/filter.rs` | `feeding_ends` | values left out | 2 | at most 6 bytes at a time, so 7 rounds; and `take` leaves at most what it was given: it moves the start of a slice, and a reader has no longer one |
| `crates/flurry/src/place.rs` | `a_word_lies_inside` | values left out | 2 | lengths up to 256 bytes, and which byte is compared; the real pages are larger and only the length differs |
| `crates/flurry/src/place.rs` | `bytes_go_to_their_place` | values left out | 1 | copies of up to 16 bytes that lie inside of 64; that others are refused is the `assert!` in `range`, which asks `inside` (proof `bytes_are_inside` in wire) |
| `crates/seal/src/place.rs` | `a_word_is_whole_and_inside` | values left out | 1 | lengths that are powers of two from 8 bytes on, the only ones there are; for others the overflow check stops `has_word` (its test) |
| `crates/seal/src/guest.rs` | `buffers` | values left out | 1 | three buffers of no more than one call moves; `entries_stay_below_what_one_call_moves` shows that for lists of 4 |
| `crates/flurry/src/guest.rs` | `piece` | values left out | 1 | pieces of up to 4 bytes |
| `crates/net/src/proto.rs` | `a_frame_lies_in_what_came` | values left out | 1 | what has arrived, up to 40 bytes |
| `crates/net/src/proto.rs` | `any` | values left out | 1 | bodies up to 12 bytes, without the one kind in each direction that is JSON: serde_json isn't covered |
| `crates/net/src/proto.rs` | `same` | values left out | 1 | which byte is compared: any one that is there |
| `crates/net/src/proto.rs` | `any_message_of_the_broker` | replaced | 2 | `String::from_utf8` by any answer, serde_json by a refusal (left out, see `any`) |
| `crates/net/src/proto.rs` | `any_message_of_the_worker` | replaced | 2 | the same as for `any_message_of_the_broker` |
| `crates/base-edge/src/http.rs` | `a_head_ends_at_its_first_empty_line` | values left out | 2 | heads of up to 24 bytes; and a part looked at before that holds no whole empty line, as `parse_head` is asked again only after it found none in that part |
| `crates/base-edge/src/http.rs` | `a_line_ends_at_its_first_cr_lf` | values left out | 1 | up to 16 bytes |
| `crates/base-edge/src/http.rs` | `a_header_is_a_name_and_a_value` | values left out | 3 | lines of up to 10 bytes; and which byte is looked at, in a line that is taken any one that is there, in a refused one any colon but at the start, where no name could stand before it |
| `crates/base-edge/src/http.rs` | `a_length_is_made_of_digits` | values left out | 1 | values of up to 17 bytes, longer than any that is taken |
| `crates/storage/src/valid.rs` | `below` | values left out | 1 | what it is for: a number below a limit |
| `crates/storage/src/valid.rs` | `begin` | values left out | 2 | generations and numbers of places that are about to wrap (2^64 rewrites), a log in which nothing was acknowledged yet; and no place in `SUPER` says more than was acknowledged. Also the number below which contents are there (`whole`) is not the largest of all |
| `crates/storage/src/valid.rs` | `upto` | values left out | 1 | what it is for: a number up to a limit. `older_thing` takes 255 as the limit: that larger ones change nothing is by reading, as only comparisons decide |
| `crates/storage/src/valid.rs` | `honest` | values left out | 3 | disks that the order of writes in `tree.rs` can't leave: a log shorter than what was acknowledged in it, a place written later that says less, an older log that is whole and shorter than it was. It also leaves out the start that cuts the end of its log (`tree.rs` 945-955): compact writes over the older log before the log that is kept has its third batch, which `honest` lets happen only after the third batch. That is safe because, if the note read from SUPER names the log that is kept, the start writes it again first, durable on return (`notes.put(last, true)`, 9f0268ff), so the newest place in SUPER names the kept log (the other place, with a lower seq, may still name the older log, and counts only if the newest is damaged: outside `honest`); if it doesn't, that log was chosen as later than SUPER says, which `choose` allows only with a third batch (`later`). By reading; tried by `a_start_writes_super_again_before_it_writes_over_the_log_before` in `tests/power.rs`. The order itself is tried by `tests/power.rs`, not proven |
| `crates/storage/src/valid.rs` | `no_old_note_speaks_for_a_later_state` | values left out | 4 | what the order of writes gives and the proof doesn't look at: SUPER names a log before END speaks of it, a state is made with a number not below the one given at the start, a log written anew has a higher generation, a note of that life names no state above those made in it. Left out as well: the start that cuts the end of its log and writes over the older log before the third batch; why that is safe is in the row of `honest` (SUPER written again first, 9f0268ff) |
| `crates/storage/src/valid.rs` | `older_thing` | values left out | 2 | an old place or log stands where its number belongs, even or odd, and is older; more than one thing damaged at a time isn't covered beyond the cases that it names |
| `crates/crystal/src/filter.rs` | `filter_alu_div` | values left out | 1 | only the K divisor is restricted to nonzero: Linux refuses a zero K divisor at load, which `filter_load_checks_div_and_shifts` proves. The X form takes every divisor, including zero |
| `crates/crystal/src/filter.rs` | `filter_alu_mod` | values left out | 1 | the generic classic-BPF K case takes a nonzero divisor, as `bpf_check_classic` requires. Seccomp refuses `MOD` in both forms before execution, which `filter_load_refuses_mod_and_neg_x` proves separately; the generic X arithmetic takes every divisor |
| `crates/crystal/src/filter.rs` | `filter_alu_lsh` | values left out | 1 | only the K shift count is restricted to below 32, which Linux's load check requires and `filter_load_checks_div_and_shifts` proves. The X form takes every count and the proof checks the modulo-32 rule |
| `crates/crystal/src/filter.rs` | `filter_alu_rsh` | values left out | 1 | as `filter_alu_lsh`: the accepted K count is below 32, while every X count is covered |
| `crates/crystal/src/filter.rs` | `check_conditional` | values left out | 2 | the position and remaining length satisfy the invariant of an accepted program of at most 4096 instructions, and `jump_valid` accepts both offsets. The bound itself is not assumed: the proof asserts that the next position is still an instruction of the program. That `valid` passes `jump_valid` the right remaining length is proven by `filter_load_checks_jumps` for the first instruction of a program of three, not for every position and length; for the others it rests on reading `left = n - at - 1` |
| `crates/crystal/src/filter.rs` | `filter_jump_always` | values left out | 2 | the same accepted-program invariant, `jump_valid` guard and asserted bound as `check_conditional`, here for an unconditional offset |
| `crates/crystal/src/filter.rs` | `filter_step_preserves_the_program_bounds` | values left out | 2 | the induction invariant: the current position is below 4096, the remaining length puts the current instruction inside that bound, and `jump_valid` accepts every jump; `check_conditional` and `filter_jump_always` prove that an accepted jump lands on an instruction of the program. The base case is position 0 in an accepted program; the proof shows that one step preserves the bound and strictly advances, which also proves termination |
