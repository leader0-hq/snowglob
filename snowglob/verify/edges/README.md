# Foreign values: what a confined process or a helper hands our kernel

A confined process runs guest code, so every word that it can write is chosen by an attacker, also while we read. This page says what is proven about those words, for what sizes, and what is not.

**Statement.** For all values of the words and bytes named below, the code named below does not panic, does not read or write outside of the pages of that lane, and gives the value, index, length or position that the table states. This is proven with Kani 0.69.0 for the functions as they are shipped, with the feature `native`, for amd64. It is not a proof about the rest of the kernel.

## The list of places

[places.py](places.py) finds in the code of `cpu`, `kernel`, `server`, `net` and `mem` every line that takes something from another process, and compares them with [places.txt](places.txt), which gives a reason for each. A line that is new, gone, or there more often is an error. It runs in a second, in `scripts/check.sh fast`.
It finds what it has a pattern for: words of the shared pages (`Pages` hides its fields, so there is no way around it, and the script checks that it got no new door), system calls that receive, our own functions that receive, and whatever creates shared memory, sockets or pipes, with which a new way in would begin. A crate that is neither looked at nor excused with a reason is an error too, and so is a way in that turns up in an excused one. `places.py --plant` adds eight such things to a copy, and each must be noticed.

## The proofs

| Proof | For all | Shows |
|---|---|---|
| `a_word_lies_inside` | offsets, values, and lengths that are a multiple of 8 up to 256 bytes | what `Pages::one` lets through is a whole aligned word inside; `word` gives that word, `set` changes it and no other |
| `bytes_go_to_their_place` | 64 bytes of memory, and copies of up to 16 at any place | `Pages::read` and `write` copy exactly the bytes named |
| `a_frame_lies_inside` | words 16 and `uc + UC_FP`, all 64 bits, lanes, sizes of the register state from 512 to 2816 bytes | a frame is accepted exactly when both parts lie whole in the lane's pages, behind the first, aligned; and the answer is those two words less the lane's address |
| `registers_are_read_inside` | frames that are accepted (the proof above says which), and every other word of them | each register, the reason of the stop and the extended state come from their own place, as Linux names it, and all of it lies inside |
| `registers_are_written_inside` | the same, and every general register | each register goes to its own place, no signal is held back, the 48 bytes that describe the host's layout stay, and nothing else is written |
| `a_lane_number_lies_in_the_list` | numbers, and counts of lanes | that index in the list, or a refusal if there is none |
| `a_refused_command_is_one_of_ours` | words, and counts of commands | the first that was not done, not behind the end |
| `a_frame_lies_in_what_came` | what has arrived, up to 40 bytes | exactly the first message, with its kind, number and body; too little waits; one that claims more than 1 MiB is refused at once |
| `any_message_of_the_broker`, `any_message_of_the_worker` | kinds, numbers, and bodies up to 12 bytes | the message of that kind, for that connection, with those bytes and numbers; a body of a wrong length is refused; no panic |
| `feeding_ends` | up to 6 bytes, and whatever TLS takes of them or answers | the loop asks at most once for each byte, gives nothing twice, ends when nothing is taken or after a no, and an error comes out. A guest once held the broker for ever there |

## The head of a request

[http.rs](../../crates/base-edge/src/http.rs) reads what clients send, in the front that chooses a tenant and again in the tenant's process. The proofs are about the functions that say where something begins and ends, which `parse_head` asks for nothing else.

| Proof | For all | Shows |
|---|---|---|
| `a_head_ends_at_its_first_empty_line` | up to 24 bytes, and how many of them were looked at before | the end is the first empty line, found with the first byte that completes it; without one there is none |
| `a_line_ends_at_its_first_cr_lf` | up to 16 bytes | the line ends at the first CR LF; a CR or an LF alone ends none |
| `a_header_is_a_name_and_a_value` | up to 10 bytes | taken exactly if allowed characters stand right before the first colon and no control character but a tab is anywhere; the value is the rest without the spaces and tabs around it |
| `a_length_is_made_of_digits` | up to 17 bytes | 1 to 15 digits are a length, and nothing else is |
| `a_length_is_the_number_of_its_digits` | 5 bytes | the number is the one that the digits say |

Not proven: `parse_head` as a whole, as Kani didn't end in 2 minutes with 4 free bytes in a head of 32 (the searches of `str` and the many copies). How it puts the parts together, the headers that may come only once, chunks, and that the front and the tenant's process find the same request and key in the same bytes is tested: `the_front_and_the_worker_read_the_same_request` and `rejects_malformed_and_smuggling` in the same file.

## The classic-BPF filter evaluator (K4)

The proofs in `crates/crystal/src/filter.rs` call the shipped `step`, `run` and `valid` functions. They use Z3 4.16.0 through Kani's `--solver z3`, installed at the pinned version by `verify/tools.sh`; the other edge proofs keep Kani's default solver. The arithmetic reference is Linux 6.18's 32-bit eBPF interpretation of classic BPF: `ALU` and `SHT` in `kernel/bpf/core.c`, and the zero-divisor sequence in `bpf_convert_filter` in `net/core/filter.c`. The load reference is `bpf_check_classic` in `net/core/filter.c` together with seccomp's additional `seccomp_check_filter` in `kernel/seccomp.c`, both at v6.18.

| Proof | For all | Shows |
|---|---|---|
| `filter_alu_add`, `filter_alu_sub`, `filter_alu_mul`, `filter_alu_div`, `filter_alu_mod`, `filter_alu_and`, `filter_alu_or`, `filter_alu_xor`, `filter_alu_lsh`, `filter_alu_rsh` | every 32-bit A, X and instruction constant in both forms, with K division and modulo restricted to nonzero divisors and K shifts to counts below 32 | the result is Linux's unsigned 32-bit result. Addition, subtraction and multiplication wrap. A register shift count is taken modulo 32. Division and modulo by a zero X return 0, as `bpf_convert_filter` says classic BPF does; the excluded K cases are checked at load below |
| `filter_alu_neg` | every 32-bit A, X and constant | `BPF_NEG` returns the unsigned 32-bit negation. Classic BPF has only opcode `0x84`, with no X form |
| `filter_load_checks_div_and_shifts` | every constant, in both K and X forms | `valid` refuses division by a zero K and constant shifts from 32 up, and accepts the corresponding X forms, as Linux's load checks do |
| `filter_load_refuses_mod_and_neg_x` | every constant | seccomp refuses `MOD` in both forms and the nonexistent X form of `NEG`. Generic classic BPF defines `MOD`, whose arithmetic is proven above, but `seccomp_check_filter` refuses it before evaluation; accepting it in `valid` would differ from Linux seccomp |
| `filter_load_checks_jumps` | every constant and every pair of 8-bit offsets, for the four conditional jumps in both forms and the unconditional one, as the first of three instructions | `valid` accepts the jump exactly if each target is one of the two instructions behind it: the bound of `jump_valid` and the remaining length that `valid` gives it are right there. Other positions and lengths are not in this proof |
| `filter_jump_eq`, `filter_jump_gt`, `filter_jump_ge`, `filter_jump_set`, `filter_jump_always` | every A, X, constant, program position below 4096, remaining length inside that bound, and offset that `jump_valid` accepts for that length | the next program counter is the old one plus one and the selected offset, with no off-by-one at either conditional target or an unconditional target, and it is at most the old one plus the remaining length, so it stands on an instruction of the program |
| `filter_step_preserves_the_program_bounds` | every instruction, A, X, scratch word, data word, position and remaining length satisfying the program-bound invariant and `jump_valid` | one step cannot panic or read outside the data or scratch arrays; the program counter strictly increases and stays within the old program's end. `valid` limits a program to 4096 instructions and uses the same `jump_valid` predicate, while `run` reads the program only through `get`. The base case is program counter 0; this step proof is the induction case, and strict progress bounded by the program length proves termination. Thus the safety claim covers every accepted program, not only an unrolled prefix. That a jump also lands on an instruction, not just behind the last one, is shown by the `filter_jump_*` proofs |
| `filter_run_is_safe_for_accepted_programs` | every A, X, constant and data word in two accepted four-instruction shapes: an ALU program in either source form, and a conditional jump with either outcome | the actual `run` loop is safe and returns the reference value with Kani's unwind bound of 16; cover properties reach both source forms and both jump outcomes. This checks the loop itself, while the induction above extends safety to every accepted program through 4096 instructions |

The `MOD` execution arm is deliberately unreachable through `valid`: it lets the ALU proof cover generic classic BPF without weakening Linux seccomp's loader. No accepted seccomp program changes behavior.

A clean run of `python3 -I verify/edges/kani.py --crate snowglob-crystal --jobs 2 --no-cache` took 104 s, and all 21 proofs and their covers passed. `python3 -I verify/edges/kani.py --plant filter --jobs 2 --no-cache` took 66 s and caught all six planted faults: a shift, two jumps that go too far, and three wrong bounds (`<=` in `jump_valid` for a conditional and an unconditional jump, one instruction too many in `valid`). The first three and the unconditional bound fail by the assertion meant for them; the other two fail because `valid` itself then reaches behind its list. With the proofs as they were before `filter_load_checks_jumps` and the bound asserted in `filter_jump_*`, both wrong bounds of `jump_valid` passed every proof, and so did the wrong length in `valid`.

## Starts and lengths of a guest (item 6, first half)

[guest.rs](../../crates/flurry/src/guest.rs) is the one file of our kernel that knows an address of guest memory. Since 25 December the calls go through it: `K::page`, which gives the address, is private there, so another way to a guest's memory doesn't compile. What looks at a word in place, because other threads change it at the same time (futexes, the pool), is listed in places.txt.

| Proof | For all | Shows |
|---|---|---|
| `a_length_becomes_whole_pages` | lengths | the smallest number of whole pages, or a refusal exactly if that is more than all addresses |
| `a_range_is_what_was_asked_for` | starts and lengths | start and end as in arithmetic that can't wrap, and which errno for what |
| `an_end_lies_below_the_top` | starts, lengths and limits | the sum, or a refusal exactly if it is above the limit |
| `entries_stay_below_what_one_call_moves` | lists of 4 lengths | each is taken whole or as far as the limit of one call allows, a negative one is refused |
| `a_cursor_stands_at_that_byte` | 3 buffers, positions | buffer and place in it of that byte of all |
| `a_chunk_is_the_next_bytes_of_one_page` | 3 buffers, positions | the address of that byte, as many as its buffer and page have, and the next chunk starts right behind; so every byte comes once and in order |
| `a_piece_lies_in_its_page` | addresses and lengths | a piece starts at that place of the page and ends with it at the latest |
| `a_piece_is_written_whole`, `a_piece_is_read_whole`, `a_piece_goes_to_the_end_of_a_list` | pieces of up to 4 bytes | those bytes and no others are copied |

That a piece can be used only once is not a proof but the compiler's: whatever reads it takes it away. New sums in this file are a clippy warning (`arithmetic_side_effects`) unless a proof or a reason stands beside them; `scripts/sums.py` watches the other files that take numbers from a guest. The copy itself is one machine instruction, `snowglob_flake::raw::copy`, which Kani cannot read: the proofs, like Miri, have a loop over the bytes in its place, and that the instruction does the same is an assumption with a test (`crates/flake/src/raw.rs`). Not proven: `push_to_ring`, copies to and from files, and that the page belongs to this guest (item 7).

## Bytes of a record (item 8, begun)

The numbers and lengths that both codecs are made of, for all bytes. What a whole record says about a machine is not proven; `pk damage` looks for that with damaged ones, and `corrupt_input_is_an_error` in `crates/fs` for files.

| Proof | For all | Shows |
|---|---|---|
| `a_stored_number_comes_back` (`kernel`, `fs`) | numbers | what is read is what was written, and nothing is left over |
| `any_bytes_are_a_number_or_refused` (`kernel`, `fs`) | up to 12 bytes | seven bits of each byte up to the first below 128, or a refusal if that is more than 64 bits or never ends |
| `a_number_is_never_cut` | 10 bytes | as `u32` and `i32` it is the same number, or refused |
| `a_list_is_as_long_as_it_says` | 6 bytes, a list of bytes | as many entries as it says; one that says more than bytes follow is refused. That it takes no memory first is by reading |
| `bytes_are_taken_in_order` | lengths | the next bytes, or a refusal that takes nothing |

Tried and not done: the name in a DNS question (`question` in `crates/net/src/dns.rs`) for packets of 24 bytes did not end in 3 minutes.

**Only tried with damaged bytes, not proven:** the readers below. Their tests run with `cargo test`; [noise.py](../../scripts/noise.py) runs them longer (`noise.py 1000 7`), and `--plant` puts each of 13 faults into a copy and demands that the named test fails. Each test asks for more than that nothing panics, and counts that enough of its input came past the first check.

| Reader | What must hold for any damage |
|---|---|
| start of a TLS connection (`net/src/hello.rs`) | once answered, more bytes don't change the answer; nor does how the hello is cut into records |
| DNS question (`net/src/dns.rs`) | an answer is one to this question; its address stands for the name in the packet, read a second time in another way |
| tar (`mold/src/tar.rs`) | the same entries, content or error however the bytes arrive; no content less than announced without an error. The checksum of the damaged headers is right, or nothing would come past it |
| users of an image and its description (`mold/src/config.rs`) | never the number that means "leave the owner as it is" |
| files of machines (`storage/src/image.rs`) | the last state or none, and the file is left alone |
| the log (`storage/src/wal.rs`) | the beginning of what was written, unchanged, or an error |

HTTP requests have had such a test before (`survives_noise`), `pk damage` is one for the whole machine, `damage_is_never_silent` one for the store `tree`. **Not looked at:** the registry's answers (`mold/src/registry.rs`), the messages between two servers (`store/src/repl.rs`, only with its own test), layers after decompression as a whole.

Found by it: a stored step whose lengths wrap was added up before its checksum was looked at (a panic in a debug build; the shipped one asked for memory of the length that it named, and that ended the process). No damage by chance does that, only a file made for it. And the file of a machine that holds several states, damaged in the last, gave the one before and was cut off there. Only files of earlier versions hold several; now a file is whole or refused, and nothing is changed.

## Which log counts at a start (store `tree`)

[valid.rs](../../crates/storage/src/valid.rs) decides from the two places in `SUPER`, `END` and the beginnings of both logs, without input or output, and `tree.rs` asks nothing else. Beside it stands a model of what is on the disk at any moment, for the proofs and for a full enumeration of small numbers (in `cargo test`, with a control for each part of the rule). A third proof needs no model: whatever stands on the disk, the log that is chosen stands in its own file, and is the one that `SUPER` names by number and random number, or a later one. It came from the review, where the model alone didn't notice that the random number was no longer compared.

| Proof | For all | Shows |
|---|---|---|
| `an_honest_crash_is_right` | generations, numbers and lengths; before, in and after a switch to the other log | the start takes the log that was acknowledged last, and never refuses |
| `one_older_thing_is_never_silent` | the same, and one of: a place in `SUPER` or all of it older or unreadable, a log older, unreadable at its beginning or shorter | the start is right or refuses, unless the log lacks only what came after the last note |

Assumed: the order in which `tree.rs` writes, which `tests/power.rs` tries by cutting the power at each write; that a log's batches are told apart by their random number and checksum; one damage at a time. [plant_tree.py](plant_tree.py) puts ten faults into `tree.rs` itself and demands that a test of the crate notices each.

Not in these proofs: `mark`, the number below which contents are there. [The second look](valid-review.md) found a fault in it, and brought a model with fewer fixed numbers (`second`).

## What the proofs were worth

The first version of these proofs showed only that nothing panics and nothing leaves the pages. The other lane planted eight faults that it had not told us, and that version noticed two: a wrong register, a wrong connection or an address with its upper half cut off are inside as well. So the statements now say which value comes out.

[kani.py](kani.py) runs them (about 7 minutes) and demands that every `cover` is reached: a proof that looks at nothing would pass as well. `kani.py --plant` puts each of 70 faults into a copy of the crates and demands that the named proof fails. Among them are the four of the plan: the old `fp + len <= SIZE`, checks without alignment, lengths one step too long, a lane number that is not checked.
The control of `a_word_lies_inside` was worth it: the first version of that proof assumed the very test that it was about, and passed with a wrong one in the product. Now it asks the function that the product asks.

## Cost

Some decisions became functions of their own so that a proof can ask them. [cost.sh](cost/cost.sh), 9 rounds alternating with the commit before (3d8ac75), medians, one virtual machine with Linux 6.18 and nothing else running: a call that we answer 4,406 ns, before 4,407 (single rounds 4,238 to 4,646); a first write to a page 1,564 ns, before 1,605 (1,473 to 1,810). No difference beyond the noise.

## Assumptions

* Kani, CBMC and the Rust that Kani brings (1.102 beta, not the 1.97 of the product) are right, and the same source means the same in both.
* The size of the register state is what `fp_fits` lets through: 512 to 2816 bytes. `fp_size` checks that at the start.
* `kani::assume` limits only what we choose ourselves (a lane, that size, the length of a buffer), and one thing more: the bodies of messages leave out the one kind in each direction that is JSON.
* The length that comes with a machine's registers (`Regs::fcsr`) is the one that `frame` checked for: `fp_size()`, one number for the whole process. A stored machine with another one is refused, by the test `registers_of_another_length_are_refused` and not by a proof; every other line that sets it is in places.txt.
* The two parts of a frame may overlap, if the confined process says so: its registers are mixed up then, inside of its own pages.
* Replaced in the proofs: `Pages::word` by a check of the offset and any value, or one that names the place; `Pages::set`, `read` and `write`, in the two proofs about registers, by a check and a note of what goes where, as the first two proofs are about them; `text` (`String::from_utf8`) by any answer; serde_json is not covered. `enter::once`, a switch that a test sets in the environment, by any answer: without that three of the proofs ran into the limit of time after the join of 25 December (84064ff3), and one failed.
* The host kernel tells the truth: how many bytes and descriptors arrived, who sent them, which call stopped.
* The parent of the confined processes is honest about Landlock (`hello[1]`). It has seen no guest.

## Not covered

* **Registers and memory of a guest as arguments of system calls.** Any value is allowed there, and what the calls do with it is item 6, today covered by comparing with Linux and by fuzzing.
* Races inside our kernel, and larger buffers than those above.
* **How much** a helper sends. A broker that is taken over can send data to a connection without regard for the window that the guest has left; the worker keeps it all in memory. That hurts the machines of the same tenant and nobody else. By reading, not tried.
* Reasons in places.txt without the word `proof` are by reading.
