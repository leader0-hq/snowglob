# Security findings: what is open, and what was closed

**This is not a security sign-off.** It lists every fault we know of that touches security, isolation, durability or the fair
sharing of a server, with what it can reach and what is planned. Two outside reviews and our own attacks found
them. To report a new one, see the repository's
`SECURITY.md`.

The rules each entry refers to are those of [AGENTS.md](../../AGENTS.md):
1. a guest never reaches the host or another tenant;
2. copies never affect each other;
3. what was acknowledged survives a crash;
4. never silently wrong;
5. what a guest can use up is counted and limited;
6. reused memory is wiped.

**Reach** says how far a fault gets. "Shown" means a test shows it; "by reading" means nobody has tested it.

## Open

| # | Fault | Rule | Reach | Planned |
|---|---|---|---|---|
| 1 | With many tenants attacking at once (`packaging/memory.py --multi --tenants 8` and `16`, 1.5 GiB, 4 CPUs), the neighbour's slowest answer takes more than the 1 s that the test allows: 1.06 to 1.69 s in 3 of 11 runs, 0.84 to 0.99 s in the others. Without the split (main, and the control) it did in 5 of 6 runs (1.2 to 1.7 s). Its commands are all answered right. Whether it waits for a CPU or for memory isn't shown. | 5 | Latency of one tenant while others attack. Shown. | To be found. |
| 2 | The optional tree store (`--store tree`) decides at a stop whether a machine changed by its instruction count alone, where the default store asks whether it ran at all since its last record. We found no input that loses something, but haven't shown there is none. | 3 | What a service in one machine told its clients since its last record, at a stop in order. By reading. | A test of a machine that changes without instructions, or the default store's check. |
| 3 | The tree store's compaction on a full disk retries under its lock, so other sessions of the store wait until there is room. | 5 | Sessions of the same server, with the tree store only. By reading. | Give the lock up between tries, and answer 507. |
| 7 | Behind a proxy without a name service of its own, an image from a well-known registry follows that registry's redirects without a local check that they lead nowhere private. `SNOWGLOB_PROXY_GUARDS=1` says that the proxy refuses private addresses itself. | 1 | The operator's own network, through the operator's proxy, if a well-known registry redirected there. By reading. | Check each redirect target, not each client. |

Guests that never rest once froze the server. Its fault has a control, `SNOWGLOB_NO_SLICE` in `crates/base-server/src/session.rs`: a
turn ends only when the machine rests or is told to stop. `busy_guests_do_not_stop_time`
(`crates/base-server/tests/server_sessions.rs`) notices it: a command with a limit of 4 s gets no answer within 20 s. The rows of
the filters, the zygote and the memory model have their own planted faults or aren't repairs. Each other closed repair has a
control, named below.

S11 of the first (Landlock of the server stopped at version 3) has a control, `PK_LANDLOCK3` in `crates/dome/src/walls.rs`: a
lock uses no more than version 3, whatever the host knows. `each_part_takes_its_own` compares what each part of a lock takes
away with what the host's version knows, and notices it on a host of version 4 or newer (here 7): listening, connecting and the
processes of others are reached.

Point 2 of the second (a page that isn't read at the memory limit was written all the same, and cost the host memory past
it) has a control, `PK_FULLWRITES` in `crates/flake/src/cold.rs`; `at_the_limit_a_page_is_lost_and_not_forgotten`
(`crates/flake/tests/limit.rs`, a file of its own because the limit is the process's) notices it: 5000 pages of memory for
5000 not read.

S1 of the first (the front believed the name in a cookie) has a control, `PK_COOKIENAME` in `crates/base-edge/src/front.rs`: the
name is believed without its tag. Its test, `a_name_in_a_cookie_proves_nothing`, didn't notice at first: a name alone starts no
process any more, so with the fault nothing changed while the tenant's process wasn't running. It now asks again once it runs,
and then a name alone is answered by that process, not as a stranger: whether a tenant exists could be told again.
S2 of the first (demo keys) has a control with three parts, `PK_DEMO`: `theirs` lets a visitor's key open any `demo-` session,
`template` lets it name any template, `often` lets one visitor ask for as many keys as it likes. `a_demo_key_opens_only_what_it_made`
notices the first two, `one_visitor_cannot_take_all_demo_keys` the third.
The front that answered 411 to a sign-in not whole at its first look (row 6 until 29 December 2026) has a control,
`PK_SIGNIN411` in `crates/base-edge/src/front.rs`: such a sign-in is refused with 411 again. `sign_in_with_expect_and_chunks_under_multi`
notices it, and `a_front_that_does_not_wait_for_a_sign_in_is_noticed` checks that it does.
S3 of the first (front and server read a request differently) has a control with two parts, `PK_TWICE`: `header` takes a
header that may come once when it comes twice, `raw` has the front search the bytes of a sign-in for the key.
`front_and_server_read_a_request_the_same_way` notices both. A key read from another field of the body isn't noticed by it, and
needn't be: the server refuses a sign-in with any other field.
K6 of the first (`clone`) has four parts. A failed `CLONE_PIDFD` that left the child running has a control, `PK_CLONEPIDFD` in
`crates/crystal/src/proc.rs`, and `a_clone_that_fails_leaves_nothing` (the program of `tests/native` that needs Docker, ported to
`crates/crystal/tests/abi.rs`, against Linux) notices it. `new_pid` ends after one round of all numbers, and `alarm` is compared with
Linux. A copy failed half way only where it lost its marked areas (`MADV_DONTFORK`) at the limit of mappings, found in
review: our limit refused even an area that goes whole, and let a split pass it by two. Now the limit is Linux's (each split
refused at the limit, to unmap only a hole in the middle of one), and `at_the_limit_of_mappings` compares it with Linux, the
copy and the memory and files after it included; its control is `PK_SPLITFULL`, the old refusal. No other way for a copy to
fail there is known. That repair at first let `mremap` lose what it moved, near the limit, found in review: the old place was
unmapped after the pages had gone, and that was refused. A move is now refused before anything changes, with fewer than four to
spare, as on Linux (`a_move_near_the_limit_of_mappings`, control `PK_MOVEFULL`).

O2 of the first (the queue to the broker grew without limit) has a control, `PK_BROKERQUEUE` in
`crates/base-server/src/outbound.rs`: with `put` what waits isn't counted, with `taken` each read becomes a message of its own
outside every count; `a_machine_fills_only_so_much_while_the_disk_stalls` and `what_was_read_is_said_once` notice each. O1
(a closed connection stays open when a state before its end can't be stored) has the same switch with `closed`: the broker
isn't told to cut one whose end waits in line, and `a_connection_that_was_closed_is_cut_if_a_state_before_is_lost` notices. The
faults as they were aren't in the history, so the plants are what the findings name, not copies of the old code.
O6 of the first (what passes the filter of answers, and what it holds) has five parts, each a decision whose tests name the
values, so each fault was planted once instead of keeping a switch, on 29 December 2026, and each is found: the search started
again at each chunk (`a_key_in_two_chunks_is_a_key`), any `Content-Encoding` let through (`what_cannot_be_searched_does_not_pass`),
`%2f` not read as `%2F` (`a_key_is_found_however_its_characters_are_written`), what waits for the handshake not held
(`what_waits_for_the_handshake_is_not_sent`), and `permit_private` allowed to name this host
(`a_private_range_does_not_open_this_host`). That last test said only "SKIPPED" on a host without an address of its own, and
then left out its checks of the configuration too; now it says not run and checks them all the same.

Point 10 of the second (our own marks in the address of a timeout were taken from any call) needs no switch: the kind of a limit
now stands beside its address as a type (`Limit` in `crates/crystal/src/time.rs`), so the old fault can't be written without
changing every call that takes a limit. `time_limits` compares the calls with Linux, bad addresses included.
K5 of the second (inotify) has three parts. That a dropped event wakes nobody has a control (`PK_NOTEWAKE`). The number of a
watch from 1 again after the greatest is a pure function whose test names the edges value by value
(`numbers_of_watches_are_never_shared`); that a read which can't deliver an event loses it is what Linux does, and
`inotify_events` compares it with Linux.
The close of a file that was unlinked while open, under a watch on its directory (K5), the edges of K8 (`mlockall(0)`, `utimes`
with bad microseconds, `ioprio`, `futex` wake 0), the set-id bits after refused and plain calls (K9) and `arch_prctl` with bad
addresses (N5) agreed with Linux when they were first run by hand; now `unlinked_close`, `odd_arguments`,
`set_id_bits_after_calls` and `arch_prctl_with_bad_addresses` in `crates/crystal/tests/abi.rs` compare them with Linux, and
`the_edges_that_linux_answers_are_noticed` plants one fault for each (`PK_NAMELESSQUIET`, `PK_WAKEZERO`, `PK_SETIDKEPT`,
`PK_ANYBASE`).
I3 of the first (addresses not refused) is decided in two places: the network for the guests (`Guard::allows` in
`crates/net/src/addr.rs`, used by `Dial::run`) and the image helper's own list (`may_reach` in `crates/mold/src/http.rs`, used by
its resolver and by `check_for_proxy`). The decisions are pure and their tests name each address, so the faults were planted once
instead of keeping a switch, on 29 December 2026 by us and by a review, and each is found: 168.63.129.16 out of `NEVER`
(`edges_of_every_range`, `metadata_cannot_be_permitted`) or out of the helper's list (`address_classes`); the host's own addresses
left out of `Guard::allows` (`no_range_opens_this_host`, `own_addresses_are_blocked`) or of `may_reach`
(`a_public_address_of_this_host_is_not_reached`, which puts a public address on this host in a network namespace of its own, as
root, and says "not run" otherwise); `Dial::run` or the helper's resolver keeping every address (six tests of dialling,
`a_private_address_is_refused`); a name that can't be looked up let through (`names_that_only_the_proxy_can_look_up`).
A key's share of the log's buffer has two controls. `PK_ONEBUFFER` in `crates/storage/src/wal.rs` makes one buffer for all again:
`a_flood_holds_up_no_other_writer` notices it, and `a_flood_that_holds_up_others_is_noticed` checks that it does. `PK_SHAREOFSESSION` in
`crates/base-server/src/keep.rs` gives each session a share again: `many_sessions_of_one_key_hold_up_another_key_no_more_than_one` notices
it, and `a_share_for_each_session_is_noticed` checks that it does.
The number of a log (`wal-id`) refused when damaged, or missing beside a log with any bytes, has a control with two parts,
`PK_WALID` in `crates/storage/src/wal.rs`: `damaged` takes a damaged number for none, so a new one is drawn, and `missing` reads a
log without its number as a new one (both, as before the repairs). `a_damaged_number_of_the_log_is_refused_and_left_alone`
notices the first, `review3_a_missing_number_beside_a_log_is_refused` the second; `a_log_that_loses_its_number_is_noticed` checks both.
A log without its number whose first record is torn and whose `wal-end` is empty is refused, too:
`a_log_with_bytes_and_no_number_is_refused` notices `missing`, and `control_a_log_with_bytes_and_no_number_is_noticed` checks that it does.
The room set aside for a full disk, deleted when a segment failed, has a control, `PK_LOSERESERVE` in `crates/storage/src/wal.rs`:
what was set aside isn't given back when the segment fails. `a_segment_that_fails_gives_the_reserve_back` notices it, and
`a_reserve_that_is_not_given_back_is_noticed` checks that it does.
A key in a tenant's file that named another tenant has a control, `PK_FOREIGNKEY` in `crates/base-edge/src/front.rs`: every key of
a file counts, as before. `a_key_of_another_tenant_in_a_file_does_not_count` notices it, and `a_key_counted_for_another_tenant_is_noticed`
checks that it does.
Tuning Postgres through a link in its sample settings has a control, `PK_PGLINK` in `crates/base-server/src/tmpl.rs`: a link is
followed and the file it names tuned, as before. `tuning_postgres_changes_no_other_file` notices it, and
`tuning_through_a_link_is_noticed` checks that it does.
The console served without `--console`, and the name of the host told to strangers by its comparison, have a control with two
parts, `PK_CONSOLE` in `crates/base-server/src/api/`: `always` serves the console also without `--console`, `host` serves a saved
comparison as it is. `the_console_is_there_only_when_asked_for` notices both, and `a_console_that_says_too_much_is_noticed` checks
that it does.
What `/proc/sys/fs/protected_hardlinks` says has a control, `PK_HARDLINKS0` in `crates/crystal/src/procfs.rs`: it says 0 again
while links are refused as with 1. `hardlinks` (against Linux) notices it, and `a_wrong_word_on_hardlinks_is_noticed` checks that it does.
The limit of `RLIMIT_NICE`, accepted and then ignored, has a control, `PK_NICEIGNORED` in `crates/crystal/src/proc.rs`: it is
ignored again. `nice_limit` notices it, and `an_ignored_nice_limit_is_noticed` checks that it does.
The start line that claimed port rules its Landlock rules don't handle had no test of the line, only of the rules. Now
`the_line_says_what_the_rules_handle` (`crates/dome/src/walls.rs`) makes rules for files alone in a child and reads the words of
the line; its control, `PK_HANDLEDHOST`, says what the host's version could handle, as before, and
`a_line_that_claims_walls_is_noticed` checks that the test notices it.
Copies that keep the random numbers of their machine have a control, `PK_SAMEID=all` in `crates/crystal/src/lib.rs`:
`a_copy_keeps_the_boot_id_of_its_machine` notices a uuid drawn twice, and `with_the_random_numbers_kept_in_copies_a_uuid_drawn_twice_is_noticed`
checks that it does.
Capabilities that a program dropped and that stayed in force have a control, `PK_CAPSKEPT` in `crates/crystal/src/caps.rs`:
`capset` is answered and nothing changes. `caps_and_exec` (`caps.c` against what Linux 6.18 said) notices it, and
`capabilities_kept_after_a_drop_are_noticed` checks that it does.

## Closed

| Fault | Rule | Closed by | Test |
|---|---|---|---|
| Mounts on `/proc/1`, on files in it and on `/proc/self` agreed with Linux, but mounts on the folder of a process in `/proc` stayed after it was reaped, could no longer be unmounted, and covered the folder of a later process with its number; a read-only remount (`MS_REMOUNT \| MS_BIND \| MS_RDONLY`) passed while a mapping still held a file opened for writing there, so the program went on writing into a read-only mount; every mount took the next number of a 32-bit count that gave none back, to come round to those of mounts in use after 2^32, and `stat` wrote minors above 255 over the major; a devpts of its own (`newinstance`) numbered its terminals with the whole machine's, and `TIOCGPTPEER` looked for the peer in the machine's `/dev/pts`, so the peer had no file, no name and another device (K9) | 4 | compared with Linux and made equal, 2 January 2027: mounts on the places of a process or thread come off when it is reaped, or when a thread gives up its number by exec, in every namespace (`unmount_on_proc`, `crates/crystal/src/mount.rs`); a mapping of a file opened for writing keeps its mount (`Vma::mnt`, stored: layout 0x0032), the remount waits for it, and the mount lives while a mapping holds it; a new mount takes the lowest free number, as Linux does, so numbers stay below 0x20 + 8192 and nothing wraps, and `st_dev` is written as Linux writes it; each devpts counts its terminals from 0 (`Tty::n`), and the peer is the file of its own devpts on the master's mount; a terminal of the host is the console, 5:1, so it never has the number of one of /dev/pts. The wrap itself can't be run (2^32 mounts); the test shows that numbers come again | `mounts_on_the_folder_of_a_process_go_with_it`, `a_read_only_remount_waits_for_mappings_of_files_open_for_writing`, `a_read_only_remount_waits_for_mappings_when_stored`, `devices_of_mounts_are_numbered_as_in_linux`, `the_peer_of_a_terminal_of_a_devpts_of_its_own`, `a_terminal_of_the_host_is_the_console` (`crates/crystal/tests/abi.rs`) |
| `boot_id` in copies of a machine was not compared with Linux, and opening it (or `uuid`, `ostype`) for writing said EROFS where Linux says EACCES (K8) | 2, 4 | a copy goes on with the machine it came from, without a boot, so it keeps its `boot_id`, as a virtual machine restored from a snapshot does; what it draws is its own, and a machine made anew has its own `boot_id` ([SECRETS_IN_COPIES.md](SECRETS_IN_COPIES.md)). A read-only entry of `/proc/sys` refuses writing with EACCES before the read-only mount does, as Linux's does (tried with `/proc/sys` mounted read-only on the host), 2 January 2027 | `the_boot_id_is_as_in_linux`, `a_copy_keeps_the_boot_id_of_its_machine` with the control `with_the_random_numbers_kept_in_copies_a_uuid_drawn_twice_is_noticed` (`PK_SAMEID=all`) |
| The arithmetic and jumps of the seccomp filter evaluator had comparison tests but no proof of their bounds or of every 32-bit input (K4) | 4 | Kani proofs on the shipped single-step evaluator compare every ALU operation and accepted jump with Linux 6.18, check the load-time zero-divisor and shift rules, and prove for every position in a program of up to 4096 instructions that a step stays within the program's end and that a jump which `jump_valid` accepts lands on an instruction of the program. That `valid` refuses exactly the jumps that leave the program is proven for a jump at the start of three instructions, not for every position and length. Generic classic-BPF `MOD` arithmetic is covered, while seccomp's refusal of `MOD` stays enforced ([proof scope](../verify/edges/README.md#the-classic-bpf-filter-evaluator-k4)) | `filter_alu_*`, `filter_load_*`, `filter_jump_*` and `filter_step_preserves_the_program_bounds` (`crates/crystal/src/filter.rs`), with planted faults in the shifts, the jumps and the check of their bounds (`verify/edges/kani.py --plant`) |
| A guest's `int $0x80` (and any call of another architecture) reached our kernel as a 64-bit call, with the number and arguments of the 64-bit registers: `int $0x80` with i386's getpid made `writev`, and strict mode let amd64's read and exit numbers through by `int $0x80`, where Linux takes i386's numbers. Shifts by the X register in a filter program and strict mode by amd64's numbers were not compared with Linux (K4) | 4 | the stub turns a trapped call of another architecture into what Linux built without 32-bit support does: SIGSEGV, `SI_KERNEL`, trap 13, error 0x402, at the instruction (`crates/dome/stub/stub.c`, #323). Compared with Linux and found equal, with a test that stays: shifts by X are taken modulo 32, as Linux's 32-bit eBPF and its x86 compiler do; strict mode leaves read, write, exit and rt_sigreturn by amd64's numbers, ignores the high half of the number and kills the x32 numbers, 2 January 2027. What differs in a 32-bit code segment stands in [LIMITS.md](LIMITS.md) | `strict_mode_leaves_the_calls_linux_leaves`, `filter_shifts_by_x_are_as_in_linux` (`crates/crystal/tests/abi.rs`) |
| With `--multi`, a console cookie that was signed out, or whose key was revoked, was still handed to its tenant's process while that ran, as the front looked only at the tag, which is the same in all cookies of a tenant: it told nothing, but it took the tenant's threads and its answer (401 where a stranger gets 200) said whether the process runs | 1 | the process tells the front of each sign-in before it gives the cookie out, and when it is over; the front hands on only a cookie that counts by that word and whose key is good in the tenant's key file, and serves any other as a stranger's. A connection from before stays with the process, which tells it nothing, and signing out closes the one it came on, 2 January 2027 | `a_cookie_that_is_over_does_not_reach_its_tenant` with the control `a_cookie_that_is_over_and_handed_on_is_noticed` (`PK_COOKIEOVER=1`); `a_cookie_that_is_over_starts_nothing`, `a_cookie_counts_while_its_sign_in_and_its_key_do`, `what_a_worker_says_of_sign_ins_is_counted_and_bounded` |
| With `--multi`, a key that the front didn't know and that names no tenant made it read the files of all tenants, as often as that was allowed (a hundredth of the time); one client could have that done again whenever it was, with keys that nobody has | 5 | each client address may start 3 such reads of all files at once and one more every 10 s, counted only when one is done; the files that a key may be of by its form (its tenant's, `local`'s, `admin`'s for `sg_admin_`) are read for every key as before, so a key that one of them has is never refused; a key found only that way (an older key of another tenant, new since the front last read all files) gets 401 from an address without turns until the front has found it; behind `--proxy` the address is the one a named proxy gives (`auth::source`); at most 4096 addresses are remembered, and those without a place share one allowance (`Turns` in `crates/base-edge/src/front.rs`), 1 January 2027 | `one_address_asking_for_keys_nobody_has_holds_up_no_other` with the control `lookups_not_counted_for_their_address_are_noticed` (`PK_ANYTURN=1`); `a_key_of_the_tenant_admin_is_found_however_busy_its_address`, `behind_a_proxy_each_client_has_its_own_turns`, `the_front_counts_sweeps_by_the_address_of_the_connection`, `the_turns_of_many_addresses_take_bounded_memory` |
| Without `--public-url`, the check of `Origin` for the console's writes, its sign-in and its sign-out compared the host and port, not the scheme: a page at `https://`, `ftp://` or `HTTP://` of the same host and port counted as ours. The cookie is `SameSite=Strict`, and browsers apply that across http and https | 1 | without the option a page is ours only at exactly `http://` and the host and port that `Host` names, as the server speaks plain http (`page_is_ours`); `serve --console` refuses to start without `--public-url` when `--listen` is beyond loopback or `--proxy` names a proxy, 1 January 2027 | `without_a_public_url_only_the_address_we_serve_is_ours`, `a_console_that_others_reach_needs_a_public_url`, `a_page_from_another_scheme_is_another_page`; no switch takes the check away, so their control is the same requests sent from our own page, which pass |
| With `--socket PATH` the server, behind its walls, could make and remove files in the whole directory of the socket, often `/tmp` or `/run`, shared with everybody: its name was given after them | 1 | it is named before the walls (`Unix::new` binds, `listen` after), which give no right beside it (`socket_rights`); a socket that a crash left is taken over at the next start, and one that a running server answers on is left to it (a second start with the same `--socket` ends on EADDRINUSE before the data directory's lock), 30 December 2026 | `the_server_may_not_write_where_its_socket_is` with the control `a_server_that_may_write_beside_its_socket_is_noticed` (`PK_SOCKETDIR=1`); `the_socket_answers_behind_the_walls_and_after_a_crash`, `a_second_start_leaves_the_socket_of_the_server_that_runs` |
| With `--multi` two cold tenants that came at once were both admitted in room for one: whether one more fits was asked before the start, outside the starter's lock | 5 | asked and answered with the start, under the starter's lock, which is let go once the new worker is counted, 30 December 2026 | `two_tenants_that_come_at_once_get_room_for_one_once` with the control `tenants_that_are_admitted_before_their_start_are_noticed` (`PK_LATESTART=1`) |
| A worker that ended before it read all the front sent it (ECONNRESET, not 0) was taken for one that is there and quiet, and counted at its last word for good; the view of a gone worker kept two of the front's descriptors for good | 5 | any error but EAGAIN and EINTR is a gone worker, and its view is let go, 30 December 2026 | `a_worker_that_ends_with_messages_unread_is_gone`, `a_gone_workers_descriptors_are_closed` |
| A signal while the front handed a connection to a worker (a link with a time limit, which Linux doesn't take up again) was taken for a gone worker, and another was started | 2 | `send` tries again after EINTR; a message sent in part is an error; descriptors cut short (MSG_CTRUNC) are none; a LIMIT frame cut short ends the link (Linux doesn't cut 9 bytes), 30 December 2026 | `a_signal_while_a_connection_is_handed_over_is_not_a_gone_worker`, `of_descriptors_cut_short_none_is_taken` |
| With `--multi` the front, which reads the requests of strangers to find their tenant, could read all of every tenant's directory, as Landlock knows no rule for all files of one name and the key files were in them | 1 | the keys are apart from the tenants' data, in `DATA/keys/<name>` (`keys_of`), moved there at the start, and the front reads only there; a tenant whose directory is gone has no keys, nor has a later tenant of the same name, as keys count only while the mark they were made with is in the directory (`claim_keys`, `keys_belong`), 30 December 2026 | `the_front_and_the_starter_may_do_only_their_work` ("reads a tenant's data", "lists the tenants' data") with the control `a_front_that_reads_the_tenants_data_is_noticed` (`PK_FRONTDATA=1`); `a_tenants_keys_are_apart_from_its_data`; `keys_kept_beside_a_tenants_data_count_after_a_start`, `a_new_tenant_of_an_old_name_has_none_of_its_keys`, `a_revoked_key_starts_nothing` |
| `snowglob serve` started the starter of image helpers and the parent of the confined processes before it blocked termination signals and took all descriptors it may (`prepare`): Ctrl-C ended them before the server, which ends in order, and their children had the descriptors of a login shell | 2 | `serve` prepares first, as `run` did, 30 December 2026 | `what_the_server_starts_first_is_prepared_as_the_server` |
| A broker that was started with capabilities (a program with file capabilities, root of a container) kept them once confined, and its filter let it make any socket of the internet, raw ones too | 1 | `enter` gives up every capability; the filter allows only streams and datagrams of AF_INET and AF_INET6 and answers EPERM for the rest, as for a process without the capability, 30 December 2026 | `a_confined_broker_has_no_capability_and_no_raw_socket` |
| The broker judged an IPv6 address that carries an IPv4 one to a tunnel or relay (6to4, ISATAP under any prefix, Teredo's client) by the IPv6 address alone, and SIIT and IPv4-compatible ones not by the IPv4 inside: an ISATAP address of the internet reached a private one by a tunnel of the host, and a permit of IPv6 opened the metadata service and this host by 6to4 | 1 | `plain` unwraps SIIT and IPv4-compatible addresses; such a carried IPv4 address must be open as another host's too (`carried`), and `never` looks at it; the NAT64 prefix for local use (64:ff9b:1::/48), where the IPv4 address sits where the translator's prefix puts it, is opened by nothing, 30 December 2026 | `metadata_cannot_be_permitted`, `no_range_opens_this_host`, `deny_wins`, `ipv6` in net/addr.rs |
| A registry that the operator listed (also only for its login, as ghcr.io with a token) opened private addresses and this host to the whole pull: its redirects and its token server could send a pull to the metadata service or to a service of this host | 1 | only the hosts and ports the operator listed may be private (`private_origins`); every other place a pull goes is judged as the internet, 30 December 2026 | `a_listed_registry_opens_itself_and_no_place_it_names` |
| What the image helper answers was held to its own words in two places: a digest that the pull asked for was checked against the reference the helper named, and one place of the page file could be named for many pages, so a small file stood for as many pages as the pull may unpack, all read into memory | 4, 5 | the digest is checked against the request (`Bounds::pinned`), and every page needs a place of its own (`apart` in `crates/mold/src/remote.rs`), 30 December 2026 | `a_digest_that_was_asked_for_holds_whatever_the_helper_names`, `pages_that_share_a_place_are_refused` in `crates/mold/tests/helper.rs`; the control `pages_that_share_a_place_are_taken` (`SNOWGLOB_OCI_NOCHECK=1`) |
| With `--multi` every tenant could use up to half of the host's memory, and each judged by itself: when room was freed all let their machines grow into it, and Linux ended 5 to 16 processes with 8 tenants in 1.5 GiB | 5 | the front splits the host among the tenants and starts none for which there is no room, 29 December 2026 | `packaging/memory.py --multi --tenants 8` and `16` (no process ended in 11 runs), with a control (`PK_NOSPLIT=1`: 2 and 9 ended); `the_limits_together_are_never_more_than_the_budget`, `what_a_worker_says_is_clamped_and_takes_nothing_of_the_front` |
| With `--multi` the pages of large images that are read count on nobody, and were bounded by 7/8 of `--tenant-mib` (672 MiB for each of 8 tenants of 1.5 GiB), not by the tenant's part of the host | 5 | bounded by what the front gives (`read_most`), which is never less than the floor that admission promised (`split::limits`); a guest waits up to 3 s at the limit for the next part instead of ending (`cold::set_patience`), 30 December 2026 | `pages_of_images_stay_within_what_the_front_gives`, `whoever_was_let_in_gets_the_floor`; `a_burst_past_the_limit_waits_for_room` in `crates/flake/tests/patience.rs` with a control (`PK_NOREADWAIT=1`, `giving_up_at_once_is_noticed`); memory.py `--multi --tenants 8 -- --image-in-memory-mib 1`: 3 of 3 ok |
| With `--multi` each tenant's server had the whole buffer of its log, 64 MiB, twice while one batch was written, beside its part of the host: under memory.py's attack the workers held up to 116 MiB of it and Linux ended a worker (5 of 7 runs with the image's files on the disk) | 5 | what waits for the disk is a sixteenth of what the front gives (`Hub::give`, `Wal::hold_at_most`), 30 December 2026 | `no_more_waits_in_memory_than_it_was_given` in `crates/storage/src/wal.rs`, with a control (`PK_WHOLEBUFFER=1`, `more_in_memory_than_was_given_is_noticed`); memory.py `--multi --tenants 8 -- --image-in-memory-mib 1`: 4 of 4 ok |
| One write-ahead log buffer served the whole server: a key whose sessions wrote faster than the disk delayed every other key's acknowledged writes, up to two batches of the buffer (64 MiB each), 1.2–1.4 s on a disk of 100 MB/s | 5 | a share for each key, 8 MiB of its records not yet durable, past which it waits for its own; its sessions take turns, so a share per session (review 3: ten sessions of one key, 1.37 s) is not what bounds it. Another key then waits for one key's share, one record or image it began and the batch being written: 180–210 ms there with ten sessions of a key. Each flooding key has a share of its own, and keys are made by the operator; 29 December 2026 | `a_flood_holds_up_no_other_writer` in `crates/storage/src/wal.rs`, `many_sessions_of_one_key_hold_up_another_key_no_more_than_one` in `crates/base-server/src/keep.rs`, with controls |
| A damaged `wal-id` was replaced by a random new number, which turned hole detection off | 4 | refused and left alone, 28 December 2026 | `a_damaged_number_of_the_log_is_refused_and_left_alone`, with a control |
| The same, when `wal-id` was missing beside a log that had one | 4 | refused when the log has marks or a witness, 28 December 2026 | `review3_a_missing_number_beside_a_log_is_refused`, with a control |
| The same, when `wal-id` was missing, the log's first record was torn and `wal-end` was empty: the log got a new number (row 4 until 2 January 2027) | 4 | refused when any segment or `wal-end` has bytes, 2 January 2027 | `a_log_with_bytes_and_no_number_is_refused`, with a control |
| A save that failed at a stop cost every later machine its last state, including what its service had told clients | 3, 5 | each machine's save at a stop on its own, 28 December 2026 | `a_save_that_fails_at_the_stop_costs_nobody_else`, with a control |
| The disk space set aside for a full disk was deleted when a segment couldn't be opened, renamed or recorded in its directory | 5 | given back when the segment fails at any step, 28 December 2026 | `a_segment_that_fails_gives_the_reserve_back`, with a control |
| The watchdog could ring the interrupt of the turn before, whose descriptor may by then be another lane's of the same tenant | 1 | the bell read while the turn is held, 28 December 2026 | `the_watchdog_rings_the_bell_of_the_turn_it_holds`, with a control |
| The front counted a key in a tenant's file also when the key named another tenant | 1 | only keys that name their file's tenant count, 28 December 2026 | `a_key_of_another_tenant_in_a_file_does_not_count`, with a control |
| A sign-in whose body was sent in chunks, with `Expect: 100-continue`, or larger than the front's first look was answered 411 under `--multi` | 4 | the front answers `100 Continue` once and waits up to `STRANGER_TIME` for the whole body, answers 413 when it cannot fit, and the door waits for chunked sign-ins without `Expect`; the worker reads past `MAX_HEAD` so it never sends a second `100 Continue` (and sends none on `Content-Length: 0`), 29 December 2026 | `sign_in_with_expect_100_continue_routes_and_sends_one_continue`, `sign_in_chunked_in_one_write_and_split_with_pauses`, `sign_in_too_large_gets_413_without_100_continue`, `stalled_or_dripping_sign_in_ends_at_deadline_and_frees_thread`, `normal_sign_in_and_non_sign_in_expect_are_unchanged` in `crates/base-edge/src/front.rs`; `expect_100_continue_not_sent_twice_with_full_head_or_empty_body` in `crates/base-edge/src/http.rs`; `sign_in_with_expect_and_chunks_under_multi` in `crates/base-server/tests/server_access.rs`, with a control |
| Tuning Postgres in an image followed a symbolic or hard link from its sample settings, and wrote to the file it named | 1 | only a sample that is a file of its own is changed, 28 December 2026 | `tuning_postgres_changes_no_other_file`, with a control |
| The console (with `--console`) told anybody who asked, without a key, the name of the host, also from a comparison that `snowglob bench --save` had written | 1 | the comparison names no host when served, and `bench --save` writes none, 28 December 2026 | `the_console_is_there_only_when_asked_for`, with a control |
| A key revoked with `snowglob keys revoke` while the server ran came back at the server's next save | 1 | the save reads the key file again under a lock, December 2026; its test 28 December 2026 | `a_revocation_beside_the_server_stays`, with a control |
| One customer's many machines could use up the host's memory, and Linux ended the whole server | 5 | the limits of a key and of the host, December 2026; storing leaves a slot free, 28 December 2026 | `packaging/memory.py` (50 copies of 96 MiB in a group of 1,536 MiB: the server lives, Linux ends nobody, the neighbour answers right within 1 s, whoever is refused is told why, though in 110 s only the first 10 or so commands answer and the rest still wait for memory; the control without limits fails) |
| A crash wrote a line to the log without a limit, about 25 GB a day | 5 | `crates/glint`: five of a kind in full, then a count once a minute | `a_crash_loop_costs_a_few_lines_and_nobody_else`, `many_machines_that_crash_share_one_limit` with its control `without_the_door_many_crashes_fill_the_log` |
| `/proc/sys/fs/protected_hardlinks` read 0 while links were refused as with 1 | 4 | it says 1, 28 December 2026 | `hardlinks` in `abi.rs`, against Linux, with a control |
| At its memory limit a machine ended the process that needed the page, whatever its `oom_score_adj`, also one at -1000, which Linux never chooses | 4 | the largest by size and score goes, as Linux's `oom_badness`, 29 December 2026; with every process at -1000 the one that needs the page still goes | `out_of_memory_ends_the_one_linux_chooses` in `abi.rs`, against Linux 6.18 in a memory group, with a control |
| The zygote's filter allowed `mprotect` with `PROT_EXEC`, where the server's and the broker's refuse it | 1 | not a fault, 29 December 2026: no thread of a worker is under that filter alone. The helper's own filter (`crates/dome/stub/calls.h`) allows `mprotect` only below `VA_LIMIT` and with no rights beyond read, write and execute, and the guest's filter traps the call; the zygote's main thread runs only our code. Below `VA_LIMIT` a guest needs execute, also with write (its own compilers), so the server's limit can't apply there | `the_helper_maps_frames_for_guests_and_nothing_else` in `crates/flurry/src/native.rs`: `mprotect` of our pages, across `VA_LIMIT` or with other rights ends the process |
| `RLIMIT_CPU`, `RLIMIT_NPROC`, `RLIMIT_MEMLOCK`, `RLIMIT_SIGPENDING`, `MADV_DONTFORK`, our own `setgroups` and `uid_map` were compared with Linux only by a prototype script | 4 | compared on the product's path, 29 December 2026: all agree; `SO_ATTACH_FILTER` is refused (`ENOPROTOOPT`) where Linux takes it, a refusal and not a yes without effect | `what_is_answered_yes_happens` in `abi.rs`, against Linux, with a control for each effect (`PK_NPROC`, `PK_CPULIMIT`, `PK_MEMLOCK`, `PK_SIGPENDING`, `PK_DONTFORK`) |
| `setrlimit(RLIMIT_NICE)` was accepted and then ignored | 4 | it allows lowering the nice value as on Linux, 28 December 2026 | `nice_limit` in `abi.rs`, with a control |
| The server's start line claimed port rules that its Landlock rules don't handle | 4 | the line says what the rules handle, by role, 28 December 2026 | `the_line_says_what_the_rules_handle` (in `crates/dome/src/walls.rs`), with a control; `the_front_and_the_starter_may_do_only_their_work` tests the rules themselves |
| The console was served on every server | 1 | only with `--console`, off by default, 28 December 2026 | the console's tests over HTTP; `the_console_is_there_only_when_asked_for`, with a control |
| Capabilities that a program dropped stayed in force | 4 | the kernel keeps the five sets per process | `caps.c` in `abi.rs`: 253 lines against Linux 6.18, with a control |
| Guests that never rest could freeze the server | 5 | timers, jobs, the stop and waiting threads end a busy guest's turn | the scheduler's tests |
| The server's system-call filter, the zygote's and the broker's were too wide (F2, F3, F5); `/files` could follow links out of `/work` (S9); one address for every client behind a proxy, and cookies without `Secure` (S10); the console's endpoints didn't check `admin` (S6); Landlock past ABI 3 (S11); a sender after the end of TLS stopped others (second review, 8); a crash without history (second review, 6) | 1, 5 | December 2026; rerun on main 28 December 2026 | `verify/filters/run.sh` and its 35 planted faults, `server_walls.rs`, `server_access.rs`, `broker.rs`, the crash tests |
| Memory with cheap copies, `PageMap` and `Frame` | 2, 6 | — | `fuzz/memmodel`: 71 million random operations against a model, 4 threads (passed; random with fixed seeds, no sanitizers). It did not compile from #250 until 1 January 2027, when it was repaired and passed again for 5 s |

The fixes for the engines of RISC-V programs and the JIT (a clone could run code another clone wrote; a fast verifier accepted
what the reference refused) went with those engines, which were removed in December 2026.

## Not done

- The independent review itself: nobody outside has reviewed the code. What it starts from is written: the threat model
  ([THREAT_MODEL.md](THREAT_MODEL.md)), the map of the attack surface ([ATTACK_SURFACE.md](ATTACK_SURFACE.md)), and every `unsafe`
  of the server with the invariant it rests on and where that is checked ([UNSAFE.md](UNSAFE.md), kept complete by
  `scripts/unsafe-list.py`, step `unsafe` of `check.sh`). Most of its rows rest on reading alone (the counts stand at its top).
  Miri and the sanitizers cover only the explicit sets in [SECURITY_REVIEW.md](SECURITY_REVIEW.md) §4, not every host-call path.
- Coverage-guided fuzzing of system calls, of the file system's operations and of image unpacking into it. Decoders have targets since
  January 2027 (`fuzz/targets/fuzz_targets/`, run every night): stored files, ELF headers, tar, decompression, image configuration,
  HTTP on both sides, the broker's messages, network policies, JSON, and the records of both logs. They run without a sanitizer.
- `--multi` with real images under the hostile tests.
- The numbers of namespaces (their inodes in `/proc/PID/ns`) still come from a 32-bit count that gives none back
  (`next_serial`, `crates/crystal/src/nspace.rs`), where Linux gives freed ones again; they would come round after 2^32 namespaces.
