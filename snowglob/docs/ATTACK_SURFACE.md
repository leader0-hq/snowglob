# Attack surface

Every place where bytes that an attacker chooses come into snowglob, by boundary of [THREAT_MODEL.md](THREAT_MODEL.md): where, what
checks them, and what shows that the check holds. For the independent review. State of 1 January 2027, main at 670b5a8; paths are those
below `snowglob/crates/`. Functions are named as `Type::function` or `function`; they drift, so search for them.

**How to read "Shown by".** A test name is a test in the repository that fails when the check is taken away or gives a wrong answer;
"Kani" and "Verus" are proofs ([verify/README.md](../verify/README.md) says for which sizes and assumptions); `PK_...` is the switch of a
test's control (the protection taken away, with which the test must fail); "by reading" means no test or proof was found for the check
itself. What is open about an entry is in [SECURITY_FINDINGS.md](SECURITY_FINDINGS.md), which this page does not repeat.
These are the entries we know; a reviewer who finds another should treat it as the first finding.

## Guest → crystal

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| A system call's number and six arguments | caught in the worker (SIGSYS handler of `dome/stub/stub.c`, or seccomp's notification: `flurry/src/enter.rs`, `Door::wait`); registers read from the control pages by `Lane::frame` and `Lane::store` (`flurry/src/native.rs`); answered by `K::dispatch` (`crystal/src/dispatch.rs`) after `amd64::translate` | the frame must lie whole inside the lane's pages; each register read once; each call checks its own arguments and answers with the errno Linux gives; an unknown call is refused | Kani `a_frame_lies_inside`, `registers_are_read_inside`, `registers_are_written_inside`; `registers_lie_inside_the_control_pages_or_nowhere`; `crystal/tests/abi.rs` against Linux; `crystal/tests/hostile.rs` |
| Guest memory named by a pointer and a length | `flurry/src/guest.rs` (`Reach::piece`, `Reach::put`, `Memory::mm_read`, `mm_write`, `word`), the only file that knows a guest address; translation in `Mm::translate` (`flurry/src/mm.rs`) | ranges computed without wrapping; a piece stays inside one page; a page for writing is this machine's alone; an address not mapped gives EFAULT | Kani `a_piece_lies_in_its_page`, `a_piece_is_written_whole`, `a_piece_is_read_whole`, `a_range_is_what_was_asked_for`, `an_end_lies_below_the_top` ([verify/edges](../verify/edges/README.md)); `what_is_given_for_reading_is_a_copys_too`, `a_write_after_a_read_leaves_the_copy_alone` |
| Words of the control pages, which the guest can write at any time | `Pages` (`flurry/src/place.rs`: `one`, `word`, `set`, `read`, `write`) | each word read once and kept inside the pages; `Pages` hides its fields, so no other door | Kani `a_word_lies_inside`, `bytes_go_to_their_place`; `scripts/places.py` with its list `verify/edges/places.txt` and `--plant` |
| A file read or written while the same file is mapped | `Reach::load_file`, `Reach::store_file` (`flurry/src/guest.rs`), chosen by `maps_ino` in `crystal/src/io.rs` | data goes through a buffer when this address space maps the file, so no two slices overlap | by reading ([UNSAFE.md](UNSAFE.md), `guest.rs`) |
| Control messages of sockets (`sendmsg`, `recvmsg`) | `crystal/src/cmsg.rs` | the length of each message is checked before a number is read from it | `with_the_length_unchecked_a_short_control_message_is_noticed`, control `PK_SHORTCMSG` |
| Filter programs that a guest installs (`seccomp`) | `crystal/src/filter.rs` (`valid`, `K::ask_filters`, `K::sys_seccomp`) | a program is checked when loaded, as Linux's checker does; filter programs are charged to the machine. `SO_ATTACH_FILTER` is not taken at all (ENOPROTOOPT) | `crystal/tests/abi.rs` in part; what no test compares with Linux is K4 in SECURITY_FINDINGS.md "Not done"; `what_is_answered_yes_happens` for the refusal of `SO_ATTACH_FILTER` |
| ELF files that a guest executes | `crystal/src/exec.rs` (`parse`, `Machine::program`, `build_image`) | headers and segments checked before they are mapped | `crystal/tests/abi.rs`, `crystal/tests/hostile.rs`; `fuzz/targets/fuzz_targets/crystal_elf.rs` (libFuzzer) |
| Memory a guest can use up in snowglob's kernel | collections of a machine (`crystal/src/kern.rs`) | charged to the machine's shares or bounded by a number | `a_plain_collection_in_the_machine_does_not_pass` |
| Connections out: a guest's TCP to a name it gives, and its DNS questions | `crystal` sockets → the outbound plumbing (`base-server/src/outbound.rs`) → the broker of `net`: `Dial::run` (`net/src/dial.rs`), `Guard::allows` (`seal/src/addr.rs`), `Names::answer` (`net/src/dns.rs`), the HTTP filter (`net/src/http.rs`, `net/src/filter.rs`) | the operator's list of hosts and ports; addresses judged after resolution, private ranges and this host refused unless allowed; messages between the worker and the broker decoded for all bytes; what waits is bounded | Kani `any_message_of_the_broker`, `any_message_of_the_worker`, `feeding_ends`; `edges_of_every_range`, `metadata_cannot_be_permitted`, `a_private_range_does_not_open_this_host`; `a_key_in_two_chunks_is_a_key`, `what_cannot_be_searched_does_not_pass`; control `PK_BROKERQUEUE`; `fuzz/targets/fuzz_targets/net_http.rs`, `fuzz/targets/fuzz_targets/net_proto.rs` (libFuzzer) |

## Guest → host kernel

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| Host calls a worker may make | `dome/src/sandbox.rs` (`GUEST`, `PROCESS`, `install`), the helper's filter `dome/stub/calls.h`, the broker's `dome/src/broker.rs` (`filter`) | seccomp: only the calls on the lists, some only with certain arguments; the rest killed or refused with Linux's errno | `filters_kill`, `what_is_refused_ends_nobody`; `verify/filters/run.sh` and its planted faults |
| Calls that name another process | the same filters; the enumeration `dome/src/others.rs` (`ways`) | all refused; `sched_getaffinity` and `sched_getscheduler` only with pid 0; workers are stopped by pipes, not by pid | `nothing_is_done_to_others_by_the_back_door`, `no_other_by_number_call_reaches_a_neighbour` (with controls), `others_are_left_alone` |
| Files, sockets and signals beyond the filter | Landlock: `dome/src/walls.rs` (`Lock::close`) | the rules of each part; from ABI 6 signals and abstract sockets too; the server refuses to start without Landlock unless `--allow-no-landlock` | `each_part_takes_its_own`, control `PK_LANDLOCK3`; `the_line_says_what_the_rules_handle`, control `PK_HANDLEDHOST` |
| Memory a worker maps | the helper maps frames on the broker's command (`dome/stub/stub.c`); `mmap`, `mprotect` in the helper's filter only below `VA_LIMIT` | a worker maps frames for guests and nothing of ours | `the_helper_maps_frames_for_guests_and_nothing_else`, `a_worker_cannot_reach_the_host_or_another_tenant` |
| Page faults, `futex`, `rt_sigreturn`, `mmap` made directly | the host kernel | nothing of ours: the host kernel is the backstop (by design) | — |

## Worker → broker

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| Messages of a worker's helper on its link, with descriptors and its credentials | `Host::hear` (`flurry/src/procs.rs`), `ancillary` | `SO_PASSCRED`: a start must come from the process that the parent named; descriptors counted; a short message is an error | `a_start_comes_from_the_process_that_the_parent_named`, `a_worker_that_lies_is_ended_and_nobody_else` |
| The helper's answers to commands (which were done) | `seal/src/calls.rs` | the first command not done lies inside the list | Kani `a_refused_command_is_one_of_ours`; `fuzz/targets/fuzz_targets/seal_decode.rs` (libFuzzer) |
| A lane number in the control pages | `flurry/src/native.rs` | an index in the list of lanes, or a refusal | Kani `a_lane_number_lies_in_the_list`; `a_wild_lane_index_is_refused_not_a_panic` |
| The turn a worker holds, and its bell | `flurry/src/watchdog.rs`, `native.rs` (`ring`) | the bell of the turn held, read while it is held | `the_watchdog_rings_the_bell_of_the_turn_it_holds` |

## Front → worker (with `--multi`)

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| What a worker says of its memory | `hear` (`base-server/src/front.rs`); `split::limits` (`base-sched/src/split.rs`) | clamped to the worker's cap; takes nothing of the front's | `what_a_worker_says_is_clamped_and_takes_nothing_of_the_front`, `the_limits_together_are_never_more_than_the_budget`, control `PK_NOSPLIT` |
| Connections and descriptors handed between them | `send`, `recv` (`base-server/src/front.rs`) | a message sent in part is an error; descriptors cut short are none; a gone worker is noticed and its descriptors closed | `of_descriptors_cut_short_none_is_taken`, `a_signal_while_a_connection_is_handed_over_is_not_a_gone_worker`, `a_worker_that_ends_with_messages_unread_is_gone`, `a_gone_workers_descriptors_are_closed` |

## Tenant → tenant

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| The tenant a request names (key, cookie) | `Tenants::tenant`, `Tenants::route` (`base-edge/src/front.rs`) | a name in a cookie only with the front's own tag, and the cookie only while its tenant's worker says that it counts and the key it was made with is good; a key only from its tenant's file; front and server read a request the same way | `a_name_in_a_cookie_proves_nothing` (`PK_COOKIENAME`), `a_cookie_that_is_over_does_not_reach_its_tenant` (`PK_COOKIEOVER`), `front_and_server_read_a_request_the_same_way` (`PK_TWICE`), `a_key_of_another_tenant_in_a_file_does_not_count` (`PK_FOREIGNKEY`) |
| Keys of all tenants, when a key is unknown | `Turns` in `base-edge/src/front.rs` | sweeps of all key files per client address, bounded | `one_address_asking_for_keys_nobody_has_holds_up_no_other`, control `PK_ANYTURN` |
| The data directory of each tenant | `keys_of`, `claim_keys` (`base-edge/src/front.rs`); the front's Landlock rules | keys apart from data; the front reads only the keys | `the_front_and_the_starter_may_do_only_their_work`, control `PK_FRONTDATA` |
| The host's memory | the front's split (`base-sched/src/split.rs`); admission (`base-server/src/pause.rs`) | tenants admitted only where there is room, under the starter's lock | `two_tenants_that_come_at_once_get_room_for_one_once` (`PK_LATESTART`); `packaging/memory.py --multi` |

## Copy → copy

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| Frames shared by copies | `PageMap`, `Frame` (`flake/src/map.rs`, `arena.rs`) | a frame is written only while one holds it; a shared one is copied first | `fuzz/memmodel` (`threads_share_and_drop_maps`); `clone_isolates_writes`, `matches_model` |
| Write rights a confined process keeps | `flurry/src/follow.rs`, `mm.rs` (`Mm::fork`), `slots_native.rs` | every step that shares a frame takes write rights away; a right the mapping doesn't give goes | Verus `verify/pagestate`; the book with controls `PK_NOCOW`, `PK_NOSHARE`, `PK_KEEPSTALE`; `a_right_goes_that_the_mapping_does_not_give` |
| Places (confined processes) used again | `flurry/src/place.rs` | wiped before anybody else gets them; one that can't be wiped isn't used | Verus `verify/place`; `a_place_used_again_shows_nothing`, `a_place_that_cannot_be_wiped_stops_nobody` |
| Random numbers, time, connections | `crystal` (seeds), `base-server` | each copy seeded anew; connections to outside are not copied | `numbers_drawn_while_copies_are_made_are_never_drawn_twice`, `a_busy_host_does_not_make_forks_share_secrets`, `connections_do_not_fork_or_go_back` |
| A copy made while a guest may run | `may_copy` (`flake/src/limbo.rs`); `Machine::check_rest` and `Driven` (`crystal`); the rest of a machine ([UNSAFE.md](UNSAFE.md)) | a copy on a thread that works for a running machine ends it; so does a copy, a store or a seal of the engine's machine inside a run, by code of the engine or kernel that believes it rests. The server can't name a running machine at all (`&mut` in `Vm::run`, the swap into the engine, `Mutex<Core>`): by reading | `a_copy_beside_a_turn_ends_the_machine` (`PK_COPYASIDE`), `a_copy_by_a_thread_that_takes_a_running_machine_for_one_at_rest_ends_it` (`PK_COPYRUN`), `nobody_runs_while_the_host_copies` |

## API client → server

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| Request heads, headers, bodies (also chunked, `Expect`) | `parse_head`, `whole`, `first` (`base-edge/src/http.rs`); `Door` (`base-edge/src/door.rs`) | bounded head, header count and body; large bodies only after a valid key; all held bodies bounded together | `slow_strangers_hold_up_nobody`, `stalled_or_dripping_sign_in_ends_at_deadline_and_frees_thread`, `sign_in_with_expect_and_chunks_under_multi` (`PK_SIGNIN411`); `fuzz/targets/fuzz_targets/edge_http.rs` (libFuzzer) |
| JSON of every API body and of every line of `--socket` | `J::parse` (`base-edge/src/json.rs`, over serde_json), read through `object`, `body`, `only` and `strict` (`base-edge/src/api/mod.rs`) and `socket::line` (`base-edge/src/api/socket.rs`); the sign-in's `login_key` (`base-edge/src/front.rs`) | at most 64 levels around a value (`Within`), deeper input refused; the input at most `MAX_BODY` (8 MiB), for a body by `http.rs` and for a socket line by `socket_requests` (`base-server/src/api/socket.rs`), and the value's size follows from the input's; what readers disagree on (leading zeros, `1e999`, a lone surrogate, a byte-order mark, a trailing comma, bytes that aren't UTF-8) refused; a name given twice counts once, the last; an unknown field of a body refused (`only`) | `json` (json.rs: 65 levels taken, 66 and 100 000 refused); the tests of `base-edge/src/api/tests.rs` for `only` and `strict`; `fuzz/targets/fuzz_targets/edge_json.rs` (libFuzzer) |
| Network policies of a session | `Policy::parse` (`net/src/policy.rs`), in the server (`rules` in `base-server/src/outbound.rs`) and again in the broker (`net/src/broker.rs`) | a JSON object with no unknown field (serde, `deny_unknown_fields`), at most 128 levels (serde_json's own limit) and as long as the body that brought it; each policy narrows the operator's rules and never widens them | `a_session_can_only_narrow`, `refuses_bad_policies`, `nothing_is_allowed_by_default`; `fuzz/targets/fuzz_targets/net_policy.rs` (libFuzzer) |
| Keys and cookies | `Keys::lookup` (`base-edge/src/keys.rs`, `ct_eq`), `auth::shown` (`base-edge/src/auth.rs`); `page_is_ours` (`base-server/src/api/mod.rs`) | keys stored as SHA-256 and compared in constant time; cookies count for changes only with a matching `Origin` | `access_rules`, `without_a_public_url_only_the_address_we_serve_is_ours`, `a_demo_key_opens_only_what_it_made` (`PK_DEMO`) |
| Routes and paths of files in and out | `route`, `v1`, `console` (`base-edge/src/api/routes.rs`); `WorkPath::of`, `upload` (`base-edge/src/api/files.rs`) | routes by key and role; `/files` stays inside `/work`; the console only with `--console` | `access_rules`, `the_console_is_there_only_when_asked_for` (`PK_CONSOLE`) |
| The optional `--socket` | `Unix::new` (`base-server/src/serve.rs`) | named before the walls; rests on file permissions | `the_server_may_not_write_where_its_socket_is` (`PK_SOCKETDIR`) |
| Connections to ports that guests expose | `Net` (`base-server/src/net.rs`) | at most 1 MiB of a client's data waits for the guest (`INBOUND_MAX`); clients and ports of a session bounded (`MAX_CLIENTS`, `MAX_PORTS`); output left unsent bounded per client and in all (`HIGH`, `TOTAL`) | `a_forked_service_has_its_own_port_and_clients`; by reading for the bounds |

## Registry and network → mold

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| Addresses a pull goes to, and redirects | `Http::get`, `may_reach`, `check_for_proxy` (`mold/src/http.rs`) | private and host addresses refused after resolution; only hosts the operator listed may be private; credentials don't follow a redirect to another origin | `address_classes`, `a_public_address_of_this_host_is_not_reached`, `a_listed_registry_opens_itself_and_no_place_it_names` |
| Manifests, blobs, layers | `Client` (`mold/src/registry.rs`) | digests on every blob; limits on bytes, entries, layers and ranges | `mold/tests/*`; `fuzz/targets/fuzz_targets/mold_manifest.rs` (libFuzzer) |
| Archives | `Reader::next_entry` (`mold/src/tar.rs`), `Unpacker::layer` (`mold/src/unpack.rs`) | into the in-memory file system only; path components checked; entries and time bounded | `mold/tests/*`, `fuzz/targets/fuzz_targets/mold_tar.rs`, `fuzz/targets/fuzz_targets/mold_decompress.rs` (libFuzzer) |
| What the confined image helper answers | `read_reply`, `adopt` (`mold/src/remote.rs`); the helper's walls (`dome/src/sandbox.rs`, `pull`) | the digest checked against the request (`Bounds::pinned`); each page needs a place of its own (`apart`) | `a_digest_that_was_asked_for_holds_whatever_the_helper_names`, `pages_that_share_a_place_are_refused` (`SNOWGLOB_OCI_NOCHECK`); `the_image_helper_keeps_to_its_own` |

## Disk → storage

| Entry | Where | What checks it | Shown by |
|---|---|---|---|
| The server's log | `Wal::open` (`storage/src/wal.rs`) | checksums; a damaged or missing number refused and left alone | `a_damaged_number_of_the_log_is_refused_and_left_alone`, control `PK_WALID`; `fuzz/targets/fuzz_targets/storage_wal.rs` (libFuzzer) |
| The tree store | `storage/src/tree.rs`, `valid.rs` | records checked before use | Kani proofs of `valid.rs`; `verify/edges/plant_tree.py`; `fuzz/targets/fuzz_targets/storage_tree.rs` (libFuzzer) |
| Stored machines and files | `decode` (`crystal/src/codec.rs`), `Fs::decode_pages` (`fs/src/codec.rs`), `Core::decode` (`base-server/src/session.rs`), `Template::load` (`base-server/src/tmpl.rs`) | a foreign layout refused by its number; damaged bytes refused, costing one session | `corrupt_input_is_an_error`; Kani `a_stored_number_comes_back`, `any_bytes_are_a_number_or_refused`; `scripts/noise.py` and its `--plant`; `fuzz/targets/fuzz_targets/fs_codec.rs` (libFuzzer) |
| Key files | `read_key_file` (`base-server/src/auth.rs`, `base-edge/src/keys.rs`: the JSON, through `J::parse`), `key_file` (`base-edge/src/front.rs`) | a key counts only in its tenant's file while its mark is there | `a_new_tenant_of_an_old_name_has_none_of_its_keys`, `a_revoked_key_starts_nothing` |
| Other JSON the server keeps in its data directory | the list of templates (`templates.json`, `base-server/src/tmpl.rs`), the registries (`base-server/src/registry.rs`), the benchmark comparison (`comparison.json`, `base-server/src/api/console.rs`), the ledger of the broker (`Ledger::open`, `net/src/ledger.rs`) | `J::parse` or serde_json, with their depth limits; a damaged list of registries or ledger is an error, a damaged list of templates is read as empty and a damaged comparison as none | a damaged ledger: a unit test of `ledger.rs`; `J::parse` itself: `fuzz/targets/fuzz_targets/edge_json.rs` (libFuzzer); the rest by reading |

## Inputs that are trusted

Not attack surface, listed so that nobody takes them for it: the operator's flags and files (`--net` policy: `operator_file` in
`net/src/policy.rs`), the environment of the server (the switches `PK_*` exist only in builds with `hostile`;
`scripts/switches.py --program` checks that the shipped program has none), and the host's configuration.
