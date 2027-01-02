#!/usr/bin/env bash
# The local replacement for CI. Prints one line per step as it ends, then a summary; the exit status
# is 1 if any step failed. Logs: target/check/STEP.log.
#
#   scripts/check.sh [fast]        formatting, clippy, unit tests, licences, links, proofs
#   scripts/check.sh full          also all tests, release build, security advisories, the static build,
#                                  restricted hosts, a full disk, memory taken by one customer, memory ordering,
#                                  fuzz smoke, the page model, the unsafe code under Miri and the sanitizers, faults that the proofs must
#                                  notice, the system call filters, a release installed by its own instructions, the performance gate
#   scripts/check.sh release       what a release needs: all of full, with nothing left out; every test of scripts/release-tests.txt
#                                  passed, no ignored known issue, no "skipped" line, current advisories (no --skip, --crates)
#
#   --only A,B    just these steps                         --jobs N   cores to use (default: all)
#   --skip A,B    leave these out                          --list     names of the steps
#   --crates A,B  tests and controls of these crates only (folders below crates/), or `all`, or `none`: what a change can break, as
#                 scripts/affected.py says. Everything is still built. What is left out is named in the log and at the end; it runs at night
#
# What could not run is no pass: the summary says what it was and why, and `full` fails, unless --skip
# names the step or the file of the tests (real.rs, or crystal/tests/abi.rs). That goes for steps whose tools
# are missing and for tests that write a line "NOT RUN: FILE: TEST: WHY" (crates/not_run.rs).
# Tests with #[ignore = "needs VARIABLE=..."] are run by the step `images`. Others that are ignored or say
# "does not apply" are left out on purpose; they are only listed.
# The performance gate is any executable scripts/perf-gate.sh (or $SNOWGLOB_PERF_GATE); it runs last and
# alone, so that nothing disturbs its timings.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
cd "$SNOWGLOB" || exit 1
# The steps look there for what they have built. Elsewhere, a program from another time would be checked in its place.
export CARGO_TARGET_DIR=$PWD/target
# CHECK_BUILD_ONLY=yes: every `cargo test` builds what it would run (--no-run) and runs nothing. For CI on a push to main, which
# only keeps the cache warm that pull requests start from; the tests of main run at night. Nothing is tested, whatever the summary says.
if [ "${CHECK_BUILD_ONLY:-}" = yes ]; then
    echo "check.sh: CHECK_BUILD_ONLY=yes: each cargo test only builds (--no-run); NOTHING is tested"
    cargo() {
        [ "$1" = test ] || { command cargo "$@"; return; }
        local a=()
        while [ $# -gt 0 ] && [ "$1" != -- ]; do a+=("$1"); shift; done
        command cargo "${a[@]}" --no-run
    }
fi

mode=fast only='' skip='' list=0 crates=all cores=$(nproc)
while [ $# -gt 0 ]; do
    case $1 in
        fast | full | release) mode=$1 ;;
        --only) only=$2; shift ;;
        --skip) skip=$2; shift ;;
        --jobs) cores=$2; shift ;;
        --crates) crates=$2; shift ;;
        --list) list=1 ;;
        *) sed -n '2,24p' "$0" | cut -c3-; exit 2 ;;
    esac
    shift
done
[ -n "$crates" ] || { echo "check: --crates needs names, all or none" >&2; exit 2; }
if [ "$mode" = release ] && { [ -n "$skip" ] || [ "$crates" != all ]; }; then echo "check: a release leaves nothing out: no --skip, no --crates" >&2; exit 2; fi
of=() left_crates=''
if [ "$crates" = all ]; then
    of=(--workspace)
else
    for c in ${crates//,/ }; do
        [ "$c" = none ] && [ "$crates" = none ] && continue
        n=$(sed -n '/^\[package\]/,/^\[/s/^name *= *"\(.*\)"$/\1/p' "crates/$c/Cargo.toml" 2> /dev/null)
        [ -n "$n" ] || { echo "check: no crate '$c'" >&2; exit 2; }
        of+=(-p "$n")
    done
    for c in crates/*/Cargo.toml; do
        c=$(basename "$(dirname "$c")")
        case ",$crates,lab," in *",$c,"*) ;; *) left_crates="$left_crates $c" ;; esac
    done
fi
# Is this crate one of those to test?
has() { case ",$crates," in *,all,* | *",$1,"*) return 0 ;; *) return 1 ;; esac; }
logs=$SNOWGLOB/target/check
mkdir -p "$logs"
SKIPPED=77
# On a full disk everything fails after some hours, and nothing says why.
gib=$(($(df -Pk "$SNOWGLOB" | awk 'NR == 2 {print $4}') >> 20))
[ "$mode" = fast ] || [ $list = 1 ] || [ $gib -ge 40 ] || echo "note: $gib GiB are free here; all steps from nothing need about 40"

# ---- steps -------------------------------------------------------------------------------------
# step NAME CORES NEEDS FUNCTION: runs once every step in NEEDS (comma-separated) has ended and CORES
# are free. $J is the number of cores it may use. Steps that call cargo on the same target directory
# are chained, because cargo would make them wait for each other while they hold their cores.
names=() declare_cores=() needs=() funcs=()
step() { names+=("$1"); declare_cores+=("$2"); needs+=("$3"); funcs+=("$4"); }

# The style is in rustfmt.toml.
fmt() { cargo fmt --all -- --check -l || { echo "not formatted: cargo fmt --all"; return 1; }; }
clippy() { scripts/clippy-gate.py --locked -j "$J" --workspace --all-targets; }
shell() {
    have shellcheck || { echo "shellcheck is not installed"; return $SKIPPED; }
    # SC2329: functions that are started by their name (try.sh, `step NAME FUNCTION`) count as unused for newer versions.
    find scripts packaging -name '*.sh' -exec shellcheck -x -e SC1091,SC2016,SC2034,SC2329 {} +
}
# The documents of a release archive too, as release.sh copies them: a link that leads out of the archive stops a release.
links() {
    python3 -I scripts/check-links.py . || return 1
    local d; d=$(mktemp -d); packaging/docs.sh . "$d"; local rc=$?; rm -rf "$d"; return $rc
}
toolchain() { python3 -I packaging/toolchain-test.py; }
sums() { python3 -I scripts/sums.py && python3 -I scripts/sums.py --plant; }
# release.sh and advisories.sh on a made-up tree: what they say and refuse.
release_scripts() { python3 -I packaging/release-test.py; }
tools() { verify/tools-test.sh && python3 -I verify/edges/kani-test.py && python3 -I verify/proven-test.py && python3 -I scripts/count/count.py rule-test; }
surface() { python3 -I scripts/surface.py; }
surface_planted() { python3 -I scripts/surface.py --plant; }
switches() { python3 -I scripts/switches.py && python3 -I scripts/switches.py --plant; }
controls_named() { python3 -I scripts/controls.py && python3 -I scripts/controls.py --plant; }
# Every `unsafe` of the server has its row in docs/UNSAFE.md, and the control: a new, a moved and a changed block are found.
unsafe_list() { python3 -I scripts/unsafe-list.py && python3 -I scripts/unsafe-list.py --plant; }
native_runner() {
    python3 -I tests/native/runner-test.py && python3 -I tests/native/runner-test.py --plant &&
        python3 -I tests/native/sockets/seq-test.py && python3 -I tests/native/sockets/seq-test.py --plant
}
# Whether the models of step ordering still follow the code, without running them, and whether a change of that code is noticed.
ordering_lines() { scripts/ordering.sh --lines && python3 -I tests/ordering-test.py; }
night() { python3 -I tests/night-test.py && python3 -I tests/night-test.py --plant && python3 -I tests/sanitizers-test.py && python3 -I tests/sanitizers-test.py --plant; }
noise_planted() { scripts/noise.py --plant; }
places() { python3 -I verify/edges/places.py && python3 -I verify/edges/places.py --plant; }
proofs() { python3 -I verify/edges/kani.py --jobs "$J"; }
# Those of the crates whose proofs are quick: for every change, also where the others wait for the night.
small() { python3 -I verify/edges/kani.py --jobs "$J" --crate snowglob-seal --crate snowglob-net; }
filters() { CARGO_BUILD_JOBS=$J verify/filters/run.sh; }
filters_planted() { CARGO_BUILD_JOBS=$J verify/filters/run.sh plant; }
planted() { python3 -I verify/edges/kani.py --plant --jobs "$J" && python3 -I verify/edges/plant_tree.py; }
# Guests run in confined processes, which need the host's leave. A host that refuses it fails here with the reason, not with
# twenty panics: `snowglob check` names what is missing.
host() {
    [ "$(uname -m)" = x86_64 ] || { echo "error: snowglob runs on amd64 only, and this is $(uname -m): NOTHING of it was tested"; return 1; }
    cargo run -q --locked -j "$J" "$@" -p snowglob-base-server --bin snowglob -- check || { echo "error: this host can't run guests, see above: NOTHING of it was tested"; return 1; }
}
unit() {
    [ ${#of[@]} -gt 0 ] || { echo "no crate to test"; return 0; }
    # --lib is an error if none of the crates named is a library.
    local c lib=()
    [ "$crates" != all ] || lib=(--lib)
    for c in ${crates//,/ }; do [ ! -e "crates/$c/src/lib.rs" ] || lib=(--lib); done
    host && cargo test --locked -j "$J" "${of[@]}" "${lib[@]}" --bins --no-fail-fast -- --show-output --test-threads="$J" && book
}
# The second record of mappings, which is only in builds for tests: verify/book/README.md.
book() {
    ! has flake || cargo test --locked -j "$J" -p snowglob-flake --features hostile --test book -- --show-output || return 1
    # The controls of the checks of what the image helper answers, which hear their switch only with the feature.
    ! has mold || cargo test --locked -j "$J" -p snowglob-mold --features hostile --test helper_control -- --show-output
}
licences() {
    cargo deny --version > /dev/null 2>&1 || { echo "cargo-deny is not installed: cargo install --locked cargo-deny"; return $SKIPPED; }
    cargo fetch --locked -q || true # it wants the crates of every platform
    cargo deny --offline --config packaging/deny.toml check licenses bans sources
}
# The landing process stays in the private repository: in the published tree its test is said to be missing, not passed.
queue() {
    python3 -I scripts/affected.py --self-test && python3 -I scripts/commit-msg-test.py || return
    if [ -f scripts/queue-test.py ]; then python3 -I scripts/queue-test.py; else echo "NOT RUN: scripts/queue-test.py: all: not in this tree"; fi || return
    if [ -f scripts/land-test.py ]; then python3 -I scripts/land-test.py; else echo "NOT RUN: scripts/land-test.py: all: not in this tree"; fi
}
advisories() {
    cargo deny --version > /dev/null 2>&1 || { echo "cargo-deny is not installed: cargo install --locked cargo-deny"; return $SKIPPED; }
    if [ "$mode" = release ]; then packaging/advisories.sh --release; else packaging/advisories.sh; fi
}
# As shipped: the kernel's and the server's tests measure times. They start the example programs, which cargo test doesn't build anew.
# The book is looked at even if a test failed: the queue lets known faults pass.
tests() {
    host --release && cargo build --locked -j "$J" --release --workspace --bins --examples || return 1
    [ ${#of[@]} -gt 0 ] || { echo "no crate to test"; return 0; }
    local rc=0
    cargo test --locked -j "$J" --release "${of[@]}" --no-fail-fast -- --show-output --test-threads="$J" || rc=1
    book || rc=1
    return $rc
}
# The loss of power at every point of the tree store's writes: cargo builds it only with its feature, so no other step does.
power() {
    ! has storage || cargo test --locked -j "$J" --release -p snowglob-storage --features tape,native --test power -- --show-output
}
# Tests that need something from outside, mostly images: "ignored" in the step above, run here.
images() {
    local rc=0 file var tests
    while read -r file var; do
        mapfile -t tests < <(grep -A1 "^#\[ignore = \"needs $var=" "$file" | sed -n 's/^fn \([a-z0-9_]*\)(.*/\1/p')
        [ ${#tests[@]} -gt 0 ] || { echo "error: no test in $file needs $var"; rc=1; continue; }
        if [ -z "${!var:-}" ]; then
            printf "NOT RUN: $file: %s: $var is not set\n" "${tests[@]}"
        else
            file=${file#crates/}
            cargo test --locked --release -j "$J" -p "snowglob-${file%%/*}" --test "$(basename "$file" .rs)" --no-fail-fast -- --exact --ignored --show-output --test-threads=1 "${tests[@]}" < /dev/null || rc=1
        fi
    done < <(grep -o '^#\[ignore = "needs [A-Z_]*=' -r crates --include='*.rs' | sed 's/:.*needs / /; s/=$//' | sort -u)
    return $rc
}
# The program as it is delivered, and that no switch of the tests is in it.
release() { cargo build --locked -j "$J" --release -p snowglob-base-server && python3 -I scripts/switches.py --program target/release/snowglob; }
# The controls that need such a switch, one at a time: some measure the whole host. In a directory of its own, so that no program with switches
# lies where the others look for the product.
controls() {
    local rc=0 how=(--locked -j "$J" --release --target-dir target/hostile)
    local r=(--no-fail-fast -- --show-output --test-threads=1)
    ! has flurry || cargo test "${how[@]}" -p snowglob-flurry --features hostile --lib the_control_of_who_asks_first "${r[@]}" || rc=1
    ! has flurry || cargo test "${how[@]}" -p snowglob-flurry --features hostile --lib "${r[@]}" --exact \
        smp::tests::without_the_catch_a_crashed_machine_ends_the_timers follow::tests::a_frame_kept_that_is_somebody_elses_now_is_noticed \
        native::tests::a_second_cpu_that_waits_for_a_lane_is_noticed smp::tests::a_machine_reached_without_its_lock_is_noticed \
        native::enter::after_fork_tests::a_new_process_that_allocates_is_noticed \
        mm::tests::the_control_of_writing_ahead || rc=1
    # Not controls, but only builds with the feature have them.
    ! has flurry || cargo test "${how[@]}" -p snowglob-flurry --features hostile --lib "${r[@]}" --exact \
        profile::tests::each_stop_has_its_kind profile::tests::the_line_puts_the_costliest_first || rc=1
    ! has dome || cargo test "${how[@]}" -p snowglob-dome --features hostile --lib "${r[@]}" --exact \
        zygote::after_fork_tests::a_new_process_that_allocates_is_noticed sandbox::pull::after_fork_tests::a_new_process_that_allocates_is_noticed \
        walls::tests::a_lock_that_stops_at_version_3_is_noticed walls::tests::a_line_that_claims_walls_is_noticed || rc=1
    ! has flake || cargo test "${how[@]}" -p snowglob-flake --features hostile --test limit "${r[@]}" --exact writing_what_was_not_read_is_noticed || rc=1
    ! has flake || cargo test "${how[@]}" -p snowglob-flake --features hostile --lib "${r[@]}" --exact \
        slab::bits::tests::with_the_low_cells_given_out_it_is_noticed arena::cold::tests::a_page_in_no_place_while_it_moves_is_noticed || rc=1
    ! has flake || cargo test "${how[@]}" -p snowglob-flake --features hostile --test patience "${r[@]}" --exact giving_up_at_once_is_noticed || rc=1
    ! has crystal || cargo test "${how[@]}" -p snowglob-crystal --features hostile --test hostile a_look_at_all_epoll_sets_for_each_file_is_noticed "${r[@]}" || rc=1
    ! has crystal || cargo test "${how[@]}" -p snowglob-crystal --features hostile --test abi "${r[@]}" --exact \
        with_the_page_a_hole_a_copy_on_a_full_disk_is_noticed without_the_check_a_mapping_past_the_last_offset_is_noticed \
        with_dropped_events_counted_the_difference_is_noticed with_the_length_unchecked_a_short_control_message_is_noticed \
        with_a_failed_pidfd_taken_for_done_it_is_noticed with_nothing_unmapped_at_the_limit_it_is_noticed \
        a_move_without_room_is_noticed ending_the_one_that_needs_the_page_is_noticed \
        a_hole_left_mapped_is_noticed with_the_buffer_left_out_a_copy_onto_the_files_own_page_is_noticed the_edges_that_linux_answers_are_noticed \
        an_answer_without_its_effect_is_noticed a_memfd_that_cannot_run_is_noticed a_wrong_word_on_hardlinks_is_noticed an_ignored_nice_limit_is_noticed capabilities_kept_after_a_drop_are_noticed \
        with_anyone_told_by_sigio_it_is_noticed with_the_clock_page_shared_a_changed_copy_is_noticed with_queues_uncounted_large_socket_buffers_are_noticed \
        with_the_reason_of_a_wake_forgotten_it_is_noticed with_the_random_numbers_kept_in_copies_a_uuid_drawn_twice_is_noticed || rc=1
    ! has storage || cargo test "${how[@]}" -p snowglob-storage --features hostile --lib "${r[@]}" --exact \
        image::tests::without_the_sum_changed_files_are_read staged::tests::with_the_oldest_forgotten_a_lost_position_is_noticed wal::tests::a_reserve_that_is_not_given_back_is_noticed \
        wal::tests::a_flood_that_holds_up_others_is_noticed wal::tests::more_in_memory_than_was_given_is_noticed \
        wal::tests::a_key_over_its_share_of_a_small_buffer_is_noticed wal::tests::a_record_over_the_limit_is_noticed wal::tests::control_a_log_with_bytes_and_no_number_is_noticed || rc=1
    ! has base-edge || cargo test "${how[@]}" -p snowglob-base-edge --features hostile --lib "${r[@]}" --exact \
        front::tests::lookups_not_counted_for_their_address_are_noticed http::tests::sign_ins_in_any_place_are_noticed \
        front::tests::a_key_counted_for_another_tenant_is_noticed || rc=1
    ! has mold || cargo test "${how[@]}" -p snowglob-mold --features hostile --lib "${r[@]}" --exact \
        config::tests::without_merging_the_ranges_it_is_noticed || rc=1
    ! has net || cargo test "${how[@]}" -p snowglob-net --features hostile --test broker "${r[@]}" --exact \
        with_the_room_uncounted_a_worker_past_it_is_noticed || rc=1
    ! has net || cargo test "${how[@]}" -p snowglob-net --features hostile --test ca "${r[@]}" --exact \
        with_the_pair_written_in_place_a_stop_between_is_noticed || rc=1
    ! has net || cargo test "${how[@]}" -p snowglob-net --features hostile --test operator "${r[@]}" --exact \
        a_file_replaced_after_its_check_is_not_what_is_read with_the_file_read_again_by_its_path_a_replaced_file_is_noticed || rc=1
    ! has net || cargo test "${how[@]}" -p snowglob-net --features hostile --test secrets "${r[@]}" --exact \
        a_key_file_replaced_after_its_check_is_not_what_is_read with_the_key_read_again_by_its_path_a_replaced_file_is_noticed || rc=1
    ! has mold || cargo test "${how[@]}" -p snowglob-mold --features hostile --test registry "${r[@]}" --exact \
        answering_any_challenge_is_noticed || rc=1
    ! has net || cargo test "${how[@]}" -p snowglob-net --features hostile --lib "${r[@]}" --exact \
        leak::tests::a_way_of_writing_read_only_in_part_is_noticed || rc=1
    has base-server || return $rc
    # Only these: the tests beside them are for the product, and the step `tests` runs them. server_crash starts fakeserve,
    # which `--test` doesn't build.
    cargo build "${how[@]}" -p snowglob-base-server --features hostile --examples || rc=1
    cargo test "${how[@]}" -p snowglob-base-server --features hostile --test fair --test mapped --test copies --test review3_shared --test server_crash --test server_store --test server_stops \
        --test server_access --test server_backtrace --test server_walls --test server_errors --test server_sessions --test first --test review4_outlives_control "${r[@]}" --exact \
        other_orders_are_late_or_unfair other_limits_hold_and_without_them_it_is_noticed a_kernel_that_writes_to_shared_pages_is_noticed \
        a_copy_beside_a_turn_ends_the_machine a_copy_by_a_thread_that_takes_a_running_machine_for_one_at_rest_ends_it \
        a_write_to_a_page_shared_by_a_read_back_is_noticed review3_a_copy_that_leaves_rights_to_write_through_shared_mappings_is_noticed \
        review3_rights_left_to_waiting_processes_at_a_copy_are_noticed \
        a_store_that_waits_for_its_turn_loses_nothing_answered a_save_that_fails_at_the_stop_costs_nobody_else \
        log::without_the_door_many_crashes_fill_the_log without_the_check_a_key_makes_keys without_turns_busy_guests_are_noticed with_machines_on_the_connections_thread_a_stuck_one_is_noticed \
        without_the_record_a_crashed_session_is_noticed disk::without_the_deletion_a_fork_leaves_its_ports disk::a_session_that_fails_to_open_keeps_what_completes_its_file believing_the_name_in_a_cookie_is_noticed a_cookie_that_is_over_and_handed_on_is_noticed demo_keys_without_their_limits_are_noticed reading_a_request_two_ways_is_noticed a_front_that_does_not_wait_for_a_sign_in_is_noticed \
        disk::each::a_loss_on_a_nearly_full_disk_is_found disk::each::a_failed_checkpoint_taken_for_stored_is_noticed disk::each::a_failed_checkpoint_that_is_not_marked_is_noticed a_log_that_loses_its_number_is_noticed a_console_that_says_too_much_is_noticed \
        a_server_that_cuts_late_is_noticed acked_shows_what_was_synced_before_it_is_stored acked_reads_only_what_is_stored \
        opening_a_whole_long_log_is_noticed a_log_that_changes_between_recovery_reads_is_refused \
        share::a_refused_first_state_without_one_before_it_is_noticed \
        a_thread_before_the_first_processes_keeps_the_server_from_starting \
        a_panic_behind_the_walls_prints_named_frames a_server_that_does_not_know_what_it_was_started_with_does_not_start \
        internal_errors_share_the_envelope the_control_finds_the_keys_in_a_pipe without_its_walls_a_process_of_the_helper_runs_on ephemeral_listener_controls_are_noticed || rc=1
    cargo test "${how[@]}" -p snowglob-base-server --features hostile --lib "${r[@]}" --exact \
        outbound::tests::with_the_queue_to_the_broker_uncounted_it_is_noticed tmpl::tests::tuning_through_a_link_is_noticed \
        front::after_fork_tests::a_new_process_that_allocates_is_noticed \
        keep::tests::a_share_for_each_session_is_noticed front::tests::a_front_that_reads_the_tenants_data_is_noticed \
        front::tests::tenants_that_are_admitted_before_their_start_are_noticed \
        front::tests::the_control_gives_a_new_tenant_the_whole_task_limit \
        api::tests::a_template_that_is_gone_after_a_build_is_not_indexed \
        session::tests::coming_counters_never_wrap_during_concurrent_updates \
        serve::tests::a_server_that_may_write_beside_its_socket_is_noticed || rc=1
    local real=crates/base-server/tests/real.rs tests
    mapfile -t tests < <(grep -A1 '^#\[ignore = "needs the feature hostile and SNOWGLOB_REAL_DATA' $real | sed -n 's/^fn \([a-z0-9_]*\)(.*/\1/p')
    [ ${#tests[@]} -gt 0 ] || { echo "error: no test in $real needs the feature hostile"; rc=1; }
    if [ -n "${SNOWGLOB_REAL_DATA:-}" ]; then
        cargo test "${how[@]}" -p snowglob-base-server --features hostile --test real "${r[@]}" --exact --ignored "${tests[@]}" || rc=1
    else
        printf "NOT RUN: $real: %s: SNOWGLOB_REAL_DATA is not set\n" "${tests[@]}"
    fi
    # The control of the step `release`: these programs do have them.
    cargo build "${how[@]}" -p snowglob-base-server --features hostile || rc=1
    if python3 -I scripts/switches.py --program target/hostile/release/snowglob > /dev/null 2>&1; then echo "error: the control: no switch was found in a program that has them"; rc=1; fi
    return $rc
}
# The static program, as it is released.
x86_musl() {
    local m t=x86_64-unknown-linux-musl
    m=$(missing_for $t)
    [ -z "$m" ] || { echo "$m is missing"; return $SKIPPED; }
    cargo build --locked -j "$J" --release --target $t --workspace --bins --examples &&
        cargo test --locked -j "$J" --release --target $t --workspace --no-fail-fast -- --show-output --test-threads="$J"
}
fuzz() { fuzz/run-memmodel.sh 20 && fuzz/run-decoders.sh 3; }
# The unsafe code that makes no host call, under Miri, with its control; on the nightly compiler that the script names.
miri() { scripts/miri.sh; }
sanitizers() { python3 -I scripts/sanitizers.py; }
ordering() { CARGO_BUILD_JOBS=$J scripts/ordering.sh; }
# The static one where it was built, as it is shipped: only that runs in an empty directory tree.
restricted() {
    local s=target/x86_64-unknown-linux-musl/release/snowglob
    [ -x $s ] || { s=target/release/snowglob; echo "skipped: the static program, it was not built"; }
    scripts/restricted.sh $s
}
install() { # what a new team does: a release of the commit, by its own instructions
    packaging/release.sh --quick && packaging/try.sh
}
root() { [ "$(id -u)" = 0 ] || { echo "needs root, for a disk or a control group of its own"; return $SKIPPED; }; }
both() { # program flags...: with both kinds of store
    local store rc=0
    for store in files tree; do "$@" --store $store || rc=1; done
    return $rc
}
trouble() { root && both packaging/trouble.py target/release/snowglob; }
# What is said to the outside, with a disk that is full or stalls.
outside() { both packaging/outside.py target/release/snowglob; }
# 50 machines while the disk stalls, and one that is full to the last block.
disk() { root && both packaging/disk.py target/release/snowglob; }
memory() { # one customer against the memory of all, in a control group as the host
    root || return
    local how rc=0
    for how in "--times 5" "--how rewrite" "--how files" "--multi" "--multi --how files" "--how processes" \
        "--how processes -- --key-memory-mib 500 --memory-reserve-mib 0" "--multi --tenants 8 --machines 48" "--multi --tenants 16 --machines 48"; do
        # shellcheck disable=SC2086
        packaging/memory.py target/release/snowglob $how || rc=1
    done
    # The control: without the limits the same attack ends the server.
    if packaging/memory.py target/release/snowglob -- --memory-reserve-mib 0 --tenant-mib 100000; then echo "the control did not fail"; rc=1; fi
    # And with many tenants, if the front doesn't split the host among them (crates/base-sched/src/split.rs). Ends processes in two runs of two.
    cargo build --locked -j "$J" --release --target-dir target/hostile -p snowglob-base-server --features hostile --bin snowglob || return 1
    # It must fail for that reason, not for another.
    if ! grep -q "Linux had to end nobody .*FAILED" < <(PK_NOSPLIT=1 packaging/memory.py target/hostile/release/snowglob --multi --tenants 8 \
        --machines 48 --times 2 | tee /dev/stderr); then
        echo "the control of the split did not fail: Linux ended nobody"
        rc=1
    fi
    return $rc
}
# Formal verification of the heart: verify/README.md.
cheats() { python3 -I verify/cheats.py && python3 -I verify/cheats.py --plant; }
heart() { python3 -I verify/heart.py; }
model() { python3 -I verify/pages/run.py; }
walmodel() { python3 -I verify/wal/run.py; }
heart_planted() { python3 -I verify/heart.py --plant; }
perf() {
    local g=${SNOWGLOB_PERF_GATE:-scripts/perf-gate.sh}
    [ -x "$g" ] || { echo "no $g yet"; return $SKIPPED; }
    "$g"
}

step fmt 1 '' fmt
step shell 1 '' shell
step links 1 '' links
step toolchain 1 '' toolchain
step places 1 '' places
step proofs 2 '' proofs
step sums 1 '' sums
step switches 1 '' switches
step controls-named 1 '' controls_named
step unsafe 1 '' unsafe_list
step native-runner 1 '' native_runner
step night 1 '' night
step ordering-lines 1 '' ordering_lines
step tools 1 '' tools
step release-scripts 1 '' release_scripts
step licences 1 '' licences
step cheats 1 '' cheats
step heart 1 '' heart
step clippy "$cores" '' clippy
step surface 2 clippy surface
step queue 1 '' queue
if [ "$mode" = fast ]; then
    step surface-planted 2 surface surface_planted
    step unit "$cores" surface unit
    step release "$cores" unit release
else
    step advisories 1 '' advisories
    step surface-planted 2 surface surface_planted
    step small 2 proofs small
    step planted 2 proofs planted
    step noise-planted 2 clippy noise_planted
    step filters 2 clippy filters
    step filters-planted 2 filters filters_planted
    step tests "$cores" surface tests
    step images "$cores" tests images
    step power "$cores" images power
    step controls "$cores" power controls
    step release "$cores" controls release
    step x86_64-musl "$cores" release x86_musl
    step fuzz "$cores" x86_64-musl fuzz
    step miri 1 '' miri
    step ordering 1 '' ordering
    step heart-planted 1 heart heart_planted
    step model 2 clippy model
    step walmodel 2 model walmodel
    step restricted "$cores" fuzz restricted
    step trouble 1 restricted trouble
    step outside 1 trouble outside
    step disk 1 outside disk
    step memory "$cores" disk memory
    step install "$cores" memory install
    step perf "$cores" fmt,shell,links,licences,cheats,heart,heart-planted,model,walmodel,advisories,ordering,install perf
    # Last, with every core: one of its tests reads the CPU time of threads that spin, and finds nothing beside other work.
    step sanitizers "$cores" miri,perf sanitizers
fi

listed() { case ",$1," in *",$2,"*) return 0 ;; *) return 1 ;; esac; }
if [ $list = 1 ]; then printf '%s\n' "${names[@]}"; exit; fi
for s in ${only//,/ } ${skip//,/ }; do
    case $s in *.*) # a file of tests, only for --skip
        if listed "$only" "$s" || [ -z "$(git ls-files "$s" "*/$s")" ]; then echo "check: no file '$s' to skip" >&2; exit 2; fi
        continue ;;
    esac
    grep -qxF -- "$s" < <(printf '%s\n' "${names[@]}") || { echo "check: no step '$s' in mode $mode (see --list)" >&2; exit 2; }
done

# In a release only the list of the expected tests says which files of tests may be missing: those that are not in this tree.
[ "$mode" != release ] || skip=$(sed -n 's/^not-here \([^ ]*\).*/\1/p' scripts/release-tests.txt | sed 's:.*/::' | paste -sd, -)

# ---- scheduler ---------------------------------------------------------------------------------
declare -A state took index
running=0 free=$cores failed=()
for i in "${!names[@]}"; do
    n=${names[$i]}
    state[$n]=waiting
    { [ -z "$only" ] || listed "$only" "$n"; } && ! listed "$skip" "$n" || state[$n]=off
done
began=$SECONDS
stop() { trap - INT TERM; kill 0; wait; exit 130; }
trap stop INT TERM
launch() { # start every step that can start
    local i n d c ok
    for i in "${!names[@]}"; do
        n=${names[$i]}
        [ "${state[$n]}" = waiting ] || continue
        c=${declare_cores[$i]}
        # A step that wants every core may start beside small ones; it gets what is left, at least half.
        [ "$free" -ge "$c" ] || { [ "$c" -gt 1 ] && [ $((free * 2)) -ge "$cores" ] && [ "$free" -gt 0 ] && c=$free; } || continue
        ok=1
        for d in ${needs[$i]//,/ }; do case ${state[$d]} in waiting | running) ok=0 ;; esac; done
        [ $ok = 1 ] || continue
        ( trap - INT TERM; J=$c RUST_TEST_THREADS=$c "${funcs[$i]}" ) > "$logs/$n.log" 2>&1 < /dev/null &
        index[$!]="$n $c $SECONDS"
        state[$n]=running
        free=$((free - c)) running=$((running + 1))
    done
}
launch
while [ $running -gt 0 ]; do
    pid=
    wait -n -p pid; rc=$?
    [ -n "$pid" ] || continue
    read -r n c t0 <<< "${index[$pid]}"
    free=$((free + c)) running=$((running - 1)) took[$n]=$((SECONDS - t0))
    case $rc in
        0) state[$n]=ok ;;
        "$SKIPPED") state[$n]=SKIPPED ;;
        *) state[$n]=FAILED failed+=("$n") ;;
    esac
    printf '%-13s %-8s %4ss\n' "$n" "${state[$n]}" "${took[$n]}"
    launch
done

# ---- summary -----------------------------------------------------------------------------------
for n in "${failed[@]}"; do
    printf '\n---- %s (target/check/%s.log)\n' "$n" "$n"
    if grep -qE '^(error|test .* FAILED|---- |thread .* panicked)' "$logs/$n.log"; then
        grep -aE '^(error|test .* FAILED|thread .* panicked)|^ +--> ' "$logs/$n.log" | sort | uniq -c | sort -rn | head -n 25
    else
        tail -n 15 "$logs/$n.log"
    fi
done
echo
# Lines "NOT RUN: FILE: TEST: WHY" of a log as "COUNT of FILE NOT RUN: WHY".
not_run() {
    grep -a '^NOT RUN: ' "$1" | sort -u | awk -F': ' '{ w = $4; for (i = 5; i <= NF; i++) w = w ": " $i; c[$2 " NOT RUN: " w]++ } END { for (k in c) print c[k] " of " k }' | sort -k3
}
excused() { # file: does --skip name it?
    local s
    for s in ${skip//,/ }; do case /$1 in */"$s") return 0 ;; esac; done
    return 1
}
missing=0
for n in "${names[@]}"; do
    case ${state[$n]} in
        off) [ -z "$skip" ] || [ "$mode" = release ] || ! listed "$skip" "$n" || echo "step $n left out by --skip" ;;
        SKIPPED)
            printf 'step %s NOT RUN: %s\n' "$n" "$(tail -n 1 "$logs/$n.log")"
            missing=$((missing + 1)) ;;
        ok | FAILED)
            while read -r c of file line; do
                if excused "$file"; then
                    echo "$n: $c $of $file $line (left out on purpose)"
                else
                    echo "$n: $c $of $file $line"
                    missing=$((missing + c))
                fi
            done < <(not_run "$logs/$n.log") ;;
    esac
done
skips=0
for n in "${names[@]}"; do
    case ${state[$n]} in ok | FAILED) ;; *) continue ;; esac
    while read -r c line; do
        printf 'skipped in %s (%sx): %s\n' "$n" "$c" "$line"
        skips=$((skips + c))
    done < <(grep -aE '^(skipped|does not apply)[ :]|^test .* \.\.\. ignored' "$logs/$n.log" | grep -v 'ignored, needs ' | cut -c1-160 | sort | uniq -c)
done
echo "left out on purpose: $skips"
[ -z "$left_crates" ] || echo "tests and controls only of what the change can break; not of$left_crates"
refused=0
if [ "$mode" = release ]; then
    ran=() off=0
    for n in "${names[@]}"; do
        case ${state[$n]} in ok | FAILED) ran+=("$logs/$n.log") ;; off) off=$((off + 1)) ;; esac
    done
    python3 -I scripts/release-tests.py check scripts/release-tests.txt "${ran[@]}" || refused=1
    [ $off = 0 ] || { echo "release: $off steps were left out"; refused=1; }
fi
if [ ${#failed[@]} -gt 0 ]; then
    echo "check $mode: FAILED (${failed[*]}) in $((SECONDS - began)) s"
    exit 1
fi
if [ $missing -gt 0 ] && [ "$mode" != fast ]; then
    echo "check $mode: FAILED, $missing NOT RUN (see above; --skip names what may be missing) in $((SECONDS - began)) s"
    exit 1
fi
if [ $refused = 1 ]; then
    echo "check release: FAILED (see the lines \"release:\" above) in $((SECONDS - began)) s"
    exit 1
fi
echo "check $mode: ok in $((SECONDS - began)) s"
