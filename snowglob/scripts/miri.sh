#!/usr/bin/env bash
# The `unsafe` code that makes no host call, under Miri: each test of the set below with Stacked Borrows, then with Tree Borrows.
# Then the controls: with `--cfg snowglob_miri_control` a second reference to the current CPU is written beside the one that
# `Slots` handed out (crates/flurry/src/slots_native.rs, `Slots::at`), and Miri must call that undefined behaviour under both.
# The same cfg lets a count of references put nothing in order (crates/flake/src/slab.rs, `decref`): a page is then written while another
# thread may still read it. And one for each fault planted in the buffer of storage (crates/storage/src/io.rs, `fault`, switched on with the feature hostile):
# an allocation of no bytes, writes past the end, a byte shown that was not written, a layout given back that is not the one allocated,
# two buffers that own one allocation, a read through `&self` that writes while another thread reads; the instruction of the checksums
# (shared.rs, util.rs) used without asking the processor, which here has none; and getrandom asked for more than the pool holds.
#
#   scripts/miri.sh              the set and the controls; exit 1 if a test fails or a control passes
#   scripts/miri.sh --toolchain  the nightly compiler it runs on, for rustup toolchain install ... --component miri,rust-src
#   scripts/miri.sh --list       the set and what is left out
#
# Exit 77 if that nightly has no Miri here. Host calls are refused, as Miri isolates the program from the host by default
# (-Zmiri-isolation-error=warn: the call fails with an error, and the log says which): a test that needs one is not in the set.
#
# Out of Miri's reach, and so not here: every `unsafe` that calls the kernel or the C library (system calls, memfd arenas, mmap,
# madvise, seccomp and Landlock: all of dome, the confined processes of flurry, the files of storage), the instructions that
# Miri doesn't know (rep movsb in flake/src/raw.rs, rdtsc and cpuid in flurry: Miri runs a loop over the bytes and a clock in their
# place), and tests too large for an interpreter. `--list` names each part left out and why.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
cd "$SNOWGLOB" || exit 1

# Pinned: Miri changes with the compiler, and what it calls undefined may too. Raise it with a run of this script.
TOOLCHAIN=nightly-2026-09-18
# Its own directory: Miri builds everything anew, with its own flags. The logs go there too (all.log).
TARGET=${MIRI_TARGET_DIR:-$SNOWGLOB/target/miri-check}

# CRATE|CARGO FLAGS|TESTS (by their whole path, --exact). Each line runs in one process of Miri, the tests in it one after the other.
SET=(
    # Frames, the copy-on-write page map and the slab, on a heap backing (slab.rs: `cfg!(miri)` reserves with the allocator), and the
    # copy of guest memory (raw.rs) while another thread writes it.
    "flake|--lib|held::tests::copies_count_and_go cost::tests::what_is_given_away_counts_on_the_other map::tests::clone_isolates_writes map::tests::a_copy_of_a_fork_point_owns_only_what_it_writes map::tests::the_last_of_two_threads_writes_after_the_other_has_read map::waits::a_shared_page_waits_when_its_whole_map_goes raw::tests::a_page_that_a_guest_writes slab::bits::tests::a_panic_puts_the_number_back slab::bits::tests::an_extent_on_an_empty_arena_is_counted_once"
    # The same without the feature native: the slab without its shared-memory backing.
    "flake|--lib --no-default-features|held::tests::copies_count_and_go map::tests::clone_isolates_writes raw::tests::a_page_that_a_guest_writes"
    # The filesystem's codec: an image encoded and decoded, and damaged images refused (smaller under Miri, see props.rs).
    "fs|--test props|snapshots_deltas_and_images corrupt_input_is_an_error"
    "fs|--lib|codec::tests::zero_page_hash tests::a_folder_no_inode_names_any_more_goes"
    # Records of the store: the buffer of io.rs, checksums, and how the log's records and numbers decode.
    "storage|--lib|io::tests::a_capacity_that_wraps_around_is_refused io::tests::a_size_that_wraps_around_is_refused io::tests::it_grows_and_keeps_what_it_has io::tests::an_empty_buffer_has_a_page io::tests::zeroes_make_it_grow io::tests::what_it_shows_was_written io::tests::what_it_shows_can_be_changed io::tests::it_goes_to_another_thread_and_is_read_by_two shared::tests::random_never_repeats shared::tests::a_checksum_uses_the_instruction_only_where_the_processor_has_it shared::tests::a_page_sum_uses_the_instruction_only_where_the_processor_has_it util::tests::crc_vectors_and_agreement wal::tests::codec wal::tests::a_number_is_right_or_refused wal::tests::a_number_spelled_otherwise_is_refused"
    # The engine without a confined process: the CPUs of a machine while one of them is handed out, guest memory as the kernel
    # (crystal) reads and writes it, address spaces and their copies, what follows a page, the random numbers.
    "flurry|--lib|slots_native::tests::the_current_cpu_stays_valid_while_the_others_are_reached slots_native::tests::nobody_gets_the_processes_of_another_machine slots_native::tests::a_machine_keeps_its_process_after_a_copy_and_the_copy_does_not_get_it guest::tests::a_write_after_a_read_leaves_the_copy_alone guest::tests::what_is_given_for_reading_is_a_copys_too mm::tests::a_mapping_that_can_not_be_is_refused mm::tests::a_page_put_over_another_is_counted_once mm::tests::a_table_is_copied_at_rest_and_divided_in_a_turn mm::tests::going_ahead_at_the_first_page mm::tests::moving_reads_no_cold_page mm::tests::no_copy_is_made_in_the_middle_of_a_turn mm::tests::restored_spaces_get_their_own_ids mm::tests::what_a_copy_has_too_can_be_taken_out_in_a_turn mm::tests::who_says_nothing_gets_no_copy mm::tests::who_shows_a_page_tells_that mm::tests::writing_ahead_copies_no_shared_page follow::tests::a_change_of_one_page_shares_no_other follow::tests::a_frame_that_is_somebody_elses_now_is_unmapped follow::tests::a_renewed_page_holds_all_of_the_old_one follow::tests::a_right_goes_that_the_mapping_does_not_give follow::tests::a_right_that_is_gone_stays_gone_when_another_page_changes follow::tests::a_right_to_write_goes_when_the_page_is_in_a_template follow::tests::a_right_to_write_goes_when_the_page_is_shared follow::tests::a_right_to_write_to_a_file_goes_when_the_file_is_copied follow::tests::an_old_place_is_forgotten_although_nobody_says_a_word util::tests::chacha_vector util::tests::table_clones_diverge"
)
# The controls: FLAGS FOR RUSTC|A SWITCH FOR MIRI'S ENVIRONMENT|A LINE AS IN THE SET, ONE TEST|THE FILE WHERE MIRI MUST FIND UNDEFINED BEHAVIOUR.
CONTROLS=(
    "--cfg snowglob_miri_control||flurry|--lib|slots_native::tests::the_current_cpu_stays_valid_while_the_others_are_reached|slots_native.rs"
    "--cfg snowglob_miri_control||flake|--lib|map::tests::the_last_of_two_threads_writes_after_the_other_has_read|map.rs"
    "|PK_BUFEMPTY|storage|--lib --features hostile|io::tests::an_empty_buffer_has_a_page|io.rs"
    "|PK_BUFSHORT|storage|--lib --features hostile|io::tests::it_grows_and_keeps_what_it_has|io.rs"
    "|PK_BUFSHORT|storage|--lib --features hostile|io::tests::zeroes_make_it_grow|io.rs"
    "|PK_BUFUNWRITTEN|storage|--lib --features hostile|io::tests::what_it_shows_was_written|io.rs"
    "|PK_BUFUNWRITTEN|storage|--lib --features hostile|io::tests::what_it_shows_can_be_changed|io.rs"
    "|PK_BUFHALF|storage|--lib --features hostile|io::tests::it_grows_and_keeps_what_it_has|io.rs"
    "|PK_BUFTWICE|storage|--lib --features hostile|io::tests::it_goes_to_another_thread_and_is_read_by_two|io.rs"
    "|PK_BUFRACY|storage|--lib --features hostile|io::tests::it_goes_to_another_thread_and_is_read_by_two|io.rs"
    "|PK_RANDLONG|storage|--lib --features hostile|shared::tests::random_never_repeats|shared.rs"
    "|PK_CRCBLIND|storage|--lib --features hostile|shared::tests::a_checksum_uses_the_instruction_only_where_the_processor_has_it|shared.rs"
    "|PK_CRCBLIND|storage|--lib --features hostile|shared::tests::a_page_sum_uses_the_instruction_only_where_the_processor_has_it|shared.rs"
    "|PK_CRCBLIND|storage|--lib --features hostile|util::tests::crc_vectors_and_agreement|util.rs"
)
# What is left out, and why: printed by --list and at the end of each run.
LEFT=(
    "dome: every unsafe in it is a system call or a call of the C library (filters, Landlock, the zygote, the broker, the helper)"
    "flake slab::bits, the rest of its tests: trim and excess give memory back with madvise(MADV_REMOVE) on a memfd, which Miri doesn't have, and others need more than the 2048 cells of Miri's heap backing"
    "flake arena::cold: pages loaded on other threads, with waits; each test takes more than 5 minutes under Miri"
    "flake map::tests::matches_model, unmapped_places_leave_no_nodes, map::waits::a_change_leaves_whose_the_other_pages_are: more than 5 minutes each under Miri"
    "flurry native (confined processes, the zygote, the watchdog), place, enter, weigh, smp: processes, mmap, signals and the host's memory; their few tests of pure logic are left out too: with them in the set, the parent of the confined processes was started on a thread, and it maps shared memory (MAP_SHARED), which Miri doesn't have"
    "flurry away: writes pages to a file and reads them back"
    "flurry follow::tests::a_hole_takes_its_pages_and_leaves_the_others, a_list_that_is_full_means_all_pages, mm::tests::a_page_that_cannot_be_read_is_not_shown, writing_in_order_copies_shared_pages_ahead: more than 2 minutes each under Miri"
    "fs: the other tests of its library, over 5 minutes each under Miri; host.rs compares with the host's tmpfs"
    "storage image, wal (but for its codec and numbers), tree, staged, valid: they write and read files, which Miri refuses, or take too long"
    "storage shared, but for its checksums and random numbers (Miri has getrandom): pthread_atfork and fork"
    "crystal: forbids unsafe; its copies of guest memory go through flurry's guest.rs, which is in the set"
    "base-server, base-edge, net, mold, seal, glint, base-sched: sockets, processes and files; mold, seal, glint and base-sched have no unsafe"
)
[ "${1:-}" = --toolchain ] && { echo $TOOLCHAIN; exit 0; }
if [ "${1:-}" = --list ]; then
    printf 'in the set: %s\n' "${SET[@]}"
    printf 'left out: %s\n' "${LEFT[@]}"
    exit 0
fi
[ $# = 0 ] || { sed -n '2,20p' "$0" | cut -c3-; exit 2; }
if ! cargo "+$TOOLCHAIN" miri --version > /dev/null 2>&1; then
    echo "Miri for $TOOLCHAIN is not installed: rustup toolchain install $TOOLCHAIN --profile minimal --component miri,rust-src"
    exit 77
fi
export MIRI_NO_STD_WARNING=1

run() { # MODEL_FLAGS TARGET_DIR LINE: one line of the set under Miri; MIRIFLAGS_MORE, if set, is added to Miri's flags
    local how=$1 dir=$2 crate flags tests
    IFS='|' read -r crate flags tests <<< "$3"
    # shellcheck disable=SC2086
    # Memory that a test leaves behind on purpose (a slab leaked to live as long as the program) is no undefined behaviour.
    MIRIFLAGS="-Zmiri-isolation-error=warn-nobacktrace -Zmiri-ignore-leaks $how ${MIRIFLAGS_MORE:-}" \
        cargo "+$TOOLCHAIN" miri test --locked -q --target-dir "$dir" -p "snowglob-$crate" $flags -- --exact --test-threads=1 $tests
}

rc=0
mkdir -p "$TARGET"
: > "$TARGET/all.log"
for model in "Stacked Borrows|" "Tree Borrows|-Zmiri-tree-borrows"; do
    IFS='|' read -r name how <<< "$model"
    for line in "${SET[@]}"; do
        echo "== $name: ${line%%|*} ${line#*|}" | tee -a "$TARGET/all.log"
        s=$SECONDS
        run "$how" "$TARGET" "$line" > "$TARGET/one.log" 2>&1
        r=$?
        cat "$TARGET/one.log" >> "$TARGET/all.log"
        # What Miri said, with the place of undefined behaviour; the whole output is in $TARGET/all.log.
        grep -aE '^(running |test result|error|thread .* panicked)' -A4 "$TARGET/one.log" | grep -avE '^(warning|note:|--$)'
        echo "($((SECONDS - s)) s)"
        # And the counts: a line whose tests did not all run and pass fails, whatever the exit status.
        n=$(wc -w <<< "${line##*|}")
        if [ $r != 0 ] || ! grep -aq "^test result: ok. $n passed; 0 failed; 0 ignored;" "$TARGET/one.log"; then
            echo "FAILED under $name: ${line%%|*} ${line#*|} (exit $r; not all $n passed, or Miri stopped)"
            rc=1
        fi
    done
done

# The controls. Those with a cfg in a directory of their own, as the cfg builds everything anew; the switches beside the set.
for model in "Stacked Borrows|" "Tree Borrows|-Zmiri-tree-borrows"; do
    IFS='|' read -r name how <<< "$model"
    for c in "${CONTROLS[@]}"; do
        IFS='|' read -r cfg switch crate flags test file <<< "$c"
        echo "== a control, under $name: ${cfg:-$switch}, $crate $test"
        RUSTFLAGS="$cfg" MIRIFLAGS_MORE="${switch:+-Zmiri-env-set=$switch=1}" run "$how" "$TARGET${cfg:+/control}" "$crate|$flags|$test" \
            > "$TARGET/control.log" 2>&1
        cat "$TARGET/control.log" >> "$TARGET/all.log"
        # Undefined behaviour, and at the planted fault: a control that fails for another reason is no control.
        if grep -aq '^error: Undefined Behavior' "$TARGET/control.log" && grep -aA3 '^error: Undefined Behavior' "$TARGET/control.log" | grep -q "$file"; then
            grep -a -m1 '^error: Undefined Behavior' "$TARGET/control.log"
        else
            echo "FAILED: the control ${cfg:-$switch}: Miri did not find the planted fault in $file under $name"
            tail -n 20 "$TARGET/control.log"
            rc=1
        fi
    done
done

printf 'left out: %s\n' "${LEFT[@]}"
[ $rc = 0 ] && echo "miri: ALL PASSED, and every control was found" || echo "miri: FAILED"
exit $rc
