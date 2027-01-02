# shellcheck shell=sh
# What run-decoders.sh, run-night.sh and planted.sh share. Sourced from fuzz/, with `set -e`.

host=x86_64-unknown-linux-gnu
# Every file in fuzz_targets/ is a target.
targets=$(cd targets/fuzz_targets && for f in *.rs; do echo "${f%.rs}"; done)

# The flags that cargo-fuzz builds with, without its sanitizers, which need a nightly compiler. Without them libFuzzer sees nothing of
# the code and only changes bytes at random. They go to what runs, not to build scripts: cargo keeps the two apart when --target is given.
cover="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
-Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
-Cllvm-args=-sanitizer-coverage-trace-compares"

# build SOURCE OUT [TARGET...]: the targets of the workspace in SOURCE, all of them if none is named, into OUT/$host/release.
build() {
    _src=$1 _out=$2
    shift 2
    _bins=$(for t in "$@"; do echo "--bin $t"; done)
    # shellcheck disable=SC2086
    (cd "$_src" && RUSTFLAGS="$cover" cargo build --locked --release --target "$host" --target-dir "$_out" -p fuzz-targets ${_bins:---bins})
}

# fuzz BINARY TARGET SECONDS MAX_LEN CORPUS LOG: run from the seeds and what CORPUS holds. Returns libFuzzer's own exit code. What ends a
# run is kept beside LOG, not in CORPUS. -timeout: for one input, far above what any takes on a loaded machine.
fuzz() {
    mkdir -p "$5/$2"
    _dict=
    [ ! -f "dict/$2.dict" ] || _dict="-dict=dict/$2.dict"
    # shellcheck disable=SC2086
    timeout -k 20 $(($3 + 120)) "$1" -max_total_time="$3" -timeout=25 -rss_limit_mb=4096 -max_len="$4" $_dict \
        -artifact_prefix="${6%.log}-" "$5/$2" "seeds/$2" > "$6" 2>&1
}

# ran TARGET LOG: whether the log shows a run that was led by coverage and tried more than the seeds, and a line about it.
ran() {
    _done=$(grep '^#[0-9]*[[:space:]]*DONE ' "$2" | tail -1)
    _cov=$(echo "$_done" | sed -n 's/.* cov: \([0-9]*\) .*/\1/p')
    _n=$(echo "$_done" | sed -n 's/^#\([0-9]*\).*/\1/p')
    [ -n "$_done" ] || { echo "$1: NOT RUN: no DONE in its log"; return 1; }
    [ "${_cov:-0}" -gt 0 ] || { echo "$1: NOT RUN: no coverage (cov:) in its log, so it was built without the flags of lib.sh"; return 1; }
    [ "$_n" -ge 1000 ] || { echo "$1: NOT RUN: only $_n rounds"; return 1; }
    echo "$1: ok ($_n rounds, cov: $_cov)"
}
