#!/bin/sh
# Usage: ./run-decoders.sh [seconds]
# Runs every decoder fuzz target for the given time each (default 10), as a smoke test, and large good inputs, which no target may
# complain about. `scripts/check.sh full` runs it in its `fuzz` step; the night workflow runs the targets longer.
set -e
cd "$(dirname "$0")"
. ./lib.sh
ulimit -c 0
secs="${1:-10}"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fuzz.XXXXXX")
build . "$PWD/target"
rc=0
for t in $targets; do
    e=0
    fuzz "target/$host/release/$t" "$t" "$secs" 65536 corpus "$tmp/$t.log" || e=$?
    if [ $e != 0 ]; then
        echo "$t: FAILED, exit $e (see $tmp/$t.log)"
        tail -20 "$tmp/$t.log"
        rc=1
    else
        ran "$t" "$tmp/$t.log" || rc=1
    fi
done
python3 -I large.py "$tmp/large"
for f in "$tmp"/large/*; do
    t=$(basename "$f")
    t=${t%%.*}
    e=0
    "target/$host/release/$t" "$f" > "$tmp/large.log" 2>&1 || e=$?
    if [ $e != 0 ]; then
        echo "$t: FAILED on a good input, exit $e: $f"
        tail -20 "$tmp/large.log"
        rc=1
    fi
done
[ $rc != 0 ] || rm -rf "$tmp"
exit $rc
