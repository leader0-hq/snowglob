#!/bin/sh
# The control of the fuzz targets. Each patch in planted/ takes one check out of a decoder, in a copy of the sources. The target that its
# first line names must find it from the seeds alone within the time limit, and the input it found must be harmless to the code as it is.
# Usage: ./planted.sh [seconds-per-fault]
set -e
cd "$(dirname "$0")"
. ./lib.sh
ulimit -c 0
secs="${1:-60}"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fuzz-planted.XXXXXX")
build . "$PWD/target"
src="$tmp/snowglob"
mkdir -p "$src/fuzz"
cp -R ../Cargo.toml ../Cargo.lock ../crates "$src"
cp -R Cargo.toml Cargo.lock targets memmodel "$src/fuzz"
rc=0
for p in planted/*.patch; do
    name=$(basename "$p" .patch)
    t=$(sed -n '1s/^target: //p' "$p")
    file=$(sed -n 's,^+++ b/,,p' "$p")
    # `touch`: cargo goes by the time of a file.
    patch -s -p1 -F0 -d "$src" < "$p" && touch "$src/$file"
    build "$src/fuzz" "$tmp/target" "$t"
    e=0
    fuzz "$tmp/target/$host/release/$t" "$t" "$secs" 65536 "$tmp/corpus-$name" "$tmp/$name.log" || e=$?
    cp "../$file" "$src/$file" && touch "$src/$file"
    # 77: a panic or an assertion, as libFuzzer reports it. 0: nothing found in time; anything else is another trouble.
    if [ $e != 77 ]; then
        echo "$name: FAILED: $t did not find the planted fault in $secs s (exit $e, see $tmp/$name.log)"
        rc=1
        continue
    fi
    n=$(sed -n 's/^#\([0-9]*\).*/\1/p' "$tmp/$name.log" | tail -1)
    e=0
    "target/$host/release/$t" "$tmp/$name-crash-"* > "$tmp/$name-again.log" 2>&1 || e=$?
    if [ $e != 0 ]; then
        echo "$name: FAILED: the input also ends $t without the fault (exit $e, see $tmp/$name-again.log)"
        rc=1
        continue
    fi
    echo "$name: ok, $t found it (after round ${n:-0})"
done
[ $rc != 0 ] || rm -rf "$tmp"
exit $rc
