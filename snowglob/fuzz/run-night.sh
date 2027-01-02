#!/bin/sh
# The night's fuzzing run: every target for a fixed time, the corpus kept in the directory given as $1 (the Actions cache, not the
# repository). Fails on any crash and on a target that did not run. What ended a target is kept beside the logs, in a directory of its
# own; on GitHub, whose logs everybody can read, only the target's name is shown: run the same here to get the input.
# Usage: ./run-night.sh CORPUS_DIR [seconds-per-target]
set -e
corpus=$(mkdir -p "${1:?usage: run-night.sh CORPUS_DIR [seconds]}" && cd "$1" && pwd)
secs="${2:-240}"
cd "$(dirname "$0")"
. ./lib.sh
ulimit -c 0
logs=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fuzz-night.XXXXXX")
echo "the logs are in $logs"
build . "$PWD/target"
rc=0
for t in $targets; do
    e=0
    fuzz "target/$host/release/$t" "$t" "$secs" 1048576 "$corpus" "$logs/$t.log" || e=$?
    if [ $e != 0 ]; then
        echo "$t: FAILED, exit $e"
        [ -n "${GITHUB_ACTIONS:-}" ] || tail -20 "$logs/$t.log"
        rc=1
    else
        ran "$t" "$logs/$t.log" || rc=1
    fi
done
exit $rc
