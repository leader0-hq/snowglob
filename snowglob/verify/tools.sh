#!/usr/bin/env bash
# The provers, each at one version and checked by its hash, for this folder and nothing else.
#
#   verify/tools.sh [tlc] [verus] [kani]     all three without arguments
#
# They go to $SNOWGLOB_VERIFY_TOOLS, by default ~/.cache/snowglob-verify (3 GB with Kani and its Rust). Verus and TLC are built from source:
# Verus takes 10 to 20 minutes. Needs git, curl, rustup, python3, and Java 11 or newer for TLC. A clone that is there already can be named
# with VERUS_SRC and TLA_SRC; it must be at the commit below.
set -euo pipefail
to=${SNOWGLOB_VERIFY_TOOLS:-$HOME/.cache/snowglob-verify}
TLA=cc8aa015febd8504d74f19b475da489848af9de9
VERUS=ee52eaca819fcd2198b85fc5a058343fb9dff561 # release/rolling/0.2026.12.23.ee52eac
VERUS_RUST=1.100.1
Z3=4.16.0
Z3_WHEEL=afae2551f795670f0522cfce82132d129c408a2694adff71eb01ba0f2ece44f9
KANI=0.69.0
KANI_CRATE=29fd63cf2359e36fcc7ec9fa0c9ff882feb07b8e2b51464df678ff4533fcef1c
KANI_BUNDLE=1e1085ea784c153027bc0160b37fc530efbebad31751158f2a8063684de23e35
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$to"

is() { echo "$2  $1" | sha256sum -c --quiet; }
source_of() { # URL COMMIT [CLONE]: a copy without history, whose files are those of the commit
    if [ -n "${3:-}" ]; then
        git clone -q --no-checkout "$3" "$work/src"
    else
        git init -q "$work/src" && git -C "$work/src" fetch -q --depth 1 "$1" "$2"
    fi
    git -C "$work/src" checkout -q "$2"
    [ "$(git -C "$work/src" rev-parse HEAD)" = "$2" ]
}
tlc() {
    source_of https://github.com/tlaplus/tlaplus "$TLA" "${TLA_SRC:-}"
    local s=$work/src/tlatools/org.lamport.tlatools
    rm -rf "$to/tlc" && mkdir -p "$to/tlc/classes" "$to/tlc/lib"
    find "$s/lib" -name '*.jar' -exec cp {} "$to/tlc/lib/" \;
    find "$s/src" -name '*.java' > "$work/files"
    javac -nowarn -proc:none -encoding UTF-8 -cp "$to/tlc/lib/*" -d "$to/tlc/classes" "@$work/files" 2> "$work/log" || { tail -20 "$work/log"; return 1; }
    (cd "$s/src" && find . -type f ! -name '*.java' -print0 | tar --null -cf - -T -) | tar -C "$to/tlc/classes" -xf -
    rm -rf "$work/src"
}
verus() {
    source_of https://github.com/verus-lang/verus "$VERUS" "${VERUS_SRC:-}"
    python3 -m pip download -q --no-deps --only-binary :all: --python-version 3.11 --platform manylinux_2_27_x86_64 -d "$work/z3" "z3-solver==$Z3.0"
    is "$work"/z3/*.whl $Z3_WHEEL
    rustup toolchain install $VERUS_RUST --profile minimal -c rustc,rust-std,cargo,rustfmt,rustc-dev,llvm-tools
    rm -rf "$to/verus" && mkdir -p "$to/verus" && mv "$work/src" "$to/verus/src"
    local s=$to/verus/src/source
    python3 -I - "$work"/z3/*.whl "$s/z3" << 'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
open(sys.argv[2], "wb").write(z.read(next(n for n in z.namelist() if n.endswith("/bin/z3"))))
PY
    chmod +x "$s/z3"
    (cd "$s" && cargo +$VERUS_RUST build --release --locked)
    (cd "$s" && RUSTUP_TOOLCHAIN=$VERUS_RUST RUSTC_BOOTSTRAP=1 RUST_MIN_STACK=20971520 VERUS_IN_VARGO=1 VERUS_Z3_PATH=$s/z3 \
        LD_LIBRARY_PATH=$(rustc +$VERUS_RUST --print sysroot)/lib target-verus/release/vstd_build target-verus/release --release)
    # The libc of the product (Cargo.lock).
    curl -sSfL -o "$work/libc" https://static.crates.io/crates/libc/libc-0.2.192.crate
    is "$work/libc" 8cccbe505377e09edd634cc071be482879f2a2c6e8503a71693da34dba924308
    mkdir "$work/libc.d" && tar -C "$work/libc.d" --strip-components 1 -xzf "$work/libc"
    rustc +$VERUS_RUST --edition 2021 --crate-type rlib --crate-name libc --cap-lints allow --cfg 'feature="std"' "$work/libc.d/src/lib.rs" --out-dir "$to/verus"
}
kani() {
    curl -sSfL -o "$work/crate" "https://static.crates.io/crates/kani-verifier/kani-verifier-$KANI.crate"
    is "$work/crate" $KANI_CRATE
    env -u RUSTUP_TOOLCHAIN cargo install -q --locked --root "$to/kani" kani-verifier@$KANI
    python3 -m pip download -q --no-deps --only-binary :all: --python-version 3.11 --platform manylinux_2_27_x86_64 -d "$work/kani-z3" "z3-solver==$Z3.0"
    is "$work"/kani-z3/*.whl $Z3_WHEEL
    python3 -I - "$work"/kani-z3/*.whl "$to/kani/bin/z3" <<'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
open(sys.argv[2], "wb").write(z.read(next(n for n in z.namelist() if n.endswith("/bin/z3"))))
PY
    chmod +x "$to/kani/bin/z3"
    curl -sSfL -o "$work/kani.tar.gz" "https://github.com/model-checking/kani/releases/download/kani-$KANI/kani-$KANI-x86_64-unknown-linux-gnu.tar.gz"
    is "$work/kani.tar.gz" $KANI_BUNDLE
    env -u RUSTUP_TOOLCHAIN KANI_HOME=$to/kani/home "$to/kani/bin/cargo-kani" setup --use-local-bundle "$work/kani.tar.gz"
}
[ $# -gt 0 ] || set -- tlc verus kani
for t; do
    # Not `"$t" && echo`: there bash would go on after a step that failed.
    case $t in tlc | verus | kani) "$t"; echo "$t: in $to" ;; *) sed -n '2,9p' "$0" | cut -c3-; exit 2 ;; esac
done
