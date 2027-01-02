#!/bin/sh
# $1: output path (default stub.elf). $2: extra compiler flags, e.g. "-DSNOWGLOB_PROBE" for the test-only probe build.
# CC and CFLAGS of the environment are for programs that run on a system; this one has no C library, and the same bytes ship whatever
# they say. SNOWGLOB_STUB_CFLAGS, split as shell words, is set only by scripts/sanitizers.py.
cd "$(dirname "$0")" || exit 1
# shellcheck disable=SC2086
gcc -O2 -Wall -Wextra -ffreestanding -fno-stack-protector -fcf-protection=none -fno-asynchronous-unwind-tables -mgeneral-regs-only -mfsgsbase -fpie -nostdlib -static -Wl,-Ttext-segment=0x700000000000 -Wl,--build-id=none -Wl,-z,noexecstack ${SNOWGLOB_STUB_CFLAGS:-} $2 stub.c -o "${1:-stub.elf}"
