#!/usr/bin/env bash
# Checks the Cortex musl engine of this tree as it is, without building anything: the hook and the
# exec runner are committed, are AArch64, the hook needs Alpine's C library alone and no glibc
# symbol versions, every LOAD segment of both is on 16 KB pages, and both were built from the
# engine's sources as they are in the tree (the stamp tools/build-cortex-musl.sh writes after a
# build). The workflows run this in place of a build: the engine is built on an aarch64 Alpine host
# with gcc and committed with its sources.
#
#   tools/check-cortex-musl.sh [--write-stamp]
#
# --write-stamp is for tools/build-cortex-musl.sh, right after it built the engine: the stamp of
# the sources is written, then the same checks run. CORTEX_ENGINE_BUILT_WITH names the compiler
# for the stamp's second line.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
hook=$root/app/src/main/assets/cortex/libcortex-hook-musl-arm64.so
runner=$root/app/src/main/jniLibs/arm64-v8a/libcortex-exec.so
stamp=$root/app/src/main/assets/cortex/engine.stamp
write_stamp=0
[ "${1:-}" = --write-stamp ] && write_stamp=1

fail() { echo "check-cortex-musl: $*" >&2; exit 1; }
command -v readelf >/dev/null 2>&1 || fail "readelf is needed (on Alpine: apk add binutils)"
command -v sha256sum >/dev/null 2>&1 || fail "sha256sum is needed"

# The engine's sources by content, in a fixed order: the C code of app/src/main/cpp/cortex (the
# generated gosys_blob.h left out) and the script that builds the gosys blob from it
sources_sha256() {
    {
        find "$root/app/src/main/cpp/cortex" -type f \( -name '*.c' -o -name '*.h' -o -name '*.ld' \) ! -name gosys_blob.h -print0 |
            sort -z | xargs -0 -r cat
        cat "$root/tools/build-gosys-musl.sh"
    } | sha256sum | cut -d' ' -f1
}

sources=$(sources_sha256)
if [ "$write_stamp" = 1 ]; then
    {
        echo "# tools/check-cortex-musl.sh: the two binaries beside this file were built from engine"
        echo "# sources whose sha256 is the value below. Build and commit them together with a change"
        echo "# of the sources: CORTEX_CC=gcc tools/build-cortex-musl.sh"
        echo "sha256 $sources"
        echo "built-with ${CORTEX_ENGINE_BUILT_WITH:-a compiler that was not named}"
    } > "$stamp"
fi

[ -f "$hook" ] && [ -f "$runner" ] ||
    fail "the engine is not committed: $hook and $runner are built by CORTEX_CC=gcc tools/build-cortex-musl.sh"
[ -x "$runner" ] || fail "$runner is not executable (chmod 755)"
readelf -h "$hook" | grep 'AArch64' >/dev/null || fail "$hook is not an AArch64 ELF file"
readelf -h "$runner" | grep 'AArch64' >/dev/null || fail "$runner is not an AArch64 ELF file"
if readelf -d "$runner" | grep '(NEEDED)' >/dev/null; then
    fail "$runner has a DT_NEEDED entry"
fi
readelf -d "$hook" | grep 'libc.musl-aarch64.so.1' >/dev/null || fail "$hook does not need libc.musl-aarch64.so.1"
if readelf -d "$hook" | grep '(NEEDED)' | grep -v 'libc.musl-aarch64.so.1' >/dev/null; then
    readelf -d "$hook" | grep '(NEEDED)' >&2
    fail "$hook has a DT_NEEDED entry other than libc.musl-aarch64.so.1"
fi
if readelf -V "$hook" 2>/dev/null | grep 'GLIBC_' >/dev/null; then
    fail "$hook requires glibc symbol versions"
fi

# grep without -q in these pipes: with "set -o pipefail", a grep -q that has its answer closes the
# pipe while readelf still writes, readelf ends with SIGPIPE, and the check fails by chance.
# Every LOAD segment is aligned to 16 KB: the Align column (the last of a LOAD line of readelf -lW)
# is 0x4000.
for object in "$hook" "$runner"; do
    if [ "$(readelf -lW "$object" | grep -E '^  LOAD ' | grep -c -v -E ' 0x4000$')" != 0 ] ||
       [ "$(readelf -lW "$object" | grep -c -E '^  LOAD ')" = 0 ]; then
        readelf -lW "$object" | grep -E '^  LOAD ' >&2
        fail "$object: not every LOAD segment is 16 KB aligned"
    fi
done

# The kernel starts the runner without a dynamic linker: a relocation in it would stay as it was
# linked (a pointer into nowhere), so there must be none
if readelf -r "$runner" | grep 'R_AARCH64_' >/dev/null; then
    readelf -r "$runner" >&2
    fail "$runner has relocations: nothing applies them where it starts"
fi

# The binaries belong to the sources of this tree
if [ "$write_stamp" = 1 ]; then
    echo "Cortex musl engine: OK, stamp of the sources written ($sources)"
else
    [ -f "$stamp" ] || fail "$stamp is not committed: tools/build-cortex-musl.sh writes it"
    recorded=$(awk '$1 == "sha256" { print $2 }' "$stamp")
    [ -n "$recorded" ] || fail "$stamp has no sha256 line"
    if [ "$recorded" != "$sources" ]; then
        fail "the committed engine was not built from the engine sources of this tree (stamp $recorded, sources $sources): on an aarch64 Alpine host run CORTEX_CC=gcc tools/build-cortex-musl.sh, and commit both binaries and the stamp"
    fi
    built_with=$(awk '$1 == "built-with" { $1 = ""; sub(/^ /, ""); print }' "$stamp")
    echo "Cortex musl engine: OK, built from the engine sources of this tree with: $built_with"
fi
