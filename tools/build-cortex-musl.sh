#!/usr/bin/env bash
# Builds the musl/Alpine parts of the Cortex engine, to be committed with its sources:
#
#   app/src/main/assets/cortex/libcortex-hook-musl-arm64.so   (guest LD_PRELOAD hook)
#   app/src/main/jniLibs/arm64-v8a/libcortex-exec.so          (Android W^X runner)
#   app/src/main/assets/cortex/engine.stamp                   (the sources they were built from)
#
# On an aarch64 Alpine host (apk add build-base binutils):
#
#   CORTEX_CC=gcc tools/build-cortex-musl.sh
#
# Without CORTEX_CC, the pinned Bootlin aarch64 musl cross toolchain is downloaded instead (for
# another machine): the hook then needs libc.so, which patchelf renames to Alpine's
# libc.musl-aarch64.so.1. The workflows do not build the engine: tools/check-cortex-musl.sh checks
# the committed binaries.
#
# Before anything is built, check_in_sync() below compares the names that are
# spelled in more than one place of the app.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

# Names that are spelled in more than one place of the app have to agree, and nothing ties them
# together at compile time. Checked here, where every build starts (the three workflows and a
# local one), in bash alone, so that a local host needs nothing extra.
check_in_sync() {
    local app=$root/app/src/main
    local kotlin hook gosys hook_libs launch_libs hook_name other f
    # Android's own top-level names, which are never mapped into the rootfs
    kotlin=$(sed -n '/HOST_DIRS = setOf(/,/)/p' "$app/java/com/alpine/linux/cortex/CortexInstaller.kt" | grep -oE '"[^"]+"' | tr -d '"' | sort || true)
    hook=$(sed -n '/^static int is_android_host_path/,/^}/p' "$app/cpp/cortex/hook/paths.c" | grep -oE 'is_path_prefix\(path, "/[^"]+"' | sed -E 's/.*"\/([^"]+)"/\1/' | sort || true)
    gosys=$(sed -n '/^static int is_host_path/,/^}/p' "$app/cpp/cortex/gosys/gosys.c" | grep -oE 'pre\(path, "/[^"]+", [0-9]+\)' | sed -E 's/.*"\/([^"]+)".*/\1/' | sort || true)
    if [ -z "$kotlin" ] || [ "$kotlin" != "$hook" ] || [ "$kotlin" != "$gosys" ]; then
        echo "build-cortex-musl: Android's top-level names differ, or one of the lists was not found, in:" >&2
        echo "  CortexInstaller.kt (HOST_DIRS), hook/paths.c (is_android_host_path), gosys/gosys.c (is_host_path)" >&2
        for other in "hook/paths.c:$hook" "gosys/gosys.c:$gosys"; do
            # -u, so that the lines look the same with GNU diff and with BusyBox's
            diff -u <(echo "$kotlin") <(echo "${other#*:}") | grep -E '^[+-][^+-]' |
                sed -e "s|^-|  in Kotlin only, not in ${other%%:*}: |" -e "s|^+|  in ${other%%:*} only: |" >&2 || true
        done
        exit 1
    fi

    # The rootfs' library directories: the hook's list, and the LD_LIBRARY_PATH the launch script exports
    hook_libs=$(sed -n '/k_rootfs_lib_dirs\[\] = {/,/};/p' "$app/cpp/cortex/hook/paths.c" | grep -oE '"[^"]+"' | tr -d '"' | tr '\n' ':' | sed 's/:$//' || true)
    launch_libs=$(grep -oE 'val libPath = "[^"]*"' "$app/java/com/alpine/linux/service/SessionLauncher.kt" | sed -E 's/.*= "//; s/"$//; s/\$rootfs//g; s/^://' || true)
    if [ -z "$hook_libs" ] || [ "$hook_libs" != "$launch_libs" ]; then
        echo "build-cortex-musl: the rootfs' library directories differ, or one of the lists was not found:" >&2
        echo "  hook/paths.c k_rootfs_lib_dirs: $hook_libs" >&2
        echo "  SessionLauncher.kt libPath:     $launch_libs" >&2
        exit 1
    fi

    # Where the hook is installed in the rootfs: CortexInstaller.kt puts it there, four files of the hook name it
    hook_name=$(grep -oE 'HOOK_NAME = "[^"]+"' "$app/java/com/alpine/linux/cortex/CortexInstaller.kt" | sed -E 's/.*"(.*)"/\1/' || true)
    if [ -z "$hook_name" ] || ! grep -qF 'File(rootfs, "usr/lib/$HOOK_NAME")' "$app/java/com/alpine/linux/cortex/CortexInstaller.kt"; then
        echo "build-cortex-musl: where CortexInstaller.kt installs the hook was not found (HOOK_NAME)" >&2
        exit 1
    fi
    for f in env.c exec.c go_programs.c; do
        if ! grep -qF "/usr/lib/$hook_name" "$app/cpp/cortex/hook/$f"; then
            echo "build-cortex-musl: hook/$f does not name the hook as /usr/lib/$hook_name, where CortexInstaller.kt installs it" >&2
            exit 1
        fi
    done
    # setup.c derives the rootfs path from the name the library was loaded from
    if ! grep -qF "/usr/lib/${hook_name%.so}" "$app/cpp/cortex/hook/setup.c"; then
        echo "build-cortex-musl: hook/setup.c does not look for the hook below /usr/lib/${hook_name%.so}, where CortexInstaller.kt installs it" >&2
        exit 1
    fi
    echo "build-cortex-musl: the names spelled in more than one place agree"
}

check_in_sync

TOOLCHAIN_NAME="aarch64--musl--stable-2026.08-1"
TOOLCHAIN_URL="https://toolchains.bootlin.com/downloads/releases/toolchains/aarch64/tarballs/${TOOLCHAIN_NAME}.tar.xz"
TOOLCHAIN_SHA256="b388c480a48e8e9f9b99e3d14e69219c4d61e5a2424a82faecb88a015b781a60"
CACHE_DIR="${CORTEX_TOOLCHAIN_CACHE:-$root/.cache/cortex-toolchain}"

find_toolchain_gcc() {
    local dir=$1 c
    # Bootlin's compiler entries are symlinks to toolchain-wrapper; -type f
    # would skip them. Test the target with -x instead.
    for c in "$dir"/bin/*-gcc; do
        if [[ -x "$c" ]]; then
            printf '%s\n' "$c"
            return 0
        fi
    done
    return 1
}

if [[ -n "${CORTEX_CC:-}" ]]; then
    CC=$CORTEX_CC
elif [[ -n "${CORTEX_TOOLCHAIN_DIR:-}" ]]; then
    CC=$(find_toolchain_gcc "$CORTEX_TOOLCHAIN_DIR") || {
        echo "build-cortex-musl: no *-gcc in $CORTEX_TOOLCHAIN_DIR/bin" >&2
        exit 1
    }
else
    toolchain_dir="$CACHE_DIR/$TOOLCHAIN_NAME"
    if [[ -z "$(find_toolchain_gcc "$toolchain_dir" 2>/dev/null || true)" ]]; then
        mkdir -p "$CACHE_DIR"
        archive="$CACHE_DIR/$TOOLCHAIN_NAME.tar.xz"
        if [[ ! -f "$archive" ]]; then
            echo "Downloading $TOOLCHAIN_NAME..."
            curl -fL --retry 3 --connect-timeout 30 -o "$archive" "$TOOLCHAIN_URL"
        fi
        echo "$TOOLCHAIN_SHA256  $archive" | sha256sum -c -
        tar -xJf "$archive" -C "$CACHE_DIR"
    fi
    CC=$(find_toolchain_gcc "$toolchain_dir") || {
        echo "build-cortex-musl: no *-gcc in $toolchain_dir/bin" >&2
        exit 1
    }
fi

echo "Using compiler: $CC"
"$CC" --version | head -n 1

mkdir -p app/src/main/assets/cortex app/src/main/jniLibs/arm64-v8a

# The freestanding blob the hook appends to static Go programs. It is raw
# AArch64 code, so the same compiler toolchain builds it; the header is
# generated next to gosys.c and picked up by cortex-hook.c.
GO_CC="$CC" tools/build-gosys-musl.sh

hook=app/src/main/assets/cortex/libcortex-hook-musl-arm64.so
runner=app/src/main/jniLibs/arm64-v8a/libcortex-exec.so

# Guest hook: ordinary musl shared object, loaded by Alpine's ld-musl.
# -Wl,-Bsymbolic-functions (upstream since v1.29.4.1): the hook's calls to its
# own functions go straight there, not through the dynamic linker's table, on
# the hot path of every path call and of every program start.
"$CC" -std=gnu11 -shared -fPIC -O2 \
    -fno-delete-null-pointer-checks -static-libgcc \
    -Wl,-z,max-page-size=16384 -Wl,-Bsymbolic-functions \
    -o "$hook" \
    app/src/main/cpp/cortex/cortex-hook.c -ldl

# Runner: freestanding ET_DYN with _start and no interpreter, exactly like the
# upstream cortex-exec. The app executes it from nativeLibraryDir, which is
# allowed under Android 10+ W^X.
# -mgeneral-regs-only (upstream's CMakeLists.txt): the code a static program's
# execve calls are sent to (exec_sites.h) keeps only the general registers of
# the program, so cx_exec_handler must not use the vector ones.
"$CC" -std=gnu11 -shared -fPIC -O2 \
    -mgeneral-regs-only \
    -ffreestanding -fno-builtin -fno-stack-protector \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -fvisibility=hidden \
    -nostdlib -Wl,-e,_start -Wl,-Bsymbolic -Wl,--no-undefined \
    -Wl,-z,max-page-size=16384 \
    -o "$runner" \
    app/src/main/cpp/cortex/cortex-exec.c

# Bootlin's musl libc.so has no SONAME, so the linker records NEEDED=libc.so.
# Alpine's libc is the loader with SONAME libc.musl-aarch64.so.1; matching it
# avoids loading a second libc from /usr/lib/libc.so at runtime.
# --page-size 16384: the longer name does not fit where the old one was, and
# patchelf moves the end of the file to a LOAD segment of its own, aligned to
# the page size it assumes for the machine: 64 KB on aarch64 (4 KB before its
# 0.15), not the 16 KB the hook is linked for. So stated, every LOAD segment
# of the hook is on 16 KB pages, as a device with such a page size needs.
if command -v readelf >/dev/null 2>&1 && [ "$(readelf -d "$hook" | grep -c 'Shared library: \[libc\.so\]')" != 0 ]; then
    if ! command -v patchelf >/dev/null 2>&1; then
        echo "build-cortex-musl: patchelf is required to retarget libc.so" >&2
        exit 1
    fi
    if ! patchelf --help 2>&1 | grep -- '--page-size' >/dev/null; then
        echo "build-cortex-musl: patchelf has no --page-size: version 0.14 or newer is needed" >&2
        exit 1
    fi
    patchelf --page-size 16384 --replace-needed libc.so libc.musl-aarch64.so.1 "$hook"
fi

chmod 0644 "$hook"
chmod 0755 "$runner"

# The checks (AArch64, Alpine's C library alone, no glibc symbol versions, LOAD segments on 16 KB
# pages) are tools/check-cortex-musl.sh's, which the workflows run on the committed binaries; and
# the stamp that says these binaries were built from the engine's sources of this tree.
CORTEX_ENGINE_BUILT_WITH="$("$CC" --version | head -n 1)" "$root/tools/check-cortex-musl.sh" --write-stamp

ls -lh "$hook" "$runner"
echo "Cortex musl engine built."
