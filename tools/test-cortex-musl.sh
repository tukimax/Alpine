#!/usr/bin/env bash
# Builds the musl engine of this tree (tools/build-cortex-musl.sh, with gcc on an aarch64 Alpine
# host) and runs the checks of tools/tests inside two private copies of the rootfs: with the hook
# that is installed (the baseline) and with the hook of this tree. Prints which checks changed, and
# fails when a check that passed with the installed hook fails with this tree's.
#
#   tools/test-cortex-musl.sh [--no-build] [--runner] [--quick]
#
# Run it inside a session of the app (CORTEX_ROOT and CORTEX_EXEC_RUNNER in the environment). On
# Android the kernel starts only the installed runner, so both runs start their programs through
# it: the hook is the difference between them. --runner also checks the runner of this tree:
# started inside the installed one, it has to run a static program without room for the gosys code
# and route the program's own execve() calls (tools/tests/t_site.c, tools/tests/sitetest.sh). The
# checks named runner-* in the battery are that runner's work: both runs fail them until the
# runner of this tree is the installed one.
#
# --quick skips the Go part; --no-build tests the engine that is committed, as it is. The copies of
# the rootfs are made under tmp/cortex-selftest of the session's rootfs (the app's own storage:
# nothing outside it is written); that directory is removed at the start of the next run, and is
# about twice the size of the rootfs: rm -rf it when done.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
build=1 runner=0 quick=   # quick is set or empty: ${quick:+...} below depends on that
for a in "$@"; do
    case $a in
        --no-build) build=0 ;;
        --runner) runner=1 ;;
        --quick) quick=1 ;;
        *) echo "test-cortex-musl: unknown option $a" >&2; exit 2 ;;
    esac
done

[ "$(uname -m)" = aarch64 ] || { echo "test-cortex-musl: an aarch64 host is needed" >&2; exit 1; }
command -v gcc >/dev/null || { echo "test-cortex-musl: gcc is needed (apk add build-base)" >&2; exit 1; }
command -v python3 >/dev/null || { echo "test-cortex-musl: python3 is needed" >&2; exit 1; }
src=${CORTEX_ROOT:-}
installed_runner=${CORTEX_EXEC_RUNNER:-}
[ -n "$src" ] && [ -x "$src/bin/busybox" ] || { echo "test-cortex-musl: CORTEX_ROOT does not name the rootfs of this session" >&2; exit 1; }
[ -n "$installed_runner" ] && [ -x "$installed_runner" ] || { echo "test-cortex-musl: CORTEX_EXEC_RUNNER is not set: run this inside a session of the app" >&2; exit 1; }
installed_hook=$src/usr/lib/libcortex-hook.so
[ -f "$installed_hook" ] || { echo "test-cortex-musl: $installed_hook is not there" >&2; exit 1; }

if [ "$build" = 1 ]; then
    # the engine: the hook, the runner and the gosys code, with the gcc of this host
    buildlog=${CORTEX_ROOT}/tmp/cortex-selftest.build.log
    if ! CORTEX_CC="${CORTEX_CC:-gcc}" "$root/tools/build-cortex-musl.sh" > "$buildlog" 2>&1; then
        cat "$buildlog" >&2
        echo "test-cortex-musl: the build failed" >&2
        exit 1
    fi
    tail -n 3 "$buildlog"
fi
hook=$root/app/src/main/assets/cortex/libcortex-hook-musl-arm64.so
new_runner=$root/app/src/main/jniLibs/arm64-v8a/libcortex-exec.so
[ -f "$hook" ] && [ -f "$new_runner" ] || { echo "test-cortex-musl: the engine is not built ($hook)" >&2; exit 1; }

# Two copies of the rootfs under the session's /tmp. As this shell sees them (through the hook of
# the session, with the session's rootfs in front of every path), they are $out/<name>; as the
# programs of a copy see them, the copy is / and its test files are /tmp/cortex-test.
out=$src/tmp/cortex-selftest
rm -rf "$out"
mkdir -p "$out"
for r in base new; do
    mkdir -p "$out/$r"
    # the system as it is, without the user's files, the cache and /tmp
    (cd "$src" && tar --exclude=./root --exclude=./tmp --exclude=./var/cache/apk -cf - .) | (cd "$out/$r" && tar -xf -)
    mkdir -p "$out/$r/root" "$out/$r/tmp/shm" "$out/$r/var/cache/apk" "$out/$r/tmp/cortex-test"
    # the links of a rootfs point into it: as CortexInstaller.normalizeSymlinks() leaves them, with
    # the copy's own path in front (the hook's readlink() hides it again from the programs)
    python3 - "$src" "$out/$r" <<'PY'
import os, sys
old_root, new_root = sys.argv[1].rstrip('/'), sys.argv[2].rstrip('/')
host = {'proc','dev','sys','system','system_ext','apex','vendor','odm','product','data','sdcard','storage','linkerconfig','config','oem','d'}
for dirpath, dirnames, filenames in os.walk(new_root):
    for name in dirnames + filenames:
        path = os.path.join(dirpath, name)
        if not os.path.islink(path):
            continue
        target = os.readlink(path)
        if not target.startswith('/') or target == new_root or target.startswith(new_root + '/'):
            continue
        inside = target == old_root or target.startswith(old_root + '/')
        guest = (target[len(old_root):] or '/') if inside else target
        first = guest.lstrip('/').split('/')[0] if guest != '/' else ''
        new = guest if (first == '' or first in host) else new_root + guest
        if new != target:
            os.unlink(path)
            os.symlink(new, path)
PY
done

# The launcher: one raw execve() of the installed runner (past the hook's execve(), which would
# clean the environment of a program outside the rootfs), with the environment of the app's
# launch.sh. nest does the same for the runner of this tree: the installed runner starts it as the
# program it runs, and it starts the program named on the command line.
gcc -O1 -o "$out/rawexec" "$root/tools/tests/rawexec.c"
gcc -O1 -o "$out/nest" "$root/tools/tests/nest.c"
session_env() { # session_env HOOK ROOTFS COMMAND [ARG...]: COMMAND with the variables of the launch script
    local hookf=$1 rf=$2; shift 2
    env -u CORTEX_REAL_EXE -u CORTEX_BUN -u CORTEX_IDS -u CORTEX_NT -u CORTEX_EXEC_BIN \
        CORTEX_ROOT="$rf" CORTEX_EXEC_RUNNER="$installed_runner" \
        LD_PRELOAD="$hookf" LD_LIBRARY_PATH="$rf/lib:$rf/usr/lib:$rf/usr/local/lib" \
        HOME=/root USER=root LOGNAME=root SHELL=/bin/sh \
        TERM=xterm-256color COLORTERM=truecolor LANG=C.UTF-8 LC_ALL=C.UTF-8 TZ=Asia/Jakarta TMPDIR="$rf/tmp" \
        PATH=/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/usr/bin:/bin "$@"
}
with() { # with HOOK ROOTFS SCRIPT (a path as the programs of the copy see it) [ARG...]
    local hookf=$1 rf=$2 script=$3; shift 3
    session_env "$hookf" "$rf" ${quick:+CORTEX_TEST_QUICK=1} "$out/rawexec" "$rf/lib/ld-musl-aarch64.so.1" "$installed_runner" \
        --library-path "$rf/lib:$rf/usr/lib:$rf/usr/local/lib" --argv0 busybox -- "$rf/bin/busybox" sh "$script" "$@"
}

# The checks, compiled into each copy (a binary patched by one hook is patched again by the other:
# that is what an update does)
tests=$root/tools/tests
for r in base new; do
    t=$out/$r/tmp/cortex-test
    cp "$tests/battery.sh" "$tests/pymp.py" "$tests/gobuild.sh" "$tests/gocheck.sh" "$tests/ld0.sh" "$tests/sitetest.sh" "$tests/losepatch.py" "$tests/gapmeta.py" "$t/"
    mkdir -p "$t/gosrc" && cp "$tests/gosrc/main.go" "$t/gosrc/"
    for c in t_exec t_file t_proc t_net t_shm; do gcc -O1 -Wall -o "$t/$c" "$tests/$c.c"; done
    for c in t_static t_site; do gcc -O1 -Wall -static -o "$t/$c" "$tests/$c.c"; done
    gcc -O1 -Wall -static -o "$t/t_static_data" "$tests/t_static_data.c"
    python3 "$tests/branchdata.py" "$t/t_static_data" > /dev/null   # its data: branches into the gap after a segment
    # the program too big for a branch (#112), plain and with metadata before the padding's zeros
    gcc -O1 -Wall -static -nostdlib -Wl,-T "$tests/far.ld" -o "$t/go-far" "$tests/far.S" 2>/dev/null
    cp "$t/go-far" "$t/go-far-meta" && python3 "$tests/gapmeta.py" "$t/go-far-meta" 5000 > /dev/null
    gcc -O1 -Wall -static -Wl,-z,max-page-size=4096 -o "$t/t_site_packed" "$tests/t_site.c"
done
cp "$hook" "$out/new/usr/lib/libcortex-hook.so"
# for --runner: the runner of this tree and its launcher inside the copy, where the programs of the
# copy can name them (a path outside it is not a path of their rootfs)
cp "$out/nest" "$new_runner" "$out/new/tmp/cortex-test/"
guest=/tmp/cortex-test   # the test files, as the programs of a copy see them

set +e
echo "=== the installed engine"
with "$installed_hook" "$out/base" "$guest/battery.sh" > "$out/base.txt" 2>&1
echo "=== the hook of this tree"
with "$out/new/usr/lib/libcortex-hook.so" "$out/new" "$guest/battery.sh" > "$out/new.txt" 2>&1
runner_failed=0
if [ "$runner" = 1 ]; then
    echo "=== the runner of this tree, started inside the installed one"
    rf=$out/new
    session_env "$rf/usr/lib/libcortex-hook.so" "$rf" "$out/nest" "$out/new/tmp/cortex-test/libcortex-exec.so" "$rf/lib/ld-musl-aarch64.so.1" \
        --library-path "$rf/lib:$rf/usr/lib:$rf/usr/local/lib" --argv0 busybox -- "$rf/bin/busybox" sh "$guest/sitetest.sh" \
        > "$out/runner.txt" 2>&1 < /dev/null
    cat "$out/runner.txt"
    # what the runner of this tree ran is the part after its heading
    part=$(sed -n '/^--- through the runner of this tree:/,$p' "$out/runner.txt")
    echo "runner of this tree: PASS $(printf '%s\n' "$part" | grep -c '^PASS') FAIL $(printf '%s\n' "$part" | grep -c '^FAIL')"
    if sed -n '/^--- through the runner of this tree:/,$p' "$out/runner.txt" | grep -q '^FAIL\|FAILED'; then runner_failed=1; fi
fi
set -e

python3 - "$out/base.txt" "$out/new.txt" <<'PY'
import sys, collections
def load(p):
    r = collections.OrderedDict()
    for l in open(p, errors='replace'):
        if l.startswith(('PASS ', 'FAIL ')):
            t, name = l.split(' ', 1)
            r.setdefault(name.split(':', 1)[0].strip(), []).append(t)
    return r
old, new = load(sys.argv[1]), load(sys.argv[2])
def st(d, n):
    v = d.get(n, [])
    return 'FAIL' if 'FAIL' in v else ('PASS' if v else '-')
names = list(old) + [n for n in new if n not in old]
same = fixed = broken = 0
for n in names:
    a, b = st(old, n), st(new, n)
    if a == b:
        same += 1
    elif a == 'FAIL' and b == 'PASS':
        fixed += 1; print(f'  fixed:  {n}')
    elif a == 'PASS' and b == 'FAIL':
        broken += 1; print(f'  BROKEN: {n}')
    else:
        print(f'  only in one run ({a} -> {b}): {n}')
po = sum(1 for n in old if st(old, n) == 'PASS'); fo = sum(1 for n in old if st(old, n) == 'FAIL')
pn = sum(1 for n in new if st(new, n) == 'PASS'); fn = sum(1 for n in new if st(new, n) == 'FAIL')
print(f'installed engine: PASS {po} FAIL {fo}   this tree: PASS {pn} FAIL {fn}   unchanged {same}, fixed {fixed}, broken {broken}')
still = [n for n in names if st(new, n) == 'FAIL' and not n.startswith('runner-')]
if still: print('still failing with this tree:', ', '.join(still))
# the runner-* checks are the exec runner's: both runs start their programs through the installed
# one, so they fail with both hooks until the runner of this tree is installed
wait = [n for n in names if st(new, n) == 'FAIL' and n.startswith('runner-')]
if wait: print(f'the installed runner cannot do these ({len(wait)}; the runner of this tree can: --runner):', ', '.join(wait))
sys.exit(1 if broken else 0)
PY
[ "$runner_failed" = 0 ] || { echo "test-cortex-musl: the runner of this tree failed a check (above, after its heading)" >&2; exit 1; }
echo "(outputs: $out/base.txt, $out/new.txt, $out/runner.txt; $out holds two copies of the rootfs: rm -rf it when done)"
