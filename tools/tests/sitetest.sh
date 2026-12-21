#!/bin/sh
# sitetest.sh: the exec runner of this tree, started by the installed one (tools/tests/nest.c),
# running a statically linked program that has no room for the gosys code. The hook records where
# the program starts others (exec_sites.h), and the runner routes those calls: through the
# rootfs's loader, the hook and bash (else BusyBox's sh), as every program of the rootfs is
# started. Run by tools/test-cortex-musl.sh --runner; prints PASS / FAIL lines (tools/tests/t_site.c).
#
# The paths of the checks are /tmp/cortex-test, as the programs of the copy see them. The same
# files as this shell (a program of the session, with the session's hook) sees them are
# $CORTEX_ROOT/tmp/cortex-test: CORTEX_ROOT names the copy.
T=/tmp/cortex-test
B=$CORTEX_ROOT/tmp/cortex-test
printf '#!/bin/sh\necho shebang-sh "$@"\n' > $T/s1.sh; chmod 755 $T/s1.sh
"$T/t_site_packed" >/dev/null 2>&1   # the hook looks the program through now: the record is written
echo "record of where the program starts others: $(python3 -c "
import os; print('user.cortex.execsites' in os.listxattr('$B/t_site_packed'))")"
echo "--- through the installed runner:"
"$T/t_site_packed" 2>&1 | grep -v '^site pid\|by number'
echo "--- through the runner of this tree:"
"$B/nest" "$B/libcortex-exec.so" "$B/t_site_packed" 2>&1 | grep -v '^site pid\|by number'

# A static cgo Go program whose segments leave no room for the gosys code in its file (gobuild.sh:
# gopacked, as agy is): the hook gives it none, and the runner puts the code in memory before the
# program runs. A plain copy is started (nest makes one raw execve, so the hook is not asked to
# prepare the file), and the file must stay what it was.
if [ -x $T/gopacked ] && [ -f $T/gocheck.sh ]; then
  cp $T/gopacked $T/gopacked.raw
  before=$(md5sum $T/gopacked.raw | cut -c1-32)
  (cd $T/gosrc && "$B/nest" "$B/libcortex-exec.so" "$B/gopacked.raw" > $T/gopacked.runner.out 2>&1)
  echo "runner-go-gopacked: $(tr -d '\0' < $T/gopacked.runner.out | head -1 | cut -c1-80)"
  sh $T/gocheck.sh runner-go-gopacked /tmp/cortex-test/gopacked.raw $T/gopacked.runner.out
  after=$(md5sum $T/gopacked.raw | cut -c1-32)
  if [ "$before" = "$after" ]; then echo "PASS runner-go-file-untouched"; else echo "FAIL runner-go-file-untouched: the runner changed the program's file"; fi
fi

# The 150 MB program of far.S (a code too big for a branch, #112), patched by the hook with the far
# connection: this runner loads it (its program headers are in no segment of its own) and the
# code it runs sees the rootfs
for f in go-far go-far-meta; do
  [ -x $B/$f ] || continue
  out=$(cd /tmp/cortex-test && "$B/nest" "$B/libcortex-exec.so" "$B/$f" 2>&1)
  if printf '%s' "$out" | grep -q '3\.24\.'; then echo "PASS runner-$f-sees-rootfs"; else echo "FAIL runner-$f-sees-rootfs: got [$(printf '%s' "$out" | head -1)]"; fi
done
