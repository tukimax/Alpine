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
