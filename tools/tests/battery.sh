#!/bin/sh
# battery.sh: the checks, run inside a session of the app by tools/test-cortex-musl.sh; prints PASS / FAIL / INFO lines
T=/tmp/cortex-test
echo "INFO alpine-release $(cat /etc/alpine-release)"
ck() { if [ "$2" = "$3" ]; then echo "PASS $1"; else echo "FAIL $1: got [$2] want [$3]"; fi; }
ROOTL="bin dev etc home lib media mnt opt proc root run sbin srv sys tmp usr var "
# ---- programs and what they are ----------------------------------------------------------------
ck pwd-home "$(cd /root && pwd)" /root
ck ls-root "$(ls / | tr '\n' ' ')" "$ROOTL"
ck exe-busybox "$(readlink /proc/self/exe)" /bin/busybox
bash -c 'sleep 1; echo x' & p=$!; sleep 0.3
ck exe-other-bash "$(readlink /proc/$p/exe)" /bin/bash
ck comm-other-bash "$(cat /proc/$p/comm)" bash
ck cmdline-other-bash "$(tr '\0' ' ' </proc/$p/cmdline)" "bash -c sleep 1; echo x "
wait $p
echo "INFO ps-comm: $(ps -o comm 2>/dev/null | grep -v PID | sort | uniq -c | tr '\n' ';' | tr -s ' ')"
for d in /proc/[0-9]*; do if [ "$(cat $d/comm 2>/dev/null)" = "ld-musl-aarch64" ]; then echo "INFO loader-named pid ${d#/proc/} exe $(readlink $d/exe 2>/dev/null) cmd $(tr '\0' ' ' < $d/cmdline 2>/dev/null | cut -c1-120)"; fi; done
sleep 4 & p=$!; sleep 0.3
ck comm-other "$(cat /proc/$p/comm)" sleep
ck cmdline-other "$(tr '\0' ' ' </proc/$p/cmdline)" "sleep 4 "
ck exe-other "$(readlink /proc/$p/exe)" /bin/busybox
ck pidof "$(pidof sleep | tr '\n' ' ')" "$p "
kill $p 2>/dev/null; wait $p 2>/dev/null
# ---- exec ---------------------------------------------------------------------------------------
ck echo-path "$(echo hi)" hi
ck echo-bin "$(/bin/echo hi)" hi
ck bash-c "$(bash -c 'echo from-bash')" from-bash
printf '#!/bin/sh\necho shebang-sh "$@"\n' > $T/s1.sh; printf '#!/usr/bin/env bash\necho shebang-env-bash "$@"\n' > $T/s2.sh
printf 'echo noshebang-sh "$@"\n' > $T/s3.sh; printf '#!/bin/sh\necho "$0"\n' > $T/s4.sh
chmod +x $T/s1.sh $T/s2.sh $T/s3.sh $T/s4.sh
ck shebang-sh "$($T/s1.sh a b)" "shebang-sh a b"
ck shebang-env-bash "$($T/s2.sh c)" "shebang-env-bash c"
ck shebang-caller-path "$(cd $T && ./s1.sh)" "shebang-sh"
ck noshebang-via-sh "$(sh $T/s3.sh z)" "noshebang-sh z"
ck script-sees-guest-path "$($T/s4.sh)" $T/s4.sh
ck exec-a-bash "$(bash -c 'exec -a MYNAME /bin/bash -c "echo \$0"')" MYNAME
ck exec-a-busybox "$(sh -c 'exec -a MYNAME /bin/bash -c "echo \$0"')" MYNAME
ln -sf /bin/echo $T/echo; ck symlink-to-program "$($T/echo linked)" linked
ck env-echo "$(env /bin/echo via-env)" via-env
ck usr-bin-vs-bin "$(ls /usr/bin/apk /sbin/apk 2>&1 | tr '\n' ' ' | sed 's/ls: /ls: /')" "ls: /usr/bin/apk: No such file or directory /sbin/apk "
ck other-spelling-not-e "$(test -e /usr/sbin/apk && echo yes || echo no)" no
cd /root; ck exec-by-other-spelling "$(/usr/bin/pwd 2>&1)" /root
ck ldd "$(ldd /bin/bash 2>&1 | grep -c 'libc.musl-aarch64.so.1')" 1
ck ldso-list "$($CORTEX_ROOT/lib/ld-musl-aarch64.so.1 --list /bin/bash 2>&1 | grep -c libc.musl)" 1
ck ldso-direct "$(sh $T/ld0.sh "$CORTEX_ROOT/lib/ld-musl-aarch64.so.1" 2>&1)" directname
ck ldso-direct-echo "$($CORTEX_ROOT/lib/ld-musl-aarch64.so.1 /bin/echo ldso-direct-ok 2>&1)" ldso-direct-ok
ck ldso-list-program "$($CORTEX_ROOT/lib/ld-musl-aarch64.so.1 --list /bin/bash 2>&1 | grep -c libc.musl)" 1
ck realpath-sh "$(realpath /bin/sh)" /bin/busybox
ck realpath-env "$(realpath /usr/bin/env 2>&1)" /bin/busybox
ck which-sh "$(command -v sh)" /bin/sh
# ---- the working directory, and ".." ------------------------------------------------------------
cd /etc; ck pwd-etc "$(pwd)" /etc; ck readlink-cwd "$(readlink /proc/self/cwd)" /etc; cd /root
ck root-dotdot "$(ls /.. | tr '\n' ' ')" "$ROOTL"
ck usr-escape-not-listed "$(ls /usr/../.. | tr '\n' ' ')" "$ROOTL"
ck cat-dotdot-etc "$(cat /../../etc/alpine-release)" 3.24.1
ck dotdot-data-is-host "$(stat -c %F /../data 2>&1)" directory
mkdir -p $T/climb/a/b/c
ck climb-below-stays-below "$(cd $T/climb/a/b/c && ls ../../../etc/alpine-release 2>&1)" "ls: ../../../etc/alpine-release: No such file or directory"
ck climb-relative "$(cd $T/climb/a/b/c && ls ../../../../../../etc/alpine-release 2>&1)" ../../../../../../etc/alpine-release
ck climb-relative-more "$(cd $T/climb/a/b/c && cat ../../../../../../../../etc/alpine-release 2>&1)" 3.24.1
ck climb-stat "$(cd $T/climb/a/b/c && stat -c %F ../../../../../../etc 2>&1)" directory
ck climb-realpath "$(cd $T/climb/a/b/c && realpath ../../../../../../etc 2>&1)" /etc
ck climb-stays-inside "$(cd $T/climb/a/b/c && ls ../../../../../../.. | tr '\n' ' ')" "$ROOTL"
ck climb-below-root-ok "$(cd $T/climb/a/b/c && ls ../ | tr '\n' ' ')" "c "
ck climb-open "$(cd $T/climb/a/b/c && exec 9<../../../../../../etc/alpine-release && exec 9<&- && echo opened)" opened
ck climb-cd "$(cd $T/climb/a/b/c && cd ../../../../../../etc 2>/dev/null && pwd)" /etc
ck climb-cd-above "$(cd $T/climb/a/b/c && cd ../../../../../../../../../../etc 2>/dev/null && pwd)" /etc
cd /root
# ---- access, /proc, the system ------------------------------------------------------------------
echo "INFO busybox-test-w-proc-cpuinfo $(test -w /proc/cpuinfo && echo writable || echo readonly) (busybox's test applet answers from the mode bits as root; the C library's faccessat() is asked in t_file)"
ck test-w-own "$(touch $T/w && test -w $T/w && echo writable)" writable
ck getent-passwd-root "$(getent passwd root)" "$(grep '^root:' /etc/passwd)"
ck getent-uid-0-name "$(getent passwd 0 | cut -d: -f1)" root
ck getent-group-root "$(getent group 0 | cut -d: -f1)" root
ck id "$(id -u):$(id -g)" 0:0
ck uptime "$(read r _ < /proc/uptime && [ "${r%%.*}" -gt 0 ] && echo ok)" ok
ck loadavg "$(read a _ < /proc/loadavg && [ -n "$a" ] && echo ok)" ok
ck stat-btime "$(grep -c '^btime [0-9]' /proc/stat)" 1
ck version "$(grep -c '^Linux version' /proc/version)" 1
ck cpuinfo-vs-nproc "$(grep -c -i ^processor /proc/cpuinfo)" "$(nproc)"   # as many as the C library counts
ck meminfo "$(grep -c '^MemTotal' /proc/meminfo)" 1
ck status-uid "$(grep '^Uid:' /proc/self/status | tr -s '\t' ' ')" "Uid: 0 0 0 0"
ck nproc "$(nproc 2>/dev/null)" "$(grep -c -i ^processor /proc/cpuinfo)"
echo "INFO df $(df -k / | tail -1 | awk '{print $2}') KiB; date $(date) TZ=$(TZ=Asia/Jakarta date +%Z) hosts $(wc -l < /etc/hosts) services $( [ -f /etc/services ] && wc -l < /etc/services || echo none)"
# ---- C programs ----------------------------------------------------------------------------------
for t in t_exec t_file t_proc t_net t_shm; do [ -x $T/$t ] && $T/$t; done
# ---- statically linked programs ------------------------------------------------------------------
printf '#!/bin/sh\necho shebang-sh "$@"\n' > $T/s1.sh; chmod 755 $T/s1.sh
# t_static and t_site have room for the gosys code: the hook gives it to them before they start
[ -x $T/t_static ] && $T/t_static
# The code the hook gave t_static, as an earlier build's undo() left it when it did not find all
# the sites of its patch (tools/tests/losepatch.py): the hook finds them again, gives the code
# again, and the program runs
if [ -x $T/t_static ] && [ -f $T/losepatch.py ]; then
  cp $T/t_static $T/t_static_lost
  if python3 $T/losepatch.py $T/t_static_lost > $T/losepatch.out 2>&1; then
    ck lost-sites-repaired "$($T/t_static_lost 2>&1 | grep -c 't_static: all passed')" 1
  else
    echo "INFO lost-sites-repaired: $(cat $T/losepatch.out)"
  fi
fi
# A static program whose data holds words that read as branches into the gap after a segment
# (tools/tests/branchdata.py): the hook prepares it, and the program checks that its data is as
# it was
[ -x $T/t_static_data ] && $T/t_static_data
[ -x $T/t_site ] && $T/t_site
# t_site_packed has none (its segments are packed), so the hook records where the program starts
# others and the exec runner routes them (exec_sites.h): these checks are the runner's, hence
# their name: the runner this session has cannot run such a program (upstream #99)
[ -x $T/t_site_packed ] && { $T/t_site_packed >/dev/null 2>&1; $T/t_site_packed | sed 's/^\(PASS\|FAIL\) site-/\1 runner-site-/'; }
# ---- Python --------------------------------------------------------------------------------------
if command -v python3 >/dev/null; then
  cp $T/pymp.py $T/pymp-run.py 2>/dev/null
  [ -f $T/pymp.py ] && { python3 $T/pymp.py fork 2>&1 | sed 's/^/py-fork-/'; python3 $T/pymp.py default 2>&1 | sed 's/^/py-default-/'; }
fi
# ---- Go (the toolchain's own programs are static Go binaries: patched by the hook) ----------------------
# gobuild.sh builds a static and a cgo Go program (gostatic, godyn); what they print is checked
# below. (In a rootfs without the Go toolchain this part is skipped.)
if [ -z "${CORTEX_TEST_QUICK:-}" ] && [ -d $T/gosrc ] && command -v go >/dev/null; then   # --quick of test-cortex-musl.sh skips it
  sh $T/gobuild.sh > $T/gobuild.out 2>&1
  grep '^INFO\|^---\|^rc=\|statically' $T/gobuild.out | cut -c1-120
fi
# the programs are run from the directory of their sources (what they print as the working directory)
# and what they print is checked (gocheck.sh). gopacked gets no code in its file: its calls are
# the runner's work (runner-*: both runs start it through the installed runner; sitetest.sh runs
# it through the runner of this tree)
if [ -x $T/gostatic ] && [ -f $T/gocheck.sh ]; then
  for g in gostatic godyn gopacked gometa; do
    [ -x $T/$g ] || continue
    p=go-$g; [ $g = gopacked ] && p=runner-go-gopacked
    rm -f $T/$g.out
    (cd $T/gosrc && $T/$g > $T/$g.out 2>&1)
    if [ $g = gometa ]; then
      ck go-gometa-gosys-code "$(python3 -c "
print(int(open('$T/gometa', 'rb').read().find(b'CXGOSYS1') >= 0))")" 1
      # the metadata before the code is as it was (the segment was made to reach over it, #118)
      ck go-gometa-metadata-kept "$(python3 -c "
off, n = map(int, open('$T/gometa.gapmeta').read().split())
d = open('$T/gometa', 'rb').read()
print(int(all(d[off + i] == 0x41 + (i * 7) % 26 for i in range(n))))")" 1
    fi
    sh $T/gocheck.sh $p /tmp/cortex-test/$g $T/$g.out
  done
fi
# a program too big for a branch to reach the added code (#112): the 150 MB program of far.S. The
# hook patches it with the far connection (adrp x16 / add x16 / br x16 at the call); running it
# takes the runner of this tree (sitetest.sh), the one the app has cannot load a program whose
# program headers are in no segment yet
for f in go-far go-far-meta; do
  [ -x $T/$f ] || continue
  $T/$f >/dev/null 2>&1
  ck $f-connection "$(python3 -c "
d = open('$T/$f', 'rb').read(); i = d.rfind(b'CXGOEND1')
print((int.from_bytes(d[i+44:i+48], 'little') & 1) if i >= 0 else 0)")" 1
done
# ---- gcc inside -----------------------------------------------------------------------------------
if command -v gcc >/dev/null; then
  printf 'int main(void){return 42;}\n' > $T/a.c
  gcc -o $T/a $T/a.c 2>$T/gcc.err; $T/a; r=$?
  ck gcc-compile-and-run "$r" 42
  printf '#include <stdio.h>\n#include <pthread.h>\nstatic void *f(void *x){return x;}\nint main(void){pthread_t t; pthread_create(&t,0,f,0); pthread_join(t,0); puts("pthread-ok"); return 0;}\n' > $T/p.c
  gcc -pthread -o $T/p $T/p.c 2>>$T/gcc.err; ck gcc-pthread "$($T/p 2>&1)" pthread-ok
  gcc -o $T/d $T/a.c -static 2>>$T/gcc.err; ck gcc-static "$($T/d; echo $?)" 42
fi
# ---- speed ------------------------------------------------------------------------------------------
s=$(date +%s%N); i=0; while [ $i -lt 150 ]; do /bin/true; i=$((i+1)); done; e=$(date +%s%N)
echo "INFO sh-150-execs $(( (e - s) / 1000000 )) ms"
s=$(date +%s%N); bash -c 'for i in $(seq 1 100); do /bin/true; done'; e=$(date +%s%N)
echo "INFO bash-100-execs $(( (e - s) / 1000000 )) ms"
s=$(date +%s%N); i=0; while [ $i -lt 100 ]; do /bin/true; i=$((i+1)); done; e=$(date +%s%N)
echo "INFO sh-100-execs $(( (e - s) / 1000000 )) ms"
echo "INFO done"
