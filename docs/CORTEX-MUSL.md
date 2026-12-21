# Cortex musl engine

Alpine now runs the Alpine rootfs with **Cortex only** — there is no proot
fallback and no proot binary in the APK.

Alpine's own musl binaries run directly on Android's kernel. `libcortex-hook.so`
(built against musl) maps guest paths into the rootfs and emulates the
operations Android apps may not perform, while `libcortex-exec.so` starts ELF
files from app storage despite Android 10+ W^X. It is the same technique as
[ssfuisu/cortex](https://github.com/ssfuisu/cortex), ported from
glibc/Ubuntu to musl/Alpine.

The APK uses the package `com.alpine.linux`; its app data (and so its
rootfs) is private to that package.

## Build

The engine is built on an aarch64 Alpine host with gcc and **committed** with
its sources:

- `app/src/main/assets/cortex/libcortex-hook-musl-arm64.so` — the hook;
- `app/src/main/jniLibs/arm64-v8a/libcortex-exec.so` — the runner;
- `app/src/main/assets/cortex/engine.stamp` — the engine sources both were
  built from.

After a change of the engine's sources, build again and commit the three
together (the runner and the rootfs programs run natively, no qemu):

```sh
apk add build-base binutils
CORTEX_CC=gcc tools/build-cortex-musl.sh
```

`tools/build-gosys-musl.sh` builds the freestanding gosys trampoline blob with
the same compiler; the hook includes it, so Go programs get path mapping.
The blob header is generated and not committed. The hook is linked with
`-Bsymbolic-functions`, as upstream's is: its calls to its own functions go
straight to them, never to a function of the same name in the program.

Before anything is built, `tools/build-cortex-musl.sh` checks that the names
spelled in more than one place of the app agree, and stops when they do not:
Android's top-level names (`HOST_DIRS` in `CortexInstaller.kt`,
`is_android_host_path()` in `hook/paths.c`, `is_host_path()` in `gosys.c`),
the rootfs' library directories (`k_rootfs_lib_dirs` and the launch script's
`LD_LIBRARY_PATH`), and where the hook is installed in the rootfs. A list it
cannot find counts as a difference.

The workflows build no engine. Each runs `tools/check-cortex-musl.sh` on the
committed one instead, and goes on to the APK: the hook and the runner are
there, are AArch64, the hook needs Alpine's C library alone and no glibc symbol
versions, every LOAD segment of both is on 16 KB pages, and the stamp equals
the engine sources of the commit — so a change of the sources without a
rebuild stops the build.

- `.github/workflows/cortex-musl.yml` — the check alone, on a push to `beta`
  that touches the engine.
- `.github/workflows/build.yml` — the unsigned beta APK, on demand.
- `.github/workflows/release.yml` — the signed beta APK, on demand.

`tools/build-cortex-musl.sh` also builds with the pinned Bootlin
`aarch64--musl--stable-2026.08-1` cross toolchain (aarch64 musl, GCC 15.3),
which it downloads when `CORTEX_CC` is not set: its host programs need a
glibc system, and `patchelf` then renames the hook's `NEEDED: libc.so` to
Alpine's `libc.musl-aarch64.so.1`, on 16 KB pages (`--page-size 16384`: the
longer name makes patchelf move the end of the file to a LOAD segment of its
own). The committed binaries are not built that way: they come from Alpine's
own gcc, the compiler of the rootfs they run in.

The checks run inside a session of the app, on the device: Android's kernel
starts only the runner the app installed, so they cannot run elsewhere.

```sh
tools/test-cortex-musl.sh --runner
```

The script builds the engine with gcc, makes two copies of the rootfs under
the session's `tmp/cortex-selftest` (about twice the size of the rootfs: `rm
-rf` it when done), compiles `tools/tests` into them, and runs them in each
copy: once with the hook that is installed and once with the one just built,
both through the installed runner — the hook is the difference —, then the
runner just built, started inside the installed one. It prints the checks that
changed and fails when one that passed with the installed hook fails with the
new one. The checks named `runner-*` are the runner's: they pass once the
runner of this tree is the installed one. `--quick` skips the Go part and
`--no-build` the build.

## Runtime

`SessionLauncher` always writes the Cortex `launch.sh`:

- sets `CORTEX_ROOT`, `LD_PRELOAD`, `LD_LIBRARY_PATH` (host paths) and
  `CORTEX_EXEC_RUNNER`;
- execs `libcortex-exec.so` with Alpine's `ld-musl-aarch64.so.1` as the target,
  then `/bin/busybox` as the shell.

Every loader invocation (the launch, the hook's `execve`, and the gosys
`execve` wrapper) ends its option list with `--`. musl leaves one hole per
`--opt value` pair on the stack it hands the program entry, which otherwise is
8 mod 16; a binary whose entry reads `[sp]` directly (a dynamically linked Go
program, or anything with a freestanding `_start`) then dies of SIGBUS on
hardware that enforces 16-byte alignment of SP-based accesses — the beta's
target device does. With `--` the entry stack is 16-byte aligned for any
number of options.

Starting the loader directly (`ldd`, `ld-musl --list`, `ld-musl PROGRAM`) works
too: the hook maps the program and adds the rootfs library path, and it does
not rewrite the loader file itself.

If a local build lacks the native pieces, the session fails with
"Cortex engine is missing from this APK" instead of using another engine.

The hook resolves names itself when the C library's resolver cannot: musl
reads `/etc/resolv.conf` inside itself, where the hook's path mapping does not
reach, and Android has none, so the library would ask 127.0.0.1 and wait out
its timeouts for every name. The hook asks the nameservers of the rootfs's
`resolv.conf` (and Android's `net.dns1` when it is set), then public ones; it
returns every address a reply holds, follows the first `search`/`domain` line,
and answers A, AAAA and IPv4-mapped IPv6 (`AI_V4MAPPED`) requests. A name the
server says does not exist is `EAI_NONAME`, not one of the built-in addresses:
those are used only when no server answers at all. Then the fallback answers
`*.alpinelinux.org` with the mirror CDN's fixed addresses, so `apk` still
reaches its repository (the upstream Ubuntu port kept archive.ubuntu.com and
deb.debian.org there for `apt`; those are gone from this build).

`localhost` and the names under `.localhost` never reach DNS: the hook answers
them with `127.0.0.1` and then `::1`. (Android's own `/etc/hosts`, which the C
library reads, names `::1` `ip6-localhost` only, so their IPv6 answers used to
depend on what a public DNS server said.)

Processes are named after the program, not the loader: the hook sets `comm`
from `--argv0` at startup, and `/proc/PID/cmdline` is the program's own command
line — the name the program was started under (else the program's name) and its
arguments are what `ps`, `top`, `pgrep -x`, `pidof` and a program reading its
own arguments see. The hook moves the program's arguments to the start of the
kernel's argument area at startup (so every reader sees them, the program's own
raw calls included); `CORTEX_NO_CMDLINE_REWRITE=1` leaves the loader's command
line, and a program whose area the kernel does not hold as expected gets the
loader's options taken out of `/proc/PID/cmdline` as it is read.

Programs that make system calls of their own — those made with Bun (bun itself
and the single files `bun build --compile` makes, opencode among them) and Rust
programs that use rustix — are not covered by the hook's C library functions.
On arm64 the hook, once it is loaded into one, changes the `svc #0` of the
calls that take a path in the program's own code, in memory only, into branches
to small stubs that map the path as the hook does, make the call and return
with the other registers kept. Only the pages with such a call become memory of
the process's own. Where the calls are is kept, with the file's size and time,
in the `user.cortex.rawsvc` extended attribute of the program's file, so a
program is looked through once. The program then sees the guest paths
everywhere: in `getcwd()`, in `/proc/self/cwd` and in the `/proc/self/fd/N`
links as well. `CORTEX_RAW_PATHS=0` leaves every program as it is. This is
upstream's design of v1.30.6 and v1.30.7; this port's first one — traps written
into the program's file (`brk #0x3e8`) and answered by a SIGTRAP handler, with a
`CORTEX_BUN` marker in the environment — is gone with its handler. A program
that it had changed is set right at its next start under this build: the traps
that were calls with a path are the stubs' sites again, every other one gets
its `svc #0` back, in memory and in the file, so that the next start finds a
clean one. That includes the traps of the build before that one, which had
taken fstat (80) for fchmodat (53): the number of a call is read from the
program's code again, not from a list.

Static programs start other programs through the exec runner too (upstream
#99). A statically linked program makes its system calls itself, so its
`execve()` used to go to the kernel as it was written: `/bin/sh` was Android's
shell, and a program of the rootfs was refused. The hook finds the places where
such a program calls `execve()` or `execveat()` and keeps them, with the file's
size and time, in the `user.cortex.execsites` extended attribute of its file;
the runner, before it starts the program, makes each of those calls go to code
of its own, which starts the program as every program of the rootfs is started:
through the loader, the hook and bash (else BusyBox's sh, in a rootfs without
bash). That is for a static program that had no room for the gosys code (see
"Limitations"); one with room gets that code, which starts programs itself.

A static Go program whose segments leave no room for the gosys code in its file
gets it from the exec runner instead: agy (Google's Antigravity CLI; on musl its
installer takes a static cgo build) is one. The runner embeds the same code the
hook puts into such files, places it in memory within reach of the program's one
system-call function before the program runs, and makes that call branch to it.
The program then sees the rootfs (`/root/...`, the working directory,
`/proc/self/exe`) and starts the rootfs's programs like any Go program; the
file is not changed, and it is done again at each start.

The runner a program is started through is the one its environment names
(`CORTEX_EXEC_RUNNER`, which the hook writes into the environment of every
program), else the one the kernel started. A static program patched before an
update of the app carries the path of the runner of that day, in a directory
that is gone after the update; it still starts programs (upstream #102).

`/..` is `/`, and a relative path that climbs past the root with `..` ends at
the root, as on any Linux system (make and node-gyp rely on it).
`execve("/proc/self/exe")` starts the same program again, in dynamic, Go and
static programs alike, and `/proc/PID/exe` of another program of the rootfs
names that program, not the runner. A script without a shebang is run with
`/bin/sh` by `execvp()`, `execvpe()` and `posix_spawnp()`; `execve()` and
`posix_spawn()` answer `ENOEXEC`, as the kernel does. `remove()`, `nftw()` and
`ftw()` walk the rootfs with the paths a program asked for, and so do the
other file calls of the C library the hook maps (`glob()`, `scandirat()`,
`pathconf()`, `getwd()`, ...) and the system calls by number through
`syscall()`. A Go program whose code is too big for a branch to reach the code
the hook adds to it (over 128 MB) gets it through an indirect jump; the code is
looked for after any metadata at the start of the padding (section headers,
`.comment`), which stays where it is.

Before every session the rootfs links are rewritten to host-absolute targets
(the hook's `readlink()` hides the prefix from guest programs). `/bin`,
`/sbin`, `/usr/bin` and `/usr/sbin` are real, separate directories (this is
not a merged-/usr rootfs), and PATH lists all four. The hook presents a file
only under the spelling that exists: it no longer makes `/bin/nano` or
`/usr/sbin/apk` appear when the file is in `/usr/bin` or `/sbin`, so the view
matches what Alpine's own tools see.

The installer gives the app's kernel user a passwd entry named `android`
(renaming the duplicate `root` entry older installs left). The hook presents
that uid as root, records the owners programs give files in
`$CORTEX_ROOT/var/lib/cortex/owners`, and maps a `chown` of the app's own uid
or gid back to root. A table written by an older build, which recorded the app
user for every file `apk` installed, has those records taken out once.

`/dev/shm` is the rootfs's `tmp/shm`. The hook answers `shm_open()`,
`sem_open()` and their kin itself: musl opens `/dev/shm/...` from inside
itself, where the hook's path mapping does not reach, and Android has no
`/dev/shm`. Python's `multiprocessing` (`Lock`, `Queue`, `Pool`,
`ProcessPoolExecutor`, `shared_memory`) works on them. They are files in the
app's storage, not tmpfs, and stay there until a program unlinks them.

A guest path whose rootfs path would not fit in the caller's buffer is refused
with `ENAMETOOLONG`: on this rootfs a guest path of more than 4048 characters
(4095 less the 47 of the rootfs's own path). It used to be cut short, which
could name another file.

Settings shows the engine as a read-only row: **Engine: Cortex (musl)**.

## Limitations

- arm64 only (the app ships `arm64-v8a` only).
- Dynamic musl programs are covered. Go 1.19+ programs (static ones and
  musl-linked dynamic ones such as Alpine's own `go` tool) and static C, C++
  and Rust programs are patched with the vendored gosys trampoline, which maps
  their paths and answers `/proc/self/exe`. A Go program that has no room for
  it in its file gets the code from the exec runner's memory (see "Runtime").
  For a static C/C++/Rust program
  only the call sites gosys recognises are mapped (`mov x8, #nr` or
  `mov x8, xN` followed by `svc #0`), as many as fit in the padding between
  its segments: the blocked system calls among the remaining sites get the
  seccomp patch, and the others stay raw. A static program whose segments
  leave no room for the code gets none: its `execve()` calls are routed through
  the exec runner (see "Runtime"), the blocked calls among its raw sites get
  the seccomp patch, and the rest stays raw. No hook is loaded into such a
  program, so it also sees the app's real uid and the real file owners.
- Android's seccomp filter still applies. The hook has Cortex's SIGSYS handler
  for C programs, and the gosys code answers the same blocked system calls
  itself for Go programs (whose runtime takes over SIGSYS): the set*id family
  succeeds synthetically, `faccessat2`/`fchmodat2`/`openat2` return `ENOSYS`
  so Go falls back to the plain calls. A program that makes other raw
  syscalls without going through libc or gosys can still be stopped by the
  kernel.
- System calls that bypass both the hook and gosys see the host: the inline
  assembly of a dynamic program, for the calls the in-memory patch does not
  map (those that take no path), or the unmapped sites of a static one. A raw
  `getcwd` answers the backing app path from such a site only. Calls through
  libc, the patched sites of a dynamic program and the gosys code answer the
  guest path. The bash prompt strips `CORTEX_ROOT` from what it shows.
- File ownership is emulated, as in Cortex. There is no real `mount`,
  systemd, or kernel module support.
- What `/proc` says of a process follows the ids it presents: the owner of its
  directory, and the `Uid`, `Gid` and `Groups` lines of its status file, as
  `ps`, `top` and `pgrep -u` read them. A process that changes its ids in
  memory (`setuid()`) and starts no other program is shown as it was started;
  the programs it starts carry the new ids.
- POSIX message queues (`mq_open()`) are not handled.
