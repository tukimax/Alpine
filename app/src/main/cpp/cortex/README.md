# Cortex hook, musl/Alpine port (beta)

Vendored from [ssfuisu/cortex](https://github.com/ssfuisu/cortex) at
`v1.30.11` (`c3d3f4a10c046fd6c834c772b97f7578b46a04a0`), Apache-2.0. (The
copies before were `v1.29.1`, `8f0c2c9408738c95c31bb5fcf73a4d419f15b054`, with
parts of `v1.29.4`, and `v1.30.7`,
`47190a58589dd6b774296a819ad738d71b2add84`.) See `LICENSE` in this directory
for the upstream license.

The upstream library targets Ubuntu/glibc. This copy is built against musl and
has small portability changes:

- musl has no `dlmopen()`, `dlinfo()`, `Dl_serinfo`, `__rlimit_resource_t`,
  `struct stat64` on LP64, or glibc's `__xstat*` compatibility symbols; the
  glibc-only pieces are compiled out or replaced.
- The dynamic-linker search knows `ld-musl-aarch64.so.1` and
  `ld-musl-armhf.so.1`.
- `ldso_search_dirs()` uses `LD_LIBRARY_PATH` on musl instead of glibc's
  `dlinfo(RTLD_DI_SERINFO)`.
- `__chk_fail` is provided by the hook because musl's fortify headers use it
  without exporting it.
- `recvmmsg()` follows musl's `unsigned int flags` prototype.
- The freestanding gosys blob is built by `tools/build-gosys-musl.sh` and
  included, so static Go 1.19+ and static C/C++/Rust programs get path mapping.
- `localhost` and the names under `.localhost` are answered by the hook:
  `127.0.0.1`, then `::1`, with the C library's socket types and errors.
  Android's `/etc/hosts` names `::1` `ip6-localhost` only, so the IPv6 answers
  and every other spelling of the name used to come from whatever a public
  DNS server answered.
- The library is linked with `-Bsymbolic-functions`, as upstream's is since
  `v1.29.4.1`: its calls to its own functions go straight to them, never to a
  function of the same name in the program.

The parts of upstream that only serve a Debian/Ubuntu rootfs, a glibc rootfs or
the desktop are not kept:

- the environment defaults of its package tools (`DPKG_DEB_THREADS_MAX`,
  `DEBIAN_FRONTEND`, `DEBCONF_*`, `XZ_OPT`, `XZ_DEFAULTS`) and the glibc-only
  `GLIBC_TUNABLES`, `LOCPATH` and `GCONV_PATH`;
- the stubs for Debian's package-maintenance helpers (`policy-rc.d`,
  `start-stop-daemon`, `ldconfig`/`ldconfig.real`, and the `mountpoint` special
  case: Alpine's own `ldconfig` is a no-op script already). The `systemd-*`,
  `mandb`, `update-*-database` and `install-info` stubs stay: they are about
  what Android forbids, not about the distribution;
- the `/etc/ld.so.conf` and `ld.so.cache` handling, which musl has no use for;
- the multiarch and `systemd` library directories (`k_rootfs_lib_dirs` is
  `/lib`, `/usr/lib`, `/usr/local/lib`);
- the `/etc/alternatives` normalization of `readlink()`;
- `rt_sigaction()`, `__libc_sigaction()` and `rt_sigprocmask()`, which musl
  does not export, so nothing built against it can reach them;
- `/su` and `/sbin/su` as paths of Android's own, which upstream leaves to a
  rooted device's `su`. The app is for unrooted ones, so the rule is the one
  list of Android's top-level names: `is_android_host_path()` here,
  `is_host_path()` in gosys, and `HOST_DIRS` in the app, which
  `tools/build-cortex-musl.sh` checks against each other before every build;
- `hook/termios.c` (`v1.29.2`): glibc 2.42 and newer ask the kernel for
  `TCGETS2`, which Android's SELinux refuses on a pty; musl asks `TCGETS`;
- upstream's `glob()` (`v1.30.9`, `hook/fileops.c`): it hands the C library's
  own `glob()` this library's `opendir()`, `stat()` and so on with
  `GLOB_ALTDIRFUNC`, whose function pointers are in glibc's `glob_t`; musl's
  `glob_t` has none of them. This port keeps its own `glob()` in
  `hook/files.c`: it rewrites the pattern into the rootfs and takes the rootfs
  path off the matches;
- the desktop's Firefox settings (`v1.30.8`, `cortex-desktop.sh`);
- the built-in table of network services (`v1.29.4`): the rootfs has
  `/etc/services`, which the hook reads for `getservbyname()` and
  `getaddrinfo()`, as it reads the rootfs's `/etc/hosts` and `/etc/protocols`
  (the C library reads Android's from inside itself, where the hook's path
  mapping does not reach);
- the `lseek64`/`fseeko64` aliases (musl exports neither) and the fallback for
  a refused `close_range` (musl has no
  `posix_spawn_file_actions_addclosefrom_np`);
- the desktop's terminal bridge and its scripts, which this app, being
  headless, has no use for: `cortex-pty.c` (with the vendored zstd decoder),
  the `bwrap` stand-in (`v1.29.3`), the `libatomic1` overlay (`v1.30.2`), the
  `sudo`/`su` and `systemctl` scripts (`v1.30.3`, `v1.30.5`) and the session
  bus (`v1.30.5`, `v1.30.7`).

Upstream's host-test build of the hook (`CORTEX_HOST_TEST`) is not kept either:
the hook is exercised in the app, by `tools/test-cortex-musl.sh`.

## Where this port goes its own way

**The exec runner (`cortex-exec.c`) starts programs the Alpine way.** Upstream's
command line is kept (`--preload HOOK --library-path DIRS -- NAME -- PROGRAM
ARG...`, the name the program is started under after `--argv0`), with Alpine's
names in it: the loader is `lib/ld-musl-aarch64.so.1` (else
`lib/libc.musl-aarch64.so.1`), the library directories are `lib`, `usr/lib` and
`usr/local/lib`, and the shell that gives the program its `argv[0]` is bash
(`exec -a "$0" -- "$@"`), else BusyBox's sh when the rootfs has no bash. A `--`
ends the loader's options, as everywhere a loader is started here (see "Runtime"
in `docs/CORTEX-MUSL.md`). The runner a program is started through is the one
its environment names (`CORTEX_EXEC_RUNNER`, which the hook writes into the
environment of every program: after an update of the app it is another file
than the one a program patched before carries, upstream #102), else the one the
kernel started.

**The runner does not patch the system calls of a static program in memory**
(upstream `v1.30.7`, #103, #104, #107: the paths, the set*id calls and the stubs
of static glibc and Rust programs). In this port a static program gets the
gosys code from the hook at its file before it starts (`hook/go_programs.c`),
which maps its paths, answers the calls Android kills for and starts programs
itself; and every dynamic program has the hook loaded, as the hook is built
against the rootfs's own C library. The runner keeps three things of that work:
the `execve()` calls of a static program that had no room for the gosys code,
which the hook records in an extended attribute of the file and the runner
routes (`exec_sites.h`, `user.cortex.execsites`, upstream #99); the loading of
`libc_musl.so` for a program that starts its own loader (the NDK's musl tools,
relinterp, upstream #90); and, for a Go program whose segments leave no room
for the gosys code in its file (agy, a cgo binary: eight bytes between two of
its segments), the code itself, from the runner's memory: the runner embeds the
same blob as the hook (`gosys/gosys_blob.h`), puts it in a hole of the program's
image within reach of `Syscall6`, and makes that call branch to it as the patch
of a file would. Nothing is written to the file, and it is done again at each
start. The system calls with a path that a tool of the NDK makes itself are not
routed here.

**Programs that make system calls of their own** (those made with Bun: bun
itself and the single files `bun build --compile` makes, opencode among them;
Rust programs that use rustix). This port's first design changed the traps in
the program's file (`brk #0x3e8`, answered by a SIGTRAP handler, with the
`CORTEX_BUN` marker in the environment); it is replaced by upstream's
(`v1.30.6` to `v1.30.8`, `hook/bun_syscalls.c`): in memory only, the `svc #0` of
the calls that take a path become branches to stubs that map the path, where
they are is kept in an extended attribute of the file (`user.cortex.rawsvc`,
site list "CRS2"), a library `dlopen()` loads later is prepared the same way
(the native modules of Node and Bun), and the program then sees the guest paths
in `getcwd()`, `/proc/self/cwd` and the `/proc/self/fd/N` links. A file the
program makes through such a call is the user's (`fstat`, `newfstatat`, `statx`
of the program's own code show it so: Bun refused its own `bun-node` directory
as root's). `CORTEX_RAW_PATHS=0` leaves every program as it is. A program that
the first design had changed (a user's opencode: 328 traps in its file) is set
right at its next start: the traps that were path calls are the stubs' sites
again, the others get their `svc #0` back, and the file gets all of them back
(this port's own part of that file).

**Kept from this port, beyond upstream**: the marker of a patched static
program names the rootfs and the runner (`static_marker()`, the format the
installed hook wrote), so a program is prepared again when either changes; the
room for the gosys code is taken only where its last 16 KB page ends before the
next segment (`go_find_cave()`), so that a kernel with 16 KB pages never maps
the two as one (upstream, for a cgo binary linked by the system's linker, #101,
also takes a room that ends before the 64 KB page the next segment lies in,
when that segment does not start on a 16 KB page of its own: that second case
is left out here); the far connection of a big Go program (#112) keeps this
port's thunk (`mov x17, x30; bl entry; mov x30, x17; ...`), with the two loads
of `Syscall6` and an indirect jump back in its far form; `real_exe_from_cmdline()`
reads this port's command line (`--argv0 NAME -- PROGRAM`: the `--` that aligns
the entry stack); and the hook's presentation of `/proc/PID/cmdline`
(`hook/files.c`) stays as it was, as the fallback for a program whose argument
area is not rewritten (below); `scandirat()` has a fallback of its own where
musl does not export it (through the hook's `scandir()`).

**Fixed on the way, by the checks below**:

- gosys: `getcwd()` answers the guest path, and ERANGE is decided on that path,
  not on the longer one behind it; a program started with an environment of its
  own (`exec.Command(...).Env`) gets `CORTEX_EXEC_RUNNER` in it too, else the
  program it starts is refused by the kernel; `execve("/proc/self/exe")` starts
  the program itself again (it used to start the shell that runs it).
- `hook/go_programs.c`: the sites of a patch are found by where they branch to,
  not by the size of the blob of the day; a static Rust or C program whose
  patch was undone is patched again, not left with none; and a program that an
  earlier build left with branches into the emptied room of its cave (its
  `rust_undo()` looked for its thunks with the size of the blob that was
  current) is repaired at its next start (`rust_repair_lost_sites()`).
- A branch that such a repair or an undo makes a `svc #0` again has to stand
  where the system call of a site was: a load of x8 with its number within the
  16 instructions before, and nothing between that ends such a window
  (`rust_is_site_branch()`). The first form took every word of an executable
  segment that read as a `b` or `bl` into the gap after a segment, and the
  repair ran for every static program it saw: agy (316 MB, without the note
  that says Go) lost 83 words of its Go type tables that way and died in
  protobuf's descriptor database.
- A Go program is known by `Syscall6` as well as by its note
  (`go_is_go_by_code()`): a cgo binary built and stripped without the note took
  the way of a static Rust or C program. One that gets no gosys code, for want
  of room, gets the seccomp patch and the record of its `execve()` calls like
  any static program (for the C library linked into it).
- the seccomp patch of a static program (`a64_patch_seccomp_syscalls_lim()`)
  reads a call site only when it lies entirely in the segment.
- `tools/build-cortex-musl.sh`: a `readelf ... | grep -q` check failed by chance
  under `pipefail` (SIGPIPE to readelf).

Taken from upstream `v1.29.4` before this update (and in the merged text now):

- `hook/posix_shm.c`: `shm_open()`, `sem_open()` and their kin, as files of the
  rootfs's `tmp/shm`. musl opens `/dev/shm/...` from inside itself, where the
  hook's path mapping does not reach, and Android has no `/dev/shm`, so every
  one of them failed with ENOENT (Python's `multiprocessing` at its first lock).
- `hook/paths.c`: a guest path whose rootfs path does not fit in the caller's
  buffer is refused with ENAMETOOLONG. It used to be cut short, to the name of
  another file.
- `hook/files.c`: a process's `/proc` directory and the `Uid`, `Gid` and
  `Groups` lines of its status file give the ids the process presents, and the
  made `/proc` files (`stat`, `loadavg`, `uptime`, `vmstat`) are made again on a
  rewind, with the descriptor bookkeeping that needs in `hook/net.c` (and,
  beyond upstream, for a copy made with `fcntl(F_DUPFD...)` in
  `hook/memfd_locks.c`: Python's `os.dup()` makes copies that way).

## What came with the update to `v1.30.7` (engine side)

The tree is upstream's text now, with the changes of all the releases in
between; some of them this port had made on its own before (`getifaddrs()`,
`openat2()`, both spellings of the app's storage, the made `/proc` files). What
the copy before did not do, as the checks of `tools/tests` show (34 of them
failed with the installed engine and pass now):

- programs that make system calls of their own see the guest paths (`v1.30.6`,
  #100), and a static program without room for the gosys code starts others
  through the runner (`v1.30.5`, #99): both told above;
- `/..` is `/` (`v1.30.3`), and a relative path that climbs past the root with
  `..` ends at the root (`v1.30.5`, #98: node-gyp, make);
- `/proc/PID/exe` of another program of the rootfs names that program, not the
  runner (`v1.30.7`, #108), and `execve("/proc/self/exe")` starts the same
  program again;
- `posix_spawn`/`execvpe` find a program in `PATH` as execvp does (they pass
  over one that cannot be run, an empty `PATH` entry is the working directory),
  and a script without a shebang: `execvp()` and `execvpe()` run it with
  `/bin/sh`, `execve()` and `posix_spawnp()` answer ENOEXEC (`v1.30.3`);
- `link()` answers EEXIST for a name that is there and leaves it, and `link()`
  of a symlink makes a symlink to the same target;
- `faccessat()` of a made `/proc` file with W_OK is refused;
- `openat2()` with `RESOLVE_BENEATH` stays beneath its directory and refuses to
  climb out; where the kernel has no `openat2()` (before 5.6) the call is
  emulated: with `RESOLVE_*` flags by a walk of the components (the new file
  `hook/openat2_walk.c`), else by `openat()`. GNU tar 1.35, which has no
  fallback of its own, extracts on those kernels (`v1.29.2`, #84);
- a datagram to a named Unix socket of the rootfs's `/tmp` (`sendto()`), and
  `sem_open()` of a name opened again gives the same mapping (`v1.30.3`);
- gosys: `getcwd()`, `execve()` of a program of the rootfs, of a script and of
  a name without a slash, and a program started with an environment of its own.

Also in the merged text, without a check of its own here: the Go toolchain
finds the runner after an update of the app (`v1.30.7`, #102), cgo Go binaries
are detected and given the gosys code (#101, #105), and the review of `v1.30.3`
(`renameat2(RENAME_NOREPLACE)`, `lckpwdf`, inotify on a file that is not there
yet, the DNS redirect table, `atfork`, the zstd setting call that called itself
endlessly, the owner of the home folder).

## What came with the update to `v1.30.11` (engine side)

- `v1.30.8`: a library `dlopen()` loads later (Rolldown's native module, Node's
  and Bun's `.node` modules) has the system calls of its own code mapped as the
  program's are (#109); the owner a file made by a user's process shows through
  those calls is the user's; `hook/bun_syscalls.c` looks through the code
  segments one by one: a program with a hole between two of them (PHP, #110)
  does not crash. 32-bit ARM (armeabi-v7a): the old system calls Android
  refuses an app are made again as bionic makes them (`hook/syscalls.c`,
  `hook/signals.c`); this app is arm64 only, the code is here unused.
- `v1.30.9`: `remove()`, `nftw()` and `ftw()` of the C library walk the rootfs
  with the paths asked for (Java's `File.delete()`, Gradle, #113; #114), and so
  do `get_current_dir_name()`, `getwd()`, `pathconf()`, `scandirat()` and the
  system calls by number through `syscall()` (`SYS_openat`, `SYS_newfstatat`,
  ... the paths of their arguments are mapped, `hook/privileged.c`); a Go
  program is also known by the build information in its data segment (a cgo
  binary without the Go note, #112), and a Go program whose code is too big for
  a branch to reach the added code (Antigravity, 330 MB) gets it through an
  indirect jump: `adrp x16 / add x16 / br x16` at the call and the thunk far
  away (#112). The runner of this tree also reads the program headers of a
  program that keeps them in none of its segments.
- `v1.30.10`: a program's command line in `/proc/PID/cmdline` is its own
  (`sleep 300`), not the loader's: the hook moves the program's arguments to the
  start of the kernel's argument area and clears the rest (#116; this port's
  presentation of reads of that file stays as the fallback, and
  `CORTEX_NO_CMDLINE_REWRITE=1` leaves the loader's); programs are named for
  the name they were started as (#115: this port already did so); a file of the
  app's storage that is neither a program nor a `#!` script answers ENOEXEC
  for `execve()` and `posix_spawn()` as Linux does, and `posix_spawnp()` runs it
  with `/bin/sh` (#117: the Alpine port answered ENOEXEC for `posix_spawnp()`
  before).
- `v1.30.11`: the room for the gosys code of a Go program is the first 64-byte
  aligned zeros in the gap that hold it: ELF metadata at the start of the
  padding (`.comment`, `.shstrtab`, section headers: Antigravity, #118) stays as
  it is and the segment is made to reach over it (the undo restores the file
  byte for byte).

`tools/test-cortex-musl.sh` runs the checks with the installed hook and with
this tree's, and prints the ones that changed.

The shared object **is** committed, as the runner is: `tools/build-cortex-musl.sh`
builds it on an aarch64 Alpine host with gcc (`CORTEX_CC=gcc`) into
`app/src/main/assets/cortex/libcortex-hook-musl-arm64.so`, and
`cortex-exec.c` into `app/src/main/jniLibs/arm64-v8a/libcortex-exec.so`, with
`-mgeneral-regs-only`: the code a static program's `execve()` calls are sent to
keeps the general registers of the program only, so it must not use the vector
ones. The two are committed with `engine.stamp`, the sources they were built
from; the workflows build nothing and run `tools/check-cortex-musl.sh`, which
stops them when the sources changed without a rebuild.

Limitations: arm64 only. Static Go 1.19+ and static C/C++/Rust programs are
path-mapped through gosys (see "Limitations" in `docs/CORTEX-MUSL.md` for what
that does not cover). Android's kernel/seccomp rules still apply. There is no
proot fallback: a build without these artifacts refuses to start a session
with a clear error.
