# Cortex hook, musl/Alpine port (beta)

Vendored from [ssfuisu/cortex](https://github.com/ssfuisu/cortex) at
`v1.29.1` (`8f0c2c9408738c95c31bb5fcf73a4d419f15b054`), Apache-2.0, with
`hook/posix_shm.c` and parts of `hook/paths.c`, `hook/files.c` and `hook/net.c`
from `v1.29.4` (`ef070fc63b17a51c4419568af5e2350e3efe4d52`).
See `LICENSE` in this directory for the upstream license.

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

The parts of upstream that only serve a Debian/Ubuntu rootfs are not kept:

- the environment defaults of its package tools (`DPKG_DEB_THREADS_MAX`,
  `DEBIAN_FRONTEND`, `DEBCONF_*`, `XZ_OPT`, `XZ_DEFAULTS`) and the glibc-only
  `GLIBC_TUNABLES` and `LOCPATH`;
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
  `tools/build-cortex-musl.sh` checks against each other before every build.

Upstream's host-test build of the hook (`CORTEX_HOST_TEST`) is not kept either:
the hook is exercised in the app.

Taken from upstream `v1.29.4`:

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

Not taken from `v1.29.4`: the built-in table of network services (the rootfs
has `/etc/services`), the `lseek64`/`fseeko64` aliases (musl exports neither),
the fallback for a refused `close_range` (musl has no
`posix_spawn_file_actions_addclosefrom_np`), and the start-up for programs that
load their own loader (the NDK's host tools only).

The shared object is **not** committed. `tools/build-cortex-musl.sh` builds it
on GitHub Actions with a pinned aarch64 musl cross toolchain, and CI places it
at `app/src/main/assets/cortex/libcortex-hook-musl-arm64.so` before Gradle.
`cortex-exec.c` is built into `app/src/main/jniLibs/arm64-v8a/libcortex-exec.so`
by the same script.

Limitations: arm64 only. Static Go 1.19+ and static C/C++/Rust programs are
path-mapped through gosys (see "Limitations" in `docs/CORTEX-MUSL.md` for what
that does not cover). Android's kernel/seccomp rules still apply. There is no
proot fallback: a build without these artifacts refuses to start a session
with a clear error.
