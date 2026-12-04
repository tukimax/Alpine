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

Building stays on GitHub Actions; no prebuilt `.so` is committed.

- `.github/workflows/cortex-musl.yml` — builds the musl hook and the runner,
  then uploads the engine artifact used by the APK workflows.
- `.github/workflows/build.yml` — builds the unsigned beta APK on every push
  to `beta`; it builds the musl engine first.
- `.github/workflows/release.yml` — signed beta APK on demand.

The toolchain is the pinned Bootlin `aarch64--musl--stable-2026.08-1`
(aarch64 musl, GCC 15.3), cached by Actions. `patchelf` retargets the Bootlin
toolchain's `NEEDED: libc.so` to Alpine's `libc.musl-aarch64.so.1`.
`tools/build-gosys-musl.sh` also builds the freestanding gosys trampoline blob
with the same compiler; the hook includes it, so Go programs get path mapping.
The blob header is generated and not committed.

Local build on an aarch64 Alpine host (no qemu needed — the runner and the
rootfs programs execute natively):

```sh
apk add build-base
CORTEX_CC=gcc tools/build-cortex-musl.sh
```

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

If a local build lacks the native pieces, the session fails with
"Cortex engine is missing from this APK" instead of using another engine.

When DNS cannot answer, the hook's fallback resolver answers
`*.alpinelinux.org` with the mirror CDN's fixed addresses, so `apk` still
reaches its repository (the upstream Ubuntu port kept archive.ubuntu.com and
deb.debian.org there for `apt`; those are gone from this build).

The `CORTEX_BUN` marker is a property of a bun binary itself: it is added for
one when it starts and is not passed on to the programs it starts, so a bun
binary's children and grandchildren keep the real host paths in getcwd() and
the /proc/self/fd/N readlinks unless they are bun binaries themselves.
Programs patched by an older hook build that mistook aarch64 syscall 80
(fstat) for fchmodat (53) still run: the trap handler answers their trapped
fstat sites with the plain call.

Before every session the rootfs links are rewritten to host-absolute targets
(the hook's `readlink()` hides the prefix from guest programs). PATH puts
`/sbin` before `/usr/sbin` and `/usr/bin` before `/bin`, because the Alpine
3.24 rootfs contains duplicate binaries (notably `apk` and `nano`) and only the
first copy works through the hook.

Settings shows the engine as a read-only row: **Engine: Cortex (musl)**.

## Limitations

- arm64 only (the app ships `arm64-v8a` only).
- Dynamic musl programs are covered, and Go 1.19+ programs — static ones and
  musl-linked dynamic ones such as Alpine's own `go` tool — are patched with
  the vendored gosys trampoline, which maps their paths and answers
  `/proc/self/exe`. Static C/C++/Rust programs still get only the seccomp
  patch, not path mapping.
- Android's seccomp filter still applies. The hook has Cortex's SIGSYS handler
  for C programs, and the gosys code answers the same blocked system calls
  itself for Go programs (whose runtime takes over SIGSYS): the set*id family
  succeeds synthetically, `faccessat2`/`fchmodat2`/`openat2` return `ENOSYS`
  so Go falls back to the plain calls. A program that makes other raw
  syscalls without going through libc or gosys can still be stopped by the
  kernel.
- `getcwd()` and `/proc/self/exe` expose the backing app path in some cases
  (the gosys-patched Go programs answer their own path). The bash prompt
  strips `CORTEX_ROOT`, but tools that read those paths see the host path.
- File ownership is emulated, as in Cortex. There is no real `mount`,
  systemd, or kernel module support.
