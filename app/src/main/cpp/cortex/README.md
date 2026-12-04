# Cortex hook, musl/Alpine port (beta)

Vendored from [ssfuisu/cortex](https://github.com/ssfuisu/cortex) at
`v1.29.1` (`8f0c2c9408738c95c31bb5fcf73a4d419f15b054`), Apache-2.0.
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
  included, so static Go 1.19+ programs get path mapping.

The shared object is **not** committed. `tools/build-cortex-musl.sh` builds it
on GitHub Actions with a pinned aarch64 musl cross toolchain, and CI places it
at `app/src/main/assets/cortex/libcortex-hook-musl-arm64.so` before Gradle.
`cortex-exec.c` is built into `app/src/main/jniLibs/arm64-v8a/libcortex-exec.so`
by the same script.

Limitations: arm64 only; static Go 1.19+ is path-mapped through gosys, while
static C/C++/Rust only gets the seccomp patch. Android's kernel/seccomp rules
still apply. There is no proot fallback: a build without these artifacts
refuses to start a session with a clear error.
