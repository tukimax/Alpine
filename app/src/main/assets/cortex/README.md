# Cortex engine

`libcortex-hook-musl-arm64.so` is built from `app/src/main/cpp/cortex` by
`tools/build-cortex-musl.sh` on an aarch64 Alpine host (`CORTEX_CC=gcc`), and
committed here with `libcortex-exec.so` in `app/src/main/jniLibs/arm64-v8a/`
and `engine.stamp`, which records the engine sources both were built from. The
workflows do not build them: `tools/check-cortex-musl.sh` checks that they are
there and belong to the sources of the commit.

After a change of the engine's sources, build again and commit all three. An
APK built without the hook starts no session: "Cortex engine is missing from
this APK". There is no proot fallback.
