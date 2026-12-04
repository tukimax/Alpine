# Generated Cortex assets

`libcortex-hook-musl-arm64.so` is built by `tools/build-cortex-musl.sh` on
GitHub Actions and placed here before the Gradle build. It is intentionally not
committed: the beta branch always compiles the hook from `app/src/main/cpp/cortex`.

A local build without the musl toolchain will not contain this file; a session
then fails with "Cortex engine is missing from this APK". There is no proot
fallback.
