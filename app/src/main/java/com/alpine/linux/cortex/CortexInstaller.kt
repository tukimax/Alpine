package com.alpine.linux.cortex

import android.content.Context
import android.system.Os
import android.util.Log
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Paths
import java.nio.file.StandardCopyOption

/**
 * The Cortex engine: Alpine's own musl programs run directly on Android's
 * kernel with a preloaded path-mapping library.
 *
 * Both native pieces are built on GitHub Actions by
 * `tools/build-cortex-musl.sh`:
 *
 *  - `assets/cortex/libcortex-hook-musl-arm64.so`, copied into the rootfs and
 *    loaded with LD_PRELOAD by Alpine's own ld-musl;
 *  - `lib/arm64-v8a/libcortex-exec.so`, executed from nativeLibraryDir so the
 *    kernel can start aarch64 ELFs that live in writable app storage (W^X on
 *    Android 10+).
 *
 * When either piece is missing (for example a local build without the musl
 * toolchain), [ensure] returns null and SessionLauncher reports an error; there
 * is no other engine.
 */
object CortexInstaller {
    private const val TAG = "CortexInstaller"
    private const val HOOK_ASSET = "cortex/libcortex-hook-musl-arm64.so"
    private const val HOOK_NAME = "libcortex-hook.so"
    const val RUNNER_NAME = "libcortex-exec.so"

    /** Alpine's loader. `libc.musl-*` is the same ELF on some builds. */
    private val LOADER_NAMES = listOf(
        "lib/ld-musl-aarch64.so.1",
        "lib/libc.musl-aarch64.so.1",
    )

    /**
     * Android mounts that must stay absolute; everything else is a guest path.
     * Keep in sync with the hook's is_android_host_path() (hook/paths.c) and
     * is_host_path() (gosys/gosys.c): tools/build-cortex-musl.sh fails when
     * the three lists differ. A directory listed there is left host-absolute
     * by the hook, so its links must be too — and one that is not (such as
     * "mnt", which the guest maps into the rootfs) must get the host-prefixed
     * targets the hook's readlink() hides again.
     */
    private val HOST_DIRS = setOf(
        "proc", "dev", "sys", "system", "system_ext", "apex", "vendor", "odm",
        "product", "data", "sdcard", "storage", "linkerconfig", "config",
        "oem", "d",
    )

    data class Ready(
        val hook: File,
        val runner: File,
        val loader: File,
    )

    /** Returns the paths of an installed engine, or null when the APK lacks it. */
    fun ensure(context: Context, rootfs: File): Ready? {
        val runner = File(context.applicationInfo.nativeLibraryDir, RUNNER_NAME)
        if (!runner.isFile) {
            Log.w(TAG, "Cortex runner missing: $runner")
            return null
        }
        if (!runner.canExecute()) runner.setExecutable(true, false)
        if (!runner.canExecute()) {
            Log.w(TAG, "Cortex runner is not executable: $runner")
            return null
        }

        val loader = LOADER_NAMES.map { File(rootfs, it) }.firstOrNull { it.isFile }
        if (loader == null) {
            Log.w(TAG, "Alpine loader (ld-musl-aarch64.so.1) not found in $rootfs")
            return null
        }
        if (!File(rootfs, "bin/busybox").isFile) {
            Log.w(TAG, "rootfs has no /bin/busybox: $rootfs")
            return null
        }

        val hook = File(rootfs, "usr/lib/$HOOK_NAME")
        val hookDir = hook.parentFile ?: return null
        if (!hookDir.isDirectory && !hookDir.mkdirs()) {
            Log.w(TAG, "cannot create ${hookDir.absolutePath}")
            return null
        }
        // The hook maps /dev/shm here.
        File(rootfs, "tmp/shm").mkdirs()
        if (!installHook(context, hook)) return null

        return Ready(hook, runner, loader)
    }

    /**
     * Alpine's minirootfs contains hundreds of symlinks such as
     * `/bin/sh -> /bin/busybox`. The kernel would resolve those against
     * Android's root, not the rootfs. Store internal targets with the host
     * rootfs prefix instead, as the hook's own symlink() does; the hook's
     * readlink() strips the prefix, so guest programs still see `/bin/busybox`.
     * Links to /proc, /dev and the like stay absolute.
     *
     * This also repairs rootfs trees written by older beta builds, which used
     * relative targets that broke when a parent directory was itself a link.
     *
     * A full walk of the rootfs is only needed after the package set changed:
     * links the guest makes are normalized by the hook's symlink() itself, and
     * the minirootfs links were normalized at install. The marker records the
     * apk database's size and mtime, so a session normally starts with one
     * stat; the walk runs again after "apk add" and friends (or when a new app
     * version raises [NORMALIZE_VERSION] because the rules changed). Walking
     * the tree every session made "New session" lag on a grown rootfs.
     */
    private const val NORMALIZE_VERSION = "2"
    private const val NORMALIZE_MARKER = "etc/.alpine-normalized"

    fun normalizeSymlinks(rootfs: File) {
        val marker = File(rootfs, NORMALIZE_MARKER)
        val stamp = try {
            val st = Os.lstat(File(rootfs, "lib/apk/db/installed").absolutePath)
            "${st.st_mtime}:${st.st_size}"
        } catch (e: Exception) {
            "no-db"
        }
        val expected = "$NORMALIZE_VERSION $stamp\n"
        if (marker.exists() && runCatching { marker.readText() }.getOrNull() == expected) return
        val started = System.currentTimeMillis()

        val root = rootfs.toPath().toAbsolutePath().normalize()
        val rootString = root.toString()
        var fixed = 0
        // A lean readdir recursion: Files.walk()'s stream is much slower on app
        // storage, and one NOFOLLOW attribute read per entry tells whether it is
        // a directory to descend into, a link to fix, or neither.
        val stack = ArrayDeque<File>()
        stack.addLast(rootfs)
        while (stack.isNotEmpty()) {
            val dir = stack.removeLast()
            val entries = try {
                dir.listFiles()
            } catch (e: Exception) {
                continue
            } ?: continue
            for (entry in entries) {
                val attrs = try {
                    Files.readAttributes(entry.toPath(), java.nio.file.attribute.BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                } catch (e: Exception) {
                    continue
                }
                if (attrs.isDirectory) {
                    stack.addLast(entry)
                    continue
                }
                if (!attrs.isSymbolicLink) continue
                val link = entry.toPath()
                try {
                    val target = Files.readSymbolicLink(link)
                    val targetString = target.toString()
                    val parent = link.parent ?: continue

                    // Resolve the target to a path inside the rootfs, whether
                    // it is /bin/busybox, $ROOT/bin/busybox or ../bin/busybox.
                    val hostPath = when {
                        target.isAbsolute && targetString.startsWith("$rootString/") ->
                            Paths.get(targetString).normalize()
                        target.isAbsolute ->
                            root.resolve(targetString.removePrefix("/")).normalize()
                        else -> parent.resolve(target).normalize()
                    }
                    if (hostPath == root || hostPath == link || !hostPath.startsWith(root)) continue

                    val guestPath = Paths.get("/").resolve(root.relativize(hostPath)).normalize()
                    if (guestPath == Paths.get("/")) continue

                    val first = guestPath.toString().removePrefix("/").substringBefore('/')
                    val newTarget = if (first.isEmpty() || first in HOST_DIRS) {
                        // Android mounts must resolve on the host.
                        guestPath
                    } else {
                        // The hook's readlink() strips this prefix again.
                        hostPath
                    }
                    if (newTarget == target) continue
                    fixed++

                    // Rename over the old link, so a concurrent reader never
                    // sees a missing path.
                    val tmp = link.resolveSibling(".cortex-link-${System.nanoTime()}")
                    Files.createSymbolicLink(tmp, newTarget)
                    try {
                        Files.move(tmp, link, StandardCopyOption.REPLACE_EXISTING)
                    } catch (e: Exception) {
                        Files.deleteIfExists(tmp)
                        Files.delete(link)
                        Files.createSymbolicLink(link, newTarget)
                    }
                } catch (e: Exception) {
                    Log.w(TAG, "cannot normalize symlink $link: ${e.message}")
                }
            }
        }

        // The marker last: a walk that was cut short simply runs again.
        try {
            marker.parentFile?.mkdirs()
            marker.writeText(expected)
        } catch (e: Exception) {
            Log.w(TAG, "cannot write ${marker.absolutePath}: ${e.message}")
        }
        Log.i(TAG, "Normalized $fixed symlinks in ${System.currentTimeMillis() - started} ms")
    }

    /**
     * The hook is small (about 250 KB) and copying it on each session makes an
     * app update pick up a new build without a separate version marker.
     */
    private fun installHook(context: Context, hook: File): Boolean {
        val dir = hook.parentFile ?: return false
        val tmp = try {
            File.createTempFile(".libcortex-hook-", ".tmp", dir)
        } catch (e: IOException) {
            Log.w(TAG, "cannot create temporary hook file", e)
            return false
        }
        return try {
            context.assets.open(HOOK_ASSET).use { input ->
                tmp.outputStream().buffered().use { output -> input.copyTo(output) }
            }
            tmp.setReadable(true, false)
            tmp.setExecutable(false, false)
            if (!tmp.renameTo(hook)) {
                // renameTo() does not replace an existing file on every filesystem.
                hook.delete()
                if (!tmp.renameTo(hook)) throw IOException("cannot replace $hook")
            }
            true
        } catch (e: IOException) {
            Log.w(TAG, "Cortex hook unavailable: ${e.message}")
            false
        } finally {
            tmp.delete()
        }
    }
}
