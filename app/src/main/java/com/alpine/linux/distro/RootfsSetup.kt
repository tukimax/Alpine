package com.alpine.linux.distro

import android.system.Os
import android.util.Log
import com.alpine.linux.util.FileUtil
import java.io.File
import java.io.IOException

/**
 * Idempotent fixes applied to the rootfs before every session start, so a
 * damaged or hand-edited rootfs still boots. Repairs are logged; problems
 * that cannot be fixed here are logged as warnings.
 */
internal object RootfsSetup {
    private const val TAG = "RootfsSetup"

    /**
     * The guest always gets this fixed public DNS pair. Device DNS is never
     * used: it breaks when the network changes and VPN apps (NetGuard,
     * Blokada, ...) can inject resolver addresses (198.18.0.0/15) that only
     * work while their tunnel is up.
     */
    private val GUEST_DNS_SERVERS = listOf("8.8.8.8", "1.1.1.1")

    fun prepare(rootfs: File) {
        repairPasswd(rootfs)
        ensureSupplementaryGroups(rootfs)
        repairHosts(rootfs)
        val rootDir = File(rootfs, "root")
        if (!rootDir.exists() && rootDir.mkdirs()) Log.i(TAG, "Created /root")
        repairShell(rootfs)
        repairResolvConf(File(rootfs, "etc/resolv.conf"))
        prepareRuntimeDirectories(rootfs)
    }

    /**
     * Name of the passwd entry for the app's own uid. Programs without the hook (Go and
     * static ones) see themselves as that uid and need an entry for it. The name must not be
     * "root", which the file already has: with a second entry of that name, tools that
     * resolve an owner by name take the last one, so apk gave every file it installed the
     * app's uid — and the hook, recording each, filled its table of owners.
     */
    private const val APP_USER = "android"

    private fun repairPasswd(rootfs: File) {
        val uid = android.os.Process.myUid()
        val passwd = File(rootfs, "etc/passwd")
        val existing = try {
            if (passwd.isFile) passwd.readText() else ""
        } catch (e: IOException) {
            Log.w(TAG, "cannot read ${passwd.absolutePath}: ${e.message}")
            return
        }
        // Match the uid field specifically (name:passwd:uid:gid:...), not any
        // occurrence of the number in a foreign line.
        fun namesUid(line: String, name: String) =
            line.startsWith("$name:") && line.split(':').getOrNull(2) == uid.toString()

        val lines = if (existing.isEmpty()) emptyList() else existing.lines()
        if (lines.any { namesUid(it, APP_USER) }) return
        // A build before this name used "root" for the entry: it is renamed, not left as a
        // second user of that name.
        val renamed = lines.any { namesUid(it, "root") }
        val updated = if (renamed) {
            lines.map { if (namesUid(it, "root")) "$APP_USER:${it.substringAfter(':')}" else it }
        } else {
            lines + "$APP_USER:x:$uid:0:root:/root:/bin/sh"
        }
        try {
            passwd.parentFile?.mkdirs()
            writePasswd(passwd, updated.joinToString("\n") + "\n")
        } catch (e: Exception) {
            Log.w(TAG, "cannot write ${passwd.absolutePath}: ${e.message}")
            return
        }
        Log.i(TAG, if (renamed) "Renamed the passwd entry of uid $uid to $APP_USER" else "Added passwd entry for uid $uid")
    }

    /** Replaces the passwd file whole (a program may be reading it): by rename, or through a link. */
    private fun writePasswd(passwd: File, content: String) {
        if (FileUtil.isSymlink(passwd)) {
            passwd.writeText(content)
            return
        }
        val tmp = File(passwd.parentFile, ".passwd.${System.nanoTime()}")
        try {
            tmp.writeText(content)
            Os.chmod(tmp.absolutePath, 0x1A4) // 0644
            Os.rename(tmp.absolutePath, passwd.absolutePath)
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
    }

    private fun ensureSupplementaryGroups(rootfs: File) {
        val group = File(rootfs, "etc/group")
        group.parentFile?.mkdirs()
        val existingText = if (group.exists()) group.readText() else ""
        val existingNames = existingText.lineSequence()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith('#') }
            .map { it.substringBefore(':') }
            .toMutableSet()

        val baseGroups = listOf("root:x:0:root", "wheel:x:0:root", "inet:x:3003:", "everybody:x:9997:")
        val androidGroups = selfGroupIds().map { gid -> "android_$gid:x:$gid:" }
        val additions = (baseGroups + androidGroups).filter { existingNames.add(it.substringBefore(':')) }
        if (additions.isEmpty()) return

        val sb = StringBuilder(existingText)
        if (sb.isNotEmpty() && !sb.endsWith('\n')) sb.append('\n')
        additions.forEach { sb.append(it).append('\n') }
        group.writeText(sb.toString())
    }

    /** Supplementary group IDs of this process, from /proc/self/status. */
    private fun selfGroupIds(): List<Int> = try {
        File("/proc/self/status").readLines()
            .firstOrNull { it.startsWith("Groups:") }
            ?.removePrefix("Groups:")
            ?.trim()
            ?.split("\\s+".toRegex())
            ?.mapNotNull { it.toIntOrNull() }
            ?.filter { it > 0 }
            ?: emptyList()
    } catch (_: Exception) {
        emptyList()
    }

    private fun repairHosts(rootfs: File) {
        val hosts = File(rootfs, "etc/hosts")
        if (hosts.exists() && hosts.readText().contains("127.0.0.1")) return
        hosts.parentFile?.mkdirs()
        hosts.writeText("127.0.0.1 localhost\n::1 localhost\n")
        Log.i(TAG, "Created /etc/hosts")
    }

    /** Makes bin/sh usable, preferring a busybox symlink over a copy. */
    private fun repairShell(rootfs: File) {
        val busybox = File(rootfs, "bin/busybox")
        if (!busybox.exists()) {
            val binDir = File(rootfs, "bin")
            val contents = if (binDir.exists()) binDir.list()?.joinToString(", ") ?: "empty" else "missing"
            Log.w(TAG, "bin/busybox not found in rootfs; bin/: $contents")
            return
        }
        if (!busybox.canExecute()) {
            busybox.setExecutable(true, false)
            Log.i(TAG, "Made bin/busybox executable")
        }
        val sh = File(rootfs, "bin/sh")
        if (sh.exists() && sh.canExecute()) return
        sh.delete()
        try {
            Os.symlink("busybox", sh.absolutePath)
        } catch (_: Exception) {
            busybox.copyTo(sh, overwrite = true)
            sh.setExecutable(true, false)
            Log.i(TAG, "Copied bin/busybox -> bin/sh")
        }
        if (sh.canExecute()) Log.i(TAG, "bin/sh is now executable")
        else Log.w(TAG, "bin/sh still not executable")
    }

    /**
     * Rewrites [resolv] when it is missing/unreadable or its nameserver list
     * differs from [GUEST_DNS_SERVERS] (baked device DNS, VPN benchmark
     * ranges, loopback stubs, manual edits).
     */
    private fun repairResolvConf(resolv: File) {
        val nameservers = try {
            resolv.readLines().mapNotNull { line ->
                val trimmed = line.trim()
                if (trimmed.startsWith("nameserver")) trimmed.removePrefix("nameserver").trim() else null
            }
        } catch (_: Exception) {
            null
        }
        if (nameservers == GUEST_DNS_SERVERS) return
        resolv.parentFile?.mkdirs()
        // A symlink (e.g. -> /run/resolvconf/resolv.conf) must be removed
        // first so writeText below cannot follow it out of the rootfs.
        if (FileUtil.isSymlink(resolv)) resolv.delete()
        resolv.writeText(GUEST_DNS_SERVERS.joinToString("") { "nameserver $it\n" })
        Log.i(TAG, "Rebuilt etc/resolv.conf (fixed DNS)")
    }

    private fun prepareRuntimeDirectories(rootfs: File) {
        val tmp = File(rootfs, "tmp").apply { mkdirs() }
        // The Cortex hook maps guest /dev/shm to tmp/shm; 1777 like a normal /tmp.
        runCatching { Os.chmod(tmp.absolutePath, 0x3FF) } // 01777
        File(rootfs, "run/shm").mkdirs()
    }
}
