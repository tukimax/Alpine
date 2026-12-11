package com.alpine.linux.service

import android.content.Context
import android.util.Log
import com.alpine.linux.cortex.CortexInstaller
import com.alpine.linux.distro.Alpine
import com.alpine.linux.distro.RootfsSetup
import com.alpine.linux.prefs
import java.io.File
import java.util.TimeZone

/** Prepares the rootfs and the launch script for a new terminal session. */
internal class SessionLauncher(context: Context) {

    data class LaunchSpec(
        val executable: String,
        val workingDirectory: String,
        val arguments: Array<String>,
        val scrollbackRows: Int,
    )

    private val context = context.applicationContext

    /** Single shared launch script; rewritten atomically on every session start. */
    private val launchScript = File(this.context.filesDir, "launch.sh")

    /** Blocking file IO: call off the main thread. */
    fun prepare(): LaunchSpec {
        val rootfsDir = Alpine.rootfsDir(context).canonicalFile
        require(rootfsDir.exists()) { "Alpine rootfs not installed" }

        RootfsSetup.prepare(rootfsDir)
        writeShellConfigs(rootfsDir)

        // Alpine's /bin and /usr/bin links must point at the rootfs, not at
        // Android's /bin (the hook writes host paths and hides the prefix).
        // Do this before ensure() so a repaired loader/busybox is visible.
        CortexInstaller.normalizeSymlinks(rootfsDir)

        // Cortex is the only engine now. A build without the musl hook or the
        // runner fails here with a clear message instead of falling back.
        val cortex = CortexInstaller.ensure(context, rootfsDir)
            ?: throw IllegalStateException(
                "Cortex engine is missing from this APK; rebuild it with tools/build-cortex-musl.sh"
            )
        writeLaunchScript(rootfsDir, cortex)

        return LaunchSpec(
            executable = "/system/bin/sh",
            workingDirectory = context.filesDir.absolutePath,
            arguments = arrayOf("-c", launchScript.absolutePath),
            scrollbackRows = context.prefs.scrollbackRows,
        )
    }

    private fun writeLaunchScript(rootfsDir: File, cortex: CortexInstaller.Ready) {
        val script = cortexLaunchScript(rootfsDir, cortex)
        // Atomic replace: a running session's shell may still hold the old
        // script open while a new session rewrites it.
        val tmp = File(context.filesDir, "launch.sh.tmp")
        try {
            tmp.writeText(script)
            if (!tmp.renameTo(launchScript)) {
                launchScript.writeText(script)
                tmp.delete()
            }
        } catch (e: Exception) {
            tmp.delete()
            throw e
        }
        launchScript.setExecutable(true, false)
    }

    /**
     * Cortex: Alpine's musl programs run directly on the Android kernel.
     * The hook maps guest paths into the rootfs; cortex-exec maps the loader
     * from app storage even though Android 10+ forbids executing it directly.
     *
     * The loader is given host paths (not /usr/...): during preload it opens
     * libraries with raw system calls, before the hook can rewrite paths.
     */
    private fun cortexLaunchScript(rootfsDir: File, engine: CortexInstaller.Ready): String {
        val rootfs = rootfsDir.absolutePath
        val timezone = TimeZone.getDefault().id
        val libPath = "$rootfs/lib:$rootfs/usr/lib:$rootfs/usr/local/lib"
        return """#!/system/bin/sh
export CORTEX_ROOT="$rootfs"
export CORTEX_EXEC_RUNNER="${engine.runner.absolutePath}"
export CORTEX_EXEC_BIN="${engine.loader.absolutePath}"
export LD_PRELOAD="${engine.hook.absolutePath}"
export LD_LIBRARY_PATH="$libPath"
export HOME=/root
export USER=root
export LOGNAME=root
export SHELL=/bin/sh
export TERM=xterm-256color
export COLORTERM=truecolor
export LANG=C.UTF-8
export LC_ALL=C.UTF-8
export TZ="$timezone"
export TMPDIR="$rootfs/tmp"
export PATH=/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/usr/bin:/bin:/system/bin:/system/xbin
export ENV=/root/.startup
export UV_THREADPOOL_SIZE=$UV_THREADPOOL_SIZE
ulimit -n $ULIMIT_NOFILE 2>/dev/null
ulimit -u $ULIMIT_NPROC 2>/dev/null
cd "$rootfs/root" 2>/dev/null || cd /
# The trailing "--" keeps the shell's entry stack 16-byte aligned: musl leaves
# one hole per "--opt value" pair on the stack it hands the program, and a
# misaligned SP faults on some hardware when the entry reads [sp] directly.
exec "${engine.runner.absolutePath}" --library-path "$libPath" --argv0 sh -- "$rootfs/bin/busybox" -i
"""
    }

    private fun writeShellConfigs(rootfsDir: File) {
        try {
            val rootDir = File(rootfsDir, "root").apply { mkdirs() }
            writeBashrc(File(rootDir, ".bashrc"))
            writeIfChanged(File(rootDir, ".startup"), STARTUP_SCRIPT)
        } catch (e: Exception) {
            Log.w(TAG, "writeShellConfigs failed: ${e.message}")
        }
    }

    /**
     * Alpine's default shell is busybox sh and the minirootfs ships no
     * .bashrc; bash only exists once .startup has installed it, and sh never
     * reads .bashrc anyway. Alpine's customizations therefore live directly in
     * .bashrc inside a marked block that is refreshed in place on upgrade.
     * Anything outside the block (user edits) is preserved.
     */
    private fun writeBashrc(bashrc: File) {
        val existing = runCatching { bashrc.readText() }.getOrDefault("")
        val begin = existing.indexOf(BASHRC_BEGIN)
        val end = if (begin >= 0) existing.indexOf(BASHRC_END, begin) else -1
        val merged = when {
            begin >= 0 && end >= 0 ->
                existing.substring(0, begin) + BASHRC_BLOCK + existing.substring(end + BASHRC_END.length)
            existing.isBlank() -> BASHRC_BLOCK + "\n"
            existing.endsWith("\n") -> existing + BASHRC_BLOCK + "\n"
            else -> existing + "\n\n" + BASHRC_BLOCK + "\n"
        }
        if (merged != existing) bashrc.writeText(merged)
    }

    private fun writeIfChanged(file: File, content: String) {
        if (runCatching { file.readText() }.getOrNull() != content) file.writeText(content)
    }

    private companion object {
        const val TAG = "SessionLauncher"
        const val UV_THREADPOOL_SIZE = 16
        const val ULIMIT_NOFILE = 65536
        const val ULIMIT_NPROC = 65536

        const val BASHRC_BEGIN = "# >>> alpine >>>"
        const val BASHRC_END = "# <<< alpine <<<"

        const val BASHRC_BLOCK = """$BASHRC_BEGIN
export TERM=xterm-256color
stty erase ^? 2>/dev/null || true
export PATH=/usr/local/sbin:/usr/local/bin:/sbin:/usr/sbin:/usr/bin:/bin
shopt -s checkwinsize histappend
HISTSIZE=1000
HISTFILESIZE=2000
# getcwd() gives the guest path; show it with the home directory as "~". HOME may be
# the guest path (/root) or the real one (a program started by a bun binary inherits
# the real paths the hook gives bun), so the rootfs prefix is taken off both.
PROMPT_COMMAND='__alpine_pwd="${'$'}{PWD#"${'$'}CORTEX_ROOT"}"; [ -n "${'$'}__alpine_pwd" ] || __alpine_pwd=/; __alpine_home="${'$'}{HOME#"${'$'}CORTEX_ROOT"}"; [ -n "${'$'}__alpine_home" ] || __alpine_home=/; case "${'$'}__alpine_home" in /) ;; *) case "${'$'}__alpine_pwd" in "${'$'}__alpine_home"|"${'$'}__alpine_home"/*) __alpine_pwd="~${'$'}{__alpine_pwd#"${'$'}__alpine_home"}";; esac ;; esac'
PS1='\[\e[1;32m\]${'$'}{__alpine_pwd}\[\e[0m\] ${'$'} '
alias ls='ls --color=auto'
alias ll='ls -lah --color=auto'
alias la='ls -A --color=auto'
alias grep='grep --color=auto'
alias ..='cd ..'
alias rm='rm -i'
alias cp='cp -i'
alias mv='mv -i'
$BASHRC_END"""

        const val STARTUP_SCRIPT = """has_bash() { command -v bash >/dev/null 2>&1; }
if [ ! -f /root/.init_done ] || ! has_bash; then
    echo '>>> First-time distro setup...'
    if apk update 2>/root/.setup_error.log && apk add -q bash 2>>/root/.setup_error.log; then
        if has_bash; then
            touch /root/.init_done
            echo '>>> Setup complete.'
        else
            echo '>>> Install reported success but packages are missing - will retry next session.'
            echo '>>> Details: /root/.setup_error.log'
        fi
    else
        echo '>>> Setup was interrupted or failed - starting a repair shell.'
        echo '>>> Details: /root/.setup_error.log'
        echo '>>> Run manually: apk update && apk add bash'
    fi
fi
if command -v bash >/dev/null 2>&1; then
    # ENV points ash at this script; it must not leak into the bash session,
    # or a later "sh"/"ash" would re-run it and exec bash again.
    unset ENV
    exec bash -i
fi
"""
    }
}
