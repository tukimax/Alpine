// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Start-up (CORTEX_ROOT, certificate and time zone defaults), /proc/self/exe, rewrite_path() and
// the short names of Unix sockets.

static char g_exec_runner[PATH_MAX] = {0};

static char g_real_exe[PATH_MAX] = {0};
static int g_initialized = 0;
static void present_process_name(void);

// A fork() made while another thread held one of these leaves it locked in the child forever (the
// holder does not exist there, and the child's own copy would spin on the next setuid()/link()):
// the child owns none of the locked state, so reset them. The pthread mutexes are plain
// PTHREAD_MUTEX_INITIALIZER ones (all-zero when unlocked), so clearing them restores the unlocked
// state; the spin lock is simply dropped.
static void cortex_fork_child(void) {
    __atomic_store_n(&g_ids_lock, 0, __ATOMIC_RELEASE);
    memset(&g_ow_lock, 0, sizeof(g_ow_lock));
    memset(&g_hardlinks_lock, 0, sizeof(g_hardlinks_lock));
}

static void init_cortex_hook(void) {
    if (g_initialized) return;
    cortex_libc_syscall(SYS_getpid, 0); // looks up the C library's syscall() now, before any fork
    static int atfork_registered = 0;
    if (!atfork_registered) {
        atfork_registered = 1;
        pthread_atfork(NULL, NULL, cortex_fork_child);
    }
    const char *root = cortex_libc_getenv("CORTEX_ROOT");
    if (root && strlen(root) > 0) {
        size_t len = strlen(root);
        if (len > sizeof(g_cortex_root) - 1) len = sizeof(g_cortex_root) - 1;
        if (root[len - 1] == '/') len--;
        cortex_set_root(root, len);
    } else {
        Dl_info info;
        if (dladdr((void *)init_cortex_hook, &info) && info.dli_fname) {
            const char *p = strstr(info.dli_fname, "/usr/lib/libcortex-hook");
            if (p && p > info.dli_fname) {
                size_t len = p - info.dli_fname;
                if (len < sizeof(g_cortex_root)) {
                    cortex_set_root(info.dli_fname, len);
                }
            }
        }
    }
    const char *curr_real_exe = cortex_libc_getenv("CORTEX_REAL_EXE");
    if (curr_real_exe && curr_real_exe[0] != '\0') {
        cortex_copy_cstr(g_real_exe, sizeof(g_real_exe), curr_real_exe);
    }
    const char *curr_exec_runner = cortex_libc_getenv("CORTEX_EXEC_RUNNER");
    if (curr_exec_runner && curr_exec_runner[0] != '\0') {
        cortex_copy_cstr(g_exec_runner, sizeof(g_exec_runner), curr_exec_runner);
    }
    if (g_cortex_root[0] != '\0') {
        const char *curr_tzdir = cortex_libc_getenv("TZDIR");
        if (!curr_tzdir || curr_tzdir[0] == '\0') {
            char tzdir_buf[PATH_MAX];
            snprintf(tzdir_buf, sizeof(tzdir_buf), "%s/usr/share/zoneinfo", g_cortex_root);
            cortex_libc_setenv("TZDIR", tzdir_buf, 0);
        }

        const char *curr_cert = cortex_libc_getenv("SSL_CERT_FILE");
        if (!curr_cert || curr_cert[0] == '\0' || strcmp(curr_cert, "/etc/ssl/certs/ca-certificates.crt") == 0) {
            char cert_buf[PATH_MAX];
            snprintf(cert_buf, sizeof(cert_buf), "%s/etc/ssl/certs/ca-certificates.crt", g_cortex_root);
            cortex_libc_setenv("SSL_CERT_FILE", cert_buf, 1);
        }

        const char *curr_cert_dir = cortex_libc_getenv("SSL_CERT_DIR");
        if (!curr_cert_dir || curr_cert_dir[0] == '\0' || strcmp(curr_cert_dir, "/etc/ssl/certs") == 0) {
            char cert_dir_buf[PATH_MAX];
            snprintf(cert_dir_buf, sizeof(cert_dir_buf), "%s/etc/ssl/certs:/system/etc/security/cacerts", g_cortex_root);
            cortex_libc_setenv("SSL_CERT_DIR", cert_dir_buf, 1);
        }

        const char *curr_curl = cortex_libc_getenv("CURL_CA_BUNDLE");
        if (!curr_curl || curr_curl[0] == '\0' || strcmp(curr_curl, "/etc/ssl/certs/ca-certificates.crt") == 0) {
            char curl_buf[PATH_MAX];
            snprintf(curl_buf, sizeof(curl_buf), "%s/etc/ssl/certs/ca-certificates.crt", g_cortex_root);
            cortex_libc_setenv("CURL_CA_BUNDLE", curl_buf, 1);
        }

        const char *curr_godebug = cortex_libc_getenv("GODEBUG");
        if (!curr_godebug || curr_godebug[0] == '\0') {
            cortex_libc_setenv("GODEBUG", "netdns=cgo", 0);
        } else if (strstr(curr_godebug, "netdns") == NULL) {
            char godebug_buf[512];
            snprintf(godebug_buf, sizeof(godebug_buf), "%s,netdns=cgo", curr_godebug);
            cortex_libc_setenv("GODEBUG", godebug_buf, 1);
        }
    }
    present_process_name();
    g_initialized = 1;
}

// Before the program runs: init_cortex_hook() sets variables, and setenv() may move the block the
// environment is kept in. A program that had changed its environment (putenv, setenv) and passed it
// to execv() before its first call into the hook handed the exec code a block that was freed by the
// time it was read.
__attribute__((constructor(103))) static void init_cortex_hook_early(void) {
    // The ids this program was started with, before anything can clear or shadow the environment.
    ids_load();
    init_cortex_hook();
}

void tzset(void) {
    static void (*orig_tzset)(void) = NULL;
    if (!orig_tzset) orig_tzset = (void (*)(void))dlsym(RTLD_NEXT, "tzset");
    init_cortex_hook();
    if (g_cortex_root[0] != '\0') {
        const char *curr_tzdir = cortex_libc_getenv("TZDIR");
        if (!curr_tzdir || curr_tzdir[0] == '\0') {
            char tzdir_buf[PATH_MAX];
            snprintf(tzdir_buf, sizeof(tzdir_buf), "%s/usr/share/zoneinfo", g_cortex_root);
            cortex_libc_setenv("TZDIR", tzdir_buf, 0);
        }
    }
    if (orig_tzset) orig_tzset();
}

static int is_proc_self_exe(const char *path) {
    if (!path) return 0;
    if (strcmp(path, "/proc/self/exe") == 0 ||
        strcmp(path, "/proc/thread-self/exe") == 0) {
        return 1;
    }
    if (strncmp(path, "/proc/", 6) == 0) {
        const char *p = path + 6;
        while (*p >= '0' && *p <= '9') p++;
        if (strcmp(p, "/exe") == 0) {
            pid_t pid = (pid_t)atoi(path + 6);
            if (pid == getpid()) {
                return 1;
            }
        }
    }
    return 0;
}

// Where the program is, from the command line the loader was given ("ld.so ... --argv0 NAME --
// PROGRAM ..." names it after the "--"; started as "ld.so PROGRAM ..." it is the first word), for
// the programs that were not given it in CORTEX_REAL_EXE. Has to run before the command line is
// presented as the program's own (cortex_present_cmdline). The kernel's own command line is read:
// what a program reads from /proc is presented by the hook (files.c).
static void real_exe_from_cmdline(void) {
    if (g_real_exe[0] != '\0') return;
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    char cmdline[8192];
    ssize_t n = (ssize_t)syscall(SYS_read, fd, cmdline, sizeof(cmdline) - 1);
    syscall(SYS_close, fd);
    if (n <= 0) return;
    cmdline[n] = '\0';
    char *args[64] = {0};
    int ac = 0;
    char *p = cmdline;
    while (p < cmdline + n && ac < 64) {
        args[ac++] = p;
        p += strlen(p) + 1;
    }
    for (int i = 0; i < ac; i++) {
        if (strcmp(args[i], "--argv0") == 0 && i + 2 < ac) {
            // The argv0 name is args[i + 1] and the program follows it, after the "--" that keeps
            // the program's entry stack 16-byte aligned.
            const char *exe = args[i + 2];
            if (strcmp(exe, "--") == 0 && i + 3 < ac) exe = args[i + 3];
            strncpy(g_real_exe, exe, sizeof(g_real_exe) - 1);
            g_real_exe[sizeof(g_real_exe) - 1] = '\0';
            break;
        }
    }
    if (g_real_exe[0] == '\0' && ac > 0 && args[0] && args[0][0] != '\0') {
        strncpy(g_real_exe, args[0], sizeof(g_real_exe) - 1);
        g_real_exe[sizeof(g_real_exe) - 1] = '\0';
    }
}

static ssize_t handle_proc_self_exe(char *buf, size_t bufsiz) {
    if (!buf || bufsiz == 0) {
        errno = EINVAL;
        return -1;
    }
    init_cortex_hook();
    real_exe_from_cmdline();

    if (g_real_exe[0] != '\0') {
        char stripped[PATH_MAX];
        const char *out_path = g_real_exe;
        if (g_cortex_root[0] != '\0') {
            size_t rlen = g_cortex_root_len;
            if (strncmp(g_real_exe, g_cortex_root, rlen) == 0 &&
                (g_real_exe[rlen] == '/' || g_real_exe[rlen] == '\0')) {
                out_path = g_real_exe + rlen;
                if (out_path[0] == '\0') out_path = "/";
            }
        }
        strncpy(stripped, out_path, sizeof(stripped) - 1);
        stripped[sizeof(stripped) - 1] = '\0';

        size_t len = strlen(stripped);
        size_t copy_len = (len < bufsiz) ? len : bufsiz;
        memcpy(buf, stripped, copy_len);
        return (ssize_t)copy_len;
    }
    return -1;
}

// Reads /proc/PID/<name> (NUL-separated entries) into buf; its length, or -1
static ssize_t read_proc_entries(int pid, const char *name, char *buf, size_t size) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/%s", pid, name);
    int fd = (int)cortex_libc_syscall(SYS_openat, AT_FDCWD, path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t have = 0;
    while (have < size - 1) {
        ssize_t k = cortex_libc_syscall(SYS_read, fd, buf + have, size - 1 - have);
        if (k <= 0) break;
        have += (size_t)k;
    }
    cortex_libc_syscall(SYS_close, fd);
    buf[have] = '\0';
    return (ssize_t)have;
}

static int is_ldso_name(const char *path) {
    const char *b = strrchr(path, '/');
    b = b ? b + 1 : path;
    return strncmp(b, "ld-linux", 8) == 0 || strncmp(b, "ld-2.", 5) == 0 ||
           strncmp(b, "ld-musl", 7) == 0 || strncmp(b, "libc.musl-", 10) == 0;
}

// How many bytes /proc/self/cmdline holds: the argument area the kernel reports for this process.
// -1 when it cannot be read.
static ssize_t proc_self_cmdline_length(void) {
    int fd = (int)cortex_libc_syscall(SYS_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char chunk[8192];
    ssize_t total = 0;
    for (;;) {
        ssize_t k = (ssize_t)cortex_libc_syscall(SYS_read, fd, chunk, sizeof(chunk));
        if (k < 0 && errno == EINTR) continue;
        if (k <= 0) {
            if (k < 0) total = -1;
            break;
        }
        total += k;
    }
    cortex_libc_syscall(SYS_close, fd);
    return total;
}

// The command line of a program the loader runs is the loader's: "ld-musl-aarch64.so.1 --preload
// HOOK --library-path DIRS --argv0 sleep -- /bin/sleep 300". Every dynamic program looked like the
// loader to what reads /proc/PID/cmdline (pidof and killall5 match the name in it, ps -o args and
// top show it, init scripts look for their daemon in it) (#116). The kernel keeps the strings the
// program was started with in one area of the stack and reads it back for cmdline, so the program's
// own arguments are moved to the start of that area and the rest of it is cleared: it reads
// "sleep\0300\0" and then NULs, as a program that sets its own title leaves it. The pointers that
// held the old strings are the ones in argv and program_invocation_name; both are set to the new
// ones. CORTEX_NO_CMDLINE_REWRITE=1 leaves the command line as the loader got it. (What a program
// reads from /proc/PID/cmdline is presented by the hook as well, files.c: that is what programs
// whose command line was not rewritten, or whose area the kernel does not hold as expected, get.)
//
// The area is the end of the stack's strings: it ends where the environment starts (the kernel puts
// the environment strings right after the arguments), and it is as long as cmdline is. It is only
// touched when everything fits: it begins with the loader, argv's strings are in it in order and the
// last one ends it.
__attribute__((constructor(106))) static void cortex_present_cmdline(int argc, char **argv, char **envp) {
    if (argc < 1 || !argv || !argv[0] || !envp || !envp[0]) return;
    const char *off = cortex_libc_getenv("CORTEX_NO_CMDLINE_REWRITE");
    if (off && off[0] != '\0' && off[0] != '0') return;
    char *area_end = envp[0];
    ssize_t len = proc_self_cmdline_length();
    if (len < 2 || len > (4 << 20) || area_end[-1] != '\0') return;
    char *area = area_end - len;
    // the program's own strings are in the area, after something (the loader's)
    if (argv[0] <= area || argv[0] >= area_end) return;
    // ... in order, one after the other, and the last one ends it
    char *prev_end = argv[0];
    for (int i = 0; i < argc; i++) {
        char *a = argv[i];
        if (!a || a < prev_end || a >= area_end) return;
        prev_end = a + strlen(a) + 1;
        if (prev_end > area_end) return;
    }
    if (prev_end != area_end || argv[argc] != NULL) return;
    // what is in front is the loader's name and options; with none (a program the kernel started
    // itself) there is nothing to present
    if (!is_ldso_name(area) || strlen(area) + 1 > (size_t)(argv[0] - area)) return;

    // where the program is, while the command line still says so (the loader is in it)
    real_exe_from_cmdline();

    char *old_name = program_invocation_name;
    size_t short_off = 0;
    if (old_name && program_invocation_short_name >= old_name && program_invocation_short_name <= old_name + strlen(old_name)) {
        short_off = (size_t)(program_invocation_short_name - old_name);
    }
    char *new_name = NULL;
    char *dst = area;
    for (int i = 0; i < argc; i++) {
        char *src = argv[i];
        size_t l = strlen(src) + 1;
        memmove(dst, src, l); // dst is never past src, and the strings after src are still where they were
        if (src == old_name) new_name = dst;
        argv[i] = dst;
        dst += l;
    }
    memset(dst, 0, (size_t)(area_end - dst));
    if (new_name) {
        program_invocation_name = new_name;
        program_invocation_short_name = new_name + short_off;
    }
}

// /proc/PID/exe of another program of Cortex's (#108). Every one is started through the runner
// (libcortex-exec.so) and the dynamic ones through the loader as well, so the kernel names one of those for
// all of them: a program that looks for itself among the running ones by its file (pidof, a
// daemon's "stop" and "status") found none. The hook's exec code (exec.c) names the program it
// starts with CORTEX_REAL_EXE in the environment, so that is asked first; then, as upstream does,
// the program is taken from where the hook gave it to the runner: CORTEX_EXEC_BIN in the
// environment it started with, or the command line. The command lines of this port:
//   ld-musl... --preload <hook> --library-path <dirs> --argv0 <name> -- <program> <args>     (exec.c)
//   ld-musl... --preload <hook> --library-path <dirs> -- <runner> -- <program> <args>        (gosys)
//   <runner> --library-path <dirs> --argv0 <name> -- <program> <args>                       (the app)
// Its length in buf as readlink() gives it, or -1 to answer as the kernel does.
static ssize_t handle_proc_pid_exe(const char *path, char *buf, size_t bufsiz) {
    if (!path || strncmp(path, "/proc/", 6) != 0 || path[6] < '1' || path[6] > '9') return -1;
    const char *p = path + 6;
    int pid = 0;
    while (*p >= '0' && *p <= '9' && pid < 100000000) pid = pid * 10 + (*p++ - '0');
    if (strcmp(p, "/exe") != 0 || pid == getpid()) return -1;
    char real[PATH_MAX];
    char link[64];
    snprintf(link, sizeof(link), "/proc/%d/exe", pid);
    long n = cortex_libc_syscall(SYS_readlinkat, AT_FDCWD, link, real, sizeof(real) - 1);
    if (n <= 0) return -1;
    real[n] = '\0';
    const char *base = strrchr(real, '/');
    base = base ? base + 1 : real;
    if (strcmp(base, "libcortex-exec.so") != 0 && !is_ldso_name(real)) return -1;

    char *mem = (char *)malloc(65536);
    if (!mem) return -1;
    char prog[PATH_MAX];
    prog[0] = '\0';
    ssize_t len = read_proc_entries(pid, "environ", mem, 65536);
    for (ssize_t i = 0; len > 0 && i < len; i += (ssize_t)strlen(mem + i) + 1) {
        if (strncmp(mem + i, "CORTEX_REAL_EXE=/", 17) == 0) {
            snprintf(prog, sizeof(prog), "%s", mem + i + 16);
            break;
        }
        if (strncmp(mem + i, "CORTEX_EXEC_BIN=/", 17) == 0) {
            if (!is_ldso_name(mem + i + 16)) snprintf(prog, sizeof(prog), "%s", mem + i + 16);
            break;
        }
    }
    if (prog[0] == '\0' && (len = read_proc_entries(pid, "cmdline", mem, 65536)) > 0) {
        int idx = 0, skip = 0, options = 1;
        for (ssize_t i = 0; i < len; i += (ssize_t)strlen(mem + i) + 1, idx++) {
            const char *a = mem + i;
            const char *b = strrchr(a, '/');
            b = b ? b + 1 : a;
            int is_runner = a[0] == '/' && strcmp(b, "libcortex-exec.so") == 0;
            if (idx == 0) {
                if (is_runner || is_ldso_name(a)) continue;
                if (a[0] == '/') snprintf(prog, sizeof(prog), "%s", a);
                break;
            }
            if (skip) {
                skip = 0;
            } else if (options) {
                if (strcmp(a, "--") == 0) options = 0;
                else if (a[0] == '-' && a[1] == '-') {
                    skip = strcmp(a, "--library-path") == 0 || strcmp(a, "--preload") == 0 || strcmp(a, "--audit") == 0 ||
                           strcmp(a, "--argv0") == 0 || strcmp(a, "--inhibit-rpath") == 0 ||
                           strcmp(a, "--glibc-hwcaps-prepend") == 0 || strcmp(a, "--glibc-hwcaps-mask") == 0;
                } else if (is_runner) {
                    continue; // gosys: the runner stands between the loader's options and its own "--"
                } else {
                    // the loader's own options are at their end: what follows is its program
                    if (a[0] == '/') snprintf(prog, sizeof(prog), "%s", a);
                    break;
                }
            } else if (strcmp(a, "--") == 0 || is_runner) {
                continue;
            } else {
                if (a[0] == '/') snprintf(prog, sizeof(prog), "%s", a);
                break;
            }
        }
    }
    free(mem);
    if (prog[0] != '/') return -1;
    init_cortex_hook();
    const char *out = prog;
    size_t rlen = rootfs_prefix_len(prog);
    if (rlen > 0) {
        out = prog + rlen;
        if (out[0] == '\0') out = "/";
    }
    size_t l = strlen(out);
    if (l > bufsiz) l = bufsiz;
    memcpy(buf, out, l);
    return (ssize_t)l;
}

// How many directories the relative path p climbs above the one it starts from, by name ("../x" 1,
// "a/../../.." 2), or 0.
static int relative_path_climb(const char *p) {
    int depth = 0, lowest = 0;
    const char *c = p;
    while (*c) {
        while (*c == '/') c++;
        if (!*c) break;
        const char *e = c;
        while (*e && *e != '/') e++;
        size_t n = (size_t)(e - c);
        if (n == 2 && c[0] == '.' && c[1] == '.') {
            if (--depth < lowest) lowest = depth;
        } else if (!(n == 1 && c[0] == '.')) {
            depth++;
        }
        c = e;
    }
    return -lowest;
}

// A relative path whose ".." reach the rootfs's "/" from a directory in the rootfs. Programs work
// out such paths against the directory as they see it, "/home/cortex/app", while the kernel follows
// them from the real one, a few directories deeper: gyp's "../../../../../../../data/data/<app>/...",
// made from the real path of a file in $HOME, ended in a directory under the rootfs and GNU make
// failed with "No such file or directory" (#98). Such a path is put together with the directory as
// the program sees it, as an absolute path, and mapped like one; any other is left to the kernel.
static const char *rewrite_climbing_relative_path(int dirfd, const char *path, char *buffer, size_t bufsize) {
    if (!path || path[0] == '/' || path[0] == '\0' || !strstr(path, "..")) return path;
    int climb = relative_path_climb(path);
    if (climb <= 0) return path;
    init_cortex_hook();
    if (g_cortex_root_len == 0) return path;
    char dir[PATH_MAX];
    long n;
    if (dirfd == AT_FDCWD) {
        n = syscall(SYS_getcwd, dir, sizeof(dir));
        if (n <= 0) return path;
        n = (long)strnlen(dir, sizeof(dir));
    } else {
        if (dirfd < 0) return path;
        char link[32];
        snprintf(link, sizeof(link), "/proc/self/fd/%d", dirfd);
        n = syscall(SYS_readlinkat, (long)AT_FDCWD, (long)link, (long)dir, (long)(sizeof(dir) - 1), 0L, 0L);
        if (n <= 0 || dir[0] != '/') return path;
        dir[n] = '\0';
    }
    size_t pre = rootfs_prefix_len(dir);
    if (pre == 0) return path;
    const char *vdir = dir + pre;
    int depth = 0;
    for (const char *c = vdir; *c; ) {
        while (*c == '/') c++;
        if (!*c) break;
        depth++;
        while (*c && *c != '/') c++;
    }
    // Above the directories under the rootfs's "/" the kernel and the program part ways; below it
    // they reach the same directory.
    if (climb < depth) return path;
    char joined[PATH_MAX];
    size_t used = cortex_append(joined, sizeof(joined), 0, "/", 1);
    used = cortex_append(joined, sizeof(joined), used, vdir, strlen(vdir));
    used = cortex_append(joined, sizeof(joined), used, "/", 1);
    size_t plen = strlen(path);
    if (used + plen >= sizeof(joined)) return path;
    cortex_append(joined, sizeof(joined), used, path, plen);
    normalize_path(joined);
    const char *r = rewrite_path_in_root(joined, buffer, bufsize);
    if (r == joined) {
        size_t jl = strlen(joined);
        if (jl >= bufsize) return path;
        memcpy(buffer, joined, jl + 1);
        return buffer;
    }
    return r;
}

// The tokens of a command line as the kernel keeps it (NUL-separated strings): their number in
// *count, and in the malloc'ed array *tokens pointers into cmdline. 0 when it is not one.
static int split_command_line(char *cmdline, size_t len, const char ***tokens, int *count) {
    *tokens = NULL;
    *count = 0;
    if (!cmdline || len == 0 || cmdline[len - 1] != '\0') return 0;
    int n = 0;
    for (size_t i = 0; i < len; i += strlen(cmdline + i) + 1) n++;
    if (n <= 0) return 0;
    const char **tok = malloc((size_t)n * sizeof(*tok));
    if (!tok) return 0;
    int k = 0;
    for (size_t i = 0; i < len; i += strlen(cmdline + i) + 1) tok[k++] = cmdline + i;
    *tokens = tok;
    *count = n;
    return 1;
}

// Whether the tokens are the command line of a program that was started through the dynamic linker
// or the exec runner: the loader's options up to a bare "--", then the program and its arguments.
// The kernel keeps that command line for the program and names the process after the loader, which
// tells nothing of the program. 1 with the program's path in *program, its arguments in *args (their
// number in *nargs) and the name it was started under in *argv0 (the value the hook's exec code gives
// "--argv0"; NULL without one).
static int loader_command_line(const char *const *tok, int count, const char **argv0, const char **program,
                               const char *const **args, int *nargs) {
    *argv0 = NULL;
    *program = NULL;
    *args = NULL;
    *nargs = 0;
    if (!tok || count < 3 || !tok[0]) return 0;
    const char *base = strrchr(tok[0], '/');
    base = base ? base + 1 : tok[0];
    if (strncmp(base, "ld-musl", 7) != 0 && strncmp(base, "ld-linux", 8) != 0 &&
        strncmp(base, "libcortex-exec", 14) != 0) {
        return 0;
    }
    int k = -1;
    for (int i = 1; i < count; i++) {
        if (strcmp(tok[i], "--") == 0) {
            k = i;
            break;
        }
    }
    if (k < 0 || k + 1 >= count) return 0;
    for (int i = 1; i < k; i++) {
        if (strcmp(tok[i], "--argv0") == 0 && i + 1 < k) *argv0 = tok[i + 1];
        else if (strncmp(tok[i], "--argv0=", 8) == 0) *argv0 = tok[i] + 8;
    }
    *program = tok[k + 1];
    *args = tok + k + 2;
    *nargs = count - k - 2;
    return 1;
}

// Names the process as the program it runs was started under. The kernel names it after the file it
// started, which for a program of the rootfs is the dynamic linker (or the exec runner): every process
// was "ld-musl-aarch64" to "ps", "top", "pgrep -x", "pidof" and "killall". Runs before the program,
// so that a name a program sets itself wins. (The command line in /proc is presented the same way:
// proc_cmdline_presented() in files.c.)
static void present_process_name(void) {
    char buf[8192];
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    ssize_t n, total = 0;
    while (total < (ssize_t)sizeof(buf) - 1 && (n = read(fd, buf + total, sizeof(buf) - 1 - total)) > 0) total += n;
    syscall(SYS_close, fd);
    if (total <= 0) return;
    buf[total] = '\0';
    const char **tok = NULL;
    int count = 0;
    const char *argv0, *program;
    const char *const *args;
    int nargs;
    int loader = split_command_line(buf, (size_t)total, &tok, &count) &&
                 loader_command_line(tok, count, &argv0, &program, &args, &nargs);
    if (!loader || !program) {
        free(tok);
        return;
    }
    const char *name = (argv0 && argv0[0]) ? argv0 : program;
    while (*name == '-') name++; // a login shell: "-bash"
    const char *base = strrchr(name, '/');
    name = base ? base + 1 : name;
    char comm[16];
    cortex_copy_cstr(comm, sizeof(comm), name);
    syscall(SYS_prctl, PR_SET_NAME, (unsigned long)comm, 0, 0, 0);
    free(tok);
}

static const char *rewrite_path(const char *path, char *buffer, size_t bufsize) {
    if (!path) return NULL;
    // A relative path is the kernel's to follow from the working directory, unless it reaches
    // the rootfs's "/" from there (see rewrite_climbing_relative_path).
    if (path[0] != '/') return rewrite_climbing_relative_path(AT_FDCWD, path, buffer, bufsize);
    init_cortex_hook();
    return rewrite_path_in_root(path, buffer, bufsize);
}

// rewrite_path for the path of an *at call: an absolute path is mapped, a relative one only when it
// reaches the rootfs's "/" from dirfd.
static const char *rewrite_path_at(int dirfd, const char *path, char *buffer, size_t bufsize) {
    if (!path) return NULL;
    if (path[0] == '/') return rewrite_path(path, buffer, bufsize);
    return rewrite_climbing_relative_path(dirfd, path, buffer, bufsize);
}

static const char *rewrite_unix_socket_path(const char *sun_path, char *out_buf, size_t out_size) {
    if (!sun_path || out_size == 0) return sun_path;
    // Abstract sockets start with null byte (\0); leave untouched
    if (sun_path[0] == '\0') {
        return sun_path;
    }

    char full[PATH_MAX];
    const char *rw = (sun_path[0] == '/') ? rewrite_path(sun_path, full, sizeof(full)) : sun_path;
    size_t rw_len = strlen(rw);

    // If rewritten path fits safely in sockaddr_un.sun_path (usually 108 bytes)
    if (rw_len < out_size) {
        strncpy(out_buf, rw, out_size - 1);
        out_buf[out_size - 1] = '\0';
        return out_buf;
    }

    // Path exceeds sockaddr_un 108-byte limit!
    // Deterministically hash the path into /tmp to guarantee it fits safely (< 80 bytes)
    // while remaining 100% deterministic between server and client.
    unsigned long long hash = 14695981039346656037ULL;
    for (const char *p = rw; *p; p++) {
        hash ^= (unsigned char)(*p);
        hash *= 1099511628211ULL;
    }

    init_cortex_hook();
    if (g_cortex_root[0] != '\0') {
        snprintf(out_buf, out_size, "%s/tmp/.ctx_sock_%016llx", g_cortex_root, hash);
    } else {
        snprintf(out_buf, out_size, "/tmp/.ctx_sock_%016llx", hash);
    }
    out_buf[out_size - 1] = '\0';
    return out_buf;
}

// Removes the short socket that a bind() to `target` made in its place (a path too long for
// sun_path, as rewrite_unix_socket_path() decides it: 108 bytes or more). Returns 1 when one was
// removed: the caller's unlink() of the long name then succeeds, though no file of that name is there
// (it failed with ENOENT, and servers that remove their old socket at start gave up).
static int unlink_mapped_unix_socket(const char *target) {
    if (!target) return 0;
    size_t t_len = strlen(target);
    if (t_len >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        unsigned long long hash = 14695981039346656037ULL;
        for (const char *p = target; *p; p++) {
            hash ^= (unsigned char)(*p);
            hash *= 1099511628211ULL;
        }
        char short_path[PATH_MAX];
        init_cortex_hook();
        if (g_cortex_root[0] != '\0') {
            snprintf(short_path, sizeof(short_path), "%s/tmp/.ctx_sock_%016llx", g_cortex_root, hash);
        } else {
            snprintf(short_path, sizeof(short_path), "/tmp/.ctx_sock_%016llx", hash);
        }
        static int (*orig_unlink)(const char *) = NULL;
        if (!orig_unlink) orig_unlink = (int (*)(const char *))dlsym(RTLD_NEXT, "unlink");
        int saved_errno = errno;
        int removed = orig_unlink && orig_unlink(short_path) == 0;
        errno = saved_errno;
        return removed;
    }
    return 0;
}

