// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Start-up (CORTEX_ROOT, certificate and time zone defaults), /proc/self/exe, rewrite_path() and
// the short names of Unix sockets.

static char g_exec_runner[PATH_MAX] = {0};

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

static char g_real_exe[PATH_MAX] = {0};
static int g_initialized = 0;
static void present_process_name(void);

static void init_cortex_hook(void) {
    if (g_initialized) return;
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
    // A bun binary and its children: getcwd() and the /proc/self/fd/N readlinks answer the guest
    // paths (paths.c, fileops.c), while its raw system calls get the mapped paths from the call
    // sites patched in its file (bun_syscalls.c).
    g_bun_program = cortex_libc_getenv("CORTEX_BUN") != NULL;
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

static ssize_t handle_proc_self_exe(char *buf, size_t bufsiz) {
    if (!buf || bufsiz == 0) {
        errno = EINVAL;
        return -1;
    }
    init_cortex_hook();
    if (g_real_exe[0] == '\0') {
        // The kernel's own command line (the one a program reads from /proc is presented: files.c)
        int fd = (int)syscall(SYS_openat, AT_FDCWD, "/proc/self/cmdline", O_RDONLY | O_CLOEXEC, 0);
        if (fd >= 0) {
            char cmdline[8192];
            ssize_t n = (ssize_t)syscall(SYS_read, fd, cmdline, sizeof(cmdline) - 1);
            syscall(SYS_close, fd);
            if (n > 0) {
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
                        // The argv0 name is args[i + 1] and the program follows it, after
                        // the "--" that keeps the program's entry stack 16-byte aligned.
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
        }
    }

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
    // Relative paths must NEVER be rewritten to rootfs root
    if (path[0] != '/') return path;
    init_cortex_hook();
    return rewrite_path_in_root(path, buffer, bufsize);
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

static void unlink_mapped_unix_socket(const char *target) {
    if (!target) return;
    size_t t_len = strlen(target);
    if (t_len >= 107) {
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
        if (orig_unlink) orig_unlink(short_path);
    }
}
