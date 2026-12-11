// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Path translation: guest paths (/usr, /etc, ...) mapped into the rootfs, Android's own mounts
// left alone, and the library directories of the rootfs.

// ---- Path translation -------------------------------------------------------------------
// Pure string functions (no syscalls). They run on every file-system call, so they avoid snprintf
// and compute the rootfs prefix length once.

static char g_cortex_root[PATH_MAX] = {0};
static size_t g_cortex_root_len = 0;

// Whether this process is a bun binary: the exec code sets the CORTEX_BUN marker for it (exec.c
// bun_real_env()). Its raw path-carrying system calls are mapped by the call sites patched in its
// file (bun_syscalls.c), so the /proc/self/fd/N links it reads can answer the guest paths its user
// interface shows; for every other program they stay real, as its raw calls need them. Set by
// init_cortex_hook() in setup.c.
int g_bun_program = 0;

static size_t cortex_append(char *out, size_t outsz, size_t used, const char *s, size_t len);

// The other spelling of the rootfs's path. Android reaches an app's data directory as both
// /data/user/0/PKG and /data/data/PKG: the app is told one (Context.getFilesDir(), CORTEX_ROOT),
// while the kernel can answer with the other (getcwd(), /proc/self/cwd, realpath(), where one of
// them is a symlink to the other). A path in the rootfs spelled the other way was taken for one of
// Android's: not mapped, and started without the exec runner, so "./script.sh" failed with "bad
// interpreter: Permission denied" and gcc could not start cc1 (#84). Both spellings mean the rootfs.
static char g_cortex_root_alias[PATH_MAX] = {0};
static size_t g_cortex_root_alias_len = 0;

static void cortex_set_root_alias(void) {
    static const char user0[] = "/data/user/0/";
    static const char data[] = "/data/data/";
    const char *from = NULL, *to = NULL;
    size_t from_len = 0;
    if (strncmp(g_cortex_root, user0, sizeof(user0) - 1) == 0) {
        from = user0; from_len = sizeof(user0) - 1; to = data;
    } else if (strncmp(g_cortex_root, data, sizeof(data) - 1) == 0) {
        from = data; from_len = sizeof(data) - 1; to = user0;
    }
    g_cortex_root_alias[0] = '\0';
    g_cortex_root_alias_len = 0;
    if (!from) return;
    size_t n = cortex_append(g_cortex_root_alias, sizeof(g_cortex_root_alias), 0, to, strlen(to));
    n = cortex_append(g_cortex_root_alias, sizeof(g_cortex_root_alias), n, g_cortex_root + from_len,
                      g_cortex_root_len - from_len);
    g_cortex_root_alias_len = n;
}

static void cortex_set_root(const char *root, size_t len) {
    if (!root) len = 0;
    if (len > sizeof(g_cortex_root) - 1) len = sizeof(g_cortex_root) - 1;
    if (len > 0) memcpy(g_cortex_root, root, len);
    g_cortex_root[len] = '\0';
    g_cortex_root_len = len;
    cortex_set_root_alias();
}

// Length of the rootfs prefix `p` starts with, in either spelling (followed by '/' or the end), or 0.
static size_t rootfs_prefix_len(const char *p) {
    if (!p || g_cortex_root_len == 0) return 0;
    if (strncmp(p, g_cortex_root, g_cortex_root_len) == 0 &&
        (p[g_cortex_root_len] == '/' || p[g_cortex_root_len] == '\0')) {
        return g_cortex_root_len;
    }
    if (g_cortex_root_alias_len > 0 && strncmp(p, g_cortex_root_alias, g_cortex_root_alias_len) == 0 &&
        (p[g_cortex_root_alias_len] == '/' || p[g_cortex_root_alias_len] == '\0')) {
        return g_cortex_root_alias_len;
    }
    return 0;
}

// `p` spelled with the rootfs's other path: the same path with CORTEX_ROOT's spelling in buf, else NULL.
static const char *rootfs_alias_to_root(const char *p, char *buf, size_t bufsz) {
    if (!p || g_cortex_root_alias_len == 0 || strncmp(p, g_cortex_root_alias, g_cortex_root_alias_len) != 0 ||
        (p[g_cortex_root_alias_len] != '/' && p[g_cortex_root_alias_len] != '\0')) {
        return NULL;
    }
    size_t n = cortex_append(buf, bufsz, 0, g_cortex_root, g_cortex_root_len);
    const char *rest = p + g_cortex_root_alias_len;
    cortex_append(buf, bufsz, n, rest, strlen(rest));
    return buf;
}

// Appends s[0..len) to out[0..used) and NUL-terminates, truncating like snprintf.
// Returns the new length.
static size_t cortex_append(char *out, size_t outsz, size_t used, const char *s, size_t len) {
    if (outsz == 0) return 0;
    size_t room = used < outsz - 1 ? outsz - 1 - used : 0;
    if (len > room) len = room;
    if (len > 0) memcpy(out + used, s, len);
    out[used + len] = '\0';
    return used + len;
}

// Copies the string src into out[0..outsz), truncated and NUL-terminated as strncpy() followed by
// out[outsz - 1] = '\0' leaves it, but writes only the bytes of the string: strncpy() fills the rest
// of a PATH_MAX buffer with zeros, 4 KB of writes for a path of 30 characters, and in a child that a
// shell has just forked every page written is a copy-on-write fault.
static size_t cortex_copy_cstr(char *out, size_t outsz, const char *src) {
    if (outsz == 0) return 0;
    size_t len = strnlen(src, outsz - 1);
    memcpy(out, src, len);
    out[len] = '\0';
    return len;
}

static inline int is_path_prefix(const char *path, const char *prefix, size_t prefix_len) {
    if (strncmp(path, prefix, prefix_len) != 0) return 0;
    return path[prefix_len] == '/' || path[prefix_len] == '\0';
}

static inline const char *get_rootfs_subpath(const char *target) {
    if (!target || g_cortex_root_len == 0) return NULL;
    if (strncmp(target, g_cortex_root, g_cortex_root_len) == 0 &&
        (target[g_cortex_root_len] == '/' || target[g_cortex_root_len] == '\0')) {
        return target + g_cortex_root_len;
    }
    return NULL;
}

// Android's own mounts and files, which must never be redirected into the rootfs: the same names
// as HOST_DIRS in CortexInstaller.kt and is_host_path() in gosys/gosys.c (tools/build-cortex-musl.sh
// checks that the three agree). `path` starts with '/'; a prefix can only match when its second
// character does.
static int is_android_host_path(const char *path) {
    switch (path[1]) {
    case 'a': return is_path_prefix(path, "/apex", 5);
    case 'c': return is_path_prefix(path, "/config", 7);
    case 'd': return is_path_prefix(path, "/dev", 4) || is_path_prefix(path, "/d", 2) ||
                     is_path_prefix(path, "/data", 5);
    case 'l': return is_path_prefix(path, "/linkerconfig", 13);
    case 'o': return is_path_prefix(path, "/odm", 4) || is_path_prefix(path, "/oem", 4);
    case 'p': return is_path_prefix(path, "/proc", 5) || is_path_prefix(path, "/product", 8);
    case 's': return is_path_prefix(path, "/sys", 4) || is_path_prefix(path, "/system", 7) ||
                     is_path_prefix(path, "/system_ext", 11) || is_path_prefix(path, "/sdcard", 7) ||
                     is_path_prefix(path, "/storage", 8);
    case 'v': return is_path_prefix(path, "/vendor", 7);
    default:  return 0;
    }
}

// A path the kernel refuses with ENAMETOOLONG, for a guest path whose rootfs path does not fit in
// the caller's buffer. Cutting it short instead (as before) named another file: unlink() of a long
// path that did not exist removed a file whose name began the same, and a write overwrote one. Its
// one component is longer than NAME_MAX, so a copy cut to any length past 256 is refused too.
static char g_too_long_path[PATH_MAX + 64];
static pthread_once_t g_too_long_once = PTHREAD_ONCE_INIT;

static void cortex_too_long_path_init(void) {
    memset(g_too_long_path + 1, 'x', sizeof(g_too_long_path) - 2);
    g_too_long_path[sizeof(g_too_long_path) - 1] = '\0';
    g_too_long_path[0] = '/';
}

static const char *cortex_too_long_path(void) {
    pthread_once(&g_too_long_once, cortex_too_long_path_init);
    return g_too_long_path;
}

// Maps an absolute guest path into the rootfs. Returns `path` (possibly advanced past
// redundant leading "/" and "/." components) when it needs no change, else `buffer`, or a path
// the kernel refuses (cortex_too_long_path()) when the rootfs path would not fit in `buffer`.
static const char *rewrite_path_in_root(const char *path, char *buffer, size_t bufsize) {
    if (!path) return NULL;
    if (path[0] != '/' || g_cortex_root_len == 0) return path;

    // Strip multiple redundant leading slashes: //foo -> /foo
    while (path[0] == '/' && path[1] == '/') {
        path++;
    }

    // Strip leading /./: /./boot -> /boot
    while (path[0] == '/' && path[1] == '.' && (path[2] == '/' || path[2] == '\0')) {
        if (path[2] == '/') {
            path += 2;
        } else {
            path = "/";
            break;
        }
    }

    // Root directory
    if (path[1] == '\0') {
        if (g_cortex_root_len >= bufsize) return cortex_too_long_path();
        cortex_append(buffer, bufsize, 0, g_cortex_root, g_cortex_root_len);
        return buffer;
    }

    // Already inside Cortex rootfs
    if (get_rootfs_subpath(path) != NULL) {
        return path;
    }
    // Inside it, spelled the other way (/data/data/PKG for /data/user/0/PKG): CORTEX_ROOT's spelling
    if (path[1] == 'd' && g_cortex_root_alias_len > 0 &&
        strncmp(path, g_cortex_root_alias, g_cortex_root_alias_len) == 0 &&
        (path[g_cortex_root_alias_len] == '/' || path[g_cortex_root_alias_len] == '\0') &&
        g_cortex_root_len + strlen(path + g_cortex_root_alias_len) >= bufsize) {
        return cortex_too_long_path();
    }
    if (path[1] == 'd' && rootfs_alias_to_root(path, buffer, bufsize)) {
        return buffer;
    }

    // POSIX shared memory (/dev/shm) redirection to Cortex rootfs tmp/shm
    if (strncmp(path, "/dev/shm", 8) == 0 && (path[8] == '/' || path[8] == '\0')) {
        if (g_cortex_root_len + 8 + strlen(path + 8) >= bufsize) return cortex_too_long_path();
        size_t n = cortex_append(buffer, bufsize, 0, g_cortex_root, g_cortex_root_len);
        n = cortex_append(buffer, bufsize, n, "/tmp/shm", 8);
        cortex_append(buffer, bufsize, n, path + 8, strlen(path + 8));
        return buffer;
    }

    // Real host Android kernel & system mounts
    if (is_android_host_path(path)) {
        return path;
    }

    // Any other absolute path belongs to Cortex rootfs (/boot, /media, /etc, /usr, ...)
    if (g_cortex_root_len + strlen(path) >= bufsize) return cortex_too_long_path();
    size_t n = cortex_append(buffer, bufsize, 0, g_cortex_root, g_cortex_root_len);
    cortex_append(buffer, bufsize, n, path, strlen(path));
    return buffer;
}

// The other spelling of a rootfs path under bin or sbin (/usr/bin <-> /bin and /usr/sbin <->
// /sbin). On a rootfs where both are real directories (Alpine ships some programs in both) a
// caller may name the one that is not there, and the program is then started from the other
// (exec.c). Only execve() looks at the other spelling: a file that is not there answers ENOENT to
// stat(), open() and every other call, as it does on the rootfs itself. It used to be answered as
// existing by stat()/lstat()/readlink() only, so "test -e" and "ls" found files that open() then
// could not, and a PATH search gave a path that was not there. Returns 1 for the bin pair, 2 for
// the sbin pair (with the other spelling in `alt`), 0 when `sub` is in neither.
#define CORTEX_USRMERGE_BIN 1
#define CORTEX_USRMERGE_SBIN 2
static int usrmerge_alt_path(const char *sub, char *alt, size_t altsz) {
    const char *dir;
    const char *rest;
    int pair;
    if (strncmp(sub, "/usr/bin/", 9) == 0) {
        dir = "/bin/"; rest = sub + 9; pair = CORTEX_USRMERGE_BIN;
    } else if (strncmp(sub, "/bin/", 5) == 0) {
        dir = "/usr/bin/"; rest = sub + 5; pair = CORTEX_USRMERGE_BIN;
    } else if (strncmp(sub, "/usr/sbin/", 10) == 0) {
        dir = "/sbin/"; rest = sub + 10; pair = CORTEX_USRMERGE_SBIN;
    } else if (strncmp(sub, "/sbin/", 6) == 0) {
        dir = "/usr/sbin/"; rest = sub + 6; pair = CORTEX_USRMERGE_SBIN;
    } else {
        return 0;
    }
    size_t n = cortex_append(alt, altsz, 0, g_cortex_root, g_cortex_root_len);
    n = cortex_append(alt, altsz, n, dir, strlen(dir));
    cortex_append(alt, altsz, n, rest, strlen(rest));
    return pair;
}

// Whether postprocess_readlink() below can change a link's target of length target_len: only one
// that starts with the rootfs path does, so it is at least that long. lstat() of a link reads it
// only then, to report its rewritten length; the links of /usr/lib (libssl.so.3 -> libssl.so.3.0.0
// and the like, 15 to 18 characters) are not read a second time.
static int readlink_result_may_change(long long target_len) {
    return g_cortex_root_len > 0 && target_len >= (long long)g_cortex_root_len;
}

// /proc/self/fd/N, /proc/thread-self/fd/N and /proc/PID/fd/N: the real path of an open file. A program
// that finds a path this way (Bun and Zig programs do: their realpath() is an open and a readlink of
// this) goes on with system calls of its own, which the hook does not see, so a path inside the rootfs
// has to keep its real beginning there: "/home" for $CORTEX_ROOT/home is a path that does not exist
// for them ("ENOENT, realpath '/home'" in Kilo). It is what getcwd() answers, too.
static int is_proc_fd_link(const char *path) {
    if (!path || strncmp(path, "/proc/", 6) != 0) return 0;
    const char *p = path + 6;
    if (strncmp(p, "self/", 5) == 0) {
        p += 5;
    } else if (strncmp(p, "thread-self/", 12) == 0) {
        p += 12;
    } else {
        if (*p < '0' || *p > '9') return 0;
        while (*p >= '0' && *p <= '9') p++;
        if (*p != '/') return 0;
        p++;
    }
    // fd/N and nothing after it: a path beneath the link goes through it to somewhere else
    if (strncmp(p, "fd/", 3) != 0) return 0;
    p += 3;
    if (*p < '0' || *p > '9') return 0;
    while (*p >= '0' && *p <= '9') p++;
    return *p == '\0';
}

static ssize_t postprocess_readlink(const char *linkpath, char *buf, ssize_t ret) {
    if (ret <= 0) return ret;

    // Strip g_cortex_root if target starts with it. The links of /proc/self/fd/N stay real for
    // programs whose raw system calls go on with the path (see above); a bun binary's are mapped
    // at the call sites, so its links answer the guest path.
    int strip = g_bun_program != 0 || !is_proc_fd_link(linkpath);
    if (g_cortex_root_len > 0 && strip) {
        size_t rlen = g_cortex_root_len;
        const char *prefix = g_cortex_root;
        // the other spelling of the rootfs (/data/data/PKG for /data/user/0/PKG) is stripped as well
        if (g_cortex_root_alias_len > 0 && (size_t)ret >= g_cortex_root_alias_len &&
            memcmp(buf, g_cortex_root_alias, g_cortex_root_alias_len) == 0 &&
            ((size_t)ret == g_cortex_root_alias_len || buf[g_cortex_root_alias_len] == '/')) {
            rlen = g_cortex_root_alias_len;
            prefix = g_cortex_root_alias;
        }
        if ((size_t)ret >= rlen && memcmp(buf, prefix, rlen) == 0 &&
            ((size_t)ret == rlen || buf[rlen] == '/')) {
            size_t new_len = ret - rlen;
            if (new_len == 0) {
                buf[0] = '/';
                return 1;
            } else {
                memmove(buf, buf + rlen, new_len);
                return (ssize_t)new_len;
            }
        }
    }

    return ret;
}

// Android's SELinux label, which the xattr hooks keep away from guest programs.
static const char k_selinux_xattr[] = "security.selinux";

static int is_selinux_xattr(const char *name) {
    return name != NULL && strcmp(name, k_selinux_xattr) == 0;
}

// Removes "security.selinux" from a listxattr() result (NUL-separated names); returns the new length.
static ssize_t drop_selinux_xattr(char *list, ssize_t len) {
    if (!list || len <= 0) return len;
    ssize_t out = 0;
    ssize_t i = 0;
    while (i < len) {
        size_t name_len = strnlen(list + i, (size_t)(len - i));
        ssize_t entry = (ssize_t)name_len + 1;
        if (entry > len - i) entry = len - i;
        if (name_len != sizeof(k_selinux_xattr) - 1 || memcmp(list + i, k_selinux_xattr, name_len) != 0) {
            memmove(list + out, list + i, (size_t)entry);
            out += entry;
        }
        i += entry;
    }
    return out;
}

// Library directories of the rootfs: those musl's ld.so searches. go_programs.c picks entries of
// this list by index (for the --library-path it hands the programs a Go binary starts), and
// SessionLauncher.kt exports the same ones in LD_LIBRARY_PATH.
static const char *const k_rootfs_lib_dirs[] = {
    "/lib", "/usr/lib", "/usr/local/lib",
};

// Whether the ':'-separated list holds the directory dir[0..dir_len) as one of its entries.
static int lib_dir_list_has(const char *list, const char *dir, size_t dir_len) {
    if (!list) return 0;
    for (const char *p = list; *p;) {
        const char *end = strchr(p, ':');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        if (len == dir_len && memcmp(p, dir, len) == 0) return 1;
        if (!end) break;
        p = end + 1;
    }
    return 0;
}

// Appends the rootfs library directories as a ':'-separated list (with a leading ':' when
// `separate` is set), leaving out those that `have` (a list too, or NULL) names already: the
// caller's LD_LIBRARY_PATH is usually this very list, and ld.so spends time on every directory of
// the list it is given, in every program that is started, and tries it again for each library that
// is not found. Returns the new length.
static size_t append_rootfs_lib_dirs_missing_from(char *out, size_t outsz, size_t used, int separate, const char *have) {
    for (size_t i = 0; i < sizeof(k_rootfs_lib_dirs) / sizeof(k_rootfs_lib_dirs[0]); i++) {
        size_t dir_len = strlen(k_rootfs_lib_dirs[i]);
        if (have && have[0] != '\0') {
            char full[PATH_MAX];
            size_t n = cortex_append(full, sizeof(full), 0, g_cortex_root, g_cortex_root_len);
            n = cortex_append(full, sizeof(full), n, k_rootfs_lib_dirs[i], dir_len);
            if (lib_dir_list_has(have, full, n)) continue;
        }
        if (separate) used = cortex_append(out, outsz, used, ":", 1);
        separate = 1;
        used = cortex_append(out, outsz, used, g_cortex_root, g_cortex_root_len);
        used = cortex_append(out, outsz, used, k_rootfs_lib_dirs[i], dir_len);
    }
    return used;
}

// All of them.
static size_t append_rootfs_lib_dirs(char *out, size_t outsz, size_t used, int separate) {
    return append_rootfs_lib_dirs_missing_from(out, outsz, used, separate, NULL);
}
