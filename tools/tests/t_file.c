// File system calls through the hook. Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <glob.h>
#include <ftw.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/inotify.h>
#include <sys/xattr.h>
#include <limits.h>
#include <stdint.h>
#include <sys/syscall.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
// Symbols musl does not export, only the hook does (weak, so a link without the hook still works)
extern char *getwd(char *) __attribute__((weak));
int scandirat(int, const char *, struct dirent ***, int (*)(const struct dirent *), int (*)(const struct dirent **, const struct dirent **)) __attribute__((weak));
struct open_how { uint64_t flags, mode, resolve; };
static int nftw_calls, nftw_paths_ok = 1, nftw_saw_dir;
static int nftw_cb(const char *p, const struct stat *sb, int flag, struct FTW *t) {
    (void)sb; (void)t;
    nftw_calls++;
    if (strncmp(p, "/tmp/cortex-test/tree", 21) != 0) nftw_paths_ok = 0;
    if (flag == FTW_D && strcmp(p, "/tmp/cortex-test/tree") == 0) nftw_saw_dir = 1;
    return 0;
}
static int ftw_calls, ftw_paths_ok = 1;
static int ftw_cb(const char *p, const struct stat *sb, int flag) {
    (void)sb; (void)flag;
    ftw_calls++;
    if (strncmp(p, "/tmp/cortex-test/tree", 21) != 0) ftw_paths_ok = 0;
    return 0;
}
int main(void) {
    struct stat st;
    char buf[PATH_MAX];
    ssize_t n = 0;
    // link()
    char dir[64]; snprintf(dir, sizeof(dir), "/tmp/cortex-test/f-%d", (int)getpid()); mkdir(dir, 0755); chdir(dir);
    int fd = open("a", O_WRONLY | O_CREAT | O_TRUNC, 0644); write(fd, "one\n", 4); close(fd);
    fd = open("b", O_WRONLY | O_CREAT | O_TRUNC, 0644); write(fd, "keep\n", 5); close(fd);
    { int r = link("a", "b"); int e = errno; char d[64]; snprintf(d, sizeof(d), "link(a,b)=%d errno=%s", r, strerror(e));
      ck("link-existing-is-eexist", r == -1 && e == EEXIST, d); }
    fd = open("b", O_RDONLY); n = read(fd, buf, 16); close(fd);
    ck("link-existing-keeps-target", n == 5 && memcmp(buf, "keep\n", 5) == 0, "the name that existed for link() was replaced");
    { int r = link("a", "c"); int e = errno; char d[96]; snprintf(d, sizeof(d), "link(a,c)=%d errno=%s a.nlink=%lld c.nlink=%lld", r, strerror(e),
          (long long)(stat("a", &st) == 0 ? st.st_nlink : -1), (long long)(stat("c", &st) == 0 ? st.st_nlink : -1));
      ck("hardlink", r == 0 && stat("c", &st) == 0 && st.st_nlink == 2 && stat("a", &st) == 0 && st.st_nlink == 2, d); }
    unlink("c");
    ck("hardlink-after-unlink", stat("a", &st) == 0 && st.st_nlink == 1, "st_nlink after unlink of the other name");
    // links to a link
    symlink("a", "s");
    { int r = link("s", "s2"); int e = errno; char d[64]; snprintf(d, sizeof(d), "link(s,s2)=%d errno=%s", r, strerror(e));
      ck("link-of-symlink-is-symlink", r == 0 && lstat("s2", &st) == 0 && S_ISLNK(st.st_mode), d); }
    n = readlink("s2", buf, sizeof(buf));
    ck("link-of-symlink-same-target", n == 1 && buf[0] == 'a', "the new symbolic link does not point where the old one does");
    unlink("s2");
    { int r = linkat(AT_FDCWD, "s", AT_FDCWD, "s3", AT_SYMLINK_FOLLOW); int e = errno; char d[128];
      snprintf(d, sizeof(d), "linkat=%d errno=%s lstat.ok=%d islnk=%d nlink=%lld", r, strerror(e), lstat("s3", &st) == 0, lstat("s3", &st) == 0 ? (int)S_ISLNK(st.st_mode) : -1,
               lstat("s3", &st) == 0 ? (long long)st.st_nlink : -1LL);
      ck("linkat-follow", r == 0 && lstat("s3", &st) == 0 && !S_ISLNK(st.st_mode) && st.st_nlink == 2, d); }
    unlink("s3");
    // renameat2(RENAME_NOREPLACE)
    fd = open("g", O_WRONLY | O_CREAT | O_TRUNC, 0644); write(fd, "two\n", 4); close(fd);
    ck("rename-noreplace-existing", renameat2(AT_FDCWD, "g", AT_FDCWD, "a", RENAME_NOREPLACE) == -1 && errno == EEXIST, "renameat2(RENAME_NOREPLACE) replaced the file");
    fd = open("a", O_RDONLY); n = read(fd, buf, 16); close(fd);
    ck("rename-noreplace-keeps-old", n == 4 && memcmp(buf, "one\n", 4) == 0, "the file that was to be kept changed");
    ck("rename-noreplace-new", renameat2(AT_FDCWD, "g", AT_FDCWD, "h", RENAME_NOREPLACE) == 0 && stat("h", &st) == 0, "renameat2(RENAME_NOREPLACE) to a free name failed");
    // inotify
    int ifd = inotify_init();
    int w = inotify_add_watch(ifd, "/tmp/cortex-test/no-such-dir-xyz", IN_CREATE);
    ck("inotify-missing-is-enoent", w == -1 && errno == ENOENT && lstat("/tmp/cortex-test/no-such-dir-xyz", &st) == -1, "a watch on a name that is not there made a directory");
    // access()
    { int r = faccessat(AT_FDCWD, "/proc/cpuinfo", W_OK, 0); int e = errno; char d[64]; snprintf(d, sizeof(d), "faccessat=%d errno=%s", r, r < 0 ? strerror(e) : "granted");
      ck("access-proc-cpuinfo-not-writable", r == -1 && (e == EACCES || e == EROFS), d); }
    { int r = faccessat(AT_FDCWD, "/proc/version", W_OK, 0); int e = errno; char d[64]; snprintf(d, sizeof(d), "faccessat=%d errno=%s", r, r < 0 ? strerror(e) : "granted");
      ck("access-proc-version-not-writable", r == -1, d); }
    { int r = faccessat(AT_FDCWD, "/proc/self/status", W_OK, 0); char d[64]; snprintf(d, sizeof(d), "faccessat=%d errno=%s", r, r < 0 ? strerror(errno) : "granted");
      printf("INFO access-proc-self-status-writable %s\n", d); }
    ck("access-own-file-writable", faccessat(AT_FDCWD, "a", W_OK, 0) == 0, "W_OK refused on the program's own file");
    open("x", O_WRONLY | O_CREAT | O_TRUNC, 0755); close(fd);
    ck("access-exec-bit", faccessat(AT_FDCWD, "x", X_OK, 0) == 0 && faccessat(AT_FDCWD, "a", X_OK, 0) == -1 && errno == EACCES, "X_OK does not follow the mode bits");
    // extended attributes
    ck("xattr-set", setxattr("a", "user.t1", "v", 1, 0) == 0, "setxattr");
    ssize_t sz = listxattr("a", NULL, 0);
    char names[512]; ssize_t sz2 = listxattr("a", names, sizeof(names));
    int has_sel = 0; for (ssize_t i = 0; i < sz2; i += strlen(names + i) + 1) if (strcmp(names + i, "security.selinux") == 0) has_sel = 1;
    ck("xattr-list-size", sz == sz2 && sz == (ssize_t)strlen("user.t1") + 1, "listxattr(size) and listxattr(names) disagree, or the label is counted");
    ck("xattr-list-no-selinux", sz2 > 0 && !has_sel && strncmp(names, "user.t1", 7) == 0, "the SELinux label is in the list, or user.t1 is not");
    fd = open("a", O_RDONLY);
    sz = flistxattr(fd, NULL, 0); sz2 = flistxattr(fd, names, sizeof(names));
    ck("xattr-flist-size", sz == sz2, "flistxattr(size) and flistxattr(names) disagree");
    close(fd);
    // the size of a link is that of its target as the program reads it
    ck("symlink-size", lstat("/bin/sh", &st) == 0 && S_ISLNK(st.st_mode) && st.st_size == (off_t)strlen("/bin/busybox"), "lstat(/bin/sh).st_size is not the length of /bin/busybox");
    n = readlink("/bin/sh", buf, sizeof(buf)); buf[n > 0 ? n : 0] = 0;
    ck("readlink-rootfs-link", n == (ssize_t)strlen("/bin/busybox") && strcmp(buf, "/bin/busybox") == 0, buf);
    // "/.." and paths that climb to the root
    ck("root-dotdot", stat("/..", &st) == 0 && stat("/../../..", &st) == 0 && stat("/usr/../etc/alpine-release", &st) == 0 && S_ISREG(st.st_mode), "stat() of /.. and the like failed");
    ck("root-dotdot-escapes-nothing", stat("/../data", &st) == 0 && S_ISDIR(st.st_mode) && stat("/../../..", &st) == 0 && S_ISDIR(st.st_mode), "stat() of /../data and /../../..");
    { int r = open("/../etc/alpine-release", O_RDONLY); char d[64]; snprintf(d, sizeof(d), "open=%d errno=%s", r, r < 0 ? strerror(errno) : "ok");
      ck("root-dotdot-open", r >= 0, d); if (r >= 0) close(r); }
    mkdir("d1", 0755); mkdir("d1/d2", 0755); mkdir("d1/d2/d3", 0755);
    int dfd = open("d1/d2/d3", O_RDONLY | O_DIRECTORY);
    { int r = fstatat(dfd, "../../../../../../etc/alpine-release", &st, 0); int e = errno; char d[96]; snprintf(d, sizeof(d), "fstatat=%d errno=%s", r, strerror(e));
      ck("at-call-climbs-to-root", r == 0 && S_ISREG(st.st_mode), d); }
    ck("at-call-climbs-above-root", fstatat(dfd, "../../../../../../../../../../../etc/alpine-release", &st, 0) == 0 && S_ISREG(st.st_mode), "fstatat(dirfd, 11 x ..) failed");
    ck("at-call-below-stays-below", fstatat(dfd, "../../d2/d3", &st, 0) == 0 && S_ISDIR(st.st_mode) && fstatat(dfd, "../../d1/d2/d3", &st, 0) == -1, "fstatat(dirfd, \"../../d2/d3\") / \"../../d1/d2/d3\"");
    int efd = openat(dfd, "../../../../../../etc/alpine-release", O_RDONLY);
    ck("openat-climbs-to-root", efd >= 0, "openat(dirfd, 6 x ..) failed");
    if (efd >= 0) { n = read(efd, buf, 16); close(efd); ck("openat-climbs-reads-right-file", n >= 5 && memcmp(buf, "3.24.", 5) == 0, buf); }
    efd = openat(dfd, "../../../../../../../../../../../../etc/alpine-release", O_RDONLY);
    ck("openat-climbs-above-root", efd >= 0, "openat(dirfd, 12 x ..) failed");
    if (efd >= 0) close(efd);
    efd = openat(dfd, "../../d2/d3", O_RDONLY | O_DIRECTORY);
    ck("openat-below-stays-below", efd >= 0, "openat(dirfd, \"../../d1/d2/d3\") failed");
    if (efd >= 0) close(efd);
    ck("at-call-stays-below", fstatat(dfd, "../d3", &st, 0) == 0 && S_ISDIR(st.st_mode), "fstatat(dirfd, \"../d3\") failed");
    close(dfd);
    // openat2 (the kernel's here; the walk of upstream 1.29.2 where it has none)
    int rfd = open("/", O_RDONLY | O_DIRECTORY);
    struct open_how how = { .flags = O_RDONLY | O_CLOEXEC, .mode = 0, .resolve = 0x08 /* RESOLVE_BENEATH */ };
    int o2 = (int)syscall(437, rfd, "etc/alpine-release", &how, sizeof(how));
    ck("openat2-resolve-beneath", o2 >= 0, "openat2(RESOLVE_BENEATH) of etc/alpine-release failed");
    if (o2 >= 0) close(o2);
    how.resolve = 0x08; o2 = (int)syscall(437, rfd, "../etc/alpine-release", &how, sizeof(how));
    ck("openat2-beneath-refuses-escape", o2 == -1 && (errno == EXDEV || errno == ENOTDIR), "openat2(RESOLVE_BENEATH) let \"..\" out");
    close(rfd);
    // /proc files that are made: read again after a rewind, on the descriptor and on a copy of it
    fd = open("/proc/uptime", O_RDONLY);
    n = read(fd, buf, 64); int n2 = (int)lseek(fd, 0, SEEK_SET); ssize_t n3 = read(fd, buf, 64);
    ck("proc-uptime-rewind", n > 0 && n2 == 0 && n3 > 0, "/proc/uptime is empty after a rewind");
    int fd2 = fcntl(fd, F_DUPFD, 10);
    lseek(fd2, 0, SEEK_SET); n3 = read(fd2, buf, 64);
    ck("proc-uptime-rewind-dup", n3 > 0, "/proc/uptime is empty after a rewind on a copy of the descriptor");
    close(fd); close(fd2);
    fd = open("/proc/self/status", O_RDONLY); n = read(fd, buf, sizeof(buf) - 1); close(fd); buf[n > 0 ? n : 0] = 0;
    ck("proc-status-uid-root", n > 0 && strstr(buf, "Uid:\t0\t0\t0\t0\n") != NULL, "the Uid line of /proc/self/status does not say 0 0 0 0");
    ck("proc-self-dir-owner", stat("/proc/self", &st) == 0 && st.st_uid == 0 && st.st_gid == 0, "the owner of /proc/self is not root");
    // glob()
    glob_t g; int gr = glob("/etc/apk/*", 0, NULL, &g);
    int all = gr == 0 && g.gl_pathc > 0;
    for (size_t i = 0; all && i < g.gl_pathc; i++) if (strncmp(g.gl_pathv[i], "/etc/apk/", 9) != 0) all = 0;
    ck("glob-guest-paths", all, "glob() answers paths with the rootfs's own prefix, or found nothing");
    if (gr == 0) globfree(&g);
    // remove(), nftw() and ftw(): the C library's own walks of the files, which did not map the
    // paths of the rootfs (#113, #114)
    mkdir("/tmp/cortex-test/tree", 0755); mkdir("/tmp/cortex-test/tree/sub", 0755);
    fd = open("/tmp/cortex-test/tree/sub/f", O_WRONLY | O_CREAT | O_TRUNC, 0644); close(fd);
    ck("remove-guest-file", remove("/tmp/cortex-test/tree/sub/f") == 0 && access("/tmp/cortex-test/tree/sub/f", F_OK) != 0, strerror(errno));
    ck("remove-guest-dir", remove("/tmp/cortex-test/tree/sub") == 0 && access("/tmp/cortex-test/tree/sub", F_OK) != 0, strerror(errno));
    nftw_calls = 0; nftw_paths_ok = 1;
    int nr = nftw("/tmp/cortex-test/tree", nftw_cb, 8, 0);
    ck("nftw-guest-paths", nr == 0 && nftw_calls >= 1 && nftw_paths_ok && nftw_saw_dir, "nftw() did not walk /tmp/cortex-test/tree with the paths asked for");
    ftw_calls = 0; ftw_paths_ok = 1;
    int fr = ftw("/tmp/cortex-test/tree", ftw_cb, 8);
    ck("ftw-guest-paths", fr == 0 && ftw_calls >= 1 && ftw_paths_ok, "ftw() did not walk /tmp/cortex-test/tree with the paths asked for");
    rmdir("/tmp/cortex-test/tree");
    // the working directory and real paths
    chdir("/etc");
    ck("getcwd", getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, "/etc") == 0, buf);
    n = readlink("/proc/self/cwd", buf, sizeof(buf)); buf[n > 0 ? n : 0] = 0;
    ck("proc-self-cwd", n == 4 && strcmp(buf, "/etc") == 0, buf);
    fd = open("/etc/alpine-release", O_RDONLY);
    char link[64]; snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = readlink(link, buf, sizeof(buf)); buf[n > 0 ? n : 0] = 0; close(fd);
    // (the /proc/self/fd/N links answer the real path by upstream's design: programs whose own raw
    // calls go on with the path, as Bun's and Zig's realpath() does, need it)
    printf("INFO proc-self-fd-link %s\n", buf);
    ck("realpath", realpath("/bin/sh", buf) != NULL && strcmp(buf, "/bin/busybox") == 0, buf);
    // more of the C library's own file calls (upstream 1.30.9): get_current_dir_name(), getwd(),
    // pathconf(), scandirat(), and a file call by number through syscall()
    {
        char *gc = get_current_dir_name();
        ck("get-current-dir-name", gc && strcmp(gc, "/etc") == 0, gc ? gc : "NULL");
        free(gc);
        char w[PATH_MAX];
        ck("getwd", getwd != NULL && chdir("/") == 0 && getwd(w) != NULL && strcmp(w, "/") == 0, getwd ? w : "not exported");
        ck("pathconf-guest", pathconf("/etc/alpine-release", _PC_NAME_MAX) > 0, "pathconf() answered -1");
        struct dirent **nl = NULL;
        int n1 = scandirat ? scandirat(AT_FDCWD, "/etc/apk", &nl, NULL, alphasort) : -1;
        ck("scandirat-guest", n1 > 0, "scandirat() found nothing in /etc/apk");
        if (n1 > 0) { for (int i = 0; i < n1; i++) free(nl[i]); free(nl); }
        int sfd = (int)syscall(SYS_openat, AT_FDCWD, "/etc/alpine-release", O_RDONLY | O_CLOEXEC, 0);
        ck("syscall-openat-number", sfd >= 0, strerror(errno));
        if (sfd >= 0) close(sfd);
        struct stat sst;
        ck("syscall-newfstatat-number", syscall(SYS_newfstatat, AT_FDCWD, "/etc/alpine-release", &sst, 0) == 0 && sst.st_size > 0, strerror(errno));
    }
    chdir("/etc");
    ck("realpath-dot", realpath(".", buf) != NULL && strcmp(buf, "/etc") == 0, buf);
    chdir("/"); ck("getcwd-root", getcwd(buf, sizeof(buf)) != NULL && strcmp(buf, "/") == 0, buf);
    struct statfs sfs; struct statvfs svs;
    ck("statfs-statvfs", statfs("/", &sfs) == 0 && statvfs("/", &svs) == 0 && svs.f_bsize > 0, "statfs()/statvfs() of / failed");
    char tmpl[] = "/tmp/cortex-test/tmp.XXXXXX"; fd = mkstemp(tmpl);
    ck("mkstemp", fd >= 0 && write(fd, "m", 1) == 1 && strncmp(tmpl, "/tmp/cortex-test/", 9) == 0, "mkstemp()");
    if (fd >= 0) close(fd);
    if (fd >= 0) unlink(tmpl);
    printf("%s\n", fails ? "t_file: FAILED" : "t_file: all passed");
    return fails != 0;
}
