// A statically linked program: its own system calls (not the C library's hooks) must still see the
// rootfs. Built with gcc -static; the hook gives it the gosys code before it starts.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/stat.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
#define RAW0(nr) ({ register long x0 __asm__("x0") = 0; register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc"); x0; })
#define RAW2(nr, a, b) ({ register long x0 __asm__("x0") = (long)(a); register long x1 __asm__("x1") = (long)(b); register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x8) : "memory", "cc"); x0; })
#define RAW3(nr, a, b, c) ({ register long x0 __asm__("x0") = (long)(a); register long x1 __asm__("x1") = (long)(b); register long x2 __asm__("x2") = (long)(c); register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc"); x0; })
#define RAW4(nr, a, b, c, d) ({ register long x0 __asm__("x0") = (long)(a); register long x1 __asm__("x1") = (long)(b); register long x2 __asm__("x2") = (long)(c); register long x3 __asm__("x3") = (long)(d); register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory", "cc"); x0; })
int main(int argc, char **argv) {
    (void)argc;
    printf("static pid %ld\n", RAW0(172));
    // openat / read / close by number, past the C library
    long fd = RAW3(56 /*openat*/, (long)AT_FDCWD, (long)"/etc/alpine-release", O_RDONLY | O_CLOEXEC);
    char buf[64] = {0};
    long n = fd >= 0 ? RAW3(63 /*read*/, fd, (long)buf, sizeof(buf) - 1) : -1;
    if (fd >= 0) RAW2(57, fd, 0);
    ck("static-raw-open-etc", fd >= 0 && n >= 5 && memcmp(buf, "3.24.", 5) == 0, buf);
    // the working directory, as the program sees it
    { int cr = chdir("/etc"); int ce = errno;
      memset(buf, '#', sizeof(buf));
      n = RAW2(17 /*getcwd*/, (long)buf, sizeof(buf)); buf[n > 0 ? n - 1 : 0] = 0;
      { char d[160]; snprintf(d, sizeof(d), "chdir=%d errno=%s n=%ld cwd=[%s]", cr, strerror(ce), n, buf);
        ck("static-raw-getcwd", n > 1 && strcmp(buf, "/etc") == 0, d); } }
    // stat by number
    unsigned char st[128];
    long r = RAW4(79 /*newfstatat*/, (long)AT_FDCWD, (long)"/etc/alpine-release", (long)st, 0);
    ck("static-raw-stat", r == 0, "newfstatat(/etc/alpine-release) failed");
    r = RAW4(79, (long)AT_FDCWD, (long)"/no/such/file-zzz", (long)st, 0);
    ck("static-raw-stat-missing", r == -2, "newfstatat of a name that is not there did not answer -ENOENT");
    // faccessat by number
    r = RAW4(48, (long)AT_FDCWD, (long)"/bin/echo", 0 /*F_OK*/, 0);
    ck("static-raw-faccessat", r == 0, "faccessat(/bin/echo)");
    // readlink of the program itself
    n = RAW4(78 /*readlinkat*/, (long)AT_FDCWD, (long)"/proc/self/exe", (long)buf, sizeof(buf) - 1); buf[n > 0 ? n : 0] = 0;
    ck("static-raw-proc-self-exe", n > 0 && strcmp(buf, argv[0]) == 0, buf);
    // execve by number: a program of the rootfs, a script, one by a name without a slash
    if (argc == 99) return 0;
    pid_t pid = fork();
    if (pid == 0) {
        char *a[] = {(char *)"/bin/echo", (char *)"static-raw-exec-ok", NULL};
        char *e[] = {NULL};
        RAW3(221, (long)"/bin/echo", (long)a, (long)e);
        printf("static-raw-exec failed: %ld\n", RAW0(172)); // not reached
        _exit(99);
    }
    int ws; waitpid(pid, &ws, 0);
    ck("static-raw-execve", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve(\"/bin/echo\") by number did not run");
    pid = fork();
    if (pid == 0) {
        char *a[] = {(char *)"/tmp/cortex-test/s1.sh", (char *)"from-static", NULL};
        char *e[] = {NULL};
        RAW3(221, (long)"/tmp/cortex-test/s1.sh", (long)a, (long)e);
        _exit(99);
    }
    waitpid(pid, &ws, 0);
    ck("static-raw-execve-script", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() by number of a \"#!\" script did not run");
    pid = fork();
    if (pid == 0) {
        chdir("/bin");
        char *a[] = {(char *)"echo", (char *)"bare-name-ok", NULL};
        char *e[] = {NULL};
        RAW3(221, (long)"echo", (long)a, (long)e);
        _exit(99);
    }
    waitpid(pid, &ws, 0);
    ck("static-raw-execve-no-slash", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve(\"echo\") with no slash did not run ./echo of the working directory");
    pid = fork();
    if (pid == 0) {
        char *a[] = {(char *)"x", NULL};
        char *e[] = {NULL};
        long rr = RAW3(221, (long)"/no/such/program-zzz", (long)a, (long)e);
        _exit(rr == -2 ? 0 : 1);
    }
    waitpid(pid, &ws, 0);
    ck("static-raw-execve-enoent", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() of a missing program did not answer -ENOENT");
    pid = fork();
    if (pid == 0) {
        char *a[] = {(char *)"/system/bin/toybox", (char *)"echo", (char *)"android-ok", NULL};
        char *e[] = {(char *)"PATH=/system/bin", NULL};
        RAW3(221, (long)"/system/bin/toybox", (long)a, (long)e);
        _exit(99);
    }
    waitpid(pid, &ws, 0);
    ck("static-raw-execve-android", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() of Android's toybox failed");
    // calls Android's filter refuses
    ck("static-setuid-ok", RAW2(146, 1000, 0) == 0, "setuid by number");
    ck("static-setgid-ok", RAW2(144, 1000, 0) == 0, "setgid by number");
    ck("static-faccessat2-enosys", RAW4(439, (long)AT_FDCWD, (long)"/bin/echo", 0, 0) == -38, "faccessat2 did not answer -ENOSYS");
    pid = fork();
    if (pid == 0) _exit(RAW0(220 | 0) == 0 ? 1 : 2); // (just a fork: the clone call of pthread_create is below)
    waitpid(pid, &ws, 0);
    ck("static-fork", WIFEXITED(ws) && WEXITSTATUS(ws) == 2, "fork()");
    printf("%s\n", fails ? "t_static: FAILED" : "t_static: all passed");
    return fails != 0;
}
