// What /proc says of processes, system(), popen(). Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <limits.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
static ssize_t rl(const char *p, char *buf, size_t n) { ssize_t r = readlink(p, buf, n - 1); if (r >= 0) buf[r] = 0; else buf[0] = 0; return r; }
int main(int argc, char **argv) {
    char buf[4096], exe[PATH_MAX], p[128];
    (void)argc;
    // this program's own file
    ssize_t n = rl("/proc/self/exe", exe, sizeof(exe));
    ck("self-exe", n > 0 && strcmp(exe, argv[0]) == 0, exe);
    int fd = open("/proc/self/exe", O_RDONLY);
    char link[64]; snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
    n = rl(link, buf, sizeof(buf)); close(fd);
    printf("INFO self-exe-through-fd %s\n", buf);
    fd = open("/proc/self/comm", O_RDONLY); n = read(fd, buf, 32); close(fd); if (n > 0) buf[n - 1] = 0; else buf[0] = 0;
    ck("self-comm", strcmp(buf, "t_proc") == 0, buf);
    // another program's
    pid_t pid = fork();
    if (pid == 0) { char *a[] = {(char *)"/bin/sleep", (char *)"3", NULL}; execve("/bin/sleep", a, environ); _exit(127); }
    usleep(150000);
    snprintf(p, sizeof(p), "/proc/%d/exe", pid);
    n = rl(p, buf, sizeof(buf));
    ck("other-exe", n > 0 && strcmp(buf, "/bin/busybox") == 0, buf);
    snprintf(p, sizeof(p), "/proc/%d/cmdline", pid);
    fd = open(p, O_RDONLY); n = read(fd, buf, sizeof(buf)); close(fd);
    int ok = n == 13 && strcmp(buf, "/bin/sleep") == 0 && strcmp(buf + 11, "3") == 0;
    ck("other-cmdline", ok, buf);
    snprintf(p, sizeof(p), "/proc/%d/comm", pid);
    fd = open(p, O_RDONLY); n = read(fd, buf, 32); close(fd); if (n > 0) buf[n - 1] = 0; else buf[0] = 0;
    ck("other-comm", strcmp(buf, "sleep") == 0, buf);
    kill(pid, SIGTERM); int st; waitpid(pid, &st, 0);
    // system() and popen() start the rootfs's shell
    int r = system("printf 'system-ok\\n' > /tmp/cortex-test/system.out");
    fd = open("/tmp/cortex-test/system.out", O_RDONLY); n = read(fd, buf, 64); close(fd); if (n > 0) buf[n] = 0; else buf[0] = 0;
    ck("system", r == 0 && strcmp(buf, "system-ok\n") == 0, buf);
    FILE *fp = popen("printf 'popen-%s\\n' \"$0\"", "r");
    n = fp ? fread(buf, 1, 64, fp) : -1; if (n >= 0) buf[n] = 0; else buf[0] = 0;
    int pr = fp ? pclose(fp) : -1;
    ck("popen", pr == 0 && strcmp(buf, "popen-sh\n") == 0, buf);
    // pidof finds a program by its name
    pid = fork();
    if (pid == 0) { char *a[] = {(char *)"sleep", (char *)"4", NULL}; execvp("sleep", a); _exit(127); }
    usleep(150000);
    fp = popen("pidof sleep", "r"); n = fp ? fread(buf, 1, 64, fp) : -1; if (n > 0) buf[n] = 0; else buf[0] = 0; if (fp) pclose(fp);
    char want[32]; snprintf(want, sizeof(want), "%d\n", pid);
    ck("pidof", strcmp(buf, want) == 0, buf);
    kill(pid, SIGKILL); waitpid(pid, &st, 0);
    // ids: the set*id family answers success, and what is set is what the process presents
    int su = setuid(1000), sg = setgid(1000), sgr = setgroups(0, NULL);
    printf("INFO setuid=%d setgid=%d setgroups=%d errno=%s\n", su, sg, sgr, strerror(errno));
    { char d[128]; snprintf(d, sizeof(d), "setuid=%d setgid=%d setgroups=%d errno=%s", su, sg, sgr, strerror(errno));
      ck("setuid-ok", su == 0, d); }

    ck("setuid-seen", getuid() == 1000 && geteuid() == 1000 && (getgid() == 1000 || sg == -1), "get*id() after set*id()");
    fd = open("/proc/self/status", O_RDONLY); n = read(fd, buf, sizeof(buf) - 1); close(fd); if (n > 0) buf[n] = 0; else buf[0] = 0;
    ck("status-after-setuid", strstr(buf, "Uid:\t1000\t1000\t1000\t1000\n") != NULL, "the Uid line after setuid(1000)");
    ck("setuid-back-refused-for-user", setuid(0) == -1 && errno == EPERM, "setuid(0) from user 1000 was not refused (EPERM), as the kernel would");
    printf("%s\n", fails ? "t_proc: FAILED" : "t_proc: all passed");
    return fails != 0;
}
