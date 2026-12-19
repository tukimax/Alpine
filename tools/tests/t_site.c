// A statically linked program whose execve() calls have to reach the rootfs's programs (the
// kernel would start Android's /bin/sh, or refuse a program of the app's storage). It is built
// twice by tools/test-cortex-musl.sh: as t_site, with room for the gosys code between its segments
// (the hook gives it the code before it starts, so the calls are gosys's), and as t_site_packed,
// linked with -Wl,-z,max-page-size=4096, without room (the hook records where it starts programs,
// exec_sites.h, and the exec runner routes those calls). The calls are made with "svc #0" of its
// own, past the C library. Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/wait.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
#define RAW3(nr, a, b, c) ({ register long x0 __asm__("x0") = (long)(a); register long x1 __asm__("x1") = (long)(b); register long x2 __asm__("x2") = (long)(c); register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory", "cc"); x0; })
#define RAW0(nr) ({ register long x0 __asm__("x0") = 0; register long x8 __asm__("x8") = (nr); __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8) : "memory", "cc"); x0; })
extern char **environ;
int main(int argc, char **argv) {
    (void)argc;
    if (getenv("T_SITE_CHILD") && strcmp(getenv("T_SITE_CHILD"), argv[1] ? argv[1] : "") == 0) {
        printf("child %s pid %ld\n", argv[1], (long)RAW0(172));
        return 7;
    }
    printf("site pid %ld\n", RAW0(172));
    // /bin/bash exists in the rootfs only: a raw execve() of it reaches Android's tree (-ENOENT)
    char *a1[] = {(char *)"bash", (char *)"-c", (char *)"echo site-bash-ok", NULL};
    char runner_kv[4096]; snprintf(runner_kv, sizeof(runner_kv), "CORTEX_EXEC_RUNNER=%s", getenv("CORTEX_EXEC_RUNNER") ? getenv("CORTEX_EXEC_RUNNER") : "");
    char *e[] = {runner_kv, NULL}; // the runner adds CORTEX_ROOT to it (cx_exec)
    pid_t pid = fork();
    if (pid == 0) { long r = RAW3(221, (long)"/bin/bash", (long)a1, (long)e); printf("execve(/bin/bash) by number: %ld\n", r); _exit(3); }
    int ws; waitpid(pid, &ws, 0);
    ck("site-execve-rootfs-program", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve(\"/bin/bash\") by number did not run");
    char *a2[] = {(char *)"/tmp/cortex-test/s1.sh", (char *)"from-site", NULL};
    pid = fork();
    if (pid == 0) { long r = RAW3(221, (long)"/tmp/cortex-test/s1.sh", (long)a2, (long)e); printf("execve(script) by number: %ld\n", r); _exit(3); }
    waitpid(pid, &ws, 0);
    ck("site-execve-script", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() of a \"#!\" script by number did not run");
    setenv("T_SITE_CHILD", "self", 1);
    char *a3[] = {(char *)"t_site", (char *)"self", NULL};
    pid = fork();
    if (pid == 0) { long r = RAW3(221, (long)"/proc/self/exe", (long)a3, (long)environ); printf("execve(/proc/self/exe) by number: %ld\n", r); _exit(3); }
    waitpid(pid, &ws, 0);
    ck("site-execve-self", WIFEXITED(ws) && WEXITSTATUS(ws) == 7, "execve(\"/proc/self/exe\") did not start this program again");
    char *a4[] = {(char *)"x", NULL};
    pid = fork();
    if (pid == 0) { long r = RAW3(221, (long)"/no/such/program-zzz", (long)a4, (long)e); _exit(r == -2 ? 0 : 1); }
    waitpid(pid, &ws, 0);
    ck("site-execve-enoent", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() of a missing program did not answer -ENOENT");
    char *a5[] = {(char *)"echo", (char *)"bare-name-ok", NULL};
    pid = fork();
    if (pid == 0) { chdir("/bin"); long r = RAW3(221, (long)"echo", (long)a5, (long)e); printf("execve(\"echo\") by number: %ld\n", r); _exit(3); }
    waitpid(pid, &ws, 0);
    ck("site-execve-no-slash", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve(\"echo\") with no slash did not run the file of the working directory");
    char *a6[] = {(char *)"/system/bin/toybox", (char *)"echo", (char *)"android-ok", NULL};
    pid = fork();
    if (pid == 0) { long r = RAW3(221, (long)"/system/bin/toybox", (long)a6, (long)e); printf("execve(toybox) by number: %ld\n", r); _exit(3); }
    waitpid(pid, &ws, 0);
    ck("site-execve-android-program", WIFEXITED(ws) && WEXITSTATUS(ws) == 0, "execve() of Android's toybox did not run");
    printf("%s\n", fails ? "t_site: FAILED" : "t_site: all passed");
    return fails != 0;
}
