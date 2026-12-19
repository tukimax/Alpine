// Starts a program with one raw execve() system call: past the hook's execve() (which would clean
// the environment of a program outside the rootfs, as for Android's own), naming the target for
// the exec runner as the app's launch.sh does.
//
// usage: rawexec [-0 ARGV0] TARGET PROGRAM [ARG...]
//   CORTEX_EXEC_BIN=TARGET in the environment (the rest is the caller's). PROGRAM's argv is
//   [PROGRAM or ARGV0, ARG...].
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    (void)argc;
    if (strcmp(argv[1], "-e") == 0) { for (char **e = environ; *e; e++) puts(*e); return 0; }
    char **a = argv + 1;          // a[0] TARGET, a[1] PROGRAM, a[2..] ARG
    char *argv0 = a[1];
    if (strcmp(a[0], "-0") == 0) { // a[0] "-0", a[1] ARGV0, a[2] TARGET, a[3] PROGRAM, a[4..] ARG
        argv0 = a[1];
        a += 2;
    }
    if (setenv("CORTEX_EXEC_BIN", a[0], 1) != 0) return 125;
    char *program = a[1];
    char **args = a + 2;          // ARG..., ended by NULL
    // the new argv, in the TARGET slot and the slots after it: [argv0, ARG..., NULL]
    char **nav = a;
    nav[0] = argv0;
    int n = 0;
    for (; args[n]; n++) nav[1 + n] = args[n];
    nav[1 + n] = NULL;
    register long x0 __asm__("x0") = (long)program;
    register long x1 __asm__("x1") = (long)nav;
    register long x2 __asm__("x2") = (long)environ;
    register long x8 __asm__("x8") = 221;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    fprintf(stderr, "rawexec: %s: %s\n", program, strerror((int)-x0));
    return 126;
}
