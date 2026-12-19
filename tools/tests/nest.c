// nest NEW_RUNNER ARGV0 [ARG...]: starts a new build of the exec runner as the "program" of the
// installed one (the kernel may exec only the installed runner: it is in the APK's library
// directory), with ARGV0 and ARG... as the command line the new runner is to see, and
// CORTEX_EXEC_BIN=NEW_RUNNER for the installed one. For a check of the runner of this tree.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
extern char **environ;
int main(int argc, char **argv) {
    (void)argc;
    const char *old = getenv("CORTEX_EXEC_RUNNER");
    if (!old || !old[0]) { fprintf(stderr, "nest: CORTEX_EXEC_RUNNER not set\n"); return 125; }
    if (setenv("CORTEX_EXEC_BIN", argv[1], 1) != 0) return 125;
    register long x0 __asm__("x0") = (long)old;
    register long x1 __asm__("x1") = (long)(argv + 2);
    register long x2 __asm__("x2") = (long)environ;
    register long x8 __asm__("x8") = 221;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x8) : "memory");
    fprintf(stderr, "nest: %s: %s\n", old, strerror((int)-x0));
    return 126;
}
