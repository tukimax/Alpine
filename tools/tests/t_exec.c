// exec*() and posix_spawn*() through the hook. Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <spawn.h>
#include <sys/wait.h>
#include <sys/stat.h>
extern char **environ;
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
static int run_wait(const char *path, char *const argv[], char *const env[], int use_path) {
    pid_t pid;
    int r = use_path ? posix_spawnp(&pid, path, NULL, NULL, argv, env) : posix_spawn(&pid, path, NULL, NULL, argv, env);
    if (r != 0) { errno = r; return -1000 - r; }
    int st = 0; waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : -2000 - WTERMSIG(st);
}
int main(int argc, char **argv) {
    if (argc > 1 && strcmp(argv[1], "child") == 0) { printf("child argv0=%s arg=%s\n", argv[0], argc > 2 ? argv[2] : "?"); return 7; }
    // 1. a program that is not there
    int r = run_wait("/nonexistent/prog", (char *[]){(char *)"prog", NULL}, environ, 0);
    ck("spawn-missing-is-error", r == -1000 - ENOENT, "spawn of a missing program did not answer ENOENT");
    r = run_wait("no-such-cmd-xyz", (char *[]){(char *)"no-such-cmd-xyz", NULL}, environ, 1);
    ck("spawnp-missing-is-error", r == -1000 - ENOENT, "spawnp of a missing program did not answer ENOENT");
    // 2. redirections are kept
    int fd = open("/tmp/cortex-test/spawn.out", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    posix_spawn_file_actions_t fa; posix_spawn_file_actions_init(&fa); posix_spawn_file_actions_adddup2(&fa, fd, 1);
    pid_t pid; char *av[] = {(char *)"echo", (char *)"redirected", NULL};
    r = posix_spawnp(&pid, "/bin/echo", &fa, NULL, av, environ);
    int st; waitpid(pid, &st, 0); close(fd);
    char buf[64] = {0}; fd = open("/tmp/cortex-test/spawn.out", O_RDONLY); read(fd, buf, sizeof(buf) - 1); close(fd);
    ck("spawn-redirection", r == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0 && strcmp(buf, "redirected\n") == 0, buf);
    // 3. exit status and argv reach the child
    char *self = argv[0]; char av2[] = "/tmp/cortex-test/t_exec";
    if (self[0] != '/') self = av2;
    r = run_wait(self, (char *[]){(char *)"t_exec", (char *)"child", (char *)"one", NULL}, environ, 0);
    ck("spawn-exit-status", r == 7, "the child's exit status did not come back");
    // 4. PATH: a directory with a file that may not run is passed over for the next one
    mkdir("/tmp/cortex-test/p1", 0755); mkdir("/tmp/cortex-test/p2", 0755);
    fd = open("/tmp/cortex-test/p1/noexec", O_WRONLY | O_CREAT | O_TRUNC, 0644); write(fd, "x", 1); close(fd);
    fd = open("/tmp/cortex-test/p2/noexec", O_WRONLY | O_CREAT | O_TRUNC, 0755); write(fd, "#!/bin/sh\nexit 0\n", 17); close(fd);
    char pathenv[256]; snprintf(pathenv, sizeof(pathenv), "PATH=/tmp/cortex-test/p1:/tmp/cortex-test/p2");
    char *env[] = {pathenv, NULL};
    r = run_wait("noexec", (char *[]){(char *)"noexec", NULL}, env, 1);
    ck("spawnp-passes-over-unrunnable", r == 0, "the file without the exec bit ended the PATH search");
    // 5. an empty PATH entry is the working directory
    chdir("/tmp/cortex-test/p2");
    snprintf(pathenv, sizeof(pathenv), "PATH=:/nonexistent");
    r = run_wait("noexec", (char *[]){(char *)"noexec", NULL}, env, 1);
    ck("spawnp-empty-path-entry-is-cwd", r == 0, "an empty PATH entry did not name the working directory");
    // 6. a script without "#!" is run by /bin/sh (musl's execvp()/execvpe() do so through execve())
    fd = open("/tmp/cortex-test/p2/noshebang", O_WRONLY | O_CREAT | O_TRUNC, 0755);
    write(fd, "printf 'noshebang-ok\\n'\nexit 3\n", sizeof("printf 'noshebang-ok\\n'\nexit 3\n") - 1); close(fd);
    r = run_wait("noshebang", (char *[]){(char *)"noshebang", NULL}, env, 1);
    // posix_spawnp() runs it with /bin/sh as glibc does (#117); posix_spawn(), without the search,
    // answers the kernel's ENOEXEC (the caller's error)
    ck("spawnp-script-without-shebang-runs-sh", r == 3, "posix_spawnp() did not run the \"#!\"-less script with /bin/sh");
    int sp = posix_spawn(&pid, "/tmp/cortex-test/p2/noshebang", NULL, NULL, (char *[]){(char *)"noshebang", NULL}, env);
    if (sp == 0) { waitpid(pid, &st, 0); }
    ck("spawn-script-without-shebang-is-enoexec", sp == ENOEXEC, "posix_spawn() of a \"#!\"-less script did not answer ENOEXEC");
    setenv("PATH", ":/nonexistent", 1); // an empty entry: the working directory, where the script is
    pid = fork();
    if (pid == 0) { char *a[] = {(char *)"noshebang", NULL}; execvpe("noshebang", a, env); _exit(99); }
    waitpid(pid, &st, 0);
    ck("execvpe-script-without-shebang", WIFEXITED(st) && WEXITSTATUS(st) == 3, "execvpe() did not run the \"#!\"-less script");
    // 7. ENOENT / EACCES from execvp()
    pid = fork();
    if (pid == 0) { char *a[] = {(char *)"nothing-here", NULL}; execvp("nothing-here", a); _exit(errno == ENOENT ? 0 : 1); }
    waitpid(pid, &st, 0);
    ck("execvp-enoent", WIFEXITED(st) && WEXITSTATUS(st) == 0, "execvp() of a missing name did not answer ENOENT");
    pid = fork();
    if (pid == 0) { char *a[] = {(char *)"noexec", NULL}; char *e[] = {(char *)"PATH=/tmp/cortex-test/p1", NULL}; setenv("PATH", "/tmp/cortex-test/p1", 1); execvp("noexec", a); (void)e; _exit(errno == EACCES ? 0 : 1); }
    waitpid(pid, &st, 0);
    ck("execvp-eacces", WIFEXITED(st) && WEXITSTATUS(st) == 0, "execvp() of a file without the exec bit did not answer EACCES");
    // 8. fexecve() of a program of the rootfs by its descriptor
    fd = open("/bin/echo", O_RDONLY);
    pid = fork();
    if (pid == 0) { char *a[] = {(char *)"echo", (char *)"fexecve-ok", NULL}; fexecve(fd, a, environ); _exit(errno); }
    waitpid(pid, &st, 0);
    ck("fexecve-rootfs-program", WIFEXITED(st) && WEXITSTATUS(st) == 0, "fexecve() of /bin/echo failed");
    close(fd);
    // 9. execve() of this program through /proc/self/exe (the BusyBox way)
    if (!getenv("T_EXEC_REEXEC")) {
        setenv("T_EXEC_REEXEC", "1", 1);
        pid = fork();
        if (pid == 0) { char *a[] = {(char *)"t_exec", (char *)"child", (char *)"reexec", NULL}; execve("/proc/self/exe", a, environ); _exit(errno); }
        waitpid(pid, &st, 0);
        ck("execve-proc-self-exe", WIFEXITED(st) && WEXITSTATUS(st) == 7, "execve(\"/proc/self/exe\") did not start this program again");
        unsetenv("T_EXEC_REEXEC");
        // and posix_spawn("/proc/self/exe")
        setenv("T_EXEC_REEXEC", "1", 1);
        char *a3[] = {(char *)"t_exec", (char *)"child", (char *)"spawn", NULL};
        r = run_wait("/proc/self/exe", a3, environ, 0);
        ck("spawn-proc-self-exe", r == 7, "posix_spawn(\"/proc/self/exe\") did not start this program again");
        unsetenv("T_EXEC_REEXEC");
    }
    printf("%s\n", fails ? "t_exec: FAILED" : "t_exec: all passed");
    return fails != 0;
}
