// Shared memory and locks: POSIX (files of the rootfs's tmp/shm through the hook), System V, memfd locks.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/ipc.h>
#include <sys/shm.h>
#include <semaphore.h>
#include <sys/syscall.h>
#include <stdio.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
int main(void) {
    char detail[256];
    // POSIX shared memory
    int fd = shm_open("/t-shm", O_RDWR | O_CREAT | O_TRUNC, 0600);
    int ok = fd >= 0 && ftruncate(fd, 4096) == 0;
    int *p = ok ? mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0) : MAP_FAILED;
    ok = ok && p != MAP_FAILED;
    if (ok) p[0] = 4242;
    snprintf(detail, sizeof(detail), "%s", strerror(errno));
    ck("shm-open-map", ok, detail);
    if (ok) {
        struct stat st; fstat(fd, &st);
        pid_t pid = fork();
        if (pid == 0) { int *q = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0); _exit(q != MAP_FAILED && q[0] == 4242 ? 42 : 1); }
        int st2; waitpid(pid, &st2, 0);
        ck("shm-shared-after-fork", WIFEXITED(st2) && WEXITSTATUS(st2) == 42, "the child did not see the parent's bytes");
        ck("shm-is-regular-file", S_ISREG(st.st_mode), "shm_open() did not make a regular file");
    }
    if (p != MAP_FAILED) munmap(p, 4096);
    if (fd >= 0) close(fd);
    ck("shm-unlink", shm_unlink("/t-shm") == 0, strerror(errno));
    // named semaphores: a second sem_open() of the name gives the first one's address
    sem_t *s1 = sem_open("/t-sem", O_CREAT | O_EXCL, 0600, 1);
    sem_t *s2 = s1 == SEM_FAILED ? SEM_FAILED : sem_open("/t-sem", 0);
    snprintf(detail, sizeof(detail), "s1=%p s2=%p %s", (void *)s1, (void *)s2, strerror(errno));
    ck("sem-open", s1 != SEM_FAILED, detail);
    ck("sem-open-same-address", s1 != SEM_FAILED && s2 == s1, detail);
    if (s1 != SEM_FAILED) {
        int v = -1; sem_getvalue(s1, &v);
        ok = sem_trywait(s1) == 0 && sem_trywait(s1) == -1 && errno == EAGAIN && sem_post(s1) == 0;
        pid_t pid = fork();
        if (pid == 0) { struct timespec ts = { .tv_sec = 2 }; int r = sem_timedwait(s1, &ts); _exit(r == 0 ? 0 : 1); }
        ok = ok && sem_post(s1) == 0;
        int st2; waitpid(pid, &st2, 0);
        ck("sem-wait-post", ok && WIFEXITED(st2) && WEXITSTATUS(st2) == 0 && v == 1, "semaphore operations failed");
        ck("sem-close-twice", sem_close(s2) == 0 && sem_close(s1) == 0, "sem_close()");
        sem_unlink("/t-sem");
    }
    // System V shared memory
    int id = shmget(IPC_PRIVATE, 8192, IPC_CREAT | 0600);
    int *sv = id < 0 ? (void *)-1 : shmat(id, NULL, 0);
    ok = id >= 0 && sv != (void *)-1;
    if (ok) { sv[0] = 777; sv[2047] = 778; }
    ck("sysv-shmget-shmat", ok, strerror(errno));
    if (ok) {
        pid_t pid = fork();
        if (pid == 0) { int *q = shmat(id, NULL, SHM_RDONLY); _exit(q != (void *)-1 && q[0] == 777 && q[2047] == 778 && shmdt((char *)q + 8) == 0 ? 0 : 1); }
        int st2; waitpid(pid, &st2, 0);
        ck("sysv-shm-shared", WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "the child could not attach/read, or shmdt() of an inner address failed");
        shmdt(sv); ck("sysv-shmctl-rmid", shmctl(id, IPC_RMID, NULL) == 0, strerror(errno));
    }
    // a memfd's locks, between a parent and its child
    int mfd = -1;
#ifdef __NR_memfd_create
    mfd = (int)syscall(__NR_memfd_create, "t-lock", MFD_CLOEXEC);
#endif
    struct flock fl; memset(&fl, 0, sizeof(fl)); fl.l_type = F_WRLCK; fl.l_whence = SEEK_SET; fl.l_len = 1;
    ok = mfd >= 0 && fcntl(mfd, F_SETLK, &fl) == 0;
    ck("memfd-lock", ok, strerror(errno));
    if (ok) {
        pid_t pid = fork();
        if (pid == 0) { struct flock f2; memset(&f2, 0, sizeof(f2)); f2.l_type = F_WRLCK; f2.l_whence = SEEK_SET; f2.l_len = 1;
                        int r = fcntl(mfd, F_SETLK, &f2); _exit(r == -1 && (errno == EACCES || errno == EAGAIN) ? 0 : (r == 0 ? 3 : 4)); }
        int st2; waitpid(pid, &st2, 0);
        ck("memfd-lock-excludes", WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "the child's lock on the memfd did not conflict with the parent's");
        fl.l_type = F_UNLCK; ok = fcntl(mfd, F_SETLK, &fl) == 0;
        pid = fork();
        if (pid == 0) { struct flock f2; memset(&f2, 0, sizeof(f2)); f2.l_type = F_WRLCK; f2.l_whence = SEEK_SET; f2.l_len = 1;
                        int r = fcntl(mfd, F_SETLK, &f2); _exit(r == 0 ? 0 : 5); }
        waitpid(pid, &st2, 0);
        ck("memfd-unlock-lets-other-lock", ok && WIFEXITED(st2) && WEXITSTATUS(st2) == 0, "the child could not lock after the parent unlocked");
    }
    if (mfd >= 0) close(mfd);
    printf("%s\n", fails ? "t_shm: FAILED" : "t_shm: all passed");
    return fails != 0;
}
