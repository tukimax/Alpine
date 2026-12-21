// Freestanding userland ELF runner packaged in the APK's nativeLibraryDir (apk_data_file).
// On Android 10+ (targetSdk >= 29), SELinux denies execute_no_trans on writable app storage
// (app_data_file), blocking direct kernel execve() of the rootfs's dynamic linker and static binaries.
// However, appdomain holds execute_no_trans on apk_data_file and (mmap map+execute) + execmem for
// app_data_file, so kernel execve() runs this runner, which maps the target ELF in user space,
// builds its auxiliary vector on the real main stack, and transfers control to its _start.

#include <elf.h>
#include <stdint.h>
#include <stddef.h>

#if defined(__aarch64__)
typedef Elf64_Ehdr Elf_Ehdr;
typedef Elf64_Phdr Elf_Phdr;
typedef Elf64_auxv_t Elf_auxv;
typedef uint64_t uword;
#define ARCH_ELFCLASS ELFCLASS64
#define ARCH_EM EM_AARCH64
#elif defined(__arm__)
typedef Elf32_Ehdr Elf_Ehdr;
typedef Elf32_Phdr Elf_Phdr;
typedef Elf32_auxv_t Elf_auxv;
typedef uint32_t uword;
#define ARCH_ELFCLASS ELFCLASS32
#define ARCH_EM EM_ARM
#else
#error "Unsupported architecture for cortex-exec"
#endif

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef O_RDONLY
#define O_RDONLY 0
#endif
#ifndef PROT_NONE
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#endif
#ifndef MAP_PRIVATE
#define MAP_PRIVATE 0x02
#define MAP_FIXED 0x10
#define MAP_ANONYMOUS 0x20
#define MAP_FAILED ((void *)(long)-1)
#endif
#ifndef PR_SET_NAME
#define PR_SET_NAME 15
#endif
#ifndef SEEK_SET
#define SEEK_SET 0
#endif
#ifndef AT_MINSIGSTKSZ
#define AT_MINSIGSTKSZ 51
#endif

#if defined(__aarch64__)
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long x8 __asm__("x8") = nr;
    register long x0 __asm__("x0") = a0;
    register long x1 __asm__("x1") = a1;
    register long x2 __asm__("x2") = a2;
    register long x3 __asm__("x3") = a3;
    register long x4 __asm__("x4") = a4;
    register long x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
#define SYS_read 63
#define SYS_write 64
#define SYS_openat 56
#define SYS_close 57
#define SYS_lseek 62
#define SYS_pread64 67
#define SYS_exit_group 94
#define SYS_prctl 167
#define SYS_munmap 215
#define SYS_mmap 222
#define SYS_mprotect 226
#elif defined(__arm__)
static inline long sc6(long nr, long a0, long a1, long a2, long a3, long a4, long a5) {
    register long r0 __asm__("r0") = a0;
    register long r1 __asm__("r1") = a1;
    register long r2 __asm__("r2") = a2;
    register long r3 __asm__("r3") = a3;
    register long r4 __asm__("r4") = a4;
    register long r5 __asm__("r5") = a5;
    register long ip __asm__("r12") = nr;
    __asm__ volatile(
        "push {r7}\n\t"
        "mov r7, %1\n\t"
        "svc #0\n\t"
        "pop {r7}"
        : "+r"(r0)
        : "r"(ip), "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r5)
        : "memory", "cc");
    return r0;
}
#define SYS_read 3
#define SYS_write 4
#define SYS_open 5
#define SYS_close 6
#define SYS_munmap 91
#define SYS_mprotect 125
#define SYS_prctl 172
#define SYS_pread64 180
#define SYS_mmap2 192
#define SYS_exit_group 248
#define SYS_openat 322
#endif

static void *sys_mmap(void *addr, size_t len, int prot, int flags, int fd, uword off) {
#if defined(__aarch64__)
    long r = sc6(SYS_mmap, (long)addr, (long)len, prot, flags, fd, (long)off);
#else
    long r = sc6(SYS_mmap2, (long)addr, (long)len, prot, flags, fd, (long)(off >> 12));
#endif
    if (r < 0 && r > -4096) return MAP_FAILED;
    return (void *)r;
}

static void c_memset(void *dst, int c, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    for (size_t i = 0; i < n; i++) d[i] = (unsigned char)c;
}

__attribute__((visibility("hidden")))
void *memset(void *dst, int c, size_t n) {
    c_memset(dst, c, n);
    return dst;
}

__attribute__((visibility("hidden")))
void *memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    for (size_t i = 0; i < n; i++) d[i] = s[i];
    return dst;
}

static size_t c_strlen(const char *s) {
    size_t n = 0;
    while (s[n]) n++;
    return n;
}

static int c_strncmp(const char *a, const char *b, size_t n) {
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) return (unsigned char)a[i] - (unsigned char)b[i];
        if (a[i] == '\0') return 0;
    }
    return 0;
}

static void die_msg(const char *msg, int code) {
    sc6(SYS_write, 2, (long)msg, (long)c_strlen(msg), 0, 0, 0);
    sc6(SYS_exit_group, code, 0, 0, 0, 0, 0);
    __builtin_unreachable();
}

#if defined(__arm__)
static long pread_all(int fd, void *buf, size_t len, uword off) {
    unsigned char *p = (unsigned char *)buf;
    size_t done = 0;
    while (done < len) {
        long n = sc6(SYS_pread64, fd, (long)(p + done), (long)(len - done), 0, (long)(off + done), 0);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return (long)done;
}
#else
static long pread_all(int fd, void *buf, size_t len, uword off) {
    unsigned char *p = (unsigned char *)buf;
    size_t done = 0;
    while (done < len) {
        long n = sc6(SYS_pread64, fd, (long)(p + done), (long)(len - done), (long)(off + done), 0, 0);
        if (n <= 0) return -1;
        done += (size_t)n;
    }
    return (long)done;
}
#endif

static int phdr_prot(uint32_t flags) {
    return ((flags & PF_R) ? PROT_READ : 0) |
           ((flags & PF_W) ? PROT_WRITE : 0) |
           ((flags & PF_X) ? PROT_EXEC : 0);
}

static void set_proc_name(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++) {
        if (*p == '/') base = p + 1;
    }
    char comm[16];
    size_t i = 0;
    for (; i < 15 && base[i]; i++) comm[i] = base[i];
    comm[i] = '\0';
    sc6(SYS_prctl, PR_SET_NAME, (long)comm, 0, 0, 0, 0);
}

#define MAX_PHDRS 64

struct loaded_image {
    uword entry;
    uword phdr;
    uword phent;
    uword phnum;
    uword base;
    uword bias;
    uword end;  // past the highest page of the image
};

static void load_elf(const char *path, uword pagesz, int check_interp, struct loaded_image *out, char *interp_buf, size_t interp_cap) {
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0) die_msg("cortex-exec: cannot open target ELF\n", 127);

    Elf_Ehdr eh;
    if (pread_all(fd, &eh, sizeof(eh), 0) != (long)sizeof(eh)) die_msg("cortex-exec: bad ELF header\n", 126);
    if (eh.e_ident[EI_MAG0] != ELFMAG0 || eh.e_ident[EI_MAG1] != ELFMAG1 ||
        eh.e_ident[EI_MAG2] != ELFMAG2 || eh.e_ident[EI_MAG3] != ELFMAG3 ||
        eh.e_ident[EI_CLASS] != ARCH_ELFCLASS || eh.e_ident[EI_DATA] != ELFDATA2LSB ||
        eh.e_machine != ARCH_EM || (eh.e_type != ET_DYN && eh.e_type != ET_EXEC)) {
        die_msg("cortex-exec: unsupported ELF\n", 126);
    }
    if (eh.e_phnum == 0 || eh.e_phnum > MAX_PHDRS || eh.e_phentsize != sizeof(Elf_Phdr)) {
        die_msg("cortex-exec: invalid program headers\n", 126);
    }

    Elf_Phdr ph[MAX_PHDRS];
    if (pread_all(fd, ph, (size_t)eh.e_phnum * sizeof(Elf_Phdr), (uword)eh.e_phoff) != (long)(eh.e_phnum * sizeof(Elf_Phdr))) {
        die_msg("cortex-exec: cannot read program headers\n", 126);
    }

    if (interp_buf) interp_buf[0] = '\0';
    uword min_va = (uword)-1;
    uword max_va = 0;
    int can_direct_mmap = 1;
    uword prev_seg_end = 0;

    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (check_interp && interp_buf && ph[i].p_type == PT_INTERP) {
            // The interpreter's path, NUL and all, as the kernel takes it: one cut short or without its
            // NUL is refused (its last character was overwritten, and another file was looked for), and
            // so is one too long to hold (the program was then started as a static one)
            if (ph[i].p_filesz < 2 || ph[i].p_filesz >= interp_cap)
                die_msg("cortex-exec: invalid PT_INTERP\n", 126);
            if (pread_all(fd, interp_buf, (size_t)ph[i].p_filesz, (uword)ph[i].p_offset) != (long)ph[i].p_filesz)
                die_msg("cortex-exec: cannot read PT_INTERP\n", 126);
            if (interp_buf[ph[i].p_filesz - 1] != '\0') {
                interp_buf[0] = '\0';
                die_msg("cortex-exec: invalid PT_INTERP\n", 126);
            }
        }
        if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
        uword start = ph[i].p_vaddr & ~(pagesz - 1);
        uword end = (ph[i].p_vaddr + ph[i].p_memsz + pagesz - 1) & ~(pagesz - 1);
        if (start < min_va) min_va = start;
        if (end > max_va) max_va = end;
        if (((ph[i].p_vaddr ^ ph[i].p_offset) & (pagesz - 1)) != 0 || start < prev_seg_end) {
            can_direct_mmap = 0;
        }
        prev_seg_end = end;
    }

    if (min_va == (uword)-1 || max_va <= min_va) die_msg("cortex-exec: no PT_LOAD segments\n", 126);

    uword bias = 0;
    if (eh.e_type == ET_DYN) {
        void *res = sys_mmap(NULL, (size_t)(max_va - min_va), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (res == MAP_FAILED) die_msg("cortex-exec: mmap reserve failed\n", 126);
        bias = (uword)res - min_va;
    } else {
        // Reserve ET_EXEC span on fixed address if non-overlapping; direct MAP_FIXED per segment handles it
    }

    if (can_direct_mmap) {
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
            uword seg_va = bias + ph[i].p_vaddr;
            uword map_start = seg_va & ~(pagesz - 1);
            uword map_off = ph[i].p_offset & ~(pagesz - 1);
            uword file_end = seg_va + ph[i].p_filesz;
            uword file_map_end = (file_end + pagesz - 1) & ~(pagesz - 1);
            uword mem_end = (seg_va + ph[i].p_memsz + pagesz - 1) & ~(pagesz - 1);
            int prot = phdr_prot(ph[i].p_flags);

            if (file_map_end > map_start) {
                int map_prot = prot;
                int zero_tail = (ph[i].p_memsz > ph[i].p_filesz) && ((file_end & (pagesz - 1)) != 0);
                if (zero_tail) map_prot |= PROT_WRITE;
                void *m = sys_mmap((void *)map_start, (size_t)(file_map_end - map_start), map_prot,
                                   MAP_PRIVATE | MAP_FIXED, fd, map_off);
                if (m == MAP_FAILED) die_msg("cortex-exec: segment mmap failed\n", 126);
                if (zero_tail) {
                    c_memset((void *)file_end, 0, (size_t)(file_map_end - file_end));
                    if (!(prot & PROT_WRITE)) {
                        // all of the segment back to its own protection: only its last page was, and
                        // the rest of a read-only (or executable) one stayed writable
                        sc6(SYS_mprotect, (long)map_start, (long)(file_map_end - map_start), prot, 0, 0, 0);
                    }
                }
            }
            if (mem_end > file_map_end) {
                void *b = sys_mmap((void *)file_map_end, (size_t)(mem_end - file_map_end), prot,
                                   MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
                if (b == MAP_FAILED) die_msg("cortex-exec: bss mmap failed\n", 126);
            }
        }
    } else {
        // 4 KB aligned ELF on a 16 KB page kernel or adjacent sub-page segments: populate anonymously.
        void *mem = sys_mmap((void *)(bias + min_va), (size_t)(max_va - min_va), PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (mem == MAP_FAILED) die_msg("cortex-exec: fallback mmap failed\n", 126);
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            if (ph[i].p_type != PT_LOAD || ph[i].p_filesz == 0) continue;
            if (pread_all(fd, (void *)(bias + ph[i].p_vaddr), (size_t)ph[i].p_filesz, (uword)ph[i].p_offset) != (long)ph[i].p_filesz) {
                die_msg("cortex-exec: segment read failed\n", 126);
            }
        }
        // Apply per-page merged protections (if two segments share a 16 KB page, keep union of flags).
        for (uword pg = bias + min_va; pg < bias + max_va; pg += pagesz) {
            int p = 0;
            for (uint16_t i = 0; i < eh.e_phnum; i++) {
                if (ph[i].p_type != PT_LOAD || ph[i].p_memsz == 0) continue;
                uword s = (bias + ph[i].p_vaddr) & ~(pagesz - 1);
                uword e = (bias + ph[i].p_vaddr + ph[i].p_memsz + pagesz - 1) & ~(pagesz - 1);
                if (pg >= s && pg < e) p |= phdr_prot(ph[i].p_flags);
            }
            sc6(SYS_mprotect, (long)pg, (long)pagesz, p ? p : PROT_READ, 0, 0, 0);
        }
    }

    sc6(SYS_close, fd, 0, 0, 0, 0, 0);

    uword phdr_va = bias + eh.e_phoff;
    int phdr_mapped = 0;
    for (uint16_t i = 0; i < eh.e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD && eh.e_phoff >= ph[i].p_offset &&
            eh.e_phoff < ph[i].p_offset + ph[i].p_filesz) {
            phdr_va = bias + ph[i].p_vaddr + (eh.e_phoff - ph[i].p_offset);
            phdr_mapped = 1;
            break;
        }
    }
    if (!phdr_mapped) {
        // A program whose ELF header and program headers lie in none of its segments (the test
        // program of a code too big for a branch, far.ld): AT_PHDR and this runner's own look at
        // the image get a copy of the table of their own
        uword bytes = (uword)eh.e_phnum * sizeof(Elf_Phdr);
        uword len = (bytes + pagesz - 1) & ~(pagesz - 1);
        void *m = sys_mmap(0, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (m != MAP_FAILED) {
            memcpy(m, ph, (size_t)bytes);
            sc6(SYS_mprotect, (long)m, (long)len, PROT_READ, 0, 0, 0);
            phdr_va = (uword)m;
        }
    }
    out->entry = bias + eh.e_entry;
    out->phdr = phdr_va;
    out->phent = eh.e_phentsize;
    out->phnum = eh.e_phnum;
    out->base = bias + min_va;
    out->bias = bias;
    out->end = bias + max_va;
}

#if defined(__aarch64__)
// ---- Programs started by a static program (#99) --------------------------------------------
// See exec_sites.h. A static program makes its system calls itself, so its execve() went to the
// kernel as it was written: "/bin/sh" was Android's shell, and a program of the rootfs was refused
// (Android 10 and newer start no file of an app's storage). The hook finds where such a program
// calls execve and keeps that in an extended attribute of its file; here, before the program runs,
// each of those calls is made to branch to cx_exec_veneer code that calls cx_exec_handler, which
// starts the program the way Cortex starts every program of the rootfs: through this runner, the
// rootfs's dynamic linker with the hook, and bash (which then starts the program itself, through the
// hook, as from any shell). This runner stays mapped in the process, so its code is there to call.
//
// In this port it is the runner's only work of this
// kind: a static program of the rootfs gets the gosys code from the hook before it starts (at its
// file: go_programs.c), which maps its paths and starts programs itself, and the hook is loaded
// into every dynamic one (it is built against the rootfs's own C library, musl), so the system
// calls of their own code are not patched here. What is left for this code is a static program the
// hook could not give that code: its execve calls are routed here (exec_sites.h), and a program
// that loads its own loader (the NDK's musl tools, relinterp) gets that loader from here.

#include "exec_sites.h"
#include "gosys/gosys_abi.h"
#include "gosys/gosys_blob.h"

#define SYS_fgetxattr 10
#define SYS_faccessat 48
#define SYS_readlinkat 78
#define SYS_newfstatat 79
#define SYS_fstat 80
#define SYS_execve 221
#define SYS_execveat 281
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#define CX_ENOENT 2
#define CX_EACCES 13
#define CX_ENAMETOOLONG 36
#define CX_PASS 1 // not a result of execve (those are 0 or negative): make the call as it was

static char g_cx_self[1024];  // this runner, as it was started (the path given to execve)
static uint64_t g_cx_self_dev, g_cx_self_ino; // and its file
static char g_cx_bin[4096];   // the program it runs, as it was opened
static char g_cx_root[512];   // CORTEX_ROOT
static uword g_cx_root_len;
static const char *g_cx_libs; // LD_LIBRARY_PATH the process started with

static int cx_pre(const char *path, const char *lit, uword n) {
    for (uword i = 0; i < n; i++)
        if (path[i] != lit[i]) return 0;
    return path[n] == '/' || path[n] == '\0';
}

static int cx_eq(const char *a, const char *b) {
    uword i = 0;
    for (; a[i] && a[i] == b[i]; i++) {
    }
    return a[i] == b[i];
}

static int cx_starts(const char *s, const char *lit) {
    for (uword i = 0; lit[i]; i++)
        if (s[i] != lit[i]) return 0;
    return 1;
}

static int cx_in_root(const char *p) {
    uword n = g_cx_root_len;
    if (n == 0) return 0;
    for (uword i = 0; i < n; i++)
        if (p[i] != g_cx_root[i]) return 0;
    return p[n] == '/' || p[n] == '\0';
}

// The length of the rootfs's other spelling that p starts with (/data/data/PKG for /data/user/0/PKG
// and the other way, hook/paths.c), or 0
static uword cx_alias_len(const char *p) {
    uword rl = g_cx_root_len;
    const char *root = g_cx_root;
    const char *from, *to;
    uword fl, tl;
    if (rl > 13 && cx_starts(root, "/data/user/0/")) {
        from = "/data/user/0/"; fl = 13; to = "/data/data/"; tl = 11;
    } else if (rl > 11 && cx_starts(root, "/data/data/")) {
        from = "/data/data/"; fl = 11; to = "/data/user/0/"; tl = 13;
    } else {
        return 0;
    }
    (void)from;
    if (!cx_starts(p, to)) return 0;
    for (uword i = fl; i < rl; i++)
        if (p[tl + i - fl] != root[i]) return 0;
    uword n = tl + rl - fl;
    return (p[n] == '/' || p[n] == '\0') ? n : 0;
}

// Android's own mounts and files, which are never in the rootfs (hook/paths.c)
static int cx_is_host_path(const char *path) {
    switch (path[1]) {
    case 'a': return cx_pre(path, "/apex", 5);
    case 'c': return cx_pre(path, "/config", 7);
    case 'd': return cx_pre(path, "/dev", 4) || cx_pre(path, "/d", 2) || cx_pre(path, "/data", 5);
    case 'l': return cx_pre(path, "/linkerconfig", 13);
    case 'o': return cx_pre(path, "/odm", 4) || cx_pre(path, "/oem", 4);
    case 'p': return cx_pre(path, "/proc", 5) || cx_pre(path, "/product", 8);
    case 's': return cx_pre(path, "/sys", 4) || cx_pre(path, "/system", 7) || cx_pre(path, "/system_ext", 11) ||
                     cx_pre(path, "/sdcard", 7) || cx_pre(path, "/storage", 8);
    case 'v': return cx_pre(path, "/vendor", 7);
    default:  return 0;
    }
}

// An absolute guest path as the kernel finds it: `path` when it needs no change, else buf; 0 when
// it does not fit
static const char *cx_map(const char *path, char *buf, uword cap) {
    while (path[0] == '/' && path[1] == '/') path++;
    while (path[0] == '/' && path[1] == '.' && (path[2] == '/' || path[2] == '\0')) {
        if (path[2] == '\0') { path = "/"; break; }
        path += 2;
    }
    uword rl = g_cx_root_len;
    if (cx_in_root(path)) return path;
    uword al = path[1] == 'd' ? cx_alias_len(path) : 0;
    const char *rest = path;
    if (al) {
        rest = path + al;
    } else if (path[1] != '\0' && cx_is_host_path(path)) {
        return path;
    }
    if (path[1] == '\0') rest = "";
    uword n = c_strlen(rest);
    if (rl + n + 1 > cap) return 0;
    memcpy(buf, g_cx_root, rl);
    memcpy(buf + rl, rest, n + 1);
    return buf;
}

static long cx_execve(const char *path, char *const argv[], char *const envp[]) {
    return sc6(SYS_execve, (long)path, (long)argv, (long)envp, 0, 0, 0);
}

static char *cx_cat(char *out, const char *a, uword an, const char *b) {
    memcpy(out, a, an);
    uword bn = c_strlen(b);
    memcpy(out + an, b, bn + 1);
    return out;
}

// The rootfs's dynamic linker (musl): the one Alpine installs, the same ELF under both names
static void cx_loader_path(char *out, uword rl) {
    cx_cat(out, g_cx_root, rl, "/lib/ld-musl-aarch64.so.1");
    if (sc6(SYS_faccessat, AT_FDCWD, (long)out, 0, 0, 0, 0) != 0) cx_cat(out, g_cx_root, rl, "/lib/libc.musl-aarch64.so.1");
}

// A program of Android's gets the environment it expects, as from hook/env.c: without the hook and
// the rootfs's libraries, and with Android's directories first in its PATH. (GLIBC_TUNABLES is
// looked for as upstream does: a program of another rootfs started by name keeps its environment.)
static long cx_exec_host(const char *p, char *const argv[], char *const envp[]) {
    static const char android_path[] = "PATH=/system/bin:/system/xbin:/sbin:/vendor/bin";
    uword envc = 0, path_len = 0;
    while (envp && envp[envc]) {
        if (cx_starts(envp[envc], "PATH=")) path_len = c_strlen(envp[envc]);
        envc++;
    }
    if (envc > 1000 || path_len > 8192) return CX_PASS;
    char *ne[envc + 2];
    char path_kv[sizeof(android_path) + path_len + 1];
    uword n = 0;
    int has_path = 0;
    for (uword i = 0; i < envc; i++) {
        char *e = envp[i];
        if (cx_starts(e, "LD_PRELOAD=") || cx_starts(e, "LD_LIBRARY_PATH=") || cx_starts(e, "GLIBC_TUNABLES=") ||
            cx_starts(e, "CORTEX_EXEC_BIN="))
            continue;
        if (cx_starts(e, "PATH=") && !has_path) {
            has_path = 1;
            memcpy(path_kv, android_path, sizeof(android_path) - 1);
            path_kv[sizeof(android_path) - 1] = ':';
            memcpy(path_kv + sizeof(android_path), e + 5, path_len - 5 + 1);
            ne[n++] = path_kv;
            continue;
        }
        ne[n++] = e;
    }
    if (!has_path) ne[n++] = (char *)android_path;
    ne[n] = 0;
    return cx_execve(p, argv, ne);
}

// execve() of the static program: CX_PASS to make the call as it was, else its result
static long cx_exec(const char *path, char *const argv[], char *const envp[]) {
    if (!path || path[0] == '\0' || g_cx_root_len == 0) return CX_PASS;
    // The program itself (BusyBox starts its applets so, Codex its sandbox helper): /proc/self/exe
    // and the path of this runner name the runner for the kernel
    if (g_cx_bin[0] == '/' && (cx_eq(path, "/proc/self/exe") || cx_eq(path, "/proc/thread-self/exe") ||
                               (g_cx_self[0] && cx_eq(path, g_cx_self))))
        path = g_cx_bin;

    uword plen = c_strlen(path);
    if (plen >= 4096) return -CX_ENAMETOOLONG;
    char mapped_buf[g_cx_root_len + plen + 2];
    const char *p = path;
    if (path[0] == '/') {
        p = cx_map(path, mapped_buf, sizeof(mapped_buf));
        if (!p) return -CX_ENAMETOOLONG;
    }
    // Or a link to it, made from /proc/self/exe (Codex starts its sandbox helper through one): the
    // runner would have loaded itself, again and again, until its stack ran out
    unsigned char st[128];
    if (g_cx_bin[0] == '/' && g_cx_self_ino != 0 && sc6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st, 0, 0, 0) == 0 &&
        *(uint64_t *)st == g_cx_self_dev && *(uint64_t *)(st + 8) == g_cx_self_ino) {
        path = p = g_cx_bin;
        plen = c_strlen(path);
    }
    if (path[0] == '/' && !cx_in_root(p)) return cx_is_host_path(p) ? cx_exec_host(p, argv, envp) : CX_PASS;

    // A program that is not there, or that is no program, is reported as execve() reports it (ld.so
    // would run a file without its exec bit)
    long r = sc6(SYS_faccessat, AT_FDCWD, (long)p, 0, 0, 0, 0);
    if (r < 0) return r;
    if (sc6(SYS_newfstatat, AT_FDCWD, (long)p, (long)st, 0, 0, 0) == 0) {
        uint32_t mode = *(uint32_t *)(st + 16);
        if ((mode & 0170000u) != 0100000u || (mode & 0111u) == 0) return -CX_EACCES;
    }

    uword argc = 0, envc = 0;
    while (argv && argv[argc]) argc++;
    while (envp && envp[envc]) envc++;
    if (argc > 4000 || envc > 4000) return CX_PASS;

    uword rl = g_cx_root_len;
    char ldso[rl + 40], hook[rl + 32], shell[rl + 16];
    cx_loader_path(ldso, rl);
    cx_cat(hook, g_cx_root, rl, "/usr/lib/libcortex-hook.so");
    int have_hook = sc6(SYS_faccessat, AT_FDCWD, (long)hook, 0, 0, 0, 0) == 0;
    // bash (which the app's first session installs) can set argv[0]; the BusyBox sh of a rootfs
    // without it does the same ("exec -a", BusyBox 1.22 and newer)
    int is_bash = 1;
    cx_cat(shell, g_cx_root, rl, "/bin/bash");
    if (sc6(SYS_faccessat, AT_FDCWD, (long)shell, 0, 0, 0, 0) != 0) {
        cx_cat(shell, g_cx_root, rl, "/bin/busybox");
        is_bash = 0;
    }
    // The environment: the caller's, CORTEX_EXEC_BIN left out (it names this program), and with
    // CORTEX_ROOT and CORTEX_EXEC_RUNNER, which a program that builds the environment of its commands
    // may have left out (Codex does): without the runner, the hook in bash started the program
    // directly, which Android refuses
    const char *libs = 0;
    int has_root = 0, has_runner = 0;
    for (uword i = 0; i < envc; i++) {
        if (cx_starts(envp[i], "LD_LIBRARY_PATH=") && envp[i][16]) libs = envp[i] + 16;
        if (cx_starts(envp[i], "CORTEX_ROOT=")) has_root = 1;
        if (cx_starts(envp[i], "CORTEX_EXEC_RUNNER=")) has_runner = 1;
    }
    if (!libs) libs = g_cx_libs;
    char libs_buf[libs ? 1 : 2 * rl + 64];
    if (!libs) {
        // the directories musl's loader searches, as SessionLauncher.kt exports them
        cx_cat(libs_buf, g_cx_root, rl, "/lib:");
        uword k = c_strlen(libs_buf);
        cx_cat(libs_buf + k, g_cx_root, rl, "/usr/lib:");
        k = c_strlen(libs_buf);
        cx_cat(libs_buf + k, g_cx_root, rl, "/usr/local/lib");
        libs = libs_buf;
    }
    char root_kv[12 + rl + 1];
    cx_cat(root_kv, "CORTEX_ROOT=", 12, g_cx_root);
    char runner_kv[has_runner || g_cx_self[0] != '/' ? 1 : 19 + c_strlen(g_cx_self) + 1];
    if (!has_runner && g_cx_self[0] == '/') cx_cat(runner_kv, "CORTEX_EXEC_RUNNER=", 19, g_cx_self);
    char *env[envc + 3];
    uword en = 0;
    for (uword i = 0; i < envc; i++)
        if (!cx_starts(envp[i], "CORTEX_EXEC_BIN=")) env[en++] = envp[i];
    if (!has_root) env[en++] = root_kv;
    if (!has_runner && g_cx_self[0] == '/') env[en++] = runner_kv;
    env[en] = 0;

    // A name without a slash is a file of the working directory, as execve() takes it: bash's exec
    // would look it up in PATH
    int has_slash = 0;
    for (const char *q = path; *q; q++)
        if (*q == '/') has_slash = 1;
    char dot[has_slash ? 1 : plen + 3];
    const char *run = path;
    if (!has_slash) {
        dot[0] = '.';
        dot[1] = '/';
        memcpy(dot + 2, path, plen + 1);
        run = dot;
    }

    // <ld-musl> --preload <hook> --library-path <dirs> -- <bash> -c 'exec -a "$0" -- "$@"' <argv0> <path> <args>...
    //   or, without bash:                        -- <busybox> sh -c 'exec -a "$0" -- "$@"' ...
    // The "--" ends the loader's options and keeps the shell's entry stack 16-byte aligned (musl
    // leaves one hole per "--opt value" pair on the stack it hands the program). The shell, a
    // program of the rootfs with the hook loaded, starts the program as every program of the rootfs
    // is started (a dynamic one through the loader, a script through its interpreter, with the
    // argv[0] the caller chose).
    char *v[argc + 15];
    uword n = 0;
    v[n++] = ldso;
    if (have_hook) {
        v[n++] = (char *)"--preload";
        v[n++] = hook;
    }
    v[n++] = (char *)"--library-path";
    v[n++] = (char *)libs;
    v[n++] = (char *)"--";
    v[n++] = shell;
    if (is_bash) {
        v[n++] = (char *)"-c";
    } else {
        v[n++] = (char *)"sh";
        v[n++] = (char *)"-c";
    }
    v[n++] = (char *)"exec -a \"$0\" -- \"$@\"";
    v[n++] = (argc > 0 && argv[0]) ? argv[0] : (char *)path;
    v[n++] = (char *)run;
    for (uword i = 1; i < argc; i++) v[n++] = argv[i];
    v[n] = 0;
    // Through the exec runner: the one the environment names first (the hook writes
    // CORTEX_EXEC_RUNNER into the environment of every program; after an update of the app its
    // directory is another one, while a program patched before still has the old one: #102), else
    // this process's own, which the kernel started (AT_EXECFN)
    const char *runner = g_cx_self;
    for (uword i = 0; i < envc; i++) {
        if (c_strncmp(envp[i], "CORTEX_EXEC_RUNNER=", 19) == 0 && envp[i][19] == '/') {
            runner = envp[i] + 19;
            break;
        }
    }
    if (runner[0] == '/') {
        r = cx_execve(runner, v, env);
        if (r != -CX_ENOENT && r != -CX_EACCES) return r;
    }
    return cx_execve(ldso, v, env);
}

// Entered from cx_exec_veneer code with the registers of the call (its number in x6). Built without
// floating point or vector registers (-mgeneral-regs-only), which the veneer does not keep.
__attribute__((used, noinline))
long cx_exec_handler(long a0, long a1, long a2, long a3, long a4, long a5, long nr) {
    long r;
    if (nr == SYS_execveat) {
        const char *path = (const char *)a1;
        // execveat with a path: the same as execve when it is absolute or from the working
        // directory; with AT_EMPTY_PATH or other flags it is left as it is
        if (a4 != 0 || !path || (path[0] != '/' && (int)a0 != AT_FDCWD)) return sc6(nr, a0, a1, a2, a3, a4, a5);
        r = cx_exec(path, (char *const *)a2, (char *const *)a3);
    } else {
        r = cx_exec((const char *)a0, (char *const *)a1, (char *const *)a2);
    }
    return r == CX_PASS ? sc6(nr, a0, a1, a2, a3, a4, a5) : r;
}

static void cx_flush_code(uword start, uword end) {
    uword ctr;
    __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
    uword dline = (uword)4 << ((ctr >> 16) & 15), iline = (uword)4 << (ctr & 15);
    for (uword a = start & ~(dline - 1); a < end; a += dline) __asm__ volatile("dc cvau, %0" : : "r"(a) : "memory");
    __asm__ volatile("dsb ish" : : : "memory");
    for (uword a = start & ~(iline - 1); a < end; a += iline) __asm__ volatile("ic ivau, %0" : : "r"(a) : "memory");
    __asm__ volatile("dsb ish\n\tisb" : : : "memory");
}

static void cx_put32(uword addr, uint32_t v) { *(volatile uint32_t *)addr = v; }
static uint32_t cx_get32(uword addr) { return *(volatile uint32_t *)addr; }

// The code a call site branches to: it keeps every general register but x0 (the result) and x16
// (the branch), and the flags, calls cx_exec_handler, and goes back to the instruction after the svc
static uword cx_write_veneer(uword page, uint32_t nr, uword back) {
    static const uint32_t save[] = {
        0xd102c3ffu, // sub sp, sp, #176
        0xa9000be1u, // stp x1, x2, [sp]
        0xa90113e3u, // stp x3, x4, [sp, #16]
        0xa9021be5u, // stp x5, x6, [sp, #32]
        0xa90323e7u, // stp x7, x8, [sp, #48]
        0xa9042be9u, // stp x9, x10, [sp, #64]
        0xa90533ebu, // stp x11, x12, [sp, #80]
        0xa9063bedu, // stp x13, x14, [sp, #96]
        0xa90747efu, // stp x15, x17, [sp, #112]
        0xa90877f2u, // stp x18, x29, [sp, #128]
        0xf9004bfeu, // str x30, [sp, #144]
        0xd53b4210u, // mrs x16, nzcv
        0xf9004ff0u, // str x16, [sp, #152]
    };
    static const uint32_t restore[] = {
        0xf9404ff0u, // ldr x16, [sp, #152]
        0xd51b4210u, // msr nzcv, x16
        0xa9400be1u, // ldp x1, x2, [sp]
        0xa94113e3u, // ldp x3, x4, [sp, #16]
        0xa9421be5u, // ldp x5, x6, [sp, #32]
        0xa94323e7u, // ldp x7, x8, [sp, #48]
        0xa9442be9u, // ldp x9, x10, [sp, #64]
        0xa94533ebu, // ldp x11, x12, [sp, #80]
        0xa9463bedu, // ldp x13, x14, [sp, #96]
        0xa94747efu, // ldp x15, x17, [sp, #112]
        0xa94877f2u, // ldp x18, x29, [sp, #128]
        0xf9404bfeu, // ldr x30, [sp, #144]
        0x9102c3ffu, // add sp, sp, #176
    };
    uword a = page;
    for (uword i = 0; i < sizeof(save) / 4; i++, a += 4) cx_put32(a, save[i]);
    cx_put32(a, 0xd2800006u | ((nr & 0xffff) << 5)); a += 4; // mov x6, #nr
    uword lit_handler_ldr = a; a += 4;                          // ldr x16, =cx_exec_handler
    cx_put32(a, 0xd63f0200u); a += 4;                           // blr x16
    for (uword i = 0; i < sizeof(restore) / 4; i++, a += 4) cx_put32(a, restore[i]);
    uword lit_back_ldr = a; a += 4;                             // ldr x16, =back
    cx_put32(a, 0xd61f0200u); a += 4;                           // br x16
    a = (a + 7) & ~(uword)7;
    uword lit = a;
    *(volatile uint64_t *)lit = (uint64_t)(uword)&cx_exec_handler;
    *(volatile uint64_t *)(lit + 8) = (uint64_t)back;
    cx_put32(lit_handler_ldr, 0x58000010u | (uint32_t)(((lit - lit_handler_ldr) >> 2) << 5));
    cx_put32(lit_back_ldr, 0x58000010u | (uint32_t)(((lit + 8 - lit_back_ldr) >> 2) << 5));
    return lit + 16;
}

#define CX_MAX_PAGES 64

static uword g_cx_pages[CX_MAX_PAGES];
static unsigned g_cx_npages;
static unsigned char g_cx_pagebuf[65536];

// Gives the page of code at `page` memory of its own, with the same contents, that can be written
static int cx_own_page(uword page, uword pagesz) {
    for (unsigned i = 0; i < g_cx_npages; i++)
        if (g_cx_pages[i] == page) return 1;
    if (g_cx_npages >= CX_MAX_PAGES || pagesz > sizeof(g_cx_pagebuf)) return 0;
    memcpy(g_cx_pagebuf, (const void *)page, pagesz);
    void *m = sys_mmap((void *)page, pagesz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 0;
    memcpy((void *)page, g_cx_pagebuf, pagesz);
    g_cx_pages[g_cx_npages++] = page;
    return 1;
}

static int cx_near(uword a, uword b) {
    uword d = a > b ? a - b : b - a;
    return d < ((uword)1 << 32) - ((uword)1 << 24);
}

// Memory for a veneer within reach of an adrp at `site` (4 GB), past the program's image
static uword cx_veneer_page(uword site, uword image_end, uword pagesz) {
    uword hint = ((image_end + ((uword)1 << 20)) + ((uword)1 << 20) - 1) & ~(((uword)1 << 20) - 1);
    for (int k = 0; k < 8; k++, hint += ((uword)16 << 20)) {
        if (!cx_near(hint, site)) break;
        void *m = sys_mmap((void *)hint, pagesz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (m == MAP_FAILED) continue;
        if ((uword)m == hint && cx_near((uword)m, site)) return (uword)m;
        sc6(SYS_munmap, (long)m, (long)pagesz, 0, 0, 0, 0); // an old kernel took it as a hint only
    }
    void *m = sys_mmap((void *)(site & ~(pagesz - 1)), pagesz, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return 0;
    if (cx_near((uword)m, site)) return (uword)m;
    sc6(SYS_munmap, (long)m, (long)pagesz, 0, 0, 0, 0);
    return 0;
}

// Points the static program's execve calls at the handler (see above). Anything unexpected leaves
// the program as it is.
static void cx_patch_exec_sites(const char *path, uword bias, uword pagesz, uword image_end) {
    if (g_cx_root_len == 0) return;
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd < 0) return;
    struct cortex_exec_sites sites;
    long len = sc6(SYS_fgetxattr, fd, (long)CORTEX_EXEC_SITES_XATTR, (long)&sites, (long)sizeof(sites), 0, 0);
    unsigned char st[128];
    long sr = sc6(SYS_fstat, fd, (long)st, 0, 0, 0, 0);
    Elf_Ehdr eh;
    Elf_Phdr ph[MAX_PHDRS];
    int ok = len >= (long)CORTEX_EXEC_SITES_HEAD && sr == 0 &&
             pread_all(fd, &eh, sizeof(eh), 0) == (long)sizeof(eh) && eh.e_phnum > 0 && eh.e_phnum <= MAX_PHDRS &&
             pread_all(fd, ph, (size_t)eh.e_phnum * sizeof(Elf_Phdr), (uword)eh.e_phoff) == (long)(eh.e_phnum * sizeof(Elf_Phdr));
    sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    if (!ok || sites.magic != CORTEX_EXEC_SITES_MAGIC || sites.count == 0 || sites.count > CORTEX_EXEC_SITES_MAX ||
        (uword)len != CORTEX_EXEC_SITES_HEAD + sites.count * sizeof(struct cortex_exec_site))
        return;
    // aarch64 struct stat: st_size at 48, st_mtim at 88
    if (*(int64_t *)(st + 48) != sites.size || *(int64_t *)(st + 88) != sites.mtime_sec ||
        *(int64_t *)(st + 96) != sites.mtime_nsec)
        return;

    for (uint32_t s = 0; s < sites.count; s++) {
        const struct cortex_exec_site *site = &sites.site[s];
        uword mov = bias + (uword)site->mov_va, svc = bias + (uword)site->svc_va;
        if ((mov & 3) || svc <= mov || svc - mov > 4 * CORTEX_EXEC_SITES_WINDOW) continue;
        int in_code = 0;
        for (uint16_t i = 0; i < eh.e_phnum; i++) {
            if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X)) continue;
            uword lo = bias + ph[i].p_vaddr, hi = lo + ph[i].p_filesz;
            if (mov >= lo && svc + 4 <= hi) in_code = 1;
        }
        if (!in_code || cxs_exec_mov(cx_get32(mov)) != site->nr || cx_get32(svc) != 0xd4000001u) continue;
        int movable = 1;
        for (uword a = mov + 4; a < svc; a += 4)
            if (!cxs_movable(cx_get32(a))) movable = 0;
        if (!movable) continue;

        uword veneer = cx_veneer_page(svc, image_end, pagesz);
        if (!veneer) continue;
        cx_write_veneer(veneer, site->nr, svc + 4);
        sc6(SYS_mprotect, (long)veneer, (long)pagesz, PROT_READ | PROT_EXEC, 0, 0, 0);
        cx_flush_code(veneer, veneer + pagesz);

        if (!cx_own_page(mov & ~(pagesz - 1), pagesz) || !cx_own_page(svc & ~(pagesz - 1), pagesz)) continue;
        // [mov x8][a]...[z][svc] -> [a]...[z][adrp x16, veneer][br x16]: the handler knows the number
        for (uword a = mov; a + 4 < svc; a += 4) cx_put32(a, cx_get32(a + 4));
        uword adrp = svc - 4;
        long pages = (long)((veneer >> 12) - (adrp >> 12));
        cx_put32(adrp, 0x90000010u | ((uint32_t)(pages & 3) << 29) | ((uint32_t)((pages >> 2) & 0x7ffff) << 5));
        cx_put32(svc, 0xd61f0200u); // br x16
    }
    for (unsigned i = 0; i < g_cx_npages; i++) {
        sc6(SYS_mprotect, (long)g_cx_pages[i], (long)pagesz, PROT_READ | PROT_EXEC, 0, 0, 0);
        cx_flush_code(g_cx_pages[i], g_cx_pages[i] + pagesz);
    }
}

static void cx_copy(char *dst, uword cap, const char *src);

// ---- A Go program that got no code in its file: the code from this runner's memory -------------
// (hook/go_programs.c has the other case.) The hook puts the gosys code into a static Go program's
// file when its segments leave room for it. When they do not (agy, a cgo binary: eight bytes between
// two of its segments), the program's calls stayed as they were written, and /root/... was looked
// for in Android's tree. This runner holds the same code (the blob the hook embeds,
// gosys/gosys_blob.h), and it holds the program before any of its code runs: the code is put in
// memory within reach of the program's one system-call function, and that call branches to it as
// it would to the file's. Nothing is written to the file; it is done again at each start. (The
// code was written for Go's small stacks: upstream's runner, which patches every static program
// with stubs of its own that run on the caller's stack, leaves Go's programs alone too.)

// The instructions of Syscall6 up to its system call: x8 and x0 to x5 loaded from the stack, then
// "svc #0" and "cmn x0, #4095" (hook/go_programs.c)
static const uint32_t k_cx_syscall6[7] = {
    0xf94007e8u, 0xf9400be0u, 0xf9400fe1u, 0xf94013e2u, 0xf94017e3u, 0xf9401be4u, 0xf9401fe5u,
};
#define CX_CMN_X0_4095 0xb13ffc1fu

// Pieces of the program's code, by address
#define CX_MAX_RANGES 16
struct cx_ranges {
    uword lo[CX_MAX_RANGES], hi[CX_MAX_RANGES];
    unsigned n;
};

static void cx_add_range(struct cx_ranges *r, uword lo, uword hi) {
    lo = (lo + 3) & ~(uword)3;
    if (hi <= lo || r->n >= CX_MAX_RANGES) return;
    unsigned i = r->n++;
    while (i > 0 && r->lo[i - 1] > lo) {
        r->lo[i] = r->lo[i - 1];
        r->hi[i] = r->hi[i - 1];
        i--;
    }
    r->lo[i] = lo;
    r->hi[i] = hi;
}

// The code to look through: the executable sections when the file still has its section headers
// (not the data an executable segment holds as well), else the executable segments
static void cx_code_ranges(const char *path, const struct loaded_image *img, struct cx_ranges *r) {
    r->n = 0;
    const Elf_Phdr *ph = (const Elf_Phdr *)img->phdr;
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)path, O_RDONLY, 0, 0, 0);
    if (fd >= 0) {
        Elf_Ehdr eh;
        if (pread_all(fd, &eh, sizeof(eh), 0) == (long)sizeof(eh) && eh.e_shoff && eh.e_shentsize == sizeof(Elf64_Shdr) &&
            eh.e_shnum > 0 && eh.e_shnum <= 512) {
            Elf64_Shdr sh;
            for (uword i = 0; i < eh.e_shnum; i++) {
                if (pread_all(fd, &sh, sizeof(sh), eh.e_shoff + i * sizeof(sh)) != (long)sizeof(sh)) {
                    r->n = 0;
                    break;
                }
                if (sh.sh_type == SHT_PROGBITS && (sh.sh_flags & SHF_EXECINSTR) && (sh.sh_flags & SHF_ALLOC) && sh.sh_size)
                    cx_add_range(r, img->bias + sh.sh_addr, img->bias + sh.sh_addr + sh.sh_size);
            }
        }
        sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    }
    // each one must lie in an executable segment that is not writable, else the segments are taken
    for (unsigned k = 0; k < r->n; k++) {
        int ok = 0;
        for (uword i = 0; i < img->phnum; i++) {
            if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X) || (ph[i].p_flags & PF_W)) continue;
            uword a = img->bias + ph[i].p_vaddr, e = a + ph[i].p_filesz;
            if (r->lo[k] >= a && r->hi[k] <= e) ok = 1;
        }
        if (!ok) r->n = 0;
    }
    if (r->n > 0) return;
    for (uword i = 0; i < img->phnum; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X) || (ph[i].p_flags & PF_W)) continue;
        uword a = img->bias + ph[i].p_vaddr;
        cx_add_range(r, a, a + ph[i].p_filesz);
    }
}

static int cx_near_b(uword a, uword b) { // within reach of a "b"
    uword d = a > b ? a - b : b - a;
    return d < ((uword)1 << 27) - ((uword)1 << 20);
}

static uint32_t cx_b(uword from, uword to, uint32_t op) { // b / bl
    return op | (uint32_t)(((long)(to - from) >> 2) & 0x3ffffff);
}

// Where Syscall6 makes its call (the "svc #0", or the branch that replaced it): the function is
// there once, or this is not a program of Go 1.19 or newer and the answer is 0
static uword cx_syscall6_site(const struct cx_ranges *r) {
    uword site = 0;
    for (unsigned k = 0; k < r->n; k++)
        for (uword a = r->lo[k]; a + 36 <= r->hi[k]; a += 4) {
            if (cx_get32(a) != k_cx_syscall6[0]) continue;
            int same = 1;
            for (int i = 1; i < 7 && same; i++) same = cx_get32(a + 4 * (uword)i) == k_cx_syscall6[i];
            if (!same || cx_get32(a + 32) != CX_CMN_X0_4095) continue;
            if (site) return 0;
            site = a + 28;
        }
    return site;
}

// Memory for the code, size bytes, within reach of a "b" from `site`: in a hole between two of the
// image's segments first (a big program's code is farther from both ends of its image than a "b"
// reaches), else right below the image or after it. 0 when there is none.
static uword cx_code_area(const struct loaded_image *img, uword site, uword size, uword pagesz) {
    enum { MAX_SEG = 32 };
    uword s[MAX_SEG], e[MAX_SEG];
    unsigned n = 0;
    const Elf_Phdr *ph = (const Elf_Phdr *)img->phdr;
    for (uword i = 0; i < img->phnum && n < MAX_SEG; i++) {
        if (ph[i].p_type != PT_LOAD) continue;
        uword a = (img->bias + ph[i].p_vaddr) & ~(pagesz - 1);
        uword b = (img->bias + ph[i].p_vaddr + ph[i].p_memsz + pagesz - 1) & ~(pagesz - 1);
        unsigned k = n++;
        while (k > 0 && s[k - 1] > a) {
            s[k] = s[k - 1];
            e[k] = e[k - 1];
            k--;
        }
        s[k] = a;
        e[k] = b;
    }
    if (n == 0) return 0;
    const uword step = (uword)1 << 20;
    for (int way = 0; way < 3; way++) {
        for (uword k = 0; k < 64; k++) {
            uword a;
            if (way == 0) {
                if (k + 1 >= n) break;
                a = e[k]; // where the segment before ends, page-aligned
                if (a + size > s[k + 1]) continue; // the hole is too small
            } else if (way == 1) {
                if (k * step + size + 0x10000 > s[0]) break;
                a = (s[0] - k * step - size) & ~(pagesz - 1);
            } else {
                a = e[n - 1] + k * step;
            }
            if (!cx_near_b(site, a) || !cx_near_b(site, a + size)) {
                if (way == 0) continue;
                break; // farther on, it can only be worse
            }
            void *m = sys_mmap((void *)a, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
            if (m == MAP_FAILED) continue;
            if ((uword)m != a) {
                sc6(SYS_munmap, (long)m, (long)size, 0, 0, 0, 0); // an old kernel took it as a hint only
                continue;
            }
            return a;
        }
    }
    return 0;
}

// A string of the header, packed after the ones before (hook/go_programs.c: go_pack_str())
static int cx_pack_str(struct gosys_hdr *h, uword *used, uint16_t *off, uint16_t *len, const char *str, uword n) {
    if (!str || n == 0) return 0;
    if (n > 65535 || *used + n + 1 > GOSYS_STRINGS_MAX) return -1;
    *off = (uint16_t)*used;
    *len = (uint16_t)n;
    memcpy(h->strings + *used, str, n);
    h->strings[*used + n] = '\0';
    *used += n + 1;
    return 0;
}

static char g_cx_exe[4096]; // the program's file with links followed, as /proc/self/exe names it

// Gives a Go program that has no gosys code in its file the code from this runner's memory (see
// above). Anything unexpected leaves the program as it is.
static void cx_go_code(const struct loaded_image *img, const char *bin, char **envp, uword envc, uword pagesz) {
    if (g_cx_root_len == 0) return;
    struct cx_ranges r;
    cx_code_ranges(bin, img, &r);
    uword site = cx_syscall6_site(&r);
    if (!site || cx_get32(site) != 0xd4000001u) return; // not Go's, or the file has the code already
    uword size = ((uword)GOSYS_BLOB_SIZE + pagesz - 1) & ~(pagesz - 1);
    uword area = cx_code_area(img, site, size, pagesz);
    if (!area) return;
    void *scratch = sys_mmap(0, GOSYS_SCRATCH_SIZE, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (scratch == MAP_FAILED) {
        sc6(SYS_munmap, (long)area, (long)size, 0, 0, 0, 0);
        return;
    }

    // The code, and the header the hook writes for a program it patches (go_make_header())
    memcpy((void *)area, gosys_blob, GOSYS_BLOB_SIZE);
    struct gosys_hdr *h = (struct gosys_hdr *)area;
    h->flags = 0;
    h->scratch_rel = (long)(uword)scratch - (long)area;
    uword rl = g_cx_root_len, used = 1; // offset 0 stays NUL so unset string fields read as ""
    char buf[4200];
    cx_pack_str(h, &used, &h->root_off, &h->root_len, g_cx_root, rl);
    int fd = (int)sc6(SYS_openat, AT_FDCWD, (long)bin, O_RDONLY, 0, 0, 0);
    if (fd >= 0) {
        char link[32] = "/proc/self/fd/";
        uword k = 14, v = (uword)fd, div = 1;
        while (v / div >= 10) div *= 10;
        for (; div; div /= 10) link[k++] = (char)('0' + (v / div) % 10);
        link[k] = '\0';
        long rr = sc6(SYS_readlinkat, AT_FDCWD, (long)link, (long)g_cx_exe, (long)sizeof(g_cx_exe) - 1, 0, 0);
        g_cx_exe[rr > 0 && g_cx_exe[0] == '/' ? rr : 0] = '\0';
        sc6(SYS_close, fd, 0, 0, 0, 0, 0);
    }
    if (g_cx_exe[0] != '/' && g_cx_bin[0] == '/') cx_copy(g_cx_exe, sizeof(g_cx_exe), g_cx_bin);
    const char *exe = g_cx_exe;
    if (cx_in_root(exe)) {
        exe += rl;
        if (exe[0] == '\0') exe = "/";
    }
    cx_pack_str(h, &used, &h->exe_off, &h->exe_len, exe, c_strlen(exe));
    cx_loader_path(buf, rl);
    cx_pack_str(h, &used, &h->ldso_off, &h->ldso_len, buf, c_strlen(buf));
    cx_cat(buf, g_cx_root, rl, "/usr/lib/libcortex-hook.so");
    if (sc6(SYS_faccessat, AT_FDCWD, (long)buf, 0, 0, 0, 0) != 0) cx_cat(buf, g_cx_root, rl, "/lib/libcortex-hook.so");
    if (sc6(SYS_faccessat, AT_FDCWD, (long)buf, 0, 0, 0, 0) == 0)
        cx_pack_str(h, &used, &h->hook_off, &h->hook_len, buf, c_strlen(buf));
    // The program that starts the others: bash, which can give them the argv[0] they are asked for.
    // The kernel is asked whether the file is there: the hook is not loaded here to answer for it
    // (arrays of characters, not of pointers: nothing relocates this runner's data, the kernel
    // starts it without a dynamic linker)
    static const char runners[4][16] = { "/usr/bin/bash", "/bin/bash", "/usr/bin/env", "/bin/env" };
    for (uword i = 0; i < 4; i++) {
        cx_cat(buf, g_cx_root, rl, runners[i]);
        if (sc6(SYS_faccessat, AT_FDCWD, (long)buf, 0, 0, 0, 0) != 0) continue;
        if (cx_pack_str(h, &used, &h->runner_off, &h->runner_len, buf, c_strlen(buf)) == 0 && i < 2)
            h->flags |= GOSYS_FLAG_RUNNER_IS_BASH;
        break;
    }
    uword n = 0;
    static const char dirs[3][16] = { "/lib", "/usr/lib", "/usr/local/lib" };
    for (uword i = 0; i < 3; i++) {
        if (n + 1 + rl + c_strlen(dirs[i]) + 1 > sizeof(buf)) break;
        if (i > 0) buf[n++] = ':';
        memcpy(buf + n, g_cx_root, rl);
        n += rl;
        memcpy(buf + n, dirs[i], c_strlen(dirs[i]) + 1);
        n += c_strlen(dirs[i]);
    }
    const char *libs = g_cx_libs ? g_cx_libs : buf;
    cx_pack_str(h, &used, &h->libs_off, &h->libs_len, libs, c_strlen(libs));
    const char *exec_runner = g_cx_self[0] == '/' ? g_cx_self : "";
    for (uword i = 0; i < envc; i++)
        if (c_strncmp(envp[i], "CORTEX_EXEC_RUNNER=", 19) == 0 && envp[i][19] == '/') {
            exec_runner = envp[i] + 19;
            break;
        }
    cx_pack_str(h, &used, &h->exec_runner_off, &h->exec_runner_len, exec_runner, c_strlen(exec_runner));
    if (h->ldso_len == 0 || h->runner_len == 0) { // the rootfs's programs cannot be started
        h->runner_len = 0;
        h->runner_off = 0;
    }

    // The site and the thunk, as the patch of a file connects them (go_build_image())
    uword thunk = area + GOSYS_THUNKS_OFF;
    uint32_t to_entry = cx_b(thunk + 4, area + GOSYS_ENTRY_OFF, 0x94000000u);
    uint32_t back = cx_b(thunk + 12, site + 4, 0x14000000u);
    uint32_t to_thunk = cx_b(site, thunk, 0x14000000u);
    if (!cx_own_page(site & ~(pagesz - 1), pagesz)) {
        sc6(SYS_munmap, (long)scratch, (long)GOSYS_SCRATCH_SIZE, 0, 0, 0, 0);
        sc6(SYS_munmap, (long)area, (long)size, 0, 0, 0, 0);
        return;
    }
    cx_put32(thunk, 0xaa1e03f1u); // mov x17, x30
    cx_put32(thunk + 4, to_entry); // bl entry
    cx_put32(thunk + 8, 0xaa1103feu); // mov x30, x17
    cx_put32(thunk + 12, back); // b the instruction after the call
    cx_put32(site, to_thunk); // b thunk
    sc6(SYS_mprotect, (long)area, (long)size, PROT_READ | PROT_EXEC, 0, 0, 0);
    cx_flush_code(area, area + size);
    for (unsigned i = 0; i < g_cx_npages; i++) {
        sc6(SYS_mprotect, (long)g_cx_pages[i], (long)pagesz, PROT_READ | PROT_EXEC, 0, 0, 0);
        cx_flush_code(g_cx_pages[i], g_cx_pages[i] + pagesz);
    }
}

// The rootfs's dynamic linker, started through this runner with the program in its command line
// (hook/exec.c, gosys): it is the loader of every dynamic program, and the hook takes their calls
static int cx_is_ldso(const char *path) {
    const char *base = path;
    for (const char *p = path; *p; p++)
        if (*p == '/') base = p + 1;
    return cx_starts(base, "ld-linux") || cx_starts(base, "ld-2.") || cx_starts(base, "ld.so") ||
           cx_starts(base, "ld-musl") || cx_starts(base, "libc.musl-");
}

// For a program without PT_INTERP that needs libc_musl.so (relinterp: a small start-up of the
// program finds that loader in its RUNPATH and hands over to it as the kernel would have): where
// that is, into out, looked for as relinterp does (LD_LIBRARY_PATH, then the RUNPATH with $ORIGIN).
// 0 when the program is not one of them, or it is not found (the program then starts as it did).
// Taken from upstream v1.30.5.
static int cx_find_musl_loader(const struct loaded_image *img, const char *bin, char **envp, uword envc, char *out, uword cap) {
    const Elf_Phdr *ph = (const Elf_Phdr *)img->phdr;
    const Elf64_Dyn *dyn = 0;
    for (uword i = 0; i < img->phnum; i++)
        if (ph[i].p_type == PT_DYNAMIC) dyn = (const Elf64_Dyn *)(img->bias + ph[i].p_vaddr);
    if (!dyn) return 0;
    uword strtab = 0, runpath = (uword)-1;
    int needs = 0;
    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++) {
        if (d->d_tag == DT_STRTAB) strtab = img->bias + d->d_un.d_ptr;
        else if (d->d_tag == DT_RUNPATH || (d->d_tag == DT_RPATH && runpath == (uword)-1)) runpath = d->d_un.d_val;
    }
    if (!strtab || strtab < img->base || strtab >= img->end) return 0;
    static const char name[] = "libc_musl.so";
    for (const Elf64_Dyn *d = dyn; d->d_tag != DT_NULL; d++)
        if (d->d_tag == DT_NEEDED && d->d_un.d_val < img->end - strtab && cx_eq((const char *)(strtab + d->d_un.d_val), name))
            needs = 1;
    if (!needs) return 0;

    const char *libs = 0;
    for (uword i = 0; i < envc; i++)
        if (cx_starts(envp[i], "LD_LIBRARY_PATH=")) libs = envp[i] + 16;
    uword blen = c_strlen(bin), olen = 0;
    for (uword i = 0; i < blen; i++)
        if (bin[i] == '/') olen = i ? i : 1;
    const char *rp = (runpath != (uword)-1 && runpath < img->end - strtab) ? (const char *)(strtab + runpath) : "";
    for (int pass = 0; pass < 2; pass++) {
        const char *list = pass == 0 ? libs : rp;
        for (const char *p = list; p && *p;) {
            const char *e = p;
            while (*e && *e != ':') e++;
            uword n = 0;
            const char *rest = p;
            if (pass == 1 && (cx_starts(p, "$ORIGIN") || cx_starts(p, "${ORIGIN}"))) {
                rest = p + (p[1] == '{' ? 9 : 7);
                if (olen == 0) { out[0] = '.'; n = 1; }
                else if (olen + 1 < cap) { memcpy(out, bin, olen); n = olen; }
            }
            uword rn = (uword)(e - rest);
            if (rest <= e && n + rn + sizeof(name) + 1 < cap && (n > 0 || rn > 0)) {
                memcpy(out + n, rest, rn);
                n += rn;
                out[n++] = '/';
                memcpy(out + n, name, sizeof(name));
                if (sc6(SYS_faccessat, AT_FDCWD, (long)out, 4 /* R_OK */, 0, 0, 0) == 0) return 1;
            }
            p = *e ? e + 1 : e;
        }
    }
    return 0;
}

static void cx_copy(char *dst, uword cap, const char *src) {
    uword n = c_strlen(src);
    if (n >= cap) {
        dst[0] = '\0';
        return;
    }
    memcpy(dst, src, n + 1);
}
#endif

__attribute__((used))
void cortex_exec_main(uword *orig_sp) {
    uword argc = orig_sp[0];
    char **argv = (char **)&orig_sp[1];
    char **envp = argv + argc + 1;
    char **e = envp;
    while (*e) e++;
    Elf_auxv *aux = (Elf_auxv *)(e + 1);

    uword pagesz = 4096;
    size_t n_aux = 0;
    for (Elf_auxv *a = aux; a->a_type != AT_NULL; a++) {
        if (a->a_type == AT_PAGESZ && a->a_un.a_val > 0) pagesz = (uword)a->a_un.a_val;
        n_aux++;
    }

    const char *bin_path = (argc > 0 && argv[0]) ? argv[0] : NULL;
    long drop_env_idx = -1;
    size_t envc = (size_t)(e - envp);
    for (size_t i = 0; i < envc; i++) {
        if (c_strncmp(envp[i], "CORTEX_EXEC_BIN=", 16) == 0) {
            if (envp[i][16] != '\0') bin_path = envp[i] + 16;
            drop_env_idx = (long)i;
            break;
        }
    }
    if (!bin_path || bin_path[0] == '\0') die_msg("cortex-exec: missing target path\n", 127);

#if defined(__aarch64__)
    // A program that is this runner (a link made from /proc/self/exe of a program it ran, started by a
    // program without the hook): it would load itself again and again until its stack ran out
    for (Elf_auxv *a = aux; a->a_type != AT_NULL; a++) {
        if (a->a_type != AT_EXECFN || !a->a_un.a_val) continue;
        unsigned char st_self[128], st_bin[128];
        if (sc6(SYS_newfstatat, AT_FDCWD, (long)a->a_un.a_val, (long)st_self, 0, 0, 0) == 0 &&
            sc6(SYS_newfstatat, AT_FDCWD, (long)bin_path, (long)st_bin, 0, 0, 0) == 0 &&
            *(uint64_t *)st_self == *(uint64_t *)st_bin && *(uint64_t *)(st_self + 8) == *(uint64_t *)(st_bin + 8))
            die_msg("cortex-exec: the program to run is cortex-exec itself\n", 126);
    }
#endif

    char interp_path[512];
    struct loaded_image main_img;
    load_elf(bin_path, pagesz, 1, &main_img, interp_path, sizeof(interp_path));

    struct loaded_image interp_img;
    int has_interp = 0;
    if (interp_path[0] != '\0') {
        load_elf(interp_path, pagesz, 0, &interp_img, NULL, 0);
        has_interp = 1;
    }

#if defined(__aarch64__)
    // A program that loads its own loader (relinterp) gets it from here, as the kernel would have
    // handed over to an interpreter: the loader (the NDK's musl) then reads the program itself, and
    // LD_PRELOAD from the environment as any process of the rootfs does (the hook is built against
    // musl, so it is loaded into these too). A dynamic program given here by its own name gets its
    // interpreter the same way. Nothing is patched in memory (see the note on static programs).
    if (!has_interp) {
        static char musl_path[4096];
        if (cx_find_musl_loader(&main_img, bin_path, envp, envc, musl_path, sizeof(musl_path))) {
            load_elf(musl_path, pagesz, 0, &interp_img, NULL, 0);
            has_interp = 1;
        }
    }
    if (!has_interp) {
        for (Elf_auxv *a = aux; a->a_type != AT_NULL; a++) {
            if (a->a_type == AT_EXECFN && a->a_un.a_val && ((const char *)a->a_un.a_val)[0] == '/')
                cx_copy(g_cx_self, sizeof(g_cx_self), (const char *)a->a_un.a_val);
        }
        if (bin_path[0] == '/') cx_copy(g_cx_bin, sizeof(g_cx_bin), bin_path);
        unsigned char st[128];
        if (g_cx_self[0] && sc6(SYS_newfstatat, AT_FDCWD, (long)g_cx_self, (long)st, 0, 0, 0) == 0) {
            g_cx_self_dev = *(uint64_t *)st;
            g_cx_self_ino = *(uint64_t *)(st + 8);
        }
        for (size_t i = 0; i < envc; i++) {
            if (c_strncmp(envp[i], "CORTEX_ROOT=", 12) == 0 && envp[i][12] == '/') {
                cx_copy(g_cx_root, sizeof(g_cx_root), envp[i] + 12);
                g_cx_root_len = c_strlen(g_cx_root);
                while (g_cx_root_len > 1 && g_cx_root[g_cx_root_len - 1] == '/') g_cx_root[--g_cx_root_len] = '\0';
            } else if (c_strncmp(envp[i], "LD_LIBRARY_PATH=", 16) == 0 && envp[i][16] != '\0') {
                g_cx_libs = envp[i] + 16;
            }
        }
        if (g_cx_root_len <= 1) g_cx_root_len = 0; // "/": nothing to map
        // A static program: where it starts programs, for this runner (exec_sites.h); the loader is
        // never one. A Go program that got no gosys code in its file (hook/go_programs.c) gets it
        // from this runner's memory
        if (g_cx_root_len && !cx_is_ldso(bin_path)) {
            cx_patch_exec_sites(bin_path, main_img.bias, pagesz, main_img.end);
            cx_go_code(&main_img, bin_path, envp, envc, pagesz);
        }
    }
#endif

    set_proc_name(argc > 0 && argv[0] ? argv[0] : bin_path);

    size_t out_envc = drop_env_idx >= 0 ? envc - 1 : envc;
    // Place the target frame well below cortex_exec_main's stack frame so populating it cannot
    // overwrite our locals or saved registers before branching to target_entry.
    size_t aux_slots = n_aux + 8;
    size_t words = 1 + (size_t)argc + 1 + out_envc + 1 + aux_slots * 2;
    uword frame_bytes = (uword)((words * sizeof(uword) + 15) & ~(size_t)15);
    uword *new_sp = (uword *)(((uword)orig_sp - 16384 - frame_bytes) & ~(uword)15);

    size_t pos = 0;
    new_sp[pos++] = argc;
    for (uword i = 0; i < argc; i++) new_sp[pos++] = (uword)argv[i];
    new_sp[pos++] = 0;
    for (size_t i = 0; i < envc; i++) {
        if ((long)i == drop_env_idx) continue;
        new_sp[pos++] = (uword)envp[i];
    }
    new_sp[pos++] = 0;

    Elf_auxv *dst_aux = (Elf_auxv *)&new_sp[pos];
    size_t da = 0;
    int seen_phdr = 0, seen_phent = 0, seen_phnum = 0, seen_entry = 0, seen_base = 0, seen_execfn = 0;
    uword base_val = has_interp ? interp_img.base : 0;

    for (size_t i = 0; i < n_aux; i++) {
        Elf_auxv entry = aux[i];
        switch (entry.a_type) {
        case AT_PHDR:   entry.a_un.a_val = main_img.phdr; seen_phdr = 1; break;
        case AT_PHENT:  entry.a_un.a_val = main_img.phent; seen_phent = 1; break;
        case AT_PHNUM:  entry.a_un.a_val = main_img.phnum; seen_phnum = 1; break;
        case AT_ENTRY:  entry.a_un.a_val = main_img.entry; seen_entry = 1; break;
        case AT_BASE:   entry.a_un.a_val = base_val; seen_base = 1; break;
        case AT_EXECFN: entry.a_un.a_val = (uword)bin_path; seen_execfn = 1; break;
        default: break;
        }
        dst_aux[da++] = entry;
    }
    if (!seen_phdr)   dst_aux[da++] = (Elf_auxv){ .a_type = AT_PHDR, .a_un.a_val = main_img.phdr };
    if (!seen_phent)  dst_aux[da++] = (Elf_auxv){ .a_type = AT_PHENT, .a_un.a_val = main_img.phent };
    if (!seen_phnum)  dst_aux[da++] = (Elf_auxv){ .a_type = AT_PHNUM, .a_un.a_val = main_img.phnum };
    if (!seen_entry)  dst_aux[da++] = (Elf_auxv){ .a_type = AT_ENTRY, .a_un.a_val = main_img.entry };
    if (!seen_base)   dst_aux[da++] = (Elf_auxv){ .a_type = AT_BASE, .a_un.a_val = base_val };
    if (!seen_execfn) dst_aux[da++] = (Elf_auxv){ .a_type = AT_EXECFN, .a_un.a_val = (uword)bin_path };
    dst_aux[da] = (Elf_auxv){ .a_type = AT_NULL, .a_un.a_val = 0 };

    uword target_entry = has_interp ? interp_img.entry : main_img.entry;
#if defined(__aarch64__)
    register uword r_sp __asm__("x19") = (uword)new_sp;
    register uword r_entry __asm__("x16") = target_entry;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov x0, #0\n"
        "mov x1, #0\n"
        "mov x2, #0\n"
        "mov x3, #0\n"
        "mov x4, #0\n"
        "mov x5, #0\n"
        "mov x6, #0\n"
        "mov x7, #0\n"
        "mov x8, #0\n"
        "mov x9, #0\n"
        "mov x10, #0\n"
        "mov x11, #0\n"
        "mov x12, #0\n"
        "mov x13, #0\n"
        "mov x14, #0\n"
        "mov x15, #0\n"
        "mov x17, #0\n"
        "mov x18, #0\n"
        "mov x19, #0\n"
        "mov x20, #0\n"
        "mov x21, #0\n"
        "mov x22, #0\n"
        "mov x23, #0\n"
        "mov x24, #0\n"
        "mov x25, #0\n"
        "mov x26, #0\n"
        "mov x27, #0\n"
        "mov x28, #0\n"
        "mov x29, #0\n"
        "mov x30, #0\n"
        "br x16\n"
        :
        : "r"(r_sp), "r"(r_entry)
        : "memory");
#elif defined(__arm__)
    register uword r_sp __asm__("r4") = (uword)new_sp;
    register uword r_entry __asm__("r12") = target_entry;
    __asm__ volatile(
        "mov sp, %0\n"
        "mov r0, #0\n"
        "mov r1, #0\n"
        "mov r2, #0\n"
        "mov r3, #0\n"
        "mov r4, #0\n"
        "mov r5, #0\n"
        "mov r6, #0\n"
        "mov r7, #0\n"
        "mov r8, #0\n"
        "mov r9, #0\n"
        "mov r10, #0\n"
        "mov r11, #0\n"
        "mov lr, #0\n"
        "bx r12\n"
        :
        : "r"(r_sp), "r"(r_entry)
        : "memory");
#endif
    __builtin_unreachable();
}

#if defined(__aarch64__)
__asm__(
    ".text\n"
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "  mov x29, #0\n"
    "  mov x30, #0\n"
    "  mov x0, sp\n"
    "  b cortex_exec_main\n"
);
#elif defined(__arm__)
__asm__(
    ".text\n"
    ".syntax unified\n"
#ifdef __thumb__
    ".thumb\n"
    ".thumb_func\n"
#endif
    ".global _start\n"
    ".type _start, %function\n"
    "_start:\n"
    "  mov fp, #0\n"
    "  mov lr, #0\n"
    "  mov r0, sp\n"
    "  b cortex_exec_main\n"
);
#endif
