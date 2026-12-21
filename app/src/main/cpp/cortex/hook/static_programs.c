// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Statically linked programs: their seccomp-blocked system calls are patched before they run, and
// where they start other programs is kept for libcortex-exec.so (exec_sites.h).

#include "../exec_sites.h"

// ---- Static programs ----------------------------------------------------------------------
// A statically linked program (gcc -static) carries its own copy of the C library, whose system
// calls the preloaded hook never sees. The ones Android's seccomp filter answers with SIGSYS
// therefore kill it: set_robust_list at start-up, clone3 for every thread, rseq, and the others the
// hook's SIGSYS handler catches for dynamic programs. Before such a program runs, Cortex patches
// those call sites in its file to what that handler answers (0 for set_robust_list and the set*id
// family, -ENOSYS, which the library falls back from, for the rest). The scanning is a pure function
// over a buffer. (An AArch64 program gets the gosys code first, see go_programs.c; this is for the
// sites that were left out, for a program it could not be added to, and for other machines.)

#define CORTEX_STATIC_WINDOW 16 // instructions between "mov x8, #nr" and its "svc #0"

// AArch64: what the SIGSYS handler answers for syscall `nr`: 1 for 0, 2 for -ENOSYS, 0 to leave it.
// set_robust_list keeps the script's no-op (x0 then holds its non-error first argument).
static int a64_blocked_syscall(unsigned int nr) {
    switch (nr) {
    case 99: // set_robust_list
        return 3;
    case 100: // get_robust_list
    case 143: case 144: case 145: case 146: case 147: case 149: // setregid setgid setreuid setuid setresuid setresgid
    case 151: case 152: case 159: // setfsuid setfsgid setgroups
        return 1;
    case 97: case 217: case 218: case 219: // unshare add_key request_key keyctl
    case 268: case 277: case 280: case 293: // setns seccomp bpf rseq
        return 2;
    default:
        return (nr >= 424 && nr < 512) ? 2 : 0; // newer than Android's filter (clone3, close_range, ...)
    }
}

static uint32_t rd32(const unsigned char *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | (p[1] << 8)); }
static void wr32(unsigned char *p, uint32_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; p[2] = (v >> 16) & 0xff; p[3] = (v >> 24) & 0xff; }
static void wr16(unsigned char *p, uint16_t v) { p[0] = v & 0xff; p[1] = (v >> 8) & 0xff; }

// An AArch64 instruction that ends the search for the "svc #0" of a "mov x8, #nr": a branch, another
// svc, or anything with x8 in its first register field (another write to x8, most likely).
static int a64_ends_syscall_window(uint32_t insn) {
    if ((insn & 0x1f) == 8) return 1;
    if ((insn & 0xffe0001f) == 0xd4000001u) return 1;  // svc #imm
    if ((insn & 0x7c000000u) == 0x14000000u) return 1; // b, bl
    if ((insn & 0xff000010u) == 0x54000000u) return 1; // b.cond
    if ((insn & 0x7e000000u) == 0x34000000u) return 1; // cbz, cbnz
    if ((insn & 0x7e000000u) == 0x36000000u) return 1; // tbz, tbnz
    if ((insn & 0xfe000000u) == 0xd6000000u) return 1; // br, blr, ret
    return 0;
}

// The calls whose "mov" is in data[start, end), their "svc" looked for up to `limit` (the end of
// what was read: the file is read a piece at a time)
static size_t a64_patch_seccomp_syscalls_lim(unsigned char *data, size_t start, size_t end, size_t limit) {
    size_t patched = 0;
    start = (start + 3) & ~(size_t)3;
    if (end > limit) end = limit;
    for (size_t pos = start; pos + 4 <= end; pos += 4) {
        uint32_t insn = rd32(data + pos);
        int result = 0;
        // movz x8, #nr / movz w8, #nr
        if ((insn & 0x7fe0001fu) == 0x52800008u) {
            result = a64_blocked_syscall((insn >> 5) & 0xffff);
        } else if (insn == 0x69412062u && pos + 8 <= limit && rd32(data + pos + 4) == 0xd4000001u) {
            // musl's static set*id wrappers funnel through __setxid(), whose one svc follows
            // "ldpsw x2, x8, [x3, #8]": the number travels in w0 and x8 is loaded from a table,
            // so the movz-x8 pattern above cannot see these calls. __setxid() serves only the
            // set*id family, which Android's seccomp filter blocks and the hook answers with
            // synthetic success: its svc stands in for all of them.
            wr32(data + pos + 4, 0xd2800000u); // mov x0, #0
            patched++;
            continue;
        }
        if (!result) continue;
        for (size_t s = pos + 4, i = 0; s + 4 <= limit && i < CORTEX_STATIC_WINDOW; s += 4, i++) {
            uint32_t next = rd32(data + s);
            if (next == 0xd4000001u) { // svc #0
                wr32(data + s, result == 3 ? 0xd503201fu  /* nop */
                             : result == 1 ? 0xd2800000u  /* mov x0, #0 */
                                           : 0x928004a0u); /* mov x0, #-38 */
                patched++;
                break;
            }
            if (a64_ends_syscall_window(next)) break;
        }
    }
    return patched;
}

static size_t a64_patch_seccomp_syscalls(unsigned char *data, size_t start, size_t end) {
    return a64_patch_seccomp_syscalls_lim(data, start, end, end);
}

// 32-bit ARM: the three calls glibc makes on its own, with the exact patterns of the script
// (ARM mode, Thumb-2 with r7, and Thumb-2 through __libc_do_syscall with r12).
static long thumb_bl_target(const unsigned char *data, size_t size, size_t off) {
    if (off + 4 > size) return -1;
    uint16_t hw1 = rd16(data + off), hw2 = rd16(data + off + 2);
    if ((hw1 & 0xf800) != 0xf000 || (hw2 & 0xd000) != 0xd000) return -1;
    long s = (hw1 >> 10) & 1;
    long imm10 = hw1 & 0x3ff;
    long j1 = (hw2 >> 13) & 1, j2 = (hw2 >> 11) & 1;
    long imm11 = hw2 & 0x7ff;
    long i1 = (j1 ^ s) ^ 1, i2 = (j2 ^ s) ^ 1;
    long imm25 = (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
    if (s) imm25 -= (1L << 25);
    return (long)off + 4 + imm25;
}

static size_t arm_patch_seccomp_syscalls(unsigned char *data, size_t start, size_t end) {
    static const struct { uint32_t movw_r7; uint32_t repl; } arm[] = {
        { 0xe3007152u, 0xe320f000u }, // movw r7, #338 (set_robust_list) -> nop
        { 0xe30071b3u, 0xe3e00025u }, // movw r7, #435 (clone3) -> mvn r0, #37
        { 0xe300718eu, 0xe3e00025u }, // movw r7, #398 (rseq) -> mvn r0, #37
    };
    static const struct { uint16_t hw1, hw2; int nop_only; } thumb_r7[] = {
        { 0xf240, 0x1752, 1 }, // movw r7, #338
        { 0xf240, 0x17b3, 0 }, // movw r7, #435
        { 0xf240, 0x178e, 0 }, // movw r7, #398
    };
    static const struct { uint16_t hw1, hw2; uint16_t repl1, repl2; } thumb_r12[] = {
        { 0xf240, 0x1c52, 0xf04f, 0x0000 }, // movw r12, #338 -> mov.w r0, #0
        { 0xf240, 0x1c8e, 0xf06f, 0x0025 }, // movw r12, #398 -> mvn.w r0, #37
        { 0xf240, 0x1cb3, 0xf06f, 0x0025 }, // movw r12, #435 -> mvn.w r0, #37
    };
    static const unsigned char do_syscall_stub[6] = { 0x80, 0xb5, 0x67, 0x46, 0x00, 0xdf };
    size_t patched = 0;

    size_t a4 = (start + 3) & ~(size_t)3, e4 = end & ~(size_t)3;
    for (size_t pos = a4; pos + 4 < e4; pos += 4) {
        uint32_t insn = rd32(data + pos);
        for (size_t k = 0; k < sizeof(arm) / sizeof(arm[0]); k++) {
            if (insn != arm[k].movw_r7) continue;
            for (size_t s = pos + 4; s < e4 && s < pos + 68; s += 4) {
                if (rd32(data + s) == 0xef000000u) { // svc #0
                    wr32(data + s, arm[k].repl);
                    patched++;
                    break;
                }
            }
        }
    }

    size_t a2 = (start + 1) & ~(size_t)1, e2 = end & ~(size_t)1;
    for (size_t t = a2; t + 4 < e2; t += 2) {
        uint16_t hw1 = rd16(data + t), hw2 = rd16(data + t + 2);
        int matched_r7 = 0;
        for (size_t k = 0; k < sizeof(thumb_r7) / sizeof(thumb_r7[0]); k++) {
            if (hw1 != thumb_r7[k].hw1 || hw2 != thumb_r7[k].hw2) continue;
            matched_r7 = 1;
            size_t limit = (e2 - 2 < t + 64 ? e2 - 2 : t + 64) + 2;
            for (size_t s = t + 4; s < limit; s += 2) {
                if (rd16(data + s) == 0xdf00) { // svc #0
                    if (!thumb_r7[k].nop_only) {
                        wr16(data + t, 0xf06f); // mvn.w r0, #37 in place of the movw
                        wr16(data + t + 2, 0x0025);
                    }
                    wr16(data + s, 0xbf00); // nop
                    patched++;
                    break;
                }
            }
            break;
        }
        if (matched_r7) continue;
        for (size_t k = 0; k < sizeof(thumb_r12) / sizeof(thumb_r12[0]); k++) {
            if (hw1 != thumb_r12[k].hw1 || hw2 != thumb_r12[k].hw2) continue;
            size_t limit = (e2 - 4 < t + 48 ? e2 - 4 : t + 48) + 2;
            for (size_t s = t + 4; s < limit; s += 2) {
                long target = thumb_bl_target(data, end, s);
                if (target >= (long)start && target + 6 <= (long)end && memcmp(data + target, do_syscall_stub, 6) == 0) {
                    wr16(data + s, thumb_r12[k].repl1);
                    wr16(data + s + 2, thumb_r12[k].repl2);
                    patched++;
                    break;
                }
            }
            break;
        }
    }
    return patched;
}

#ifndef EM_ARM
#define EM_ARM 40
#endif
#ifndef EM_AARCH64
#define EM_AARCH64 183
#endif

// Patches the blocked syscalls in data[start, end), code of an ELF for `e_machine`; returns how many.
static size_t patch_seccomp_syscalls(unsigned char *data, size_t start, size_t end, uint16_t e_machine) {
    if (!data || end <= start) return 0;
    if (e_machine == EM_AARCH64) return a64_patch_seccomp_syscalls(data, start, end);
    if (e_machine == EM_ARM) return arm_patch_seccomp_syscalls(data, start, end);
    return 0;
}

// Reads the program headers of an ELF file into `ph` (as 64-bit fields); returns their number, or -1.
struct cortex_phdr { uint32_t type, flags; uint64_t offset, filesz, vaddr; };
static int read_elf_phdrs(int fd, uint16_t *machine, struct cortex_phdr *ph, int max) {
    unsigned char eh[64];
    if (pread(fd, eh, sizeof(eh), 0) < 52 || memcmp(eh, "\x7f" "ELF", 4) != 0 || eh[5] != 1) return -1;
    int is64 = eh[4] == 2;
    uint64_t phoff = is64 ? ((uint64_t)rd32(eh + 32) | ((uint64_t)rd32(eh + 36) << 32)) : rd32(eh + 28);
    uint16_t phentsize = rd16(eh + (is64 ? 54 : 42));
    uint16_t phnum = rd16(eh + (is64 ? 56 : 44));
    *machine = rd16(eh + 18);
    if (phentsize < (is64 ? 56 : 32) || phnum == 0 || phnum > max) return -1;
    for (int i = 0; i < phnum; i++) {
        unsigned char e[64];
        if (pread(fd, e, phentsize < sizeof(e) ? phentsize : sizeof(e), (off_t)(phoff + (uint64_t)i * phentsize)) < (is64 ? 56 : 32)) return -1;
        ph[i].type = rd32(e);
        if (is64) {
            ph[i].flags = rd32(e + 4);
            ph[i].offset = (uint64_t)rd32(e + 8) | ((uint64_t)rd32(e + 12) << 32);
            ph[i].vaddr = (uint64_t)rd32(e + 16) | ((uint64_t)rd32(e + 20) << 32);
            ph[i].filesz = (uint64_t)rd32(e + 32) | ((uint64_t)rd32(e + 36) << 32);
        } else {
            ph[i].offset = rd32(e + 4);
            ph[i].vaddr = rd32(e + 8);
            ph[i].filesz = rd32(e + 16);
            ph[i].flags = rd32(e + 24);
        }
    }
    return phnum;
}

// Whether the ELF has a Go build-ID note: Go programs make their own system calls and never these.
// The linker gcc uses for -linkmode=external puts its own GNU build-id note first, so every note of
// the PT_NOTE segments is walked (notes are name/desc pairs, each 4-byte padded).
static int elf_is_go(int fd, const struct cortex_phdr *ph, int n) {
    for (int i = 0; i < n; i++) {
        if (ph[i].type != 4 /* PT_NOTE */ || ph[i].filesz < 16) continue;
        uint64_t end = ph[i].offset + ph[i].filesz;
        for (uint64_t off = ph[i].offset; off + 12 <= end && off + 12 >= off;) {
            unsigned char note[12];
            if (pread(fd, note, sizeof(note), (off_t)off) != sizeof(note)) break;
            uint32_t namesz = rd32(note), descsz = rd32(note + 4);
            if (namesz == 4 && off + 12 + 4 + ((descsz + 3) & ~3u) <= end) {
                unsigned char name[4];
                if (pread(fd, name, sizeof(name), (off_t)(off + 12)) == sizeof(name) &&
                    memcmp(name, "Go\0\0", 4) == 0)
                    return 1;
            }
            if (namesz < 4) break;
            uint64_t step = 12 + ((uint64_t)namesz + 3) / 4 * 4 + ((uint64_t)descsz + 3) / 4 * 4;
            if (step < 12) break;
            off += step;
        }
    }
    // A program linked without the build ID (Antigravity, #112) has no such note, but every Go
    // program has the build information that "go version" reads: it starts with a magic, at the
    // beginning of the data segment (after the dynamic section, in one that has it)
    enum { HEAD = 64 * 1024 };
    unsigned char *head = (unsigned char *)malloc(HEAD);
    if (!head) return 0;
    int found = 0;
    for (int i = 0; i < n && !found; i++) {
        if (ph[i].type != 1 /* PT_LOAD */ || !(ph[i].flags & 2u /* PF_W */) || ph[i].filesz < 32) continue;
        size_t len = ph[i].filesz < HEAD ? (size_t)ph[i].filesz : (size_t)HEAD;
        ssize_t got = pread(fd, head, len, (off_t)ph[i].offset);
        for (ssize_t at = 0; got >= 16 && at + 16 <= got && !found; at += 16) found = memcmp(head + at, "\xff Go buildinf:", 14) == 0;
    }
    free(head);
    return found;
}

#define CORTEX_STATIC_XATTR "user.cortex.seccomp"
#define CORTEX_STATIC_MAX_CODE (256u * 1024 * 1024)
// An AArch64 program is read this much at a time (Codex's code alone is 290 MB), and a little more,
// for a call whose "svc" is in the next piece
#define CORTEX_STATIC_CHUNK (8u * 1024 * 1024)
#define CORTEX_STATIC_OVERLAP (4u * (CORTEX_STATIC_WINDOW + 1))

#ifdef CORTEX_HAVE_GOSYS
static int prepare_go_program(int fd, const char *path, const struct stat *st);
static int prepare_rust_program(int fd, const char *path, const struct stat *st);
static int go_is_go_by_code(int fd);
static uint32_t go_blob_fingerprint(void);
static int go_disabled(void);
#endif

// What was done to a file is recorded with its size and time, with the rootfs and the runner (a Go
// program carries the paths of both: the runner's directory is another one after every update of the
// app, #102) and with the code Go programs are given (go_programs.c): a newer Cortex looks at the
// programs again.
static void static_marker(const struct stat *st, char *buf, size_t size) {
    unsigned fingerprint = 0;
    const char *off = "";
#ifdef CORTEX_HAVE_GOSYS
    fingerprint = go_blob_fingerprint();
    if (go_disabled()) off = " off";
#endif
    // The runner path is part of the answer and changes when the APK is updated: without it in the
    // marker the program kept the old /data/app/... path and every exec through it failed ENOENT.
    snprintf(buf, size, "3 %lld %lld.%09ld %08x %s %s%s", (long long)st->st_size, (long long)st->st_mtim.tv_sec,
             (long)st->st_mtim.tv_nsec, fingerprint, g_cortex_root, g_exec_runner, off);
}

// Makes a static program safe to start (see above). Runs before every start of one, so a program
// already handled (marked by an extended attribute that holds its size and modification time) costs
// one fstat and one getxattr; without extended attributes it is scanned again each time. Returns the
// number of patched calls, 0 when there was nothing to do, -1 when the file could not be handled
// (it is then started as it is).
// go_only: leave the file alone unless it is an AArch64 Go program. That is for a program that asks for
// Android's linker (GOOS=android): it is started like the dynamic ones, but it makes its own system
// calls, so it gets the code of the static Go programs (#42).
static int prepare_static_program_ex(const char *path, int go_only) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    char marker[2 * PATH_MAX + 96], seen[2 * PATH_MAX + 96];
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    static_marker(&st, marker, sizeof(marker));
    ssize_t seen_len = fgetxattr(fd, CORTEX_STATIC_XATTR, seen, sizeof(seen) - 1);
    if (seen_len > 0) {
        seen[seen_len] = '\0';
        if (strcmp(seen, marker) == 0) {
            close(fd);
            return 0;
        }
    }

    // The dynamic linker makes its own way, as a program (ldd, "ld.so --list") and as the loader of
    // every dynamic one: never patched. The calls Android's filter blocks in it are answered by the
    // SIGSYS handler, as they are in every program it starts. It used to be patched in place below,
    // which rewrote the rootfs's libc file the first time ldd ran.
    if (!go_only && is_ld_linux(path)) {
        close(fd);
        return 0;
    }
    struct cortex_phdr ph[64];
    uint16_t machine = 0;
    int n = read_elf_phdrs(fd, &machine, ph, 64);
    // Go's: by the note that says so, or (a cgo binary stripped without it) by Syscall6 being there
    int is_go = n >= 0 && machine == EM_AARCH64 && elf_is_go(fd, ph, n);
#ifdef CORTEX_HAVE_GOSYS
    is_go = is_go || (n >= 0 && machine == EM_AARCH64 && go_is_go_by_code(fd));
#endif
    if (go_only && !is_go) {
        // Not a Go program: nothing to do, and next time one getxattr says so (every dynamic program
        // started comes here)
        if (n >= 0) fsetxattr(fd, CORTEX_STATIC_XATTR, marker, strlen(marker), 0);
        close(fd);
        return 0;
    }
    if (n < 0 || (machine != EM_AARCH64 && machine != EM_ARM)) {
        close(fd);
        return n < 0 ? -1 : 0;
    }
    if (is_go) {
        // A Go program has no C library for the hook to be loaded into: it gets code of its own
        int go_rc = 0;
#ifdef CORTEX_HAVE_GOSYS
        go_rc = prepare_go_program(fd, path, &st);
#endif
        if (go_rc >= 0) {
            struct stat after;
            if (fstat(fd, &after) == 0) static_marker(&after, marker, sizeof(marker));
            fsetxattr(fd, CORTEX_STATIC_XATTR, marker, strlen(marker), 0);
        }
        if (go_rc != 0 || go_only) { // given the code, or failed to give it: nothing more is done to the file
            close(fd);
            return go_rc < 0 ? -1 : 0;
        }
        // No code given, for want of room between its segments (agy: a cgo binary with a C++
        // library in it, packed): what is done below for a program that makes its calls from
        // wrappers is done for it too. Its calls with a path stay as they were (upstream's runner
        // maps them in memory: not in this port).
    } else {
        // A statically linked non-Go program (Rust, static C) carries its own libc and makes its
        // system calls from its wrapper functions, so the preloaded hook never sees them either.
        // The gosys code is added and every "mov x8, #nr; svc #0" site is redirected to it, which
        // also answers the system calls Android's seccomp filter blocks (no SIGSYS for these).
#ifdef CORTEX_HAVE_GOSYS
        if (machine == EM_AARCH64) {
            int rust_rc = prepare_rust_program(fd, path, &st);
            if (rust_rc < 0) {
                close(fd);
                return -1;
            }
            if (rust_rc == 1) {
                struct stat after;
                if (fstat(fd, &after) == 0) static_marker(&after, marker, sizeof(marker));
                fsetxattr(fd, CORTEX_STATIC_XATTR, marker, strlen(marker), 0);
                close(fd);
                return 0;
            }
        }
#endif
    }

    int total = 0;
    int wfd = -1;
    int made_writable = 0;
    // Writes code[0, len) back at off: the file is opened for writing the first time (made writable
    // for that moment when it is read-only). ETXTBSY: the program is running right now, so it was
    // handled when it started.
#define STATIC_WRITE_BACK(code, len, off) do { \
        if (wfd < 0) { \
            wfd = open(path, O_WRONLY | O_CLOEXEC); \
            if (wfd < 0 && errno == EACCES && fchmod(fd, (st.st_mode | S_IWUSR) & 07777) == 0) { \
                made_writable = 1; \
                wfd = open(path, O_WRONLY | O_CLOEXEC); \
            } \
        } \
        if (wfd < 0 || pwrite(wfd, (code), (len), (off_t)(off)) != (ssize_t)(len)) total = -1; \
    } while (0)

    struct cortex_exec_sites sites;
    memset(&sites, 0, sizeof(sites));
    uint32_t nsites = 0, sites_found = 0;
    for (int i = 0; i < n && total >= 0; i++) {
        if (ph[i].type != 1 /* PT_LOAD */ || !(ph[i].flags & 1 /* PF_X */) || ph[i].filesz == 0) continue;
        if (ph[i].offset > (uint64_t)st.st_size || ph[i].filesz > (uint64_t)st.st_size - ph[i].offset) continue;
        if (machine == EM_AARCH64) {
            // A piece at a time, each read with the start of the next (a call across the two), and
            // written back whole when something in it was patched: the next piece is read after that
            unsigned char *code = (unsigned char *)malloc(CORTEX_STATIC_CHUNK + CORTEX_STATIC_OVERLAP);
            if (!code) continue;
            for (uint64_t at = 0; at < ph[i].filesz && total >= 0; at += CORTEX_STATIC_CHUNK) {
                uint64_t left = ph[i].filesz - at;
                size_t main_len = left < CORTEX_STATIC_CHUNK ? (size_t)left : CORTEX_STATIC_CHUNK;
                size_t len = left < CORTEX_STATIC_CHUNK + CORTEX_STATIC_OVERLAP ? (size_t)left
                                                                                  : CORTEX_STATIC_CHUNK + CORTEX_STATIC_OVERLAP;
                if (pread(fd, code, len, (off_t)(ph[i].offset + at)) != (ssize_t)len) break;
                size_t patched = a64_patch_seccomp_syscalls_lim(code, 0, main_len, len);
                sites_found += cxs_find_exec_sites(code, 0, main_len, len, ph[i].offset + at, ph[i].offset,
                                                   ph[i].vaddr, sites.site, &nsites, CORTEX_EXEC_SITES_MAX);
                if (patched > 0) {
                    STATIC_WRITE_BACK(code, len, ph[i].offset + at);
                    if (total >= 0) total += (int)patched;
                }
            }
            free(code);
            continue;
        }
        if (ph[i].filesz > CORTEX_STATIC_MAX_CODE) continue;
        size_t len = (size_t)ph[i].filesz;
        unsigned char *code = (unsigned char *)malloc(len);
        if (!code) continue;
        if (pread(fd, code, len, (off_t)ph[i].offset) != (ssize_t)len) {
            free(code);
            continue;
        }
        size_t patched = patch_seccomp_syscalls(code, 0, len, machine);
        if (patched > 0) {
            STATIC_WRITE_BACK(code, len, ph[i].offset);
            if (total >= 0) total += (int)patched;
        }
        free(code);
    }
#undef STATIC_WRITE_BACK
    if (wfd >= 0) {
        // Keep the times: make and friends must not see a rebuilt program.
        const struct timespec times[2] = { st.st_atim, st.st_mtim };
        futimens(wfd, times);
        close(wfd);
    }
    if (made_writable) fchmod(fd, st.st_mode & 07777);
    if (total >= 0) {
        struct stat after;
        if (fstat(fd, &after) == 0) {
            // Where it starts programs, for libcortex-exec.so: all of them or none (a call left out
            // would start programs the old way, which is worse than knowing it is not handled)
            if (machine == EM_AARCH64 && nsites > 0 && sites_found == nsites) {
                sites.magic = CORTEX_EXEC_SITES_MAGIC;
                sites.count = nsites;
                sites.size = (int64_t)after.st_size;
                sites.mtime_sec = (int64_t)after.st_mtim.tv_sec;
                sites.mtime_nsec = (int64_t)after.st_mtim.tv_nsec;
                fsetxattr(fd, CORTEX_EXEC_SITES_XATTR, &sites,
                          CORTEX_EXEC_SITES_HEAD + (size_t)nsites * sizeof(struct cortex_exec_site), 0);
            } else {
                fremovexattr(fd, CORTEX_EXEC_SITES_XATTR);
            }
            static_marker(&after, marker, sizeof(marker));
            fsetxattr(fd, CORTEX_STATIC_XATTR, marker, strlen(marker), 0);
        }
    }
    close(fd);
    return total;
}

static int prepare_static_program(const char *path) { return prepare_static_program_ex(path, 0); }

// ---- Dynamic programs' absolute NEEDED entries --------------------------------------------
// A musl dynamic binary can carry a DT_NEEDED with an absolute path: Alpine's neovim links
// lpeg.so that way (a Lua module without an SONAME). The preloaded hook never sees the loader's
// own opens, and musl's loader opens a NEEDED that contains a '/' literally, so
// "/usr/lib/lua/5.1/lpeg.so" is looked for on the Android host and not found. Rewrite such an
// entry to its basename and leave a symlink of that name in the searched directory: the loader's
// search runs over the hook-built, rootfs-prefixed --library-path, so the basename resolves to
// the real file through the symlink, whose target is the real path.
static int (*dt_orig_symlink)(const char *, const char *);
static ssize_t (*dt_orig_readlink)(const char *, char *, size_t);
static int (*dt_orig_lstat)(const char *, struct stat *);

// The link g_cortex_root/<top>/<base> -> g_cortex_root/<full> for the loader's search: 1 when it
// is there and points at the target, or was made; 0 when not (then the entry stays as it is).
static int dt_need_link(const char *top, const char *base, const char *full) {
    char link_real[PATH_MAX], tgt_real[PATH_MAX];
    if ((size_t)snprintf(link_real, sizeof(link_real), "%s%s/%s", g_cortex_root, top, base) >= sizeof(link_real)) return 0;
    if ((size_t)snprintf(tgt_real, sizeof(tgt_real), "%s%s", g_cortex_root, full) >= sizeof(tgt_real)) return 0;
    struct stat lst;
    if (!dt_orig_lstat) dt_orig_lstat = (int (*)(const char *, struct stat *))cortex_next((void *)lstat, "lstat");
    if (dt_orig_lstat && dt_orig_lstat(link_real, &lst) == 0) {
        if (!S_ISLNK(lst.st_mode)) return 0; // a real file there: not ours to touch
        char cur[PATH_MAX];
        if (!dt_orig_readlink) dt_orig_readlink = (ssize_t (*)(const char *, char *, size_t))cortex_next((void *)readlink, "readlink");
        ssize_t n = dt_orig_readlink ? dt_orig_readlink(link_real, cur, sizeof(cur) - 1) : -1;
        if (n <= 0) return 0;
        cur[n] = '\0';
        return strcmp(cur, tgt_real) == 0;
    }
    if (errno != ENOENT) return 0;
    if (!dt_orig_symlink) dt_orig_symlink = (int (*)(const char *, const char *))cortex_next((void *)symlink, "symlink");
    return dt_orig_symlink && dt_orig_symlink(tgt_real, link_real) == 0;
}

static uint64_t st_rd64(const unsigned char *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }

// Rewrites the absolute DT_NEEDED entries of a dynamic program (see above): 0 when handled or
// nothing to do, -1 when it could not be (it is then started as it is; the marker is only set
// when the file was looked at, so the next start tries again).
static int prepare_dynamic_program(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    char marker[PATH_MAX + 96], seen[PATH_MAX + 96];
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    snprintf(marker, sizeof(marker), "1 %lld %lld.%09ld", (long long)st.st_size,
             (long long)st.st_mtim.tv_sec, (long)st.st_mtim.tv_nsec);
    ssize_t seen_len = fgetxattr(fd, "user.cortex.dtneed", seen, sizeof(seen) - 1);
    if (seen_len > 0) {
        seen[seen_len] = '\0';
        if (strcmp(seen, marker) == 0) {
            close(fd);
            return 0;
        }
    }

    struct cortex_phdr ph[64];
    uint16_t machine = 0;
    int n = read_elf_phdrs(fd, &machine, ph, 64);
    if (n < 0 || machine != EM_AARCH64) {
        close(fd);
        return -1;
    }
    uint64_t dyn_off = 0, dyn_sz = 0;
    for (int i = 0; i < n; i++) {
        if (ph[i].type == 2 /* PT_DYNAMIC */) {
            dyn_off = ph[i].offset;
            dyn_sz = ph[i].filesz;
        }
    }
    if (!dyn_off || dyn_sz < 32 || dyn_sz > (uint64_t)1 << 20) {
        close(fd);
        return -1;
    }
    unsigned char *dyn = (unsigned char *)malloc((size_t)dyn_sz);
    if (!dyn || pread(fd, dyn, (size_t)dyn_sz, (off_t)dyn_off) != (ssize_t)dyn_sz) {
        free(dyn);
        close(fd);
        return -1;
    }
    uint64_t strtab_v = 0, strsz = 0;
    uint64_t needed[128];
    int nneeded = 0;
    for (uint64_t o = 0; o + 16 <= dyn_sz; o += 16) {
        int64_t tag = (int64_t)st_rd64(dyn + o);
        uint64_t val = st_rd64(dyn + o + 8);
        if (tag == 5) strtab_v = val;          // DT_STRTAB
        else if (tag == 10) strsz = val;       // DT_STRSZ
        else if (tag == 1 && nneeded < (int)(sizeof(needed) / sizeof(needed[0]))) needed[nneeded++] = val; // DT_NEEDED
    }
    if (!strtab_v || !strsz || strsz > (uint64_t)1 << 20) {
        free(dyn);
        close(fd);
        return -1;
    }
    uint64_t stroff = 0;
    for (int i = 0; i < n; i++) {
        if (ph[i].type == 1 && strtab_v >= ph[i].vaddr && strtab_v - ph[i].vaddr < ph[i].filesz) {
            stroff = ph[i].offset + (strtab_v - ph[i].vaddr);
            break;
        }
    }
    if (!stroff) {
        free(dyn);
        close(fd);
        return -1;
    }
    unsigned char *strtab = (unsigned char *)malloc((size_t)strsz);
    if (!strtab || pread(fd, strtab, (size_t)strsz, (off_t)stroff) != (ssize_t)strsz) {
        free(strtab);
        free(dyn);
        close(fd);
        return -1;
    }

    struct { uint64_t off; const char *base; size_t len; } fixes[64];
    int nfixes = 0;
    for (int i = 0; i < nneeded && nfixes < (int)(sizeof(fixes) / sizeof(fixes[0])); i++) {
        if (needed[i] >= strsz) continue;
        const char *s = (const char *)strtab + needed[i];
        // A broken string table may hold no NUL before its end: bounded, as elf_read_dynamic()
        // reads the same data, so a crafted file cannot take strlen() past the table.
        if (memchr(s, '\0', strsz - needed[i]) == NULL) continue;
        if (s[0] != '/') continue;
        const char *top = NULL;
        if (strncmp(s, "/usr/lib/", 9) == 0) top = "/usr/lib";
        else if (strncmp(s, "/usr/local/lib/", 15) == 0) top = "/usr/local/lib";
        else if (strncmp(s, "/lib/", 5) == 0) top = "/lib";
        if (!top) continue; // a directory the loader's search does not cover
        const char *slash = strrchr(s, '/');
        if (!slash || !slash[1]) continue;
        const char *base = slash + 1;
        size_t len = strlen(s);
        if (len > 255) continue;
        // Not directly in the searched directory: the search must follow a link there
        if (strchr(s + strlen(top) + 1, '/') && !dt_need_link(top, base, s)) continue;
        fixes[nfixes].off = stroff + needed[i];
        fixes[nfixes].base = base;
        fixes[nfixes].len = len;
        nfixes++;
    }

    int rc = 0;
    if (nfixes > 0) {
        int wfd = open(path, O_WRONLY | O_CLOEXEC);
        int made_writable = 0;
        if (wfd < 0 && errno == EACCES && fchmod(fd, (st.st_mode | S_IWUSR) & 07777) == 0) {
            made_writable = 1;
            wfd = open(path, O_WRONLY | O_CLOEXEC);
        }
        // ETXTBSY: the program is running right now; its next start tries again
        if (wfd < 0) {
            free(strtab);
            free(dyn);
            close(fd);
            return -1;
        }
        for (int i = 0; i < nfixes; i++) {
            unsigned char buf[256];
            memset(buf, 0, fixes[i].len);
            memcpy(buf, fixes[i].base, strlen(fixes[i].base));
            if (pwrite(wfd, buf, fixes[i].len, (off_t)fixes[i].off) != (ssize_t)fixes[i].len) rc = -1;
        }
        // Keep the times: make and friends must not see a rebuilt program.
        const struct timespec times[2] = { st.st_atim, st.st_mtim };
        futimens(wfd, times);
        close(wfd);
        if (made_writable) fchmod(fd, st.st_mode & 07777);
    }
    if (rc == 0) {
        struct stat after;
        if (fstat(fd, &after) == 0) {
            snprintf(marker, sizeof(marker), "1 %lld %lld.%09ld", (long long)after.st_size,
                     (long long)after.st_mtim.tv_sec, (long)after.st_mtim.tv_nsec);
            fsetxattr(fd, "user.cortex.dtneed", marker, strlen(marker), 0);
        }
    }
    free(strtab);
    free(dyn);
    close(fd);
    return rc;
}
