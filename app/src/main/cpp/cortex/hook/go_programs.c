// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Static Go programs: they make their system calls themselves, so Ubuntu's paths mean nothing to
// them. The code of gosys/gosys.c is added to their file.

// ---- Static Go programs -------------------------------------------------------------------
// A Go program built without cgo (all of Ubuntu's, and the single files downloaded from a project's
// releases) has no C library: the preloaded hook is never loaded into it, so "/etc/resolv.conf" is
// a file of Android's that does not exist, and so is every program it starts. Go makes all of its
// system calls but a few of its runtime's in one assembly function, internal/runtime/syscall.
// Syscall6, which loads the number and the arguments from the stack and executes "svc #0".
//
// Before such a program (AArch64, Go 1.19 or newer) starts, Cortex changes its file in place, once:
//   - the code of gosys/gosys.c is put after the program's code, in the zero padding that the Go
//     linker leaves between its segments (the segment is made longer, and executable if it only
//     was readable),
//   - zero-filled memory for it is added to the end of the program's data segment,
//   - the "svc #0" of Syscall6 becomes a branch to a few instructions in that code, which call it
//     and go back to the instruction after the "svc".
// The code maps the paths of the calls into the rootfs, as the hook does for C programs, and starts
// the programs of the rootfs through the hook. The file keeps its size, its times and its mode;
// only the program headers, the padding and one instruction differ. The file is changed back and
// patched again when the code of a newer Cortex differs (the trailer says what to undo).

#ifdef CORTEX_HAVE_GOSYS

#define GO_MAX_PH 32
#define GO_MAX_PADDING 0x40000 // how much of the file between two segments is looked at for room for the code
#define GO_PF_X 1u
#define GO_PF_W 2u
#define GO_ET_EXEC 2
#define GO_ET_DYN 3

struct go_ph {
    uint32_t type, flags;
    uint64_t offset, vaddr, filesz, memsz;
    uint64_t pos; // where the entry is in the file
};

static uint64_t go_rd64(const unsigned char *p) { return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32); }
static void go_wr64(unsigned char *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

// The program headers of a 64-bit little-endian ELF; their number, or -1
static int go_read_phdrs(int fd, struct go_ph *ph, uint16_t *etype, uint16_t *machine) {
    unsigned char eh[64];
    if (pread(fd, eh, sizeof(eh), 0) != (ssize_t)sizeof(eh) || memcmp(eh, "\x7f" "ELF", 4) != 0 || eh[4] != 2 || eh[5] != 1)
        return -1;
    *etype = rd16(eh + 16);
    *machine = rd16(eh + 18);
    uint64_t phoff = go_rd64(eh + 32);
    uint16_t phentsize = rd16(eh + 54), phnum = rd16(eh + 56);
    if (phentsize != 56 || phnum == 0 || phnum > GO_MAX_PH) return -1;
    for (int i = 0; i < phnum; i++) {
        unsigned char e[56];
        uint64_t pos = phoff + (uint64_t)i * 56;
        if (pread(fd, e, sizeof(e), (off_t)pos) != (ssize_t)sizeof(e)) return -1;
        ph[i].type = rd32(e);
        ph[i].flags = rd32(e + 4);
        ph[i].offset = go_rd64(e + 8);
        ph[i].vaddr = go_rd64(e + 16);
        ph[i].filesz = go_rd64(e + 32);
        ph[i].memsz = go_rd64(e + 40);
        ph[i].pos = pos;
    }
    return phnum;
}

// The instructions of Syscall6 up to its system call: x8 and x0 to x5 loaded from the stack
// (ldr x8, [sp, #8]; ldr x0, [sp, #16] ... ldr x5, [sp, #56]), then "svc #0" and "cmn x0, #4095"
static const uint32_t k_go_syscall6[7] = {
    0xf94007e8u, 0xf9400be0u, 0xf9400fe1u, 0xf94013e2u, 0xf94017e3u, 0xf9401be4u, 0xf9401fe5u,
};
#define GO_SVC 0xd4000001u
#define GO_BR_X16 0xd61f0200u
#define GO_LDR_X4 0xf9401be4u // ldr x4, [sp, #48]
#define GO_LDR_X5 0xf9401fe5u // ldr x5, [sp, #56]
#define GO_CMN_X0_4095 0xb13ffc1fu

// Where Syscall6 makes its call: the file offset of the instruction after the seven loads (the
// "svc #0", or the branch that replaced it). *found counts the places; the first is returned.
static int64_t go_find_syscall6(int fd, const struct go_ph *ph, int n, int *found) {
    int64_t first = -1;
    *found = 0;
    enum { CHUNK = 1 << 20, KEEP = 36 };
    unsigned char *buf = (unsigned char *)malloc(CHUNK + KEEP);
    if (!buf) return -1;
    for (int i = 0; i < n; i++) {
        if (ph[i].type != 1 /* PT_LOAD */ || !(ph[i].flags & GO_PF_X) || ph[i].filesz == 0) continue;
        uint64_t pos = 0;
        while (pos < ph[i].filesz) {
            uint64_t want = ph[i].filesz - pos;
            if (want > CHUNK + KEEP) want = CHUNK + KEEP;
            ssize_t got = pread(fd, buf, (size_t)want, (off_t)(ph[i].offset + pos));
            if (got <= KEEP) break;
            for (ssize_t o = 0; o + 36 <= got; o += 4) {
                if (rd32(buf + o) != k_go_syscall6[0]) continue;
                int same = 1;
                for (int k = 1; k < 5 && same; k++) same = rd32(buf + o + 4 * k) == k_go_syscall6[k];
                if (!same || rd32(buf + o + 32) != GO_CMN_X0_4095) continue;
                // The last two loads, or what a program too big for a branch has instead (go_connect)
                int plain = rd32(buf + o + 20) == k_go_syscall6[5] && rd32(buf + o + 24) == k_go_syscall6[6];
                int far = (rd32(buf + o + 20) & 0x9f00001fu) == 0x90000010u && (rd32(buf + o + 24) & 0xffc003ffu) == 0x91000210u &&
                          rd32(buf + o + 28) == GO_BR_X16;
                if (!plain && !far) continue;
                if (*found == 0) first = (int64_t)(ph[i].offset + pos + (uint64_t)o + 28);
                (*found)++;
            }
            if (pos + (uint64_t)got >= ph[i].filesz) break;
            pos += (uint64_t)got - (KEEP - 4); // the next chunk starts where the last place of this could begin, no place is split or counted twice
        }
    }
    free(buf);
    return first;
}

// Whether a program is Go's by its code: Syscall6 is there once. elf_is_go() looks for the note
// that says Go only, which a cgo binary built and stripped without it has not (agy).
static int go_is_go_by_code(int fd) {
    struct go_ph ph[GO_MAX_PH];
    uint16_t etype = 0, machine = 0;
    int n = go_read_phdrs(fd, ph, &etype, &machine);
    if (n < 0 || machine != EM_AARCH64) return 0;
    int found = 0;
    go_find_syscall6(fd, ph, n, &found);
    return found == 1;
}

// "b <delta>" / "bl <delta>" for a distance in bytes, or 0 when it does not fit
static uint32_t go_branch(uint32_t base, int64_t delta) {
    if ((delta & 3) != 0 || delta >= (1LL << 27) || delta < -(1LL << 27)) return 0;
    return base | (uint32_t)((delta >> 2) & 0x3ffffff);
}

static uint64_t go_align_up(uint64_t v, uint64_t a) { return (v + a - 1) & ~(a - 1); }

static int go_pack_str(struct gosys_hdr *h, size_t *used, uint16_t *out_off, uint16_t *out_len,
                       const char *src, size_t len) {
    if (!src || len == 0) return 0;
    if (len > UINT16_MAX || *used + len + 1 > GOSYS_STRINGS_MAX) return -1;
    *out_off = (uint16_t)*used;
    *out_len = (uint16_t)len;
    memcpy(h->strings + *used, src, len);
    h->strings[*used + len] = '\0';
    *used += len + 1;
    return 0;
}

// Whether a path really exists for the kernel. go_make_header() must not use access(): the hook
// interposes it (and its own syscall(), through privileged.c), and the beta port's usrmerge
// emulation answers "/usr/bin/bash" as existing when only "/bin/bash" is a real file. The strings
// are consumed by gosys.c with raw system calls (execve of the runner, ld-musl opening the preload
// library), so only real files count: ask the real syscall().
static int go_raw_exists(const char *path) {
    return path != NULL && path[0] == '/' &&
           call_orig_syscall(SYS_faccessat, AT_FDCWD, (unsigned long)path, F_OK, 0, 0, 0) == 0;
}

// The strings the added code needs, as they are now. `prog_path` is the program's own path as the
// kernel names it (the hook's real path); the header carries it without the rootfs prefix so the
// added code can answer readlink("/proc/self/exe") (a Go program reads it with raw syscalls, and
// the kernel answers the runner's path there).
static int go_make_header(struct gosys_hdr *h, const char *prog_path) {
    size_t str_used = 1; // offset 0 stays NUL so unset string fields safely read as ""
    if (g_cortex_root_len == 0 ||
        go_pack_str(h, &str_used, &h->root_off, &h->root_len, g_cortex_root, g_cortex_root_len) != 0) {
        return -1;
    }

    const char *exe = prog_path ? prog_path : "";
    if (g_cortex_root_len > 0 && strncmp(exe, g_cortex_root, g_cortex_root_len) == 0 &&
        (exe[g_cortex_root_len] == '/' || exe[g_cortex_root_len] == '\0')) {
        exe = exe + g_cortex_root_len;
        if (exe[0] == '\0') exe = "/";
    }
    go_pack_str(h, &str_used, &h->exe_off, &h->exe_len, exe, strlen(exe));

    char buf[PATH_MAX];
    if (find_dynamic_linker_for_machine(g_cortex_root, EM_AARCH64, buf, sizeof(buf))) {
        go_pack_str(h, &str_used, &h->ldso_off, &h->ldso_len, buf, strlen(buf));
    }
    static const char *const hooks[] = { "/usr/lib/libcortex-hook.so", "/lib/libcortex-hook.so" };
    for (size_t i = 0; i < sizeof(hooks) / sizeof(hooks[0]); i++) {
        size_t n = cortex_append(buf, sizeof(buf), 0, g_cortex_root, g_cortex_root_len);
        n = cortex_append(buf, sizeof(buf), n, hooks[i], strlen(hooks[i]));
        if (n < sizeof(buf) && go_raw_exists(buf)) {
            go_pack_str(h, &str_used, &h->hook_off, &h->hook_len, buf, n);
            break;
        }
    }
    // The program that starts the others: bash, which can give them the argv[0] they are asked for
    static const char *const runners[] = { "/usr/bin/bash", "/bin/bash", "/usr/bin/env", "/bin/env" };
    for (size_t i = 0; i < sizeof(runners) / sizeof(runners[0]); i++) {
        size_t n = cortex_append(buf, sizeof(buf), 0, g_cortex_root, g_cortex_root_len);
        n = cortex_append(buf, sizeof(buf), n, runners[i], strlen(runners[i]));
        if (n < sizeof(buf) && go_raw_exists(buf)) {
            if (go_pack_str(h, &str_used, &h->runner_off, &h->runner_len, buf, n) == 0 && i < 2) {
                h->flags |= GOSYS_FLAG_RUNNER_IS_BASH;
            }
            break;
        }
    }
    // The directories the programs of the rootfs load their libraries from: all of
    // k_rootfs_lib_dirs, in its order
    size_t used = 0;
    for (size_t i = 0; i < sizeof(k_rootfs_lib_dirs) / sizeof(k_rootfs_lib_dirs[0]); i++) {
        const char *d = k_rootfs_lib_dirs[i];
        if (i > 0) used = cortex_append(buf, sizeof(buf), used, ":", 1);
        used = cortex_append(buf, sizeof(buf), used, g_cortex_root, g_cortex_root_len);
        used = cortex_append(buf, sizeof(buf), used, d, strlen(d));
    }
    if (used < sizeof(buf)) {
        go_pack_str(h, &str_used, &h->libs_off, &h->libs_len, buf, used);
    }
    const char *exec_runner = g_exec_runner[0] != '\0' ? g_exec_runner : getenv("CORTEX_EXEC_RUNNER");
    if (exec_runner && exec_runner[0] == '/') {
        go_pack_str(h, &str_used, &h->exec_runner_off, &h->exec_runner_len, exec_runner, strlen(exec_runner));
    }
    if (h->ldso_len == 0 || h->runner_len == 0) {
        h->runner_len = 0; // the rootfs' programs cannot be started
        h->runner_off = 0;
    }
    return 0;
}

static int go_pwrite_all(int fd, const void *buf, size_t len, uint64_t off) {
    return pwrite(fd, buf, len, (off_t)off) == (ssize_t)len ? 0 : -1;
}

static int go_open_for_write(int fd, const struct stat *st, const char *path, int *made_writable) {
    int wfd = open(path, O_WRONLY | O_CLOEXEC);
    if (wfd < 0 && errno == EACCES && fchmod(fd, (st->st_mode | S_IWUSR) & 07777) == 0) {
        *made_writable = 1;
        wfd = open(path, O_WRONLY | O_CLOEXEC);
    }
    return wfd; // ETXTBSY: the program is running right now, patched at its next start
}

// What connects the call site to the code. Near: the "svc #0" becomes a branch to the thunk, which
// calls the code and branches back (each within the 128 MB a branch reaches). Far: a program of
// 300 MB (Antigravity, #112) has its code further from the call than that. Then the three
// instructions up to and including the "svc" (ldr x4, ldr x5, svc: Syscall6's last two loads)
// become "adrp x16 / add x16 / br x16" to the thunk (the page of it has a reach of 4 GB), which
// makes those two loads itself and goes back to the instruction after the call in the same way.
// x16 is the register Go and the linker keep for such jumps, and a call of the C library's does
// not need it.
struct go_conn {
    int far;
    uint32_t site[3];      // the words at the call site - 8, - 4 and itself (near: the last only)
    uint32_t to_entry;     // the thunk's "bl" of the code
    uint32_t back[3];      // the thunk's way back (near: the first only)
};

static uint32_t go_adrp(uint32_t rd, uint64_t pc, uint64_t target, int *ok) {
    int64_t pages = (int64_t)(target >> 12) - (int64_t)(pc >> 12);
    if (pages >= (1LL << 20) || pages < -(1LL << 20)) {
        *ok = 0;
        return 0;
    }
    return 0x90000000u | ((uint32_t)(pages & 3) << 29) | ((uint32_t)((pages >> 2) & 0x7ffff) << 5) | rd;
}

// The bytes of the added code for a given place: the code with its header (the strings, and where
// the scratch memory is), the instructions that connect the call site to it, and the trailer that
// says what was changed to put it there.
static void go_build_image(unsigned char *img, const struct gosys_hdr *strings, uint64_t cave_v, uint64_t scratch_v,
                           const struct go_conn *cn, const struct gosys_trailer *info) {
    memcpy(img, gosys_blob, GOSYS_BLOB_SIZE);
    struct gosys_hdr h = *strings;
    h.scratch_rel = (int64_t)scratch_v - (int64_t)cave_v;
    memcpy(img, &h, sizeof(h));
    unsigned char *th = img + GOSYS_THUNKS_OFF;
    if (!cn->far) {
        wr32(th + 0, 0xaa1e03f1u);  // mov  x17, x30  (the wrapper's x30, for the thunk's tail)
        wr32(th + 4, cn->to_entry); // bl   entry
        wr32(th + 8, 0xaa1103feu);  // mov  x30, x17
        wr32(th + 12, cn->back[0]); // b    <the instruction after the call>
    } else {
        wr32(th + 0, 0xd50324dfu);  // bti  jc            (reached by a "br")
        wr32(th + 4, GO_LDR_X4);    // the two loads the call site no longer makes
        wr32(th + 8, GO_LDR_X5);
        wr32(th + 12, 0xaa1e03f1u); // mov  x17, x30
        wr32(th + 16, cn->to_entry); // bl  entry
        wr32(th + 20, 0xaa1103feu); // mov  x30, x17
        wr32(th + 24, cn->back[0]); // adrp x16, <the page of the instruction after the call>
        wr32(th + 28, cn->back[1]); // add  x16, x16, #<its place in the page>
        wr32(th + 32, cn->back[2]); // br   x16
    }
    struct gosys_trailer t;
    memcpy(&t, img + GOSYS_BLOB_SIZE - sizeof(t), sizeof(t));
    t.version = GOSYS_VERSION;
    t.total_size = GOSYS_BLOB_SIZE;
    t.text_orig_filesz = info->text_orig_filesz;
    t.text_orig_flags = info->text_orig_flags;
    t.rw_orig_memsz = info->rw_orig_memsz;
    t.text_index = info->text_index;
    t.rw_index = info->rw_index;
    t.site_file_off = info->site_file_off;
    t.reserved = info->reserved; // 1: a far connection (go_connect)
    memcpy(img + GOSYS_BLOB_SIZE - sizeof(t), &t, sizeof(t));
}

// A short fingerprint of the added code, so that a program patched by an older Cortex is looked at
// again (the marker of a prepared program has it)
static uint32_t go_blob_fingerprint(void) {
    static uint32_t fp;
    if (fp == 0) {
        uint32_t h = 2166136261u;
        for (size_t i = 0; i < GOSYS_BLOB_SIZE; i++) h = (h ^ gosys_blob[i]) * 16777619u;
        fp = h ? h : 1;
    }
    return fp;
}

// Gives the program its old segments and call back: the added code is zeroed, the data segment
// is shortened, the instruction is a "svc #0" again.
static int go_undo(int wfd, struct go_ph *ph, int cave_seg, const struct gosys_trailer *tr, int64_t site_off) {
    uint64_t cave_off = ph[cave_seg].offset + ph[cave_seg].filesz - tr->total_size;
    unsigned char word[4];
    if (tr->reserved & 1u) {
        // A far connection took the two loads before the call as well
        unsigned char three[12];
        wr32(three, GO_LDR_X4);
        wr32(three + 4, GO_LDR_X5);
        wr32(three + 8, GO_SVC);
        if (go_pwrite_all(wfd, three, 12, (uint64_t)site_off - 8) != 0) return -1;
    } else {
        wr32(word, GO_SVC);
        if (go_pwrite_all(wfd, word, 4, (uint64_t)site_off) != 0) return -1;
    }
    unsigned char sz[16];
    go_wr64(sz, tr->text_orig_filesz);
    go_wr64(sz + 8, tr->text_orig_filesz);
    if (go_pwrite_all(wfd, sz, 16, ph[cave_seg].pos + 32) != 0) return -1;
    wr32(word, tr->text_orig_flags);
    if (go_pwrite_all(wfd, word, 4, ph[cave_seg].pos + 4) != 0) return -1;
    if (tr->rw_index < GO_MAX_PH) {
        unsigned char mem[8];
        go_wr64(mem, tr->rw_orig_memsz);
        if (go_pwrite_all(wfd, mem, 8, ph[tr->rw_index].pos + 40) != 0) return -1;
    }
    unsigned char *zero = (unsigned char *)calloc(1, tr->total_size);
    if (!zero) return -1;
    int rc = go_pwrite_all(wfd, zero, tr->total_size, cave_off);
    free(zero);
    return rc;
}

// CORTEX_NO_GOSYS=1 (any value but empty or 0): no code is added to Go programs, and the code that is
// in one is taken out again, so that a program can be run as it was built, to see whether a fault
// is the program's or the code's. The marker of a prepared program says it (static_marker).
static int go_disabled(void) {
    const char *v = getenv("CORTEX_NO_GOSYS");
    return v && v[0] != '\0' && strcmp(v, "0") != 0;
}

// The connection for the code at cave_v and a call at site_v; 0 when there is none (a file of 4 GB)
static int go_connect(uint64_t cave_v, uint64_t site_v, struct go_conn *c) {
    memset(c, 0, sizeof(*c));
    uint64_t thunk_v = cave_v + GOSYS_THUNKS_OFF;
    c->site[2] = go_branch(0x14000000u, (int64_t)thunk_v - (int64_t)site_v);
    c->to_entry = go_branch(0x94000000u, (int64_t)(cave_v + GOSYS_ENTRY_OFF) - (int64_t)(thunk_v + 4));
    c->back[0] = go_branch(0x14000000u, (int64_t)(site_v + 4) - (int64_t)(thunk_v + 12));
    if (c->site[2] && c->to_entry && c->back[0]) return 1;
    memset(c, 0, sizeof(*c));
    int ok = 1;
    c->far = 1;
    c->site[0] = go_adrp(16, site_v - 8, thunk_v, &ok);
    c->site[1] = 0x91000210u | ((uint32_t)(thunk_v & 0xfff) << 10); // add x16, x16, #lo12
    c->site[2] = GO_BR_X16;
    c->to_entry = go_branch(0x94000000u, (int64_t)(cave_v + GOSYS_ENTRY_OFF) - (int64_t)(thunk_v + 16));
    c->back[0] = go_adrp(16, thunk_v + 24, site_v + 4, &ok);
    c->back[1] = 0x91000210u | ((uint32_t)((site_v + 4) & 0xfff) << 10);
    c->back[2] = GO_BR_X16;
    return ok && c->to_entry ? 2 : 0;
}

// The call site's new instructions: the branch, or the three of a far connection
static int go_write_site(int wfd, const struct go_conn *cn, uint64_t site_off) {
    unsigned char w[12];
    if (!cn->far) {
        wr32(w, cn->site[2]);
        return go_pwrite_all(wfd, w, 4, site_off);
    }
    wr32(w, cn->site[0]);
    wr32(w + 4, cn->site[1]);
    wr32(w + 8, cn->site[2]);
    return go_pwrite_all(wfd, w, 12, site_off - 8);
}

// Adds the code to the program, or brings it up to date. Returns 1 when it changed the file, 0 when
// there was nothing to do (not a Go program of a kind the code can serve, or already done), -1 when
// the file could not be changed (it is started as it is).
static int go_find_cave(int fd, const struct go_ph *ph, const int *order, int nl,
                        const struct stat *st, uint64_t total,
                        int *out_text, uint64_t *out_v, uint64_t *out_off);
static int prepare_go_program(int fd, const char *path, const struct stat *st) {
    struct go_ph ph[GO_MAX_PH];
    uint16_t etype = 0, machine = 0;
    int n = go_read_phdrs(fd, ph, &etype, &machine);
    if (n < 0) return -1;
    if (machine != EM_AARCH64 || (etype != GO_ET_EXEC && etype != GO_ET_DYN)) return 0;

    int found = 0;
    int64_t site_off = go_find_syscall6(fd, ph, n, &found);
    if (found != 1) return 0; // not a Go of 1.19 or newer (or its function is not there once)

    // The loadable segments, by address
    int order[GO_MAX_PH], nl = 0;
    for (int i = 0; i < n; i++) {
        if (ph[i].type != 1 /* PT_LOAD */) continue;
        int k = nl++;
        while (k > 0 && ph[order[k - 1]].vaddr > ph[i].vaddr) {
            order[k] = order[k - 1];
            k--;
        }
        order[k] = i;
    }
    if (nl < 2) return 0;

    // The call site must be in a segment that is mapped as code
    uint64_t site_v = 0;
    for (int i = 0; i < nl; i++) {
        const struct go_ph *s = &ph[order[i]];
        if ((s->flags & GO_PF_X) && (uint64_t)site_off >= s->offset && (uint64_t)site_off < s->offset + s->filesz)
            site_v = s->vaddr + ((uint64_t)site_off - s->offset);
    }
    if (site_v == 0) return 0;

    struct gosys_hdr strings;
    memset(&strings, 0, sizeof(strings));
    memcpy(strings.magic, "CXGOSYS1", 8);
    strings.version = GOSYS_VERSION;
    if (go_make_header(&strings, path) != 0) return 0;

    unsigned char *img = (unsigned char *)malloc(GOSYS_BLOB_SIZE);
    unsigned char *have = (unsigned char *)malloc(GOSYS_BLOB_SIZE);
    if (!img || !have) {
        free(img);
        free(have);
        return -1;
    }
    int wfd = -1, made_writable = 0, changed = 0, rc = 0;
    unsigned char word[4];

    // An earlier run's code: it ends the segment it is in, and says what it changed
    int cave_seg = -1;
    struct gosys_trailer tr;
    memset(&tr, 0, sizeof(tr));
    for (int i = 0; i < nl && cave_seg < 0; i++) {
        const struct go_ph *s = &ph[order[i]];
        if (s->filesz < sizeof(tr) + sizeof(struct gosys_hdr)) continue;
        struct gosys_trailer t;
        if (pread(fd, &t, sizeof(t), (off_t)(s->offset + s->filesz - sizeof(t))) != (ssize_t)sizeof(t)) continue;
        if (memcmp(t.magic, "CXGOEND1", 8) != 0 || t.total_size > s->filesz || t.total_size < sizeof(t) + sizeof(struct gosys_hdr)) continue;
        tr = t;
        cave_seg = order[i];
    }

    if (go_disabled()) {
        if (cave_seg >= 0) {
            wfd = go_open_for_write(fd, st, path, &made_writable);
            if (wfd < 0) {
                rc = -1;
            } else {
                rc = go_undo(wfd, ph, cave_seg, &tr, site_off);
                changed = rc == 0;
            }
        }
        goto done;
    }

    if (cave_seg >= 0) {
        uint64_t cave_off = ph[cave_seg].offset + ph[cave_seg].filesz - tr.total_size;
        uint64_t cave_v = ph[cave_seg].vaddr + (cave_off - ph[cave_seg].offset);
        int same = 0, site_ok = 0;
        struct go_conn cn;
        memset(&cn, 0, sizeof(cn));
        // Is it what would be put there now? (the code of an older Cortex differs)
        if (tr.total_size == GOSYS_BLOB_SIZE && tr.rw_index < (uint32_t)n && ph[tr.rw_index].type == 1 &&
            go_connect(cave_v, site_v, &cn) && cn.far == (int)(tr.reserved & 1u)) {
            uint64_t scratch_v = go_align_up(ph[tr.rw_index].vaddr + tr.rw_orig_memsz, 64);
            go_build_image(img, &strings, cave_v, scratch_v, &cn, &tr);
            same = pread(fd, have, GOSYS_BLOB_SIZE, (off_t)cave_off) == (ssize_t)GOSYS_BLOB_SIZE &&
                   memcmp(have, img, GOSYS_BLOB_SIZE) == 0 &&
                   ph[tr.rw_index].memsz == scratch_v - ph[tr.rw_index].vaddr + GOSYS_SCRATCH_SIZE;
        }
        unsigned char cur[12];
        if (same) {
            size_t from = cn.far ? 0 : 2; // the words of cn.site that matter
            size_t len = (3 - from) * 4;
            site_ok = pread(fd, cur, len, (off_t)site_off - (off_t)(2 - from) * 4) == (ssize_t)len;
            for (size_t k = from; site_ok && k < 3; k++) site_ok = rd32(cur + (k - from) * 4) == cn.site[k];
        }
        if (same && site_ok) goto done;

        wfd = go_open_for_write(fd, st, path, &made_writable);
        if (wfd < 0) {
            rc = -1;
            goto done;
        }
        if (same) {
            // The code is there, only the branch is not (a patch that was cut short)
            rc = go_write_site(wfd, &cn, (uint64_t)site_off);
            changed = rc == 0;
            goto done;
        }
        // An older code, or other strings: back to the plain program, then patch again
        if (go_undo(wfd, ph, cave_seg, &tr, site_off) != 0) {
            rc = -1;
            goto done;
        }
        close(wfd);
        wfd = -1;
        if (made_writable) fchmod(fd, st->st_mode & 07777);
        free(img);
        free(have);
        return prepare_go_program(fd, path, st);
    }

    // A place for the code: the end of a segment that is followed by padding up to the next one
    // (see go_find_cave(): Go's own linker leaves such padding after 16 KB-aligned segments, a Go
    // program linked by gcc after 4 KB-aligned ones).
    int text = -1;
    uint64_t cave_v = 0, cave_off = 0;
    go_find_cave(fd, ph, order, nl, st, GOSYS_BLOB_SIZE, &text, &cave_v, &cave_off);
    int rw = order[nl - 1];
    struct go_conn cn;
    memset(&cn, 0, sizeof(cn));
    if (text < 0 || !(ph[rw].flags & GO_PF_W) || rw == text || !go_connect(cave_v, site_v, &cn)) goto done;

    uint64_t scratch_v = go_align_up(ph[rw].vaddr + ph[rw].memsz, 64);
    struct gosys_trailer info;
    memset(&info, 0, sizeof(info));
    info.text_orig_filesz = ph[text].filesz;
    info.text_orig_flags = ph[text].flags;
    info.rw_orig_memsz = ph[rw].memsz;
    info.text_index = (uint32_t)text;
    info.rw_index = (uint32_t)rw;
    info.site_file_off = (uint64_t)site_off;
    info.reserved = cn.far ? 1u : 0u;
    go_build_image(img, &strings, cave_v, scratch_v, &cn, &info);

    wfd = go_open_for_write(fd, st, path, &made_writable);
    if (wfd < 0) {
        rc = -1;
        goto done;
    }
    // The code first and the call site last: whatever is cut short leaves a program that runs
    unsigned char sz[16];
    unsigned char mem[8];
    go_wr64(mem, scratch_v - ph[rw].vaddr + GOSYS_SCRATCH_SIZE);
    go_wr64(sz, cave_v + GOSYS_BLOB_SIZE - ph[text].vaddr);
    go_wr64(sz + 8, cave_v + GOSYS_BLOB_SIZE - ph[text].vaddr);
    rc = go_pwrite_all(wfd, img, GOSYS_BLOB_SIZE, cave_off);
    if (rc == 0) rc = go_pwrite_all(wfd, mem, 8, ph[rw].pos + 40);
    if (rc == 0) rc = go_pwrite_all(wfd, sz, 16, ph[text].pos + 32);
    if (rc == 0 && !(ph[text].flags & GO_PF_X)) {
        wr32(word, ph[text].flags | GO_PF_X);
        rc = go_pwrite_all(wfd, word, 4, ph[text].pos + 4);
    }
    if (rc == 0) rc = go_write_site(wfd, &cn, (uint64_t)site_off);
    changed = rc == 0;

done:
    free(img);
    free(have);
    if (wfd >= 0) {
        // Keep the times: make and friends must not see a rebuilt program.
        const struct timespec times[2] = { st->st_atim, st->st_mtim };
        futimens(wfd, times);
        close(wfd);
    }
    if (made_writable) fchmod(fd, st->st_mode & 07777);
    if (rc != 0) return -1;
    return changed ? 1 : 0;
}

// ---- Statically linked non-Go programs ------------------------------------------------------
// A static Rust or C program carries its own libc, whose wrapper functions make the system calls
// from "mov x8, #nr; svc #0" sites all over the code, so the preloaded hook never sees them. The
// same gosys code is added to the program, and every such site branches to its entry directly
// (the registers are the same: arguments in x0 to x5, the number in x8, and cxgo_entry returns
// to the instruction after the call), so the program's raw syscalls get the path mapping too.

#define RUST_MAX_SITES 2048

// A system-call site: the file offset of the "svc #0" that follows a "mov x8, #nr" / "mov x8, xM"
// within a few instructions, whether the number came from a register (the cancellation-point
// wrappers that go through __syscall_cp: open, read, write, ...), and the number when it is known.
struct rust_site {
    uint64_t off;
    uint32_t nr;    // the number: the immediate, or found by looking back from the register move
    int reg;        // the number was moved from a register, not an immediate
    int tail_ret;   // the wrapper ends with a plain "ret" right after the call (musl's __syscall):
                    // its thunk is 8 bytes and the entry returns to the wrapper's caller directly
};

// The number a register was loaded with just before `at`: musl's cancellation-point wrappers load
// the constant number into a register and __syscall_cp moves it to x8 at the site. `at` is the
// offset of the "mov x8, xM" instruction. Returns the number, or 0 when the load is not there.
static uint32_t rust_backtrace_nr(int fd, uint64_t at, uint32_t reg) {
    unsigned char buf[64];
    if (at < 60) return 0;
    if (pread(fd, buf, sizeof(buf), (off_t)(at - 60)) != (ssize_t)sizeof(buf)) return 0;
    // buf[56] is the instruction 4 bytes before the mov, buf[52] 8 bytes before, and so on.
    for (ssize_t o = 56; o >= 0; o -= 4) {
        uint32_t insn = rd32(buf + o);
        // movz xM, #imm with M == reg (the movz compare must not force Rd to 0)
        if ((insn & 0x7fe00000u) == 0x52800000u && (insn & 0x1f) == reg)
            return (insn >> 5) & 0xffff;
        if ((insn & 0xffe0001fu) == 0xd4000001u) break; // another svc: not this wrapper's
        if ((insn & 0x7c000000u) == 0x14000000u || (insn & 0x7e000000u) == 0x34000000u) break; // branch
    }
    return 0;
}

// The system-call sites of a statically linked non-Go program. Returns how many were found, -1
// when out of memory.
static int rust_find_sites(int fd, const struct go_ph *ph, int n, struct rust_site *sites, int max) {
    int found = 0;
    enum { CHUNK = 1 << 20, KEEP = 128 };
    unsigned char *buf = (unsigned char *)malloc(CHUNK + KEEP);
    if (!buf) return -1;
    for (int i = 0; i < n; i++) {
        if (ph[i].type != 1 /* PT_LOAD */ || !(ph[i].flags & GO_PF_X) || ph[i].filesz == 0) continue;
        uint64_t pos = 0;
        while (pos < ph[i].filesz) {
            uint64_t want = ph[i].filesz - pos;
            if (want > CHUNK + KEEP) want = CHUNK + KEEP;
            ssize_t got = pread(fd, buf, (size_t)want, (off_t)(ph[i].offset + pos));
            if (got <= KEEP) break;
            for (ssize_t o = 0; o + 4 <= got; o += 4) {
                uint32_t insn = rd32(buf + o);
                uint32_t nr = 0;
                int reg = 0;
                uint32_t rm = 31;
                if ((insn & 0x7fe0001fu) == 0x52800008u) { // movz x8/w8, #nr
                    nr = (insn >> 5) & 0xffff;
                } else if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { // mov x8, xM
                    reg = 1;
                    rm = (insn >> 16) & 0x1f;
                } else if ((insn & 0xffe0ffe0u) == 0x2a0003e0u) { // mov w8, wM
                    reg = 1;
                    rm = (insn >> 16) & 0x1f;
                } else if (insn == 0x69412062u) { // ldpsw x2, x8, [x3, #8]: musl's __setxid()
                    // (the number travels in w0 and x8 is read from a table). The gosys entry
                    // reads the real number from x8 at the call, so nr is only a stand-in that
                    // keeps the site's importance among the important system calls.
                    reg = 1;
                    nr = 146; // __NR_setuid: blocked, synthetic success
                } else {
                    continue;
                }
                ssize_t limit = o + 4 + 4 * CORTEX_STATIC_WINDOW;
                if (limit > got - 4) limit = got - 4;
                for (ssize_t s = o + 4; s <= limit; s += 4) {
                    uint32_t next = rd32(buf + s);
                    if (next == 0xd4000001u) { // svc #0
                        uint64_t site_off = ph[i].offset + pos + (uint64_t)s;
                        // Several "mov x8, xM" instructions before one "svc" each record the same
                        // site, and the chunk overlap below can meet a site again: keep it once.
                        // The overlap re-scans 124 bytes, at most 16 such sites. The table can be
                        // full (the caller then patches the first max sites).
                        int dup = 0;
                        int hi = found < max ? found : max;
                        for (int k = hi - 1; k >= 0 && k >= hi - 16; k--) {
                            if (sites[k].off == site_off) { dup = 1; break; }
                        }
                        if (dup) break;
                        if (found < max) {
                            sites[found].off = site_off;
                            sites[found].reg = reg;
                            sites[found].nr = nr != 0 ? nr : (reg ? rust_backtrace_nr(fd, ph[i].offset + pos + (uint64_t)o, rm) : 0);
                            uint32_t after = s + 4 <= got - 4 ? rd32(buf + s + 4) : 0;
                            sites[found].tail_ret = after == 0xd65f03c0u;
                        }
                        found++;
                        break;
                    }
                    if (a64_ends_syscall_window(next)) break;
                }
            }
            if (pos + (uint64_t)got >= ph[i].filesz) break;
            pos += (uint64_t)got - (KEEP - 4);
        }
    }
    free(buf);
    return found;
}

// Room for `total` bytes of added code between two segments: the first 64-byte aligned place in the
// zeros after the end of a segment that holds it, with its last 16 KB page ending before the next
// segment (on a 16 KB-page kernel the loader's page mapping must never share it with the segment
// after it). The padding need not begin where the segment ends: a program linked with its section
// headers, its .comment and .shstrtab between two segments (Antigravity: 4.5 KB of them before
// 14 KB of zeros, #118) has the code after them, in the first zeros that hold it; the segment is
// made to reach the end of the code, those bytes unchanged. Returns the segment's index (an entry
// of `order`) and the cave's vaddr and file offset; 0 when there is no room.
static int go_find_cave(int fd, const struct go_ph *ph, const int *order, int nl,
                        const struct stat *st, uint64_t total,
                        int *out_text, uint64_t *out_v, uint64_t *out_off) {
    for (int pass = 0; pass < 2; pass++) {
        for (int k = 0; k + 1 < nl; k++) {
            const struct go_ph *s = &ph[order[k]], *nx = &ph[order[k + 1]];
            if (pass == 0 ? !(s->flags & GO_PF_X) : (s->flags & GO_PF_W)) continue;
            if (s->memsz != s->filesz || s->filesz == 0) continue;
            // The room is what is left of the file up to the next segment (a part of it, for a
            // file with a long stretch of other things between the two)
            uint64_t pad_from = s->offset + s->filesz;
            uint64_t room_end = nx->offset < (uint64_t)st->st_size ? nx->offset : (uint64_t)st->st_size;
            if (room_end < pad_from + total) continue;
            if (room_end - pad_from > GO_MAX_PADDING) room_end = pad_from + GO_MAX_PADDING;
            uint64_t room = room_end - pad_from;
            unsigned char *pad = (unsigned char *)malloc(room);
            if (!pad) continue;
            if (pread(fd, pad, room, (off_t)pad_from) != (ssize_t)room) {
                free(pad);
                continue;
            }
            uint64_t v = go_align_up(s->vaddr + s->filesz, 64);
            for (;;) {
                uint64_t off = s->offset + (v - s->vaddr);
                if (off + total > room_end) break;
                // (upstream 1.30.11 has a second rule for a next segment that does not start a
                // 64 KB page of its own, the system's linker for cgo, #101; this port keeps the
                // one rule, for a 16 KB-page kernel)
                if (go_align_up(v + total, 0x4000) > nx->vaddr) break; // a place further on is no nearer
                // Only zeros may be written over; if there is another byte, the next place is the
                // first one after the last of them
                uint64_t from = off - pad_from, used = 0;
                for (uint64_t i = total; i > 0; i--) {
                    if (pad[from + i - 1] != 0) {
                        used = i;
                        break;
                    }
                }
                if (used == 0) {
                    free(pad);
                    *out_text = order[k];
                    *out_v = v;
                    *out_off = off;
                    return 1;
                }
                v += go_align_up(used, 64);
            }
            free(pad);
        }
    }
    return 0;
}

// The bytes of the added code: the blob's code with its header, the per-site thunks, and the
// trailer last (the loader of an earlier patch finds it at the end of the segment). A site
// branches to its own thunk; the thunk stashes the x30 a libc wrapper keeps its caller in across
// the system call (the kernel preserves it; a "bl" at the site itself would not). A wrapper that
// ends with a plain "ret" right after the call (musl's __syscall) gets an 8-byte thunk whose
// entry returns to the wrapper's caller directly; one with a real epilogue gets a 16-byte thunk
// that returns to the instruction after the site.
static void rust_build_image(unsigned char *img, uint64_t total, const struct gosys_hdr *strings,
                             uint64_t cave_v, uint64_t scratch_v, uint64_t entry_v, uint64_t entry2_v,
                             const struct rust_site *sites, const uint64_t *site_v, int nv,
                             const struct gosys_trailer *info) {
    memcpy(img, gosys_blob, GOSYS_BLOB_SIZE);
    struct gosys_hdr h = *strings;
    h.scratch_rel = (int64_t)scratch_v - (int64_t)cave_v;
    memcpy(img, &h, sizeof(h));
    uint64_t t_off = 0;
    for (int i = 0; i < nv; i++) {
        uint64_t thunk_v = cave_v + GOSYS_BLOB_SIZE + t_off;
        unsigned char *t = img + GOSYS_BLOB_SIZE + t_off;
        wr32(t, 0xaa1e03f1u); // mov x17, x30
        if (sites[i].tail_ret) {
            wr32(t + 4, go_branch(0x94000000u, (int64_t)entry2_v - (int64_t)(thunk_v + 4)));
            t_off += 8;
        } else {
            wr32(t + 4, go_branch(0x94000000u, (int64_t)entry_v - (int64_t)(thunk_v + 4)));
            wr32(t + 8, 0xaa1103feu); // mov x30, x17
            wr32(t + 12, go_branch(0x14000000u, (int64_t)(site_v[i] + 4) - (int64_t)(thunk_v + 12)));
            t_off += 16;
        }
    }
    struct gosys_trailer t;
    memcpy(&t, img + GOSYS_BLOB_SIZE - sizeof(t), sizeof(t));
    t.version = GOSYS_VERSION;
    t.total_size = total;
    t.text_orig_filesz = info->text_orig_filesz;
    t.text_orig_flags = info->text_orig_flags;
    t.rw_orig_memsz = info->rw_orig_memsz;
    t.text_index = info->text_index;
    t.rw_index = info->rw_index;
    t.site_file_off = info->site_file_off;
    memcpy(img + total - sizeof(t), &t, sizeof(t));
}

// ---- The sites of a patch of the gosys code, found again -------------------------------------
// An address range of the program's image
struct go_range {
    uint64_t lo, hi;
};

// Whether the word at buf[o], a "b" or "bl", stands where the "svc #0" of a system-call site was:
// within the CORTEX_STATIC_WINDOW instructions before it, with nothing between that ends such a
// window (a64_ends_syscall_window()), one that loads x8 with its number (the forms
// rust_find_sites() knows). A patch replaced exactly that "svc" with the branch, so a branch
// there is a site of the patch. A word of the program's data that reads as a branch to the same
// place has no such load before it, and is left alone: agy (a cgo Go binary of 316 MB, without
// the note that says Go) has 83 words in its Go type tables that read as a branch into the gap
// after a segment, and they were "svc #0" once, which broke its protobuf descriptors. `before`
// is how many bytes of the same segment precede the word in buf.
static int rust_is_site_branch(const unsigned char *buf, size_t o, uint64_t before) {
    for (size_t i = 4; i <= 4 * (size_t)CORTEX_STATIC_WINDOW && i <= o && i <= before; i += 4) {
        uint32_t insn = rd32(buf + o - i);
        if ((insn & 0x7fe0001fu) == 0x52800008u || (insn & 0xffe0ffe0u) == 0xaa0003e0u ||
            (insn & 0xffe0ffe0u) == 0x2a0003e0u || insn == 0x69412062u)
            return 1;
        if (a64_ends_syscall_window(insn)) return 0;
    }
    return 0;
}

// Every "b"/"bl" of the program's executable segments to one of the ranges that stands where the
// "svc #0" of a system-call site was (rust_is_site_branch()) is made a "svc #0" again in the
// file: the sites of a patch of the gosys code. With wfd < 0 the file is opened for writing when
// there is something to write, and its times are kept; a wfd given is used as it is and left
// open. Returns how many sites were written, -1 when they could not be.
static int rust_restore_sites(int fd, int wfd, const struct stat *st, const char *path, const struct go_ph *ph, int n,
                              const struct go_range *ranges, int nranges) {
    enum { CHUNK = 1 << 20, CTX = 4 * CORTEX_STATIC_WINDOW }; // CTX: what a word needs before it
    unsigned char *buf = (unsigned char *)malloc(CHUNK + CTX);
    if (!buf) return -1;
    int found = 0, made_writable = 0, rc = 0, own = wfd < 0;
    for (int i = 0; i < n && rc == 0; i++) {
        if (ph[i].type != 1 || !(ph[i].flags & GO_PF_X) || ph[i].filesz == 0) continue;
        uint64_t pos = 0;
        while (pos < ph[i].filesz && rc == 0) {
            uint64_t left = ph[i].filesz - pos;
            size_t want = left > CHUNK + CTX ? CHUNK + CTX : (size_t)left;
            ssize_t got = pread(fd, buf, want, (off_t)(ph[i].offset + pos));
            if (got <= 0) break;
            // The first CTX bytes of a piece after the first are the end of the piece before,
            // scanned there with what precedes them
            size_t from = pos == 0 ? 0 : CTX;
            for (size_t o = from; o + 4 <= (size_t)got; o += 4) {
                uint32_t insn = rd32(buf + o);
                if ((insn & 0x7c000000u) != 0x14000000u) continue; // b, bl
                int64_t imm = (int64_t)((insn & 0x3ffffffu) << 2);
                if (imm & (1 << 27)) imm -= (int64_t)1 << 28;
                uint64_t target = ph[i].vaddr + pos + (uint64_t)o + (uint64_t)imm;
                int there = 0;
                for (int k = 0; k < nranges && !there; k++) there = target >= ranges[k].lo && target < ranges[k].hi;
                if (!there || !rust_is_site_branch(buf, o, pos + (uint64_t)o)) continue;
                wr32(buf + o, 0xd4000001u); // svc #0
                if (wfd < 0) {
                    wfd = go_open_for_write(fd, st, path, &made_writable);
                    if (wfd < 0) {
                        rc = -1;
                        break;
                    }
                }
                if (pwrite(wfd, buf + o, 4, (off_t)(ph[i].offset + pos + (uint64_t)o)) != 4) {
                    rc = -1;
                    break;
                }
                found++;
            }
            if (rc != 0 || pos + (uint64_t)got >= ph[i].filesz) break;
            pos += (uint64_t)got - CTX; // the next piece starts CTX bytes before this one's end
        }
    }
    free(buf);
    if (own && wfd >= 0) {
        const struct timespec times[2] = { st->st_atim, st->st_mtim };
        futimens(wfd, times);
        close(wfd);
        if (made_writable) fchmod(fd, st->st_mode & 07777);
    }
    return rc != 0 ? -1 : found;
}

// The sites of a patch that is gone: an earlier build's undo() did not find all the branches it
// had put in, emptied the added code and wrote no trailer, and the program jumped into zeros at
// every such site. The added code lay in the padding after the end of a segment (go_find_cave()),
// at most 64 KB of it, before the next segment: every system-call site's branch to there is made
// a "svc #0" again (rust_restore_sites()). Returns how many were repaired, or -1 when they could
// not be written (the program is then left as it is).
static int rust_repair_lost_sites(int fd, const char *path, const struct stat *st, const struct go_ph *ph, int n) {
    struct go_range ranges[GO_MAX_PH];
    int nranges = 0;
    for (int i = 0; i < n && nranges < GO_MAX_PH; i++) {
        if (ph[i].type != 1 || ph[i].filesz == 0 || ph[i].memsz != ph[i].filesz) continue;
        uint64_t lo = go_align_up(ph[i].vaddr + ph[i].filesz, 64), hi = lo + 65536;
        for (int j = 0; j < n; j++)
            if (ph[j].type == 1 && ph[j].vaddr > ph[i].vaddr && ph[j].vaddr < hi) hi = ph[j].vaddr;
        if (hi <= lo) continue;
        ranges[nranges].lo = lo;
        ranges[nranges].hi = hi;
        nranges++;
    }
    if (nranges == 0) return 0;
    return rust_restore_sites(fd, -1, st, path, ph, n, ranges, nranges);
}

// The reverse of a patch: every site branch to the added code is a "svc #0" again (found by its
// target, so no list of them is kept anywhere): the sites of an older build branch to the entry
// directly with "bl", the newer ones branch to their thunk with "b". The data segment is shortened
// and the code is zeroed.
static int rust_undo(int fd, int wfd, struct go_ph *ph, int n, int cave_seg, const struct gosys_trailer *tr) {
    uint64_t cave_off = ph[cave_seg].offset + ph[cave_seg].filesz - tr->total_size;
    uint64_t cave_v = ph[cave_seg].vaddr + (cave_off - ph[cave_seg].offset);
    // The original code has no system-call site that branches into what was padding: every "b" or
    // "bl" from the program's own segments into the added code, where the "svc #0" of a site was,
    // is a site of the earlier patch, whatever the size of its blob (its thunks were looked for
    // from the size of THIS build's blob once: the thunks of an earlier one lay below that, their
    // sites stayed over the emptied cave, and the program jumped into zeros at its next start).
    struct go_range cave;
    cave.lo = cave_v;
    cave.hi = cave_v + tr->total_size;
    if (rust_restore_sites(fd, wfd, 0, 0, ph, n, &cave, 1) < 0) return -1;
    unsigned char sz[16];
    go_wr64(sz, tr->text_orig_filesz);
    go_wr64(sz + 8, tr->text_orig_filesz);
    if (go_pwrite_all(wfd, sz, 16, ph[cave_seg].pos + 32) != 0) return -1;
    unsigned char word[4];
    wr32(word, tr->text_orig_flags);
    if (go_pwrite_all(wfd, word, 4, ph[cave_seg].pos + 4) != 0) return -1;
    if (tr->rw_index < (uint32_t)n) {
        unsigned char mem[8];
        go_wr64(mem, tr->rw_orig_memsz);
        if (go_pwrite_all(wfd, mem, 8, ph[tr->rw_index].pos + 40) != 0) return -1;
    }
    unsigned char *zero = (unsigned char *)calloc(1, tr->total_size);
    if (!zero) return -1;
    int rc = go_pwrite_all(wfd, zero, tr->total_size, cave_off);
    free(zero);
    return rc;
}

// The vaddr of a site (a file offset into an executable segment), or 0 when there is none.
static uint64_t rust_site_vaddr(const struct go_ph *ph, int n, uint64_t site_off) {
    for (int k = 0; k < n; k++) {
        if (ph[k].type == 1 && (ph[k].flags & GO_PF_X) && site_off >= ph[k].offset && site_off < ph[k].offset + ph[k].filesz)
            return ph[k].vaddr + (site_off - ph[k].offset);
    }
    return 0;
}

// The file offset of a site (its vaddr in an executable segment), or 0 when there is none.
static uint64_t rust_site_fileoff(const struct go_ph *ph, int n, uint64_t site_v) {
    for (int k = 0; k < n; k++) {
        if (ph[k].type == 1 && (ph[k].flags & GO_PF_X) && site_v >= ph[k].vaddr && site_v < ph[k].vaddr + ph[k].filesz)
            return ph[k].offset + (site_v - ph[k].vaddr);
    }
    return 0;
}

// The syscalls a program lives on: a cave between two segments can only hold a limited number of
// thunks, so the sites are ordered by how much they matter (file, process and thread calls first;
// the number of a site whose wrapper loads it through a register is found by looking back from
// the move), the rest after them in file order. Returns the table index of `nr`, or -1.
static int rust_site_importance(uint32_t nr) {
    static const uint32_t important[] = {
        56, 63, 64, 57, 79, 80, 78, 17, 291, 61, 221, 220, 98, 222, 226, 215,
        214, 96, 93, 94, 48, 62, 25, 29, 24, 59, 198, 203, 200, 207, 206,
        49, 35, 34, 38, 53, 54, 46, 76, 88, 131, 19, 20, 21, 22, 23, 39, 40,
    };
    for (size_t i = 0; i < sizeof(important) / sizeof(important[0]); i++)
        if (important[i] == nr) return (int)i;
    return -1;
}

// Gives a statically linked non-Go AArch64 program (Rust, static C) the gosys code: every
// "mov x8, #nr; svc #0" site in its executable segments branches through a thunk of its own to
// the entry. Returns 1 when the file was changed, 0 when there was nothing to do (no sites, no
// cave), -1 on failure.
//
// The segment an earlier run patched (its trailer "CXGOEND1" sits at the end of its filesz), and
// the trailer itself. A binary whose raw call sites are all already branched has no plain "svc"
// left for rust_find_sites() to see; the patch of an older hook build is found this way instead.
static int rust_find_existing_patch(int fd, const struct go_ph *ph, int n, struct gosys_trailer *out) {
    for (int i = 0; i < n; i++) {
        const struct go_ph *s = &ph[i];
        if (s->type != 1 || s->filesz < sizeof(struct gosys_trailer) + sizeof(struct gosys_hdr)) continue;
        struct gosys_trailer t;
        if (pread(fd, &t, sizeof(t), (off_t)(s->offset + s->filesz - sizeof(t))) != (ssize_t)sizeof(t)) continue;
        if (memcmp(t.magic, "CXGOEND1", 8) != 0 || t.total_size > s->filesz ||
            t.total_size < sizeof(t) + sizeof(struct gosys_hdr)) continue;
        *out = t;
        return i;
    }
    return -1;
}

// cave), -1 on failure.
static int prepare_rust_program(int fd, const char *path, const struct stat *st) {
    if (is_ld_linux(path)) return 0; // the loader makes its own way; never patch it
    struct go_ph ph[GO_MAX_PH];
    uint16_t etype = 0, machine = 0;
    int n = go_read_phdrs(fd, ph, &etype, &machine);
    if (n < 0) return -1;
    if (machine != EM_AARCH64 || (etype != GO_ET_EXEC && etype != GO_ET_DYN)) return 0;

    // A patch an earlier build lost (rust_repair_lost_sites()): back to the plain calls first
    if (rust_repair_lost_sites(fd, path, st, ph, n) < 0) return -1;

    struct rust_site *sites = (struct rust_site *)malloc((size_t)RUST_MAX_SITES * sizeof(*sites));
    if (!sites) return -1;
    int ns = rust_find_sites(fd, ph, n, sites, RUST_MAX_SITES);
    if (ns < 0) {
        free(sites);
        return -1;
    }
    if (ns > RUST_MAX_SITES) ns = RUST_MAX_SITES; // more sites than the table: patch the first of them
    if (ns <= 0) {
        // No plain call sites: either the program makes none, or an earlier run patched every
        // site. In the latter case take the old patch out (its trailer names what it changed),
        // so the newer hook can patch the binary again.
        struct gosys_trailer tr;
        int cave_seg = rust_find_existing_patch(fd, ph, n, &tr);
        if (cave_seg < 0) {
            free(sites);
            return 0;
        }
        int made_writable = 0;
        int wfd = go_open_for_write(fd, st, path, &made_writable);
        if (wfd < 0) {
            free(sites);
            return -1;
        }
        int rc = rust_undo(fd, wfd, ph, n, cave_seg, &tr);
        const struct timespec times[2] = { st->st_atim, st->st_mtim };
        futimens(wfd, times);
        close(wfd);
        if (made_writable) fchmod(fd, st->st_mode & 07777);
        free(sites);
        if (rc != 0) return -1;
        // The program is the plain one again: this build's code goes in now
        return prepare_rust_program(fd, path, st);
    }

    // The cave between two segments can only hold a limited number of thunks, so the sites are
    // ordered by how much a program depends on them: the ones whose number comes from a register
    // first (musl's cancellation-point wrappers funnel through __syscall_cp and the like), then
    // the important system calls — each important number once before any number twice, so that
    // every one of them keeps at least one mapped site — the rest after them in file order.
    int importance[RUST_MAX_SITES];
    int seen[512];
    memset(seen, 0, sizeof(seen));
    for (int i = 0; i < ns; i++) {
        int k = rust_site_importance(sites[i].nr);
        if (sites[i].reg && sites[i].tail_ret)
            importance[i] = -2;                       // the cancellation-point funnel
        else if (sites[i].reg)
            importance[i] = 200;                      // other runtime-number sites
        else if (k >= 0)
            importance[i] = seen[k]++ > 0 ? 48 + k : k; // each important number once, then its doubles
        else
            importance[i] = 0x7fffff;
    }
    for (int i = 1; i < ns; i++) {
        struct rust_site ts = sites[i];
        int ti = importance[i];
        int j = i - 1;
        while (j >= 0 && importance[j] > ti) {
            sites[j + 1] = sites[j];
            importance[j + 1] = importance[j];
            j--;
        }
        sites[j + 1] = ts;
        importance[j + 1] = ti;
    }

    int order[GO_MAX_PH], nl = 0;
    for (int i = 0; i < n; i++) {
        if (ph[i].type != 1) continue;
        int k = nl++;
        while (k > 0 && ph[order[k - 1]].vaddr > ph[i].vaddr) {
            order[k] = order[k - 1];
            k--;
        }
        order[k] = i;
    }
    if (nl < 2) {
        free(sites);
        return 0;
    }

    struct gosys_hdr strings;
    memset(&strings, 0, sizeof(strings));
    memcpy(strings.magic, "CXGOSYS1", 8);
    strings.version = GOSYS_VERSION;
    if (go_make_header(&strings, path) != 0) {
        free(sites);
        return 0;
    }
    // x28 is no goroutine here: the thread tag is TPIDR_EL0, which musl sets for every thread.
    strings.flags |= GOSYS_FLAG_THREAD_TPIDR;

    // An earlier run's code: it ends the segment it is in, and says what it changed
    int cave_seg = -1;
    struct gosys_trailer tr;
    memset(&tr, 0, sizeof(tr));
    for (int i = 0; i < nl && cave_seg < 0; i++) {
        const struct go_ph *s = &ph[order[i]];
        if (s->filesz < sizeof(tr) + sizeof(struct gosys_hdr)) continue;
        struct gosys_trailer t;
        if (pread(fd, &t, sizeof(t), (off_t)(s->offset + s->filesz - sizeof(t))) != (ssize_t)sizeof(t)) continue;
        if (memcmp(t.magic, "CXGOEND1", 8) != 0 || t.total_size > s->filesz || t.total_size < sizeof(t) + sizeof(struct gosys_hdr)) continue;
        tr = t;
        cave_seg = order[i];
    }

    int rc = 0, changed = 0, made_writable = 0;
    int wfd = -1;
    unsigned char word[4];

    // A place for the code and its thunks: try all sites, then fewer and fewer until the padding
    // between two segments holds them (the sites left out keep their raw system calls).
    int text = -1;
    uint64_t total = 0, cave_v = 0, cave_off = 0;
    int count = 0;
    for (;;) {
        total = GOSYS_BLOB_SIZE + 64;
        for (int i = 0; i < ns - count; i++) total += sites[i].tail_ret ? 8 : 16;
        if (go_find_cave(fd, ph, order, nl, st, total, &text, &cave_v, &cave_off)) break;
        count++;
        if (count >= ns) {
            free(sites);
            return 0;
        }
    }
    int nv = ns - count; // the first nv sites of the table fit; the last `count` are left alone
    uint64_t entry_v = cave_v + GOSYS_ENTRY_OFF;
    uint64_t entry2_v = cave_v + GOSYS_ENTRY2_OFF;
    // The sites the thunks and their branches reach; the others keep their "svc #0".
    int nf = 0;
    uint64_t t_off = 0;
    for (int i = 0; i < nv; i++) {
        uint64_t site_v = rust_site_vaddr(ph, n, sites[i].off);
        uint64_t thunk_v = cave_v + GOSYS_BLOB_SIZE + t_off;
        int ok = site_v != 0 && go_branch(0x14000000u, (int64_t)thunk_v - (int64_t)site_v) != 0;
        if (ok && sites[i].tail_ret)
            ok = go_branch(0x94000000u, (int64_t)entry2_v - (int64_t)(thunk_v + 4)) != 0;
        if (ok && !sites[i].tail_ret)
            ok = go_branch(0x94000000u, (int64_t)entry_v - (int64_t)(thunk_v + 4)) != 0 &&
                 go_branch(0x14000000u, (int64_t)(site_v + 4) - (int64_t)(thunk_v + 12)) != 0;
        if (ok) {
            if (nf != i) sites[nf] = sites[i];
            nf++;
            t_off += sites[i].tail_ret ? 8 : 16;
        }
    }
    nv = nf;
    total = GOSYS_BLOB_SIZE + 64 + t_off;
    if (nf == 0) {
        free(sites);
        return 0;
    }
    int rw = order[nl - 1];
    if (!(ph[rw].flags & GO_PF_W) || rw == text) {
        free(sites);
        return 0;
    }
    uint64_t scratch_v = go_align_up(ph[rw].vaddr + ph[rw].memsz, 64);
    struct gosys_trailer info;
    memset(&info, 0, sizeof(info));
    info.text_orig_filesz = ph[text].filesz;
    info.text_orig_flags = ph[text].flags;
    info.rw_orig_memsz = ph[rw].memsz;
    info.text_index = (uint32_t)text;
    info.rw_index = (uint32_t)rw;
    info.site_file_off = sites[0].off;

    uint64_t *site_vs = (uint64_t *)malloc((size_t)nf * sizeof(uint64_t));
    if (!site_vs) {
        free(sites);
        return -1;
    }
    for (int i = 0; i < nf; i++) site_vs[i] = rust_site_vaddr(ph, n, sites[i].off);

    unsigned char *img = (unsigned char *)malloc(total);
    if (!img) {
        free(site_vs);
        free(sites);
        return -1;
    }
    rust_build_image(img, total, &strings, cave_v, scratch_v, entry_v, entry2_v, sites, site_vs, nf, &info);

    if (cave_seg >= 0) {
        uint64_t have_off = ph[cave_seg].offset + ph[cave_seg].filesz - tr.total_size;
        uint64_t have_v = ph[cave_seg].vaddr + (have_off - ph[cave_seg].offset);
        uint64_t have_scratch = tr.rw_index < (uint32_t)n ? go_align_up(ph[tr.rw_index].vaddr + tr.rw_orig_memsz, 64) : 0;
        // Is it what would be put there now? (the code of an older build, or other strings, differ)
        int same = tr.total_size == total && have_v == cave_v && have_off == cave_off;
        if (same) {
            unsigned char *have = (unsigned char *)malloc(total);
            if (!have) {
                free(img);
                free(site_vs);
                free(sites);
                return -1;
            }
            same = pread(fd, have, total, (off_t)cave_off) == (ssize_t)total &&
                   memcmp(have, img, total) == 0 &&
                   (tr.rw_index >= (uint32_t)n || ph[tr.rw_index].memsz == have_scratch - ph[tr.rw_index].vaddr + GOSYS_SCRATCH_SIZE);
            free(have);
        }
        if (same) {
            free(img);
            free(site_vs);
            free(sites);
            return 0;
        }
        // An older code, or other strings: back to the plain program, then patch again
        wfd = go_open_for_write(fd, st, path, &made_writable);
        if (wfd < 0) {
            rc = -1;
            goto done;
        }
        if (rust_undo(fd, wfd, ph, n, cave_seg, &tr) != 0) {
            rc = -1;
            goto done;
        }
        close(wfd);
        wfd = -1;
        if (made_writable) fchmod(fd, st->st_mode & 07777);
        free(img);
        free(site_vs);
        free(sites);
        return prepare_rust_program(fd, path, st);
    }

    wfd = go_open_for_write(fd, st, path, &made_writable);
    if (wfd < 0) {
        rc = -1;
        goto done;
    }
    // The code first and the call sites last: whatever is cut short leaves a program that runs
    unsigned char sz[16];
    unsigned char mem[8];
    go_wr64(mem, scratch_v - ph[rw].vaddr + GOSYS_SCRATCH_SIZE);
    go_wr64(sz, cave_v + total - ph[text].vaddr);
    go_wr64(sz + 8, cave_v + total - ph[text].vaddr);
    if (getenv("CORTEX_STATIC_DEBUG") != NULL) {
        fprintf(stderr, "[ctx-static] %s: cave_off=%llx total=%u nv=%d nf=%d\n",
                path, (unsigned long long)cave_off, (unsigned)total, nv, nf);
    }
    rc = go_pwrite_all(wfd, img, total, cave_off);
    if (getenv("CORTEX_STATIC_DEBUG") != NULL) {
        fprintf(stderr, "[ctx-static] img pwrite rc=%d errno=%d\n", rc, errno);
    }
    if (rc == 0) rc = go_pwrite_all(wfd, mem, 8, ph[rw].pos + 40);
    if (rc == 0) rc = go_pwrite_all(wfd, sz, 16, ph[text].pos + 32);
    if (rc == 0 && !(ph[text].flags & GO_PF_X)) {
        wr32(word, ph[text].flags | GO_PF_X);
        rc = go_pwrite_all(wfd, word, 4, ph[text].pos + 4);
    }
    uint64_t p_off = 0;
    for (int i = 0; rc == 0 && i < nf; i++) {
        uint64_t thunk_v = cave_v + GOSYS_BLOB_SIZE + p_off;
        uint32_t to_thunk = go_branch(0x14000000u, (int64_t)thunk_v - (int64_t)site_vs[i]);
        wr32(word, to_thunk);
        rc = go_pwrite_all(wfd, word, 4, sites[i].off);
        p_off += sites[i].tail_ret ? 8 : 16;
    }
    changed = rc == 0;

done:
    free(img);
    free(site_vs);
    free(sites);
    if (wfd >= 0) {
        const struct timespec times[2] = { st->st_atim, st->st_mtim };
        futimens(wfd, times);
        close(wfd);
    }
    if (made_writable) fchmod(fd, st->st_mode & 07777);
    if (rc != 0) return -1;
    return changed ? 1 : 0;
}

#endif /* CORTEX_HAVE_GOSYS */
