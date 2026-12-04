// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the parts
// share their static functions and are built with the same command as before).
//
// Bun binaries: the environment the exec code gives them carries the real paths their raw data
// file calls need (exec.c bun_real_env()), and getcwd() answers the guest path for what their
// user interface shows. A guest path a bun binary passes back to a raw system call of its own
// (its realpath() is an open and a readlink of /proc/self/fd/N, so the cwd it shows goes back
// into an openat) would not exist for Android's kernel. Before such a binary starts, every raw
// path-carrying system-call site ("mov x8, #nr; svc #0" with the path in x1, the calls bun makes
// raw: faccessat 48, openat 56, fstatat 79, fchmodat 53, openat2 437) is changed to
// "brk #CORTEX_BUN_BRK_IMM": the hook's SIGTRAP handler (signals.c) answers the trap with the
// same call on the path mapped into the rootfs (idempotent for the real paths of the
// environment). The file's size, times and mode are kept; the marker records what was done, as
// for the static programs.

#ifdef CORTEX_HAVE_GOSYS

// Whether bun's trap sites are left as they are (CORTEX_NO_BUN=1, any value but empty or 0): the
// calls are then raw, and a bun binary's own open of a path getcwd() answered fails on Android's
// kernel as before.
static int bun_trap_disabled(void) {
    const char *v = getenv("CORTEX_NO_BUN");
    return v && v[0] != '\0' && strcmp(v, "0") != 0;
}

// The system-call numbers whose first argument is a path (a1), which bun's raw sites can carry.
// A site with another number keeps its plain "svc #0". (aarch64 numbers: 48 faccessat, 56 openat,
// 79 fstatat, 53 fchmodat, 437 openat2 — 80 is fstat, which carries no path.)
static int bun_path_syscall(uint32_t nr) {
    switch (nr) {
    case 48:  // faccessat
    case 56:  // openat
    case 79:  // fstatat
    case 53:  // fchmodat
    case 437: // openat2
        return 1;
    default:
        return 0;
    }
}

// Whether the instruction at the call site of a "mov x8, ..." before `svc` is one of the brk
// sites this code wrote (the brk replaced the svc).
static int bun_site_is_patched(int fd, uint64_t site_off) {
    unsigned char w[4];
    if (pread(fd, w, 4, (off_t)site_off) != 4) return 0;
    uint32_t insn = rd32(w);
    return (insn & 0xffe0001f) == 0xd4200000u && ((insn >> 5) & 0xffff) == CORTEX_BUN_BRK_IMM;
}

static uint32_t bun_brk_insn(void) {
    return 0xd4200000u | (CORTEX_BUN_BRK_IMM << 5);
}

// The raw path-carrying system-call sites of a bun binary: their file offsets (the svc), and how
// many there are. -1 when out of memory.
static int bun_find_sites(int fd, const struct go_ph *ph, int n, uint64_t *offs, int max) {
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
                if ((insn & 0x7fe0001f) == 0x52800008u) { // movz x8/w8, #nr
                    nr = (insn >> 5) & 0xffff;
                } else if ((insn & 0xffe0ffe0u) == 0xaa0003e0u) { // mov x8, xM
                    reg = 1;
                    rm = (insn >> 16) & 0x1f;
                } else if ((insn & 0xffe0ffe0u) == 0x2a0003e0u) { // mov w8, wM
                    reg = 1;
                    rm = (insn >> 16) & 0x1f;
                } else {
                    continue;
                }
                ssize_t limit = o + 4 + 4 * CORTEX_STATIC_WINDOW;
                if (limit > got - 4) limit = got - 4;
                for (ssize_t s = o + 4; s <= limit; s += 4) {
                    uint32_t next = rd32(buf + s);
                    // The site's instruction: a plain "svc #0", or the "brk" of an earlier patch
                    // (which the disabled mode takes out again).
                    if (next == 0xd4000001u || next == bun_brk_insn()) {
                        uint32_t the_nr = nr != 0 ? nr : (reg ? rust_backtrace_nr(fd, ph[i].offset + pos + (uint64_t)o, rm) : 0);
                        if (!bun_path_syscall(the_nr)) break;
                        uint64_t site_off = ph[i].offset + pos + (uint64_t)s;
                        // Several "mov x8, xM" instructions before one "svc" each record the same
                        // site: keep it once.
                        if (found > 0 && offs[found - 1] == site_off) break;
                        if (found < max) offs[found] = site_off;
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

// Patches the raw path-carrying call sites of a bun binary to the trap the SIGTRAP handler
// answers, or takes the traps out again (CORTEX_NO_BUN=1). Returns 1 when the file changed,
// 0 when there was nothing to do, -1 when the file could not be changed (it runs as it is).
static int prepare_bun_program(int fd, const char *path, const struct stat *st) {
    struct go_ph ph[GO_MAX_PH];
    uint16_t etype = 0, machine = 0;
    int n = go_read_phdrs(fd, ph, &etype, &machine);
    if (n < 0) return -1;
    if (machine != EM_AARCH64 || (etype != GO_ET_EXEC && etype != GO_ET_DYN)) return 0;
    // The trap is answered by the preloaded hook: only a dynamic binary has it (bun is).
    int has_interp = 0;
    for (int i = 0; i < n && !has_interp; i++) has_interp = ph[i].type == 3 /* PT_INTERP */;
    if (!has_interp) return 0;

    enum { BUN_MAX_SITES = 4096 };
    uint64_t *offs = (uint64_t *)malloc((size_t)BUN_MAX_SITES * sizeof(uint64_t));
    if (!offs) return -1;
    int ns = bun_find_sites(fd, ph, n, offs, BUN_MAX_SITES);
    if (ns < 0) {
        free(offs);
        return -1;
    }

    int wfd = -1, made_writable = 0, changed = 0, rc = 0;
    unsigned char word[4];
    if (bun_trap_disabled()) {
        for (int i = 0; i < ns; i++) {
            if (!bun_site_is_patched(fd, offs[i])) continue;
            if (wfd < 0) {
                wfd = go_open_for_write(fd, st, path, &made_writable);
                if (wfd < 0) {
                    rc = -1;
                    break;
                }
            }
            wr32(word, 0xd4000001u); // svc #0
            if (go_pwrite_all(wfd, word, 4, offs[i]) != 0) {
                rc = -1;
                break;
            }
            changed = 1;
        }
        goto done;
    }

    for (int i = 0; i < ns; i++) {
        if (bun_site_is_patched(fd, offs[i])) continue;
        if (wfd < 0) {
            wfd = go_open_for_write(fd, st, path, &made_writable);
            if (wfd < 0) {
                rc = -1; // ETXTBSY: the program is running right now, patched at its next start
                break;
            }
        }
        wr32(word, bun_brk_insn());
        if (go_pwrite_all(wfd, word, 4, offs[i]) != 0) {
            rc = -1;
            break;
        }
        changed = 1;
    }

done:
    free(offs);
    if (wfd >= 0) {
        const struct timespec times[2] = { st->st_atim, st->st_mtim };
        futimens(wfd, times);
        close(wfd);
    }
    if (made_writable) fchmod(fd, st->st_mode & 07777);
    if (rc != 0) return -1;
    return changed ? 1 : 0;
}

// Runs before every start of a bun binary (see prepare_static_program_ex() for the marker).
static int prepare_bun_syscalls(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    char marker[PATH_MAX + 96], seen[PATH_MAX + 96];
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }
    static_marker(&st, marker, sizeof(marker));
    ssize_t seen_len = fgetxattr(fd, CORTEX_STATIC_XATTR, seen, sizeof(seen) - 1);
    if (seen_len > 0) {
        seen[seen_len] = '\0';
        if (strcmp(seen, marker) == 0 && !bun_trap_disabled()) {
            close(fd);
            return 0;
        }
    }
    int rc = prepare_bun_program(fd, path, &st);
    if (rc >= 0) {
        struct stat after;
        if (fstat(fd, &after) == 0) static_marker(&after, marker, sizeof(marker));
        fsetxattr(fd, CORTEX_STATIC_XATTR, marker, strlen(marker), 0);
    }
    close(fd);
    return rc;
}

#endif /* CORTEX_HAVE_GOSYS */
