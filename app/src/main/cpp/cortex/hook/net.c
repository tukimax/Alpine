// Part of libcortex-hook.so, included by cortex-hook.c (one translation unit, so the
// parts share their static functions and are built with the same command as before).
//
// Name resolution: DNS packets, the network's DNS servers, the fallback resolver, getaddrinfo()
// and the resolver state, and DNS queries to loopback redirected to a real server.

// glibc's netdb.h has it; musl's h_errno values do not.
#ifndef NETDB_INTERNAL
#define NETDB_INTERNAL (-1)
#endif

// ---- DNS packets and servers -------------------------------------------------------------
// Pure functions (no syscalls apart from if_nametoindex).

#define CORTEX_DNS_TYPE_A 1
#define CORTEX_DNS_TYPE_AAAA 28
#define CORTEX_DNS_MAX_SERVERS 8
#define CORTEX_DNS_MAX_ADDRS 8   // the addresses of one record type returned for a name
#define CORTEX_DNS_MAX_SEARCH 4  // the search domains kept, as many as musl keeps
#define CORTEX_DNS_SEARCH_MAX 256

typedef struct {
    struct sockaddr_storage addr;
    socklen_t len;
} cortex_dns_server_t;

// Whether the C library's own resolver can be asked to look a name up. musl's reads /etc/resolv.conf
// (and /etc/hosts) with a system call of its own, which no path mapping reaches: on Android there is
// no resolv.conf there, so it asks 127.0.0.1, where nothing answers, and every lookup waited out its
// timeouts (5 s) before the lookup of this file was reached. Looked at once for each process: the
// file is Android's own, and the call does not go through this library's faccessat(), which would
// find the rootfs's.
static int libc_resolver_is_blind(void) {
    static int known = -1;
    int v = __atomic_load_n(&known, __ATOMIC_RELAXED);
    if (v < 0) {
        v = call_orig_syscall(SYS_faccessat, (unsigned long)AT_FDCWD, (unsigned long)"/etc/resolv.conf", F_OK, 0, 0, 0) != 0;
        __atomic_store_n(&known, v, __ATOMIC_RELAXED);
    }
    return v;
}

// Whether the C library's own lookup can answer for name without waiting for a resolver: a numeric
// address needs none, and a name with a colon is one to it (an IPv6 address, or no name at all)
static int libc_may_resolve(const char *name) {
    unsigned char a[16];
    return !name || !libc_resolver_is_blind() ||
           inet_pton(AF_INET, name, a) == 1 || inet_pton(AF_INET6, name, a) == 1 || strchr(name, ':') != NULL;
}

// Fills `server` with the DNS server `text` (an IPv4 or IPv6 address, IPv6 optionally with a
// "%interface" scope) on port 53. Returns 0 for loopback and unspecified addresses (nothing answers
// there on Android), for a link-local IPv6 address without a scope, and for anything invalid.
static int dns_server_from_string(const char *text, cortex_dns_server_t *server) {
    memset(server, 0, sizeof(*server));
    if (!text) return 0;
    struct in_addr a4;
    if (inet_pton(AF_INET, text, &a4) == 1) {
        if ((ntohl(a4.s_addr) >> 24) == 127 || a4.s_addr == 0) return 0;
        struct sockaddr_in *sin = (struct sockaddr_in *)&server->addr;
        sin->sin_family = AF_INET;
        sin->sin_port = htons(53);
        sin->sin_addr = a4;
        server->len = sizeof(*sin);
        return 1;
    }
    char host[INET6_ADDRSTRLEN + IF_NAMESIZE + 2];
    if (strlen(text) >= sizeof(host)) return 0;
    strcpy(host, text);
    unsigned int scope = 0;
    char *pct = strchr(host, '%');
    if (pct) {
        *pct++ = '\0';
        if (*pct >= '0' && *pct <= '9') {
            scope = (unsigned int)strtoul(pct, NULL, 10);
        } else {
            scope = if_nametoindex(pct);
        }
    }
    struct in6_addr a6;
    if (inet_pton(AF_INET6, host, &a6) != 1) return 0;
    if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6)) return 0;
    if (IN6_IS_ADDR_V4MAPPED(&a6) && (a6.s6_addr[12] == 127 || (a6.s6_addr[12] | a6.s6_addr[13] | a6.s6_addr[14] | a6.s6_addr[15]) == 0)) return 0;
    if (IN6_IS_ADDR_LINKLOCAL(&a6) && scope == 0) return 0;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&server->addr;
    sin6->sin6_family = AF_INET6;
    sin6->sin6_port = htons(53);
    sin6->sin6_addr = a6;
    sin6->sin6_scope_id = scope;
    server->len = sizeof(*sin6);
    return 1;
}

// The "nameserver" lines of a resolv.conf, in order: up to `max` usable servers, IPv4 and IPv6.
static int parse_nameservers(const char *text, cortex_dns_server_t *out, int max) {
    int count = 0;
    const char *line = text;
    while (line && *line && count < max) {
        const char *next = strchr(line, '\n');
        size_t len = next ? (size_t)(next - line) : strlen(line);
        char buf[256];
        if (len >= sizeof(buf)) len = sizeof(buf) - 1;
        memcpy(buf, line, len);
        buf[len] = '\0';
        char *p = buf;
        while (*p == ' ' || *p == '\t') p++;
        if (strncmp(p, "nameserver", 10) == 0 && (p[10] == ' ' || p[10] == '\t')) {
            p += 10;
            while (*p == ' ' || *p == '\t') p++;
            char *end = p;
            while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '#' && *end != ';') end++;
            *end = '\0';
            if (dns_server_from_string(p, &out[count])) count++;
        }
        line = next ? next + 1 : NULL;
    }
    return count;
}

static int dns_server_equal(const cortex_dns_server_t *a, const cortex_dns_server_t *b) {
    return a->len == b->len && memcmp(&a->addr, &b->addr, a->len) == 0;
}

// Builds a recursive query for one name and record type; returns its length, or -1 when the name
// is not a valid DNS name (an empty label, a label over 63 bytes, over 253 bytes in all).
static int dns_build_query(const char *name, int qtype, uint16_t txid, unsigned char *packet, size_t size) {
    if (!name || !packet || size < 12) return -1;
    size_t name_len = strlen(name);
    if (name_len > 0 && name[name_len - 1] == '.') name_len--; // "example.com." is absolute
    if (name_len == 0 || name_len > 253) return -1;
    memset(packet, 0, 12);
    packet[0] = (unsigned char)(txid >> 8);
    packet[1] = (unsigned char)(txid & 0xff);
    packet[2] = 0x01; // recursion desired
    packet[5] = 0x01; // one question
    size_t pos = 12;
    size_t start = 0;
    for (;;) {
        size_t end = start;
        while (end < name_len && name[end] != '.') end++;
        size_t len = end - start;
        if (len == 0 || len > 63 || pos + 1 + len + 1 + 4 > size) return -1;
        packet[pos++] = (unsigned char)len;
        memcpy(packet + pos, name + start, len);
        pos += len;
        if (end == name_len) break;
        start = end + 1;
    }
    packet[pos++] = 0;
    packet[pos++] = (unsigned char)(qtype >> 8);
    packet[pos++] = (unsigned char)(qtype & 0xff);
    packet[pos++] = 0x00;
    packet[pos++] = 0x01; // class IN
    return (int)pos;
}

// Offset after the (possibly compressed) name at `off`, or -1 when it is malformed.
static int dns_skip_name(const unsigned char *msg, int n, int off) {
    for (int labels = 0; labels < 128; labels++) {
        if (off >= n) return -1;
        unsigned char len = msg[off];
        if (len == 0) return off + 1;
        if ((len & 0xc0) == 0xc0) return off + 2 <= n ? off + 2 : -1;
        if (len & 0xc0) return -1;
        off += 1 + len;
    }
    return -1;
}

// Copies the addresses of type `qtype` (4 bytes for A, 16 for AAAA) from the reply `msg` to the
// query `txid` in out (at most max, each once); their number is *count. Returns 0 when there is one.
// Returns 1 when the reply says there is no such address (the name does not exist, or has no record
// of that type): asking other servers would only send the name to more of them. Returns -1 for
// anything that is worth asking another server about: a failure (SERVFAIL, REFUSED), a truncated,
// malformed or foreign reply.
static int dns_parse_answer(const unsigned char *msg, int n, uint16_t txid, int qtype, unsigned char *out, int max,
                            int *count) {
    *count = 0;
    if (!msg || n < 12 || !out || max <= 0) return -1;
    if (((msg[0] << 8) | msg[1]) != txid) return -1;
    if (!(msg[2] & 0x80)) return -1; // not a reply
    int rcode = msg[3] & 0x0f;
    if (rcode == 3) return 1;        // NXDOMAIN
    if (rcode != 0) return -1;
    int qdcount = (msg[4] << 8) | msg[5];
    int ancount = (msg[6] << 8) | msg[7];
    int off = 12;
    for (int q = 0; q < qdcount; q++) {
        off = dns_skip_name(msg, n, off);
        if (off < 0 || off + 4 > n) return -1;
        off += 4;
    }
    int want = qtype == CORTEX_DNS_TYPE_AAAA ? 16 : 4;
    int found = 0;
    for (int a = 0; a < ancount; a++) {
        off = dns_skip_name(msg, n, off);
        if (off < 0 || off + 10 > n) return -1;
        int rtype = (msg[off] << 8) | msg[off + 1];
        int rclass = (msg[off + 2] << 8) | msg[off + 3];
        int rdlen = (msg[off + 8] << 8) | msg[off + 9];
        off += 10;
        if (off + rdlen > n) return -1;
        if (rtype == qtype && rclass == 1 && rdlen == want) {
            // One slot per address, 16 bytes wide even for IPv4: the caller keeps its addresses
            // in arrays of 16-byte rows (room for an IPv6 one).
            int again = 0;
            for (int k = 0; k < found && !again; k++) {
                if (memcmp(out + (size_t)k * 16, msg + off, (size_t)want) == 0) again = 1;
            }
            if (!again && found < max) {
                memcpy(out + (size_t)found * 16, msg + off, (size_t)want);
                found++;
            }
        }
        off += rdlen;
    }
    if (found) {
        *count = found;
        return 0;
    }
    return (msg[2] & 0x02) ? -1 : 1; // no such record, unless the reply was truncated
}

// ---- Sockets bound to a port the program chose ----------------------------------------------
// Which descriptors are TCP/UDP sockets that bind() gave a port the program asked for (not 0,
// where the kernel picks one). listen() reports only those to the app, which connects to a
// reported port to see whether it serves web pages (sockets.c). Descriptors past the bitmap
// are taken as not chosen: they are not reported.
#define CORTEX_CHOSEN_PORT_FDS 65536
static unsigned char g_chosen_port_fds[CORTEX_CHOSEN_PORT_FDS / 8];

static void set_chosen_port_fd(int fd, int chosen) {
    if (fd < 0 || fd >= CORTEX_CHOSEN_PORT_FDS) return;
    unsigned char bit = (unsigned char)(1u << (fd & 7));
    // Written only when it changes: a page of the bitmap is copied for a forked child only then
    if (chosen) {
        if (!(__atomic_load_n(&g_chosen_port_fds[fd >> 3], __ATOMIC_RELAXED) & bit))
            __atomic_fetch_or(&g_chosen_port_fds[fd >> 3], bit, __ATOMIC_RELAXED);
    } else if (__atomic_load_n(&g_chosen_port_fds[fd >> 3], __ATOMIC_RELAXED) & bit) {
        __atomic_fetch_and(&g_chosen_port_fds[fd >> 3], (unsigned char)~bit, __ATOMIC_RELAXED);
    }
}

static int is_chosen_port_fd(int fd) {
    if (fd < 0 || fd >= CORTEX_CHOSEN_PORT_FDS) return 0;
    return (__atomic_load_n(&g_chosen_port_fds[fd >> 3], __ATOMIC_RELAXED) >> (fd & 7)) & 1;
}

// DNS resolution hooking and localhost DNS redirect. A socket's entry is found by probing from
// fd % DNS_REDIRECT_MAX on, so two resolver sockets whose numbers differ by 64 keep their own
// entries (the second overwrote the first, and the first one's replies lost their loopback source).
#define DNS_REDIRECT_MAX 64
static struct {
    int fd;
    struct sockaddr_storage orig;   // the loopback address the program asked for
    socklen_t orig_len;
    struct sockaddr_storage target; // the server it went to instead: only its replies are restored
    socklen_t target_len;
    uint32_t active;
} g_dns_redirects[DNS_REDIRECT_MAX];
static pthread_mutex_t g_dns_redirect_mutex = PTHREAD_MUTEX_INITIALIZER;

// The slot of fd, or -1; with want_free, the first free slot when fd has none. Under the mutex.
static int dns_redirect_slot(int fd, int want_free) {
    int start = fd % DNS_REDIRECT_MAX, free_slot = -1;
    for (int i = 0; i < DNS_REDIRECT_MAX; i++) {
        int idx = (start + i) % DNS_REDIRECT_MAX;
        if (g_dns_redirects[idx].active) {
            if (g_dns_redirects[idx].fd == fd) return idx;
        } else if (free_slot < 0) {
            free_slot = idx;
        }
    }
    if (!want_free) return -1;
    return free_slot >= 0 ? free_slot : start; // all in use: the home slot is reused, as before
}

static void record_dns_redirect(int fd, const struct sockaddr *orig, socklen_t orig_len,
                                const struct sockaddr *target, socklen_t target_len) {
    if (fd < 0 || !orig) return;
    if (orig_len > sizeof(struct sockaddr_storage)) orig_len = sizeof(struct sockaddr_storage);
    if (!target) target_len = 0;
    if (target_len > sizeof(struct sockaddr_storage)) target_len = sizeof(struct sockaddr_storage);
    pthread_mutex_lock(&g_dns_redirect_mutex);
    int idx = dns_redirect_slot(fd, 1);
    g_dns_redirects[idx].fd = fd;
    memset(&g_dns_redirects[idx].orig, 0, sizeof(g_dns_redirects[idx].orig));
    memcpy(&g_dns_redirects[idx].orig, orig, orig_len);
    g_dns_redirects[idx].orig_len = orig_len;
    memset(&g_dns_redirects[idx].target, 0, sizeof(g_dns_redirects[idx].target));
    if (target_len) memcpy(&g_dns_redirects[idx].target, target, target_len);
    g_dns_redirects[idx].target_len = target_len;
    g_dns_redirects[idx].active = 1;
    pthread_mutex_unlock(&g_dns_redirect_mutex);
}

static void clear_dns_redirect(int fd) {
    if (fd < 0) return;
    pthread_mutex_lock(&g_dns_redirect_mutex);
    int idx = dns_redirect_slot(fd, 0);
    if (idx >= 0) {
        g_dns_redirects[idx].active = 0;
        g_dns_redirects[idx].fd = -1;
        g_dns_redirects[idx].orig_len = 0;
        g_dns_redirects[idx].target_len = 0;
    }
    pthread_mutex_unlock(&g_dns_redirect_mutex);
}

// memfd_locks.c: a memfd whose locks are on a file of the hook's gives them up when it is closed
static int g_memfd_locks_used;
static void memfd_lock_closing(int fd);

int close(int fd) {
    static int (*orig_close)(int) = NULL;
    if (!orig_close) orig_close = (int (*)(int))dlsym(RTLD_NEXT, "close");
    // The ARM translator's memory file (privileged.c): left open, as if it were closed
    if (g_kept_fd_count > 0 && is_kept_fd(fd)) return 0;
    if (__atomic_load_n(&g_memfd_locks_used, __ATOMIC_RELAXED)) memfd_lock_closing(fd);
    clear_dns_redirect(fd);
    set_chosen_port_fd(fd, 0);
    home_fd_set(fd, 0);
    synth_fd_forget(fd);
    return orig_close ? orig_close(fd) : -1;
}

// What the hook keeps of a descriptor goes with it to its copy: the port it chose, whether it is in
// the home, its synthetic contents.
int dup(int oldfd) {
    static int (*orig_dup)(int) = NULL;
    if (!orig_dup) orig_dup = (int (*)(int))dlsym(RTLD_NEXT, "dup");
    int ret = orig_dup ? orig_dup(oldfd) : -1;
    if (ret >= 0) {
        synth_fd_copy(oldfd, ret);
        home_fd_set(ret, home_fd_is(oldfd));
        set_chosen_port_fd(ret, is_chosen_port_fd(oldfd));
    }
    return ret;
}

// dup2() and dup3() close newfd first when they succeed: what was kept of it goes, and only then
// (a failure, EBADF for oldfd, leaves newfd as it was). A memfd closed that way gives up its locks.
static void dup_closing(int oldfd, int newfd) {
    if (oldfd == newfd || newfd < 0) return;
    if (fcntl(oldfd, F_GETFD) < 0) return; // it will fail: newfd stays open
    if (__atomic_load_n(&g_memfd_locks_used, __ATOMIC_RELAXED)) memfd_lock_closing(newfd);
}

static void dup_copied(int oldfd, int newfd, int chosen, int home) {
    clear_dns_redirect(newfd);
    set_chosen_port_fd(newfd, chosen);
    synth_fd_copy(oldfd, newfd);
    home_fd_set(newfd, home);
}

int dup2(int oldfd, int newfd) {
    static int (*orig_dup2)(int, int) = NULL;
    if (!orig_dup2) orig_dup2 = (int (*)(int, int))dlsym(RTLD_NEXT, "dup2");
    int chosen = is_chosen_port_fd(oldfd);
    int home = home_fd_is(oldfd);
    dup_closing(oldfd, newfd);
    int ret = orig_dup2 ? orig_dup2(oldfd, newfd) : -1;
    if (ret >= 0 && oldfd != newfd) dup_copied(oldfd, newfd, chosen, home);
    return ret;
}

int dup3(int oldfd, int newfd, int flags) {
    static int (*orig_dup3)(int, int, int) = NULL;
    if (!orig_dup3) orig_dup3 = (int (*)(int, int, int))dlsym(RTLD_NEXT, "dup3");
    int chosen = is_chosen_port_fd(oldfd);
    int home = home_fd_is(oldfd);
    if (oldfd != newfd) dup_closing(oldfd, newfd);
    int ret = orig_dup3 ? orig_dup3(oldfd, newfd, flags) : -1;
    if (ret >= 0) dup_copied(oldfd, newfd, chosen, home);
    return ret;
}

static int get_dns_redirect(int fd, struct sockaddr_storage *orig, socklen_t *orig_len,
                            struct sockaddr_storage *target, socklen_t *target_len) {
    if (fd < 0) return 0;
    int found = 0;
    pthread_mutex_lock(&g_dns_redirect_mutex);
    int idx = dns_redirect_slot(fd, 0);
    if (idx >= 0) {
        if (orig) *orig = g_dns_redirects[idx].orig;
        if (orig_len) *orig_len = g_dns_redirects[idx].orig_len;
        if (target) *target = g_dns_redirects[idx].target;
        if (target_len) *target_len = g_dns_redirects[idx].target_len;
        found = 1;
    }
    pthread_mutex_unlock(&g_dns_redirect_mutex);
    return found;
}

// A DNS query to 127.0.0.0/8 or ::1 (or ::ffff:127.x), where nothing listens on Android.
static inline int is_loopback_dns(const struct sockaddr *addr, socklen_t addrlen) {
    if (!addr || addrlen < sizeof(sa_family_t)) return 0;
    if (addr->sa_family == AF_INET && addrlen >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        return (sin->sin_port == htons(53) && ((ntohl(sin->sin_addr.s_addr) >> 24) == 127));
    }
    if (addr->sa_family == AF_INET6 && addrlen >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)addr;
        if (sin6->sin6_port != htons(53)) return 0;
        return IN6_IS_ADDR_LOOPBACK(&sin6->sin6_addr) ||
               (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr) && sin6->sin6_addr.s6_addr[12] == 127);
    }
    return 0;
}

static in_addr_t get_primary_dns(void) {
    static in_addr_t cached_dns = 0;
    static time_t last_check = 0;
    static pthread_mutex_t dns_mutex = PTHREAD_MUTEX_INITIALIZER;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    time_t now = ts.tv_sec;

    // Fast path: cached value valid within 5s TTL
    if (cached_dns != 0 && (now - last_check < 5)) {
        return cached_dns;
    }

    pthread_mutex_lock(&dns_mutex);
    if (cached_dns != 0 && (now - last_check < 5)) {
        in_addr_t val = cached_dns;
        pthread_mutex_unlock(&dns_mutex);
        return val;
    }
    last_check = now;

    in_addr_t new_dns = 0;
    init_cortex_hook();

    // 1. Check Android system property net.dns1 via Bionic libc
    static int (*orig_sys_prop_get)(const char *, char *) = NULL;
    static int prop_lookup_done = 0;
    if (!prop_lookup_done) {
        orig_sys_prop_get = (int (*)(const char *, char *))dlsym(RTLD_DEFAULT, "__system_property_get");
        prop_lookup_done = 1;
    }
    if (orig_sys_prop_get) {
        char prop_val[256];
        if (orig_sys_prop_get("net.dns1", prop_val) > 0 && prop_val[0] != '\0') {
            struct in_addr a;
            if (inet_aton(prop_val, &a)) {
                if ((ntohl(a.s_addr) >> 24) != 127 && a.s_addr != 0) {
                    new_dns = a.s_addr;
                }
            }
        }
    }

    // 2. Parse /etc/resolv.conf in Cortex rootfs
    char resolv_path[PATH_MAX];
    if (g_cortex_root[0] != '\0') {
        snprintf(resolv_path, sizeof(resolv_path), "%s/etc/resolv.conf", g_cortex_root);
    } else {
        snprintf(resolv_path, sizeof(resolv_path), "/etc/resolv.conf");
    }

    struct stat st;
    if (stat(resolv_path, &st) == 0) {
        if (new_dns == 0) {
            FILE *f = fopen(resolv_path, "r");
            if (f) {
                char line[256];
                while (fgets(line, sizeof(line), f)) {
                    char *p = line;
                    while (*p == ' ' || *p == '\t') p++;
                    if (strncmp(p, "nameserver", 10) == 0) {
                        p += 10;
                        while (*p == ' ' || *p == '\t') p++;
                        char *end = p;
                        while (*end && *end != ' ' && *end != '\t' && *end != '\r' && *end != '\n') end++;
                        *end = '\0';
                        struct in_addr a;
                        if (inet_aton(p, &a)) {
                            // Only accept valid, non-loopback DNS servers
                            if ((ntohl(a.s_addr) >> 24) != 127 && a.s_addr != 0) {
                                new_dns = a.s_addr;
                                break;
                            }
                        }
                    }
                }
                fclose(f);
            }
        }
    }

    if (new_dns == 0) {
        new_dns = inet_addr("8.8.8.8");
    }

    cached_dns = new_dns;
    pthread_mutex_unlock(&dns_mutex);
    return cached_dns;
}


// The search domains of a resolv.conf: those of its first "search" line, else of its first "domain"
// line (as musl reads it), at most max, each shorter than CORTEX_DNS_SEARCH_MAX.
static int parse_search_domains(const char *text, char out[][CORTEX_DNS_SEARCH_MAX], int max) {
    const char *best = NULL;
    size_t best_len = 0;
    for (const char *line = text; line && *line;) {
        const char *next = strchr(line, '\n');
        size_t len = next ? (size_t)(next - line) : strlen(line);
        char buf[2048];
        if (len >= sizeof(buf)) len = sizeof(buf) - 1;
        memcpy(buf, line, len);
        buf[len] = '\0';
        char *p = buf;
        while (*p == ' ' || *p == '\t') p++;
        char *hash = strchr(p, '#');
        if (hash) *hash = '\0';
        int is_search = strncmp(p, "search", 6) == 0 && (p[6] == ' ' || p[6] == '\t');
        int is_domain = strncmp(p, "domain", 6) == 0 && (p[6] == ' ' || p[6] == '\t');
        if (is_search) {
            best = p;
            best_len = strlen(p);
            break;
        }
        if (is_domain && !best) {
            best = p;
            best_len = strlen(p);
        }
        line = next ? next + 1 : NULL;
    }
    int count = 0;
    if (best) {
        char buf[2048];
        if (best_len >= sizeof(buf)) best_len = sizeof(buf) - 1;
        memcpy(buf, best, best_len);
        buf[best_len] = '\0';
        char *save = NULL;
        for (char *tok = strtok_r(buf + 6, " \t\r\n", &save); tok && count < max; tok = strtok_r(NULL, " \t\r\n", &save)) {
            if (*tok && strlen(tok) < CORTEX_DNS_SEARCH_MAX) {
                snprintf(out[count], CORTEX_DNS_SEARCH_MAX, "%s", tok);
                count++;
            }
        }
    }
    return count;
}

// The DNS servers of the rootfs resolv.conf (which the app writes from Android's network settings)
// and, with `search`, its search domains, read again at most every 5 seconds. Returns the number of
// servers copied to out; the number of search domains copied is *nsearch.
static int dns_config(cortex_dns_server_t *out, int max, char search[][CORTEX_DNS_SEARCH_MAX], int smax, int *nsearch) {
    static cortex_dns_server_t cached[CORTEX_DNS_MAX_SERVERS];
    static int cached_count = 0;
    static char cached_search[CORTEX_DNS_MAX_SEARCH][CORTEX_DNS_SEARCH_MAX];
    static int cached_search_count = 0;
    static time_t last_check = 0;
    static int checked = 0;
    static pthread_mutex_t servers_mutex = PTHREAD_MUTEX_INITIALIZER;

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    pthread_mutex_lock(&servers_mutex);
    if (!checked || ts.tv_sec - last_check >= 5) {
        checked = 1;
        last_check = ts.tv_sec;
        init_cortex_hook();
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/etc/resolv.conf", g_cortex_root[0] ? g_cortex_root : "");
        char text[4096];
        ssize_t n = -1;
        int fd = open(path, O_RDONLY | O_CLOEXEC);
        if (fd >= 0) {
            n = read(fd, text, sizeof(text) - 1);
            close(fd);
        }
        text[n > 0 ? n : 0] = '\0';
        cached_count = parse_nameservers(text, cached, CORTEX_DNS_MAX_SERVERS);
        cached_search_count = parse_search_domains(text, cached_search, CORTEX_DNS_MAX_SEARCH);
    }
    int count = (out && max > 0) ? (cached_count < max ? cached_count : max) : 0;
    if (count > 0) memcpy(out, cached, (size_t)count * sizeof(cached[0]));
    if (search && smax > 0 && nsearch) {
        int s = cached_search_count < smax ? cached_search_count : smax;
        for (int i = 0; i < s; i++) memcpy(search[i], cached_search[i], CORTEX_DNS_SEARCH_MAX);
        *nsearch = s;
    }
    pthread_mutex_unlock(&servers_mutex);
    return count;
}

static int get_dns_servers(cortex_dns_server_t *out, int max) {
    return dns_config(out, max, NULL, 0, NULL);
}

// The search domains of the rootfs resolv.conf, read again with the servers
static int get_dns_search(char out[][CORTEX_DNS_SEARCH_MAX], int max) {
    int n = 0;
    dns_config(NULL, 0, out, max, &n);
    return n;
}

// Where a DNS query to a loopback address goes instead: the network's DNS server, in the family of
// the socket (an IPv6 socket gets the first IPv6 server, else the IPv4 one as ::ffff:a.b.c.d).
// Returns the length of the address written to `out`.
static socklen_t dns_redirect_target(const struct sockaddr *orig, struct sockaddr_storage *out) {
    memset(out, 0, sizeof(*out));
    if (orig->sa_family == AF_INET) {
        memcpy(out, orig, sizeof(struct sockaddr_in));
        ((struct sockaddr_in *)out)->sin_addr.s_addr = get_primary_dns();
        return sizeof(struct sockaddr_in);
    }
    struct sockaddr_in6 *dst = (struct sockaddr_in6 *)out;
    memcpy(dst, orig, sizeof(*dst));
    cortex_dns_server_t servers[CORTEX_DNS_MAX_SERVERS];
    int n = get_dns_servers(servers, CORTEX_DNS_MAX_SERVERS);
    for (int i = 0; i < n; i++) {
        if (servers[i].addr.ss_family == AF_INET6) {
            const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)&servers[i].addr;
            dst->sin6_addr = s6->sin6_addr;
            dst->sin6_scope_id = s6->sin6_scope_id;
            return sizeof(*dst);
        }
    }
    in_addr_t v4 = get_primary_dns();
    memset(&dst->sin6_addr, 0, sizeof(dst->sin6_addr));
    dst->sin6_addr.s6_addr[10] = 0xff;
    dst->sin6_addr.s6_addr[11] = 0xff;
    memcpy(&dst->sin6_addr.s6_addr[12], &v4, 4);
    dst->sin6_scope_id = 0;
    return sizeof(*dst);
}

// Whether a reply's source is the server a redirected query went to (address and port; an IPv4
// server answering an IPv6 socket shows up as ::ffff:a.b.c.d, as the target was written)
static int dns_reply_is_from(const struct sockaddr *addr, const struct sockaddr_storage *target, socklen_t target_len) {
    if (!target_len || target->ss_family != addr->sa_family) return 0;
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)addr, *t = (const struct sockaddr_in *)target;
        return a->sin_port == t->sin_port && a->sin_addr.s_addr == t->sin_addr.s_addr;
    }
    const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)addr, *t = (const struct sockaddr_in6 *)target;
    return a->sin6_port == t->sin6_port && memcmp(&a->sin6_addr, &t->sin6_addr, sizeof(a->sin6_addr)) == 0;
}

// Puts the loopback address that a DNS socket was redirected from back into the source address of a
// reply (`cap` is the size of the caller's buffer), so resolvers that check the sender accept it.
static void restore_dns_source(int fd, struct sockaddr *addr, socklen_t cap, socklen_t *len) {
    if (!addr || cap < sizeof(sa_family_t)) return;
    in_port_t port;
    if (addr->sa_family == AF_INET && cap >= sizeof(struct sockaddr_in)) {
        port = ((const struct sockaddr_in *)addr)->sin_port;
    } else if (addr->sa_family == AF_INET6 && cap >= sizeof(struct sockaddr_in6)) {
        port = ((const struct sockaddr_in6 *)addr)->sin6_port;
    } else {
        return;
    }
    if (port != htons(53)) return;
    struct sockaddr_storage orig, target;
    socklen_t orig_len = 0, target_len = 0;
    if (!get_dns_redirect(fd, &orig, &orig_len, &target, &target_len) || orig.ss_family != addr->sa_family) return;
    // Only a reply from the server the query went to stands in for the loopback one: a packet from
    // anywhere else keeps its own source, so the resolver can still refuse it (it took any port 53)
    if (!dns_reply_is_from(addr, &target, target_len)) return;
    memcpy(addr, &orig, orig_len < cap ? orig_len : cap);
    if (len) *len = orig_len;
}

#define CORTEX_ADDRINFO_MAGIC 0x434f5254

// The protocol of a socket type, as glibc fills it in: UDP for datagrams (socat UDP, HTTP/3 got TCP)
static int default_protocol(int socktype) {
    switch (socktype) {
    case SOCK_DGRAM: return IPPROTO_UDP;
    case SOCK_STREAM: return IPPROTO_TCP;
    default: return 0;
    }
}

// One addrinfo for an IPv4 (4 bytes) or IPv6 (16 bytes) address; freed by the freeaddrinfo hook.
static struct addrinfo *alloc_addrinfo(const char *node, int family, const void *addr, int port, int socktype, int protocol) {
    struct addrinfo *ai = (struct addrinfo *)calloc(1, sizeof(struct addrinfo));
    if (!ai) return NULL;
    socklen_t len = family == AF_INET6 ? sizeof(struct sockaddr_in6) : sizeof(struct sockaddr_in);
    void *sa = calloc(1, len);
    if (!sa) {
        free(ai);
        return NULL;
    }
    if (family == AF_INET6) {
        struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)sa;
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        memcpy(&sin6->sin6_addr, addr, 16);
    } else {
        struct sockaddr_in *sin = (struct sockaddr_in *)sa;
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        memcpy(&sin->sin_addr, addr, 4);
    }

    ai->ai_flags = CORTEX_ADDRINFO_MAGIC;
    ai->ai_family = family;
    ai->ai_socktype = socktype ? socktype : SOCK_STREAM;
    ai->ai_protocol = protocol ? protocol : default_protocol(ai->ai_socktype);
    ai->ai_addrlen = len;
    ai->ai_addr = (struct sockaddr *)sa;
    ai->ai_canonname = node ? strdup(node) : NULL;
    ai->ai_next = NULL;
    return ai;
}

static struct addrinfo *alloc_one_addrinfo(const char *node, const char *ip_str, int port, int socktype, int protocol) {
    struct in_addr a;
    if (inet_pton(AF_INET, ip_str, &a) != 1) return NULL;
    return alloc_addrinfo(node, AF_INET, &a, port, socktype, protocol);
}

static uint16_t generate_dns_txid(void) {
    uint16_t txid = 0;
    static ssize_t (*libc_getrandom)(void *, size_t, unsigned int) = NULL;
    static int getrandom_checked = 0;
    if (!getrandom_checked) {
        libc_getrandom = (ssize_t (*)(void *, size_t, unsigned int))dlsym(RTLD_DEFAULT, "getrandom");
        getrandom_checked = 1;
    }
    if (libc_getrandom) {
        if (libc_getrandom(&txid, sizeof(txid), 1 /* GRND_NONBLOCK */) == sizeof(txid) && txid != 0) {
            return txid;
        }
    }
#if defined(SYS_getrandom) || defined(__NR_getrandom)
#ifndef __NR_getrandom
#define __NR_getrandom SYS_getrandom
#endif
    long r = syscall(__NR_getrandom, &txid, sizeof(txid), 1 /* GRND_NONBLOCK */);
    if (r == (long)sizeof(txid) && txid != 0) {
        return txid;
    }
#endif
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint32_t val = (uint32_t)(ts.tv_nsec ^ (ts.tv_sec << 16) ^ (uintptr_t)&txid);
    txid = (uint16_t)((val & 0xffff) ^ (val >> 16));
    if (txid == 0) txid = 0x5a6b;
    return txid;
}

static void add_dns_server(cortex_dns_server_t *list, int *count, int max, const cortex_dns_server_t *server) {
    if (*count >= max) return;
    for (int i = 0; i < *count; i++) {
        if (dns_server_equal(&list[i], server)) return;
    }
    list[(*count)++] = *server;
}

// Looks one record type of `name` up itself: asks the network's DNS servers, then public ones (IPv4
// first, then IPv6, for IPv6-only networks without IPv4 translation), and stops at the first that
// answers. `qtype` is CORTEX_DNS_TYPE_A (4 bytes for an address) or CORTEX_DNS_TYPE_AAAA (16); the
// addresses, at most max and each once, go to `out`, and their number is returned (0: there is none).
// `*server` is -1 to ask the servers in turn, or the index of the only one to ask; on return it holds
// the one that answered (-1 when none did). `*negative` is set when a server answered that there is
// no such name (or no record of the type): its answer stands, and the other servers are not asked.
// The name is asked for as it is written and, unless it ends in a dot, with each search domain of
// resolv.conf appended, as the C library does.
static int dns_lookup(const char *name, int qtype, unsigned char *out, int max, int *server, int *negative) {
    if (negative) *negative = 0;
    if (!name || !out || max <= 0 || !server) return 0;
    int family = qtype == CORTEX_DNS_TYPE_AAAA ? AF_INET6 : AF_INET;
    if (inet_pton(family, name, out) == 1) return 1;
    unsigned char other[16];
    if (inet_pton(qtype == CORTEX_DNS_TYPE_AAAA ? AF_INET : AF_INET6, name, other) == 1) {
        // an address of the other family, asked for as a name
        if (negative) *negative = 1;
        return 0;
    }

    // The names to ask for: as written ("example.com." is absolute), then with a search domain
    const char *candidates[CORTEX_DNS_MAX_SEARCH + 1];
    char joined[CORTEX_DNS_MAX_SEARCH][CORTEX_DNS_SEARCH_MAX + 256];
    int ncand = 0;
    size_t name_len = strlen(name);
    char plain[256];
    if (name_len == 0 || name_len >= sizeof(plain)) {
        if (negative) *negative = 1;
        return 0;
    }
    memcpy(plain, name, name_len + 1);
    int absolute = plain[name_len - 1] == '.';
    if (absolute) plain[--name_len] = '\0';
    candidates[ncand++] = plain;
    if (!absolute && name_len > 0) {
        char search[CORTEX_DNS_MAX_SEARCH][CORTEX_DNS_SEARCH_MAX];
        int nsearch = get_dns_search(search, CORTEX_DNS_MAX_SEARCH);
        int joined_count = 0;
        for (int i = 0; i < nsearch && joined_count < CORTEX_DNS_MAX_SEARCH; i++) {
            int w = snprintf(joined[joined_count], sizeof(joined[0]), "%s.%s", plain, search[i]);
            if (w > 0 && (size_t)w < sizeof(joined[0])) {
                candidates[ncand++] = joined[joined_count];
                joined_count++;
            }
        }
    }

    static const char *const k_public_dns[] = {
        "8.8.8.8", "1.1.1.1", "9.9.9.9", "2001:4860:4860::8888", "2606:4700:4700::1111",
    };
    cortex_dns_server_t servers[CORTEX_DNS_MAX_SERVERS + 6];
    int smax = (int)(sizeof(servers) / sizeof(servers[0]));
    int count = 0;
    cortex_dns_server_t s;
    char primary[INET_ADDRSTRLEN];
    in_addr_t p_dns = get_primary_dns(); // also covers net.dns1 of older Android versions
    if (inet_ntop(AF_INET, &p_dns, primary, sizeof(primary)) && dns_server_from_string(primary, &s)) {
        add_dns_server(servers, &count, smax, &s);
    }
    cortex_dns_server_t network[CORTEX_DNS_MAX_SERVERS];
    int network_count = get_dns_servers(network, CORTEX_DNS_MAX_SERVERS);
    for (int i = 0; i < network_count; i++) add_dns_server(servers, &count, smax, &network[i]);
    for (size_t i = 0; i < sizeof(k_public_dns) / sizeof(k_public_dns[0]); i++) {
        if (dns_server_from_string(k_public_dns[i], &s)) add_dns_server(servers, &count, smax, &s);
    }

    int only = *server;
    *server = -1;
    int answered = 0;
    for (int c = 0; c < ncand; c++) {
        unsigned char packet[512];
        uint16_t txid = generate_dns_txid();
        int packet_len = dns_build_query(candidates[c], qtype, txid, packet, sizeof(packet));
        if (packet_len < 0) {
            // not a name a server can answer for: no such name
            if (negative) *negative = 1;
            return 0;
        }
        for (int i = (only >= 0 ? only : 0); i < count && (only < 0 || i == only); i++) {
            int sock = socket(servers[i].addr.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
            if (sock < 0) continue;

            struct timeval tv;
            tv.tv_sec = 0;
            tv.tv_usec = 600000; // 600ms fast failover
            setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

            // A connected socket only receives datagrams from that server.
            if (connect(sock, (const struct sockaddr *)&servers[i].addr, servers[i].len) != 0 ||
                send(sock, packet, (size_t)packet_len, 0) != packet_len) {
                close(sock);
                continue;
            }
            unsigned char resp[8192];
            ssize_t n = recv(sock, resp, sizeof(resp), 0);
            close(sock);
            int naddrs = 0;
            int result = n > 0 ? dns_parse_answer(resp, (int)n, txid, qtype, out, max, &naddrs) : -1;
            if (result >= 0) {
                *server = i;
                if (result == 0) return naddrs;
                // no such name: the other servers would only be told it too
                answered = 1;
                break;
            }
        }
    }
    if (negative && answered) *negative = 1;
    return 0;
}

// Whether the network's DNS servers are all IPv6 ones, as on an IPv6-only mobile network.
static int network_dns_is_ipv6_only(void) {
    cortex_dns_server_t servers[CORTEX_DNS_MAX_SERVERS];
    int n = get_dns_servers(servers, CORTEX_DNS_MAX_SERVERS);
    for (int i = 0; i < n; i++) {
        if (servers[i].addr.ss_family != AF_INET6) return 0;
    }
    return n > 0;
}

static int domain_matches(const char *node, const char *suffix) {
    if (!node || !suffix) return 0;
    size_t nlen = strlen(node);
    size_t slen = strlen(suffix);
    if (nlen < slen) return 0;
    if (strcasecmp(node + (nlen - slen), suffix) != 0) return 0;
    if (nlen == slen) return 1;
    return (node[nlen - slen - 1] == '.');
}

void freeaddrinfo(struct addrinfo *res);

// Appends to the list (*head, *tail) one addrinfo for the address for each socket type the caller
// left open, as the C library gives them: datagram, stream and raw. For an IPv6 caller that asked for
// IPv4-mapped addresses (AI_V4MAPPED), an IPv4 address is the IPv6 one it maps to. 0, or EAI_MEMORY
// (the list is freed).
static int append_addrinfos(struct addrinfo **head, struct addrinfo **tail, const char *node, int family,
                            const unsigned char *addr, int port, int socktype, int protocol, int v4mapped) {
    int types[3], protos[3], n = 0;
    if (socktype) {
        types[n] = socktype;
        protos[n] = protocol ? protocol : (socktype == SOCK_DGRAM ? IPPROTO_UDP : socktype == SOCK_STREAM ? IPPROTO_TCP : 0);
        n = 1;
    } else if (protocol) {
        types[0] = protocol == IPPROTO_UDP ? SOCK_DGRAM : protocol == IPPROTO_TCP ? SOCK_STREAM : SOCK_RAW;
        protos[0] = protocol;
        n = 1;
    } else {
        types[0] = SOCK_DGRAM;
        protos[0] = IPPROTO_UDP;
        types[1] = SOCK_STREAM;
        protos[1] = IPPROTO_TCP;
        types[2] = SOCK_RAW;
        protos[2] = IPPROTO_IP;
        n = 3;
    }
    unsigned char mapped[16];
    if (family == AF_INET && v4mapped) {
        memset(mapped, 0, 10);
        mapped[10] = mapped[11] = 0xff;
        memcpy(mapped + 12, addr, 4);
        addr = mapped;
        family = AF_INET6;
    }
    for (int i = 0; i < n; i++) {
        struct addrinfo *a = alloc_addrinfo(node, family, addr, port, types[i], protos[i]);
        if (!a) {
            freeaddrinfo(*head);
            *head = *tail = NULL;
            return EAI_MEMORY;
        }
        a->ai_socktype = types[i];
        a->ai_protocol = protos[i];
        if (*tail) (*tail)->ai_next = a;
        else *head = a;
        *tail = a;
    }
    return 0;
}

// getaddrinfo() for a name that is to be looked up in DNS. The C library's own resolver cannot be
// used for one on Android (libc_resolver_is_blind above), so this is the lookup that every program
// of the rootfs goes through; the addresses of a few names are built in for a network whose DNS does
// not answer at all.
static int synthesize_fallback_addrinfo(const char *node, const char *service,
                                        const struct addrinfo *hints,
                                        struct addrinfo **res) {
    if (!node || !res) return EAI_NONAME;

    int socktype = hints ? hints->ai_socktype : 0;
    int protocol = hints ? hints->ai_protocol : 0;
    int family = hints ? hints->ai_family : AF_UNSPEC;
    int hflags = hints ? hints->ai_flags : 0;
    // Only the internet families have addresses here (EAI_FAMILY for any other, as musl answers)
    if (family != AF_UNSPEC && family != AF_INET && family != AF_INET6) return EAI_FAMILY;

    int port = 0;
    if (service) {
        if (strcmp(service, "https") == 0 || strcmp(service, "443") == 0) {
            port = 443;
        } else if (strcmp(service, "http") == 0 || strcmp(service, "80") == 0) {
            port = 80;
        } else {
            // A purely numeric service is a port (at most 5 digits, so no overflow), anything
            // else is a name from /etc/services; unknown names are EAI_SERVICE, as musl answers.
            int numeric = 1;
            unsigned long p = 0;
            for (const char *sp = service; *sp; sp++) {
                if (*sp < '0' || *sp > '9' || sp - service >= 5) { numeric = 0; break; }
                p = p * 10 + (unsigned long)(*sp - '0');
            }
            if (numeric && p <= 65535) {
                port = (int)p;
            } else if (hflags & AI_NUMERICSERV) {
                return EAI_SERVICE; // a name is not wanted
            } else {
                struct servent se, *found = NULL;
                char se_buf[1024];
                if (getservbyname_r(service, socktype == SOCK_DGRAM ? "udp" : "tcp", &se, se_buf, sizeof(se_buf), &found) == 0 && found) {
                    port = ntohs((uint16_t)found->s_port);
                } else {
                    return EAI_SERVICE;
                }
            }
        }
    }

    // The address families the caller asked for: an IPv6-only caller gets no IPv4 address, unless it
    // asked for IPv4-mapped ones (AI_V4MAPPED; alone, they are given only when the name has no IPv6
    // one; with AI_ALL, always), and AF_UNSPEC gets both, IPv6 first on a network whose DNS servers
    // are all IPv6 ones. The second lookup only asks the server that answered the first, and is
    // skipped when none answered.
    int v4mapped = family == AF_INET6 && (hflags & AI_V4MAPPED) != 0;
    int want4 = family == AF_UNSPEC || family == AF_INET || v4mapped;
    int want6 = family == AF_UNSPEC || family == AF_INET6;
    int v6_first = want6 && (v4mapped || !want4 || network_dns_is_ipv6_only());
    int fam1 = v6_first ? AF_INET6 : AF_INET, fam2 = v6_first ? AF_INET : AF_INET6;
    unsigned char addrs1[CORTEX_DNS_MAX_ADDRS][16], addrs2[CORTEX_DNS_MAX_ADDRS][16];
    int server = -1, negative = 0, negative2 = 0;
    int n1 = 0, n2 = 0;
    if (v6_first ? want6 : want4) {
        n1 = dns_lookup(node, v6_first ? CORTEX_DNS_TYPE_AAAA : CORTEX_DNS_TYPE_A, addrs1[0], CORTEX_DNS_MAX_ADDRS, &server, &negative);
    }
    if (server >= 0 && (v6_first ? want4 : want6)) {
        n2 = dns_lookup(node, v6_first ? CORTEX_DNS_TYPE_A : CORTEX_DNS_TYPE_AAAA, addrs2[0], CORTEX_DNS_MAX_ADDRS, &server, &negative2);
    }
    if (v4mapped && !(hflags & AI_ALL) && (v6_first ? n1 > 0 : n2 > 0)) {
        // AI_V4MAPPED without AI_ALL: the IPv4 addresses only when the name has no IPv6 one
        if (v6_first) n2 = 0;
        else n1 = 0;
    }
    struct addrinfo *head = NULL, *tail = NULL;
    int err = 0;
    for (int i = 0; i < n1 && err == 0; i++) {
        err = append_addrinfos(&head, &tail, node, fam1, addrs1[i], port, socktype, protocol, v4mapped);
    }
    for (int i = 0; i < n2 && err == 0; i++) {
        err = append_addrinfos(&head, &tail, node, fam2, addrs2[i], port, socktype, protocol, v4mapped);
    }
    if (err) return err;
    if (head) {
        *res = head;
        return 0;
    }

    // The built-in addresses below are IPv4 ones, for when no DNS server could be asked at all: a
    // server that said the name does not exist is believed (typo.github.com is not GitHub's address)
    if (family == AF_INET6) return EAI_NONAME;

    // A server answered that there is no such name (or no record of the address families asked for):
    // its answer stands. The addresses below are for a network whose DNS does not answer at all.
    if (negative || negative2) return EAI_NONAME;

    // The Alpine mirror: when DNS does not answer, apk still reaches its repository through the
    // CDN's fixed addresses (the Ubuntu port kept archive.ubuntu.com/deb.debian.org here for apt).
    if (domain_matches(node, "alpinelinux.org")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "151.101.2.132", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "151.101.130.132", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "opencode.ai")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "172.65.90.22", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "172.65.90.23", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "github.com")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "140.82.121.6", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "140.82.121.4", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "githubusercontent.com")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "185.199.110.133", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "185.199.108.133", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "npmjs.org") || domain_matches(node, "npmjs.com")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "104.16.2.34", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "104.16.3.34", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "googleapis.com") || domain_matches(node, "accounts.google.com")) {
        struct addrinfo *ai1 = alloc_one_addrinfo(node, "142.251.127.95", port, socktype, protocol);
        if (!ai1) return EAI_MEMORY;
        struct addrinfo *ai2 = alloc_one_addrinfo(node, "142.251.127.84", port, socktype, protocol);
        if (ai2) {
            ai1->ai_next = ai2;
        }
        *res = ai1;
        return 0;
    }

    if (domain_matches(node, "meta.ai") || domain_matches(node, "meta.com") || domain_matches(node, "facebook.com")) {
        const char *ip = domain_matches(node, "lookaside.facebook.com") ? "57.144.36.128" : "57.144.36.141";
        struct addrinfo *ai = alloc_one_addrinfo(node, ip, port, socktype, protocol);
        if (ai) {
            *res = ai;
            return 0;
        }
    }

    // No server answered: a failure to try again, as the C library answers it
    return EAI_AGAIN;
}

// Cortex's /etc/services. glibc reads /etc/services from inside itself, and Android has none: every
// service name was unknown (getservbyname("https") failed, getaddrinfo(host, "ssh") was refused or,
// through the fallback above, gave port 80). Where glibc finds nothing they are answered from the
// rootfs's file. The line for `name` (or for `port`, in host order, when name is NULL) and `proto`
// (any when NULL): its fields into ret, its strings into buf. 0, ERANGE (buf too small) or ENOENT.
static int cx_fill_servent(const char *name, int port, const char *proto, struct servent *ret, char *buf, size_t buflen) {
    if (!ret || !buf || !g_cortex_root[0]) return ENOENT;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/etc/services", g_cortex_root) >= (int)sizeof(path)) return ENOENT;
    FILE *f = fopen(path, "re");
    if (!f) return ENOENT;
    char line[1024];
    int rc = ENOENT;
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *save = NULL;
        char *sname = strtok_r(line, " \t\r\n", &save);
        char *pp = sname ? strtok_r(NULL, " \t\r\n", &save) : NULL;
        if (!pp) continue;
        char *slash = strchr(pp, '/');
        if (!slash) continue;
        *slash = '\0';
        char *sproto = slash + 1;
        char *end = NULL;
        long sport = strtol(pp, &end, 10);
        if (!end || *end || sport <= 0 || sport > 65535) continue;
        if (proto && strcmp(proto, sproto) != 0) continue;
        char *aliases[32];
        int na = 0;
        int match = name ? strcmp(sname, name) == 0 : sport == port;
        for (char *a = strtok_r(NULL, " \t\r\n", &save); a && na < 31; a = strtok_r(NULL, " \t\r\n", &save)) {
            aliases[na++] = a;
            if (name && strcmp(a, name) == 0) match = 1;
        }
        if (!match) continue;
        // buf: the alias pointers, then the strings
        size_t pad = (sizeof(char *) - ((uintptr_t)buf % sizeof(char *))) % sizeof(char *);
        size_t need = pad + sizeof(char *) * (size_t)(na + 1) + strlen(sname) + 1 + strlen(sproto) + 1;
        for (int i = 0; i < na; i++) need += strlen(aliases[i]) + 1;
        if (need > buflen) {
            rc = ERANGE;
            break;
        }
        char **list = (char **)(void *)(buf + pad);
        char *p = (char *)(list + na + 1);
        ret->s_name = p;
        p = stpcpy(p, sname) + 1;
        ret->s_proto = p;
        p = stpcpy(p, sproto) + 1;
        for (int i = 0; i < na; i++) {
            list[i] = p;
            p = stpcpy(p, aliases[i]) + 1;
        }
        list[na] = NULL;
        ret->s_aliases = list;
        ret->s_port = (int)htons((uint16_t)sport);
        rc = 0;
        break;
    }
    fclose(f);
    return rc;
}

#define CX_SERVENT_BUF 4096

struct servent *getservbyname(const char *name, const char *proto) {
    static struct servent *(*orig)(const char *, const char *) = NULL;
    if (!orig) orig = (struct servent *(*)(const char *, const char *))dlsym(RTLD_NEXT, "getservbyname");
    struct servent *r = orig ? orig(name, proto) : NULL;
    if (r || !name) return r;
    static __thread struct servent se;
    static __thread char buf[CX_SERVENT_BUF];
    init_cortex_hook();
    return cx_fill_servent(name, 0, proto, &se, buf, sizeof(buf)) == 0 ? &se : NULL;
}

struct servent *getservbyport(int port, const char *proto) {
    static struct servent *(*orig)(int, const char *) = NULL;
    if (!orig) orig = (struct servent *(*)(int, const char *))dlsym(RTLD_NEXT, "getservbyport");
    struct servent *r = orig ? orig(port, proto) : NULL;
    if (r) return r;
    static __thread struct servent se;
    static __thread char buf[CX_SERVENT_BUF];
    init_cortex_hook();
    return cx_fill_servent(NULL, ntohs((uint16_t)port), proto, &se, buf, sizeof(buf)) == 0 ? &se : NULL;
}

int getservbyname_r(const char *name, const char *proto, struct servent *ret, char *buf, size_t buflen, struct servent **result) {
    static int (*orig)(const char *, const char *, struct servent *, char *, size_t, struct servent **) = NULL;
    if (!orig) orig = (int (*)(const char *, const char *, struct servent *, char *, size_t, struct servent **))dlsym(RTLD_NEXT, "getservbyname_r");
    int rc = orig ? orig(name, proto, ret, buf, buflen, result) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !name || !result) return rc;
    init_cortex_hook();
    int fill = cx_fill_servent(name, 0, proto, ret, buf, buflen);
    if (fill == 0) {
        *result = ret;
        return 0;
    }
    *result = NULL;
    return fill == ERANGE ? ERANGE : rc;
}

int getservbyport_r(int port, const char *proto, struct servent *ret, char *buf, size_t buflen, struct servent **result) {
    static int (*orig)(int, const char *, struct servent *, char *, size_t, struct servent **) = NULL;
    if (!orig) orig = (int (*)(int, const char *, struct servent *, char *, size_t, struct servent **))dlsym(RTLD_NEXT, "getservbyport_r");
    int rc = orig ? orig(port, proto, ret, buf, buflen, result) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !result) return rc;
    init_cortex_hook();
    int fill = cx_fill_servent(NULL, ntohs((uint16_t)port), proto, ret, buf, buflen);
    if (fill == 0) {
        *result = ret;
        return 0;
    }
    *result = NULL;
    return fill == ERANGE ? ERANGE : rc;
}

// Cortex's /etc/protocols, for the same reason as /etc/services: Android has none, so
// getprotobyname("tcp") failed (Python's socket.getprotobyname(), PHP's, getent protocols).
// The line for `name` (or for `number` when name is NULL): 0, ERANGE or ENOENT.
static int cx_fill_protoent(const char *name, int number, struct protoent *ret, char *buf, size_t buflen) {
    if (!ret || !buf || !g_cortex_root[0]) return ENOENT;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/etc/protocols", g_cortex_root) >= (int)sizeof(path)) return ENOENT;
    FILE *f = fopen(path, "re");
    if (!f) return ENOENT;
    char line[1024];
    int rc = ENOENT;
    while (fgets(line, sizeof(line), f)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *save = NULL;
        char *pname = strtok_r(line, " \t\r\n", &save);
        char *num = pname ? strtok_r(NULL, " \t\r\n", &save) : NULL;
        if (!num) continue;
        char *end = NULL;
        long pnum = strtol(num, &end, 10);
        if (!end || *end || pnum < 0 || pnum > 255) continue;
        char *aliases[32];
        int na = 0;
        int match = name ? strcmp(pname, name) == 0 : pnum == number;
        for (char *a = strtok_r(NULL, " \t\r\n", &save); a && na < 31; a = strtok_r(NULL, " \t\r\n", &save)) {
            aliases[na++] = a;
            if (name && strcmp(a, name) == 0) match = 1;
        }
        if (!match) continue;
        size_t pad = (sizeof(char *) - ((uintptr_t)buf % sizeof(char *))) % sizeof(char *);
        size_t need = pad + sizeof(char *) * (size_t)(na + 1) + strlen(pname) + 1;
        for (int i = 0; i < na; i++) need += strlen(aliases[i]) + 1;
        if (need > buflen) {
            rc = ERANGE;
            break;
        }
        char **list = (char **)(void *)(buf + pad);
        char *p = (char *)(list + na + 1);
        ret->p_name = p;
        p = stpcpy(p, pname) + 1;
        for (int i = 0; i < na; i++) {
            list[i] = p;
            p = stpcpy(p, aliases[i]) + 1;
        }
        list[na] = NULL;
        ret->p_aliases = list;
        ret->p_proto = (int)pnum;
        rc = 0;
        break;
    }
    fclose(f);
    return rc;
}

struct protoent *getprotobyname(const char *name) {
    static struct protoent *(*orig)(const char *) = NULL;
    if (!orig) orig = (struct protoent *(*)(const char *))dlsym(RTLD_NEXT, "getprotobyname");
    struct protoent *r = orig ? orig(name) : NULL;
    if (r || !name) return r;
    static __thread struct protoent pe;
    static __thread char buf[CX_SERVENT_BUF];
    init_cortex_hook();
    return cx_fill_protoent(name, 0, &pe, buf, sizeof(buf)) == 0 ? &pe : NULL;
}

struct protoent *getprotobynumber(int proto) {
    static struct protoent *(*orig)(int) = NULL;
    if (!orig) orig = (struct protoent *(*)(int))dlsym(RTLD_NEXT, "getprotobynumber");
    struct protoent *r = orig ? orig(proto) : NULL;
    if (r) return r;
    static __thread struct protoent pe;
    static __thread char buf[CX_SERVENT_BUF];
    init_cortex_hook();
    return cx_fill_protoent(NULL, proto, &pe, buf, sizeof(buf)) == 0 ? &pe : NULL;
}

int getprotobyname_r(const char *name, struct protoent *ret, char *buf, size_t buflen, struct protoent **result) {
    static int (*orig)(const char *, struct protoent *, char *, size_t, struct protoent **) = NULL;
    if (!orig) orig = (int (*)(const char *, struct protoent *, char *, size_t, struct protoent **))dlsym(RTLD_NEXT, "getprotobyname_r");
    int rc = orig ? orig(name, ret, buf, buflen, result) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !name || !result) return rc;
    init_cortex_hook();
    int fill = cx_fill_protoent(name, 0, ret, buf, buflen);
    if (fill == 0) {
        *result = ret;
        return 0;
    }
    *result = NULL;
    return fill == ERANGE ? ERANGE : rc;
}

int getprotobynumber_r(int proto, struct protoent *ret, char *buf, size_t buflen, struct protoent **result) {
    static int (*orig)(int, struct protoent *, char *, size_t, struct protoent **) = NULL;
    if (!orig) orig = (int (*)(int, struct protoent *, char *, size_t, struct protoent **))dlsym(RTLD_NEXT, "getprotobynumber_r");
    int rc = orig ? orig(proto, ret, buf, buflen, result) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !result) return rc;
    init_cortex_hook();
    int fill = cx_fill_protoent(NULL, proto, ret, buf, buflen);
    if (fill == 0) {
        *result = ret;
        return 0;
    }
    *result = NULL;
    return fill == ERANGE ? ERANGE : rc;
}

// The port of a service name for getaddrinfo(): from Cortex's /etc/services, for the protocol of the
// socket type (tcp, then udp, for any). -1 when unknown.
static int rootfs_service_port(const char *service, int socktype, int protocol) {
    struct servent se;
    char buf[CX_SERVENT_BUF];
    // The transport the hints ask for: the socket type's, else the protocol's, else tcp then udp
    const char *protos[2] = { "tcp", "udp" };
    int count = 2;
    if (socktype == SOCK_DGRAM || (socktype == 0 && protocol == IPPROTO_UDP)) {
        protos[0] = "udp";
        count = 1;
    } else if (socktype != 0 || protocol == IPPROTO_TCP) {
        count = 1;
    }
    for (int i = 0; i < count; i++) {
        if (cx_fill_servent(service, 0, protos[i], &se, buf, sizeof(buf)) == 0) return ntohs((uint16_t)se.s_port);
    }
    return -1;
}

// Cortex's /etc/hosts. glibc reads Android's (it opens /etc/hosts from inside itself, where the hook
// does not reach), so names added to the rootfs's were never found. The addresses of `name`, in
// the order of the file, at most max: each as text into out[i]; *canon gets the line's first name.
#define CX_HOSTS_MAX 16
static int rootfs_hosts_lookup(const char *name, char out[][INET6_ADDRSTRLEN], int max, char *canon, size_t canon_size) {
    if (!name || !*name || !g_cortex_root[0]) return 0;
    char path[PATH_MAX];
    if (snprintf(path, sizeof(path), "%s/etc/hosts", g_cortex_root) >= (int)sizeof(path)) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    // As much memory as the file needs (it was 1 MiB for every lookup of every name); a hosts file
    // larger than 1 MiB is read up to there
    struct stat st;
    size_t cap = (fstat(fd, &st) == 0 && st.st_size > 0) ? (size_t)st.st_size : 4096, len = 0;
    if (cap > (1 << 20)) cap = 1 << 20;
    char *text = malloc(cap + 1);
    if (!text) {
        close(fd);
        return 0;
    }
    for (;;) {
        ssize_t r = read(fd, text + len, cap - len);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        len += (size_t)r;
        if (len == cap) break;
    }
    close(fd);
    text[len] = '\0';
    int n = 0;
    char *save_line = NULL;
    for (char *line = strtok_r(text, "\n", &save_line); line && n < max; line = strtok_r(NULL, "\n", &save_line)) {
        char *hash = strchr(line, '#');
        if (hash) *hash = '\0';
        char *save_tok = NULL;
        char *addr = strtok_r(line, " \t\r", &save_tok);
        if (!addr) continue;
        unsigned char bin[16];
        if (inet_pton(AF_INET, addr, bin) != 1 && inet_pton(AF_INET6, addr, bin) != 1) continue;
        const char *first = NULL;
        int match = 0;
        for (char *h = strtok_r(NULL, " \t\r", &save_tok); h; h = strtok_r(NULL, " \t\r", &save_tok)) {
            if (!first) first = h;
            if (strcasecmp(h, name) == 0) match = 1;
        }
        if (!match) continue;
        if (n == 0 && canon && canon_size) snprintf(canon, canon_size, "%s", first);
        snprintf(out[n++], INET6_ADDRSTRLEN, "%s", addr);
    }
    free(text);
    return n;
}

// getaddrinfo() for a name of Cortex's /etc/hosts: glibc's own answer for each of its addresses
// (as numbers, so the socket types, ports and errors are glibc's), joined. EAI_NONAME when the file
// does not name it or no address fits the hints.
static int rootfs_hosts_addrinfo(int (*orig)(const char *, const char *, const struct addrinfo *, struct addrinfo **),
                                 const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    char addrs[CX_HOSTS_MAX][INET6_ADDRSTRLEN];
    char canon[256] = "";
    int n = rootfs_hosts_lookup(node, addrs, CX_HOSTS_MAX, canon, sizeof(canon));
    if (n == 0 || !orig) return EAI_NONAME;
    struct addrinfo h;
    memcpy(&h, hints, sizeof(h));
    h.ai_flags |= AI_NUMERICHOST;
    struct addrinfo *head = NULL, *tail = NULL;
    int last = EAI_NONAME;
    // AF_INET6 with AI_V4MAPPED but not AI_ALL: the IPv4 addresses (mapped) only when the name has
    // no IPv6 one. So the IPv6 lines are taken first, then the IPv4 ones only if none fitted.
    int mapped_if_none = h.ai_family == AF_INET6 && (h.ai_flags & AI_V4MAPPED) && !(h.ai_flags & AI_ALL);
    int passes = mapped_if_none ? 2 : 1;
    for (int pass = 0; pass < passes && !(pass == 1 && head); pass++) {
        for (int i = 0; i < n; i++) {
            if (mapped_if_none && (strchr(addrs[i], ':') != NULL) != (pass == 0)) continue;
            struct addrinfo *part = NULL;
            last = orig(addrs[i], service, &h, &part);
            if (last != 0 || !part) {
                if (last == EAI_SERVICE || last == EAI_SOCKTYPE || last == EAI_BADFLAGS) {
                    if (head) freeaddrinfo(head);
                    return last;
                }
                continue;
            }
            if (!head) {
                head = part;
                if ((hints->ai_flags & AI_CANONNAME) && part->ai_canonname && canon[0]) {
                    char *c = strdup(canon);
                    if (c) {
#if defined(__GLIBC__)
                        // glibc's freeaddrinfo() frees each ai_canonname with free()
                        free(part->ai_canonname);
                        part->ai_canonname = c;
#else
                        // musl keeps the whole answer in one allocation: the original canonname
                        // goes with freeaddrinfo(), and cx_fill_hostent() uses the queried name.
                        free(c);
#endif
                    }
                }
            } else {
#if defined(__GLIBC__)
                if (part->ai_canonname) {
                    free(part->ai_canonname);
                    part->ai_canonname = NULL;
                }
#endif
                tail->ai_next = part;
            }
            tail = part;
            while (tail->ai_next) tail = tail->ai_next;
        }
    }
    if (!head) return last == 0 ? EAI_NONAME : last;
    *res = head;
    return 0;
}

// "localhost", with or without the root dot, and anything under ".localhost": loopback names
// (RFC 6761)
static int is_localhost_name(const char *node) {
    if (!node) return 0;
    size_t n = strlen(node);
    while (n && node[n - 1] == '.') n--;
    if (n == 9) return strncasecmp(node, "localhost", 9) == 0;
    return n >= 10 && strncasecmp(node + n - 10, ".localhost", 10) == 0;
}

void freeaddrinfo(struct addrinfo *res);

// getaddrinfo() for a loopback name: the C library's answer for 127.0.0.1 and then for ::1, so the
// socket types, protocols, port and errors are the library's own, in pieces the freeaddrinfo() below
// frees, with the name as it was given for the canonname. IPv4 first, so that a server listening on
// 127.0.0.1 only is reached first. The library used to be asked for the name itself, and then the
// network's DNS servers: Android's /etc/hosts names ::1 "ip6-localhost" only, so "localhost" in its
// lower-case spelling resolved to 127.0.0.1 alone, and every other spelling ("LOCALHOST",
// "localhost.", "x.localhost") and the IPv6 ones to what a public DNS server happened to answer.
static int loopback_addrinfo(int (*orig)(const char *, const char *, const struct addrinfo *, struct addrinfo **),
                             const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (!orig) return EAI_FAIL;
    struct addrinfo h;
    memcpy(&h, hints, sizeof(h));
    h.ai_flags |= AI_NUMERICHOST;
    h.ai_flags &= ~AI_CANONNAME;
    struct addrinfo *head = NULL, *tail = NULL;
    int err = EAI_NONAME;
    for (int i = 0; i < 2 && err != EAI_MEMORY; i++) {
        struct addrinfo *part = NULL;
        int rc = orig(i == 0 ? "127.0.0.1" : "::1", service, &h, &part);
        if ((rc != 0 || !part)) {
            if (rc != 0 && rc != EAI_NONAME && err == EAI_NONAME) err = rc;
            continue;
        }
        for (struct addrinfo *e = part; e; e = e->ai_next) {
            int v6 = e->ai_family == AF_INET6;
            if (!e->ai_addr || (e->ai_family != AF_INET && !v6)) continue;
            const void *addr = v6 ? (const void *)&((const struct sockaddr_in6 *)e->ai_addr)->sin6_addr
                                 : (const void *)&((const struct sockaddr_in *)e->ai_addr)->sin_addr;
            int port = ntohs(v6 ? ((const struct sockaddr_in6 *)e->ai_addr)->sin6_port
                                : ((const struct sockaddr_in *)e->ai_addr)->sin_port);
            struct addrinfo *ai = alloc_addrinfo(NULL, e->ai_family, addr, port, e->ai_socktype, e->ai_protocol);
            if (!ai) {
                err = EAI_MEMORY;
                break;
            }
            if (!head) {
                head = ai;
                // as the C library here and the fallback above give it: the name as it was asked for
                ai->ai_canonname = strdup(node);
            } else {
                tail->ai_next = ai;
            }
            tail = ai;
        }
        freeaddrinfo(part);
    }
    if (err == EAI_MEMORY && head) {
        freeaddrinfo(head);
        head = NULL;
    }
    if (head) {
        *res = head;
        return 0;
    }
    *res = NULL;
    return err;
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints,
                struct addrinfo **res) {
    static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
    if (!orig_getaddrinfo) orig_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))dlsym(RTLD_NEXT, "getaddrinfo");

    struct addrinfo mod_hints;
    if (hints) {
        mod_hints = *hints;
        // On Android, unprivileged apps are blocked by SELinux from querying netlink routing interfaces.
        // Glibc's AI_ADDRCONFIG flag causes getaddrinfo to fail or return no addresses when netlink fails.
        // Clearing AI_ADDRCONFIG ensures normal, robust DNS resolution.
        mod_hints.ai_flags &= ~AI_ADDRCONFIG;
    } else {
        memset(&mod_hints, 0, sizeof(mod_hints));
        mod_hints.ai_family = AF_UNSPEC;
        mod_hints.ai_flags = 0;
    }

    // A service name as its number from Cortex's /etc/services (glibc would look in Android's /etc,
    // which has none)
    char port_text[8];
    if (service && *service && !(mod_hints.ai_flags & AI_NUMERICSERV)) {
        char *end = NULL;
        (void)strtol(service, &end, 10);
        if (end && *end) {
            init_cortex_hook();
            int port = rootfs_service_port(service, mod_hints.ai_socktype, mod_hints.ai_protocol);
            if (port > 0) {
                snprintf(port_text, sizeof(port_text), "%d", port);
                service = port_text;
            }
        }
    }

    // A loopback name is answered here, without the network's DNS servers (loopback_addrinfo)
    if (node && res && !(mod_hints.ai_flags & AI_NUMERICHOST) && is_localhost_name(node)) {
        return loopback_addrinfo(orig_getaddrinfo, node, service, &mod_hints, res);
    }

    // Cortex's /etc/hosts first, as nsswitch.conf's "files dns"
    if (node && res && !(mod_hints.ai_flags & AI_NUMERICHOST)) {
        unsigned char bin[16];
        if (inet_pton(AF_INET, node, bin) != 1 && inet_pton(AF_INET6, node, bin) != 1) {
            init_cortex_hook();
            if (rootfs_hosts_addrinfo(orig_getaddrinfo, node, service, &mod_hints, res) == 0) return 0;
        }
    }

    // The C library's own lookup, when it can look a name up. Its resolver reads /etc/resolv.conf with
    // a system call of its own, where no path mapping reaches (libc_resolver_is_blind above): where
    // Android has none, it asks 127.0.0.1, where nothing answers, and every lookup waited out its
    // timeouts (5 s) before the lookup below was reached. A name that needs DNS is looked up there.
    unsigned char numeric[16];
    int libc_looks = !node || (hints && (hints->ai_flags & AI_NUMERICHOST)) || strchr(node, ':') != NULL ||
                     inet_pton(AF_INET, node, numeric) == 1 || inet_pton(AF_INET6, node, numeric) == 1 ||
                     !libc_resolver_is_blind();
    int ret = libc_looks ? (orig_getaddrinfo ? orig_getaddrinfo(node, service, &mod_hints, res) : EAI_FAIL) : EAI_NONAME;
    // A numeric-only lookup must never turn into a DNS query.
    if ((ret != 0 || !res || !*res) && node && !(hints && (hints->ai_flags & AI_NUMERICHOST))) {
        int fallback = synthesize_fallback_addrinfo(node, service, hints, res);
        if (libc_looks) {
            // When the fallback finds nothing either, the C library's own error (EAI_AGAIN: try again
            // later, EAI_NONAME: no such name) is the more precise one — except for a service name the
            // fallback rejected, which is the precise answer whatever the lookup said.
            if (fallback == 0 || ret == 0 || fallback == EAI_SERVICE) ret = fallback;
        } else {
            ret = fallback;
        }
    }
    return ret;
}

void freeaddrinfo(struct addrinfo *res) {
    static void (*orig_freeaddrinfo)(struct addrinfo *) = NULL;
    if (!orig_freeaddrinfo) orig_freeaddrinfo = (void (*)(struct addrinfo *))dlsym(RTLD_NEXT, "freeaddrinfo");

    if (!res) return;
    if (res->ai_flags == CORTEX_ADDRINFO_MAGIC) {
        struct addrinfo *curr = res;
        while (curr) {
            struct addrinfo *next = curr->ai_next;
            if (curr->ai_canonname) free(curr->ai_canonname);
            if (curr->ai_addr) free(curr->ai_addr);
            free(curr);
            curr = next;
        }
        return;
    }
    if (orig_freeaddrinfo) orig_freeaddrinfo(res);
}

// Whether a resolver state names a server other than loopback. glibc keeps IPv6 servers in the
// extension (their nsaddr_list entry has family 0), so an IPv6-only resolv.conf counts too.
static int res_state_has_usable_server(res_state statp) {
    for (int i = 0; i < statp->nscount && i < MAXNS; i++) {
        if (statp->nsaddr_list[i].sin_family == AF_INET) {
            in_addr_t a = statp->nsaddr_list[i].sin_addr.s_addr;
            if ((ntohl(a) >> 24) != 127 && a != 0) return 1;
        } else if (statp->_u._ext.nsaddrs[i] != NULL) {
            const struct in6_addr *a6 = &statp->_u._ext.nsaddrs[i]->sin6_addr;
            if (!IN6_IS_ADDR_LOOPBACK(a6) && !IN6_IS_ADDR_UNSPECIFIED(a6)) return 1;
        }
    }
    return 0;
}

int res_init(void) {
    static int (*orig_res_init)(void) = NULL;
    if (!orig_res_init) orig_res_init = (int (*)(void))dlsym(RTLD_NEXT, "res_init");
    int ret = orig_res_init ? orig_res_init() : 0;
    res_state statp = __res_state();
    if (statp) {
        if (!res_state_has_usable_server(statp)) {
            statp->nscount = 2;
            statp->nsaddr_list[0].sin_family = AF_INET;
            statp->nsaddr_list[0].sin_port = htons(53);
            statp->nsaddr_list[0].sin_addr.s_addr = get_primary_dns();
            statp->nsaddr_list[1].sin_family = AF_INET;
            statp->nsaddr_list[1].sin_port = htons(53);
            inet_pton(AF_INET, "8.8.8.8", &statp->nsaddr_list[1].sin_addr);
        }
        statp->retrans = 1;
        statp->retry = 2;
    }
    return ret;
}

int res_ninit(res_state statp) {
    static int (*orig_res_ninit)(res_state) = NULL;
    if (!orig_res_ninit) orig_res_ninit = (int (*)(res_state))dlsym(RTLD_NEXT, "res_ninit");
    if (statp) {
        // Never closed first, whatever its options say: res_ninit is given uninitialized memory
        // (apt's SRV lookup passes a fresh stack struct), and glibc's own res_ninit does not look
        // at it either. Taking leftover bytes for RES_INIT and calling res_nclose freed garbage
        // pointers: "free(): invalid pointer" in apt's http method, every other run (#95).
        memset(statp, 0, sizeof(*statp));
        statp->_vcsock = -1;
        for (int i = 0; i < MAXNS; i++) {
            statp->_u._ext.nssocks[i] = -1;
        }
    }
    int ret = orig_res_ninit ? orig_res_ninit(statp) : 0;
    if (statp) {
        if (!res_state_has_usable_server(statp)) {
            statp->nscount = 2;
            statp->nsaddr_list[0].sin_family = AF_INET;
            statp->nsaddr_list[0].sin_port = htons(53);
            statp->nsaddr_list[0].sin_addr.s_addr = get_primary_dns();
            statp->nsaddr_list[1].sin_family = AF_INET;
            statp->nsaddr_list[1].sin_port = htons(53);
            inet_pton(AF_INET, "8.8.8.8", &statp->nsaddr_list[1].sin_addr);
        }
        statp->retrans = 1;
        statp->retry = 2;
    }
    return ret;
}

int res_nquery(res_state statp, const char *dname, int class, int type,
               unsigned char *answer, int anslen) {
    static int (*orig_res_nquery)(res_state, const char *, int, int, unsigned char *, int) = NULL;
    if (!orig_res_nquery) orig_res_nquery = (int (*)(res_state, const char *, int, int, unsigned char *, int))dlsym(RTLD_NEXT, "res_nquery");
    return orig_res_nquery ? orig_res_nquery(statp, dname, class, type, answer, anslen) : -1;
}

int res_query(const char *dname, int class, int type,
              unsigned char *answer, int anslen) {
    static int (*orig_res_query)(const char *, int, int, unsigned char *, int) = NULL;
    if (!orig_res_query) orig_res_query = (int (*)(const char *, int, int, unsigned char *, int))dlsym(RTLD_NEXT, "res_query");
    return orig_res_query ? orig_res_query(dname, class, type, answer, anslen) : -1;
}

int res_nsearch(res_state statp, const char *dname, int class, int type,
                unsigned char *answer, int anslen) {
    static int (*orig_res_nsearch)(res_state, const char *, int, int, unsigned char *, int) = NULL;
    if (!orig_res_nsearch) orig_res_nsearch = (int (*)(res_state, const char *, int, int, unsigned char *, int))dlsym(RTLD_NEXT, "res_nsearch");
    return orig_res_nsearch ? orig_res_nsearch(statp, dname, class, type, answer, anslen) : -1;
}

int res_search(const char *dname, int class, int type,
               unsigned char *answer, int anslen) {
    static int (*orig_res_search)(const char *, int, int, unsigned char *, int) = NULL;
    if (!orig_res_search) orig_res_search = (int (*)(const char *, int, int, unsigned char *, int))dlsym(RTLD_NEXT, "res_search");
    return orig_res_search ? orig_res_search(dname, class, type, answer, anslen) : -1;
}

// gethostbyname() and its kin. glibc reads /etc/resolv.conf and /etc/hosts from inside itself,
// where the hook does not reach: it reads Android's /etc (no resolv.conf there, so it asks
// 127.0.0.1, where nothing answers), and these failed for every name ("Host name lookup failure"
// from Python's socket.gethostbyname_ex(), getent hosts, Perl's and PHP's gethostbyname()). Where
// glibc finds nothing they answer from getaddrinfo() above, which knows Cortex's /etc/hosts and
// asks the network's DNS servers.
#define CX_HOSTENT_MAX_ADDRS 16

// Fills `ret` for `name` in the family `af` with buf as its storage. 0, ERANGE (buf too small), or
// ENOENT with *herr set (no address)
static int cx_fill_hostent(const char *name, int af, struct hostent *ret, char *buf, size_t buflen, int *herr) {
    if (!name || !ret || !buf || (af != AF_INET && af != AF_INET6)) {
        if (herr) *herr = HOST_NOT_FOUND;
        return ENOENT;
    }
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = af;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_CANONNAME;
    int gai = getaddrinfo(name, NULL, &hints, &res);
    if (gai != 0 || !res) {
        if (herr) *herr = gai == EAI_AGAIN ? TRY_AGAIN : HOST_NOT_FOUND;
        return ENOENT;
    }
    size_t alen = af == AF_INET ? 4 : 16;
    unsigned char addrs[CX_HOSTENT_MAX_ADDRS][16];
    int n = 0;
    for (struct addrinfo *ai = res; ai && n < CX_HOSTENT_MAX_ADDRS; ai = ai->ai_next) {
        if (ai->ai_family != af || !ai->ai_addr) continue;
        const void *src = af == AF_INET ? (const void *)&((struct sockaddr_in *)ai->ai_addr)->sin_addr
                                        : (const void *)&((struct sockaddr_in6 *)ai->ai_addr)->sin6_addr;
        int dup = 0;
        for (int i = 0; i < n; i++) {
            if (memcmp(addrs[i], src, alen) == 0) dup = 1;
        }
        if (!dup) memcpy(addrs[n++], src, alen);
    }
    const char *canon = (res->ai_canonname && res->ai_canonname[0]) ? res->ai_canonname : name;
    size_t canon_len = strlen(canon) + 1;
    // buf: the aliases (none) and address pointers, the addresses, the name
    size_t ptrs = sizeof(char *) * (size_t)(1 + n + 1);
    size_t pad = (sizeof(char *) - ((uintptr_t)buf % sizeof(char *))) % sizeof(char *);
    size_t need = pad + ptrs + alen * (size_t)n + canon_len;
    if (n == 0) {
        freeaddrinfo(res);
        if (herr) *herr = NO_DATA;
        return ENOENT;
    }
    if (buflen < need) {
        freeaddrinfo(res);
        if (herr) *herr = NETDB_INTERNAL;
        return ERANGE;
    }
    char **aliases = (char **)(void *)(buf + pad);
    char **list = aliases + 1;
    char *data = (char *)(list + n + 1);
    aliases[0] = NULL;
    for (int i = 0; i < n; i++) {
        memcpy(data + alen * (size_t)i, addrs[i], alen);
        list[i] = data + alen * (size_t)i;
    }
    list[n] = NULL;
    char *hname = data + alen * (size_t)n;
    memcpy(hname, canon, canon_len);
    freeaddrinfo(res);
    ret->h_name = hname;
    ret->h_aliases = aliases;
    ret->h_addrtype = af;
    ret->h_length = (int)alen;
    ret->h_addr_list = list;
    return 0;
}

static struct hostent *cx_static_hostent(const char *name, int af) {
    static __thread struct hostent he;
    static __thread char buf[sizeof(char *) * (CX_HOSTENT_MAX_ADDRS + 3) + 16 * CX_HOSTENT_MAX_ADDRS + 1100];
    int herr = HOST_NOT_FOUND;
    if (!name || strlen(name) > 1024 || cx_fill_hostent(name, af, &he, buf, sizeof(buf), &herr) != 0) {
        h_errno = herr;
        return NULL;
    }
    return &he;
}

struct hostent *gethostbyname(const char *name) {
    static struct hostent *(*orig_gethostbyname)(const char *) = NULL;
    if (!orig_gethostbyname) orig_gethostbyname = (struct hostent *(*)(const char *))dlsym(RTLD_NEXT, "gethostbyname");
    // Asked of the C library only when it can look the name up without waiting for a resolver (libc_may_resolve above)
    struct hostent *ret = (orig_gethostbyname && libc_may_resolve(name)) ? orig_gethostbyname(name) : NULL;
    if (ret || !name) return ret;
    return cx_static_hostent(name, AF_INET);
}

struct hostent *gethostbyname2(const char *name, int af) {
    static struct hostent *(*orig_gethostbyname2)(const char *, int) = NULL;
    if (!orig_gethostbyname2) orig_gethostbyname2 = (struct hostent *(*)(const char *, int))dlsym(RTLD_NEXT, "gethostbyname2");
    // Asked of the C library only when it can look the name up without waiting for a resolver (libc_may_resolve above)
    struct hostent *ret = (orig_gethostbyname2 && libc_may_resolve(name)) ? orig_gethostbyname2(name, af) : NULL;
    if (ret || !name) return ret;
    return cx_static_hostent(name, af);
}

int gethostbyname2_r(const char *name, int af, struct hostent *ret, char *buf, size_t buflen,
                     struct hostent **result, int *h_errnop) {
    static int (*orig)(const char *, int, struct hostent *, char *, size_t, struct hostent **, int *) = NULL;
    if (!orig) orig = (int (*)(const char *, int, struct hostent *, char *, size_t, struct hostent **, int *))dlsym(RTLD_NEXT, "gethostbyname2_r");
    int rc = (orig && libc_may_resolve(name)) ? orig(name, af, ret, buf, buflen, result, h_errnop) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !name || !result) return rc;
    int herr = HOST_NOT_FOUND;
    int fill = cx_fill_hostent(name, af, ret, buf, buflen, &herr);
    if (fill == 0) {
        *result = ret;
        if (h_errnop) *h_errnop = 0;
        return 0;
    }
    if (fill == ERANGE) {
        *result = NULL;
        if (h_errnop) *h_errnop = NETDB_INTERNAL;
        errno = ERANGE;
        return ERANGE;
    }
    *result = NULL;
    if (h_errnop) *h_errnop = herr;
    return ENOENT;
}

int gethostbyname_r(const char *name, struct hostent *ret, char *buf, size_t buflen,
                    struct hostent **result, int *h_errnop) {
    static int (*orig)(const char *, struct hostent *, char *, size_t, struct hostent **, int *) = NULL;
    if (!orig) orig = (int (*)(const char *, struct hostent *, char *, size_t, struct hostent **, int *))dlsym(RTLD_NEXT, "gethostbyname_r");
    int rc = (orig && libc_may_resolve(name)) ? orig(name, ret, buf, buflen, result, h_errnop) : ENOENT;
    if ((rc == 0 && result && *result) || rc == ERANGE || !name || !result) return rc;
    int herr = HOST_NOT_FOUND;
    int fill = cx_fill_hostent(name, AF_INET, ret, buf, buflen, &herr);
    if (fill == 0) {
        *result = ret;
        if (h_errnop) *h_errnop = 0;
        return 0;
    }
    if (fill == ERANGE) {
        *result = NULL;
        if (h_errnop) *h_errnop = NETDB_INTERNAL;
        errno = ERANGE;
        return ERANGE;
    }
    *result = NULL;
    if (h_errnop) *h_errnop = herr;
    return ENOENT;
}
