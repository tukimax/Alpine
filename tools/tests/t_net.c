// Name resolution and sockets through the hook. Prints PASS/FAIL lines.
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <netdb.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/time.h>
#include <sys/wait.h>
static int fails = 0;
static void ck(const char *name, int ok, const char *detail) {
    printf("%s %s%s%s\n", ok ? "PASS" : "FAIL", name, ok ? "" : ": ", ok ? "" : detail ? detail : "");
    fails += !ok;
}
static void addrstr(const struct sockaddr *sa, char *out, size_t n) {
    out[0] = 0;
    if (sa->sa_family == AF_INET) inet_ntop(AF_INET, &((const struct sockaddr_in *)sa)->sin_addr, out, n);
    else if (sa->sa_family == AF_INET6) inet_ntop(AF_INET6, &((const struct sockaddr_in6 *)sa)->sin6_addr, out, n);
}
static int count_ai(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res, int *port, int *proto, char *first) {
    int r = getaddrinfo(node, service, hints, res);
    if (r != 0) return r;
    int n = 0; *port = -1; *proto = -1; if (first) first[0] = 0;
    for (struct addrinfo *a = *res; a; a = a->ai_next) {
        if (n == 0) {
            if (a->ai_family == AF_INET) *port = ntohs(((struct sockaddr_in *)a->ai_addr)->sin_port);
            else if (a->ai_family == AF_INET6) *port = ntohs(((struct sockaddr_in6 *)a->ai_addr)->sin6_port);
            *proto = a->ai_protocol;
            if (first) addrstr(a->ai_addr, first, 64);
        }
        n++;
    }
    return n;
}
int main(void) {
    struct addrinfo *res; char first[64], detail[256]; int port, proto, n; struct addrinfo hints;
    // localhost: both addresses, IPv4 first
    memset(&hints, 0, sizeof(hints));
    n = count_ai("localhost", NULL, &hints, &res, &port, &proto, first);
    snprintf(detail, sizeof(detail), "n=%d first=%s (%s)", n, first, n < 0 ? gai_strerror(n) : "ok");
    { int v6seen = 0, v4after6 = 0; for (struct addrinfo *a = res; n > 0 && a; a = a->ai_next) { if (a->ai_family == AF_INET6) v6seen = 1; else if (v6seen) v4after6 = 1; }
      ck("localhost-v4-first", n >= 2 && n % 2 == 0 && strcmp(first, "127.0.0.1") == 0 && v6seen && !v4after6, detail); }
    if (n > 0) freeaddrinfo(res);
    n = count_ai("LOCALHOST.", NULL, &hints, &res, &port, &proto, first);
    ck("localhost-other-spelling", n >= 1 && strcmp(first, "127.0.0.1") == 0, first);
    if (n > 0) freeaddrinfo(res);
    n = count_ai("x.localhost", NULL, &hints, &res, &port, &proto, first);
    ck("localhost-subdomain", n >= 1 && strcmp(first, "127.0.0.1") == 0, first);
    if (n > 0) freeaddrinfo(res);
    // services and protocols
    n = count_ai("localhost", "http", &hints, &res, &port, &proto, first);
    ck("service-http", n > 0 && port == 80 && proto == IPPROTO_TCP, "http is not 80/tcp");
    if (n > 0) freeaddrinfo(res);
    n = count_ai("localhost", "443", &hints, &res, &port, &proto, first);
    ck("service-numeric", n > 0 && port == 443, "443");
    if (n > 0) freeaddrinfo(res);
    n = count_ai("localhost", "ssh", &hints, &res, &port, &proto, first);
    ck("service-from-etc-services", n > 0 && port == 22, "ssh is not 22");
    if (n > 0) freeaddrinfo(res);
    n = count_ai("localhost", "99999", &hints, &res, &port, &proto, first);
    ck("service-too-large", n == EAI_SERVICE, "99999 is a port number");
    if (n > 0) freeaddrinfo(res);
    n = count_ai("localhost", "80abc", &hints, &res, &port, &proto, first);
    ck("service-not-a-number", n != 0, "\"80abc\" was taken for a port");
    if (n > 0) freeaddrinfo(res);
    hints.ai_socktype = SOCK_DGRAM;
    n = count_ai("localhost", "domain", &hints, &res, &port, &proto, first);
    ck("udp-protocol-for-datagram", n > 0 && proto == IPPROTO_UDP, "a datagram socket got TCP");
    if (n > 0) freeaddrinfo(res);
    memset(&hints, 0, sizeof(hints)); hints.ai_family = AF_NETLINK;
    ck("family-refused", getaddrinfo("localhost", NULL, &hints, &res) == EAI_FAMILY, "AF_NETLINK was not refused with EAI_FAMILY");
    // names in DNS
    memset(&hints, 0, sizeof(hints)); hints.ai_socktype = SOCK_STREAM;
    struct timeval t0, t1; gettimeofday(&t0, NULL);
    n = count_ai("dl-cdn.alpinelinux.org", "https", &hints, &res, &port, &proto, first);
    gettimeofday(&t1, NULL);
    snprintf(detail, sizeof(detail), "n=%d first=%s port=%d (%s)", n, first, port, n < 0 ? gai_strerror(n) : "ok");
    ck("dns-name", n > 0 && port == 443 && proto == IPPROTO_TCP && strcmp(first, "127.0.0.1") != 0, detail);
    long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000;
    printf("INFO dns-name-time %ld ms\n", ms);
    int v6 = 0; for (struct addrinfo *a = res; n > 0 && a; a = a->ai_next) if (a->ai_family == AF_INET6) v6 = 1;
    if (n > 0) freeaddrinfo(res);
    printf("INFO dns-name-has-aaaa %d\n", v6);
    // every address of the name
    n = count_ai("dl-cdn.alpinelinux.org", NULL, &hints, &res, &port, &proto, first);
    ck("dns-several-addresses", n >= 1, first);
    if (n > 0) freeaddrinfo(res);
    // a name that does not exist is no address
    gettimeofday(&t0, NULL);
    n = count_ai("no-such-host-zzzq.invalid", NULL, &hints, &res, &port, &proto, first);
    gettimeofday(&t1, NULL); ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000;
    snprintf(detail, sizeof(detail), "n=%d (%s) %ld ms", n, n < 0 ? gai_strerror(n) : first, ms);
    ck("dns-nxdomain-is-no-name", n == EAI_NONAME, detail);
    if (n > 0) freeaddrinfo(res);
    // IPv4-mapped answers
    memset(&hints, 0, sizeof(hints)); hints.ai_family = AF_INET6; hints.ai_flags = AI_V4MAPPED | AI_ALL; hints.ai_socktype = SOCK_STREAM;
    n = count_ai("dl-cdn.alpinelinux.org", NULL, &hints, &res, &port, &proto, first);
    { int native6 = 0, mapped = 0; char one[64]; for (struct addrinfo *a = res; n > 0 && a; a = a->ai_next) { addrstr(a->ai_addr, one, sizeof(one)); if (strncmp(one, "::ffff:", 7) == 0) mapped = 1; else native6 = 1; }
      snprintf(detail, sizeof(detail), "n=%d native6=%d mapped=%d", n, native6, mapped);
      ck("dns-v4mapped-all", n >= 2 && mapped && native6, detail); }
    if (n > 0) freeaddrinfo(res);
    // the interfaces
    struct ifaddrs *ifa = NULL;
    int r = getifaddrs(&ifa); int lo = 0, cnt = 0;
    for (struct ifaddrs *a = ifa; a; a = a->ifa_next) { cnt++; if (a->ifa_addr && a->ifa_addr->sa_family == AF_INET && strcmp(a->ifa_name, "lo") == 0) lo = 1; }
    snprintf(detail, sizeof(detail), "r=%d cnt=%d lo=%d (%s)", r, cnt, lo, r ? strerror(errno) : "ok");
    ck("getifaddrs", r == 0 && cnt > 0 && lo, detail);
    if (ifa) freeifaddrs(ifa);
    struct if_nameindex *ni = if_nameindex();
    ck("if-nameindex", ni && ni[0].if_index > 0 && ni[0].if_name, "if_nameindex()");
    if (ni) if_freenameindex(ni);
    struct servent *se = getservbyname("https", "tcp");
    ck("getservbyname", se && ntohs(se->s_port) == 443, "getservbyname(https)");
    // TCP over the loopback
    int l = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0), on = 1;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    ck("tcp-bind", bind(l, (struct sockaddr *)&sa, sizeof(sa)) == 0 && listen(l, 4) == 0, strerror(errno));
    socklen_t sl = sizeof(sa); getsockname(l, (struct sockaddr *)&sa, &sl);
    ck("tcp-port-chosen", ntohs(sa.sin_port) > 0, "no port after bind()");
    pid_t pid = fork();
    if (pid == 0) {
        struct sockaddr_in c = sa; int cfd = socket(AF_INET, SOCK_STREAM, 0);
        if (connect(cfd, (struct sockaddr *)&c, sizeof(c)) != 0) _exit(1);
        ssize_t w = write(cfd, "ping", 4); (void)w; shutdown(cfd, SHUT_WR);
        char b[16]; ssize_t r2 = read(cfd, b, 16); _exit(r2 == 4 ? 0 : 2);
    }
    int c = accept(l, NULL, NULL);
    ssize_t r2 = c >= 0 ? read(c, first, 64) : -1;
    if (c >= 0) { ssize_t w = write(c, "pong", 4); (void)w; close(c); }
    int st = 0; int wr = waitpid(pid, &st, 0); (void)wr;
    ck("tcp-connect-accept", c >= 0 && r2 == 4 && memcmp(first, "ping", 4) == 0 && WIFEXITED(st) && WEXITSTATUS(st) == 0, strerror(errno));
    close(l);
    // a Unix socket with a name, and one without
    int u = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    struct sockaddr_un un = { .sun_family = AF_UNIX }; strcpy(un.sun_path, "/tmp/cortex-test/net.sock");
    unlink(un.sun_path);
    ck("unix-bind", bind(u, (struct sockaddr *)&un, sizeof(un)) == 0 && access("/tmp/cortex-test/net.sock", F_OK) == 0, strerror(errno));
    close(u); unlink(un.sun_path);
    int sp[2]; ck("socketpair", socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0, strerror(errno));
    // a datagram to a named socket without connecting (sendto)
    int dg = socket(AF_UNIX, SOCK_DGRAM, 0), dgr = socket(AF_UNIX, SOCK_DGRAM, 0);
    strcpy(un.sun_path, "/tmp/cortex-test/dg.sock"); unlink(un.sun_path);
    int bound = bind(dgr, (struct sockaddr *)&un, sizeof(un)) == 0;
    ssize_t w = sendto(dg, "datagram", 8, 0, (struct sockaddr *)&un, sizeof(un));
    char b[32]; ssize_t r3 = recv(dgr, b, 32, MSG_DONTWAIT);
    ck("unix-sendto", bound && w == 8 && r3 == 8 && memcmp(b, "datagram", 8) == 0, strerror(errno));
    close(dg); close(dgr); unlink(un.sun_path);
    // an HTTP request over the network, to an address the hook's resolver gave
    memset(&hints, 0, sizeof(hints)); hints.ai_family = AF_INET; hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo("dl-cdn.alpinelinux.org", "80", &hints, &res) == 0) {
        int s = socket(res->ai_family, SOCK_STREAM, 0);
        struct timeval tv = { .tv_sec = 20 }; setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        r = connect(s, res->ai_addr, res->ai_addrlen);
        const char *req = "HEAD /alpine/v3.24/main/aarch64/APKINDEX.tar.gz HTTP/1.0\r\nHost: dl-cdn.alpinelinux.org\r\n\r\n";
        w = r == 0 ? write(s, req, strlen(req)) : -1;
        r2 = w > 0 ? read(s, b, 31) : -1; if (r2 > 0) b[r2] = 0; else b[0] = 0;
        ck("http-over-tcp", r == 0 && r2 > 12 && memcmp(b, "HTTP/1.", 7) == 0, b);
        close(s); freeaddrinfo(res);
    } else ck("http-over-tcp", 0, "no address");
    printf("%s\n", fails ? "t_net: FAILED" : "t_net: all passed");
    return fails != 0;
}
