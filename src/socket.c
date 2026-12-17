#define _GNU_SOURCE /* memmem */

#include "rawhttp_/socket.h"

#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

/* --- connection config (see socket.h) --- */

static rh_socket_config g_conf;                     /* process-wide default   */
static _Thread_local rh_socket_config t_conf;       /* per-thread override... */
static _Thread_local int t_conf_set = 0;            /* ...only when this is 1 */

static const rh_socket_config *conf(void)
{
    return t_conf_set ? &t_conf : &g_conf;
}

void rh_socket_set_default_timeout(int timeout_ms)
{
    g_conf.timeout_ms = timeout_ms;
}

void rh_socket_config_set_proxy(rh_socket_config *c, const char *host, uint16_t port)
{
    if (!host)
    {
        c->proxy_set = 0;
        return;
    }
    snprintf(c->proxy_host, sizeof(c->proxy_host), "%s", host);
    c->proxy_port = port;
    c->proxy_set  = 1;
}

void rh_socket_set_proxy(const char *host, uint16_t port)
{
    rh_socket_config_set_proxy(&g_conf, host, port);
}

void rh_socket_set_thread_config(const rh_socket_config *c)
{
    t_conf_set = c != NULL;
    if (c) t_conf = *c;
}

void rh_socket_get_config(rh_socket_config *out)
{
    *out = *conf();
}

static rh_err set_blocking(int fd, int blocking)
{
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return RH_ERR_IO;
    if (blocking) flags &= ~O_NONBLOCK;
    else          flags |= O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) < 0 ? RH_ERR_IO : RH_OK;
}

/* recv()/send() timeout via SO_*TIMEO - also bounds SSL_read/SSL_write,
 * which sit on this same fd. No-op when no timeout is set. */
static void apply_io_timeouts(int fd)
{
    int timeout_ms = conf()->timeout_ms;
    if (timeout_ms <= 0) return;
    struct timeval tv = {
        .tv_sec  = timeout_ms / 1000,
        .tv_usec = (timeout_ms % 1000) * 1000,
    };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}

/* connect() one candidate address, bounded by the configured timeout when > 0.
 * Returns RH_OK / RH_ERR_CONNECT / RH_ERR_TIMEOUT. */
static rh_err connect_one(int fd, const struct sockaddr *addr, socklen_t addrlen)
{
    int timeout_ms = conf()->timeout_ms;
    if (timeout_ms <= 0)
        return connect(fd, addr, addrlen) == 0 ? RH_OK : RH_ERR_CONNECT;

    if (set_blocking(fd, 0) != RH_OK) return RH_ERR_CONNECT;

    int rc = connect(fd, addr, addrlen);
    if (rc == 0)
    {
        set_blocking(fd, 1);
        return RH_OK;
    }
    if (errno != EINPROGRESS) return RH_ERR_CONNECT;

    struct pollfd pfd = {.fd = fd, .events = POLLOUT, .revents = 0};
    for (;;)
    {
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr < 0)
        {
            if (errno == EINTR) continue;
            return RH_ERR_CONNECT;
        }
        if (pr == 0) return RH_ERR_TIMEOUT;
        break;
    }

    int soerr = 0;
    socklen_t slen = sizeof(soerr);
    if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &soerr, &slen) < 0 || soerr != 0)
        return RH_ERR_CONNECT;

    return set_blocking(fd, 1) == RH_OK ? RH_OK : RH_ERR_CONNECT;
}

/* getaddrinfo() + connect_one() over every candidate. Sets *out_fd on
 * success. RH_ERR_TIMEOUT is preserved (not masked as RH_ERR_CONNECT) when
 * the last meaningful failure was a timeout. */
static rh_err resolve_and_connect(const char *host, uint16_t port, int *out_fd)
{
    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%u", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *results = NULL;
    int gai_err = getaddrinfo(host, port_str, &hints, &results);
    if (gai_err != 0)
    {
        LOG_DEBUG("[!] getaddrinfo(%s:%u) failed: %s", host, port, gai_strerror(gai_err));
        return RH_ERR_DNS;
    }

    int fd = -1;
    rh_err last = RH_ERR_CONNECT;
    for (struct addrinfo *rp = results; rp != NULL; rp = rp->ai_next)
    {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd < 0) continue;
        rh_err ce = connect_one(fd, rp->ai_addr, rp->ai_addrlen);
        if (ce == RH_OK) break;
        last = ce;
        close(fd);
        fd = -1;
    }

    freeaddrinfo(results);
    if (fd < 0)
    {
        LOG_DEBUG("[!] connect(%s,%u) failed on all candidate addresses", host, port);
        return last;
    }

    apply_io_timeouts(fd);
    *out_fd = fd;
    return RH_OK;
}

/* Blocking read into buf until it contains "\r\n\r\n" or the buffer fills.
 * recv() is already timeout-bounded by apply_io_timeouts(). */
static rh_err read_proxy_reply(int fd, char *buf, size_t cap, size_t *out_len)
{
    size_t len = 0;
    while (len < cap)
    {
        ssize_t n = recv(fd, buf + len, cap - len, 0);
        if (n > 0)
        {
            len += (size_t)n;
            if (len >= 4 && memmem(buf, len, "\r\n\r\n", 4)) break;
            continue;
        }
        if (n == 0) break; /* proxy closed */
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return RH_ERR_TIMEOUT;
        return RH_ERR_IO;
    }
    *out_len = len;
    return RH_OK;
}

/* HTTP CONNECT handshake toward `host:port` over an already-connected proxy
 * fd. Returns RH_OK only on a 2xx tunnel-established reply. */
static rh_err proxy_connect_handshake(int fd, const char *host, uint16_t port)
{
    char req[512];
    int rn = snprintf(req, sizeof(req),
                      "CONNECT %s:%u HTTP/1.1\r\nHost: %s:%u\r\n\r\n",
                      host, port, host, port);
    if (rn < 0 || (size_t)rn >= sizeof(req)) return RH_ERR_INVAL;

    size_t sent = 0;
    while (sent < (size_t)rn)
    {
        ssize_t n = send(fd, req + sent, (size_t)rn - sent, MSG_NOSIGNAL);
        if (n > 0) { sent += (size_t)n; continue; }
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return RH_ERR_TIMEOUT;
        return RH_ERR_IO;
    }

    char resp[1024];
    size_t rlen = 0;
    rh_err e = read_proxy_reply(fd, resp, sizeof(resp), &rlen);
    if (e != RH_OK) return e;

    /* status line: "HTTP/1.x NNN ..." - accept any 2xx */
    if (rlen < 12 || strncmp(resp, "HTTP/", 5) != 0)
    {
        LOG_DEBUG("[!] proxy CONNECT: no HTTP status line in reply");
        return RH_ERR_PARSE;
    }
    const char *sp = memchr(resp, ' ', rlen);
    if (!sp || (size_t)(sp - resp) + 2 >= rlen || sp[1] != '2')
    {
        LOG_DEBUG("[!] proxy CONNECT refused (non-2xx status)");
        return RH_ERR_CONNECT;
    }
    return RH_OK;
}

rh_err rh_tcp_connect(const char *host, uint16_t port, int *out_fd)
{
    if (!host || !out_fd) return RH_ERR_INVAL;

    const rh_socket_config *c = conf();
    if (!c->proxy_set)
        return resolve_and_connect(host, port, out_fd);

    /* proxy path: connect the proxy, tunnel to the real target */
    int fd = -1;
    rh_err e = resolve_and_connect(c->proxy_host, c->proxy_port, &fd);
    if (e != RH_OK)
    {
        LOG_DEBUG("[!] failed to reach proxy %s:%u", c->proxy_host, c->proxy_port);
        return e;
    }
    e = proxy_connect_handshake(fd, host, port);
    if (e != RH_OK)
    {
        close(fd);
        return e;
    }
    *out_fd = fd;
    return RH_OK;
}
