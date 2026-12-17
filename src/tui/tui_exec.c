#define _POSIX_C_SOURCE 200809L

#include "tui/tui_exec.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <unistd.h>

#include "rawhttp_/client.h"
#include "rawhttp_/fuzz.h"
#include "rawhttp_/h2.h"
#include "rawhttp_/raw.h"
#include "rawhttp_/request.h"
#include "rawhttp_/response.h"
#include "rawhttp_/scan.h"
#include "rawhttp_/smuggle.h"
#include "rawhttp_/socket.h"
#include "rawhttp_/transport.h"
#include "rawhttp_/url.h"

/* ---- shared-object lifecycle ---- */

int rh_tui_result_init(rh_tui_result *r)
{
    memset(r, 0, sizeof(*r));
    if (pthread_mutex_init(&r->lock, NULL) != 0) return -1;
    if (rh_buf_init(&r->request, 0) != RH_OK) { pthread_mutex_destroy(&r->lock); return -1; }
    if (rh_buf_init(&r->response, 0) != RH_OK)
    {
        rh_buf_free(&r->request);
        pthread_mutex_destroy(&r->lock);
        return -1;
    }
    return 0;
}

void rh_tui_result_free(rh_tui_result *r)
{
    rh_buf_free(&r->request);
    rh_buf_free(&r->response);
    pthread_mutex_destroy(&r->lock);
}

/* ---- small formatting helpers (display only; no wire bytes touched) ---- */

static void buf_printf(rh_buf *b, const char *fmt, ...)
{
    char line[1024];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n > 0) rh_buf_append(b, line, (size_t)(n < (int)sizeof(line) ? n : (int)sizeof(line) - 1));
}

/* Classic 16-byte hex+ascii, so raw/smuggle panes show the exact payload. */
static void hex_into(rh_buf *b, const char *data, size_t len)
{
    char line[128];
    for (size_t i = 0; i < len; i += 16)
    {
        int p = snprintf(line, sizeof(line), "%08zx  ", i);
        for (size_t j = 0; j < 16; j++)
        {
            if (i + j < len) p += snprintf(line + p, sizeof(line) - p, "%02x ",
                                           (unsigned char)data[i + j]);
            else p += snprintf(line + p, sizeof(line) - p, "   ");
            if (j == 7) p += snprintf(line + p, sizeof(line) - p, " ");
        }
        p += snprintf(line + p, sizeof(line) - p, " |");
        for (size_t k = 0; k < 16 && i + k < len; k++)
        {
            unsigned char c = (unsigned char)data[i + k];
            if (p < (int)sizeof(line) - 2) line[p++] = (c >= 32 && c < 127) ? (char)c : '.';
        }
        if (p < (int)sizeof(line) - 2) { line[p++] = '|'; line[p++] = '\n'; }
        rh_buf_append(b, line, (size_t)p);
    }
}

/* Reconstruct a readable response view from the parsed struct. This is a
 * representation for the pane only - the request on the wire is unaffected. */
static void serialize_response(const rh_response *resp, rh_buf *out)
{
    buf_printf(out, "HTTP/%d.%d %d %s\n", resp->http_major, resp->http_minor,
               resp->status, resp->reason ? resp->reason : "");
    for (size_t i = 0; i < resp->header_count; i++)
        buf_printf(out, "%s: %s\n", resp->headers[i].name, resp->headers[i].value);
    rh_buf_append(out, "\n", 1);
    if (resp->body.len) rh_buf_append(out, resp->body.data, resp->body.len);
}

/* Best-effort status-line peek for the fuzz report (tolerates garbage). */
static int peek_status_code(const rh_buf *response)
{
    if (response->len < 12 || strncmp(response->data, "HTTP/", 5) != 0) return -1;
    size_t i = 5;
    while (i < response->len && response->data[i] != ' ') i++;
    i++;
    if (i + 3 > response->len) return -1;
    if (!isdigit((unsigned char)response->data[i]) ||
        !isdigit((unsigned char)response->data[i + 1]) ||
        !isdigit((unsigned char)response->data[i + 2])) return -1;
    return (response->data[i] - '0') * 100 + (response->data[i + 1] - '0') * 10 +
           (response->data[i + 2] - '0');
}

/* ---- config readers ---- */

static const char *cfg_str(const rh_tui_config *c, rh_tui_field_id id)
{
    const rh_tui_field *f = rh_tui_config_find_c(c, id);
    return f ? f->value : "";
}
static int cfg_toggle(const rh_tui_config *c, rh_tui_field_id id)
{
    const rh_tui_field *f = rh_tui_config_find_c(c, id);
    return f ? f->choice : 0;
}
static const char *cfg_choice(const rh_tui_config *c, rh_tui_field_id id)
{
    const rh_tui_field *f = rh_tui_config_find_c(c, id);
    if (f && f->choices) return f->choices[f->choice];
    return "";
}
static long cfg_long(const rh_tui_config *c, rh_tui_field_id id, long dflt)
{
    const char *s = cfg_str(c, id);
    if (!s || !*s) return dflt;
    return strtol(s, NULL, 10);
}

/* Read the connection config (timeout/proxy) out of `c`. It is applied per
 * worker thread, never process-wide, so concurrent tabs stay independent.
 * Returns RH_OK or an error if the proxy target is malformed. */
static rh_err read_net_config(const rh_tui_config *c, rh_socket_config *net)
{
    memset(net, 0, sizeof(*net));
    net->timeout_ms = (int)cfg_long(c, RH_F_TIMEOUT, 0);
    const char *proxy = cfg_str(c, RH_F_PROXY);
    if (proxy && *proxy)
    {
        char *ph = NULL; uint16_t pp = 0;
        rh_err e = rh_raw_parse_target(proxy, &ph, &pp);
        if (e != RH_OK) return e;
        rh_socket_config_set_proxy(net, ph, pp);
        free(ph);
    }
    return RH_OK;
}

/* ---- per-mode runners (write into the locked result's buffers) ----
 *
 * A runner is entered with r->lock held and drops it around every blocking
 * call (net_begin/net_end), so the UI thread can keep drawing this tab and
 * service the others while a request is in flight. Between the two, the worker
 * must not touch any r-> field the UI writes or reads. */

static void net_begin(rh_tui_result *r) { pthread_mutex_unlock(&r->lock); }
static void net_end(rh_tui_result *r)   { pthread_mutex_lock(&r->lock); }

static void fail(rh_tui_result *r, const char *msg)
{
    r->rc = 1;
    snprintf(r->status, sizeof(r->status), "%s", msg);
}

static void run_normal(rh_tui_result *r, const rh_tui_config *c)
{
    r->layout = RH_LAYOUT_SPLIT;
    const char *url_str = cfg_str(c, RH_F_URL);

    rh_url url;
    if (rh_url_parse(url_str, &url) != RH_OK) { fail(r, "invalid URL"); return; }

    /* headers: split on " | ", then first ':' */
    rh_request_header hdrs[64];
    size_t hc = 0;
    char hbuf[RH_TUI_VAL_MAX];
    snprintf(hbuf, sizeof(hbuf), "%s", cfg_str(c, RH_F_HEADERS));
    char *p = hbuf;
    while (*p && hc < 64)
    {
        char *sep = strstr(p, " | ");
        char *tok = p;
        if (sep) { *sep = '\0'; p = sep + 3; } else p += strlen(p);
        while (*tok == ' ') tok++;
        if (!*tok) continue;
        char *colon = strchr(tok, ':');
        if (!colon) continue;
        *colon = '\0';
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        hdrs[hc].name = tok;
        hdrs[hc].value = val;
        hc++;
    }

    const char *datafile = cfg_str(c, RH_F_DATAFILE);
    rh_buf filebody;
    int have_filebody = 0;
    const void *body = NULL;
    size_t body_len = 0;
    if (datafile && *datafile)
    {
        if (rh_raw_load_file(datafile, 0, &filebody) != RH_OK)
        { rh_url_free(&url); fail(r, "failed to read data file"); return; }
        have_filebody = 1;
        body = filebody.data; body_len = filebody.len;
    }
    else
    {
        const char *b = cfg_str(c, RH_F_BODY);
        if (b && *b) { body = b; body_len = strlen(b); }
    }

    const char *method_in = cfg_str(c, RH_F_METHOD);
    const char *method = (method_in && *method_in) ? method_in : (body_len > 0 ? "POST" : "GET");
    int insecure = cfg_toggle(c, RH_F_INSECURE);

    /* left pane: the exact request bytes we will send */
    rh_buf reqbytes;
    if (rh_buf_init(&reqbytes, 0) == RH_OK)
    {
        if (rh_request_build(method, &url, hdrs, hc, body, body_len, 1, &reqbytes) == RH_OK)
            rh_buf_append(&r->request, reqbytes.data, reqbytes.len);
        rh_buf_free(&reqbytes);
    }

    /* capture the connection for Repeater-style edit+resend of the request pane */
    r->can_resend = 1;
    snprintf(r->resend_host, sizeof(r->resend_host), "%s", url.host);
    r->resend_port = url.port;
    r->resend_tls = (url.scheme && strcmp(url.scheme, "https") == 0);
    r->resend_insecure = insecure;

    rh_response resp;
    rh_timing timing;
    net_begin(r);
    rh_err e = rh_client_request(&url, method, hdrs, hc, body, body_len, insecure, &resp, &timing);
    net_end(r);
    rh_url_free(&url);
    if (have_filebody) rh_buf_free(&filebody);

    if (e != RH_OK) { fail(r, rh_strerror(e)); return; }

    const char *outmode = cfg_choice(c, RH_F_OUTPUT);
    if (outmode && strcmp(outmode, "pretty") == 0)
        buf_printf(&r->response, "--- HTTP/%d.%d %d %s (%zu headers) ---\n",
                   resp.http_major, resp.http_minor, resp.status,
                   resp.reason ? resp.reason : "", resp.header_count);
    serialize_response(&resp, &r->response);

    snprintf(r->status, sizeof(r->status), "%d %s  |  %zu body bytes  |  TTFB %.1fms total %.1fms",
             resp.status, resp.reason ? resp.reason : "", resp.body.len,
             timing.ttfb_ms, timing.total_ms);
    rh_response_free(&resp);
}

static void run_raw_or_smuggle(rh_tui_result *r, const rh_tui_config *c, int is_smuggle)
{
    r->layout = RH_LAYOUT_SPLIT;
    const char *target = cfg_str(c, RH_F_TARGET);
    char *host = NULL; uint16_t port = 0;
    if (rh_raw_parse_target(target, &host, &port) != RH_OK) { fail(r, "invalid target host:port"); return; }

    int use_tls  = cfg_toggle(c, RH_F_TLS);
    int insecure = cfg_toggle(c, RH_F_INSECURE);
    int crlf     = cfg_toggle(c, RH_F_CRLF);

    rh_buf payload;
    rh_buf payload2;
    int have_p2 = 0;

    if (is_smuggle)
    {
        rh_smuggle_technique tech;
        if (rh_smuggle_parse_technique(cfg_choice(c, RH_F_TECH), &tech) != RH_OK)
        { free(host); fail(r, "unknown technique"); return; }
        rh_te_obfs obfs = RH_TE_OBFS_DUPE;
        rh_smuggle_parse_obfs(cfg_choice(c, RH_F_TEOBFS), &obfs);

        const char *smhost = cfg_str(c, RH_F_SMUGHOST);
        const char *host_header = (smhost && *smhost) ? smhost : host;
        const char *path = cfg_str(c, RH_F_PATH);
        const char *smuggled = cfg_str(c, RH_F_SMUGGLED);
        long cl1 = cfg_long(c, RH_F_CL1, -1);
        long cl2 = cfg_long(c, RH_F_CL2, -1);

        if (rh_smuggle_build(tech, host_header, (path && *path) ? path : "/",
                             smuggled, cl1, cl2, obfs, &payload) != RH_OK)
        { free(host); fail(r, "failed to build smuggle payload"); return; }

        if (cfg_toggle(c, RH_F_PROBE))
        {
            rh_buf_init(&payload2, 0);
            static const char pre[] = "GET /rawhttp-probe HTTP/1.1\r\nHost: ";
            static const char suf[] = "\r\nConnection: close\r\n\r\n";
            rh_buf_append(&payload2, pre, sizeof(pre) - 1);
            rh_buf_append(&payload2, host_header, strlen(host_header));
            rh_buf_append(&payload2, suf, sizeof(suf) - 1);
            have_p2 = 1;
        }
    }
    else
    {
        const char *rawfile = cfg_str(c, RH_F_RAWFILE);
        if (rh_raw_load_file(rawfile, crlf, &payload) != RH_OK)
        { free(host); fail(r, "failed to load raw file"); return; }
        const char *raw2 = cfg_str(c, RH_F_RAW2);
        if (raw2 && *raw2)
        {
            if (rh_raw_load_file(raw2, crlf, &payload2) != RH_OK)
            { free(host); rh_buf_free(&payload); fail(r, "failed to load --raw2 file"); return; }
            have_p2 = 1;
        }
    }

    /* left pane: exact payload bytes, hex-dumped */
    buf_printf(&r->request, "--- payload: %zu bytes -> %s:%u%s ---\n",
               payload.len, host, port, use_tls ? " (TLS)" : "");
    hex_into(&r->request, payload.data, payload.len);
    if (have_p2)
    {
        buf_printf(&r->request, "\n--- then %zu more bytes, same connection ---\n", payload2.len);
        hex_into(&r->request, payload2.data, payload2.len);
    }

    rh_buf response;
    rh_timing timing;
    rh_err e;
    net_begin(r);
    if (have_p2)
    {
        rh_buf seq[2] = { payload, payload2 };
        e = rh_raw_send_sequence(host, port, use_tls, insecure, seq, 2, &response, &timing);
    }
    else
        e = rh_raw_send_and_dump(host, port, use_tls, insecure, &payload, &response, &timing);
    net_end(r);

    free(host);
    rh_buf_free(&payload);
    if (have_p2) rh_buf_free(&payload2);

    if (e != RH_OK) { fail(r, rh_strerror(e)); return; }

    rh_buf_append(&r->response, response.data, response.len);
    if (timing.ttfb_ms < 0.0)
        snprintf(r->status, sizeof(r->status), "%zu bytes received  |  no response timing",
                 response.len);
    else
        snprintf(r->status, sizeof(r->status),
                 "%zu bytes received  |  TTFB %.1fms total %.1fms",
                 response.len, timing.ttfb_ms, timing.total_ms);
    rh_buf_free(&response);
}

static void run_fuzz(rh_tui_result *r, const rh_tui_config *c)
{
    r->layout = RH_LAYOUT_LOG;
    const char *target = cfg_str(c, RH_F_TARGET);
    char *host = NULL; uint16_t port = 0;
    if (rh_raw_parse_target(target, &host, &port) != RH_OK) { fail(r, "invalid target host:port"); return; }

    int use_tls  = cfg_toggle(c, RH_F_TLS);
    int insecure = cfg_toggle(c, RH_F_INSECURE);
    int crlf     = cfg_toggle(c, RH_F_CRLF);
    const char *marker = cfg_str(c, RH_F_MARKER);

    rh_buf tmpl;
    if (rh_raw_load_file(cfg_str(c, RH_F_FUZZFILE), crlf, &tmpl) != RH_OK)
    { free(host); fail(r, "failed to load template file"); return; }

    rh_buf base_req;
    if (rh_fuzz_apply(&tmpl, marker, "baseline", 8, &base_req) != RH_OK)
    { free(host); rh_buf_free(&tmpl); fail(r, "failed to build baseline"); return; }

    rh_buf base_resp; rh_timing base_tm;
    net_begin(r);
    rh_err be = rh_raw_send_and_dump(host, port, use_tls, insecure, &base_req, &base_resp, &base_tm);
    net_end(r);
    int base_status = be == RH_OK ? peek_status_code(&base_resp) : -1;
    size_t base_len = be == RH_OK ? base_resp.len : 0;
    double base_ttfb = be == RH_OK ? base_tm.ttfb_ms : -1.0;

    buf_printf(&r->response, "=== baseline (marker replaced with neutral placeholder) ===\n");
    if (be != RH_OK)
        buf_printf(&r->response, "baseline FAILED: %s - comparisons meaningless\n\n",
                   rh_strerror(be));
    else
        buf_printf(&r->response, "status=%d len=%zu TTFB=%.1fms total=%.1fms\n\n",
                   base_status, base_len, base_tm.ttfb_ms, base_tm.total_ms);
    if (be == RH_OK) rh_buf_free(&base_resp);
    rh_buf_free(&base_req);

    const rh_fuzz_payload *pl = NULL;
    size_t n = rh_fuzz_default_payloads(&pl);
    buf_printf(&r->response, "%-20s %8s %10s %10s %10s  %s\n",
               "MUTATION", "STATUS", "LEN", "TTFB(ms)", "TOTAL(ms)", "FLAGS");

    size_t anomalies = 0;
    for (size_t i = 0; i < n; i++)
    {
        rh_buf mut;
        if (rh_fuzz_apply(&tmpl, marker, pl[i].data, pl[i].len, &mut) != RH_OK)
        {
            buf_printf(&r->response, "%-20s (build failed)\n", pl[i].label);
            continue;
        }
        rh_buf resp; rh_timing tm;
        net_begin(r);   /* also publishes progress: the log fills live */
        rh_err se = rh_raw_send_and_dump(host, port, use_tls, insecure, &mut, &resp, &tm);
        net_end(r);
        int status = se == RH_OK ? peek_status_code(&resp) : -1;
        size_t len = se == RH_OK ? resp.len : 0;
        double ttfb = se == RH_OK ? tm.ttfb_ms : -1.0;
        double total = se == RH_OK ? tm.total_ms : -1.0;

        int status_diff = se == RH_OK && status != base_status;
        long ld = (long)len - (long)base_len;
        size_t lthr = base_len / 10 > 50 ? base_len / 10 : 50;
        int len_diff = se == RH_OK && (size_t)(ld < 0 ? -ld : ld) > lthr;
        int tim_anom = se == RH_OK && be == RH_OK && ttfb > base_ttfb * 3.0 + 200.0;
        int anom = se != RH_OK || status_diff || len_diff || tim_anom;

        char flags[80]; flags[0] = '\0';
        if (se != RH_OK) strcat(flags, "[send-failed]");
        if (status_diff) strcat(flags, "[status]");
        if (len_diff) strcat(flags, "[length]");
        if (tim_anom) strcat(flags, "[timing]");

        if (se == RH_OK)
            buf_printf(&r->response, "%-20s %8d %10zu %10.1f %10.1f  %s\n",
                       pl[i].label, status, len, ttfb, total, flags);
        else
            buf_printf(&r->response, "%-20s %8s %10s %10s %10s  %s(%s)\n",
                       pl[i].label, "-", "-", "-", "-", flags, rh_strerror(se));

        if (anom) anomalies++;
        if (se == RH_OK) rh_buf_free(&resp);
        rh_buf_free(&mut);
    }

    buf_printf(&r->response, "\n%zu/%zu mutations flagged\n", anomalies, n);
    snprintf(r->status, sizeof(r->status), "%zu/%zu mutations flagged", anomalies, n);
    free(host);
    rh_buf_free(&tmpl);
}

static void run_scan(rh_tui_result *r, const rh_tui_config *c)
{
    r->layout = RH_LAYOUT_LOG;
    int insecure = cfg_toggle(c, RH_F_INSECURE);
    int conc = (int)cfg_long(c, RH_F_CONC, 1);
    const char *outmode = cfg_choice(c, RH_F_OUTPUT);
    int json = outmode && strcmp(outmode, "json") == 0;

    rh_buf file;
    if (rh_raw_load_file(cfg_str(c, RH_F_SCANFILE), 0, &file) != RH_OK)
    { fail(r, "failed to read scan file"); return; }

    char **urls = NULL; size_t count = 0, cap = 0;
    size_t i = 0;
    while (i < file.len)
    {
        size_t s = i;
        while (i < file.len && file.data[i] != '\n') i++;
        size_t e = i;
        if (i < file.len) i++;
        while (s < e && (file.data[s] == ' ' || file.data[s] == '\t' || file.data[s] == '\r')) s++;
        while (e > s && (file.data[e-1] == ' ' || file.data[e-1] == '\t' || file.data[e-1] == '\r')) e--;
        if (e == s || file.data[s] == '#') continue;
        size_t ln = e - s;
        char *line = malloc(ln + 1);
        if (!line) break;
        memcpy(line, file.data + s, ln); line[ln] = '\0';
        if (count == cap)
        {
            size_t nc = cap ? cap * 2 : 8;
            char **na = realloc(urls, nc * sizeof(*urls));
            if (!na) { free(line); break; }
            urls = na; cap = nc;
        }
        urls[count++] = line;
    }
    rh_buf_free(&file);

    if (count == 0) { free(urls); fail(r, "scan file has no targets"); return; }

    rh_scan_result *res = calloc(count, sizeof(*res));
    if (!res) { for (size_t k = 0; k < count; k++) free(urls[k]); free(urls); fail(r, "out of memory"); return; }

    net_begin(r);
    rh_err e = rh_scan_run(urls, count, insecure, conc, res);
    net_end(r);
    if (e != RH_OK)
    {
        free(res);
        for (size_t k = 0; k < count; k++) free(urls[k]);
        free(urls);
        fail(r, rh_strerror(e));
        return;
    }

    if (!json)
        buf_printf(&r->response, "%-40s %8s %10s %10s %10s\n",
                   "URL", "STATUS", "LEN", "TTFB(ms)", "TOTAL(ms)");
    if (json) rh_buf_append(&r->response, "[", 1);

    size_t ok = 0;
    for (size_t k = 0; k < count; k++)
    {
        rh_scan_result *rr = &res[k];
        if (rr->err == RH_OK) ok++;
        if (json)
        {
            if (k) rh_buf_append(&r->response, ",", 1);
            if (rr->err == RH_OK)
                buf_printf(&r->response,
                           "{\"url\":\"%s\",\"status\":%d,\"len\":%zu,\"ttfb_ms\":%.1f,\"total_ms\":%.1f}",
                           rr->url, rr->status, rr->body_len, rr->ttfb_ms, rr->total_ms);
            else
                buf_printf(&r->response, "{\"url\":\"%s\",\"error\":\"%s\"}", rr->url,
                           rh_strerror(rr->err));
        }
        else if (rr->err == RH_OK)
            buf_printf(&r->response, "%-40s %8d %10zu %10.1f %10.1f\n",
                       rr->url, rr->status, rr->body_len, rr->ttfb_ms, rr->total_ms);
        else
            buf_printf(&r->response, "%-40s %8s %10s %10s %10s  (%s)\n",
                       rr->url, "-", "-", "-", "-", rh_strerror(rr->err));
    }
    if (json) rh_buf_append(&r->response, "]\n", 2);

    snprintf(r->status, sizeof(r->status), "%zu/%zu targets OK", ok, count);
    free(res);
    for (size_t k = 0; k < count; k++) free(urls[k]);
    free(urls);
}

/* ---- HTTP/2 client + downgrade smuggling ---- */

/* Appends "  name: value\n" with control bytes shown as \xNN (so an injected
 * CR/LF is visible in the request pane, not acting on the terminal). */
static void h2_field_into(rh_buf *b, const char *name, size_t nl, const char *val, size_t vl)
{
    rh_buf_append(b, "  ", 2);
    for (size_t i = 0; i < nl; i++)
    {
        unsigned char ch = (unsigned char)name[i];
        if (ch < 0x20 || ch == 0x7f) buf_printf(b, "\\x%02x", ch);
        else rh_buf_append(b, &name[i], 1);
    }
    rh_buf_append(b, ": ", 2);
    for (size_t i = 0; i < vl; i++)
    {
        unsigned char ch = (unsigned char)val[i];
        if (ch < 0x20 || ch == 0x7f) buf_printf(b, "\\x%02x", ch);
        else rh_buf_append(b, &val[i], 1);
    }
    rh_buf_append(b, "\n", 1);
}

/* Connects + (for TLS) negotiates ALPN h2. On ALPN mismatch, notes it into
 * `warn` but proceeds. Returns RH_OK with *t ready, or an error. */
static rh_err h2_connect(const char *host, uint16_t port, int h2c, int insecure,
                         rh_transport *t, char *warn, size_t warncap)
{
    int fd = -1;
    rh_err e = rh_tcp_connect(host, port, &fd);
    if (e != RH_OK) return e;

    if (h2c)
    {
        e = rh_transport_tcp_init(t, fd);
        if (e != RH_OK) { close(fd); return e; }
        return RH_OK;
    }

    char neg[16] = {0};
    e = rh_transport_tls_init_ex(t, fd, host, insecure, "h2", neg, sizeof(neg));
    if (e != RH_OK) { close(fd); return e; }
    if (strcmp(neg, "h2") != 0 && warn && warncap)
        snprintf(warn, warncap, " (ALPN got '%s', not h2)", neg[0] ? neg : "nothing");
    return RH_OK;
}

static void run_h2(rh_tui_result *r, const rh_tui_config *c, int is_smuggle)
{
    r->layout = RH_LAYOUT_SPLIT;

    const char *target = cfg_str(c, RH_F_TARGET);
    char *host = NULL; uint16_t port = 0;
    if (rh_raw_parse_target(target, &host, &port) != RH_OK) { fail(r, "invalid target host:port"); return; }

    int h2c      = cfg_toggle(c, RH_F_H2C);
    int insecure = cfg_toggle(c, RH_F_INSECURE);
    const char *smhost = cfg_str(c, RH_F_SMUGHOST);
    const char *authority = (smhost && *smhost) ? smhost : host;
    const char *scheme = h2c ? "http" : "https";
    const char *path_in = cfg_str(c, RH_F_PATH);
    const char *path = (path_in && *path_in) ? path_in : "/";
    const char *method_in = cfg_str(c, RH_F_METHOD);

    /* smuggle preset fields + body (if any) */
    rh_h2_smuggle sm;
    int have_sm = 0;
    const void *body = NULL; size_t body_len = 0;
    const char *method = (method_in && *method_in) ? method_in : NULL;

    if (is_smuggle)
    {
        rh_h2_smuggle_technique tech;
        if (rh_h2_smuggle_parse(cfg_choice(c, RH_F_H2TECH), &tech) != RH_OK)
        { free(host); fail(r, "unknown H2 technique"); return; }
        if (rh_h2_smuggle_build(tech, cfg_str(c, RH_F_SMUGGLED), cfg_long(c, RH_F_CL1, -1), &sm) != RH_OK)
        { free(host); fail(r, "failed to build H2 smuggle payload"); return; }
        have_sm = 1;
        if (sm.have_body) { body = sm.body.data; body_len = sm.body.len; }
        if (!method) method = (tech == RH_H2_CRLF) ? "GET" : "POST";
    }
    else
    {
        const char *b = cfg_str(c, RH_F_BODY);
        if (b && *b) { body = b; body_len = strlen(b); }
    }
    if (!method) method = (body_len > 0) ? "POST" : "GET";

    /* user headers (H2 client mode has a Headers field; split on " | ", first ':') */
    rh_h2_field user[64]; size_t uc = 0;
    char hbuf[RH_TUI_VAL_MAX];
    snprintf(hbuf, sizeof(hbuf), "%s", cfg_str(c, RH_F_HEADERS));
    char *p = hbuf;
    while (*p && uc < 64)
    {
        char *sep = strstr(p, " | ");
        char *tok = p;
        if (sep) { *sep = '\0'; p = sep + 3; } else p += strlen(p);
        while (*tok == ' ') tok++;
        if (!*tok) continue;
        char *colon = strchr(tok, ':');
        if (!colon) continue;
        *colon = '\0';
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        user[uc].name = tok; user[uc].name_len = strlen(tok);
        user[uc].value = val; user[uc].value_len = strlen(val);
        uc++;
    }

    /* assemble field list: smuggle preset first, then user headers */
    size_t fc = (have_sm ? sm.field_count : 0) + uc;
    rh_h2_field *fields = fc ? calloc(fc, sizeof(*fields)) : NULL;
    if (fc && !fields) { if (have_sm) rh_h2_smuggle_free(&sm); free(host); fail(r, "out of memory"); return; }
    size_t k = 0;
    if (have_sm) for (size_t j = 0; j < sm.field_count; j++) fields[k++] = sm.fields[j];
    for (size_t j = 0; j < uc; j++) fields[k++] = user[j];

    /* request pane: the decoded intent we are about to HPACK-encode */
    buf_printf(&r->request, "--- HTTP/2 %s %s -> %s:%u%s ---\n", method, path, host, port,
               h2c ? " (h2c)" : " (TLS)");
    h2_field_into(&r->request, ":method", 7, method, strlen(method));
    h2_field_into(&r->request, ":scheme", 7, scheme, strlen(scheme));
    h2_field_into(&r->request, ":authority", 10, authority, strlen(authority));
    h2_field_into(&r->request, ":path", 5, path, strlen(path));
    for (size_t j = 0; j < fc; j++)
        h2_field_into(&r->request, fields[j].name, fields[j].name_len,
                      fields[j].value ? fields[j].value : "", fields[j].value_len);
    if (body_len) buf_printf(&r->request, "  [DATA body: %zu bytes]\n", body_len);

    rh_h2_request req = {
        .method = method, .scheme = scheme, .authority = authority, .path = path,
        .headers = fields, .header_count = fc,
        .body = (const unsigned char *)body, .body_len = body_len,
    };

    char warn[64] = {0};
    rh_transport t;
    net_begin(r);
    rh_err e = h2_connect(host, port, h2c, insecure, &t, warn, sizeof(warn));
    net_end(r);
    if (e != RH_OK)
    {
        free(fields);
        if (have_sm) rh_h2_smuggle_free(&sm);
        free(host);
        fail(r, rh_strerror(e));
        return;
    }

    rh_h2_response resp;
    net_begin(r);
    e = rh_h2_send(&t, &req, &resp);
    t.close(&t);
    net_end(r);
    free(fields);
    if (have_sm) rh_h2_smuggle_free(&sm);
    free(host);

    if (e != RH_OK) { fail(r, rh_strerror(e)); return; }

    if (resp.frame_log.len)
    {
        buf_printf(&r->response, "--- frames ---\n");
        rh_buf_append(&r->response, resp.frame_log.data, resp.frame_log.len);
        buf_printf(&r->response, "--- response ---\n");
    }
    if (resp.status >= 0) buf_printf(&r->response, ":status %d\n", resp.status);
    if (resp.headers_text.len) rh_buf_append(&r->response, resp.headers_text.data, resp.headers_text.len);
    if (resp.body.len)
    {
        rh_buf_append(&r->response, "\n", 1);
        rh_buf_append(&r->response, resp.body.data, resp.body.len);
    }

    snprintf(r->status, sizeof(r->status), "status %d  |  %zu body bytes%s%s%s",
             resp.status, resp.body.len,
             resp.got_goaway ? "  |  GOAWAY" : "", resp.got_rst ? "  |  RST_STREAM" : "", warn);
    rh_h2_response_free(&resp);
}

/* ---- worker thread ---- */

typedef struct
{
    rh_tui_result *r;
    rh_tui_config cfg;
} rh_worker_arg;

static void *worker_main(void *arg_)
{
    rh_worker_arg *arg = arg_;
    rh_tui_result *r = arg->r;

    pthread_mutex_lock(&r->lock);

    snprintf(r->status, sizeof(r->status), "running...");

    rh_err ge = read_net_config(&arg->cfg, &r->net);
    rh_socket_set_thread_config(&r->net);
    if (ge != RH_OK)
    {
        fail(r, "invalid proxy host:port");
    }
    else
    {
        switch (arg->cfg.mode)
        {
        case RH_MODE_NORMAL:  run_normal(r, &arg->cfg); break;
        case RH_MODE_RAW:     run_raw_or_smuggle(r, &arg->cfg, 0); break;
        case RH_MODE_SMUGGLE: run_raw_or_smuggle(r, &arg->cfg, 1); break;
        case RH_MODE_FUZZ:    run_fuzz(r, &arg->cfg); break;
        case RH_MODE_SCAN:    run_scan(r, &arg->cfg); break;
        case RH_MODE_H2:        run_h2(r, &arg->cfg, 0); break;
        case RH_MODE_H2SMUGGLE: run_h2(r, &arg->cfg, 1); break;
        default: fail(r, "unknown mode"); break;
        }
    }

    r->done = 1;
    pthread_mutex_unlock(&r->lock);
    free(arg);
    return NULL;
}

int rh_tui_exec_start(rh_tui_result *r, const rh_tui_config *cfg, pthread_t *out_thread)
{
    rh_worker_arg *arg = malloc(sizeof(*arg));
    if (!arg) return -1;
    arg->r = r;
    arg->cfg = *cfg;   /* private copy */

    pthread_mutex_lock(&r->lock);
    r->started = 1;
    r->done = 0;
    r->rc = 0;
    r->request.len = 0;
    r->response.len = 0;
    r->status[0] = '\0';
    r->can_resend = 0;      /* each run re-declares whether its pane is editable */
    /* The UI draws while we run, so it must not see the previous run's view. */
    r->layout = (cfg->mode == RH_MODE_FUZZ || cfg->mode == RH_MODE_SCAN) ? RH_LAYOUT_LOG
                                                                         : RH_LAYOUT_SPLIT;
    snprintf(r->title, sizeof(r->title), "rawhttp | %s", rh_tui_mode_name(cfg->mode));
    pthread_mutex_unlock(&r->lock);

    if (pthread_create(out_thread, NULL, worker_main, arg) != 0)
    {
        free(arg);
        return -1;
    }
    return 0;
}

void rh_tui_exec_join(pthread_t thread)
{
    pthread_join(thread, NULL);
}

/* ---- Repeater-style resend of edited request bytes ---- */

typedef struct
{
    rh_tui_result *r;
    char *bytes;
    size_t len;
} rh_resend_arg;

static void *resend_main(void *arg_)
{
    rh_resend_arg *arg = arg_;
    rh_tui_result *r = arg->r;

    pthread_mutex_lock(&r->lock);
    snprintf(r->status, sizeof(r->status), "resending edited request...");

    rh_buf payload;
    rh_buf_init(&payload, 0);
    rh_buf_append(&payload, arg->bytes, arg->len);

    rh_buf response;
    rh_timing timing;
    rh_socket_set_thread_config(&r->net);   /* same proxy/timeout as the original */
    net_begin(r);   /* resend_* are only written by a run, and none is active */
    rh_err e = rh_raw_send_and_dump(r->resend_host, r->resend_port, r->resend_tls,
                                    r->resend_insecure, &payload, &response, &timing);
    net_end(r);
    rh_buf_free(&payload);

    r->response.len = 0;
    if (e != RH_OK)
    {
        r->rc = 1;
        snprintf(r->status, sizeof(r->status), "resend failed: %s", rh_strerror(e));
    }
    else
    {
        rh_buf_append(&r->response, response.data, response.len);
        if (timing.ttfb_ms < 0.0)
            snprintf(r->status, sizeof(r->status), "resent: %zu bytes received", response.len);
        else
            snprintf(r->status, sizeof(r->status),
                     "resent: %zu bytes received  |  TTFB %.1fms total %.1fms",
                     response.len, timing.ttfb_ms, timing.total_ms);
        rh_buf_free(&response);
    }
    r->done = 1;
    pthread_mutex_unlock(&r->lock);

    free(arg->bytes);
    free(arg);
    return NULL;
}

int rh_tui_exec_resend(rh_tui_result *r, const void *bytes, size_t len, pthread_t *out_thread)
{
    if (!r->can_resend) return -1;
    rh_resend_arg *arg = malloc(sizeof(*arg));
    if (!arg) return -1;
    arg->r = r;
    arg->len = len;
    arg->bytes = malloc(len ? len : 1);
    if (!arg->bytes) { free(arg); return -1; }
    if (len) memcpy(arg->bytes, bytes, len);

    pthread_mutex_lock(&r->lock);
    r->done = 0;
    r->rc = 0;
    r->response.len = 0;
    snprintf(r->status, sizeof(r->status), "resending edited request...");
    pthread_mutex_unlock(&r->lock);

    if (pthread_create(out_thread, NULL, resend_main, arg) != 0)
    {
        free(arg->bytes);
        free(arg);
        return -1;
    }
    return 0;
}
