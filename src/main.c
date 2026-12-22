#define _POSIX_C_SOURCE 200809L

#include <ctype.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include "rawhttp_/buf.h"
#include "rawhttp_/chunked.h"
#include "rawhttp_/client.h"
#include "rawhttp_/error.h"
#include "rawhttp_/fuzz.h"
#include "rawhttp_/h2.h"
#include "rawhttp_/io.h"
#include "rawhttp_/output.h"
#include "rawhttp_/raw.h"
#include "rawhttp_/request.h"
#include "rawhttp_/response.h"
#include "rawhttp_/scan.h"
#include "rawhttp_/smuggle.h"
#include "rawhttp_/csd.h"
#include "rawhttp_/socket.h"
#include "rawhttp_/transport.h"
#include "rawhttp_/url.h"

#ifdef RAWHTTP_TUI
#include "tui/tui.h"
#endif

/* Terminal width for banner sizing: TIOCGWINSZ on stderr, then $COLUMNS,
 * else a sane 80. */
static int term_width(void)
{
    struct winsize ws;
    if (ioctl(STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col > 0)
        return ws.ws_col;
    const char *cols = getenv("COLUMNS");
    if (cols)
    {
        int v = atoi(cols);
        if (v > 0) return v;
    }
    return 80;
}

/*
 * Startup banner on stderr (never stdout - keeps piped/JSON output clean),
 * and only when stderr is an interactive terminal, so redirects and the scan
 * pipeline stay unpolluted. Slanted block letters (a right-lean shear = an
 * italic feel), a teal->blue gradient, and a genuinely italic tagline via the
 * ANSI SGR italic (ESC[3m). Colour honours the NO_COLOR convention; size
 * adapts to the current terminal width.
 */
static void print_banner(void)
{
    if (!isatty(STDERR_FILENO)) return;

    int color = getenv("NO_COLOR") == NULL;
    int w = term_width();

    if (w >= 44)
    {
        /* genuine slanted (italic) figlet letterforms */
        static const char *rows[] = {
            "                        __    __  __      ",
            "   _________ __      __/ /_  / /_/ /_____ ",
            "  / ___/ __ `/ | /| / / __ \\/ __/ __/ __ \\",
            " / /  / /_/ /| |/ |/ / / / / /_/ /_/ /_/ /",
            "/_/   \\__,_/ |__/|__/_/ /_/\\__/\\__/ .___/ ",
            "                                 /_/      ",
        };
        static const int grad[] = {51, 45, 39, 33, 39, 45}; /* 256-colour teal<->blue */
        size_t nrows = sizeof(rows) / sizeof(rows[0]);

        fputc('\n', stderr);
        for (size_t i = 0; i < nrows; i++)
        {
            if (color) fprintf(stderr, "\x1b[1m\x1b[38;5;%dm%s\x1b[0m\n", grad[i], rows[i]);
            else       fprintf(stderr, "%s\n", rows[i]);
        }
        if (color) fputs("\x1b[3;2m        raw-socket HTTP - smuggling/desync toolkit\x1b[0m\n\n", stderr);
        else       fputs("        raw-socket HTTP - smuggling/desync toolkit\n\n", stderr);
    }
    else if (w >= 20)
    {
        if (color) fputs("\n\x1b[1;36m/=\x1b[3m rawhttp \x1b[23m=/\x1b[0m\n"
                         "\x1b[2;3mraw HTTP desync toolkit\x1b[0m\n\n", stderr);
        else       fputs("\n/= rawhttp =/\nraw HTTP desync toolkit\n\n", stderr);
    }
    else
    {
        if (color) fputs("\x1b[1;3;36mrawhttp\x1b[0m\n", stderr);
        else       fputs("rawhttp\n", stderr);
    }

    if (color) fputs("\x1b[2m        Author: Mohamed Emad  <3omdaughh@proton.me>\x1b[0m\n\n", stderr);
    else       fputs("        Author: Mohamed Emad  <3omdaughh@proton.me>\n\n", stderr);
}

static void print_usage(const char *argv0)
{
    fprintf(stderr, 
            "[~] usage: %s [options] http[s]://host[:port]/path\n"
            "           %s --raw FILE --target host:port [options]\n"
            "           %s -T | --tui            launch the interactive TUI (ncurses)\n"
            "  -X,  --method METHOD     HTTP method (default: GET, or POST if -d/--data-file given)\n"
            "  -H   'Name: Value'       add a request header (repeatable)\n"
            "  -d,  --data DATA         request body, literal string\n"
            "       --data-file FILE    request body, read verbatim from FILE\n"
            "       --insecure          skip TLS certificate verification\n"
            "       --output MODE        normal/scan mode output: raw (default) | pretty | json\n"
            "       --timeout MS         connect + per read/write timeout in ms (0 = none; all modes)\n"
            "       --proxy host:port    tunnel every connection through an HTTP CONNECT proxy (Burp)\n"
            "       --timing            report TTFB/total time (all modes - a suspiciously slow\n"
            "                           TTFB can signal a backend hanging on a desynced request.\n"
            "                           In --raw/--smuggle mode, 'total' includes the fixed idle-\n"
            "                           timeout wait for a possible delayed second response, so\n"
            "                           TTFB is the more reliable signal there; in normal mode,\n"
            "                           'total' reflects genuine response completion.)\n"
            "\n"
            "raw mode - sends FILE's bytes verbatim, zero normalization:\n"
            "       --raw FILE          send FILE's bytes exactly as-is (no URL/headers/body flag apply)\n"
            "       --raw2 FILE         optional second payload, sent immediately after on the SAME connection\n"
            "       --target host:port  where to connect (required with --raw)\n"
            "       --crlf              convert lone '\\n' to \"\\r\\n\" before sending (existing \\r\\n untouched)\n"
            "       --tls               use TLS for the raw connection\n"
            "\n"
            "smuggling helper - generates and sends a CL.TE/TE.CL/CL.CL/TE.TE/0.CL/CL.0 payload:\n"
            "       --smuggle TECH      cl.te | te.cl | cl.cl | te.te | 0.cl | cl.0\n"
            "       --target host:port  where to connect (required with --smuggle)\n"
            "       --path PATH         request path (default: /)\n"
            "       --smuggle-host H    Host header value (default: the --target host)\n"
            "       --smuggled TEST     bytes left dangling for the desynced side (default: SMUGGLED)\n"
            "       --cl1 N             override the first Content-Length value\n"
            "       --cl2 N             override CL.CL's second Content-Length value\n"
            "       --te-obfs NAME      te.te only: TE obfuscation to try (default dupe):\n"
            "                           dupe|space-colon|tab|leading-space|vert-tab|bad-value|nl|cr\n"
            "       --probe             send a plain follow-up GET on the same connection after the \n"
            "                           payload - a wrong-looking response to it is what actually\n"
            "                           confirms a desync happend\n"
            "       --probe-path PATH   path for the follow-up GET (implies --probe; default\n"
            "                           /rawhttp-probe). Set to a real path like / for CL.0/0.CL,\n"
            "                           where the smuggled request's response is delivered to it\n"
            "\n"
            "CSD (client-side desync) detector - poison + follow-up on one keep-alive connection,\n"
            "auto-compared against a clean baseline; prints a vulnerable/clean verdict:\n"
            "       --csd               run the CSD detector against a single server\n"
            "       --target host:port  where to connect (required with --csd)\n"
            "       --path PATH         endpoint to poison - one that ignores the body (a redirect,\n"
            "                           static file, 404, ...) yet keeps the connection open (default /)\n"
            "       --smuggle-host H    Host header value (default: the --target host)\n"
            "       --smuggled TEXT     body left to prefix the next request (default: SMUGGLED - an\n"
            "                           inert marker is enough to detect the leak)\n"
            "       --cl1 N             override the Content-Length (N > body length => backend hang;\n"
            "                           use with --timing)\n"
            "       --probe-path PATH   path for the follow-up GET whose response is compared (default /)\n"
            "       --pause MS          pause-based CL.0: split the poison, wait MS for an early\n"
            "                           response (server answering the head before the body = the tell)\n"
            "       --pause-at N        split at byte offset N instead of after the head (needs --pause)\n"
            "       --timing            also print baseline vs poisoned TTFB/total (backend-hang tell)\n"
            "\n"
            "HTTP/2 client - sends one H2 request on stream 1, decodes the response:\n"
            "       --h2                general HTTP/2 client (uses -X/-H/-d/--path/--smuggle-host)\n"
            "       --target host:port  where to connect (required with --h2/--h2smuggle)\n"
            "       --h2c               cleartext h2c prior-knowledge (no TLS/ALPN; default is TLS+ALPN h2)\n"
            "                           headers are sent verbatim - any bytes, incl. CR/LF, pass through\n"
            "\n"
            "HTTP/2 downgrade smuggling - desync an H2 front-end against its HTTP/1.1 back-end:\n"
            "       --h2smuggle TECH    cl | te | crlf | crlfn\n"
            "                             cl   - inject a content-length shorter than the real DATA body\n"
            "                             te   - inject transfer-encoding: chunked (forbidden in H2)\n"
            "                             crlf - embed CR/LF in a header value to split the request\n"
            "                             crlfn - embed CR/LF in a header NAME (values sanitized, names not)\n"
            "       --target host:port  where to connect (required)\n"
            "       --path PATH         request path (default: /)\n"
            "       --smuggle-host H    :authority value (default: the --target host)\n"
            "       --smuggled TEXT     bytes left dangling for the desynced back-end (default: SMUGGLED)\n"
            "       --cl1 N             h2smuggle cl only: override the advertised content-length\n"
            "       --h2c               use cleartext h2c instead of TLS+ALPN\n"
            "\n"
            "fuzzing - replays a mutation corpus against a template, diffs vs baseline:\n"
            "       --fuzz FILE         raw request template containing a marker to mutate\n"
            "       --target host:port  where to connect (required with --fuzz)\n"
            "       --marker STR        text in FILE to replace with each payload (default: FUZZ)\n"
            "                           (built-in corpus: long strings, controls chars, CRLF\n"
            "                           injection, path traversal, and a few other primitives)\n"
            "\n"
            "concurrent scan - fetches many URLs in parallel, one result line each:\n"
            "       --scan-file FILE    file of URLs, one per line (blank lines and '#' comments skipped)\n"
            "       --concurrency N     worker threads (default: 1; clamped to the target count)\n"
            "                           honors --timeout/--proxy/--output (json emits a JSON array)\n",
            argv0, argv0, argv0);
}

/* Splite "Name: value" in place (mutating argv - fine for a short-lived CLI process and
 * standard practice for argv parsing). Trims leading OWS from the value; the name is used
 * as-is, right up to the colon.
 * */

static rh_err parse_header_flag(char *arg, rh_request_header *out)
{
    char *colon = strchr(arg, ':');
    if (!colon) return RH_ERR_PARSE;
    *colon = '\0';
    char *val = colon + 1;
    while (*val == ' ' || *val == '\t') {val++;}
    out->name     = arg;
    out->value    = val;
    return RH_OK;
}

/* Reads a whole file into `out` verbatim (binary-safe - a request body
 * for smuggling/fuzzing purpose may not be text)
 * */

static rh_err read_file_bytes(const char *path, rh_buf *out)
{
    FILE *f = fopen(path, "rb");
    if (!f) return RH_ERR_IO;

    rh_err e = rh_buf_init(out, 0);
    if (e != RH_OK)
    {
        fclose(f);
        return e;
    }
    char chunk[4096];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0)
    {
        e = rh_buf_append(out, chunk, n);
        if (e != RH_OK)
        {
            fclose(f);
            rh_buf_free(out);
            return e;
        }
    }
    if (ferror(f))
    {
        fclose(f);
        rh_buf_free(out);
        return RH_ERR_IO;
    }
    fclose(f);
    return RH_OK;
}

/*
 * Classic 16-bytes-per-line hex + ASCII dump, so raw mode can show exactly what's about to
 * hit the wire (or what came back) before the user has to trust it. 
 * */

static void hex_dump(FILE *out, const char *data, size_t len)
{
    for (size_t i = 0; i < len; i+=16)
    {
        fprintf(out, "%08zx  ", i);
        for (size_t j = 0; j < 16; j++)
        {
            if (i+j < len) fprintf(out, "%02x ", (unsigned char)data[i+j]);
            else fprintf(out, "   ");
            if (j == 7) fprintf(out, " ");
        }
        fprintf(out, " |");
        for (size_t k = 0; k < 16 && i+k < len; k++)
        {
            unsigned char c = (unsigned char)data[i+k];
            fputc((c >= 32 && c < 127) ? (char)c : '.', out);
        }
        fprintf(out, "|\n");
    }
}

/* 
 * entirely separate code path from the normal URL-based flow:
 * no request building, no response parsing, just "send these exact
 * bytes, show me whatever comes back." */

/*
 * Shared by run_raw_mode and run_smuggle_mode: sends either one payload 
 * (rh_raw_send_and_dump) or two back-to-back on one connection
 * (rh_raw_send_sequence) then prints whatever comes back
 * */

static int send_and_report(const char *host, uint16_t port, int use_tls, int insecure, 
                    const rh_buf *payload1, const rh_buf *payload2, int show_timing)
{
    rh_buf response;
    rh_timing timing;
    rh_err err;
    if (payload2)
    {
        rh_buf payloads[2];
        payloads[0] = *payload1;
        payloads[1] = *payload2;
        err = rh_raw_send_sequence(host, port, use_tls, insecure, payloads, 2, &response, &timing);
    }
    else err = rh_raw_send_and_dump(host, port, use_tls, insecure, payload1, &response, &timing);

    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: %s\n", rh_strerror(err));
        return 1;
    }

    if (show_timing)
    {
        if (timing.ttfb_ms < 0.0)
            fprintf(stderr, "--- [~] timing: no response received ---\n");
        else 
            fprintf(stderr, "--- [~] timing: TTFB=%.1fms total=%.1fms ---\n", timing.ttfb_ms,
                    timing.total_ms);
    }

    fprintf(stderr, "--- received %zu bytes ---\n", response.len);
    ssize_t written = write(STDOUT_FILENO, response.data, response.len);
    if (written < 0 || (size_t)written != response.len)
        LOG_ERR("[!] failed to write full response to stdout");
    rh_buf_free(&response);
    return 0;
}

static int run_raw_mode(const char *raw_file, const char *raw_file2, const char *target,
                int convert_crlf, int use_tls, int insecure, int show_timing)
{
    if (!target)
    {
        fprintf(stderr, "[!] error: --raw requires --target host:port\n");
        return 1;
    }

    char *host = NULL; 
    uint16_t port = 0;
    rh_err err = rh_raw_parse_target(target, &host, &port);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: invalid --target '%s': %s\n", target, rh_strerror(err));
        return 1;
    }

    rh_buf payload;
    err = rh_raw_load_file(raw_file, convert_crlf, &payload);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: failed to load --raw file '%s': %s\n", raw_file, 
                rh_strerror(err));
        free(host);
        return 1;
    }

    rh_buf payload2;
    int have_payload2 = 0;
    if (raw_file2)
    {
        err = rh_raw_load_file(raw_file2, convert_crlf, &payload2);
        if (err != RH_OK)
        {
            fprintf(stderr, "[!] error: failed to load --raw2 file '%s': %s\n", raw_file2, 
                    rh_strerror(err));
            free(host);
            rh_buf_free(&payload);
            return 1;
        }
        have_payload2 = 1;
    }

    fprintf(stderr, "--- sending %zu bytes to %s:%u%s ---\n", payload.len, host, port,
            use_tls ? " (TLS)" : "");
    hex_dump(stderr, payload.data, payload.len);
    if (have_payload2)
    {
        fprintf(stderr, "--- then %zu more bytes (--raw), same connection ---\n", payload2.len);
        hex_dump(stderr, payload2.data, payload2.len);
    }

    int rc = send_and_report(host, port, use_tls, insecure, &payload, have_payload2 ? &payload2
                    : NULL, show_timing);
    free(host);
    rh_buf_free(&payload);
    if (have_payload2) rh_buf_free(&payload2);
    return rc;
}

/*
 * builds a CL.TE/TE.CL/CL.CL payload then sends it exactly like raw mode does
 * (same connect/sned/dump-response infrastructure - the only difference from
 * --raw is where the bytes come from).
 * --probe optionally fires a plain follow-up GET on the same connection right
 *  after, which is the actual confirmation technique - a mismatched/wrong-looking
 *  response to the probe is what proves the desync, not anything visible in the 
 *  smuggling payload's own response.
 * */

static int run_smuggle_mode(const char *technique_name, const char *target,
                    const char *path, const char *smuggle_host, const char *smuggled,
                    long cl1, long cl2, const char *te_obfs_name,
                    int probe, const char *probe_path, int use_tls, int insecure, int show_timing)
{
    if (!target)
    {
        fprintf(stderr, "[!] error: --smuggle requires --target host:port\n");
        return 1;
    }

    rh_smuggle_technique technique;
    rh_err err = rh_smuggle_parse_technique(technique_name, &technique);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: unknown --smuggle technique '%s' (want cl.te, te.cl, cl.cl, te.te, 0.cl, cl.0)\n", technique_name);
        return 1;
    }

    rh_te_obfs te_obfs = RH_TE_OBFS_DUPE; /* default; only used by te.te */
    if (te_obfs_name)
    {
        if (technique != RH_SMUGGLE_TE_TE)
        {
            fprintf(stderr, "[!] error: --te-obfs only applies to --smuggle te.te\n");
            return 1;
        }
        if (rh_smuggle_parse_obfs(te_obfs_name, &te_obfs) != RH_OK)
        {
            fprintf(stderr, "[!] error: unknown --te-obfs '%s' (want dupe, space-colon, tab, "
                    "leading-space, vert-tab, bad-value, nl, cr)\n", te_obfs_name);
            return 1;
        }
    }

    char *host                  = NULL;
    uint16_t port               = 0;
    err                         = rh_raw_parse_target(target, &host, &port);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: invalid --target '%s': %s\n", target, rh_strerror(err));
        return 1;
    }

    const char *host_header = smuggle_host ? smuggle_host : host;

    rh_buf payload;
    err = rh_smuggle_build(technique, host_header, path, smuggled, cl1, cl2, te_obfs, &payload);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] failed to build smuggling payload: %s\n", rh_strerror(err));
        free(host);
        return 1;
    }
    
    rh_buf probe_req;
    int have_probe = 0;
    if (probe)
    {
        err = rh_smuggle_build_probe(host_header, probe_path, &probe_req);
        if (err != RH_OK)
        {
            fprintf(stderr, "[!] error: failed to build probe request: %s\n", rh_strerror(err));
            free(host);
            rh_buf_free(&payload);
            return 1;
        }
        have_probe = 1;
    }

    fprintf(stderr, "--- %s payload, sending %zu bytes to %s:%u%s ---\n", technique_name,
            payload.len, host, port, use_tls ? " (TLS)" : "");
    hex_dump(stderr, payload.data, payload.len);
    if (have_probe)
    {
        fprintf(stderr, "--- then a probe request, same connection ---\n");
        hex_dump(stderr, probe_req.data, probe_req.len);
    }

    int rc = send_and_report(host, port, use_tls, insecure, &payload, have_probe ? &probe_req : NULL, show_timing);
    free(host);
    rh_buf_free(&payload);
    if (have_probe) rh_buf_free(&probe_req);

    return rc;
}

/* Byte offset just past the request head ("\r\n\r\n"), or b->len if there is no blank line. */
static size_t head_split_offset(const rh_buf *b)
{
    for (size_t i = 0; i + 4 <= b->len; i++)
        if (b->data[i] == '\r' && b->data[i+1] == '\n' &&
            b->data[i+2] == '\r' && b->data[i+3] == '\n')
            return i + 4;
    return b->len;
}

/*
 * --csd: client-side desync detector. Builds a keep-alive "poison" POST whose body is left to
 * prefix the next request, then runs the browser-style confirmation automatically:
 *   1. baseline - send the plain follow-up GET alone on a clean connection;
 *   2. poisoned - send poison + the same follow-up back-to-back on ONE keep-alive connection.
 * rh_csd_analyze compares the two: if the follow-up's response changed or vanished, the body
 * leaked onto the connection => the endpoint is CSD-vulnerable. Unlike --smuggle this does not
 * just dump bytes for a human to read - it prints a verdict (and the raw poisoned stream).
 *
 * pause_ms >= 0 switches to PAUSE-BASED CL.0: the poison is split (at pause_at bytes, or just after
 * the head when pause_at < 0), part 1 is sent, then we wait pause_ms for an early response - a
 * server that answers the head before the body is the pause-based tell - before sending the rest.
 */
static int run_csd_mode(const char *target, const char *path, const char *smuggle_host,
                        const char *smuggled, long cl1, const char *probe_path,
                        long pause_ms, long pause_at, int use_tls, int insecure, int show_timing)
{
    if (!target)
    {
        fprintf(stderr, "[!] error: --csd requires --target host:port\n");
        return 1;
    }

    if (pause_at >= 0 && pause_ms < 0)
    {
        fprintf(stderr, "[!] error: --pause-at needs --pause MS (the pause duration)\n");
        return 1;
    }

    char *host    = NULL;
    uint16_t port = 0;
    rh_err err    = rh_raw_parse_target(target, &host, &port);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: invalid --target '%s': %s\n", target, rh_strerror(err));
        return 1;
    }

    const char *host_header = smuggle_host ? smuggle_host : host;
    /* CSD confirmation reads the follow-up's OWN response, so it must hit a real path that
     * normally answers (default "/"), not the /rawhttp-probe 404 marker. */
    const char *fup_path = (probe_path && *probe_path) ? probe_path : "/";

    rh_buf poison;
    err = rh_csd_build(host_header, path, smuggled, cl1, &poison);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] failed to build CSD poison request: %s\n", rh_strerror(err));
        free(host);
        return 1;
    }

    rh_buf followup;
    err = rh_smuggle_build_probe(host_header, fup_path, &followup);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: failed to build follow-up request: %s\n", rh_strerror(err));
        rh_buf_free(&poison);
        free(host);
        return 1;
    }

    int pause_mode = pause_ms >= 0;

    fprintf(stderr, "--- CSD%s poison, sending %zu bytes to %s:%u%s ---\n",
            pause_mode ? " (pause-based)" : "", poison.len, host, port, use_tls ? " (TLS)" : "");
    hex_dump(stderr, poison.data, poison.len);
    fprintf(stderr, "--- follow-up (GET %s, same connection) ---\n", fup_path);
    hex_dump(stderr, followup.data, followup.len);

    /* 1. baseline: the follow-up alone, on its own clean connection */
    rh_buf baseline_resp = {0};
    rh_timing baseline_timing = { -1.0, -1.0 };
    rh_err berr = rh_raw_send_and_dump(host, port, use_tls, insecure, &followup, &baseline_resp,
                                       &baseline_timing);
    if (berr != RH_OK)
        fprintf(stderr, "--- [!] baseline follow-up send failed: %s ---\n", rh_strerror(berr));

    rh_buf poisoned_resp = {0};   /* the follow-up's stream (whole poisoned conn, or pause 'final') */
    rh_buf early_resp    = {0};   /* pause mode only: bytes seen DURING the pause */
    rh_timing poisoned_timing = { -1.0, -1.0 };
    rh_csd_report rep;

    if (pause_mode)
    {
        /* 2p. split the poison, send part 1, wait, then send the rest + follow-up */
        size_t split = (pause_at >= 0) ? (size_t)pause_at : head_split_offset(&poison);
        if (split > poison.len) split = poison.len;

        rh_buf part1 = {0}, part2 = {0};
        if (rh_buf_init(&part1, 0) != RH_OK || rh_buf_init(&part2, 0) != RH_OK ||
            rh_buf_append(&part1, poison.data, split) != RH_OK ||
            rh_buf_append(&part2, poison.data + split, poison.len - split) != RH_OK ||
            rh_buf_append(&part2, followup.data, followup.len) != RH_OK)
        {
            fprintf(stderr, "[!] error: out of memory building pause split\n");
            rh_buf_free(&part1); rh_buf_free(&part2);
            rh_buf_free(&baseline_resp); rh_buf_free(&poison); rh_buf_free(&followup);
            free(host);
            return 1;
        }

        fprintf(stderr, "--- split at %zu bytes, pausing %ldms before the rest ---\n",
                split, pause_ms);
        rh_err pperr = rh_raw_send_paused(host, port, use_tls, insecure, &part1, (int)pause_ms,
                                          &part2, &early_resp, &poisoned_resp, &poisoned_timing);
        rh_buf_free(&part1);
        rh_buf_free(&part2);
        if (pperr != RH_OK)
            fprintf(stderr, "--- [!] paused send failed: %s ---\n", rh_strerror(pperr));

        rh_csd_analyze_pause(&early_resp, &baseline_resp, &poisoned_resp, &rep);
    }
    else
    {
        /* 2. poisoned: poison + follow-up back-to-back on one connection */
        rh_buf payloads[2];
        payloads[0] = poison;
        payloads[1] = followup;
        rh_err perr = rh_raw_send_sequence(host, port, use_tls, insecure, payloads, 2,
                                           &poisoned_resp, &poisoned_timing);
        if (perr != RH_OK)
            fprintf(stderr, "--- [!] poisoned sequence send failed: %s ---\n", rh_strerror(perr));

        rh_csd_analyze(&baseline_resp, &poisoned_resp, &rep);
    }

    if (show_timing)
    {
        fprintf(stderr, "--- [~] timing: baseline TTFB=%.1fms total=%.1fms | "
                "poisoned TTFB=%.1fms total=%.1fms ---\n",
                baseline_timing.ttfb_ms, baseline_timing.total_ms,
                poisoned_timing.ttfb_ms, poisoned_timing.total_ms);
    }

    fprintf(stderr, "--- CSD%s verdict: %s ---\n", pause_mode ? " (pause-based)" : "",
            rh_csd_verdict_str(rep.verdict));
    fprintf(stderr, "    baseline: %zu response(s), status %d\n",
            rep.baseline_responses, rep.baseline_status);
    if (pause_mode)
        fprintf(stderr, "    during pause: %zu response(s), status %d\n",
                rep.early_responses, rep.early_status);
    fprintf(stderr, "    %s: %zu response(s), last status %d (clean would be %zu, status %d)\n",
            pause_mode ? "after rest" : "poisoned",
            rep.poisoned_responses, rep.poisoned_last_status,
            rep.baseline_responses + 1, rep.baseline_status);
    if (pause_mode && rep.early_responses >= 1)
        fprintf(stderr, "    the server answered the head BEFORE the body - pause-based CL.0 "
                "desync.\n");
    else if (rep.verdict == RH_CSD_DESYNC)
        fprintf(stderr, "    the follow-up's response changed on the shared connection - the "
                "poison body leaked into it.\n");
    else if (rep.verdict == RH_CSD_INCONCLUSIVE)
        fprintf(stderr, "    no usable responses to compare (hang or connection error); try "
                "--timing, a larger --cl1, or a longer --pause.\n");

    rh_buf_free(&early_resp);
    fprintf(stderr, "--- poisoned stream, %zu bytes ---\n", poisoned_resp.len);
    ssize_t written = write(STDOUT_FILENO, poisoned_resp.data, poisoned_resp.len);
    if (written < 0 || (size_t)written != poisoned_resp.len)
        LOG_ERR("[!] failed to write full poisoned response to stdout");

    rh_buf_free(&baseline_resp);
    rh_buf_free(&poisoned_resp);
    rh_buf_free(&poison);
    rh_buf_free(&followup);
    free(host);
    /* 0 = the run completed; the verdict above carries the finding. Operational failures
     * (bad target, build error) already returned 1 earlier. */
    return 0;
}

/* --- HTTP/2 downgrade smuggling (and a general H2 client) --- */

/*
 * Prints a human-readable view of the H2 request we are about to send - the
 * pseudo-headers plus each regular field, with control bytes shown as \xNN so
 * an injected CR/LF is visible rather than wrecking the terminal.
 */
static void print_h2_field(FILE *fp, const char *name, size_t nl, const char *val, size_t vl)
{
    fprintf(fp, "    ");
    for (size_t i = 0; i < nl; i++)
    {
        unsigned char c = (unsigned char)name[i];
        if (c < 0x20 || c == 0x7f) fprintf(fp, "\\x%02x", c); else fputc(c, fp);
    }
    fprintf(fp, ": ");
    for (size_t i = 0; i < vl; i++)
    {
        unsigned char c = (unsigned char)val[i];
        if (c < 0x20 || c == 0x7f) fprintf(fp, "\\x%02x", c); else fputc(c, fp);
    }
    fputc('\n', fp);
}

static rh_err h2_connect(const char *host, uint16_t port, int h2c, int insecure, rh_transport *t)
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
    if (strcmp(neg, "h2") != 0)
        fprintf(stderr, "[!] warning: server did not negotiate h2 ALPN (got '%s') - "
                        "sending the HTTP/2 preface anyway\n", neg[0] ? neg : "nothing");
    return RH_OK;
}

static void render_h2_response(const rh_h2_response *resp)
{
    fprintf(stderr, "--- frames ---\n%.*s", (int)resp->frame_log.len, resp->frame_log.data);
    if (resp->got_goaway) fprintf(stderr, "[connection GOAWAY, error code %u]\n", resp->error_code);
    if (resp->got_rst)    fprintf(stderr, "[stream RST_STREAM, error code %u]\n", resp->error_code);

    printf("--- response ---\n");
    if (resp->status >= 0) printf(":status %d\n", resp->status);
    printf("%.*s", (int)resp->headers_text.len, resp->headers_text.data);
    if (resp->body.len)
    {
        printf("\n");
        fwrite(resp->body.data, 1, resp->body.len, stdout);
        if (resp->body.len && resp->body.data[resp->body.len - 1] != '\n') printf("\n");
    }
}

/*
 * Runs an HTTP/2 request: either a general client (h2_smuggle == NULL, using -X/-H/-d)
 * or a downgrade-desync preset (h2_smuggle = "cl"|"te"|"crlf"). Both share the same
 * connect-negotiate-send-decode path; the only difference is where the header
 * fields and body come from.
 */
static int run_h2_mode(const char *h2_smuggle, const char *target, const char *path,
                       const char *authority_override, const char *smuggled,
                       const char *method_arg, int h2c, int insecure, long cl1,
                       const rh_request_header *user_headers, size_t user_header_count,
                       const void *body, size_t body_len)
{
    if (!target)
    {
        fprintf(stderr, "[!] error: --h2/--h2smuggle requires --target host:port\n");
        return 1;
    }

    char *host = NULL;
    uint16_t port = 0;
    rh_err err = rh_raw_parse_target(target, &host, &port);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: invalid --target '%s': %s\n", target, rh_strerror(err));
        return 1;
    }

    const char *authority = authority_override ? authority_override : host;
    const char *scheme    = h2c ? "http" : "https";

    /* Build the field list + body: smuggle preset first (if any), then user -H. */
    rh_h2_smuggle sm;
    int have_sm = 0;
    rh_h2_field *fields = NULL;
    size_t field_count = 0;
    const void *req_body = body;
    size_t req_body_len = body_len;
    const char *method = method_arg;

    if (h2_smuggle)
    {
        rh_h2_smuggle_technique tech;
        if (rh_h2_smuggle_parse(h2_smuggle, &tech) != RH_OK)
        {
            fprintf(stderr, "[!] error: unknown --h2smuggle technique '%s' (want cl, te, crlf, crlfn)\n", h2_smuggle);
            free(host);
            return 1;
        }
        err = rh_h2_smuggle_build(tech, smuggled, cl1, &sm);
        if (err != RH_OK)
        {
            fprintf(stderr, "[!] failed to build H2 smuggle payload: %s\n", rh_strerror(err));
            free(host);
            return 1;
        }
        have_sm = 1;
        if (sm.have_body) { req_body = (const unsigned char *)sm.body.data; req_body_len = sm.body.len; }
        if (!method) method = (tech == RH_H2_CRLF || tech == RH_H2_CRLFN) ? "GET" : "POST";
    }
    if (!method) method = "GET";

    field_count = (have_sm ? sm.field_count : 0) + user_header_count;
    if (field_count)
    {
        fields = calloc(field_count, sizeof(*fields));
        if (!fields) { if (have_sm) rh_h2_smuggle_free(&sm); free(host); return 1; }
        size_t k = 0;
        if (have_sm) for (size_t j = 0; j < sm.field_count; j++) fields[k++] = sm.fields[j];
        for (size_t j = 0; j < user_header_count; j++)
            fields[k++] = (rh_h2_field){ user_headers[j].name, strlen(user_headers[j].name),
                                         user_headers[j].value, strlen(user_headers[j].value) };
    }

    rh_h2_request req = {
        .method = method, .scheme = scheme, .authority = authority, .path = path,
        .headers = fields, .header_count = field_count,
        .body = (const unsigned char *)req_body, .body_len = req_body_len,
    };

    fprintf(stderr, "--- HTTP/2 %s request to %s:%u%s ---\n", method, host, port, h2c ? " (h2c)" : " (TLS)");
    print_h2_field(stderr, ":method", 7, method, strlen(method));
    print_h2_field(stderr, ":scheme", 7, scheme, strlen(scheme));
    print_h2_field(stderr, ":authority", 10, authority, strlen(authority));
    print_h2_field(stderr, ":path", 5, path, strlen(path));
    for (size_t j = 0; j < field_count; j++)
        print_h2_field(stderr, fields[j].name, fields[j].name_len, fields[j].value ? fields[j].value : "", fields[j].value_len);
    if (req_body_len) fprintf(stderr, "    [DATA body: %zu bytes]\n", req_body_len);

    rh_transport t;
    err = h2_connect(host, port, h2c, insecure, &t);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] connect/TLS failed: %s\n", rh_strerror(err));
        free(fields);
        if (have_sm) rh_h2_smuggle_free(&sm);
        free(host);
        return 1;
    }

    rh_h2_response resp;
    err = rh_h2_send(&t, &req, &resp);
    t.close(&t);
    free(fields);
    if (have_sm) rh_h2_smuggle_free(&sm);
    free(host);

    if (err != RH_OK)
    {
        fprintf(stderr, "[!] H2 exchange failed: %s\n", rh_strerror(err));
        return 1;
    }

    render_h2_response(&resp);
    rh_h2_response_free(&resp);
    return 0;
}

/*
 * Best-effort peek at a raw response's status code, for fuzz-report purposes only - NOT the
 * real parser (resoponse.c), and deliberately so: this needs to tolerate garbage/partial
 * /non-HTTP responses without erroring, since that's exactly what a fuzzed request migth 
 * provoke. Returns -1 if it doesn't look like a status line at all.
 * */

static int peek_status_code(const rh_buf *response)
{
    if (response->len < 12 || strncmp(response->data, "HTTP/", 5) != 0) return -1;
    size_t i = 5;
    while (i < response->len && response->data[i] != ' ') 
    {
        i++;
    }
    i++; // skip the space
    
    if (i + 3 > response->len) return -1;
    if (!isdigit((unsigned char)response->data[i]) || !isdigit((unsigned char)response->data[i+1])
            || !isdigit((unsigned char)response->data[i+2])) return -1;
    return (response->data[i]-'0')*100 + (response->data[i+1]-'0')*10 + (response->data[i+2]-'0');
}

/* replays the built-in mutation corups against `tmpl` (with `marker` substituted each time),
 * comparing every result to a baseline (the template with marker replaced by a neutral value)
 * and flagging anything thata looks different: status code, response length (beyond a 10%
 * or 50 byte toleraance), or TTFB (beyond 3x baseline + 200ms). These thersholds are heuristics
 * for catching a human's attention, not a verdict - the raw numbers are printed for every 
 * mutation so the user can judge for themselves.
 * */

static int run_fuzz_mode(const char *fuzz_file, const char *target, const char *marker,
                    int convert_crlf, int use_tls, int insecure)
{
    if (!target)
    {
        fprintf(stderr, "[!] error: --fuzz requires --target host:port\n");
        return 1;
    }

    char *host = NULL;
    uint16_t port = 0;
    rh_err err = rh_raw_parse_target(target, &host, &port);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: invalid --target '%s': %s\n", target, rh_strerror(err));
        return 1;
    }

    rh_buf tmpl;
    err = rh_raw_load_file(fuzz_file, convert_crlf, &tmpl);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: failed to load --fuzz file '%s': %s\n", fuzz_file,
                rh_strerror(err));
        free(host);
        return 1;
    }

    rh_buf baseline_req; 
    err = rh_fuzz_apply(&tmpl, marker, "baseline", 8, &baseline_req);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: failed to build baseline request: %s\n", rh_strerror(err));
        free(host);
        rh_buf_free(&tmpl);
        return 1;
    }

    rh_buf baseline_resp;
    rh_timing baseline_timing;
    rh_err baseline_err = 
        rh_raw_send_and_dump(host, port, use_tls, insecure, &baseline_req, &baseline_resp,
                &baseline_timing);
    int baseline_status = baseline_err == RH_OK ? peek_status_code(&baseline_resp) : -1;
    size_t baseline_len = baseline_err == RH_OK ? baseline_resp.len : 0;
    double baseline_ttfb = baseline_err == RH_OK ? baseline_timing.ttfb_ms : -1.0;

    fprintf(stderr, "=== baseline (marker replaced with a neutral placeholder) ===\n");
    if (baseline_err != RH_OK)
    {
        fprintf(stderr, "baseline request failed: %s - mutations will still run, but every\n"
                "comparison against this baseline is meaningless. Fix connectivity\n"
                "first.\n", rh_strerror(baseline_err));
    }
    else 
    {
        fprintf(stderr, "status=%d len=%zu TTFB=%.1fms total=%.1fms\n\n", baseline_status,
                baseline_len, baseline_timing.ttfb_ms, baseline_timing.total_ms);
    }
    if (baseline_err == RH_OK) rh_buf_free(&baseline_resp);
    rh_buf_free(&baseline_req);

    const rh_fuzz_payload *payloads = NULL;
    size_t payload_count = rh_fuzz_default_payloads(&payloads);
    fprintf(stderr, "%-20s %8s %10s %10s %10s  %s\n", "MUTATION", "STATUS", "LEN", "TTFB(ms)",
            "TOTAL(ms)", "FLAGS");

    size_t anomaly_count = 0;
    for (size_t i = 0; i < payload_count; i++)
    {
        rh_buf mutated;
        err = rh_fuzz_apply(&tmpl, marker, payloads[i].data, payloads[i].len, &mutated);
        if (err != RH_OK)
        {
            fprintf(stderr, "%-20s ([!] failed to build mutated request: %s)\n", payloads[i].label,
                    rh_strerror(err));
            continue;
        }

        rh_buf resp;
        rh_timing timing;
        rh_err send_err = 
            rh_raw_send_and_dump(host, port, use_tls, insecure, &mutated, &resp, &timing);
        int status              = send_err == RH_OK ? peek_status_code(&resp) : -1;
        size_t len              = send_err == RH_OK ? resp.len : 0;
        double ttfb             = send_err == RH_OK ? timing.ttfb_ms : -1.0;
        double total            = send_err == RH_OK ? timing.total_ms : -1.0;
        
        int status_differs      = send_err == RH_OK && status != baseline_status;
        long len_diff           = (long)len - (long)baseline_len;
        size_t len_threshold    = baseline_len / 10 > 50 ? baseline_len / 10 : 50;
        int len_differs         = send_err == RH_OK && (size_t)(len_diff < 0 ? -len_diff : len_diff)
            > len_threshold;
        int timing_anomaly      = send_err == RH_OK && baseline_err == RH_OK && ttfb > baseline_ttfb
            *3.0 +200.0;
        int is_anomaly          = send_err != RH_OK || status_differs || len_differs || timing_anomaly;
        
        char flags[80];
        flags[0] = '\0';
        if (send_err != RH_OK) strcat(flags, "[send-failed]");
        if (status_differs) strcat(flags, "[status]");
        if (len_differs) strcat(flags, "[length]");
        if (timing_anomaly) strcat(flags, "[timing]");
        
        if (send_err == RH_OK) 
        {
            fprintf(stderr, "%-20s %8d %10zu %10.1f %10.1f  %s\n", payloads[i].label, status, len,
                    ttfb, total, flags);
        }
        else 
        {
            fprintf(stderr, "%-20s %8s %10s %10s %10s  %s(%s)\n", payloads[i].label, "-", "-",
                    "-", "-", flags, rh_strerror(send_err));
        }

        if (is_anomaly) anomaly_count++;
        if (send_err == RH_OK) rh_buf_free(&resp);
        rh_buf_free(&mutated);
    }

    fprintf(stderr, "\n%zu/%zu mutations flagged (differ from baseline in status, length, or timing)\n",
            anomaly_count, payload_count);
    free(host);
    rh_buf_free(&tmpl);
    return 0;
}

/* --- T4.3b response renderers --- */

static void render_json(const rh_response *resp)
{
    rh_buf j;
    if (rh_buf_init(&j, 256) != RH_OK) return;

    char head[64];
    int hn = snprintf(head, sizeof(head), "{\"status\":%d,\"http_version\":\"%d.%d\",\"reason\":\"",
                      resp->status, resp->http_major, resp->http_minor);
    rh_buf_append(&j, head, (size_t)hn);
    if (resp->reason) rh_json_escape(resp->reason, strlen(resp->reason), &j);
    rh_buf_append(&j, "\",\"headers\":[", 13);

    for (size_t i = 0; i < resp->header_count; i++)
    {
        if (i) rh_buf_append(&j, ",", 1);
        rh_buf_append(&j, "{\"name\":\"", 9);
        rh_json_escape(resp->headers[i].name, strlen(resp->headers[i].name), &j);
        rh_buf_append(&j, "\",\"value\":\"", 11);
        rh_json_escape(resp->headers[i].value, strlen(resp->headers[i].value), &j);
        rh_buf_append(&j, "\"}", 2);
    }

    rh_buf_append(&j, "],\"body_base64\":\"", 17);
    rh_base64_encode(resp->body.data, resp->body.len, &j);
    rh_buf_append(&j, "\"}\n", 3);

    fwrite(j.data, 1, j.len, stdout);
    rh_buf_free(&j);
}

/* Writes the status line + headers, then the body verbatim via write() so
 * embedded NULs/binary bodies pass through unmodified. `pretty` adds
 * human-friendly separators; otherwise it's the plain raw dump. */
static void render_text(const rh_response *resp, int pretty)
{
    if (pretty)
        printf("--- HTTP/%d.%d %d %s (%zu headers) ---\n",
               resp->http_major, resp->http_minor, resp->status,
               resp->reason ? resp->reason : "", resp->header_count);
    else
        printf("HTTP/%d.%d %d %s\n", resp->http_major, resp->http_minor,
               resp->status, resp->reason ? resp->reason : "");

    for (size_t i = 0; i < resp->header_count; i++)
        printf("%s: %s\n", resp->headers[i].name, resp->headers[i].value);

    if (pretty) printf("--- body (%zu bytes) ---\n", resp->body.len);
    else        printf("\n");
    fflush(stdout);

    if (resp->body.len > 0)
    {
        ssize_t w = write(STDOUT_FILENO, resp->body.data, resp->body.len);
        if (w < 0 || (size_t)w != resp->body.len)
            LOG_ERR("[!] failed to write full body to stdout");
    }
}

static void render_response(const rh_response *resp, const char *output_mode)
{
    if (strcmp(output_mode, "json") == 0)        render_json(resp);
    else if (strcmp(output_mode, "pretty") == 0) render_text(resp, 1);
    else                                         render_text(resp, 0);
}

static int run_normal_mode(const char *url_str, const char *method_arg,
                           const rh_request_header *headers, size_t header_count,
                           const void *body, size_t body_len, int insecure,
                           const char *output_mode, int show_timing)
{
    rh_url url;
    rh_err err = rh_url_parse(url_str, &url);
    if (err != RH_OK)
    {
        LOG_ERR("[!] failed to parse '%s': %s", url_str, rh_strerror(err));
        return 1;
    }

    const char *method = method_arg ? method_arg : (body_len > 0 ? "POST" : "GET");

    rh_response resp;
    rh_timing timing;
    err = rh_client_request(&url, method, headers, header_count, body, body_len,
                            insecure, &resp, &timing);
    rh_url_free(&url);
    if (err != RH_OK)
    {
        LOG_ERR("[!] request failed: %s", rh_strerror(err));
        return 1;
    }

    if (show_timing)
    {
        if (timing.ttfb_ms < 0.0)
            fprintf(stderr, "--- [~] timing: no response received ---\n");
        else
            fprintf(stderr, "--- [~] timing: TTFB=%.1fms total=%.1fms ---\n",
                    timing.ttfb_ms, timing.total_ms);
    }

    render_response(&resp, output_mode);
    rh_response_free(&resp);
    return 0;
}

/* --- T4.2 scan mode --- */

/* Reads `path` line by line into a heap array of strdup'd URLs. Blank lines
 * and lines whose first non-space char is '#' are skipped. */
static rh_err parse_scan_file(const char *path, char ***urls_out, size_t *count_out)
{
    rh_buf file;
    rh_err e = rh_raw_load_file(path, 0, &file);
    if (e != RH_OK) return e;

    char **urls = NULL;
    size_t count = 0, cap = 0;

    size_t i = 0;
    while (i < file.len)
    {
        size_t start = i;
        while (i < file.len && file.data[i] != '\n') i++;
        size_t end = i;
        if (i < file.len) i++;

        while (start < end && (file.data[start] == ' ' || file.data[start] == '\t' ||
                               file.data[start] == '\r')) start++;
        while (end > start && (file.data[end-1] == ' ' || file.data[end-1] == '\t' ||
                               file.data[end-1] == '\r')) end--;

        if (end == start || file.data[start] == '#') continue;

        size_t n = end - start;
        char *line = malloc(n + 1);
        if (!line) { e = RH_ERR_MEM; goto fail; }
        memcpy(line, file.data + start, n);
        line[n] = '\0';

        if (count == cap)
        {
            size_t ncap = cap ? cap * 2 : 8;
            char **na = realloc(urls, ncap * sizeof(*urls));
            if (!na) { free(line); e = RH_ERR_MEM; goto fail; }
            urls = na;
            cap = ncap;
        }
        urls[count++] = line;
    }

    rh_buf_free(&file);
    *urls_out = urls;
    *count_out = count;
    return RH_OK;

fail:
    for (size_t k = 0; k < count; k++) free(urls[k]);
    free(urls);
    rh_buf_free(&file);
    return e;
}

static int run_scan_mode(const char *scan_file, int insecure, int concurrency,
                         const char *output_mode)
{
    char **urls = NULL;
    size_t count = 0;
    rh_err err = parse_scan_file(scan_file, &urls, &count);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: failed to read --scan-file '%s': %s\n", scan_file,
                rh_strerror(err));
        return 1;
    }
    if (count == 0)
    {
        fprintf(stderr, "[!] error: --scan-file '%s' has no targets\n", scan_file);
        free(urls);
        return 1;
    }

    rh_scan_result *results = calloc(count, sizeof(*results));
    if (!results)
    {
        fprintf(stderr, "[!] error: out of memory\n");
        for (size_t k = 0; k < count; k++) free(urls[k]);
        free(urls);
        return 1;
    }

    fprintf(stderr, "--- scanning %zu targets, concurrency %d ---\n", count, concurrency);
    err = rh_scan_run(urls, count, insecure, concurrency, results);
    if (err != RH_OK)
    {
        fprintf(stderr, "[!] error: scan failed to start: %s\n", rh_strerror(err));
        free(results);
        for (size_t k = 0; k < count; k++) free(urls[k]);
        free(urls);
        return 1;
    }

    int json = strcmp(output_mode, "json") == 0;
    if (json) printf("[");
    else printf("%-40s %8s %10s %10s %10s\n", "URL", "STATUS", "LEN", "TTFB(ms)", "TOTAL(ms)");

    for (size_t k = 0; k < count; k++)
    {
        rh_scan_result *r = &results[k];
        if (json)
        {
            if (k) printf(",");
            rh_buf esc;
            rh_buf_init(&esc, 0);
            rh_json_escape(r->url, strlen(r->url), &esc);
            if (r->err == RH_OK)
                printf("{\"url\":\"%.*s\",\"status\":%d,\"len\":%zu,\"ttfb_ms\":%.1f,\"total_ms\":%.1f}",
                       (int)esc.len, esc.data, r->status, r->body_len, r->ttfb_ms, r->total_ms);
            else
                printf("{\"url\":\"%.*s\",\"error\":\"%s\"}", (int)esc.len, esc.data,
                       rh_strerror(r->err));
            rh_buf_free(&esc);
        }
        else if (r->err == RH_OK)
            printf("%-40s %8d %10zu %10.1f %10.1f\n", r->url, r->status, r->body_len,
                   r->ttfb_ms, r->total_ms);
        else
            printf("%-40s %8s %10s %10s %10s  (%s)\n", r->url, "-", "-", "-", "-",
                   rh_strerror(r->err));
    }
    if (json) printf("]\n");

    free(results);
    for (size_t k = 0; k < count; k++) free(urls[k]);
    free(urls);
    return 0;
}


signed main(int argc, char** argv)
{
    signal(SIGPIPE, SIG_IGN);

    /* Optional interactive front-end. -T/--tui launches the ncurses TUI and
     * is standalone: it ignores every other flag and never touches the CLI
     * code paths below, so existing behavior is unchanged. */
    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "-T") == 0 || strcmp(argv[i], "--tui") == 0)
        {
#ifdef RAWHTTP_TUI
            return rh_tui_run();
#else
            fprintf(stderr, "[!] this build was compiled without TUI support "
                            "(built with TUI=0); rebuild with the default `make`\n");
            return 1;
#endif
        }
    }

    print_banner();

    int insecure                        = 0;
    const char *url_str                 = NULL;
    const char *method_arg              = NULL;

    const char *raw_file                = NULL;
    const char *raw_file2               = NULL;
    const char *target                  = NULL;
    int convert_crlf                    = 0;
    int use_tls                         = 0;

    const char *smuggle_technique       = NULL;
    const char *smuggle_path            = "/";
    const char *smuggle_host            = NULL;
    const char *smuggled                = "SMUGGLED";
    long cl1                            = -1;
    long cl2                            = -1;
    const char *te_obfs_name            = NULL;
    int probe                           = 0;
    const char *probe_path              = NULL;   /* --probe-path: follow-up GET path (default /rawhttp-probe) */
    int show_timing                     = 0;
    int csd_mode                        = 0;      /* --csd: client-side desync detector */
    long pause_ms                       = -1;     /* --csd --pause MS: pause-based CL.0 (off = -1) */
    long pause_at                       = -1;     /* --csd --pause-at N: split offset (default after head) */

    int h2_client                       = 0;      /* --h2: general HTTP/2 client */
    const char *h2_smuggle              = NULL;   /* --h2smuggle cl|te|crlf */
    int h2c                             = 0;      /* --h2c: cleartext prior-knowledge */

    const char *fuzz_file               = NULL;
    const char *fuzz_marker             = "FUZZ";

    int timeout_ms                      = 0;      /* T4.1: 0 = no timeout */
    const char *proxy_target            = NULL;   /* T4.3c: host:port */
    const char *output_mode             = "raw";  /* T4.3b: raw|pretty|json */
    const char *scan_file               = NULL;   /* T4.2 */
    int concurrency                     = 1;      /* T4.2 */

    rh_request_header *headers          = NULL;
    size_t header_count                 = 0;
    size_t header_cap                   = 0;

    const void *body                    = NULL;
    size_t body_len                     = 0;
    rh_buf data_file_buf;
    int have_data_file_buf              = 0;

    for (int i = 1; i < argc; i++)
    {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0)
        {
            print_usage(argv[0]);
            free(headers);
            return 0;
        }
        else if (strcmp(argv[i], "--insecure") == 0) insecure = 1;
        else if (strcmp(argv[i], "--raw") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            raw_file = argv[++i];
        }
        else if (strcmp(argv[i], "--raw2") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            raw_file2 = argv[++i];
        }
        else if (strcmp(argv[i], "--target") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            target = argv[++i];
        }
        else if (strcmp(argv[i], "--crlf") == 0) convert_crlf = 1;
        else if (strcmp(argv[i], "--tls") == 0) use_tls = 1;
        else if (strcmp(argv[i], "--smuggle") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            smuggle_technique = argv[++i];
        }
        else if (strcmp(argv[i], "--path") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            smuggle_path = argv[++i];
        }
        else if (strcmp(argv[i], "--smuggle-host") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            smuggle_host = argv[++i];
        }
        else if (strcmp(argv[i], "--smuggled") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            smuggled = argv[++i];
        }
        else if (strcmp(argv[i], "--cl1") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            cl1 = strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--cl2") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            cl2 = strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--te-obfs") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            te_obfs_name = argv[++i];
        }
        else if (strcmp(argv[i], "--probe") == 0) probe = 1;
        else if (strcmp(argv[i], "--probe-path") == 0)
        {
            if (i + 1 >= argc) { fprintf(stderr, "[!] error: --probe-path needs a value\n"); return 2; }
            probe_path = argv[++i];
            probe = 1;   /* specifying a path implies --probe */
        }
        else if (strcmp(argv[i], "--csd") == 0) csd_mode = 1;
        else if (strcmp(argv[i], "--pause") == 0)
        {
            if (i+1 >= argc) { print_usage(argv[0]); free(headers); return 1; }
            pause_ms = strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--pause-at") == 0)
        {
            if (i+1 >= argc) { print_usage(argv[0]); free(headers); return 1; }
            pause_at = strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--h2") == 0) h2_client = 1;
        else if (strcmp(argv[i], "--h2c") == 0) h2c = 1;
        else if (strcmp(argv[i], "--h2smuggle") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            h2_smuggle = argv[++i];
        }
        else if (strcmp(argv[i], "--timing") == 0) show_timing = 1;
        else if (strcmp(argv[i], "--fuzz") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            fuzz_file = argv[++i];
        }
        else if (strcmp(argv[i], "--marker") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            fuzz_marker = argv[++i];
        }
        else if (strcmp(argv[i], "--timeout") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            timeout_ms = (int)strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "--proxy") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            proxy_target = argv[++i];
        }
        else if (strcmp(argv[i], "--output") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            output_mode = argv[++i];
            if (strcmp(output_mode, "raw") != 0 && strcmp(output_mode, "pretty") != 0 &&
                strcmp(output_mode, "json") != 0)
            {
                fprintf(stderr, "[!] error: --output must be raw|pretty|json, got '%s'\n", output_mode);
                free(headers);
                return 1;
            }
        }
        else if (strcmp(argv[i], "--scan-file") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            scan_file = argv[++i];
        }
        else if (strcmp(argv[i], "--concurrency") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            concurrency = (int)strtol(argv[++i], NULL, 10);
        }
        else if (strcmp(argv[i], "-X") == 0 || strcmp(argv[i], "--method") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            method_arg = argv[++i];
        }
        else if (strcmp(argv[i], "-H") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            rh_request_header h;
            if (parse_header_flag(argv[++i], &h) != RH_OK)
            {
                fprintf(stderr, "[!] error: -H value must be 'Name: Value', got '%s'\n", argv[i]);
                free(headers);
                return 1;
            }
            if (header_count == header_cap)
            {
                size_t new_cap = header_cap ? header_cap*2 : 4;
                rh_request_header *nh = realloc(headers, new_cap * sizeof(*headers));
                if (!nh)
                {
                    fprintf(stderr, "[!] error: out of memory\n");
                    free(headers);
                    return 1;
                }
                headers = nh;
                header_cap = new_cap;
            }
            headers[header_count++] = h;
        }
        else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--data") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            if (have_data_file_buf)
            {
                rh_buf_free(&data_file_buf);
                have_data_file_buf = 0;
            }
            body = argv[++i];
            body_len = strlen(argv[i]);
        }
        else if (strcmp(argv[i], "--data-file") == 0)
        {
            if (i+1 >= argc)
            {
                print_usage(argv[0]);
                free(headers);
                return 1;
            }
            i++;
            rh_err fe = read_file_bytes(argv[i], &data_file_buf);
            if (fe != RH_OK)
            {
                fprintf(stderr, "[!] error: failed to read --data-file '%s': %s\n", argv[i], rh_strerror(fe));
                free(headers);
                return 1;
            }
            have_data_file_buf = 1;
            body = data_file_buf.data;
            body_len = data_file_buf.len;
        }
        else if (!url_str) url_str = argv[i];
        else 
        {
            print_usage(argv[0]);
            free(headers);
            if (have_data_file_buf) rh_buf_free(&data_file_buf);
            return 1;
        }
    }



    /* T4.1/T4.3c: process-wide connection config, applied before any connect. */
    rh_socket_set_default_timeout(timeout_ms);
    if (proxy_target)
    {
        char *phost = NULL;
        uint16_t pport = 0;
        rh_err pe = rh_raw_parse_target(proxy_target, &phost, &pport);
        if (pe != RH_OK)
        {
            fprintf(stderr, "[!] error: invalid --proxy '%s': %s\n", proxy_target, rh_strerror(pe));
            free(headers);
            if (have_data_file_buf) rh_buf_free(&data_file_buf);
            return 1;
        }
        rh_socket_set_proxy(phost, pport);
        free(phost);
    }

    {
        int mode_count = (raw_file ? 1 : 0) + (smuggle_technique ? 1 : 0) +
                         (fuzz_file ? 1 : 0) + (scan_file ? 1 : 0) +
                         (h2_client ? 1 : 0) + (h2_smuggle ? 1 : 0) + (csd_mode ? 1 : 0);
        if (mode_count > 1)
        {
            fprintf(stderr, "[!] error: --raw, --smuggle, --csd, --fuzz, --scan-file, --h2, --h2smuggle "
                            "are mutually exclusive\n");
            free(headers);
            if (have_data_file_buf) rh_buf_free(&data_file_buf);
            return 1;
        }
    }

    if (h2_client || h2_smuggle)
    {
        int rc = run_h2_mode(h2_smuggle, target, smuggle_path, smuggle_host, smuggled,
                             method_arg, h2c, insecure, cl1, headers, header_count, body, body_len);
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return rc;
    }

    if (raw_file)
    {
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return run_raw_mode(raw_file, raw_file2, target, convert_crlf, use_tls, insecure, show_timing);
    }

    if (smuggle_technique)
    {
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return run_smuggle_mode(smuggle_technique, target, smuggle_path, smuggle_host,
                smuggled, cl1, cl2, te_obfs_name, probe, probe_path, use_tls, insecure, show_timing);
    }

    if (csd_mode)
    {
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return run_csd_mode(target, smuggle_path, smuggle_host, smuggled, cl1, probe_path,
                pause_ms, pause_at, use_tls, insecure, show_timing);
    }

    if (fuzz_file)
    {
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return run_fuzz_mode(fuzz_file, target, fuzz_marker, convert_crlf, use_tls, insecure);
    }

    if (scan_file)
    {
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return run_scan_mode(scan_file, insecure, concurrency, output_mode);
    }

    if (!url_str)
    {
        print_usage(argv[0]);
        free(headers);
        if (have_data_file_buf) rh_buf_free(&data_file_buf);
        return 1;
    }

    int rc = run_normal_mode(url_str, method_arg, headers, header_count, body, body_len,
                             insecure, output_mode, show_timing);
    free(headers);
    if (have_data_file_buf) rh_buf_free(&data_file_buf);
    return rc;
}

