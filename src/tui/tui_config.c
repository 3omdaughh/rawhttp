#include "tui/tui_config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* --- choice tables (match the CLI's accepted values verbatim) --- */
static const char *const choices_output[]  = { "raw", "pretty", "json", NULL };
static const char *const choices_scanout[] = { "raw", "json", NULL };
static const char *const choices_tech[]    = { "cl.te", "te.cl", "cl.cl", "te.te", "0.cl", "cl.0", NULL };
static const char *const choices_obfs[]    = { "dupe", "space-colon", "tab", "leading-space",
                                               "vert-tab", "bad-value", "nl", "cr", NULL };
static const char *const choices_h2tech[]  = { "cl", "te", "crlf", "crlfn", NULL };

static const char *mode_names[RH_MODE_COUNT] = {
    "Normal HTTP Client", "Raw HTTP", "Request Smuggling", "Client-Side Desync",
    "Fuzzing", "Scanning", "HTTP/2 Client", "HTTP/2 Smuggling",
};
static const char *mode_descs[RH_MODE_COUNT] = {
    "Protocol-aware GET/POST with headers, body, proxy and output formats",
    "Send a file's bytes verbatim to host:port - zero normalization",
    "Generate and send a CL.TE/TE.CL/CL.CL/TE.TE/0.CL/CL.0 desync payload",
    "Single-server CSD: poison + follow-up on one keep-alive conn, auto verdict",
    "Replay a mutation corpus against a template, diff vs baseline",
    "Fetch many URLs concurrently, one result line each",
    "Send one HTTP/2 request on stream 1, decode the response (ALPN h2 / h2c)",
    "HTTP/2 -> HTTP/1.1 downgrade desync (H2.CL / H2.TE / H2.CRLF value or name)",
};

const char *rh_tui_mode_name(rh_tui_mode_id m)
{
    return (m >= 0 && m < RH_MODE_COUNT) ? mode_names[m] : "?";
}
const char *rh_tui_mode_desc(rh_tui_mode_id m)
{
    return (m >= 0 && m < RH_MODE_COUNT) ? mode_descs[m] : "";
}

/* --- field builders --- */

static rh_tui_field *push(rh_tui_config *cfg, rh_tui_field_id id, const char *label,
                          rh_fld_kind kind)
{
    rh_tui_field *f = &cfg->fields[cfg->field_count++];
    memset(f, 0, sizeof(*f));
    f->id = id;
    f->label = label;
    f->kind = kind;
    return f;
}

static void set_text(rh_tui_field *f, const char *def)
{
    if (def) snprintf(f->value, sizeof(f->value), "%s", def);
}

static void init_normal(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_URL, "URL", RH_FLD_TEXT);
    f->required = 1; f->hint = "http[s]://host[:port]/path";
    f = push(c, RH_F_METHOD, "Method", RH_FLD_TEXT);
    f->hint = "blank = GET, or POST if body given";
    f = push(c, RH_F_HEADERS, "Headers", RH_FLD_TEXT);
    f->hint = "Name: Value | Name: Value (separate with ' | ')";
    f = push(c, RH_F_BODY, "Body", RH_FLD_TEXT);
    f->hint = "literal request body (-d)";
    f = push(c, RH_F_DATAFILE, "Data file", RH_FLD_FILE);
    f->hint = "body read verbatim from file (--data-file); overrides Body";
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f->hint = "0 = no timeout";
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT);
    f->hint = "host:port HTTP CONNECT tunnel (blank = none)";
    f = push(c, RH_F_OUTPUT, "Output", RH_FLD_CHOICE);
    f->choices = choices_output; f->choice = 0;
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
    f->hint = "--insecure";
}

static void init_raw(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port (both required)";
    f = push(c, RH_F_RAWFILE, "Raw file", RH_FLD_FILE);
    f->required = 1; f->hint = "bytes sent verbatim (--raw)";
    f = push(c, RH_F_RAW2, "Second payload file", RH_FLD_FILE);
    f->hint = "optional, same connection (--raw2)";
    f = push(c, RH_F_CRLF, "CRLF convert", RH_FLD_TOGGLE);
    f->hint = "lone \\n -> \\r\\n (--crlf)";
    f = push(c, RH_F_TLS, "TLS", RH_FLD_TOGGLE); f->hint = "--tls";
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE); f->hint = "--insecure";
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT); f->hint = "host:port (blank = none)";
    f = push(c, RH_F_TIMING, "Timing", RH_FLD_TOGGLE); f->hint = "report TTFB/total (--timing)";
}

static void init_smuggle(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port";
    f = push(c, RH_F_TECH, "Technique", RH_FLD_CHOICE);
    f->choices = choices_tech; f->choice = 0;
    f = push(c, RH_F_PATH, "Path", RH_FLD_TEXT); set_text(f, "/");
    f = push(c, RH_F_SMUGHOST, "Smuggle Host", RH_FLD_TEXT);
    f->hint = "Host header (blank = target host)";
    f = push(c, RH_F_SMUGGLED, "Smuggled payload", RH_FLD_MULTILINE); set_text(f, "SMUGGLED");
    f->required = 1; f->hint = "Enter: open the payload composer";
    f = push(c, RH_F_CL1, "CL1 override", RH_FLD_NUMBER);
    f->hint = "blank = auto (-1)";
    f = push(c, RH_F_CL2, "CL2 override", RH_FLD_NUMBER);
    f->hint = "cl.cl only; blank = auto";
    f = push(c, RH_F_TEOBFS, "TE obfuscation", RH_FLD_CHOICE);
    f->choices = choices_obfs; f->choice = 0; f->hint = "te.te only";
    f = push(c, RH_F_PROBE, "Probe", RH_FLD_TOGGLE);
    f->hint = "follow-up GET on same connection (--probe)";
    f = push(c, RH_F_PROBEPATH, "Probe path", RH_FLD_TEXT); set_text(f, "/rawhttp-probe");
    f->hint = "follow-up GET path; set / for CL.0/0.CL to read the smuggled response";
    f = push(c, RH_F_TLS, "TLS", RH_FLD_TOGGLE);
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMING, "Timing", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT);
}

static void init_csd(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port";
    f = push(c, RH_F_PATH, "Path", RH_FLD_TEXT); set_text(f, "/");
    f->hint = "endpoint that ignores the body yet keeps the conn open";
    f = push(c, RH_F_SMUGHOST, "Smuggle Host", RH_FLD_TEXT);
    f->hint = "Host header (blank = target host)";
    f = push(c, RH_F_SMUGGLED, "Smuggled payload", RH_FLD_MULTILINE); set_text(f, "SMUGGLED");
    f->required = 1; f->hint = "Enter: open the payload composer (inert marker detects the leak)";
    f = push(c, RH_F_CL1, "CL override", RH_FLD_NUMBER);
    f->hint = "blank = body length; larger = backend-hang (use Timing)";
    f = push(c, RH_F_PROBEPATH, "Probe path", RH_FLD_TEXT); set_text(f, "/");
    f->hint = "follow-up GET path whose response is compared";
    f = push(c, RH_F_PAUSE, "Pause (ms)", RH_FLD_NUMBER);
    f->hint = "pause-based CL.0: split + wait for an early response (blank = off)";
    f = push(c, RH_F_PAUSEAT, "Pause at (byte)", RH_FLD_NUMBER);
    f->hint = "split offset; blank = after head (needs Pause)";
    f = push(c, RH_F_TLS, "TLS", RH_FLD_TOGGLE);
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMING, "Timing", RH_FLD_TOGGLE); f->hint = "baseline vs poisoned TTFB/total";
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT); f->hint = "host:port (blank = none)";
}

static void init_fuzz(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port";
    f = push(c, RH_F_FUZZFILE, "Template file", RH_FLD_FILE);
    f->required = 1; f->hint = "raw request with a marker (--fuzz)";
    f = push(c, RH_F_MARKER, "Marker", RH_FLD_TEXT); set_text(f, "FUZZ");
    f->required = 1;
    f = push(c, RH_F_CRLF, "CRLF convert", RH_FLD_TOGGLE);
    f = push(c, RH_F_TLS, "TLS", RH_FLD_TOGGLE);
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT);
}

static void init_scan(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_SCANFILE, "Scan file", RH_FLD_FILE);
    f->required = 1; f->hint = "one URL per line (--scan-file)";
    f = push(c, RH_F_CONC, "Concurrency", RH_FLD_NUMBER); set_text(f, "1");
    f->required = 1; f->hint = "worker threads";
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT);
    f = push(c, RH_F_OUTPUT, "Output", RH_FLD_CHOICE);
    f->choices = choices_scanout; f->choice = 0;
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
}

static void init_h2(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port";
    f = push(c, RH_F_PATH, "Path", RH_FLD_TEXT); set_text(f, "/");
    f->hint = ":path";
    f = push(c, RH_F_SMUGHOST, "Authority", RH_FLD_TEXT);
    f->hint = ":authority (blank = target host)";
    f = push(c, RH_F_METHOD, "Method", RH_FLD_TEXT);
    f->hint = "blank = GET (or POST if body given)";
    f = push(c, RH_F_HEADERS, "Headers", RH_FLD_TEXT);
    f->hint = "Name: Value | Name: Value - sent verbatim (any bytes)";
    f = push(c, RH_F_BODY, "Body", RH_FLD_TEXT);
    f->hint = "literal DATA body (-d)";
    f = push(c, RH_F_H2C, "Cleartext h2c", RH_FLD_TOGGLE);
    f->hint = "prior-knowledge h2c, no TLS (--h2c)";
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE); f->hint = "--insecure";
    f = push(c, RH_F_TIMING, "Timing", RH_FLD_TOGGLE); f->hint = "report TTFB/total";
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT); f->hint = "host:port (blank = none)";
}

static void init_h2smuggle(rh_tui_config *c)
{
    rh_tui_field *f;
    f = push(c, RH_F_TARGET, "Target", RH_FLD_TEXT);
    f->required = 1; f->hint = "host:port";
    f = push(c, RH_F_H2TECH, "Technique", RH_FLD_CHOICE);
    f->choices = choices_h2tech; f->choice = 0; f->hint = "cl | te | crlf | crlfn";
    f = push(c, RH_F_PATH, "Path", RH_FLD_TEXT); set_text(f, "/");
    f = push(c, RH_F_SMUGHOST, "Authority", RH_FLD_TEXT);
    f->hint = ":authority (blank = target host)";
    f = push(c, RH_F_SMUGGLED, "Smuggled payload", RH_FLD_MULTILINE); set_text(f, "SMUGGLED");
    f->required = 1; f->hint = "Enter: open the payload composer";
    f = push(c, RH_F_CL1, "CL override", RH_FLD_NUMBER);
    f->hint = "cl only; blank = body_len-1";
    f = push(c, RH_F_METHOD, "Method", RH_FLD_TEXT);
    f->hint = "blank = POST (cl/te) or GET (crlf/crlfn); set HEAD for tunnelling";
    f = push(c, RH_F_H2C, "Cleartext h2c", RH_FLD_TOGGLE); f->hint = "--h2c";
    f = push(c, RH_F_INSECURE, "Skip TLS verify", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMING, "Timing", RH_FLD_TOGGLE);
    f = push(c, RH_F_TIMEOUT, "Timeout (ms)", RH_FLD_NUMBER); set_text(f, "0");
    f = push(c, RH_F_PROXY, "Proxy", RH_FLD_TEXT);
}

void rh_tui_config_init(rh_tui_config *cfg, rh_tui_mode_id mode)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->mode = mode;
    switch (mode)
    {
    case RH_MODE_NORMAL:  init_normal(cfg);  break;
    case RH_MODE_RAW:     init_raw(cfg);     break;
    case RH_MODE_SMUGGLE: init_smuggle(cfg); break;
    case RH_MODE_CSD:     init_csd(cfg);     break;
    case RH_MODE_FUZZ:    init_fuzz(cfg);    break;
    case RH_MODE_SCAN:    init_scan(cfg);    break;
    case RH_MODE_H2:        init_h2(cfg);        break;
    case RH_MODE_H2SMUGGLE: init_h2smuggle(cfg); break;
    default: break;
    }
}

rh_tui_field *rh_tui_config_find(rh_tui_config *cfg, rh_tui_field_id id)
{
    for (size_t i = 0; i < cfg->field_count; i++)
        if (cfg->fields[i].id == id) return &cfg->fields[i];
    return NULL;
}
const rh_tui_field *rh_tui_config_find_c(const rh_tui_config *cfg, rh_tui_field_id id)
{
    for (size_t i = 0; i < cfg->field_count; i++)
        if (cfg->fields[i].id == id) return &cfg->fields[i];
    return NULL;
}

size_t rh_tui_field_choice_count(const rh_tui_field *f)
{
    if (f->kind != RH_FLD_CHOICE || !f->choices) return 0;
    size_t n = 0;
    while (f->choices[n]) n++;
    return n;
}

static int is_valid_number(const char *s, int allow_empty)
{
    if (!s || !*s) return allow_empty;
    char *end = NULL;
    (void)strtol(s, &end, 10);
    return end && *end == '\0' && end != s;
}

int rh_tui_config_validate(const rh_tui_config *cfg, char *errbuf, size_t errcap)
{
    if (errcap) errbuf[0] = '\0';

    for (size_t i = 0; i < cfg->field_count; i++)
    {
        const rh_tui_field *f = &cfg->fields[i];
        if (f->kind == RH_FLD_TEXT || f->kind == RH_FLD_FILE || f->kind == RH_FLD_MULTILINE)
        {
            if (f->required && f->value[0] == '\0')
            {
                snprintf(errbuf, errcap, "'%s' is required", f->label);
                return 0;
            }
        }
        else if (f->kind == RH_FLD_NUMBER)
        {
            if (!is_valid_number(f->value, !f->required))
            {
                snprintf(errbuf, errcap, "'%s' must be a number", f->label);
                return 0;
            }
        }
    }
    return 1;
}
