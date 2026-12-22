#include "rawhttp_/csd.h"

#include <stdio.h>
#include <string.h>

#define RH_APPEND_LIT(out, lit)                                 \
    do                                                          \
    {                                                           \
        rh_err _e = rh_buf_append((out), (lit), sizeof(lit)-1); \
        if (_e != RH_OK) return _e;                             \
    } while (0)

#define RH_APPEND_STR(out, str)                               \
    do                                                        \
    {                                                         \
        rh_err _e = rh_buf_append((out), (str), strlen(str)); \
        if (_e != RH_OK) return _e;                           \
    } while (0)

static rh_err append_uint(rh_buf *out, unsigned long long v)
{
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%llu", v);
    if (n < 0 || (size_t)n >= sizeof(buf)) return RH_ERR_INVAL;
    return rh_buf_append(out, buf, (size_t)n);
}

rh_err rh_csd_build(const char *host_header, const char *path, const char *smuggled,
                    long cl_override, rh_buf *out)
{
    if (!host_header || !path || !smuggled || !*smuggled || !out) return RH_ERR_INVAL;

    rh_err e = rh_buf_init(out, 0);
    if (e != RH_OK) return e;

    unsigned long long cl = cl_override >= 0 ? (unsigned long long)cl_override
                                             : (unsigned long long)strlen(smuggled);

    RH_APPEND_LIT(out, "POST ");
    RH_APPEND_STR(out, path);
    RH_APPEND_LIT(out, " HTTP/1.1\r\nHost: ");
    RH_APPEND_STR(out, host_header);
    RH_APPEND_LIT(out, "\r\nConnection: keep-alive\r\nContent-Length: ");

    e = append_uint(out, cl);
    if (e != RH_OK) { rh_buf_free(out); return e; }

    RH_APPEND_LIT(out, "\r\n\r\n");
    RH_APPEND_STR(out, smuggled);

    return RH_OK;
}

/*
 * Reads the 3-digit status that follows an "HTTP/1.x " status line start at `p` (which points
 * just past the matched "HTTP/1." - i.e. at the version minor digit). `end` bounds the buffer.
 * Returns the status (100-599 shape, i.e. any 3 digits) or -1 if the bytes don't look like one.
 */
static int parse_status_after_version(const char *p, const char *end)
{
    if (p >= end) return -1;
    p++; /* skip the version minor digit (0/1) */
    if (p >= end || *p != ' ') return -1;
    p++;
    if (p + 3 > end) return -1;
    for (int i = 0; i < 3; i++)
        if (p[i] < '0' || p[i] > '9') return -1;
    return (p[0]-'0')*100 + (p[1]-'0')*10 + (p[2]-'0');
}

/*
 * Counts HTTP/1.x response status lines in [data, data+len) and, via out params, reports the
 * status of the FIRST and LAST response seen (-1 when none / unparseable). Binary-safe: it scans
 * by length, never assuming a trailing NUL, since a raw response stream can carry '\0'.
 */
static size_t count_responses(const char *data, size_t len, int *first_status, int *last_status)
{
    static const char marker[] = "HTTP/1.";
    const size_t mlen = sizeof(marker) - 1;

    size_t count = 0;
    int first = -1, last = -1;

    if (data && len >= mlen)
    {
        const char *end = data + len;
        for (const char *p = data; p <= end - mlen; p++)
        {
            if (memcmp(p, marker, mlen) != 0) continue;
            count++;
            int st = parse_status_after_version(p + mlen, end);
            if (first < 0) first = st;
            last = st;
            p += mlen - 1; /* skip past this marker (loop's p++ advances the last byte) */
        }
    }

    if (first_status) *first_status = first;
    if (last_status)  *last_status  = last;
    return count;
}

/*
 * The shared verdict rule used by both analyzers. A clean server answers the poison AND the
 * follow-up, so the poisoned stream should hold exactly one more response than the baseline, and
 * its last response should match the follow-up's own (same status). Deviations mean the leftover
 * body touched the connection:
 *   - fewer responses than base+1  -> the follow-up was swallowed behind the leaked body
 *   - a differing last status      -> the follow-up was corrupted into another response
 */
static rh_csd_verdict classify(size_t base_n, int base_last, size_t pois_n, int pois_last)
{
    if (pois_n == 0)                                            return RH_CSD_INCONCLUSIVE;
    if (pois_n < base_n + 1)                                    return RH_CSD_DESYNC;
    if (base_last >= 0 && pois_last >= 0 && pois_last != base_last) return RH_CSD_DESYNC;
    if (base_n == 0 || base_last < 0 || pois_last < 0)          return RH_CSD_INCONCLUSIVE;
    return RH_CSD_CLEAN;
}

rh_err rh_csd_analyze(const rh_buf *baseline, const rh_buf *poisoned, rh_csd_report *out)
{
    if (!baseline || !poisoned || !out) return RH_ERR_INVAL;

    int base_first = -1, base_last = -1;
    int pois_first = -1, pois_last = -1;

    size_t base_n = count_responses(baseline->data, baseline->len, &base_first, &base_last);
    size_t pois_n = count_responses(poisoned->data, poisoned->len, &pois_first, &pois_last);
    (void)pois_first;

    out->baseline_responses   = base_n;
    out->poisoned_responses   = pois_n;
    out->baseline_status      = base_first;
    out->poisoned_last_status = pois_last;
    out->early_responses      = 0;
    out->early_status         = -1;

    out->verdict = classify(base_n, base_last, pois_n, pois_last);
    return RH_OK;
}

rh_err rh_csd_analyze_pause(const rh_buf *early, const rh_buf *baseline, const rh_buf *final,
                            rh_csd_report *out)
{
    if (!early || !baseline || !final || !out) return RH_ERR_INVAL;

    int early_first = -1, early_last = -1;
    int base_first = -1, base_last = -1;
    int fin_first = -1, fin_last = -1;

    size_t early_n = count_responses(early->data, early->len, &early_first, &early_last);
    size_t base_n  = count_responses(baseline->data, baseline->len, &base_first, &base_last);
    size_t fin_n   = count_responses(final->data, final->len, &fin_first, &fin_last);
    (void)early_last;
    (void)fin_first;

    out->baseline_responses   = base_n;
    out->poisoned_responses   = fin_n;
    out->baseline_status      = base_first;
    out->poisoned_last_status = fin_last;
    out->early_responses      = early_n;
    out->early_status         = early_first;

    /* An early response - the server answered the head before the body - is the definitive
     * pause-based CL.0 tell. Otherwise fall back to the follow-up comparison. */
    if (early_n >= 1)
        out->verdict = RH_CSD_DESYNC;
    else
        out->verdict = classify(base_n, base_last, fin_n, fin_last);

    return RH_OK;
}

const char *rh_csd_verdict_str(rh_csd_verdict v)
{
    switch (v)
    {
        case RH_CSD_CLEAN:        return "clean";
        case RH_CSD_DESYNC:       return "vulnerable";
        case RH_CSD_INCONCLUSIVE: return "inconclusive";
        default:                  return "?";
    }
}

#undef RH_APPEND_LIT
#undef RH_APPEND_STR
