#ifndef RAWHTTP_CSD_H
#define RAWHTTP_CSD_H

#include "rawhttp_/buf.h"
#include "rawhttp_/error.h"

/*
 * CSD - Client-Side Desync (James Kettle, "Browser-Powered Desync Attacks").
 *
 * Unlike the server-side --smuggle family, which needs a front-end/back-end chain whose two
 * parsers disagree, a CSD targets ONE server that (a) ignores the body on some endpoint - a
 * redirect, a static file, a 404, any handler that answers before reading the body - yet (b)
 * does NOT close the connection afterwards. The ignored body stays buffered on the socket and
 * prefixes whatever request comes next on that same keep-alive connection. That "next request"
 * can be driven from a victim's browser (fetch(..., {keepalive:true}) / a navigation), which is
 * what makes CSD exploitable with no proxy in the middle - the desync lives on the client's own
 * connection to the server.
 *
 * rawhttp confirms it the way a browser would prove it: send the poison request and a plain
 * follow-up back-to-back on one connection, then compare the result against the follow-up sent
 * alone on a clean connection. If the body leaked, the follow-up's response changes.
 */

/*
 * Builds the CSD "poison" request into `out` (which this function rh_buf_init's): a POST to
 * `path` carrying `smuggled` as its body under a single Content-Length, plus an explicit
 * "Connection: keep-alive" so a vulnerable server keeps the socket open after answering - the
 * whole point, since a closed connection cannot be desynced into the next request.
 *
 * `host_header` fills the Host header; `path` the request line. `smuggled` is the body left to
 * prefix the next request on the connection: a short inert marker ("SMUGGLED") is enough to
 * detect the leak (it corrupts the follow-up into an error), or pass a complete request
 * ("GET /404 HTTP/1.1\r\nX: X") for a working PoC. Must not be empty.
 *
 * cl_override: pass -1 to emit a Content-Length matching strlen(smuggled); pass >=0 to emit that
 * value verbatim, never corrected - a value LARGER than the body is the timing-based tell (the
 * server hangs waiting for body bytes the client never sends), per the project's trust-the-caller
 * rule.
 */
rh_err rh_csd_build(const char *host_header, const char *path, const char *smuggled,
                    long cl_override, rh_buf *out);

typedef enum
{
    RH_CSD_CLEAN = 0,    /* follow-up answered the same as on a clean connection - no leak seen */
    RH_CSD_DESYNC,       /* follow-up's response changed/vanished - the body leaked onto the conn */
    RH_CSD_INCONCLUSIVE, /* no usable responses (hang, connection error, unparseable stream)      */
} rh_csd_verdict;

typedef struct
{
    rh_csd_verdict verdict;
    size_t baseline_responses; /* HTTP responses when the follow-up is sent ALONE (normally 1)   */
    size_t poisoned_responses; /* HTTP responses in the poison+follow-up stream (clean == base+1) */
    int baseline_status;       /* status of the lone follow-up's response, or -1                 */
    int poisoned_last_status;  /* status of the LAST response in the poisoned stream, or -1       */
    size_t early_responses;    /* pause mode only: HTTP responses seen DURING the pause (0 = none) */
    int early_status;          /* pause mode only: status of the first early response, or -1       */
} rh_csd_report;

/*
 * Classifies a CSD attempt by comparing the baseline stream (follow-up sent alone on a clean
 * connection) against the poisoned stream (poison + follow-up on one keep-alive connection).
 *
 * It COUNTS HTTP response status lines ("HTTP/1." occurrences) and reads the status codes rather
 * than parsing bodies - raw mode deliberately does not reinterpret the byte stream. A clean server
 * answers both the poison and the follow-up, so the poisoned stream holds baseline+1 responses and
 * its last status matches the follow-up's own. A CSD-vulnerable server answers the poison, then the
 * leftover body either swallows the follow-up (fewer responses) or corrupts it into a different
 * response (differing last status) - either is reported as RH_CSD_DESYNC.
 *
 * Both buffers may be empty (a hang or connection error upstream); that yields RH_CSD_INCONCLUSIVE.
 */
rh_err rh_csd_analyze(const rh_buf *baseline, const rh_buf *poisoned, rh_csd_report *out);

/*
 * Pause-based CL.0 variant of rh_csd_analyze. Some servers only desync when the request is sent in
 * two parts with a gap: they act on the HEAD alone (a header-triggered redirect/error, or a read
 * timeout) and answer BEFORE the announced body arrives. `early` is whatever the peer sent DURING
 * the pause (from rh_raw_send_paused); `final` is what it sent after the rest of the request.
 *
 * If `early` holds any HTTP response, the server answered the head before the body -> RH_CSD_DESYNC,
 * the definitive pause-based tell. Otherwise this falls back to comparing `baseline` (the follow-up
 * alone) against `final` exactly like rh_csd_analyze, so a desync that only shows on the follow-up
 * is still caught. `early_responses` / `early_status` are always filled.
 */
rh_err rh_csd_analyze_pause(const rh_buf *early, const rh_buf *baseline, const rh_buf *final,
                            rh_csd_report *out);

/* Human-readable one-word verdict ("vulnerable" / "clean" / "inconclusive"). Never NULL. */
const char *rh_csd_verdict_str(rh_csd_verdict v);

#endif /* RAWHTTP_CSD_H */
