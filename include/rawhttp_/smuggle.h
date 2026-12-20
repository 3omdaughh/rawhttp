#ifndef RAWHTTP_SMUGGLE_H
#define RAWHTTP_SMUGGLE_H

#include "rawhttp_/buf.h"
#include "rawhttp_/error.h"

typedef enum
{
    RH_SMUGGLE_CL_TE, /* front-end trusts Content-Length, back-end trusts Transfer-Encoding */
    RH_SMUGGLE_TE_CL, /* front-end trusts Transfer-Encoding, back-end trusts Content-Length */
    RH_SMUGGLE_CL_CL, /* front-end trusts Content-Length, back-end trusts Content-Length */
    RH_SMUGGLE_TE_TE, /* both trust Transfer-Encoding, but one is fooled by an obfuscated TE header */
    RH_SMUGGLE_0_CL,  /* front-end sees a 0-length body, back-end trusts Content-Length */
    RH_SMUGGLE_CL_0,  /* front-end trusts Content-Length, back-end sees a 0-length body */
} rh_smuggle_technique;

/*
 * TE header obfuscations for the TE.TE technique.
 *
 * TE.TE needs BOTH ends to prefer Transfer-Encoding - the desync only happens when exactly
 * one of them fails to recognize an obfuscated TE header and silently degrades to the request's
 * Content-Length. There is no single obfuscation that works everywhere: the attacker's job is to
 * try them one by one until a front/back pair disagrees. These are the classic, well-documented
 * variants (PortSwigger "obfuscating the TE header"); the enum order is the recommended try order.
 *
 * Each value selects how the SECOND (obfuscated) Transfer-Encoding header is written. The payload
 * always also carries a clean "Transfer-Encoding: chunked" first, so whichever end rejects the
 * obfuscated line still has a valid one to honor - the discrepancy is which end that is.
 */
typedef enum
{
    RH_TE_OBFS_DUPE,          /* second header has a bogus value:  Transfer-Encoding: x        */
    RH_TE_OBFS_SPACE_COLON,   /* space before the colon:           Transfer-Encoding : chunked */
    RH_TE_OBFS_TAB_VALUE,     /* tab instead of space after colon: Transfer-Encoding:\tchunked */
    RH_TE_OBFS_LEADING_SPACE, /* line folded under a leading space:  Transfer-Encoding: chunked */
    RH_TE_OBFS_VERT_TAB,      /* vertical tab in the value:        Transfer-Encoding:\x0bchunked */
    RH_TE_OBFS_BAD_VALUE,     /* trailing junk on the value:       Transfer-Encoding: chunkedX  */
    RH_TE_OBFS_NL_VALUE,      /* bare LF embedded in the value:    Transfer-Encoding:\nchunked  */
    RH_TE_OBFS_CR_VALUE,      /* bare CR embedded in the value:    Transfer-Encoding:\rchunked  */
} rh_te_obfs;

/* Parses "cl.te" | "te.cl" | "cl.cl" | "te.te" | "0.cl" | "cl.0", case-insensitive. */

rh_err rh_smuggle_parse_technique(const char *name, rh_smuggle_technique *out);

/*
 * Parses a TE.TE obfuscation name, case-insensitive:
 *   "dupe" | "space-colon" | "tab" | "leading-space" | "vert-tab" | "bad-value" | "nl" | "cr".
 * Only meaningful with --smuggle te.te; ignored by the other techniques.
 */

rh_err rh_smuggle_parse_obfs(const char *name, rh_te_obfs *out);

/*
 * Builds a raw HTTP/1.1 POST request (into `out`, which this function rh_buf_init's) implementing this 
 * classic shape of the given desync technique - byte-for-byte matching PortSwigger's canonical CL.TE/TE.CL
 * examples when defaults are used (verified in tests).
 *
 * `host_header` and `path` fill the Host Header aand request line. `smuggle` is the raw bytes representing 
 * waht should be left dangling for the desync side to misinterpret as the start of the next request on the 
 * connection (e.g. "GET /404 HTTP/1.1\r\nX-Ignore: X" for a real PoC, or a short marker like "SMUGGLED" for 
 * a detectable-but-inert test). Must not be empty.
 *
 * cl1_override / cl2_override let the caller override the auto-computed Content-Length value(s) instead of
 * the "correct" one that lines up exactly with `smuggled` - this is what makes off-by-one and other boundary
 * -condition testing possible, per the project's "trust the caller completely" philosophy. Pass -1 for 
 *  either to use the auto computed value.
 *
 *  cl1_override applies  to:
 *      - CL_TE / TE_CL / TE_TE / 0_CL / CL_0: the request's single Content-Length header
 *      - CL_CL: the FIRST Content-Length header
 *  cl2_override applies only to CL_CL's SECOND Content-Length header (ignored for the others).
 *
 *  `obfs` selects the obfuscated TE header variant for TE_TE, and is ignored by every other
 *  technique - pass RH_TE_OBFS_DUPE (0) when the technique is not TE_TE.
 * */

rh_err rh_smuggle_build(rh_smuggle_technique technique, const char *host_header, const char *path,
                        const char *smuggled, long cl1_override, long cl2_override,
                        rh_te_obfs obfs, rh_buf *out);

/*
 * Builds the plain follow-up ("probe") request sent on the same connection after a --smuggle
 * payload: `GET <probe_path> HTTP/1.1\r\nHost: <host_header>\r\nConnection: close\r\n\r\n`.
 * The probe's response is what reveals a desync. For CL.0/0.CL the smuggled request's own
 * response is delivered to this follow-up, so the path must be a real one (e.g. "/"), not the
 * default marker. Pass NULL/empty for probe_path to use the "/rawhttp-probe" marker default.
 */
rh_err rh_smuggle_build_probe(const char *host_header, const char *probe_path, rh_buf *out);

#endif /* RAWHTTP_SMUGGLE_H */
