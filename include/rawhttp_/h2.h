#ifndef RAWHTTP_H2_H
#define RAWHTTP_H2_H

#include <stddef.h>
#include <stdint.h>

#include "rawhttp_/buf.h"
#include "rawhttp_/error.h"
#include "rawhttp_/transport.h"

/*
 * Minimal, deliberately-permissive HTTP/2 client for downgrade desync research.
 *
 * Unlike a conforming HTTP/2 stack (nghttp2, Go net/http2, ...), this module does
 * NOT validate or normalize what it is told to send. It HPACK-encodes every header
 * as a literal-without-indexing field with a literal (never Huffman) name, which
 * means the caller can put ANY bytes in a header name or value - uppercase,
 * embedded CR/LF, a bogus content-length, a connection-specific header, an entire
 * injected request line. That is the whole point: an H2 front-end that downgrades
 * to HTTP/1.1 for its back-end will faithfully rewrite these into the HTTP/1.1
 * stream, and whatever desync that causes is exactly what we are here to observe.
 * HPACK Huffman is implemented for DECODING responses only.
 */

/* One request header field. Bytes are sent verbatim; name_len/value_len are
 * authoritative (values may contain NUL / CR / LF). value may be NULL iff
 * value_len == 0. */
typedef struct
{
    const char *name;
    size_t      name_len;
    const char *value;
    size_t      value_len;
} rh_h2_field;

/*
 * A single HTTP/2 request to send on stream 1. The four pseudo-headers are sent
 * in the fixed order :method, :scheme, :authority, :path (all required and all
 * taken verbatim). `headers`/`header_count` are any additional regular fields,
 * also verbatim. If `body`/`body_len` is non-empty it is sent as a DATA frame and
 * END_STREAM rides the DATA frame; otherwise END_STREAM rides the HEADERS frame.
 */
typedef struct
{
    const char        *method;
    const char        *scheme;
    const char        *authority;
    const char        *path;
    const rh_h2_field *headers;
    size_t             header_count;
    const unsigned char *body;
    size_t               body_len;
} rh_h2_request;

/*
 * Decoded result of one request/response exchange. All buffers are rh_buf_init'd
 * by rh_h2_send() and must be released with rh_h2_response_free().
 *   status       - :status as an int, or -1 if the server never sent one
 *   headers_text - decoded response header block(s), one "name: value\n" per line
 *   body         - concatenated DATA payload
 *   frame_log    - human-readable trace of every frame seen (for --output raw)
 *   got_goaway / got_rst - set if the stream/connection was torn down
 *   error_code   - the GOAWAY/RST_STREAM error code, when one of the above is set
 */
typedef struct
{
    int   status;
    rh_buf headers_text;
    rh_buf body;
    rh_buf frame_log;
    int   got_goaway;
    int   got_rst;
    uint32_t error_code;
} rh_h2_response;

void rh_h2_response_free(rh_h2_response *resp);

/*
 * Runs the full exchange over an already-connected transport `t` (which MUST have
 * negotiated the "h2" ALPN for TLS, or be talking to an h2c prior-knowledge
 * server): client preface, SETTINGS (+ ACK handling), a generous connection
 * WINDOW_UPDATE, then the HEADERS (+ optional DATA) for `req`, then reads and
 * decodes server frames until the stream ends, the connection goes away, or the
 * peer goes idle. `resp` is filled in (caller frees via rh_h2_response_free).
 *
 * Does not take ownership of `t`.
 */
rh_err rh_h2_send(rh_transport *t, const rh_h2_request *req, rh_h2_response *resp);

/*
 * Decodes a complete, self-contained HPACK header block (RFC 7541) into
 * `out_text` (which this function rh_buf_init's) as one "name: value\n" line per
 * field. Uses a fresh decoding context - an empty dynamic table - so it suits
 * decoding a single captured block or a test vector. If `out_status` is non-NULL
 * it receives the decoded :status as an int, or -1 if absent.
 */
rh_err rh_h2_hpack_decode(const unsigned char *block, size_t n, rh_buf *out_text, int *out_status);

/* Decodes an HPACK Huffman-coded string (RFC 7541 Appendix B) into `out`
 * (appended; caller inits it). Returns RH_ERR_PARSE on an invalid stream. */
rh_err rh_h2_huffman_decode(const unsigned char *in, size_t n, rh_buf *out);

/* ---- smuggle payload presets -------------------------------------------- *
 *
 * Each builds the extra-header list (and, where relevant, the DATA body) for a
 * classic HTTP/2 -> HTTP/1.1 downgrade desync, to hand straight to rh_h2_send().
 * The caller supplies the pseudo-headers (method/scheme/authority/path) and the
 * `smuggled` bytes that should be left dangling for the back-end after the
 * downgrade. Output arrays/buffers are heap-allocated here and released with
 * rh_h2_smuggle_free().
 */
typedef enum
{
    RH_H2_CL,   /* H2.CL  - inject content-length shorter than the real DATA body */
    RH_H2_TE,   /* H2.TE  - inject transfer-encoding: chunked; body is a chunked stream */
    RH_H2_CRLF, /* H2.CRLF- inject CR/LF inside a header value to split the downgraded request */
    RH_H2_CRLFN,/* H2.CRLF (name) - inject CR/LF inside a header NAME; for front-ends that
                   sanitize header values but not names (request tunnelling) */
} rh_h2_smuggle_technique;

rh_err rh_h2_smuggle_parse(const char *name, rh_h2_smuggle_technique *out);

typedef struct
{
    rh_h2_field *fields;     /* extra headers to attach to the request */
    size_t       field_count;
    rh_buf       body;       /* DATA body (may be empty)               */
    int          have_body;  /* 1 if body should be sent as a DATA frame */
    /* backing storage the fields point into - opaque to the caller */
    char        *_store;
} rh_h2_smuggle;

/*
 * `cl_override` (H2.CL only): the content-length value to advertise; pass -1 for
 * the default (one less than the real body, so one byte smuggles). Ignored by the
 * other techniques. `smuggled` must be non-empty.
 */
rh_err rh_h2_smuggle_build(rh_h2_smuggle_technique tech, const char *smuggled,
                           long cl_override, rh_h2_smuggle *out);

void rh_h2_smuggle_free(rh_h2_smuggle *s);

#endif /* RAWHTTP_H2_H */
