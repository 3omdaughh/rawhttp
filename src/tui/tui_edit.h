#ifndef RAWHTTP_TUI_EDIT_H
#define RAWHTTP_TUI_EDIT_H

#include <stddef.h>

#include "rawhttp_/buf.h"
#include "rawhttp_/error.h"
#include "rawhttp_/h2.h"

/*
 * Text <-> HTTP/2 request round-trip for the TUI's H2 Repeater (ncurses-free,
 * unit-testable). The request pane shows an H2 request as an editable text
 * form; the user edits it and resends, so the form must parse back into the
 * exact same request it was built from.
 *
 * Format (one field per line, blank line, then the body verbatim):
 *
 *     :method: GET
 *     :scheme: https
 *     :authority: example.com
 *     :path: /
 *     some-header: value
 *
 *     <raw body bytes>
 *
 * Header NAMES are written verbatim (pseudo-headers keep their leading ':').
 * Header VALUES are C-escaped - \r \n \t \\ and \xNN for other control bytes -
 * so an injected CR/LF stays on one visible line and survives the round-trip.
 * The body after the first blank line is kept byte-for-byte (its own CR/LF are
 * real), so a chunked smuggling body round-trips unchanged.
 */

/* Build the editable text form of a request into `out` (this inits it). */
rh_err rh_tui_h2_intent_build(const char *method, const char *scheme,
                              const char *authority, const char *path,
                              const rh_h2_field *fields, size_t field_count,
                              const unsigned char *body, size_t body_len,
                              rh_buf *out);

/* Parsed request. All header pointers aim into `store`; the body is its own
 * buffer. Release with rh_tui_h2_intent_free(). */
typedef struct
{
    rh_buf       store;         /* backing bytes for every header name/value */
    const char  *method;        /* into store, or NULL if absent */
    const char  *scheme;
    const char  *authority;
    const char  *path;
    rh_h2_field *fields;        /* non-pseudo headers, in order */
    size_t       field_count;
    rh_buf       body;
} rh_tui_h2_intent;

void rh_tui_h2_intent_free(rh_tui_h2_intent *in);

/* Parse the text form (as produced above, possibly user-edited) back into
 * *out. Unknown/missing pseudo-headers are left NULL for the caller to
 * default. Returns RH_OK or an allocation/parse error. */
rh_err rh_tui_h2_intent_parse(const char *text, size_t len, rh_tui_h2_intent *out);

/* Render raw wire bytes as readable text into `out` (appended; caller inits):
 * LF ends a line, CR is dropped (so CRLF shows as one line break), other
 * control/high bytes become \xNN, and a literal backslash becomes \\. Used for
 * the smuggle composer's request preview. */
void rh_tui_wire_to_text(rh_buf *out, const void *bytes, size_t len);

#endif /* RAWHTTP_TUI_EDIT_H */
