#ifndef RAWHTTP_TUI_LINES_H
#define RAWHTTP_TUI_LINES_H

#include <stddef.h>

#include "rawhttp_/buf.h"

/*
 * Lazy line-offset index over a byte buffer, so panes render a viewport and
 * scroll in O(viewport) instead of rescanning. Indexing is capped
 * (RH_TUI_VIEW_CAP) so a huge response bounds memory/time; the raw bytes in
 * the buffer are never modified or discarded. `truncated` marks that the
 * buffer is larger than the indexed/rendered region. ncurses-free so it can be
 * unit-tested without a terminal.
 */
#define RH_TUI_VIEW_CAP ((size_t)8 * 1024 * 1024)

typedef struct
{
    size_t *off;            /* off[i] = byte offset of line i start */
    size_t count;           /* number of lines                      */
    size_t cap;
    size_t indexed_bytes;   /* buffer len at last rebuild           */
    int truncated;
} rh_lineidx;

void rh_lineidx_free(rh_lineidx *x);
/* Rebuild only if buf->len changed since last time. */
void rh_lineidx_rebuild(rh_lineidx *x, const rh_buf *buf);

#endif /* RAWHTTP_TUI_LINES_H */
