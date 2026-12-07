#include "tui/tui_lines.h"

#include <stdlib.h>

void rh_lineidx_free(rh_lineidx *x)
{
    free(x->off);
    x->off = NULL;
    x->count = x->cap = x->indexed_bytes = 0;
    x->truncated = 0;
}

static void idx_push(rh_lineidx *x, size_t v)
{
    if (x->count == x->cap)
    {
        size_t nc = x->cap ? x->cap * 2 : 256;
        size_t *n = realloc(x->off, nc * sizeof(*n));
        if (!n) return;           /* out of memory: stop growing, keep what we have */
        x->off = n;
        x->cap = nc;
    }
    if (x->count < x->cap) x->off[x->count++] = v;
}

void rh_lineidx_rebuild(rh_lineidx *x, const rh_buf *buf)
{
    if (buf->len == x->indexed_bytes && x->count > 0) return;
    x->count = 0;
    x->truncated = buf->len > RH_TUI_VIEW_CAP;
    size_t view = x->truncated ? RH_TUI_VIEW_CAP : buf->len;
    idx_push(x, 0);
    for (size_t i = 0; i < view; i++)
        if (buf->data[i] == '\n') idx_push(x, i + 1);
    x->indexed_bytes = buf->len;
}
