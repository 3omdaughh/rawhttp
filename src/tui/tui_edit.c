#include "tui/tui_edit.h"

#include <stdlib.h>
#include <string.h>

/* ---- escaping ---- */

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Append `bytes` to `out`, escaping so the result is one printable line:
 * \\, \r, \n, \t, and \xNN for any other byte < 0x20 or >= 0x7f. */
static rh_err append_escaped(rh_buf *out, const char *bytes, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = (unsigned char)bytes[i];
        char esc[4];
        const char *w = esc;
        size_t n = 2;
        switch (c)
        {
        case '\\': esc[0] = '\\'; esc[1] = '\\'; break;
        case '\r': esc[0] = '\\'; esc[1] = 'r';  break;
        case '\n': esc[0] = '\\'; esc[1] = 'n';  break;
        case '\t': esc[0] = '\\'; esc[1] = 't';  break;
        default:
            if (c < 0x20 || c >= 0x7f)
            {
                static const char hx[] = "0123456789abcdef";
                esc[0] = '\\'; esc[1] = 'x'; esc[2] = hx[c >> 4]; esc[3] = hx[c & 0xf];
                n = 4;
            }
            else { esc[0] = (char)c; n = 1; }
            break;
        }
        rh_err e = rh_buf_append(out, w, n);
        if (e != RH_OK) return e;
    }
    return RH_OK;
}

/* Decode append_escaped()'s output. Unknown escapes are kept literally (the
 * backslash and the following byte), so hand-typed text is never rejected. */
static rh_err append_unescaped(rh_buf *out, const char *s, size_t len)
{
    for (size_t i = 0; i < len; i++)
    {
        char c = s[i];
        if (c != '\\' || i + 1 >= len) { rh_err e = rh_buf_append(out, &c, 1); if (e) return e; continue; }
        char n = s[++i];
        char b;
        switch (n)
        {
        case 'r': b = '\r'; break;
        case 'n': b = '\n'; break;
        case 't': b = '\t'; break;
        case '\\': b = '\\'; break;
        case 'x':
            if (i + 2 < len)
            {
                int hi = hexval((unsigned char)s[i + 1]), lo = hexval((unsigned char)s[i + 2]);
                if (hi >= 0 && lo >= 0) { b = (char)(hi << 4 | lo); i += 2; break; }
            }
            /* fall through: not a valid \xNN, keep literally */
            /* FALLTHROUGH */
        default:
        {
            char bs = '\\';
            rh_err e = rh_buf_append(out, &bs, 1); if (e) return e;
            b = n;
            break;
        }
        }
        rh_err e = rh_buf_append(out, &b, 1);
        if (e) return e;
    }
    return RH_OK;
}

/* ---- build ---- */

static rh_err field_line(rh_buf *out, const char *name, size_t nl, const char *val, size_t vl)
{
    rh_err e;
    if ((e = rh_buf_append(out, name, nl)) != RH_OK) return e;
    if ((e = rh_buf_append(out, ": ", 2)) != RH_OK) return e;
    if ((e = append_escaped(out, val, vl)) != RH_OK) return e;
    return rh_buf_append(out, "\n", 1);
}

rh_err rh_tui_h2_intent_build(const char *method, const char *scheme,
                              const char *authority, const char *path,
                              const rh_h2_field *fields, size_t field_count,
                              const unsigned char *body, size_t body_len,
                              rh_buf *out)
{
    rh_err e = rh_buf_init(out, 0);
    if (e != RH_OK) return e;

    const struct { const char *n; const char *v; } pseudo[] = {
        { ":method", method }, { ":scheme", scheme },
        { ":authority", authority }, { ":path", path },
    };
    for (size_t i = 0; i < 4; i++)
    {
        if (!pseudo[i].v) continue;
        if ((e = field_line(out, pseudo[i].n, strlen(pseudo[i].n),
                            pseudo[i].v, strlen(pseudo[i].v))) != RH_OK)
            goto err;
    }
    for (size_t i = 0; i < field_count; i++)
    {
        const char *v = fields[i].value ? fields[i].value : "";
        if ((e = field_line(out, fields[i].name, fields[i].name_len, v, fields[i].value_len)) != RH_OK)
            goto err;
    }
    /* blank line, then the body verbatim (only when there is one) */
    if (body_len)
    {
        if ((e = rh_buf_append(out, "\n", 1)) != RH_OK) goto err;
        if ((e = rh_buf_append(out, body, body_len)) != RH_OK) goto err;
    }
    return RH_OK;
err:
    rh_buf_free(out);
    return e;
}

/* ---- parse ---- */

void rh_tui_h2_intent_free(rh_tui_h2_intent *in)
{
    if (!in) return;
    rh_buf_free(&in->store);
    rh_buf_free(&in->body);
    free(in->fields);
    memset(in, 0, sizeof(*in));
}

/* Record of one decoded header, as offsets into store (pointers come later, so
 * store may still be realloc'd while we parse). */
typedef struct { size_t name_off, name_len, val_off, val_len; int pseudo; } hdr_rec;

rh_err rh_tui_h2_intent_parse(const char *text, size_t len, rh_tui_h2_intent *out)
{
    if (!out) return RH_ERR_INVAL;
    memset(out, 0, sizeof(*out));
    rh_err e = rh_buf_init(&out->store, 0);
    if (e != RH_OK) return e;
    if ((e = rh_buf_init(&out->body, 0)) != RH_OK) { rh_buf_free(&out->store); return e; }

    hdr_rec *recs = NULL;
    size_t rc = 0, rcap = 0;

    size_t i = 0;
    while (i < len)
    {
        /* one line [i, eol) */
        size_t eol = i;
        while (eol < len && text[eol] != '\n') eol++;
        size_t line_len = eol - i;

        if (line_len == 0) { i = eol + 1; break; }   /* blank line ends headers */

        /* separator: first ':' at position > 0 */
        size_t sep = 1;
        while (sep < line_len && text[i + sep] != ':') sep++;
        if (sep < line_len)
        {
            size_t name_off = out->store.len;
            if ((e = rh_buf_append(&out->store, text + i, sep)) != RH_OK) goto err;
            size_t name_len = sep;
            if ((e = rh_buf_append(&out->store, "\0", 1)) != RH_OK) goto err;  /* so strlen() is safe */

            size_t vstart = sep + 1;
            if (vstart < line_len && text[i + vstart] == ' ') vstart++;   /* one optional space */

            size_t val_off = out->store.len;
            if ((e = append_unescaped(&out->store, text + i + vstart, line_len - vstart)) != RH_OK) goto err;
            size_t val_len = out->store.len - val_off;
            if ((e = rh_buf_append(&out->store, "\0", 1)) != RH_OK) goto err;

            if (rc == rcap)
            {
                size_t nc = rcap ? rcap * 2 : 8;
                hdr_rec *nr = realloc(recs, nc * sizeof(*nr));
                if (!nr) { e = RH_ERR_MEM; goto err; }
                recs = nr; rcap = nc;
            }
            recs[rc++] = (hdr_rec){ name_off, name_len, val_off, val_len, text[i] == ':' };
        }
        i = eol + 1;
    }

    /* everything after the blank line is the body, verbatim */
    if (i < len)
        if ((e = rh_buf_append(&out->body, text + i, len - i)) != RH_OK) goto err;

    /* store is now final: resolve offsets to pointers */
    out->fields = rc ? calloc(rc, sizeof(*out->fields)) : NULL;
    if (rc && !out->fields) { e = RH_ERR_MEM; goto err; }
    size_t fc = 0;
    for (size_t k = 0; k < rc; k++)
    {
        const char *name = out->store.data + recs[k].name_off;
        const char *val  = out->store.data + recs[k].val_off;
        /* names/values are stored NUL-terminated, so pseudo-header pointers are
         * safe to pass to code that uses strlen(); matching is by length+bytes. */
        if (recs[k].pseudo)
        {
            size_t nl = recs[k].name_len;
            const char **slot = NULL;
            if (nl == 7 && !memcmp(name, ":method", 7)) slot = &out->method;
            else if (nl == 7 && !memcmp(name, ":scheme", 7)) slot = &out->scheme;
            else if (nl == 10 && !memcmp(name, ":authority", 10)) slot = &out->authority;
            else if (nl == 5 && !memcmp(name, ":path", 5)) slot = &out->path;
            if (slot) { *slot = val; }
            /* unknown pseudo-header: pass through as a regular field, verbatim */
            if (!slot)
                out->fields[fc++] = (rh_h2_field){ name, recs[k].name_len, val, recs[k].val_len };
        }
        else
            out->fields[fc++] = (rh_h2_field){ name, recs[k].name_len, val, recs[k].val_len };
    }
    out->field_count = fc;

    free(recs);
    return RH_OK;
err:
    free(recs);
    rh_tui_h2_intent_free(out);
    return e;
}

/* ---- wire preview ---- */

void rh_tui_wire_to_text(rh_buf *out, const void *bytes, size_t len)
{
    const unsigned char *p = bytes;
    static const char hx[] = "0123456789abcdef";
    for (size_t i = 0; i < len; i++)
    {
        unsigned char c = p[i];
        if (c == '\n') { rh_buf_append(out, "\n", 1); continue; }
        if (c == '\r') continue;                       /* CRLF -> single break */
        if (c == '\\') { rh_buf_append(out, "\\\\", 2); continue; }
        if (c >= 0x20 && c < 0x7f) { rh_buf_append(out, &c, 1); continue; }
        char esc[4] = { '\\', 'x', hx[c >> 4], hx[c & 0xf] };
        rh_buf_append(out, esc, 4);
    }
}
