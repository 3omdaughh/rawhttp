#define _POSIX_C_SOURCE 200809L

#include "tui/tui_view.h"

#include <ncurses.h>
#include <stdlib.h>
#include <string.h>

/* ---- drawing primitives ---- */

void rh_view_frame(int y, int x, int h, int w)
{
    if (h < 2 || w < 2) return;
    mvaddch(y, x, ACS_ULCORNER);
    mvaddch(y, x + w - 1, ACS_URCORNER);
    mvaddch(y + h - 1, x, ACS_LLCORNER);
    mvaddch(y + h - 1, x + w - 1, ACS_LRCORNER);
    mvhline(y, x + 1, ACS_HLINE, w - 2);
    mvhline(y + h - 1, x + 1, ACS_HLINE, w - 2);
    mvvline(y + 1, x, ACS_VLINE, h - 2);
    mvvline(y + 1, x + w - 1, ACS_VLINE, h - 2);
}

/* Print a byte range as one row, clipping to width, hscroll applied,
 * non-printables shown as '.'. Never writes past the field. */
static void draw_line(int y, int x, int w, const char *data, size_t start, size_t end,
                      int hscroll)
{
    /* strip trailing CR/LF from the logical line */
    while (end > start && (data[end - 1] == '\n' || data[end - 1] == '\r')) end--;
    size_t len = end - start;
    size_t from = (size_t)hscroll < len ? (size_t)hscroll : len;
    int col = 0;
    for (size_t i = start + from; i < end && col < w; i++, col++)
    {
        unsigned char c = (unsigned char)data[i];
        mvaddch(y, x + col, (c >= 32 && c < 127) ? c : '.');
    }
}

static void draw_pane(int y, int x, int h, int w, const rh_buf *buf, rh_lineidx *idx,
                      int vscroll, int hscroll)
{
    rh_lineidx_rebuild(idx, buf);
    size_t indexed_end = idx->truncated ? RH_TUI_VIEW_CAP : buf->len;
    for (int r = 0; r < h; r++)
    {
        size_t line = (size_t)vscroll + (size_t)r;
        if (line >= idx->count) break;
        size_t s = idx->off[line];
        size_t e = (line + 1 < idx->count) ? idx->off[line + 1] : indexed_end;
        draw_line(y + r, x, w, buf->data, s, e, hscroll);
    }
}

/* Centered title embedded in a frame's top border. */
static void frame_title(int y, int x, int w, const char *title, int active)
{
    int tl = (int)strlen(title);
    int tx = x + 2;
    if (tl > w - 4) tl = w - 4;
    if (active) attron(A_REVERSE);
    mvaddch(y, tx - 1, ' ');
    for (int i = 0; i < tl; i++) mvaddch(y, tx + i, title[i]);
    mvaddch(y, tx + tl, ' ');
    if (active) attroff(A_REVERSE);
}

/* ---- config screen ---- */

static void field_value_str(const rh_tui_field *f, char *out, size_t cap)
{
    switch (f->kind)
    {
    case RH_FLD_TOGGLE:
        snprintf(out, cap, "[%c]", f->choice ? 'x' : ' ');
        break;
    case RH_FLD_CHOICE:
        snprintf(out, cap, "< %s >", (f->choices && f->choices[f->choice]) ? f->choices[f->choice] : "");
        break;
    case RH_FLD_MULTILINE:
    {
        if (!f->value[0]) { snprintf(out, cap, "%s", "<empty>  (Enter: composer)"); break; }
        size_t lines = 1, shown = 0;
        char first[64];
        for (size_t i = 0; f->value[i]; i++) if (f->value[i] == '\n') lines++;
        for (; shown < sizeof(first) - 1 && f->value[shown] && f->value[shown] != '\r' &&
               f->value[shown] != '\n'; shown++) first[shown] = f->value[shown];
        first[shown] = '\0';
        snprintf(out, cap, "%s%s  [%zu line%s, Enter: composer]", first,
                 f->value[shown] ? "..." : "", lines, lines == 1 ? "" : "s");
        break;
    }
    default:
        if (f->value[0]) snprintf(out, cap, "%s", f->value);
        else snprintf(out, cap, "%s", "<empty>");
        break;
    }
}

void rh_view_draw_config(rh_tui_tab *a)
{
    char title[128];
    snprintf(title, sizeof(title), " rawhttp | %s ", rh_tui_mode_name(a->cfg.mode));
    attron(A_BOLD);
    mvaddnstr(0, 1, title, a->cols - 2);
    attroff(A_BOLD);
    mvhline(1, 0, ACS_HLINE, a->cols);

    int top = 2;
    int label_w = 20;
    int val_x = label_w + 3;
    size_t n = a->cfg.field_count;

    for (size_t i = 0; i < n; i++)
    {
        const rh_tui_field *f = &a->cfg.fields[i];
        int y = top + (int)i;
        if (y >= a->rows - 2) break;
        int focused = (a->cfg_focus == (int)i);
        if (focused) attron(A_REVERSE);
        mvprintw(y, 2, "%-*.*s", label_w, label_w, f->label);
        if (focused) attroff(A_REVERSE);

        char vbuf[RH_TUI_VAL_MAX];
        field_value_str(f, vbuf, sizeof(vbuf));
        int editing = focused && a->keymode == RH_TUI_MODE_INSERT &&
                      (f->kind == RH_FLD_TEXT || f->kind == RH_FLD_FILE || f->kind == RH_FLD_NUMBER);
        if (editing) attron(A_UNDERLINE);
        mvprintw(y, val_x, "%-.*s", a->cols - val_x - 2, vbuf);
        if (editing)
        {
            attroff(A_UNDERLINE);
            /* place cursor marker */
            int cx = val_x + (a->editpos < a->cols - val_x - 2 ? a->editpos : a->cols - val_x - 3);
            mvchgat(y, cx, 1, A_REVERSE, 0, NULL);
        }
    }

    /* Execute row */
    int ey = top + (int)n + 1;
    if (ey < a->rows - 2)
    {
        int focused = (a->cfg_focus == (int)n);
        if (focused) attron(A_REVERSE | A_BOLD);
        else attron(A_BOLD);
        mvprintw(ey, 2, "  [ Execute ]  ");
        if (focused) attroff(A_REVERSE | A_BOLD);
        else attroff(A_BOLD);
    }

    /* status bar */
    mvhline(a->rows - 2, 0, ACS_HLINE, a->cols);
    const char *modestr = a->keymode == RH_TUI_MODE_INSERT ? "-- INSERT --" : "NAV";
    const rh_tui_field *ff = (a->cfg_focus < (int)n) ? &a->cfg.fields[a->cfg_focus] : NULL;
    if (a->errmsg[0])
    {
        attron(A_BOLD);
        mvprintw(a->rows - 1, 1, "%.*s", a->cols - 2, a->errmsg);
        attroff(A_BOLD);
    }
    else if (ff && ff->hint)
        mvprintw(a->rows - 1, 1, "%s  |  %.*s", modestr, a->cols - 10, ff->hint);
    else
        mvprintw(a->rows - 1, 1, "%s  |  j/k move  i edit  Enter select/cycle  Esc back  ? help  q quit",
                 modestr);
}

/* ---- results screen ---- */

static void pane_footer(rh_tui_tab *a, int y, int x, int w, int paneidx, rh_lineidx *idx)
{
    char info[64];
    snprintf(info, sizeof(info), " %zu lines%s ", idx->count, idx->truncated ? " (truncated)" : "");
    int l = (int)strlen(info);
    if (l < w - 2) mvaddnstr(y, x + w - 1 - l, info, l);
    (void)a; (void)paneidx;
}

void rh_view_draw_results(rh_tui_tab *a)
{
    pthread_mutex_lock(&a->result.lock);
    int done = a->result.done;
    rh_tui_layout layout = a->result.layout;
    char titlebar[256], status[256];
    snprintf(titlebar, sizeof(titlebar), "%s", a->result.title[0] ? a->result.title : "rawhttp");
    snprintf(status, sizeof(status), "%s", a->result.status);

    /* title bar */
    attron(A_BOLD);
    mvaddnstr(0, 1, titlebar, a->cols - 2);
    attroff(A_BOLD);
    if (!done)
    {
        static const char spin[] = "|/-\\";
        static int tick = 0;
        mvprintw(0, a->cols - 14, "running %c", spin[(tick++) & 3]);
    }
    mvhline(1, 0, ACS_HLINE, a->cols);

    int body_top = 2;
    int body_bot = a->rows - 3;       /* leave 2 lines: separator + footer */
    int body_h = body_bot - body_top + 1;

    if (layout == RH_LAYOUT_SPLIT && a->cols >= 40 && body_h >= 3)
    {
        int pct = (a->split_pct >= 20 && a->split_pct <= 80) ? a->split_pct : 50;
        int lw = a->cols * pct / 100;
        if (lw < 10) lw = 10;
        if (lw > a->cols - 10) lw = a->cols - 10;
        int rw = a->cols - lw;
        rh_view_frame(body_top, 0, body_h, lw);
        rh_view_frame(body_top, lw, body_h, rw);
        frame_title(body_top, 0, lw, a->editing ? "REQUEST [edit]" : "REQUEST",
                    a->focus_pane == 0 || a->editing);
        frame_title(body_top, lw, rw, "RESPONSE", a->focus_pane == 1 && !a->editing);

        int inner_h = body_h - 2;
        a->pane_h = inner_h;
        draw_pane(body_top + 1, 1, inner_h, lw - 2, &a->result.request, &a->idx[0],
                  a->scroll[0], a->hscroll[0]);
        draw_pane(body_top + 1, lw + 1, inner_h, rw - 2, &a->result.response, &a->idx[1],
                  a->scroll[1], a->hscroll[1]);

        /* editing cursor on the REQUEST pane */
        if (a->editing)
        {
            rh_lineidx_rebuild(&a->idx[0], &a->result.request);
            const rh_buf *rb = &a->result.request;
            size_t pos = a->ecur <= rb->len ? a->ecur : rb->len;
            /* line + column of the cursor */
            size_t ls = pos;
            while (ls > 0 && rb->data[ls - 1] != '\n') ls--;
            int col = (int)(pos - ls);
            int line = 0;
            for (size_t i = 0; i < a->idx[0].count; i++)
                if (a->idx[0].off[i] == ls) { line = (int)i; break; }
            int cy = body_top + 1 + (line - a->scroll[0]);
            int cx = 1 + (col - a->hscroll[0]);
            if (cy >= body_top + 1 && cy < body_top + 1 + inner_h && cx >= 1 && cx < lw - 1)
                mvchgat(cy, cx, 1, A_REVERSE, 0, NULL);
        }
        pane_footer(a, body_top + body_h - 1, 0, lw, 0, &a->idx[0]);
        pane_footer(a, body_top + body_h - 1, lw, rw, 1, &a->idx[1]);
    }
    else
    {
        /* single log/table pane (fuzz/scan, or a too-narrow terminal) */
        const char *pt = (layout == RH_LAYOUT_LOG) ? "RESULTS" : "RESPONSE";
        rh_view_frame(body_top, 0, body_h, a->cols);
        frame_title(body_top, 0, a->cols, pt, 1);
        /* the single pane always scrolls the response buffer / pane 1 */
        a->focus_pane = 1;
        a->pane_h = body_h - 2;
        draw_pane(body_top + 1, 1, body_h - 2, a->cols - 2, &a->result.response, &a->idx[1],
                  a->scroll[1], a->hscroll[1]);
        pane_footer(a, body_top + body_h - 1, 0, a->cols, 1, &a->idx[1]);
    }

    /* status + footer */
    mvhline(a->rows - 2, 0, ACS_HLINE, a->cols);
    if (status[0]) mvprintw(a->rows - 2, 2, " %.*s ", a->cols - 6, status);
    pthread_mutex_unlock(&a->result.lock);

    if (a->editing)
    {
        const char *m = (a->keymode == RH_TUI_MODE_INSERT) ? "-- INSERT --" : "NAV";
        mvprintw(a->rows - 1, 1,
                 "%s | i/a Insert  Esc %s  h/j/k/l Move  0/$ gg/G  x Del  Enter RESEND",
                 m, a->keymode == RH_TUI_MODE_INSERT ? "NAV" : "Exit edit");
    }
    else
        mvprintw(a->rows - 1, 1,
                 "Ctrl+w w Switch | +/- Resize | i Edit req | j/k Scroll | gg/G | h/l Pan | Esc Back | ? Help | q Quit");
}

/* ---- composer screen ---- */

/* Walk a buffer line by line (split on '\n'), drawing [scroll, scroll+h) into
 * the box at (y,x) w*h. If cur_line/cur_col are >= 0, mark that cell reverse. */
static void compose_pane(int y, int x, int h, int w, const rh_buf *b, int scroll,
                         int cur_line, int cur_col)
{
    int line = 0;
    size_t i = 0, n = b ? b->len : 0;
    for (;;)
    {
        if (line >= scroll + h) break;
        size_t s = i;
        while (i < n && b->data[i] != '\n') i++;
        if (line >= scroll)
        {
            int ry = y + (line - scroll);
            int col = 0;
            for (size_t k = s; k < i && col < w; k++, col++)
            {
                unsigned char c = (unsigned char)b->data[k];
                mvaddch(ry, x + col, (c >= 32 && c < 127) ? c : '.');
            }
        }
        if (i >= n) break;
        i++;   /* skip '\n' */
        line++;
    }
    if (cur_line >= scroll && cur_line < scroll + h && cur_col >= 0 && cur_col < w)
        mvchgat(y + (cur_line - scroll), x + cur_col, 1, A_REVERSE, 0, NULL);
}

void rh_view_draw_compose(rh_tui_tab *a)
{
    char title[128];
    snprintf(title, sizeof(title), " rawhttp | %s | payload composer ",
             rh_tui_mode_name(a->cfg.mode));
    attron(A_BOLD);
    mvaddnstr(0, 1, title, a->cols - 2);
    attroff(A_BOLD);
    mvhline(1, 0, ACS_HLINE, a->cols);

    /* locked constants, pulled from the config page */
    const rh_tui_field *tech = rh_tui_config_find_c(&a->cfg,
                                a->cfg.mode == RH_MODE_H2SMUGGLE ? RH_F_H2TECH : RH_F_TECH);
    const rh_tui_field *tgt  = rh_tui_config_find_c(&a->cfg, RH_F_TARGET);
    const rh_tui_field *sh   = rh_tui_config_find_c(&a->cfg, RH_F_SMUGHOST);
    const rh_tui_field *pth  = rh_tui_config_find_c(&a->cfg, RH_F_PATH);
    const char *techv = (tech && tech->choices) ? tech->choices[tech->choice] : "?";
    attron(A_DIM);
    if (a->cfg.mode == RH_MODE_CSD)
        mvprintw(2, 2, "locked (edit on config page):  mode CSD   target %s",
                 tgt ? tgt->value : "");
    else
        mvprintw(2, 2, "locked (edit on config page):  technique %s   target %s",
                 techv, tgt ? tgt->value : "");
    mvprintw(3, 2, "host %s   path %s",
             (sh && sh->value[0]) ? sh->value : "(= target)", pth ? pth->value : "/");
    attroff(A_DIM);

    int body_top = 5;
    int body_bot = a->rows - 3;
    int body_h = body_bot - body_top + 1;
    if (body_h < 3) { mvprintw(a->rows - 1, 1, "window too small"); return; }

    int lw = a->cols * 52 / 100;
    if (lw < 12) lw = 12;
    if (lw > a->cols - 12) lw = a->cols - 12;
    int rw = a->cols - lw;
    rh_view_frame(body_top, 0, body_h, lw);
    rh_view_frame(body_top, lw, body_h, rw);
    frame_title(body_top, 0, lw, "PAYLOAD (editable)", a->compose_pane == 0);
    frame_title(body_top, lw, rw, "ASSEMBLED REQUEST (preview)", a->compose_pane == 1);

    int inner_h = body_h - 2;

    /* cursor line/col within the compose buffer */
    int cl = 0, cc = 0;
    for (size_t k = 0; k < a->compose_cur && k < a->compose.len; k++)
        if (a->compose.data[k] == '\n') { cl++; cc = 0; } else cc++;
    /* keep the cursor line visible */
    if (cl < a->compose_scroll) a->compose_scroll = cl;
    if (cl >= a->compose_scroll + inner_h) a->compose_scroll = cl - inner_h + 1;
    if (a->compose_scroll < 0) a->compose_scroll = 0;

    compose_pane(body_top + 1, 1, inner_h, lw - 2, &a->compose, a->compose_scroll,
                 a->compose_pane == 0 ? cl : -1, cc);

    /* live preview, rebuilt each draw so it tracks the unsaved edits: copy the
     * config and overwrite the smuggled field with the current buffer (LF->CRLF
     * exactly as compose_save() will store it). */
    rh_tui_config tmp = a->cfg;
    rh_tui_field *sf = rh_tui_config_find(&tmp, RH_F_SMUGGLED);
    if (sf)
    {
        size_t o = 0;
        for (size_t i = 0; i < a->compose.len && o + 2 < RH_TUI_VAL_MAX; i++)
        {
            char c = a->compose.data[i];
            if (c == '\n') { sf->value[o++] = '\r'; sf->value[o++] = '\n'; }
            else sf->value[o++] = c;
        }
        sf->value[o] = '\0';
    }
    rh_buf pv;
    char perr[128] = {0};
    if (rh_tui_smuggle_preview(&tmp, &pv, perr, sizeof(perr)) == RH_OK)
    {
        compose_pane(body_top + 1, lw + 1, inner_h, rw - 2, &pv, a->preview_scroll, -1, -1);
        rh_buf_free(&pv);
    }

    mvhline(a->rows - 2, 0, ACS_HLINE, a->cols);
    if (perr[0]) mvprintw(a->rows - 2, 2, " %.*s ", a->cols - 6, perr);
    mvprintw(a->rows - 1, 1,
             "INSERT text  |  Tab switch pane  |  j/k scroll preview  |  Esc save & back  |  lines joined with CRLF");
}
