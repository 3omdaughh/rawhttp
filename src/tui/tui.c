#define _POSIX_C_SOURCE 200809L

#include "tui/tui.h"

#include <ncurses.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "tui/tui_config.h"
#include "tui/tui_exec.h"
#include "tui/tui_keys.h"
#include "tui/tui_tabs.h"
#include "tui/tui_edit.h"
#include "tui/tui_view.h"

/* Set by the signal handler; the main loop polls it and exits cleanly so the
 * terminal is always restored (endwin) even on Ctrl+C. */
static volatile sig_atomic_t g_sigexit = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_sigexit = 1;
}

/* Translate an ncurses key code into the pure state machine's vocabulary. */
static int map_key(int ch)
{
    switch (ch)
    {
    case KEY_UP:        return RH_TUI_K_UP;
    case KEY_DOWN:      return RH_TUI_K_DOWN;
    case KEY_LEFT:      return RH_TUI_K_LEFT;
    case KEY_RIGHT:     return RH_TUI_K_RIGHT;
    case KEY_BACKSPACE:
    case 127:
    case 8:             return RH_TUI_K_BACKSPACE;
    case KEY_ENTER:
    case '\n':
    case '\r':          return RH_TUI_K_ENTER;
    case 27:            return RH_TUI_K_ESC;
    case KEY_RESIZE:    return RH_TUI_K_RESIZE;
    default:            return ch;     /* ASCII incl. Tab(9) and Ctrl+w(0x17) */
    }
}

/* ---- menu + help (small enough to live with the loop) ---- */

/* Slanted figlet logo (same letterforms as the CLI startup banner), 43 cols. */
static const char *const g_logo[] = {
    "                        __    __  __      ",
    "   _________ __      __/ /_  / /_/ /_____ ",
    "  / ___/ __ `/ | /| / / __ \\/ __/ __/ __ \\",
    " / /  / /_/ /| |/ |/ / / / / /_/ /_/ /_/ /",
    "/_/   \\__,_/ |__/|__/_/ /_/\\__/\\__/ .___/ ",
    "                                 /_/      ",
};
#define RH_LOGO_ROWS ((int)(sizeof(g_logo) / sizeof(g_logo[0])))
#define RH_LOGO_W 43

static void draw_menu(rh_tui_tab *a)
{
    const char *sub = "HTTP Client & Desync Toolkit";
    static const char *cred1 = "Author: Mohamed Emad  <3omdaughh@proton.me>";
    rh_view_frame(0, 0, a->rows - 1, a->cols);

    int cx = a->cols / 2;
    int y = 1;

    /* Full ASCII logo when it fits; compact title otherwise. */
    if (a->cols >= RH_LOGO_W + 4 && a->rows >= 23)
    {
        attron(A_BOLD);
        for (int i = 0; i < RH_LOGO_ROWS; i++)
            mvaddnstr(y + i, cx - RH_LOGO_W / 2, g_logo[i], RH_LOGO_W);
        attroff(A_BOLD);
        y += RH_LOGO_ROWS + 1;
    }
    else
    {
        const char *logo = "rawhttp";
        attron(A_BOLD);
        mvaddnstr(y, cx - (int)strlen(logo) / 2, logo, (int)strlen(logo));
        attroff(A_BOLD);
        y += 2;
    }

    mvaddnstr(y++, cx - (int)strlen(sub) / 2, sub, (int)strlen(sub));
    y++;
    mvaddnstr(y++, cx - (int)strlen(cred1) / 2, cred1, (int)strlen(cred1));
    y++;

    mvaddnstr(y++, 4, "Select an operating mode:", 25);
    y++;
    int modes_top = y;

    for (int i = 0; i < RH_MODE_COUNT; i++)
    {
        int yy = modes_top + i;
        if (yy >= a->rows - 2) break;
        int sel = (a->menu_sel == i);
        if (sel)
        {
            attron(A_REVERSE);
            mvprintw(yy, 6, "> %-22s", rh_tui_mode_name(i));
            attroff(A_REVERSE);
        }
        else
            mvprintw(yy, 6, "  %-22s", rh_tui_mode_name(i));
        mvaddnstr(yy, 32, rh_tui_mode_desc(i), a->cols - 34);
    }

    mvhline(a->rows - 2, 1, ACS_HLINE, a->cols - 2);
    mvprintw(a->rows - 1, 1, "j/k Navigate   Enter Select   ? Help   q Quit");
}

static void draw_help(rh_tui_tab *a)
{
    rh_view_frame(0, 0, a->rows - 1, a->cols);
    attron(A_BOLD);
    mvaddnstr(1, 2, "rawhttp TUI - Help", 18);
    attroff(A_BOLD);

    static const char *lines[] = {
        "",
        "Tabs (NAV mode, every screen):",
        "  gn   :tabnew [NAME]      open a new tab",
        "  gx   :tabclose   :q      close this tab (:q on the last one quits)",
        "  gr   :tabrename [NAME]   rename this tab (empty = automatic name)",
        "  gt   :tabnext            next tab",
        "  gT   :tabprevious        previous tab",
        "  3gt  :tabnext 3          go to tab 3",
        "  q    :qa                 quit (asks first when several tabs are open)",
        "  Each tab has its own mode, options, request and response. A '*' in",
        "  the tab bar marks a tab whose request is still running.",
        "",
        "Modes:",
        "  Normal    protocol-aware HTTP client (GET/POST, headers, body, proxy)",
        "  Raw       send a file's bytes verbatim to host:port",
        "  Smuggle   build + send a CL.TE/TE.CL/CL.CL/TE.TE/0.CL/CL.0 desync payload",
        "  CSD       client-side desync: poison + follow-up on one conn, auto verdict",
        "  Fuzz      replay a mutation corpus against a template, diff vs baseline",
        "  Scan      fetch many URLs concurrently",
        "  HTTP/2    send one H2 request on stream 1, decode the response",
        "  H2 Smuggle  H2->H1 downgrade desync (cl/te/crlf value, crlfn name)",
        "",
        "Navigation (NAV mode):",
        "  j / Down        move down / scroll down",
        "  k / Up          move up / scroll up",
        "  h / l           move left / right (pan long lines)",
        "  gg              jump to beginning",
        "  G               jump to end",
        "  Enter           select / cycle a choice / Execute",
        "  Esc             go back to the previous screen",
        "  ?               this help",
        "  q               quit",
        "",
        "Editing (INSERT mode):",
        "  i               enter INSERT on a text field",
        "  Esc             leave INSERT (back to NAV)",
        "  Tab             inserts a literal tab (never switches windows)",
        "  j k h l         typed literally as text in INSERT",
        "",
        "Results windows:",
        "  Ctrl+w w        switch between REQUEST and RESPONSE windows",
        "                  (press Ctrl+w, release, then w - not a chord)",
        "  Ctrl+w alone    does nothing until the next key",
        "  + / -           grow / shrink the focused window",
        "",
        "Request editor (results screen, Normal + HTTP/2):",
        "  i               edit the REQUEST window in place (Vim-style)",
        "  h/j/k/l 0 $ gg G move   x delete   a append   Esc leave to NAV",
        "  Enter (NAV)     resend the edited request (HTTP/2 is re-encoded)",
        "",
        "Smuggled-payload composer (Smuggle + CSD + HTTP/2 Smuggling):",
        "  On the 'Smuggled payload' field press Enter to open a full editor.",
        "  Left pane edits the payload (multi-line); lines are joined with CRLF.",
        "  Right pane previews the whole assembled request; the technique,",
        "  target, host and path stay locked (change them on the config page).",
        "  Tab switches panes, Esc saves and returns.",
        NULL,
    };
    int n = (int)(sizeof(lines) / sizeof(lines[0])) - 1;
    int h = a->rows - 4;                        /* rows 2 .. rows-3 */
    if (a->help_scroll > n - h) a->help_scroll = n - h;
    if (a->help_scroll < 0) a->help_scroll = 0;
    for (int i = 0; i < h && a->help_scroll + i < n; i++)
        mvaddnstr(2 + i, 2, lines[a->help_scroll + i], a->cols - 4);

    mvprintw(a->rows - 1, 1, "j/k scroll   Esc / ? / q  return");
}

static void draw_too_small(rh_tui_tab *a)
{
    mvprintw(0, 0, "Terminal too small (%dx%d).", a->cols, a->rows + 1);
    mvprintw(1, 0, "Need at least 40x10. Resize, or press q to quit.");
}

/* ---- field editing ---- */

static void field_insert_char(rh_tui_field *f, int *pos, int ch)
{
    size_t len = strlen(f->value);
    if (len + 1 >= RH_TUI_VAL_MAX) return;
    if (*pos > (int)len) *pos = (int)len;
    memmove(f->value + *pos + 1, f->value + *pos, len - (size_t)*pos + 1);
    f->value[*pos] = (char)ch;
    (*pos)++;
}

static void field_backspace(rh_tui_field *f, int *pos)
{
    size_t len = strlen(f->value);
    if (*pos <= 0) return;
    memmove(f->value + *pos - 1, f->value + *pos, len - (size_t)*pos + 1);
    (*pos)--;
}

static void cycle_choice(rh_tui_field *f, int dir)
{
    if (f->kind == RH_FLD_TOGGLE) { f->choice = !f->choice; return; }
    if (f->kind == RH_FLD_CHOICE)
    {
        size_t n = rh_tui_field_choice_count(f);
        if (!n) return;
        f->choice = (int)(((size_t)f->choice + (dir >= 0 ? 1 : n - 1)) % n);
    }
}

/* ---- scroll helpers ---- */

static void clamp_scroll(rh_tui_tab *a, int pane)
{
    pthread_mutex_lock(&a->result.lock);
    const rh_buf *b = pane == 0 ? &a->result.request : &a->result.response;
    rh_lineidx_rebuild(&a->idx[pane], b);
    int max = (int)a->idx[pane].count - 1;
    pthread_mutex_unlock(&a->result.lock);
    if (max < 0) max = 0;
    if (a->scroll[pane] > max) a->scroll[pane] = max;
    if (a->scroll[pane] < 0) a->scroll[pane] = 0;
    if (a->hscroll[pane] < 0) a->hscroll[pane] = 0;
}

static void scroll_bottom(rh_tui_tab *a, int pane)
{
    pthread_mutex_lock(&a->result.lock);
    const rh_buf *b = pane == 0 ? &a->result.request : &a->result.response;
    rh_lineidx_rebuild(&a->idx[pane], b);
    int count = (int)a->idx[pane].count;
    pthread_mutex_unlock(&a->result.lock);
    int h = a->pane_h > 0 ? a->pane_h : 1;
    a->scroll[pane] = count > h ? count - h : 0;
}

/* ---- per-screen input ---- */

/* ---- payload composer (multi-line smuggled-payload editor) ---- */

/* Load the focused MULTILINE field into the compose buffer and open the
 * composer. The field stores CRLF line endings; the editor works in LF. */
static void compose_open(rh_tui_tab *a)
{
    rh_tui_field *f = (a->cfg_focus < (int)a->cfg.field_count) ? &a->cfg.fields[a->cfg_focus] : NULL;
    if (!f || f->kind != RH_FLD_MULTILINE) return;
    a->compose_field = (int)f->id;
    a->compose.len = 0;
    size_t vl = strlen(f->value);
    for (size_t i = 0; i < vl; i++)
    {
        char c = f->value[i];
        if (c == '\r' && i + 1 < vl && f->value[i + 1] == '\n') continue;   /* CRLF -> LF */
        rh_buf_append(&a->compose, &c, 1);
    }
    a->compose_cur = a->compose.len;
    a->compose_scroll = a->preview_scroll = 0;
    a->compose_pane = 0;
    a->screen = RH_SCR_COMPOSE;
    a->keymode = RH_TUI_MODE_INSERT;
}

/* Write the compose buffer back into its field (LF -> CRLF) and return. */
static void compose_save(rh_tui_tab *a)
{
    rh_tui_field *f = rh_tui_config_find(&a->cfg, (rh_tui_field_id)a->compose_field);
    if (f)
    {
        size_t o = 0;
        for (size_t i = 0; i < a->compose.len && o + 2 < RH_TUI_VAL_MAX; i++)
        {
            char c = a->compose.data[i];
            if (c == '\n') { f->value[o++] = '\r'; f->value[o++] = '\n'; }
            else f->value[o++] = c;
        }
        f->value[o] = '\0';
    }
    a->compose_field = 0;
    a->screen = RH_SCR_CONFIG;
    a->keymode = RH_TUI_MODE_NAV;
}

/* returns 1 to quit the app */
static int handle_menu(rh_tui_tab *a, rh_tui_action act)
{
    switch (act)
    {
    case RH_ACT_DOWN: if (a->menu_sel < RH_MODE_COUNT - 1) a->menu_sel++; break;
    case RH_ACT_UP:   if (a->menu_sel > 0) a->menu_sel--; break;
    case RH_ACT_TOP:    a->menu_sel = 0; break;
    case RH_ACT_BOTTOM: a->menu_sel = RH_MODE_COUNT - 1; break;
    case RH_ACT_SELECT:
        rh_tui_config_init(&a->cfg, a->menu_sel);
        a->have_cfg = 1;
        a->cfg_focus = 0;
        a->keymode = RH_TUI_MODE_NAV;
        a->errmsg[0] = '\0';
        a->screen = RH_SCR_CONFIG;
        break;
    case RH_ACT_HELP: a->prev_screen = RH_SCR_MENU; a->screen = RH_SCR_HELP; break;
    case RH_ACT_QUIT: return 1;
    default: break;
    }
    return 0;
}

static void start_execution(rh_tui_tab *a)
{
    char err[256];
    if (a->worker_active)
    {
        snprintf(a->errmsg, sizeof(a->errmsg),
                 "previous request still running in this tab (gn opens another tab)");
        return;
    }
    if (!rh_tui_config_validate(&a->cfg, err, sizeof(err)))
    {
        snprintf(a->errmsg, sizeof(a->errmsg), "%s", err);
        return;
    }
    a->errmsg[0] = '\0';
    a->scroll[0] = a->scroll[1] = 0;
    a->hscroll[0] = a->hscroll[1] = 0;
    a->idx[0].count = a->idx[1].count = 0;   /* new bytes may have the old length */
    a->focus_pane = 0;
    if (rh_tui_exec_start(&a->result, &a->cfg, &a->worker) != 0)
    {
        snprintf(a->errmsg, sizeof(a->errmsg), "failed to start worker thread");
        return;
    }
    a->worker_active = 1;
    a->screen = RH_SCR_RESULTS;
}

static int handle_config(rh_tui_tab *a, rh_tui_action act, int ch)
{
    int nfields = (int)a->cfg.field_count;
    rh_tui_field *f = (a->cfg_focus < nfields) ? &a->cfg.fields[a->cfg_focus] : NULL;

    if (a->keymode == RH_TUI_MODE_INSERT)
    {
        switch (act)
        {
        case RH_ACT_INSERT_CHAR:      if (f) field_insert_char(f, &a->editpos, ch); break;
        case RH_ACT_INSERT_BACKSPACE: if (f) field_backspace(f, &a->editpos); break;
        case RH_ACT_LEFT:  if (a->editpos > 0) a->editpos--; break;
        case RH_ACT_RIGHT: if (f && a->editpos < (int)strlen(f->value)) a->editpos++; break;
        case RH_ACT_LEAVE_INSERT:
        case RH_ACT_INSERT_SUBMIT:
            a->keymode = RH_TUI_MODE_NAV;
            break;
        default: break;
        }
        return 0;
    }

    switch (act)
    {
    case RH_ACT_DOWN: if (a->cfg_focus < nfields) a->cfg_focus++; break;  /* nfields == Execute */
    case RH_ACT_UP:   if (a->cfg_focus > 0) a->cfg_focus--; break;
    case RH_ACT_TOP:    a->cfg_focus = 0; break;
    case RH_ACT_BOTTOM: a->cfg_focus = nfields; break;
    case RH_ACT_ENTER_INSERT:
        if (f && f->kind == RH_FLD_MULTILINE) compose_open(a);
        else if (f && (f->kind == RH_FLD_TEXT || f->kind == RH_FLD_FILE || f->kind == RH_FLD_NUMBER))
        {
            a->keymode = RH_TUI_MODE_INSERT;
            a->editpos = (int)strlen(f->value);
        }
        break;
    case RH_ACT_SELECT:
        if (!f) { start_execution(a); }         /* Execute row */
        else if (f->kind == RH_FLD_CHOICE || f->kind == RH_FLD_TOGGLE) cycle_choice(f, +1);
        else if (f->kind == RH_FLD_MULTILINE) compose_open(a);
        else { a->keymode = RH_TUI_MODE_INSERT; a->editpos = (int)strlen(f->value); }
        break;
    case RH_ACT_RIGHT: if (f && (f->kind == RH_FLD_CHOICE || f->kind == RH_FLD_TOGGLE)) cycle_choice(f, +1); break;
    case RH_ACT_LEFT:  if (f && (f->kind == RH_FLD_CHOICE || f->kind == RH_FLD_TOGGLE)) cycle_choice(f, -1); break;
    case RH_ACT_HELP: a->prev_screen = RH_SCR_CONFIG; a->screen = RH_SCR_HELP; break;
    case RH_ACT_BACK: a->screen = RH_SCR_MENU; break;
    case RH_ACT_QUIT: return 1;
    default: break;
    }
    return 0;
}

/* ---- REQUEST-window editor (Repeater) ----
 *
 * A compact modal editor over result.request (raw bytes). Vim-flavoured:
 * INSERT types/deletes; NAV (Esc) moves with h/j/k/l, 0/$, gg/G, deletes with
 * x, enters INSERT with i/a; Enter (NAV) resends the edited bytes verbatim;
 * Esc (NAV) leaves the editor. Driven by raw key codes so it never collides
 * with the global navigation machine. Safe to touch the buffer directly: the
 * editor only runs when no worker is active. */

static void rbuf_insert(rh_buf *b, size_t pos, int ch)
{
    if (pos > b->len) pos = b->len;
    if (b->len + 1 > b->cap)
    {
        size_t nc = b->cap ? b->cap * 2 : 64;
        char *nd = realloc(b->data, nc);
        if (!nd) return;
        b->data = nd;
        b->cap = nc;
    }
    memmove(b->data + pos + 1, b->data + pos, b->len - pos);
    b->data[pos] = (char)ch;
    b->len++;
}

static void rbuf_delete(rh_buf *b, size_t pos)
{
    if (pos >= b->len) return;
    memmove(b->data + pos, b->data + pos + 1, b->len - pos - 1);
    b->len--;
}

/* line start offset at or before `pos` */
static size_t line_start(const rh_buf *b, size_t pos)
{
    while (pos > 0 && b->data[pos - 1] != '\n') pos--;
    return pos;
}
static size_t line_end(const rh_buf *b, size_t pos)
{
    while (pos < b->len && b->data[pos] != '\n') pos++;
    return pos;   /* index of the '\n' or b->len */
}

/* Move `cur` one visual line down, keeping its column where the next line is
 * long enough; otherwise clamp to that line's end. Returns cur unchanged when
 * already on the last line. */
static size_t cur_line_down(const rh_buf *b, size_t cur)
{
    size_t col = cur - line_start(b, cur);
    size_t nl  = line_end(b, cur);
    if (nl < b->len)
    {
        size_t ns = nl + 1;
        size_t ne = line_end(b, ns);
        return ns + col < ne ? ns + col : ne;
    }
    return cur;
}
/* Move `cur` one visual line up, same column-keeping rule. */
static size_t cur_line_up(const rh_buf *b, size_t cur)
{
    size_t ls  = line_start(b, cur);
    size_t col = cur - ls;
    if (ls > 0)
    {
        size_t ps = line_start(b, ls - 1);
        size_t pe = ls - 1;
        return ps + col < pe ? ps + col : pe;
    }
    return cur;
}

/* keep the cursor's line within the request pane viewport */
static void editor_follow_cursor(rh_tui_tab *a)
{
    rh_lineidx_rebuild(&a->idx[0], &a->result.request);
    /* find the line containing ecur */
    size_t ls = line_start(&a->result.request, a->ecur);
    int line = 0;
    for (size_t i = 0; i < a->idx[0].count; i++)
        if (a->idx[0].off[i] == ls) { line = (int)i; break; }
    int h = a->pane_h > 0 ? a->pane_h : 1;
    if (line < a->scroll[0]) a->scroll[0] = line;
    if (line >= a->scroll[0] + h) a->scroll[0] = line - h + 1;
    if (a->scroll[0] < 0) a->scroll[0] = 0;
}

/* Edits a->result.request. `gg`, counts, the tab keys and `:` never get here:
 * the main loop resolves them first through rh_tui_prefix_feed(). */
static int handle_editor(rh_tui_tab *a, int ch)
{
    rh_buf *b = &a->result.request;

    if (a->keymode == RH_TUI_MODE_INSERT)
    {
        switch (ch)
        {
        case 27:                                   a->keymode = RH_TUI_MODE_NAV; break;
        case KEY_BACKSPACE: case 127: case 8:
            if (a->ecur > 0) { rbuf_delete(b, a->ecur - 1); a->ecur--; }
            break;
        case KEY_ENTER: case '\n': case '\r':
            rbuf_insert(b, a->ecur, '\n'); a->ecur++;
            break;
        case KEY_LEFT:  if (a->ecur > 0) a->ecur--; break;
        case KEY_RIGHT: if (a->ecur < b->len) a->ecur++; break;
        case KEY_UP:    a->ecur = cur_line_up(b, a->ecur); break;
        case KEY_DOWN:  a->ecur = cur_line_down(b, a->ecur); break;
        case KEY_HOME:  a->ecur = line_start(b, a->ecur); break;
        case KEY_END:   a->ecur = line_end(b, a->ecur); break;
        case KEY_RESIZE: break;
        default:
            if (ch == '\t' || (ch >= 0x20 && ch < 0x7f) || (ch >= 0x80 && ch <= 0xff))
            {
                rbuf_insert(b, a->ecur, ch);
                a->ecur++;
            }
            break;
        }
        editor_follow_cursor(a);
        return 0;
    }

    /* NAV sub-mode */
    switch (ch)
    {
    case 27:                                       /* Esc: leave editor */
        a->editing = 0;
        a->keymode = RH_TUI_MODE_NAV;
        break;
    case 'i':                                      a->keymode = RH_TUI_MODE_INSERT; break;
    case 'a':
        if (a->ecur < b->len) a->ecur++;
        a->keymode = RH_TUI_MODE_INSERT;
        break;
    case 'h': case KEY_LEFT:  if (a->ecur > 0) a->ecur--; break;
    case 'l': case KEY_RIGHT: if (a->ecur < b->len) a->ecur++; break;
    case 'j': case KEY_DOWN:                       a->ecur = cur_line_down(b, a->ecur); break;
    case 'k': case KEY_UP:                         a->ecur = cur_line_up(b, a->ecur); break;
    case '0': case KEY_HOME:                       a->ecur = line_start(b, a->ecur); break;
    case '$': case KEY_END:                        a->ecur = line_end(b, a->ecur); break;
    case 'G':                                      a->ecur = b->len; break;
    case 'x':                                      rbuf_delete(b, a->ecur); break;
    case KEY_ENTER: case '\n': case '\r':          /* resend edited bytes */
    {
        int started = a->result.resend_h2
            ? rh_tui_exec_resend_h2(&a->result, b->data, b->len, &a->worker)
            : rh_tui_exec_resend(&a->result, b->data, b->len, &a->worker);
        if (started == 0)
        {
            a->worker_active = 1;
            a->editing = 0;
            a->keymode = RH_TUI_MODE_NAV;
            a->scroll[1] = 0;
            a->idx[1].count = 0;
        }
        break;
    }
    case KEY_RESIZE: break;
    default: break;
    }
    editor_follow_cursor(a);
    return 0;
}

/* Composer input: raw keys. Pane 0 edits the payload text; pane 1 scrolls the
 * preview; Tab toggles panes; Esc saves and returns to the config screen. */
static int handle_compose(rh_tui_tab *a, int ch)
{
    rh_buf *b = &a->compose;
    if (ch == 27) { compose_save(a); return 0; }
    if (ch == '\t') { a->compose_pane = !a->compose_pane; return 0; }

    if (a->compose_pane == 1)
    {
        switch (ch)
        {
        case 'j': case KEY_DOWN: a->preview_scroll++; break;
        case 'k': case KEY_UP:   if (a->preview_scroll > 0) a->preview_scroll--; break;
        case 'g':                a->preview_scroll = 0; break;
        default: break;
        }
        return 0;
    }

    switch (ch)
    {
    case KEY_BACKSPACE: case 127: case 8:
        if (a->compose_cur > 0) { rbuf_delete(b, a->compose_cur - 1); a->compose_cur--; }
        break;
    case KEY_ENTER: case '\n': case '\r':
        rbuf_insert(b, a->compose_cur, '\n'); a->compose_cur++;
        break;
    case KEY_LEFT:  if (a->compose_cur > 0) a->compose_cur--; break;
    case KEY_RIGHT: if (a->compose_cur < b->len) a->compose_cur++; break;
    case KEY_DOWN:  a->compose_cur = cur_line_down(b, a->compose_cur); break;
    case KEY_UP:    a->compose_cur = cur_line_up(b, a->compose_cur); break;
    case KEY_HOME:  a->compose_cur = line_start(b, a->compose_cur); break;
    case KEY_END:   a->compose_cur = line_end(b, a->compose_cur); break;
    case KEY_RESIZE: break;
    default:
        if (ch >= 0x20 && ch < 0x7f) { rbuf_insert(b, a->compose_cur, ch); a->compose_cur++; }
        break;
    }
    return 0;
}

static int handle_results(rh_tui_tab *a, rh_tui_action act)
{
    int p = a->focus_pane;
    switch (act)
    {
    case RH_ACT_SWITCH_WINDOW:
        /* only meaningful in the split layout */
        pthread_mutex_lock(&a->result.lock);
        if (a->result.layout == RH_LAYOUT_SPLIT) a->focus_pane = !a->focus_pane;
        pthread_mutex_unlock(&a->result.lock);
        break;
    case RH_ACT_DOWN:  a->scroll[p]++; clamp_scroll(a, p); break;
    case RH_ACT_UP:    a->scroll[p]--; clamp_scroll(a, p); break;
    case RH_ACT_LEFT:  if (a->hscroll[p] > 0) a->hscroll[p]--; break;
    case RH_ACT_RIGHT: a->hscroll[p]++; break;
    case RH_ACT_TOP:    a->scroll[p] = 0; a->hscroll[p] = 0; break;
    case RH_ACT_BOTTOM: scroll_bottom(a, p); break;
    case RH_ACT_GROW:
    case RH_ACT_SHRINK:
    {
        /* Resize the focused window in the split layout. Growing the right
         * pane = shrinking the left (split_pct), and vice-versa. */
        int delta = (act == RH_ACT_GROW ? 5 : -5);
        if (a->focus_pane == 1) delta = -delta;   /* right pane grows as left % falls */
        a->split_pct += delta;
        if (a->split_pct < 20) a->split_pct = 20;
        if (a->split_pct > 80) a->split_pct = 80;
        break;
    }
    case RH_ACT_ENTER_INSERT:
    {
        /* Edit the REQUEST window in place (Repeater). Only where the pane
         * holds the literal request bytes (normal mode), only once the run is
         * done, and only on the REQUEST pane. */
        pthread_mutex_lock(&a->result.lock);
        int ok = a->result.can_resend && a->result.done && !a->worker_active &&
                 a->result.layout == RH_LAYOUT_SPLIT;
        pthread_mutex_unlock(&a->result.lock);
        if (ok)
        {
            a->focus_pane = 0;
            a->editing = 1;
            a->keymode = RH_TUI_MODE_INSERT;
            a->ecur = 0;
        }
        break;
    }
    case RH_ACT_HELP: a->prev_screen = RH_SCR_RESULTS; a->screen = RH_SCR_HELP; break;
    case RH_ACT_BACK:
        /* Return to config to tweak + rerun. Never wait for a running worker
         * here: that would freeze every tab. start_execution() refuses to
         * start a second one until it is done. */
        a->screen = RH_SCR_CONFIG;
        break;
    case RH_ACT_QUIT: return 1;
    default: break;
    }
    return 0;
}

static int handle_help(rh_tui_tab *a, rh_tui_action act)
{
    if (act == RH_ACT_DOWN) a->help_scroll++;
    if (act == RH_ACT_UP) a->help_scroll--;      /* clamped when drawn */
    if (act == RH_ACT_TOP) a->help_scroll = 0;
    if (act == RH_ACT_BACK || act == RH_ACT_HELP || act == RH_ACT_QUIT || act == RH_ACT_SELECT)
        a->screen = a->prev_screen;
    return 0;
}

/* ---- tabs ---- */

typedef enum
{
    RH_PROMPT_NONE = 0,
    RH_PROMPT_COMMAND,      /* ':' line */
    RH_PROMPT_RENAME,
    RH_PROMPT_QUIT,         /* y/n */
} rh_tui_prompt;

typedef struct
{
    rh_tui_tab *tabs[RH_TUI_MAX_TABS];   /* heap-allocated: workers hold pointers into them */
    int count;
    int active;
    rh_tui_tab *closing;                 /* closed while their worker was still running */

    rh_tui_prompt prompt;                /* line editor on the bottom row */
    char input[128];
    size_t input_len;
    char msg[128];                       /* one-shot message, cleared by the next key */
} rh_tui_ws;

/* The tab bar is a line taken from the top of the screen with ripoffline(), so
 * stdscr - and every screen renderer - simply starts one row lower. */
static WINDOW *g_tabbar;

static int tabbar_init(WINDOW *w, int cols)
{
    (void)cols;
    g_tabbar = w;
    return 0;
}

static const char *tab_label(const rh_tui_tab *t)
{
    if (t->name[0]) return t->name;
    return t->have_cfg ? rh_tui_mode_name(t->cfg.mode) : "new";
}

static void draw_tabbar(const rh_tui_ws *ws)
{
    static const char hint[] = "gn new  gx close  gr rename  gt next ";
    if (!g_tabbar) return;

    int cols = getmaxx(g_tabbar);
    char label[RH_TUI_MAX_TABS][RH_TUI_TAB_NAME_MAX + 16];
    int width[RH_TUI_MAX_TABS];
    for (int i = 0; i < ws->count; i++)
        width[i] = snprintf(label[i], sizeof(label[i]), " %d:%s%s ", i + 1, tab_label(ws->tabs[i]),
                            ws->tabs[i]->worker_active ? "*" : "");

    werase(g_tabbar);
    /* columns 0 and cols-1 are kept for the "more tabs" markers */
    int i = rh_tui_tabbar_first(width, ws->active, cols - 2);
    if (i > 0) mvwaddch(g_tabbar, 0, 0, '<');
    int x = 1;
    for (; i < ws->count && x + width[i] <= cols - 1; i++)
    {
        if (i == ws->active) wattron(g_tabbar, A_REVERSE | A_BOLD);
        mvwaddstr(g_tabbar, 0, x, label[i]);
        if (i == ws->active) wattroff(g_tabbar, A_REVERSE | A_BOLD);
        x += width[i];
    }
    if (i < ws->count) mvwaddch(g_tabbar, 0, cols - 1, '>');
    else if (x + 2 + (int)sizeof(hint) <= cols)
    {
        wattron(g_tabbar, A_DIM);
        mvwaddstr(g_tabbar, 0, cols - (int)sizeof(hint) + 1, hint);
        wattroff(g_tabbar, A_DIM);
    }
    wnoutrefresh(g_tabbar);
}

/* Prompt / message line, drawn over the screen's own footer. */
static void draw_prompt(const rh_tui_ws *ws)
{
    int rows, cols;
    getmaxyx(stdscr, rows, cols);
    if (ws->prompt == RH_PROMPT_NONE && !ws->msg[0]) return;

    move(rows - 1, 0);
    clrtoeol();
    if (ws->prompt == RH_PROMPT_NONE)
    {
        attron(A_BOLD);
        mvaddnstr(rows - 1, 1, ws->msg, cols - 2);
        attroff(A_BOLD);
        return;
    }
    if (ws->prompt == RH_PROMPT_QUIT)
    {
        mvprintw(rows - 1, 1, "Quit and discard %d tabs? (y/n)", ws->count);
        return;
    }
    const char *lead = ws->prompt == RH_PROMPT_COMMAND ? ":" : "Rename tab: ";
    mvaddstr(rows - 1, 0, lead);
    /* keep the end of a long line visible */
    int room = cols - (int)strlen(lead) - 2;
    size_t from = ws->input_len > (size_t)room ? ws->input_len - (size_t)room : 0;
    addstr(ws->input + from);
    addch(' ' | A_REVERSE);
}

static void tab_free(rh_tui_tab *t)
{
    if (t->worker_active) rh_tui_exec_join(t->worker);
    rh_lineidx_free(&t->idx[0]);
    rh_lineidx_free(&t->idx[1]);
    rh_buf_free(&t->compose);
    rh_tui_result_free(&t->result);
    free(t);
}

/* Opens a tab right after the active one and switches to it. 0 on success. */
static int tab_new(rh_tui_ws *ws, const char *name)
{
    if (ws->count == RH_TUI_MAX_TABS)
    {
        snprintf(ws->msg, sizeof(ws->msg), "too many tabs (max %d)", RH_TUI_MAX_TABS);
        return -1;
    }
    rh_tui_tab *t = calloc(1, sizeof(*t));
    if (!t || rh_tui_result_init(&t->result) != 0)
    {
        free(t);
        snprintf(ws->msg, sizeof(ws->msg), "out of memory");
        return -1;
    }
    t->screen = RH_SCR_MENU;
    t->split_pct = 50;
    t->keymode = RH_TUI_MODE_NAV;
    rh_tui_tab_name_clean(t->name, name);

    int at = ws->count ? ws->active + 1 : 0;
    memmove(&ws->tabs[at + 1], &ws->tabs[at], (size_t)(ws->count - at) * sizeof(ws->tabs[0]));
    ws->tabs[at] = t;
    ws->count++;
    ws->active = at;
    return 0;
}

static void tab_close(rh_tui_ws *ws)
{
    if (ws->count == 1)
    {
        snprintf(ws->msg, sizeof(ws->msg), "cannot close the last tab (q quits)");
        return;
    }
    rh_tui_tab *t = ws->tabs[ws->active];
    ws->count--;
    memmove(&ws->tabs[ws->active], &ws->tabs[ws->active + 1],
            (size_t)(ws->count - ws->active) * sizeof(ws->tabs[0]));
    if (ws->active == ws->count) ws->active--;

    if (t->worker_active)
    {
        t->next = ws->closing;      /* its worker still writes into it */
        ws->closing = t;
    }
    else tab_free(t);
}

static void tab_goto(rh_tui_ws *ws, int n)      /* 1-based */
{
    if (n >= 1 && n <= ws->count) ws->active = n - 1;
    else snprintf(ws->msg, sizeof(ws->msg), "no tab %d", n);
}

static void prompt_open(rh_tui_ws *ws, rh_tui_prompt p, const char *initial)
{
    ws->prompt = p;
    snprintf(ws->input, sizeof(ws->input), "%s", initial);
    ws->input_len = strlen(ws->input);
}

/* returns 1 to quit the app */
static int run_command(rh_tui_ws *ws, const char *line)
{
    rh_tui_tab *t = ws->tabs[ws->active];
    rh_tui_cmd c = rh_tui_cmd_parse(line);
    switch (c.id)
    {
    case RH_CMD_EMPTY:      break;
    case RH_CMD_UNKNOWN:    snprintf(ws->msg, sizeof(ws->msg), "not a command: %.100s", line); break;
    case RH_CMD_TAB_NEW:    tab_new(ws, c.arg); break;
    case RH_CMD_TAB_CLOSE:  tab_close(ws); break;
    case RH_CMD_TAB_RENAME: rh_tui_tab_name_clean(t->name, c.arg); break;
    case RH_CMD_TAB_NEXT:
        if (c.num) tab_goto(ws, c.num);
        else ws->active = (ws->active + 1) % ws->count;
        break;
    case RH_CMD_TAB_PREV:   ws->active = (ws->active + ws->count - 1) % ws->count; break;
    case RH_CMD_QUIT:
        if (ws->count == 1) return 1;
        tab_close(ws);
        break;
    case RH_CMD_QUIT_ALL:   return 1;
    case RH_CMD_HELP:
        if (t->screen != RH_SCR_HELP) t->prev_screen = t->screen;
        t->screen = RH_SCR_HELP;
        break;
    }
    return 0;
}

/* Keys while a prompt is open. Returns 1 to quit the app. */
static int handle_prompt(rh_tui_ws *ws, int key)
{
    rh_tui_prompt p = ws->prompt;
    if (p == RH_PROMPT_QUIT)
    {
        ws->prompt = RH_PROMPT_NONE;
        return key == 'y' || key == 'Y';
    }

    switch (key)
    {
    case RH_TUI_K_ESC: ws->prompt = RH_PROMPT_NONE; break;
    case RH_TUI_K_BACKSPACE:
        if (ws->input_len) ws->input[--ws->input_len] = '\0';
        else if (p == RH_PROMPT_COMMAND) ws->prompt = RH_PROMPT_NONE;   /* as in Vim */
        break;
    case 0x15:                                  /* Ctrl+u: clear the line */
        ws->input_len = 0;
        ws->input[0] = '\0';
        break;
    case RH_TUI_K_ENTER:
        ws->prompt = RH_PROMPT_NONE;
        if (p == RH_PROMPT_COMMAND) return run_command(ws, ws->input);
        rh_tui_tab_name_clean(ws->tabs[ws->active]->name, ws->input);
        break;
    default:
        if (key >= 0x20 && key < 0x7f && ws->input_len + 1 < sizeof(ws->input))
        {
            ws->input[ws->input_len++] = (char)key;
            ws->input[ws->input_len] = '\0';
        }
        break;
    }
    return 0;
}

/* Tab/command actions, valid on every screen. Returns 1 if `act` was one. */
static int handle_tab_action(rh_tui_ws *ws, rh_tui_action act, int n)
{
    switch (act)
    {
    case RH_ACT_TAB_NEXT:   ws->active = (ws->active + 1) % ws->count; return 1;
    case RH_ACT_TAB_PREV:   ws->active = (ws->active + ws->count - 1) % ws->count; return 1;
    case RH_ACT_TAB_GOTO:   tab_goto(ws, n); return 1;
    case RH_ACT_TAB_NEW:    tab_new(ws, ""); return 1;
    case RH_ACT_TAB_CLOSE:  tab_close(ws); return 1;
    case RH_ACT_TAB_RENAME: prompt_open(ws, RH_PROMPT_RENAME, ws->tabs[ws->active]->name); return 1;
    case RH_ACT_COMMAND:    prompt_open(ws, RH_PROMPT_COMMAND, ""); return 1;
    default:                return 0;
    }
}

/* Joins the tab's worker if it has finished. */
static void tab_poll(rh_tui_tab *t)
{
    if (!t->worker_active) return;
    pthread_mutex_lock(&t->result.lock);
    int done = t->result.done;
    pthread_mutex_unlock(&t->result.lock);
    if (!done) return;
    rh_tui_exec_join(t->worker);
    t->worker_active = 0;
    t->errmsg[0] = '\0';     /* drop a "still running" refusal */
}

static void poll_workers(rh_tui_ws *ws)
{
    for (int i = 0; i < ws->count; i++) tab_poll(ws->tabs[i]);
    for (rh_tui_tab **pp = &ws->closing; *pp; )
    {
        rh_tui_tab *t = *pp;
        tab_poll(t);
        if (t->worker_active) { pp = &t->next; continue; }
        *pp = t->next;
        tab_free(t);
    }
}

static int handle_screen(rh_tui_tab *t, rh_tui_action act, int ch)
{
    switch (t->screen)
    {
    case RH_SCR_MENU:    return handle_menu(t, act);
    case RH_SCR_CONFIG:  return handle_config(t, act, ch);
    case RH_SCR_RESULTS: return handle_results(t, act);
    case RH_SCR_HELP:    return handle_help(t, act);
    case RH_SCR_COMPOSE: return 0;
    }
    return 0;
}

int rh_tui_run(void)
{
    if (!isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO))
    {
        fprintf(stderr, "[!] rawhttp -T: the TUI needs an interactive terminal "
                        "(stdin and stdout must be a tty)\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    rh_tui_ws ws;
    memset(&ws, 0, sizeof(ws));
    if (tab_new(&ws, "") != 0)
    {
        fprintf(stderr, "[!] out of memory\n");
        return 1;
    }

    ripoffline(1, tabbar_init);
    if (!initscr())
    {
        tab_free(ws.tabs[0]);
        fprintf(stderr, "[!] failed to initialize ncurses\n");
        return 1;
    }
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    set_escdelay(25);
    timeout(150);   /* non-blocking-ish: wakes to refresh spinner / live log */

    int quit = 0;
    while (!quit && !g_sigexit)
    {
        poll_workers(&ws);

        rh_tui_tab *t = ws.tabs[ws.active];
        getmaxyx(stdscr, t->rows, t->cols);

        erase();
        if (t->rows < 9 || t->cols < 40)        /* 10 with the tab bar */
        {
            draw_too_small(t);
        }
        else
        {
            switch (t->screen)
            {
            case RH_SCR_MENU:    draw_menu(t); break;
            case RH_SCR_CONFIG:  rh_view_draw_config(t); break;
            case RH_SCR_RESULTS: rh_view_draw_results(t); break;
            case RH_SCR_HELP:    draw_help(t); break;
            case RH_SCR_COMPOSE: rh_view_draw_compose(t); break;
            }
        }
        draw_prompt(&ws);
        wnoutrefresh(stdscr);
        draw_tabbar(&ws);
        doupdate();

        int ch = getch();
        if (ch == ERR || ch == KEY_RESIZE) continue;    /* just redraw */
        int key = map_key(ch);
        ws.msg[0] = '\0';

        if (ws.prompt != RH_PROMPT_NONE)
        {
            quit = handle_prompt(&ws, key);
            continue;
        }

        rh_tui_action act;
        int out_ch = 0;

        if (t->screen == RH_SCR_COMPOSE)
        {
            handle_compose(t, ch);
            continue;
        }

        /* Request-window editor consumes raw keys directly, so Vim editing
         * never collides with the global navigation machine. Only the shared
         * prefix keys (gg, tabs, `:`) are resolved first, in its NAV mode. */
        if (t->screen == RH_SCR_RESULTS && t->editing)
        {
            if (t->keymode == RH_TUI_MODE_NAV && rh_tui_prefix_feed(&t->ks, key, &act, &out_ch))
            {
                if (act == RH_ACT_TOP) { t->ecur = 0; editor_follow_cursor(t); }
                else handle_tab_action(&ws, act, out_ch);
            }
            else handle_editor(t, ch);
            continue;
        }

        act = rh_tui_key_feed(&t->ks, t->keymode, key, &out_ch);
        if (act == RH_ACT_NONE) continue;  /* pending sequence / ignored */
        if (handle_tab_action(&ws, act, out_ch)) continue;

        if (handle_screen(t, act, out_ch))
        {
            /* a stray `q` must not throw away a whole set of tabs */
            if (ws.count > 1) prompt_open(&ws, RH_PROMPT_QUIT, "");
            else quit = 1;
        }
    }

    /* Restore the terminal FIRST, so even if a network worker is still running
     * the user gets a usable terminal immediately; then join + free. Ctrl+C
     * gets its default action back so a stalled target can't hold us here. */
    endwin();
    signal(SIGINT, SIG_DFL);
    signal(SIGTERM, SIG_DFL);

    int running = 0;
    for (int i = 0; i < ws.count; i++) running += ws.tabs[i]->worker_active;
    for (rh_tui_tab *t = ws.closing; t; t = t->next) running++;
    if (running)
        fprintf(stderr, "[*] waiting for %d in-flight request(s); Ctrl+C to abort\n", running);

    for (int i = 0; i < ws.count; i++) tab_free(ws.tabs[i]);
    while (ws.closing)
    {
        rh_tui_tab *t = ws.closing;
        ws.closing = t->next;
        tab_free(t);
    }
    return 0;
}
