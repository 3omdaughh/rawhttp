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

static void draw_menu(rh_tui_app *a)
{
    const char *sub = "HTTP Client & Desync Toolkit";
    static const char *cred1 = "Author: Mohamed Emad  <3omdaughh@proton.me>";
    rh_view_frame(0, 0, a->rows - 1, a->cols);

    int cx = a->cols / 2;
    int y = 1;

    /* Full ASCII logo when it fits; compact title otherwise. */
    if (a->cols >= RH_LOGO_W + 4 && a->rows >= 22)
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
        if (yy >= a->rows - 3) break;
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

static void draw_help(rh_tui_app *a)
{
    rh_view_frame(0, 0, a->rows - 1, a->cols);
    attron(A_BOLD);
    mvaddnstr(1, 2, "rawhttp TUI - Help", 18);
    attroff(A_BOLD);

    static const char *lines[] = {
        "",
        "Modes:",
        "  Normal    protocol-aware HTTP client (GET/POST, headers, body, proxy)",
        "  Raw       send a file's bytes verbatim to host:port",
        "  Smuggle   build + send a CL.TE/TE.CL/CL.CL/TE.TE desync payload",
        "  Fuzz      replay a mutation corpus against a template, diff vs baseline",
        "  Scan      fetch many URLs concurrently",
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
        "Request editor (results screen, normal mode):",
        "  i               edit the REQUEST window in place (Vim-style)",
        "  h/j/k/l 0 $ gg G move   x delete   a append   Esc leave to NAV",
        "  Enter (NAV)     resend the edited request bytes verbatim",
        NULL,
    };
    int y = 3;
    for (int i = 0; lines[i] && y < a->rows - 2; i++, y++)
        mvaddnstr(y, 2, lines[i], a->cols - 4);

    mvprintw(a->rows - 1, 1, "Esc / ? / q  return");
}

static void draw_too_small(rh_tui_app *a)
{
    mvprintw(0, 0, "Terminal too small (%dx%d).", a->cols, a->rows);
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

static void clamp_scroll(rh_tui_app *a, int pane)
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

static void scroll_bottom(rh_tui_app *a, int pane)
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

/* returns 1 to quit the app */
static int handle_menu(rh_tui_app *a, rh_tui_action act)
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

static void start_execution(rh_tui_app *a)
{
    char err[256];
    if (!rh_tui_config_validate(&a->cfg, err, sizeof(err)))
    {
        snprintf(a->errmsg, sizeof(a->errmsg), "%s", err);
        return;
    }
    a->errmsg[0] = '\0';
    a->scroll[0] = a->scroll[1] = 0;
    a->hscroll[0] = a->hscroll[1] = 0;
    a->focus_pane = 0;
    if (rh_tui_exec_start(&a->result, &a->cfg, &a->worker) != 0)
    {
        snprintf(a->errmsg, sizeof(a->errmsg), "failed to start worker thread");
        return;
    }
    a->worker_active = 1;
    a->screen = RH_SCR_RESULTS;
}

static int handle_config(rh_tui_app *a, rh_tui_action act, int ch)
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
        if (f && (f->kind == RH_FLD_TEXT || f->kind == RH_FLD_FILE || f->kind == RH_FLD_NUMBER))
        {
            a->keymode = RH_TUI_MODE_INSERT;
            a->editpos = (int)strlen(f->value);
        }
        break;
    case RH_ACT_SELECT:
        if (!f) { start_execution(a); }         /* Execute row */
        else if (f->kind == RH_FLD_CHOICE || f->kind == RH_FLD_TOGGLE) cycle_choice(f, +1);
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

/* keep the cursor's line within the request pane viewport */
static void editor_follow_cursor(rh_tui_app *a)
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

/* returns 1 to quit the app (never, here); edits a->result.request */
static int handle_editor(rh_tui_app *a, int ch)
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
        case KEY_UP: case KEY_DOWN: break;         /* keep edits simple/linear */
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
    if (a->ed_g_pending)
    {
        a->ed_g_pending = 0;
        if (ch == 'g') { a->ecur = 0; editor_follow_cursor(a); return 0; }
        /* else fall through to handle ch normally */
    }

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
    case 'j': case KEY_DOWN:
    {
        size_t col = a->ecur - line_start(b, a->ecur);
        size_t nl = line_end(b, a->ecur);
        if (nl < b->len)
        {
            size_t ns = nl + 1;
            size_t ne = line_end(b, ns);
            a->ecur = ns + col < ne ? ns + col : ne;
        }
        break;
    }
    case 'k': case KEY_UP:
    {
        size_t ls = line_start(b, a->ecur);
        size_t col = a->ecur - ls;
        if (ls > 0)
        {
            size_t ps = line_start(b, ls - 1);
            size_t pe = ls - 1;
            a->ecur = ps + col < pe ? ps + col : pe;
        }
        break;
    }
    case '0':                                      a->ecur = line_start(b, a->ecur); break;
    case '$':                                      a->ecur = line_end(b, a->ecur); break;
    case 'g':                                      a->ed_g_pending = 1; break;
    case 'G':                                      a->ecur = b->len; break;
    case 'x':                                      rbuf_delete(b, a->ecur); break;
    case KEY_ENTER: case '\n': case '\r':          /* resend edited bytes */
    {
        if (rh_tui_exec_resend(&a->result, b->data, b->len, &a->worker) == 0)
        {
            a->worker_active = 1;
            a->editing = 0;
            a->keymode = RH_TUI_MODE_NAV;
            a->scroll[1] = 0;
        }
        break;
    }
    case KEY_RESIZE: break;
    default: break;
    }
    editor_follow_cursor(a);
    return 0;
}

static int handle_results(rh_tui_app *a, rh_tui_action act)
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
            a->ed_g_pending = 0;
        }
        break;
    }
    case RH_ACT_HELP: a->prev_screen = RH_SCR_RESULTS; a->screen = RH_SCR_HELP; break;
    case RH_ACT_BACK:
        /* return to config to tweak + rerun; wait for the worker first */
        if (a->worker_active) { rh_tui_exec_join(a->worker); a->worker_active = 0; }
        a->screen = RH_SCR_CONFIG;
        break;
    case RH_ACT_QUIT: return 1;
    default: break;
    }
    return 0;
}

static int handle_help(rh_tui_app *a, rh_tui_action act)
{
    if (act == RH_ACT_BACK || act == RH_ACT_HELP || act == RH_ACT_QUIT || act == RH_ACT_SELECT)
        a->screen = a->prev_screen;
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

    if (!initscr()) { fprintf(stderr, "[!] failed to initialize ncurses\n"); return 1; }
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    set_escdelay(25);
    timeout(150);   /* non-blocking-ish: wakes to refresh spinner / live log */

    rh_tui_app app;
    memset(&app, 0, sizeof(app));
    if (rh_tui_result_init(&app.result) != 0)
    {
        endwin();
        fprintf(stderr, "[!] out of memory\n");
        return 1;
    }
    app.screen = RH_SCR_MENU;
    app.split_pct = 50;
    app.keymode = RH_TUI_MODE_NAV;
    rh_tui_keystate_reset(&app.ks);

    int quit = 0;
    while (!quit && !g_sigexit)
    {
        getmaxyx(stdscr, app.rows, app.cols);

        erase();
        if (app.rows < 10 || app.cols < 40)
        {
            draw_too_small(&app);
        }
        else
        {
            switch (app.screen)
            {
            case RH_SCR_MENU:    draw_menu(&app); break;
            case RH_SCR_CONFIG:  rh_view_draw_config(&app); break;
            case RH_SCR_RESULTS: rh_view_draw_results(&app); break;
            case RH_SCR_HELP:    draw_help(&app); break;
            }
        }
        refresh();

        /* poll worker completion */
        if (app.worker_active)
        {
            pthread_mutex_lock(&app.result.lock);
            int done = app.result.done;
            pthread_mutex_unlock(&app.result.lock);
            if (done) { rh_tui_exec_join(app.worker); app.worker_active = 0; }
        }

        int ch = getch();
        if (ch == ERR) continue;         /* timeout tick: just redraw */

        /* Request-window editor consumes raw keys directly, so Vim editing
         * never collides with the global navigation machine. */
        if (app.screen == RH_SCR_RESULTS && app.editing)
        {
            if (ch != KEY_RESIZE) quit = handle_editor(&app, ch);
            continue;
        }

        int key = map_key(ch);
        if (key == RH_TUI_K_RESIZE) continue;

        int out_ch = 0;
        rh_tui_action act = rh_tui_key_feed(&app.ks, app.keymode, key, &out_ch);
        if (act == RH_ACT_NONE) continue;  /* pending sequence / ignored */

        switch (app.screen)
        {
        case RH_SCR_MENU:    quit = handle_menu(&app, act); break;
        case RH_SCR_CONFIG:  quit = handle_config(&app, act, out_ch); break;
        case RH_SCR_RESULTS: quit = handle_results(&app, act); break;
        case RH_SCR_HELP:    quit = handle_help(&app, act); break;
        }
    }

    /* Restore the terminal FIRST, so even if a network worker is still running
     * the user gets a usable terminal immediately; then join + free. */
    endwin();
    if (app.worker_active) rh_tui_exec_join(app.worker);
    rh_lineidx_free(&app.idx[0]);
    rh_lineidx_free(&app.idx[1]);
    rh_tui_result_free(&app.result);
    return 0;
}
