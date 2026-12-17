#ifndef RAWHTTP_TUI_VIEW_H
#define RAWHTTP_TUI_VIEW_H

#include <pthread.h>
#include <stddef.h>

#include "rawhttp_/buf.h"
#include "tui/tui_config.h"
#include "tui/tui_exec.h"
#include "tui/tui_keys.h"
#include "tui/tui_lines.h"
#include "tui/tui_tabs.h"

typedef enum
{
    RH_SCR_MENU = 0,
    RH_SCR_CONFIG,
    RH_SCR_RESULTS,
    RH_SCR_HELP,
    RH_SCR_COMPOSE,     /* full-screen multi-line payload editor */
} rh_tui_screen;

/* State of one tab: its own screen, config, worker and result, fully
 * independent of the other tabs. Owned by tui.c; rendered by tui_view.c. No
 * ncurses types appear here so the model stays header-clean. */
typedef struct rh_tui_tab
{
    char name[RH_TUI_TAB_NAME_MAX]; /* user-given name; empty = automatic */
    struct rh_tui_tab *next;        /* link in the closed-but-still-running list */

    int rows, cols;                 /* of the area below the tab bar */
    rh_tui_screen screen;
    rh_tui_screen prev_screen;      /* screen to return to from help */
    int help_scroll;

    int menu_sel;                   /* 0..RH_MODE_COUNT-1 */

    rh_tui_config cfg;
    int have_cfg;
    int cfg_focus;                  /* 0..field_count; field_count == Execute row */

    rh_tui_mode keymode;            /* NAV / INSERT */
    rh_tui_keystate ks;
    int editpos;                    /* cursor within the focused field value */
    char errmsg[256];

    rh_tui_result result;
    pthread_t worker;
    int worker_active;

    int focus_pane;                 /* 0 = left/request, 1 = right/response */
    int split_pct;                  /* width % given to the left pane (split layout) */
    int scroll[2];
    int hscroll[2];
    int pane_h;                     /* visible content rows of the active pane (set by renderer) */
    rh_lineidx idx[2];

    /* REQUEST-window editor (Repeater): live editing of the request bytes on
     * the results screen, resent verbatim without leaving to config. */
    int editing;                    /* editor active on the REQUEST pane */
    size_t ecur;                    /* cursor as a byte offset into result.request */

    /* Composer screen: a multi-line editor over one config field's value, with
     * the fixed constants and a live assembled-request preview shown locked. */
    int compose_field;              /* rh_tui_field_id being composed, 0 = none */
    rh_buf compose;                 /* the editable text (LF-separated lines) */
    size_t compose_cur;            /* cursor, byte offset into compose */
    int compose_scroll;            /* first visible editor line */
    int compose_pane;              /* 0 = edit payload, 1 = scroll preview */
    int preview_scroll;
} rh_tui_tab;

/* Draw a box frame using ACS line chars (shared with the menu/help screens). */
void rh_view_frame(int y, int x, int h, int w);

/* Screen renderers (assume erase() already called; they do not refresh()). */
void rh_view_draw_config(rh_tui_tab *a);
void rh_view_draw_results(rh_tui_tab *a);
void rh_view_draw_compose(rh_tui_tab *a);

#endif /* RAWHTTP_TUI_VIEW_H */
