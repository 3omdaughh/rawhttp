#ifndef RAWHTTP_TUI_VIEW_H
#define RAWHTTP_TUI_VIEW_H

#include <pthread.h>
#include <stddef.h>

#include "rawhttp_/buf.h"
#include "tui/tui_config.h"
#include "tui/tui_exec.h"
#include "tui/tui_keys.h"
#include "tui/tui_lines.h"

/* Shared TUI application state. Owned by tui.c; rendered by tui_view.c. No
 * ncurses types appear here so the model stays header-clean. */

typedef enum
{
    RH_SCR_MENU = 0,
    RH_SCR_CONFIG,
    RH_SCR_RESULTS,
    RH_SCR_HELP,
} rh_tui_screen;

typedef struct
{
    int rows, cols;
    rh_tui_screen screen;
    rh_tui_screen prev_screen;      /* screen to return to from help */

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
    int ed_g_pending;               /* saw a lone 'g' (for gg) in editor NAV */
} rh_tui_app;

/* Draw a box frame using ACS line chars (shared with the menu/help screens). */
void rh_view_frame(int y, int x, int h, int w);

/* Screen renderers (assume erase() already called; they do not refresh()). */
void rh_view_draw_config(rh_tui_app *a);
void rh_view_draw_results(rh_tui_app *a);

#endif /* RAWHTTP_TUI_VIEW_H */
