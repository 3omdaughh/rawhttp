#ifndef RAWHTTP_TUI_TABS_H
#define RAWHTTP_TUI_TABS_H

#include <stddef.h>

/*
 * Tab helpers that need no terminal (ncurses-free, unit-testable): the `:`
 * command parser, tab-name cleanup, and the tab-bar scrolling rule. The tabs
 * themselves live in tui.c.
 */

#define RH_TUI_MAX_TABS 64
#define RH_TUI_TAB_NAME_MAX 32      /* including the NUL */

typedef enum
{
    RH_CMD_EMPTY = 0,
    RH_CMD_UNKNOWN,
    RH_CMD_TAB_NEW,       /* :tabnew [name]       (arg = name, may be empty)  */
    RH_CMD_TAB_CLOSE,     /* :tabclose                                        */
    RH_CMD_TAB_RENAME,    /* :tabrename [name]    (empty = automatic name)    */
    RH_CMD_TAB_NEXT,      /* :tabnext [N]         (num = N, 0 when absent)    */
    RH_CMD_TAB_PREV,      /* :tabprevious                                     */
    RH_CMD_QUIT,          /* :q     close the tab; the last one quits         */
    RH_CMD_QUIT_ALL,      /* :qa                                              */
    RH_CMD_HELP,          /* :help                                            */
} rh_tui_cmd_id;

typedef struct
{
    rh_tui_cmd_id id;
    const char *arg;      /* into the parsed line; "" when absent */
    int num;
} rh_tui_cmd;

/* Parse a command line (without the leading ':'). */
rh_tui_cmd rh_tui_cmd_parse(const char *line);

/* Copy `in` as a tab name: printable ASCII only, outer spaces trimmed,
 * truncated to fit. The result may be empty. */
void rh_tui_tab_name_clean(char out[RH_TUI_TAB_NAME_MAX], const char *in);

/* First tab to draw so that `active` is fully visible in `avail` columns. */
int rh_tui_tabbar_first(const int *widths, int active, int avail);

#endif /* RAWHTTP_TUI_TABS_H */
