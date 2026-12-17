#include "tui/tui_tabs.h"

#include <stdlib.h>
#include <string.h>

static const struct { const char *word; rh_tui_cmd_id id; } g_cmds[] = {
    {"tabnew", RH_CMD_TAB_NEW},       {"tabe", RH_CMD_TAB_NEW},
    {"tabedit", RH_CMD_TAB_NEW},
    {"tabclose", RH_CMD_TAB_CLOSE},   {"tabc", RH_CMD_TAB_CLOSE},
    {"tabrename", RH_CMD_TAB_RENAME},
    {"tabnext", RH_CMD_TAB_NEXT},     {"tabn", RH_CMD_TAB_NEXT},
    {"tabprevious", RH_CMD_TAB_PREV}, {"tabp", RH_CMD_TAB_PREV},
    {"tabN", RH_CMD_TAB_PREV},
    {"q", RH_CMD_QUIT},               {"q!", RH_CMD_QUIT},
    {"quit", RH_CMD_QUIT},
    {"qa", RH_CMD_QUIT_ALL},          {"qa!", RH_CMD_QUIT_ALL},
    {"qall", RH_CMD_QUIT_ALL},
    {"help", RH_CMD_HELP},            {"h", RH_CMD_HELP},
};

rh_tui_cmd rh_tui_cmd_parse(const char *line)
{
    rh_tui_cmd c = {RH_CMD_EMPTY, "", 0};
    while (*line == ' ' || *line == ':') line++;
    size_t wl = strcspn(line, " ");
    if (wl == 0) return c;

    c.id = RH_CMD_UNKNOWN;
    for (size_t i = 0; i < sizeof(g_cmds) / sizeof(g_cmds[0]); i++)
        if (strlen(g_cmds[i].word) == wl && strncmp(line, g_cmds[i].word, wl) == 0)
            c.id = g_cmds[i].id;

    c.arg = line + wl;
    while (*c.arg == ' ') c.arg++;

    if (c.id == RH_CMD_TAB_NEXT && *c.arg)
    {
        char *end;
        long n = strtol(c.arg, &end, 10);
        if (*end || n < 1 || n > RH_TUI_MAX_TABS) c.id = RH_CMD_UNKNOWN;
        else c.num = (int)n;
    }
    return c;
}

void rh_tui_tab_name_clean(char out[RH_TUI_TAB_NAME_MAX], const char *in)
{
    size_t n = 0;
    while (*in == ' ') in++;
    for (; *in && n < RH_TUI_TAB_NAME_MAX - 1; in++)
        if (*in >= 0x20 && *in < 0x7f) out[n++] = *in;
    while (n > 0 && out[n - 1] == ' ') n--;
    out[n] = '\0';
}

int rh_tui_tabbar_first(const int *widths, int active, int avail)
{
    int first = active, used = widths[active];
    while (first > 0 && used + widths[first - 1] <= avail) used += widths[--first];
    return first;
}
