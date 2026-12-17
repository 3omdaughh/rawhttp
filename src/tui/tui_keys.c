#include "tui/tui_keys.h"

/*
 * See tui_keys.h for the contract. The whole point of this file is that the
 * two-key Vim sequences are a proper state machine (pending flags), never a
 * simultaneous chord, and that INSERT mode never loses a literal byte to a
 * navigation shortcut.
 */

static int is_printable_byte(int key)
{
    /* Literal, insertable bytes: Tab plus the printable ASCII range. High
     * bytes (>=0x80, e.g. UTF-8 continuation) are also treated as literal so
     * typed non-ASCII survives; control bytes below 0x20 (except Tab) are not. */
    if (key == RH_TUI_TAB) return 1;
    if (key >= 0x20 && key < 0x7f) return 1;
    if (key >= 0x80 && key <= 0xff) return 1;
    return 0;
}

static rh_tui_action insert_mode(int key, int *out_ch)
{
    switch (key)
    {
    case RH_TUI_K_ESC:        return RH_ACT_LEAVE_INSERT;
    case RH_TUI_K_ENTER:
    case '\n':
    case '\r':                return RH_ACT_INSERT_SUBMIT;
    case RH_TUI_K_BACKSPACE:
    case 0x7f:
    case 0x08:                return RH_ACT_INSERT_BACKSPACE;
    case RH_TUI_K_LEFT:       return RH_ACT_LEFT;   /* cursor within the field */
    case RH_TUI_K_RIGHT:      return RH_ACT_RIGHT;
    case RH_TUI_K_RESIZE:     return RH_ACT_NONE;
    default:
        if (is_printable_byte(key))
        {
            if (out_ch) *out_ch = key;
            return RH_ACT_INSERT_CHAR;   /* j/k/h/l/Tab/etc. are text here */
        }
        return RH_ACT_NONE;
    }
}

int rh_tui_prefix_feed(rh_tui_keystate *s, int key, rh_tui_action *act, int *out_ch)
{
    int count = s->count;
    *act = RH_ACT_NONE;

    if (s->g_pending)
    {
        rh_tui_keystate_reset(s);
        switch (key)
        {
        case 'g': *act = RH_ACT_TOP; return 1;
        case 't':
            *act = count ? RH_ACT_TAB_GOTO : RH_ACT_TAB_NEXT;
            if (count && out_ch) *out_ch = count;
            return 1;
        case 'T': *act = RH_ACT_TAB_PREV; return 1;
        case 'n': *act = RH_ACT_TAB_NEW; return 1;
        case 'x': *act = RH_ACT_TAB_CLOSE; return 1;
        case 'r': *act = RH_ACT_TAB_RENAME; return 1;
        default:  count = 0; break;   /* not a g-command: interpret it on its own */
        }
    }

    /* '0' only continues a count; on its own it is a key (line start). */
    if ((key >= '1' && key <= '9') || (key == '0' && count))
    {
        s->count = count * 10 + (key - '0');
        if (s->count > 9999) s->count = 9999;
        return 1;
    }
    if (key == 'g')
    {
        s->g_pending = 1;             /* keeps the count for {N}gt */
        return 1;
    }
    s->count = 0;
    if (key == ':') { *act = RH_ACT_COMMAND; return 1; }
    return 0;
}

static rh_tui_action nav_mode(rh_tui_keystate *s, int key, int *out_ch)
{
    /* Ctrl+w sequence: pending state, resolved on the NEXT key. */
    if (s->ctrl_w_pending)
    {
        s->ctrl_w_pending = 0;
        if (key == 'w' || key == RH_TUI_CTRL_W)
            return RH_ACT_SWITCH_WINDOW;
        /* Any other key: fall through and interpret it normally below. */
    }

    if (key == RH_TUI_CTRL_W)
    {
        rh_tui_keystate_reset(s);
        s->ctrl_w_pending = 1;
        return RH_ACT_NONE;   /* wait; never switch on Ctrl+w alone */
    }

    rh_tui_action act;
    if (rh_tui_prefix_feed(s, key, &act, out_ch)) return act;

    switch (key)
    {
    case 'k':
    case RH_TUI_K_UP:      return RH_ACT_UP;
    case 'j':
    case RH_TUI_K_DOWN:    return RH_ACT_DOWN;
    case 'h':
    case RH_TUI_K_LEFT:    return RH_ACT_LEFT;
    case 'l':
    case RH_TUI_K_RIGHT:   return RH_ACT_RIGHT;
    case 'G':              return RH_ACT_BOTTOM;
    case '+':
    case '=':              return RH_ACT_GROW;
    case '-':              return RH_ACT_SHRINK;
    case RH_TUI_K_ENTER:
    case '\n':
    case '\r':             return RH_ACT_SELECT;
    case RH_TUI_K_ESC:     return RH_ACT_BACK;
    case '?':              return RH_ACT_HELP;
    case 'q':              return RH_ACT_QUIT;
    case 'i':              return RH_ACT_ENTER_INSERT;
    default:               return RH_ACT_NONE;
    }
}

rh_tui_action rh_tui_key_feed(rh_tui_keystate *s, rh_tui_mode mode, int key, int *out_ch)
{
    if (mode == RH_TUI_MODE_INSERT)
    {
        /* Insert mode has no multi-key nav sequences; clear any stale pending
         * flags so a mode switch can't leave the machine half-way through one. */
        rh_tui_keystate_reset(s);
        return insert_mode(key, out_ch);
    }
    return nav_mode(s, key, out_ch);
}
