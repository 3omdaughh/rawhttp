#ifndef RAWHTTP_TUI_KEYS_H
#define RAWHTTP_TUI_KEYS_H

/*
 * Pure (ncurses-free) key-input state machine for the TUI.
 *
 * It is deliberately decoupled from ncurses so it can be unit-tested without a
 * terminal: callers feed it raw key codes (plain bytes for ASCII, plus the
 * synthetic values in rh_tui_key for the few special keys the TUI cares about)
 * and it returns a single high-level action per key. The multi-key Vim
 * sequences (`Ctrl+w w`, `gg`, `gt`, `3gt`) are implemented here as explicit pending states,
 * NOT as simultaneous combinations.
 *
 * Two interaction modes exist, mirroring Vim:
 *   - NAV:    navigation; letters are commands (j/k/h/l/g/G/i/q/? ...).
 *   - INSERT: text entry; printable bytes and Tab are literal input, only a few
 *             control keys (Esc, Enter, Backspace, arrows) act.
 *
 * The machine owns ONLY the transient sequence state (ctrl-w pending, g
 * pending); the current mode is owned by the caller and passed in, so the same
 * machine serves every screen.
 */

/* Key codes above 0xFF for non-ASCII keys the caller must translate ncurses
 * KEY_* / special bytes into before calling rh_tui_key_feed. ASCII bytes
 * (0x00-0xFF) are passed through as-is; Ctrl+w is the literal byte 0x17. */
typedef enum
{
    RH_TUI_KEY_NONE = 0,         /* not a key; never fed */
    RH_TUI_K_UP = 0x1000,
    RH_TUI_K_DOWN,
    RH_TUI_K_LEFT,
    RH_TUI_K_RIGHT,
    RH_TUI_K_BACKSPACE,
    RH_TUI_K_ENTER,
    RH_TUI_K_ESC,
    RH_TUI_K_RESIZE,             /* terminal was resized */
} rh_tui_key;

#define RH_TUI_CTRL_W 0x17       /* ASCII Ctrl+w */
#define RH_TUI_TAB    0x09       /* ASCII horizontal tab */

typedef enum
{
    RH_TUI_MODE_NAV = 0,
    RH_TUI_MODE_INSERT,
} rh_tui_mode;

/* High-level actions the machine emits. One key -> at most one action. */
typedef enum
{
    RH_ACT_NONE = 0,       /* key consumed by a pending sequence, nothing yet  */
    RH_ACT_UP,             /* k / Up            */
    RH_ACT_DOWN,           /* j / Down          */
    RH_ACT_LEFT,           /* h / Left          */
    RH_ACT_RIGHT,          /* l / Right         */
    RH_ACT_TOP,            /* gg                */
    RH_ACT_BOTTOM,         /* G                 */
    RH_ACT_SWITCH_WINDOW,  /* Ctrl+w then w     */
    RH_ACT_GROW,           /* + / = : grow the focused window   */
    RH_ACT_SHRINK,         /* -     : shrink the focused window  */
    RH_ACT_SELECT,         /* Enter (nav)       */
    RH_ACT_BACK,           /* Esc / cancel      */
    RH_ACT_HELP,           /* ?                 */
    RH_ACT_QUIT,           /* q                 */
    RH_ACT_ENTER_INSERT,   /* i                 */
    RH_ACT_LEAVE_INSERT,   /* Esc in insert     */
    RH_ACT_INSERT_CHAR,    /* printable / Tab in insert -> see out_ch */
    RH_ACT_INSERT_BACKSPACE,
    RH_ACT_INSERT_SUBMIT,  /* Enter in insert   */
    RH_ACT_TAB_NEXT,       /* gt                */
    RH_ACT_TAB_PREV,       /* gT                */
    RH_ACT_TAB_GOTO,       /* {N}gt -> N (1-based) in out_ch */
    RH_ACT_TAB_NEW,        /* gn                */
    RH_ACT_TAB_CLOSE,      /* gx                */
    RH_ACT_TAB_RENAME,     /* gr                */
    RH_ACT_COMMAND,        /* :                 */
} rh_tui_action;

/* Transient sequence state. Zero-initialize before first use. */
typedef struct
{
    int ctrl_w_pending;  /* saw Ctrl+w, awaiting the next key   */
    int g_pending;       /* saw a lone 'g', awaiting a second   */
    int count;           /* numeric prefix typed so far (0 = none), for {N}gt */
} rh_tui_keystate;

static inline void rh_tui_keystate_reset(rh_tui_keystate *s)
{
    s->ctrl_w_pending = 0;
    s->g_pending = 0;
    s->count = 0;
}

/*
 * Feed one key. `mode` is the caller's current mode. On RH_ACT_INSERT_CHAR,
 * *out_ch receives the literal byte to insert (a printable byte or '\t').
 * out_ch may be NULL if the caller does not need it.
 *
 * Pending-sequence rules (consistent across every screen):
 *   - Ctrl+w sets ctrl_w_pending and returns RH_ACT_NONE (never switches alone).
 *   - If ctrl_w_pending and next key is 'w' -> RH_ACT_SWITCH_WINDOW.
 *   - If ctrl_w_pending and next key is anything else -> the pending state is
 *     cleared and that key is re-interpreted normally (input never lost).
 *   - In INSERT mode Ctrl+w sequence is disabled entirely: text entry wins, so
 *     Tab/j/k/etc. are literal. (Window switching is a NAV-mode action.)
 */
rh_tui_action rh_tui_key_feed(rh_tui_keystate *s, rh_tui_mode mode, int key, int *out_ch);

/*
 * The part of NAV shared with the REQUEST editor, which otherwise interprets
 * raw keys itself: counts, the `g` prefix (gg and the tab keys) and `:`.
 * Returns 1 if the key was consumed, with *act set (RH_ACT_NONE while a
 * sequence is pending); 0 if the caller should interpret the key.
 */
int rh_tui_prefix_feed(rh_tui_keystate *s, int key, rh_tui_action *act, int *out_ch);

#endif /* RAWHTTP_TUI_KEYS_H */
