/*
 * Unit tests for the ncurses-free TUI logic: the Vim key state machine, the
 * per-mode config model + validation, the large-buffer line index, and the
 * shared result object. The ncurses rendering and screen flow are verified
 * manually (documented in docs/USAGE.md) since they need a real terminal.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "rawhttp_/buf.h"
#include "tui/tui_config.h"
#include "tui/tui_exec.h"
#include "tui/tui_keys.h"
#include "tui/tui_lines.h"

/* --- key state machine --- */

static void test_keys_nav(void)
{
    rh_tui_keystate s; rh_tui_keystate_reset(&s);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'j', NULL) == RH_ACT_DOWN);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'k', NULL) == RH_ACT_UP);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'h', NULL) == RH_ACT_LEFT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'l', NULL) == RH_ACT_RIGHT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, RH_TUI_K_DOWN, NULL) == RH_ACT_DOWN);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'G', NULL) == RH_ACT_BOTTOM);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'i', NULL) == RH_ACT_ENTER_INSERT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, '?', NULL) == RH_ACT_HELP);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'q', NULL) == RH_ACT_QUIT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, RH_TUI_K_ESC, NULL) == RH_ACT_BACK);
    printf("test_keys_nav passed\n");
}

static void test_keys_gg(void)
{
    rh_tui_keystate s; rh_tui_keystate_reset(&s);
    /* first g is pending (no action), second g jumps to top */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'g', NULL) == RH_ACT_NONE);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'g', NULL) == RH_ACT_TOP);
    /* g then a non-g key: that key is interpreted normally, not lost */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'g', NULL) == RH_ACT_NONE);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'j', NULL) == RH_ACT_DOWN);
    printf("test_keys_gg passed\n");
}

static void test_keys_ctrl_w(void)
{
    rh_tui_keystate s; rh_tui_keystate_reset(&s);

    /* Ctrl+w alone must NOT switch: it only arms the pending state. */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, RH_TUI_CTRL_W, NULL) == RH_ACT_NONE);
    assert(s.ctrl_w_pending == 1);
    /* ...then 'w' completes the two-key sequence. */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'w', NULL) == RH_ACT_SWITCH_WINDOW);
    assert(s.ctrl_w_pending == 0);

    /* Ctrl+w then a different key: no switch, and that key is handled normally. */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_NAV, RH_TUI_CTRL_W, NULL) == RH_ACT_NONE);
    rh_tui_action a = rh_tui_key_feed(&s, RH_TUI_MODE_NAV, 'j', NULL);
    assert(a != RH_ACT_SWITCH_WINDOW);
    assert(a == RH_ACT_DOWN);
    printf("test_keys_ctrl_w passed\n");
}

static void test_keys_insert(void)
{
    rh_tui_keystate s; rh_tui_keystate_reset(&s);
    int ch = 0;

    /* j/k/h/l are literal text in INSERT, never navigation. */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 'j', &ch) == RH_ACT_INSERT_CHAR && ch == 'j');
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 'k', &ch) == RH_ACT_INSERT_CHAR && ch == 'k');
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 'h', &ch) == RH_ACT_INSERT_CHAR && ch == 'h');
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 'l', &ch) == RH_ACT_INSERT_CHAR && ch == 'l');

    /* Tab is a literal tab in INSERT, never a window switch. */
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, RH_TUI_TAB, &ch) == RH_ACT_INSERT_CHAR &&
           ch == '\t');

    /* Ctrl+w in INSERT must NOT arm the switch sequence (text entry wins). */
    rh_tui_action a = rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, RH_TUI_CTRL_W, &ch);
    assert(a != RH_ACT_SWITCH_WINDOW);
    assert(s.ctrl_w_pending == 0);

    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, RH_TUI_K_ESC, NULL) == RH_ACT_LEAVE_INSERT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, RH_TUI_K_ENTER, NULL) == RH_ACT_INSERT_SUBMIT);
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, RH_TUI_K_BACKSPACE, NULL) ==
           RH_ACT_INSERT_BACKSPACE);
    printf("test_keys_insert passed\n");
}

/* --- config model --- */

static void test_config_modes(void)
{
    for (int m = 0; m < RH_MODE_COUNT; m++)
    {
        rh_tui_config c;
        rh_tui_config_init(&c, (rh_tui_mode_id)m);
        assert(c.field_count > 0 && c.field_count <= RH_TUI_MAX_FIELDS);
        assert(rh_tui_mode_name((rh_tui_mode_id)m) != NULL);
    }

    rh_tui_config c;
    rh_tui_config_init(&c, RH_MODE_SMUGGLE);
    const rh_tui_field *tech = rh_tui_config_find_c(&c, RH_F_TECH);
    assert(tech && tech->kind == RH_FLD_CHOICE);
    assert(rh_tui_field_choice_count(tech) == 4);     /* cl.te te.cl cl.cl te.te */
    const rh_tui_field *path = rh_tui_config_find_c(&c, RH_F_PATH);
    assert(path && strcmp(path->value, "/") == 0);    /* CLI default preserved */

    /* H2 client: a cleartext-h2c toggle and a default path */
    rh_tui_config_init(&c, RH_MODE_H2);
    const rh_tui_field *h2c = rh_tui_config_find_c(&c, RH_F_H2C);
    assert(h2c && h2c->kind == RH_FLD_TOGGLE);
    const rh_tui_field *h2path = rh_tui_config_find_c(&c, RH_F_PATH);
    assert(h2path && strcmp(h2path->value, "/") == 0);

    /* H2 smuggle: a 3-choice technique (cl|te|crlf) and a default smuggled payload */
    rh_tui_config_init(&c, RH_MODE_H2SMUGGLE);
    const rh_tui_field *h2tech = rh_tui_config_find_c(&c, RH_F_H2TECH);
    assert(h2tech && h2tech->kind == RH_FLD_CHOICE);
    assert(rh_tui_field_choice_count(h2tech) == 3);
    const rh_tui_field *sm = rh_tui_config_find_c(&c, RH_F_SMUGGLED);
    assert(sm && sm->required && strcmp(sm->value, "SMUGGLED") == 0);
    printf("test_config_modes passed\n");
}

static void test_config_validate(void)
{
    char err[256];

    rh_tui_config c;
    rh_tui_config_init(&c, RH_MODE_NORMAL);
    /* URL is required and starts empty -> invalid */
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 0);
    assert(err[0] != '\0');

    rh_tui_field *url = rh_tui_config_find(&c, RH_F_URL);
    snprintf(url->value, sizeof(url->value), "http://example.com/");
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 1);

    /* a non-numeric timeout is rejected */
    rh_tui_field *to = rh_tui_config_find(&c, RH_F_TIMEOUT);
    snprintf(to->value, sizeof(to->value), "abc");
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 0);
    snprintf(to->value, sizeof(to->value), "500");
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 1);

    /* scan requires its file */
    rh_tui_config_init(&c, RH_MODE_SCAN);
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 0);
    snprintf(rh_tui_config_find(&c, RH_F_SCANFILE)->value, RH_TUI_VAL_MAX, "urls.txt");
    assert(rh_tui_config_validate(&c, err, sizeof(err)) == 1);
    printf("test_config_validate passed\n");
}

/* --- line index --- */

static void test_lineidx(void)
{
    rh_buf b;
    assert(rh_buf_init(&b, 0) == RH_OK);
    const char *txt = "line1\nline2\nline3";   /* 3 lines, no trailing nl */
    assert(rh_buf_append(&b, txt, strlen(txt)) == RH_OK);

    rh_lineidx x;
    memset(&x, 0, sizeof(x));
    rh_lineidx_rebuild(&x, &b);
    assert(x.count == 3);
    assert(x.truncated == 0);
    assert(x.off[0] == 0 && x.off[1] == 6 && x.off[2] == 12);

    /* rebuild is a no-op when length is unchanged */
    size_t prev = x.indexed_bytes;
    rh_lineidx_rebuild(&x, &b);
    assert(x.indexed_bytes == prev && x.count == 3);

    rh_lineidx_free(&x);
    rh_buf_free(&b);
    printf("test_lineidx passed\n");
}

static void test_lineidx_large(void)
{
    /* A buffer larger than the view cap must index safely and flag truncation,
     * never crash or exhaust memory. */
    rh_buf b;
    assert(rh_buf_init(&b, 0) == RH_OK);
    char chunk[4096];
    memset(chunk, 'A', sizeof(chunk));
    chunk[sizeof(chunk) - 1] = '\n';
    size_t total = RH_TUI_VIEW_CAP + (size_t)5 * 1024 * 1024;   /* > cap */
    while (b.len < total) assert(rh_buf_append(&b, chunk, sizeof(chunk)) == RH_OK);

    rh_lineidx x;
    memset(&x, 0, sizeof(x));
    rh_lineidx_rebuild(&x, &b);
    assert(x.truncated == 1);
    assert(x.indexed_bytes == b.len);
    assert(x.count > 0);

    rh_lineidx_free(&x);
    rh_buf_free(&b);
    printf("test_lineidx_large passed\n");
}

/* --- shared result object --- */

static void test_result_lifecycle(void)
{
    rh_tui_result r;
    assert(rh_tui_result_init(&r) == 0);
    assert(r.done == 0 && r.rc == 0);
    assert(r.request.data != NULL && r.response.data != NULL);
    rh_tui_result_free(&r);
    printf("test_result_lifecycle passed\n");
}

int main(void)
{
    test_keys_nav();
    test_keys_gg();
    test_keys_ctrl_w();
    test_keys_insert();
    test_config_modes();
    test_config_validate();
    test_lineidx();
    test_lineidx_large();
    test_result_lifecycle();
    printf("ALL TUI TESTS PASSED\n");
    return 0;
}
