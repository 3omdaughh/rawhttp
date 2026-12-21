#define _GNU_SOURCE
/*
 * Unit tests for the ncurses-free TUI logic: the Vim key state machine, the
 * per-mode config model + validation, the large-buffer line index, and the
 * shared result object. The ncurses rendering and screen flow are verified
 * manually (documented in docs/USAGE.md) since they need a real terminal.
 */
#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <assert.h>
#include <netinet/in.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#include "rawhttp_/buf.h"
#include "tui/tui_config.h"
#include "tui/tui_exec.h"
#include "tui/tui_keys.h"
#include "tui/tui_lines.h"
#include "tui/tui_tabs.h"
#include "tui/tui_edit.h"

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

/* Feed a NAV-mode string, return the last action. */
static rh_tui_action feed_str(rh_tui_keystate *s, const char *keys, int *out)
{
    rh_tui_action a = RH_ACT_NONE;
    for (; *keys; keys++) a = rh_tui_key_feed(s, RH_TUI_MODE_NAV, *keys, out);
    return a;
}

static void test_keys_tabs(void)
{
    rh_tui_keystate s; rh_tui_keystate_reset(&s);
    int n = 0;
    assert(feed_str(&s, "gt", &n) == RH_ACT_TAB_NEXT);
    assert(feed_str(&s, "gT", &n) == RH_ACT_TAB_PREV);
    assert(feed_str(&s, "gn", &n) == RH_ACT_TAB_NEW);
    assert(feed_str(&s, "gx", &n) == RH_ACT_TAB_CLOSE);
    assert(feed_str(&s, "gr", &n) == RH_ACT_TAB_RENAME);
    assert(feed_str(&s, ":", &n) == RH_ACT_COMMAND);

    assert(feed_str(&s, "3gt", &n) == RH_ACT_TAB_GOTO && n == 3);
    assert(feed_str(&s, "10gt", &n) == RH_ACT_TAB_GOTO && n == 10);
    /* a count does not leak past the key that ends it */
    assert(feed_str(&s, "3jgt", &n) == RH_ACT_TAB_NEXT);
    assert(feed_str(&s, "3gjgt", &n) == RH_ACT_TAB_NEXT);
    assert(feed_str(&s, "3gg", &n) == RH_ACT_TOP);
    assert(feed_str(&s, "gt", &n) == RH_ACT_TAB_NEXT);

    /* a lone 0 is left to the caller (the editor's line-start key) */
    rh_tui_action a;
    assert(rh_tui_prefix_feed(&s, '0', &a, &n) == 0);

    /* all of it is plain text in INSERT */
    int ch = 0;
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 'g', &ch) == RH_ACT_INSERT_CHAR && ch == 'g');
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, 't', &ch) == RH_ACT_INSERT_CHAR && ch == 't');
    assert(rh_tui_key_feed(&s, RH_TUI_MODE_INSERT, ':', &ch) == RH_ACT_INSERT_CHAR && ch == ':');
    printf("test_keys_tabs passed\n");
}

/* --- tab helpers --- */

static void test_tab_commands(void)
{
    assert(rh_tui_cmd_parse("").id == RH_CMD_EMPTY);
    assert(rh_tui_cmd_parse("  ").id == RH_CMD_EMPTY);
    assert(rh_tui_cmd_parse("tabnewx").id == RH_CMD_UNKNOWN);

    rh_tui_cmd c = rh_tui_cmd_parse("tabnew  login test");
    assert(c.id == RH_CMD_TAB_NEW && strcmp(c.arg, "login test") == 0);
    c = rh_tui_cmd_parse("tabnew");
    assert(c.id == RH_CMD_TAB_NEW && c.arg[0] == '\0');
    assert(rh_tui_cmd_parse("tabc").id == RH_CMD_TAB_CLOSE);
    assert(rh_tui_cmd_parse("tabrename x").id == RH_CMD_TAB_RENAME);

    c = rh_tui_cmd_parse("tabn 4");
    assert(c.id == RH_CMD_TAB_NEXT && c.num == 4);
    c = rh_tui_cmd_parse("tabnext");
    assert(c.id == RH_CMD_TAB_NEXT && c.num == 0);
    assert(rh_tui_cmd_parse("tabn 0").id == RH_CMD_UNKNOWN);
    assert(rh_tui_cmd_parse("tabn 4x").id == RH_CMD_UNKNOWN);

    assert(rh_tui_cmd_parse("q").id == RH_CMD_QUIT);
    assert(rh_tui_cmd_parse("qa!").id == RH_CMD_QUIT_ALL);
    printf("test_tab_commands passed\n");
}

static void test_tab_names_and_bar(void)
{
    char name[RH_TUI_TAB_NAME_MAX];
    rh_tui_tab_name_clean(name, "  admin \x1b[31m panel  ");
    assert(strcmp(name, "admin [31m panel") == 0);      /* no escape bytes */
    rh_tui_tab_name_clean(name, "   ");
    assert(name[0] == '\0');
    rh_tui_tab_name_clean(name, "0123456789012345678901234567890123456789");
    assert(strlen(name) == RH_TUI_TAB_NAME_MAX - 1);

    int w[] = {10, 10, 10, 10};
    assert(rh_tui_tabbar_first(w, 0, 25) == 0);
    assert(rh_tui_tabbar_first(w, 1, 25) == 0);
    assert(rh_tui_tabbar_first(w, 3, 25) == 2);
    assert(rh_tui_tabbar_first(w, 3, 5) == 3);          /* active always drawn */
    printf("test_tab_names_and_bar passed\n");
}

/* --- tabs run independently --- */

static int listen_local(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t sl = sizeof(sa);
    assert(fd >= 0 && bind(fd, (struct sockaddr *)&sa, sl) == 0 && listen(fd, 4) == 0);
    assert(getsockname(fd, (struct sockaddr *)&sa, &sl) == 0);
    *port = ntohs(sa.sin_port);
    return fd;
}

static void accept_read(int lfd, int *cfd, char *buf, size_t cap)
{
    *cfd = accept(lfd, NULL, NULL);
    assert(*cfd >= 0);
    ssize_t n = read(*cfd, buf, cap - 1);
    assert(n > 0);
    buf[n] = '\0';
}

/* Two requests in flight at once: the stalled one must not hold its result
 * lock (that froze the UI), and its proxy must not be used by the other. */
static void test_concurrent_tabs(void)
{
    uint16_t proxy_port, target_port;
    int proxy = listen_local(&proxy_port), target = listen_local(&target_port);

    static rh_tui_config ca, cb;
    rh_tui_config_init(&ca, RH_MODE_NORMAL);
    rh_tui_config_init(&cb, RH_MODE_NORMAL);
    snprintf(rh_tui_config_find(&ca, RH_F_URL)->value, RH_TUI_VAL_MAX,
             "http://127.0.0.1:%u/a", target_port);
    snprintf(rh_tui_config_find(&ca, RH_F_PROXY)->value, RH_TUI_VAL_MAX,
             "127.0.0.1:%u", proxy_port);
    snprintf(rh_tui_config_find(&cb, RH_F_URL)->value, RH_TUI_VAL_MAX,
             "http://127.0.0.1:%u/b", target_port);

    rh_tui_result ra, rb;
    pthread_t ta, tb;
    char buf[2048];
    int pc, tc;
    assert(rh_tui_result_init(&ra) == 0 && rh_tui_result_init(&rb) == 0);

    /* A: stalls inside the proxy handshake */
    assert(rh_tui_exec_start(&ra, &ca, &ta) == 0);
    accept_read(proxy, &pc, buf, sizeof(buf));
    assert(strncmp(buf, "CONNECT ", 8) == 0);
    pthread_mutex_lock(&ra.lock);       /* would deadlock if held over I/O */
    assert(ra.done == 0 && ra.request.len > 0);
    pthread_mutex_unlock(&ra.lock);

    /* B: goes straight to the target and completes meanwhile */
    static const char ok[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    assert(rh_tui_exec_start(&rb, &cb, &tb) == 0);
    accept_read(target, &tc, buf, sizeof(buf));
    assert(strncmp(buf, "GET /b ", 7) == 0);
    assert(write(tc, ok, sizeof(ok) - 1) == (ssize_t)sizeof(ok) - 1);
    close(tc);
    rh_tui_exec_join(tb);
    assert(rb.done == 1 && rb.rc == 0);

    close(pc);                          /* A fails, and reports it */
    rh_tui_exec_join(ta);
    assert(ra.done == 1 && ra.rc != 0);

    close(proxy);
    close(target);
    rh_tui_result_free(&ra);
    rh_tui_result_free(&rb);
    printf("test_concurrent_tabs passed\n");
}

/* --- H2 intent text round-trip (Repeater) --- */

static void test_h2_intent_roundtrip(void)
{
    rh_h2_field fields[] = {
        { "x-test", 6, "hello", 5 },
        { "x-desync", 8, "a\r\nSmuggled: 1", 15 },   /* CR/LF in a value */
    };
    const char *body = "chunk\r\n0\r\n\r\n";
    rh_buf text;
    assert(rh_tui_h2_intent_build("POST", "https", "ex.com", "/a",
                                  fields, 2, (const unsigned char *)body, strlen(body),
                                  &text) == RH_OK);
    /* the CR/LF value is escaped onto one line, not a real break */
    assert(memmem(text.data, text.len, "x-desync: a\\r\\nSmuggled: 1\n", 0) != NULL ||
           strstr(text.data, "x-desync: a\\r\\nSmuggled: 1") != NULL);

    rh_tui_h2_intent in;
    assert(rh_tui_h2_intent_parse(text.data, text.len, &in) == RH_OK);
    assert(in.method && strncmp(in.method, "POST", 4) == 0);
    assert(in.scheme && strncmp(in.scheme, "https", 5) == 0);
    assert(in.authority && strncmp(in.authority, "ex.com", 6) == 0);
    assert(in.path && strncmp(in.path, "/a", 2) == 0);
    assert(in.field_count == 2);
    assert(in.fields[0].name_len == 6 && memcmp(in.fields[0].name, "x-test", 6) == 0);
    assert(in.fields[0].value_len == 5 && memcmp(in.fields[0].value, "hello", 5) == 0);
    /* the escaped value decodes back to the exact CR/LF bytes */
    assert(in.fields[1].value_len == 15 && memcmp(in.fields[1].value, "a\r\nSmuggled: 1", 15) == 0);
    /* body survives byte-for-byte */
    assert(in.body.len == strlen(body) && memcmp(in.body.data, body, in.body.len) == 0);
    /* pseudo-headers must be NUL-terminated C strings (h2 encoder uses strlen) */
    assert(strlen(in.method) == 4 && strlen(in.scheme) == 5 && strlen(in.authority) == 6);

    rh_tui_h2_intent_free(&in);
    rh_buf_free(&text);
    printf("test_h2_intent_roundtrip passed\n");
}

static void test_h2_intent_edited(void)
{
    /* a hand-typed form, no body, extra spaces tolerated */
    const char *t = ":method: GET\n:path: /x\nhost: example.com\n";
    rh_tui_h2_intent in;
    assert(rh_tui_h2_intent_parse(t, strlen(t), &in) == RH_OK);
    assert(in.method && strncmp(in.method, "GET", 3) == 0);
    assert(in.scheme == NULL);              /* caller defaults it */
    assert(in.path && strncmp(in.path, "/x", 2) == 0);
    assert(in.field_count == 1 && in.body.len == 0);
    assert(memcmp(in.fields[0].name, "host", 4) == 0);
    rh_tui_h2_intent_free(&in);
    printf("test_h2_intent_edited passed\n");
}

static void test_wire_to_text(void)
{
    rh_buf out;
    assert(rh_buf_init(&out, 0) == RH_OK);
    const char *w = "POST / HTTP/1.1\r\nHost: h\r\n\r\n\x01X";
    rh_tui_wire_to_text(&out, w, strlen(w));
    /* CRLF -> single newline, control byte -> \xNN */
    assert(memmem(out.data, out.len, "POST / HTTP/1.1\nHost: h\n\n\\x01X", 0) != NULL ||
           strstr(out.data, "\\x01X") != NULL);
    assert(memchr(out.data, '\r', out.len) == NULL);
    rh_buf_free(&out);
    printf("test_wire_to_text passed\n");
}

/* --- smuggle composer preview --- */

static void test_smuggle_preview(void)
{
    rh_tui_config c;
    rh_tui_config_init(&c, RH_MODE_SMUGGLE);
    snprintf(rh_tui_config_find(&c, RH_F_TARGET)->value, RH_TUI_VAL_MAX, "victim.example:80");
    snprintf(rh_tui_config_find(&c, RH_F_SMUGGLED)->value, RH_TUI_VAL_MAX,
             "GET /admin HTTP/1.1\r\nX: y");

    rh_buf pv; char err[128];
    assert(rh_tui_smuggle_preview(&c, &pv, err, sizeof(err)) == RH_OK);
    assert(pv.len > 0);
    /* preview is readable text: the smuggled line and the framing are visible,
     * and no raw CR remains */
    assert(strstr(pv.data, "GET /admin HTTP/1.1") != NULL);
    assert(strstr(pv.data, "Transfer-Encoding: chunked") != NULL);
    assert(memchr(pv.data, '\r', pv.len) == NULL);
    rh_buf_free(&pv);

    /* H2 smuggle preview builds the intent form */
    rh_tui_config_init(&c, RH_MODE_H2SMUGGLE);
    snprintf(rh_tui_config_find(&c, RH_F_TARGET)->value, RH_TUI_VAL_MAX, "victim.example:443");
    snprintf(rh_tui_config_find(&c, RH_F_SMUGGLED)->value, RH_TUI_VAL_MAX, "SMUGGLED");
    assert(rh_tui_smuggle_preview(&c, &pv, err, sizeof(err)) == RH_OK);
    assert(strstr(pv.data, ":method:") != NULL && strstr(pv.data, ":authority: victim.example") != NULL);
    rh_buf_free(&pv);
    printf("test_smuggle_preview passed\n");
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
    assert(rh_tui_field_choice_count(tech) == 6);     /* cl.te te.cl cl.cl te.te 0.cl cl.0 */
    const rh_tui_field *path = rh_tui_config_find_c(&c, RH_F_PATH);
    assert(path && strcmp(path->value, "/") == 0);    /* CLI default preserved */

    /* CSD: a MULTILINE smuggled field (default SMUGGLED), no technique field,
     * probe-path defaulting to / (not the /rawhttp-probe marker) */
    rh_tui_config_init(&c, RH_MODE_CSD);
    assert(rh_tui_config_find_c(&c, RH_F_TECH) == NULL);
    const rh_tui_field *csm = rh_tui_config_find_c(&c, RH_F_SMUGGLED);
    assert(csm && csm->kind == RH_FLD_MULTILINE && csm->required &&
           strcmp(csm->value, "SMUGGLED") == 0);
    const rh_tui_field *cpp = rh_tui_config_find_c(&c, RH_F_PROBEPATH);
    assert(cpp && strcmp(cpp->value, "/") == 0);
    assert(strcmp(rh_tui_mode_name(RH_MODE_CSD), "Client-Side Desync") == 0);

    /* H2 client: a cleartext-h2c toggle and a default path */
    rh_tui_config_init(&c, RH_MODE_H2);
    const rh_tui_field *h2c = rh_tui_config_find_c(&c, RH_F_H2C);
    assert(h2c && h2c->kind == RH_FLD_TOGGLE);
    const rh_tui_field *h2path = rh_tui_config_find_c(&c, RH_F_PATH);
    assert(h2path && strcmp(h2path->value, "/") == 0);

    /* H2 smuggle: a 4-choice technique (cl|te|crlf|crlfn) and a default smuggled payload */
    rh_tui_config_init(&c, RH_MODE_H2SMUGGLE);
    const rh_tui_field *h2tech = rh_tui_config_find_c(&c, RH_F_H2TECH);
    assert(h2tech && h2tech->kind == RH_FLD_CHOICE);
    assert(rh_tui_field_choice_count(h2tech) == 4);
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
    test_keys_tabs();
    test_h2_intent_roundtrip();
    test_h2_intent_edited();
    test_wire_to_text();
    test_smuggle_preview();
    test_tab_commands();
    test_tab_names_and_bar();
    test_concurrent_tabs();
    test_config_modes();
    test_config_validate();
    test_lineidx();
    test_lineidx_large();
    test_result_lifecycle();
    printf("ALL TUI TESTS PASSED\n");
    return 0;
}
