#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "rawhttp_/csd.h"

static void dump(const char *label, const char *data, size_t len)
{
    printf("--- %s ---\n", label);
    for (size_t i = 0; i < len; i++) putchar(data[i] == '\r' ? '.' : data[i]);
    printf("\n---\n");
}

static void check(const char *label, rh_buf *buf, const char *expected)
{
    dump(label, buf->data, buf->len);
    assert(buf->len == strlen(expected));
    assert(memcmp(buf->data, expected, buf->len) == 0);
}

/* --- rh_csd_build: keep-alive POST, Content-Length matching the body by default --- */
static void test_build_default(void)
{
    rh_buf out;
    rh_err e = rh_csd_build("vulnerable-website.com", "/", "SMUGGLED", -1, &out);
    assert(e == RH_OK);
    const char *expected = "POST / HTTP/1.1\r\n"
                           "Host: vulnerable-website.com\r\n"
                           "Connection: keep-alive\r\n"
                           "Content-Length: 8\r\n"
                           "\r\n"
                           "SMUGGLED";
    check("CSD default poison", &out, expected);
    rh_buf_free(&out);
}

/* --- a full smuggled request as the body works the same way --- */
static void test_build_full_request_body(void)
{
    rh_buf out;
    const char *body = "GET /404 HTTP/1.1\r\nX: X";
    rh_err e = rh_csd_build("x", "/redirect", body, -1, &out);
    assert(e == RH_OK);
    const char *expected = "POST /redirect HTTP/1.1\r\n"
                           "Host: x\r\n"
                           "Connection: keep-alive\r\n"
                           "Content-Length: 23\r\n"
                           "\r\n"
                           "GET /404 HTTP/1.1\r\nX: X";
    check("CSD full-request body", &out, expected);
    rh_buf_free(&out);
}

/* --- cl_override is emitted verbatim, never corrected (larger = backend-hang tell) --- */
static void test_build_cl_override(void)
{
    rh_buf out;
    rh_err e = rh_csd_build("x", "/", "AB", 100, &out);
    assert(e == RH_OK);
    const char *expected = "POST / HTTP/1.1\r\n"
                           "Host: x\r\n"
                           "Connection: keep-alive\r\n"
                           "Content-Length: 100\r\n" /* body is 2 bytes - server hangs waiting */
                           "\r\n"
                           "AB";
    check("CSD cl_override=100", &out, expected);
    rh_buf_free(&out);
}

static void test_build_rejects_empty(void)
{
    rh_buf out;
    assert(rh_csd_build("x", "/", "", -1, &out) == RH_ERR_INVAL);
    assert(rh_csd_build("x", "/", NULL, -1, &out) == RH_ERR_INVAL);
    assert(rh_csd_build(NULL, "/", "A", -1, &out) == RH_ERR_INVAL);
    assert(rh_csd_build("x", NULL, "A", -1, &out) == RH_ERR_INVAL);
    assert(rh_csd_build("x", "/", "A", -1, NULL) == RH_ERR_INVAL);
    printf("test_build_rejects_empty passed\n");
}

/* helpers to drive rh_csd_analyze from literal response streams */
static void set_buf(rh_buf *b, const char *s)
{
    assert(rh_buf_init(b, 0) == RH_OK);
    if (*s) assert(rh_buf_append(b, s, strlen(s)) == RH_OK);
}

/* clean server: follow-up alone => 1x200; poison+follow-up => 2x200, last matches baseline */
static void test_analyze_clean(void)
{
    rh_buf base, pois;
    set_buf(&base, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    set_buf(&pois, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                   "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    rh_csd_report r;
    assert(rh_csd_analyze(&base, &pois, &r) == RH_OK);
    assert(r.baseline_responses == 1);
    assert(r.poisoned_responses == 2);
    assert(r.baseline_status == 200);
    assert(r.poisoned_last_status == 200);
    assert(r.verdict == RH_CSD_CLEAN);
    printf("test_analyze_clean passed\n");
    rh_buf_free(&base); rh_buf_free(&pois);
}

/* vulnerable (corrupted follow-up): same response count, but last status changed => desync */
static void test_analyze_desync_status(void)
{
    rh_buf base, pois;
    set_buf(&base, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi");
    /* poison answered 200; leaked body corrupted the follow-up into a 400 */
    set_buf(&pois, "HTTP/1.1 301 Moved Permanently\r\nContent-Length: 0\r\n\r\n"
                   "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n");
    rh_csd_report r;
    assert(rh_csd_analyze(&base, &pois, &r) == RH_OK);
    assert(r.poisoned_responses == 2);
    assert(r.poisoned_last_status == 400);
    assert(r.verdict == RH_CSD_DESYNC);
    printf("test_analyze_desync_status passed\n");
    rh_buf_free(&base); rh_buf_free(&pois);
}

/* vulnerable (swallowed follow-up): fewer responses than the clean base+1 => desync */
static void test_analyze_desync_swallowed(void)
{
    rh_buf base, pois;
    set_buf(&base, "HTTP/1.1 200 OK\r\n\r\n");
    /* only the poison got a response; the follow-up vanished behind the leaked body */
    set_buf(&pois, "HTTP/1.1 301 Moved Permanently\r\n\r\n");
    rh_csd_report r;
    assert(rh_csd_analyze(&base, &pois, &r) == RH_OK);
    assert(r.baseline_responses == 1);
    assert(r.poisoned_responses == 1); /* clean would be 2 */
    assert(r.verdict == RH_CSD_DESYNC);
    printf("test_analyze_desync_swallowed passed\n");
    rh_buf_free(&base); rh_buf_free(&pois);
}

/* no responses at all (hang / connection error) => inconclusive */
static void test_analyze_inconclusive(void)
{
    rh_buf base, pois;
    set_buf(&base, "HTTP/1.1 200 OK\r\n\r\n");
    set_buf(&pois, "");
    rh_csd_report r;
    assert(rh_csd_analyze(&base, &pois, &r) == RH_OK);
    assert(r.poisoned_responses == 0);
    assert(r.verdict == RH_CSD_INCONCLUSIVE);

    /* baseline unusable => can't trust the comparison even if the poison answered */
    rh_buf_free(&base);
    rh_buf_free(&pois);
    set_buf(&base, "");
    set_buf(&pois, "HTTP/1.1 200 OK\r\n\r\nHTTP/1.1 200 OK\r\n\r\n");
    rh_csd_report r2;
    assert(rh_csd_analyze(&base, &pois, &r2) == RH_OK);
    assert(r2.baseline_responses == 0);
    assert(r2.verdict == RH_CSD_INCONCLUSIVE);
    printf("test_analyze_inconclusive passed\n");
    rh_buf_free(&base); rh_buf_free(&pois);
}

/* pause-based: an early response (server answered the head before the body) => desync */
static void test_analyze_pause_early(void)
{
    rh_buf early, base, fin;
    set_buf(&early, "HTTP/1.1 301 Moved Permanently\r\nLocation: /\r\n\r\n"); /* answered the head */
    set_buf(&base,  "HTTP/1.1 200 OK\r\n\r\nhi");
    set_buf(&fin,   ""); /* peer closed after the early response; rest never answered */
    rh_csd_report r;
    assert(rh_csd_analyze_pause(&early, &base, &fin, &r) == RH_OK);
    assert(r.early_responses == 1);
    assert(r.early_status == 301);
    assert(r.verdict == RH_CSD_DESYNC);
    printf("test_analyze_pause_early passed\n");
    rh_buf_free(&early); rh_buf_free(&base); rh_buf_free(&fin);
}

/* pause-based: no early response, follow-up unchanged => clean (falls back to the compare) */
static void test_analyze_pause_clean(void)
{
    rh_buf early, base, fin;
    set_buf(&early, ""); /* silent during the pause - healthy */
    set_buf(&base,  "HTTP/1.1 200 OK\r\n\r\nhi");
    set_buf(&fin,   "HTTP/1.1 200 OK\r\n\r\nok"          /* poison answered */
                    "HTTP/1.1 200 OK\r\n\r\nhi");        /* follow-up answered normally */
    rh_csd_report r;
    assert(rh_csd_analyze_pause(&early, &base, &fin, &r) == RH_OK);
    assert(r.early_responses == 0);
    assert(r.early_status == -1);
    assert(r.verdict == RH_CSD_CLEAN);
    printf("test_analyze_pause_clean passed\n");
    rh_buf_free(&early); rh_buf_free(&base); rh_buf_free(&fin);
}

/* pause-based: no early response, but the follow-up got corrupted => still caught via fallback */
static void test_analyze_pause_fallback_desync(void)
{
    rh_buf early, base, fin;
    set_buf(&early, "");
    set_buf(&base,  "HTTP/1.1 200 OK\r\n\r\nhi");
    set_buf(&fin,   "HTTP/1.1 200 OK\r\n\r\nok"
                    "HTTP/1.1 400 Bad Request\r\n\r\n");
    rh_csd_report r;
    assert(rh_csd_analyze_pause(&early, &base, &fin, &r) == RH_OK);
    assert(r.early_responses == 0);
    assert(r.poisoned_last_status == 400);
    assert(r.verdict == RH_CSD_DESYNC);
    printf("test_analyze_pause_fallback_desync passed\n");
    rh_buf_free(&early); rh_buf_free(&base); rh_buf_free(&fin);
}

static void test_verdict_str(void)
{
    assert(strcmp(rh_csd_verdict_str(RH_CSD_CLEAN), "clean") == 0);
    assert(strcmp(rh_csd_verdict_str(RH_CSD_DESYNC), "vulnerable") == 0);
    assert(strcmp(rh_csd_verdict_str(RH_CSD_INCONCLUSIVE), "inconclusive") == 0);
    printf("test_verdict_str passed\n");
}

signed main(void)
{
    test_build_default();
    test_build_full_request_body();
    test_build_cl_override();
    test_build_rejects_empty();
    test_analyze_clean();
    test_analyze_desync_status();
    test_analyze_desync_swallowed();
    test_analyze_inconclusive();
    test_analyze_pause_early();
    test_analyze_pause_clean();
    test_analyze_pause_fallback_desync();
    test_verdict_str();
    printf("all CSD checks passed\n");
    return 0;
}
