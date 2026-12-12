#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "rawhttp_/buf.h"
#include "rawhttp_/h2.h"

/* Compares a decoded header-text buffer against an expected C string. */
static void expect_text(const char *label, const rh_buf *b, const char *expected)
{
    if (b->len != strlen(expected) || memcmp(b->data, expected, b->len) != 0)
    {
        printf("FAIL %s\n  got:      [%.*s]\n  expected: [%s]\n",
               label, (int)b->len, b->data, expected);
        assert(0);
    }
    printf("%s passed\n", label);
}

/* RFC 7541 C.3.1 - first request, no Huffman: indexed + literal-indexed name. */
static void test_hpack_c31(void)
{
    const unsigned char block[] = {
        0x82, 0x86, 0x84, 0x41, 0x0f, 0x77, 0x77, 0x77, 0x2e, 0x65,
        0x78, 0x61, 0x6d, 0x70, 0x6c, 0x65, 0x2e, 0x63, 0x6f, 0x6d
    };
    rh_buf out;
    int status = 0;
    assert(rh_h2_hpack_decode(block, sizeof(block), &out, &status) == RH_OK);
    expect_text("hpack C.3.1",
                &out,
                ":method: GET\n:scheme: http\n:path: /\n:authority: www.example.com\n");
    assert(status == -1); /* no :status in a request */
    rh_buf_free(&out);
}

/* RFC 7541 C.4.1 - same request but the :authority value is Huffman-coded. */
static void test_hpack_c41(void)
{
    const unsigned char block[] = {
        0x82, 0x86, 0x84, 0x41, 0x8c, 0xf1, 0xe3, 0xc2, 0xe5, 0xf2,
        0x3a, 0x6b, 0xa0, 0xab, 0x90, 0xf4, 0xff
    };
    rh_buf out;
    assert(rh_h2_hpack_decode(block, sizeof(block), &out, NULL) == RH_OK);
    expect_text("hpack C.4.1",
                &out,
                ":method: GET\n:scheme: http\n:path: /\n:authority: www.example.com\n");
    rh_buf_free(&out);
}

/* RFC 7541 C.6.1 - first response, Huffman throughout, with :status capture. */
static void test_hpack_c61(void)
{
    const unsigned char block[] = {
        0x48, 0x82, 0x64, 0x02, 0x58, 0x85, 0xae, 0xc3, 0x77, 0x1a,
        0x4b, 0x61, 0x96, 0xd0, 0x7a, 0xbe, 0x94, 0x10, 0x54, 0xd4,
        0x44, 0xa8, 0x20, 0x05, 0x95, 0x04, 0x0b, 0x81, 0x66, 0xe0,
        0x82, 0xa6, 0x2d, 0x1b, 0xff, 0x6e, 0x91, 0x9d, 0x29, 0xad,
        0x17, 0x18, 0x63, 0xc7, 0x8f, 0x0b, 0x97, 0xc8, 0xe9, 0xae,
        0x82, 0xae, 0x43, 0xd3
    };
    rh_buf out;
    int status = 0;
    assert(rh_h2_hpack_decode(block, sizeof(block), &out, &status) == RH_OK);
    expect_text("hpack C.6.1",
                &out,
                ":status: 302\n"
                "cache-control: private\n"
                "date: Mon, 21 Oct 2013 20:13:21 GMT\n"
                "location: https://www.example.com\n");
    assert(status == 302);
    rh_buf_free(&out);
}

static void test_huffman(void)
{
    /* "www.example.com" (RFC 7541 C.4.1 value) */
    const unsigned char enc[] = { 0xf1, 0xe3, 0xc2, 0xe5, 0xf2, 0x3a, 0x6b,
                                  0xa0, 0xab, 0x90, 0xf4, 0xff };
    rh_buf out;
    assert(rh_buf_init(&out, 0) == RH_OK);
    assert(rh_h2_huffman_decode(enc, sizeof(enc), &out) == RH_OK);
    assert(out.len == 15 && memcmp(out.data, "www.example.com", 15) == 0);
    rh_buf_free(&out);

    /* single symbol '0' = 5 bits "00000" + 3 bits EOS padding "111" = 0x07 */
    const unsigned char one[] = { 0x07 };
    assert(rh_buf_init(&out, 0) == RH_OK);
    assert(rh_h2_huffman_decode(one, 1, &out) == RH_OK);
    assert(out.len == 1 && out.data[0] == '0');
    rh_buf_free(&out);

    /* 0x00 = "00000" ('0') then "000" which is NOT valid all-ones padding -> error */
    const unsigned char bad[] = { 0x00 };
    assert(rh_buf_init(&out, 0) == RH_OK);
    assert(rh_h2_huffman_decode(bad, 1, &out) == RH_ERR_PARSE);
    rh_buf_free(&out);

    printf("test_huffman passed\n");
}

static void test_smuggle_parse(void)
{
    rh_h2_smuggle_technique t;
    assert(rh_h2_smuggle_parse("cl", &t) == RH_OK && t == RH_H2_CL);
    assert(rh_h2_smuggle_parse("h2.cl", &t) == RH_OK && t == RH_H2_CL);
    assert(rh_h2_smuggle_parse("te", &t) == RH_OK && t == RH_H2_TE);
    assert(rh_h2_smuggle_parse("h2.te", &t) == RH_OK && t == RH_H2_TE);
    assert(rh_h2_smuggle_parse("crlf", &t) == RH_OK && t == RH_H2_CRLF);
    assert(rh_h2_smuggle_parse("h2.crlf", &t) == RH_OK && t == RH_H2_CRLF);
    assert(rh_h2_smuggle_parse("bogus", &t) == RH_ERR_PARSE);
    printf("test_smuggle_parse passed\n");
}

static int field_is(const rh_h2_field *f, const char *name, const char *value)
{
    return f->name_len == strlen(name) && memcmp(f->name, name, f->name_len) == 0 &&
           f->value_len == strlen(value) && memcmp(f->value, value, f->value_len) == 0;
}

static void test_smuggle_build(void)
{
    rh_h2_smuggle s;

    /* H2.CL: content-length one short of the real body, body carries smuggled */
    assert(rh_h2_smuggle_build(RH_H2_CL, "SMUGGLED", -1, &s) == RH_OK);
    assert(s.field_count == 1 && field_is(&s.fields[0], "content-length", "7"));
    assert(s.have_body && s.body.len == 8 && memcmp(s.body.data, "SMUGGLED", 8) == 0);
    rh_h2_smuggle_free(&s);

    /* H2.CL with explicit override */
    assert(rh_h2_smuggle_build(RH_H2_CL, "ABCDE", 0, &s) == RH_OK);
    assert(field_is(&s.fields[0], "content-length", "0"));
    rh_h2_smuggle_free(&s);

    /* H2.TE: transfer-encoding chunked, body is a chunked stream */
    assert(rh_h2_smuggle_build(RH_H2_TE, "SMUGGLED", -1, &s) == RH_OK);
    assert(s.field_count == 1 && field_is(&s.fields[0], "transfer-encoding", "chunked"));
    assert(s.have_body);
    assert(s.body.len == strlen("8\r\nSMUGGLED\r\n0\r\n\r\n") &&
           memcmp(s.body.data, "8\r\nSMUGGLED\r\n0\r\n\r\n", s.body.len) == 0);
    rh_h2_smuggle_free(&s);

    /* H2.CRLF: value carries an embedded CRLF to split the downgraded request */
    assert(rh_h2_smuggle_build(RH_H2_CRLF, "SMUGGLED", -1, &s) == RH_OK);
    assert(s.field_count == 1 && field_is(&s.fields[0], "x-desync", "x\r\nSMUGGLED"));
    assert(!s.have_body);
    rh_h2_smuggle_free(&s);

    /* empty smuggled is rejected */
    assert(rh_h2_smuggle_build(RH_H2_CL, "", -1, &s) == RH_ERR_INVAL);

    printf("test_smuggle_build passed\n");
}

int main(void)
{
    test_hpack_c31();
    test_hpack_c41();
    test_hpack_c61();
    test_huffman();
    test_smuggle_parse();
    test_smuggle_build();
    printf("ALL H2 TESTS PASSED\n");
    return 0;
}
