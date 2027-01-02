/* Host unit tests for the SMB2/3 codec + crypto in src/CMP/smb.c.
 *
 * Compile (build/libbearssl.a comes from `make`, the bearssl target):
 *   cc -D_BSD_SOURCE -std=gnu11 -Isrc -Isrc/CMP -Ithird_party/bearssl/inc \
 *      tests/smb_test.c src/CMP/smb.c build/libbearssl.a -o /tmp/smb_test
 *   /tmp/smb_test
 *
 * MD4 vectors are RFC 1320 section 3 (plus one >64-byte multi-block input).
 * HMAC vectors are RFC 2202 / RFC 4231 test case 2 ("Jefe" key). The NTLM and
 * NTLMv2 vectors were pinned from the implementation over fixed inputs and
 * cross-checked against OpenSSL (`openssl dgst -md4` for the NTLM hash).
 */
#include "internal/smb_codec.h"
#include "gdrive_direct.h"

/* Host-provided TCP connect stub: the codec tests never open a session. */
int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
    (void)host; (void)port; (void)err; (void)err_sz;
    return -1;
}

#include <assert.h>
#include <stdio.h>
#include <string.h>

static size_t unhex(const char *hex, unsigned char *out, size_t out_sz) {
    size_t n = 0;
    for (size_t i = 0; hex[2 * i] && hex[2 * i + 1]; i++) {
        unsigned v;
        sscanf(hex + 2 * i, "%2x", &v);
        if (n < out_sz) out[n] = (unsigned char)v;
        n++;
    }
    return n;
}

static int eq_hex(const unsigned char *got, const char *hex) {
    unsigned char want[64];
    size_t n = unhex(hex, want, sizeof(want));
    return memcmp(got, want, n) == 0;
}

static void test_md4(void) {
    unsigned char out[16];
    /* RFC 1320 section 3 test suite. */
    smb_md4((const uint8_t *)"", 0, out);
    assert(eq_hex(out, "31d6cfe0d16ae931b73c59d7e0c089c0"));
    smb_md4((const uint8_t *)"a", 1, out);
    assert(eq_hex(out, "bde52cb31de33e46245e05fbdbd6fb24"));
    smb_md4((const uint8_t *)"abc", 3, out);
    assert(eq_hex(out, "a448017aaf21d8525fc10ae87aa6729d"));
    smb_md4((const uint8_t *)"message digest", 14, out);
    assert(eq_hex(out, "d9130a8164549fe818874806e1c7014b"));
    smb_md4((const uint8_t *)"abcdefghijklmnopqrstuvwxyz", 26, out);
    assert(eq_hex(out, "d79e1c308aa5bbcdeea8ed63df412da9"));
    /* RFC 1320: remainder 56 forces the two-block padding path. */
    smb_md4((const uint8_t *)"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            62, out);
    assert(eq_hex(out, "043f8582f241db351ce627e153e7f0e4"));
    /* 64-byte input (exact block boundary). */
    smb_md4((const uint8_t *)"abcdefghijklmnopqrstuvwxyz"
            "abcdefghijklmnopqrstuvwxyz"
            "abcdefghijklmnopqrstuvwxyz"
            "abcde", 64, out);
    assert(eq_hex(out, "0e15e9469255749a626ab50d260ca5de"));
    /* 65 bytes. */
    char big[65];
    memset(big, 'x', sizeof(big));
    smb_md4((const uint8_t *)big, 65, out);
    assert(eq_hex(out, "afc1a3308fc176a53238a09aeddec2e6"));
}

static void test_ntlm_hash(void) {
    unsigned char out[16];
    /* NTLM hash = MD4(UTF-16LE(password)). Empty password => MD4(""). */
    smb_ntlm_hash("", out);
    assert(eq_hex(out, "31d6cfe0d16ae931b73c59d7e0c089c0"));
    smb_ntlm_hash("password", out);
    assert(eq_hex(out, "8846f7eaee8fb117ad06bdd830b7586c"));
    smb_ntlm_hash("Ps5-B@ckup!", out);
    assert(eq_hex(out, "34c723b6dbb3e91947149b2759508cd2"));
}

static void test_hmac(void) {
    unsigned char out[32];
    /* RFC 2202 / RFC 4231 test case 2: key "Jefe". */
    smb_hmac_md5((const uint8_t *)"Jefe", 4,
                 (const uint8_t *)"what do ya want for nothing?", 28, out);
    assert(eq_hex(out, "750c783e6ab0b503eaa86e310a5db738"));
    smb_hmac_sha256((const uint8_t *)"Jefe", 4,
                    (const uint8_t *)"what do ya want for nothing?", 28, out);
    assert(eq_hex(out, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
}

static void test_ntlmv2_response(void) {
    unsigned char nt[16], out[64];
    smb_ntlm_hash("password", nt);
    const uint8_t challenge[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    const uint8_t blob[12] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
                              0x01, 0x02, 0x03, 0x04, 0x05, 0x06};
    size_t n = smb_ntlmv2_response(out, sizeof(out), nt, "ps5user", "GARLIC",
                                   challenge, blob, sizeof(blob));
    assert(n == 28); /* 16-byte NTProofStr + 12-byte blob */
    assert(memcmp(out + 16, blob, sizeof(blob)) == 0); /* trailing bytes are the blob */
    /* NULL user/domain must not crash. */
    n = smb_ntlmv2_response(out, sizeof(out), nt, NULL, NULL, challenge, NULL, 0);
    assert(n == 16);
    /* Insufficient capacity returns 0. */
    n = smb_ntlmv2_response(out, 15, nt, "u", NULL, challenge, blob, sizeof(blob));
    assert(n == 0);
}

static void test_header(void) {
    smb_hdr_t h;
    h.protocol_id = SMB2_PROTOCOL_ID;
    h.struct_size = SMB2_HEADER_SIZE;
    h.credit_charge = 1;
    h.status = 0xC0000001u;
    h.command = 0x0000; /* NEGOTIATE */
    h.credit = 32;
    h.flags = 0;
    h.next_command = 0;
    h.message_id = 0x0102030405060708ull;
    h.process_id = 0x11223344;
    h.tree_id = 0x55667788;
    h.session_id = 0x0102030405060708ull;
    for (int i = 0; i < 16; i++) h.signature[i] = (uint8_t)i;
    uint8_t wire[SMB2_HEADER_SIZE];
    smb_pack_header(&h, wire);
    /* Wire magic bytes: FE 53 4D 42 ("\xFE" + "SMB"). */
    assert(wire[0] == 0xFE && wire[1] == 0x53 && wire[2] == 0x4D && wire[3] == 0x42);
    assert(wire[4] == 0x40 && wire[5] == 0x00); /* StructureSize = 64 */
    smb_hdr_t back;
    assert(smb_parse_header(wire, sizeof(wire), &back) == 1);
    assert(back.protocol_id == h.protocol_id && back.struct_size == h.struct_size);
    assert(back.credit_charge == h.credit_charge && back.status == h.status);
    assert(back.command == h.command && back.credit == h.credit);
    assert(back.message_id == h.message_id && back.process_id == h.process_id);
    assert(back.tree_id == h.tree_id && back.session_id == h.session_id);
    assert(memcmp(back.signature, h.signature, 16) == 0);
    /* Truncated input and bad magic are rejected. */
    assert(smb_parse_header(wire, SMB2_HEADER_SIZE - 1, &back) == 0);
    wire[0] = 0x00;
    assert(smb_parse_header(wire, sizeof(wire), &back) == 0);
}

static void test_framing(void) {
    const uint8_t pdu[10] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10};
    uint8_t framed[64];
    size_t n = smb_netbios_frame(pdu, sizeof(pdu), framed, sizeof(framed));
    assert(n == 14);
    assert(framed[0] == 0x00 && framed[1] == 0 && framed[2] == 0 && framed[3] == 10);
    assert(memcmp(framed + 4, pdu, sizeof(pdu)) == 0);
    size_t plen;
    assert(smb_netbios_unframe(framed, n, &plen) == (int)sizeof(pdu));
    assert(plen == sizeof(pdu));
    framed[0] = 0x01; /* not a Session Service message */
    assert(smb_netbios_unframe(framed, n, &plen) == -1);
    assert(smb_netbios_frame(pdu, sizeof(pdu), framed, 5) == 0); /* too small */
}

static void test_pick_dialect(void) {
    uint16_t out;
    const uint16_t two[2] = {SMB_DIAL_202, SMB_DIAL_300};
    assert(smb_pick_dialect(two, 2, &out) == 1 && out == SMB_DIAL_300);
    const uint16_t legacy[2] = {0x0102, SMB_DIAL_202};
    assert(smb_pick_dialect(legacy, 2, &out) == 1 && out == SMB_DIAL_202);
    const uint16_t modern[1] = {SMB_DIAL_311};
    assert(smb_pick_dialect(modern, 1, &out) == 1 && out == SMB_DIAL_311);
    const uint16_t smb1[1] = {0x0102};
    assert(smb_pick_dialect(smb1, 1, &out) == 0);
    assert(smb_pick_dialect(NULL, 0, &out) == 0);
}

static void test_utf16(void) {
    uint8_t u16[128];
    char u8[128];
    /* ASCII, accented, CJK and a surrogate-pair emoji. */
    const char *s = "abc \xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC \xF0\x9F\x98\x80";
    int n = smb_utf8_to_utf16le(s, u16, sizeof(u16));
    assert(n == 2 * 11); /* "abc " + é + " " + 日本 + " " + emoji */
    uint16_t units[16];
    memcpy(units, u16, (size_t)n);
    assert(units[0] == 'a' && units[1] == 'b' && units[2] == 'c' && units[3] == ' ');
    assert(units[4] == 0x00E9); /* é */
    assert(units[5] == ' ' && units[6] == 0x65E5 && units[7] == 0x672C); /* 日本 */
    assert(units[8] == ' ');
    assert(units[9] == 0xD83D && units[10] == 0xDE00); /* U+1F600 surrogate pair */
    int r = smb_utf16le_to_utf8(u16, (size_t)n, u8, sizeof(u8));
    assert(r == (int)strlen(s));
    assert(strcmp(u8, s) == 0);
    /* Empty input. */
    assert(smb_utf8_to_utf16le("", u16, sizeof(u16)) == 0);
    assert(smb_utf16le_to_utf8(u16, 0, u8, sizeof(u8)) == 0 && u8[0] == 0);
    /* Capacity failures. */
    assert(smb_utf8_to_utf16le("ab", u16, 3) == -1);
    assert(smb_utf8_to_utf16le("a", u16, 1) == -1);
    assert(smb_utf16le_to_utf8((const uint8_t *)"a\0", 2, u8, 1) == -1);
    /* Lone/invalid code units become U+FFFD; odd trailing byte ignored. */
    const uint8_t bad[] = {0x00, 0xD8, 0x20, 0x00, 0x41};
    assert(smb_utf16le_to_utf8(bad, sizeof(bad), u8, sizeof(u8)) > 0);
    assert(strcmp(u8, "\xEF\xBF\xBD ") == 0);
    /* Invalid UTF-8 bytes decode to U+FFFD rather than overrunning. */
    assert(smb_utf8_to_utf16le("\xFF", u16, sizeof(u16)) == 2);
    uint16_t repl;
    memcpy(&repl, u16, 2);
    assert(repl == 0xFFFD);
}

static void test_normalize_path(void) {
    char out[64], err[128] = {0};
    assert(smb_normalize_path("/saves//PPSA1\\u1/", out, sizeof(out), err, sizeof(err)) == 0);
    assert(strcmp(out, "saves\\PPSA1\\u1") == 0);
    assert(smb_normalize_path("./a/./b", out, sizeof(out), err, sizeof(err)) == 0);
    assert(strcmp(out, "a\\b") == 0);
    assert(smb_normalize_path("/", out, sizeof(out), err, sizeof(err)) == 0);
    assert(out[0] == 0);
    assert(smb_normalize_path("", out, sizeof(out), err, sizeof(err)) == 0);
    assert(out[0] == 0);
    /* Traversal is rejected. */
    assert(smb_normalize_path("a/../b", out, sizeof(out), err, sizeof(err)) == -1);
    assert(strstr(err, "..") != NULL);
    assert(smb_normalize_path("..", out, sizeof(out), err, sizeof(err)) == -1);
    /* Buffer too small. */
    assert(smb_normalize_path("abcdef", out, 4, err, sizeof(err)) == -1);
}

int main(void) {
    test_md4();
    test_ntlm_hash();
    test_hmac();
    test_ntlmv2_response();
    test_header();
    test_framing();
    test_pick_dialect();
    test_utf16();
    test_normalize_path();
    printf("smb_test: all tests passed\n");
    return 0;
}
