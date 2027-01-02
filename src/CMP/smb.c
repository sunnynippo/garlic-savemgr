/* SMB2/3 client for the SMB/NAS backup target (Phase 2).
 *
 * Codec section: wire framing, MD4/NTLM, HMAC wrappers and dialect
 * negotiation — exposed for tests via internal/smb_codec.h. The session,
 * transport and file operations (smb_open/smb_put/...) live in the same file
 * under the public API in smb.h.
 *
 * Threading: like sftp.c, each smb_session_t is single-threaded and used
 * outside g_mtx (uploads run on the backup worker / HTTP handler threads).
 * Dependencies: libc + BearSSL (br_md5_vtable, br_sha256_vtable, br_hmac).
 */
#include "smb.h"
#include "gdrive_direct.h"
#include "json_escape.h"
#include "internal/smb_codec.h"

#include <errno.h>
#include <limits.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include <bearssl.h>

/* ------------------------------------------------------------------ */
/* SMB2 header pack/parse (all fields little-endian on the wire)      */
/* ------------------------------------------------------------------ */

static void wr_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
}
static void wr_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)v;
  p[1] = (uint8_t)(v >> 8);
  p[2] = (uint8_t)(v >> 16);
  p[3] = (uint8_t)(v >> 24);
}
static void wr_u64(uint8_t *p, uint64_t v) {
  for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static uint16_t rd_u16(const uint8_t *p) {
  return (uint16_t)p[0] | (uint16_t)((uint16_t)p[1] << 8);
}
static uint32_t rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}
static uint64_t rd_u64(const uint8_t *p) {
  uint64_t v = 0;
  for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
  return v;
}

void smb_pack_header(const smb_hdr_t *h, uint8_t out[SMB2_HEADER_SIZE]) {
  wr_u32(out + 0, h->protocol_id);
  wr_u16(out + 4, h->struct_size);
  wr_u16(out + 6, h->credit_charge);
  wr_u32(out + 8, h->status);
  wr_u16(out + 12, h->command);
  wr_u16(out + 14, h->credit);
  wr_u32(out + 16, h->flags);
  wr_u32(out + 20, h->next_command);
  wr_u64(out + 24, h->message_id);
  wr_u32(out + 32, h->process_id);
  wr_u32(out + 36, h->tree_id);
  wr_u64(out + 40, h->session_id);
  memcpy(out + 48, h->signature, 16);
}

int smb_parse_header(const uint8_t *in, size_t in_len, smb_hdr_t *out) {
  if (!in || !out || in_len < SMB2_HEADER_SIZE) return 0;
  smb_hdr_t h;
  h.protocol_id = rd_u32(in + 0);
  h.struct_size = rd_u16(in + 4);
  h.credit_charge = rd_u16(in + 6);
  h.status = rd_u32(in + 8);
  h.command = rd_u16(in + 12);
  h.credit = rd_u16(in + 14);
  h.flags = rd_u32(in + 16);
  h.next_command = rd_u32(in + 20);
  h.message_id = rd_u64(in + 24);
  h.process_id = rd_u32(in + 32);
  h.tree_id = rd_u32(in + 36);
  h.session_id = rd_u64(in + 40);
  memcpy(h.signature, in + 48, 16);
  if (h.protocol_id != SMB2_PROTOCOL_ID || h.struct_size != SMB2_HEADER_SIZE) return 0;
  *out = h;
  return 1;
}

/* ------------------------------------------------------------------ */
/* NetBIOS Session Service framing                                    */
/* ------------------------------------------------------------------ */

size_t smb_netbios_frame(const uint8_t *pdu, size_t pdu_len, uint8_t *out, size_t out_sz) {
  if (!out || (pdu_len > 0 && !pdu)) return 0;
  if (pdu_len > 0xFFFFFFu || out_sz < 4 + pdu_len) return 0;
  out[0] = 0x00;
  out[1] = (uint8_t)(pdu_len >> 16);
  out[2] = (uint8_t)(pdu_len >> 8);
  out[3] = (uint8_t)pdu_len;
  if (pdu_len > 0) memcpy(out + 4, pdu, pdu_len);
  return 4 + pdu_len;
}

int smb_netbios_unframe(const uint8_t *in, size_t in_len, size_t *pdu_len) {
  if (!in || !pdu_len || in_len < 4 || in[0] != 0x00) return -1;
  size_t len = ((size_t)in[1] << 16) | ((size_t)in[2] << 8) | (size_t)in[3];
  if (len > (size_t)INT_MAX || 4 + len > in_len) return -1;
  *pdu_len = len;
  return (int)len;
}

/* ------------------------------------------------------------------ */
/* MD4 (RFC 1320) — BearSSL has no MD4; NTLM needs it.                */
/* ------------------------------------------------------------------ */

static uint32_t md4_rol(uint32_t x, int n) {
  return (x << n) | (x >> (32 - n));
}

static void md4_block(uint32_t h[4], const uint8_t *blk) {
  uint32_t x[16];
  for (int i = 0; i < 16; i++) {
    x[i] = (uint32_t)blk[4 * i] | ((uint32_t)blk[4 * i + 1] << 8) |
           ((uint32_t)blk[4 * i + 2] << 16) | ((uint32_t)blk[4 * i + 3] << 24);
  }
  uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
  #define FF(a, b, c, d, k, s) do { \
    a = md4_rol(a + (((b) & (c)) | ((~(b)) & (d))) + x[k], s); \
  } while (0)
  #define GG(a, b, c, d, k, s) \
    a = md4_rol(a + (((b) & (c)) | ((b) & (d)) | ((c) & (d))) + x[k] + 0x5A827999u, s)
  #define HH(a, b, c, d, k, s) \
    a = md4_rol(a + ((b) ^ (c) ^ (d)) + x[k] + 0x6ED9EBA1u, s)
  FF(a, b, c, d, 0, 3);  FF(d, a, b, c, 1, 7);  FF(c, d, a, b, 2, 11);  FF(b, c, d, a, 3, 19);
  FF(a, b, c, d, 4, 3);  FF(d, a, b, c, 5, 7);  FF(c, d, a, b, 6, 11);  FF(b, c, d, a, 7, 19);
  FF(a, b, c, d, 8, 3);  FF(d, a, b, c, 9, 7);  FF(c, d, a, b, 10, 11); FF(b, c, d, a, 11, 19);
  FF(a, b, c, d, 12, 3); FF(d, a, b, c, 13, 7); FF(c, d, a, b, 14, 11); FF(b, c, d, a, 15, 19);
  GG(a, b, c, d, 0, 3);  GG(d, a, b, c, 4, 5);  GG(c, d, a, b, 8, 9);   GG(b, c, d, a, 12, 13);
  GG(a, b, c, d, 1, 3);  GG(d, a, b, c, 5, 5);  GG(c, d, a, b, 9, 9);   GG(b, c, d, a, 13, 13);
  GG(a, b, c, d, 2, 3);  GG(d, a, b, c, 6, 5);  GG(c, d, a, b, 10, 9);  GG(b, c, d, a, 14, 13);
  GG(a, b, c, d, 3, 3);  GG(d, a, b, c, 7, 5);  GG(c, d, a, b, 11, 9);  GG(b, c, d, a, 15, 13);
  HH(a, b, c, d, 0, 3);  HH(d, a, b, c, 8, 9);  HH(c, d, a, b, 4, 11);  HH(b, c, d, a, 12, 15);
  HH(a, b, c, d, 2, 3);  HH(d, a, b, c, 10, 9); HH(c, d, a, b, 6, 11);  HH(b, c, d, a, 14, 15);
  HH(a, b, c, d, 1, 3);  HH(d, a, b, c, 9, 9);  HH(c, d, a, b, 5, 11);  HH(b, c, d, a, 13, 15);
  HH(a, b, c, d, 3, 3);  HH(d, a, b, c, 11, 9); HH(c, d, a, b, 7, 11);  HH(b, c, d, a, 15, 15);
  #undef FF
  #undef GG
  #undef HH
  h[0] += a;
  h[1] += b;
  h[2] += c;
  h[3] += d;
}

void smb_md4(const uint8_t *data, size_t len, uint8_t out[16]) {
  uint32_t h[4] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u};
  size_t off = 0;
  while (len - off >= 64) {
    md4_block(h, data + off);
    off += 64;
  }
  uint8_t tail[128];
  size_t rem = len - off;
  if (rem > 0) memcpy(tail, data + off, rem);
  tail[rem] = 0x80;
  uint64_t bits = (uint64_t)len * 8u;
  if (rem + 1 <= 56) {
    memset(tail + rem + 1, 0, 55 - rem);
    for (int i = 0; i < 8; i++) tail[56 + i] = (uint8_t)(bits >> (8 * i));
    md4_block(h, tail);
  } else {
    memset(tail + rem + 1, 0, 119 - rem);
    for (int i = 0; i < 8; i++) tail[120 + i] = (uint8_t)(bits >> (8 * i));
    md4_block(h, tail);
    md4_block(h, tail + 64);
  }
  for (int i = 0; i < 4; i++) {
    out[4 * i] = (uint8_t)h[i];
    out[4 * i + 1] = (uint8_t)(h[i] >> 8);
    out[4 * i + 2] = (uint8_t)(h[i] >> 16);
    out[4 * i + 3] = (uint8_t)(h[i] >> 24);
  }
}

/* ------------------------------------------------------------------ */
/* UTF-8 <-> UTF-16LE helpers                                         */
/* ------------------------------------------------------------------ */

/* Decode one UTF-8 code point; returns bytes consumed (>=1). */
static size_t utf8_decode_one(const unsigned char *s, uint32_t *cp) {
  unsigned c = s[0];
  if (c < 0x80) { *cp = c; return 1; }
  if ((c & 0xE0) == 0xC0 && s[1] && (s[1] & 0xC0) == 0x80) {
    uint32_t v = ((uint32_t)(c & 0x1F) << 6) | (uint32_t)(s[1] & 0x3F);
    if (v >= 0x80) { *cp = v; return 2; }
  } else if ((c & 0xF0) == 0xE0 && s[1] && s[2] &&
             (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80) {
    uint32_t v = ((uint32_t)(c & 0x0F) << 12) |
                 ((uint32_t)(s[1] & 0x3F) << 6) | (uint32_t)(s[2] & 0x3F);
    if (v >= 0x800) { *cp = v; return 3; }
  } else if ((c & 0xF8) == 0xF0 && s[1] && s[2] && s[3] &&
             (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 &&
             (s[3] & 0xC0) == 0x80) {
    uint32_t v = ((uint32_t)(c & 0x07) << 18) |
                 ((uint32_t)(s[1] & 0x3F) << 12) |
                 ((uint32_t)(s[2] & 0x3F) << 6) | (uint32_t)(s[3] & 0x3F);
    if (v >= 0x10000 && v <= 0x10FFFF) { *cp = v; return 4; }
  }
  *cp = 0xFFFDu;
  return 1;
}

static size_t utf8_to_utf16le_len(const char *s) {
  if (!s) return 0;
  size_t units = 0;
  const unsigned char *p = (const unsigned char *)s;
  while (*p) {
    uint32_t cp = 0;
    p += utf8_decode_one(p, &cp);
    units += (cp > 0xFFFF) ? 2 : 1;
  }
  return units * 2;
}

/* Returns bytes written (excluding NUL) or -1 when cap is too small. */
int smb_utf8_to_utf16le(const char *s, uint8_t *out, size_t cap) {
  if (!s) return 0;
  const unsigned char *p = (const unsigned char *)s;
  size_t pos = 0;
  while (*p) {
    uint32_t cp = 0;
    p += utf8_decode_one(p, &cp);
    if (cp > 0xFFFF) {
      uint32_t v = cp - 0x10000;
      uint16_t hi = (uint16_t)(0xD800 | (v >> 10));
      uint16_t lo = (uint16_t)(0xDC00 | (v & 0x3FF));
      if (pos + 4 > cap) return -1;
      wr_u16(out + pos, hi);
      wr_u16(out + pos + 2, lo);
      pos += 4;
    } else {
      if (pos + 2 > cap) return -1;
      wr_u16(out + pos, (uint16_t)cp);
      pos += 2;
    }
  }
  return (int)pos;
}

static size_t utf8_put_cp(uint32_t cp, char *out) {
  if (cp < 0x80) { out[0] = (char)cp; return 1; }
  if (cp < 0x800) {
    out[0] = (char)(0xC0 | (cp >> 6));
    out[1] = (char)(0x80 | (cp & 0x3F));
    return 2;
  }
  if (cp < 0x10000) {
    out[0] = (char)(0xE0 | (cp >> 12));
    out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[2] = (char)(0x80 | (cp & 0x3F));
    return 3;
  }
  out[0] = (char)(0xF0 | (cp >> 18));
  out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
  out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
  out[3] = (char)(0x80 | (cp & 0x3F));
  return 4;
}

/* Convert UTF-16LE bytes to a NUL-terminated UTF-8 string. Returns -1 if
 * output capacity is too small. */
int smb_utf16le_to_utf8(const uint8_t *in, size_t bytes, char *out, size_t cap) {
  if (!out || cap == 0) return -1;
  size_t pos = 0;
  for (size_t i = 0; i + 1 < bytes; i += 2) {
    uint32_t cp = rd_u16(in + i);
    if (cp >= 0xD800 && cp <= 0xDBFF) {
      if (i + 3 < bytes) {
        uint32_t lo = rd_u16(in + i + 2);
        if (lo >= 0xDC00 && lo <= 0xDFFF) {
          cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00);
          i += 2;
        } else {
          cp = 0xFFFDu;
        }
      } else {
        cp = 0xFFFDu;
      }
    } else if (cp >= 0xDC00 && cp <= 0xDFFF) {
      cp = 0xFFFDu;
    }
    if (pos + 4 >= cap) return -1;
    pos += utf8_put_cp(cp, out + pos);
  }
  out[pos] = 0;
  return (int)pos;
}

/* ------------------------------------------------------------------ */
/* NTLM helpers                                                       */
/* ------------------------------------------------------------------ */

static size_t utf16le_len(const char *s) { return s ? utf8_to_utf16le_len(s) : 0; }

static void utf16le_put(uint8_t *out, const char *s) {
  if (!out || !s) return;
  (void)smb_utf8_to_utf16le(s, out, utf16le_len(s));
}

void smb_ntlm_hash(const char *password, uint8_t out[16]) {
  size_t n = utf16le_len(password);
  if (n == 0) {
    smb_md4((const uint8_t *)"", 0, out);
    return;
  }
  uint8_t *buf = malloc(n);
  if (!buf) {
    memset(out, 0, 16);
    return;
  }
  utf16le_put(buf, password);
  smb_md4(buf, n, out);
  memset(buf, 0, n);
  free(buf);
}

void smb_hmac_md5(const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len, uint8_t out[16]) {
  br_hmac_key_context kc;
  br_hmac_context hc;
  br_hmac_key_init(&kc, &br_md5_vtable, key, key_len);
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, msg, msg_len);
  br_hmac_out(&hc, out);
}

void smb_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len, uint8_t out[32]) {
  br_hmac_key_context kc;
  br_hmac_context hc;
  br_hmac_key_init(&kc, &br_sha256_vtable, key, key_len);
  br_hmac_init(&hc, &kc, 0);
  br_hmac_update(&hc, msg, msg_len);
  br_hmac_out(&hc, out);
}

/* NTOWFv2 = HMAC-MD5(NT hash, UTF16LE(Uppercase(user) || domain)). */
static void smb_ntlmv2_hash(const uint8_t nt_hash[16], const char *user,
                            const char *domain, uint8_t out[16]) {
  size_t ul = user ? strlen(user) : 0;
  char *upper = ul ? malloc(ul + 1) : NULL;
  if (ul && !upper) {
    memset(out, 0, 16);
    return;
  }
  for (size_t i = 0; i < ul; i++) {
    unsigned char c = (unsigned char)user[i];
    upper[i] = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : (char)c;
  }
  if (upper) upper[ul] = 0;

  size_t un = utf16le_len(upper ? upper : "");
  size_t dn = utf16le_len(domain);
  size_t total = un + dn;
  uint8_t *buf = total ? malloc(total) : NULL;
  if (total && !buf) {
    free(upper);
    memset(out, 0, 16);
    return;
  }
  if (un) utf16le_put(buf, upper);
  if (dn) utf16le_put(buf + un, domain);
  smb_hmac_md5(nt_hash, 16, buf, total, out);
  if (buf) {
    memset(buf, 0, total);
    free(buf);
  }
  if (upper) {
    memset(upper, 0, ul);
    free(upper);
  }
}

size_t smb_ntlmv2_response(uint8_t *out, size_t out_cap,
                           const uint8_t nt_hash[16],
                           const char *user, const char *domain,
                           const uint8_t server_challenge[8],
                           const uint8_t *blob, size_t blob_len) {
  if (!out || !nt_hash || !server_challenge || (blob_len > 0 && !blob)) return 0;
  if (out_cap < 16 + blob_len) return 0;

  uint8_t ntv2_hash[16];
  smb_ntlmv2_hash(nt_hash, user, domain, ntv2_hash);

  size_t cb_len = 8 + blob_len;
  uint8_t *challenge_blob = malloc(cb_len);
  if (!challenge_blob) return 0;
  memcpy(challenge_blob, server_challenge, 8);
  if (blob_len) memcpy(challenge_blob + 8, blob, blob_len);

  uint8_t nt_proof_str[16];
  smb_hmac_md5(ntv2_hash, 16, challenge_blob, cb_len, nt_proof_str);
  memset(challenge_blob, 0, cb_len);
  free(challenge_blob);
  memset(ntv2_hash, 0, sizeof(ntv2_hash));

  memcpy(out, nt_proof_str, 16);
  if (blob_len) memcpy(out + 16, blob, blob_len);
  return 16 + blob_len;
}

/* ------------------------------------------------------------------ */
/* Dialect negotiation                                                 */
/* ------------------------------------------------------------------ */

int smb_pick_dialect(const uint16_t *dialects, int n, uint16_t *out) {
  if (!dialects || !out || n <= 0) return 0;
  uint16_t best = 0;
  for (int i = 0; i < n; i++) {
    uint16_t d = dialects[i];
    if (d != SMB_DIAL_202 && d != SMB_DIAL_210 && d != SMB_DIAL_300 &&
        d != SMB_DIAL_311)
      continue;
    if (d > best) best = d;
  }
  if (!best) return 0;
  *out = best;
  return 1;
}

/* ---- Session layer ------------------------------------------------------ */

#define SMB_IO_TIMEOUT_SEC 60
/* Port is fixed at 445 in production; host tests may override at compile time. */
#ifndef SMB_PORT
#define SMB_PORT 445
#endif
#define SMB_DEFAULT_IO_SIZE (64u * 1024u)
/* Keep individual requests modest for SMB servers with smaller write caps
 * and to limit transient allocation on the PS5. */
#ifndef SMB_MAX_IO_SIZE
#define SMB_MAX_IO_SIZE (1024u * 1024u)
#endif
#define SMB_TOKEN_MAX 8192u

#define SMB2_NEGOTIATE 0u
#define SMB2_SESSION_SETUP 1u
#define SMB2_LOGOFF 2u
#define SMB2_TREE_CONNECT 3u
#define SMB2_TREE_DISCONNECT 4u
#define SMB2_CREATE 5u
#define SMB2_CLOSE 6u
#define SMB2_WRITE 9u
#define SMB2_QUERY_DIRECTORY 14u

#define NT_STATUS_SUCCESS 0x00000000u
#define NT_STATUS_PENDING 0x00000103u
#define NT_STATUS_BUFFER_OVERFLOW 0x80000005u
#define NT_STATUS_NO_MORE_FILES 0x80000006u
#define NT_STATUS_ACCESS_DENIED 0xC0000022u
#define NT_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define NT_STATUS_OBJECT_NAME_COLLISION 0xC0000035u
#define NT_STATUS_OBJECT_PATH_NOT_FOUND 0xC000003Au
#define NT_STATUS_NOT_A_DIRECTORY 0xC0000103u
#define NT_STATUS_LOGON_FAILURE 0xC000006Du
#define NT_STATUS_NO_SUCH_USER 0xC0000064u
#define NT_STATUS_WRONG_PASSWORD 0xC000006Au
#define NT_STATUS_MORE_PROCESSING_REQUIRED 0xC0000016u
#define NT_STATUS_BAD_NETWORK_NAME 0xC00000CCu
#define NT_STATUS_NOT_SUPPORTED 0xC00000BBu

#define SMB2_FLAGS_SERVER_TO_REDIR 0x00000001u

/* Create dispositions / options / access. */
#define SMB_FILE_OPEN 1u
#define SMB_FILE_OPEN_IF 3u
#define SMB_FILE_OVERWRITE_IF 5u
#define SMB_FILE_DIRECTORY_FILE 0x00000001u
#define SMB_FILE_NON_DIRECTORY_FILE 0x00000040u
#define SMB_FILE_ATTRIBUTE_DIRECTORY 0x00000010u
#define SMB_FILE_ATTRIBUTE_NORMAL 0x00000080u
#define SMB_SHARE_ALL 0x00000007u
#define SMB_DESIRED_RW 0x0012019Fu
#define SMB_DESIRED_LIST 0x00120081u

#define SMB_QUERY_FILE_BOTH_DIRECTORY_INFO 0x03u
#define SMB2_RESTART_SCANS 0x01u

struct smb_session {
  int fd;
  uint64_t message_id;
  uint64_t session_id;
  uint32_t tree_id;
  uint16_t dialect;
  uint32_t max_read;
  uint32_t max_write;
  int guest;
};

typedef struct {
  uint8_t *raw;
  size_t raw_len;
  smb_hdr_t hdr;
  const uint8_t *body;
  size_t body_len;
} smb_resp_t;

static void smb_resp_free(smb_resp_t *r) {
  if (!r) return;
  free(r->raw);
  memset(r, 0, sizeof(*r));
}

static void set_err(char *err, size_t err_sz, const char *fmt, ...) {
  if (!err || !err_sz) return;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, err_sz, fmt, ap);
  va_end(ap);
}

static const char *smb_status_name(uint32_t status) {
  switch (status) {
    case NT_STATUS_SUCCESS: return "OK";
    case NT_STATUS_MORE_PROCESSING_REQUIRED: return "more-processing-required";
    case NT_STATUS_LOGON_FAILURE: return "logon-failure";
    case NT_STATUS_WRONG_PASSWORD: return "wrong-password";
    case NT_STATUS_NO_SUCH_USER: return "no-such-user";
    case NT_STATUS_ACCESS_DENIED: return "access-denied";
    case NT_STATUS_OBJECT_NAME_NOT_FOUND: return "object-not-found";
    case NT_STATUS_OBJECT_PATH_NOT_FOUND: return "path-not-found";
    case NT_STATUS_OBJECT_NAME_COLLISION: return "object-exists";
    case NT_STATUS_NOT_A_DIRECTORY: return "not-a-directory";
    case NT_STATUS_BAD_NETWORK_NAME: return "bad-network-name";
    case NT_STATUS_NOT_SUPPORTED: return "not-supported";
    case NT_STATUS_NO_MORE_FILES: return "no-more-files";
    case NT_STATUS_BUFFER_OVERFLOW: return "buffer-overflow";
    case NT_STATUS_PENDING: return "pending";
    default: return "error";
  }
}

static int write_all(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  while (len) {
    ssize_t n = send(fd, p, len, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

/* Read exactly len bytes; returns 0 or -1. */
static int read_exact(int fd, void *buf, size_t len) {
  char *p = (char *)buf;
  while (len) {
    ssize_t n = recv(fd, p, len, 0);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

/* Send one framed SMB2 command and read the response PDU. The returned
 * response keeps the full 64-byte header so offset fields relative to the
 * header can be resolved; body/body_len point past the header. */
static int smb_request(smb_session_t *s, uint16_t command, const void *body,
                       size_t body_len, smb_resp_t *resp,
                       char *err, size_t err_sz) {
  if (resp) memset(resp, 0, sizeof(*resp));
  if (body_len > 0 && !body) {
    set_err(err, err_sz, "Invalid SMB2 request body");
    return -1;
  }
  /* SMB2 credit charge: writes larger than 64 KiB must charge one credit per
   * 64 KiB of write payload. Request a small credit pool so sequential
   * large writes have credits available. */
  size_t charge_len = body_len;
  if (command == SMB2_WRITE && body_len >= 48) charge_len = body_len - 48;
  uint32_t charge32 = 1;
  if (charge_len > 65536) {
    charge32 = (uint32_t)((charge_len + 65535) / 65536);
    if (charge32 > 0xFFFF) charge32 = 0xFFFF;
  }
  uint8_t hdr[SMB2_HEADER_SIZE];
  smb_hdr_t h = {0};
  h.protocol_id = SMB2_PROTOCOL_ID;
  h.struct_size = SMB2_HEADER_SIZE;
  h.command = command;
  h.credit_charge = (uint16_t)charge32;
  h.credit = charge32 > 16 ? (uint16_t)charge32 : 16;
  h.message_id = s->message_id;
  s->message_id += charge32;
  h.process_id = (uint32_t)getpid();
  h.tree_id = s->tree_id;
  h.session_id = s->session_id;
  smb_pack_header(&h, hdr);

  size_t pdu_sz = SMB2_HEADER_SIZE + body_len;
  if (pdu_sz > 0xFFFFFFu) {
    set_err(err, err_sz, "SMB2 request too large");
    return -1;
  }
  uint8_t *pdu = malloc(4 + pdu_sz);
  if (!pdu) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  pdu[0] = 0;
  pdu[1] = (uint8_t)(pdu_sz >> 16);
  pdu[2] = (uint8_t)(pdu_sz >> 8);
  pdu[3] = (uint8_t)pdu_sz;
  memcpy(pdu + 4, hdr, SMB2_HEADER_SIZE);
  if (body_len) memcpy(pdu + 4 + SMB2_HEADER_SIZE, body, body_len);

  if (write_all(s->fd, pdu, 4 + pdu_sz) < 0) {
    free(pdu);
    set_err(err, err_sz, "Failed to send SMB2 command");
    return -1;
  }
  free(pdu);

  /* Servers may accept a request asynchronously and send an interim
   * STATUS_PENDING response (with SMB2_FLAGS_ASYNC_COMMAND) before the final
   * response for the same MessageId. Keep reading until a non-pending reply
   * arrives; treating STATUS_PENDING as a failure desynchronises the stream
   * and truncates uploads on NAS devices that flush asynchronously. */
  for (;;) {
    uint8_t prefix[4];
    if (read_exact(s->fd, prefix, 4) < 0) {
      set_err(err, err_sz, "Failed to read SMB2 response");
      return -1;
    }
    size_t plen = ((size_t)prefix[1] << 16) | ((size_t)prefix[2] << 8) |
                  (size_t)prefix[3];
    if (prefix[0] != 0x00 || plen < SMB2_HEADER_SIZE) {
      set_err(err, err_sz, "Malformed SMB2 response framing");
      return -1;
    }
    uint8_t *raw = malloc(plen);
    if (!raw) {
      set_err(err, err_sz, "Out of memory");
      return -1;
    }
    if (read_exact(s->fd, raw, plen) < 0) {
      free(raw);
      set_err(err, err_sz, "Failed to read SMB2 response");
      return -1;
    }
    smb_hdr_t rh = {0};
    if (!smb_parse_header(raw, plen, &rh)) {
      free(raw);
      set_err(err, err_sz, "Invalid SMB2 response header");
      return -1;
    }
    if (rh.command != command) {
      free(raw);
      set_err(err, err_sz, "Unexpected SMB2 response command %u (expected %u)",
              rh.command, command);
      return -1;
    }
    if (rh.message_id != h.message_id) {
      free(raw);
      set_err(err, err_sz, "Unexpected SMB2 response message id %llu (expected %llu)",
              (unsigned long long)rh.message_id,
              (unsigned long long)h.message_id);
      return -1;
    }
    if (rh.status == NT_STATUS_PENDING) {
      free(raw);
      continue;
    }
    if (resp) {
      resp->raw = raw;
      resp->raw_len = plen;
      resp->hdr = rh;
      resp->body = raw + SMB2_HEADER_SIZE;
      resp->body_len = plen - SMB2_HEADER_SIZE;
    } else {
      free(raw);
    }
    return 0;
  }
}

/* ---- DER / SPNEGO helpers ----------------------------------------------- */

static const uint8_t SPNEGO_OID[] = {0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02};
static const uint8_t NTLMSSP_OID[] = {
  0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A
};

static size_t der_len_size(size_t len) {
  if (len < 128) return 1;
  if (len < 256) return 2;
  if (len < 65536) return 3;
  if (len < (1u << 24)) return 4;
  return 0;
}

static size_t der_total(uint8_t tag, size_t content_len) {
  (void)tag;
  size_t ls = der_len_size(content_len);
  if (!ls) return 0;
  return 1 + ls + content_len;
}

/* Write a DER TLV (tag + length + content) at out; returns total bytes or 0. */
static size_t der_wrap(uint8_t tag, const uint8_t *content, size_t content_len,
                       uint8_t *out, size_t cap) {
  size_t ls = der_len_size(content_len);
  if (!ls) return 0;
  size_t total = 1 + ls + content_len;
  if (cap < total) return 0;
  out[0] = tag;
  if (ls == 1) {
    out[1] = (uint8_t)content_len;
  } else if (ls == 2) {
    out[1] = 0x81;
    out[2] = (uint8_t)content_len;
  } else if (ls == 3) {
    out[1] = 0x82;
    out[2] = (uint8_t)(content_len >> 8);
    out[3] = (uint8_t)content_len;
  } else {
    out[1] = 0x83;
    out[2] = (uint8_t)(content_len >> 16);
    out[3] = (uint8_t)(content_len >> 8);
    out[4] = (uint8_t)content_len;
  }
  if (content_len && content) memcpy(out + 1 + ls, content, content_len);
  return total;
}

static uint8_t *spnego_wrap_init(const uint8_t *ntlm, size_t n, size_t *out_len) {
  if (!ntlm || !out_len || n > 0xFFFF) return NULL;
  size_t oidseq_t = der_total(0x30, sizeof(NTLMSSP_OID));
  size_t mech_t = der_total(0xA0, oidseq_t);
  size_t oct_t = der_total(0x04, n);
  size_t mt_t = der_total(0xA2, oct_t);
  size_t seq_t = der_total(0x30, mech_t + mt_t);
  size_t neg_t = der_total(0xA0, seq_t);
  size_t total = der_total(0x60, sizeof(SPNEGO_OID) + neg_t);
  if (!total) return NULL;
  size_t pos = 0;
  uint8_t *body = malloc(neg_t + sizeof(SPNEGO_OID));
  if (!body) return NULL;
  pos = 0;
  memcpy(body + pos, SPNEGO_OID, sizeof(SPNEGO_OID));
  pos += sizeof(SPNEGO_OID);
  uint8_t *oidseq = malloc(oidseq_t);
  uint8_t *mech = malloc(mech_t);
  uint8_t *oct = malloc(oct_t);
  uint8_t *mt = malloc(mt_t);
  uint8_t *seq = malloc(seq_t);
  if (!oidseq || !mech || !oct || !mt || !seq) {
    free(oidseq); free(mech); free(oct); free(mt); free(seq); free(body);
    return NULL;
  }
  der_wrap(0x30, NTLMSSP_OID, sizeof(NTLMSSP_OID), oidseq, oidseq_t);
  der_wrap(0xA0, oidseq, oidseq_t, mech, mech_t);
  der_wrap(0x04, ntlm, n, oct, oct_t);
  der_wrap(0xA2, oct, oct_t, mt, mt_t);

  uint8_t *seq_content = malloc(mech_t + mt_t);
  if (!seq_content) {
    free(oidseq); free(mech); free(oct); free(mt); free(seq); free(body);
    return NULL;
  }
  memcpy(seq_content, mech, mech_t);
  memcpy(seq_content + mech_t, mt, mt_t);
  der_wrap(0x30, seq_content, mech_t + mt_t, seq, seq_t);
  size_t nw = der_wrap(0xA0, seq, seq_t, body + pos, neg_t);
  pos += nw;

  uint8_t *out = malloc(total);
  if (!out) {
    free(oidseq); free(mech); free(oct); free(mt); free(seq);
    free(seq_content); free(body);
    return NULL;
  }
  der_wrap(0x60, body, pos, out, total);
  free(oidseq); free(mech); free(oct); free(mt); free(seq);
  free(seq_content); free(body);
  *out_len = total;
  return out;
}

static uint8_t *spnego_wrap_resp(const uint8_t *ntlm, size_t n, size_t *out_len) {
  if (!ntlm || !out_len || n > 0xFFFF) return NULL;
  size_t mech_t = der_total(0xA1, sizeof(NTLMSSP_OID));
  size_t oct_t = der_total(0x04, n);
  size_t rt_t = der_total(0xA2, oct_t);
  size_t seq_t = der_total(0x30, mech_t + rt_t);
  size_t total = der_total(0xA1, seq_t);
  if (!total) return NULL;
  uint8_t *out = malloc(total);
  uint8_t *mech = malloc(mech_t);
  uint8_t *oct = malloc(oct_t);
  uint8_t *rt = malloc(rt_t);
  uint8_t *seq = malloc(seq_t);
  uint8_t *seqc = malloc(mech_t + rt_t);
  if (!out || !mech || !oct || !rt || !seq || !seqc) {
    free(out); free(mech); free(oct); free(rt); free(seq); free(seqc);
    return NULL;
  }
  der_wrap(0xA1, NTLMSSP_OID, sizeof(NTLMSSP_OID), mech, mech_t);
  der_wrap(0x04, ntlm, n, oct, oct_t);
  der_wrap(0xA2, oct, oct_t, rt, rt_t);
  memcpy(seqc, mech, mech_t);
  memcpy(seqc + mech_t, rt, rt_t);
  der_wrap(0x30, seqc, mech_t + rt_t, seq, seq_t);
  der_wrap(0xA1, seq, seq_t, out, total);
  free(mech); free(oct); free(rt); free(seq); free(seqc);
  *out_len = total;
  return out;
}

/* Parse one DER TLV starting at *off. */
static int der_read(const uint8_t *p, size_t len, size_t *off,
                    uint8_t *tag, const uint8_t **val, size_t *vlen) {
  if (*off >= len) return -1;
  uint8_t t = p[(*off)++];
  if (*off >= len) return -1;
  size_t l = p[(*off)++];
  if (l & 0x80) {
    size_t n = l & 0x7F;
    if (n == 0 || n > 4 || *off + n > len) return -1;
    l = 0;
    for (size_t i = 0; i < n; i++) l = (l << 8) | p[(*off)++];
  }
  if (l > len - *off) return -1;
  *tag = t;
  *val = p + *off;
  *vlen = l;
  *off += l;
  return 0;
}

static const uint8_t *der_find_ntlm(const uint8_t *p, size_t len,
                                    size_t *out_len, int depth) {
  if (depth > 16 || !p) return NULL;
  if (len >= 8 && memcmp(p, "NTLMSSP\0", 8) == 0) {
    *out_len = len;
    return p;
  }
  size_t off = 0;
  while (off < len) {
    uint8_t tag = 0;
    const uint8_t *val = NULL;
    size_t vlen = 0;
    if (der_read(p, len, &off, &tag, &val, &vlen) < 0) return NULL;
    if (tag == 0x04) {
      if (vlen >= 8 && memcmp(val, "NTLMSSP\0", 8) == 0) {
        *out_len = vlen;
        return val;
      }
    } else if ((tag & 0x20) != 0) {
      const uint8_t *hit = der_find_ntlm(val, vlen, out_len, depth + 1);
      if (hit) return hit;
    }
  }
  return NULL;
}

/* ---- NTLM messages ------------------------------------------------------ */

#define NTLM_FLAGS 0xA0888205u /* UNICODE|REQUEST_TARGET|NTLM|ALWAYS_SIGN|
                                 * EXTENDED_SESSION_SECURITY|TARGET_INFO|
                                 * 128|56 */

static size_t ntlm_build_negotiate(uint8_t out[32]) {
  memset(out, 0, 32);
  memcpy(out, "NTLMSSP\0", 8);
  wr_u32(out + 8, 1); /* NEGOTIATE */
  wr_u32(out + 12, NTLM_FLAGS);
  return 32;
}

typedef struct {
  uint8_t challenge[8];
  uint32_t flags;
  const uint8_t *target_info;
  size_t target_info_len;
} ntlm_challenge_t;

static int ntlm_parse_challenge(const uint8_t *tok, size_t len, ntlm_challenge_t *out) {
  if (!tok || !out || len < 48) return -1;
  if (memcmp(tok, "NTLMSSP\0", 8) != 0 || rd_u32(tok + 8) != 2) return -1;
  memset(out, 0, sizeof(*out));
  memcpy(out->challenge, tok + 24, 8);
  out->flags = rd_u32(tok + 20);
  uint16_t ti_len = rd_u16(tok + 40);
  uint32_t ti_off = rd_u32(tok + 44);
  if (ti_len > 0) {
    if ((size_t)ti_off > len || ti_len > len - ti_off) return -1;
    out->target_info = tok + ti_off;
    out->target_info_len = ti_len;
  }
  return 0;
}

static uint64_t filetime_now(void) {
  time_t now = time(NULL);
  if (now < 0) now = 0;
  return (uint64_t)now * 10000000ULL + 116444736000000000ULL;
}

/* Build NTLMv2 client blob (28-byte header + server AV pairs + EOL). */
static int build_ntlmv2_blob(const ntlm_challenge_t *ch,
                             const uint8_t client_challenge[8],
                             uint8_t **out, size_t *out_len) {
  const size_t fixed = 28;
  size_t ti_copy = 0;
  int has_eol = 0;
  if (ch->target_info && ch->target_info_len) {
    size_t pos = 0;
    const uint8_t *ti = ch->target_info;
    size_t cap = ch->target_info_len;
    while (pos + 4 <= cap) {
      uint16_t id = rd_u16(ti + pos);
      uint16_t alen = rd_u16(ti + pos + 2);
      if (pos + 4 + alen > cap) break;
      ti_copy = pos + 4 + alen;
      if (id == 0) {
        has_eol = 1;
        break;
      }
      pos += 4 + alen;
    }
  }
  if (ti_copy > 4096) ti_copy = 4096;
  size_t total = fixed + ti_copy + (has_eol ? 0 : 4);
  uint8_t *blob = calloc(1, total);
  if (!blob) return -1;
  blob[0] = 1;
  blob[1] = 1;
  wr_u64(blob + 8, filetime_now());
  memcpy(blob + 16, client_challenge, 8);
  if (ti_copy) memcpy(blob + fixed, ch->target_info, ti_copy);
  /* trailing 4 bytes are zero (AV_EOL) when has_eol == 0 */
  *out = blob;
  *out_len = total;
  return 0;
}

/* Build an NTLM type-3 message. Returns bytes written or 0 on failure. */
static size_t ntlm_build_auth(const char *user, const char *domain,
                              const uint8_t nt_hash[16],
                              const ntlm_challenge_t *ch, int anonymous,
                              uint8_t *out, size_t cap) {
  uint8_t lm[24];
  size_t lm_len = 0;
  uint8_t *blob = NULL;
  size_t blob_len = 0;
  uint8_t *nt_resp = NULL;
  size_t nt_len = 0;

  if (!anonymous) {
    uint8_t client_challenge[8];
    arc4random_buf(client_challenge, sizeof(client_challenge));
    if (build_ntlmv2_blob(ch, client_challenge, &blob, &blob_len) < 0) return 0;
    nt_resp = malloc(16 + blob_len);
    if (!nt_resp) {
      free(blob);
      return 0;
    }
    nt_len = smb_ntlmv2_response(nt_resp, 16 + blob_len, nt_hash, user, domain,
                                 ch->challenge, blob, blob_len);
    if (!nt_len) {
      free(blob);
      free(nt_resp);
      return 0;
    }
    /* LMv2 response = HMAC-MD5(NTOWFv2, challenge || client_challenge) ||
     * client_challenge. */
    uint8_t ntv2_hash[16];
    smb_ntlmv2_hash(nt_hash, user, domain, ntv2_hash);
    uint8_t msg[16];
    memcpy(msg, ch->challenge, 8);
    memcpy(msg + 8, client_challenge, 8);
    smb_hmac_md5(ntv2_hash, 16, msg, sizeof(msg), lm);
    memcpy(lm + 16, client_challenge, 8);
    lm_len = 24;
    memset(ntv2_hash, 0, sizeof(ntv2_hash));
    free(blob);
  }

  size_t un = utf16le_len(user);
  size_t dn = utf16le_len(domain);
  size_t payload = lm_len + nt_len + dn + un;
  if (64 + payload > cap) {
    free(nt_resp);
    return 0;
  }
  memset(out, 0, 64 + payload);
  memcpy(out, "NTLMSSP\0", 8);
  wr_u32(out + 8, 3); /* AUTHENTICATE */
  uint32_t flags = ch->flags ? (NTLM_FLAGS & ch->flags) : NTLM_FLAGS;
  flags |= 0x00000001u | 0x00000200u | 0x00080000u | 0x00800000u;
  wr_u32(out + 60, flags);

  size_t off = 64;
  /* LM response field at 12 */
  wr_u16(out + 12, (uint16_t)lm_len);
  wr_u16(out + 14, (uint16_t)lm_len);
  wr_u32(out + 16, (uint32_t)off);
  if (lm_len) memcpy(out + off, lm, lm_len);
  off += lm_len;
  /* NT response field at 20 */
  wr_u16(out + 20, (uint16_t)nt_len);
  wr_u16(out + 22, (uint16_t)nt_len);
  wr_u32(out + 24, (uint32_t)off);
  if (nt_len) memcpy(out + off, nt_resp, nt_len);
  off += nt_len;
  /* Domain field at 28 */
  wr_u16(out + 28, (uint16_t)dn);
  wr_u16(out + 30, (uint16_t)dn);
  wr_u32(out + 32, (uint32_t)off);
  if (dn) utf16le_put(out + off, domain);
  off += dn;
  /* User field at 36 */
  wr_u16(out + 36, (uint16_t)un);
  wr_u16(out + 38, (uint16_t)un);
  wr_u32(out + 40, (uint32_t)off);
  if (un) utf16le_put(out + off, user);
  off += un;
  /* Workstation field at 44: empty */
  wr_u16(out + 44, 0);
  wr_u16(out + 46, 0);
  wr_u32(out + 48, (uint32_t)off);
  /* EncryptedRandomSessionKey field at 52: empty */
  wr_u16(out + 52, 0);
  wr_u16(out + 54, 0);
  wr_u32(out + 56, (uint32_t)off);
  free(nt_resp);
  return 64 + payload;
}

/* ---- SMB2 commands ------------------------------------------------------ */

static int smb_connect_transport(smb_session_t *s, const smb_config_t *cfg,
                                 char *err, size_t err_sz) {
  int fd = gdrive_host_tcp_connect(cfg->host, SMB_PORT, err, err_sz);
  if (fd < 0) {
    if (err && err_sz && !err[0])
      set_err(err, err_sz, "TCP connect to %s:%d failed", cfg->host, SMB_PORT);
    return -1;
  }
  struct timeval tv;
  tv.tv_sec = SMB_IO_TIMEOUT_SEC;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
  s->fd = fd;
  return 0;
}

static void smb_reset_session(smb_session_t *s) {
  s->message_id = 0;
  s->session_id = 0;
  s->tree_id = 0;
  s->dialect = 0;
  s->max_read = 0;
  s->max_write = 0;
  s->guest = 0;
}

static int smb_negotiate(smb_session_t *s, char *err, size_t err_sz) {
  uint8_t body[42];
  memset(body, 0, sizeof(body));
  wr_u16(body + 0, 36); /* StructureSize */
  wr_u16(body + 2, 3);  /* DialectCount */
  /* SecurityMode = 0: signing not requested. */
  wr_u32(body + 8, 0x00000004u); /* Capabilities: SMB2_GLOBAL_CAP_LARGE_MTU */
  arc4random_buf(body + 12, 16); /* ClientGuid */
  const uint16_t dialects[3] = {SMB_DIAL_300, SMB_DIAL_210, SMB_DIAL_202};
  for (int i = 0; i < 3; i++) wr_u16(body + 36 + 2 * i, dialects[i]);

  smb_resp_t r;
  if (smb_request(s, SMB2_NEGOTIATE, body, sizeof(body), &r, err, err_sz) < 0)
    return -1;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    set_err(err, err_sz, "SMB negotiate failed (%s 0x%08X)",
            smb_status_name(r.hdr.status), r.hdr.status);
    smb_resp_free(&r);
    return -1;
  }
  if (r.body_len < 64) {
    set_err(err, err_sz, "Malformed SMB negotiate response");
    smb_resp_free(&r);
    return -1;
  }
  uint16_t security_mode = rd_u16(r.body + 2);
  if (security_mode & 0x0002u) {
    set_err(err, err_sz, "SMB server requires signing (not supported)");
    smb_resp_free(&r);
    return -1;
  }
  uint16_t dialect = rd_u16(r.body + 4);
  if (dialect != SMB_DIAL_202 && dialect != SMB_DIAL_210 &&
      dialect != SMB_DIAL_300) {
    set_err(err, err_sz, "Unsupported SMB dialect 0x%04X", dialect);
    smb_resp_free(&r);
    return -1;
  }
  s->dialect = dialect;
  uint32_t mr = rd_u32(r.body + 32);
  uint32_t mw = rd_u32(r.body + 36);
  if (mr < 4096) mr = SMB_DEFAULT_IO_SIZE;
  if (mr > SMB_MAX_IO_SIZE) mr = SMB_MAX_IO_SIZE;
  if (mw < 4096) mw = SMB_DEFAULT_IO_SIZE;
  if (mw > SMB_MAX_IO_SIZE) mw = SMB_MAX_IO_SIZE;
  s->max_read = mr;
  s->max_write = mw;
  smb_resp_free(&r);
  return 0;
}

static int smb_session_setup_req(smb_session_t *s, const uint8_t *token,
                                 size_t token_len, smb_resp_t *r,
                                 char *err, size_t err_sz) {
  if (token_len > 0xFF00u) {
    set_err(err, err_sz, "SMB security token too large");
    return -1;
  }
  size_t body_len = 24 + token_len;
  uint8_t *body = malloc(body_len);
  if (!body) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  memset(body, 0, 24);
  wr_u16(body + 0, 25); /* StructureSize */
  wr_u32(body + 4, 0x00000004u); /* Capabilities: SMB2_GLOBAL_CAP_LARGE_MTU */
  /* SecurityMode = 0 (signing disabled) */
  wr_u16(body + 12, 64 + 24); /* SecurityBufferOffset */
  wr_u16(body + 14, (uint16_t)token_len); /* SecurityBufferLength */
  if (token_len) memcpy(body + 24, token, token_len);
  int rc = smb_request(s, SMB2_SESSION_SETUP, body, body_len, r, err, err_sz);
  free(body);
  return rc;
}

/* Extract a security token from a session setup response body. */
static int smb_session_security(const smb_resp_t *r, const uint8_t **tok,
                                size_t *tok_len) {
  *tok = NULL;
  *tok_len = 0;
  if (r->body_len < 8) return -1;
  uint16_t off = rd_u16(r->body + 4);
  uint16_t len = rd_u16(r->body + 6);
  if (len == 0) return 0;
  if (off < SMB2_HEADER_SIZE || (size_t)off + len > r->raw_len) return -1;
  *tok = r->raw + off;
  *tok_len = len;
  return 0;
}

static void smb_apply_session_flags(smb_session_t *s, const smb_resp_t *r) {
  if (r->body_len >= 4) {
    uint16_t flags = rd_u16(r->body + 2);
    if (flags & 0x0003u) s->guest = 1; /* GUEST or NULL session */
  }
}

static int smb_status_auth_failure(uint32_t st) {
  return st == NT_STATUS_LOGON_FAILURE || st == NT_STATUS_WRONG_PASSWORD ||
         st == NT_STATUS_NO_SUCH_USER || st == NT_STATUS_ACCESS_DENIED;
}

/* Returns 0 success, -1 protocol/transport error, -2 authentication failure. */
static int smb_session_setup(smb_session_t *s, const smb_config_t *cfg,
                             int anonymous, char *err, size_t err_sz) {
  char user[128] = {0}, domain[128] = {0};
  if (!anonymous) {
    const char *u = cfg->user;
    const char *bs = strchr(u, '\\');
    if (bs) {
      size_t dl = (size_t)(bs - u);
      if (dl >= sizeof(domain)) dl = sizeof(domain) - 1;
      memcpy(domain, u, dl);
      domain[dl] = 0;
      snprintf(user, sizeof(user), "%s", bs + 1);
    } else {
      snprintf(user, sizeof(user), "%s", u);
    }
  }
  uint8_t nt_hash[16];
  smb_ntlm_hash(cfg->pass, nt_hash);

  uint8_t ntlm1[32];
  size_t n1 = ntlm_build_negotiate(ntlm1);
  size_t tok1_len = 0;
  uint8_t *tok1 = spnego_wrap_init(ntlm1, n1, &tok1_len);
  if (!tok1) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  smb_resp_t r;
  int rc = smb_session_setup_req(s, tok1, tok1_len, &r, err, err_sz);
  free(tok1);
  if (rc < 0) return -1;

  if (r.hdr.status == NT_STATUS_SUCCESS) {
    s->session_id = r.hdr.session_id;
    smb_apply_session_flags(s, &r);
    smb_resp_free(&r);
    memset(nt_hash, 0, sizeof(nt_hash));
    return 0;
  }
  if (r.hdr.status != NT_STATUS_MORE_PROCESSING_REQUIRED) {
    int auth = smb_status_auth_failure(r.hdr.status);
    set_err(err, err_sz, "SMB session setup failed (%s 0x%08X)",
            smb_status_name(r.hdr.status), r.hdr.status);
    smb_resp_free(&r);
    memset(nt_hash, 0, sizeof(nt_hash));
    return auth ? -2 : -1;
  }
  s->session_id = r.hdr.session_id;

  const uint8_t *sec = NULL;
  size_t sec_len = 0;
  if (smb_session_security(&r, &sec, &sec_len) < 0 || !sec || sec_len == 0) {
    set_err(err, err_sz, "Malformed SMB session challenge");
    smb_resp_free(&r);
    memset(nt_hash, 0, sizeof(nt_hash));
    return -1;
  }
  size_t ntlm2_len = 0;
  const uint8_t *ntlm2 = der_find_ntlm(sec, sec_len, &ntlm2_len, 0);
  ntlm_challenge_t ch;
  if (!ntlm2 || ntlm_parse_challenge(ntlm2, ntlm2_len, &ch) < 0) {
    set_err(err, err_sz, "Malformed NTLM challenge from SMB server");
    smb_resp_free(&r);
    memset(nt_hash, 0, sizeof(nt_hash));
    return -1;
  }

  size_t ntlm3_max = SMB_TOKEN_MAX;
  uint8_t *ntlm3 = malloc(ntlm3_max);
  if (!ntlm3) {
    set_err(err, err_sz, "Out of memory");
    smb_resp_free(&r);
    memset(nt_hash, 0, sizeof(nt_hash));
    return -1;
  }
  /* ch.target_info points into r.raw, so build the type-3 message before
   * freeing the challenge response. */
  size_t n3 = ntlm_build_auth(user, domain, nt_hash, &ch, anonymous,
                              ntlm3, ntlm3_max);
  smb_resp_free(&r);
  memset(nt_hash, 0, sizeof(nt_hash));
  if (!n3) {
    free(ntlm3);
    set_err(err, err_sz, "Failed to build SMB NTLM authentication");
    return -1;
  }
  size_t tok3_len = 0;
  uint8_t *tok3 = spnego_wrap_resp(ntlm3, n3, &tok3_len);
  free(ntlm3);
  if (!tok3) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  rc = smb_session_setup_req(s, tok3, tok3_len, &r, err, err_sz);
  free(tok3);
  if (rc < 0) return -1;

  int result = 0;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    int auth = smb_status_auth_failure(r.hdr.status);
    set_err(err, err_sz, "SMB login failed for '%s' (%s 0x%08X)",
            cfg->user[0] ? cfg->user : "<guest>",
            smb_status_name(r.hdr.status), r.hdr.status);
    result = auth ? -2 : -1;
  } else {
    s->session_id = r.hdr.session_id;
    smb_apply_session_flags(s, &r);
  }
  smb_resp_free(&r);
  return result;
}

static int smb_tree_connect(smb_session_t *s, const smb_config_t *cfg,
                            char *err, size_t err_sz) {
  char share[128];
  snprintf(share, sizeof(share), "%s", cfg->share);
  size_t sl = strlen(share);
  while (sl > 0 && (share[sl - 1] == '/' || share[sl - 1] == '\\'))
    share[--sl] = 0;
  char *sp = share;
  while (*sp == '/' || *sp == '\\') sp++;
  if (!*sp) {
    set_err(err, err_sz, "SMB share is required");
    return -1;
  }
  char unc[512];
  int un = snprintf(unc, sizeof(unc), "\\\\%s\\%s", cfg->host, sp);
  if (un < 0 || (size_t)un >= sizeof(unc)) {
    set_err(err, err_sz, "SMB share path too long");
    return -1;
  }
  size_t name_bytes = utf16le_len(unc);
  if (!name_bytes || name_bytes > 0xFFFEu) {
    set_err(err, err_sz, "SMB share path too long");
    return -1;
  }
  size_t body_len = 8 + name_bytes;
  uint8_t *body = malloc(body_len);
  if (!body) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  memset(body, 0, 8);
  wr_u16(body + 0, 9);  /* StructureSize */
  wr_u16(body + 4, 64 + 8); /* PathOffset */
  wr_u16(body + 6, (uint16_t)name_bytes); /* PathLength */
  utf16le_put(body + 8, unc);

  smb_resp_t r;
  int rc = smb_request(s, SMB2_TREE_CONNECT, body, body_len, &r, err, err_sz);
  free(body);
  if (rc < 0) return -1;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    set_err(err, err_sz, "SMB tree connect to '\\\\%s\\%s' failed (%s 0x%08X)",
            cfg->host, sp, smb_status_name(r.hdr.status), r.hdr.status);
    smb_resp_free(&r);
    return -1;
  }
  if (r.body_len < 16) {
    set_err(err, err_sz, "Malformed SMB tree connect response");
    smb_resp_free(&r);
    return -1;
  }
  if (r.body[2] != 1) { /* SMB2_SHARE_TYPE_DISK */
    set_err(err, err_sz, "SMB share '%s' is not a disk share", sp);
    smb_resp_free(&r);
    return -1;
  }
  s->tree_id = r.hdr.tree_id;
  smb_resp_free(&r);
  return 0;
}

smb_session_t *smb_open(const smb_config_t *cfg, char *err, size_t err_sz) {
  if (!cfg || !cfg->host[0] || !cfg->share[0]) {
    set_err(err, err_sz, "SMB host and share are required");
    return NULL;
  }
  if (err && err_sz) err[0] = 0;
  smb_session_t *s = calloc(1, sizeof(*s));
  if (!s) {
    set_err(err, err_sz, "Out of memory");
    return NULL;
  }
  s->fd = -1;
  if (smb_connect_transport(s, cfg, err, err_sz) < 0) {
    smb_close(s);
    return NULL;
  }
  if (smb_negotiate(s, err, err_sz) < 0) {
    smb_close(s);
    return NULL;
  }
  int anonymous = !(cfg->user[0] || cfg->pass[0]);
  char first_err[256] = {0};
  int rc = smb_session_setup(s, cfg, anonymous, first_err, sizeof(first_err));
  if (rc < 0) {
    if (!anonymous && rc == -2) {
      /* Retry once as guest on a fresh connection. */
      close(s->fd);
      s->fd = -1;
      smb_reset_session(s);
      char guest_err[256] = {0};
      if (smb_connect_transport(s, cfg, guest_err, sizeof(guest_err)) < 0 ||
          smb_negotiate(s, guest_err, sizeof(guest_err)) < 0) {
        set_err(err, err_sz, "SMB login failed (%s); guest fallback failed (%s)",
                first_err, guest_err);
        smb_close(s);
        return NULL;
      }
      rc = smb_session_setup(s, cfg, 1, guest_err, sizeof(guest_err));
      if (rc < 0) {
        set_err(err, err_sz, "SMB login failed (%s); guest access failed (%s)",
                first_err, guest_err);
        smb_close(s);
        return NULL;
      }
    } else {
      set_err(err, err_sz, "%s", first_err);
      smb_close(s);
      return NULL;
    }
  }
  if (smb_tree_connect(s, cfg, err, err_sz) < 0) {
    smb_close(s);
    return NULL;
  }
  return s;
}

void smb_close(smb_session_t *s) {
  if (!s) return;
  if (s->fd >= 0) close(s->fd);
  free(s);
}

/* Normalize a share-relative path to backslash-separated form (no leading/
 * trailing separators, rejects ".."). Returns 0 on success. */
int smb_normalize_path(const char *in, char *out, size_t out_sz,
                       char *err, size_t err_sz) {
  if (!in || !out || !out_sz) return -1;
  size_t o = 0;
  const char *p = in;
  while (*p) {
    while (*p == '/' || *p == '\\') p++;
    if (!*p) break;
    const char *q = p;
    while (*q && *q != '/' && *q != '\\') q++;
    size_t sl = (size_t)(q - p);
    if (sl == 1 && p[0] == '.') {
      p = q;
      continue;
    }
    if (sl == 2 && p[0] == '.' && p[1] == '.') {
      set_err(err, err_sz, "Invalid SMB path (contains ..)");
      return -1;
    }
    if (o) {
      if (o + 1 >= out_sz) {
        set_err(err, err_sz, "SMB path too long");
        return -1;
      }
      out[o++] = '\\';
    }
    if (o + sl >= out_sz) {
      set_err(err, err_sz, "SMB path too long");
      return -1;
    }
    memcpy(out + o, p, sl);
    o += sl;
    p = q;
  }
  out[o] = 0;
  return 0;
}

/* CREATE a file or directory handle. `path` is already normalized. */
static int smb_create_norm(smb_session_t *s, const char *path,
                           uint32_t desired_access, uint32_t disposition,
                           uint32_t create_options, uint32_t attributes,
                           uint8_t file_id[16], uint64_t *file_size,
                           uint32_t *create_action, char *err, size_t err_sz) {
  size_t name_bytes = utf16le_len(path);
  if (name_bytes > 0xFFFEu) {
    set_err(err, err_sz, "SMB path too long");
    return -1;
  }
  /* SMB2 CREATE's StructureSize is 57 even though the fixed fields are 56
   * bytes; Samba rejects an empty-name CREATE whose body is shorter than
   * 57 bytes, so keep one zero pad byte for the root-directory case. */
  size_t body_len = 56 + name_bytes + (name_bytes ? 0 : 1);
  uint8_t *body = calloc(1, body_len);
  if (!body) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  wr_u16(body + 0, 57);       /* StructureSize */
  wr_u32(body + 4, 2);        /* ImpersonationLevel: Impersonation */
  wr_u32(body + 24, desired_access);
  wr_u32(body + 28, attributes);
  wr_u32(body + 32, SMB_SHARE_ALL);
  wr_u32(body + 36, disposition);
  wr_u32(body + 40, create_options);
  wr_u16(body + 44, name_bytes ? (64 + 56) : 0); /* NameOffset */
  wr_u16(body + 46, (uint16_t)name_bytes); /* NameLength */
  if (name_bytes) utf16le_put(body + 56, path);

  smb_resp_t r;
  int rc = smb_request(s, SMB2_CREATE, body, body_len, &r, err, err_sz);
  free(body);
  if (rc < 0) return -1;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    set_err(err, err_sz, "SMB create '%s' failed (%s 0x%08X)",
            path[0] ? path : "/", smb_status_name(r.hdr.status), r.hdr.status);
    smb_resp_free(&r);
    return -1;
  }
  if (r.body_len < 88) {
    set_err(err, err_sz, "Malformed SMB create response");
    smb_resp_free(&r);
    return -1;
  }
  if (file_id) memcpy(file_id, r.body + 64, 16);
  if (file_size) *file_size = rd_u64(r.body + 48);
  if (create_action) *create_action = rd_u32(r.body + 4);
  smb_resp_free(&r);
  return 0;
}

static int smb_close_handle(smb_session_t *s, const uint8_t file_id[16],
                            char *err, size_t err_sz) {
  uint8_t body[24];
  memset(body, 0, sizeof(body));
  wr_u16(body + 0, 24); /* StructureSize */
  memcpy(body + 8, file_id, 16);
  smb_resp_t r;
  int rc = smb_request(s, SMB2_CLOSE, body, sizeof(body), &r, err, err_sz);
  if (rc < 0) return -1;
  int result = 0;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    set_err(err, err_sz, "SMB close failed (%s 0x%08X)",
            smb_status_name(r.hdr.status), r.hdr.status);
    result = -1;
  }
  smb_resp_free(&r);
  return result;
}

static int smb_write_chunk(smb_session_t *s, const uint8_t file_id[16],
                           uint64_t offset, const uint8_t *data, size_t len,
                           char *err, size_t err_sz) {
  if (len > 0xFFFFFFFFu) {
    set_err(err, err_sz, "SMB write chunk too large");
    return -1;
  }
  size_t body_len = 48 + len;
  uint8_t *body = malloc(body_len);
  if (!body) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  wr_u16(body + 0, 49);         /* StructureSize */
  wr_u16(body + 2, 64 + 48);    /* DataOffset */
  wr_u32(body + 4, (uint32_t)len);
  wr_u64(body + 8, offset);
  memcpy(body + 16, file_id, 16);
  wr_u32(body + 32, 0);         /* Channel */
  wr_u32(body + 36, 0);         /* RemainingBytes */
  wr_u16(body + 40, 0);         /* WriteChannelInfoOffset */
  wr_u16(body + 42, 0);         /* WriteChannelInfoLength */
  wr_u32(body + 44, 0);         /* Flags */
  if (len) memcpy(body + 48, data, len);

  smb_resp_t r;
  int rc = smb_request(s, SMB2_WRITE, body, body_len, &r, err, err_sz);
  free(body);
  if (rc < 0) return -1;
  int result = 0;
  if (r.hdr.status != NT_STATUS_SUCCESS) {
    set_err(err, err_sz, "SMB write failed (%s 0x%08X)",
            smb_status_name(r.hdr.status), r.hdr.status);
    result = -1;
  } else if (r.body_len < 8) {
    set_err(err, err_sz, "Malformed SMB write response");
    result = -1;
  } else {
    uint32_t count = rd_u32(r.body + 4);
    if (count != len) {
      set_err(err, err_sz, "SMB short write (%u of %zu bytes)", count, len);
      result = -1;
    }
  }
  smb_resp_free(&r);
  return result;
}

/* Create each missing segment of path (relative to the share root). */
int smb_mkdirs(smb_session_t *s, const char *path, char *err, size_t err_sz) {
  if (!s || !path) {
    set_err(err, err_sz, "Invalid SMB mkdir arguments");
    return -1;
  }
  char norm[1024];
  if (smb_normalize_path(path, norm, sizeof(norm), err, err_sz) < 0) return -1;
  if (!norm[0]) return 0;

  char partial[1024];
  size_t plen = 0;
  const char *seg = norm;
  for (;;) {
    const char *bs = strchr(seg, '\\');
    size_t slen = bs ? (size_t)(bs - seg) : strlen(seg);
    size_t need = plen + (plen ? 1 : 0) + slen;
    if (need >= sizeof(partial)) {
      set_err(err, err_sz, "SMB path too long");
      return -1;
    }
    if (plen) partial[plen++] = '\\';
    memcpy(partial + plen, seg, slen);
    plen += slen;
    partial[plen] = 0;

    uint8_t file_id[16];
    if (smb_create_norm(s, partial, SMB_DESIRED_RW, SMB_FILE_OPEN_IF,
                        SMB_FILE_DIRECTORY_FILE, SMB_FILE_ATTRIBUTE_DIRECTORY,
                        file_id, NULL, NULL, err, err_sz) < 0)
      return -1;
    char close_err[128] = {0};
    if (smb_close_handle(s, file_id, close_err, sizeof(close_err)) < 0) {
      set_err(err, err_sz, "SMB close directory failed: %s", close_err);
      return -1;
    }
    if (!bs) break;
    seg = bs + 1;
  }
  return 0;
}

/* Write in-memory data to a file on the share (truncating), in <=4 MiB
 * WRITEs. */
int smb_put(smb_session_t *s, const char *path, const char *data, size_t size,
            char *err, size_t err_sz) {
  if (!s || !path || (size > 0 && !data)) {
    set_err(err, err_sz, "Invalid SMB put arguments");
    return -1;
  }
  char norm[1024];
  if (smb_normalize_path(path, norm, sizeof(norm), err, err_sz) < 0) return -1;
  if (!norm[0]) {
    set_err(err, err_sz, "Invalid SMB file path");
    return -1;
  }
  uint8_t file_id[16];
  if (smb_create_norm(s, norm, SMB_DESIRED_RW, SMB_FILE_OVERWRITE_IF,
                      SMB_FILE_NON_DIRECTORY_FILE, SMB_FILE_ATTRIBUTE_NORMAL,
                      file_id, NULL, NULL, err, err_sz) < 0)
    return -1;
  size_t off = 0;
  int rc = 0;
  while (off < size) {
    size_t chunk = size - off;
    if (chunk > s->max_write) chunk = s->max_write;
    if (smb_write_chunk(s, file_id, off, (const uint8_t *)data + off, chunk,
                        err, err_sz) < 0) {
      rc = -1;
      break;
    }
    off += chunk;
  }
  if (rc == 0) {
    if (smb_close_handle(s, file_id, err, err_sz) < 0) rc = -1;
  } else {
    char close_err[128] = {0};
    (void)smb_close_handle(s, file_id, close_err, sizeof(close_err));
  }
  return rc;
}

/* Stream an open file descriptor to a file on the share (truncating). */
int smb_put_fd(smb_session_t *s, const char *path, int fd, char *err,
               size_t err_sz) {
  if (!s || !path || fd < 0) {
    set_err(err, err_sz, "Invalid SMB put arguments");
    return -1;
  }
  char norm[1024];
  if (smb_normalize_path(path, norm, sizeof(norm), err, err_sz) < 0) return -1;
  if (!norm[0]) {
    set_err(err, err_sz, "Invalid SMB file path");
    return -1;
  }
  uint8_t file_id[16];
  if (smb_create_norm(s, norm, SMB_DESIRED_RW, SMB_FILE_OVERWRITE_IF,
                      SMB_FILE_NON_DIRECTORY_FILE, SMB_FILE_ATTRIBUTE_NORMAL,
                      file_id, NULL, NULL, err, err_sz) < 0)
    return -1;
  size_t chunk_sz = s->max_write;
  if (chunk_sz > 1024u * 1024u) chunk_sz = 1024u * 1024u;
  uint8_t *buf = malloc(chunk_sz);
  if (!buf) {
    char close_err[128] = {0};
    (void)smb_close_handle(s, file_id, close_err, sizeof(close_err));
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  uint64_t offset = 0;
  int rc = 0;
  for (;;) {
    ssize_t n = read(fd, buf, chunk_sz);
    if (n < 0) {
      if (errno == EINTR) continue;
      set_err(err, err_sz, "Read failed: %s", strerror(errno));
      rc = -1;
      break;
    }
    if (n == 0) break;
    if (smb_write_chunk(s, file_id, offset, buf, (size_t)n,
                        err, err_sz) < 0) {
      rc = -1;
      break;
    }
    offset += (uint64_t)n;
  }
  free(buf);
  if (rc == 0) {
    if (smb_close_handle(s, file_id, err, err_sz) < 0) rc = -1;
  } else {
    char close_err[128] = {0};
    (void)smb_close_handle(s, file_id, close_err, sizeof(close_err));
  }
  return rc;
}

/* List one directory level as a JSON array [{"name","dir","size"}, ...]
 * (same shape as sftp_list). */
int smb_list(smb_session_t *s, const char *path, char *out, size_t max,
             char *err, size_t err_sz) {
  if (!s || !path || !out || max < 3) {
    set_err(err, err_sz, "Invalid SMB list arguments");
    return -1;
  }
  char norm[1024];
  if (smb_normalize_path(path, norm, sizeof(norm), err, err_sz) < 0) return -1;

  uint8_t file_id[16];
  if (smb_create_norm(s, norm, SMB_DESIRED_LIST, SMB_FILE_OPEN,
                      SMB_FILE_DIRECTORY_FILE, SMB_FILE_ATTRIBUTE_DIRECTORY,
                      file_id, NULL, NULL, err, err_sz) < 0)
    return -1;

  size_t pos = 0;
  out[pos++] = '[';
  int first = 1;
  int rc = 0;
  int query_count = 0;

  for (;;) {
    if (++query_count > 100000) {
      set_err(err, err_sz, "SMB directory query loop");
      rc = -1;
      break;
    }
    uint8_t qbody[34];
    memset(qbody, 0, sizeof(qbody));
    wr_u16(qbody + 0, 33);                  /* StructureSize */
    qbody[2] = SMB_QUERY_FILE_BOTH_DIRECTORY_INFO;
    qbody[3] = query_count == 1 ? SMB2_RESTART_SCANS : 0;
    memcpy(qbody + 8, file_id, 16);
    wr_u16(qbody + 24, 64 + 32);            /* FileNameOffset */
    wr_u16(qbody + 26, 2);                  /* FileNameLength */
    wr_u32(qbody + 28, 65536);              /* OutputBufferLength */
    wr_u16(qbody + 32, '*');                /* search pattern "*" */

    smb_resp_t r;
    if (smb_request(s, SMB2_QUERY_DIRECTORY, qbody, sizeof(qbody), &r,
                    err, err_sz) < 0) {
      rc = -1;
      break;
    }
    uint32_t status = r.hdr.status;
    if (status == NT_STATUS_NO_MORE_FILES) {
      smb_resp_free(&r);
      break;
    }
    if (status != NT_STATUS_SUCCESS && status != NT_STATUS_BUFFER_OVERFLOW) {
      set_err(err, err_sz, "SMB list '%s' failed (%s 0x%08X)",
              path, smb_status_name(status), status);
      smb_resp_free(&r);
      rc = -1;
      break;
    }
    if (r.body_len < 8) {
      set_err(err, err_sz, "Malformed SMB directory response");
      smb_resp_free(&r);
      rc = -1;
      break;
    }
    uint16_t out_off = rd_u16(r.body + 2);
    uint32_t out_len = rd_u32(r.body + 4);
    if (out_off > r.raw_len || (size_t)out_off + out_len > r.raw_len ||
        (out_len > 0 && out_off < SMB2_HEADER_SIZE)) {
      set_err(err, err_sz, "Malformed SMB directory buffer");
      smb_resp_free(&r);
      rc = -1;
      break;
    }
    const uint8_t *buf = r.raw + out_off;
    size_t off = 0;
    while (off < out_len) {
      if (out_len - off < 94) {
        set_err(err, err_sz, "Malformed SMB directory entry");
        rc = -1;
        break;
      }
      uint32_t next = rd_u32(buf + off);
      uint64_t eof = rd_u64(buf + off + 40);
      uint32_t attrs = rd_u32(buf + off + 56);
      uint32_t fnlen = rd_u32(buf + off + 60);
      size_t ent_len = next ? next : (out_len - off);
      if ((next && next < 94) || ent_len > out_len - off ||
          (fnlen & 1u) || (size_t)fnlen > ent_len - 94) {
        set_err(err, err_sz, "Malformed SMB directory entry");
        rc = -1;
        break;
      }
      char name[1024];
      if (smb_utf16le_to_utf8(buf + off + 94, fnlen, name, sizeof(name)) < 0) {
        set_err(err, err_sz, "SMB directory name too long");
        rc = -1;
        break;
      }
      if (!((name[0] == '.' && name[1] == 0) ||
            (name[0] == '.' && name[1] == '.' && name[2] == 0))) {
        char esc[2048];
        json_escape(name, esc, sizeof(esc));
        int is_dir = (attrs & SMB_FILE_ATTRIBUTE_DIRECTORY) != 0;
        if (max - pos < 2) {
          set_err(err, err_sz, "SMB directory listing buffer too small");
          rc = -1;
          break;
        }
        int wrote = snprintf(out + pos, max - pos,
                             "%s{\"name\":\"%s\",\"dir\":%s,\"size\":%llu}",
                             first ? "" : ",", esc, is_dir ? "true" : "false",
                             (unsigned long long)eof);
        if (wrote < 0 || (size_t)wrote > max - pos - 2) {
          set_err(err, err_sz, "SMB directory listing truncated");
          rc = -1;
          break;
        }
        pos += (size_t)wrote;
        first = 0;
      }
      if (!next) break;
      if (next > out_len - off) {
        set_err(err, err_sz, "Malformed SMB directory chain");
        rc = -1;
        break;
      }
      off += next;
    }
    smb_resp_free(&r);
    if (rc < 0) break;
    /* If the server sent an empty buffer without NO_MORE_FILES, stop to
     * avoid spinning on an uncooperative server. */
    if (out_len == 0) break;
  }

  char close_err[128] = {0};
  (void)smb_close_handle(s, file_id, close_err, sizeof(close_err));
  if (rc < 0) return -1;
  if (pos + 2 > max) {
    set_err(err, err_sz, "SMB directory listing buffer too small");
    return -1;
  }
  out[pos++] = ']';
  out[pos] = 0;
  return 0;
}
