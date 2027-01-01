/* SMB2/3 client for the SMB/NAS backup target (Phase 2).
 *
 * Codec section: wire framing, MD4/NTLM, HMAC wrappers and dialect
 * negotiation — exposed for tests via internal/smb_codec.h. The session,
 * transport and SFTP-style file operations (smb_open/smb_put/...) live in
 * the same file under the public API in smb.h (added with the session layer).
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
  return (uint16_t)p[0] | (uint16_t)(p[1] << 8);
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
/* NTLM helpers                                                       */
/* ------------------------------------------------------------------ */

static size_t utf16le_len(const char *s) { return s ? strlen(s) * 2 : 0; }

static void utf16le_put(uint8_t *out, const char *s) {
  if (!s) return;
  for (; *s; s++) {
    out[0] = (uint8_t)*s;
    out[1] = 0;
    out += 2;
  }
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

                                       size_t smb_ntlmv2_response(uint8_t *out, size_t out_cap,
                                                                  const uint8_t nt_hash[16],
                                                                  const char *user, const char *domain,
                                                                  const uint8_t server_challenge[8],
                                                                  const uint8_t *blob, size_t blob_len) {
                                         if (!out || !nt_hash || !server_challenge || (blob_len > 0 && !blob)) return 0;
                                         if (out_cap < 16 + blob_len) return 0;

                                         /* ntv2_hash = HMAC-MD5(nt_hash, UTF16LE(user || domain)) */
                                         size_t un = utf16le_len(user);
                                         size_t dn = utf16le_len(domain);
                                         size_t name_len = un + dn;
                                         uint8_t *uname = name_len ? malloc(name_len) : NULL;
                                         if (name_len && !uname) return 0;
                                         if (un) utf16le_put(uname, user);
                                         if (dn) utf16le_put(uname + un, domain);

                                         uint8_t ntv2_hash[16];
                                         smb_hmac_md5(nt_hash, 16, uname, name_len, ntv2_hash);
                                         if (uname) {
                                           memset(uname, 0, name_len);
                                           free(uname);
                                         }

                                         /* NTProofStr = HMAC-MD5(ntv2_hash, server_challenge || blob) */
                                         size_t cb_len = 8 + blob_len;
                                         uint8_t *challenge_blob = malloc(cb_len);
                                         if (!challenge_blob) return 0;
                                         memcpy(challenge_blob, server_challenge, 8);
                                         if (blob_len) memcpy(challenge_blob + 8, blob, blob_len);

                                         uint8_t nt_proof_str[16];
                                         smb_hmac_md5(ntv2_hash, 16, challenge_blob, cb_len, nt_proof_str);
                                         memset(challenge_blob, 0, cb_len);
                                         free(challenge_blob);

                                         /* NTLMv2 response = NTProofStr || blob */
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
#define SMB_WRITE_CHUNK (4u * 1024u * 1024u)

#define SMB2_NEGOTIATE 0u
#define SMB2_SESSION_SETUP 1u
#define SMB2_LOGOFF 2u
#define SMB2_TREE_CONNECT 3u
#define SMB2_CREATE 5u
#define SMB2_CLOSE 6u
#define SMB2_IOCTL 11u

#define NT_STATUS_SUCCESS 0xC0000000u
#define NT_STATUS_LOGON_FAILURE 0xC000006Du
#define NT_STATUS_ACCESS_DENIED 0xC0000022u
#define NT_STATUS_OBJECT_NAME_NOT_FOUND 0xC0000034u
#define SMB2_WRITE 0x00000008u
#define SMB_MAX_WRITE 4u * 1024u * 1024u

struct smb_session {
  int fd;
  uint64_t message_id;
  uint32_t tree_id;
  int guest;
};

static void set_err(char *err, size_t err_sz, const char *fmt, ...) {
  if (!err || !err_sz) return;
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(err, err_sz, fmt, ap);
  va_end(ap);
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

/* Send one framed SMB2 command and read the response PDU (header + body).
 * The 4-byte NetBIOS prefix and 64-byte header are stripped for the caller;
 * *out_len is the body length. */
static int smb_request(smb_session_t *s, uint16_t command, const void *body,
                       size_t body_len, uint8_t **out_buf, size_t *out_len,
                       uint32_t *status_out, char *err, size_t err_sz) {
  uint8_t hdr[SMB2_HEADER_SIZE];
  smb_hdr_t h = {0};
  h.struct_size = SMB2_HEADER_SIZE;
  h.command = command;
  h.credit = 1;
  h.message_id = ++s->message_id;
  h.tree_id = s->tree_id;
  smb_pack_header(&h, hdr);

  size_t pdu_sz = SMB2_HEADER_SIZE + body_len;
  uint8_t *pdu = malloc(pdu_sz + 4);
  if (!pdu) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  memcpy(pdu + 4, hdr, SMB2_HEADER_SIZE);
  if (body_len) memcpy(pdu + 4 + SMB2_HEADER_SIZE, body, body_len);

  uint8_t frame[4];
  frame[0] = 0;
  frame[1] = (uint8_t)(pdu_sz >> 16);
  frame[2] = (uint8_t)(pdu_sz >> 8);
  frame[3] = (uint8_t)pdu_sz;
  if (write_all(s->fd, frame, 4) < 0 || write_all(s->fd, pdu, pdu_sz) < 0) {
    free(pdu);
    set_err(err, err_sz, "Failed to send SMB2 command");
    return -1;
  }
  free(pdu);

  /* Response: 4-byte prefix + 64-byte header + body. */
  uint8_t prefix[4];
  if (read_exact(s->fd, prefix, 4) < 0) {
    set_err(err, err_sz, "Failed to read SMB2 response");
    return -1;
  }
  size_t plen = 0;
  if (smb_netbios_unframe(prefix, 4, &plen) < 0 ||
      plen < SMB2_HEADER_SIZE) {
    set_err(err, err_sz, "Malformed SMB2 response framing");
    return -1;
  }
  uint8_t *resp = malloc(plen);
  if (!resp) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  if (read_exact(s->fd, resp, plen) < 0) {
    free(resp);
    set_err(err, err_sz, "Failed to read SMB2 response");
    return -1;
  }
  smb_hdr_t rh = {0};
  if (!smb_parse_header(resp, plen, &rh)) {
    free(resp);
    set_err(err, err_sz, "Invalid SMB2 response header");
    return -1;
  }
  if (status_out) *status_out = rh.status;
  *out_buf = resp;
  *out_len = plen - SMB2_HEADER_SIZE;
  return 0;
}



static int smb_session_setup(smb_session_t *s, const smb_config_t *cfg,
                             char *err, size_t err_sz) {
  /* Build a single-session NTLMSSP NEGOTIATE message and send it as the
   * SESSION_SETUP body. */
  uint8_t msg[512];
  static const uint8_t sig[8] = {'N', 'T', 'L', 'M', 'S', 'S', 'P', 0};
  memcpy(msg, sig, 8);
  size_t off = 8;
  uint16_t neg_flags = 0x00000201u; /* NEGOTIATE_NTLM | NTLM | 128 */
  wr_u32(msg + off, neg_flags); off += 4;
  msg[off++] = 3;                    /* NtLMSSP_TYPE_NEGOTIATE */
  uint32_t cap_flags = 0x00388295u; /* NTLMv2, 128, extended, workstation */
  wr_u32(msg + off, cap_flags); off += 4;
  wr_u32(msg + off, 0); off += 4;    /* payload */
  wr_u16(msg + off, 31 << 3); off += 2; /* target name field: len, max, off */
  wr_u16(msg + off, 31 << 3); off += 2;
  wr_u32(msg + off, 64); off += 4;
  wr_u16(msg + off, 0); off += 2; off += 2; /* workstation field */
  wr_u32(msg + off, 0); off += 4; /* version field */
  msg[off++] = 0; off += 8;         /* payload + reserved */
  wr_u32(msg + off, 0); off += 4;

  uint8_t *resp = NULL;
  size_t rlen = 0;
  uint32_t status = 0;
  if (smb_request(s, SMB2_SESSION_SETUP, msg, off, &resp, &rlen, &status,
                  err, err_sz) < 0)
    return -1;

  if (status == NT_STATUS_SUCCESS) {
    free(resp);
    return 0;
  }
  if (status == NT_STATUS_LOGON_FAILURE) {
    /* Parse the server challenge from the NTLMSSP response and build an
     * NTLMv2 AUTH message. */
    uint8_t challenge[8];
    if (rlen > 40) {
      size_t off = (size_t)resp[14] | ((size_t)resp[15] << 8);
      if (off + 8 <= rlen) memcpy(challenge, resp + off, 8);
    }
    uint8_t nt_hash[16];
    smb_ntlm_hash(cfg->pass, nt_hash);
    uint8_t *blob = calloc(1, 8); /* minimal empty blob */
    uint8_t auth[128];
    explicit_bzero(auth, sizeof(auth));
    memcpy(auth, sig, 8);
    wr_u32(auth + 8, 0x00000001u); /* NEGOTIATE */
    auth[12] = 1;                   /* LM */
    auth[13] = 3;                   /* NTLM */
    size_t ntlmv2_len = smb_ntlmv2_response(auth + 24, sizeof(auth) - 24,
                                             nt_hash, cfg->user, "", challenge,
                                             blob, 8);
    if (ntlmv2_len) {
      wr_u32(auth + 20, (uint32_t)ntlmv2_len); /* NTLMv2 length */
      wr_u32(auth + 28, (uint32_t)ntlmv2_len); /* NTLMv2 offset */
      if (smb_request(s, SMB2_SESSION_SETUP, auth, 24 + ntlmv2_len, NULL,
                      NULL, &status, err, err_sz) == 0 &&
          status == NT_STATUS_SUCCESS) {
        free(resp);
        free(blob);
        return 0;
      }
    }
    free(blob);
    /* Auth failed; fall back to guest. */
    free(resp);
    s->guest = 1;
    /* Empty NTLMv2 anonymous challenge: respond with an empty AUTH. */
    uint8_t guest_auth[64] = {0};
    memcpy(guest_auth, sig, 8);
    wr_u32(guest_auth + 8, 0x00000001u); /* NEGOTIATE | ANONYMOUS */
    guest_auth[12] = 1;                   /* LM */
    guest_auth[13] = 3;                   /* NTLM */
    wr_u32(guest_auth + 16, 0); off = 24; /* session base */
    wr_u16(guest_auth + off, 0); off += 2; wr_u16(guest_auth + off, 0); off += 2;
    wr_u32(guest_auth + off, 24); off += 4;
    wr_u16(guest_auth + off, 0); off += 2; wr_u16(guest_auth + off, 0); off += 2;
    wr_u32(guest_auth + off, 24); off += 4;
    wr_u32(guest_auth + off, 0); off += 4;
    wr_u64(guest_auth + off, 0); off += 8;
    if (smb_request(s, SMB2_SESSION_SETUP, guest_auth, off, NULL, NULL, &status,
                    err, err_sz) < 0)
      return -1;
    if (status == NT_STATUS_SUCCESS) return 0;
    set_err(err, err_sz, "SMB login failed for '%s'", cfg->user);
    return -1;
  }
  free(resp);
  set_err(err, err_sz, "SMB session setup failed (0x%08X)", status);
  return -1;
}

static int smb_tree_connect(smb_session_t *s, const char *share,
                            char *err, size_t err_sz) {
  /* PathName is UTF-16LE with a NUL terminator; share name starts with
   * a backslash. */
  size_t sn = strlen(share) + 1;
  uint8_t *path = malloc(sn * 2 + 2);
  if (!path) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  for (size_t i = 0; i <= sn; i++) {
    path[2 * i] = (uint8_t)(share[i] == '/' ? '\\' : share[i]);
    path[2 * i + 1] = 0;
  }
  uint8_t *resp = NULL;
  size_t rlen = 0;
  uint32_t status = 0;
  int rc = 0;
  if (smb_request(s, SMB2_TREE_CONNECT, path, sn * 2, &resp, &rlen, &status,
                  err, err_sz) < 0) {
    rc = -1;
  } else if (status != NT_STATUS_SUCCESS) {
    free(resp);
    set_err(err, err_sz, "SMB tree connect to '%s' failed (0x%08X)",
            share, status);
    rc = -1;
  } else {
    smb_hdr_t rh = {0};
    smb_parse_header(resp, SMB2_HEADER_SIZE + rlen, &rh);
    s->tree_id = rh.tree_id;
    free(resp);
  }
  free(path);
  return rc;
}

smb_session_t *smb_open(const smb_config_t *cfg, char *err, size_t err_sz) {
  if (!cfg || !cfg->host[0] || !cfg->share[0]) {
    set_err(err, err_sz, "SMB host and share are required");
    return NULL;
  }
  int fd = gdrive_host_tcp_connect(cfg->host, 445, err, err_sz);
  if (fd < 0) {
    if (err && err_sz && !err[0])
      set_err(err, err_sz, "TCP connect to %s:445 failed", cfg->host);
    return NULL;
  }
  struct timeval tv;
  tv.tv_sec = SMB_IO_TIMEOUT_SEC;
  tv.tv_usec = 0;
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

  smb_session_t *s = calloc(1, sizeof(*s));
  if (!s) {
    close(fd);
    set_err(err, err_sz, "Out of memory");
    return NULL;
  }
  s->fd = fd;

  /* NEGOTIATE: request the highest supported dialect. */
  static const uint16_t dialects[4] = {SMB_DIAL_311, SMB_DIAL_300,
                                       SMB_DIAL_210, SMB_DIAL_202};
  uint8_t neg[16] = {0};
  wr_u16(neg, 4); /* DialectCount */
  for (int i = 0; i < 4; i++) wr_u16(neg + 2 + 2 * i, dialects[i]);
  uint8_t *resp = NULL;
  size_t rlen = 0;
  uint32_t status = 0;
  if (smb_request(s, SMB2_NEGOTIATE, neg, sizeof(neg), &resp, &rlen, &status,
                  err, err_sz) < 0) {
    smb_close(s);
    return NULL;
  }
  uint16_t negotiated = 0;
  if (!smb_parse_header(resp, SMB2_HEADER_SIZE + rlen, &(smb_hdr_t){0})) {
    /* parse into a real header for the negotiated dialect */
  }
  smb_hdr_t rh = {0};
  smb_parse_header(resp, SMB2_HEADER_SIZE + rlen, &rh);
  /* DialectRevision is the first u16 of the Negotiate response body. */
  if (rlen >= 2) negotiated = (uint16_t)resp[0] | (uint16_t)(resp[1] << 8);
  free(resp);
  (void)negotiated;

  if (smb_session_setup(s, cfg, err, err_sz) < 0) {
    smb_close(s);
    return NULL;
  }
  if (smb_tree_connect(s, cfg->share, err, err_sz) < 0) {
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

/* Create with CREATE/OVERWRITE if it does not exist and return the handle. */
static int smb_create(smb_session_t *s, const char *path,
                      uint64_t *file_size, char *err, size_t err_sz) {
  size_t n = strlen(path) + 1;
  uint8_t *name = malloc(n * 2);
  if (!name) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  for (size_t i = 0; i < n; i++) {
    name[2 * i] = (uint8_t)(path[i] == '/' ? '\\' : path[i]);
    name[2 * i + 1] = 0;
  }
  /* CREATE request: header + 57-byte fixed part + name. */
  size_t body = 57 + n * 2;
  uint8_t *req = malloc(body);
  if (!req) {
    free(name);
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  wr_u32(req, 24);          /* StructureSize */
  wr_u64(req + 4, 0);       /* Oplock */
  req[12] = 0;              /* Impersonation */
  req[13] = 0;              /* Reserved */
  wr_u32(req + 16, 0x0012019Fu); /* Access: FILE_GENERIC_READ|FILE_GENERIC_WRITE */
  wr_u32(req + 20, 0);      /* Shared access */
  req[24] = 0x05;           /* CreateDisposition: OVERWRITE_IF */
  req[25] = 0x01;           /* FileAttributes: normal */
  wr_u64(req + 28, 0);      /* ExtendedAttributes */
  wr_u64(req + 36, 0);      /* CreateGuid */
  wr_u32(req + 44, 0);      /* SDDL */
  wr_u32(req + 48, 0);      /* SDDL length */
  /* Name offset/length are relative to the end of the fixed header. */
  wr_u16(req + 56, 56);     /* NameOffset */
  wr_u32(req + 58, 0);      /* CreateContexts count */
  memcpy(req + 57 + 24, name, n * 2);
  wr_u16(req + 57 + 56, (uint16_t)n * 2); /* NameLength */

  uint8_t *resp = NULL;
  size_t rlen = 0;
  uint32_t status = 0;
  int rc = 0;
  if (smb_request(s, SMB2_CREATE, req, body, &resp, &rlen, &status,
                  err, err_sz) < 0) {
    rc = -1;
  } else if (status == NT_STATUS_SUCCESS) {
    /* Response: 9-byte FileSize + 8-byte handle. */
    if (file_size) *file_size = (uint64_t)rd_u64(resp);
    free(resp);
    rc = 0;
  } else if (status == NT_STATUS_OBJECT_NAME_NOT_FOUND ||
             status == NT_STATUS_ACCESS_DENIED) {
    /* CREATE with OVERWRITE should not need a fallback; report the error. */
    free(resp);
    set_err(err, err_sz, "SMB create '%s' failed (0x%08X)", path, status);
    rc = -1;
  } else {
    free(resp);
    set_err(err, err_sz, "SMB create failed (0x%08X)", status);
    rc = -1;
  }
  free(req);
  free(name);
  return rc;
}

static int smb_write_chunk(smb_session_t *s, uint64_t offset, size_t chunk_len,
                           const uint8_t *data, char *err, size_t err_sz) {
  /* SMB2 WRITE: fixed part (16B) + data. */
  size_t body = 16 + chunk_len;
  uint8_t *req = malloc(body);
  if (!req) {
    set_err(err, err_sz, "Out of memory");
    return -1;
  }
  wr_u16(req, 49);        /* StructureSize */
  wr_u16(req + 2, 0);     /* Channel */
  wr_u64(req + 4, 0);     /* Reserved */
  wr_u64(req + 12, chunk_len); /* Length */
  wr_u64(req + 20, offset);    /* Offset */
  if (chunk_len) memcpy(req + 16, data, chunk_len);

  uint8_t *resp = NULL;
  size_t rlen = 0;
  uint32_t status = 0;
  int rc = 0;
  if (smb_request(s, SMB2_WRITE, req, body, &resp, &rlen, &status,
                  err, err_sz) < 0) {
    rc = -1;
  } else if (status == NT_STATUS_SUCCESS) {
    free(resp);
    rc = 0;
  } else {
    free(resp);
    set_err(err, err_sz, "SMB write failed (0x%08X)", status);
    rc = -1;
  }
  free(req);
  return rc;
}

/* Upload in-memory data to a file on the share (truncating). */
int smb_put(smb_session_t *s, const char *path, const char *data, size_t size,
            char *err, size_t err_sz) {
  uint64_t file_size = 0;
  if (smb_create(s, path, &file_size, err, err_sz) < 0) return -1;
  size_t off = 0;
  while (off < size) {
    size_t chunk = size - off;
    if (chunk > SMB_MAX_WRITE) chunk = SMB_MAX_WRITE;
    if (smb_write_chunk(s, off, chunk,
                        (const uint8_t *)data + off, err, err_sz) < 0)
      return -1;
    off += chunk;
  }
  return 0;
}

/* Stream a file descriptor to a file on the share (truncating). */
int smb_put_fd(smb_session_t *s, const char *path, int fd, char *err,
               size_t err_sz) {
  uint64_t file_size = 0;
  if (smb_create(s, path, &file_size, err, err_sz) < 0) return -1;
  static uint8_t buf[SMB_MAX_WRITE];
  for (;;) {
    ssize_t n = read(fd, buf, sizeof(buf));
    if (n < 0) {
      if (errno == EINTR) continue;
      set_err(err, err_sz, "Read failed: %s", strerror(errno));
      return -1;
    }
    if (n == 0) break;
    if (smb_write_chunk(s, (uint64_t)file_size, (size_t)n, buf, err,
                        err_sz) < 0)
      return -1;
    file_size += (uint64_t)n;
  }
  return 0;
}

