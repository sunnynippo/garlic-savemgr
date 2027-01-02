/* Wire/codec helpers of smb.c exposed for host unit tests
 * (tests/smb_test.c). Not part of the public module API. */
#ifndef CMP_SMB_CODEC_H
#define CMP_SMB_CODEC_H

#include <stddef.h>
#include <stdint.h>

/* SMB2 magic as stored little-endian in the first header u32: wire bytes
 * FE 53 4D 42 ("\xFE" + "SMB"). */
#define SMB2_PROTOCOL_ID 0x424D53FEu
#define SMB2_HEADER_SIZE 64

/* Dialect codes (MS-SMB2 2.2.2.4 / MS-SMB2 3.1.5). */
#define SMB_DIAL_202 0x0202u
#define SMB_DIAL_210 0x0210u
#define SMB_DIAL_300 0x0300u
#define SMB_DIAL_311 0x0311u

/* SMB2 request/response header (all fields little-endian on the wire). */
typedef struct {
  uint32_t protocol_id;
  uint16_t struct_size;
  uint16_t credit_charge;
  uint32_t status;        /* NT status; 0 in requests */
  uint16_t command;
  uint16_t credit;        /* credit request (request) / response (reply) */
  uint32_t flags;
  uint32_t next_command;  /* offset of next command in a compound request */
  uint64_t message_id;
  uint32_t process_id;
  uint32_t tree_id;
  uint64_t session_id;
  uint8_t signature[16];
} smb_hdr_t;

/* Pack/parse a 64-byte SMB2 header. parse returns 0 when in is shorter than
 * SMB2_HEADER_SIZE or the magic/struct size do not match. */
void smb_pack_header(const smb_hdr_t *h, uint8_t out[SMB2_HEADER_SIZE]);
int smb_parse_header(const uint8_t *in, size_t in_len, smb_hdr_t *out);

/* NetBIOS Session Service framing: 0x00 message type + 3-byte big-endian
 * length, then the SMB2 PDU. frame returns the total bytes written or 0 when
 * out is too small. unframe validates the 4-byte prefix and returns the PDU
 * length, or -1 when the prefix is invalid. */
size_t smb_netbios_frame(const uint8_t *pdu, size_t pdu_len, uint8_t *out, size_t out_sz);
int smb_netbios_unframe(const uint8_t *in, size_t in_len, size_t *pdu_len);

/* MD4 (RFC 1320), one-shot. BearSSL has no MD4; NTLM needs it. */
void smb_md4(const uint8_t *data, size_t len, uint8_t out[16]);

/* NTLM hash: MD4 over the password encoded as UTF-16LE (no terminator). */
void smb_ntlm_hash(const char *password, uint8_t out[16]);

/* HMAC wrappers over BearSSL vtables (keyed by raw bytes). */
void smb_hmac_md5(const uint8_t *key, size_t key_len,
                  const uint8_t *msg, size_t msg_len, uint8_t out[16]);
void smb_hmac_sha256(const uint8_t *key, size_t key_len,
                     const uint8_t *msg, size_t msg_len, uint8_t out[32]);

/* NTLMv2 authentication response: ntv2_hash = HMAC-MD5(nt_hash,
 * UTF16LE(user||domain)); NTProofStr = HMAC-MD5(ntv2_hash,
 * server_challenge || blob); response = NTProofStr || blob (16 + blob_len
 * bytes). Returns bytes written, or 0 when out_cap is too small.
 * user/domain may be NULL/empty. */
size_t smb_ntlmv2_response(uint8_t *out, size_t out_cap,
                           const uint8_t nt_hash[16],
                           const char *user, const char *domain,
                           const uint8_t server_challenge[8],
                           const uint8_t *blob, size_t blob_len);

/* Pick the highest dialect present in both `dialects` (server negotiate
 * context list, n entries) and the known dialect set
 * {0x0202,0x0210,0x0300,0x0311}. Returns 1 and stores it in *out, or 0 when
 * there is no overlap. (smb_negotiate currently advertises only
 * {0x0202,0x0210,0x0300} to avoid 3.1.1 preauth contexts.) */
int smb_pick_dialect(const uint16_t *dialects, int n, uint16_t *out);

/* UTF-8 <-> UTF-16LE helpers used for SMB2 names and NTLM strings. */
int smb_utf8_to_utf16le(const char *s, uint8_t *out, size_t cap);
int smb_utf16le_to_utf8(const uint8_t *in, size_t bytes, char *out, size_t cap);

/* Normalize a share-relative path to backslash-separated form with no
 * leading/trailing separators; rejects ".." segments. Returns 0 or -1. */
int smb_normalize_path(const char *in, char *out, size_t out_sz,
                       char *err, size_t err_sz);

#endif /* CMP_SMB_CODEC_H */
