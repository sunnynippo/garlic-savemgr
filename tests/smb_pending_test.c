/* Host test for SMB2 asynchronous interim STATUS_PENDING responses.
 *
 * A NAS may answer a WRITE with an interim STATUS_PENDING response (async
 * command flag) and send the final response afterwards for the same
 * MessageId. smb_request() must keep reading instead of treating the interim
 * response as a failed write (which also desynchronises the SMB stream and
 * truncates uploads).
 *
 * Includes src/CMP/smb.c directly to drive the static smb_request() against a
 * mock server over a socketpair.
 *
 * Compile (host BearSSL archive):
 *   cc -D_DEFAULT_SOURCE -std=gnu11 -Wall -Wextra -Isrc -Isrc/CMP \
 *      -Ithird_party/bearssl/inc tests/smb_pending_test.c \
 *      /tmp/libbearssl-host.a -lpthread -o /tmp/smb_pending_test
 */
#include "smb.h"
#include "gdrive_direct.h"
#include <pthread.h>
#include <sys/socket.h>

int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
  (void)host; (void)port; (void)err; (void)err_sz;
  return -1;
}

#include "../src/CMP/smb.c"

#include <assert.h>

static int read_all(int fd, void *buf, size_t len) {
  uint8_t *p = buf;
  while (len) {
    ssize_t n = recv(fd, p, len, 0);
    if (n <= 0) return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int send_all(int fd, const void *buf, size_t len) {
  const uint8_t *p = buf;
  while (len) {
    ssize_t n = send(fd, p, len, 0);
    if (n <= 0) return -1;
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int send_frame(int fd, const uint8_t *pdu, size_t len) {
  uint8_t prefix[4] = {0, (uint8_t)(len >> 16), (uint8_t)(len >> 8),
                       (uint8_t)len};
  if (send_all(fd, prefix, sizeof(prefix)) < 0) return -1;
  return send_all(fd, pdu, len);
}

static size_t build_response(uint8_t *out, uint16_t command, uint64_t msgid,
                             uint32_t status, uint32_t flags,
                             const uint8_t *body, size_t body_len) {
  smb_hdr_t h = {0};
  h.protocol_id = SMB2_PROTOCOL_ID;
  h.struct_size = SMB2_HEADER_SIZE;
  h.status = status;
  h.command = command;
  h.credit = 1;
  h.flags = flags;
  h.message_id = msgid;
  h.process_id = 0x11223344u;
  h.tree_id = 7;
  h.session_id = 0x0102030405060708ULL;
  smb_pack_header(&h, out);
  if (body_len) memcpy(out + SMB2_HEADER_SIZE, body, body_len);
  return SMB2_HEADER_SIZE + body_len;
}

struct mock_ctx {
  int fd;
  uint64_t expected_msgid;
  size_t expected_payload;
};

static void *mock_server(void *arg) {
  struct mock_ctx *ctx = arg;
  uint8_t prefix[4];
  assert(read_all(ctx->fd, prefix, sizeof(prefix)) == 0);
  assert(prefix[0] == 0);
  size_t plen = ((size_t)prefix[1] << 16) | ((size_t)prefix[2] << 8) |
                (size_t)prefix[3];
  uint8_t *req = malloc(plen);
  assert(req != NULL);
  assert(read_all(ctx->fd, req, plen) == 0);
  smb_hdr_t rh = {0};
  assert(smb_parse_header(req, plen, &rh));
  assert(rh.command == SMB2_WRITE);
  assert(rh.message_id == ctx->expected_msgid);
  free(req);

  /* Realistic error response body (StructureSize 9). */
  uint8_t errbody[9] = {9, 0};
  uint8_t pending[SMB2_HEADER_SIZE + sizeof(errbody)];
  size_t n = build_response(pending, SMB2_WRITE, ctx->expected_msgid,
                            NT_STATUS_PENDING, 0x00000003u, errbody,
                            sizeof(errbody));
  /* Two interim responses in a row: the client must keep looping. */
  assert(send_frame(ctx->fd, pending, n) == 0);
  assert(send_frame(ctx->fd, pending, n) == 0);

  uint8_t wbody[16] = {0};
  wr_u16(wbody + 0, 17); /* StructureSize */
  wr_u32(wbody + 4, (uint32_t)ctx->expected_payload); /* Count */
  uint8_t final[SMB2_HEADER_SIZE + sizeof(wbody)];
  n = build_response(final, SMB2_WRITE, ctx->expected_msgid,
                     NT_STATUS_SUCCESS, 0x00000003u, wbody, sizeof(wbody));
  assert(send_frame(ctx->fd, final, n) == 0);
  return NULL;
}

static void test_pending_write(void) {
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  struct mock_ctx ctx = {.fd = sv[1], .expected_msgid = 5,
                         .expected_payload = 4};
  pthread_t th;
  assert(pthread_create(&th, NULL, mock_server, &ctx) == 0);

  smb_session_t s;
  memset(&s, 0, sizeof(s));
  s.fd = sv[0];
  s.message_id = 5;
  s.session_id = 0x0102030405060708ULL;
  s.tree_id = 7;

  uint8_t req[48 + 4];
  memset(req, 0, sizeof(req));
  wr_u16(req + 0, 49);
  wr_u16(req + 2, 112);
  wr_u32(req + 4, 4);
  req[48] = 't'; req[49] = 'e'; req[50] = 's'; req[51] = 't';

  smb_resp_t r;
  char err[256] = {0};
  int rc = smb_request(&s, SMB2_WRITE, req, sizeof(req), &r, err, sizeof(err));
  assert(rc == 0);
  assert(r.hdr.status == NT_STATUS_SUCCESS);
  assert(r.hdr.command == SMB2_WRITE);
  assert(r.hdr.message_id == 5);
  assert(r.body_len == 16);
  assert(rd_u32(r.body + 4) == 4);
  assert(s.message_id == 6); /* charge = 1 for a 4-byte payload */
  smb_resp_free(&r);

  close(sv[0]);
  close(sv[1]);
  assert(pthread_join(th, NULL) == 0);
}

int main(void) {
  test_pending_write();
  printf("smb_pending_test: all tests passed\n");
  return 0;
}
