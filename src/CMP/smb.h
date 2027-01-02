/* SMB2/3 client for SMB/NAS backup destinations (port 445).
 *
 * Contract:
 *  - Each smb_session_t * is single-threaded (do not share one session
 *    across threads). Blocking socket I/O via gdrive_host_tcp_connect
 *    (provided by main.c), with 60s SO_RCVTIMEO/SO_SNDTIMEO in smb_open.
 *    Transfers run outside the save mutex g_mtx.
 *  - Negotiation: highest of {0x0202, 0x0210, 0x0300} the server offers.
 *    3.1.1 is deliberately not advertised (needs preauth integrity
 *    contexts). Servers that require SMB2 signing are rejected with a
 *    clear error; unsigned sessions on trusted LANs are the supported
 *    mode (same trust model as SFTP/FTP).
 *  - Auth: NTLMSSP with NTLMv2 (SPNEGO-wrapped) using password auth;
 *    DOMAIN\user is split into domain/user. Empty user+pass tries an
 *    anonymous session; failed password auth retries once as guest on a
 *    fresh connection.
 *  - Paths are relative to the share root (UTF-8, '/' or '\' separated).
 *    All functions return 0 on success and -1 on failure, filling err.
 */
#ifndef GARLIC_SMB_H
#define GARLIC_SMB_H

#include <stddef.h>

typedef struct {
    char host[256];
    char user[128];       /* may be empty for guest-only servers */
    char pass[128];
    char share[128];      /* e.g. "backups" */
    char remote_path[512]; /* base directory on the share */
} smb_config_t;

typedef struct smb_session smb_session_t;

/* TCP connect to host:445, SMB2 negotiate, NTLMSSP session setup
 * (password, guest fallback), TREE_CONNECT to the share. On failure
 * returns NULL and fills err. */
smb_session_t *smb_open(const smb_config_t *cfg, char *err, size_t err_sz);
void smb_close(smb_session_t *s);

/* Create each missing segment of path (relative to the share root). */
int smb_mkdirs(smb_session_t *s, const char *path, char *err, size_t err_sz);

/* Write in-memory data to a file on the share (truncating), in writes
 * bounded by the negotiated MaxWriteSize (capped at 1 MiB). */
int smb_put(smb_session_t *s, const char *path, const char *data, size_t size,
            char *err, size_t err_sz);

/* Stream an open file descriptor to a file on the share (truncating). */
int smb_put_fd(smb_session_t *s, const char *path, int fd, char *err,
               size_t err_sz);

/* List one directory level as a JSON array [{"name","dir","size"}, ...]
 * (same shape as json_file_list.h). */
int smb_list(smb_session_t *s, const char *path, char *out, size_t max,
             char *err, size_t err_sz);

#endif