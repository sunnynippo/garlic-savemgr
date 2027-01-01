# Test Results Log

---

## 2027-01-01 — Phase 1 SFTP Implementation & Verification

### C Unit & Integration Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, BearSSL, RFC 4253 `ssh-rsa` + `rsa-sha2-256` + `rsa-sha2-512` + `ecdsa-sha2-nistp256`) | passed |
| `tests/sftp_test.c` (ASan/UBSan) | passed |
| End-to-end SFTP v3 loopback test (`sftp_open`, `sftp_fingerprint`, `sftp_mkdirs`, `sftp_put` 0B/100B, `sftp_put_fd` 5 MiB + `WINDOW_ADJUST`, `sftp_list` JSON escaping, ASan/UBSan) | passed |

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 `sshd`: ECDSA+EtM, RSA-SHA2-256+HMAC, RSA-SHA2-512+EtM, bad fingerprint rejection) | passed |

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid (`+12` SFTP keys each, minimal diffs).

### UI Tests (Playwright)
- **39/39 passed (15.0s)**
- Includes new SFTP settings/save/fingerprint/host-key-reset and error/progress-label tests.
- Fixed the pre-existing race condition in `automatic-backup format defaults to encrypted and survives save` (waited for the settings reload GET response after Save before selecting the next format).

### PS5 Payload ELF Build
- **Not run in sandbox**: `/opt/ps5-payload-sdk` is outside the sandbox mount, and `build/libbearssl.a` on disk is currently a host Linux x86-64 archive. Run `make clean` (or remove `build/bearssl` and `build/libbearssl.a`) before `make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` so BearSSL is rebuilt with `prospero-clang`.

### Summary
- All host C, Python, ASan/UBSan, OpenSSH `sshd`, SFTP v3 loopback, i18n, and Playwright tests passed (39/39 UI tests, 0 failures).
- Pending: PS5 ELF cross-compile and real PS5 hardware validation.

### Android Tests
- **Not run** — out of scope for Phase 1.

---

## 2027-01-01 — PS5 Hardware Testing: Three SFTP Connect Fixes

Real-PS5 testing against a Debian OpenSSH 9.2p1 SFTP server surfaced three
protocol-level bugs, all fixed in `src/CMP/sftp.c`:

1. **Algorithm negotiation order (RFC 4253 §7.1).** `ssh_kex()` passed
   `(server_list, client_algs)` to `sftp_pick_algo()`, so a server offering
   `rsa-sha2-512` before `ecdsa-sha2-nistp256` made the server pick
   `ecdsa-sha2-nistp256` (first match in *its* order) while the client expected
   `rsa-sha2-512` → "Host-key signature algorithm mismatch". Fixed by scanning
   the client's lists first (`KEX_ALGS`, `HOSTKEY_ALGS`, `CIPHER_ALGS`,
   `MAC_ALGS`, `COMP_ALGS`). Regression test: `multi_client_order` in
   `tests/sftp_integration.py` (sshd advertising the reverse of client
   preference).

2. **Auth method discovery + keyboard-interactive.** The server's
   `USERAUTH_FAILURE` name-list is authoritative: OpenSSH omits methods
   disabled by config/Match/PAM. `ssh_auth()` now probes with `none` first and
   then uses `password` or `keyboard-interactive` (RFC 4256 — every prompt
   answered with the password) depending on the list; publickey-only servers
   get a clear error, and servers with no method list fall back to a direct
   password attempt. (The PS5 server authenticates via keyboard-interactive —
   the same path FileZilla and `sftp -o PreferredAuthentications=
   keyboard-interactive` use.)

3. **`hostkeys-00@openssh.com` before channel-open confirmation.** OpenSSH's
   sshd sends a global request advertising its host keys right after auth
   (`notify_hostkeys()` in sshd-session.c). The channel-open wait was a single
   recv expecting `SSH_MSG_CHANNEL_OPEN_CONFIRMATION` → "Expected
   SSH_MSG_CHANNEL_OPEN_CONFIRMATION". Fixed by handling `GLOBAL_REQUEST`
   unconditionally in `ssh_handle_transport_msg()` (reply `REQUEST_FAILURE`
   when `want_reply=1`) and making the channel-open wait a loop that tolerates
   interleaved transient packets.

### Verification

- `tests/sftp_test.c` (`-Wall -Wextra`): passed (0 warnings).
- `tests/sftp_integration.py` (OpenSSH sshd loopback): all checks passed,
  including the new `multi_client_order` regression test.
- PS5 payload ELF rebuilt with `prospero-clang` (`make PS5_PAYLOAD_SDK=...`);
  only the pre-existing `g_lnc_saw_title` warning.
- Real-PS5 re-test of all three fixes: **passed** (2027-01-01) — `Test SFTP`
  OK against the Debian OpenSSH 9.2p1 server (host-key fingerprint
  `SHA256:i72VSZLJ+4HZQtrvoUIo03Zm3HSN8DufRdoZwMWJzCk`, matching the server's
  ECDSA key), and a bulk title backup of PPSA28038 uploaded to the server.
- Large-save streaming: **passed** — the PPSA28038 backup is a 127 MB save,
  uploaded over SFTP without stalling or RAM pressure.
- Host-key rotation/reset: **passed** — a rotated server key is rejected and
  Reset Host Key re-trusts it.
