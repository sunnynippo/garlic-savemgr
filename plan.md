# SFTP Implementation Plan — Garlic SaveMgr

> **Date:** 2027-01-01  
> **Status:** **Phase 1 implemented & host-verified** (PS5 payload ELF build + real PS5 validation pending; Phase 2 out of scope)  
> **Scope:** Complete, fix, and verify SFTP backup support (SSH-2 + SFTP v3 client) in Garlic SaveMgr for PS5, plus define follow-up phases.  
> **Target repository:** `/home/sunny/Projects/garlic-savemgr` (v2.0.15 base commit `c1b8554`)

---

## 1. Project Analysis Summary

**Garlic SaveMgr** is a PS5 payload ELF (`garlic-savemgr.elf`) that decrypts, encrypts, browses, and backs up PS5/PS4 save data.

### Architecture
- **`src/main.c` (~10.9k lines):** Monolithic PS5 kernel/syscall wrapper, HTTP server on port `8082`, all `/api/*` routes, save mount/encrypt/decrypt/import/export, FTP client, backup orchestration (`cloud_backup_run`), and auto-backup watcher thread. Uses `g_mtx` for save operations (note: network uploads happen **after** `g_mtx` is released).
- **`src/CMP/*.c/.h`:** Modular C units picked up automatically by `CMP_SRCS := $(wildcard src/CMP/*.c)` in `Makefile`. Internal test/bridge headers live in `src/CMP/internal/`.
- **TLS / Crypto:** Vendored **BearSSL** (`third_party/bearssl`, prebuilt at `build/libbearssl.a`). The PS5 payload has **no `/dev/urandom`** (`BR_USE_URANDOM=0`, `BR_USE_GETENTROPY=0`, `BR_RDRAND=0` in `Makefile`). `src/gdrive_direct.c` seeds BearSSL with `arc4random_buf()`.
- **TCP helper:** `gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz)` in `src/main.c` wraps `net_init_once()` + non-blocking connect with a 30s timeout.
- **UI & i18n:** Single-file `src/ui.html` (~6.2k lines) plus 15 dictionaries in `src/i18n/*.js`, compiled into gitignored `src/ui.h` by `Makefile`.
- **Tests:** Host C unit tests in `tests/`, Python round-trip test `tests/mounted_zip.py`, and Playwright UI tests in `tests/save-workflows.spec.cjs` (mocked API).
- **Android companion:** Separate Gradle project in `android/` (currently has no FTP/SFTP settings UI).

### Build & Environment Notes
- Host compilers available: `cc`, `gcc`, `clang`.
- `build/libbearssl.a` is already built on disk.
- `prospero-clang` and `prospero-ar` are installed at `/opt/ps5-payload-sdk/bin/` on the host (not visible inside the default sandbox), so local PS5 ELF builds are possible via `make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk`.

---

## 2. Current SFTP State (Audit Findings)

There is a critical discrepancy between `AGENTS.md` / `TEST_RESULTS.md` and the actual working tree:

### What already exists (uncommitted in working tree)
| File | Status | Notes |
|------|--------|-------|
| `src/CMP/sftp.h` | Untracked (59 lines) | Public API: `sftp_config_t`, `sftp_open`, `sftp_close`, `sftp_fingerprint`, `sftp_mkdirs`, `sftp_put`, `sftp_put_fd`, `sftp_list`. |
| `src/CMP/internal/sftp_codec.h` | Untracked (63 lines) | Internal codec/crypto declarations exposed for `tests/sftp_test.c`. |
| `src/CMP/sftp.c` | **BROKEN (14 bytes)** | Literally contains `404: Not Found`. Fails to compile both `tests/sftp_test.c` and the PS5 ELF (`CMP_SRCS` wildcard). |
| `tests/sftp_test.c` | Untracked (290 lines) | Host unit tests covering padding, base64, mpint, name-list matching, algo negotiation, RFC 7748 X25519, exchange hash `H`, KDF hash derivation, and RSA/ECDSA host-key verification. |
| `src/main.c` | Modified (+197 lines) | Config struct/parsing/validation/serialization/redaction, `cloud_sftp_remote_dir`, `sftp_host_fp_load/store`, `cloud_upload_zip_sftp`, SFTP target block in `cloud_backup_run`, `cloud_send_test_sftp`, and `GET /api/cloud/test_sftp`. |
| `src/ui.html` | Modified (+44 lines) | SFTP destination card (`setTargetSftp`, host/port/user/pass/path inputs), `updateSettingsVisibility`, `saveCloudSettings`, `testCloudSettingsSftp`. |
| `src/i18n/*.js` (all 15 files) | Modified (+5 lines each) | Added `cloud.sftp_failed`, `cloud.sftp_login_ok`, `cloud.sftp_ok`, `cloud.sftp_stage_connect`, `settings.test_sftp`. |
| `src/json_file_list.h` | Modified (+6 lines) | Adds fallback `#define MAX_PATH_LEN 1024`. |
| `Makefile` | Modified | `ui-preview` uses `tests/preview_server.py`. |

Verified failure:
```text
$ cc -D_BSD_SOURCE -std=gnu11 -Isrc -Isrc/CMP -Ithird_party/bearssl/inc tests/sftp_test.c src/CMP/sftp.c build/libbearssl.a -o /tmp/sftp_test_check
src/CMP/sftp.c:1:1: error: expected identifier or ‘(’ before numeric constant
    1 | 404: Not Found
```

### Concrete bugs & gaps in existing scaffolding

#### A. Critical (`src/CMP/sftp.c` missing)
1. **`src/CMP/sftp.c` is replaced by `404: Not Found`** — entire SSH-2 transport + SFTP v3 client must be implemented from scratch (or recovered if stored elsewhere) matching `src/CMP/sftp.h` and `src/CMP/internal/sftp_codec.h`.

#### B. Integration bugs in `src/main.c`
2. **`cloud_read_sftp_fields()` inherits FTP legacy top-level keys (lines 477–487):** If `cloud.json` has top-level `"host"`, `"port"`, `"user"`, `"pass"`, or `"remote_path"` from a legacy FTP config and no `"sftp"` object, SFTP silently loads FTP's credentials and port (e.g., port `21`). Remove the top-level fallbacks so SFTP reads only from the `"sftp"` object.
3. **`cloud_upload_zip_sftp()` never calls `sftp_mkdirs()` (lines 3548–3571):** Unlike FTP (`ftp_cwd_mkdirs`), SFTP `OPEN` on `<remote_path>/<title_id>/<uid>/<file>.zip` fails with `SSH_FX_NO_SUCH_FILE` whenever the title or user subdirectory does not already exist on the server.
4. **Wrong path logged for SFTP in `cloud_backup_run()` (lines 4431–4441):** Records `remote_full` (which holds the **FTP** path `<ftp.remote_path>/<title>/<uid>/<name>`) into `all_paths` and `cloud_set_step()` instead of `<sftp_dir>/<remote_name>`.
5. **Unescaped JSON output in `cloud_send_test_sftp()` (lines 5225–5241):** `cfg.sftp.host` is inserted directly with `%s` rather than `json_escape()`, and `json[768]` can truncate/overflow if `host` (up to 255 chars) and escaped `err` (up to 512 chars) are both long.
6. **Missing default for empty `cfg->sftp.remote_path` (lines 682, 917):** `cloud_load_config()` and `cloud_parse_config_text()` normalize empty `ftp.remote_path` to `"/"`, but do not do the same for `sftp.remote_path`.
7. **TOFU host-key store flaws (`sftp_host_fp_load` / `sftp_host_fp_store`, lines 3525–3546):**
   - Uses a single global `/data/garlic/.sftp-hostkey` file instead of keying entries by `host:port` (so switching servers or testing a second host triggers a false mismatch).
   - Writes non-atomically (no temp file + `rename`) and has no mutex guarding concurrent access between `cloud_send_test_sftp()` and `cloud_backup_run()`.
   - Stores no key metadata (algorithm/host/port) and provides no API endpoint to inspect or reset a pinned host key.
8. **Mutex discipline mismatch:** `src/CMP/sftp.h` says "under the caller's save mutex", but in `src/main.c`:
   - `cloud_backup_run()` unlocks `g_mtx` at line 4318 *before* calling `cloud_upload_zip_sftp()`.
   - `cloud_send_test_sftp()` runs on an HTTP handler thread without taking `g_mtx`.
   - Fix: update the contract comment in `src/CMP/sftp.h` to state that each `sftp_session_t *` is single-threaded (no sharing across threads), and protect the host-key file with a dedicated lightweight mutex (`g_sftp_key_mtx`) + atomic write/rename.
9. **Stray leading-space indentation** on added lines in `src/main.c` — clean up when editing.
10. **No `SO_RCVTIMEO`/`SO_SNDTIMEO` guaranteed by `gdrive_host_tcp_connect`:** `sftp_open` should set socket timeouts explicitly (matching `src/gdrive_direct.c`, e.g. 60s) so stalled SSH reads/writes do not hang a backup thread forever.

#### C. UI & i18n gaps (`src/ui.html`, `src/i18n/*.js`)
11. **`cloudBackupActivity()` (lines 5554–5562)** omits `SFTP backup` from both the regex and the `targets` label map, so live progress shows untranslated raw strings.
12. **`cloudConfigError()` (lines 5533–5543)** omits SFTP config errors:
    - `"SFTP host/user/pass are required"`
    - `"Invalid SFTP port"`
    - `"SFTP backup target is not enabled"`
13. **i18n missing keys:** Add `cloud.target_sftp` (and the 3 SFTP config error keys, plus optional fingerprint/reset strings) to all 15 `src/i18n/*.js` files.
14. **Help copy outdated:** `settings.destinations_help` and `settings.keep_last_help` do not mention SFTP.
15. **No host-key fingerprint UI:** After `Test SFTP`, the returned `fingerprint` is never displayed, and there is no button to clear/reset a pinned host key after a legitimate server rebuild.
16. **No Playwright UI tests:** `tests/save-workflows.spec.cjs` has zero SFTP coverage.

#### D. Protocol / test-vector nuance to resolve before coding `sftp.c`
17. **`ssh-rsa` signature format discrepancy in `tests/sftp_test.c`:**
    - In `tests/sftp_test.c` (lines 183–184), `RSA_RAW_SIG_HEX` was generated with `openssl pkeyutl -sign -inkey rsa.pem -in h.bin` — i.e., **PKCS#1 v1.5 type-1 padding directly over raw `H` (32 bytes, no DigestInfo)**.
    - **RFC 4253 §6.6** defines `ssh-rsa` as **RSASSA-PKCS1-v1_5 with SHA-1** (i.e., DigestInfo `BR_HASH_OID_SHA1` over `SHA1(H)`).
    - Action: Decide explicitly whether to:
      - **(Recommended)** Implement RFC-compliant `ssh-rsa` (`BR_HASH_OID_SHA1` over `SHA1(H)`) AND regenerate `RSA_RAW_SIG_HEX` in `tests/sftp_test.c` (and prioritize `rsa-sha2-256`, `rsa-sha2-512`, `ecdsa-sha2-nistp256` ahead of `ssh-rsa` during KEX negotiation, since OpenSSH 8.8+ disables `ssh-rsa` by default).
      - Document the test vector change clearly in `tests/sftp_test.c` comments.

---

## 3. Target Architecture (Phase 1 Scope)

### Module boundary
Keep all SSH-2 and SFTP v3 protocol logic isolated inside `src/CMP/sftp.c`, exposing:
- Public API in `src/CMP/sftp.h` (consumed by `src/main.c`).
- Internal codec/crypto test hooks in `src/CMP/internal/sftp_codec.h` (consumed by `tests/sftp_test.c`).

### Supported SSH-2 / SFTP v3 algorithms (Phase 1)
| Layer | Algorithms (client preference order) | BearSSL Primitive |
|-------|--------------------------------------|-------------------|
| KEX | `curve25519-sha256`, `curve25519-sha256@libssh.org` | `br_ec_c25519_m31` (or `i31`) + `br_sha256` |
| Host key | `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, `ssh-rsa` | `br_ecdsa_i31_vrfy_raw` (`BR_EC_secp256r1`), `br_rsa_pkcs1_vrfy_get_default()` |
| Cipher | `aes256-ctr`, `aes192-ctr`, `aes128-ctr` | `br_aes_ct_ctr_init` / `br_aes_ct_ctr_run` |
| MAC | `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-256` | `br_hmac_key_init` / `br_hmac_init` with `br_sha256_vtable` |
| Compression | `none` | — |
| User auth | `password` (RFC 4252 §8) | — |
| Subsystem | `sftp` (SFTP v3, draft-ietf-secsh-filexfer-02) | — |

> **Important BearSSL gotchas to handle correctly in `src/CMP/sftp.c`:**
> 1. **AES-CTR 128-bit counter carry:** `br_aes_ct_ctr_run(ctx, iv12, cc, data, len)` takes a 12-byte IV and a `uint32_t` block counter. Maintain the full 16-byte big-endian SSH counter block (`ctr[16]`), compute `cc` from `ctr[12..15]`, advance by `blocks = (len + 15) / 16` with carry propagation into `ctr[0..11]`, and buffer partial keystream bytes if packet lengths aren't multiples of 16 (wait: SSH-CTR packet bodies are always multiples of 16 bytes — assert/verify block alignment per packet, and carry across packets).
> 2. **X25519 endianness:** BearSSL `br_ec_c25519_*` expects **big-endian** scalars, while RFC 7748 defines little-endian wire/test scalars. `sftp_x25519_public` and `sftp_x25519_shared` take BearSSL big-endian `priv` (matching `tests/sftp_test.c`), and `sftp_open` should clamp random 32-byte ephemeral keys per RFC 7748 §5 before reversing/passing to BearSSL. Validate peer public key length == 32 and reject all-zero shared secret!
> 3. **CSPRNG without `/dev/urandom`:** Wrap entropy in a local helper (`sftp_rand_bytes`): use `arc4random_buf()` on PS5/BSD (and glibc ≥ 2.36), or `getrandom()` / fallback check on older Linux hosts if needed.
> 4. **KDF expansion for >32-byte keys:** `sftp_derive_hash()` in `sftp_codec.h` rejects `out_len > 32` (tested by `test_derive_hash()`). That is sufficient for `aes128/192/256-ctr` (16/24/32 bytes), 16-byte IVs, and 32-byte `hmac-sha2-256` keys. Keep it strict.
> 5. **Strict RSA/ECDSA wire parsing:**
>    - Bounds-check every SSH `uint32`/`string`/`mpint` length against remaining packet bytes.
>    - For ECDSA `ecdsa-sha2-nistp256`: decode `mpint r` and `mpint s`, reject zero or >32-byte values, left-pad each into a 32-byte slot (`raw[64]`), hash `H` with SHA-256, verify with `br_ecdsa_i31_vrfy_raw`.
>    - For RSA: verify blob key type is `"ssh-rsa"`, extract `mpint e` and `mpint n`, strip leading `0x00` sign byte, ensure signature length equals modulus byte length, verify against `SHA256(H)` (`rsa-sha2-256`), `SHA512(H)` (`rsa-sha2-512`), or `SHA1(H)` (`ssh-rsa`).

### Session lifecycle flow
```text
sftp_open(cfg, expect_fp, err, err_sz)
  1. gdrive_host_tcp_connect(host, port ?: 22) + set SO_RCVTIMEO/SO_SNDTIMEO (60s)
  2. Exchange SSH-2.0 version banners (client: "SSH-2.0-garlic_savemgr", skip server pre-banner lines)
  3. Exchange SSH_MSG_KEXINIT (keep exact payload bytes I_C, I_S for exchange hash)
  4. Negotiate kex, hostkey, cipher (c2s/s2c), mac (c2s/s2c), compression=none
     (use server preference or client preference — NOTE: sftp_pick_algo matches first token of `theirs` in `ours`, which tests/sftp_test.c asserts!)
  5. Send SSH_MSG_KEX_ECDH_INIT (Q_C), receive KEX_ECDH_REPLY (K_S, Q_S, sig)
  6. Compute X25519 shared secret K (reject all-zero K) + exchange hash H
  7. Verify host key signature over H via sftp_verify_host_key()
  8. Compute fingerprint = "SHA256:" + base64(SHA256(K_S)) (strip '=' padding? Check ssh-keygen format & sftp_b64!)
  9. If expect_fp is non-empty, constant-time compare against fingerprint; reject on mismatch
 10. Save session_id = H
 11. Send/receive SSH_MSG_NEWKEYS, derive keys A–F via sftp_derive_hash(), reset packet seq counters
 12. Request service "ssh-userauth" (MSG_SERVICE_REQUEST / MSG_SERVICE_ACCEPT)
 13. Send MSG_USERAUTH_REQUEST ("password"), ignore MSG_USERAUTH_BANNER, wait for SUCCESS / FAILURE
 14. Open "session" channel (MSG_CHANNEL_OPEN / CONFIRMATION) with sane window (e.g., 2 MiB) and max packet (32 KiB)
 15. Send channel request "subsystem" = "sftp" (want_reply=1), wait for CHANNEL_SUCCESS
 16. Send SSH_FXP_INIT (version 3), receive SSH_FXP_VERSION (record server version, ignore extensions)

sftp_mkdirs / sftp_put / sftp_put_fd / sftp_list
  - Multiplexed cleanly over the single channel via SSH_MSG_CHANNEL_DATA
  - Track remote/local flow-control windows (send WINDOW_ADJUST when local window drops below half; pause sending if remote window hits 0 and wait for WINDOW_ADJUST)
  - Handle incoming SSH_MSG_IGNORE, SSH_MSG_DEBUG, SSH_MSG_GLOBAL_REQUEST (reply REQUEST_FAILURE if want_reply), SSH_MSG_CHANNEL_EXTENDED_DATA (drain stderr), SSH_MSG_CHANNEL_EOF/CLOSE
  - sftp_put_fd: stream open fd in <=16 KiB SSH_FXP_WRITE chunks (note: can pipeline in Phase 2; sequential request/ack first for simplicity and bounded memory)
  - sftp_mkdirs: normalize path, iterate each prefix segment, issue SSH_FXP_MKDIR (treat SSH_FX_FAILURE as OK if SSH_FXP_STAT confirms it is an existing directory!)
  - sftp_list: OPENDIR -> loop READDIR until SSH_FX_EOF -> skip "." and ".." -> emit JSON [{"name","dir","size"},...] using json_escape.h -> CLOSE handle

sftp_close(s)
  - Send SSH_FXP/CHANNEL_CLOSE (best effort), MSG_DISCONNECT (best effort)
  - Zero sensitive key/MAC/password buffers (volatile wipe)
  - Close fd and free session struct
```

---

## 4. Detailed Step-by-Step Implementation Plan

### Step 1 — Reconcile `ssh-rsa` & fingerprint format details
- **Files:** `tests/sftp_test.c`, `src/CMP/sftp.h`
- Fix `sftp_h` contract comment to accurately describe single-session thread safety (since `cloud_upload_zip_sftp` runs with `g_mtx` unlocked) and fingerprint format.
- Decide on `ssh-rsa`:
  - Regenerate `RSA_RAW_SIG_HEX` in `tests/sftp_test.c` using SHA-1 DigestInfo (`openssl dgst -sha1 -sign rsa.pem h.bin`) so `sftp.c` is 100% RFC 4253 §6.6 compliant.
  - Also add a negative test ensuring an `ssh-rsa` signature fails under `rsa-sha2-256` and vice versa.
- Check host-key fingerprint format: `ssh-keygen -lf` prints `SHA256:<base64 without trailing '='>`. Verify `sftp_fingerprint` strips trailing `'='` while `sftp_b64` itself keeps `'='` padding (as asserted by `test_b64`).

### Step 2 — Implement `src/CMP/sftp.c`
Structure the file cleanly into logical sections (target ~1,000–1,300 lines, zero external deps beyond libc + BearSSL + `gdrive_direct.h` + `json_escape.h`):

1. **Byte / SSH wire helpers:**
   - Big-endian `rd32`/`wr32`/`rd64`/`wr64`.
   - Cursor reader/writer (`sftp_buf_t`) with overflow/truncation checks.
   - `sftp_packet_pad`, `sftp_b64`, `sftp_mpint_encode`, `sftp_mpint_decode`, `sftp_list_has`, `sftp_pick_algo` (matching `src/CMP/internal/sftp_codec.h` exactly).
   - `sftp_ct_eq()` constant-time comparison for MAC verification and fingerprint check.
   - `sftp_wipe()` zeroing helper for session keys.

2. **Crypto & key-verification helpers:**
   - `sftp_rand_bytes()` using `arc4random_buf()`.
   - `sftp_x25519_public()`, `sftp_x25519_shared()` via `br_ec_c25519_m31` (explicitly reject length != 32 and all-zero shared secret).
   - `sftp_exchange_hash()` via `br_sha256_*` following RFC 4253 §8 / RFC 8731 §4.
   - `sftp_derive_hash()` computing `SHA256(mpint K || H || letter || H)`.
   - `sftp_verify_host_key()` supporting `ecdsa-sha2-nistp256`, `rsa-sha2-256`, `rsa-sha2-512`, and `ssh-rsa` (checking blob alg matches sig alg).
   - AES-CTR cipher wrapper with full 16-byte big-endian counter block increment across packets.
   - HMAC-SHA2-256 wrapper supporting both **standard** (`hmac-sha2-256`) and **EtM** (`hmac-sha2-256-etm@openssh.com`) framing.

3. **SSH-2 binary packet transport:**
   - `ssh_send_pkt(s, payload, len)` / `ssh_recv_pkt(s, out, max, &len)`.
   - Strict max packet size limit (e.g., 64 KiB incoming, reject oversized/malformed length before allocating/reading).
   - Proper handling of unencrypted handshake packets vs encrypted post-`NEWKEYS` packets (standard vs EtM packet length handling, sequence number increment modulo 2³²).
   - Explicit `SO_RCVTIMEO` / `SO_SNDTIMEO` (60s) and `EINTR` retry loops in `read_all` / `write_all`.

4. **Handshake, auth, and channel layer:**
   - Banner exchange (accept `\r\n` and `\n`, tolerate pre-banner server lines up to a cap, verify `SSH-2.0-` prefix).
   - `KEXINIT` + algorithm negotiation (reject `kex` re-entry / server refusing required alg with clear error message listing offered algorithms).
   - `KEX_ECDH_INIT` / `KEX_ECDH_REPLY`, host-key verification, fingerprint computation, TOFU comparison.
   - `NEWKEYS` + key derivation (IV c2s `'A'`, IV s2c `'B'`, enc c2s `'C'`, enc s2c `'D'`, mac c2s `'E'`, mac s2c `'F'`).
   - `SERVICE_REQUEST("ssh-userauth")` + password `USERAUTH_REQUEST` (handle `USERAUTH_BANNER`, clear error on `USERAUTH_FAILURE` noting auth methods if server allows only publickey/keyboard-interactive).
   - `CHANNEL_OPEN("session")`, `CHANNEL_REQUEST("subsystem", "sftp")`.
   - Channel read/write with `WINDOW_ADJUST` flow control and automatic handling of `IGNORE`/`DEBUG`/`GLOBAL_REQUEST`/`EXTENDED_DATA`/`EOF`/`CLOSE`.

5. **SFTP v3 layer:**
   - Framing: `uint32 length || byte type || body` buffered across one or more `SSH_MSG_CHANNEL_DATA` packets (a single SFTP packet can span multiple SSH packets, or multiple SFTP fragments can arrive in one SSH packet).
   - `sftp_fxp_init()` (version 3, accept server version ≥ 3).
   - `sftp_mkdirs()`: split path into segments, preserve leading `/`, issue `SSH_FXP_MKDIR`, verify existing path via `SSH_FXP_STAT` (`SSH_FILEXFER_ATTR_PERMISSIONS` + `S_IFDIR`) when server returns `SSH_FX_FAILURE`.
   - `sftp_put()` / `sftp_put_fd()`: `SSH_FXP_OPEN` with `FXF_WRITE | FXF_CREAT | FXF_TRUNC` (mode `0644`), write loop in `<= 16 KiB` chunks checking `SSH_FXP_STATUS == SSH_FX_OK`, always `SSH_FXP_CLOSE` handle on success or error.
   - `sftp_list()`: `SSH_FXP_OPENDIR`, loop `SSH_FXP_READDIR` until `SSH_FX_EOF`, parse `attrs` flags to extract `size` and `dir` bit (`permissions & 0040000`), skip `.` and `..`, escape names with `json_escape()`, enforce output buffer bound `max`, always `SSH_FXP_CLOSE`.

6. **Compile & run host codec tests immediately** (see Section 5).

### Step 3 — Fix `src/main.c` SFTP Integration Bugs
- **`cloud_read_sftp_fields()`:** Remove top-level JSON fallback (`"host"`, `"port"`, `"user"`, `"pass"`, `"remote_path"`). Only read from the `"sftp"` object.
- **`cloud_load_config()` & `cloud_parse_config_text()`:** Default empty `cfg->sftp.remote_path` to `"/"`. Also normalize/reject CRLF or NULs if needed.
- **Host-key persistence (`sftp_host_fp_load` / `sftp_host_fp_store` / reset):**
  - Store entries in `/data/garlic/.sftp-hostkeys` (or keep `.sftp-hostkey` with backward-compat migration) as `host:port SHA256:...\n` lines, one per server.
  - Guard load/store/clear with `static pthread_mutex_t g_sftp_key_mtx = PTHREAD_MUTEX_INITIALIZER;`.
  - Write via `.tmp` file + `fsync()` + `rename()` so crashes never leave a truncated trust file.
  - Add `POST /api/cloud/sftp/reset_hostkey` (gated by `gs_local_request` / `X-Garlic-Local: 1`) so users can intentionally clear a changed host key without SSHing into the PS5.
- **`cloud_upload_zip_sftp()`:**
  - Call `sftp_mkdirs(s, remote_dir, err, err_sz)` before opening the remote file with `sftp_put_fd()`.
  - Optional safety check: verify `remote_dir` and `remote_name` contain no `..` traversal segments (they come from `title_id`, `uid`, and `sanitize_filename`).
- **`cloud_backup_run()`:**
  - Build `char sftp_full[1024]; snprintf(sftp_full, sizeof(sftp_full), "%s/%s", sftp_dir, remote_name);` and use `sftp_full` in `all_paths` and `cloud_set_step()` (not FTP's `remote_full`).
- **`cloud_send_test_sftp()`:**
  - `json_escape()` `cfg.sftp.host` and `fp`, enlarge `json` buffer to `1024` bytes.
  - Include `"trusted": true/false` (whether key matched an existing pinned entry or was newly trusted on first use) in the JSON reply so the UI can show it.
  - Pass `cfg.sftp.host` and `cfg.sftp.port` to the host-key load/store helpers.
- **Formatting:** Remove stray leading spaces introduced in the current `git diff src/main.c`.

### Step 4 — Complete UI & i18n (`src/ui.html`, `src/i18n/*.js`)
- **`cloudBackupActivity()` (`src/ui.html`):**
  - Add `SFTP backup` to the regex and `targets` map using `t('cloud.target_sftp', 'SFTP backup')`.
- **`cloudConfigError()` (`src/ui.html`):**
  - Map `'SFTP host/user/pass are required'`, `'Invalid SFTP port'`, `'SFTP backup target is not enabled'` to i18n keys.
- **`testCloudSettingsSftp()` & SFTP card (`src/ui.html`):**
  - Display the returned host-key `fingerprint` in the log (and inside a small read-only status line in the SFTP card when present).
  - Add a "Reset Host Key" button wired to `POST /api/cloud/sftp/reset_hostkey` (with `X-Garlic-Local: 1` header) for when a server key changes legitimately.
  - Update `settings.destinations_help` copy to mention SFTP alongside FTP and Google Drive.
- **`src/i18n/*.js` (all 15 files):**
  - Add `cloud.target_sftp`, `cloud.sftp_fields_required`, `cloud.sftp_port_invalid`, `cloud.sftp_target_disabled`, `settings.reset_sftp_hostkey` (or fallback gracefully in English while translating all 15 locales).

### Step 5 — Add Real Integration & UI Tests
1. **Host unit tests (`tests/sftp_test.c`):**
   - Pass all existing tests + updated RFC 4253 `ssh-rsa` vector + negative algorithm-mismatch tests.
   - Add tests for `sftp_mkdirs` path normalization helper and `rsa-sha2-512` vector if exported.
2. **Real OpenSSH loopback integration test (new `tests/sftp_integration.py` or shell script):**
   - Spin up a local temporary `sshd` on `127.0.0.1:<ephemeral-port>` (when `sshd` and `ssh-keygen` are installed) with password auth (or test against a container/local SSH server), compile a tiny host harness linking `src/CMP/sftp.c` + `build/libbearssl.a` + a POSIX `gdrive_host_tcp_connect`, and test:
     - First-connect TOFU fingerprint capture & match against `ssh-keygen -lf`.
     - Rejecting a mismatched `expect_fp`.
     - `sftp_mkdirs` creating nested `/a/b/c` directories and succeeding idempotently on second call.
     - `sftp_put` and `sftp_put_fd` on empty file, 100-byte file, 5 MiB file (verifying multi-packet chunking & SSH `WINDOW_ADJUST`), comparing SHA-256 byte-for-byte.
     - `sftp_list` JSON shape, directory flags, file sizes, and filenames needing JSON escaping.
     - Wrong password returning clean error (no crash, no leak).
     - Negotiating both `ecdsa-sha2-nistp256` and `rsa-sha2-256` host keys, plus both `hmac-sha2-256-etm@openssh.com` and `hmac-sha2-256`.
   - Run under AddressSanitizer + UndefinedBehaviorSanitizer (`-fsanitize=address,undefined`) to catch overflows, leaks, or alignment issues.
3. **Playwright UI tests (`tests/save-workflows.spec.cjs`):**
   - Add tests covering:
     - Enabling SFTP target expands card, persists `sftp` fields + `backup_targets.sftp.enabled` via `POST /api/settings/cloud`.
     - Redacted password (`********`) preserved on save.
     - `Test SFTP` success (logs message + fingerprint) and failure (config / connect / host-key mismatch errors).
     - `cloudBackupActivity` renders `SFTP backup done (1/2)`.
     - Reset host key button sends `POST /api/cloud/sftp/reset_hostkey` with `X-Garlic-Local: 1`.
   - Note: investigate/stabilize the existing flaky `automatic-backup format defaults to encrypted and survives save` test documented in `TEST_RESULTS.md`.

### Step 6 — Cross-Compile, Docs & PS5 Validation
- Build the PS5 payload locally with the installed SDK:
  ```sh
  make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
  ```
  (Note: `/opt/ps5-payload-sdk` is outside the sandbox mount, so that build command needs host access.)
- Confirm zero new warnings under `-Wall` and no missing symbols (especially `arc4random_buf`, `json_escape`, `gdrive_host_tcp_connect`).
- Validate on a real PS5 against at least two SSH servers (e.g., Linux OpenSSH 9.x + Windows OpenSSH or Synology/NAS):
  - `Test SFTP` (first trust + repeat trust).
  - Manual single-save backup and title backup (creates `<remote_path>/<title_id>/<uid>/<zip>`).
  - Auto-backup on game close with FTP + SFTP enabled together.
  - Large save (>50 MiB) streaming without stalling or running out of RAM.
  - Server host-key rotation triggers rejection, then reset allows re-trust.
- Update `AGENTS.md` and `TEST_RESULTS.md` with accurate status and test output once verified.

---

## 5. Verification Commands

```sh
# 1. Host SFTP unit test
cc -D_DEFAULT_SOURCE -std=gnu11 -Wall -Wextra -Isrc -Isrc/CMP -Ithird_party/bearssl/inc \
  tests/sftp_test.c src/CMP/sftp.c build/libbearssl.a -o /tmp/sftp_test && /tmp/sftp_test

# 2. ASan/UBSan run
cc -D_DEFAULT_SOURCE -std=gnu11 -fsanitize=address,undefined -g -Isrc -Isrc/CMP -Ithird_party/bearssl/inc \
  tests/sftp_test.c src/CMP/sftp.c build/libbearssl.a -o /tmp/sftp_test_asan && /tmp/sftp_test_asan

# 3. Existing C / Python regression tests
cc -Isrc tests/json_file_list_test.c -o /tmp/t && /tmp/t
cc -Isrc tests/json_escape_test.c -o /tmp/t && /tmp/t
python3 tests/mounted_zip.py

# 4. UI Playwright suite
npm run test:ui

# 5. PS5 payload ELF build (SDK is at /opt/ps5-payload-sdk)
make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk
```

---

## 6. File-by-File Change Matrix

| File | Action | Purpose |
|------|--------|---------|
| `src/CMP/sftp.c` | Replace (`404: Not Found`) | Full SSH-2 transport + SFTP v3 client using BearSSL |
| `src/CMP/sftp.h` | Small edit | Accurate thread-safety / TOFU contract comment |
| `src/CMP/internal/sftp_codec.h` | Keep (minor add if needed) | Unit-test seam for codec/crypto helpers |
| `src/main.c` | Fix + harden | Remove FTP fallback, call `sftp_mkdirs`, fix `all_paths`, `json_escape` host, default `remote_path`, per-host atomic TOFU store + mutex + reset endpoint, clean indentation |
| `src/ui.html` | Small edit | `cloudBackupActivity`, `cloudConfigError`, fingerprint display, reset host-key button, help text |
| `src/i18n/*.js` (15 files) | Small edit | Add `cloud.target_sftp` and SFTP config/host-key strings |
| `tests/sftp_test.c` | Small edit | Reconcile RFC 4253 `ssh-rsa` vector, add negative/edge tests |
| `tests/sftp_integration.py` | New (recommended) | End-to-end loopback `sshd` test (TOFU, mkdirs, large PUT, list, bad auth) |
| `tests/save-workflows.spec.cjs` | Add tests | SFTP settings, test button, error mapping, progress label, host-key reset |
| `TEST_RESULTS.md` / `AGENTS.md` | Update at end | Reflect actual verified test results and API |

---

## 7. Risks & Mitigations

| Risk | Impact | Mitigation |
|------|--------|------------|
| Modern OpenSSH drops `ssh-rsa` and prefers `ssh-ed25519` | Server rejects connection if only ed25519 host key exists | Support `ecdsa-sha2-nistp256`, `rsa-sha2-256`, and `rsa-sha2-512` in Phase 1 (default on OpenSSH/Synology/TrueNAS); plan `ssh-ed25519` for Phase 2. |
| Large backups (>1 GiB) hit SSH 1 GiB/1h rekey limit | OpenSSH disconnects mid-upload | Acceptable for typical save ZIPs (<512 MiB); document clearly and add rekeying in Phase 2. |
| Server requires `keyboard-interactive` or `publickey` instead of `password` | Auth fails | Surface the server's advertised auth-methods list in `USERAUTH_FAILURE` error message so users know why. |
| AES-CTR 32-bit counter wrap or packet-length desync | Corrupted stream / MAC failure | Maintain full 16-byte big-endian counter block with carry propagation; test multi-MiB transfers over loopback `sshd`. |
| Stalled/half-open TCP connection hangs backup worker | Background job stuck forever | Set `SO_RCVTIMEO` / `SO_SNDTIMEO` (60s) on the socket inside `sftp_open()`. |
| Concurrent `test_sftp` and `cloud_backup_run` corrupt `.sftp-hostkeys` | False host-key errors | Guard file access with `g_sftp_key_mtx` and write atomically via temp file + `rename()`. |
| Host `sftp_test.c` passes while PS5 fails to link/run | Broken payload ELF | Build locally with `make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` (and CI), verify `arc4random_buf` and BearSSL symbols, validate on real PS5. |

---

## 8. Phase 2 Enhancements (Out of Scope for Phase 1)

1. **`ssh-ed25519` host-key verification** (BearSSL lacks Ed25519; requires a compact ~300-line Curve25519/Ed25519 verify helper).
2. **Public-key authentication** (RSA/ECDSA/Ed25519 client keys stored in `/data/garlic/`).
3. **SSH key re-exchange (rekeying)** after 1 GiB or 1 hour per RFC 4253 §9.
4. **Modern AEAD ciphers** (`aes128-gcm@openssh.com`, `chacha20-poly1305@openssh.com`) and **pipelined `SSH_FXP_WRITE`** (4–8 in-flight writes) for much higher LAN throughput on large PS5 saves.
5. **Atomic remote upload:** write to `<name>.tmp`, then `SSH_FXP_RENAME` to `<name>` (matching local/USB copy atomicity).
6. **Remote retention & restore:** add `sftp_unlink()` and `sftp_get_fd()` so `keep_last` pruning and Import-tab SFTP browsing/restore work cleanly.
7. **Upload progress callback:** extend `sftp_put_fd` with a `gdrive_progress_cb`-compatible callback so the UI shows live SFTP upload percentage like GarlicSaves/Google Drive.
8. **Android companion app:** add SFTP settings card once the PS5 payload API is stable.

---

## 9. Implementation Summary (2027-01-01)

Phase 1 was implemented and verified on the host; Phase 2 was intentionally skipped.

### Key Decisions
- **`ssh-rsa` (Section 2 D.17):** Implemented RFC 4253 §6.6 RSASSA-PKCS1-v1_5 with SHA-1 DigestInfo (`BR_HASH_OID_SHA1` over `SHA1(H)`) for compatibility with real SSH servers. Regenerated `RSA_BLOB_HEX`, `RSA_SHA1_SIG_HEX`, `RSA_SHA256_SIG_HEX`, and `RSA_SHA512_SIG_HEX` in `tests/sftp_test.c` from a fresh 2048-bit RSA test key with negative cross-algorithm tests.
- **Phase 2 items (Section 8):** Not required for Phase 1; deferred.

### Completed Work
- **`src/CMP/sftp.c`** (written from scratch): Full SSH-2 transport + SFTP v3 client using BearSSL (`curve25519-sha256` / `@libssh.org`, `ecdsa-sha2-nistp256` / `rsa-sha2-256` / `rsa-sha2-512` / `ssh-rsa`, `aes128/192/256-ctr` with 16-byte big-endian counter carry across wrap boundaries, `hmac-sha2-256-etm@openssh.com` / `hmac-sha2-256`, 60s `SO_RCVTIMEO`/`SO_SNDTIMEO`, password auth, `WINDOW_ADJUST` flow control, `sftp_mkdirs` with `STAT` directory verification, `sftp_put`/`sftp_put_fd` in ≤16 KiB chunks, `sftp_list` with `json_escape`, constant-time MAC/fingerprint checks, and sensitive key wiping).
- **`src/CMP/sftp.h`**: Updated contract comment for single-session thread safety (runs outside `g_mtx`) and OpenSSH no-`=` `SHA256:` fingerprint format.
- **`src/main.c`**:
  - Removed legacy top-level FTP fallback reads in `cloud_read_sftp_fields()`.
  - Defaulted empty `sftp.remote_path` to `"/"` in `cloud_load_config()` and `cloud_parse_config_text()`.
  - Replaced single global `/data/garlic/.sftp-hostkey` with per-`host:port` `/data/garlic/.sftp-hostkeys`, guarded by `g_sftp_key_mtx` with atomic `.tmp` + `fsync()` + `rename()` writes.
  - Added `sftp_mkdirs()` before `sftp_put_fd()` in `cloud_upload_zip_sftp()`.
  - Fixed `cloud_backup_run()` to log `sftp_full` instead of FTP's `remote_full`.
  - Applied `json_escape()` to `host` and `fp`, enlarged JSON buffer, and added `trusted` flag in `cloud_send_test_sftp()`.
  - Added `POST /api/cloud/sftp/reset_hostkey` gated by `gs_local_request()`.
- **`src/ui.html` & all 15 `src/i18n/*.js` files**: Added SFTP to `cloudBackupActivity()` and `cloudConfigError()`, displayed host-key fingerprint (with TOFU status), added **Reset Host Key** button, updated destination/retention help text, and added the 12 SFTP keys cleanly (`+12` lines per locale).
- **`tests/sftp_test.c`**: Updated RFC 4253 `ssh-rsa` + `rsa-sha2-256` + `rsa-sha2-512` vectors and negative tests.
- **`tests/sftp_integration.py`** (new): Real loopback OpenSSH 10.6p2 `sshd` interop tests (ECDSA+EtM, RSA-SHA2-256+HMAC, RSA-SHA2-512+EtM, and fingerprint mismatch rejection).
- **`tests/save-workflows.spec.cjs`**: Added SFTP settings/test/fingerprint/host-key-reset and error/progress-label tests, and fixed the pre-existing race condition in `automatic-backup format defaults to encrypted and survives save` by awaiting the settings reload `GET` response after Save.

### Host Verification Results
- `tests/sftp_test.c` (`-Wall -Wextra` + ASan/UBSan): passed (0 warnings).
- `tests/sftp_integration.py` (OpenSSH 10.6p2 `sshd`, ASan/UBSan): passed (4/4 cases).
- Scratch end-to-end SFTP v3 loopback test (OpenSSL `libcrypto`, ASan/UBSan: `sftp_mkdirs` nested + idempotent, `sftp_put` 0B/100B, `sftp_put_fd` 5 MiB across `WINDOW_ADJUST`, `sftp_list` JSON escaping): passed.
- Existing C & Python regression tests (`backup_retention`, `file_copy`, `json_escape`, `json_file_list`, `url_query`, `chives_zip`, `second_layer`, `garlicsaves`, `mounted_zip.py`): all passed.
- `npm run test:ui` (Playwright): **39/39 passed (15.0s)**.
- `node --check src/i18n/*.js`: all valid.

### Remaining Before Release
1. **PS5 payload ELF build — done (2027-01-01):** built with `prospero-clang` after removing the host Linux x86-64 `build/libbearssl.a` (the ABI gotcha in AGENTS.md still applies on every host/PS5 build swap).
2. **Real PS5 hardware validation — partially done (2027-01-01):** `Test SFTP` and a bulk title backup (PPSA28038) verified against a Debian OpenSSH 9.2p1 server. Still to validate: auto-backup on game close, large-save (>50 MiB) streaming, and host-key rotation/reset.

### PS5 Hardware Test Fixes (2027-01-01, after host verification)

Real-PS5 testing against a Debian OpenSSH 9.2p1 server surfaced three connect
bugs, fixed in `src/CMP/sftp.c` (full details in `TEST_RESULTS.md`):

1. **Negotiation order** — RFC 4253 §7.1 requires scanning the *client's*
   algorithm lists first; the server-first order caused a host-key algorithm
   mismatch whenever server preference differed from client preference.
2. **Auth** — probe with `none` to get the server's authoritative method list,
   then use `password` or `keyboard-interactive` (RFC 4256); publickey-only
   servers get a clear error instead of a confusing failure.
3. **Channel open** — OpenSSH sends `hostkeys-00@openssh.com` right after
   auth; `GLOBAL_REQUEST` is now handled unconditionally and the
   `CHANNEL_OPEN_CONFIRMATION` wait is a tolerant loop.
