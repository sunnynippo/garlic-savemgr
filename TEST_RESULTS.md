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

## 2027-01-02 — Full Re-run After SFTP Rekey Support (feat/sftp-backup-target)

All host tests re-run from a clean state after the rekey commit (`fedd402 Add rekey support to sftp.c`).

### C Unit Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` (+ `src/CMP/metadata_layout.c`) | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` (`-DGS_FOLDER=/tmp/gs_test`) | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, BearSSL) | passed |
| `tests/sftp_test.c` (ASan/UBSan) | passed |

Notes:
- `tests/chives_zip_test.c` now also links `src/CMP/metadata_layout.c` (the AGENTS.md
  command line is stale — it omits that file and fails to link with
  `undefined reference to garlic_legacy_autosize`).
- `tests/garlicsaves_test.c` requires `GS_FOLDER` to exist (`mkdir -p /tmp/gs_test`);
  without it the fixture `fopen` fails and the test aborts.

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/stale_mount.py` | passed |
| `tests/decrypted_export.py` | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 `sshd`: ECDSA+EtM, RSA-SHA2-256+HMAC, RSA-SHA2-512+EtM, RFC 4253 §7.1 client preference order, bad-fingerprint rejection) | passed |

`tests/plugin_parity.py` not run — requires an external Save Garage checkout path argument.

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid.

### UI Tests (Playwright)
- **53/53 passed (19.4s)** — includes the SFTP settings/fingerprint/host-key-reset,
  merged FTP/SFTP card, and progress-label tests.

### Not Run
- PS5 payload ELF cross-compile (`prospero-clang`) — SDK not available on this host.
- Android Gradle build/tests — out of scope.

### Gap: rekey has no dedicated test
- PLAN items 5 and 7 call for a rekey unit test and a forced-rekey integration check,
  but `tests/sftp_test.c` and `tests/sftp_integration.py` contain **no rekey/KEXINIT
  test** (verified by grep). The `ssh_rekey()` path is therefore exercised only
  incidentally, if at all — a real `sshd` rekey fires only after ~1 GiB or a time
  limit, neither of which the loopback tests trigger.
- The rekey implementation compiles clean (`-Wall -Wextra`) and all existing SFTP
  tests pass with it in place, but rekey correctness is **not yet verified by tests**.

---

## 2027-01-02 (later) — Rekey Unit Test Added; Two ssh_rekey() Bugs Found & Fixed

### New test: `tests/sftp_rekey_test.c` (PLAN item 5)
- Includes `sftp.c` directly to reach the static `ssh_rekey()`, and drives it
  **twice** against an in-process mock SSH server over a socketpair (fixed
  ecdsa-sha2-nistp256 host key, real ECDSA signatures over each exchange hash,
  fresh ephemeral X25519 keys per round).
- Verifies: both rounds complete without error; fresh A–F vectors derived each
  round and all differ between rounds; the client applies exactly the vectors
  the server derived (round-2 traffic is MAC-verified under the new keys);
  `session_id` from the initial KEX is preserved (reused, not replaced).
- Result: **passed** (plain, ASan/UBSan, and 5 consecutive runs — keys are
  randomised per run).
- Run with:
  `cc -D_DEFAULT_SOURCE -std=gnu11 -Wall -Wextra -Isrc -Isrc/CMP -Ithird_party/bearssl/inc tests/sftp_rekey_test.c build/libbearssl.a -lpthread -o /tmp/sftp_rekey && /tmp/sftp_rekey`

### Bugs found by the new test (both in `ssh_rekey()`, both fixed)
1. **I_C length wrong**: the exchange hash used `w.len` after `w` had been
   re-initialised for the ECDH_INIT packet, hashing the client KEXINIT as 37
   bytes instead of its real length. Fixed by capturing `ic_len` before reuse.
2. **I_S length wrong**: `plen` was overwritten by the ECDH_REPLY read before
   the exchange hash, hashing the server KEXINIT with the reply's length.
   Fixed by capturing `is_len` after the copy into `is_buf`.
- Both mirror the correct `ic_len`/`is_len` captures already present in
  `ssh_kex()`. Before the fix the test failed with
  "ECDSA host-key signature verification failed"; after, it passes.
- Implication: the rekey path shipped in `fedd402` would have failed against
  any real server — it had never been exercised end-to-end.

### Regression run after the sftp.c fix
| Test | Status |
|------|--------|
| `tests/sftp_test.c` (plain + ASan/UBSan) | passed |
| `tests/sftp_rekey_test.c` (plain + ASan/UBSan + 5x repeat) | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 sshd, 5 checks) | passed |

### Still open (PLAN items 3 and 7 wording)
- Item 3: `ssh_kex()` does not literally call `ssh_rekey()`; it performs the
  initial exchange and derives A–F inline (sets `session_id = H`). Functionally
  equivalent; refactoring was not done.
- Item 7: the sshd loopback still does **not** force a mid-session rekey
  (`RekeyLimit`); rekey coverage is the C unit test above.

---

## 2027-01-02 (later) — Forced-Rekey Integration Test Added; Two More Rekey Bugs Found & Fixed

### New test: forced mid-session rekey against real OpenSSH `sshd` (PLAN item 7)
- `tests/sftp_integration.py` now logs in to the long-running `sshd` on
  `127.0.0.1:2222` (`rekey` / `rekey-test-only`, `RekeyLimit 16K`), uploads a
  deterministic 1 MiB payload to `/share/rekey.bin`, and compares the file
  byte-for-byte via its host-side mirror `/tmp/rekey-share/rekey.bin`
  (stale mirror removed before upload). The 16 KiB rekey limit forces the
  server to initiate ~64 rekeys during the transfer.
- The test is skipped if nothing is listening on port 2222; no download
  function was added to `sftp.c`.
- Result: **passed** —
  `ok  forced_rekey: 1 MiB uploaded via SHA256:1iKfrK+adnzLH7Y+W7Nrhkz4mE5LYmTAQopiqwNIPY0 (RekeyLimit 16K), byte-identical read-back`
- Full `python3 tests/sftp_integration.py` run (ASan/UBSan harness): **all 6
  checks passed** — `ecdsa_etm`, `rsa256_std`, `rsa512_etm`,
  `multi_client_order`, `bad_fp`, `forced_rekey`.

### Bugs found by the new test (both fixed)
1. **Server KEXINIT length hardcoded to 4096 on mid-session rekey**: the
   provided-KEXINIT branch in `ssh_rekey()` set `plen = 4096` instead of the
   actual payload length, corrupting the exchange hash and failing with
   `ECDSA host-key signature verification failed`. Fixed by passing the real
   payload length from `ssh_recv_app_pkt()` into `ssh_rekey()`.
2. **Key derivation used `H` instead of `session_id`**: `sftp_derive_hash()`
   hashed `K || H || letter || H`, which is only correct on the initial KEX
   (`H == session_id`). RFC 4253 §7.2 requires the original session identifier,
   so post-NEWKEYS traffic failed MAC verification (`SSH MAC verification
   failed`). `sftp_derive_hash()` now takes both `H` and `session_id`; the
   initial `ssh_kex()`, rekey path, `tests/sftp_test.c` vectors, and the
   `tests/sftp_rekey_test.c` mock server were updated accordingly.

### Regression run after the fixes
| Test | Status |
|------|--------|
| `tests/sftp_test.c` (`-Wall -Wextra`, plain) | passed |
| `tests/sftp_rekey_test.c` (`-Wall -Wextra`, plain) | passed |
| `tests/sftp_integration.py` (OpenSSH 10.6p2 sshd, ASan/UBSan, 6 checks incl. `forced_rekey`) | passed |

### PLAN status
- Item 7 is now **complete**: real `sshd` forced-rekey interop verified
  end-to-end in addition to the unit test.
- Item 3 deviation remains as noted above (`ssh_kex()` derives inline rather
  than calling `ssh_rekey()`; functionally equivalent).

---

## 2027-01-02 (final) — PS5 ELF Cross-compiled; Full Host Test Re-run

All work on the SFTP backup target is complete; this run produces the payload
ELF for real PS5 hardware testing.

### PS5 Payload ELF Build
- `make clean && make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` → `garlic-savemgr.elf`
  (v2.0.20, prospero-clang, **exit=0**).
- `make clean` run first so BearSSL is rebuilt with `prospero-clang` (the on-disk
  `build/libbearssl.a` was a host x86-64 archive — the known ABI-mismatch gotcha).
- One pre-existing benign warning: `variable 'g_lnc_saw_title' set but not used`
  (`src/main.c:4055`). No new warnings.

### C Unit Tests (All Passed, re-run from clean state)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` (+ `src/CMP/metadata_layout.c`) | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` (`-DGS_FOLDER=/tmp/gs_test`) | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, host-built BearSSL) | passed |
| `tests/sftp_rekey_test.c` (`-Wall -Wextra`) | passed |

Note: `build/libbearssl.a` is now a **PS5** archive after the cross-build; host
SFTP tests were linked against a separately built host BearSSL
(`/tmp/libbearssl-host.a`).

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/stale_mount.py` | passed |
| `tests/decrypted_export.py` | passed |
| `tests/sftp_integration.py` (OpenSSH sshd loopback, all 6 checks incl. `forced_rekey` @ RekeyLimit 16K) | passed |

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid.

### UI Tests (Playwright)
- **53/53 passed (19.1s)** — includes SFTP settings/fingerprint/host-key-reset,
  merged FTP/SFTP card, and progress-label tests.

### PS5 Hardware Validation
- **Passed** — the v2.0.20 ELF built above was loaded on a real PS5 and the
  SFTP backup target worked end-to-end (connect/test, backup round-trip,
  host-key TOFU).

### Summary
- PS5 ELF cross-compiled successfully; all host C, Python, sshd-loopback, i18n,
  and Playwright tests pass.
- Real PS5 hardware validation **passed** — the SFTP backup target is complete
  and verified on console hardware.

---

## 2027-01-02 — Phase 2 SMB/NAS Backup Target (feat/smb-nas-target)

SMB2/3 client rewritten protocol-correct, integrated into `main.c`/UI/i18n, and
verified on the host (Samba Docker loopback + mocked UI). PS5 ELF cross-compiles;
real PS5/NAS hardware validation is pending.

### SMB Protocol / Codec Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/smb_test.c` (`-Wall -Wextra -Werror`, existing codec vectors + UTF-8/UTF-16 CJK/surrogate/error + path-normalization tests) | passed |
| `tests/smb_integration.py` (Samba `dperson/samba` Docker on a random `127.0.0.1` port via `-DSMB_PORT`, ASan/UBSan) | passed (6/6 checks) |

Samba loopback checks:
- `user_share`: NTLMv2 auth, `mkdirs` (idempotent), 0 B / 100 B / 5 MiB puts,
  overwrite/truncate, Unicode filename, 1.5 MiB `put_fd`, directory/root JSON
  listings, traversal/missing-list/tiny-buffer errors, byte-identical host read-back.
- `guest_share`: anonymous session with empty user/pass.
- `guest_fallback`: wrong password retried once as guest on a fresh connection.
- `bad_share`: clear `bad-network-name` rejection.
- `missing_host`: clear config error.
- `closed_port`: clear connect error.

### C Unit Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/backup_retention_test.c` | passed |
| `tests/file_copy_test.c` | passed |
| `tests/json_escape_test.c` | passed |
| `tests/json_file_list_test.c` | passed |
| `tests/url_query_test.c` | passed |
| `tests/chives_zip_test.c` (+ `src/CMP/metadata_layout.c`) | passed |
| `tests/second_layer_test.c` | passed |
| `tests/garlicsaves_test.c` (`-DGS_FOLDER=/tmp/gs_test`) | passed |
| `tests/sftp_test.c` (`-Wall -Wextra`, host-built BearSSL) | passed |
| `tests/sftp_rekey_test.c` (`-Wall -Wextra`) | passed |
| `tests/smb_test.c` (`-Wall -Wextra -Werror`, host-built BearSSL) | passed |

### Python Tests (All Passed)
| Test | Status |
|------|--------|
| `tests/mounted_zip.py` | passed |
| `tests/stale_mount.py` | passed |
| `tests/decrypted_export.py` | passed |
| `tests/sftp_integration.py` (OpenSSH sshd loopback, all 6 checks incl. `forced_rekey`) | passed |
| `tests/smb_integration.py` (Samba Docker loopback, ASan/UBSan) | passed |

### i18n Syntax Check
- `node --check src/i18n/*.js`: all 15 locale files valid; each gained 10 SMB
  keys (`cloud.smb_failed`, `cloud.smb_fields_required`, `cloud.smb_login_ok`,
  `cloud.smb_ok`, `cloud.smb_stage_connect`, `cloud.smb_target_disabled`,
  `cloud.target_smb`, `settings.share`, `settings.smb_guest_help`,
  `settings.test_smb`) and updated destination/keep-last help copy.

### UI Tests (Playwright)
- **56/56 passed (19.9s)** — includes new SMB settings save (guest credentials,
  empty user/pass), Test SMB success, separate SMB destination card
  visibility/save independence from the merged FTP/SFTP card, SMB
  test-failure/progress-label/config-error mappings.

### PS5 Payload ELF Build
- `make clean && make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` → `garlic-savemgr.elf`
  (v2.0.20, prospero-clang, **exit=0**, 2.8 MB).
- `make clean` run first so BearSSL was rebuilt with `prospero-clang` (the
  on-disk `build/libbearssl.a` was a host x86-64 archive).
- Only pre-existing warning: `variable 'g_lnc_saw_title' set but not used`
  (`src/main.c:4141`). No new warnings; `src/CMP/smb.c` compiles clean.
- Note: `build/libbearssl.a` is now a **PS5** archive after this cross-build;
  host tests linking BearSSL need it rebuilt for the host first (or link a
  separately built host archive).

### SMB Limitations (documented in `src/CMP/smb.h` and `AGENTS.md`)
- Dialect negotiation offers `{0x0300, 0x0210, 0x0202}`; SMB 3.1.1 is not
  advertised because preauth integrity contexts are unsupported.
- Servers that require SMB2 signing are rejected with a clear error; unsigned
  sessions on trusted LANs are the supported mode (same trust model as FTP/SFTP).
- Password NTLMv2 only (public-key/Kerberos not supported); guest/anonymous
  fallback is supported.
- Writes use credit-charged `SMB2_WRITE` command 9 with a 1 MiB maximum chunk.

### Summary
- All host C, Python, Samba-Docker SMB interop, OpenSSH sshd SFTP interop,
  i18n, and Playwright tests pass.
- PS5 ELF cross-compiled successfully.
- **Pending:** real PS5 hardware validation against a real SMB/NAS share
  (connect/test, manual + auto title backup upload, multi-target backup alongside
  SFTP/Drive).

---

## 2027-01-02 (later) — Real PS5 Test Found SMB Write `STATUS_PENDING` Bug

### Hardware finding
- On a real PS5, `Test SMB` and several backups succeeded, but 3 of 6 bulk
  backups (PPSA04027 285 MB, PPSA26344 57 MB, PPSA28038 85 MB) failed with:
  `Bulk item failed: smb: SMB write failed (error 0x00000103)`.
- `0x00000103` is `STATUS_PENDING`, not a terminal error. The NAS was accepting
  a write asynchronously and returning an interim `STATUS_PENDING` response
  (with `SMB2_FLAGS_ASYNC_COMMAND`) before the final write response for the
  same `MessageId`.
- `smb_request()` treated the interim response as a failed write. Worse, the
  next SMB request then read the pending write's final response, desynchronising
  the response stream. The partial ZIP files left on the share explain why
  files were still visible but could be incomplete/corrupt.

### Fix (`src/CMP/smb.c`)
- `smb_request()` now loops after an interim `STATUS_PENDING` response, waiting
  for the final response with the same `MessageId` and command, and rejects
  unexpected response `MessageId`s to surface desync early. Added `"pending"`
  to `smb_status_name()`.
- No UI/config changes needed; failed/partial files from earlier runs will be
  overwritten (truncated) on the next backup attempt.

### Regression test (`tests/smb_pending_test.c`)
- Includes `src/CMP/smb.c` directly and drives the static `smb_request()`
  against a mock socketpair server that sends **two** async `STATUS_PENDING`
  responses (with the async flag) before the final `STATUS_SUCCESS` write
  response. Verifies the final body/count, status, command, `MessageId`, and
  credit-charge increment.
- Result: **passed** plain and under ASan/UBSan.

### Re-run after fix (host)
| Test | Status |
|------|--------|
| `tests/smb_pending_test.c` (`-Wall -Wextra -Werror`, plain + ASan/UBSan) | passed |
| `tests/smb_test.c` (`-Wall -Wextra -Werror`) | passed |
| `tests/smb_integration.py` (Samba Docker loopback, ASan/UBSan, 6 checks) | passed |

### PS5 ELF Rebuild
- `make PS5_PAYLOAD_SDK=/opt/ps5-payload-sdk` → `garlic-savemgr.elf` (v2.0.20,
  **exit=0**, 2.7 MB, SHA-256
  `e96f757ab5009bf752ce6c8262c2a9e4cba1fd45c7392068ecc420f2c8e23cfe`).
- Only the pre-existing `g_lnc_saw_title` warning.
- Pending: re-test the three previously failed titles on the PS5/NAS and verify
  the resulting ZIPs are complete/restorable.

---

## 2027-01-02 (final) — Real PS5 Re-test Passed After `STATUS_PENDING` Fix

- The rebuilt ELF (`e96f757...`) was loaded on the real PS5 and tested against the
  same SMB/NAS target:
  - `SMB login and share connect OK`
  - Cloud settings saved.
  - Bulk queue of 6 titles: **6 ok, 0 failed** — PPSA01325, PPSA01970,
    PPSA04027 (previously failed), PPSA20396, PPSA26344 (previously failed),
    PPSA28038 (previously failed), completing in ~1m41s total.
- The previously failing 57–285 MB uploads now complete without
  `0x00000103`/`STATUS_PENDING` errors.
- ZIP restore/integrity from the NAS was not explicitly re-verified in this run,
  only upload completion.
- SMB/NAS backup target hardware validation is now **passed**.
