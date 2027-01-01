# PLAN — SFTP rekey support (feat/sftp-backup-target)

## Problem
PR reviewer concern: `src/CMP/sftp.h` documents "no rekey". OpenSSH rekeys after
~1 GiB of data or time limits; large backups could fail mid-upload.

## Current state
- `src/CMP/sftp.c` has one-shot `ssh_kex()` — full X25519 KEX, host-key verify,
  NEWKEYS, key derivation.
- `ssh_recv_app_pkt()` handles IGNORE/DEBUG/DISCONNECT/GLOBAL_REQUEST but drops
  SSH_MSG_KEXINIT silently.
- `ssh_send_pkt()`/`ssh_recv_pkt()` use `s->ctr_c2s`/`s->ctr_s2c` and MAC keys
  derived in `ssh_kex()` — those are the fields a rekey must overwrite.

## Checklist
1. [x] Add SSH_MSG_KEXINIT handling in `ssh_handle_transport_msg()`:
   return a new sentinel (2) so the caller can trigger a rekey exchange.
2. [x] Extract the KEXINIT send + parse + ECDH + NEWKEYS + derive-ABCD-EF
   body of `ssh_kex()` into `ssh_rekey()` (same X25519 exchange, same key
   derivation; session_id is already set from the first KEX so it is reused).
3. [x] `ssh_kex()` becomes: initial exchange (same as now, no rekey guard),
   then call `ssh_rekey()` for the key setup.
4. [x] In `ssh_recv_app_pkt()`, on KEXINIT sentinel: call `ssh_rekey()` and
   continue the loop (rekey can happen at any read point).
5. [x] Add a host unit test: encode two KEXINITs, run `ssh_rekey()` twice,
   verify different keys are derived (no crash, correct session_id reuse).
6. [x] Update `src/CMP/sftp.h` contract comment: rekey supported.
7. [x] Run `tests/sftp_test.c` and `tests/sftp_integration.py` (sshd loopback
   with a forced rekey via `KexAlgorithm` or `RekeyLimit` if available).
8. [x] Update `TEST_RESULTS.md` and commit.