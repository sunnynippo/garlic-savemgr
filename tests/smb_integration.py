#!/usr/bin/env python3
"""Real loopback interop test for src/CMP/smb.c against Samba in Docker.

Starts a temporary dperson/samba container (published on a random loopback
port; the harness is compiled with -DSMB_PORT=<port>), mounts two host
directories as shares, and verifies:

  * password auth (NTLMv2/SPNEGO), mkdirs (including idempotence)
  * put of 0B / 100B / 5 MiB files, overwrite/truncate, UTF-8/UTF-16 names
  * put_fd streaming (1.5 MiB) and byte-identical host-side read-back
  * QUERY_DIRECTORY listing JSON (root and nested dir, escaping/unicode)
  * guest share with empty credentials and bad-password guest fallback
  * error paths: bad share, missing host/share, closed port, traversal, list
    of a missing directory
  * ASan/UBSan clean run (detect_leaks=1)

Skipped with exit 0 when docker is unavailable. Requires the Samba image
(docker pulls dperson/samba if missing).
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HARNESS_C = r"""
#include "smb.h"
#include "gdrive_direct.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

int gdrive_host_tcp_connect(const char *host, int port, char *err, size_t err_sz) {
    struct addrinfo hints = {0}, *res = NULL;
    char pbuf[16];
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    snprintf(pbuf, sizeof(pbuf), "%d", port);
    if (getaddrinfo(host, pbuf, &hints, &res) != 0 || !res) {
        snprintf(err, err_sz, "resolve %s failed", host);
        return -1;
    }
    int fd = -1;
    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    if (fd < 0) {
        snprintf(err, err_sz, "connect %s:%d failed: %s", host, port, strerror(errno));
        return -1;
    }
    return fd;
}

static size_t fill_pattern(unsigned char *buf, size_t n, unsigned mul, unsigned add) {
    for (size_t i = 0; i < n; i++)
        buf[i] = (unsigned char)((i * mul + (i >> 8) * 3 + add) & 0xffu);
    return n;
}

static int write_all_fd(int fd, const void *buf, size_t n) {
    const unsigned char *p = buf;
    while (n) {
        ssize_t w = write(fd, p, n);
        if (w <= 0) return -1;
        p += w;
        n -= (size_t)w;
    }
    return 0;
}

static int fail(const char *stage, const char *err) {
    printf("ERR %s: %s\n", stage, err);
    return 1;
}

int main(int argc, char **argv) {
    if (argc < 6) {
        fprintf(stderr, "usage: %s host user pass share mode\n", argv[0]);
        return 2;
    }
    smb_config_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    snprintf(cfg.host, sizeof(cfg.host), "%s", argv[1]);
    snprintf(cfg.user, sizeof(cfg.user), "%s", argv[2]);
    snprintf(cfg.pass, sizeof(cfg.pass), "%s", argv[3]);
    snprintf(cfg.share, sizeof(cfg.share), "%s", argv[4]);
    const char *mode = argv[5];
    char err[512] = {0};

    if (strcmp(mode, "fail") == 0) {
        smb_session_t *s = smb_open(&cfg, err, sizeof(err));
        if (s) {
            smb_close(s);
            printf("FAIL_UNEXPECTED open succeeded\n");
            return 1;
        }
        printf("FAIL_OK %s\n", err);
        return 0;
    }

    smb_session_t *s = smb_open(&cfg, err, sizeof(err));
    if (!s) return fail("open", err);

    if (strcmp(mode, "guest") == 0) {
        const char *base = "/saves/guest";
        if (smb_mkdirs(s, base, err, sizeof(err)) < 0) {
            smb_close(s);
            return fail("guest mkdirs", err);
        }
        unsigned char data[64];
        fill_pattern(data, sizeof(data), 11, 7);
        char path[256];
        snprintf(path, sizeof(path), "%s/hello.txt", base);
        if (smb_put(s, path, (const char *)data, sizeof(data), err, sizeof(err)) < 0) {
            smb_close(s);
            return fail("guest put", err);
        }
        char list[4096];
        if (smb_list(s, base, list, sizeof(list), err, sizeof(err)) < 0) {
            smb_close(s);
            return fail("guest list", err);
        }
        smb_close(s);
        printf("GUEST_OK %s\n", list);
        return 0;
    }

    const char *base = "/saves/PPSA12345/user1";
    if (smb_mkdirs(s, base, err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("mkdirs", err);
    }
    if (smb_mkdirs(s, base, err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("mkdirs idempotent", err);
    }

    /* 0-byte file. */
    char path[512];
    snprintf(path, sizeof(path), "%s/empty.bin", base);
    if (smb_put(s, path, "", 0, err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("put empty", err);
    }

    /* 100-byte file. */
    unsigned char small[100];
    fill_pattern(small, sizeof(small), 7, 3);
    snprintf(path, sizeof(path), "%s/small.bin", base);
    if (smb_put(s, path, (const char *)small, sizeof(small), err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("put small", err);
    }

    /* 5 MiB file (multiple writes, credit charge > 1). */
    const size_t big_sz = 5u * 1024u * 1024u;
    unsigned char *big = malloc(big_sz);
    if (!big) return fail("malloc", "out of memory");
    fill_pattern(big, big_sz, 31, 13);
    snprintf(path, sizeof(path), "%s/big.bin", base);
    if (smb_put(s, path, (const char *)big, big_sz, err, sizeof(err)) < 0) {
        free(big);
        smb_close(s);
        return fail("put big", err);
    }
    free(big);

    /* Overwrite/truncate small.bin to 17 bytes. */
    unsigned char over[17];
    fill_pattern(over, sizeof(over), 13, 5);
    snprintf(path, sizeof(path), "%s/small.bin", base);
    if (smb_put(s, path, (const char *)over, sizeof(over), err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("overwrite small", err);
    }

    /* UTF-8 filename requiring UTF-16 surrogate/CJK round-trip. */
    const char *uname = "caf\xC3\xA9 \xE6\x97\xA5\xE6\x9C\xAC.txt";
    unsigned char uni[42];
    fill_pattern(uni, sizeof(uni), 19, 29);
    snprintf(path, sizeof(path), "%s/%s", base, uname);
    if (smb_put(s, path, (const char *)uni, sizeof(uni), err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("put unicode", err);
    }

    /* put_fd: stream 1.5 MiB from a regular file descriptor. */
    const size_t stream_sz = 1536u * 1024u;
    unsigned char *stream = malloc(stream_sz);
    if (!stream) return fail("malloc", "out of memory");
    fill_pattern(stream, stream_sz, 17, 23);
    char tmpl[] = "/tmp/opencode-smbtest-XXXXXX";
    int tfd = mkstemp(tmpl);
    if (tfd < 0) {
        free(stream);
        smb_close(s);
        return fail("mkstemp", strerror(errno));
    }
    if (write_all_fd(tfd, stream, stream_sz) < 0) {
        close(tfd); unlink(tmpl); free(stream); smb_close(s);
        return fail("write temp", strerror(errno));
    }
    close(tfd);
    int rfd = open(tmpl, O_RDONLY);
    if (rfd < 0) {
        unlink(tmpl); free(stream); smb_close(s);
        return fail("open temp", strerror(errno));
    }
    snprintf(path, sizeof(path), "%s/stream.bin", base);
    if (smb_put_fd(s, path, rfd, err, sizeof(err)) < 0) {
        close(rfd); unlink(tmpl); free(stream); smb_close(s);
        return fail("put_fd", err);
    }
    close(rfd);
    unlink(tmpl);
    free(stream);

    /* List nested directory and root. */
    char list[65536];
    if (smb_list(s, base, list, sizeof(list), err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("list base", err);
    }
    printf("LIST %s\n", list);
    char root[16384];
    if (smb_list(s, "/", root, sizeof(root), err, sizeof(err)) < 0) {
        smb_close(s);
        return fail("list root", err);
    }
    printf("ROOT %s\n", root);

    /* Error paths: traversal rejected, missing directory listing fails. */
    if (smb_put(s, "/saves/../escape.txt", "x", 1, err, sizeof(err)) == 0)
        return fail("traversal", "unexpectedly succeeded");
    printf("TRAVERSAL_OK %s\n", err);
    if (smb_list(s, "/saves/no-such-dir-xyz", list, sizeof(list), err, sizeof(err)) == 0)
        return fail("missing list", "unexpectedly succeeded");
    printf("MISSING_OK %s\n", err);

    /* Small output buffer must fail cleanly (no truncation crash). */
    char tiny[32];
    if (smb_list(s, base, tiny, sizeof(tiny), err, sizeof(err)) == 0)
        return fail("tiny list", "unexpectedly succeeded");
    printf("TINY_OK %s\n", err);

    smb_close(s);
    printf("ALL_OK\n");
    return 0;
}
"""


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, timeout=15.0):
    end = time.time() + timeout
    while time.time() < end:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                return True
        except OSError:
            time.sleep(0.1)
    return False


def compile_harness(root, tmpdir, cpath, port, name):
    out = os.path.join(tmpdir, name)
    subprocess.check_call([
        "cc", "-D_DEFAULT_SOURCE", "-std=gnu11", "-g",
        "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
        f"-DSMB_PORT={port}",
        "-I" + os.path.join(root, "src"),
        "-I" + os.path.join(root, "src", "CMP"),
        "-I" + os.path.join(root, "third_party", "bearssl", "inc"),
        cpath,
        os.path.join(root, "src", "CMP", "smb.c"),
        os.path.join(root, "build", "libbearssl.a"),
        "-o", out,
    ])
    return out


def run_harness(harness, args, env=None, timeout=120):
    e = os.environ.copy()
    e["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=1"
    e["UBSAN_OPTIONS"] = "halt_on_error=1"
    if env:
        e.update(env)
    res = subprocess.run([harness] + args, capture_output=True, text=True,
                         timeout=timeout, env=e)
    if res.returncode != 0:
        raise AssertionError(
            f"harness {' '.join(args)} failed rc={res.returncode}:\n"
            f"stdout: {res.stdout}\nstderr: {res.stderr}")
    if "ERROR: AddressSanitizer" in res.stderr or "runtime error:" in res.stderr:
        raise AssertionError(f"sanitizer finding:\n{res.stderr}")
    return res.stdout


def parse_prefixed_json(out, prefix):
    for line in out.splitlines():
        if line.startswith(prefix + " "):
            return json.loads(line[len(prefix) + 1:])
    raise AssertionError(f"no {prefix} line in output:\n{out}")


def pattern(n, mul, add):
    return bytes(((i * mul + (i >> 8) * 3 + add) & 0xFF) for i in range(n))


def check_file(path, expected):
    with open(path, "rb") as f:
        data = f.read()
    if data != expected:
        raise AssertionError(
            f"{path}: content mismatch (got {len(data)} bytes, expected {len(expected)})")


def main():
    if not shutil.which("docker"):
        print("skip: docker not available")
        return 0
    probe = subprocess.run(["docker", "info"], capture_output=True)
    if probe.returncode != 0:
        print("skip: docker daemon not reachable")
        return 0

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    port = free_port()
    closed_port = free_port()
    container = f"garlic-smb-test-{os.getpid()}"

    with tempfile.TemporaryDirectory() as tmpdir:
        share_dir = os.path.join(tmpdir, "share")
        guest_dir = os.path.join(tmpdir, "guest")
        os.makedirs(share_dir)
        os.makedirs(guest_dir)
        os.chmod(tmpdir, 0o777)
        os.chmod(share_dir, 0o777)
        os.chmod(guest_dir, 0o777)

        started = False
        try:
            run = subprocess.run([
                "docker", "run", "-d", "--name", container,
                "-p", f"127.0.0.1:{port}:445",
                "-v", f"{share_dir}:/share",
                "-v", f"{guest_dir}:/guest",
                "dperson/samba", "-p",
                "-u", "garlic;garlicpass",
                "-s", "backups;/share;yes;no;no;garlic",
                "-s", "guestshare;/guest;yes;no;yes;all",
            ], capture_output=True, text=True, timeout=180)
            if run.returncode != 0:
                raise AssertionError(f"docker run failed: {run.stderr.strip()}")
            started = True
            if not wait_port(port):
                logs = subprocess.run(["docker", "logs", container],
                                      capture_output=True, text=True).stderr
                raise AssertionError(f"Samba did not start on port {port}:\n{logs}")
            time.sleep(1.5)  # let smbd finish initialization

            cpath = os.path.join(tmpdir, "harness.c")
            with open(cpath, "w") as f:
                f.write(HARNESS_C)
            harness = compile_harness(root, tmpdir, cpath, port, "harness")
            badport = compile_harness(root, tmpdir, cpath, closed_port, "badport")

            # Authenticated user share: full workflow.
            out = run_harness(harness, ["127.0.0.1", "garlic", "garlicpass", "backups", "full"])
            assert "ALL_OK" in out, out
            assert "TRAVERSAL_OK" in out and "MISSING_OK" in out and "TINY_OK" in out, out
            listing = parse_prefixed_json(out, "LIST")
            by_name = {e["name"]: e for e in listing}
            expected_names = {"empty.bin", "small.bin", "big.bin", "stream.bin",
                              "caf\u00e9 \u65e5\u672c.txt"}
            assert set(by_name) == expected_names, f"list mismatch: {sorted(by_name)}"
            assert by_name["empty.bin"]["size"] == 0 and not by_name["empty.bin"]["dir"]
            assert by_name["small.bin"]["size"] == 17
            assert by_name["big.bin"]["size"] == 5 * 1024 * 1024
            assert by_name["stream.bin"]["size"] == 1536 * 1024
            assert by_name["caf\u00e9 \u65e5\u672c.txt"]["size"] == 42
            assert all(e["dir"] is False for e in listing)
            root_list = parse_prefixed_json(out, "ROOT")
            assert any(e["name"] == "saves" and e["dir"] for e in root_list), root_list

            # Host-side byte-for-byte verification through the bind mounts.
            base_dir = os.path.join(share_dir, "saves", "PPSA12345", "user1")
            check_file(os.path.join(base_dir, "empty.bin"), b"")
            check_file(os.path.join(base_dir, "small.bin"), pattern(17, 13, 5))
            check_file(os.path.join(base_dir, "big.bin"), pattern(5 * 1024 * 1024, 31, 13))
            check_file(os.path.join(base_dir, "stream.bin"), pattern(1536 * 1024, 17, 23))
            check_file(os.path.join(base_dir, "caf\u00e9 \u65e5\u672c.txt"),
                       pattern(42, 19, 29))
            print("ok  user_share: auth/mkdirs/put/overwrite/unicode/put_fd/list verified")

            # Anonymous guest share.
            out = run_harness(harness, ["127.0.0.1", "", "", "guestshare", "guest"])
            assert "GUEST_OK" in out, out
            guest_listing = json.loads(out.split("GUEST_OK ", 1)[1].strip())
            assert any(e["name"] == "hello.txt" and e["size"] == 64
                       for e in guest_listing), guest_listing
            check_file(os.path.join(guest_dir, "saves", "guest", "hello.txt"),
                       pattern(64, 11, 7))
            print("ok  guest_share: anonymous session verified")

            # Wrong password on a guest-readable share: must retry as guest.
            out = run_harness(harness, ["127.0.0.1", "garlic", "wrongpass",
                                        "guestshare", "guest"])
            assert "GUEST_OK" in out, out
            print("ok  guest_fallback: wrong password retried as guest")

            # Error paths.
            out = run_harness(harness, ["127.0.0.1", "garlic", "garlicpass",
                                        "nosuchshare", "fail"])
            assert "bad-network-name" in out, out
            print("ok  bad_share: rejected with bad-network-name")

            out = run_harness(harness, ["", "garlic", "garlicpass", "backups", "fail"])
            assert "SMB host and share are required" in out, out
            print("ok  missing_host: rejected with clear config error")

            out = run_harness(badport, ["127.0.0.1", "garlic", "garlicpass",
                                        "backups", "fail"])
            assert "connect" in out.lower(), out
            print("ok  closed_port: rejected with connect error")

            print("smb_integration (Samba): all checks passed")
        finally:
            if started:
                # Samba-created files/dirs may be owned by the container uid;
                # let the container remove them before host temp cleanup.
                subprocess.run(["docker", "exec", container, "sh", "-c",
                                "rm -rf /share/* /guest/*"],
                               capture_output=True)
                subprocess.run(["docker", "rm", "-f", container],
                               capture_output=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
