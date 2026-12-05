# Utility box, batch 3: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the third batch of utilities: `httptrace`, `firewallmatrix`, `certexpiry`,
`keystore`, `vntext` and `snapshot` (network team hand-offs, certificates, Vietnamese text).

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block, as in
batches 1 and 2. No change to `debox_kit`, the block or debox.

**Tech Stack:** Python 3.12; stdlib for `httptrace`, `firewallmatrix`, `vntext` and `snapshot`;
`cryptography` for `certexpiry` and `keystore`; `psutil` (optional facts) for `snapshot`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md` (batch order from the list doc).

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds (Python 3.12 only, one `.env`
  prefix, empty or `<placeholder>` values, lazy `need(...)`, exit codes 0/1/2/3/4/130, the
  `kit-utility-report` v1 JSON, no secret in any output).
- Outputs are never written over without `--force`, and are written atomically.

## Design decisions (A/B)

- **keystore JKS.** A: the `pyjks` package. B: read and write JKS in the script. `pyjks` needs
  `twofish`, a C extension with no wheels for Python 3.12, so `kit fetch --mode package` could not
  bundle it. JKS is a short, documented format (SHA-1 integrity, the Sun key protector), so
  **B chosen**: trusted certificates and private keys, read and write; JCEKS is refused.
- **vntext tables.** The TCVN3 (ABC) and VNI-Windows tables come from UniKey's VnConv
  (`ukengine/data.cpp`), the converter most Vietnamese users already trust. TCVN3 has one code
  for a toned lower- and upper-case letter (the font decides), so toned letters come out lower
  case; plain `Ă Â Ê Ô Ơ Ư Đ` keep their case.
- **httptrace timing.** A: `urllib` with hooks. B: our own socket, TLS and HTTP/1.1 request,
  so DNS, connect, proxy CONNECT, TLS and first byte are each timed. **B chosen.**

## Review Focus

1. A proxy that refuses CONNECT (407) or an HTTPS site behind `NO_PROXY`: `httptrace` says which
   path it took and exits 3 `PROXY_REFUSED`. Test in Task 1.
2. A CSV from the network team with odd headers (`Destination IP`, `Port(s)`, ranges `8080-8082`):
   `firewallmatrix` reads it and writes one result row per port. Test in Task 2.
3. A PFX or JKS with the wrong password: exit 3 `BAD_PASSWORD`, never a traceback. Test in Task 4.
4. Text that is already Unicode passed to `vntext`: left unchanged (detected as `unicode`). Test
   in Task 5.
5. `snapshot` never puts a password from the environment or a log line into the zip. Test in
   Task 6.

---

### Task 1: httptrace (check, stdlib)

- [x] Tests: local HTTP server; timings present and ordered; redirect chain followed and listed;
  4xx/5xx → exit 1 `HTTP_ERROR`; HTTPS with a test CA; proxy CONNECT refused → 3; secret
  header value scrubbed; DNS failure → 1 `DNS_FAILED`.
- [x] Implement `httptrace.py`.

### Task 2: firewallmatrix (check, stdlib)

- [x] Tests: header aliases, port lists and ranges, `expect` column (open/closed), output CSV with
  source host and IP, exit 1 `FAILED_ROWS`, missing file → 2, overwrite refused without `--force`.
- [x] Implement `firewallmatrix.py`.

### Task 3: certexpiry (check, cryptography)

- [x] Tests: cert files and folders (PEM bundle, DER), endpoints via a local TLS server, days
  threshold, expired → exit 1, unreachable endpoint listed as error.
- [x] Implement `certexpiry.py`.

### Task 4: keystore (oneshot, cryptography)

- [x] Tests: `show` for PEM, DER, PFX and JKS; `convert` PFX↔JKS↔PEM round trips; `truststore`
  from a chain; wrong password → 3; JKS written here opens with our reader (and Java's
  `keytool` in CI).
- [x] Implement `keystore.py`.

### Task 5: vntext (oneshot, stdlib)

- [x] Tests: TCVN3 and VNI known words, auto detection, Unicode left alone, NFC/NFD, `--strip`
  (đ → d), file in/out, mojibake (VNI read as cp1252 inside a UTF-8 file).
- [x] Implement `vntext.py`.

### Task 6: snapshot (oneshot, stdlib + psutil)

- [x] Tests: zip contents (facts, env, checks, logs), secrets in env and logs scrubbed, log tail
  length, missing log glob warned, output refused without `--force`.
- [x] Implement `snapshot.py`.

### Task 7: Docs and checks

- [x] Notes in `template/readme_notes.py`, regenerate READMEs, rows in `toolkit/README.md`.
- [x] Root and toolkit checks from `AGENTS.md` pass.
