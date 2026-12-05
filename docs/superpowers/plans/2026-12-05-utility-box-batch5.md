# Utility box, batch 5: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the rest of the security group: `oauthtoken`, `kerberoscheck`, `secretscan`,
`hashverify`, `passgen`, `filecrypt` and `samldecode`.

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block, as in
batches 1 to 4. No change to `debox_kit`, the block or debox.

**Tech Stack:** Python 3.12; stdlib for all but `filecrypt` (`cryptography`) and
`kerberoscheck` (`dnspython` for KDC discovery, plus the system's Kerberos commands).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds (Python 3.12 only, one `.env`
  prefix, empty or `<placeholder>` values, lazy `need(...)`, exit codes 0/1/2/3/4/130, the
  `kit-utility-report` v1 JSON, no secret in any output).
- Secrets (client secrets, passwords, tokens, passphrases) come from `.env` or a prompt, never
  from the command line, and never appear in output unless the user asks for them
  (`oauthtoken --show-token`, `passgen`, whose output is the secret).
- Outputs are never written over without `--force`, and are written atomically.

## Design decisions (A/B)

- **kerberoscheck.** A: the `gssapi` package (needs MIT Kerberos headers to build, no Windows
  wheels). B: the system's `kinit`, `klist` and `kvno` (MIT or Heimdal; Windows has `klist`), plus
  our own KDC discovery (krb5.conf or DNS SRV) and TCP 88 check. **B chosen.** `kinit` runs
  against a temporary credential cache so the user's own tickets are never touched.
- **filecrypt format.** A: one AES-GCM block (whole file in memory). B: chunked AES-256-GCM
  (1 MiB segments, nonce = random prefix + counter, last-segment flag in the associated data,
  as in the STREAM construction), key from scrypt. **B chosen**: large files work and
  truncation or reordering is detected.
- **samldecode XML.** The standard library parser with any `DOCTYPE` refused, so entity
  tricks cannot work. Signatures are reported as present or absent, not verified (that needs
  the IdP certificate and XML canonicalisation; out of scope, and said in the output).
- **passgen passphrases.** No word list ships (the EFF list would add 1,300 lines to the
  script); words are built from consonant-vowel syllables, and the entropy is stated.

## Review Focus

1. A token endpoint that answers 401 `invalid_client`: `oauthtoken` exits 3 `REFUSED` and the
   client secret is not in any output. Test in Task 1.
2. `secretscan` on a repository with a `.git` folder and binary files: binaries skipped, `.git`
   skipped unless `--history`, every finding masked. Test in Task 3.
3. A manifest written on Windows (`*` binary markers, CRLF, backslashes) checked on Linux:
   `hashverify` reads it. Test in Task 4.
4. A truncated or edited `.kfc` file: `filecrypt` refuses with exit 1 `DAMAGED`, and a wrong
   passphrase exits 3 `BAD_PASSPHRASE`; no partial output is left. Test in Task 6.
5. A SAML response from an HTTP-Redirect URL (deflated, URL-encoded): `samldecode` decodes it;
   one with a `DOCTYPE` is refused. Test in Task 7.

---

### Task 1: oauthtoken (check, stdlib)

- [ ] Tests (local fake token server): client credentials (basic and post auth), password
  grant, OIDC discovery from an issuer, device flow with pending then success, claims of a JWT
  access token shown, opaque token handled, `--show-token`, 401 → 3, `invalid_scope` → 1,
  secret and token scrubbed.
- [ ] Implement `oauthtoken.py`.

### Task 2: kerberoscheck (check, system commands)

- [ ] Tests (fake commands and DNS): realm and KDCs from krb5.conf, SRV fallback, KDC TCP 88
  check, kinit with keytab into a temporary cache, klist expiry parsed (MIT and Heimdal), SPN
  lookups via kvno, missing commands → warnings, kinit failure → exit 3.
- [ ] Implement `kerberoscheck.py`.

### Task 3: secretscan (oneshot, stdlib)

- [ ] Tests: each rule finds its sample; masking; binary and large files skipped; `.git`
  skipped; `--history` reads `git log -p` (real git in tmp_path); ignore file by fingerprint;
  exit 1 `FOUND`, 0 when clean.
- [ ] Implement `secretscan.py`.

### Task 4: hashverify (oneshot, stdlib)

- [ ] Tests: write a manifest for a folder; check passes; changed, missing and extra files
  reported; algorithm guessed from hash length; Windows-style manifest read; `--expect` for one
  file; exit 1 `MISMATCH`.
- [ ] Implement `hashverify.py`.

### Task 5: passgen (oneshot, stdlib)

- [ ] Tests: lengths and classes honoured, every class present, ambiguous characters excluded,
  passphrase word count and separator, API key prefix, hex and base64url sizes, entropy
  reported, bad length → 2.
- [ ] Implement `passgen.py`.

### Task 6: filecrypt (oneshot, cryptography)

- [ ] Tests: round trip small and multi-segment files; wrong passphrase → 3; truncated, edited
  and reordered files → 1 `DAMAGED`; no overwrite without `--force`; passphrase never printed.
- [ ] Implement `filecrypt.py`.

### Task 7: samldecode (oneshot, stdlib)

- [ ] Tests: POST binding (base64), Redirect binding (deflate + URL), full URL input, file
  input; issuer, audience, NameID, validity window and attributes shown; expired → warning;
  `DOCTYPE` refused; encrypted assertion reported.
- [ ] Implement `samldecode.py`.

### Task 8: docs and checks

- [ ] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
