# Utility box, batch 18: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 9 (system and host), part 2: `javacheck`, `pythoncheck`, `limits` and
`procwatch`. This completes group 9.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`.

**Tech Stack:** Python 3.12. javacheck uses `cryptography>=43,<52` to read certificates;
limits and procwatch use `psutil>=6,<8`. pythoncheck uses the standard library only. All of
these libraries are already in the utils group.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Read-only, except procwatch's `--csv`, which appends only to the file named.
- Truststore passwords reach keytool through an environment variable (`-storepass:env`),
  never on the command line.

## Design decisions (A/B)

- **Reading truststores (javacheck).** A: the JDK's own `keytool -list -rfc`, with the PEM
  parsed by cryptography. B: parse JKS and PKCS12 in Python (pyjks plus cryptography). A
  reads every store type the JDK can read and needs no JKS library. **A chosen.**
- **Is the CA in certifi (pythoncheck).** A: compare SHA-256 fingerprints of the DER
  certificates, using only the standard library. B: load the bundles with cryptography.
  A needs no dependency. **A chosen.** A handshake per bundle (through `HTTPS_PROXY` with
  CONNECT) shows the practical result.
- **Finding Pythons.** A: run each interpreter once with `-I` and a small probe script. B:
  guess from file names. A reads the real version, OpenSSL, pip and certifi. **A chosen.**
- **Sampling (procwatch).** A: psutil per process, CSV appended and flushed each round. B:
  shell out to `ps` or `typeperf`. A is one code path on every OS. **A chosen.** Zombie
  processes count as exited.

## Tasks

- [x] javacheck: JDKs from JAVA_HOME, PATH and extra folders; PATH vs JAVA_HOME mismatch;
  expired and expiring CAs; `--find` present and missing; store password kept secret; JRE
  without keytool; missing store; keytool failure.
- [x] pythoncheck: probe of this Python and of a broken file; interpreter discovery; index
  passwords hidden; CA present with handshake ok; bundle without the CA exits 1; missing
  certificate file warning; bad input; proxy choice.
- [x] limits: sysctls, file handles and ports from a fake `/proc`; warnings and `--strict`;
  threshold from `.env`; this process counted; ulimits on POSIX; bad setting.
- [x] procwatch: CSV appended with one header; stops when the process exits; name pattern;
  pattern with no match; unknown PID; bad input; `--duration`.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
