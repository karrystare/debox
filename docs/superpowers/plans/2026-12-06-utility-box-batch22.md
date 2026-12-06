# Utility box, batch 22: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 11 (everyday developer helpers), part 1: `diffdir`, `envdiff`, `jsonyaml`,
`encode` and `regextest`.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. All five are one-shot utilities that read local files or text.

**Tech Stack:** Python 3.12, standard library, plus `pyyaml>=6,<7` (envdiff, jsonyaml) and
`tomli-w>=1,<2` (jsonyaml, added to the `utils` dependency group).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- envdiff never prints a value unless `--show-values` is given, and never prints a value
  whose key looks like a secret.
- encode's `basic` never prints the password on its own; `basic -d` shows only its length.
- YAML is always read with the safe loader.
- A difference (diffdir, envdiff) or a missing match (`regextest --expect`) exits 1.

## Design decisions (A/B)

- **diffdir comparison.** A: SHA-256 of every file, with `--quick` for size only. B: size
  and modified time. Copies and checkouts change modified times, so B reports noise.
  **A chosen.**
- **envdiff formats.** A: flatten every format to dotted keys (`server.port`,
  `list[0]`) and compare those. B: compare per format only. A lets a YAML file be checked
  against a properties file, which is the common Spring case. **A chosen.**
- **TOML output.** A: `tomli-w`, a small pure-Python writer. B: write TOML by hand. A is
  correct on quoting and nesting. **A chosen.**
- **Regex dialect.** A: Python `re`, translating `(?<name>` and warning on PCRE-only
  syntax. B: the third-party `regex` module. A matches what Python code will do with the
  pattern. **A chosen.**

## Tasks

- [x] diffdir: missing, extra and changed files; identical trees; `--quick`; ignore
  patterns from the option and the setting; bad input.
- [x] envdiff: `.env` values hidden; `--show-values` still hides secrets; YAML (several
  documents) against properties; JSON against TOML; invalid files; needs two files.
- [x] jsonyaml: YAML to JSON with sorted keys; JSON to TOML file with `--force`;
  multi-document YAML; `--check` reports the line; TOML cannot hold a top-level list or
  null; YAML tags are refused; bad input.
- [x] encode: round trips for base64, b64url, base32, base58, base85, ascii85, hex, url
  and html; Base58 keeps leading zero bytes; `num` between decimal, hex, octal and binary; missing padding;
  gzip and binary output; Basic header and decode hide the password; file input; bad input.
- [x] regextest: named and numbered groups; `--all`, `--sub` and flags; `--matching` with
  `--file`; `--expect`; foreign syntax warnings; bad pattern.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
