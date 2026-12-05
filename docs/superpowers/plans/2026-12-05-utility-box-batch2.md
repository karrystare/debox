# Utility box, batch 2: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the second batch of utilities: `portscan`, `dnscheck`, `csvdoctor`, `diffdata`,
`tablechecksum` and `kafkatail`, for migration and pipeline debugging.

**Architecture:** Each utility is a four-file folder under `toolkit/utils/<name>/` built on the
`kit util` block from batch 1. Nothing in `debox_kit`, the block or debox changes; the catalog,
`kit fetch`, the README generator and the contract tests already handle utilities.

**Tech Stack:** Python 3.12, uv, pytest, ruff; stdlib for `portscan` and `csvdoctor`;
`dnspython`, `duckdb`, `oracledb`, `psycopg`, `pymysql`, `pymssql`, `confluent-kafka`,
`fastavro` where noted.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md` (batch order from the list doc).

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds unchanged (Python 3.12 only, one
  `.env` prefix per utility, empty or `<placeholder>` values, lazy `need(...)` imports, exit codes
  0/1/2/3/4/130, the `kit-utility-report` v1 JSON, no secret in any output).
- Every new dependency gets a floor and a cap on the next major and joins the toolkit's `utils`
  dependency group, so `--self-test` and the unit tests run against the real library.
- Utilities never write over an existing file without `--force`, and write atomically.
- Read-only against every system: `tablechecksum` only runs `SELECT`; `kafkatail` never commits
  offsets (random group id, auto commit off).

## Design decisions (A/B)

- **tablechecksum hashing.** A: each database hashes rows itself (`ORA_HASH`, `md5`, `HASHBYTES`).
  B: rows are read and hashed client-side after a canonical text form. Database hash functions and
  type-to-text rules differ per engine, so A cannot compare Oracle with PostgreSQL, which is the
  migration case. **B chosen.** Rows are spread over buckets by a hash of the key, and each bucket
  sums its row hashes (order-free), so no `ORDER BY` is needed and one missing row breaks only one
  bucket. A second pass over the mismatched buckets names the keys.
- **diffdata engine.** A: Python dicts. B: DuckDB `FULL OUTER JOIN` on the key. DuckDB reads
  CSV, Parquet and JSON already (peek) and handles files larger than memory. **B chosen.**
- **kafkatail Avro.** A: `confluent-kafka`'s Schema Registry client. B: fetch the schema by id over
  HTTP and decode with `fastavro`. B needs no extra Confluent extras and works with any
  registry speaking the Confluent wire format. **B chosen.**

## Review Focus

1. Values that look different but mean the same across engines (`Decimal('1.50')` vs `1.5`,
   Oracle `DATE` at midnight vs PostgreSQL `date`, `True` vs `1`): `tablechecksum` must call them
   equal. Test in Task 5.
2. A CSV with a BOM, CRLF endings, `;` delimiter and Windows-1252 bytes: `csvdoctor` detects each
   and the repaired copy is clean UTF-8. Test in Task 3.
3. Files whose key column is missing or not unique in `diffdata`: exit 2 `NO_KEY` or
   `DUPLICATE_KEYS`, never a wrong diff. Test in Task 4.
4. A host that does not resolve, and a filtered port, in `portscan`: reported per row, exit 1,
   no traceback. Test in Task 1.
5. Kafka passwords and registry credentials never appear in `kafkatail` output. Test in Task 6.

---

### Task 1: portscan (check, stdlib)

- [x] Tests `toolkit/tests/test_util_portscan.py`: open port on a local listener socket → `open`;
  closed port → `refused`; unresolvable host → `unresolved`; `--json` rows; exit 0 when all open,
  1 `NOT_ALL_OPEN` otherwise; empty input → 2 `MISSING_INPUT`; targets file with comments.
- [x] Implement `portscan.py`: targets `host:port`, `host` with `--ports`, `[v6]:port`, or a file;
  a thread pool (`PORTSCAN_WORKERS`, default 32) of TCP connects with `PORTSCAN_TIMEOUT`.

### Task 2: dnscheck (check, dnspython)

- [x] Tests with a fake resolver: A/AAAA/CNAME/MX/TXT/SRV lookups, PTR for an IP, NXDOMAIN → exit 1,
  system vs named server differ → warning `split-horizon`, unknown type → exit 2.
- [x] Implement `dnscheck.py`: names from args or `DNSCHECK_NAMES`; `DNSCHECK_TYPES`; system view
  from `getaddrinfo` and the OS resolver; `DNSCHECK_SERVERS` compared side by side.

### Task 3: csvdoctor (oneshot, stdlib)

- [x] Tests: BOM, UTF-16, cp1252 fallback, delimiter and quote detection, rows with the wrong
  field count (line numbers), NUL bytes, mixed line endings, `--fix` writes `<stem>.fixed.csv`
  (UTF-8, `\n`, same delimiter) and `<stem>.rejects.csv`; refuses to overwrite without `--force`.
- [x] Implement `csvdoctor.py`; exit 1 `PROBLEMS_FOUND` when broken rows exist and `--fix` is off.

### Task 4: diffdata (oneshot, DuckDB)

- [x] Tests: added/removed/changed counts with changed column names, composite key, `--ignore`,
  columns only on one side, duplicate keys refused (exit 2 `DUPLICATE_KEYS`), `--out` writes three CSVs, identical → exit 0,
  different → exit 1 `DIFFERENT`, missing key column → exit 2 `NO_KEY`.
- [x] Implement `diffdata.py`; values compared as text with `IS DISTINCT FROM`.

### Task 5: tablechecksum (check, Oracle/PostgreSQL/MySQL/SQL Server/SQLite)

- [x] Tests with two SQLite databases: equal tables, one changed row named by key, one missing,
  canonical forms (Review Focus 1), `TRIM` and `EMPTY_IS_NULL` options, column mismatch warning,
  wrong password-like URL scrubbed, unknown scheme → exit 2.
- [x] Implement `tablechecksum.py`: `TABLECHECKSUM_SOURCE` / `_TARGET` URLs, `_TABLES` with
  `table:key1+key2`, `_BUCKETS`, `_TRIM`, `_EMPTY_IS_NULL`.
- [x] Live check in the SQL job: PostgreSQL vs MySQL with the same rows → exit 0; one changed row → 1.

### Task 6: kafkatail (check, confluent-kafka, fastavro)

- [x] Tests with a fake consumer: start at offset, `beginning`, `end-5`, a timestamp; `--grep` and
  `--where field=value` filters; JSON pretty print; Confluent wire-format Avro decoded with a fake
  registry; password scrubbed; no topic → exit 2.
- [x] Implement `kafkatail.py`, settings named like the kafka tool with the `KAFKATAIL_` prefix.
- [x] Live check in the messaging job: produce three messages with the kafka tool's write test,
  then `kafkatail --from beginning --max 5` → exit 0; wrong password → 3.

### Task 7: Docs, CI and checks

- [x] Notes in `template/readme_notes.py`, regenerate READMEs, rows in `toolkit/README.md`.
- [x] `live.sh` falls back to `toolkit/utils/<name>`; the live workflow triggers on `toolkit/utils/**`.
- [x] Root and toolkit checks from `AGENTS.md` pass.
