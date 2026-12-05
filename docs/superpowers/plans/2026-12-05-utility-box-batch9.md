# Utility box, batch 9: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The read-only DBA health checks of the database-ops group: `invalidobjects`,
`charsetcheck`, `dbspace` and `sessiontop`. (`explain`, `ddldump` and `sqlrun` follow in
batch 10.)

**Architecture:** As batch 8: four-file folders on the `kit util` block, each with the copied
`tablechecksum` connection block (Oracle, PostgreSQL, MySQL/MariaDB, SQL Server, SQLite) and
its error rules. Per-engine catalog SQL in a dict; rows turned into plain dicts; the check
fails (exit 1) on the condition the tool exists to find.

**Tech Stack:** Python 3.12; `oracledb`, `psycopg[binary]`, `pymysql`, `pymssql`, `sqlite3`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 and batch 8 plans' Global Constraints holds (read only; no
  passwords in output).
- Query text shown by `sessiontop` is cut to 300 characters and has passwords masked
  (`IDENTIFIED BY x`, `PASSWORD 'x'`, `password=x`).

## Design decisions (A/B)

- **charsetcheck round trip.** A: insert into a scratch table and read back. B: send the
  sample both as a bind value and as a literal in the SQL text, and compare what comes back.
  B needs no write and still catches both failure points (driver encoding for binds, client
  character set for SQL text), so **B chosen**.
- **Rights for Oracle views (`V$SESSION`, `DBA_SEGMENTS`).** A: require them. B: try the DBA
  view, fall back to the `USER_` view or exit 3 with a hint naming the grant. **B chosen**:
  the tools stay useful to a non-DBA on their own schema.
- **sessiontop blockers.** Each engine's own view (`BLOCKING_SESSION`, `pg_blocking_pids`,
  `performance_schema.data_lock_waits`, `blocking_session_id`) rather than lock-table joins:
  shorter, and correct on the versions in CI.

## Review Focus

1. An Oracle login without `SELECT_CATALOG_ROLE`: `dbspace` falls back to `USER_SEGMENTS`
   with a warning; `sessiontop` exits 3 naming the grant. Test in Tasks 3 and 4.
2. A database in a non-UTF-8 character set (Oracle `WE8ISO8859P1`, MySQL `utf8mb3`, SQL
   Server `SQL_Latin1_General_CP1_CI_AS`): flagged with what to change. Test in Task 2.
3. A session whose SQL holds a password (`ALTER USER x IDENTIFIED BY y`): masked. Test in
   Task 4.
4. A package body invalid while its spec is valid: the recompile line is `ALTER PACKAGE x
   COMPILE BODY`. Test in Task 1.
5. SQLite or an engine without the feature: a clear `UNSUPPORTED` (exit 2), never a stack
   trace. Tests in Tasks 1 and 4.

---

### Task 1: invalidobjects (check, Oracle)

- [x] Tests: invalid objects with their errors (line, position, text); recompile script in
  dependency-safe order (types, specs, bodies, views, triggers), `COMPILE BODY` for package
  bodies; none → 0; other engines → 2 UNSUPPORTED.
- [x] Implement; live step in `oracle.yml` (a view on a dropped table).

### Task 2: charsetcheck (check)

- [x] Tests: settings read per engine; bind and literal round trips equal → 0; a mangled
  round trip → 1 `MOJIBAKE` with the first differing character; non-UTF-8 settings flagged.
- [x] Implement; live steps: PostgreSQL, MySQL, SQL Server, Oracle.

### Task 3: dbspace (check)

- [x] Tests: top N tables and indexes per engine shape; tablespace or database use with
  `--warn` → 1 `SPACE_LOW`; Oracle fallback to `USER_SEGMENTS`; SQLite total size.
- [x] Implement; live steps.

### Task 4: sessiontop (check)

- [x] Tests: active sessions sorted by run time; blockers and waiters → 1 `BLOCKING`; `--long`
  seconds → 1 `LONG_RUNNING`; password masking; Oracle without `V$` rights → 3; SQLite → 2.
- [x] Implement; live steps (PostgreSQL blocker made with two connections).

### Task 5: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
