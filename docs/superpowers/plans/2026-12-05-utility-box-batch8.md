# Utility box, batch 8: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Start the database-ops group: `rowcountcompare`, `schemadiff`, `grantdiff`,
`seqcheck`, `sqlformat` and `sqltranslate`. (`oracleunwrap` and `tablechecksum` from this group
shipped in batches 1 and 2.)

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block. The
four database utilities carry a short connection block copied from `tablechecksum` (URL without
the password plus a `_PASSWORD` setting; Oracle, PostgreSQL, MySQL/MariaDB, SQL Server and
SQLite) and the same error rules (login refused → 3, missing table → 2, unreachable → 1).
Catalog queries are per engine and read only. The two SQL-text utilities use `sqlglot`.

**Tech Stack:** Python 3.12; `oracledb`, `psycopg[binary]`, `pymysql`, `pymssql` (as
`tablechecksum`); stdlib `sqlite3`; `sqlglot` for `sqlformat` and `sqltranslate`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Database utilities never write to the database: catalog reads and `count(*)` only.
- Passwords come from `<NAME>_PASSWORD` settings or the URL and never appear in output.

## Design decisions (A/B)

- **Connection code.** A: a database block shared through `sync_common.py`, like `kit util`.
  B: a copy of `tablechecksum`'s short block in each database utility. A adds a second synced
  block for four scripts and couples their release; the block is about 90 lines and stable,
  so **B chosen**, as for the batch 6 data reader.
- **Comparing types across engines (schemadiff).** A: compare type names as written. B: map
  each type to a family (text, integer, decimal, float, date, timestamp, boolean, binary,
  other) and compare families, plus length, precision and scale when both sides have them.
  Same engine compares exact names (A); different engines compare families (B), because
  `varchar2` and `character varying` are the same thing to a person reading the report.
- **SQL tooling.** A: `sqlparse` (format only). B: `sqlglot` (parse, format, lint and
  translate in one library). The list names sqlglot and B covers both utilities, so **B**.

## Review Focus

1. A login without catalog rights (Oracle `DBA_*` views for grantdiff): exit 3 with a hint to
   use a DBA login or the `ALL_*` fallback, not a stack trace. Test in Task 3.
2. Mixed-case or quoted table names (`"Orders"` in PostgreSQL): counted with the right
   quoting. Test in Task 1.
3. A sequence with a descending increment or cycle on: reported correctly, not as 0% or
   100% used. Test in Task 4.
4. sqlformat on a file with several statements and comments: every statement kept, comments
   kept. Test in Task 5.
5. sqltranslate on a construct the target cannot express (Oracle `CONNECT BY` to MySQL):
   listed under "could not translate", exit 1, output still written. Test in Task 6.

---

### Task 1: rowcountcompare (check)

- [ ] Tests (SQLite source and target): equal and different counts, difference and percent;
  `--tables a=b`; `--schema` lists every table on the source; a table missing on the target;
  quoting of odd names; login error → 3 via the rules.
- [ ] Implement; live step: PostgreSQL vs MySQL.

### Task 2: schemadiff (check)

- [ ] Tests: missing tables each side, missing columns, type and nullability differences;
  family mapping across engines; exact names on the same engine; catalog rows from a fake
  connection for Oracle, PostgreSQL, MySQL and SQL Server shapes.
- [ ] Implement; live step: PostgreSQL vs MySQL.

### Task 3: grantdiff (check)

- [ ] Tests: two grantees on one database and on two; only-in-A, only-in-B, both; per engine
  catalog SQL against fakes; SQLite → 2 UNSUPPORTED; Oracle ORA-00942 → 3 with hint.
- [ ] Implement; live steps: PostgreSQL, MySQL, SQL Server.

### Task 4: seqcheck (check)

- [ ] Tests: percent used for ascending and descending sequences, cycle flag, identity and
  auto-increment columns against their type maximum, `--warn` threshold → exit 1; SQLite
  `sqlite_sequence`.
- [ ] Implement; live steps: PostgreSQL, MySQL, SQL Server.

### Task 5: sqlformat (oneshot, sqlglot)

- [ ] Tests: pretty output per dialect; comments kept; several statements; `--check` exit 1
  when not formatted; `--write` atomic; lint rules (`SELECT *`, UPDATE/DELETE without WHERE,
  comma joins); parse error → 2 with line.
- [ ] Implement.

### Task 6: sqltranslate (oneshot, sqlglot)

- [ ] Tests: Oracle to PostgreSQL (`NVL`, `SYSDATE`, `ROWNUM`), to Spark; unsupported construct
  listed and exit 1; `--out` written; unknown dialect → 2 with the list.
- [ ] Implement.

### Task 7: docs and checks

- [ ] `UTIL_NOTES`, README rows, regenerate READMEs, live steps, run all checks.
