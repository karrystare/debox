# Utility box, batch 10: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish the database-ops group: `explain`, `ddldump` and `sqlrun`.

**Architecture:** As batches 8 and 9: four-file folders on the `kit util` block with the copied
`tablechecksum` connection block (Oracle, PostgreSQL, MySQL/MariaDB, SQL Server, SQLite).

**Tech Stack:** Python 3.12; `oracledb`, `psycopg[binary]`, `pymysql`, `pymssql`, `sqlite3`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 and batch 8 plans' Global Constraints holds.
- `explain` and `ddldump` never change data. `explain` never runs the statement (no
  `EXPLAIN ANALYZE`); on Oracle it writes to the session's `PLAN_TABLE` and rolls back.
- `sqlrun` is the one utility that runs a person's SQL. It rolls back at the end unless
  `--commit` is given, and says which engines commit DDL on their own.
- Output folders and files are written to a staging place first and moved in when complete;
  an existing non-empty output needs `--force`.

## Design decisions (A/B)

- **ddldump source of DDL.** A: each engine's own generator (`DBMS_METADATA`, `SHOW CREATE`,
  `pg_get_*def`, `sys.sql_modules`, `sqlite_master`), building `CREATE TABLE` from the catalog
  only where the engine has no generator (PostgreSQL and SQL Server tables). B: shell out to
  `pg_dump`, `mysqldump`, `expdp`. B needs client tools on the machine, which the toolkit's
  one-script promise rules out, so **A chosen**. Table DDL rebuilt from the catalog covers
  columns, defaults, NOT NULL, constraints and indexes, not storage options.
- **Splitting a SQL file (sqlrun).** A: `sqlglot` parse. B: a small splitter that knows quotes,
  comments, PostgreSQL `$$` bodies, SQL*Plus `/` lines after PL/SQL blocks, T-SQL `GO` lines
  and MySQL `DELIMITER`. A fails on PL/SQL bodies and vendor syntax it cannot parse, and a
  run must not depend on the parser knowing every statement, so **B chosen**.
- **Plan format (explain).** Each engine's own text where it is already readable (Oracle
  `DBMS_XPLAN`, MySQL `FORMAT=TREE`, SQL Server `SHOWPLAN_TEXT`), PostgreSQL's JSON rendered
  as an indented tree, SQLite's `EXPLAIN QUERY PLAN` rows as a tree. Full scans are flagged
  the same way on every engine.

## Review Focus

1. A SQL file with a PL/SQL package body containing `;` on many lines and a `/` line:
   one statement, not many. Test in Task 3.
2. `sqlrun` without `--commit` after an `INSERT`: the row is gone afterwards. Test in Task 3
   (SQLite) and the live steps.
3. `explain` given a statement that is not a query or DML (`DROP TABLE`): refused before
   anything reaches the database. Test in Task 1.
4. `ddldump` on an object whose DDL cannot be read (a wrapped Oracle body, missing grant):
   listed as failed, the rest written, exit 1. Test in Task 2.
5. Object names with spaces or slashes: file names cleaned, never outside the folder. Test in
   Task 2.

---

### Task 1: explain (check)

- [x] Tests: SQLite plan tree with SCAN flagged; PostgreSQL JSON rendered (fake); MySQL TREE
  and MariaDB fallback; SQL Server SHOWPLAN on/off around the statement; Oracle EXPLAIN PLAN,
  DBMS_XPLAN read, rollback; non-query refused; one statement only.
- [x] Implement; live steps on all engines.

### Task 2: ddldump (check)

- [x] Tests: SQLite dump of tables, indexes, views, triggers; folder layout and `_all.sql`
  order; `--types`; per-engine catalog paths with fakes (Oracle DBMS_METADATA with CLOBs,
  MySQL SHOW CREATE, PostgreSQL table rebuild); failed objects listed; `--force`.
- [x] Implement; live steps on all engines.

### Task 3: sqlrun (check)

- [x] Tests: splitter (quotes, comments, `$$`, `/`, `GO`, `DELIMITER`); results to CSV with
  `--max-rows`; timings; rollback by default; `--commit`; stop at first error with its
  statement number and line; `--continue`; `--dry-run` lists statements only.
- [x] Implement; live steps on all engines.

### Task 4: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
