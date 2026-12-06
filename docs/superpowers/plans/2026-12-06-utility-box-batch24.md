# Utility box, batch 24: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 12 (test data): `fakedata`, `loadtable`, `masker` and `subset`. This
completes the group.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. The three database utilities carry the database block copied from tablechecksum.
Their SQLite connection is writable only for a target; a source stays read-only.

**Tech Stack:** Python 3.12, standard library, plus `pyyaml` (fakedata schemas), `duckdb`
(loadtable file reading), and the database drivers `oracledb`, `psycopg`, `pymysql` and
`pymssql`. Every one is already in the `utils` group.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Generated people match no real person: example email domains, 555 phone numbers in English,
  random CCCD serials.
- Writes to a database happen in one transaction; a refused batch keeps nothing and names
  the rows or table, without values.
- The masking key and passwords never appear in output.

## Design decisions (A/B)

- **Fake data source.** A: small built-in Vietnamese and English lists. B: the Faker package.
  Faker has no CCCD or MST, and its vi_VN rows do not keep one person consistent across
  columns. A is small and controls both. **A chosen.**
- **Reading files to load.** A: DuckDB, which detects CSV dialects and types and reads
  Parquet and JSON lines. B: the csv module plus pyarrow. A gives types for `--create` in
  one pass. **A chosen.**
- **Masking.** A: HMAC-SHA256 of the value with a secret key, seeding each fake value. B:
  random values with a lookup table kept between runs. A is consistent across tables and
  runs with nothing stored. **A chosen.**
- **Subsetting.** A: follow foreign keys from the catalog, with parents always and children
  only to a set depth, and parents never fanning out. B: copy whole tables and filter. A
  keeps the slice small and consistent. **A chosen.**

## Tasks

- [x] fakedata: people consistent within a row (CCCD gender, century and year); MST check
  digit; seed repeats; ranges hold; empty share; English locale; schema file to CSV with a
  BOM; JSON lines, JSON and SQL; `--types`; bad input.
- [x] loadtable: create, append, truncate; dry run writes nothing; missing table needs
  `--create`; columns matched by name, `--map`, `--skip-extra`; a refused batch keeps
  nothing; Parquet and JSON lines; CREATE types per engine; bad input; password not printed.
- [x] masker: `--auto` plan and dry-run sample without original values; consistent masks
  that keep shape; into a target table with `--create` and `--truncate`; source unchanged;
  keys change tokens; missing key warns; bad rules; key and password not printed.
- [x] subset: parents followed and parent-first order; children and child limit; target
  passes `PRAGMA foreign_key_check`; CSV folder in load order; a failed target keeps
  nothing; max rows guard; cycles; bad input; source read-only.
- [x] READMEs generated, notes in `template/readme_notes.py`, toolkit README rows.
