# Utility box, batch 6: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the first half of the data-file group: `dataprofile` (the list's `profile`, renamed so it never hides Python's own `profile` module), `convert`, `fileql`,
`schemainfer`, `piiscan` and `fixedwidth`.

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block, as in
batches 1 to 5. Like `peek` and `diffdata`, the DuckDB-based ones read CSV, Parquet, JSON and
Excel through one engine; each carries its own short `open_source` reader (a script may not
import another), copied from `peek`'s shape.

**Tech Stack:** Python 3.12; `duckdb` and `openpyxl` (as `peek`); `pyarrow` for Arrow IPC output in
`convert`; stdlib for `fixedwidth` parsing (DuckDB only for Parquet output).

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Outputs are never written over without `--force`, and are written atomically (a staged file
  in the same folder, then `os.replace`).
- Values from the data are never echoed by `piiscan` except masked.

## Design decisions (A/B)

- **Shared reader.** A: put a DuckDB reader in the `kit util` block. B: a short copy in each data
  utility. A would load DuckDB code into every utility, including ones with no data at all, so
  **B chosen**; the copies are small and follow `peek`.
- **Arrow output.** A: `pyarrow` (Arrow IPC / Feather). B: leave Arrow out. The list doc names
  Arrow, so **A chosen**, imported lazily only for `.arrow` / `.feather` outputs; `pyarrow` is a
  dependency of `convert` only.
- **piiscan rules.** Vietnamese identifiers are checked by structure, not only length: CCCD is
  12 digits whose first three are a province code (001 to 096) and whose fourth digit is a
  century and sex code (0 to 9); phone numbers follow the 2018 mobile prefixes (03, 05, 07, 08, 09);
  tax codes are 10 digits or 10-3; cards pass the Luhn check.

## Review Focus

1. A CSV in cp1258 or latin-1 (old core-system exports): `--encoding` works in `dataprofile`,
   `convert` and `schemainfer`. Test in Task 1.
2. `convert` to `.xlsx` with more than 1,048,576 rows: refused with a clear message before
   writing. Test in Task 2.
3. `fileql` with a file whose name is not a valid SQL identifier (`2024 sales-v2.csv`): its view
   name is sanitised and listed. Test in Task 3.
4. `schemainfer` with a column of empty strings only: typed as text, nullable, not an error.
   Test in Task 4.
5. `fixedwidth` with a short or over-long line: written to the rejects file with its line number,
   the rest converted. Test in Task 6.

---

### Task 1: dataprofile (oneshot, duckdb)

- [ ] Tests: numeric, text and date columns; distinct, nulls, min/max, mean; top values; pattern
  shapes (`999-AAA`, Vietnamese letters as `A`/`a`); `--columns` subset; cp1258 input; Excel input.
- [ ] Implement `dataprofile.py`.

### Task 2: convert (oneshot, duckdb, openpyxl, pyarrow)

- [ ] Tests: CSV to Parquet, JSON, JSONL, Excel and Arrow and back, row counts equal; delimiter
  option; overwrite refused without `--force`; xlsx row limit refused; same input and output
  refused.
- [ ] Implement `convert.py`.

### Task 3: fileql (oneshot, duckdb)

- [ ] Tests: views from every file in a folder, odd names sanitised; query printed as a table;
  `--out` to CSV, Parquet and Excel; SQL error → exit 2 `BAD_SQL` with DuckDB's message; no
  files → 2.
- [ ] Implement `fileql.py`.

### Task 4: schemainfer (oneshot, duckdb)

- [ ] Tests: DDL for Oracle, PostgreSQL, SQL Server, MySQL and Spark from the same sample;
  varchar lengths rounded up; decimals keep precision and scale; NOT NULL only when no null
  seen; empty-only column; table and column names quoted when needed.
- [ ] Implement `schemainfer.py`.

### Task 5: piiscan (oneshot, duckdb)

- [ ] Tests: email, VN phone, CCCD, CMND, card (Luhn), tax code, column-name hints; examples
  masked; threshold; clean file → 0; findings → 1 `FOUND`.
- [ ] Implement `piiscan.py`.

### Task 6: fixedwidth (oneshot, stdlib, duckdb for Parquet)

- [ ] Tests: layout CSV read (1-based start, or `end` instead of length); text trimmed,
  integers, implied decimals, YYYYMMDD dates; rejects with line numbers; cp1258 input; CSV and
  Parquet output; overlapping layout → 2.
- [ ] Implement `fixedwidth.py`.

### Task 7: docs and checks

- [ ] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
