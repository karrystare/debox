# Utility box, batch 7: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Finish the data-file group: `parquetmeta`, `jsonflatten`, `xmltable`, `splitfile`,
`sample` and `dedupe`.

**Architecture:** Four-file folders under `toolkit/utils/<name>/` on the `kit util` block, as in
batches 1 to 6. `parquetmeta`, `sample` and `dedupe` use DuckDB (with the short reader copy from
batch 6 where they read any format); `jsonflatten`, `xmltable` and `splitfile` are stdlib only
and stream, so files bigger than memory work.

**Tech Stack:** Python 3.12; `duckdb` and `openpyxl` as in batch 6; stdlib `json`, `csv` and
`xml.etree.ElementTree.iterparse`.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`; order from the list doc.

## Global Constraints

- Everything in the batch 1 and batch 6 plans' Global Constraints holds.
- Outputs are never written over without `--force`, and are written atomically.

## Design decisions (A/B)

- **parquetmeta engine.** A: `pyarrow.parquet` metadata. B: DuckDB's `parquet_metadata()` and
  `parquet_file_metadata()`. B reads globs and remote paths the same way and keeps the
  utility on one dependency, so **B chosen**.
- **Random order in sample.** A: `USING SAMPLE ... REPEATABLE(seed)`. B: order by
  `hash(seed, rowid)` over a table loaded in file order. DuckDB documents that `REPEATABLE` is
  only repeatable with one thread, and stratified sampling needs a per-group order anyway, so
  **B chosen**: the same seed gives the same sample on any machine.
- **Fuzzy dedupe cost.** Comparing every pair is quadratic. Pairs are only compared inside a
  block (`--block` column, or the first three characters of the normalised value), using
  DuckDB's `jaro_winkler_similarity`.
- **xmltable paths.** A: full XPath via `lxml`. B: stdlib ElementPath (a subset: child paths,
  `//`, `@attr`, predicates on attributes). B needs no compiled dependency and covers the
  usual "one row per element" exports; namespaces are matched by local name. **B chosen.**

## Review Focus

1. A Parquet file with no column statistics (written by an old tool): shown as "no stats",
   not an error. Test in Task 1.
2. `jsonflatten` with rows whose keys differ: the header is the union, missing cells empty.
   Test in Task 2.
3. `xmltable` on a file with a default namespace (`xmlns="..."`): rows still found. Test in
   Task 3.
4. `splitfile --by` with a value that is not a safe file name (`a/b`, empty): written to a
   cleaned name, never outside the output folder. Test in Task 4.
5. `sample --by` with a group smaller than its share: the group still gets at least one row.
   Test in Task 5.

---

### Task 1: parquetmeta (oneshot, duckdb)

- [x] Tests: rows, row groups, sizes, codec and encodings per column; min, max and nulls from
  the stats; many tiny files flagged; row-group skew flagged; uncompressed flagged; no-stats
  file; not a Parquet file → 2.
- [x] Implement `parquetmeta.py`.

### Task 2: jsonflatten (oneshot, stdlib)

- [x] Tests: nested objects to `a.b` columns; `--explode` an array of objects into rows;
  arrays not exploded kept as JSON text; JSONL and JSON array input; union header; `--root`
  path; CSV and JSONL output; bad JSON → 2 with the line number.
- [x] Implement `jsonflatten.py`.

### Task 3: xmltable (oneshot, stdlib)

- [x] Tests: `--row` element with `--col name=path` rules (text, `@attr`, child `@attr`);
  default namespace; streaming leaves memory flat (elements cleared); no rows → 1; bad rule
  → 2; bad XML → 2 with the line.
- [x] Implement `xmltable.py`.

### Task 4: splitfile (oneshot, stdlib)

- [x] Tests: `--rows`, `--size`, `--by column`; header in every part; quoted newlines kept
  inside one row; unsafe values cleaned; `--max-files` limit; existing folder needs `--force`.
- [x] Implement `splitfile.py`.

### Task 5: sample (oneshot, duckdb)

- [x] Tests: `--rows`, `--percent`; same seed gives the same rows; `--by` keeps each group's
  share and at least one row; CSV and Parquet output.
- [x] Implement `sample.py`.

### Task 6: dedupe (oneshot, duckdb)

- [x] Tests: exact duplicates by `--key`; normalisation (trim, case, accents); `--fuzzy` with
  `--threshold` inside blocks; keep and drop files with `_row`, `_dup_of`, `_score`; `--keep
  last`; no duplicates → drop file has only the header.
- [x] Implement `dedupe.py`.

### Task 7: docs and checks

- [x] `UTIL_NOTES`, README rows, regenerate READMEs, run all checks.
