# Utility box, batch 16: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Group 8 (incident kit): `loggrep`, `timeline` and `errorgroup`. `snapshot` shipped
in an earlier batch.

**Architecture:** Four-file folders on the `kit util` block, with tests in each folder's
`tests/`. The three utilities share a copied "log block". It opens plain, gz, bz2 and xz
files or stdin, expands folders and globs, detects timestamps (ISO/log4j, Apache, syslog,
JSON lines) and levels, joins continuation lines into records, parses `--since` and
`--until`, and resolves the time zone setting.

**Tech Stack:** Python 3.12, standard library only.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`. The order comes from the
list doc.

## Global Constraints

- Everything in the batch 1 plan's Global Constraints holds.
- Read-only. Output is scrubbed of registered secrets. The utilities stream, so memory stays
  flat on large logs, except errorgroup, which keeps one example per pattern.

## Design decisions (A/B)

- **Unit of matching.** A: records, where a line with a timestamp plus the lines after it
  without one form one record. B: single lines. A keeps stack traces whole and lets a regex
  match the cause line. **A chosen.**
- **Merging (timeline).** A: `heapq.merge` over per-file record streams, which is streaming
  and assumes each file is in time order. B: load and sort everything. A works on files of
  any size; logs are written in order. **A chosen**, and the README says so.
- **Grouping (errorgroup).** A: mask variable parts with ordered regexes. B: a clustering
  algorithm (Drain). A is predictable, explainable and needs no dependency. **A chosen**,
  with `--by-cause` for stack traces.

## Tasks

- [x] loggrep: level and window filters, regexes and invert, compressed files and folders,
  other formats, `--max`, stdin, and bad input.
- [x] timeline: merge order, per-file zone suffix, `--around`/`--window`, regex, records
  without a time, and `--out`.
- [x] errorgroup: masking, `--level`, `--by-cause`, examples with stack traces, `--all`
  and the window.
- [x] README notes and generated READMEs. No live checks: the three read local files only,
  and the unit tests cover them fully.
