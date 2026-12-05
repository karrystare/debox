# Toolkit tests per item: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Tests live in each item's `tests/` folder and CI runs only the changed items.

**Spec:** `docs/superpowers/specs/2026-12-06-toolkit-item-tests-design.md`

## Review Focus

1. A tool folder with a `tests/` folder still lists and its zip has no test file. Task 1.
2. The moved suite has the same number of tests as before. Task 2.
3. A base commit that cannot be fetched runs everything, never nothing. Task 3.
4. A change to `kit_util.py` runs every utility, not none. Task 3.
5. A wheel install contains no `tests/` folder. Task 1 (checked by building the wheel).

### Task 1: the kit ignores tests/

- [x] Test: `test_tests_folder_is_allowed_and_never_bundled`; `IGNORED_DIRS` gains `tests`;
  wheel `exclude` for `tools/*/tests` and `utils/*/tests`.

### Task 2: move the tests

- [x] Utility tests to `utils/<name>/tests/test_<name>.py`; single-tool files to their tool.
- [x] Split the grouped files at their section markers; shared helpers to `tool_checks.py`,
  DB-API checks to `sql_checks.py`; `conftest.py` to `toolkit/`; pytest `testpaths`.

### Task 3: select and run only the changed items

- [x] `template/changed_items.py` with `tests/test_changed_items.py`.
- [x] `.github/workflows/toolkit.yml`; `ci.yml` without the toolkit steps, ignoring `toolkit/**`.

### Task 4: docs

- [x] AGENTS.md, `toolkit/tools/README.md`, `toolkit/utils/README.md`.
