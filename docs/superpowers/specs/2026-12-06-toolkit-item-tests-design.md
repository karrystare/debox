# Toolkit tests per item, and a toolkit-only CI

## Intent

CI runs every toolkit test and builds a bundle of every tool and utility on each pull request,
even when the change touches one utility or no toolkit code at all. The person wants CI to
run only what a change can break, so it finishes faster.

## Goals

- Each tool's and utility's tests live in its own folder: `toolkit/<tools|utils>/<name>/tests/`.
- A change to one item runs that item's tests and builds that item's bundle, nothing else.
- A change to code every item shares (the kit package, the test harness, the toolkit's
  `pyproject.toml` or `uv.lock`, the selection script, the kit workflow) runs everything.
- The main CI (debox) skips changes that touch only the toolkit; the toolkit workflow runs
  only when something under `toolkit/` changes.

## Non-goals and anti-goals

- Tests never ship: no zip, package or wheel contains an item's `tests/` folder.
- No test is dropped or weakened in the move; the suite keeps the same count.
- The live service checks (`toolkit-live.yml`) are not changed here.

## Approaches

- **Where the tests go.** A: `<item>/tests/test_<name>.py`, a folder the kit ignores like
  `.venv`. B: `<item>/test_<name>.py` next to the script, listed as an optional file. A keeps
  the item's shipped files obvious and lets an item add fixtures later; **A chosen**.
- **Picking items.** A: `git diff --name-only` between the base and the head commit, mapped to
  item folders by a small script with its own tests. B: a marketplace paths-filter action. B
  cannot fetch this SHA-256 repository with `actions/checkout`, so **A chosen**. When the base
  cannot be fetched, everything runs.
- **Tests shared by many tools** (the DB-API checks and the small helpers of the grouped files)
  move to `toolkit/tests/sql_checks.py` and `tool_checks.py`; each tool's test file imports
  them, and pytest collects the imported checks there, against that tool's own `SPEC`.

## Design

- `debox_kit.catalog.IGNORED_DIRS` gains `tests`; the wheel build excludes `*/tests`.
- `toolkit/pyproject.toml`: `testpaths = ["tests", "tools", "utils"]`, `pythonpath = ["tests"]`;
  `conftest.py` moves to `toolkit/` so its fixtures reach every item's tests.
- `toolkit/template/changed_items.py --base B --head H --github-output F` writes `run`,
  `everything`, `framework`, `items`, `names` and `tests` (pytest paths).
- `.github/workflows/toolkit.yml`: a `changes` job, a test job (lint, block and README checks,
  then `pytest` on the selected paths) on Linux, macOS and Windows, and the bundle job for the
  selected names. `ci.yml` loses the toolkit steps and ignores `toolkit/**`.
