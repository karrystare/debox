# Evolution Implementation Plan

> **For agentic workers:** one PR, merged when CI is green.

**Goal:** rename, archive and supersede from `docs/superpowers/specs/2026-12-05-evolution-design.md`.

### Task 1: evolution

- [x] Registry migration 7: `item_marks.archived_at`, `item_marks.superseded_by`, `item_renames`.
- [x] `items/core.py`:
  - a time-aware rename resolver used by `recent`, `used_with` and `last_use`;
  - `record_rename`, `renamed_from`, `archive`, `supersede`, `supersedes`;
  - `set_mark` takes `archived` and `superseded_by`;
  - `recent` and `find` hide archived items unless `all`.
- [x] `ProfileStore.unarchive`.
- [x] `scope.rename` and `storage.rename` (refuses busy projects, `FILE_EXISTS`, moving into itself, and `INSIDE_PROJECT`; warns `VENV_MOVED`).
- [x] `query.rename` (`QUERY_EXISTS`; revision files keep their paths).
- [x] `items.archive` and `items.supersede`, plus `--all` on `items recent` and `items find`; CLI for all of them.
- [x] Tests in `tests/unit/test_items.py`:
  - scope rename moves files, records, children, marks and history;
  - rename refusals;
  - project state moves, and a busy project is refused;
  - query rename keeps revisions and marks;
  - archive hides it and undo restores it, for scopes and profiles natively too;
  - supersede, which follows a later rename;
  - rename chains;
  - an old name reused keeps its own runs.
- [x] README paragraph.
