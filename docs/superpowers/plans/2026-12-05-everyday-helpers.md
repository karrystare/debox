# Everyday helpers Implementation Plan

> **For agentic workers:** one PR, merged when CI is green.

**Goal:** the `items.*` operations from `docs/superpowers/specs/2026-12-05-everyday-helpers-design.md`.

**Architecture:** `src/debox/items/` holds `core.py` (refs from run params, marks, describe, find), `handlers.py` and `cli.py`. Marks live in registry migration 6.

### Task 1: items area

- [x] Migration 6: the `item_marks` table and its category index.
- [x] `core.refs(operation, params)`, `recent(home, kind, scope, limit)`, `used_with`, `last_use`, `set_mark`, `marks`, `describe`, `find`, `listing`.
- [x] Handlers `items.recent`, `items.find`, `items.get`, `items.set`, `items.list`; the CLI `debox items …`; registered in `build_dispatcher`.
- [x] Tests in `tests/unit/test_items.py`:
  - refs mapping;
  - recency order and counts, with `items.*` not counting;
  - recents within a scope;
  - marks set, get and list, with clearing;
  - unknown items refused;
  - find across registries and notes, pinned first;
  - used_with;
  - an empty home;
  - recents following a profile rename through vault aliases.
- [x] README section and layout row.
