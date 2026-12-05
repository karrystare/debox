# Items in the notebook Implementation Plan

> **For agentic workers:** one PR, merged when CI is green.

**Goal:** `debox.Items` and rich display from `docs/superpowers/specs/2026-12-05-items-notebook-design.md`.

### Task 1: facade and display

- [x] `src/debox/items/facade.py`: `Items` (recent, find, get, set, list, archive, supersede), each dispatching `items.*` and raising `OperationError` on failure.
- [x] `ItemList` and `Item` with `_repr_html_`, every value escaped.
- [x] `debox.Items` is exported, and `Workspace.items` shares the workspace's session.
- [x] Test: the facade round trip, an escaped note, archive hiding, `OperationError`, the empty list, and `Workspace.items`.
- [x] README example.
