# Scope kinds Implementation Plan

**Goal:** kinds fixed at creation; `LakeConfig`/`ProjectConfig`; full project setup; create shortcuts; lakes written only through Datasets; `lake check`.

**Spec:** `docs/superpowers/specs/2026-12-06-scope-kinds-design.md`

## Global Constraints
- Error codes: `KIND_FIXED`, `LAKE_READ_ONLY`, plus `STRAY_ENTRY`, `BAD_TABLE`, `BAD_TABLE_NAME`, `LAKE_TOML_DRIFT` (warnings from `lake.check`).
- Files are written atomically, and existing project files are never overwritten.
- Each task leaves the full unit suite green on Linux, macOS and Windows.

### Task A: kinds fixed, configs, project setup, shortcuts
- [ ] Tests:
  - `storage.mark kind=` → `KIND_FIXED`;
  - `create lake` writes `lake.toml` (alias, classification, purpose), which is rewritten on an alias change;
  - `create project` writes the full tree plus `[tool.debox.*]` from the config and keeps an existing file;
  - `storage run` gets `[tool.debox.env]` and the secrets;
  - CLI `storage create lake|project`;
  - `debox.Storage().create_lake/create_project` round trip.
- [ ] Implement in `storage/config.py` (dataclasses, TOML writers), `storage/handlers.py`, `storage/cli.py`, `storage/facade.py`, and the `debox/__init__.py` exports.
- [ ] Update the README and the existing tests that used `mark --kind`.

### Task B: lake write guard, `lake.drop`, `lake.check`
- [ ] Tests: each write path → `LAKE_READ_ONLY` (mkdir, a fetch-style `Scope.path`, move in and out, path delete, a SQLite `scope:` path into a lake); whole-lake delete still works; `lake.drop` then restore; each `lake.check` finding; `ds.drop` and `ds.check`.
- [ ] Implement the guard in `Scope.path`/`Scope` and at the move, delete and SQLite call sites, plus `lake.drop` and `lake.check` handlers, CLI and facade.
- [ ] README.
