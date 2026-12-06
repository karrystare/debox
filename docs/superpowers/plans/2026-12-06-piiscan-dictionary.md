# PII scan dictionary Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Move every piiscan rule into `piiscan.toml`, keyed by locale (`VN` first), picked with `--dict`.

**Architecture:** The kit catalog learns `[tool.kit] data = [...]` so a declared data file is
accepted and bundled. `piiscan.py` loads the chosen keys from the TOML file, compiles them
before reading data, and matches values and folded column names against them.

**Tech Stack:** Python 3.12, `tomllib`, DuckDB (already used), pytest.

**Spec:** `docs/superpowers/specs/2026-12-06-piiscan-dictionary-design.md`

## Global Constraints

- Python `>=3.12,<3.13`; ruff line length 100, rules `E F I B UP SIM`.
- No new dependency. The shared util block in the script is not edited.
- Existing kind names and JSON fields keep their spelling; `result.dictionary` is added.
- Error codes: `DICT_NOT_FOUND`, `BAD_DICTIONARY`, `UNKNOWN_DICT`, all exit 2.

## Review Focus

- Column names with diacritics, spaces, camelCase or upper case (`Họ và tên`, `CustName`,
  `SO_DIEN_THOAI`) match the folded hints.
- Amount-like numeric columns (`so_tien` with 9 or 10 digits) are not flagged.
- A typo in a user key's regex stops the run and names the key and rule number.
- `--dict vn` (lower case) finds `VN`.
- A data file declared but missing, or a file present but undeclared, is refused by the kit.

---

### Task 1: Kit data files

**Files:** Modify `toolkit/src/debox_kit/catalog.py`, `toolkit/template/gen_readmes.py`;
Test `toolkit/tests/test_catalog.py`, `toolkit/tests/test_bundle_slim.py`.

**Produces:** `Tool.extras` includes the declared data files, in declared order, after `README.md`.

- [x] Tests: declared file accepted and in `extras`; declared but missing → `BAD_TOOL`;
  a name with `/`, `..` or one of the three core files → `BAD_TOOL`; undeclared file still
  refused; slim bundle contains the data file.
- [x] Implement `_data_files(path, kit, script) -> tuple[str, ...]` in `catalog.py`.
- [x] `gen_readmes.py` names the data files in the folder sentence.
- [x] Run `uv run pytest tests/test_catalog.py tests/test_bundle_slim.py tests/test_readmes.py`.

### Task 2: Dictionary loader and matcher in piiscan

**Files:** Create `toolkit/utils/piiscan/piiscan.toml`; modify `piiscan.py`, `pyproject.toml`
(`data`), `.env` (`PIISCAN_DICT`); test `toolkit/utils/piiscan/tests/test_piiscan.py`.

**Produces:** `fold(text: str) -> str`, `load_dictionary(path: Path, keys: list[str]) -> Rules`,
`kinds(value: str, rules: Rules) -> list[str]`, `hints(name: str, rules: Rules) -> list[str]`.

- [x] Existing tests keep passing with the `VN` rules (they call `kinds(value)` with the
  default rules).
- [x] Tests: each VN value kind; `needs_name` only counts with a matching hint; `weaker_than`;
  folded names; custom key in a temp TOML; `VN,ACME` combined; every error code.
- [x] Implement; regenerate the README; update the notes block.

### Task 3: Verify and ship

- [x] `uv run ruff check . && uv run ruff format --check .`, toolkit tests for the kit and
  piiscan, `sync_common.py --check`, `gen_readmes.py --check`.
- [ ] PR, CI green, merge.
