# Lakes and the dataset interface Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. One PR per task, merged when CI is green.

**Goal:** Lake scopes holding Delta tables, two protected built-in scopes, typed in-process results, the `lake.*` operations, `debox.Datasets()` and `debox notebook`.

**Architecture:**
- A lake is a storage scope of kind `lake`; each direct sub-folder with `_delta_log/` is a table.
- `src/debox/lake/` reads the scope records and Delta logs at the moment of use; nothing is stored elsewhere.
- One lazily opened in-memory DuckDB connection per Dispatcher session shows every table as `"<alias>"."<table>"`.
- Arrow data moves through the Dispatcher in new in-process `value` fields that are never persisted.

**Tech Stack:** Python 3.12, `deltalake>=1.7` (new, in the `data` extra), `duckdb` 2.x, `pyarrow`, pytest.

**Spec:** `docs/superpowers/specs/2026-12-06-lakes-and-datasets-design.md`

## Global Constraints

- **Engine behaviour (from the spike):**
  - DuckDB must not load the `delta` extension: tables are read through `deltalake.DeltaTable(path).to_pyarrow_dataset()` registered on the connection.
  - Every DuckDB connection runs `SET TimeZone='UTC'`, or `timestamp[us, UTC]` comes back in the machine's zone.
  - Fetch Arrow with `con.sql(query).to_arrow_table()`, not `execute(...).to_arrow_table()`, which makes an extra copy.
- **Names:**
  - Alias and table names: `^[a-z0-9][a-z0-9_-]{0,99}$`.
  - Default alias: the scope's last segment with `.` replaced by `_`.
  - Built-in scope names: `duckdb`, `workspace`. Scratch file: `files/duckdb/debox.duckdb`.
- **Persistence:** `value` (in `Request`, `Outcome`, `DispatchResult`) never reaches `ExecutionResult`, run history, events, logs or `--json`.
- **Rules:** handlers import no drivers at module level (lazy imports, as `workbench` does). Linux, macOS and Windows. Never touch the real `~/.debox`.
- **Error codes:**
  - scope and alias: `SYSTEM_SCOPE`, `SYSTEM_SCOPE_TAKEN`, `ALIAS_TAKEN`, `BAD_TABLE_NAME`;
  - lookup: `TABLE_NOT_FOUND`, `LAKE_NOT_FOUND`;
  - writes: `SCHEMA_MISMATCH`, `CLASSIFICATION_BLOCKED`, `SCRATCH_BUSY`;
  - queries: `ROW_LIMIT`, `READ_ONLY_SQL`;
  - environment: `DATA_EXTRA_MISSING`.
- **Defaults:** `lake.sql` `max_rows` is 1,000,000; the CLI `--limit` is 20. The notebook strip threshold is `internal`.

## Review Focus

1. **A lake scope with a non-table sub-folder** (plain files, a half-written folder with no `_delta_log`): it's ignored, not an error. Test in Task 3.
2. **A table written with a zero-row Arrow table:** it reads back with its schema. Test in Task 3.
3. **Two lakes whose last segments collide** (`a/sales`, `b/sales`): the second mark is refused, and a trash restore re-checks. Test in Task 2.
4. **`lake.sql` given several statements** (`SELECT 1; DROP VIEW sales.orders`): refused without `scratch=True`. Test in Task 4.
5. **A path with spaces and unicode in DEBOX_HOME** (`Công Việc`): Delta paths work. Every test fixture uses such a home.

---

### Task 1: Typed in-process values through the Dispatcher

**Files:**
- Modify: `src/debox/runtime/handler.py` (`Request`, `Outcome`)
- Modify: `src/debox/runtime/dispatcher.py` (`DispatchResult`, `dispatch`)
- Modify: `src/debox/api.py` (`run(..., value=None)`)
- Test: `tests/unit/test_dispatch_value.py`

**Interfaces:**
- Produces:
  - `Request.value: Any = None`, `Outcome.value: Any = None`, `DispatchResult.value: Any = None`;
  - `Dispatcher.dispatch(operation, params=None, *, target=None, attempt_of=None, value=None) -> DispatchResult`;
  - `debox.run(..., value=None)`.
- All `value` fields use `field(default=None, compare=False, repr=False)`, so an Arrow table never appears in a repr or log line.

- [x] **Step 1: Write failing tests**
  - `test_value_round_trip`: a test handler returns `Outcome(value=obj, metrics={"rows": 2})` where `obj` is any object. `dispatch(...).value is obj`.
  - `test_request_value_reaches_handler`: `dispatch("t.echo", {}, value=obj)`; the handler sees `request.value is obj`.
  - `test_value_never_persisted`: with a run store in `tmp_path`, dispatch with `value="SECRET-ROW"` in and out. Read every column of `runs` and `run_events`, plus `out.result.to_json()`; none contains `SECRET-ROW`.
- [x] **Step 2: Run** `uv run pytest tests/unit/test_dispatch_value.py -q`. Expected: FAIL (unexpected keyword `value`).
- [x] **Step 3: Implement.** Pass `value` into `Request`; `finish()` copies `outcome.value` into `DispatchResult`; nothing else changes.
- [x] **Step 4: Run** the test file, then `uv run pytest -m "not integration" -q`. Expected: all pass.
- [x] **Step 5: Commit, PR, merge on green.** Message: "Carry typed in-process values through the Dispatcher".

### Task 2: Lake scopes, aliases and built-in scopes (storage only)

**Files:**
- Modify: `src/debox/storage/scope.py`
  - `KINDS = ("folder", "project", "lake")`;
  - `set_kind` nesting covers lakes;
  - `alias` handling;
  - `SYSTEM_SCOPES`, `system_scope()`;
  - `restore` re-checks the alias.
- Modify: `src/debox/storage/handlers.py`
  - `storage.mark` accepts `alias`;
  - `storage.delete` (whole scope), `storage.rename` and `storage.mark --kind` refuse system scopes.
- Modify: `src/debox/storage/cli.py` (`--kind lake`, `mark --alias`)
- Test: `tests/unit/test_storage_lakes.py`

**Interfaces:**
- Produces (in `debox.storage.scope`):
  - `LAKE_NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,99}$")`;
  - `Scope.alias -> str | None`: the record's `alias` if it's a lake, else `None`;
  - `default_alias(name: str) -> str`;
  - `set_alias(scope: Scope, alias: str) -> None`, which raises `ALIAS_TAKEN` or `INVALID_PARAMS`;
  - `lakes(home: Path) -> list[Scope]`;
  - `SYSTEM_SCOPES = ("duckdb", "workspace")`;
  - `system_scope(home: Path, name: str) -> Scope`: creates it with `system = true` and `status = open`, returns an existing system scope as is, and raises `SYSTEM_SCOPE_TAKEN` if a non-system scope has the name.
- Marking a scope `lake` sets its alias to `default_alias(scope.name)` unless one is given.

- [x] **Step 1: Write failing tests**
  - Kind and nesting: `test_mark_lake_sets_default_alias` (`work/2026.q3` → alias `2026_q3`), `test_lake_nesting_refused` (a lake inside a project, a project inside a lake, a lake with a project child).
  - Aliases: `test_alias_clash_refused_and_restore_rechecks` (mark `a/sales`; mark `b/sales` → `ALIAS_TAKEN`; trash `a/sales`, mark `b/sales`, restore `a/sales` → `ALIAS_TAKEN`), `test_bad_alias_refused` (`"a.b"` → `INVALID_PARAMS`).
  - System scopes:
    - `test_system_scope_created_lazily_and_protected`: `system_scope(home, "duckdb")` exists; dispatching `storage.delete` on the whole scope, `storage.rename` and `storage.mark --kind project` gives `SYSTEM_SCOPE`; deleting a file inside succeeds.
    - `test_user_scope_with_system_name_not_taken`: a user scope `workspace` exists; `system_scope` raises `SYSTEM_SCOPE_TAKEN` and the record is unchanged.
- [x] **Step 2: Run** `uv run pytest tests/unit/test_storage_lakes.py -q`. Expected: FAIL.
- [x] **Step 3: Implement** the interfaces above. Write the alias into the scope record; restore checks the alias against `lakes(home)` before moving anything back.
- [x] **Step 4: Run** the full unit suite. Expected: pass.
- [x] **Step 5: README and commit.** Add a paragraph on lake scopes and the built-in scopes. Then PR, merge on green. Message: "Add lake scopes and protected built-in scopes".

### Task 3: `lake` core, tables, write, read, history, describe

**Files:**
- Modify: `pyproject.toml` (`data` extra: `"deltalake>=1.7"`), `uv.lock`
- Create: `src/debox/lake/__init__.py`, `src/debox/lake/core.py`, `src/debox/lake/handlers.py`, `src/debox/lake/cli.py`
- Modify: `src/debox/handlers/__init__.py` (register), `src/debox/cli.py` (register `lake`)
- Test: `tests/unit/test_lake.py`

**Interfaces:**
- Consumes: Task 1 `Request.value` / `Outcome.value`; Task 2 `lakes`, `Scope.alias`, `LAKE_NAME`.
- Produces (in `debox.lake.core`):
  - `TableRef(alias: str, table: str, scope: Scope)` (frozen dataclass) with properties `path -> Path` and `name -> str` (`"alias.table"`);
  - `resolve(home, ref: str) -> TableRef`: splits on the one dot, raising `INVALID_PARAMS`, `LAKE_NOT_FOUND` or `TABLE_NOT_FOUND`;
  - `tables(home, lake: str | None = None) -> tuple[list[TableRef], list[Issue]]`: the issues are `BAD_TABLE_NAME` warnings;
  - `stamp(table: pa.Table, classification: str | None) -> pa.Table`, which sets schema metadata `debox.classification`;
  - `classification_of(table: pa.Table) -> str | None`.
- Handlers: `lake.tables`, `lake.describe`, `lake.read`, `lake.write`, `lake.history`. Reads are S0; `lake.write` is S1.
  - `lake.read` returns `Outcome(value=stamped table, metrics={"rows", "columns"}, report={"table", "version", "rows"})`.
  - `lake.write` takes `table`, `mode` (`append`/`overwrite`, default `append`) and `allow_classification`, with the data in `request.value`. A `value` that isn't a `pa.Table` is `INVALID_PARAMS`.
- A missing `deltalake` or `pyarrow` gives `DATA_EXTRA_MISSING`, checked in `on_init`.

- [x] **Step 1: Write failing tests.** The home is under `tmp_path / "Công Việc home"`; tests drive operations through `debox.run(..., value=...)`.
  - Write and read:
    - `test_write_then_read_exact_types`: `id int64`, `amt decimal128(18,2)` with a null, `ts timestamp[us, UTC]` round trip equal; `report.version == 0`.
    - `test_zero_row_table_keeps_schema`.
    - `test_append_and_overwrite_versions`: append gives version 1 with 2× rows; overwrite gives version 2 with 1×; `lake.read` at `version=0` gives the original.
    - `test_schema_mismatch_refused`: append `{"x": [1]}` → `SCHEMA_MISMATCH`.
  - History and listing:
    - `test_history_has_run_id`: `lake.history` commits are newest first, and the latest's `run_id` equals the write's `result.run_id`.
    - `test_tables_lists_and_ignores_non_tables`: a lake with `orders` (Delta), `notes/` (plain files) and `Bad.Name` (Delta) lists only `sales.orders`, with a `BAD_TABLE_NAME` warning; rows and bytes come from add-action stats.
  - Lifecycle and safety:
    - `test_deleting_lake_scope_removes_tables`: `storage.delete` of the lake, then `lake.tables` is empty.
    - `test_classification_blocked`: read from a `confidential` lake, write into an `internal` lake → `CLASSIFICATION_BLOCKED`; with `allow_classification=True` → success. An unstamped table writes fine.
    - `test_no_row_values_in_history`: after write and read of a table holding `"ROW-SENTINEL"`, no `runs`/`run_events` column contains it.
- [x] **Step 2: Run** `uv run pytest tests/unit/test_lake.py -q`. Expected: FAIL (no module).
- [x] **Step 3: Implement.**
  - **Writes:** `write_deltalake(path, data, mode=mode, commit_properties=CommitProperties(custom_metadata={"debox.run_id": run_id}))`. `deltalake.exceptions.SchemaMismatchError` → `SCHEMA_MISMATCH`.
  - **Stats:** rows and bytes come from `pa.table(DeltaTable(path).get_add_actions(flatten=True))` columns `num_records` and `size_bytes`, falling back to `count_rows()` when `num_records` is null.
  - **Classification:** a table's classification is `table_ref.scope.classification()`.
  - **CLI:** `debox lake tables|describe|read|history` print reports; `read` prints at most `--limit` rows. No CLI `write`; writes come from Python.
- [x] **Step 4: Run** the full unit suite, then `uv run ruff check . && uv run ruff format --check .`.
- [x] **Step 5: README and commit.** Add a `debox lake` section and a layout row for `src/debox/lake/`. Then PR, merge on green. Message: "Add lake tables: write, read, history and describe over Delta".

### Task 4: DuckDB session, `lake.sql`, scratch and refresh

**Files:**
- Create: `src/debox/lake/engine.py`
- Modify: `src/debox/lake/handlers.py` (`lake.sql`, `lake.refresh`; the handlers share one `LakeEngine`), `src/debox/lake/cli.py` (`lake sql`)
- Test: `tests/unit/test_lake_sql.py`

**Interfaces:**
- Consumes: Task 3 `tables`, `stamp`, `TableRef`; Task 2 `system_scope`.
- Produces: class `LakeEngine(home: Path)`.
  - `connection() -> duckdb.DuckDBPyConnection`: lazy. Sets UTC and creates the schema per alias and the views.
  - `refresh() -> list[str]`: rebuilds the views and returns the table names.
  - `refresh_table(ref: TableRef) -> None`.
  - `attach_scratch() -> None`: calls `system_scope(home, "duckdb")`, then `ATTACH '<files>/duckdb/debox.duckdb' AS scratch`; a lock held by another process → `SCRATCH_BUSY`.
  - `close() -> None`.
- **Sharing:** the Dispatcher builds each handler once per session, so `register(dispatcher)` creates one `LakeEngine` per Dispatcher and passes it to every `lake.*` handler factory.
  - The engine needs `home`, which comes from the first handler's `on_init` (`paths.home(self.context.settings)`).
  - The engine closes when the last `lake` handler shuts down. It's reference-counted, or closed in each `on_shutdown` and reopened lazily.
- `lake.sql` takes `sql`, `max_rows` and `scratch`.
  - Without `scratch`, every statement from `con.extract_statements(sql)` must be `duckdb.StatementType.SELECT`, else `READ_ONLY_SQL`.
  - With `scratch`, it attaches scratch, runs `USE scratch` first, then executes the statements in order, returning the last statement's result.
  - It returns `Outcome(value=stamped table, report={"columns", "rows", "versions": {"alias.table": n}, "classification"})`.
  - It stamps the strictest classification of the referenced tables, found by matching `"alias"."table"` and `alias.table` in the SQL text *(shortcut: a text match; upgrade to DuckDB's `json_serialize_sql` table list if it misses a case)*.
  - More than `max_rows` rows → `ROW_LIMIT` (fetch `max_rows + 1`).
  - A `scratch=True` run raises the `duckdb` scope's classification to the strictest lake classification.
- `lake.write` calls `engine.refresh_table(ref)` after a successful write.

- [x] **Step 1: Write failing tests**
  - Querying:
    - `test_join_across_two_lakes`: lakes `sales` and `crm`; the join returns the expected rows; `report.versions` has both tables.
    - `test_timestamps_stay_utc`: the type is `timestamp[us, tz=UTC]` with the process `TZ` set to `Asia/Ho_Chi_Minh` (monkeypatch env and `time.tzset` where available).
    - `test_non_select_refused`: `"SELECT 1; DROP VIEW sales.orders"` → `READ_ONLY_SQL`.
    - `test_row_limit`.
  - Scratch:
    - `test_reading_never_opens_scratch`: after `lake.sql` and `lake.read`, `files/duckdb/debox.duckdb` doesn't exist.
    - `test_scratch_tables_persist`: `CREATE TABLE t AS SELECT * FROM sales.orders` with `scratch=True`; a new session reads `scratch.t`.
    - `test_scratch_busy`: a second process holds the file (`subprocess` running `python -c "import duckdb,time; duckdb.connect(path); time.sleep(30)"`, waiting until the file exists) → `SCRATCH_BUSY`. Skip on platforms where DuckDB doesn't lock across processes.
  - Refresh and safety:
    - `test_refresh_sees_other_writes`: session A reads; session B writes; A's `lake.sql` still sees the old version; after `lake.refresh` it sees the new one.
    - `test_no_delta_extension_loaded`: `duckdb_extensions()` reports `delta` not loaded.
    - `test_classification_stamped_from_sql`.
- [x] **Step 2: Run** the file. Expected: FAIL.
- [x] **Step 3: Implement** per the interfaces.
- [x] **Step 4: Run** the full unit suite and the lint checks.
- [x] **Step 5: README and commit.** Add `lake sql` and the scratch paragraph. Then PR, merge on green. Message: "Query every lake table with DuckDB; scratch tables on request".

### Task 5: `debox.Datasets` and `debox notebook`

**Files:**
- Create: `src/debox/lake/facade.py`, `src/debox/lake/notebook.py` (handler `notebook.open`)
- Modify: `src/debox/__init__.py` (export `Datasets`), `src/debox/lake/cli.py` or `src/debox/cli.py` (top-level `debox notebook`)
- Test: `tests/unit/test_datasets_facade.py`

**Interfaces:**
- Consumes: everything above; `debox.items.facade.ItemList`/`Item` for display; `debox.storage.jupyter.strip_outputs`.
- Produces:
  - `Datasets(*, settings=None, dispatcher=None)` with:
    - `tables() -> ItemList`, `describe(table) -> Item`;
    - `sql(query, *, max_rows=None, scratch=False) -> pa.Table`;
    - `read(table, *, version=None) -> pa.Table`;
    - `write(table, data, *, mode="append", allow_classification=False) -> Item`;
    - `history(table, *, limit=None) -> ItemList`;
    - `refresh() -> list[str]`;
    - `close()`, context manager.

    Failures raise `OperationError`.
  - Operation `notebook.open` (S0, params `start` bool, default true):
    - calls `system_scope(home, "workspace")`;
    - writes a JupyterLab config under `state/notebook/` with `ServerApp.root_dir = files/workspace`;
    - sets the pre-save hook to `debox.lake.notebook.strip_if_classified`, which strips when the `workspace` scope's classification is `internal` or above and always clears execution counts;
    - adds no kernel restriction and leaves terminals on;
    - starts `sys.executable -m jupyterlab --config=...` detached, logging to `logs/runs/<run_id>.log`, the same way as `storage.notebook`.
  - CLI: `debox notebook [--no-start]`.

- [x] **Step 1: Write failing tests**
  - Facade:
    - `test_datasets_round_trip`: `write` → `read` → `sql` → `history`, all through the facade; the types are exact.
    - `test_datasets_display_escapes`: a table description containing `<script>` renders escaped in `tables()._repr_html_()`.
    - `test_failure_raises_operation_error`: reading `nope.t` → `OperationError` with `LAKE_NOT_FOUND`.
  - Notebook:
    - `test_notebook_config_no_start`: `notebook.open` with `start=False` writes a config whose root is `files/workspace`; the `workspace` scope is a system scope.
    - `test_strip_hook_threshold`: a `public` workspace keeps outputs but clears counts; an `internal` one strips outputs.
- [x] **Step 2: Run.** Expected: FAIL.
- [x] **Step 3: Implement** per the interfaces.
- [x] **Step 4: Run** the full suite and lint. Then manual check: `debox notebook` in a temp home; JupyterLab opens a blank notebook; in a cell, `from debox import Datasets; Datasets().tables()` renders.
- [x] **Step 5: README and commit.** Add a notebook section with the `Datasets` example from the spec, and tick this plan. Then PR, merge on green. Message: "Add debox.Datasets and debox notebook".

### Task 5b: `run.sh` / `run.bat` (owner request, 2026-12-06)

- [x] `run.sh` and `run.bat` at the repo root, both run from the user's work folder:
  - `DEBOX_HOME` is that folder;
  - `TEMP`, `TMP` and `TMPDIR` are its `temp/` sub-folder, created if missing;
  - they then run `uv run --project <repo> --extra data --extra notebook debox notebook --wait`.
- [x] `debox notebook --wait` keeps JupyterLab in the foreground. The server shares the terminal's process group, so Ctrl-C (with `answer_yes`, no y/n prompt) and closing the window stop it and its kernels directly. debox waits for it, then kills the tree if it is still running.
- [x] Line endings are pinned in `.gitattributes` (`*.sh` LF, `*.bat` CRLF).
- [x] Tests run each script against a fake `uv` on its own OS and check the environment it received.
- [x] Manual check: `run.sh` from a scratch folder starts JupyterLab on `files/workspace`; a notebook saved through the API loses its outputs.
- [x] Manual check, with a kernel running: Ctrl-C (SIGINT to the group) and closing the window (SIGHUP) each leave no server or kernel behind, in about 3 s.

