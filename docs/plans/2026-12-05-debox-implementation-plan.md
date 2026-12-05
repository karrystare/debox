# debox Implementation Plan

> **For agentic workers:** execute task by task. Each task is red → green → commit. Checkboxes (`- [ ]`) track progress; `- [x]` is already on `main`. Do not start a phase until the previous phase's acceptance check passes. Follow `CLAUDE.md`: every operation is a `Handler` run through the `Dispatcher`, and engine code lives behind `DatabaseAdapter`.

**Goal:** Build debox across all four layers of the [design proposal](../proposal/design-proposal.md): personal infrastructure, reusable toolbox, engineering applications and the engineering workspace. A dedicated local backup flow protects all state. Git holds fresh source only.

**Baseline:** `main` at `f9a9af8` (fetched 2026-12-05). This revision is rebased on that code. Earlier drafts assumed a different module layout, different exit codes and a different fixture schema.

**Architecture (as built on main):**
- `debox.contracts`: versioned `ExecutionResult`, `DatasetManifest` (`to_json`, `write(dir)`, `load`, `verify(dir) -> list[str]`), `ManifestFile.from_path` (hashes the file), `CatalogSnapshot`, `ErrorCategory`, `ExitCode`. Exit codes: 0 ok/partial, 1 execution, 2 invalid input, 3 permission, 4 unsupported, 5 quality.
- `debox.runtime`: `Handler` lifecycle (`on_init` / `on_handle` / `on_shutdown`, state machine) and the `Dispatcher` (tracks active runs, turns failures into results, reports unexpected exceptions by type name only).
- `debox.handlers.build_dispatcher(settings, adapters=...)` registers everything. Dependencies are injected through constructors.
- `debox.modules.database`: `DatabaseAdapter` plus capability components (`connection_probe`, `permissions`, `catalog`), engine-neutral `db.*` handlers, the `debox db …` CLI, and `SnapshotWriter` (atomic staging → `os.replace`).
- `debox.modules.database.types.oracle`: settings (`DEBOX_ORACLE_PASSWORD` / prompt), error diagnosis, connection test, permissions, catalog.
- `connections/oracle/`: Docker fixture (`debox_owner` schema with `customers`, `accounts`, `transactions`, `daily_balances`, the `customer_balances` view; `debox_reader` through `debox_read_role`; `debox_minimal`). CI runs unit tests on Linux, macOS and Windows, plus an Oracle service-container job.

**New code follows the same shape:** each area is a package `src/debox/<area>/` with core functions, `handlers.py` (`register(dispatcher, …)`, called from `build_dispatcher`) and `cli.py` (`register(subparsers)`). Areas: `state`, `vault`, `registry`, `storage`, `datasets`, `workbench`, `mapping`, `backup`, `workspace`. Non-database sources are modules: `modules/transfer` (sftp, owa, http, local) and `modules/files` (csv, parquet, json, excel, zip/tar). Handler names are `<area>.<operation>`.

---

## 0. Ground rules

### 0.1 Git holds fresh source only

The repository contains only what a fresh checkout needs: code, tests, synthetic fixtures, docs, CI and **pristine** templates. It never contains anything that `debox init` or day-to-day use creates.

| Never committed (lives in `DEBOX_HOME`) | Committed |
| --- | --- |
| profiles, registries, lookups, saved queries and revisions, recipes, mapping projects, workspaces and their notebooks, datasets, catalog snapshots, storage scopes, dumps, exports, asset records and notes, logs, backups, `settings.toml` | `src/`, `tests/` (including `tests/fixtures/` synthetic data), `connections/<engine>/` fixtures, `docs/`, `src/debox/templates/` (pristine: `settings.example.toml`, a notebook template with no outputs, asset README skeletons) |

Enforcement (Tasks 1.1, 2.1, 3B.6):
- `debox init` copies pristine templates from package data into `DEBOX_HOME`. Tools never write into the source tree at runtime.
- `state.guard.ensure_outside_worktree(path)` refuses `DEBOX_HOME`, the backup dir, asset roots and any `--output`/`--to` inside a Git worktree (`INVALID_INPUT` / `PATH_IN_SOURCE_TREE`).
- A repository hygiene test in CI fails if a tracked file looks like state.

### 0.2 Every stateful item has a class, and primary state is backed up locally

| Class | Items | Protection |
| --- | --- | --- |
| **primary** | `vault/credentials.sqlite`, `state/registry.sqlite`, `templates/`, `queries/`, `recipes/`, `mappings/`, `workspaces/*/{workspace.toml,notebooks,queries}`, `assets/`, `config/settings.toml`, `state/scopes/` | `debox backup create` (default tier) |
| **data** | `datasets/*/*` published versions, `artifacts/catalog/*` snapshots, `workspaces/*/exports`, `files/*` scopes | `--tier data` (deduplicated by SHA-256) |
| **rebuildable** | `state/assets.sqlite`, `workspaces/*/workspace.duckdb`, `datasets/.staging`, `datasets/*/.claims`, `files/.trash`, `cache/`, `logs/` | Never backed up; rebuilt by `rebuild` commands |
| **external** | keyring secrets | Never backed up; restored profiles report `REBIND REQUIRED` |

Each area declares its items in `STATE_ITEMS` (Task 2.1), so the backup flow (Phase 3B), `doctor` and the hygiene test share one inventory. A new stateful file without a declared class fails a unit test.

### 0.3 Data mapping is in milestone 3

The manual mapping studio and its approval gate are in Phase 3 (Tasks 3.7–3.10). The docs' acceptance scenario *"imported mapping rows with ambiguous keys enter review and cannot generate an approved migration"* is part of milestone 3 acceptance.

## 1. Layer coverage

| Layer | Scope | Phase | Tasks |
| --- | --- | --- | --- |
| **1. Personal infrastructure** | `debox init`, settings, connection vault, keyring secrets, lookup registry, query registry | P2, P3 | 2.1–2.6, 3.6 |
| **2. Reusable toolbox** | connection test ✓, permissions ✓, catalog ✓, extract, DDL, Postgres, profiling, quality, reconciliation, catalog diff; sources: local files, CSV, Parquet, JSON, Excel, zip/tar, SQLite, database dump, SFTP, Exchange mail, HTTP APIs | P1, P3 | 1.1–1.5, 3.1–3.5, 3.11–3.20 |
| **3. Engineering applications** | file storage scopes, dataset publication and registry, run history, extraction cache, DuckDB workbench, notebook, recipes, **mapping studio** | P1, P2, P3 | 1.2, 2.6A, 2.7–2.14, 3.7–3.10 |
| **4. Engineering workspace** | assets in local state, FTS search, inbox, lifecycle, relationships, pages, IDE links, knowledge notes, context bundle | P4 | 4.1–4.8 |
| **State protection** | inventory, backup create/verify/restore/list/prune, repo hygiene | P3B | 3B.1–3B.6 |
| Cross-cutting | contracts ✓, dispatcher ✓, doctor, scanning, retention | P1, P5 | 1.1, 5.1–5.4 |

Delivery order: P1 → P2 → P3 → **P3B** → P4 → P5. Backup lands before the workspace because user-authored assets are the first state that cannot be recreated by re-running something.

## 2. Decisions

| Question | Decision | Why |
| --- | --- | --- |
| Module layout | Keep main's layout; new top-level areas under `src/debox/<area>/` | Matches `CLAUDE.md`. Database engines stay under `modules/database/types/` |
| Exit codes, result, manifest | Use main's `debox.contracts`; changes are additive only | Readers ignore unknown fields and reject other schema versions |
| Cancellation status | No new `Status` value. Ctrl-C → `failed` with code `CANCELLED` | A new enum value would break the contract (`schema_version` bump) |
| Catalog format | Keep JSONL snapshots as built | Already tested. DuckDB reads JSONL directly for diffs |
| Extract format | Parquet through a new `data` extra (`pyarrow`, `duckdb`) | Core install stays dependency-free, as on main |
| Oracle driver | `oracledb>=3.4` in the `oracle` extra (main pins `>=3.0`) | 3.4 adds per-call `fetch_decimals` / `requested_schema` (verified, §R) |
| Secrets | OS keyring; explicit env/prompt mode stays (`DEBOX_ORACLE_PASSWORD`) | As in the docs; external providers wait for a trigger (§6) |
| Asset storage | `DEBOX_HOME/assets/` (primary state, backed up). Component source stays in its own repos, referenced by path | Rule 0.1; the docs were updated to match |
| Backup store | `~/.debox-backups` (setting `backup.dir`), content-addressed, outside `DEBOX_HOME` and outside any worktree | Dedicated, local, separate backup flow |
| Knowledge store | Folded into assets (types `knowledge`, `runbook`, `decision`) | One file + FTS index instead of two stores |
| UI | CLI + JupyterLab + editor links | The docs defer the portal / extension choice |

## 3. Runtime layout and settings

```text
~/.debox/                         # DEBOX_HOME, 0700, never inside a git worktree
├── config/settings.toml          # from templates/settings.example.toml on init      [primary]
├── vault/credentials.sqlite      # profiles + secret refs (no secret values)          [primary]
├── state/registry.sqlite         # lookups, queries, runs, datasets, mappings index   [primary]
├── state/assets.sqlite           # asset FTS/edge index                               [rebuildable]
├── templates/                    # copied pristine templates (user may customize)     [primary]
├── queries/<engine>/<name>.<rev>.sql                                                  [primary]
├── recipes/<name>.toml                                                                [primary]
├── mappings/<project>/{project.toml, revisions/rNNNN.json}                            [primary]
├── assets/<type>/<id>/{asset.yaml, README.md, …}                                      [primary]
├── workspaces/<name>/{workspace.toml, notebooks/, queries/}                           [primary]
├── workspaces/<name>/workspace.duckdb                                                 [rebuildable]
├── workspaces/<name>/exports/                                                         [data]
├── datasets/<name>/<version_id>/{part-*.parquet, manifest.json}                       [data]
├── datasets/.staging/  datasets/<name>/.claims/                                       [rebuildable]
├── artifacts/catalog/<run_id>/   # db.catalog snapshots (main's default)              [data]
├── files/<scope path>/…          # storage scopes: downloads, dumps, mail, api pages  [data]
├── files/.trash/                 # deleted scope files, kept storage.trash_days       [rebuildable]
├── state/scopes/<scope path>.toml  # scope purpose, status, classification            [primary]
├── cache/  logs/                                                                      [rebuildable]
~/.debox-backups/                 # backup.dir, 0700, outside DEBOX_HOME and worktrees
├── objects/<aa>/<sha256>
└── <backup_id>/{manifest.json, verified.json}
```

`src/debox/templates/settings.example.toml` (pristine, committed):

```toml
[defaults]
max_rows = 100_000
max_bytes = "1GiB"
batch_size = 10_000
timeout_s = 30
[extract]
number_scale = 10                       # unconstrained NUMBER / numeric
[workspace]
editor = "code"
asset_roots = []                        # extra roots outside any worktree; DEBOX_HOME/assets is always included
[backup]
dir = "~/.debox-backups"
keep_last = 10
[retention]
staging_hours = 24
default_days = 90
[classification]
by_environment = { prod = "confidential", uat = "internal", dev = "internal" }
[storage]                               # Task 2.6A, 3.15
trash_days = 7
open_warn_days = 14
max_unpack_bytes = "10GiB"
```

Precedence: CLI flags > project `debox.toml` (a git-root file, **read-only**; debox never writes it) > `settings.toml` > built-ins. `state.settings.load()` rejects unknown keys (`BAD_SETTING`). The CLI passes the merged mapping as `Dispatcher(settings)`, where `home` already exists on main.

---

## Phase 1 — Milestone 1: standalone Oracle tools (finish)

### Already on main

- [x] Scaffold: uv, Python 3.12, ruff, pytest markers, CI matrix (Linux/macOS/Windows) plus an Oracle integration job.
- [x] Disposable Oracle fixture in `connections/oracle/` with scoped accounts.
- [x] Contracts: `ExecutionResult`, `DatasetManifest`, `CatalogSnapshot`, error categories, exit codes.
- [x] `Handler` lifecycle and `Dispatcher`; `debox.run` / `debox.session`; `system.operations`.
- [x] `db.connection_test`, `db.permissions`, `db.catalog` (normalized JSONL with `native`, coverage, collection errors, atomic publish).
- [x] Redaction: handler errors carry no credentials, and unexpected exceptions are reported by type name.

### Task 1.1: Additive contract fields and the source-tree guard

**Files:** modify `src/debox/contracts/result.py`, `src/debox/modules/database/handlers.py`, `src/debox/cli.py`; create `src/debox/state/guard.py`; tests

- [x] `Target` gains optional `user` (the authorization identity) and `ExecutionResult` gains optional `safety_tier` (`S0`–`S5`) and `classification`. Both are omitted from JSON when `None`. Test: a round trip, plus `tests/fixtures/contracts/result_partial.json` still loads.
- [x] Each `db.*` handler declares `safety_tier: ClassVar[str]` (`connection_test`, `permissions`, `catalog`: S1). The dispatcher copies it into the result, and `system.operations` lists tiers.
- [x] `guard.ensure_outside_worktree(path)` walks up from the resolved path looking for a `.git` dir or file. If one is found it raises `HandlerError(INVALID_INPUT, "PATH_IN_SOURCE_TREE", …)` naming only the worktree root.
- [x] Apply it in `CatalogHandler._destination` for an explicit `output`. Tests: an output inside a temporary `git init` dir is refused; the default `DEBOX_HOME` path is accepted.
- [x] Ctrl-C: the existing `KeyboardInterrupt` branch in `cli.py` emits a `failed` result with issue code `CANCELLED` (category `execution`; exit stays 130) when `--json` is set. Test with a fake handler that raises `KeyboardInterrupt`.
- [x] Commit: `feat: safety tier, auth identity and source-tree guard`.

### Task 1.2: Dataset publication writer (Layer 3 core)

**Files:** create `src/debox/datasets/publish.py`, `tests/unit/test_dataset_publish.py`; `pyproject.toml` extra `data = ["pyarrow>=17", "duckdb>=1.1"]`

This follows the `SnapshotWriter` pattern. `DatasetManifest.version` is an int, so versions are claimed atomically without needing a registry:

```python
NAME = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,99}$")

class DatasetWriter:
    """Stage files, then publish one immutable version. Mirrors SnapshotWriter."""
    def __init__(self, home: Path, dataset: str, run_id: str):
        if not NAME.match(dataset):
            raise HandlerError(ErrorCategory.INVALID_INPUT, "BAD_DATASET_NAME",
                               "dataset names are lowercase [a-z0-9_.-]")
        self.root, self.dataset, self.run_id = home / "datasets", dataset, run_id
        self.staging = self.root / ".staging" / f"{dataset}--{run_id}"
        self.staging.mkdir(parents=True)

    def _claim_version(self) -> int:
        claims = self.root / self.dataset / ".claims"
        claims.mkdir(parents=True, exist_ok=True)
        n = 1 + max((int(p.name) for p in claims.iterdir() if p.name.isdigit()), default=0)
        while True:
            try:
                (claims / str(n)).mkdir()      # atomic exclusive claim on every OS
                return n
            except FileExistsError:
                n += 1

    def publish(self, *, row_count: int, columns, source, fmt="parquet", tool, tool_version) -> DatasetManifest:
        import pyarrow.parquet as pq           # lazy: core install has no pyarrow
        files = sorted(p.relative_to(self.staging).as_posix()
                       for p in self.staging.rglob("*") if p.is_file())
        if fmt == "parquet":
            rows = sum(pq.ParquetFile(self.staging / f).metadata.num_rows for f in files)
            if rows != row_count:
                raise HandlerError(ErrorCategory.EXECUTION, "ROW_COUNT_MISMATCH", f"{rows} != {row_count}")
        version = self._claim_version()
        manifest = DatasetManifest(
            dataset=self.dataset, dataset_id=self.dataset, version=version,
            version_id=f"{self.dataset}-v{version}-{self.run_id[:8]}", run_id=self.run_id,
            format=fmt, files=tuple(ManifestFile.from_path(self.staging, f) for f in files),
            row_count=row_count, columns=tuple(columns), extracted_at=now_utc(),
            source=source, tool=tool, tool_version=tool_version)
        manifest.write(self.staging)
        _fsync_tree(self.staging)              # files + manifest durable before visible
        final = self.root / self.dataset / manifest.version_id
        os.rename(self.staging, final)         # same filesystem; fails if final exists
        _fsync_dir(final.parent)               # no-op on Windows (directories cannot be opened)
        return manifest

    def discard(self) -> None:
        shutil.rmtree(self.staging, ignore_errors=True)
```

- [x] Tests: publish → `DatasetManifest.load(...).verify(dir) == []`; a row mismatch leaves no version; two writers for the same dataset get versions 1 and 2 (thread test); invalid names are refused; `discard` removes staging; a crashed claim (a claim dir with no version) leaves a gap and is never reused.
- [x] Commit: `feat: atomic dataset publication with claimed versions`.

### Task 1.3: `extract` capability and Oracle batch reader

**Files:** modify `src/debox/modules/database/adapter.py` (`EXTRACT = "extract"`, `BatchReader` protocol, `DatabaseAdapter.extract: BatchReader | None`); create `src/debox/modules/database/types/oracle/extract.py`; tests

```python
class BatchReader(Protocol):
    def describe(self, connection, sql: str, binds: Mapping[str, Any]) -> ExtractSchema: ...
        # arrow schema + columns [{name, type, native_type}] + warnings; parse only, no fetch
    def batches(self, connection, sql: str, binds, size: int, schema) -> Iterator["pa.Table"]: ...
    def table_sql(self, connection, owner: str, table: str, columns: list[str] | None,
                  where: str | None, limit: int) -> str: ...   # validated, quoted identifiers
    def cancel(self, connection) -> None: ...
```

- [x] Oracle type policy, built from `cursor.parse()` + `cursor.description` and passed to `fetch_df_batches(..., fetch_decimals=True, requested_schema=schema)`. Each decision lands in the manifest `columns` (`type`, `native_type`):

  | Oracle | Driver default | debox requests | Note |
  | --- | --- | --- | --- |
  | `NUMBER(p,s)` s>0 | DOUBLE | `decimal128(p,s)` | exact |
  | `NUMBER(p,0)` p≤18 / p>18 | INT64 / DOUBLE | `int64` / `decimal128(p,0)` | exact |
  | `NUMBER` unconstrained, expressions (described with scale `None` or `-127`; verified against the fixture) | DOUBLE | `decimal128(38, number_scale)` | warn `UNCONSTRAINED_NUMBER`; `--number-as double` |
  | `DATE` | timestamp[s] | same | wall clock, no tz |
  | `TIMESTAMP WITH [LOCAL] TIME ZONE` | timestamp, **offset dropped** | table mode: `SYS_EXTRACT_UTC(col)` → `timestamp(unit,"UTC")` | query mode warns `TZ_OFFSET_DROPPED` |
  | `VARCHAR2`/`NVARCHAR2`/`CLOB`/`NCLOB` | large_string | same | LOB ≤ 1 GB |
  | `BLOB`/`RAW` | large_binary | same | |
  | others (XMLTYPE, SDO_GEOMETRY, object types) | exception | — | refused up front: `UNSUPPORTED_COLUMN_TYPE` with the column names; `--exclude-columns` |

- [x] `table_sql` validates owner, table and columns against `all_tab_columns`, quotes identifiers, and uses `FETCH FIRST :limit ROWS ONLY` with `limit = max_rows + 1`, so truncation can be detected (Oracle 12c+; add to the support matrix). `--where` is trusted operator input; values still go through binds.
- [x] Unit tests: a fake cursor description for every row of the table; the unsupported-type refusal.
- [x] Bump `oracle = ["oracledb>=3.4"]` and refresh `uv.lock`.
- [x] Commit: `feat: Oracle batch reader with exact type policy`.

### Task 1.4: `db.extract` handler (Layer 2 → Layer 3)

**Files:** modify `src/debox/modules/database/handlers.py`, `cli.py`, `contracts/manifest.py` (additive `SourceReference.bind_hashes`); tests in `tests/unit/test_database_handlers.py` (fake adapter) and `tests/integration/oracle/test_extract.py`

- [x] `ExtractHandler(DatabaseHandler)`: `name = "db.extract"`, `capability = EXTRACT`, `safety_tier = "S2"`. `extra_params`: `dataset`, `table` | `sql`, `where`, `binds`, `columns`, `exclude_columns`, `max_rows`, `max_bytes`, `batch_size`, `dry_run`, `number_as`.
- [x] Flow:
  1. Validate params, then check the disk budget (`shutil.disk_usage(home/"datasets").free >= 2*max_bytes`, else `DISK_BUDGET`).
  2. `describe`. With `dry_run`, return the SQL, bind **names**, limits, schema and destination without fetching.
  3. Create a `DatasetWriter` and loop over `batches`: `tbl.cast(schema)` (on failure `SCHEMA_DRIFT`), slice at `max_rows`, stop past `max_bytes`, and report `context.progress` when available (Task 2.7).
  4. Close the generator in `finally`. With zero rows, write `schema.empty_table()`.
  5. `publish`, and return `Outcome(report={dataset, version, version_id, truncated, type_warnings})` with the artifact `{type: dataset, format: parquet, path: datasets/<name>/<version_id>}`.
- [x] `SourceReference`: `connection` = profile name or `None`, `query_hash` = sha256 of the SQL, `run_date` when given. Bind values are never stored. **Changed in review:** `bind_hashes` was dropped, because an unsalted hash of a short value (a currency code, a customer id) can be reversed by guessing. Dry runs and reports list bind *names* only.
- [x] Handled failures call `writer.discard()`. A hard crash leaves staging for `dataset.clean_staging` (Task 2.12). Test: the fake adapter raises after 2 batches → no version dir, `failed`, staging gone.
- [x] CLI: `debox db extract --platform oracle (--table OWNER.T | --sql-file F) --dataset NAME [--where … --bind k=v …] [--max-rows N] [--dry-run]`.
- [x] Integration (fixture, `debox_reader`): extract `DEBOX_OWNER.CUSTOMERS`; `test_decimal_roundtrip`, `test_timezone_roundtrip`, `test_unicode_roundtrip`, `test_null_roundtrip` (add NVARCHAR2/TSTZ/NULL/DST-boundary rows to `connections/oracle/fixture/setup.sql` in the same commit if missing); `test_resource_cleanup` (after a `max_rows` break, a second extract on the same handler works); `test_query_cancellation` (cartesian query, 2 s `call_timeout` → `TIMEOUT`, and the connection is still usable).
- [x] Commit: `feat: db.extract with bounded, exact-typed Parquet publication`.

  *As built:* progress reporting waits for Task 2.7. Timeouts use the `call_timeout` param (seconds) and are reported as `DPY-4024`. Cancels are reported as `ORA-01013`. On shutdown, a running fetch is cancelled before its connection closes. Limits that cut the result short give `partial` with the warning `TRUNCATED`.

### Task 1.5: `ddl` capability and `db.ddl` handler

**Files:** `adapter.py` (`DDL = "ddl"`), `types/oracle/ddl.py`, `handlers.py`, `cli.py`, tests

- [x] Oracle: `DBMS_METADATA.SET_TRANSFORM_PARAM(DBMS_METADATA.SESSION_TRANSFORM, 'SQLTERMINATOR', TRUE)`, then `GET_DDL(type, name, owner)` per object. Objects come from a given catalog snapshot (`--snapshot DIR`) or an `ALL_OBJECTS` listing. Order with `graphlib.TopologicalSorter` over snapshot `dependencies`; cycles become warnings.
- [x] Output: a `DatasetWriter` version with `format="sql"`, files `ddl/<owner>/<type>/<name>.sql` + `order.txt`, and `row_count` = object count. Denied objects (`ORA-31603`) → `partial`.
- [x] Integration: `debox_reader` → partial with denials; the owner → full, tables before views.
- [x] Commit: `feat: db.ddl export in dependency order`.

  *As built:*
  - **Objects come from a live `ALL_OBJECTS` listing.** The `--snapshot DIR` input is deferred until a workflow needs offline ordering.
  - **Ordering:** edges come from `ALL_DEPENDENCIES`, plus index → table, plus foreign key → parent table. `ALL_DEPENDENCIES` does not record foreign keys; the fixture showed `ACCOUNTS` ordered before `CUSTOMERS` without them.
  - **Packages and types** are exported as `PACKAGE_SPEC`/`PACKAGE_BODY` and `TYPE_SPEC`/`TYPE_BODY`, because `GET_DDL('PACKAGE')` returns the body too.
  - **Skipped objects:** indexes behind constraints, generated objects, recycle-bin objects and materialized-view container tables.
  - **Files:** `ddl/<schema>/<type>/<name>.sql` (unsafe characters %-escaped) plus `order.txt`.
  - **Reader result changed:** `debox_reader` sees the objects but gets `ORA-31603` for every one, because `DBMS_METADATA` needs `SELECT_CATALOG_ROLE` for another schema. The result is therefore `failed` with `DDL_UNAVAILABLE` (permission, exit 3), not `partial`. `partial` applies when only some objects are denied.

**Phase 1 acceptance (milestone 1):** ✅ met 2026-12-05 (CI Oracle job, plus a manual CLI run as `debox_reader`: catalog → success, extract → `accounts-v1`, ddl → exit 3, no password in any output). CI's Oracle job passes `uv run pytest -m oracle` including extract, DDL and round trips. A clean checkout plus the fixture produces a catalog snapshot and an extract as `debox_reader`, with machine-readable results and no credentials in any output.

---

## Phase 2 — Milestone 2: personal infrastructure + local analytical workflow

### Task 2.1: `debox init`, settings, state inventory

**Files:** create `src/debox/state/{__init__,paths,settings,inventory,init,handlers,cli}.py`, `src/debox/templates/{settings.example.toml,notebook/reconciliation.ipynb,assets/*.md}` (package data in the wheel), tests

- [x] `paths.home(settings)` uses `settings["home"]`, then `DEBOX_HOME`, then `~/.debox`, through `guard.ensure_outside_worktree`, and creates the dir `0700` (POSIX).
- [x] `inventory.StateItem(glob, cls, kind)` with `cls ∈ {primary, data, rebuildable, external}` and `kind ∈ {sqlite, file, dir}`. Each area module exposes `STATE_ITEMS`. `inventory.all_items()` collects them, and `inventory.classify(path)` returns the single matching item.
- [x] Handler `state.init` (CLI `debox init`): creates the layout, copies templates without overwriting, writes `settings.toml` from the example if missing, and reports what it created. It is idempotent.
- [x] Tests: init twice → the second run creates nothing; init into a worktree is refused; **inventory completeness**: after a smoke scenario (init + fake extract + lookup set + workspace create), every file under `DEBOX_HOME` classifies to exactly one item.
- [x] Commit: `feat: debox init with pristine templates and state inventory`.

  *As built:*
  - **Inventory scope:** items are declared for the areas that exist today: settings, templates, datasets (versions, staging, claims) and catalog snapshots. Vault, registry, workspaces, assets, cache and logs add theirs in their own tasks, so the completeness test grows with them. An item of kind `dir` covers its contents. `*` does not match dot names, so staging and claims never count as dataset versions.
  - **Templates:** only `settings.example.toml` ships now. The notebook template comes with Task 2.11 and the asset skeletons with Phase 4.
  - **Settings:** `state.settings.load()` validates against the pristine example. Unknown keys and wrong types give `BAD_SETTING`, and `classification.by_environment` accepts the user's own environment names. `init` reports a bad file as a warning and never rewrites it. The CLI does not load `settings.toml` into the Dispatcher yet, and project `debox.toml` precedence is not built: no handler reads these settings until the vault and registry tasks.
  - **Home lookup:** database handlers now find the home through `state.paths.home`, so the default catalog location is also refused inside a worktree.

### Task 2.2: SQLite helper with migrations

**Files:** `src/debox/state/sqlite.py`, tests

```python
def open_db(path: Path, migrations: list[str]) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path, isolation_level=None)
    con.row_factory = sqlite3.Row
    for pragma in ("foreign_keys = ON", "journal_mode = WAL", "busy_timeout = 5000"):
        con.execute(f"PRAGMA {pragma}")
    v = con.execute("PRAGMA user_version").fetchone()[0]
    if v > len(migrations):
        raise HandlerError(ErrorCategory.UNSUPPORTED, "STATE_TOO_NEW",
                           f"{path.name} schema v{v} is newer than this debox (v{len(migrations)})")
    for i, sql in enumerate(migrations[v:], start=v + 1):
        con.executescript(f"BEGIN; {sql}; PRAGMA user_version = {i}; COMMIT;")
    return con
```

- [x] One shared `fts_query(text)` helper quotes each whitespace token as an FTS5 phrase. Test inputs: `ORA-01031`, `a:b`, `NEAR`, an unbalanced `"`.
- [x] Tests: idempotent migrations, `STATE_TOO_NEW`, file mode `0600` on POSIX, two concurrent writers under `busy_timeout`.
- [x] Commit: `feat: sqlite migrations helper`.

  *As built:*
  - **Migration race fixed:** the sketch above read `user_version` before taking the write lock, so two processes opening a fresh file would both apply migration 1. Each migration now runs in `BEGIN IMMEDIATE` and re-reads the version under the lock. Connections use `autocommit=True` (Python 3.12), so `executescript` does not commit early.
  - **Failed migrations** roll back entirely.
  - **File mode:** new files are created `0600` before SQLite opens them.
  - **Transactions:** callers open their own with `BEGIN` / `COMMIT`.
  - **WAL files:** the `-wal` and `-shm` files belong to their database's inventory item; each area declares this when it adds a database (vault, registry).
  - **WAL switch retried:** switching a fresh file to WAL fails at once with `SQLITE_BUSY` while another connection holds it (the busy timeout does not apply), so it is retried for up to the busy timeout.

### Task 2.3: Connection vault (`vault.*`)

**Files:** `src/debox/vault/{profiles,handlers,cli}.py`, tests. DB `vault/credentials.sqlite` (primary).

```sql
CREATE TABLE profiles (id TEXT PRIMARY KEY, name TEXT NOT NULL UNIQUE, platform TEXT NOT NULL,
  environment TEXT, params_json TEXT NOT NULL,   -- adapter connection_params only, never secrets
  secret_ref TEXT, classification TEXT NOT NULL DEFAULT 'internal',
  tags_json TEXT NOT NULL DEFAULT '[]', archived_at TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE profile_aliases (alias TEXT PRIMARY KEY, profile_id TEXT NOT NULL REFERENCES profiles(id));
CREATE TABLE connection_tests (run_id TEXT PRIMARY KEY, profile_id TEXT NOT NULL REFERENCES profiles(id),
  status TEXT NOT NULL, error_code TEXT, at TEXT NOT NULL);
CREATE TABLE access_history (profile_id TEXT NOT NULL, operation TEXT NOT NULL, run_id TEXT, at TEXT NOT NULL);
```

- [x] Handlers: `vault.add`, `vault.list`, `vault.show`, `vault.search`, `vault.edit`, `vault.rename` (keeps the id), `vault.clone`, `vault.archive`. `params_json` is validated against `adapter.connection_params` through the injected `AdapterRegistry`. `password`/`pwd`/`secret*` keys are refused (`SECRET_IN_SETTINGS`). The classification default comes from `settings.classification.by_environment`.
- [x] **Profile resolution for `db.*`:** inject a `ProfileResolver` into the database handlers (`build_dispatcher(..., profiles=…)`), the same constructor-injection pattern as adapters. When params contain `profile`, `DatabaseHandler._settings` merges the stored params under the explicit ones (explicit wins) and asks the resolver for the secret. Without the vault (resolver `None`), explicit params plus env/prompt keep working, so tools stay usable on their own. Every use writes `access_history` and fills `Target.profile` / `Target.user`.
- [x] Tests (fake adapter): rename keeps the id; alias/name/id resolution; secret keys refused; `db.connection_test` with `profile=` reaches the fake adapter with the merged params.
- [x] Commit: `feat: connection vault and profile resolution`.

  *As built:*
  - **Rename** leaves the old name as an alias, so scripts that used it keep working; a profile can take its own old name back. Names and aliases share one namespace.
  - **Search** is a case-insensitive "every word appears somewhere" match over name, platform, environment, tags, params and aliases. No FTS table: the vault is small.
  - **Clone** copies params, environment, classification and tags, never the secret binding.
  - **Archived** profiles are hidden from `list` (unless `include_archived`) and refused by `db.*` (`PROFILE_ARCHIVED`).
  - **Resolution** happens before the adapter is chosen, so `--platform` is optional with `--profile` (`PROFILE_PLATFORM_MISMATCH` if both disagree). The canonical name, not the alias used, goes into `Target.profile`. Resolving never creates the vault file. `build_dispatcher` defaults to `VaultResolver`; handlers built directly (unit tests) have no resolver and treat `profile` as a label.
  - **Secrets:** stored params never contain one; the adapter still reads the password from `password_env` or a prompt. Asking the resolver for the bound secret arrives with the keyring in task 2.4.
  - **Classification default** reads `config/settings.toml` directly, since settings are not yet loaded into the Dispatcher.
  - `db` CLI: `--timeout` no longer defaults on the command line, so a profile's stored timeout is not overridden.

### Task 2.4: Keyring secrets (`vault.bind`, `vault.rotate`, `vault.test`)

- [x] `bind` uses `getpass` (or `--stdin`) and stores the value with `keyring.set_password("debox", profile_id, value)`, setting `secret_ref = "keyring:debox/<id>"`. `resolve` raises `SECRET_UNAVAILABLE` with a re-bind hint when the ref is missing, the keyring is locked or there is no backend.
- [x] `rotate` stores the new value under `<id>:next`, runs the adapter's connection probe, and promotes it only on success (`ROTATION_FAILED` otherwise).
- [x] `vault.test [NAME | --tag | --env] [--jobs 4]` runs a bounded `ThreadPoolExecutor` over probes, writes `connection_tests`, and isolates failures per profile.
- [x] README notes: macOS Keychain ACLs are tied to the Python binary (recreating `.venv` triggers a prompt); headless Linux needs Secret Service or the env-var mode.
- [x] Tests use an in-memory fake keyring backend; no secret appears in any result JSON or log.
- [x] Add the `vault = ["keyring>=25"]` extra, imported lazily.
- [x] Commit: `feat: keyring secret binding, rotation and group tests`.

  *As built:*
  - **Adapter API:** `resolve_settings(params, *, secret=None, prompt=True)`. The keyring value replaces the env var and prompt; group tests and rotation pass `prompt=False`, so a profile without a secret fails instead of blocking on a prompt.
  - **Precedence:** an explicit `password_env` in the request beats the bound secret. The secret travels next to the merged params as an attribute (`ProfileParams.secret_ref`), never as a param, so it cannot reach results or run history.
  - **Secret keys** are the profile id (`keyring:debox/<id>`), so renames keep them and clones start unbound.
  - **Rotation** stores `<id>:next`, probes with it, and always deletes `:next` afterwards. On failure the error takes the probe's category (for example `permission`) with code `ROTATION_FAILED`; the old secret is untouched.
  - **Group tests** write one `connection_tests` row per profile (`run_id` = `<run_id>:<profile_id>`, the key of the shipped migration) and return `partial` when some fail.
  - **CLI:** `vault bind|rotate NAME [--stdin]` prompts with `getpass`; a secret is never accepted as an argument.
  - Run-history sanitizing of `value` lands with Task 2.7, as planned.

### Task 2.5: Profile import/export

- [x] `vault.export` is metadata-only (`secret_ref: null, rebind_required: true`), written to a path checked by `ensure_outside_worktree`. `vault.import` computes conflicts first; with conflicts and no `on_conflict` it writes nothing (`IMPORT_CONFLICTS`); otherwise it applies `skip|rename|replace` in one transaction.
- [x] Commit: `feat: metadata-only profile import/export`.

  *As built:*
  - **File:** JSON `{format: "debox.vault.profiles", schema_version: 1, profiles: [...]}` with id, name, platform, params, environment, classification, tags, aliases and archived_at. `secret_ref` is always null; `rebind_required` is true only for profiles that had a secret. Written mode `0600`, never over an existing file (`FILE_EXISTS`).
  - **Import is all or nothing:** every entry's params are checked against the adapter (secret keys, unknown platform or param) and the file's shape (other `format` or `schema_version`, a non-null `secret_ref`, duplicate or invalid names → `BAD_IMPORT`) before any write.
  - **Conflicts** match by name or alias first, then id. `skip` leaves the existing profile; `rename` adds `<name>-imported[-N]` with a new id; `replace` updates the existing profile in place, keeping its id, aliases and history, and keeps its secret binding unless the platform changed.
  - New profiles keep the exported id, so a machine move keeps ids; aliases come along when free (`aliases_skipped` otherwise). A `REBIND_REQUIRED` warning lists the profiles to `vault bind`.
  - The export path takes a free path checked by `ensure_outside_worktree`; it moves to a storage scope default with Task 2.6A.

### Task 2.6: Lookup registry (`registry.*`)

**DB:** `state/registry.sqlite` migration 1.

```sql
CREATE TABLE lookups (namespace TEXT NOT NULL, key TEXT NOT NULL, value_json TEXT NOT NULL,
  tags_json TEXT NOT NULL DEFAULT '[]', description TEXT, updated_at TEXT NOT NULL, PRIMARY KEY (namespace, key));
CREATE TABLE lookup_history (namespace TEXT, key TEXT, value_json TEXT, changed_at TEXT, op TEXT);
CREATE VIRTUAL TABLE lookups_fts USING fts5(namespace, key, description, tags);  -- content-storing: contentless cannot DELETE
```

- [x] Handlers `registry.set/get/list/search/delete/history/export/import/diff`. Import previews by default. History and FTS rows are written in the same transaction. The `defaults` namespace joins precedence under `settings.toml`.
- [x] Test, the docs' example: `debox.run("registry.set", {"namespace": "mappings", "key": "currency", "value": {"704": "VND", "840": "USD"}})`, then get.
- [x] Commit: `feat: lookup registry`.

  *As built:*
  - **Migration 1** adds a `value` column to `lookups_fts`, so values are searchable (`VND` finds the currency map), and an index on history. `registry.sqlite` and its `-wal`/`-shm` are in the state inventory.
  - **Values** are any JSON (no NaN, at most 1 MiB). Keys inside values that look like secrets are refused (`SECRET_IN_SETTINGS`), as in the vault.
  - **`set`** keeps tags and description unless given; setting the same value again is a no-op with no history row (`changed: false`). `delete` keeps a history row.
  - **`diff`** compares two namespaces (for example `mappings-dev` and `mappings-prod`): keys only on one side and keys whose values differ. Comparing a file with the registry is the import preview.
  - **Import** checks the whole file first and previews by default (`added`, `changed`, `unchanged`); `apply` writes added and changed entries in one transaction.
  - **CLI:** `debox registry set NS KEY VALUE` stores text (so `007` keeps its zeros); `--json-value` parses JSON.
  - **Deferred:** the `defaults` namespace joining settings precedence waits until settings are loaded into the Dispatcher (not yet wired; see task 2.1).
  - `write_new` (new 0600 file, never overwritten, outside worktrees) moved to `debox.state.files`, and the SQLite `transaction()` helper to `debox.state.sqlite`, shared by the vault and registry.

### Task 2.6A: File storage scopes (`storage.*`)

A **storage scope** is a named, persistent folder under `DEBOX_HOME/files/` that keeps files inside debox and easy to find. It is a management handle, not a file system wrapper:
- **for code:** the scope hands out a plain `pathlib.Path` that has been checked to lie inside it, so drivers, pyarrow, DuckDB and `open()` use it as normal;
- **for the user:** it adds the management functions: list, search, move, delete, status.

Debox does not track individual files. Anything under the scope's folder belongs to it.

**Files:** `src/debox/storage/{scope,provider,handlers,cli}.py`, tests. Scope records: `state/scopes/<scope path>.toml` (primary: purpose, status, classification, created by which run). Data: `files/<scope path>/…` (data). There is no SQLite index: listing and search walk the disk.

```python
scope = storage.scope("downloads/sftp-bank", create=True, purpose="bank statements")
p = scope.path("2026-12/stmt.csv")   # plain Path, checked inside the scope; parent dirs created
p.write_bytes(data)                  # normal Path use from here on
scope.child("2026-12")               # scopes are multi-level
scope.search(name="stmt*", newer_than="7d", text="IBAN")
scope.duckdb_source("**/*.parquet")  # read_parquet([...]) literal with quotes doubled
scope.mark("done")                   # open | done | archived
```

- [x] **Containment, checked when a path is handed out and in every management operation.** The real path (`os.path.realpath`, compared with `os.path.normcase` on Windows) must sit under the scope root's real path. `..`, absolute paths, and symlinks or junctions out are refused with `PATH_OUTSIDE_SCOPE`, and so are Windows reserved names. What code does with the returned `Path` afterwards is not policed.
- [x] **Multi-level:** a scope path is `/`-separated segments, each following the dataset-name rule. A child inherits its parent's classification unless it sets its own, and listing a parent includes its children.
- [x] **Not forgotten:** a scope is `open` until marked `done` or `archived`. `storage.list` shows open scopes first with their size, file count and age. `doctor` (Task 5.1) warns about open scopes older than `storage.open_warn_days`.
- [x] **Injection:** `build_dispatcher(..., storage=StorageProvider(home))`, the same pattern as adapters and profiles. A handler that writes files asks `self._storage.for_run(operation, run_id, scope=None)` and gets a scope: by default `<area>/<yyyy-mm-dd>/<run_id[:8]>`, or the one named by a `scope` param. Output-path options (`db.catalog --output` and later exports) default to a scope; explicit outside paths keep their `ensure_outside_worktree` check.
- [x] **DuckDB:** `ws.attach scope:downloads/sftp-bank/**/*.parquet --as bank` creates a view over the matched files.
- [x] **Handlers (all S0):**
  - `storage.create`, `storage.list` (a tree; `--status`), `storage.show` and `storage.ls`;
  - `storage.search`: name glob, size and age filters, and an optional text match over files up to 10 MiB, bounded to 200 hits;
  - `storage.mkdir` and `storage.move` (within or between scopes);
  - `storage.delete`, which moves to `files/.trash`, and `storage.restore`;
  - `storage.mark` and `storage.gc` (empties trash older than `trash_days`; `--dry-run`).
- [x] **Settings:** `[storage] trash_days = 7`, `open_warn_days = 14`.
- [x] **State items:** `state/scopes/**` (primary, file), `files/*` (data, dir; `*` skips `.trash`) and `files/.trash` (rebuildable, dir).
- [x] **Tests:**
  - escape attempts are refused: `..`, absolute paths, a symlink out and a junction on Windows CI;
  - a nested scope inherits its classification;
  - search across children;
  - delete → restore round trip;
  - DuckDB reads a scope under a path containing `Công Việc` and an apostrophe.
- [x] Commit: `feat: file storage scopes`.

  *As built:*
  - **API:** `open_scope(home, name, create=, purpose=, classification=, created_by=)` and `StorageProvider(home=None)`, whose `scope(settings, name)` and `for_run(settings, operation, run_id, scope=None)` take the dispatcher settings like `VaultResolver`. Creating a scope also records any missing parents, so `storage.list` shows the whole tree.
  - **Path checks:** `scope.path()` refuses `..`, absolute paths, backslashes and drive letters, Windows reserved names and trailing dots/spaces, then compares real paths. A symlink out is refused, and listing and search skip it. `a/./b` normalizes to `a/b` and is allowed. Junctions are covered by the same real-path check; there is no Windows-only junction test (creating one needs `mklink` in CI).
  - **Records** are written by hand as `key = "json-quoted value"` lines, which is valid TOML and needs no writer dependency.
  - **Search** (`storage.search`) runs over every top-level scope, or one scope with its children, and reports `truncated` when the 200-hit cap cuts it short.
  - **Trash:** `storage.delete` moves a file, a folder, or a whole scope with its children and their records into `files/.trash/<id>/`. `storage.restore` with no id lists the trash. `storage.gc` uses `storage.trash_days` from settings.toml.
  - **DuckDB** joins the `data` extra (it was planned for the workbench); `duckdb_source()` is tested against DuckDB under a home containing `Công Việc` and an apostrophe.
  - **Injection** is wired (`build_dispatcher(storage=…)`), but no handler writes through it yet. `db.extract` and `db.catalog` keep writing to `datasets/` and `artifacts/catalog/`. The first users are the workbench exports and the Phase 3 transports.

### Task 2.7: Run history (dispatcher hook)

**Files:** `src/debox/runtime/dispatcher.py` (optional `run_store` injection), `src/debox/runtime/handler.py` (optional `HandlerContext.progress`), `src/debox/state/runs.py`, tests. Registry migration 2.

```sql
CREATE TABLE runs (run_id TEXT PRIMARY KEY, operation TEXT NOT NULL,
  status TEXT NOT NULL,                     -- running | success | partial | failed | abandoned
  attempt_of TEXT REFERENCES runs(run_id), params_json TEXT NOT NULL,   -- sanitized
  pid INTEGER, heartbeat_at TEXT, safety_tier TEXT, started_at TEXT NOT NULL,
  duration_ms INTEGER, error_code TEXT, result_json TEXT);
CREATE TABLE run_events (run_id TEXT NOT NULL REFERENCES runs(run_id), at TEXT NOT NULL,
  kind TEXT NOT NULL, detail_json TEXT);    -- phase | progress | timeout | cancel
```

- [x] `Dispatcher(…, run_store=None)` calls `run_store.started(request)` before `handle` and `run_store.finished(result)` after. With no store, behaviour is unchanged and existing tests are untouched. `HandlerContext.progress(**counters)` defaults to a no-op and is throttled to 10 s. Events also go to `logs/<run_id>.jsonl`.
- [x] Sanitizing: values under `binds`, `password`, `secret*` and `vault.*` `value` keys are replaced by sha256.
- [x] Handlers `runs.list [--failed]`, `runs.show`, `runs.retry RUN_ID` (re-dispatches the stored params with `attempt_of`; refused if hashed values are not supplied again).
- [x] Tests: crash → `running` → `abandoned` once the pid is gone; retry linkage; `db.extract` progress events.
- [x] Commit: `feat: persistent run history and retries`.

  *As built:*
  - **Package:** `debox.runs` (`store`, `handlers`, `cli`) rather than `state/runs.py`, following the area layout. Migration 2 also indexes `runs.started_at` and `run_events.run_id`.
  - **Dispatcher:** `Dispatcher(run_store=...)` and `dispatch(..., attempt_of=)`. `build_dispatcher(runs=...)` defaults to a `RunStore` on `DEBOX_HOME`. A store error is logged as a warning and never fails the run. Ctrl-C or SIGTERM during a run records `failed` + `CANCELLED` with a `cancel` event before re-raising. (The CLI's printed cancelled result still carries its own run id.)
  - **Progress:** `HandlerContext.progress(**counters)` routes to the handler's current run and is throttled with the dispatcher's clock (10 s). `db.extract` reports `rows` and `arrow_bytes` after every batch. Only `progress` and `cancel` events exist so far.
  - **Nothing is recorded until `DEBOX_HOME` exists,** so a stray command never creates it. While fixing this, `open_db` now creates missing state folders with mode `0700`.
  - **Abandoned:** reading the history marks `running` rows abandoned when their pid is gone (POSIX `kill(pid, 0)`, Windows `OpenProcess`; the current process is never reaped) or their heartbeat is over 24 h old (pid reuse).
  - **Retry:** `runs.retry RUN_ID [params]` merges supplied params over the stored ones. Any value still hashed gives `RETRY_NEEDS_VALUES` with its dotted path. `runs.*` and running runs are not retried. CLI: `debox runs retry ID --bind d=2026-12-01 [--params-json '{...}']`.
  - **Tests** get an isolated `DEBOX_HOME` (autouse fixture in `tests/conftest.py`), so no test touches `~/.debox`.

### Task 2.8: Dataset registry (`dataset.*`)

Registry migration 3:

```sql
CREATE TABLE datasets (name TEXT PRIMARY KEY, tags_json TEXT NOT NULL DEFAULT '[]', purpose TEXT,
  classification TEXT NOT NULL DEFAULT 'internal', retention_days INTEGER);
CREATE TABLE dataset_versions (version_id TEXT PRIMARY KEY, dataset TEXT NOT NULL REFERENCES datasets(name),
  version INTEGER NOT NULL, run_id TEXT, format TEXT, path TEXT NOT NULL UNIQUE, row_count INTEGER, bytes INTEGER,
  manifest_sha256 TEXT NOT NULL, extracted_at TEXT NOT NULL, expired_at TEXT, cache_key TEXT, classification TEXT,
  UNIQUE (dataset, version));
CREATE TABLE dataset_inputs (version_id TEXT NOT NULL, input_version_id TEXT NOT NULL,
  evidence TEXT NOT NULL DEFAULT 'declared', PRIMARY KEY (version_id, input_version_id));
CREATE TABLE artifacts (path TEXT PRIMARY KEY, sha256 TEXT NOT NULL, bytes INTEGER, run_id TEXT,
  source_version_id TEXT, kind TEXT, classification TEXT, created_at TEXT NOT NULL, retention_days INTEGER);
```

- [x] `index(dir)` is idempotent and runs in one transaction. `db.extract` calls it after publish when a registry is injected. An indexing failure leaves the version on disk, and `dataset.rebuild` (scanning `datasets/*/*/manifest.json`, skipping `.staging` and `.claims`) recovers it.
- [x] Handlers `dataset.list/search/show/preview/validate/annotate/rebuild/expire`. `resolve("name" | "name@3" | version_id)`. `validate` = `DatasetManifest.verify()`.
- [x] Docs acceptance test: publish → delete `registry.sqlite` → rebuild → the version is found with the same `version`.
- [x] Commit: `feat: dataset registry with manifest rebuild`.

  *As built:*
  - **Indexing:** `db.extract` and `db.ddl` receive a `DatasetIndexHook` (default `DatasetIndexer`) through `build_dispatcher`, like adapters and profiles. An indexing failure becomes an `INDEX_FAILED` warning naming only the exception type; the version stays published.
  - **Re-indexing** refreshes path, counts and the manifest hash but keeps `expired_at`; declared inputs come from `source.input_version_ids`. `rebuild` also reports versions that are indexed but gone from disk (`VERSION_MISSING`) and manifests it cannot read (`MANIFEST_UNREADABLE`).
  - **Resolve:** a bare name gives the newest unexpired version; `name@N` and version ids also reach expired versions. `dataset.show NAME` lists versions; `show NAME@N` adds columns, files and source.
  - **Validate** re-hashes every file and also reports a manifest changed since it was indexed (`INTEGRITY_FAILED`, execution category).
  - **Search** matches every word against name, purpose, tags and classification. Column names are not indexed.
  - **Expire** marks versions only; deleting files is Task 5.3. The `artifacts` table is created now and filled by later export tasks.

### Task 2.9: DuckDB workbench (`ws.*`)

- [x] `ws.create` writes `workspaces/<n>/workspace.toml` (with `tomli-w`; inputs pinned as `name = "version_id"`), plus `notebooks/` and `queries/`.
- [x] `ws.attach` creates views over `read_parquet` (datasets or `scope:` globs, Task 2.6A), with the path literal's quotes doubled. Test under a dir containing `Công Việc` and an apostrophe.
- [x] `ws.sql` opens `read_only=True`. A writer lock conflict is mapped to `WORKSPACE_BUSY`.
- [x] `ws.materialize` runs `COPY (sql) TO staging` → `DatasetWriter`, with `source.input_version_ids` = the referenced pinned versions, then attaches the result.
- [ ] `ws.load_file` handles csv/parquet/json/xlsx (csv/parquet/json done; xlsx deferred, D14) (xlsx via `openpyxl` in the `data` extra when the DuckDB excel extension is unavailable offline).
- [x] `ws.export` writes to `exports/`, checks classification (`confidential`/`restricted` need `--allow-classification`), records an `artifacts` row, and writes `.types.json` next to CSV/JSON.
- [x] Test: delete `workspace.duckdb` → `ws.attach --all` from `workspace.toml` → same results.
- [x] Commit: `feat: DuckDB workbench`.

  *As built:*
  - **Pins:** `workspace.toml` is written by a small built-in TOML writer (no `tomli-w`). Each input is an inline table: `{ dataset, version_id }`, or `{ scope, format, files = [{ path, sha256 }] }` for scope files. `ws.attach --all` re-checks scope files' sha256 (`SCOPE_INPUT_CHANGED`).
  - **DuckDB sandbox:** every connection sets `allowed_directories` (home `datasets/`, `files/`, the workspace folder), then `enable_external_access = false` and `lock_configuration = true`, so a query cannot read other files, attach databases or install extensions. This guards against mistakes, not hostile SQL.
  - **Locking:** another process holding the write lock gives `WORKSPACE_BUSY`. Only `ws.attach` and `ws.materialize`'s final attach write; `ws.sql`, `COPY` in materialize and `ws.export` use read-only connections.
  - **Materialize:** `COPY (sql) TO` staging → `DatasetWriter` → indexed → attached. Declared inputs are pinned versions whose view name appears as a word in the SQL (may over-declare; not a SQL parse).
  - **load_file** copies the file into scope `workspaces/<name>` under `loaded/` and pins it, so the workspace never depends on the original path.
  - **Export:** classification is the highest of the workspace's, its datasets' and its scopes'. Refuses to overwrite (`FILE_EXISTS`). Formats parquet, csv, json; `.types.json` holds DuckDB types.
  - Other ops: `ws.create/list/show`.


### Task 2.10: Python facade over the Dispatcher

- [x] `debox.Workspace(name)` methods (`extract`, `load_file`, `materialize`, `sql`, `export`) dispatch `ws.*` / `db.extract` through `debox.session(...)`, never core functions (`CLAUDE.md` rule). The test is the docs' worked example with a fake adapter.
- [x] Commit: `feat: Workspace facade`.

  *As built:* `from debox import Workspace` (also `OperationError`). Methods `extract` (dispatches `db.extract`, then `ws.attach` of the new version), `attach`, `load_file`, `materialize`, `sql` (returns rows), `export` (`dataset=` a view or `query=`), `show`, `close`; usable as a context manager. One `debox.session` per `Workspace`; a failed operation raises `OperationError` with the full result. `connection=` is a vault profile and `params=` are bind values, as in the docs' example. The test runs the worked example (CSV instead of xlsx, D14) and checks run history shows every call went through the Dispatcher.


### Task 2.11: Notebook template and recipes

- [x] The pristine template (no outputs, `execution_count: null`) lives in `src/debox/templates/notebook/`. `ws.notebook NAME` copies it into the workspace (user state) and starts JupyterLab (`notebook` extra).
- [x] `recipe.save NAME --from DATASET@N` writes `recipes/NAME.toml` (primary state): inputs `pinned:<version_id>|latest`, an ordered SQL list, params, outputs, and an optional quality rules file. `recipe.run` executes headless through `ws.materialize` and records the additive manifest field `recipe = {name, sha256}`.
- [x] `nb.reproduce PATH` runs `nbconvert --execute` with a fresh kernel.
- [x] Commit: `feat: notebook template and recipes`.

  *As built:*
  - **Template:** `debox/templates/notebook/workspace.ipynb` (parameters cell tagged `parameters`, uses `debox.Workspace`). `ws.notebook W [--name N] [--no-start]` copies it to `workspaces/W/notebooks/` once, then starts `python -m jupyterlab` detached with `DEBOX_HOME` set. New extra `notebook` (jupyterlab, nbconvert, ipykernel).
  - **SQL kept by hash:** `ws.materialize` now saves its SQL to `workspaces/W/queries/<sha256>.sql` and records `source.query_hash`, so `recipe.save` can rebuild the steps.
  - **Params** are DuckDB variables (`SET VARIABLE`, read with `getvariable('name')`), accepted by `ws.sql`, `ws.materialize` and recipes; no text substitution into SQL.
  - **`recipe.save NAME --from REF`** walks the version's lineage within its workspace: inputs made by `ws.materialize` there become earlier steps; others become inputs `pinned:<version_id>` (default) or `latest` (`--latest VIEW`, `'*'` for all). Recipe TOML: `workspace`, `from`, `outputs`, `steps` (dataset, view, sql), `[inputs]`, `[params]`.
  - **`recipe.run NAME [--param k=v]`** re-pins inputs, re-materializes each step through the same code as `ws.materialize`, and adds the additive manifest field `recipe = {name, sha256}`. `recipe.list`/`show` added.
  - **`nb.reproduce PATH`** runs `nbconvert --execute` (600 s per cell) and writes `<stem>.reproduced.ipynb` beside the source; a failing cell gives `REPRODUCE_FAILED` with its last error line.
  - Quality rules are not part of recipes yet (D15). Scope-file views are not recipe inputs: they stay as pinned in the workspace.


### Task 2.12: Staging cleanup

- [x] `dataset.clean_staging [--older-than 24h] [--dry-run]` only touches `.staging`. Claims without versions are left alone (gaps are fine).
- [x] Commit: `feat: staging cleanup`.

  *As built:* `debox dataset clean-staging [--older-than 24h] [--dry-run]`. A folder is kept while anything in it changed within the age, or while its run (the id after `--` in the folder name) is still `running` in run history. Reports removed and kept folders and bytes freed. `storage.scope` now exports `parse_age`.


### Task 2.13: Explainable extraction cache

- [x] Cache components are stored in the additive manifest field `source.cache`: `profile_id`, `user`, `classification`, `platform`, `extractor` (debox + driver version), `query_hash` or `{table, columns, where}`, `bind_hashes`, limits, type-policy options. `cache_key` = sha256 of the canonical JSON.
- [x] `db.extract --reuse [--ttl 24h] [--freshness-sql F]` takes the newest version with the same key that is not expired, is inside the TTL, and passes a quick validate (`--verify` re-hashes). The current `describe` schema must equal the manifest columns, and a freshness probe value must equal the stored one.
- [x] A miss names its first reason: `PARAMS_CHANGED:<bind>`, `AUTH_SCOPE_CHANGED`, `CLASSIFICATION_CHANGED`, `SCHEMA_CHANGED:<col>`, `SOURCE_CHANGED`, `EXPIRED`, `INTEGRITY_FAILED`, `EXTRACTOR_CHANGED`. It is reported in `report.cache`.
- [x] Commit: `feat: explainable extraction cache`.

  *As built:*
  - **Recorded on every extract** (with or without `--reuse`): `source.cache = {key, components, truncated[, freshness]}`; the index stores `cache_key`. Components: `platform`, `profile_id`, `user` (upper-cased), `classification` (from the vault profile), `extractor` (`{debox, driver}`, new `DatabaseAdapter.driver_version()`), `query_hash` of the final planned SQL (covers table, columns, where and the pushed-down limit), `bind_hashes`, and `options` (`max_rows`, `max_bytes`, `run_date`, type-policy options; not `call_timeout`).
  - **Reuse order:** newest same-key version → `EXPIRED` (marked expired, or older than `--ttl`) → `INCOMPLETE` (truncated versions are never reused) → `INTEGRITY_FAILED` (sizes; `--verify` re-hashes) → `SCHEMA_CHANGED:<col>` (current plan columns vs manifest) → freshness (`SOURCE_CHANGED`, or `NO_FRESHNESS_RECORDED` when the old version had no probe).
  - **No same-key version:** the reason compares with the newest keyed version in this order: `AUTH_SCOPE_CHANGED`, `CLASSIFICATION_CHANGED`, `EXTRACTOR_CHANGED`, `PARAMS_CHANGED:<option>`, `PARAMS_CHANGED:<bind>`, `PARAMS_CHANGED:query`; `NO_PREVIOUS_VERSION` if there is none.
  - **Freshness probe** runs through the adapter's reader (`plan_query` + first batch, no binds) and stores `{sql_hash, value}` as text. A probe failure is `FRESHNESS_FAILED`.
  - `report.cache = {requested, hit, key, reason}`. A hit returns the existing version in the usual report shape; no new version is written.


### Task 2.14: Phase 2 acceptance (milestone 2)

- [x] Integration (`oracle` + `notebook` extra): init → profile + fake-keyring bind → extract `DEBOX_OWNER.CUSTOMERS` → workspace → notebook. Then **unset the keyring and password env** and run `nb.reproduce`; it succeeds offline.
- [x] Interrupted extract → no version; `clean_staging` cleans up; the cache tests pass.
- [x] `grep -r debox_reader_pw "$DEBOX_HOME"` finds nothing.
- [x] Every file written during the run sits under `files/`, `datasets/` or `artifacts/`.
- [x] Commit: `test: milestone 2 acceptance`.

  *As built:* `tests/integration/oracle/test_milestone2.py` (runs with `-m oracle`; the Oracle workflow now installs the `vault` and `notebook` extras too). In-memory keyring for the bind; before `nb.reproduce` the keyring is emptied, `DEBOX_ORACLE_PASSWORD` is unset and the kernel gets the failing keyring backend. The interrupted extract raises `KeyboardInterrupt` after the first real batch with cleanup disabled (a crash), so `clean_staging` has something to remove. "Every file under `files/`, `datasets/` or `artifacts/`" is checked as: every file under DEBOX_HOME is a declared state item (`classify`), and the source tree gains no untracked files.


---

## Phase 3 — Milestone 3: cross-engine toolbox, query registry, mapping studio and source integration

### Task 3.1: PostgreSQL adapter

**Files:** `src/debox/modules/database/types/postgres/{adapter,settings,errors,connection_test,permissions,catalog,extract}.py`, `connections/postgres/{README.md,docker-compose.yml,fixture/setup.sql}`, CI job `postgres` (service container `postgres:17`), extra `postgres = ["psycopg[binary]>=3.2"]`

- [x] The fixture mirrors the Oracle model (`debox_owner` schema, the same tables and view, `debox_read_role` → `debox_reader`, `debox_minimal`).
- [x] Error diagnosis by SQLSTATE: `28P01` auth, `42501` permission, `42P01` invisible, `08*` transport, `42601` invalid, `57014` timeout/cancel.
- [x] Batch reader: a server-side cursor with `fetchmany`, then `pa.Table.from_pylist(rows, schema=schema)` with an explicit schema from catalog types. Unconstrained `numeric` follows the Oracle `NUMBER` policy; `timestamptz` becomes UTC.
- [x] `ddl`: only when `pg_dump` is on PATH. Otherwise the capability is absent and the dispatcher reports `unsupported` (exit 4).
- [x] Register in `default_adapters()`.
- [x] Commit: `feat: PostgreSQL adapter`.

  *As built:*
  - **Settings:** `dsn` is `host[:port]/database` only (no user, password, URI or options; the refused DSN is never echoed back), or `--host/--port/--database`. Password from the vault, `DEBOX_POSTGRES_PASSWORD` or a prompt. Sessions are `autocommit` with `default_transaction_read_only=on`.
  - **Binds** are psycopg `%(name)s` placeholders; a literal `%` must be `%%` when binds are passed (always for `--table`, whose limit is a bind).
  - **Types:** int2/4/8 keep their width, `numeric(p,s)` → decimal128/256, unconstrained `numeric` follows the Oracle NUMBER policy, `timestamptz` → UTC, `time` → time64. json/jsonb/uuid/inet/interval/arrays/enums are read as their text form, so no type is refused. Batches use `pa.Table.from_arrays` (row dicts would drop duplicate column names).
  - **Errors:** SQLSTATE rules, plus libpq message matching at connect time (psycopg gives no SQLSTATE there). `call_timeout` sets `statement_timeout` (57014).
  - **DDL is not shipped** (`ddl = None`, exit 4): `pg_dump` needs a client matching the server version (D17).
  - **Catalog** reads `pg_catalog` (visibility `all`); dependencies cover view references only; NOT NULL is reported on columns.
  - Also fixed: `SCHEMA_DRIFT` and `OUTPUT_FAILED` extract errors had no category, which raised `ContractError` instead of failing cleanly (Oracle too).


### Task 3.2: Adapter contract suite

- [x] `tests/integration/test_adapter_contract.py`, parameterized over the available platforms, runs the same assertions on `db.connection_test`, `db.permissions` (the reader sees `customers`, not `transactions`), `db.catalog` coverage, `db.extract` row counts and exact decimal/tz/unicode/null round trips, and the result schema keys.
- [x] Commit: `test: cross-adapter contract suite`.

  *As built:* one file, five checks per engine (connection test stages; reader permissions with `transactions` missing and a proposed grant; catalog coverage and objects; exact unicode/NULL/DST-UTC/decimal/date round trips; engine-neutral result and report keys). Each case loads its own fixture, carries its engine's marker (so the Oracle and PostgreSQL workflows run it, both now path-triggered by this file) and is skipped without that engine's DSN. Names compare case-insensitively; Oracle `DATE` and PostgreSQL `date` compare at day level.


### Task 3.3: Catalog diff (`db.catalog_diff`, S0)

- [x] Two snapshot dirs (`CatalogSnapshot.load` + `verify`), read with DuckDB `read_json`. Match on `(schema, name, object_type)` case-insensitively and show the native case. Statuses: `added|removed|changed|uncertain_removal`. A removal is uncertain when the newer snapshot's coverage for that dataset is `partial`/`denied` or its visibility is `accessible`.
- [x] A cross-engine diff compares normalized types and lists native pairs as documented differences.
- [x] Output: a `DatasetWriter` version named `catalog-diff.<a>.<b>`.
- [x] Commit: `feat: coverage-aware catalog diff`.

  *As built:* `debox db catalog-diff A B` (`db.catalog_diff`, S0). Rows are read with `CatalogSnapshot.read_rows` (the contract's reader; no DuckDB needed) after `verify` (`INTEGRITY_FAILED` otherwise). Objects and columns are diffed; an object is `changed` when its columns changed, and a column when its type or nullability changed. Uncertainty uses the newer snapshot's coverage of `objects`/`columns` (`partial`, `denied`, or visibility `accessible`). Across engines columns compare by `logical_type`; equal logical types with different native types are listed in `report.type_pairs`. Output dataset `catalog-diff.<a[:8]>.<b[:8]>` (or `--dataset`), indexed like extracts.


### Task 3.4: Profiling and quality (`dataset.profile`, `dataset.check`)

- [x] Profiling runs in DuckDB over a published version (S0). Source-side modes are `metadata` (S1) and `sampled` (S2); `exact` (S3) needs `--allow-tier S3`. Every report records its mode, filters, sample and coverage.
- [x] YAML rules (`not_null`, `unique`, `accepted_values`, `range`, `relationship`, `freshness`, `sql`) compile to DuckDB violation queries with samples bounded to 20 rows. Any failure → `failed`, category `quality`, exit 5.
- [x] Commit: `feat: profiling modes and quality rules`.

  *As built:*
  - `debox dataset profile REF` is DuckDB `SUMMARIZE` over every row (mode `local`; the report records mode, filters, sample and coverage). **Source-side modes (`metadata` S1, `sampled` S2, `exact` S3) are not built** (D18): they need a new adapter capability per engine.
  - `debox dataset check REF --rules FILE`: rules are **TOML** `[[rules]]` (stdlib `tomllib`; the project has no YAML dependency), or inline `rules` from Python. All seven rule types compile to violation queries over view `data` (`relationship` adds view `ref`); values are bound as parameters, names quoted. Samples are capped at 20 rows. A failed rule gives `RULE_FAILED`, category `quality`, exit 5; a rule that does not compile gives `INVALID_RULES`.
  - DuckDB runs in memory with file access limited to the versions involved, so a `sql` rule cannot read other files.


### Task 3.5: Reconciliation (`dataset.reconcile`, S0)

- [x] Steps: counts; duplicate keys per side (reported and excluded); key coverage; a canonical row hash (NULL marker ≠ `''`, decimals at the wider scale, UTC ISO timestamps, NFC strings; floats compared by tolerance only); a column-level mismatch extract; **financial groups** with `--group-by branch,currency --measure balance` and exact `decimal(38,s)` sums at tolerance 0.
- [x] Output: a `report` version (`summary`, `mismatches`, `groups` Parquet) whose inputs are both versions.
- [x] Tests: `test_canonical_hash`; a one-cent change is localized to its key, column and group. Integration: Oracle vs Postgres `customers` → full match; change one Postgres balance → exactly one mismatch.
- [x] Commit: `feat: canonical and grouped reconciliation`.

  *As built:* `debox dataset reconcile LEFT RIGHT --key K [--group-by a,b --measure m] [--exclude c] [--float-tolerance x]`.
  - **Canonical values:** columns match by name case-insensitively. NULL stays JSON `null` (≠ `''`). Integers and decimals become `DECIMAL(38, wider scale)`, tz timestamps UTC ISO, dates and naive timestamps ISO, strings NFC, binary hex. The row hash is md5 of the JSON array, so separators cannot collide. Floats stay out of the hash and compare by tolerance.
  - **Output:** a `report`-format version with `summary`, `mismatches` (key JSON, column, left, right; missing keys appear as column `<row>`) and `groups` (exact `DECIMAL(38,s)` sums, equality decided in SQL), inputs = both versions. Any difference → `failed`, category `quality`, exit 5.
  - **Added `exclude`:** the fixture's `created_at` defaults to each database's clock at load time, so a full Oracle-vs-PostgreSQL match needs `--exclude created_at`.
  - `tests/integration/test_reconcile_engines.py` needs both databases, so no single CI workflow runs it; it runs locally.


### Task 3.6: Query registry (`query.*`)

Registry migration 4: `queries`, `query_revisions` (revision = sha256), `query_links`, `queries_fts`.

- [x] `query.save` copies the text to `DEBOX_HOME/queries/<engine>/<name>.<rev12>.sql` (immutable, **primary state**, backed up, never in git). Bind names are parsed with a regex (`shortcut:` it also matches `:x` inside string literals; upgrade to SQLGlot if that bites).
- [x] `query.run NAME --profile P --bind k=v` checks that the binds equal the declared names, then dispatches `db.extract` (or `--preview` for 20 rows).
- [x] `test_parameter_binding`: the value `x' OR '1'='1` returns 0 rows and no error.
- [x] Commit: `feat: query registry`.

  *As built:* `src/debox/queries/` with `debox query save NAME FILE --engine E`, `list [--text]`, `show NAME[@REV]`, `run NAME --bind k=v [connection options]`.
  - Migration 4 creates `queries`, `query_revisions` and `queries_fts`. **`query_links` is not created**: nothing links to queries yet. It comes with the first user (D19).
  - Bind names are parsed per engine: Oracle `:name` (not `::cast`), PostgreSQL `%(name)s`.
  - `query.run` dispatches `db.extract` through the Dispatcher, like `runs.retry`. The child run has its own id and tier, and the dataset defaults to the query name.
  - **`--preview` is not built** (D19): `db.extract` has no unpublished preview mode. Use `--max-rows 20`.
  - `test_parameter_binding` is `tests/integration/postgres/test_postgres_query_run.py`: `x' OR '1'='1` → 0 rows, and a real name → 1 row.


### Task 3.7: Mapping model and state (`mapping.*`)

**Files:** `src/debox/mapping/{model,store,dsl,handlers,cli}.py`, `src/debox/contracts/mapping.py`, tests. State: `DEBOX_HOME/mappings/<project>/` (primary). Registry migration 5.

```sql
CREATE TABLE mapping_projects (name TEXT PRIMARY KEY, source_ref TEXT NOT NULL, target_ref TEXT NOT NULL,
  created_at TEXT NOT NULL);           -- refs: dataset@version or catalog snapshot + object
CREATE TABLE mapping_revisions (project TEXT NOT NULL REFERENCES mapping_projects(name), rev INTEGER NOT NULL,
  sha256 TEXT NOT NULL, parent INTEGER, status TEXT NOT NULL,   -- draft | in_review | approved | rejected | superseded
  note TEXT, created_at TEXT NOT NULL, decided_at TEXT, PRIMARY KEY (project, rev));
```

A revision (`mappings/<project>/revisions/r0003.json`, contract `schema_version: 1`) is immutable once written. Edits create a new draft with `parent`:

```json
{
  "schema_version": 1, "project": "customer-migration", "rev": 3, "parent": 2,
  "source": {"ref": "legacy_clients@4"}, "target": {"ref": "catalog:<snapshot_id>/DEBOX_OWNER.CUSTOMERS"},
  "fields": [
    {"target": "customer_id", "kind": "direct",     "source": ["CLIENT_NO"]},
    {"target": "full_name",   "kind": "expression", "source": ["CLIENT_NM"], "expr": "trim(CLIENT_NM)"},
    {"target": "birth_date",  "kind": "expression", "source": ["DOB"], "expr": "parse_date(DOB, '%Y%m%d')"},
    {"target": "branch_id",   "kind": "lookup",     "source": ["BRANCH_CD"], "lookup": "branch"}
  ],
  "lookups": {"branch": {"key": ["BRANCH_CD"], "on_missing": "error",
              "entries": [{"source": ["001"], "target": 10}, {"source": ["002"], "target": 20}]}},
  "unmapped": [{"source": "CUSTOMER_GRP", "decision": "pending", "note": ""}]
}
```

- [x] `dsl.py` is a whitelisted expression language parsed with `ast`. Allowed calls: `trim, upper, lower, substr, concat, coalesce, cast(x, 'type'), parse_date(x, fmt), nullif, round`. Names must be declared source columns, and only literals are allowed. It compiles to **DuckDB SQL** and to **Python**. There is no `eval` and no attribute access. Test: `__import__('os')` and `CLIENT_NM.__class__` are rejected.
- [x] Handlers: `mapping.create` (refs must resolve), `mapping.show`, `mapping.edit` (new draft from patch JSON), `mapping.compare r1 r2`.
- [x] Commit: `feat: mapping projects, revisions and expression DSL`.

  *As built:* `src/debox/mapping/{dsl,store,handlers,cli}.py` and `src/debox/contracts/mapping.py`. There is **no separate `model.py`**: the contract's `check_revision` is the model, and revisions stay plain JSON dicts.
  - **DSL:** `ast` with a node whitelist. Calls are positional only; names must be the rule's own `source` columns; literals are strings, numbers and `None`. `cast` takes a literal type from a fixed list. It compiles to DuckDB SQL (`to_sql`) and to a closure over a row (`to_python`). A parametrized test runs each function through both and requires equal results, NULLs included.
  - **Revisions:** files are created exclusively (`open("xb")`) and their sha256 goes in `mapping_revisions`. Status lives only in the registry. `mapping.show` reports `intact`.
  - **Refs at create:** the source is pinned as `name@N` (plus `version_id`). The target is a dataset ref, or `catalog:<snapshot_id>/SCHEMA.TABLE`, found among snapshots under `artifacts/catalog/` with the object in `objects`.
  - **Patch** (`mapping.edit`): `fields` are upserted by `target` (`remove: true` deletes), `lookups` are set by name (`null` removes), and `unmapped` entries are upserted by `source`. Structure and expressions are checked before anything is written. Column existence, conflicts and types are left to `mapping.validate` (3.8).
  - **Compare** lists one change per field rule, lookup setting, lookup entry (by source key) and unmapped decision, plus ref changes.


### Task 3.8: Validation and the approval gate

- [x] `mapping.validate PROJECT@rev` produces findings `{level: error|warning, code, where}`:
  - `CONFLICTING_RULES`: two rules for one target column. **error**
  - `AMBIGUOUS_KEY`: one lookup source key maps to different targets. **error**
  - `DUPLICATE_KEY`: same key and same target. warning
  - `UNKNOWN_SOURCE_COLUMN` / `UNKNOWN_TARGET_COLUMN`: checked against the source dataset columns and the target catalog snapshot. **error**
  - `TYPE_INCOMPATIBLE`: by normalized types (for example string → decimal without `cast`). **error**
  - `UNMAPPED_REQUIRED_TARGET`: a NOT NULL target without a rule. **error**
  - `UNMAPPED_SOURCE`: a source column with no rule and decision `pending`. Warning in a draft, **error** at approval.
  - `UNMAPPED_VALUES`: observed distinct source values (DuckDB over the pinned source version) missing from a lookup whose `on_missing = error`, with a bounded sample. **error**
- [x] `mapping.submit` moves draft → in_review. `mapping.approve` re-runs validation and **refuses on any error** (`failed`, category `quality`, exit 5, findings in the report). Approval records `decided_at`, and the revision file stays byte-identical (sha check). `mapping.reject` takes a note.
- [x] Tests: each finding code; approve refused with `AMBIGUOUS_KEY`; approve refused while `CUSTOMER_GRP` is `pending`; approve passes after the decision `ignore` with a note.
- [x] Commit: `feat: mapping validation and approval gate`.

  *As built:* `src/debox/mapping/validate.py`, plus `debox mapping validate|submit|approve|reject`.
  - **Types compare by family** (string, integer, decimal, float, date, timestamp, boolean, binary, other), so Arrow and catalog names agree. Integer widens to decimal and float, decimal to float, and date to timestamp. Anything except binary goes to string. `other` is never flagged.
  - An expression's type comes from its outer call: `cast` gives its type, `parse_date` gives date, the string functions give string, and `coalesce`, `nullif` and `round` keep their first argument's type. A lookup's type comes from its entries' JSON values.
  - **Column names match case-insensitively.** A source column with no `unmapped` entry counts as `pending`.
  - `UNMAPPED_VALUES` compares the pinned version's distinct non-NULL keys as text and samples 20 of them.
  - **Approve** requires `in_review` and an intact sha. On success it marks an earlier approved revision `superseded`. `reject` requires a non-blank note.


### Task 3.9: Spreadsheet review round trip

- [ ] `mapping.export_review PROJECT@rev --to FILE.xlsx|csv` writes sheets `fields`, `lookups`, `unmapped`, `findings`, plus a `meta` sheet with the revision sha. The path is checked by `ensure_outside_worktree`.
- [ ] `mapping.import_review FILE` always creates a **new draft** whose `parent` is the revision named in meta. It reports conflicts and unmapped values immediately and never approves. Importing from a stale parent warns `STALE_PARENT`.
- [x] Docs acceptance test: import a sheet with `BRANCH_CD 001 → 10` and `001 → 11` → the draft has `AMBIGUOUS_KEY` → `mapping.approve` exits 5 → `mapping.generate` refuses with `NOT_APPROVED`.
- [x] Commit: `feat: mapping spreadsheet review import/export`.

  *As built:* `src/debox/mapping/review.py`, with `debox mapping export-review PROJECT --to F.xlsx` and `import-review F.xlsx`. `openpyxl` was added to the `data` extra.
  - **xlsx only:** CSV cannot hold five sheets (D20).
  - Export refuses an existing file. Lists of column names are comma-separated. A multi-column lookup key's value is a JSON array, and an empty lookup is written as one placeholder row.
  - Import replaces fields, lookups and unmapped with the sheet's contents on top of the parent named in `meta`. It checks structure and expressions before writing, then adds a draft and reports findings. Error findings come back as warnings: the import itself succeeded. `STALE_PARENT` is a warning too.
  - The acceptance test covers import → `AMBIGUOUS_KEY` → approve exit 5. The `mapping.generate` → `NOT_APPROVED` step comes with 3.10.


### Task 3.10: Suggestions, generation, apply and report

- [x] `mapping.suggest_columns`: `difflib` name similarity over normalized tokens, plus synonyms from the `mappings` namespace of the lookup registry (e.g. `CLIENT` ~ `customer`), plus type compatibility. It writes ranked suggestions into a draft flagged `suggested`. `mapping.suggest_values`: exact / case-insensitive / trimmed matches between source distinct values and target reference values.
- [x] `mapping.generate PROJECT@rev --format sql|python` runs **only on approved** revisions (`NOT_APPROVED`, exit 5 otherwise). It emits DuckDB SQL (`SELECT … FROM src LEFT JOIN lookup …`) or a Python function, with a header naming the project, rev and sha. Output goes to stdout or `--to` outside the worktree.
- [x] `mapping.apply PROJECT@rev --input legacy_clients@4 --dataset customers_migrated` runs the generated SQL in a workbench and publishes a derived version whose `input_version_ids` include the source version, with the additive manifest field `mapping: {project, rev, sha256}`.
- [x] `mapping.report` gives coverage (% target columns mapped, % source values covered), findings and decisions.
- [x] Milestone 3 acceptance adds: apply the approved docs example (CLIENT_NO, CLIENT_NM, DOB, BRANCH_CD, CUSTOMER_GRP ignored) to a synthetic legacy dataset (`tests/fixtures/mapping/legacy_clients.csv`), then `dataset.reconcile` against the expected fixture with zero mismatches.
- [x] Commit: `feat: mapping generation and apply (milestone 3)`.

  *As built:* `src/debox/mapping/{suggest,generate}.py`, with handlers and CLI for `suggest-columns`, `suggest-values`, `generate`, `apply` and `report`.
  - **Synonyms** are the lookup `mappings/synonyms`, a map of canonical word to word or words (`{"customer": ["client"], "id": ["no"]}`). A suggested rule is `direct` with `"suggested": true`; each source column feeds at most one rule, chosen greedily by score. Type-incompatible pairs are never offered: text `BRANCH_CD` → integer `branch_id` is a lookup's job.
  - `suggest-values` handles one-column lookups. It matches against a reference dataset's `--match-column` (exact, then case, then trimmed) and maps to `--value-column`. Entries are tagged `"suggested": "exact"|"case"|"trimmed"`.
  - **Generated SQL** has one column per rule. A lookup is a `LEFT JOIN (VALUES …)` matching keys as text; `on_missing = error` raises `error()` in DuckDB, which `apply` reports as `LOOKUP_MISSING` (category quality). **Generated Python** is a module with `transform(row)` that compiles expressions through `debox.mapping.dsl` (no `eval`), so it needs debox installed. Both start with a header naming the project, rev and sha256.
  - **`apply`** runs in an in-memory sandboxed DuckDB (same as `dataset.check`), not a workspace. The manifest gets `mapping: {project, rev, sha256}` and `input_version_ids` = the input version.
  - From the CLI, `generate` without `--to` puts the code in the report's `code` field (`debox mapping generate P 3 | jq -r .code`).
  - The acceptance test is `tests/unit/test_mapping_apply.py::test_milestone3_apply_the_docs_example_and_reconcile` (fixtures `tests/fixtures/mapping/`). Apply then reconcile gives 0 mismatches. Generate before approval → `NOT_APPROVED`, exit 5.


### Source integration (Tasks 3.11–3.20)

Phase 3 also brings non-database sources in, built on storage scopes (Task 2.6A). The split mirrors `DatabaseAdapter`:
- **Transports** say where bytes come from: `local`, `sftp`, `owa` (Exchange mail) and `http`. They list and fetch into a scope.
- **Formats** say how bytes become tables: `csv`, `parquet`, `json`/`ndjson`, `excel` and `zip`/`tar` containers. They read into Arrow batches, and the results publish through `DatasetWriter` with the same manifest and type rules as `db.extract`.
- **SQLite files** are a database platform, so they get a `DatabaseAdapter` under `modules/database/types/sqlite`.

Fetches land in a run scope that stays `open` until marked done, so nothing is downloaded and forgotten. All operations go through handlers and the Dispatcher. Handlers never import a driver, and engine code lives in adapters.

### Task 3.11: Connector registry and the transport and format interfaces

**Files:** `src/debox/modules/transfer/{adapter,handlers,cli}.py`, `src/debox/modules/files/{reader,handlers,cli}.py`, `src/debox/connectors.py`, tests.

- [x] `TransportAdapter` (platform, `connection_params`, `check_driver`, `resolve_settings`, `diagnose`) with capability components `PROBE` (stage-by-stage like `db.connection_test`), `LIST(settings, location, filters) -> [RemoteEntry{id, name, size, modified, kind}]` and `FETCH(settings, entry, dest: Path, resume)` (dest handed out by a scope). Pushing or uploading to remotes is out of scope (§6).
- [x] `FormatReader` with `SNIFF(path) -> confidence`, `DESCRIBE(path, options) -> columns + sheets/members`, `BATCHES(path, plan, size) -> Arrow batches`, and `MEMBERS(path)` for containers. Readers receive a plain `Path`.
- [x] A `ConnectorRegistry` gathers database adapters and transports. The vault (Task 2.3) checks profile params against it, so `vault add bank --platform sftp --param host=…` works the same way as for databases. Secrets (password, key passphrase, OAuth client secret, refresh token) live only in the keyring (Task 2.4).
- [x] Handlers: `transfer.test` (S1), `transfer.list` (S1: metadata), `transfer.fetch` (S2: data), `file.inspect` (S0: format, schema, 20-row sample, sheets or members) and `file.ingest` (S0: a scope file or glob → dataset version). `file.ingest` records `source = {scope_uri, input sha256 list, format, options}` in the manifest.
- [x] `transfer.fetch` writes to `<file>.part` and renames it on completion, verifies the size, appends `{remote id, size, modified, path}` to the scope's `fetched.jsonl`, and with `--skip-fetched` skips entries already fetched unchanged. Fetches are bounded by `--max-files` and `--max-bytes` and the free-disk check from `db.extract`.
- [x] Commit: `feat: transport and format connector interfaces`.

  *As built:* `src/debox/connectors.py`, `src/debox/modules/transfer/{adapter,handlers,cli}.py` and `src/debox/modules/files/{reader,handlers,cli}.py`. `build_dispatcher(transports=, formats=)`; the built-in registries are empty until 3.12.
  - **`ConnectorHandler`** (moved out of `DatabaseHandler`) holds profile expansion, adapter lookup, settings and tracked connections; `db.*` and `transfer.*` both subclass it. `ConnectorRegistry` gives the vault one view over database and transport registries, so `vault add bank --platform <transport>` checks params the same way.
  - **Transports** `connect()` returns a session, so one connection serves the listing and every fetch. Components are `connection_probe` / `lister` / `fetcher`. Errors go through `adapter.diagnose`.
  - **`transfer.fetch`:**
    - the default scope is a run scope `transfer/<date>/<run8>`;
    - `fetched.jsonl` records also hold the file's sha256;
    - per-file failures (e.g. `SIZE_MISMATCH`, with the `.part` kept for `--resume`) make the run `partial`;
    - the disk check needs the known bytes plus 512 MiB free.
  - **Readers** report problems through `warn(Issue)`. `batches` always yields at least one batch, so even an empty file has a schema. `file.ingest` writes one Parquet part per input; inputs that read with a different schema fail `SCHEMA_MISMATCH`. The manifest gets the additive `source.files` field.
  - CLI: `debox transfer test|list|fetch --platform P --param k=v --path DIR --glob '*.csv'` and `debox file inspect|ingest SCOPE …`.


### Task 3.12: Local files, CSV and Parquet

- [x] `local` transport: `transfer.fetch --platform local --path DIR --glob '*.csv'` copies into a scope and never modifies the originals.
- [x] CSV reader: delimiter, quote and encoding detection (UTF-8, UTF-8-BOM, cp1258 and latin-1, reported never guessed silently: `ENCODING_ASSUMED`). Header handling, an explicit schema option, and reading with DuckDB `read_csv` with `all_varchar` and then cast by the plan, so leading zeros survive.
- [x] Parquet reader: `file.inspect` reads only the footer (schema, row groups, statistics, writer). `file.ingest` re-validates the schema against an optional expected schema and publishes zero-copy where the filesystem allows (hard link when on the same volume, otherwise a copy) with a SHA check.
- [x] Commit: `feat: local, CSV and Parquet sources`.

  *As built:* `modules/transfer/types/local.py`, `modules/files/formats/{csv,parquet}.py`, registered by default.
  - **`local`:** `--path DIR` (or the `base_dir` param, which a vault profile can hold). The glob matches the path relative to DIR, and `*` crosses folders. Originals are opened read-only; symlinked folders are not followed.
  - **CSV:**
    - The dialect comes from DuckDB `sniff_csv`.
    - Encoding: a BOM → `utf-8-sig`; valid UTF-8 → `utf-8`; otherwise cp1258 if it decodes, else latin-1, both with `ENCODING_ASSUMED`. Non-UTF-8 files are transcoded to a temporary UTF-8 copy.
    - Reading is `read_csv(all_varchar)` then `CAST` by the plan: sniffed types (DuckDB already keeps `001` as VARCHAR) overridden by the `schema` option.
    - A bad value → `CSV_CAST_FAILED`.
  - **Parquet:**
    - `describe` reads only the footer.
    - `file.ingest` publishes inputs as they are, with a hard link when possible (else a copy) and a sha256 check. A hard link shares the inode, so editing the scope file in place would also change the dataset file; `dataset validate` detects it.
    - `expected_schema` compares Arrow type strings.


### Task 3.13: JSON and NDJSON

- [x] Parse with `parse_float=Decimal` and keep large integers, so money and IDs never pass through float. `record_path` (`data.items`) selects the rows. `flatten = struct | dotted | none` chooses between nested Arrow structs, `a.b.c` columns, or one JSON text column.
- [x] Schema: an explicit schema file, or inference over `--sample-rows` (default 10,000) with widening int → decimal and mixed types → string, each reported (`JSON_TYPE_WIDENED:<col>`). Keys that appear only after the sample fail the batch with `SCHEMA_DRIFT` instead of being dropped. Duplicate keys in an object give `JSON_DUPLICATE_KEY`.
- [x] NDJSON streams line by line in bounded memory. A bad line fails with its line number, never its content.
- [x] Commit: `feat: JSON and NDJSON reader`.

  *As built:* `modules/files/formats/json.py` (`json` for `.json`, `ndjson` for `.ndjson`/`.jsonl`).
  - The schema option is `options.schema` (`{column: arrow type}`, e.g. `decimal128(12, 2)`); pass it from a file with `--options-json "$(cat schema.json)"`.
  - `flatten=dotted` is the default, and arrays become JSON text. `struct` uses Arrow's own inference.
  - Integer and decimal values are inferred as `decimal128(p, s)` from the sample's digits; past 38 digits they become text with a warning. A value that would round when cast is `SCHEMA_DRIFT`.
  - A `.json` document is loaded whole: only NDJSON streams. Errors carry line numbers, never content.


### Task 3.14: Excel

**Extra:** `files = ["openpyxl>=3.1"]` (shared with Task 2.9's xlsx fallback).

- [x] `openpyxl` in `read_only=True, data_only=True` mode. Options: sheet name or index, header row, cell range, and skip rows. `file.inspect` lists the sheets with their dimensions.
- [x] Types per column: dates use the workbook's 1900 or 1904 epoch, and text-formatted cells stay strings so leading zeros are kept. A formula cell with no cached value gives `FORMULA_NOT_CACHED` (the file was saved by a tool that does not calculate). Merged cells give the top-left value with a warning.
- [x] `.xls` (BIFF) returns `UNSUPPORTED` / `XLS_NOT_SUPPORTED` with a hint to save as `.xlsx` (§6 trigger). Macro-enabled `.xlsm` is read as data only, and macros never run.
- [x] Commit: `feat: Excel reader`.

  *As built:* `modules/files/formats/excel.py`. `openpyxl` lives in the `data` extra (added in 3.9), not in a separate `files` extra.
  - Read-only openpyxl cannot see formulas or merged ranges, so the reader streams the sheet XML with `iterparse` to find both.
  - A formula without a cached value is an **error**, not a warning: reading it as empty would be silent data loss.
  - Options: `sheet` (name or 0-based index), `header_row`, `range` (its first row is the header) and `skip_rows`.
  - Types are inferred over the first 10,000 rows. Excel numbers are doubles, so non-integers are `double`.
  - D14 (`ws.load_file` / `ws.export` xlsx) is still open: the reader exists now, but the workbench does not use it yet.


### Task 3.15: Zip and tar containers

- [x] `file.inspect` lists members. `file.unpack SCOPE:ARCHIVE [--into SCOPE]` extracts into a child scope (default `<archive scope>/<archive stem>`). `file.ingest` can also read a member directly (`archive.zip!/inner/data.csv`) without extracting.
- [x] **Safety:**
  - zip-slip: absolute paths, `..`, drive letters and backslash paths are refused;
  - symlink and hard-link members are refused;
  - `tarfile` runs with `filter="data"`;
  - limits: members (10,000), total uncompressed bytes (settings `[storage] max_unpack_bytes`) and compression ratio (100×), all checked from headers *and* while streaming, so a lying header still stops;
  - nested archives are unpacked one level only unless `--depth N` is given;
  - encrypted members return `ARCHIVE_ENCRYPTED` (UNSUPPORTED).
- [x] Tests generate hostile archives in `tmp_path`: slip, symlink, bomb and lying header. No binary fixtures are committed.
- [x] Commit: `feat: safe archive handling`.

  *As built:* `modules/files/archive.py` (`Archive`, `unpack`, `member_file`, `ArchiveReader`) and `file.unpack` (`debox file unpack SCOPE PATH [--into SCOPE] [--depth N]`).
  - The default target is `<scope>/<stem>`, with the stem lowercased and slugged into a valid scope segment. A file that already exists there is `ARCHIVE_TARGET_EXISTS`; a failed unpack removes what it wrote.
  - Member names reuse `storage.scope.check_relative`. Tar members are also passed through `tarfile.data_filter`, but extraction itself streams members (no `extractall`), so the same byte counting covers zip and tar.
  - Ratio for zip is per member (header compressed size); for tar it is the total against the archive's size. Both only count above 1 MiB, so small text files never trip it.
  - `--depth` is capped at 5. Nested archives unpack into `<folder>/<stem>/` next to the archive file.
  - `ARCHIVE_ENCRYPTED` is tested by flipping the encryption flag bit; there is no stdlib way to write an encrypted zip.
  - `[storage] max_unpack_bytes` was added to `settings.example.toml`.


### Task 3.16: SQLite files as a database platform

**Files:** `src/debox/modules/database/types/sqlite/`.

- [x] A `DatabaseAdapter` with `connection_params = {path, timeout, profile}`. `path` is a scope URI, or an outside file opened read-only through `file:…?mode=ro` (URI mode). The file is never written, and no password is needed.
- [x] Capabilities:
  - `connection_test` checks that the file opens, runs `PRAGMA integrity_check` (quick) and reports the SQLite version;
  - `catalog` reads `sqlite_schema` and `PRAGMA table_xinfo`;
  - `extract` maps declared type affinity to Arrow; a column with mixed storage classes gives `SQLITE_MIXED_TYPES` and becomes a string, never silently coerced;
  - `ddl` returns `sqlite_schema.sql` in dependency order;
  - `permissions` is absent, so the dispatcher reports `unsupported`.
- [x] Runs in the Task 3.2 contract suite against a fixture built by the test (same model as the Oracle fixture).
- [x] Commit: `feat: SQLite adapter`.

  *As built:* `modules/database/types/sqlite/{adapter,catalog,extract}.py`, registered in `default_adapters()`.
  - `path` is a file or `scope:<scope>/<file>`. `ConnectorHandler._settings` resolves any `scope:` path param (`connectors.scope_file`, longest existing scope prefix).
  - The file is opened with `Path.as_uri()?mode=ro` plus `PRAGMA query_only`. `connection_test` stages: `login`, `round_trip`, `unicode`, `integrity` (`quick_check`).
  - Extract scans `typeof()` per column once, then picks the type from the storage classes actually present.
    - Declared `DECIMAL(p,s)` / `NUMERIC(p,s)` → `decimal128`; a value that would round fails.
    - Text in `DATE` → date32. Text in `DATETIME` / `TIMESTAMP` → UTC timestamp, with naive values taken as UTC.
    - Other mixes → `SQLITE_MIXED_TYPES`, read via `CAST(… AS TEXT)`.
  - Catalog covers `schemas`, `objects` and `columns`; the other datasets are `unsupported`.
  - DDL orders by foreign keys and by index/trigger → table. Views have no parsed dependencies and are ranked after tables.
  - The contract suite has a `sqlite` engine that maps `debox_owner.` to `main.`. It is not marked `integration`, so it runs in the default CI. `query save --platform sqlite` binds are `:name`.


### Task 3.17: Database dump to a scope (`db.dump`, S2)

- [x] `db.dump --profile P --schema S [--include 'CUST*'] [--exclude …] [--with-ddl] [--jobs 2]` writes `dumps/<profile>/<date>-<run8>/<SCHEMA>/<TABLE>/part-*.parquet` plus `dump.json` (per table: status, rows, columns with native types, files, sha256, warnings). It uses each table's `extract` capability with the same type rules and budgets as `db.extract`, and `--with-ddl` adds DDL via the `ddl` capability.
- [x] A failed table makes the run `partial` and the others still complete. `--resume RUN_ID` skips tables whose files verify. `--jobs` is bounded by a connection semaphore (default 2) and cancels cleanly on Ctrl-C.
- [x] Unlike a dataset, a dump is a scope; `--publish` turns each table into a dataset version. `ws.attach scope:dumps/<…> --as-schema S` creates one DuckDB view per table from `dump.json`, so a dump is queryable immediately.
- [x] Integration (Oracle): dump `DEBOX_OWNER` → attach → per-table counts equal the source; the reader-only role yields `partial` with the denied tables named.
- [x] Commit: `feat: database dump to storage scope`.

  *As built:* `modules/database/dump.py` (`db.dump`, `debox db dump`) and `ws.attach --as-schema` (views `S.table`; `workspace.toml` keys are quoted).
  - Tables come from the adapter's `catalog` capability (objects of type `table`); `--include` / `--exclude` are case-insensitive globs.
  - One `part-0000.parquet` per table, written to `.<TABLE>.partial` then renamed. Limits are per table (`--max-rows`, `--max-bytes`, as in `db.extract`).
  - `--jobs` is a thread pool with one connection per table. Ctrl-C cancels pending tables, and the handler's shutdown closes open connections.
  - A catalog that only shows accessible objects cannot name tables the account cannot see. An exact `--include` name that is not visible becomes a failed `TABLE_NOT_VISIBLE` entry; without `--include`, the run warns `VISIBILITY_REDUCED`.
  - Oracle hides ungranted tables from `ALL_OBJECTS`, so the integration test names them in `--include`. PostgreSQL lists them and they fail with `42501`.
  - `--publish` makes datasets named `<schema>.<table>`, lower case, hard-linked from the scope.
  - `db.dump` also needs the `catalog` capability, so every built-in adapter (Oracle, PostgreSQL, SQLite) supports it.


### Task 3.18: SFTP transport

**Extra:** `sftp = ["paramiko>=3.5"]`, imported lazily. **CI:** a path-filtered `sftp` job with an `atmoz/sftp` service container, like the Oracle job.

- [x] Profile params: `host`, `port`, `user`, `key_file` (a path; any passphrase is in the keyring), `host_key_sha256`, `base_dir`, `timeout`. A password, if used, is in the keyring.
- [x] **Host keys are verified, never auto-added.** A key is checked against `~/.ssh/known_hosts` and the profile's `host_key_sha256`. An unknown key fails `HOST_KEY_UNKNOWN`, showing the fingerprint and a `vault edit --param host_key_sha256=…` hint. A changed key fails `HOST_KEY_CHANGED` (PERMISSION).
- [x] `list` takes a glob and `--since`. `fetch` resumes `.part` files by offset, then verifies the size, and records the remote mtime. Errors are classified: auth, permission, missing path and transport.
- [x] Commit: `feat: SFTP transport`.

  *As built:* `modules/transfer/types/sftp.py` (paramiko 5), `connections/sftp/` (atmoz/sftp on port 2222), `.github/workflows/sftp.yml`.
  - Besides the keyring, `password_env` names an environment variable holding the password (or the key passphrase), as for databases.
  - Host keys are checked before login, via `Transport.start_client` and `get_remote_server_key`. A pinned `host_key_sha256` wins over `known_hosts`, and `known_hosts` is never written.
  - `since` (an age like `7d`, or an ISO date) is a generic `transfer.list` / `transfer.fetch` filter on the entry's modified time, so every transport has it.
  - Connect errors now go through the adapter's `diagnose` too (`AUTH_FAILED`, `NOT_FOUND`, `PERMISSION_DENIED`, `TRANSPORT_FAILED`, `HOST_KEY_*`).
  - Listing does not follow symlinks.


### Task 3.19: Exchange mail attachments (`owa`)

**Extra:** `mail = ["exchangelib>=5.5"]` for on-premises Exchange (EWS). Exchange Online uses Microsoft Graph over the `http` transport, because Microsoft retired EWS for Exchange Online (verify the current status before starting).

- [x] Profile params: `backend = graph | ews`, `mailbox`, `server` or `tenant_id` and `client_id`, `auth = oauth_device | oauth_client | ntlm`. Client secrets and refresh tokens are in the keyring. Token refresh is written back to the keyring, never to a file.
- [x] `transfer.list` lists messages in a folder with filters (`--from`, `--subject`, `--since/--until`, `--has-attachments`). `transfer.fetch` saves the matching attachments (`--attachment '*.xlsx'`) to `mail/<profile>/<received date>/<message id hash>/` with a `message.json` holding the subject, sender, received time and ids. The body is saved only with `--with-body`.
- [x] **Read-only:** it never marks messages read, moves or deletes them. The request scopes asked for are read-only (`Mail.Read`).
- [x] Tests use a fake Graph server (`http.server` in-process) and a fake EWS account object. No live mailbox is used in CI; manual acceptance is noted in `connections/owa/README.md`.
- [x] Commit: `feat: Exchange mail attachment transport`.

  *As built:* `modules/transfer/types/owa.py`, `connections/owa/README.md` (manual acceptance), and the `mail` extra (`exchangelib`, EWS only).
  - EWS status, checked 2026-12-05: disabled by default in Exchange Online from 2026-10-01, with final shutdown around April or May 2027 (sources differ). On-premises Exchange Server is unaffected.
  - The Graph backend uses only the standard library. OAuth is client credentials or device code (refresh-token grant). `ConnectorHandler` gives settings a `save_secret` callback (`ProfileResolver.store_secret`), so a rotated refresh token goes back to the keyring.
  - Entries are the attachments plus `message.json` (and `body.html` with `with_body`) under `<received date>/<sha256(message id)[:12]>/`, so the generic fetch handler, `.part` files and `fetched.jsonl` apply. Use `--scope mail/<profile>`.
  - Filters are transport params (`--param from=… subject=… until=… has_attachments=false`); `--since` is shared with the handler and sent server-side as an OData `ge` clause. The sender and subject filters run client-side, so no user text goes into OData.
  - Attachments are downloaded whole: resume restarts them. Only file attachments are taken; item attachments are skipped.


### Task 3.20: HTTP APIs (`api.*`)

Uses only the standard library (`urllib.request`, `ssl`), so no new dependency.

- [x] An `http` transport profile holds `base_url`, `auth = none | bearer | basic | api_key_header | oauth_client`, `headers` (no secrets), `verify_tls` (default true, and `false` requires `--allow-insecure-tls`), `rate_limit_per_s` and `timeout`. Secrets are in the keyring.
- [x] Endpoint templates are saved in the query registry (Task 3.6) with engine `http`: method, path, query params, JSON body template and binds. Binds are URL-encoded or JSON-encoded, never string-spliced.
- [x] `api.fetch NAME --profile P --bind k=v` follows a declared pagination style (`link_header`, `cursor: <json path>`, `offset`, `page`), stopping at `--max-pages` and `--max-bytes`. It retries 429 and 5xx with backoff, honours `Retry-After`, and times out per request. Each page is saved raw as `page-0001.json` in a scope with `responses.jsonl` (status, url without query secrets, bytes, sha256), so a run can be re-ingested offline.
- [x] `file.ingest --format json --record-path …` (Task 3.13) turns the pages into a dataset. `api.fetch --ingest` chains the two in one run.
- [x] Tests: an in-process `http.server` with each pagination style, 429 with `Retry-After`, a 500 then success, auth headers checked and never echoed, and an injection attempt in a bind value that stays a literal.
- [x] Commit: `feat: HTTP API fetch with pagination`.

  *As built:* `modules/transfer/types/http.py` (`http` transport and `HttpClient`), `modules/api/{template,handlers,cli}.py` (`debox api fetch`), and `query save --engine http` (the "SQL" is the JSON template, validated on save; binds are `{{name}}`).
  - Template fields: `method` (GET or POST), `path`, `query`, `body`, `records` (a dotted path) and `pagination` (`style` plus `path` / `param` / `limit_param` / `limit` / `start`).
  - Path binds are percent-encoded per segment. A body value that is exactly `{{x}}` keeps its JSON type.
  - Requests never leave the `base_url` origin: a `Link` to another host is `OFF_SITE_URL`, so auth headers cannot leak. The oauth_client token URL is the only exception, and it is called without the API auth header.
  - Retries: 5 attempts on 429 and 5xx. `Retry-After` (seconds or an HTTP date) is honoured and capped at 60 s; otherwise the backoff is 1, 2, 4… seconds.
  - `responses.jsonl` records the URL without its query and only the query keys, so neither binds nor tokens are written. Pages hold the response bodies as received.
  - `--ingest` dispatches `file.ingest --format json --glob 'page-*.json'` with `record_path` = the template's `records`.
  - `query.run` refuses http templates; `api.fetch` refuses SQL queries.


- [x] **Milestone 3 acceptance adds:**
  - SFTP fixture fetch of a zip → `file.unpack` → ingest the Excel and JSON members → `ws.attach` → a SQL join gives the expected rows;
  - `db.dump` of `DEBOX_OWNER` → `ws.attach --as-schema` → counts match the source;
  - all files of the run are found by `storage.search` under the run's scope;
  - `grep -r` for every bound secret in `DEBOX_HOME` finds nothing.


  *As built:* `tests/integration/test_milestone3_sources.py` needs both `DEBOX_TEST_SFTP` and `DEBOX_TEST_ORACLE_DSN` and is skipped otherwise; it was run locally against both fixtures.
  - The join uses the Excel `segments` and JSON `balances` members of an SFTP-fetched zip.
  - The secret scan covers the SFTP, Oracle owner and reader passwords over every file under the home.
---

## Phase 3B — State protection: dedicated local backup flow and repo hygiene

### Task 3B.1: Backup contract

**Files:** `src/debox/contracts/backup.py`, `tests/fixtures/contracts/backup_v1/manifest.json`, tests

```json
{
  "schema_version": 1, "backup_id": "20261205T010000Z-3fa2c1d0", "created_at": "2026-12-05T01:00:00Z",
  "tool_version": "0.x", "tier": "primary", "note": null,
  "items": [{"path": "vault/credentials.sqlite", "class": "primary", "kind": "sqlite",
             "sha256": "…", "bytes": 32768}],
  "excluded": {"rebuildable": 14, "external": "keyring secrets are not backed up; restored profiles need re-binding"}
}
```

- [ ] Reader/writer in the `DatasetManifest` style: relative POSIX paths, readers ignore unknown fields, and `verify(store) -> list[str]`.
- [ ] Commit: `feat: backup manifest contract`.

### Task 3B.2: `backup.create`

**Files:** `src/debox/backup/{store,create,handlers,cli}.py`

- [ ] The backup dir comes from `settings.backup.dir`. It must be outside `DEBOX_HOME` and outside any worktree (`BACKUP_DIR_INVALID`), and is created `0700`.
- [ ] A single-run lock is an `O_CREAT|O_EXCL` lock file in the backup dir (`BACKUP_RUNNING`).
- [ ] For each `inventory.all_items()` item in the tier (`primary` by default; `--tier data` = primary + data):
  - `sqlite`: `sqlite3.connect(src).backup(tmp_con)`, using the online backup API for a consistent snapshot while debox is in use, then hash `tmp`.
  - `file`: stream hash.
  - Store at `objects/<sha[:2]>/<sha>` only when absent (tmp → `os.replace`), so repeated backups copy only changes.
- [ ] Write `<backup_id>/manifest.json` in a staging dir and rename it into place; a backup is visible only when complete.
- [ ] Options: `--if-older-than 24h` (a no-op when a recent verified backup exists; meant for a shell profile or a cron/launchd line documented in the README, with no daemon) and `--note`.
- [ ] Tests: unchanged state → the second backup adds 0 objects; rebuildable/external items are never listed; a planted keyring value never appears in any object; a backup dir inside a worktree or inside `DEBOX_HOME` is refused.
- [ ] Commit: `feat: content-addressed local backup`.

### Task 3B.3: `backup.verify`

- [ ] Re-hash every referenced object, restore into a scratch dir (`tempfile.mkdtemp`, removed afterwards), and run per-kind checks: `PRAGMA integrity_check` + a known `user_version` for SQLite; `DatasetManifest.verify` / `CatalogSnapshot.verify` for data; TOML/JSON/YAML parse for files; mapping revision sha equals the file sha.
- [ ] On success, write `<backup_id>/verified.json` (`verified_at`, debox version). The manifest stays immutable. `backup.list` marks a backup **good only if verified**.
- [ ] Tests: a flipped byte in an object → `CORRUPT_OBJECT`; a truncated SQLite → `INTEGRITY_FAILED`.
- [ ] Commit: `feat: backup verification by scratch restore`.

### Task 3B.4: `backup.restore`

- [ ] `backup.restore ID --to DIR` needs an empty or absent target (`TARGET_NOT_EMPTY`) outside any worktree.
- [ ] `--replace-home` first takes an automatic backup of the current home, restores into a sibling staging dir, then swaps it in with renames (`home` → `home.replaced-<ts>`, `staging` → `home`). The old home is kept until the user deletes it.
- [ ] After a restore: run `dataset.rebuild` and `asset.rebuild` (rebuildable indexes), and list profiles whose secret ref does not resolve as `REBIND REQUIRED`.
- [ ] Tests: a round trip of profiles, lookups, queries, recipes, mapping revisions, workspace definitions, notebooks and asset records; `--replace-home` keeps the old home; restoring an unverified backup warns.
- [ ] Commit: `feat: backup restore`.

### Task 3B.5: `backup.list` and `backup.prune`

- [ ] `prune --keep-last N` (default from settings) always keeps the newest **verified** backup. A mark-and-sweep deletes objects no remaining manifest references. `--dry-run` shows the bytes it would free.
- [ ] Commit: `feat: backup listing and pruning`.

### Task 3B.6: Repository hygiene (git = fresh source only)

**Files:** `tests/unit/test_repo_hygiene.py`; `.gitignore`

- [ ] The test runs `git ls-files -z` (skipped when not in a checkout) and fails on:
  - `*.sqlite*`, `*.duckdb*`, `*.parquet`, `manifest.json`, `snapshot.json`, `asset.yaml`, `workspace.toml`, `recipes/*.toml`, `mappings/**`, `*.log` outside `tests/fixtures/`;
  - any `.ipynb` with non-empty `outputs` or a non-null `execution_count` (including `src/debox/templates/`);
  - `settings.toml` anywhere (only `settings.example.toml` is allowed);
  - paths under `.debox/` or `.debox-backups/`.
- [ ] `.gitignore` adds `settings.toml`, `.ipynb_checkpoints/`, `.debox-backups/`, `*.log`.
- [ ] CI already runs unit tests, so the check runs on every push.
- [ ] Phase 3B acceptance: from a fresh clone, `debox init` → a scripted smoke that creates state in every area → `backup.create` → `backup.verify` → wipe home → `backup.restore` → every area's list command matches the pre-wipe output, and profiles show `REBIND REQUIRED` until re-bound. `git status --porcelain` stays empty throughout.
- [ ] Commit: `test: repo hygiene and backup acceptance`.

---

## Phase 4 — Milestone 4: engineering workspace (assets in local state)

### Task 4.1: Asset manifest model

- [ ] `asset.yaml` follows [engineering-asset-platform.md](../proposal/engineering-asset-platform.md), plus `source: {repo: <path>, ref?: <branch/commit>}` for components and projects whose code lives in its own repository (registered by reference, never copied).
- [ ] Enums: `TYPES` (the docs' types including `knowledge`, `runbook`, `decision`), `STATUSES`, `MATURITY` (design/implementation/integration axes), and `RELATIONSHIPS` (the 14-term vocabulary).
- [ ] `yaml.safe_load` only. Problems are returned, not raised.
- [ ] Commit: `feat: asset manifest model`.

### Task 4.2: Asset index (`asset.rebuild`, `asset.search`)

- [ ] Roots are `DEBOX_HOME/assets` plus `settings.workspace.asset_roots`, each checked by `ensure_outside_worktree`.
- [ ] `state/assets.sqlite` (rebuildable) holds `assets`, `edges(resolved)`, `index_problems` and `assets_fts` (unicode61). It is built in a temp file and swapped in through the SQLite backup API.
- [ ] Search goes through `fts_query`. Indexing **never executes** manifest commands (test with a `touch` canary).
- [ ] For `source.repo`, record `repo_exists`.
- [ ] Commit: `feat: rebuildable asset index`.

### Task 4.3: Idea inbox and scaffolding

- [ ] `asset.idea "title" [--problem] [--tag] [--link]` creates `assets/idea/<slug>/{asset.yaml,README.md}` from the skeletons in `DEBOX_HOME/templates/assets/`. Also `asset.new TYPE NAME` and `asset.inbox`.
- [ ] Commit: `feat: idea inbox`.

### Task 4.4: Lifecycle and relationships

- [ ] `asset.link` (writes with `ruamel.yaml` round-trip, keeping comments), `asset.promote` (`derived_from`, status changes), `asset.status` (work status vs three maturity axes), `asset.rename` (the id is stable).
- [ ] Milestone 4 acceptance: capture an idea → promote it to a design → a component `implements` the design → move the component dir → rebuild → edges resolve; delete the design → an unresolved edge is reported.
- [ ] Commit: `feat: asset lifecycle and relationships`.

### Task 4.5: Asset page

- [ ] `asset.show ID [--json]` shows:
  - a header, with a staleness warning past 180 days since `verified_at`;
  - files;
  - incoming and outgoing edges;
  - linked datasets, queries and mappings;
  - `git -C <source.repo> log -n 5` when a repo is referenced.
- [ ] Commit: `feat: asset page`.

### Task 4.6: Development links

- [ ] `asset.open ID [--editor] [--notebook]` opens `source.repo` (or the asset dir).
- [ ] `asset.task ID build|test` prints the manifest command and requires `--approve` before running `subprocess.run(shlex.split(cmd), cwd=source.repo)`. Approvals are recorded in runs, and a working dir that escapes its root is refused.
- [ ] Commit: `feat: IDE links and approved tasks`.

### Task 4.7: Knowledge and error notes

- [ ] `asset.note --type knowledge|runbook|decision|benchmark`; `asset.note_error "ORA-01031 …" --cause --fix`; `asset.find_error "<pasted text>"`, which extracts `[A-Z]{2,5}-\d{3,5}` codes and SQLSTATEs first.
- [ ] Commit: `feat: knowledge notes`.

### Task 4.8: AI context bundle

- [ ] `asset.context ID [--depth 1] --to FILE` (outside the worktree) bundles the manifest, docs, related summaries and pinned dataset/query/mapping references. The secret scan (Task 5.2) blocks output on any finding, and employer-scoped assets are excluded by default.
- [ ] Commit: `feat: sanitized context bundle (milestone 4)`.

---

## Phase 5 — Hardening

### Task 5.1: `debox doctor`

- [ ] Sections:
  - **state**: unclassified files vs `STATE_ITEMS`, permissions, home and backup dirs outside worktrees;
  - **vault**: integrity, unresolved secret refs, leftover `:next` entries;
  - **registry**: integrity, versions missing on disk, manifests not indexed, stale staging, abandoned runs;
  - **datasets**: `--deep` re-hash;
  - **storage**: open scopes older than `open_warn_days`, files under `files/` outside any recorded scope;
  - **workspaces**: pinned inputs missing or expired, with the lineage needed to regenerate them;
  - **mappings**: approved revisions whose sha drifted;
  - **assets**: unresolved edges, duplicate ids, stale verification;
  - **backup**: age of the newest *verified* backup, with a warning after 7 days;
  - **adapters**: driver import and version per extra.
- [ ] Commit: `feat: doctor`.

### Task 5.2: Secret and sensitive-content scanning

- [ ] `scan.paths PATH…` looks for credential URLs, `password\s*[:=]`, key headers and cloud key shapes. It also compares against the actual bound keyring values in memory, never printing them, and covers notebook outputs. `nb.strip FILE` removes outputs.
- [ ] Used by the context bundle, `ws.export` and the hygiene test (for tracked text files).
- [ ] Commit: `feat: secret scanning`.

### Task 5.3: Retention and safe purge

- [ ] `dataset.expire` / `dataset.purge [--dry-run]` delete files only when a version is expired, not pinned by a workspace or recipe, not an input of an unexpired derived version, and not referenced by an approved mapping apply. Index rows remain. Backup objects are removed only by `backup.prune`.
- [ ] Commit: `feat: retention and purge`.

### Task 5.4: Documentation

- [ ] The README walkthrough covers init → profile → extract → workspace → mapping → backup → idea. An operation reference is generated from `system.operations --json` (name, safety tier, platforms/capabilities). Each `connections/<engine>/README.md` gets privileges, the type policy and the tested matrix.
- [ ] Commit: `docs: walkthrough and generated operation reference`.

---

## 6. Triggered follow-ups (separate plans)

| Item | Trigger |
| --- | --- |
| Incremental extracts (committed vs candidate watermark, tie-breaker, checkpoint after publish) | The same table is extracted on a schedule more than twice |
| External secret providers / portable encrypted vault | A managed environment forbids the keyring, or the vault must move between machines |
| Encrypted backup objects | Backups leave the local disk, or include `confidential` data tiers |
| Third adapter | Real work needs it; it must pass Task 3.2 |
| Object storage (S3, Azure Blob, GCS) and uploading to remote transports | First need to read from a bucket or deliver files out |
| Legacy `.xls` and password-protected Office files | The first such file in real work |
| Migration execution (`execute_table_migration`, cutover gate) | First real migration after the mapping studio |
| Scheduler (cron/launchd wrapper) | Run history, cancellation and retry are stable |
| UI (VS Code extension vs portal) | Observed search and development usage |

## 7. Traceability (selected)

| Requirement | Task |
| --- | --- |
| Credentials never persisted or printed | main ✓, 1.4, 2.4, 2.14, 3B.2, 5.2 |
| No partial version visible; concurrent publishes never collide | 1.2, 1.4 |
| Registries rebuildable from files | 2.8, 4.2, 3B.4 |
| Cache invalidation is explained | 2.13 |
| Ambiguous mapping keys cannot be approved or generated | 3.8, 3.9, 3.10 |
| Verified restore of all primary state; secrets re-bound | 3B.3, 3B.4, 3B.6 |
| Git holds fresh source only | 0.1, 1.1, 2.1, 3B.6 |
| Tools usable without vault or workspace | main ✓, 2.3 (resolver optional) |
| Indexing never runs project commands | 4.2, 4.6 |
| Tool output lands inside storage scopes by default | 2.6A |
| Fetched files are not forgotten (scope stays open until marked done) | 2.6A, 3.11, 5.1 |
| Archives cannot write outside their scope or exhaust the disk | 3.15 |
| SFTP host keys verified, never auto-added | 3.18 |
| Mail access is read-only | 3.19 |

## D. Deferred items (check later)

Gaps found while building, kept here so none is lost. Tick an item when it is done or decided, and name the PR or task.

| # | From | Item | Suggested home |
| --- | --- | --- | --- |
| D1 | 2.1 | Settings are not loaded into the Dispatcher, and there is no precedence (CLI > project `debox.toml` > `settings.toml` > built-ins). Handlers read `settings.toml` directly where they need it (vault classification, storage trash days). | Before 2.13 (cache options) |
| D2 | 2.6 | The `defaults` registry namespace does not join settings precedence (needs D1). | With D1 |
| D3 | 2.4 | Keyring tests use an in-memory backend. The real macOS Keychain (ACL prompt after recreating `.venv`), Windows Credential Manager and Linux Secret Service are untested. | 2.14 acceptance, manual |
| D4 | 2.5 | `vault.export --to` takes a free path (checked outside worktrees). Default it to a storage scope. | 2.9 (with `ws.export`) |
| D5 | 2.6A | `StorageProvider` is injected, but no handler writes through it yet. `db.catalog --output` does not accept a `scope:` URI. | 2.9 exports, Phase 3 transports |
| D6 | 2.6A | No dedicated Windows junction test. The symlink-escape test does run and pass on Windows CI (not skipped), and junctions go through the same real-path check. | Optional |
| D7 | 2.7 | On Ctrl-C the CLI prints a cancelled result with its own new run id, not the id recorded in run history. | Small fix, any time |
| D8 | 2.7 | Only `progress` and `cancel` run events exist; `phase` and `timeout` from the plan are not emitted. | When a handler needs phases (`db.dump`, 3.17) |
| D9 | 2.8 | `dataset.search` does not match column names. | 2.9 or Phase 3 |
| D10 | 2.8 | The `artifacts` table is created but stays empty until exports record rows. | 2.9 (`ws.export`), D4 |
| D11 | 2.8 | The CLI prints non-ASCII text as `\u` escapes (data is correct). `ensure_ascii=False` risks encoding errors on Windows consoles; needs a UTF-8 stdout check. | Small fix, any time |
| D12 | 1.4 | Extract progress was deferred to 2.7 and is now done (rows and bytes per batch). | Done in 2.7 |
| D13 | 3.19 | Verify the current status of EWS for Exchange Online before building the `owa` transport. | 3.19 |
| D14 | 2.9 | `ws.load_file` and `ws.export` do not handle `.xlsx` yet (`UNSUPPORTED_FORMAT` with a hint). `openpyxl` is now in the `data` extra (3.9). | 3.15 (excel format) |
| D15 | 2.11 | Recipes have no optional quality rules file yet (no rule engine exists). Scope-file views are not recipe inputs. Starting JupyterLab from `ws.notebook` is not covered by a test. | Quality task (Phase 4/5) |
| D16 | 2.7 | Every extract logs `run history: progress failed (IntegrityError)` when the run row is missing (e.g. DEBOX_HOME created during the run). Harmless but noisy. | Small fix, any time |
| D17 | 3.1 | PostgreSQL DDL export (`pg_dump`, version matching) is not implemented. Cancelling a running PostgreSQL extract (`cancel_safe`) is untested. | 3.2 or later |
| D18 | 3.4 | Source-side profiling modes (`metadata` S1, `sampled` S2, `exact` S3 with `--allow-tier S3`) need a profiling capability in each adapter. Only local profiling of published versions exists. | After Phase 3 sources |
| D19 | 3.6 | `query.run --preview` (20 rows without publishing) needs a preview mode in `db.extract`; `query_links` table not created until something links to queries. | When a consumer needs them |
| D20 | 3.9 | Mapping review export/import is `.xlsx` only; a CSV form (one file per sheet) is not built. | If someone needs CSV |

## R. Review log

**Verified upstream (python-oracledb docs, gvenzl README)**
- `fetch_df_*` exist since oracledb 3.0. Per-call `fetch_decimals` and `requested_schema` arrived in **3.4**. Unconstrained `NUMBER` → DOUBLE, `NUMBER(p,0)` p≤18 → INT64, other `NUMBER(p,s)` → DOUBLE unless `fetch_decimals`. `TIMESTAMP WITH TIME ZONE` → a timestamp **without** tz. Types outside the mapping table raise.
- gvenzl init `.sql` runs as SYS in the CDB root (main's fixture already handles this). Multi-arch images from 23.5.

**Verified on main:** `DatasetManifest.to_json/write/load/verify`, and `ManifestFile.from_path` hashes the file (used in Task 1.2).

**Rebased on main (2026-12-05)**
- The draft's own result, exit-code, adapter and CLI design were replaced by main's contracts, Dispatcher and `DatabaseAdapter` capability components. Exit codes follow main (1 execution, 5 quality). Ctrl-C is `failed` + `CANCELLED`, avoiding a contract-breaking status.
- Catalog stays JSONL. Dataset versions use the manifest's int `version`, claimed with an atomic `mkdir`.
- The fixture schema follows main (`DEBOX_OWNER.CUSTOMERS`, …).
- Cross-platform: CI runs on Windows, so the directory fsync is POSIX-only and claims use `mkdir` (atomic everywhere).

**Decisions applied in this revision**
- Mapping studio moved into milestone 3 (Tasks 3.7–3.10).
- All stateful items are classified. Primary state is protected by a dedicated local, content-addressed, verify-by-restore backup flow (Phase 3B). Queries, recipes, mappings and assets are not mirrored to git.
- Git holds fresh, non-initialized source only: pristine templates ship as package data, `debox init` materializes them, a source-tree guard refuses state paths in worktrees, and a CI hygiene test enforces it.
- Design docs live in `docs/proposal/`; plans stay in `docs/plans/`.

**Still unverified:** `pyarrow.table(odf)` via PyCapsule on oracledb 3.4 (fallback `pa.Table.from_arrays(odf.column_arrays(), names=odf.column_names())`); `cursor.parse()` filling `description` in thin mode for every statement; the DuckDB excel extension offline. I did not run main's test suite locally (no `uv` on this machine).

**Added 2026-12-05 (storage and sources)**
- Task 2.6A: persistent, multi-level file storage scopes as a management handle: code gets a plain, containment-checked `Path`; the user gets list/search/move/delete/status. No per-file tracking. DuckDB visibility. Injected like adapters (`build_dispatcher(storage=…)`).
- Tasks 3.11–3.20: transport and format connectors on top of scopes: local, CSV, Parquet, JSON, Excel, zip/tar, SQLite (as a database platform), `db.dump`, SFTP, Exchange mail and HTTP APIs. They replace the former §6 "Files/HTTP sources" follow-up. Object storage and upload stay triggered.
