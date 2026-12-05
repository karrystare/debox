# Lakes and the dataset interface (project 1 of the storage-first rework)

Status: **ready for the owner's approval**, 2026-12-06. Calls the owner didn't make explicitly are marked *(call)*.

## Intent

Storage is debox's one foundation. Today a separate dataset store (`datasets/<name>/<version>/`, a registry table, a reuse cache) duplicates what storage scopes already do, and pulls in logic that has nothing to do with the base building block.

The owner's model:
- debox is a **workspace, not a local warehouse**;
- a dataset is the slice of data you are working on;
- data lives in ordinary storage scopes.

A scope is a folder that can hold anything. When it is marked as a **lake**, debox knows the Delta tables inside it are readable data. The dataset interface reads that mark and manages the tables on top of storage. Deleting the scope deletes its tables, with nothing left to clean up anywhere else.

What the owner needs from this project:
1. DuckDB can see every lake table.
2. A normal Jupyter notebook can read and write lake data through a dataset interface, with DuckDB as the engine.

## The whole rework (for context)

1. **This project:** lake scopes, the two built-in scopes, typed in-process results, the dataset interface, `debox notebook`.
2. **Ingest into lakes:** `db extract`, `query run`, `file ingest` and `api fetch` write Delta tables into a lake scope.
3. **Retire the old layers:**
   - the `dataset.*` store, the registry `datasets` tables and the reuse cache (`--reuse`, bind hashes);
   - the `ws.*` workspaces;
   - existing data is converted into lake tables.
4. **Pipeline (replaces mapping):** step functions on Arrow tables, usable directly (`pipeline.not_null(table, ...)`) or chained into a saved, self-contained `Pipeline` DAG that another notebook can load and rerun. This needs its own design.

## Goals

1. **Scope kind `lake`.**
   - `storage create sales --kind lake` creates one, and `storage mark sales --kind lake` turns an existing scope into one.
   - Each sub-folder holding a `_delta_log/` is a table, so `files/sales/orders/_delta_log/…` is table `sales.orders`.
   - A lake can't sit inside a project, and a project can't sit inside a lake (as today's nesting rule works for projects).
2. **Two built-in scopes**, `duckdb` and `workspace`, created on first use.
   - Delete, rename and kind changes are refused for them with `SYSTEM_SCOPE`.
   - Their contents are managed like any scope: list, search, move and delete files, purpose, classification.
3. **Every lake table is visible in DuckDB**, as `<lake>.<table>`.
   - The schema name `<lake>` is the scope's alias: by default the last path segment with `.` turned into `_` (`work/q3/sales` → `sales`, `2026.q3` → `2026_q3`), changeable with `storage mark SCOPE --alias NAME`.
   - Aliases and table names are `^[a-z0-9][a-z0-9_-]{0,99}$`, with no dots, so `alias.table` always splits on its one dot *(call)*.
   - A lake with the same alias as an existing one is refused when it's marked, and when it's restored from the trash (`ALIAS_TAKEN`; re-mark with another `--alias`) *(call)*.
4. **`lake.*` operations**, through the Dispatcher like everything else:
   - `lake.tables`: every table with lake, description, rows, bytes, Delta version and last commit time;
   - `lake.describe`: one table's schema, history summary and the purpose/classification of its scope;
   - `lake.sql`: a read-only query over every table, returning Arrow;
   - `lake.read`: a whole table, optionally at a Delta version, returning Arrow;
   - `lake.write`: an Arrow table into `<lake>/<table>` with mode `append` or `overwrite`, creating the table if it's missing;
   - `lake.history`: the Delta commits, recording when, the operation, the rows written and the debox run ID.
5. **Notebook interface:** `debox.Datasets()` with `tables()`, `describe()`, `sql()`, `read()`, `write()` and `history()`. Each one dispatches the matching `lake.*` operation and returns Arrow tables for data, with the same `_repr_html_` style as `debox.Items`.
6. **`debox notebook`** starts JupyterLab on the `workspace` scope, with debox's own environment as the kernel.
   - Notebooks are saved without outputs at classification `internal` and above, which is the owner's threshold.
   - Execution counts are always cleared.

## Non-goals

- Projects 2–4 above.
- Removing `dataset.*` or `ws.*` now: they keep working until project 3.
- Iceberg, DuckLake or remote object stores. A lake is a local folder for now, but the Delta layout is the same one S3 uses, so a lake could later move to a bucket.
- Delta features beyond what's listed: no MERGE, no compaction, no vacuum command. Overwrite and append only.

## Anti-goals

- **A second place that knows about lakes.** No registry table, index or cache; everything is read from the scope record and the Delta logs at the moment of use.
- **Data outside the process.** Arrow results never reach run history, logs, `--json` output or the result contract. Run history records counts only.
- **Silently changed data.** Every read returns the Delta version it read, and `lake.write` records the run ID in the commit.
- **A notebook that only works online.** Reading and writing Delta must not need a DuckDB extension download.

## Constraints

- **Project rules** (`AGENTS.md`):
  - every call goes through a handler and the Dispatcher, including notebook calls;
  - handlers import no drivers;
  - code is test-driven;
  - Linux, macOS and Windows are all supported;
  - no state in git.
- **Offline:** DuckDB `INSTALL delta` downloads an extension, so it can't be relied on.
- **Dependencies:** `deltalake` becomes part of the `data` extra (lower bound; check the current version when adding it). pandas and polars are excluded (owner decision 2026-12-05).

## Approaches considered

**Table format** (the owner picked Delta Lake):
- **Iceberg:** local writes need a catalog (a REST server, or pyiceberg with a SQLite catalog file), which brings back a metadata store outside the scope.
- **DuckLake:** its catalog is a database file, and it needs the `ducklake` extension download.
- **Delta Lake (chosen):** Parquet plus a `_delta_log/` of JSON commits per table folder, with no catalog. It's written from Arrow by `deltalake`, and a Delta log can be read into an Arrow dataset that DuckDB scans with no extension.

**Workspaces** (the owner picked retiring them):
- **Keep `ws` as scratch areas that also see every lake.** Rejected: there would be two ways to do the same thing.
- **Retire them.** The owner uses a workspace only as "a notebook to access debox internals". The `workspace` scope holds the notebooks; the `duckdb` scope holds the DuckDB file; saved results become lake tables.

## Design

### Lake scopes

- `scope.KINDS` becomes `("folder", "project", "lake")`. The `set_kind` nesting check applies to lakes the same way it does to projects. The scope record gains `alias` (lakes only).
- `lake/core.py`:
  - `lakes(home)` returns the scopes of kind `lake`;
  - `tables(scope)` returns its sub-folders with `_delta_log/`. It looks only at direct children *(call: one level keeps the names simple)*.
- **Table names:** `^[a-z0-9][a-z0-9_-]{0,99}$` (the scope-segment rule without dots). Folders that don't match are reported as `BAD_TABLE_NAME` warnings by `lake.tables` and are not exposed.
- **Delete, rename and trash** come for free: the tables are files in the scope. `storage rename` keeps the alias.

### Built-in scopes

- `duckdb` and `workspace` are created by `open_scope` the first time any `lake.*` operation or `debox notebook` runs *(call: not only at `debox init`, so existing homes get them too)*.
- Their records carry `system = true`. `storage.delete` (whole scope), `storage.rename` and `storage.mark --kind` refuse them with `SYSTEM_SCOPE`; deleting a path inside them is allowed.
- **An existing user scope with either name:** if it's already a system scope, it's used; otherwise every `lake.*` operation and `debox notebook` refuse with `SYSTEM_SCOPE_TAKEN`, naming the scope to rename first. A user's scope is never taken over *(call)*.
- The `duckdb` scope holds `debox.duckdb`.
- The `workspace` scope holds notebooks; its default classification is `internal`.

### DuckDB session

`lake/engine.py` holds **one DuckDB connection per Dispatcher session** *(call, resolving the session question)*:

- **Lifecycle:** the `lake.*` handlers share a `LakeEngine` that the Dispatcher's session owns.
  - It's opened lazily by the first `lake.*` call.
  - It's closed in `on_shutdown` (`Datasets.close()`, or the end of the `with` block).
  - A notebook therefore keeps one connection across cells.
- **Nothing opens by default** (owner, 2026-12-06): a notebook starts blank, and no connection exists until a call needs one.
- **Setup:**
  1. On the first `lake.sql` or `lake.read`, an in-memory connection.
  2. For every lake table, a view `"<alias>"."<table>"` over `deltalake.DeltaTable(path).to_pyarrow_dataset()`, scanned lazily without copying.
  3. `duckdb/debox.duckdb` is attached as `scratch` **only on the first `scratch=True` call**, so ordinary reading never touches or locks the file.
- **Scratch is the only writable place.**
  - `lake.sql` with `scratch=True` may run `CREATE`, `INSERT`, `UPDATE`, `DELETE` and `DROP` on objects in `scratch` only; anything naming a lake view stays read-only.
  - Without `scratch=True`, a single `SELECT`/`WITH` is the only statement allowed.
  - Lake tables change only through `lake.write`.
- **Two notebooks:** DuckDB allows one read-write process per file. A `scratch=True` call made while another process holds `debox.duckdb` fails with `SCRATCH_BUSY`.
- **Refresh:** views reflect the Delta versions at connect time.
  - `lake.write` refreshes the written table's view in the same session.
  - `Datasets.refresh()` (operation `lake.refresh`) rebuilds all views, picking up other notebooks' writes and new lakes.
- **Scope of "DuckDB sees every table":** this applies inside debox sessions only. DuckDB clients outside debox are not managed: an outside tool opening `debox.duckdb` sees only scratch objects (owner, 2026-12-06).

### Typed in-process results

- `Outcome` gains `value: Any = None`, and `DispatchResult` gains `value`.
- The Dispatcher passes `value` through untouched. It never enters `ExecutionResult`, run history, events or `to_json()`.
- Handlers put counts in `metrics` (rows and columns), so history still says what came back.
- `debox.run` and `debox.session` return it. The CLI ignores it; the CLI prints the JSON result as today, and `lake sql` on the CLI prints at most N rows from the report *(call: `--limit`, default 20)*.

### Operations (`src/debox/lake/`)

`core.py`, `engine.py`, `handlers.py` (`register(dispatcher)`), `cli.py` (`debox lake …`), `facade.py` (`Datasets`).

| Operation | Params | value | report |
|---|---|---|---|
| `lake.tables` | `lake?` | none | tables: lake, alias, table, scope, rows, bytes, version, last commit, scope purpose and classification |
| `lake.describe` | `table` (`alias.table`) | none | schema (name and Arrow type), version, the last 10 commits, files, bytes |
| `lake.sql` | `sql`, `max_rows?` | `pa.Table` | columns, rows, the Delta version of each table referenced |
| `lake.read` | `table`, `version?` | `pa.Table` | version read, rows |
| `lake.write` | `table`, `mode` (`append` \| `overwrite`), `allow_classification?`; data comes via a new in-process `Request.value` | none | version written, rows |
| `lake.refresh` | none | none | lakes and tables now visible |
| `lake.history` | `table`, `limit?` | none | commits: version, timestamp, operation, rows, `debox.run_id` |

Details:
- **`lake.sql` is read-only:**
  - it runs in a fresh session whose scratch is attached read-only;
  - it refuses statements that aren't a single `SELECT`/`WITH` (the same check `ws sql` uses today);
  - more rows than `max_rows` (default 1,000,000) gives `ROW_LIMIT`.
- **`lake.write`:**
  - writes with `deltalake.write_deltalake(path, data, mode=…, commit_properties={"custom_metadata": {"debox.run_id": run_id}})`;
  - if the table's schema differs on append, the error is `SCHEMA_MISMATCH` (no silent evolution);
  - refuses a lake inside a busy project (not possible by nesting) and the built-in scopes (not lakes).
- **Data into a handler:** `Request` gains an in-process `value`, mirroring `Outcome.value`, so `lake.write` receives the Arrow table without serialising it. Like `Outcome.value`, it is never persisted.
- **Safety tier:** reads are S0; `lake.write` is S1 (local write).

### Classification

- A table's classification is its lake scope's classification (the scope record, inherited as today).
- `lake.sql` and `lake.read` report the strictest classification among the tables they read, and stamp it into the returned Arrow table's schema metadata (`debox.classification`).
- **`lake.write` doesn't lower classification:**
  - writing data stamped higher than the target lake's classification is refused with `CLASSIFICATION_BLOCKED`, unless `allow_classification=True`;
  - this is the same rule and parameter as `storage copy-in` and `ws export` *(call)*;
  - Arrow tables built outside debox carry no stamp and are not checked.
- A `scratch=True` write raises the `duckdb` scope's classification to the strictest lake the session can see *(call)*.

### Notebook interface

```python
from debox import Datasets

ds = Datasets()                      # one Dispatcher session; close() or use `with`
ds.tables()                          # renders as a table in Jupyter
t = ds.sql("SELECT * FROM sales.orders o JOIN crm.customer c USING (id)")   # pa.Table
ds.write("sales.orders_clean", t, mode="overwrite")
ds.history("sales.orders_clean")
ds.read("sales.orders", version=3)
```

Failures raise `OperationError`. `Datasets` has no state of its own beyond the Dispatcher session.

### `debox notebook`

- Starts JupyterLab with root `files/workspace` and the kernel in debox's own environment (`sys.executable`). There is no template and no preloaded cells: the notebook is blank, and `from debox import Datasets` is up to the user.
- The pre-save hook strips outputs when the `workspace` scope's classification is `internal` or above. It reuses `debox.storage.jupyter.strip_outputs`.
- Terminals stay on: this is the main environment, unlike project notebooks *(call)*.

## Tests (each starts red)

- Kind `lake`: nesting refusals; alias default, change and clash.
- Built-in scopes: created lazily; delete, rename and kind change refused; files inside deletable.
- `lake.write` then `lake.read`:
  - exact Arrow types (`decimal128(18,2)`, `timestamp[us, UTC]`, a zero-row table);
  - append versus overwrite;
  - `SCHEMA_MISMATCH`;
  - the run ID present in history.
- `lake.sql`:
  - joins across two lakes;
  - a non-SELECT refused;
  - `ROW_LIMIT`;
  - versions reported;
  - run history holds no row values (assert the stored params, result and events have no cell values).
- Reading never opens `debox.duckdb`. A `scratch=True` call while another connection holds it gives `SCRATCH_BUSY`.
- Deleting a lake scope removes its tables from `lake.tables` with no other cleanup.
- `Datasets` facade round trip and `_repr_html_` escaping.
- No network: tests set no extension install, and assert DuckDB loaded no `delta` extension.

## Left to the builder

- Exact report fields beyond those listed, CLI argument names, help texts.
- Whether `lake.tables` row counts come from Delta's `add` statistics or a count. Statistics are preferred; fall back to the count when statistics are missing.
- README section and plan file `docs/superpowers/plans/2026-12-06-lakes-and-datasets.md`.
