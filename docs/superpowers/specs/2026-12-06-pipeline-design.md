# Pipeline, and managing lake tables

Status: draft, 2026-12-06. This is project 4 of the lakes rework (`2026-12-06-lakes-and-datasets-design.md`). It replaces `mapping.*` and gives lake tables what the old `dataset.*` store did. Calls made without the owner are marked *(call)*.

## Intent

The owner works in notebooks and wants to clean, reshape and check data, then land it in a lake. Some of that is a one-off on a table in hand. The rest becomes a job that should rerun the same way later, from any notebook, without the original notebook's state.

So there are two faces of one library:
- **Direct functions.** Each takes an Arrow table and returns one, for example `pipeline.trim(table)`.
- **Saved pipelines** of the same steps, which can be dry-run while drafting and rerun from a catalog.

The old `dataset.*` store is being retired, so lake tables also need the management features the owner still uses: **profile, check, reconcile and annotate**. They also gain a **quality contract** that guards every write.

## Goals

**Part A: managing lake tables** (on `debox.Datasets`, `ds`)
1. **`ds.profile(table)`:** a per-column summary (type, nulls, distinct, min, max, ...), from DuckDB `SUMMARIZE` over every row.
2. **`ds.check(table, rules)`:** runs quality rules and returns each rule's verdict with up to 20 violating sample rows. The rules are today's six (`not_null`, `unique`, `accepted_values`, `range`, `relationship`, `freshness`) and the existing `sql` rule, so today's TOML rule files keep working. Three are added: `row_count`, `columns` (expected names and types) and `expect` (a boolean expression).
3. **`ds.reconcile(a, b, keys)`:** compares two tables, or two versions of one (`"sales.orders@3"`). It reports rows only in a, rows only in b, and rows whose non-key columns changed, with counts and samples.
4. **`ds.annotate(table, note)`:** a note kept with the table, shown by `ds.describe`.
5. **`ds.contract(table, rules)`:** rules stored with the table, shown by `describe`, and removed with `ds.contract(table, None)`. **Every write to that table checks them before committing:** `ds.write`, a pipeline write, and anything else that goes through `lake.write`. A rule at level `error` (the default) refuses the write with `CONTRACT_FAILED` and the findings, and nothing is committed. A rule at level `warn` lets the write through with a `CONTRACT_WARNING`. There is no bypass flag.
6. **The lake-health check is renamed** from `ds.check()` / `debox lake check` / `lake.check` to `ds.doctor()` / `debox lake doctor` / `lake.doctor`, so "check" means quality rules everywhere. #91 merged on 2026-12-06, so nothing depends on the old name.

CLI equivalents:
- `debox lake profile|check|reconcile|annotate|contract`;
- rules come inline as JSON, or from a TOML file with the same `[[rules]]` format as today.

**Part B: pipeline**

7. **Direct functions** in `debox.pipeline`. Each takes an Arrow table, or several for `join`/`union`, and returns an Arrow table. Check functions return findings instead.
8. **Three ways to build one pipeline**, all saving the same document:
   ```python
   Pipeline("orders_daily", [source(...), trim(), map({...}), write("sales.orders")])  # list
   Pipeline("orders_daily").source(...).trim().map({...}).write("sales.orders")        # chain
   o = p.source(...); c = p.source(...); p.write(p.join(o, c, on="ID"), "x.y")          # handles
   ```
   In the list and chain forms each step takes the previous step's output. Handles allow fan-in, fan-out and joins.
9. **`p.dry_run(rows=1000)`** reads at most `rows` from each source and runs every step. It computes variables and evaluates checks and contracts, and writes nothing. For each step it reports the row count, output columns and types, 5 sample rows, timing, and check or contract findings.
10. **`p.save()`** stores the pipeline in the catalog as an immutable revision. `pipeline.load(name, rev=None)` returns it. `p.run(**vars)` executes it; the CLI is `debox pipeline run NAME [--var k=v] [--dry-run]`. `pipeline.list()` and `pipeline.show(name)` list and show pipelines.
11. **A saved pipeline is self-contained.** It reruns from any notebook or the CLI with only debox, the lakes it names and the vault profiles it names.

## Locality (decided by the owner)
**A pipeline is strictly local.** Only the source steps (`source`, `api`) reach a database or other external system, to bring data in. Every other step runs in-process, in DuckDB or Python, and nothing else leaves the machine.
- **Slices and variables live only inside the pipeline**, in DuckDB and Python. They never reach a source query.
- **A source's binds are saved constants or `p.run(...)` overrides**, scalars bound by the driver, never slices.
- **Narrowing a pull** uses a scalar bind (`updated_at > :since`), and the pipeline filters further locally.

## Non-goals
- **Mapping's review workflow:** revisions with submit, approve and reject, the spreadsheet round trip, and suggestions. The owner doesn't need it.
- **Arbitrary Python inside saved pipelines** (pickles, lambdas). The escape hatch is the `sql` step.
- **Scheduling.** Something outside debox runs `debox pipeline run`.
- **Distributed execution.** Everything runs in-process, as the rest of debox does.

## Anti-goals
- **A saved pipeline that silently depends on the notebook that made it:** its variables, imports or working directory.
- **Credentials, connection strings or bound values** in a saved pipeline, a run report, history or logs. This is a standing rule.
- **A write that skips the table's contract** because it came by a different route.
- **A dry run that writes anything**, including run history entries that look like real runs.

## Constraints
- Every operation is a Handler going through the Dispatcher, and handlers never import drivers. Large values move as in-process Arrow, as `lake.*` already does.
- Lakes change only through `ds`, so a pipeline write is a `lake.write`.
- Linux, macOS and Windows. Test-driven development. All 5 CI checks must pass before a merge.
- DuckDB runs with today's `lake.sql` sandbox: external access off, allowed directories only, no extension autoload. JSON, ICU and Parquet are built in; XML is not.

## Approaches considered (for what a saved pipeline is)
1. **A declarative document: JSON steps with safe expressions.** *Chosen by the owner*, provided the function coverage is wide. It is truly self-contained, diffable and safe to load, and a dry run can show every step.
2. **Saved Python (pickles or generated modules).** *Rejected:* it breaks when libraries change, can run anything when loaded, and silently captures notebook state.
3. **Declarative plus a `python` step naming a function in a project package.** *Deferred:* a possible later addition if the `sql` step proves too narrow. It ties a pipeline to one project's environment.

## Design

### The pipeline document
- JSON with `{"schema_version": 1, "name", "description", "vars": {...}, "steps": [{"id", "op", "inputs": [ids], "args": {...}}]}`. Step ids are generated (`s1`, `s2`, ...) unless the user names them.
- The document is validated when saved and when loaded. It must be acyclic, every input must exist, every op must be known, and every expression must compile.
- **The catalog** follows saved queries:
  - revision files at `$DEBOX_HOME/pipelines/<name>.<rev12>.json`, written with exclusive create and never changed, where the revision is the sha256 of the canonical JSON;
  - an index in `registry.sqlite` (`pipelines`, `pipeline_revisions`), with `rename`/`archive`/`supersede` through `items.*` as other kinds do.
- **Source queries are embedded** *(call)*. A `source` step stores the SQL text and its sha256, plus the vault profile name, never credentials. A saved query given by name is copied in when the pipeline is saved. This lets a pipeline rerun even if the saved query changes or doesn't exist in another home.

### Expressions
- Mapping's DSL (`mapping/dsl.py`) moves to `pipeline/dsl.py` and keeps its approach: expressions are parsed with `ast`, only allowed nodes and functions pass, and the output is DuckDB SQL. Nothing is ever `eval`'d.
- Its functions grow from 10 to a wide allow-list covering:
  - **strings:** trim, upper, lower, pad, replace, regexp extract and replace, split, concat, length, and slice (`slice(col, start, end)`, also on lists);
  - **numbers:** round, floor, ceil, abs, safe divide, power, sqrt, log, exp;
  - **dates:** parse, format, truncate, add, diff, extract;
  - **conditions:** `case`/`when`, `coalesce`, `nullif`, `in`, `between`;
  - **hashing:** md5, sha256;
  - **JSON:** `json_get`, `to_json`, `parse_json`;
  - **lists:** contains, length, distinct, slice.
- **Variables** are referenced as `:name`. Scalars are bound as DuckDB parameters. Lists and slice tables are Parquet files used as subqueries (see Execution). Values are never pasted into SQL. The dry run shows each variable's value, with lists truncated to 20 items and a count.

### Step catalogue
Every step is also a direct function.

| Group | Steps |
|---|---|
| Sources | `source(profile, query \| table, binds)` (through `db.extract`/`query.run`), `api(profile, ...)` (`api.fetch`), `file(path, format)`, `lake(table, version=None)` |
| Columns | `select`, `drop`, `rename`, `map`/`add` (expressions), `cast`, `reorder` |
| Cleaning | `trim` (all text or named columns), `blank_to_null`, `fill_null`, `standardize_case`, `dedupe(keys, keep="first"\|"last", order_by)`, `drop_empty_rows` |
| Rows | `filter(expr)`, `sort`, `limit`, `top_n(n, by, per=keys)`, `sample` |
| Combining | `join(left, right, on, how=inner\|left\|full\|anti\|semi)`, `union(by_name=True)`, `lookup(column, table or inline mapping, on_missing=error\|null)` |
| Shape | `group_by(keys).agg(...)` with `rollup=True` / `cube=True` / `grouping_sets=[...]` and a `level` column, `pivot`, `unpivot`, `explode(list column)` |
| Analytics | `window` with `row_number`, `rank`, `dense_rank`, `lag`/`lead`, `first`/`last`, cumulative `sum`/`count`/`min`/`max`/`product`, moving average; `ratio_to_total(col, per)`; `pct_change(col, order_by, per)`; geometric mean (`geomean`), compound growth (`cagr`) |
| JSON | `json_flatten(col, prefix)`, `json_explode(col, path)` |
| XML | `xml_get(col, path)`, `xml_explode(col, path, fields)`: parsed in Python with `defusedxml`; paths are an XPath subset (element steps, `//`, `@attr`, `text()`) |
| Escape hatch | `sql("select ... from input")`; inputs are visible as views by step id; only one `SELECT` statement is allowed, using today's statement-type check |
| Checks | the ten rules, each `level="error"\|"warn"` (an error stops the run) |
| Slices and variables | `slice(name, from_=step or table, where=expr, columns=[...], offset=, length=, distinct=True)`: an operation that cuts rows and columns out of its input and **stores the result under `name`, not in the step chain**. One column gives a variable: a distinct list (the usual case, for example the customer ids touched today) or a scalar. Later steps use it as `filter("id IN :ids")`, or `:ids` in a `sql` step. A list compiles to a subquery over its Parquet file, and a scalar to a bound parameter. Several columns give a temporary table, visible by `name` to later `sql`, `join` and `lookup` steps for the rest of the run. `var(name, value)` sets a constant. Any variable can be overridden with `p.run(name=value)` |
| Writes | `write(table, mode=append\|overwrite\|merge, keys=...)` through `lake.write`; `merge` is a Delta upsert by keys |

### Execution
- A run plans the steps in topological order. DuckDB-only stretches are compiled into SQL over views of their inputs and run in one sandboxed in-memory DuckDB per run. Sources, XML steps and writes run as their own operations through the Dispatcher.
- **Nothing is held in memory between steps (decided by the owner).** Every step's output (tables, slices, list variables) is written to a Parquet file in the run's folder, `<duckdb scope>/runs/<run-id>/<step-id>.parquet`. Memory holds only references: path, schema, row count and classification.
  - **DuckDB steps** read their inputs with `read_parquet` and write with `COPY ... TO`, so DuckDB streams and spills to its `temp_directory` instead of loading everything. The run folder is added to the sandbox's allowed directories.
  - **Python steps** (XML) read and write in record batches, through a pyarrow dataset scanner and a Parquet writer, never a whole table.
  - **Sources** write their Parquet as they stream.
  - **Writes** read the step's Parquet into `lake.write`, as a dataset or stream rather than one Arrow table.
  - **List variables are Parquet files too.** They are used as a subquery, not a bound parameter: `customer_id IN :ids` compiles to `IN (SELECT v FROM read_parquet(<file>))`. Only scalars (constants, `p.run` overrides, one-value slices) are bound as parameters.
  - **The run folder** is deleted after a successful run. After a failure it is kept for inspection, and the report names the run id. Folders older than 7 days are pruned when the next run starts *(call)*. A dry run uses its own run folder, deleted when it ends.
  - **Direct functions** (`pipeline.trim(table)`) still take and return Arrow tables, because the caller passed one in.
- A run report lists each step's row count, timing and findings, plus each write's table and new Delta version. It is recorded in run history like any operation. Dry runs are labelled `dry_run` and never counted as real runs.
- **Writes in a run are not atomic across tables.** A failure stops later steps, and the report says which writes committed. *Call: Delta has no multi-table transaction; the report is honest instead.*

### Classification, sources and limits *(calls, from the builder check)*
- **The strictest classification travels with the data.** Every step's output carries the strictest classification of its inputs, including DuckDB, XML, join, union and slice steps. `lake.write` then refuses a write into a lake below that level, as it does today. A saved pipeline cannot store `allow_classification`: overriding it needs `p.run(allow_classification=...)` each time, so a saved document never loosens a guard on its own.
- **File sources are a storage scope plus a relative path** (`file(scope="inputs", path="2026/rates.csv")`), resolved and checked when the step runs. They never depend on the working directory.
- **A truncated source fails the run** (`SOURCE_TRUNCATED`) unless that step sets `max_rows` itself. Otherwise an overwrite or merge could silently commit partial data. The dry run's own sampling cap is exempt.
- **Build order.** `db`, `query` and `api` sources need in-memory Arrow output from those handlers. That is project 2 ("ingest into lakes"), which isn't built yet. So the order is: part A; then the pipeline core with `lake` and `file` sources; then project 2, which adds Arrow output; then the `source` and `api` steps.

### Contracts and notes storage
- **Where they live** *(call)*: `<lake>/tables.toml`, a file owned by the lake module. It is separate from `lake.toml`, which storage rewrites from the scope record. Entries are keyed by the table's folder path in the lake (`[tables."sales/orders"]`), with `note` and `[[tables."sales/orders".contract]]` entries, so renaming a lake or its alias orphans nothing. The file travels with the lake folder and is readable by people. debox writes it only through `lake.contract`/`lake.annotate`, and `ds.doctor()` accepts it as a known file. This was chosen over Delta table metadata to avoid depending on its behaviour across write modes.
- `ds.doctor()` reports `CONTRACT_ORPHAN` for an entry whose table is gone, and `ds.drop` removes the entry.
- **How a write is checked.** `lake.write` evaluates the contract on the table as it would be after the write:
  - **append:** existing plus new rows;
  - **overwrite:** the new rows;
  - **merge:** the merged result.

  It does this for every rule, before committing, in the same sandboxed DuckDB *(call: one meaning for every rule; checking a large table costs a scan per write, which is acceptable in-process)*. A `relationship` rule checks against the other table's current version.

### Retired with this project
- `mapping.*` and its store. Existing mapping revisions are left on disk, and no conversion is done *(call: the owner doesn't use review)*.
- `dataset.profile|check|reconcile|annotate` once the `ds` versions ship. The rest of the old store goes with project 3.

## Left to the builder
- The exact allow-list spelling, as long as it covers the groups above.
- Error codes beyond those named here.
- The report layout.
- How DuckDB stretches are fused.
- The CLI flag spelling.
- Whether `Pipeline` steps and direct functions share one implementation (they should).
- Split into PRs: part A first (`doctor` rename, profile, check, reconcile, annotate, contracts), then the pipeline core (document, catalog, DSL, column, row and cleaning steps, dry run, run), then the advanced steps (analytics, roll-ups, JSON, XML, variables, merge).
