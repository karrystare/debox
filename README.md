# debox

A portable data engineering toolbox: small, independently useful CLI tools and Python
libraries that share versioned, machine-readable contracts. Design docs live in
[`docs/proposal/`](docs/proposal/design-proposal.md).

## Setup

Requires [uv](https://docs.astral.sh/uv/). Python is pinned to 3.12 (`.python-version`)
and dependencies are locked in `uv.lock`.

```sh
uv sync            # create .venv with the pinned interpreter and dev tools
uv run debox --version
uv run pytest      # unit tests
uv run ruff check . && uv run ruff format --check .
```

Database drivers are optional extras (`uv sync --extra oracle`) and disposable test
databases run in Docker; tests that need them are marked `integration` and are skipped
unless selected. See [`connections/oracle/`](connections/oracle/README.md) for the Oracle tools.

PostgreSQL works the same way with `--platform postgres` (`uv sync --extra postgres`): start
the disposable database with `docker compose -f connections/postgres/docker-compose.yml up -d
--wait` (port 5433), then connect with `--dsn localhost:5433/debox` (or `--host`, `--port`,
`--database`) and `--user`, or set `DEBOX_POSTGRES_DSN` and `DEBOX_POSTGRES_USER`; the
password comes from `DEBOX_POSTGRES_PASSWORD`, the vault or a prompt. Run its tests with
`DEBOX_TEST_POSTGRES_DSN=localhost:5433/debox uv run pytest -m postgres`. See
[`connections/postgres/`](connections/postgres/README.md).

`uv run debox init` creates the debox home (`$DEBOX_HOME`, default `~/.debox`, mode 0700)
with `config/settings.toml` copied from the pristine `src/debox/templates/`. It never
overwrites a file and reports unknown or mistyped settings. The home must be outside every
Git worktree. Every kind of file kept there is declared with its backup class in
`debox.state.inventory`.

`uv run debox vault add dev --platform oracle --param dsn=db1/svc --param user=reader --env dev`
saves a connection profile in `$DEBOX_HOME/vault/credentials.sqlite`. Profiles never hold
passwords (`password`, `pwd` and `secret*` keys are refused); name the variable that holds it
with `--param password_env=VAR`. Every `db` command then takes `--profile dev`, and its other
options override the stored values. `debox vault list|show|search|edit|rename|clone|archive`
manage profiles; a rename keeps the old name working as an alias.

`uv sync --extra vault` adds the OS keyring. `debox vault bind dev` prompts for the
password (or reads it with `--stdin`) and stores it in the keyring; the vault keeps only a
reference, and `db` commands use it. `debox vault rotate dev` saves a new password only after
it passes a connection test, and `debox vault test --tag team --jobs 4` tests a group of
profiles in parallel. `debox vault export FILE` writes profiles without any secret to a new
JSON file outside the repository, and `debox vault import FILE [--on-conflict
skip|rename|replace]` reads them on another machine; with conflicts and no choice it imports
nothing. Keyring notes:

- macOS: Keychain grants access to the Python binary that stored the item. Recreating
  `.venv` changes that binary, so the next read asks for permission once.
- Headless Linux needs a Secret Service (for example `gnome-keyring` with a D-Bus session).
  Without one, use `--password-env` instead.

`debox registry set mappings currency '{"704": "VND"}' --json-value` keeps a namespaced lookup
value in `$DEBOX_HOME/state/registry.sqlite`, with history. `get`, `list`, `search`, `delete`,
`history`, `diff` (two namespaces), `export` and `import` (preview first, `--apply` writes)
manage them. Lookups never hold secrets.

`debox storage` manages storage scopes: persistent folders under `$DEBOX_HOME/files/` for
files that tools fetch or write. Scopes nest (`downloads/bank/2026-12`), carry a purpose,
classification and status (`open`, `done`, `archived`), and support `list`, `show`, `ls`,
`search` (name, age, size or text), `mkdir`, `move`, `delete` (to a trash), `restore`, `mark`
(status, or a lake's alias) and `gc`. A scope's kind (`folder`, `project` or `lake`) is set
when it is created and never changes (`KIND_FIXED`): to make files a project or a lake, create
one and move them in. In code, `scope.path("a/b.csv")` returns a plain `Path` checked to stay inside the
scope.

A scope can be a **project**, a git-versioned folder with its own uv runtime:

```sh
debox storage create project jobs/fx --purpose "Monthly FX load" --dep httpx \
  --task "run=python -m fx" --env FX_BASE=EUR --secret API=fx-api [--python 3.12]
```

Creating one writes the whole layout: `pyproject.toml`, `.python-version`, `README.md`,
`.gitignore`, `src/<package>/__init__.py` and empty `inputs/`, `outputs/` and `notebooks/`
(the first two are git-ignored). Then it runs `git init` and commits those files, so a fresh
project has nothing unsaved (in a folder that is already a git repo, debox commits nothing). Files that already exist are kept as they are (`FILES_KEPT`), and
an empty purpose is filled from `pyproject.toml` or the README. From then on `pyproject.toml`
is the project's settings, yours to edit: `[tool.debox.tasks]` (for `storage run --task`),
`[tool.debox.env]` (variables, never secrets) and `[tool.debox.secrets]` (a variable prefix
→ a vault profile: `API = "fx-api"` gives `API_HOST`, `API_PASSWORD` and the rest).
`storage run` passes all three to the process. Because `pyproject.toml` is project code (a run
or a `git pull` can change it), it may only use vault profiles approved through debox: the
ones given at create, or after `debox storage approve-secrets SCOPE` once you've checked
them (`SECRET_NOT_APPROVED` otherwise). Approvals live in debox's state, never in the project.
Names debox owns (`DEBOX_*`, `UV_*`, and `PATH`, `HOME` and the other variables storage run
passes through) can't be set, and no secret prefix may overwrite another's variables. `storage show` adds git state, runtime and disk use split into environment,
git-ignored data and code. Projects hold plain folders only (no child scopes), `.venv`,
`node_modules` and `__pycache__` are never searched, and deleting a project with
uncommitted changes, commits on no remote, stashes or git-ignored files needs
`--force` (so does one where git can't answer); a running project can't be deleted.
debox keeps its own records for a project in `$DEBOX_HOME/state/projects/`, never inside
the project folder.

A scope can also be a **lake** (`storage create lake SCOPE [--alias A] [--classification C]`):
a folder whose direct sub-folders are Delta tables, plus a `lake.toml` debox writes so the
folder describes itself (alias, classification, purpose; rewritten when they change). A lake
changes only through Datasets (`ds.write`, `ds.drop`): storage commands that would write into
one (`mkdir`, `move` in or out, deleting or restoring a path, fetch/api/load outputs,
`file.unpack`, a SQLite `scope:` path) fail with `LAKE_READ_ONLY`. Deleting or renaming the
whole lake still works. `debox lake drop sales.orders` moves a table to the storage trash
(`storage restore TRASH_ID` brings it back, while its lake still exists), and `debox lake doctor [--lake ALIAS]` reports
anything that isn't a healthy table: stray files or folders (`STRAY_ENTRY`), unreadable tables
(`BAD_TABLE`), bad names (`BAD_TABLE_NAME`) and a `lake.toml` out of step (`LAKE_TOML_DRIFT`). Each lake has an alias,
its schema name in DuckDB, which defaults to the last segment of the scope name (`work/2026.q3`
becomes `2026_q3`); `storage mark SCOPE --alias NAME` changes it, and two lakes can't share
one. Like projects, lakes hold plain folders only. Deleting the scope deletes its tables;
nothing about them is kept anywhere else.

From Python, `debox.Storage()` does the same with typed configs:

```python
from debox import LakeConfig, ProjectConfig, Storage

st = Storage()
st.create_lake("work/sales", LakeConfig(alias="sales", classification="confidential"))
st.create_project(
    "jobs/fx",
    ProjectConfig(
        dependencies=("httpx",),
        tasks={"run": "python -m fx"},
        env={"FX_BASE": "EUR"},
        secrets={"API": "fx-api"},
    ),
)
st.show("jobs/fx")  # git state, runtime, disk use and the settings storage run will use
```

Two built-in scopes are created the first time debox needs them: `duckdb` (the DuckDB scratch
file) and `workspace` (notebooks). They can't be deleted, renamed or changed to another kind;
their contents are managed with the normal storage commands. If you already have a scope
with one of these names, debox asks you to rename yours rather than taking it over.

Lake tables are Delta tables (Parquet plus a `_delta_log/` of JSON commits), written and read
as Arrow with exact types. `debox lake tables [--lake ALIAS]` lists every table with its rows,
size and Delta version; `lake describe sales.orders` shows its columns and recent commits;
`lake read sales.orders [--version N] [--limit 20]` prints its first rows; `lake history
sales.orders` lists its commits with the debox run that wrote each. Writing happens from
Python (`debox.run("lake.write", {"table": "sales.orders", "mode": "append"}, value=table)`):
appending data with other columns is refused (`SCHEMA_MISMATCH`; `mode="overwrite"` replaces
the table, columns included, and older versions stay readable), and data read from a
stricter lake can't be written into a less strict one without `allow_classification`.
Arrow data stays in the process: run history records names, versions and counts only.

`debox lake profile sales.orders [--version N]` summarizes every column (DuckDB `SUMMARIZE`);
`debox lake check sales.orders --rules '[{"type": "unique", "columns": ["id"]}]'` (or
`--rules-file rules.toml`, `[[rules]]` tables) runs the same rules as `dataset check`
(plus `row_count`, `columns`, `expect`) over the table at `--version`, exits 5 when an
error-level rule fails and warns (`RULE_WARNING`) for failed `level = "warn"` rules; a
`relationship` rule's `to` is another lake table (`crm.customer`). From Python,
`ds.profile("sales.orders")` and `ds.check("sales.orders", rules)` return one row per column or rule
(failed rules are rows, not exceptions).

`debox lake sql "SELECT * FROM sales.orders o JOIN crm.customer c USING (id)"` queries every
lake table at once: each lake is a DuckDB schema named by its alias. One DuckDB connection
lives for the whole session (a notebook keeps it across cells) and is opened only by the
first query. Queries are read-only; with `--scratch` (or `scratch=True` from Python) they may
create and change tables in the scratch database, `files/duckdb/debox.duckdb`, which persists
across sessions (`SELECT * FROM scratch.t`). Only one session at a time can write scratch
(`SCRATCH_BUSY` otherwise); a plain query reads it only for that call. Scratch queries may
create, insert, update, delete, alter and drop tables, nothing else: DuckDB itself cannot
read or write files outside the scratch folder or load extensions. Every result carries the
strictest classification of any lake (and the scratch database) the session can reach, and
the scratch scope's own classification rises to match before a scratch query runs. A table
that can't be read is skipped with a `BAD_TABLE` warning. Errors are stored in run history, so
only errors about the SQL itself (syntax, unknown names) keep DuckDB's message; an error raised
by the data (a failed cast, a duplicate key) keeps only its type, since DuckDB quotes the
values. Scratch queries may not change the lake views themselves (`LAKE_VIEWS_CHANGED`). A session sees other
sessions' new commits after `lake refresh`.

**Notebook.** `run.sh` (Linux, macOS) or `run.bat` (Windows) opens debox in a notebook with
the folder you start it from as the debox home: run it from your work folder, for example
`cd ~/work && ~/src/debox/run.sh`. It sets `DEBOX_HOME` to that folder, points `TEMP`, `TMP`
and `TMPDIR` at its `temp/` sub-folder, and runs `debox notebook --wait`, which starts
JupyterLab on the built-in `workspace` scope until you press Ctrl-C (a folder inside the debox
source tree is refused). Without `--wait`, `debox notebook` starts the server in the background
and logs to `logs/runs/` (the log holds the server's login URL with its token; it stays in
your debox home). The notebook is blank and runs in debox's own environment; reach
your data as you need it:

```python
from debox import Datasets

ds = Datasets()
ds.tables()  # every lake table, as a table in Jupyter
t = ds.sql("SELECT * FROM sales.orders o JOIN crm.customer c USING (id)")  # pyarrow.Table
ds.write("sales.orders_clean", t, mode="overwrite")
ds.history("sales.orders_clean")
ds.read("sales.orders", version=3)
```

Notebooks are saved without outputs while the workspace scope is classified `internal` or
above (its default); execution counts are always cleared.

`storage run SCOPE [--task NAME] [--timeout S] [--in SUBDIR] [--secrets PROFILE...] -- CMD...`
runs a command in the project's own uv runtime as a separate process: no `DEBOX_*`
variables and nothing of debox's environment reach it. Tasks come from `[tool.debox.tasks]`
in `pyproject.toml`; `--secrets` hands a vault profile's fields to that one process as
`DEBOX_SECRET_<NAME>_<FIELD>` (only the names are recorded, and password-like arguments are masked
in run history). Output goes to `$DEBOX_HOME/logs/runs/<run_id>.log`; the run records the
files it created, changed or deleted. Ctrl-C or the timeout kills the whole process tree.
`storage runs SCOPE` lists a project's runs, `storage show SCOPE --files` says which run
produced each file, and `storage status SCOPE` lists changes since the last run, files of
unknown origin, stale inputs and git's uncommitted work.

Data reaches a project only by copy: `storage copy-in SCOPE rates@3` (a dataset version) or
`storage copy-in SCOPE downloads:bank/stmt.csv` (a file or folder in a folder scope) copies
it to `inputs/<name>` (or `--to`), checks every file's sha256, adds the destination to
`.git/info/exclude` so it is never committed, and keeps a receipt. Confidential or
restricted data is refused into a project with a git remote unless `--allow-classification`.
`storage status` lists inputs whose dataset has a newer version; `storage copy-in SCOPE
--refresh` re-copies them. Results go back with `file ingest SCOPE --glob 'outputs/*.parquet' --dataset NAME`.

`storage notebook SCOPE` opens JupyterLab on a project. The server comes from debox's
`notebook` extra, but the only kernel it offers is the project's own environment (`uv run
--with ipykernel`, offline first). Terminals are off and notebooks are saved without
outputs, because project notebooks are committed. `storage sync SCOPE` runs `uv sync` and
reports the Python version and whether `uv.lock` is current; `storage open SCOPE [--editor
code]` opens the folder in an editor. In Python: `Workspace.run_in(...)` and
`Workspace.open_project(...)`.

`debox items` keeps the pile findable. `items recent [--kind K] [--scope S]` lists the
profiles, saved queries, scopes, datasets and workspaces you used last (read from the run
history, so nothing extra is logged; `--scope` shows what was used together with that
scope). `items find TEXT` searches all of them plus your notes and categories. `items get
KIND NAME` shows one item: its record, last use, use count and what it was used with.
`items set KIND NAME [--pin|--unpin] [--category C] [--note N]` is the setter, and `items
list [--pinned] [--category C]` browses what you marked.

Things change shape without losing their links. `storage rename SCOPE NEW` moves a scope
with its children, records, project state and marks (a running project is refused; a moved
`.venv` needs `storage sync`). `query rename NAME NEW` keeps every revision. Runs recorded
under an old name still count toward the new one in `items`. `items archive KIND NAME
[--undo]` hides an item from `items recent` and `items find` (add `--all` to see it);
nothing is deleted and it still works by name. `items supersede KIND OLD NEW` records that
NEW replaces OLD and archives OLD; `items get` shows `superseded_by` and `supersedes`.

In a notebook the same helpers are `debox.Items()` (or `ws.items` on a `Workspace`), and
their results render as tables:

```python
from debox import Items

items = Items()
items.recent(kind="query")  # what you used last
items.find("ledger")  # every registry, notes and categories
items.set("query", "orders", pin=True, category="finance", note="Q3 close")
items.get("query", "orders")  # record, marks, uses, used with
```

Once `DEBOX_HOME` exists, every operation is recorded in the run history with its params
(bind values and secrets stored only as hashes), progress and result. `debox runs list
[--failed]`, `debox runs show RUN_ID` and `debox runs retry RUN_ID [--bind NAME=VALUE]` read
and repeat runs; a run whose process died shows as `abandoned`.

Every published dataset version is indexed. `debox dataset list|search|show|preview|validate|
annotate|expire` find and inspect them (`customers`, `customers@2` or a version id), and
`debox dataset rebuild` re-creates the index from the manifests on disk.

`debox db extract ... --reuse [--ttl 24h] [--freshness-sql "SELECT max(updated_at) FROM t"]`
returns the newest identical, intact version instead of extracting again. When it cannot,
`report.cache.reason` says why (for example `PARAMS_CHANGED:run_date` or `SCHEMA_CHANGED:AMOUNT`).

`debox dataset profile NAME` summarizes every column of a version; `debox dataset check NAME
--rules rules.toml` runs quality rules (`not_null`, `unique`, `accepted_values`, `range`,
`relationship`, `freshness`, `sql`) and exits 5 when any fails.
`debox dataset reconcile A B --key id [--group-by branch,currency --measure balance]`
compares two versions (for example the same table from two engines) after normalizing
types, and reports each differing key, column and group.

`debox query save NAME query.sql --engine postgres` keeps revisioned SQL in
`$DEBOX_HOME/queries/`; `debox query run NAME --profile P --bind k=v` extracts it, refusing
binds that differ from the names the query declares.

`debox mapping create PROJECT --source DATASET --target catalog:<snapshot>/SCHEMA.TABLE`
starts a mapping project; `mapping edit --patch FILE` adds an immutable draft revision of
field rules (direct, expression, lookup) and `mapping compare PROJECT 1 2` shows what changed.
Expressions use a small whitelisted language (`trim`, `upper`, `substr`, `concat`,
`coalesce`, `cast`, `parse_date`, `nullif`, `round`, ...) that compiles to DuckDB SQL and Python.
`mapping validate` reports conflicts, ambiguous lookup keys, unknown columns, type
mismatches and unmapped columns or values; `mapping submit` then `mapping approve` refuses
(exit 5) while any error remains. `mapping export-review PROJECT --to review.xlsx` hands a revision to
business reviewers; `mapping import-review review.xlsx` brings their edits back as a new draft. Once approved, `mapping generate PROJECT REV --format sql|python` emits
the transformation, and `mapping apply PROJECT REV --dataset NAME` publishes the mapped
data as a new dataset version.

Files come in through storage scopes: `debox transfer fetch --platform local --path DIR
--glob '*.csv' --scope inbox` copies them (originals untouched, logged in `fetched.jsonl`),
`debox file inspect inbox data.csv` shows the detected format, encoding, columns and a
sample, and `debox file ingest inbox --glob '*.csv' --dataset NAME` publishes a version.
CSV leading zeros survive; a non-UTF-8 file is reported (`ENCODING_ASSUMED`), never guessed
silently. Archives are listed by `file inspect`, read in place with a
member path (`--path 'batch.zip!/data/a.csv'`) or extracted with `debox file unpack inbox
batch.zip`; unsafe paths, links, bombs and oversized archives are refused.

`debox db dump --profile P --schema S [--include 'CUST*'] [--with-ddl] [--publish]` copies
every table of a schema into a `dumps/...` storage scope with a `dump.json`; a failed table
makes the run partial, `--resume RUN_ID` finishes it, and `debox ws attach W --scope
dumps/... --as-schema legacy` queries it at once. SQLite files work as a platform too:
`--platform sqlite --path scope:inbox/legacy.db`. Remote files come over `--platform sftp` (host keys pinned,
never auto-added) or from Exchange mail attachments (`--platform owa`, read-only). HTTP
APIs are saved as JSON endpoint templates (`debox query save NAME --engine http --file
endpoint.json`) and fetched page by page with `debox api fetch NAME --profile P --bind
k=v [--ingest --dataset D]`.

`debox ws create|attach|sql|materialize|load-file|export` is a DuckDB workbench. A
workspace pins exact dataset versions and scope files in `workspace.toml`; `ws sql` is
read-only and can only see files in DEBOX_HOME. Deleting `workspace.duckdb` loses nothing:
`debox ws attach NAME --all` rebuilds it.

From Python, `debox.Workspace("name")` wraps the same operations (`extract`, `load_file`,
`materialize`, `sql`, `export`); every call still goes through the Dispatcher.

`debox ws notebook NAME` copies a notebook template into the workspace and starts
JupyterLab (`notebook` extra). `debox recipe save NAME --from DATASET` turns a materialized
result into steps; `debox recipe run NAME --param run_date=2026-12-04` re-runs them
headless. `debox nb reproduce PATH` re-runs a notebook in a fresh kernel.

## Instant toolkit

`toolkit/` holds self-contained check scripts for databases, file transfer and object
storage, mail, LDAP, Exchange, HTTP and gRPC APIs, message brokers, caches, ZooKeeper, Spark
and Flink. Each one is a folder with `.env`, a script, `pyproject.toml` and a README, runnable
with `uv run`. Fetch one as a ready-to-copy zip with the standalone CLI,
`uv run --project toolkit kit fetch <tool>`, or through debox with `uv sync --extra toolkit`
and `debox toolkit fetch <tool>`. Both write `./dist/<tool>-slim.zip`. Box and package modes
add uv, Python and the wheels for offline machines. See [toolkit/README.md](toolkit/README.md).

## Layout

| Path | Contents |
| --- | --- |
| `src/debox/` | Package source |
| `src/debox/contracts/` | Execution result and dataset manifest contracts, error categories and exit codes |
| `src/debox/runtime/` | Handler base class (lifecycle and state) and the Dispatcher |
| `src/debox/handlers/` | Built-in handlers and `build_dispatcher()` registration |
| `src/debox/api.py` | `debox.run()` and `debox.session()` for notebooks and scripts |
| `src/debox/cli.py` | `debox` command entry point, which dispatches every command |
| `src/debox/registry/` | Lookup registry (`registry.*`) in `state/registry.sqlite` |
| `src/debox/storage/` | Storage scopes (`storage.*`): persistent, searchable folders under `files/` |
| `src/debox/lake/` | Lakes (`lake.*`): Delta tables in lake scopes, read and written as Arrow |
| `src/debox/items/` | Everyday helpers (`items.*`): recents, pins, categories, notes and one search |
| `src/debox/vault/` | Connection profiles (`vault.*`) and their resolution for `db.*` |
| `src/debox/modules/` | Feature modules, one per kind of source (`database` now; files, APIs and others later) |
| `src/debox/modules/database/` | Database adapter interface, adapter registry, engine-neutral `db.*` handlers, catalog snapshot writer and `debox db ...` CLI |
| `src/debox/modules/database/types/oracle/` | Oracle adapter: settings, error diagnosis, connection test, permissions probes and catalog collector |
| `connections/oracle/` | Oracle setup notes, disposable Docker database and fixture SQL |
| `src/debox/modules/database/types/postgres/` | PostgreSQL adapter: settings, error diagnosis, connection test, permissions probes, catalog collector and batch reader |
| `connections/postgres/` | PostgreSQL setup notes, disposable Docker database and fixture SQL |
| `tests/unit/` | Fast tests with no external services |
| `tests/fixtures/` | Synthetic, version-controlled fixtures |
| `docs/proposal/` | Proposal, design notes and decisions |
| `docs/plans/` | Implementation plans |

Other directories from the design proposal (`tools/`, `components/`,
`apps/`, `notebooks/`) are added as the first assets land.

Local state (profiles, registries, DuckDB files, extracts, logs) lives in a workspace
outside the repository, by default `~/.debox/`, and is protected by the local backup flow
(`debox backup`), not by Git. Git holds fresh source only: never commit credentials, private
data or anything `debox init` or day-to-day use creates.

## Handlers and dispatch

Every operation is a handler, and every call (CLI, notebook or script) runs through the
Dispatcher, which initializes handlers on first use, tracks active handlers and runs, turns
failures into a structured result, and shuts everything down at the end, including on
Ctrl-C. See [`CLAUDE.md`](CLAUDE.md) for the rules.

```sh
uv run debox operations          # report on stdout, status on stderr
uv run debox --json operations   # structured execution result on stdout
```

```python
import debox

out = debox.run("system.operations")  # out.result (ExecutionResult), out.report
```

## Database adapters

Database operations (`db.connection_test`, `db.permissions`, `db.catalog`) are engine-neutral handlers.
Each engine implements `debox.modules.database.DatabaseAdapter` (driver check, settings,
connect, error diagnosis, plus optional capability components) and the adapters are
injected into the handlers through an `AdapterRegistry`. Requests name the engine with
the `platform` param (`--platform` on the CLI); a platform without a capability reports
`unsupported` (exit 4). `debox operations` lists the platforms and their capabilities.

```python
import debox
from debox.modules.database import AdapterRegistry
from debox.modules.database.types.oracle.adapter import OracleAdapter

with debox.session(adapters=AdapterRegistry([OracleAdapter()])) as d:
    out = d.dispatch("db.connection_test", {"platform": "oracle", "dsn": "...", "user": "..."})
```

To add an engine, subclass `DatabaseAdapter` in `src/debox/modules/database/types/<platform>/` and add it to
`debox.handlers.default_adapters()`. Unit tests inject fake adapters the same way.

## Contracts

**Execution result** (`debox.contracts.ExecutionResult`): emitted by every tool on request.
Fields: `schema_version`, `tool`, `tool_version`, `run_id`, `status`
(`success` / `partial` / `failed`), `started_at` (UTC), `duration_ms`, `target`
(platform plus a profile reference, never credentials), `metrics`, `warnings`, `errors`,
`artifacts` (relative paths), and optionally `safety_tier` (`S0`–`S5`, declared per
operation and listed by `debox operations`) and `classification`. `target` may carry the
`user` the operation ran as. See
[`tests/fixtures/contracts/result_partial.json`](tests/fixtures/contracts/result_partial.json).

**Dataset manifest** (`debox.contracts.DatasetManifest`): written as `manifest.json`
beside each published dataset version so registries can be rebuilt from disk. Fields:
`schema_version`, `dataset`, `dataset_id`, `version`, `version_id`, `run_id`, `source`
(profile name, query hash, run date, input version IDs), `format`, `row_count`,
`size_bytes`, `extracted_at`, `columns` (mapped and native types), `files` (relative path,
bytes, SHA-256). `DatasetManifest.verify()` checks files against it. See
[`tests/fixtures/contracts/dataset_v3/`](tests/fixtures/contracts/dataset_v3/).

Readers ignore unknown fields within the same `schema_version` and reject other versions.

**Catalog snapshot** (`debox.contracts.CatalogSnapshot`): a directory written by
`db.catalog` with one JSON Lines file per normalized dataset (`schemas`, `objects`,
`columns`, `constraints`, `constraint_columns`, `indexes`, `index_columns`,
`partitions`, `statistics`, `source_code`, `dependencies`) and a `snapshot.json` index:
`schema_version`, `snapshot_id`, `run_id`, `tool`, `collected_at`, `target`, `scope`,
`system`, `datasets` (path, rows, bytes, SHA-256) and `coverage`. Coverage records, per
dataset, the sources read, a status (`collected` / `partial` / `denied` /
`unsupported`), the visibility (`all`, or `accessible` when only what the account can access is visible) and
notes, so a consumer can tell a missing object from an unobserved one. Rows keep
normalized fields and put engine attributes under `native`. Snapshots are published
atomically and `CatalogSnapshot.verify()` checks files and row counts.

**Exit codes**: 0 ok (including partial results), 1 execution failure, 2 invalid input,
3 permission failure, 4 unsupported operation, 5 quality-rule failure.
