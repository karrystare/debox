# Layer 3 notebook: evaluation and enhancement plan

Scope: the interactive notebook of Layer 3 ("Engineering workbench", `docs/proposal/Pages/Page 2.md`), as reached through the Python SDK proposed in `docs/proposal/python-connector-query-workflow.md` and the notebook promises in `docs/proposal/analytical-workbench.md`. Baseline: `main` at `413f66c` (Phase 3 complete).

Decisions taken with the owner (2026-12-05):
- Cover all four gap areas: DataFrames and display, reproducible notebooks, the explorer inside the notebook, and the safety of `.ipynb` files.
- **Arrow and DuckDB only.** Results are `pyarrow` tables, queried with DuckDB. No pandas or polars (decided 2026-12-05: nothing in debox uses them).
- **Long work blocks the cell** and shows a progress bar. Kernel *Interrupt* cancels the remote statement cleanly. No background jobs.

---

## 1. Evaluation of the proposal

### What it gets right (keep)

- **Live reads and durable dumps are separate operations.** A three-row answer does not leave a persistent copy behind, and a dump always does.
- **Identity survives renames.** Stable query, profile and run IDs, plus three history views (`library.recent`, `conn.recall`, `storage.list_recent`), answer "what did I run last week?"
- **Explicit limits.** `fetch_all(max_rows=…)` raises on overflow instead of truncating silently, and `preview` is labelled as a sample.
- **Managed outputs.** A reservation is distinct from an artifact, a failed run never shows as a recent output, and cache reuse is opt-in and identity-checked.
- **Per-object configuration.** A wrong config type fails before any I/O.

### What the notebook is missing

| # | Gap | Evidence in the proposal and code | Consequence in a notebook |
|---|---|---|---|
| A1 | **No DataFrame contract.** Results are "rows" plus a separate `schema`; the proposal itself notes that "plain Python rows lose execution metadata". | `Workspace.sql()` returns `list[dict]`, capped at `SQL_ROWS_MAX` (`workbench/handlers.py`). | Decimals, UTC timestamps and empty results lose their types once they become plain rows. Analysts re-query to get a usable frame. |
| A2 | **No display layer.** Results, artifacts, queries and errors have no `_repr_html_`. | `OperationError` is a plain string. | Every cell output is a raw dict; schema and lineage are invisible. |
| A3 | **Tabular data cannot cross the Dispatcher.** The report must be JSON-serializable, and the proposal flags the same seam for live cursors. | `DispatchResult(result, report)` has no in-process channel. | Arrow results through handlers would have to be written to disk first, or bypass the Dispatcher, which `CLAUDE.md` forbids. |
| B1 | **Notebook cells are re-run constantly, but nothing is idempotent.** "Reusing the same label creates another output by default." | `ws.extract` / `ws.materialize` always publish a new version. | Five re-runs give five dumps; disk and history fill with duplicates. |
| B2 | **The proposal's objects bypass workspace pins.** `Library`, connectors and `Storage` have no link to `workspace.toml`. | `nb.reproduce` replays only pinned inputs. | A notebook built on `conn.execute` cannot be reproduced offline, and `nb reproduce` silently re-queries live sources or fails. |
| B3 | **No record of a notebook run.** There is history per operation, but none per notebook run. | `nb.reproduce` returns only a status. | "Which query revisions, binds and versions produced this chart?" has no answer. |
| B4 | **Kernel lifecycle is undefined.** Restarts, interrupting a live result, and a second cell using the same connector are not covered. | Only "one active result per connection" is stated. | Leaked cursors after a restart; confusing errors when a cell is re-run mid-iteration. |
| C1 | **The explorer exists only on the CLI.** `dataset.profile`, `dataset.check`, `dataset.reconcile`, `db.catalog_diff`, `query.run`, `db.dump`, `file.ingest` and `api.fetch` have no notebook method. | The `Workspace` facade wraps seven `ws.*` operations. | The data explorer and reconciliation studio items of Layer 3 are not reachable from Python. |
| C2 | **No dataset browsing with state.** `analytical-workbench.md` promises browsing "by name, tag, source, date or lineage", and showing missing, expired or inconsistent artifacts. | Only `dataset.list` / `dataset.search`; lineage is stored (`dataset_inputs`) but never shown. | Users cannot see that an input is expired or corrupt until a cell fails. |
| D1 | **Saved notebooks hold data.** `workspaces/*/notebooks` is PRIMARY state (backed up), and cell outputs embed result rows. | The proposal does not address it; classification exists on datasets and workspaces but not on displayed output. | Confidential rows end up in backups, and in git if a notebook is copied out. |
| D2 | **Secrets can leak into outputs.** Bind values and tracebacks can be printed into cells. | `nb.reproduce` executes and saves outputs. | The Milestone 3 guarantee ("no bound secret under `DEBOX_HOME`") does not cover notebooks. |
| E1 | **Long work is silent.** Progress reaches only the run store, throttled. | `Dispatcher._progress` → `RunStore.progress`. | A multi-GB dump looks hung. Users interrupt it, then retry and duplicate it. |
| F1 | **Configuration is everywhere, but no session object owns it.** Every object takes its own `Config`, while all must share one home, vault and dispatcher. | "Configurations may reference the same debox home." | Notebooks repeat `settings=` in every constructor and risk two dispatchers whose histories disagree. |

---

## 2. Design choices (alternatives weighed)

**2.1 Getting Arrow data out of a handler (A3).**
- (a) Publish first, then read the files. This is slow for small answers, and it is what the proposal rejected for `execute`.
- (b) Bypass the Dispatcher. This breaks a project rule.
- (c) **Add an in-process `payload` channel:** `Outcome.payload` → `DispatchResult.payload`, never serialized, persisted or logged, and `None` across processes.

**Recommended: (c).** It is the same seam the proposal needs for live cursors, so building it once serves both.

**2.2 Making cells idempotent (B1).**
- (a) Always create a new version. This is today's behaviour.
- (b) **Pin or reuse.** A workspace method whose identity (profile ID, query revision, bind hash, options, input versions) matches its pinned version returns that version, after an integrity check. `refresh=True` forces a new one.
- (c) Prompt the user. Prompts don't work under `nb reproduce`.

**Recommended: (b)**, built on the existing extract cache key (`modules/database/cache.py`).

**2.3 Keeping data out of saved notebooks (D1, D2).**
- (a) Strip outputs on save with a Jupyter `pre_save_hook`.
- (b) Classification-aware display: confidential and restricted results show schema and counts, not rows, unless the user explicitly asks to reveal them.
- (c) Both, plus an `nb strip` operation and a `doctor` check.

**Recommended: (c).** (b) protects the screen and (a) protects the file. Neither is enough alone.

**2.4 Session ownership (F1).** One `debox.Session` (home, vault resolver, dispatcher, display policy) is created implicitly on first use and can be passed explicitly. Per-object `Config` stays as the proposal says; the session owns only shared identity and plumbing, never engine options.

---

## 3. Target notebook surface

```python
from debox import Session, Workspace, Datasets

ws = Workspace("finance_q3")                   # implicit Session(); idempotent create/open
q3 = ws.extract(connection="dev", query="finance_quarterly", binds={"quarter": "2026-Q3"},
                name="q3")                     # pin-or-reuse; progress bar; Interrupt cancels
t = ws.table("SELECT region, sum(amount) AS total FROM q3 GROUP BY 1", max_rows=100_000)
t                                              # rich display: schema, rows, version, classification
t.arrow                                          # exact decimals and UTC timestamps

ws.profile("q3"); ws.check("q3", rules="rules.toml"); ws.reconcile("q3", "q3_ref", keys=["id"])
Datasets().search(tag="finance", status="expired")    # browse with state; .lineage("q3@4")
ws.materialize("q3_summary", query=sql)        # reuses if SQL and input versions are unchanged
```

`debox nb reproduce finance_q3 --param quarter=2026-Q4` replays the notebook against pinned or explicitly refreshed inputs and appends a run record. Its saved outputs are stripped according to the workspace's classification.

---

## 4. Tasks

Each task is red → green → commit, following `CLAUDE.md`: every call goes through a Handler and the Dispatcher, and Arrow travels only through the new payload channel.

### Task NB.0: Pin the notebook as an executable contract
**Files:** `tests/integration/test_notebook_contract.py`, `tests/fixtures/notebooks/finance.ipynb`
- [ ] The finance notebook from section 3 runs top to bottom under `nbconvert` in a fresh kernel, against a SQLite fixture with decimals, nulls, timezone-aware timestamps and a zero-row case.
- [ ] Assert exact Arrow types; that a re-run creates no new versions; the run record's contents; and that the saved `.ipynb` holds no rows from a confidential input and no bind values.
- [ ] Every assertion starts red; later tasks turn them green.

### Task NB.1: In-process payload channel
**Files:** `runtime/handler.py` (`Outcome.payload`), `runtime/dispatcher.py` (`DispatchResult.payload`), `api.py`
- [ ] `payload` is never part of `ExecutionResult`, run history, logs or `to_json()`.
- [ ] `debox.run` across a process boundary returns `payload=None`.
- [ ] Tests: a handler returning an Arrow table. The run store and `--json` output contain neither the table nor its size in bytes beyond the metrics.

### Task NB.2: `debox.Result`, Arrow first
**Files:** `workbench/result.py`, `workbench/handlers.py` (`ws.table`), `workbench/facade.py`
- [ ] `Result` exposes `arrow` (a `pa.Table`), `schema`, `num_rows`, and identity: run ID, version ID if any, query revision, classification.
- [ ] `ws.table(sql, max_rows=)` raises `ROW_LIMIT` on overflow; `ws.preview(sql, n)` is labelled as a sample.
- [ ] `ws.sql()` keeps its current `list[dict]` contract.
- [ ] Tests: zero-row schema; `decimal128(18,2)`; `timestamp[us, UTC]`; the Arrow table queried through DuckDB keeps its types; overflow error.

### Task NB.3: Rich display
**Files:** `workbench/display.py`
- [ ] `_repr_html_` / `_repr_markdown_` for `Result`, dataset versions, saved queries, artifacts, run records and `OperationError` (code, message, hint, run ID).
- [ ] At most 20 sample rows. A result whose classification is `confidential` or higher shows schema, counts and lineage only, and `result.show(n, reveal=True)` is the explicit override.
- [ ] Plain-text fallback outside Jupyter.
- [ ] Tests: confidential results render with no cell values; the override shows them.

### Task NB.4: Progress and clean interrupt
**Files:** `runtime/dispatcher.py` (progress listeners), `workbench/progress.py`, `api.py` (`Session(on_progress=…)`)
- [ ] The Dispatcher fans progress counters out to registered listeners, unthrottled in process; the run store stays throttled.
- [ ] The notebook listener updates one `IPython.display` handle (rows, bytes, elapsed), with no new dependency.
- [ ] `KeyboardInterrupt` in `db.extract`, `db.dump` (thread pool) and `api.fetch` cancels the statement or request, discards staging, and records the run as cancelled.
- [ ] Tests: listener call counts; a simulated interrupt mid-batch leaves no staging folder, no open connection, and a run status of `cancelled`.

### Task NB.5: Idempotent cells (pin or reuse)
**Files:** `workbench/handlers.py`, `workbench/workspace.py`, `modules/database/cache.py`
- [ ] `ws.extract` / `ws.attach_query` record an identity on the pin: profile ID, query name and revision, bind hash, options. A matching, intact pin is reused, with `reused: true` and the reason in the report. `refresh=True` re-extracts and re-pins.
- [ ] `ws.materialize` uses the identity SQL hash plus input version IDs.
- [ ] A changed profile endpoint, bind or query revision never reuses.
- [ ] Tests: run the same cell three times and get one version; change one bind and get a new version; corrupt a file and get a re-extract with the reason shown.

### Task NB.6: Reproducible runs
**Files:** `workbench/notebook.py`, `templates/notebook/workspace.ipynb`, `runs/store.py`
- [ ] A cell tagged `parameters` holds the inputs. `nb reproduce --param k=v` injects values after that cell (papermill convention, no dependency).
- [ ] Each run appends `notebooks/<name>.runs.jsonl` with run ID, notebook sha256, parameter names only (values are never stored; decided 2026-12-05), input and output version IDs, status and duration. `nb.runs` lists them.
- [ ] The proposal's connector, Library and dump objects, once built, register their pins through the same workspace hook, so they are reproducible too. This is a contract for the proposal's delivery steps 4 and 5.
- [ ] Tests: two reproduces with different parameters give two run records with the right lineage; a reproduce run offline against pinned inputs opens no connections.

### Task NB.7: Explorer in the notebook
**Files:** `workbench/facade.py`, `workbench/explore.py`
- [ ] `ws.profile`, `ws.check`, `ws.reconcile`, `ws.catalog_diff`, `ws.query(name, binds)` (`query.run`), `ws.dump(...)` plus `ws.attach(artifact)`, `ws.ingest(scope, path)` and `ws.fetch_api(name, binds)`.
- [ ] Each dispatches the existing operation and returns a `Result` (reports as tables, e.g. mismatches) or a version record.
- [ ] Tests: each wrapper against the SQLite and local fixtures. A failed reconcile raises `OperationError` with category `quality`.

### Task NB.8: Dataset browser with state and lineage
**Files:** `datasets/browse.py`, handler `dataset.browse`, `debox.Datasets`
- [ ] Filters: name, tag, source (profile or connection), date range, classification, status.
- [ ] Status: `ok`; `expired`; `missing` (indexed but not on disk); `inconsistent` (manifest sha or file sizes differ; the full re-hash stays `dataset validate`).
- [ ] `lineage(ref, depth=)` returns parents and children from `dataset_inputs`, as a `Result` and as a small text tree.
- [ ] Tests: a deleted folder shows `missing`; a truncated file shows `inconsistent`; a three-level lineage.

### Task NB.9: Notebook output safety
**Files:** `workbench/jupyter.py` (pre-save hook), `workbench/notebook.py` (`nb.strip`), `state/doctor.py`, settings `[notebook] strip_outputs`
- [ ] `ws notebook` starts JupyterLab with `ContentsManager.pre_save_hook = debox.workbench.jupyter.strip_hook`.
- [ ] Outputs are stripped when the workspace's classification is at or above `strip_outputs` (default `internal`, decided 2026-12-05). Execution counts are always cleared.
- [ ] `nb reproduce` applies the same policy to what it saves. `debox nb strip FILE…` works on any notebook, including ones outside the home.
- [ ] `doctor` warns about notebooks that hold outputs in confidential workspaces.
- [ ] The display layer (NB.3) never prints bind values, and `OperationError` keeps the existing safe messages.
- [ ] Tests: a confidential notebook saved through the hook has no outputs. An extension of the Milestone 3 secret scan over `workspaces/*/notebooks` after a reproduce finds no binds or passwords.

### Task NB.10: Template, docs and acceptance
- [ ] Refresh the notebook template: parameters cell, `Session` setup, explorer cells, a display example.
- [ ] README section. Amend `python-connector-query-workflow.md` per section 5.
- [ ] **Acceptance:**
  - NB.0 is fully green;
  - a 5 GB SQLite fixture dump shows progress, stays within its batch-memory budget, and is cleanly cancellable;
  - a kernel restart followed by "Run all" creates no new versions;
  - `nb reproduce` with a new parameter gives a new run record and the expected lineage.

---

## 5. Proposed amendments to `python-connector-query-workflow.md`

1. Define `Result` as Arrow-backed (`.arrow` and identity fields). Replace `fetch_all` returning rows with `fetch_all() -> Result`, and add `iter_batches() -> Iterator[pa.RecordBatch]` for the live path.
2. Name the payload channel (NB.1) as the seam for live cursors, and specify that a live result's cancel is triggered by `KeyboardInterrupt` in the kernel.
3. Add `Workspace.attach(artifact | result_identity)` and pin registration for `conn.dump` / `conn.execute(…, pin=True)`, so notebooks stay reproducible (B2).
4. Make `create_path` idempotent within a workspace (pin or reuse) instead of "another output by default" when called from a pinned context (B1).
5. Introduce `Session` as the owner of shared home, vault and dispatcher; object `Config`s stay engine- and component-specific (F1).
6. Add notebook outputs to the safety section: classification-aware display and the strip policy (D1, D2).

## 6. Order and dependencies

- NB.1 → NB.2 → NB.3 is the critical path; NB.4 can run alongside after NB.1.
- NB.5 → NB.6 depends on NB.2 (identity fields).
- NB.7 and NB.8 depend on NB.2 and NB.3 only.
- NB.9 depends on NB.3 and NB.6.
- The proposal's own delivery steps 4 and 5 (`conn.dump`, live `execute`) should start after NB.1 and NB.5, so they inherit the payload channel and the pin-or-reuse behaviour instead of retrofitting them.
- This work is independent of Phase 3B (backup), except that backup should store notebooks as already stripped (NB.9).

## 7. Decisions (2026-12-05)

- **Bind values in run records: never stored.**
  - Run history and recents keep the script (query name and revision, or the SQL text) and the bind names only.
  - `nb reproduce` needs the values passed again (`--param k=v`), as `runs retry --bind` does.
  - This replaces NB.6's "values for names declared non-secret".
- **`strip_outputs` threshold: `internal`.**
  - Unlabelled workspaces default to `internal`, so in practice every notebook is saved without outputs unless its workspace is marked `public`.
  - This matches project notebooks, which always strip.
- **Engines: Arrow and DuckDB only.**
  - No pandas or polars conversions, and neither becomes a dependency.
  - The `sparkconnect` toolkit tool keeps `pandas`, because its driver `pyspark-client` needs it; it is a separate project.

## 8. Open questions

- **Bind hash for pin reuse (NB.5).** Today a bind value is stored as a plain sha256. A hash of a guessable value (a date, a short ID) can be reversed by trying candidates.
  - Options: a keyed hash (HMAC with a key kept in the OS keyring), or no hash at all, so any run with binds re-extracts.
