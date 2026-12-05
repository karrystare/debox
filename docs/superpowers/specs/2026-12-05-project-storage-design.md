# Project storage: versioned folders with an optional runtime, run without cross-talk

Status: approved by the owner 2026-12-05, with every review fix and QoL feature from the 2026-12-05 review adopted (see "Review outcome"). This is the first of three designs; see "What comes next".

## Intent

Real work leaves debris: credentials pasted into scripts, `.sql` files nobody remembers, folders of data with no story. Months later the owner can't tell what something is, why it exists, whether it's still needed, or whether they're about to redo old work. debox should make the good habit the easy one: every piece of work has a home that says what it is, what it holds and what produced it, so committing code never leaves a data file behind.

## Decisions taken with the owner

- **One active environment.** The debox workspace environment is the only one that runs debox, holds state (vault, registries, run history) and hosts Jupyter.
- **Two kinds of storage.**
  - A **folder** is today's storage scope.
  - A **project** is a scope that is versioned with git and may have its own runtime (a Python environment).
  - There is no separate "job" concept. A project is one scope (approach b from the review); folders inside it are ordinary folders.
- **Running code in a project uses the project's runtime.** There are two ways: launch a command (`uv run script.py`), or open a notebook whose kernel is the project's environment, hosted by the workspace's Jupyter.
- **Things flow in one direction: the workspace copies into a project.** When a project needs data or information from the main workspace, the workspace fetches it, using its own credentials, and copies the result into the project. The project never reaches back into debox.
- **No cross-talk between storages.** A run sees its own project's files and environment, nothing of debox's environment and nothing of other storages it wasn't pointed at.

## Goals

1. `storage.create SCOPE --kind project` makes a project: it runs `git init` when the folder isn't a repo yet. Existing scopes stay folders; `storage.mark SCOPE --kind project` converts one.
2. `storage.show` on a project shows:
   - git: commit, branch, uncommitted changes;
   - runtime: `uv`, `venv` or `none`;
   - the last run;
   - which run produced each file.
3. `storage.run SCOPE -- CMD…` runs a command in the project's runtime and records it in run history with the files it created, changed or deleted.
4. `storage.notebook SCOPE` opens the workspace's JupyterLab at the project folder with a kernel that runs in the project's runtime.
5. `storage.copy_in PROJECT --from SOURCE [--to PATH]` copies a dataset version or a file from another scope into a project and records where it came from.
6. CLI and Python (`Workspace.run_in`, `Workspace.open_project`) both go through the Dispatcher.

## Non-goals (for this design)

- Recents, favourites, categories and get/set helpers. They are the second design, "everyday helpers".
- Rename, regroup, archive and supersede with stable IDs. That is the third design, "evolution".
- A web UI or multi-user JupyterHub. One local JupyterLab server is enough for a single user.
- `git clone`, commit or push. debox runs `git init` only; the owner uses git as usual.
- Creating or upgrading a project's environment beyond what `uv run` does on its own.
- Projects outside the debox home.

## Anti-goals (a failure even if it works)

- **A run is handed debox state or credentials.** It must not inherit `DEBOX_HOME`, `DEBOX_*` variables, or the main environment's `sys.path`.
- **The main environment changes because of a project.** Nothing is installed into it, and no project's `.venv` is put on its path.
- **debox writes bookkeeping into the user's repo.** Logs, file snapshots and kernel specs live in debox state, so `git status` stays clean.
- **A project without a runtime silently runs in the main environment.**

## Constraints

- `CLAUDE.md`: every call goes through a Handler and the Dispatcher; run records hold no credentials, connection strings or bind values; tools don't write into the source tree.
- Scope paths are checked by `storage/scope.py` (containment, no symlinks out).
- Ubuntu and Windows are both CI targets.
- `uv` is the launcher. JupyterLab is already the `notebook` extra (`ws.notebook`).

## Approaches considered

1. **Each repo's environment installs debox and shares one debox home.** *Rejected:* version drift. The newest debox migrates the registry and older repos are locked out.
2. **Repos install a thin `debox-client`.** *Rejected by the owner:* it still couples project code to debox.
3. **One active environment; projects are storage; debox launches runs and kernels in them. (Chosen.)** It needs no version coupling, and isolation is a process boundary. Its cost: project code can't call debox operations itself; it works with the files it is pointed at.

For running code, the owner named two routes and wants both: a launched command and a hosted notebook.

## Design

### Project information (computed on `storage.show`, not stored)

The scope record gains `kind: folder | project`, and a missing kind means folder. For a project, `storage.show` adds:
- **`git`:** commit (short sha), branch, uncommitted-change count, first remote URL with credentials stripped. It uses plain `git -C` with a 5 s timeout, and missing git is reported as unknown; this is the `git_state` approach in `toolkit/src/debox_kit/bundle.py`.
- **`runtime`:** `uv` when the project root has a `pyproject.toml`, `venv` when it has only a `.venv`, otherwise `none`.
- **`last_run`** and **`produced_by`** (see file changes).

### Launching: `storage.run`

- **Params:** `scope` (required, must be a project); `command` (required, a list of strings, never a shell string); `timeout` (default 1h, max 24h); `subdir` (optional working folder inside the project, checked for containment).
- **Launcher:**
  - `uv` → `uv run --project <root> -- <command>`;
  - `venv` → the `.venv` bin folder first on `PATH` (`Scripts` on Windows);
  - `none` → refused with `NO_RUNTIME` and a hint to add a `pyproject.toml`.
- **Environment variables:** an allow-list (`PATH`, `HOME`/`USERPROFILE`, `SYSTEMROOT`, `TEMP`/`TMP`, `LANG`, `UV_*`), with nothing `DEBOX_*`; `VIRTUAL_ENV` and `PYTHONPATH` are removed, and the main environment's bin folder is taken off `PATH`.
- **Output:** stdout and stderr go to `<home>/logs/runs/<run_id>.log`. The report gives the log path and size, not its contents (a review call: there's no reliable way to strip secrets from free text).
- **Recorded command:** passes through a small argv redactor:
  - values of `key=value` or `--flag value` whose key matches the run store's secret-key pattern are masked;
  - URL userinfo is stripped.
- **Interrupt and timeout:** `KeyboardInterrupt` or a timeout kills the process tree (a process group on POSIX, `CREATE_NEW_PROCESS_GROUP` plus `taskkill /T` on Windows). The run is recorded as `failed` with `CANCELLED`, the codebase's existing convention.
- **Status:** exit code 0 → `success`; otherwise `failed` with `RUN_EXIT_NONZERO`, and the report still carries the file changes.
- **Safety tier:** the same as `nb.reproduce`.

### Notebook: `storage.notebook`

- **Kernel spec:** debox writes one per project under `<home>/state/jupyter/kernels/debox-<scope-slug>/`, outside the repo. Its argv is `uv run --project <root> --with ipykernel python -m ipykernel_launcher -f {connection_file}` (the `.venv` python for `venv` projects). `--with` gives the kernel `ipykernel` without changing the project's lock file. Its environment uses the same allow-list as `storage.run`.
- **Server:** JupyterLab runs from the main environment, with `JUPYTER_PATH` including debox's kernel folder. It opens at the project folder with that kernel selected, reusing `ws.notebook`'s launch code. The server process belongs to the workspace and the kernel to the project. Code in the notebook therefore runs only in the project's environment.
- **No runtime:** a `none` project is refused with `NO_RUNTIME`, as for `storage.run`.

### Copying into a project: `storage.copy_in`

- **Sources:**
  - a dataset reference (`name`, `name@3`, version ID), whose files are copied as they are;
  - a file or folder in another scope (`scope:path`).
- **Destination:** `to`, relative to the project (default `inputs/<dataset or basename>`). It's checked for containment, and an existing destination is refused unless `replace=true`.
- **How it copies:** stage, verify size and sha256, then rename into place, reusing the copy code from the local transfer provider.
- **Receipts:** each copy is appended to `<home>/state/projects/<scope-slug>/receipts.jsonl` (source, version ID, sha256, bytes, destination, run ID), outside the repo. `storage.show` lists them as `came_from`, so a project shows both what it was given and what it produced.
- **Credentials are never copied into a project.** *Proposal, needs owner approval:* writing a secret into a folder that's a git repo is exactly the debris this design exists to prevent.
  - When the project's code truly needs to connect somewhere itself, `storage.run` / `storage.notebook` accept `secrets=[PROFILE…]`.
  - debox resolves each profile from the vault and passes its values to that one process only, as environment variables `DEBOX_SECRET_<NAME>_*`. That is the single exception to the "nothing `DEBOX_*`" rule.
  - The values are never written to disk, and the run history records only the profile names.

### File changes per run

- **The walk:** before and after each `storage.run`, walk the project, skipping only `.git`, `.venv`, `__pycache__` and `node_modules`, and record `(path, size, mtime_ns)`. Gitignored files are tracked and flagged `ignored: true` (a review call: they are usually the data outputs, the files most at risk of being lost).
- **The report:** lists `created`, `changed` and `deleted` (capped at 1,000 each, with totals and bytes). The full lists go to run history.
- **`produced_by`:** maps each current file to the newest run that created or changed it.
- **Notebook sessions:** not tracked in this design, since a kernel has no clear end. That is a follow-up.

## Review outcome (adopted 2026-12-05)

These override anything above that they contradict.

### Fixes

1. **One JupyterLab server per project, started with the cleaned environment** (the same allow-list as `storage.run`). Kernels inherit the server's environment, so cleaning only the kernel spec isn't enough.
2. **Jupyter terminals are off** (`ServerApp.terminals_enabled=False`). A terminal would run in debox's environment.
3. **Secrets go only to `storage.run`.** A notebook that needs data gets it through `copy_in`, because a kernel spec is written to disk.
4. **`copy_in` keeps copied data out of git.** The destination is added to `.git/info/exclude`, which isn't committed. A confidential or restricted dataset is refused into a project that has a git remote, unless `allow_classification` is set.
5. **Project notebooks are saved without outputs**, through a JupyterLab `pre_save_hook`, because they are committed.
6. **Deleting a whole project needs `force`** when it has uncommitted changes, unpushed commits, no remote, or gitignored files. The report lists what would be lost. The project's state folder goes to the trash with it and comes back on restore.
7. **Kernel specs are written each time a notebook is opened**, never cached, so they can't go stale. `storage.sync` repairs an environment.
8. **`.venv`, `node_modules` and `__pycache__` are skipped** by `storage.search` and the file walk. `storage.scope.SKIP_DIRS` is the shared list, for the future backup to use too.
9. **One `storage.run` per project at a time**, enforced by a lock file holding a pid; a lock whose process is gone is taken over. A second run gets `PROJECT_BUSY`.
10. **No scopes inside a project.** Creating a child scope under a project is refused, and so is marking a scope as a project when it has child scopes or sits inside a project.
11. **Kernels try `uv run --offline` first.** If neither the offline nor the online check can import ipykernel, the open fails with `NO_KERNEL` and a hint to add `ipykernel` to the project's dev dependencies.

### Simplifications

- **uv projects only.** A project's runtime is `uv` (it has a `pyproject.toml`) or `none`; the bare `.venv` runtime is dropped.
- **`produced_by` only on request:** `storage.show --files`.
- **Results go back to the workspace through existing operations:** `file.ingest scope=PROJECT path=…` reads a project's output into a dataset.

### Added features

- **`storage.status PROJECT`:**
  - files changed since the last run's after-snapshot;
  - files of unknown origin (untracked or ignored by git, and not produced by a run or delivered by `copy_in`);
  - stale inputs (a receipt whose source dataset has a newer version);
  - git's uncommitted-change count.
- **`storage.runs PROJECT`:** the project's runs, newest first.
- **Purpose filled in automatically**, from `[project].description` in `pyproject.toml` or the README's first prose line, when a project is created or marked without one.
- **Named tasks:** `[tool.debox.tasks]` in `pyproject.toml` (`name = "command string"`), run with `storage.run SCOPE --task NAME`.
- **`copy_in --refresh`:** re-copies every stale dataset input in place.
- **`storage.create --kind project --template python`** writes:
  - a `pyproject.toml`;
  - a `.gitignore` covering `inputs/`, `outputs/`, `.venv/` and `__pycache__/`;
  - a `README.md` holding the purpose.
- **`storage.sync PROJECT`:** runs `uv sync` and reports the Python version and whether the lock file is current.
- **Disk use per project:** `storage.show` splits bytes into `env`, `data` (git-ignored) and `code`.
- **`storage.open PROJECT [--editor code]`** opens the project in an editor.
- **Kernel spec cleanup:** kernel specs live in the project's state folder (`state/projects/<scope>/`), so deleting the project removes them.

### Where project state lives

Everything for a project lives in `<home>/state/projects/<scope path>/`:
- `runs.jsonl`: one line per run, with the redacted command, exit code and file changes;
- `snapshot.json`: the last after-run walk;
- `receipts.jsonl`;
- `run.lock`;
- `jupyter/kernels/project/kernel.json`.

Run logs go to `<home>/logs/runs/<run_id>.log`. Using JSONL here avoids a registry migration.

## Left to the builder

- Exact report field names beyond those above, and how run history stores the file-change lists (a JSON column or a side table).
- Whether `produced_by` is computed on demand or cached.
- Log rotation and size caps for `logs/runs/`.
- Whether a kernel spec is written on demand or on `storage.mark --kind project`.

## What comes next

1. **Everyday helpers** (separate design): recents, favourites, categories, get/set across vault profiles, the Query Book (renamed from "Library"), storage and datasets.
2. **Evolution** (separate design): stable IDs, rename, regroup, archive, supersede, with no broken links.
3. **Notebook and UI** on top of both. This replaces the first-pass `docs/plans/2026-12-05-notebook-layer3-enhancement-plan.md`, whose Arrow results, display and output-safety parts carry over.
