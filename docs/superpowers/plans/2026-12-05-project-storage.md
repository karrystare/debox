# Project storage Implementation Plan

> **For agentic workers:** implement task by task: red, then green, then commit. Each task is one PR, merged when CI is green. Steps use checkbox (`- [ ]`) syntax.

**Goal:** storage scopes can be *projects*: git-versioned folders with an optional uv runtime. debox launches commands and notebooks in them without cross-talk, copies data into them with receipts, and shows what each run produced.

**Architecture:**
- `storage/scope.py` gains `kind` and the nesting rules.
- A new `storage/project.py` holds project logic: git, the file walk, state files, the launcher and the argv redactor.
- `storage/handlers.py` gains the new `storage.*` operations, mapped in `storage/cli.py`.
- The notebook launcher lives in `storage/jupyter.py`.
- Project state is JSONL under `state/projects/<scope>/`.

**Tech stack:** the stdlib (`subprocess`, `tomllib`, `shlex`), plus `git` and `uv` on `PATH`. JupyterLab comes from the `notebook` extra. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-05-project-storage-design.md`. Its "Review outcome" section overrides the sections before it.

## Global constraints

- Every operation is a Handler run through the Dispatcher (`CLAUDE.md`). Unit tests may drive the Dispatcher with `debox.run(..., settings={"home": tmp})`.
- No credentials, bind values or secret values appear in reports, run history, logs written by debox, or error messages.
- Nothing debox writes goes inside a project folder, except files the user asked for: `--template` output, `copy_in` destinations, and `.git/info/exclude` entries.
- CI runs Ubuntu, macOS and Windows. Process-tree killing and paths must work on all three.
- Tests needing `git` or `uv` skip when the tool is missing (`shutil.which`). Tests must not touch the real `~/.debox`.

## Review focus

Each item names its test.

1. A project path containing spaces or non-ASCII characters (the owner's own path has `Công Việc`) launches and walks correctly. Test: `test_run_in_path_with_spaces_and_unicode` (Task 3).
2. A crash mid-run leaves a stale `run.lock`, and the next run must take it over rather than reporting busy forever. Test: `test_stale_lock_is_taken_over` (Task 3).
3. A command that prints a secret passed with `--secrets`: the value may appear in the run's own log under `<home>/logs/runs/`, but never in the report or `runs.jsonl`. Test: `test_secret_values_not_in_report_or_history` (Task 3).
4. `copy_in` when the project has no `.git` yet (a folder converted to a project before `git init` succeeded) must not crash on the exclude file. Test: `test_copy_in_creates_exclude_when_git_dir_missing` (Task 4).
5. Deleting, then restoring, a project brings back its run history and receipts. Test: `test_delete_restore_keeps_project_state` (Task 2).

---

### Task 1: Docs and macOS CI

**Files:** `.github/workflows/ci.yml` (test matrix `[ubuntu-latest, macos-latest, windows-latest]`), the spec and this plan.

- [ ] Restore `macos-latest` in the `test` job matrix only. `toolkit-bundles` targets stay Linux and Windows, as before #53.
- [ ] Commit, open the PR, merge when green.

### Task 2: Project kind, information, nesting, delete guard

**Files:**
- Modify: `src/debox/storage/scope.py`, `src/debox/storage/handlers.py`, `src/debox/storage/cli.py`.
- Create: `src/debox/storage/project.py`.
- Test: `tests/unit/test_storage_projects.py`.

**Interfaces (produced):**
- `scope.SKIP_DIRS = frozenset({".git", ".venv", "node_modules", "__pycache__"})`.
- `Scope.kind -> str` (`"folder"` or `"project"`). `Scope.set_kind(kind)`.
- `scope.project_ancestor(scope) -> Scope | None`.
- `project.state_dir(scope) -> Path`, which is `<home>/state/projects/<scope.name>`.
- `project.git_info(root) -> dict | None`, with keys `commit`, `branch`, `dirty`, `remote`, `ahead` (`None` when there is no upstream).
- `project.runtime(root) -> "uv" | "none"`.
- `project.ignored(root) -> set[str]`: POSIX relative paths that git ignores.
- `project.walk(root) -> dict[str, tuple[int, int]]`: relative path → (size, mtime_ns), skipping `SKIP_DIRS`.
- `project.disk_use(root) -> {"env", "data", "code"}` in bytes.
- `project.fill_purpose(root) -> str | None`.

**Steps:**
- [x] **`storage.create`**:
  - accepts `kind` (`folder` | `project`) and `template` (`python`, projects only);
  - a project runs `git init` when there is no `.git`. Missing git → `GIT_MISSING` (unsupported);
  - the template writes `pyproject.toml` (`name` = the last segment, `requires-python = ">=3.12"`, `dependencies = []`), `.gitignore` and `README.md`, never overwriting an existing file;
  - the purpose is auto-filled.
- [x] **`storage.mark`**: `requires {scope}`, `accepts {status, kind}`; at least one must be given. Making a scope a project applies the same nesting checks and `git init`. The CLI becomes `mark SCOPE [STATUS] [--kind {folder,project}]`.
- [x] **Nesting:** `open_scope(..., create=True)` refuses with `INSIDE_PROJECT` when an ancestor is a project. Marking a scope as a project refuses with `PROJECT_NESTING` when it has children or a project ancestor.
- [x] **`storage.show`** adds, for projects, `kind`, `git`, `runtime` and `disk`. `summary()` includes `kind` for every scope.
- [x] **`storage.search` and `Scope.files()`** skip `SKIP_DIRS` segments.
- [x] **`storage.delete`** of a whole project, without `force`, refuses with `PROJECT_UNSAVED_WORK` (category `invalid_input`), and the report lists `dirty`, `unpushed`, `no_remote` and `ignored_files`. `trash()` moves `state/projects/<scope>` into the slot as `project_state`, and `restore()` puts it back.
- [x] **State inventory:** add `StateItem("state/projects/**", PRIMARY, "dir", "project run history, receipts and kernel specs")`.
- [x] **Tests:**
  - `test_create_project_inits_git_and_template`;
  - `test_purpose_from_pyproject_description`;
  - `test_child_scope_under_project_refused`;
  - `test_mark_project_with_children_refused`;
  - `test_show_project_git_runtime_disk`;
  - `test_search_skips_venv`;
  - `test_delete_dirty_project_needs_force`;
  - `test_delete_restore_keeps_project_state`.
- [x] Commit, PR, merge when green.

### Task 3: `storage.run`, tasks, secrets, history, status (part 1)

**Files:**
- Modify: `project.py`, `handlers.py` (`storage.run`, `storage.runs`, `storage.status`), `cli.py`, `workbench/facade.py` (`Workspace.run_in`), `handlers/__init__.py` (pass `profiles` to storage handlers).
- Test: `tests/unit/test_storage_run.py`.

**Interfaces (produced):**
- `project.clean_env(extra: Mapping[str, str] = {}) -> dict[str, str]`: the allow-list `PATH`, `HOME`, `USERPROFILE`, `SYSTEMROOT`, `SYSTEMDRIVE`, `COMSPEC`, `TEMP`, `TMP`, `TMPDIR`, `LANG`, `LC_ALL` and `UV_*`. It drops `VIRTUAL_ENV`, `PYTHONPATH`, every `DEBOX_*` and the bin folder of `sys.prefix` on `PATH`.
- `project.redact_argv(argv: list[str]) -> list[str]`: masks secret `key=value` pairs, the value after a secret `--flag`, and URL userinfo. It uses `vault.profiles.SECRET_KEY` on the key with leading dashes stripped.
- `project.RunLock(scope)`, a context manager raising `PROJECT_BUSY`.
- `project.append_run(scope, record)` and `project.runs(scope) -> list[dict]` (newest first).
- `project.diff(before, after) -> {"created", "changed", "deleted"}`.
- `project.tasks(root) -> dict[str, list[str]]`.

**Steps:**
- [x] **`storage.run`** params: `scope`, `command` (a list of strings) or `task`; `timeout` (seconds, default 3600, max 86400); `subdir`; `secrets` (a list of profile names).
  - The scope must be a project (`NOT_A_PROJECT`) whose runtime is `uv` (`NO_RUNTIME`).
  - Launch `[uv, "run", "--project", root, "--", *command]` with `cwd = root/subdir` and `clean_env(secret_vars)`, writing stdout and stderr to `<home>/logs/runs/<run_id>.log`.
  - POSIX: `start_new_session=True`, then `os.killpg` on interrupt or timeout. Windows: `CREATE_NEW_PROCESS_GROUP`, then `taskkill /T /F /PID`.
  - Report progress (`elapsed_s`, `log_bytes`) every 2 s.
- [x] **Secrets:** each profile is resolved through the injected `ProfileResolver`. Its params become `DEBOX_<NAME>_<KEY>` and its secret becomes `DEBOX_<NAME>_PASSWORD`, where `<NAME>` is the upper-cased profile name with non-alphanumerics replaced by `_`. Only the names are recorded.
- [x] **The record**, appended to `runs.jsonl`: `run_id`, `at`, `command` (redacted), `task`, `exit_code`, `status`, `duration_s`, `git_commit`, `dirty`, and `created`/`changed`/`deleted` in full. The report carries the same fields with each list capped at 1,000, plus `totals`, `bytes` and `log`. After every run, the after-walk is written to `snapshot.json`.
- [x] **Status:** a non-zero exit gives `failed` with `RUN_EXIT_NONZERO`; a timeout or interrupt gives `failed` with `CANCELLED`. The record is written either way.
- [x] **`storage.runs`** (`scope`, `limit` default 20) returns the records without file lists, plus `files: N`.
- [x] **`storage.status`** returns:
  - `changed_since_last_run`;
  - `unknown_origin`: untracked or ignored files not in any run's created/changed lists and not in the receipts;
  - `git` (`dirty`, `ahead`);
  - `stale_inputs`: empty until Task 4.
- [x] **`storage.show --files`** adds `produced_by`: path → newest run_id.
- [x] **CLI:** `debox storage run SCOPE [--task T] [--timeout S] [--in SUBDIR] [--secrets P ...] -- CMD...`, `storage runs`, `storage status`, and `show --files`.
- [x] **Python:** `Workspace.run_in(scope, *command, task=None, timeout=None, secrets=None) -> dict`.
- [x] **Tests** (each skips without uv; a fixture project uses `uv init --bare`, or a `pyproject.toml` with no dependencies, and `--offline`):
  - `test_run_records_created_files`;
  - `test_run_nonzero_exit_fails_with_record`;
  - `test_run_env_has_no_debox_vars`;
  - `test_task_from_pyproject`;
  - `test_redact_argv`, a pure unit test;
  - `test_secret_values_not_in_report_or_history`;
  - `test_stale_lock_is_taken_over`;
  - `test_busy_project_refused`;
  - `test_run_timeout_kills_tree`;
  - `test_run_in_path_with_spaces_and_unicode`;
  - `test_status_unknown_origin_and_changed`.
- [x] Commit, PR, merge when green.

### Task 4: `copy_in`, receipts, refresh, stale inputs

**Files:** `project.py`, `handlers.py` (`storage.copy_in`, wired with a `DatasetIndex`), `cli.py`; test `tests/unit/test_storage_copy_in.py`.

**Interfaces (produced):** `project.append_receipt(scope, receipt)`, `project.receipts(scope)`, `project.exclude(root, relative)`.

**Steps:**
- [x] **Params:** `scope` and `source`, which is a dataset ref, or `scope:path` naming a file or folder in another, non-project scope. Optional: `to`, `replace`, `allow_classification`, `refresh`.
- [x] **Datasets** resolve through `DatasetIndex.resolve`. The manifest's files are copied to `to` (default `inputs/<dataset>`). Each file is staged into `<to>.partial-<run8>`, its sha256 checked against the manifest, then renamed into place.
- [x] **Scope files:** copied with `shutil.copy2` into staging, verified by sha256 against the source, then renamed. An existing `to` → `FILE_EXISTS` unless `replace`.
- [x] **Classification:** if the source's classification (dataset or scope) is `confidential` or `restricted`, and `git_info.remote` is set, refuse with `CLASSIFICATION_BLOCKED` unless `allow_classification`.
- [x] **Exclude:** append `/<to>/` to `.git/info/exclude` once, creating the file and folder if missing.
- [x] **Receipt:** `{run_id, at, source, kind, version_id, dataset, to, files, bytes, sha256}`.
- [x] **`refresh=true`** (no `source`): for each dataset receipt whose dataset has a newer unexpired version, re-copy with `replace`. The report lists what was refreshed.
- [x] **`storage.status`** fills `stale_inputs`.
- [x] **Tests:**
  - `test_copy_dataset_into_project_with_receipt`;
  - `test_copy_in_adds_git_exclude`;
  - `test_copy_in_creates_exclude_when_info_dir_missing`, `test_copy_in_warns_without_git_repo` (as built: no fake `.git` is ever created; a project without a repo gets a `NOT_EXCLUDED` warning);
  - `test_confidential_into_remote_project_refused`;
  - `test_copy_in_refuses_existing_without_replace`;
  - `test_refresh_recopies_newer_version`;
  - `test_status_lists_stale_inputs`.
- [x] Commit, PR, merge when green.

### Task 5: Notebook, sync, open

**Files:**
- Create: `src/debox/storage/jupyter.py` (`strip_outputs(model, **kwargs)` as the pre-save hook, `kernel_spec(scope, uv) -> Path`, `check_kernel(root, uv) -> list[str]`).
- Modify: `handlers.py` (`storage.notebook`, `storage.sync`, `storage.open`), `cli.py`, `workbench/facade.py` (`Workspace.open_project`).
- Test: `tests/unit/test_storage_notebook.py`.

**Steps:**
- [x] **`check_kernel`** runs `uv run --project R --offline --with ipykernel python -c "import ipykernel"`, then the same without `--offline`, and returns the argv prefix that worked; neither → `NO_KERNEL`.
- [x] **`kernel_spec`** writes `state/projects/<scope>/jupyter/kernels/project/kernel.json` (argv = prefix + `-m ipykernel_launcher -f {connection_file}`, `display_name` = `"<scope> (project)"`) on every open.
- [x] **`storage.notebook`** (`scope`, `start` default true) starts `sys.executable -m jupyterlab` with:
  - `cwd` and `--ServerApp.root_dir` set to the project root;
  - `--ServerApp.terminals_enabled=False`;
  - `--FileContentsManager.pre_save_hook=debox.storage.jupyter.strip_outputs`;
  - `--MappingKernelManager.default_kernel_name=project`;
  - env = `clean_env({"JUPYTER_PATH": <state>/jupyter})`, plus `PYTHONNOUSERSITE=1`.

  It reports `pid`, `kernel`, `root`. Missing JupyterLab → `DRIVER_MISSING` (reusing the notebook module's message).
- [x] **`strip_outputs`** clears `outputs` and `execution_count` on code cells when `model["type"] == "notebook"`.
- [x] **`storage.sync`** runs `uv sync --project R` (cleaned env), then `uv run --project R python -V` and `uv lock --check --project R`. It reports `python`, `lock_current`, `exit_code`; a failure → `SYNC_FAILED`.
- [x] **`storage.open`** (`scope`, `editor` default `"code"`) does a detached `Popen([shutil.which(editor) or editor, root])`. A missing editor → `EDITOR_MISSING`.
- [x] **Python:** `Workspace.open_project(scope, start=True) -> dict` dispatches `storage.notebook`.
- [x] **Tests:**
  - `test_strip_outputs_hook`;
  - `test_kernel_spec_written_in_state_not_repo`;
  - `test_notebook_command_line_and_clean_env` (monkeypatch `subprocess.Popen` and `check_kernel`; assert terminals off, the hook, the root and no `DEBOX_*`);
  - `test_notebook_requires_runtime`;
  - `test_sync_reports_python_and_lock` (skips without uv);
  - `test_open_missing_editor`.
- [x] Commit, PR, merge when green.

  *As built:* the server reads a `jupyter_server_config.json` in the project's state folder, which also sets `KernelSpecManager.allowed_kernelspecs = ["project"]` so debox's own `python3` kernel is never offered. This was checked by hand against JupyterLab 4.6 through its API: one kernel listed, terminals 404, a saved notebook stripped of outputs, and the project kernel starting.

### Task 6: Comprehensive review

- [x] Review the whole feature, `main` from Task 1's base to now, at high effort, using `/code-review` or an independent reviewer subagent given the code and not my conclusions.
- [x] Fix the confirmed findings in a follow-up PR and merge it when green.
- [x] Report the findings, fixes and anything left unverified.

  *As built:* an independent reviewer found 15 issues across the merged tasks, all fixed in one follow-up PR with a test each:
  - retrying a run whose command was masked now asks for the command again;
  - wider argument masking (`-p`, `--token`, `--api-key`, `--auth`, passwords containing `@` or `/`);
  - the delete guard counts unpushed branches and stashes, fails closed when git can't answer, covers child projects, and refuses while a run is going;
  - `copy_in` uses the strictest classification of any child scope it reaches and refuses folders holding a project;
  - `.git/info/exclude` entries are glob-escaped;
  - the run lock is an OS file lock (`flock` / `msvcrt.locking`), so it has no stale state and no race;
  - git runs with the cleaned environment and `core.fsmonitor=false`;
  - `copy_in --replace` renames the old copy aside first, and a failed single-file copy leaves nothing behind;
  - restoring when the state folder exists again is refused;
  - a POSIX cancel always ends with `SIGKILL` to the group;
  - template strings are TOML-safe;
  - the secret variable prefix is `DEBOX_SECRET_<NAME>_*`, as the spec says, and collisions are refused;
  - `came_from` appears in `storage show`, and runs flag git-ignored outputs;
  - Windows tasks split with non-POSIX rules;
  - the notebook server logs to `logs/runs/<run_id>.log`.

