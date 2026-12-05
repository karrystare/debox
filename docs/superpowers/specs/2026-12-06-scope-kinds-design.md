# Scope kinds: fixed at creation, typed configs, lakes written only through Datasets

Status: decided by the owner on 2026-12-06. Calls made without the owner are marked *(call)*. This builds on lakes and datasets (`2026-12-06-lakes-and-datasets-design.md`).

## Intent

A scope's kind says what lives inside it and who may change it. That only holds if the kind can't drift:
- a folder that later becomes a lake already holds files that aren't tables;
- a lake that anyone can write into stops being a lake.

The owner wants:
- a kind declared once, when the scope is created;
- each kind set up completely at that moment;
- lakes changed only through `Datasets`.

## Goals

1. **The kind is fixed at creation.** `storage.create` takes `kind` (`folder`, `project` or `lake`), and no operation changes it afterwards. `storage mark --kind` is removed (`KIND_FIXED`). To turn files into a project or lake, create one and move or write the data into it.
2. **Typed configs:** `debox.LakeConfig` and `debox.ProjectConfig`, frozen dataclasses passed to create. The same fields are CLI flags and live in a file in the scope.
   - **`LakeConfig(alias=None, classification=None, purpose=None)`** is written to `<lake>/lake.toml`, which debox owns. It makes the folder self-describing: the "bucket that declares it holds a lake" idea. The scope record stays the source of truth *(call: one place to read, and aliases are checked there)*. `lake.toml` is rewritten whenever the alias or classification changes, and `lake check` reports drift.
   - **`ProjectConfig(python="3.12", dependencies=(), tasks={}, env={}, secrets={}, purpose=None)`** is written into the project's own `pyproject.toml`: `[project]` gets the name, `requires-python` and dependencies; `[tool.debox.tasks]`, `[tool.debox.env]` and `[tool.debox.secrets]` get the rest. After creation, `pyproject.toml` is the source of truth: the user edits it freely, and `storage show` reads it back.
3. **A project is always set up in full** (no more bare or `--template` projects):
   - `pyproject.toml`, `README.md` and `.gitignore`;
   - `.python-version` and `src/<package>/__init__.py`;
   - empty `inputs/`, `outputs/` and `notebooks/` folders (the first two are git-ignored, so no placeholder files);
   - `git init` and a first commit of the files debox wrote, using the user's git identity or else a debox one. A project whose only commit is that one counts as having nothing unsaved, so it can be deleted without `--force`.

   Existing files are never overwritten. `storage run` adds `[tool.debox.env]` to the process environment. It also resolves `[tool.debox.secrets]` (env prefix → vault profile name) the same way `--secrets` does, using the key as the prefix: `api = "fx-api"` gives `API_*` variables *(call)*.
4. **Shortcuts:**
   - CLI: `debox storage create lake SCOPE [--alias --classification --purpose]` and `debox storage create project SCOPE [--python --dep D --task NAME=CMD --env K=V --secret PREFIX=PROFILE --purpose]`. `debox storage create SCOPE` still makes a plain folder.
   - Python: `debox.Storage()` with `create`, `create_lake(scope, LakeConfig(...))`, `create_project(scope, ProjectConfig(...))`, `show` and `list`.
5. **Lakes are written only through Datasets** (the write guard). Every storage path into a lake fails with `LAKE_READ_ONLY` ("write it with Datasets"):
   - a path opened for writing (`Scope.path` with parents, which covers mkdir, fetch, api, workbench load and restore of a single file);
   - a move into or out of a lake;
   - deleting a path inside a lake;
   - a SQLite connection to a file in a lake.

   Deleting or renaming the whole lake scope still works. `lake.write` writes Delta directly. A new **`lake.drop`** (`ds.drop("sales.t")`, `debox lake drop sales.t`) moves a table to the storage trash, and restoring that table folder is allowed.
6. **`lake.check`** (`ds.check()`, `debox lake check [--lake ALIAS]`) is read-only. It reports, per lake:
   - files or folders that aren't Delta tables (`STRAY_ENTRY`);
   - tables whose log can't be read (`BAD_TABLE`) or whose name isn't valid (`BAD_TABLE_NAME`);
   - `lake.toml` missing or out of step with the record (`LAKE_TOML_DRIFT`).

## Review fixes (2026-12-06)

A fresh review of tasks A and B found the following; each is fixed with a test.
- **Secrets need approval.** `pyproject.toml` is project code, so a run or a `git pull` can change it. `[tool.debox.secrets]` may only name vault profiles approved through debox: those given at create, or approved later with `storage approve-secrets SCOPE` (`SECRET_NOT_APPROVED` otherwise). Approvals live in `state/projects/<scope>/secrets.json`.
- **The scaffold commit is recognised by its id**, stored in debox state, and only while every branch still points at it. An amended commit therefore counts as unsaved work. debox commits only in a repo it created itself, so files the user had already staged are never committed.
- **A lake can't be created over a folder that holds files** (`LAKE_FOLDER_NOT_EMPTY`), and a failed lake create removes its `lake.toml`.
- **Every TOML value is escaped** (including DEL), and lone surrogates are refused. An unreadable `pyproject.toml` stops `storage run` with `BAD_PROJECT`, rather than letting the run go ahead without its settings.
- **Reserved names:** `DEBOX_*`, `UV_*` and the pass-through variables (`PATH`, `HOME` …) can't be set, and no secret prefix may overwrite another's variables.

Second review (fixed with tests):
- **The guard compares every ref**, not just branches: HEAD, all refs (tags, stash, notes) and every linked worktree's HEAD must equal the scaffold commit.
- **Names are checked with full matches**, so a trailing newline no longer slips through.
- **Secret prefixes are checked by the names they produce** (`DEBOX`, `UV` and `LC` are refused), and overlap checks ignore case, as Windows environment names do.
- **Approvals are saved only after git succeeds.**
- **A folder holding only `.DS_Store`-style files may still become a lake.**

**Known limit:** the approval keeps project code from choosing secrets. It can't stop an agent that is allowed to run debox from approving them itself. The error says the decision is the owner's, and `approve-secrets` reports the previous approvals next to the new ones.

## Non-goals

- Converting an existing folder in place.
- Editing `lake.toml` by hand: debox rewrites it.
- Changing the kinds of the built-in scopes (`duckdb` and `workspace` stay folders).

## Anti-goals

- A lake holding something that isn't a table, written there by a storage command.
- Two places a project's settings could come from.

## Existing scopes

Projects and lakes made earlier keep their kind. A lake without `lake.toml` shows up in `lake check`; `storage mark --alias` (or any classification change) writes it.
