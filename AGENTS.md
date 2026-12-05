# AGENTS.md: rules for AI agents working on debox

This file is the single source of rules for every coding agent (Claude Code, Codex, Cursor,
Copilot and others). `CLAUDE.md` only imports it. Follow it for every change. When a person's
request in the conversation conflicts with it, ask, then do what the person says.

## Read first

- Design: `docs/proposal/design-proposal.md` and the proposal it links for your area.
- Plans: `docs/plans/` (whole product) and `docs/superpowers/plans/` (per feature);
  specs in `docs/superpowers/specs/`.
- Setup and layout: `README.md`. Toolkit: `toolkit/README.md`, `toolkit/tools/README.md`,
  `toolkit/template/README.md`.
- Read the code you will touch and its tests before you change it. Copy the closest existing
  example (a handler, an adapter, a tool) instead of inventing a new shape.

## Architecture rules (never break these)

- **Every call goes through a handler and the Dispatcher.** This covers CLI commands, direct
  command line calls, library calls from notebooks or scripts (`debox.run`, `debox.session`)
  and anything else that runs an operation. The only exception is unit tests, which may drive
  a handler or call internals directly. This lets the Dispatcher see and manage what is
  active, and makes lifecycle management automatic.
- **Handlers have a proper lifecycle.** Subclass `debox.runtime.Handler`, give it a stable
  `name` (`<area>.<operation>`), and implement the hooks:
  - `on_init(context)`: validate settings and drivers, open long-lived resources. Raise
    `HandlerError` with `INVALID_INPUT` or `UNSUPPORTED` to refuse before any work runs.
  - `on_handle(request)`: do the work and return an `Outcome` (status, metrics, warnings,
    errors, artifacts, plus an operation-specific `report`). Raise `HandlerError` for expected
    failures.
  - `on_shutdown()`: release resources. It must tolerate a partial init, because it also runs
    when `on_init` fails.
  - Never call the hooks yourself. `init`, `handle` and `shutdown` enforce the tracked state
    machine (created, initializing, ready, busy, stopping, stopped, failed).
- **Register every handler** in `debox.handlers.build_dispatcher` (or a `register(dispatcher)`
  function it calls). A CLI subcommand only maps arguments to an operation name and params and
  dispatches; it holds no business logic.
- **Errors are safe to persist.** `HandlerError` messages and results carry no credentials,
  connection strings or bind values. Unexpected exceptions are reported by type name only.
- **Contracts are versioned.** Machine-readable outputs follow `debox.contracts`. Readers
  ignore unknown fields and reject other schema versions. Adding an optional field is fine;
  removing a field or changing its meaning needs a new schema version.
- **Git holds fresh source only.** Code, tests, synthetic fixtures, docs and pristine
  templates. Never commit state that `debox init` or use creates (profiles, registries,
  queries, recipes, mappings, workspaces, datasets, snapshots, asset records, logs, backups).
  It lives in `DEBOX_HOME`. Tools never write into the source tree at runtime.

## Modules, interfaces and dependency injection

- Every external system (database, file transfer, mail, HTTP API, file format, and any new
  service) is a module under `src/debox/modules/<module>/` with `handlers.py` and `cli.py`.
  When it has more than one engine, it defines an interface in `adapter.py` and puts each
  engine in `src/debox/modules/<module>/types/<platform>/`. Example: `DatabaseAdapter` with
  `types/oracle`, `types/postgres`, `types/sqlite`.
- Handlers are engine-neutral (`db.<operation>`, engine chosen by the `platform` param) and
  receive adapters by constructor injection from `build_dispatcher(adapters=...)`.
- Never import a driver or an engine package from a handler or a CLI module. Engine code
  lives in the adapter and its capability components (`Protocol` classes such as
  `ConnectionProbe`, `CatalogCollector`).
- Import optional drivers lazily inside the adapter, so `--help` and unrelated commands work
  without the extra installed.
- New non-source areas follow the same shape: `src/debox/<area>/` with core functions,
  `handlers.py` (`register(dispatcher, ...)`) and `cli.py` (`register(subparsers)`).

## Instant toolkit and utility box

- `toolkit/` is a separate project (`debox-kit`). Tools never import debox or `debox_kit`.
- Each tool is one folder under `toolkit/tools/<name>/` with exactly: `.env`, `<name>.py`,
  `pyproject.toml`, optional generated `README.md`, and its tests in `tests/` (never
  bundled). It runs with `uv run`.
- Utilities live in their own folder, `toolkit/utils/<name>/`, with the same contract and
  `kind = "utility"` in `[tool.kit]` (see the utility box design).
- `.env` holds empty values or `<placeholders>` only. Never commit real values.
- The shared block (`template/kit_common.py`, and `kit_util.py` for utilities) is edited in
  the template, then copied with `template/sync_common.py`. Never edit a copy in a script.
- README text above the notes markers is generated by `template/gen_readmes.py`; regenerate
  after changing `.env`, `RULES`, the docstring or `[tool.kit]`.
- debox reaches the toolkit only through the `toolkit.*` handlers and the Dispatcher.
- Full rules: `toolkit/tools/README.md`.

## Coding standards

- Python 3.12 only (`>=3.12,<3.13`). `from __future__ import annotations` at the top.
- `ruff` is the law: line length 100, rules `E F I B UP SIM`. Format with `ruff format`.
- Type every public function. Prefer `dataclass`, `StrEnum`, `Protocol` and `Path` over dicts,
  bare strings and `str` paths.
- Small functions with one job. Name things after what they mean in the domain.
- Raise `HandlerError(category, CODE, message)` for expected failures, with a stable
  upper-case code. Do not catch broad `Exception` except at a boundary that reports it.
- Each dependency is an optional extra with a lower bound (toolkit: lower bound and a cap on
  the next major). Add it with `uv add --optional <extra>`, commit `uv.lock`.
- Code must work on Linux and Windows: `pathlib`, no shell-only tricks, explicit encodings.
- Write atomically: stage, then `os.replace`. Check paths stay inside their scope or home.
- Comments say why, not what. No commented-out code, no `TODO` without a plan task.

## Tests

- Test-driven: write the failing test, watch it fail, write the smallest code that passes,
  refactor, commit.
- Unit tests in `tests/unit/` (mirroring the package), integration tests in
  `tests/integration/` marked `integration` plus the engine marker (`oracle`, `postgres`,
  `sftp`). A toolkit tool's or utility's tests live in its own `tests/` folder
  (`toolkit/utils/<name>/tests/test_<name>.py`); the kit's own tests and the shared harness
  (`tool_harness.py`) live in `toolkit/tests/`.
- Unit tests need no network, no database and no driver: inject fake adapters or fake
  drivers. Use `tmp_path` and a temporary `DEBOX_HOME`.
- Test behaviour through the Dispatcher when you test an operation end to end; drive a
  handler directly only for lifecycle and edge cases.
- Cover the failure paths: invalid input, refused permission, partial init, and that no
  secret appears in output, errors or stored runs.
- A bug fix starts with a test that reproduces it.
- Never skip, delete, loosen or `xfail` a test to get green. Fix the cause.

## Docs

- Every package area and every toolkit folder has a README for the person using it.
- Update the README, the help text and the relevant proposal or plan in the same PR as the
  behaviour change. Tick the plan checkbox when a task lands.
- New features: a spec in `docs/superpowers/specs/YYYY-MM-DD-<topic>-design.md` and a plan in
  `docs/superpowers/plans/YYYY-MM-DD-<topic>.md` before code.
- Plain English, short sentences, concrete examples and commands that really run.

## Workflow

1. **Understand.** Read the request, the spec and the code. Ask only what the code and docs
   cannot answer.
2. **Brainstorm and design.** For anything beyond a small fix, write the spec (intent, goals,
   non-goals, anti-goals, approaches, design).
3. **Plan.** Break the work into small tasks, each with its own test and commit.
4. **Build test-first**, one task at a time.
5. **Verify.** Run the checks below and read the output. Never claim "done" or "passing"
   without fresh evidence.
6. **Review and fix loop.** Review your own diff as a stranger would: correctness, the rules in
   this file, secrets, Windows, missing tests, docs. Fix every finding, re-run the checks,
   review again. Stop when a full pass finds nothing. For large changes ask a second reviewer
   (a fresh agent or a person).
7. **PR.** Small, focused, one topic. Describe what changed, why, and how it was verified.

## Choosing between approaches (A/B)

- For any non-trivial choice (a new interface, a library, a data format, a layout), sketch at
  least two real options, A and B.
- Compare them on named criteria: fit with these rules, simplicity, safety, testability,
  performance, cost to change later.
- When the answer is unclear, spike both briefly or measure (time, memory, rows/s) on the same
  input, and keep the numbers.
- Recommend one, record the options and the reason in the spec or PR description, and let the
  person override. Delete the losing spike.

## Anti-patterns (do not do these)

- Calling a handler's internals, an adapter or a core function directly from the CLI, a script
  or a notebook instead of dispatching.
- A handler that imports a driver, or leaks resources when `on_init` or `on_handle` fails.
- A service without an interface, or a dependency created inside the class instead of
  injected.
- Secrets in code, `.env`, fixtures, logs, error messages, test output or run history.
- Committing state from `DEBOX_HOME`, generated outputs, notebooks with outputs, or `dist/`.
- Editing generated text (README above the notes markers, the shared block inside a tool).
- Mocking the thing under test, asserting on log text instead of results, or tests that need
  the network to pass.
- Silent fallbacks and swallowed exceptions; broad `except Exception: pass`.
- Speculative features, options nobody asked for, and drive-by refactors in an unrelated PR.
- Copy-pasting a block that already exists instead of reusing it (except the toolkit's
  deliberately copied shared block).
- Removing or redefining a contract field without bumping its schema version.

## Git and pull requests

- The repository uses SHA-256 Git objects. `actions/checkout` cannot fetch it; workflows check
  out with plain git (see `.github/workflows/ci.yml`).
- Work on a branch, never on `main`. Commit after each green task with a message that says
  what and why.
- Keep PRs small and on one topic. Do not touch files another open PR is changing unless the
  work requires it.
- CI must be green before merge. Never disable a check to get there.

## Definition of done

- Behaviour matches the spec; every rule in this file holds.
- New and changed code has tests; the checks below pass locally and in CI.
- Docs, help text, generated READMEs and plan checkboxes are updated.
- The review-and-fix loop found nothing on its last pass.

## Checks

```sh
uv sync
uv run ruff check . && uv run ruff format --check .
uv run pytest -m "not integration"
# toolkit changes, from toolkit/ (all tests, or only the items you changed):
uv run pytest -m "not integration"
uv run pytest -m "not integration" tests utils/<name>/tests
uv run python template/sync_common.py --check
uv run python template/gen_readmes.py --check
```
