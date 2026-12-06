# Toolkit CI runs only what a change touches: implementation plan

**Goal:** a toolkit PR that adds a few items runs the item picker, the tests on Linux and
Windows and the two bundles for those items, plus only the live-check jobs that run them. It
does not run the main CI.

**Why:** batch 13 (five S3 utilities) started 15 jobs. Its new libraries changed
`toolkit/uv.lock` and it added a test helper, and both selected every item. Its plan in
`docs/` started the main CI, and all six live-check jobs ran.

**Spec:** extends `docs/superpowers/specs/2026-12-06-toolkit-item-tests-design.md`.

## Decisions

- **uv.lock: A, compare the two lock files.** List the packages whose version or dependencies
  changed, add every package that depends on them, and select the items whose direct
  dependencies are in that set. B was to keep "a lock change runs everything". That is
  simple, but every batch that adds a library would test all 90 items. A is about 40 lines and
  has tests. When git cannot show both versions, everything still runs.
- **pyproject.toml:** a change only in `[dependency-groups]` selects nothing by itself, because
  `uv.lock` carries its effect. Any other change, such as pytest or ruff settings, still runs
  everything.
- **Test helpers in `toolkit/tests/`:** select the items whose tests import the helper, plus
  the kit's own tests. `tool_harness.py` and `conftest.py` still run everything.
- **Live checks: A, pick jobs by item name.** A `changes` job runs the same picker with
  `--live-workflow`. It names the jobs whose steps call a selected item (`live.sh <name>` or
  `"$live" <name>`) and the jobs whose own text changed. A change to the triggers or to the
  picking job runs them all. B was path filters per job, which GitHub does not offer inside
  one workflow.
- **Toolkit tests run on Linux and Windows.** These are the two systems the toolkit supports,
  and the same two the bundles use. macOS stays in the main CI.
- **Main CI ignores `docs/**`.** No debox test reads `docs/`.

## Tasks

- [x] `changed_items.py`: `Facts`, `lock_changes`, `lock_items`, `deps_only`,
  `helper_users`, `item_dependencies`, `pick_live`, and `--live-workflow`, with tests in
  `toolkit/tests/test_changed_items.py`.
- [x] `toolkit.yml`: test matrix is Linux and Windows. `toolkit-live.yml`: a `changes` job,
  and each job has `needs: changes` and an `if` on its name. `ci.yml`: ignores `docs/**`.
- [x] `toolkit/tools/README.md` "What CI runs" updated.
