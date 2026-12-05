# toolkit/utils: one folder per utility

A **utility** is a one-script quick fix that is not a connection check: a port listener, a
file peek, a JWT decoder, a certificate generator. It ships exactly like a tool in
[`../tools`](../tools/README.md) (`kit fetch <name>`, slim, box or package mode) and follows the
same folder contract: `.env`, `<name>.py`, `pyproject.toml` and a generated `README.md`, and
nothing else. To *use* a utility, read the `README.md` inside its folder.

## How a utility differs from a tool

| | Tool (`tools/`) | Utility (`utils/`) |
|---|---|---|
| Shared block | `template/kit_common.py`: settings, network pre-check, login, probe, info, permissions | `template/kit_util.py`: settings, flags, report, scrubbing, `serve()` |
| `[tool.kit]` | no `kind` | `kind = "utility"` and `shape = "check" \| "oneshot" \| "server"` |
| Shipped `.env` | placeholders; a run stops with `PLACEHOLDER_SETTING` | empty values; defaults live in the script, so it runs as shipped |
| Flags | `--info --perms --all --ask --timeout --deadline --strict ...` | `--json --quiet --env --self-test --version`, plus `--duration` for servers and the utility's own arguments |
| `--json` | tool report, `schema_version` 1 | `schema: "kit-utility-report"`, `schema_version` 1, `result` holds the findings |
| Exit codes | 0 ok, 1 failure, 2 settings, 3 login, 4 driver | 0 ok, 1 failure, 2 settings or input, 3 refused, 4 dependency |

Names are unique across `tools/` and `utils/`: `kit` refuses a name used in both.

## Adding a utility

1. **Name it** like a tool: lower case, no dashes. Pick one `.env` prefix.
2. **Write `pyproject.toml`** with `kind = "utility"`, a `shape`, `title`, `summary`, `engine`
   (the group: `network`, `data`, `database`, `security`, `system`, `dev`...) and `tags`.
   Every dependency has a floor and a cap on the next major.
3. **Write the script.** Docstring first (its first paragraph after the title becomes the
   README's "What it is"), then `from __future__ import annotations` and the two lines
   `# --- kit util: begin` / `# --- kit util: end ---`. Run
   `uv run python template/sync_common.py` to fill the block. After it:
   - stdlib imports with `# noqa: E402`; third-party modules only through `need("module")`
     inside functions, so `--help` works with plain Python;
   - `EXAMPLES = ((command, what it does), ...)` and
     `ERRORS = ((code, exit, meaning, what to do), ...)` for the README;
   - `work(ctx)` reads settings with `ctx.env`, arguments with `ctx.args`, prints with
     `ctx.report.say(...)`, puts findings in `ctx.report.result`, and raises `UtilError` or
     `bad_input(...)`. Secrets go through `ctx.env.secret(...)` or `report.add_secret(...)`;
   - servers call `serve(report, ctx.args.duration)` and log with `report.event(...)`;
   - `check_offline(report)` for `--self-test`: prove the dependencies work, no network;
   - `main(argv=None, environ=None)` calls `run(...)` with the shape.
4. **Write `.env`** with a comment above each key and empty values.
5. **Add notes** to `UTIL_NOTES` in `template/readme_notes.py`, then run
   `uv run python template/gen_readmes.py`.
6. **Add a row** to the Utilities table in [`../README.md`](../README.md).
7. **Write tests** in `<name>/tests/test_<name>.py` with real inputs (the `utils` dependency group
   installs the libraries utilities use): call `module.main(["--json", ...], environ)` and read
   the JSON. Cover the happy path, each error code, no input, and that no secret is printed.
   `tests/test_util_scripts.py` checks the contract for every utility.

## What CI runs

`toolkit.yml` runs when something under `toolkit/` changes: lint, the block and README
checks, the tests of the utilities the change touches, then a package bundle of each of them
for Linux and Windows, run with no network: `--help` and `--self-test` must pass.
