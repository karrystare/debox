# toolkit/tools: one folder per tool

Each folder here is a **tool**: one small script that answers a single question about one kind
of system, such as "can I log in to this server, and what can my account do?". Tools cover
databases, file transfer and object storage, mail, directories, HTTP and gRPC APIs, message
brokers, caches, coordination services, and Spark and Flink. A tool runs by itself on any
machine with `uv`, or with no Python or network at all when it is fetched as a package bundle. It never imports debox or `debox_kit`.

This page is for people who add or change tools. To *use* a tool, read the `README.md` inside
its folder, or the [toolkit README](../README.md).

## What a tool folder holds

```
mysql/
  .env            settings, with empty values or <placeholders> only
  mysql.py        the script: docstring, the shared common block, RULES, check(), main()
  pyproject.toml  dependencies, [tool.uv] package = false, and [tool.kit] metadata
  README.md       generated user guide, with a hand-written notes section
  tests/          the tool's tests (test_mysql.py); never bundled
```

Those names are the whole contract. `kit` refuses a folder with anything else in it
(`unexpected: ...`), and folders that start with `.` or `_` are skipped. `README.md` is the only
optional file, and it ships in the zip next to the script. `tests/` stays in the source tree:
no zip, package or wheel install ever contains it.

| File | Who writes it | Rules |
|---|---|---|
| `.env` | you | Every key uses the tool's prefix (`MYSQL_`), plus `SHOW_INFO` and `SHOW_PERMISSIONS`. A comment above each key says what it is. Values are empty or `<placeholder>`: `kit fetch` refuses anything else, so real credentials never reach Git or a zip. |
| `<tool>.py` | you, except the common block | The block between `# --- kit common: begin` and `# --- kit common: end ---` is a copy of `toolkit/template/kit_common.py`. Never edit it in place. |
| `pyproject.toml` | you | `requires-python = ">=3.12,<3.13"`. Each dependency has a lower bound and a cap on the next major (`psycopg[binary]>=3.2,<4`). |
| `README.md` | `template/gen_readmes.py`, plus you between the notes markers | Regenerate after any change to `.env`, `RULES`, the docstring or `[tool.kit]`. |

## How a tool behaves

Every tool gets the same command line, output and exit codes from the common block, so users
learn one tool and know them all.

- Flags: `--info`, `--perms`, `--all`, `--json`, `--env FILE`, `--ask`, `--timeout S`,
  `--deadline S`, `--strict`, `--quiet`, `--self-test`, `--version`.
- Steps run in order: settings, network pre-check (proxy aware, with TLS certificate facts for
  HTTPS), login, one trivial probe, then info and permission probes when asked.
- Exit codes: 0 ok, 1 network or other failure, 2 invalid settings, 3 login or permission,
  4 driver problem, 130 interrupted.
- Every step, item, warning, error message and hint is scrubbed of the passwords and tokens the
  tool read, including ones embedded in URLs and connection strings.
- `--json` prints one object with `schema_version`, `tool`, `build`, `ok`, `exit_code`,
  `steps`, `info`, `permissions`, `warnings`, `error`, `failed_after` and `duration_ms`.

## Adding a tool

1. **Pick the name and prefix.** The folder name is the script name and the `kit fetch` name:
   lower case, no dashes (`hiveserver2`, not `hive-server-2`). Pick one `.env` prefix
   (`HS2_`) that no other tool uses.
2. **Copy the closest tool.** For a SQL database start from `mysql/` or `postgres/`; for a REST
   API, `elasticsearch/` or `spark/`; for a file service, `sftp/`; for a broker, `rabbitmq/`.
   Rename the folder, the script and every key.
3. **Write `pyproject.toml`:**

   ```toml
   [project]
   name = "kit-hiveserver2"
   version = "0.1.0"
   requires-python = ">=3.12,<3.13"
   dependencies = ["impyla>=0.19,<1"]

   [tool.uv]
   package = false

   [tool.kit]
   title = "HiveServer2 connection check"
   summary = "Log in to HiveServer2, select 1, print databases."
   engine = "hiveserver2"
   script = "hiveserver2.py"
   tags = ["database", "connection", "hive", "hadoop"]
   # glibc = "2.28"   only if the driver has no manylinux2014 wheel
   ```

4. **Write the script.**
   - Start with the docstring (its first paragraph becomes the README's "What it is"), then
     `from __future__ import annotations` and the two marker lines.
   - Run `uv run python template/sync_common.py` to fill in the common block.
   - `RULES` maps driver errors to stable codes: `(regex, CODE, exit, message, hint)`. The
     hint names the `.env` key to change. Put specific patterns before general ones.
   - `check(ctx)` reads settings with `ctx.env` (`integer`, `seconds`, `boolean`, `flag`
     and the other readers in the common block), adds steps to `ctx.report`, calls `check_tcp(...)` before the driver,
     and registers cleanup on `ctx.stack`.
   - Import the driver inside `check` with `require_driver("module", "<tool>.py")`, never at
     the top, so `--help`, `--version` and the placeholder check work without it. Accept
     `ctx.driver` as an override so tests can pass a fake.
   - Info and permission probes go through `ctx.probe(...)`: a probe the account may not run
     shows "not visible" and does not fail the run (unless `--strict`).
   - Anything that writes (a test file, message or key) is off by default behind a
     `*_WRITE_TEST=1` or `*_SEND_TEST=1` key, and uses `write_then_delete(...)` so a failed
     clean-up is reported.
   - Never send a password over plain text by default: refuse with `PLAIN_PASSWORD` unless
     `*_ALLOW_PLAIN=1`.
   - Errors raised by you use `bad_setting(...)` (exit 2) or `CheckError(code, exit, ...)`.
     Messages never contain passwords, tokens, connection strings or bind values.
5. **Write `.env`** with a comment above every key, empty values or `<placeholders>`.
6. **Generate the README:** `uv run python template/gen_readmes.py`. Then add 3 to 5
   hand-written notes for the tool in `template/readme_notes.py` (or directly between the
   notes markers in its `README.md`): the questions people really ask, such as which port, which
   auth mode, or what a cloud variant needs.
7. **Add the tool to the table for its kind** in [`../README.md`](../README.md) (Databases,
   Files, Messaging and so on), and give it that kind as its first tag. The README generator
   reads the "Checks" and "Also covers" columns from there.
8. **Write tests** in `toolkit/tools/<tool>/tests/test_<tool>.py`, with a fake driver built
   on `toolkit/tests/tool_harness.py` (`load_script`, `run_json`, `FakeCursor`,
   `FakeConnection`, `FakeRequests`) and the helpers in `toolkit/tests/tool_checks.py`. A DB-API
   tool imports the shared checks from `toolkit/tests/sql_checks.py` and only defines its
   `SPEC` (see `tools/db2/tests/test_db2.py`). Cover a good
   login with `--all`, each `RULES` code, missing settings, and that no secret appears in the
   output.

## Checking a tool

From `toolkit/`:

```sh
uv run pytest -m "not integration"                  # all toolkit tests
uv run pytest tests/test_<tool>.py                  # just yours
uv run python template/sync_common.py --check       # common block up to date
uv run python template/gen_readmes.py --check       # READMEs up to date
uv run ruff check . && uv run ruff format --check .
uv run kit show <tool>                              # metadata, files, .env keys
uv run kit fetch <tool> --mode package --target linux
uv run kit fetch <tool> --mode package --target windows
uv run kit verify dist/<tool>-package-linux.zip     # checksum, placeholders, staleness
```

Then try the bundle as a user would, in a copy outside the repository:

```sh
unzip dist/<tool>-package-linux.zip -d /tmp/try && cd /tmp/try/<tool>
./run.sh --self-test      # every driver imports, offline
./run.sh                  # exit 2, PLACEHOLDER_SETTING: the .env is still empty
# fill in .env, then
./run.sh --all
```

Never fill in the `.env` under `toolkit/tools/`. `kit fetch` would refuse to build, and the
values could be committed.

## What CI runs

- **Toolkit CI** (`.github/workflows/toolkit.yml`), only when something under `toolkit/`
  changes, on Linux and Windows: lint, the common block and README checks, and the tests of
  the tools and utilities the change touches (`template/changed_items.py` picks them). A
  change to the kit package or the test harness runs everything. A `uv.lock` change runs the
  items whose packages changed (directly or through a package they use), and a test helper
  such as `tests/s3_fixtures.py` runs the items whose tests import it. Then it builds a
  package bundle of each changed item for Linux and Windows and runs it with no network: it
  must stop at `PLACEHOLDER_SETTING` (exit 2) and pass `--self-test` (exit 0). The main CI
  (`ci.yml`) skips changes that only touch `toolkit/` or `docs/`.
- **Live checks** (`.github/workflows/toolkit-live.yml`): real servers in containers. Only
  the jobs that run a changed item, or whose own steps changed, start. Add a step for your
  tool if its server runs in a container: one good run with `--all`, one wrong password
  (exit 3), and one bad setting (exit 2). The helper `live.sh TOOL EXIT [ARGS]` runs a fresh
  copy of the tool with the step's environment. Call it as `live.sh <name>` or
  `"$live" <name>`, so the picker can see which job runs your item.

## How tools reach users

- **`kit`** (`toolkit/src/debox_kit/`): `kit list`, `show`, `fetch`, `verify`, `cache` and
  `doctor`. It finds tools here when run inside a checkout, or in the copy installed with it.
- **debox**: `debox toolkit list|show|fetch|verify|cache|doctor` call the same functions
  through the `toolkit.*` handlers in `src/debox/toolkit/handlers.py`, so the dispatcher owns
  their lifecycle like any other debox operation. A new tool needs no change there.
