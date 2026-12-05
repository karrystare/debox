# Utility box, batch 1: Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `toolkit/utils/` with its shared block, teach `kit` and debox to list and fetch utilities, and ship the first eight utilities.

**Architecture:** Utilities are four-file folders like tools, marked `[tool.kit] kind = "utility"`. `catalog` reads `tools/` and the sibling `utils/`; bundling is unchanged. Each utility script carries a copy of `template/kit_util.py` between its own markers, synced by `sync_common.py`, and gets a README from `gen_readmes.py`.

**Tech Stack:** Python 3.12, uv, pytest, ruff; stdlib for most utilities; `cryptography`, `duckdb`, `openpyxl`, `pyjwt`, `psutil`, `oracledb` where noted.

**Spec:** `docs/superpowers/specs/2026-12-05-utility-box-design.md`

## Global Constraints

- `requires-python = ">=3.12,<3.13"`; every dependency has a lower bound and a cap on the next major.
- Folder name = script stem = `kit fetch` name: lower case, no dashes, unique across `tools/` and `utils/`.
- `[tool.kit]` of a utility: `title`, `summary`, `engine`, `script`, `kind = "utility"`, `shape` in `check|oneshot|server`, `tags`.
- `.env` values are empty or `<placeholder>`; all keys share one prefix; a comment above each key.
- No top-level import outside the stdlib; dependencies imported inside functions (`need(...)`).
- No debox import. No secret (password, token, JWT, key material) in human output, `--json` or logs.
- Exit codes: 0 ok, 1 failure, 2 invalid settings or input, 3 refused, 4 driver problem, 130 interrupted.
- `--json` object: `schema: "kit-utility-report"`, `schema_version: 1`, `tool`, `build`, `kind`, `shape`, `ok`, `exit_code`, `result`, `warnings`, `error`, `duration_ms`.

## Review Focus

1. A utility run with an empty `.env` (fresh zip): oneshots with no input exit 2 with `MISSING_INPUT`; servers start on their defaults. Test per utility.
2. Listener port already in use or below 1024 without rights: exit 1 `PORT_IN_USE` / exit 3 `PORT_DENIED`, never a traceback. Test in Task 5.
3. Non-UTF-8 and binary input to oneshots (unwrap of a non-wrapped file, peek of a binary file): reported per file, exit 1 or 2, no traceback. Tests in Tasks 6 and 8.
4. Secrets: a JWT, PFX password or DB password given on the command line never appears in output. Tests in Tasks 6, 9, 11.
5. Windows paths and CRLF line endings in wrapped files and `.env`. Test in Task 6 (CRLF wrapped file).

---

### Task 1: Catalog knows utilities

**Files:** Modify `toolkit/src/debox_kit/catalog.py`, `toolkit/pyproject.toml` (force-include `"utils" = "debox_kit/utils"`). Test `toolkit/tests/test_catalog.py`.

**Interfaces:**
- Produces: `Tool.kind: str = "tool"`, `Tool.shape: str | None = None`; `ToolsSource.utils: Path | None = None`; `find_tools_dir` sets `utils` to the sibling `utils/` for checkout and installed origins (None for override); `list_tools` reads both; `get_tool` looks in both.

- [ ] Tests: `test_utils_folder_is_listed_with_kind_and_shape`, `test_duplicate_name_across_tools_and_utils_is_a_problem` (code `BAD_TOOL`, message names both), `test_utility_in_tools_folder_is_rejected`, `test_bad_shape_is_rejected`, `test_override_reads_kind_from_pyproject`.
- [ ] Implement; `kind` must be `tool`/`utility`, `shape` required for utilities and one of the three.
- [ ] Run `uv run pytest tests/test_catalog.py` → pass. Commit.

### Task 2: API, kit CLI and debox pass `kind`

**Files:** Modify `toolkit/src/debox_kit/api.py`, `toolkit/src/debox_kit/cli.py`, `src/debox/toolkit/handlers.py`, `src/debox/toolkit/cli.py`. Tests `toolkit/tests/test_cli.py`, `tests/` for debox toolkit handlers.

**Interfaces:**
- Produces: `api.list_tools(..., kind: str | None = None)`; `api.fetch_tools(..., kind: str | None = None)` filters `--all`; `_summary` adds `kind`, `shape`; `show_tool` adds both; `doctor` detail reads `"N tools and M utilities from ..."`. CLI: `kit list --kind`, `kit fetch --all --kind`. debox `toolkit list|fetch --kind` → params `kind`.
- [ ] Tests: `test_list_kind_filter`, `test_fetch_all_kind_filter`, `test_list_table_has_kind_column`, debox `test_toolkit_list_passes_kind`.
- [ ] Implement; invalid kind → `InvalidInput("BAD_KIND", ...)`. Run both test suites. Commit.

### Task 3: `kit_util.py` block and sync

**Files:** Create `toolkit/template/kit_util.py`; modify `toolkit/template/sync_common.py`, `toolkit/tests/tool_harness.py` (`UTILS_DIR`, `load_util(name)`, `load_util_template()`). Test `toolkit/tests/test_kit_util.py`.

**Interfaces (all public in the block):**
- `UtilError(code: str, exit_code: int, message: str, hint: str = "")`; `bad_input(code, message, hint="") -> UtilError` (exit 2).
- `Env(environ)` with `get`, `text(key, default)`, `integer(key, default, lo=None, hi=None)`, `seconds(key, default)`, `boolean(key, default)`, `items(key) -> list[str]` (comma list), `ports(key) -> list[int]` (`"80,8080-8082"`), `path(key) -> Path | None` (relative to the script folder), `secret(key)` (records the value for scrubbing). Placeholder value → `PLACEHOLDER_SETTING` exit 2.
- `need(module: str) -> ModuleType` → `DRIVER_MISSING` exit 4.
- `Report`: `result: dict`, `lines: list[str]`, `warnings`, `error`; `say(text)`, `warn(text)`, `add_secret(value)`.
- `serve(report, *, duration: float | None, setup: Callable[[], Callable[[], None]])`: runs until Ctrl+C or `duration`, calls the returned close function, never raises KeyboardInterrupt.
- `run(description, work, *, argv, environ, shape, add_arguments=None, self_test=None) -> int` with flags `--json --quiet --env --version --self-test` (+ `--duration` when `shape == "server"`). `work(ctx)` where `ctx` has `env`, `args`, `report`, `environ`.
- Markers `# --- kit util: begin` / `# --- kit util: end ---`. `sync_common.sync` handles both blocks: scripts under `utils/` get `kit_util.py`, under `tools/` `kit_common.py`.
- [ ] Tests: ports parsing (`"80, 8080-8082"` → `[80, 8080, 8081, 8082]`; `"0"`, `"70000"`, `"9-3"` → exit 2), placeholder, json shape (all keys above), scrub of `add_secret` values in lines/result/warnings/error, `--version` output, `serve` stops at `duration`, unexpected exception → `UNEXPECTED` with type name only.
- [ ] Implement, then `uv run python template/sync_common.py --check` passes. Commit.

### Task 4: READMEs, contributor docs and CI for utilities

**Files:** Modify `toolkit/template/gen_readmes.py` (add `render_utility`), `toolkit/template/readme_notes.py`, `toolkit/README.md` (Utilities table: `| \`name\` | does | shape |`), create `toolkit/utils/README.md`, modify `.github/workflows/ci.yml` (bundle loop over `toolkit/utils/*/` too; for utilities run `--self-test` and `--help` offline instead of the placeholder step; cache key includes `toolkit/utils/*/pyproject.toml`), `toolkit/tests/test_readmes.py`, `toolkit/tests/test_tool_scripts.py` (parametrise rules over tools and utilities).
- [ ] Utility README sections: title, summary, What it is, How to use it, Settings, Flags, What to expect (exit codes, `--json` keys), Troubleshooting (its `ERRORS` table), notes. `ERRORS` in each utility = `((code, exit, meaning, what to do), ...)`.
- [ ] `gen_readmes.py --check` and the test suite pass. Commit.

### Tasks 5–12: the utilities

Each: folder `toolkit/utils/<name>/` (`.env`, `<name>.py`, `pyproject.toml`, generated `README.md`), tests `toolkit/tests/test_util_<name>.py`, notes in `readme_notes.py`, row in `toolkit/README.md`. Tests call `module.main(argv, environ)` and parse `--json`. `--self-test` runs offline. Commit after each.

**Task 5 `listener`** (server; `cryptography>=43,<52` for TLS). Prefix `LISTEN_`: `HOST`, `TCP` (default `8080`), `UDP`, `ALLOW`, `BANNER`, `TLS`, `LOG`, `MAX_BYTES` (4096), `IDLE` (5 s).
- Tests: TCP connect gets banner containing the port; HTTP `GET /` gets `200` JSON with `"listener": "ok"`; UDP datagram echoed banner; peer outside `ALLOW` closed without banner and logged `denied`; second listener on the same port → `PORT_IN_USE` exit 1; `--json` prints JSON Lines events then summary with `connections` count; input over `MAX_BYTES` truncated in the log (200 printable chars).
- Threads: one accept thread per port, one handler thread per connection, cap 64 concurrent (`busy` reply beyond).

**Task 6 `oracleunwrap`** (oneshot; `oracledb>=3.4,<4` only in DB mode). Prefix `UNWRAP_`: `IN`, `OUT`, `DSN`, `USER`, `PASSWORD`, `OBJECTS`.
- Algorithm: find `a000000` header, the length line `^[0-9a-f]+ [0-9a-f]+$`, base64 body to the end of the block; `b64decode(body)[20:]`, map each byte through the 256-entry table (first values `0x3d, 0x65, 0x85, 0xb3`), `zlib.decompress`, strip trailing NUL, decode UTF-8 (fallback latin-1 + warning).
- Tests build wrapped text with an inverse-table helper: round trip, CRLF input, several objects in one file, a file with no wrapped block → `NOT_WRAPPED` per file, 9i-style (`a000000` absent but `wrapped` present) → `OLD_FORMAT`, DB mode with fake driver reads `ALL_SOURCE` ordered by line, password never printed. Writes `<owner>.<name>.<type>.sql` or `<file stem>.sql`; refuses to overwrite without `--force`.
- Live: `toolkit-live.yml` Oracle step wraps a procedure with `DBMS_DDL.CREATE_WRAPPED` and unwraps it in DB mode; output contains the original body.

**Task 7 `tlsinspect`** (check; `cryptography`). Prefix `TLSINSPECT_`: `TARGETS` (`host[:port]`, default port 443), `SNI`, `CA`, `TIMEOUT`, `WARN_DAYS` (30).
- Per target: versions accepted (try each of TLS 1.0–1.3 with pinned `minimum_version`/`maximum_version`, report `refused` or `unsupported locally`), negotiated cipher, chain from `get_verified_chain()` when verified else `get_unverified_chain()`, per cert subject/issuer/SANs/not_after/days left, `hostname_match`, `verified` with the reason, `missing_intermediate` when verification fails with "unable to get local issuer" and the leaf's issuer is not in the served chain.
- Tests against a local `ssl` server with certs made by `cryptography` in the test (self-signed, expired, chain without intermediate).

**Task 8 `peek`** (oneshot; `duckdb>=1.1,<2`, `openpyxl>=3.1,<4`). Prefix `PEEK_`: `FILE`, `ROWS` (10), `SHEET`. CLI positional `file`.
- Result: `format`, `rows`, `columns` (name, type, nulls), `sample`, `csv_options` (delimiter, header, quote, encoding when CSV). Formats by extension: csv/tsv/txt, parquet, json/jsonl/ndjson, xlsx (read via openpyxl into DuckDB), avro/orc → `UNSUPPORTED_FORMAT` exit 2 naming `convert` later.
- Tests: CSV with semicolons and nulls, Parquet written by DuckDB, JSONL, XLSX written by openpyxl, missing file → exit 2, binary junk `.csv` → exit 2 `UNREADABLE`.

**Task 9 `jwtdecode`** (oneshot; `pyjwt[crypto]>=2.9,<3`). Prefix `JWT_`: `TOKEN`, `SECRET`, `PUBLIC_KEY`, `JWKS_URL`, `AUDIENCE`, `LEEWAY`.
- Result: header, claims, `times` (exp/iat/nbf as ISO UTC and local, `expires_in_s`), `signature` = `not checked|valid|invalid (<reason>)`. Token from arg, stdin (`-`) or `JWT_TOKEN`. Expired → warning, exit 0; invalid signature when a key was given → exit 3 `BAD_SIGNATURE`; not a JWT → exit 2.
- Tests: HS256 valid/invalid, RS256 with PEM, expired, token string absent from output.

**Task 10 `sysinfo`** (oneshot; `psutil>=6,<8`). No required settings; `SYSINFO_PATHS` extra disks to report.
- Result keys: `os`, `cpu`, `memory`, `disks`, `uptime_s`, `timezone`, `python`, `java` (`java -version` first line, `JAVA_HOME`), `odbc_drivers` (Windows registry / `odbcinst -q -d`), `oracle_client` (`oci.dll`/`libclntsh.so` on PATH/LD_LIBRARY_PATH), `proxy` (credentials replaced by `***`), `ca_bundle` (`SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, certifi absent is fine).
- Tests: every key present; proxy password scrubbed; missing java → `null` not an error.

**Task 11 `certgen`** (oneshot; `cryptography`). Prefix `CERTGEN_`: `MODE` (`selfsigned`), `CN`, `SANS`, `DAYS` (365), `KEY` (`rsa2048|rsa4096|ec256`), `OUT` (`.`), `NAME` (from CN), `ORG`, `COUNTRY`, `CA_CERT`, `CA_KEY`, `PFX_PASSWORD`.
- Modes `selfsigned`, `csr`, `ca` (BasicConstraints CA, 10 years default), `signed` (needs CA files). SAN entries that parse as IPs become IP SANs. Key file mode 0o600 on POSIX. `--force` to overwrite.
- Tests: each mode parses back with `cryptography`, SAN types, signed cert verifies against the CA, existing file → exit 2 `EXISTS`, PFX password absent from output.

**Task 12 `uuidulid`** (oneshot; stdlib). Prefix `UUID_` unused except `UUID_DEFAULT_VERSION`.
- CLI: `gen [--v 1|3|4|5|6|7|8|nil|max|ulid] [--count N] [--namespace dns|url|oid|x500|<uuid>] [--name S] [--upper] [--braces]`, `decode VALUE...|-`.
- v6/v7/v8 per RFC 9562 written in the script; v7 monotonic within a run; ULID Crockford base32 encode/decode.
- Tests: version/variant bits for each version, v3/v5 known vectors (`uuid3(NAMESPACE_DNS, "python.org") == 6fa459ea-ee8a-3ca4-894e-db77e160355e`, `uuid5(...) == 886313e1-3b8a-5372-9b90-0c9aee199e5d`), v7 ordering over 1000 ids, ULID round trip and timestamp, decode of v1 shows node and time.

### Task 13: Final checks and merge

- [ ] `uv run ruff check . && uv run ruff format --check .` at repo root; `uv run pytest -m "not integration"` in `toolkit/` and root.
- [ ] `kit fetch <util> --mode package --target linux` for each, unzip, `./run.sh --self-test` offline.
- [ ] Push, mark PR 60 ready, CI green, merge (approved by Tuấn).
