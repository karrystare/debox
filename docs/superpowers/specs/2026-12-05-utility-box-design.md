# Utility box: design

Date: 2026-12-05 · Status: approved · Branch: `claude/project-thread-pm30oa`

## Intent

The instant toolkit answers "can I log in to X?". The utility box adds the other quick fixes
people reach for during an incident or a migration: "is this port reachable from there?",
"what is inside this Parquet file?", "give me back the source of my wrapped package". The full
candidate list (about 130 utilities in 14 groups) is in the doc
[Utility box: one-script tools list](https://claude.ai/artifact/Snwwrp4WfsPT5Dzbe1Df5s).

Each utility is built and shipped exactly like a toolkit tool: one folder, one `.env`, one
script, one `pyproject.toml`, run with `uv run`, zipped by `kit fetch` in slim, box or package
mode. Scope is not limited to data engineering.

## Goals

- A new `toolkit/utils/` folder, one sub-folder per utility, with the same four-file contract
  as `toolkit/tools/` (`.env`, `<name>.py`, `pyproject.toml`, optional generated `README.md`).
- `kit list | show | fetch | verify` and `debox toolkit ...` find utilities as well as tools,
  by name, with no new commands. `kit list --kind utility|tool` filters.
- A small shared block for utilities, `toolkit/template/kit_util.py`, so every utility has the
  same flags, output, exit codes and secret scrubbing, without the login-step flow of
  `kit_common.py`.
- First batch: `listener`, `oracleunwrap`, `tlsinspect`, `peek`, `jwtdecode`, `sysinfo`,
  `uuidulid`, `certgen`.
  Later batches follow the order in the list doc, one PR each.

## Non-goals

- No change to existing tools or to `kit_common.py` beyond what sharing code needs.
- No GUI, no daemon install, no Windows service or systemd unit for server utilities.
- No macOS or ARM bundles (same as the toolkit).

## Anti-goals

- A utility that imports debox or `debox_kit`, or needs a file outside its folder.
- A server utility that runs anything it receives, or echoes unbounded input.
- Real values in a committed `.env`, or secrets (tokens, passwords, JWTs) in output, logs or
  `--json`.
- `oracleunwrap` presented as a way to read other people's protected code. It is documented
  as recovering source you own.

## Constraints

- Project rule: debox reaches utilities only through the existing `toolkit.*` handlers and the
  Dispatcher. The utility scripts themselves stay standalone.
- Python `>=3.12,<3.13`; each dependency has a lower bound and a cap on the next major.
- Folder names are lower case with no dashes and are unique across `tools/` and `utils/`,
  because `kit fetch <name>` takes one namespace. Each utility has its own `.env` prefix.
- `kit fetch` refuses a `.env` with real values, so utility settings that have defaults are left
  empty in `.env` and the default lives in the script (documented in the comment above the key).
- The repository uses SHA-256 Git objects (CI checks out with plain git).

## Approaches

Three ways were considered for fitting utilities in:

1. Same `tools/` folder, marked `kind = "utility"`, with a lighter shared block.
2. **A separate `toolkit/utils/` folder with its own shared block (chosen by Tuấn).** Clean
   split between "connection checks" and "utilities"; `kit` learns a second root.
3. Stretch `kit_common.py` with server and one-shot modes. Rejected: the 900-line block would
   mix two flows.

## Design

### Layout

```
toolkit/
  tools/      connection checks (unchanged)
  utils/      utilities
    listener/
      .env
      listener.py
      pyproject.toml
      README.md
  template/
    kit_common.py   block for tools (unchanged)
    kit_util.py     block for utilities (new)
```

`[tool.kit]` in a utility's `pyproject.toml` has the same keys as a tool, plus `shape`:

```toml
[tool.kit]
title = "Port listener"
summary = "Answer telnet, nc, UDP and HTTP calls on chosen ports and log who connected."
engine = "network"          # the group from the list doc
script = "listener.py"
kind = "utility"            # required in utils/; tools omit it ("tool")
shape = "server"            # check | oneshot | server
tags = ["network", "utility"]
```

### kit changes

- `catalog.Tool` gains `kind` (`"tool"` or `"utility"`) and `shape` (`None` for tools). Kind
  is read from `[tool.kit] kind`, never from the folder, so any folder works the same way. A
  utility under `tools/`, or a tool under `utils/`, is a `BAD_TOOL` problem.
- `ToolsSource` keeps `path` (the tools folder) and gains `utils`, the sibling `utils/` for a
  checkout or an install (none with `--tools-dir`, which reads one folder). A name present twice is a `BAD_TOOL` problem. The debox
  `tools_dir` param keeps its meaning (one folder).
- `kit list` shows a Kind column. `list` and `fetch --all` take `--kind tool|utility`;
  without it they cover both, so `fetch --all` now also builds utilities. `kit show` prints kind
  and shape. `verify` needs no flag.
- The wheel force-includes `utils` as `debox_kit/utils`, like `tools`.
- `bundle.py` needs no change: a utility zips like a tool.
- debox: `toolkit.list` and `toolkit.fetch` (with `all`) pass an optional `kind` param
  through; `doctor` counts tools and utilities. No new handler.
- `template/sync_common.py` and `gen_readmes.py` handle both blocks: a script carries exactly
  one of the two marker pairs, chosen by its folder.

### The `kit_util.py` block

Shared by every utility, copied between `# --- kit util: begin` and `# --- kit util: end ---`:

- `.env` loading with `--env FILE`, `Env` readers (integer, seconds, boolean, list, path) and
  defaults for empty values.
- Flags: `--json`, `--quiet`, `--version`, `--self-test`, `--env FILE`, plus the utility's own
  arguments added through an `add_arguments(parser)` hook.
- Exit codes: 0 ok, 1 failure, 2 invalid settings or input, 3 refused (login or permission),
  4 driver problem, 130 interrupted. Same meanings as the toolkit.
- `Report` with items, warnings and an error; `--json` prints one object with
  `schema: "kit-utility-report"`, `schema_version: 1`, `tool`, `build`, `kind: "utility"`,
  `shape`, `ok`, `exit_code`, `result`, `warnings`, `error` and `duration_ms`. It is its own
  contract, separate from the tool report. `build` and `--version` work as in `kit_common.py`.
- `scrub(...)` for every secret the utility read or was given.
- `serve(...)` helper for server utilities: runs until Ctrl+C or `--duration S`, prints one line
  per event (and JSON Lines with `--json`), and a summary on exit. `--duration` also makes them
  testable in CI.
- `--self-test` imports every dependency and runs a tiny offline sample (for example, unwrap a
  bundled sample, or bind and close an ephemeral port).

The two blocks share no code: `kit_util.py` is written fresh and small, and `tlsinspect` does
its own, richer TLS probing. A helper that both need is copied by hand, with a test that the two
copies behave the same.

### First batch

**`listener`** (server, stdlib only plus `cryptography` for optional TLS)
- Settings: `LISTEN_HOST` (default `0.0.0.0`), `LISTEN_TCP` and `LISTEN_UDP` (port lists and
  ranges, e.g. `1521,8080-8082`), `LISTEN_ALLOW` (CIDRs; empty allows all), `LISTEN_BANNER`,
  `LISTEN_TLS` (self-signed cert generated at start), `LISTEN_LOG` (optional log file).
- On TCP connect: log time, peer IP:port, local port. Send the banner line (default
  `debox listener <host>:<port> OK`). Read up to 4 KB or 5 s. If it looks like an HTTP request,
  answer `200` with a small JSON body (`{"listener": "ok", "you": "<peer>", "port": N}`).
  Close.
- On UDP datagram: log it and reply with the banner.
- Never executes or stores input beyond the first 200 bytes in the log (printable only).
- Clear errors: port in use (who holds it, when the OS says), port below 1024 without admin,
  Windows firewall prompt hint.
- README notes: run here, then `telnet host port`, `nc -vz`, `curl http://host:port`,
  `Test-NetConnection` from the other side.

**`oracleunwrap`** (oneshot, `oracledb` only for DB mode)
- Input: one or more `.plb`/`.sql` files or a folder, or DB mode (`UNWRAP_DSN`, user and
  password) with object names (`UNWRAP_OBJECTS=SCHEMA.PKG,...`) read from `ALL_SOURCE`.
- Decodes the 10g-and-later wrap format: base64 body, skip the 20-byte SHA-1, map each byte
  through the published substitution table, zlib-inflate. Writes `<name>.sql` next to the
  input or to `UNWRAP_OUT`, and prints a summary per object.
- Files that are not wrapped, or use the 9i format, are reported and skipped (exit 1 if any
  failed).
- Tests: unit vectors in the repo, plus a live check in `toolkit-live.yml` that wraps a
  procedure with `DBMS_DDL.WRAP` in the Oracle Free container and unwraps it.

**`tlsinspect`** (check, stdlib `ssl` plus `cryptography`)
- Host:port list; per endpoint: protocol versions accepted (1.0 to 1.3), negotiated cipher,
  chain with subject, issuer, SANs and expiry, hostname match, missing intermediate, days left.
  Optional `TLSINSPECT_CA` bundle and SNI override. Proxy-aware for 443 via CONNECT.

**`peek`** (oneshot, `duckdb`, `openpyxl` for Excel)
- File path or glob; prints format, schema, row count, null count per column and the first N
  rows. CSV options are sniffed and printed so they can be reused. `--json` returns all of it.

**`jwtdecode`** (oneshot, `pyjwt[crypto]`)
- Token from argument, stdin or `JWT_TOKEN`; prints header and claims, `exp`/`iat`/`nbf` in
  local time with time left, and verifies the signature with `JWT_SECRET`, `JWT_PUBLIC_KEY` or
  `JWT_JWKS_URL` when given. The token itself never appears in output.

**`sysinfo`** (oneshot, `psutil`)
- OS and version, CPU, RAM, disks, uptime, time zone and clock, Python and Java versions,
  JAVA_HOME, ODBC drivers, Oracle Instant Client on the path, proxy variables (credentials
  hidden), and the effective CA bundle.

**`uuidulid`** (oneshot, stdlib plus `python-ulid` if needed; v6, v7 and v8 are written in the
script per RFC 9562 because Python 3.12's `uuid` lacks them)
- Generate: `--v 1|3|4|5|6|7|8|nil|max|ulid`, `--count N`, `--namespace dns|url|oid|x500|<uuid>`
  and `--name` for v3/v5, upper case or braces on request.
- Decode: any UUID or ULID given as argument or one per line on stdin; prints version, variant,
  timestamp in UTC and local time (v1, v6, v7, ULID), clock sequence and node (v1, v6).

**`certgen`** (oneshot, `cryptography`)
- Modes: `selfsigned` (default), `csr`, `ca` (make a local CA) and `signed` (a server cert signed
  by that CA). Settings: `CERTGEN_CN`, `CERTGEN_SANS` (DNS names and IPs), `CERTGEN_DAYS`,
  `CERTGEN_KEY` (`rsa2048`, `rsa4096`, `ec256`), `CERTGEN_OUT`, optional subject fields and
  `CERTGEN_PFX_PASSWORD` for a PFX copy.
- Writes `<name>.key` (permissions 600 on Linux), `<name>.crt` or `.csr`, optional `.pfx`, and
  prints subject, SANs, validity and SHA-256 fingerprint. Never overwrites without `--force`.

### Tests and CI

- One test file per utility in `toolkit/tests/`, using `tool_harness.py`. The listener tests
  bind port 0 and use `--duration`.
- Catalog tests: both roots listed, duplicate names rejected, `--kind` filter, wheel includes
  `utils`.
- CI: the existing bundle job also builds every utility for Linux and Windows and runs
  `--self-test` with no network. The `PLACEHOLDER_SETTING` step only runs for `kind = tool`.

## Scope of the first plan

The shared infrastructure (kit changes, `kit_util.py`, sync and README generators, CI) plus the
eight first-batch utilities, in one PR. Later batches get their own short plan and PR each, in the
order of the list doc.

## Left to the builder

- Exact wording of messages and hints, README notes per utility.
- Whether `tlsinspect` probes old protocols with a raw ClientHello or through `ssl` contexts,
  as long as the result is the same on Linux and Windows.
- The internal split of `kit_util.py`, as long as the public helpers above exist.

## Decisions to confirm

- PRs for this work merge once CI is green, as on earlier toolkit threads.
