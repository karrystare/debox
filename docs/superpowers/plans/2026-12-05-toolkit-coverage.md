# Instant Toolkit Coverage Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add about 50 standalone check tools to `toolkit/tools/`, sharing one synced common block, plus the PR 29 follow-ups.

**Architecture:** A canonical block in `toolkit/template/kit_common.py` is copied verbatim into every script between markers by `toolkit/template/sync_common.py`; a test fails on drift. Each tool adds a rule table, settings reader, `connect` and `check`, and calls the block's `run`. `kit` and the debox handlers are unchanged except for the follow-ups.

**Tech Stack:** Python 3.12, uv, pytest, ruff; per-tool drivers listed in the task tables.

**Spec:** `docs/superpowers/specs/2026-12-05-toolkit-coverage-design.md`

## Global Constraints

- A tool folder holds exactly `.env`, `<name>.py`, `pyproject.toml`. Scripts never import `debox` or `debox_kit`.
- `.env` values are empty or `<placeholder>`; every key has a comment line above it; keys use one `<PREFIX>_` per tool.
- Exit codes: 0 ok, 1 network or other, 2 invalid settings, 3 login or permission, 4 driver or unsupported.
- Flags on every tool: `--info`, `--perms`, `--all`, `--json`, `--env FILE`; `SHOW_INFO=1`, `SHOW_PERMISSIONS=1`.
- Read-only unless `<PREFIX>_WRITE_TEST=1`; a write test creates one object named `debox-kit-check-<random>` and removes it.
- Every dependency must resolve to wheels for `manylinux2014_x86_64` and `win_amd64`, or be pure Python (built to `py3-none-any`).
- Never print or persist secrets; `classify` scrubs every value read with `Env.secret`.
- `main(argv=None, *, driver=None, environ=None) -> int` in every script.
- Checks: `uv run ruff check . && uv run ruff format --check .`; `cd toolkit && uv run pytest`.

## Review Focus

1. **Password containing `#`, quotes or spaces, quoted and followed by a comment** (`P="a #b" # note`). Expected: value `a #b`. Test: Task 1 `test_load_env_quoted_value_then_comment`.
2. **Multi-host settings where only the second host answers.** Expected: network step ok with a warning naming the dead host. Test: Task 1 `test_check_tcp_any_endpoint`.
3. **A driver error that echoes the connection URL with the password.** Expected: scrubbed to `***`. Test: Task 1 `test_classify_scrubs_secrets` plus one per tool.
4. **Minimal account that can log in but sees no catalog views.** Expected: info/perms items print "not visible", exit 0. Test: each tool's `test_<tool>_denied_probes_not_fatal`.
5. **Dependency with no wheel for a target.** Expected: package fetch builds it only if pure Python, otherwise fails naming the package. Test: Task 2 `test_wheels_build_pure_sdist` and `test_wheels_reject_native_sdist`.

---

## File Structure

```
toolkit/template/kit_common.py      canonical common block (Task 1)
toolkit/template/sync_common.py     rewrites the block in every script (Task 1)
toolkit/tests/tool_harness.py       load_script(name), fake driver helpers (Task 1)
toolkit/tests/test_kit_common.py    tests of the block, run against the template (Task 1)
toolkit/tests/test_tool_scripts.py  generic checks over all tools (Task 1)
toolkit/tests/test_<tool>.py        one per tool
toolkit/src/debox_kit/runtimes.py   Python patch pin, sdist fallback (Task 2)
toolkit/src/debox_kit/api.py        show provenance (Task 2)
toolkit/tools/<tool>/...            one per tool
.github/workflows/toolkit-live.yml  service containers + live runs (Task 3, grows per PR)
```

### Task 1: The common block, sync script and generic tests; Oracle on the block

**Interfaces (produced, used by every tool):**
- `load_env(path: Path, environ: MutableMapping[str, str]) -> None`
- `class CheckError(Exception)(code: str, exit_code: int, message: str, hint: str = "")`
- `class Env(environ: Mapping[str, str])`: `get(key, default=None) -> str | None`, `secret(key) -> str | None`, `require(*keys) -> None`, `port(key, default: int) -> int`, `seconds(key, default: float) -> float`, `flag(key) -> bool`, `choice(key, choices: tuple[str, ...], default: str) -> str`, `path(key) -> str | None` (relative to the script folder), `secrets: list[str]`
- `parse_endpoints(raw: str, default_port: int) -> list[tuple[str, int]]`
- `check_tcp(endpoints: list[tuple[str, int]], timeout: float, report: Report) -> None`
- `Rule = tuple[str, str, int, str, str]` (regex, code, exit, message, hint); `classify(exc: BaseException, rules: Sequence[Rule], secrets: Sequence[str]) -> CheckError`
- `probe(items: list[Item], name: str, fn: Callable[[], Any], *, denied: Sequence[str], rules, secrets) -> None`
- `sql_value(conn, sql: str) -> Any` (DB-API, single value / list / rows)
- `class Ctx`: `env`, `report`, `args`, `stack: ExitStack`, `show_info`, `show_perms`
- `run(description: str, check: Callable[[Ctx], None], *, argv, environ, rules, extra_args: Callable[[ArgumentParser], None] | None = None) -> int`
- `require_driver(import_name: str, script: str) -> ModuleType` raises exit 4 `DRIVER_MISSING`.

- [ ] Write `test_kit_common.py` against the template module: `test_load_env_quoted_value_then_comment`, `test_load_env_real_environment_wins`, `test_env_placeholder_exit_2`, `test_env_require_lists_all_missing`, `test_parse_endpoints` (`"a:1,b,[::1]:3"` → `[("a",1),("b",5432),("::1",3)]`), `test_check_tcp_any_endpoint`, `test_check_tcp_none_exit_1`, `test_classify_scrubs_secrets`, `test_classify_common_network_rules`, `test_probe_denied_is_not_visible`, `test_run_json_shape`, `test_run_unexpected_exception_type_only`.
- [ ] Implement `kit_common.py`; run tests to pass.
- [ ] Write `sync_common.py` (`--check` exits 1 on drift) and `test_tool_scripts.py`: for every tool, three files, placeholders only, block in sync, `--help` exits 0 via subprocess with the system Python, no `debox` import, `.env` keys all share the tool prefix (plus `SHOW_*`).
- [ ] Move Oracle onto the block, keeping `read_settings`, `classify`, `connect`, `main`; multi-host Easy Connect (`h1,h2:1521/svc`) pre-checks each host. Oracle tests pass with minimal edits.
- [ ] Commit.

### Task 2: PR 29 follow-ups in `kit`

- [ ] `runtimes.PYTHON_KEYS` pin `cpython-3.12.13-...`; test asserts the key carries a patch version.
- [ ] `runtimes.wheels`: per requirement, binary download; on failure `pip wheel --no-deps --no-binary :all: <req>` and accept only `*-py3-none-any.whl` / `*-py2.py3-none-any.whl`, else `ExecutionFailed("NO_WHEEL", "<pkg> has no wheel for <target>")`. Tests with an injected `run`: `test_wheels_build_pure_sdist`, `test_wheels_reject_native_sdist`.
- [ ] `api.show_tool` adds `provenance: {"commit", "dirty"}` from `bundle.git_state`; `kit show` prints it. Test `test_show_reports_provenance`.
- [ ] Commit.

### Task 3: Tool recipe (repeat per tool)

For each tool in the tables below:

- [ ] Write `tests/test_<tool>.py` using `tool_harness.load_script("<tool>")` and a fake driver: `test_<tool>_settings_errors_exit_2`, `test_<tool>_ok_exit_0`, one test per rule in the tool's table (exit code and hint), `test_<tool>_denied_probes_not_fatal`, `test_<tool>_secret_scrubbed`.
- [ ] Write `.env`, `pyproject.toml` (`[tool.kit]` with engine, tags naming covered products), and the script; run `sync_common.py`.
- [ ] Unit tests pass; `kit fetch <tool> --mode package --target linux` and `--target windows` build.
- [ ] Live run against a disposable container where one exists (exit 0 with `--all`, exit 3 with a wrong password); add the service to `toolkit-live.yml`.
- [ ] Commit.

## Tools

Probe = what the base run does after login. Info / perms = what the flags add. Rules = known errors with their exit code.

### PR 1: core SQL

| Tool | Driver | Probe | Info / perms | Key rules |
|---|---|---|---|---|
| postgres | psycopg[binary] | `select 1`, version | user, db, schema, search_path, ssl, server settings / role attrs, memberships, db and schema privileges, table grant count | 28P01 → 3, 3D000 → 2, 42501, pg_hba "no pg_hba.conf entry" → 3, SSL required → 2 |
| mysql | PyMySQL + cryptography | `select 1`, version | user(), current_user(), db, ssl cipher, sql_mode / `SHOW GRANTS` | 1045 → 3, 1049 → 2, 2003 → 1, 1251/2059 auth plugin → 4, 3159 TLS required → 2 |
| mssql | pymssql | `select 1`, `@@version` | login, user, db, edition, encryption / server roles, db roles, `fn_my_permissions` | 18456 → 3, 4060 → 2, 20009 → 1, TLS/encrypt errors → 2 |
| sqlite | stdlib sqlite3 | `select 1`, sqlite_version | file size, journal mode, page size, table count / read-only? writable? | missing file → 2, not a database → 2, locked → 1 |
| duckdb | duckdb | `select 1`, version | database list, extensions / read-only flag | IO error → 2, MotherDuck token → 3 |

### PR 2: enterprise and cloud SQL

| Tool | Driver | Notes |
|---|---|---|
| db2 | ibm_db | SQL30082N → 3, SQL1013N → 2, SQL30081N → 1; perms from SYSCAT.DBAUTH/TABAUTH |
| snowflake | snowflake-connector-python | password, key-pair, OAuth, `externalbrowser` refused (headless); role, warehouse, `SHOW GRANTS TO USER` |
| clickhouse | clickhouse-connect | HTTP(S) 8123/8443; `SHOW GRANTS`, `currentUser()` |
| trino | trino | basic, JWT, cert; `SELECT current_user`, catalogs |
| presto | presto-python-client | basic; catalogs |
| hana | hdbcli | 10 → 3; EFFECTIVE_PRIVILEGES |
| teradata | teradatasql | 8017 → 3; DBC.UserRightsV |
| redshift | redshift_connector | password or IAM; `has_database_privilege` |
| databricks | databricks-sql-connector | PAT or OAuth M2M; `current_user()`, catalogs |
| hiveserver2 | impyla | NOSASL, PLAIN, LDAP, Kerberos (lazy); Hive, Impala, Spark Thrift, Kyuubi |
| bigquery | google-cloud-bigquery | service account file or ADC; datasets list |
| vertica | vertica-python | grants from v_catalog.grants |

### PR 3: NoSQL and search

| Tool | Driver | Notes |
|---|---|---|
| mongodb | pymongo | URI or split form, SRV; `ping`, `connectionStatus` with privileges, `buildInfo` |
| cassandra | cassandra-driver | `select release_version from system.local`; `LIST ALL PERMISSIONS` (denied → not visible) |
| elasticsearch | requests | basic, API key, bearer; `/`, `/_security/_authenticate`, `/_cluster/health`; OpenSearch `plugins/_security/authinfo` |
| neo4j | neo4j | `RETURN 1`, `SHOW CURRENT USER`, `dbms.components()` |
| couchbase | couchbase | ping, bucket list via management API |
| dynamodb | boto3 | `list_tables(Limit=1)`, `sts get_caller_identity` |
| cosmosdb | azure-cosmos | key or AAD; list databases |
| influxdb | requests | `/ping`, `/health`; v2 token buckets, v1 `SHOW DATABASES` |

### PR 4: files and object storage

| Tool | Driver | Notes |
|---|---|---|
| sftp | paramiko | password or key file, host key policy `strict|accept-new|ignore` with known_hosts file; listdir; write test |
| ftp | stdlib ftplib | FTP, explicit FTPS, implicit FTPS; passive/active; listdir; write test |
| smb | smbprotocol | NTLM/Kerberos; share listdir; write test |
| s3 | boto3 | endpoint URL for MinIO/Ceph; list buckets / head bucket / list prefix; write test |
| azureblob | azure-storage-blob | connection string, SAS, key, AAD client secret |
| gcs | google-cloud-storage | service account file or ADC |
| webhdfs | requests | simple user or Kerberos (lazy); `GETFILESTATUS`, `LISTSTATUS`, `GETHOMEDIRECTORY` |

### PR 5: mail, directory, APIs

| Tool | Driver | Notes |
|---|---|---|
| exchange | exchangelib, msal, requests | modes `ews` and `graph` (spec decision 4); never sends |
| smtp | stdlib smtplib | STARTTLS / SSL, AUTH PLAIN/LOGIN/XOAUTH2; EHLO capabilities; never sends unless `SMTP_SEND_TEST_TO` |
| imap | stdlib imaplib | SSL/STARTTLS, LOGIN or XOAUTH2; capability, list mailboxes, INBOX count |
| ldap | ldap3 | simple/NTLM bind, LDAPS/StartTLS; whoami, base DN, user's groups |
| httpapi | requests (+ requests_ntlm, requests-aws4auth) | auth schemes from spec; Kerberos lazy |
| grpc | grpcio, grpcio-health-checking | TLS, mTLS, bearer metadata; health check, reflection list |

### PR 6: messaging, cache, coordination

| Tool | Driver | Notes |
|---|---|---|
| kafka | confluent-kafka | PLAINTEXT/SSL/SASL (PLAIN, SCRAM, OAUTHBEARER, GSSAPI where libs allow); cluster metadata, topics count, ACLs via describe; write test to a named topic |
| rabbitmq | pika (+ management API via urllib) | vhost, passive queue declare; perms via `/api/permissions` |
| activemq | stomp.py | connect, subscribe to temp destination |
| mqtt | paho-mqtt | TLS, user/pass; connack codes → rules |
| nats | nats-py | token, user/pass, nkey/creds file; server info, JetStream account info |
| pulsar | pulsar-client | token, TLS; admin REST for tenants |
| redis | redis | standalone, Sentinel, Cluster, TLS, ACL user; `PING`, `INFO server`, `ACL WHOAMI`, `ACL GETUSER` |
| memcached | pymemcache | SASL off; `version`, `stats`; write test set/get/delete |
| zookeeper | kazoo | digest auth, TLS; `ruok` via 4lw if allowed, get `/`, ACL of root |

### PR 7: big data engines

| Tool | Driver | Notes |
|---|---|---|
| spark | pyspark-client (connect), requests | modes `connect`, `livy`, `rest` (spec decision 3) |
| flink | requests | REST `/overview`, `/config`, `/jobs/overview`; SQL Gateway session `SELECT 1` |

Each PR ends with: README table of tools updated, `kit list` shows them, full toolkit tests and ruff pass, draft PR opened.
