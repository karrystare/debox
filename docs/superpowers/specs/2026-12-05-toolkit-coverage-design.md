# Instant toolkit coverage: design

Date: 2026-12-05 · Status: approach approved in the project thread, doc awaiting review ·
Builds on: `2026-12-05-instant-toolkit-design.md` (PR 28/29)

## Intent

The instant toolkit ships one self-contained check per system: copy a zip to a machine, fill in
`.env`, run `uv run <tool>.py`, and learn in seconds whether you can reach the system, log in,
and what your account can do. Oracle is the only tool today. The person asked for coverage "as
wide as possible": every major database, then file transfer, mail and directory, HTTP APIs with
their security schemes, messaging, caches, coordination and big-data engines.

Success: for any common system in an enterprise estate, `kit fetch <tool>` gives a check that
works on a locked-down Linux or Windows box (package mode, offline), fails with a clear message,
hint and exit code, and never prints a secret.

## Goals

- Add about 50 tools (list below), each exactly three files like `oracle/`.
- Same user contract for every tool:
  - `uv run <tool>.py` runs settings, network pre-check, login or handshake, and one trivial
    probe (`select 1`, `PING`, list root, metadata request...).
  - `--info` prints identity and server facts; `--perms` prints what the account may do;
    `--all`, `--json`, `--env FILE`, `SHOW_INFO=1`, `SHOW_PERMISSIONS=1`.
  - Exit codes 0 ok, 1 network or other, 2 invalid settings, 3 login or permission, 4 driver
    or unsupported feature. Each known error prints a hint naming the `.env` key to change.
  - Read-only by default. A tool that can prove write access does so only with an explicit
    opt-in (`<PREFIX>_WRITE_TEST=1`), writes one uniquely named object and removes it.
- Every tool works in all three modes, including offline `package` mode for Linux and Windows.
- Fold in the PR 29 follow-ups: pin the bundled Python patch version, show provenance (commit,
  dirty) in `kit show`, accept quoted `.env` values followed by a comment, and pre-check every
  host of a multi-host connection string.

## Non-goals

- No change to debox's `db.*` operations or adapters. Toolkit checks print for humans and are
  not versioned contracts.
- No macOS or ARM targets, no musl.
- No load tests, no data reads beyond a tiny probe, no schema browsing.

## Anti-goals

- A script that imports `debox` or `debox_kit`, or needs a fourth file.
- A tool whose `package` zip cannot be built for both targets, or needs network on first run.
- Anything that sends mail, publishes a message to a real topic or queue, or writes data without
  the explicit write-test opt-in.
- A secret in output, in an error, in Git or in a zip.
- Copies of shared code that silently drift apart between scripts.

## Constraints

- Project rule: every debox call goes through a handler and the Dispatcher with a full
  lifecycle. The existing `toolkit.list|show|fetch` handlers are generic over tools, so new
  tools need no debox change. Scripts stay standalone: the rule applies to the debox wrapper,
  not to what runs on the target machine.
- Package mode downloads `--only-binary` wheels for `manylinux2014_x86_64` and `win_amd64`.
  Checked on 2026-12-05: psycopg-binary, pymssql, ibm_db, confluent-kafka, cassandra-driver,
  pulsar-client, couchbase, thrift, hdbcli, teradatasql, snowflake, duckdb, lxml and grpcio all
  have both, but some only in older releases for manylinux2014 (pymssql 2.3, duckdb 1.2,
  confluent-kafka 2.4). Package mode therefore resolves to the newest release with a wheel for
  the target. `pyspark-client` is sdist-only (pure Python). `gssapi` has no Linux wheel.
- Found while building PR 1: uv resolves a project for every platform, so a package bundle
  must pin `[tool.uv] environments` to its target, or a Windows-only dependency (tzdata) breaks
  the offline Linux install. pymssql 2.3 ignores its `encryption` argument, so the SQL Server
  check also sets encryption through a throwaway `freetds.conf`.
- Python 3.12, SHA-256 Git, Git holds source only.

## Approaches

### Decision 1: shared code across 50 standalone scripts (my call)

| Option | Trade-off |
|---|---|
| **A. One canonical "kit common" block, copied verbatim into each script between markers; a sync script rewrites it and a test fails on drift (chosen)** | Scripts stay one file; fixes land everywhere with one command; ~250 duplicated lines per script. |
| B. Hand-written per script | No tooling, but 50 slightly different `.env` parsers and error paths. |
| C. A fourth shared file in each zip | Breaks the three-file rule. |

### Decision 2: one tool per system vs. one per protocol family (my call)

One tool per system people name (postgres, redshift, cockroach share a protocol but users look
for their name). Where a protocol covers several products, the tool says so in its summary and
tags (for example `postgres` also covers CockroachDB, YugabyteDB, Greenplum, TimescaleDB,
AlloyDB; `mysql` covers MariaDB, TiDB, SingleStore, Aurora; `mssql` covers Azure SQL and
Synapse). Separate tools only where the driver or auth differs (Redshift IAM, Snowflake).

### Decision 3: Spark and Flink without a JVM (approved in thread)

- `spark`: modes `connect` (Spark Connect, `pyspark-client`, Spark 3.4+), `livy` (Livy REST:
  open a session, run `1+1`, close it) and `rest` (master or history server JSON status).
  The Thrift/JDBC server is covered by `hiveserver2`.
- `flink`: JobManager REST API (`/overview`, `/config`, `/jobs`) and, if configured, SQL
  Gateway (open a session, run `SELECT 1`, close it).

### Decision 4: OWA / Exchange (approved in thread)

`exchange` with `EXCHANGE_MODE=ews|graph`. EWS (exchangelib, NTLM or basic, optional
autodiscover) logs in and reads the inbox folder's item count. Graph (MSAL client credentials
or username/password) reads `/me` or `/users/{mailbox}` and the inbox's count. It never sends
mail. A plain OWA forms-login probe is not done: it depends on page HTML and tells less.

### Decision 5: sdist-only dependencies in package mode (my call)

`runtimes.wheels` downloads binary wheels as today. Any requirement with no binary wheel for
the target is built on the build host with `pip wheel --no-deps`, and accepted only if the
result is `py3-none-any`. Anything else fails the fetch with the package name. Kerberos
(`gssapi`) is never a declared dependency; tools that offer it import it lazily and exit 4 with
an install hint when it is missing.

## Design

### The kit common block

`toolkit/template/kit_common.py` holds the canonical block. Each script contains it between

```
# --- kit common: begin (generated from toolkit/template/kit_common.py; do not edit) ---
# --- kit common: end ---
```

`uv run python toolkit/template/sync_common.py` rewrites every script's block;
`tests/test_tool_scripts.py` fails when any block differs. Oracle moves to the same block.

The block provides: exit-code constants; `CheckError`; `.env` loading (`KEY=VALUE`, `export`,
quotes, `"value" # comment`, later lines win, real environment wins); an `Env` reader
(`get`, `secret`, `require`, `port`, `seconds`, `flag`, `choice`, `path`, placeholder and
missing-key errors with exit 2, secrets collected for scrubbing); `parse_endpoints`
(`h1:p1,h2,[::1]:p3`) and `check_tcp` over all endpoints (ok when any answers, warning for the
ones that do not); `classify` against a tool's rule table plus common network/TLS/DNS rules;
`probe` for info and permission items (denied means "not visible", never fatal); `Report`,
human and JSON output; and `run(...)`, the argparse/main skeleton that every tool's `main`
calls with its `check` function and an `ExitStack` for cleanup.

### Per-tool shape

```
toolkit/tools/<name>/
  .env            <PREFIX>_* keys, placeholders only, a comment above each key
  <name>.py       docstring with run examples and exit codes, the common block, then:
                  RULES (known errors), read_settings, connect, check, main()
  pyproject.toml  deps + [tool.kit] title, summary, engine, script, tags
```

`main(argv=None, *, driver=None, environ=None)` lets tests inject a fake driver, as Oracle does.

### Tool list

| PR | Tools |
|---|---|
| 1. Foundation + core SQL | common block, sync script, follow-ups, sdist fallback, Oracle refactor; `postgres`, `mysql`, `mssql`, `sqlite`, `duckdb` |
| 2. Enterprise and cloud SQL | `db2`, `snowflake`, `clickhouse`, `trino`, `presto`, `hana`, `teradata`, `redshift`, `databricks`, `hiveserver2` (Hive, Impala, Spark Thrift, Kyuubi), `bigquery`, `vertica` |
| 3. NoSQL and search | `mongodb`, `cassandra`, `elasticsearch` (and OpenSearch), `neo4j`, `couchbase`, `dynamodb`, `cosmosdb`, `influxdb` |
| 4. Files and object storage | `sftp`, `ftp` (FTP, FTPS), `smb`, `s3` (and MinIO, Ceph), `azureblob`, `gcs`, `webhdfs` |
| 5. Mail, directory, APIs | `exchange` (OWA/EWS, Graph), `smtp`, `imap`, `ldap` (and AD), `httpapi`, `grpc` |
| 6. Messaging, cache, coordination | `kafka`, `rabbitmq`, `activemq` (STOMP), `mqtt`, `nats`, `pulsar`, `redis` (and Valkey, Sentinel, Cluster), `memcached`, `zookeeper` |
| 7. Big data engines | `spark`, `flink` |

`httpapi` auth schemes: none, basic, digest, bearer, API key (header or query), OAuth2 client
credentials and password grant (token endpoint, scope, audience), mTLS client certificate,
NTLM, Kerberos/Negotiate (lazy gssapi or SSPI), AWS SigV4. It reports status, latency, TLS
version and certificate expiry, and with `--info` the response headers (auth headers removed).

### Verification

- Unit tests per tool with a fake driver: settings errors (exit 2), each known error rule,
  scrubbing, info/perms "not visible", JSON shape.
- One generic test over all tools: three files, placeholders only, common block in sync,
  `--help` runs, no import of `debox`.
- Live checks: during development each open-source tool runs against a disposable container.
  A `toolkit-live` CI workflow runs the slim scripts against GitHub service containers
  (Postgres, MySQL, MariaDB, SQL Server, MongoDB, Redis, Memcached, RabbitMQ, Kafka...),
  triggered when `toolkit/tools/**` changes.
- Package mode: a CI job builds the package zip for each changed tool for both targets and runs
  the Linux one offline, expecting exit 2 at the placeholder `.env`.

## Calls made without asking (check these)

- One tool per product name; shared-protocol products listed in summaries and tags.
- Write tests are opt-in only; publishing tools (Kafka, RabbitMQ, MQTT, NATS, Pulsar, STOMP)
  use a temporary or check-named destination only with the opt-in.
- Not covered for now: Informix, Sybase ASE, Firebird, IBM MQ, HBase, Solr, Exasol (each needs a
  native client or is rare). They can follow the same recipe later.

## Left to the builder

- Exact driver choice where two fit, as long as both targets have wheels.
- Wording of messages and hints, and which extra info items each system shows.
