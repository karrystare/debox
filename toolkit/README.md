# debox-kit: the instant toolkit

Small, self-contained scripts for quick checks, such as "can I log in to this Oracle database,
and what can my account do?". Each tool is one folder with three files and a README:

```
oracle/
  .env            settings, with placeholders
  oracle.py       the script
  pyproject.toml  its dependencies, plus [tool.kit] metadata
  README.md       how to use it, what to expect, troubleshooting and FAQ
```

`kit` lists, shows, fetches and verifies them as ready-to-copy zips. It needs nothing from
debox. debox offers the same commands as `debox toolkit list|show|fetch|verify|cache|doctor`.

Where to read next:

- `tools/<tool>/README.md`: everything about one tool, for the person running it.
- [`tools/README.md`](tools/README.md): what a tool is, how to add, check and ship one.
- [`template/README.md`](template/README.md): the shared code block and the generators.

## Quick start

From the repository:

```sh
uv run --project toolkit kit list
uv run --project toolkit kit show oracle
uv run --project toolkit kit fetch oracle          # writes ./dist/oracle-slim.zip
uv run --project toolkit kit list --tag database   # filter by tag or --engine
uv run --project toolkit kit fetch oracle mysql postgres --mode package --target linux
uv run --project toolkit kit fetch --all --mode box --target windows
uv run --project toolkit kit verify dist/oracle-slim.zip
uv run --project toolkit kit doctor                # uv, cache, and whether the download hosts answer
uv run --project toolkit kit cache list            # what is cached, and how big
uv run --project toolkit kit cache clean --what wheels
```

`kit fetch` with several names (or `--all`) prints one line per tool and exits 1 if any
failed. Each zip gets a `<zip>.sha256` file next to it. `kit verify` checks a zip against
that checksum, refuses one with filled-in settings, and says when the tool has changed in the
checkout since the zip was built.

Or install `kit` once and use it from any folder:

```sh
uv tool install ./toolkit
kit fetch oracle
```

Inside a debox checkout, `kit` uses that checkout's `toolkit/tools/`. Anywhere else, it uses
the copy installed with it. `kit list` says which one, and `--tools-dir` picks a folder.

Then copy the zip to the machine, unzip it, fill in `.env` and run it. Each bundle records
how it was built in `[tool.kit.build]` of its `pyproject.toml` (commit, mode, target), which
`<tool>.py --version` prints.

## Modes

| Mode | `kit fetch oracle ...` | The machine needs | Run with |
|---|---|---|---|
| slim (default) | | Python 3.12+, uv, internet | `uv run oracle.py` |
| box | `--mode box --target linux\|windows` | internet | `./run.sh` or `run.cmd` |
| package | `--mode package --target linux\|windows` | nothing (offline) | `./run.sh` or `run.cmd` |

- **box** carries the uv binary. On the first run uv downloads its own Python 3.12 and the
  packages into the folder (`.python/`, `.uv-cache/`, `.venv/`) and never uses a Python
  already on the machine.
- **package** carries uv, a standalone Python 3.12 and the dependency wheels. On the first run
  uv builds `.venv` from them in a few seconds, with no network.
- `--target` defaults to the current OS (Linux or Windows). On macOS, box and package need it.
- Linux bundles need glibc 2.17 or newer (RHEL 7 and later), except `kafka` and
  `sparkconnect`, whose drivers only ship wheels for glibc 2.28 or newer (RHEL 8, Ubuntu
  20.04 and later). Alpine (musl) is not supported.
  Unzip Linux bundles with `unzip` or `tar`, which keep the symlinks inside them.
- Building box and package zips downloads uv, Python and wheels once, then caches them in
  `~/.cache/debox-kit` (`%LOCALAPPDATA%\debox-kit\cache` on Windows, or `DEBOX_KIT_CACHE`).
  The uv download is checked against a SHA-256 pinned in `kit`, and each wheel against the
  hash in its resolved requirements.
- Every tool runs on Python 3.12 only (`requires-python = ">=3.12,<3.13"`), and each
  dependency is capped below its next major release, so a new major cannot break a fetch.
- `run.sh` and `run.cmd` work from any folder, a path with spaces, and a read-only folder (a
  share or a CD). In a read-only folder they keep the virtual environment in
  `~/.cache/debox-kit-run/` (`%LOCALAPPDATA%\debox-kit-run\` on Windows) instead.
- If `run.sh` says uv cannot run, the folder is probably mounted `noexec`: copy the bundle to
  your home folder. If `run.cmd` says the same on Windows, the zip was blocked as downloaded:
  unblock it (file Properties) before unzipping.
- ARM Linux and macOS targets are not built.

### Oracle Instant Client (`--with-client`)

Some Oracle setups need the driver's thick mode: databases older than 12.1, servers that
require native network encryption or checksumming, and accounts with 10G password verifiers.
`kit fetch oracle --mode package --with-client` adds Oracle Instant Client Basic Light (about
80 MB) in `instantclient/`. To use it, uncomment the two lines at the end of `.env`:

```
ORACLE_MODE=thick
ORACLE_CLIENT_LIB_DIR=./instantclient
```

`run.sh` puts the bundled client on `LD_LIBRARY_PATH`. Linux also needs the system library
`libaio` (package `libaio1`, or `libaio1t64` on Ubuntu 24.04, where `libaio.so.1t64` must be
linked to `libaio.so.1`). Instant Client is under Oracle's own licence, which `kit` shows the
first time it downloads it. The licence file is in the bundle.

### Proxies and mirrors

uv reads these from the environment, and the run wrappers pass the environment through:
`HTTPS_PROXY`, `UV_INDEX_URL` (an internal package mirror), `UV_PYTHON_INSTALL_MIRROR`,
`SSL_CERT_FILE` and `UV_SYSTEM_CERTS` (use the system's certificate store, for TLS inspection
proxies; older uv versions call it `UV_NATIVE_TLS`). The same variables work when `kit` builds bundles.

## Settings are never shipped filled in

`kit fetch` refuses to build if a tool's `.env` has anything other than empty values or
`<placeholders>`, so real credentials cannot end up in a zip or in Git. Try a tool in an
unzipped copy, never by editing the files under `toolkit/tools/`. Each zip records the commit
it was built from in its archive comment (`unzip -z`), and `kit fetch` warns when the tool has
uncommitted changes.

## Tools

| Tool | Checks | Also covers |
|---|---|---|
| `oracle` | login, `select 1 from dual`, account info, roles and privileges | Autonomous DB (wallet), RAC (multi-host DSN) |
| `postgres` | login, `select 1`, session info, role attributes, database, schema and table privileges | CockroachDB, YugabyteDB, Greenplum, TimescaleDB, AlloyDB, Aurora |
| `mysql` | login, `select 1`, account info, `SHOW GRANTS`, visible databases | MariaDB, Percona, TiDB, SingleStore, Aurora MySQL |
| `mssql` | login, `select 1`, login info, server and database roles, `fn_my_permissions` | Azure SQL, Managed Instance, Synapse, Fabric warehouse |
| `sqlite` | opens the file read-only, `select 1`, pragmas, file access rights | |
| `duckdb` | opens the file read-only, `select 1`, databases, extensions | MotherDuck (`md:` paths) |
| `db2` | login, `select 1 from sysibm.sysdummy1`, server and session info, authorities | Db2 LUW, Db2 on Cloud, Db2 Warehouse |
| `snowflake` | login (password, key pair, OAuth, PAT), `select 1`, session context, role grants | |
| `clickhouse` | HTTP(S) login, `select 1`, server info, current grants | ClickHouse Cloud |
| `trino` | login (none, password, JWT), `select 1`, catalog, schema, roles, visible catalogs | Starburst |
| `presto` | login (none, password), `select 1`, visible catalogs | PrestoDB servers (Ahana, Amazon EMR) |
| `hana` | login, `select 1 from dummy`, session info, granted roles and privileges | HANA Cloud |
| `teradata` | login (TD2, LDAP), `select 1`, session info, role and database rights | Vantage |
| `redshift` | login (password, IAM), `select 1`, session info, database and schema privileges | Redshift Serverless |
| `databricks` | login (PAT, OAuth M2M), `select 1`, catalog, schema, visible catalogs | Databricks SQL warehouses, clusters |
| `hiveserver2` | login (NOSASL, NONE, PLAIN, LDAP, Kerberos, JWT), `select 1`, databases | Hive, Impala, Spark Thrift Server, Kyuubi |
| `bigquery` | service account or ADC login, `select 1`, datasets, IAM permissions on the project | |
| `vertica` | login, `select 1`, session info, granted roles and privileges | |
| `mongodb` | login, `ping`, server facts, topology, user roles and privileges, databases | Atlas (`mongodb+srv://`), replica sets, mongos, Cosmos DB for MongoDB, DocumentDB |
| `cassandra` | CQL login, `system.local`, cluster facts, roles, permissions, keyspaces | ScyllaDB, DSE, Astra (secure connect bundle), Amazon Keyspaces |
| `elasticsearch` | REST login (basic, API key, bearer), cluster health, user, roles, cluster privileges, indices | OpenSearch, Elastic Cloud (Cloud ID), Amazon OpenSearch (basic auth) |
| `neo4j` | Bolt login (password, token), `RETURN 1`, components, user, roles, privileges, databases | clusters, Aura |
| `couchbase` | SDK login, service ping, bucket read, `SELECT 1`, roles, buckets | Capella |
| `dynamodb` | AWS keys, profile or default chain, `ListTables`, identity, table, limits | DynamoDB Local |
| `cosmosdb` | account key or Entra ID, databases, `SELECT VALUE 1` on a container, account facts | NoSQL API (use `mongodb` or `cassandra` for those APIs) |
| `influxdb` | ping, login, organizations, buckets or databases, `SELECT 1` on 3.x | InfluxDB 1.x, 2.x, Cloud, 3.x Core / Enterprise |
| `sftp` | host key (known_hosts or fingerprint), password, key file or keyboard-interactive login, folder listing, optional write test | |
| `ftp` | explicit or implicit FTPS (or plain FTP), login, data-connection listing, features, optional write test | |
| `smb` | SMB 2/3 login (NTLM, Kerberos), share and folder listing, dialect, signing, encryption, optional write test | Samba, NAS, Azure Files |
| `s3` | keys, profile or default chain, bucket open and listing (or buckets), region, versioning, optional write test | MinIO, Ceph RGW, Cloudflare R2, Wasabi, SeaweedFS |
| `azureblob` | connection string, key, SAS or Entra ID, container listing (or containers), account facts, optional write test | ADLS Gen2, Azurite |
| `gcs` | service account key or ADC, bucket listing (or buckets), object permissions, optional write test | fake-gcs-server |
| `webhdfs` | active NameNode, home folder, status and listing, access checks, optional write test through the DataNodes | HttpFS, Apache Knox |
| `smtp` | STARTTLS, SSL or plain, login (auto, PLAIN, LOGIN, XOAUTH2), server extensions, optional envelope check or test message | Microsoft 365, Gmail, Postfix, Exchange |
| `imap` | SSL or STARTTLS, login or XOAUTH2, read-only folder open, folders, quota, rights | Microsoft 365, Gmail, Dovecot |
| `ldap` | LDAPS or StartTLS, simple, NTLM or anonymous bind, who-am-i, base DN, server facts, your groups | Active Directory, OpenLDAP, FreeIPA |
| `httpapi` | any HTTP(S) URL with none, basic, digest, bearer, API key, OAuth 2 (client credentials, password), NTLM, Kerberos, AWS SigV4 or mutual TLS; status, certificate, allowed methods | REST, GraphQL and SOAP endpoints, API gateways |
| `exchange` | EWS (NTLM, basic, OAuth) or Microsoft Graph login, read-only inbox, folders, token roles | Exchange Server (OWA hosts), Exchange Online |
| `grpc` | TLS, mutual TLS or plaintext channel, bearer token or metadata, standard health check, services through reflection | |
| `kafka` | plain, TLS or SASL (PLAIN, SCRAM, OAuth, Kerberos) login, metadata, every advertised broker reachable, topic offsets, allowed operations, ACLs, optional write test | Confluent Cloud, Azure Event Hubs, Redpanda, Amazon MSK (SCRAM, mutual TLS) |
| `rabbitmq` | AMQP login (password or certificate, TLS), virtual host, queue counts, tags and permissions from the management API, optional write test | Amazon MQ for RabbitMQ, CloudAMQP |
| `activemq` | STOMP login (TLS), broker facts, optional send and receive test | ActiveMQ Classic, Artemis, Amazon MQ for ActiveMQ |
| `mqtt` | TCP or WebSockets, TLS or mutual TLS, CONNACK reason, subscribe rights, broker facts, optional publish test | Mosquitto, EMQX, HiveMQ, AWS IoT Core, Azure IoT Hub and Event Grid |
| `nats` | TLS; user, token, NKey or .creds login; round trip, server facts, JetStream account, subject rights, optional publish test | Synadia Cloud |
| `pulsar` | TLS; token, OAuth 2, basic or certificate login; topic lookup, admin API facts and permissions, optional write test | StreamNative Cloud |
| `redis` | single server, cluster or Sentinel, TLS, password or ACL login, `PING`, server facts, ACL rules, optional write test | Valkey, KeyDB, Dragonfly, Azure Cache, ElastiCache, MemoryDB |
| `memcached` | one or more servers, TLS and login optional, stats, memory, hit rate, optional write test | ElastiCache for Memcached |
| `zookeeper` | ensemble session (TLS, digest or SASL), znode read, children and ACL, server version and mode, optional ephemeral write test | |
| `spark` | standalone master, history server or Livy REST API (none, basic, bearer or Kerberos login); workers, cores, applications, sessions; optional Livy session test | Spark on YARN (history server), Apache Knox, Amazon EMR (Livy) |
| `sparkconnect` | Spark Connect (`sc://`) with TLS, token and headers; `SELECT 1`, catalog and database, visible catalogs and databases | Databricks Connect endpoints, Spark 4 servers |
| `flink` | JobManager REST API (TLS, mutual TLS, basic or bearer); version, task managers, free slots, jobs; SQL Gateway, optional `SELECT 1` | Flink on YARN or Kubernetes |

Every tool behaves the same way:

```sh
uv run <tool>.py            # settings, network pre-check, login, one trivial probe
uv run <tool>.py --info     # plus identity and server facts
uv run <tool>.py --perms    # plus what the account may do
uv run <tool>.py --all      # both
uv run <tool>.py --json     # the same as JSON on stdout
uv run <tool>.py --env other.env
uv run <tool>.py --ask      # prompt for empty passwords and tokens instead of storing them
uv run <tool>.py --timeout 5 --deadline 60   # per-connection and whole-run limits
uv run <tool>.py --strict   # exit 1 when an info or permission probe errors
uv run <tool>.py --quiet    # one line on success
uv run <tool>.py --self-test   # only check that the drivers load: no settings, no network
uv run <tool>.py --version  # how this copy was built
```

`SHOW_INFO=1` and `SHOW_PERMISSIONS=1` in `.env` act like `--info` and `--perms`. Probes the
account may not run print "not visible" and do not fail the run. Passwords and tokens are never
printed, and are scrubbed from driver errors. Relative paths in `.env` are relative to the
script's folder. Checks are read-only by default. Tools that can test writing (a file, a
message, a key) do it only when you set their `*_WRITE_TEST=1` or `*_SEND_TEST=1` key, and
they delete what they wrote; a failed delete is reported with the name of what was left.
Tools that would send a password unencrypted (plain SMTP, IMAP, LDAP or FTP) refuse with
`PLAIN_PASSWORD` unless you set `*_ALLOW_PLAIN=1`.

The network pre-check honours `HTTPS_PROXY` and `NO_PROXY` for HTTP-based tools, and for HTTPS
it warns when the server's certificate expires within 30 days. `--json` output carries
`schema_version`, the tool, its build, `duration_ms`, and `failed_after` (the last step that
worked) next to the steps, info, permissions, warnings and error.

| Exit | Meaning |
|---|---|
| 0 | ok (warnings allowed) |
| 1 | network or other failure (refused, timed out, DNS, server busy) |
| 2 | invalid settings (placeholders left, unknown database, TLS mismatch, bad file) |
| 3 | login or permission (wrong password, locked account, host not allowed) |
| 4 | driver problem, or a feature the driver cannot do |
| 130 | interrupted (Ctrl-C); a `--deadline` that runs out exits 1 with `DEADLINE` |

Each error prints a hint that names the `.env` key to change. Settings with several hosts
(`db1,db2:5433`) are pre-checked one by one; the check passes when one answers.

### Oracle notes

| Code | Exit | |
|---|---|---|
| ORA-28002 | 0 | password expires soon (warning) |
| ORA-12541, ORA-12170, DPY-6005 | 1 | no listener, timeout |
| ORA-12514, ORA-12505, ORA-12154 | 2 | wrong service, SID or alias |
| ORA-01017, ORA-28000, ORA-28001, ORA-01045 | 3 | login, locked, expired, no CREATE SESSION |
| DPY-3010, DPY-3001, DPY-3015, DPI-1047 | 4 | needs thick mode or Instant Client |

### Driver versions in package mode

Package bundles resolve each dependency to its newest release that ships a wheel for the
target (manylinux2014 for Linux, so glibc 2.17 still works). A few projects stopped publishing
those wheels, so a Linux package can carry an older driver than slim mode would (for example
pymssql 2.3, duckdb 1.2). A dependency with no wheel at all is built on the fetching machine
only if it is pure Python; otherwise the fetch fails and names it. A tool whose native driver
has no manylinux2014 wheel at all sets `glibc = "2.28"` (or another floor) in `[tool.kit]`,
and its Linux package uses wheels for that glibc.

## Utilities

Utilities live in [`utils/`](utils/README.md) and ship the same way (`kit fetch <name>`), but
they are quick fixes rather than connection checks: a port listener, a file peek, a JWT
decoder. Each has a shape: **oneshot** (input in, result out), **check** (connect and report)
or **server** (runs until Ctrl-C or `--duration S`). They share `--json`, `--quiet`, `--env`,
`--self-test` and `--version`, the exit codes 0 ok, 1 failure, 2 invalid settings or input,
3 refused, 4 dependency problem, and secret scrubbing. `kit list --kind utility` lists them;
`kit fetch --all` builds tools and utilities (`--kind` narrows it).

| Utility | What it does | Shape |
|---|---|---|
| `certgen` | Make a key plus a self-signed certificate, a CSR, a local CA or a certificate signed by it. | oneshot |
| `jwtdecode` | Decode a JWT: header, claims, expiry in local time, and the signature when a key is given. | oneshot |
| `listener` | Answer telnet, nc, UDP and HTTP calls on chosen ports and log who connected. | server |
| `oracleunwrap` | Turn wrapped PL/SQL (10g and later) back into source, from files or ALL_SOURCE. | oneshot |
| `peek` | Show the schema, row count, empty values and first rows of a CSV, Parquet, JSON or Excel file. | oneshot |
| `sysinfo` | Print OS, CPU, memory, disks, network, Python, Java, ODBC, Oracle client, proxy and CA facts. | oneshot |
| `tlsinspect` | Show protocols, cipher, certificate chain, trust, name match and expiry of TLS endpoints. | check |
| `uuidulid` | Generate UUIDs of every version (1-8, nil, max) and ULIDs, and decode their version and time. | oneshot |

## Adding a tool

See [`tools/README.md`](tools/README.md) for the folder contract, a step-by-step guide, the
checks to run and what CI does with a new tool.
