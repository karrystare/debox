# debox-kit: the instant toolkit

Small, self-contained scripts that answer one question about one system: "can I reach it,
log in, and what can my account do?". The tools cover:

- **Databases:** relational, warehouse, query-engine, NoSQL, search, graph and time-series
  (PostgreSQL, MySQL, SQL Server, Oracle, Snowflake, BigQuery, MongoDB, Cassandra and more).
- **Files:** SFTP, FTP/FTPS, SMB, S3, Azure Blob, Google Cloud Storage and WebHDFS.
- **Mail and directory:** SMTP, IMAP, Exchange (EWS or Microsoft Graph) and LDAP.
- **APIs:** any HTTP(S) endpoint and gRPC.
- **Messaging:** Kafka, RabbitMQ, ActiveMQ, MQTT, NATS and Pulsar.
- **Caches and coordination:** Redis, Memcached and ZooKeeper.
- **Compute:** Spark (standalone, history server, Livy), Spark Connect and Flink.

The full list is in [Tools](#tools). Each tool is one folder with three files and a README:

```
postgres/
  .env            settings, with placeholders
  postgres.py     the script
  pyproject.toml  its dependencies, plus [tool.kit] metadata
  README.md       how to use it, what to expect, troubleshooting and FAQ
```

`kit` lists, shows, fetches and verifies them as ready-to-copy zips. It needs nothing from
debox. debox offers the same commands as `debox toolkit list|show|fetch|verify|cache|doctor`,
which go through its dispatcher.

Where to read next:

- `tools/<tool>/README.md`: everything about one tool, for the person running it.
- [`tools/README.md`](tools/README.md): what a tool is, how to add, check and ship one.
- [`template/README.md`](template/README.md): the shared code block and the generators.

## Quick start

From the repository:

```sh
uv run --project toolkit kit list                  # every tool, with its engine and summary
uv run --project toolkit kit list --tag messaging  # filter by tag (database, files, mail,
                                                   # directory, api, messaging, cache,
                                                   # coordination, compute) or --engine
uv run --project toolkit kit show <tool>           # settings, run commands, files
uv run --project toolkit kit show sftp --file .env # print one of the tool's files
uv run --project toolkit kit fetch <tool>          # writes ./dist/<tool>-slim.zip
uv run --project toolkit kit fetch postgres kafka s3 --mode package --target linux
uv run --project toolkit kit fetch --all --mode box --target windows
uv run --project toolkit kit verify dist/postgres-slim.zip
uv run --project toolkit kit doctor                # uv, cache, and whether the download hosts answer
uv run --project toolkit kit cache list            # what is cached, and how big
uv run --project toolkit kit cache clean --what wheels
```

`kit fetch` takes one or more tool names, or `--all`. It writes to `./dist` (`--out` picks
another folder) and refuses to replace an existing zip unless you pass `--force`. Zips are
named by mode and target:

| Mode | Zip |
|---|---|
| slim | `<tool>-slim.zip` |
| box | `<tool>-box-linux.zip`, `<tool>-box-windows.zip` |
| package | `<tool>-package-linux.zip`, `<tool>-package-windows.zip` |

With several names (or `--all`) it prints one line per tool and exits 1 if any failed. Each
zip gets a `<zip>.sha256` file next to it. `kit verify` checks a zip against that checksum,
refuses one with filled-in settings, and says when the tool has changed in the checkout since
the zip was built. `kit --json <command>` prints the result as JSON, and `kit doctor
--offline` skips the network checks.

Or install `kit` once and use it from any folder:

```sh
uv tool install ./toolkit
kit fetch <tool>
```

Inside a debox checkout, `kit` uses that checkout's `toolkit/tools/`. Anywhere else, it uses
the copy installed with it. `kit list` says which one, and `--tools-dir` picks a folder.

Then copy the zip to the machine, unzip it, fill in `.env` and run it. Each bundle records
how it was built in `[tool.kit.build]` of its `pyproject.toml` (commit, mode, target), which
`<tool>.py --version` prints.

## Modes

| Mode | `kit fetch <tool> ...` | The machine needs | Run with |
|---|---|---|---|
| slim (default) | | Python 3.12+, uv, internet | `uv run <tool>.py` |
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

### Extras for one tool

`--with-client` (package mode only) adds Oracle Instant Client to the `oracle` tool, for the
setups that need the driver's thick mode. Any other tool, or another mode, refuses it. See
[`tools/oracle/README.md`](tools/oracle/README.md) for when you need it, how to turn it on and
what Linux needs. `kit cache clean --what instantclient` removes the cached download.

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

### Databases

| Tool | Checks | Also covers |
|---|---|---|
| `postgres` | login, `select 1`, session info, role attributes, database, schema and table privileges | CockroachDB, YugabyteDB, Greenplum, TimescaleDB, AlloyDB, Aurora |
| `mysql` | login, `select 1`, account info, `SHOW GRANTS`, visible databases | MariaDB, Percona, TiDB, SingleStore, Aurora MySQL |
| `mssql` | login, `select 1`, login info, server and database roles, `fn_my_permissions` | Azure SQL, Managed Instance, Synapse, Fabric warehouse |
| `oracle` | login, `select 1 from dual`, account info, roles and privileges | Autonomous DB (wallet), RAC (multi-host DSN) |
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

### Files

| Tool | Checks | Also covers |
|---|---|---|
| `sftp` | host key (known_hosts or fingerprint), password, key file or keyboard-interactive login, folder listing, optional write test | |
| `ftp` | explicit or implicit FTPS (or plain FTP), login, data-connection listing, features, optional write test | |
| `smb` | SMB 2/3 login (NTLM, Kerberos), share and folder listing, dialect, signing, encryption, optional write test | Samba, NAS, Azure Files |
| `s3` | keys, profile or default chain, bucket open and listing (or buckets), region, versioning, optional write test | MinIO, Ceph RGW, Cloudflare R2, Wasabi, SeaweedFS |
| `azureblob` | connection string, key, SAS or Entra ID, container listing (or containers), account facts, optional write test | ADLS Gen2, Azurite |
| `gcs` | service account key or ADC, bucket listing (or buckets), object permissions, optional write test | fake-gcs-server |
| `webhdfs` | active NameNode, home folder, status and listing, access checks, optional write test through the DataNodes | HttpFS, Apache Knox |

### Mail and directory

| Tool | Checks | Also covers |
|---|---|---|
| `smtp` | STARTTLS, SSL or plain, login (auto, PLAIN, LOGIN, XOAUTH2), server extensions, optional envelope check or test message | Microsoft 365, Gmail, Postfix, Exchange |
| `imap` | SSL or STARTTLS, login or XOAUTH2, read-only folder open, folders, quota, rights | Microsoft 365, Gmail, Dovecot |
| `exchange` | EWS (NTLM, basic, OAuth) or Microsoft Graph login, read-only inbox, folders, token roles | Exchange Server (OWA hosts), Exchange Online |
| `ldap` | LDAPS or StartTLS, simple, NTLM or anonymous bind, who-am-i, base DN, server facts, your groups | Active Directory, OpenLDAP, FreeIPA |

### APIs

| Tool | Checks | Also covers |
|---|---|---|
| `httpapi` | any HTTP(S) URL with none, basic, digest, bearer, API key, OAuth 2 (client credentials, password), NTLM, Kerberos, AWS SigV4 or mutual TLS; status, certificate, allowed methods | REST, GraphQL and SOAP endpoints, API gateways |
| `grpc` | TLS, mutual TLS or plaintext channel, bearer token or metadata, standard health check, services through reflection | |

### Messaging

| Tool | Checks | Also covers |
|---|---|---|
| `kafka` | plain, TLS or SASL (PLAIN, SCRAM, OAuth, Kerberos) login, metadata, every advertised broker reachable, topic offsets, allowed operations, ACLs, optional write test | Confluent Cloud, Azure Event Hubs, Redpanda, Amazon MSK (SCRAM, mutual TLS) |
| `rabbitmq` | AMQP login (password or certificate, TLS), virtual host, queue counts, tags and permissions from the management API, optional write test | Amazon MQ for RabbitMQ, CloudAMQP |
| `activemq` | STOMP login (TLS), broker facts, optional send and receive test | ActiveMQ Classic, Artemis, Amazon MQ for ActiveMQ |
| `mqtt` | TCP or WebSockets, TLS or mutual TLS, CONNACK reason, subscribe rights, broker facts, optional publish test | Mosquitto, EMQX, HiveMQ, AWS IoT Core, Azure IoT Hub and Event Grid |
| `nats` | TLS; user, token, NKey or .creds login; round trip, server facts, JetStream account, subject rights, optional publish test | Synadia Cloud |
| `pulsar` | TLS; token, OAuth 2, basic or certificate login; topic lookup, admin API facts and permissions, optional write test | StreamNative Cloud |

### Caches and coordination

| Tool | Checks | Also covers |
|---|---|---|
| `redis` | single server, cluster or Sentinel, TLS, password or ACL login, `PING`, server facts, ACL rules, optional write test | Valkey, KeyDB, Dragonfly, Azure Cache, ElastiCache, MemoryDB |
| `memcached` | one or more servers, TLS and login optional, stats, memory, hit rate, optional write test | ElastiCache for Memcached |
| `zookeeper` | ensemble session (TLS, digest or SASL), znode read, children and ACL, server version and mode, optional ephemeral write test | |

### Compute

| Tool | Checks | Also covers |
|---|---|---|
| `spark` | standalone master, history server or Livy REST API (none, basic, bearer or Kerberos login); workers, cores, applications, sessions; optional Livy session test | Spark on YARN (history server), Apache Knox, Amazon EMR (Livy) |
| `sparkconnect` | Spark Connect (`sc://`) with TLS, token and headers; `SELECT 1`, catalog and database, visible catalogs and databases | Databricks Connect endpoints, Spark 4 servers |
| `flink` | JobManager REST API (TLS, mutual TLS, basic or bearer); version, task managers, free slots, jobs; SQL Gateway, optional `SELECT 1` | Flink on YARN or Kubernetes |

## How every tool behaves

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

Each tool's README lists the driver error codes it recognises, with the exit code and what
to do.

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
| `airflowstatus` | Scheduler health, DAG import errors, and recent failed DAG runs with their failed tasks, on Airflow 2 or 3. Read-only. | check |
| `avrodecode` | Decode Confluent-framed Avro or Protobuf bytes, or an Avro container file, to JSON with a schema file or the registry. | oneshot |
| `backfillplan` | Turns a date range into partition or batch windows: a list, CSV, or a bash, PowerShell or cmd script. | oneshot |
| `bucketaudit` | Public access, encryption, versioning, lifecycle, ownership and logging per S3 bucket, with a verdict. Read-only. | check |
| `bulkrename` | Renames many files by a pattern, a template or a CSV map, with a preview first, collision checks and an undo map. | oneshot |
| `certexpiry` | List the certificates of TLS endpoints and certificate files or folders that expire within N days, or already have. | check |
| `certgen` | Make a key plus a self-signed certificate, a CSR, a local CA or a certificate signed by it. | oneshot |
| `charsetcheck` | Database and client character sets, and a Vietnamese text round trip to catch mojibake. | check |
| `convert` | Convert between CSV, Parquet, JSON, JSONL, Excel and Arrow, with the format taken from the file names. | oneshot |
| `costpeek` | Cloud spend for a period from AWS Cost Explorer, Azure Cost Management or the GCP billing export, split by service, account, region or tag, with a month-end estimate and a budget check. Read-only. | oneshot |
| `cronexplain` | A cron string in words and its next run times in your time zone, with daylight-saving gaps named. | oneshot |
| `csvdoctor` | Detect a CSV's encoding, BOM, delimiter and quoting, list broken rows, and write a repaired UTF-8 copy. | oneshot |
| `curlconvert` | Turns a curl command into Python requests code, and a requests call back into curl, keeping secrets out of the generated code. | oneshot |
| `dataprofile` | Per-column statistics for CSV, Parquet, JSON or Excel: nulls, distinct counts, min/max, top values and pattern shapes like 999-AAA. | oneshot |
| `dbspace` | Largest tables and indexes, and tablespace, file or database use, with a fill limit. | check |
| `ddldump` | Export the DDL of tables, views, routines, triggers, sequences and grants of a schema to files. | check |
| `dedupe` | Find duplicate rows by key or fuzzy match and write keep and drop lists. | oneshot |
| `diffdata` | Compare two CSV, Parquet or JSON files by key: added, removed and changed rows, with the changed columns named. | oneshot |
| `diffdir` | Compares two folders by content hash: files missing on one side, extra on the other, and changed, with optional ignore patterns and a quick size-only mode. | oneshot |
| `diskhog` | Largest folders and files under a path, with growth since a saved snapshot when run twice. | oneshot |
| `dnscheck` | Look up A, AAAA, CNAME, MX, TXT, SRV and PTR records and compare this machine's resolver with named DNS servers to spot split-horizon DNS. | check |
| `encode` | Base64, Base32, Base58, Base85, hex, URL, HTML and gzip encode or decode, numbers between bases, and HTTP Basic auth headers, for text, files or stdin. | oneshot |
| `envaudit` | Environment variables with secrets hidden, plus PATH problems: missing folders, duplicates and commands shadowed by an earlier folder. | oneshot |
| `envdiff` | Compares two .env, properties, YAML, JSON or TOML files key by key (nested keys flattened) with values hidden: missing, extra and changed keys. | oneshot |
| `epoch` | Converts timestamps between epoch seconds, millis, micros or nanos, ISO 8601 and local or any time zone, guessing the unit from the size. | oneshot |
| `errorgroup` | Groups similar error lines into patterns, with counts, first and last seen and one full example each, so a thousand stack traces become a short list. | oneshot |
| `excelcompare` | Finds cell-by-cell differences between two workbooks and writes a copy of the new one with changed, added and removed cells highlighted and the old values in comments. | oneshot |
| `excelmerge` | Merges workbooks into one, as separate sheets or stacked rows matched by header, and splits a workbook by sheet or by a column value into sheets or files. | oneshot |
| `explain` | Execution plan of a query from any supported database in one readable form, with full scans flagged. | check |
| `fakedata` | Realistic test rows for a schema, Vietnamese or English: names, addresses, phones, emails, CCCD and tax codes that pass their checks, numbers, dates and choices, to CSV, JSON lines, JSON or SQL inserts. | oneshot |
| `filecrypt` | Encrypt or decrypt a file with a passphrase (AES-256-GCM, scrypt) to send it over chat or email. | oneshot |
| `fileql` | Run a SQL query over the CSV, Parquet, JSON and Excel files in a folder (each file is a view) and print or save the result. | oneshot |
| `fileshare` | Serves a folder over HTTP on the LAN behind a password made fresh each run, read-only unless --upload, hiding dotfiles and refusing paths outside the folder. | server |
| `filewatch` | Alerts on Slack, Teams, Telegram, email or a webhook when an expected file has not landed by a deadline, or when a folder stops changing, and again when it recovers. | server |
| `firewallmatrix` | Test every host and port row of a firewall request CSV from this machine and write a pass/fail CSV for the network team. | check |
| `fixedwidth` | Turn a fixed-width mainframe or core-banking extract into CSV or Parquet from a layout file, with a rejects file. | oneshot |
| `freeport` | Finds a free local TCP or UDP port, checks whether given ports are taken, or lists the free ones in a range. | oneshot |
| `gitstats` | Commits per author and churn (lines added and removed) per file and folder over a date range, from git log, merges left out. | oneshot |
| `grantdiff` | Compare the grants of two users or roles, on one database or two. | check |
| `graphqltry` | Introspects a GraphQL endpoint to list its queries, mutations and their arguments, and runs a query with variables and your token. | check |
| `harreplay` | Replays a request saved from the browser's network tab (a HAR file), optionally against another host, and compares the status and size with the recording. | check |
| `hashverify` | Write a SHA-256 (or MD5, SHA-1, SHA-512) manifest for a folder, check files against one, or hash a single file. | oneshot |
| `heartbeat` | Proves a host or job is alive: on an interval it rewrites a heartbeat file, pings a URL (healthchecks.io, Uptime Kuma push, any webhook) or updates a SQLite row. | server |
| `httpbench` | A small load test: N requests at a set concurrency, with p50, p95 and p99 latency, requests per second, status counts and errors, and optional pass limits. | check |
| `httptrace` | Make one HTTP(S) request and time each step (DNS, connect, proxy, TLS, first byte, download), following redirects, with headers shown and proxies honoured. | check |
| `iamwhoami` | Who your credentials are on AWS, Azure and GCP (account, role, tenant, project) and a few read-only permission probes. | check |
| `imageshrink` | Resizes and recompresses the images in a folder for email or the web, turns them upright and strips EXIF data such as GPS location, writing copies unless told otherwise. | oneshot |
| `invalidobjects` | Oracle invalid objects with their compile errors, and a recompile script. | check |
| `javacheck` | Installed JDKs and JREs, JAVA_HOME and the PATH java, and the truststore: certificate count, expired or expiring CAs, and whether your CA is in it. | oneshot |
| `jobnotify` | Wraps any command and sends Slack, Teams, Telegram, email or webhook a message when it fails (or always), with its exit code, run time and the tail of its output. | oneshot |
| `jsonflatten` | Flatten nested JSON or JSON Lines into a CSV table, with arrays exploded into rows. | oneshot |
| `jsonyaml` | Converts between JSON, YAML and TOML, validates a file (with the line of the first error), and pretty-prints or compacts it. | oneshot |
| `jwtdecode` | Decode a JWT: header, claims, expiry in local time, and the signature when a key is given. | oneshot |
| `k8speek` | Pods that are not ready, crash-looping or restarting, deployments short of replicas, unhealthy nodes and recent warning events, in one namespace or all. Read-only. | check |
| `kafkalag` | Consumer group lag per partition, who owns each partition, and a threshold to fail on. Read-only. | check |
| `kafkaproduce` | Send test messages from a file or the command line, with keys, headers and partition, confirmed by the brokers. | check |
| `kafkatail` | Print messages from a Kafka topic from an offset, a time or the last N, filtered, with JSON and Schema Registry Avro decoded. Read-only. | check |
| `kafkatopics` | Topic partitions, replication, retention and key configs, with offline, under-replicated and leader-skew checks. Read-only. | check |
| `kerberoscheck` | Find the realm's KDCs, check port 88, kinit with a keytab into a private cache, show ticket expiry and look up SPNs. | check |
| `keystore` | Inspect and convert PEM, DER, PFX/P12 and Java JKS keystores: list aliases and expiry, convert between formats, and build a truststore from a chain. | oneshot |
| `limits` | ulimits, open files per process against their limit, and inotify, file handle and ephemeral port limits with how much is in use. | oneshot |
| `linkcheck` | Crawls a site to a set depth and lists broken links (with the page they are on) and slow pages, staying on the start host and honouring robots.txt. | check |
| `listener` | Answer telnet, nc, UDP and HTTP calls on chosen ports and log who connected. | server |
| `llmping` | Checks an LLM API endpoint and key (OpenAI-compatible, Anthropic or Azure OpenAI): reachability, the model list, and one tiny call, with plain reasons for 401, 403, 404 and 429. | check |
| `loadtable` | Bulk loads a CSV, Parquet or JSON lines file into a table on Oracle, PostgreSQL, MySQL, SQL Server or SQLite, in batches inside one transaction, creating the table from the file's types if asked. | check |
| `loggrep` | Filters big logs by time window, level and regex, gzip, bz2 and xz included, keeping stack traces with the line they belong to. | oneshot |
| `mailsend` | Sends a real test email, with attachments, through SMTP or Microsoft Graph, to prove a mail setup works end to end. | check |
| `masker` | Copies a table with personal data masked: consistent tokens, deterministic fake names, phones, emails and CCCDs, partial masks, date shifts and number noise, to another database table or a CSV or JSON lines file. | check |
| `mockapi` | Serves JSON fixtures from a folder as a fake REST API, with wildcard path segments, per-method files, delays and an error rate. | server |
| `netpath` | Ping, traceroute, path MTU, jitter and TCP connect times between this box and a target. | check |
| `notify` | Sends one message to Slack, Teams, Telegram, email or a webhook from a shell script or a scheduler; one failing channel does not stop the others. | oneshot |
| `ntpcheck` | Clock skew of this box against NTP servers; warns before Kerberos and TLS start failing. | check |
| `numwords` | Reads numbers out in Vietnamese words for invoices and contracts (một triệu hai trăm nghìn đồng), with lẻ or linh, nghìn or ngàn, decimals and negative numbers. | oneshot |
| `oauthtoken` | Get a token by client credentials, password or device flow and show its claims and expiry (never the token unless asked). | check |
| `objectfind` | Finds objects under a bucket prefix by name pattern, date range, size and storage class. Read-only. | check |
| `openapitry` | Lists the endpoints in an OpenAPI or Swagger spec (file or URL, JSON or YAML) and calls one with your token, path and query values and a body. | check |
| `oracleunwrap` | Turn wrapped PL/SQL (10g and later) back into source, from files or ALL_SOURCE. | oneshot |
| `parquetmeta` | Row groups, column stats, codecs and encodings of Parquet files; flags tiny files, skew and missing stats. | oneshot |
| `passgen` | Passwords, passphrases, API keys or hex secrets with chosen rules, from the system's secure random source. | oneshot |
| `pdftools` | Merges, splits, picks and rotates PDF pages, and extracts the text or the tables (to CSV or Excel), including password-protected files. | oneshot |
| `peek` | Show the schema, row count, empty values and first rows of a CSV, Parquet, JSON or Excel file. | oneshot |
| `piiscan` | Flag columns that look like e-mails, Vietnamese phone, CCCD/CMND or tax numbers, or payment cards, with masked examples. | oneshot |
| `portscan` | Check many host:port pairs in parallel and say which are open, refused or filtered. | check |
| `portwho` | Shows which process holds a TCP or UDP port (or every listening port): PID, name, user, start time and command line, with secrets in the command line hidden. | oneshot |
| `presign` | Makes a time-limited download or upload link for one object in S3, Google Cloud Storage or Azure Blob, and tries the download link before it hands it over. | oneshot |
| `procwatch` | Samples CPU, memory, threads and open files of one or more processes every few seconds into a CSV, until they exit or you stop it. | server |
| `proxycheck` | Show which proxy a URL takes (HTTP_PROXY, NO_PROXY), try it direct and through the proxy, and print the egress IP of each path. | check |
| `pythoncheck` | Pythons on the machine, pip and uv index and certificate settings, and whether each Python's certifi bundle trusts your corporate CA. | oneshot |
| `qr` | Makes QR codes from text, a URL, Wi-Fi details or a contact card, as PNG, SVG or in the terminal. | oneshot |
| `queuedepth` | Messages waiting, in flight and consumers per queue on RabbitMQ, ActiveMQ Classic, Artemis or Amazon SQS, with thresholds to fail on. Read-only. | check |
| `regextest` | Tests a regular expression against sample lines and shows each match with its numbered and named groups, positions, and an optional replacement preview. | oneshot |
| `registrycheck` | An image's digest, platforms, size and tags in a container registry (Docker Hub, GHCR, ECR, ACR, Harbor ...), and whether you can pull it. Read-only. | check |
| `render` | Renders a Jinja template with values from a .env file, --set or a CSV (one output file per row), in a sandbox that fails on missing values. | oneshot |
| `retry` | Reruns a command with exponential backoff and jitter until it succeeds, a limit of attempts or time is hit, or it fails in a way you said not to retry. | oneshot |
| `rowcountcompare` | Row counts per table between a source and a target database, with the difference. | check |
| `s3du` | Size and object count per bucket and folder, with old versions and storage classes. Works with AWS and S3-compatible storage. Read-only. | check |
| `s3synccheck` | Compares a local folder with a bucket prefix by size and MD5 (multipart ETags too): missing, extra and different files. Read-only. | check |
| `samldecode` | Decode a SAML request or response (POST or Redirect binding, or a whole URL) and show issuer, audience, subject, attributes and validity window. | oneshot |
| `sample` | Random or stratified sample of a big CSV, Parquet, JSON or Excel file, repeatable with a seed. | oneshot |
| `schemadiff` | Compare two database schemas: missing tables and columns, type and nullability differences. | check |
| `schemainfer` | CREATE TABLE for Oracle, PostgreSQL, SQL Server, MySQL or Spark from a sample CSV, Parquet, JSON or Excel file. | oneshot |
| `schemaregistry` | Subjects, versions and ids in a Confluent-compatible Schema Registry, and a compatibility check before you register. Read-only. | check |
| `secretscan` | Find keys, passwords and tokens in a folder or its git history, masked in the report. | oneshot |
| `seqcheck` | Sequences, identity and auto-increment columns close to their maximum value. | check |
| `sessiontop` | Active sessions, blockers and waiters, and the longest-running queries of a database. | check |
| `snapshot` | Collect host facts, network checks, environment variables (secrets hidden) and log tails into one scrubbed zip to attach to a ticket. | oneshot |
| `soapcall` | Lists the operations in a WSDL (services, endpoints, SOAP actions and inputs) and calls one with a generated or hand-written body, showing faults clearly. | check |
| `sparklog` | Summarises a Spark event log: slowest stages, skewed tasks, spill, shuffle sizes and failures. | oneshot |
| `splitfile` | Split a big CSV by rows, size or a column value, with the header in every part. | oneshot |
| `sqlformat` | Format and lint SQL files for any dialect: SELECT *, UPDATE or DELETE without WHERE, comma joins. | oneshot |
| `sqlrun` | Run a SQL script statement by statement with timings and results to CSV; rolls back unless told to commit. | check |
| `sqltranslate` | Translate SQL between dialects, e.g. Oracle to PostgreSQL or Spark, and list what it could not. | oneshot |
| `sshcheck` | SSH reachability, server banner, host key fingerprint, offered login methods and algorithms; optional login test. | check |
| `subset` | Copies a small, referentially consistent slice of a database: rows from a start table plus every parent they reference (and children if asked), into another database or a folder of CSVs in load order. | check |
| `sysinfo` | Print OS, CPU, memory, disks, network, Python, Java, ODBC, Oracle client, proxy and CA facts. | oneshot |
| `tablechecksum` | Hash tables on a source and a target database (Oracle, PostgreSQL, MySQL, SQL Server, SQLite) to prove a migration copied every row, and name the rows that differ. | check |
| `tcprelay` | Forward one local port to host:port and log every connection with bytes and duration, for bridging through a jump box. | server |
| `textclean` | Cleans text: strips control, invisible and odd space characters, trims lines and empty lines, and can change case, slugify, sort or dedupe lines, or reveal hidden characters. | oneshot |
| `timeline` | Merges several log files, in different formats and time zones, into one stream ordered by timestamp, each line tagged with its file. | oneshot |
| `tlsinspect` | Show protocols, cipher, certificate chain, trust, name match and expiry of TLS endpoints. | check |
| `tzconvert` | Shows a meeting time in several time zones at once, marks who is outside working hours, and finds the hours that suit everyone. | oneshot |
| `uptimewatch` | Checks URLs and TCP ports on an interval and sends Slack, Teams, Telegram, email or webhook a message when one goes down, and again when it is back. | server |
| `uuidulid` | Generate UUIDs of every version (1-8, nil, max) and ULIDs, and decode their version and time. | oneshot |
| `vietqr` | Makes a VietQR (NAPAS 247) payment code for a bank account, amount and message, as the payload text, a PNG or an SVG, and decodes and checks an existing VietQR payload. | oneshot |
| `vnid` | Validates and decodes Vietnamese identifiers in values or a CSV column: CCCD (province, gender, birth year), old CMND, tax codes (MST check digit), phone numbers (carrier), and bank account or card numbers. | oneshot |
| `vnlunar` | Converts between solar and Vietnamese lunar dates (leap months included), with can chi names, and lists a year's Tết, festivals and public holidays. | oneshot |
| `vntext` | Convert TCVN3 (ABC) and VNI legacy Vietnamese text to Unicode, normalise to NFC or NFD, and strip diacritics for search keys. | oneshot |
| `webhookcatch` | A local receiver that prints every request it gets (method, path, headers with secrets hidden, body) and can save each one as a JSON file. | server |
| `whichall` | Every copy of a command on PATH with its version and real location, marking the one that runs. | oneshot |
| `workdays` | Counts working days between dates, adds N working days to a date, or checks one day, using Vietnam's public holidays (Tết and Giỗ Tổ from the lunar calendar, compensatory days) plus your own days off and make-up days. | oneshot |
| `wsprobe` | Connect to a WebSocket URL (ws:// or wss://, through the proxy), send one message and print the reply with timings. | check |
| `xmltable` | Turn repeating XML elements into CSV rows with simple path rules, streaming so large files fit. | oneshot |

## Adding a tool

See [`tools/README.md`](tools/README.md) for the folder contract, a step-by-step guide, the
checks to run and what CI does with a new tool.
