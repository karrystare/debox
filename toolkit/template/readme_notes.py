"""Tool-specific notes that seed the "Tool notes and FAQ" part of each tool's README.md.

gen_readmes.py uses these only when a README has no notes block yet. After that the block in
README.md is the place to edit: regenerating keeps it.
"""

from __future__ import annotations

NOTES: dict[str, list[str]] = {
    "activemq": [
        "**Which protocol?** The check speaks STOMP (port 61613, or 61614 with TLS). The broker "
        "must have a STOMP acceptor/transport connector enabled; OpenWire (61616) and AMQP are "
        "not used.",
        "**Artemis vs Classic:** both answer STOMP. Artemis reports `server: ActiveMQ-Artemis/x`; "
        "Classic reports `ActiveMQ/x`.",
        "**Amazon MQ:** use the STOMP+SSL endpoint (`stomp+ssl://...:61614`) with "
        "`ACTIVEMQ_TLS=1`.",
        "**Write test:** with `ACTIVEMQ_WRITE_TEST=1` one message goes to a temporary queue and is "
        "read back. Naming `ACTIVEMQ_DESTINATION` sends to that queue instead, and the message "
        "stays there if the read times out.",
    ],
    "azureblob": [
        "**Which login wins?** A connection string first, then account key, then SAS, then Entra "
        "ID (client secret, or the default credential chain: Azure CLI, managed identity...).",
        "**SAS tokens** must allow `list` (container) or `list` on the service to list "
        "containers; a SAS scoped to one container cannot list the account.",
        "**ADLS Gen2:** use the `blob.core.windows.net` endpoint, not `dfs.core.windows.net`.",
        "**Azurite:** set `AZBLOB_CONNECTION_STRING=UseDevelopmentStorage=true` or the full "
        "emulator string.",
        "**Firewall:** a storage account with selected networks answers 403 "
        "`AuthorizationFailure` even with a valid key; the fix is on the account's networking "
        "page.",
    ],
    "bigquery": [
        "**Cost:** `SELECT 1` processes no bytes, so the check is free. Listing datasets and "
        "`testIamPermissions` are free metadata calls.",
        "**Credentials:** `BIGQUERY_CREDENTIALS` points at a service account JSON key. Empty uses "
        "Application Default Credentials (`gcloud auth application-default login`, workload "
        "identity, or the metadata server).",
        "**Location:** jobs run in the location of `BIGQUERY_LOCATION` (default: US/multi-region "
        "rules). A dataset in `europe-west1` needs that location for queries against it.",
        "**403 `bigquery.jobs.create`:** the identity needs BigQuery Job User on the project that "
        "runs the job, which can differ from the project that holds the data.",
    ],
    "cassandra": [
        "**Astra:** set `CASSANDRA_BUNDLE` to the secure connect bundle zip and use the token as "
        "the password (user `token`).",
        "**Amazon Keyspaces:** port 9142, TLS on, service-specific credentials; Keyspaces "
        "reports a fixed `system.local` and no roles.",
        "**ScyllaDB:** works as is; shard-aware drivers are not needed for a check.",
        "**`AuthenticationFailed` vs `NoHostAvailable`:** the first is a wrong login (exit 3); "
        "the second usually hides a network or TLS problem, and the message lists each host.",
    ],
    "clickhouse": [
        "**HTTP interface:** port 8123 (plain) or 8443 (TLS, `CLICKHOUSE_SECURE=1`). The native "
        "port 9000/9440 is not used.",
        "**ClickHouse Cloud:** TLS on port 8443, user `default` unless you created others.",
        "**Grants:** `SHOW GRANTS` lists the user's own grants; role grants show under roles.",
    ],
    "cosmosdb": [
        "**Only the NoSQL API.** For the MongoDB API use `mongodb`, for Cassandra use "
        "`cassandra`; their endpoints differ.",
        "**Entra ID** needs a Cosmos DB data-plane role (Built-in Data Reader or Contributor) "
        "assigned with `az cosmosdb sql role assignment create`; Azure RBAC Reader alone is not "
        "enough.",
        "**Emulator:** set `COSMOS_VERIFY=0` or point `COSMOS_CA` at the emulator certificate.",
    ],
    "couchbase": [
        "**Capella:** use `couchbases://cb.<id>.cloud.couchbase.com` and allow your IP in the "
        "Capella allowed list.",
        "**Waits for readiness:** the SDK waits up to `COUCHBASE_TIMEOUT` for the cluster; a "
        "timeout here usually means a node address the cluster advertises is not reachable from "
        "this machine (alternate addresses).",
        "**`SELECT 1` fails but login works:** the query service may not run on any node.",
    ],
    "databricks": [
        "**A stopped warehouse starts** when the check connects, which can take minutes and "
        "costs DBUs. Use `DATABRICKS_TIMEOUT` (default 120 s) to bound the wait.",
        "**HTTP path:** copy it from the warehouse's Connection details "
        "(`/sql/1.0/warehouses/<id>`).",
        "**Service principals** (OAuth M2M) need workspace access and `CAN USE` on the warehouse.",
    ],
    "db2": [
        "**No client install:** the `ibm-db` wheel ships its own CLI driver.",
        "**SSL:** Db2 on Cloud uses port 50001 with `DB2_SSL=1`; on-premises servers often need "
        "`DB2_SSL_CA` pointing at the server's `.arm` certificate.",
        "**SQL30082N reason 24** is a wrong user or password; **reason 1** is an expired password.",
        "**Windows:** ibm-db needs the Microsoft Visual C++ Redistributable (x64).",
    ],
    "duckdb": [
        "**Read-only:** the file is opened read-only, so it never changes and can be checked "
        "while another process holds it read-only, but not while a writer holds the lock.",
        "**MotherDuck:** use an `md:` path and set `DUCKDB_MOTHERDUCK_TOKEN`.",
        "**Version mismatch:** a file written by a newer DuckDB cannot be opened by an older one; "
        "the error names both storage versions.",
    ],
    "dynamodb": [
        "**Credentials order:** keys in `.env`, then `DYNAMODB_PROFILE`, then the AWS default "
        "chain (environment, `~/.aws`, SSO, instance role).",
        "**Region matters:** tables are regional; an empty table list often means the wrong "
        "region.",
        "**DynamoDB Local:** set `DYNAMODB_ENDPOINT=http://localhost:8000` and any keys.",
    ],
    "elasticsearch": [
        "**OpenSearch** works with basic auth. Amazon OpenSearch with IAM (SigV4) is not "
        "supported here; use `httpapi` with `API_AUTH=aws`.",
        "**Elastic Cloud:** set `ES_CLOUD_ID` instead of `ES_URL`.",
        "**Users in the URL are refused:** put them in `ES_USER` / `ES_PASSWORD`, so they are "
        "never printed.",
        "**403 on `_security/user/_has_privileges`:** shown as not visible; the login still "
        "passed.",
    ],
    "exchange": [
        "**Two back ends:** `EXCHANGE_MODE=ews` for Exchange Server (on-premises, NTLM or "
        "basic) and `graph` for Exchange Online through Microsoft Graph.",
        "**Exchange Online basic auth is gone:** use Graph with an app registration "
        "(`Mail.Read` application permission, admin consent) or OAuth for EWS.",
        "**Autodiscover** is slow and often blocked; set `EXCHANGE_SERVER` (the OWA host, "
        "such as `mail.example.com`) to skip it.",
        "**Read-only:** the inbox is opened and counted, never changed.",
    ],
    "flink": [
        "**Which port?** The JobManager REST API (8081). On YARN or Kubernetes use the proxied "
        "URL that the Flink UI shows.",
        "**SQL Gateway** (8083) is optional; with `FLINK_SQL_TEST=1` it opens a session, runs "
        "`SELECT 1` and closes the session.",
        "**401/403 behind Knox or a gateway:** set `FLINK_AUTH` and its user or token.",
    ],
    "ftp": [
        "**Default is explicit FTPS** (`AUTH TLS` on port 21). Implicit FTPS uses port 990.",
        "**Plain FTP with a password is refused** unless `FTP_ALLOW_PLAIN=1`, because the "
        "password crosses the network in clear.",
        "**Listing hangs or fails after login:** the data connection is blocked. Passive mode "
        "(default) needs the server's passive port range open; try `FTP_PASSIVE=0` only on a "
        "LAN.",
        "**`522 Data connections must be encrypted`** means the server wants protected data "
        "channels; the tool already sends `PROT P` with TLS.",
    ],
    "gcs": [
        "**Credentials:** a service account key (`GCS_KEY_FILE`) or Application Default "
        "Credentials.",
        "**Uniform bucket-level access** hides object ACLs; permissions come from IAM only.",
        "**fake-gcs-server:** set `GCS_ENDPOINT=http://localhost:4443` and any project.",
    ],
    "grpc": [
        "**Health check:** uses the standard `grpc.health.v1.Health/Check`. A server without the "
        "health service answers UNIMPLEMENTED, shown as not available, not as a failure.",
        "**Reflection** lists services only when the server enables gRPC reflection.",
        "**Plaintext:** `GRPC_TLS=0` for local servers; most cloud endpoints need TLS on 443.",
        "**Proxies:** gRPC honours `grpc_proxy` / `https_proxy` itself.",
    ],
    "hana": [
        "**HANA Cloud** needs `HANA_ENCRYPT=1` and port 443.",
        "**Tenant databases:** connect to the tenant's SQL port (3<instance>15 for the first "
        "tenant), not the system database port, unless you mean SYSTEMDB.",
        "**Error 10 / 414:** wrong password, or the user must change the password at first logon.",
    ],
    "hiveserver2": [
        "**Auth modes:** NOSASL, NONE, PLAIN, LDAP, KERBEROS and JWT; they must match "
        "`hive.server2.authentication` on the server, or the connection hangs or closes.",
        "**HTTP transport** (`HIVE_HTTP=1`, often behind Knox) needs `HIVE_HTTP_PATH`, usually "
        "`cliservice`.",
        "**Kerberos** needs `kinit` first and the `gssapi` package: "
        "`uv run --with gssapi hiveserver2.py`.",
        "**Impala** (21050) and **Spark Thrift Server** (10000) speak the same protocol.",
    ],
    "httpapi": [
        "**Read-only by default:** only GET, HEAD and OPTIONS run unless `API_ALLOW_WRITE=1`, "
        "because POST, PUT, PATCH and DELETE can change data.",
        "**Secrets in the URL** (`?api_key=...`) are scrubbed from the output, but prefer "
        "`API_AUTH=apikey` with `API_KEY_IN=header` or `query`.",
        "**Proxies:** honoured through `HTTPS_PROXY` / `NO_PROXY`; the network check then tests "
        "the proxy instead of the server.",
        "**Certificate facts** (issuer, expiry, protocol) show with `--info`; a certificate "
        "that expires within 30 days gives a warning.",
    ],
    "imap": [
        "**Default is implicit TLS** on 993; `IMAP_TLS=starttls` uses 143.",
        "**Microsoft 365 and Gmail** need OAuth (`IMAP_AUTH=xoauth2` with a token); basic "
        "passwords are refused there.",
        "**Read-only:** the mailbox is opened read-only (`EXAMINE`), so flags never change.",
        "**`IMAP_TLS=none` is refused** unless `IMAP_ALLOW_PLAIN=1`.",
    ],
    "influxdb": [
        "**Versions:** 1.x uses user and password, 2.x and Cloud use a token and an org, 3.x "
        "Core/Enterprise uses a token and runs `SELECT 1`.",
        "**Users in the URL** are scrubbed from the output; prefer `INFLUX_USER` / `INFLUX_TOKEN`.",
        "**401 with a valid token:** the token may belong to another org; set `INFLUX_ORG`.",
    ],
    "kafka": [
        "**Every advertised broker must be reachable.** Bootstrap often works while the brokers' "
        "advertised listeners point at internal names; the check lists each broker and whether "
        "it answers.",
        "**Confluent Cloud:** `KAFKA_SECURITY=sasl_ssl`, `KAFKA_MECHANISM=plain`, the API key "
        "as user and its secret as password.",
        "**Azure Event Hubs:** port 9093, `sasl_ssl`, `plain`, user `$ConnectionString`, the "
        "connection string as password.",
        "**Write test** produces one message (key `debox-kit`) to `KAFKA_TOPIC`. Kafka cannot "
        "delete single messages, so it stays until retention removes it. The topic is never "
        "created.",
        "**Linux packages need glibc 2.28+** (RHEL 8, Ubuntu 20.04) because librdkafka wheels "
        "need it.",
    ],
    "ldap": [
        "**Use LDAPS or StartTLS.** A simple bind over plain `ldap://` is refused unless "
        "`LDAP_ALLOW_PLAIN=1`, because it sends the password in clear.",
        "**Active Directory sub-codes** (`data 52e` wrong password, `775` locked, `532` expired, "
        "`533` disabled) are translated into plain messages.",
        "**User format:** AD accepts `user@domain` or a DN; NTLM needs `DOMAIN\\\\user`.",
        "**Several servers:** `LDAP_URL=ldaps://dc1,ldaps://dc2` tries them in order.",
    ],
    "memcached": [
        "**No login by default:** most memcached servers have no auth. SASL needs the binary "
        "protocol, which this check does not use; TLS works when the server has it on.",
        "**ElastiCache:** enable in-transit encryption for TLS and use the configuration "
        "endpoint or each node.",
        "**Write test** sets a key with a 60 second expiry and deletes it.",
    ],
    "mongodb": [
        "**URI or fields:** `MONGO_URI` (with `mongodb+srv://` for Atlas) or host, user and "
        "password. The URI is treated as a secret and scrubbed from output.",
        "**authSource:** users usually live in `admin`; a wrong authSource gives "
        "`Authentication failed` even with the right password.",
        "**Atlas IP access list** blocks unknown clients with a timeout, not an auth error.",
        "**DocumentDB** needs TLS with the Amazon RDS CA bundle and `retryWrites=false`.",
    ],
    "mqtt": [
        "**Ports:** 1883 plain, 8883 TLS, 443/8084 for WebSockets.",
        "**CONNACK reason codes** (bad user or password, not authorised, client id rejected) "
        "are shown in words.",
        "**AWS IoT Core** needs mutual TLS (device certificate and key) and a policy that allows "
        "`iot:Connect` for the client id.",
        "**Write test** publishes one message to `MQTT_TOPIC`; retained messages are never used.",
    ],
    "mssql": [
        "**Encryption:** `request` (default) encrypts when the server supports it; Azure SQL "
        "needs `require`.",
        "**Named instances:** set `MSSQL_INSTANCE`; without a port the SQL Browser (UDP 1434) "
        "must answer.",
        "**Windows logins** use `DOMAIN\\\\user` (NTLM). Kerberos is not supported by this driver.",
        "**Error 18456** is a failed login; the server log has the state that says why.",
        "**Linux packages** carry pymssql 2.3 (the last manylinux2014 wheel).",
    ],
    "mysql": [
        "**TLS:** `MYSQL_SSL=off` (default), `on` (encrypt without checking the certificate) or "
        "`verify`. Servers with `require_secure_transport` refuse plain connections (error "
        "3159).",
        "**caching_sha2_password** over plain connections needs TLS or the server's RSA key; "
        "use `MYSQL_SSL=on` when the login fails with an auth plugin error.",
        "**Host not allowed (1130):** the account exists but not for this client's host.",
        "**MariaDB, TiDB, SingleStore, Aurora** speak the same protocol.",
    ],
    "nats": [
        "**Logins:** user and password, token, NKey seed or a `.creds` file (JWT).",
        "**Users in `NATS_URL`** are scrubbed from the output; prefer `NATS_USER` / "
        "`NATS_PASSWORD`.",
        "**Subject rights:** the check subscribes and publishes only when the write test is on.",
        "**JetStream** info shows when the account has JetStream enabled.",
    ],
    "neo4j": [
        "**Schemes:** `neo4j://` routes across a cluster, `bolt://` talks to one server; add "
        "`+s` for TLS (Aura uses `neo4j+s://`).",
        "**Users in the URI are refused;** use `NEO4J_USER` / `NEO4J_PASSWORD`.",
        "**Community edition** has no roles or privileges to show; they appear as not visible.",
    ],
    "oracle": [
        "**Thin by default:** no Oracle client needed for 12.1+ databases. Older databases, "
        "native network encryption and 10G password verifiers need thick mode "
        "(`kit fetch oracle --mode package --with-client`).",
        "**Service vs SID:** set `ORACLE_SERVICE` for a service name and `ORACLE_SID` for a "
        "SID; ORA-12514 / ORA-12505 say which one is wrong.",
        "**Autonomous Database:** unzip the wallet and set `ORACLE_WALLET_DIR` (and its "
        "password) or use a TLS connect string.",
        "**ORA-28002** (password expires soon) is a warning, not a failure.",
        "**Instant Client on Linux:** `run.sh` puts the bundled `instantclient/` on "
        "`LD_LIBRARY_PATH`, but the system still needs `libaio` (package `libaio1`, or "
        "`libaio1t64` on Ubuntu 24.04, where `libaio.so.1t64` must be linked to "
        "`libaio.so.1`). Instant Client is under Oracle's own licence, shown the first time "
        "`kit` downloads it and included in the bundle.",
    ],
    "postgres": [
        "**DSN or fields:** `PG_DSN` (URI or `key=value`) or host, port, database and user. "
        "Passwords inside the DSN are scrubbed from output.",
        "**TLS:** libpq's default `prefer` encrypts when possible but does not check the "
        "certificate. Use `verify-full` with `PG_SSLROOTCERT` to check it.",
        "**pg_hba.conf** errors (`no pg_hba.conf entry`) mean the server refuses this client "
        "address, user or database; exit 3.",
        "**CockroachDB, YugabyteDB, Greenplum, AlloyDB, Aurora** work as is.",
    ],
    "presto": [
        "**Not Athena.** Amazon Athena has its own API; this tool is for Presto servers.",
        "**HTTPS:** password login needs `PRESTO_HTTPS=1`; Presto refuses passwords over HTTP.",
        "**User** is required even without a password; it is the identity Presto runs as.",
    ],
    "pulsar": [
        "**URLs:** `pulsar://` (6650) or `pulsar+ssl://` (6651) for the broker, and "
        "`PULSAR_ADMIN_URL` (8080/8443) for admin facts and permissions.",
        "**StreamNative Cloud:** OAuth 2 with the key file's issuer URL and audience.",
        "**Write test** produces one message and reads it back with a non-durable reader, so "
        "no subscription is left behind.",
    ],
    "rabbitmq": [
        "**AMQP and the management API** are separate: login and permissions use AMQP (5672 / "
        "5671), tags and permission lists need `RABBITMQ_MANAGEMENT_URL` (15672 / 15671).",
        "**Virtual host:** `/` by default; a user without rights on the vhost gets "
        "`ACCESS_REFUSED` (exit 3).",
        "**Write test** uses a temporary server-named queue that disappears with the connection.",
    ],
    "redis": [
        "**Modes:** single server, cluster (`REDIS_MODE=cluster`) or Sentinel "
        "(`REDIS_MODE=sentinel` with the master name).",
        "**ACL users:** set `REDIS_USER`; without it the password authenticates the `default` "
        "user.",
        "**Azure Cache** uses TLS on 6380; **ElastiCache** with in-transit encryption needs "
        "`REDIS_TLS=1`.",
        "**Write test** sets a key that expires in 60 seconds even if the delete fails.",
    ],
    "redshift": [
        "**IAM login:** `REDSHIFT_AUTH=iam` gets temporary credentials for the cluster or "
        "workgroup; the caller needs `redshift:GetClusterCredentials` or "
        "`redshift-serverless:GetCredentials`.",
        "**Port 5439** by default; publicly accessible clusters still need a security group "
        "rule for this client.",
        "**Serverless:** use the workgroup endpoint as host.",
    ],
    "s3": [
        "**Credentials order:** keys in `.env`, then `S3_PROFILE`, then the AWS default chain.",
        "**S3-compatible stores** (MinIO, Ceph, R2, Wasabi): set `S3_ENDPOINT` and usually "
        "`S3_PATH_STYLE=1`.",
        "**403 on listing but object reads work:** the policy allows `s3:GetObject` but not "
        "`s3:ListBucket` on the bucket ARN (without `/*`).",
        "**Write test** uploads and deletes `<prefix>.debox-kit-<time>.tmp`. On a versioned "
        "bucket a delete marker and the old version remain; a refused delete is reported with "
        "the object name.",
    ],
    "sftp": [
        "**Host keys are checked** against `~/.ssh/known_hosts`, `SFTP_KNOWN_HOSTS` or "
        "`SFTP_FINGERPRINT`. `accept-new` trusts a first-seen key for this run only.",
        "**Key files:** OpenSSH and PEM keys work; PuTTY `.ppk` files must be converted "
        "(`puttygen key.ppk -O private-openssh -o key`).",
        "**Keyboard-interactive** (common with MFA-less corporate servers) is tried after a "
        "password is refused.",
        "**Chrooted accounts** may not see `/`; set `SFTP_PATH` to their folder.",
    ],
    "smb": [
        "**SMB 2 and 3 only;** SMB 1 is not supported (and should be off on the server).",
        "**Kerberos:** with `SMB_AUTH=kerberos` and an empty user, Windows uses your logon; "
        "elsewhere run `kinit` first.",
        "**Azure Files:** port 445 must be open outbound (many ISPs block it); user "
        "`localhost\\\\<account>` or `AZURE\\\\<account>`, the storage key as password, and "
        "`SMB_ENCRYPT=1`.",
        "**Write test** writes and deletes a small file; a refused delete is reported.",
    ],
    "smtp": [
        "**Ports:** 587 STARTTLS (default), 465 implicit TLS, 25 plain (server to server).",
        "**A login over plain SMTP is refused** unless `SMTP_ALLOW_PLAIN=1`.",
        "**Microsoft 365** needs SMTP AUTH enabled for the mailbox, or OAuth (`xoauth2`).",
        "**Envelope check** (`SMTP_TEST_TO`) runs `MAIL FROM` / `RCPT TO` and resets; nothing is "
        "sent unless `SMTP_SEND_TEST=1`.",
    ],
    "snowflake": [
        "**Account identifier:** `orgname-accountname` (or the legacy locator with region), "
        "without `.snowflakecomputing.com`.",
        "**Logins:** password, key pair (`SNOWFLAKE_PRIVATE_KEY_FILE`), OAuth token or "
        "programmatic access token. Accounts with MFA enforced reject plain passwords.",
        "**Network policies** reject unknown client IPs with error 390422.",
        "**Warehouse:** `SELECT 1` needs no running warehouse.",
    ],
    "spark": [
        "**Three targets:** the standalone master UI/REST (8080), the history server (18080, "
        "also for Spark on YARN) or Livy (8998).",
        "**Livy session test** (`SPARK_SESSION_TEST=1`) starts a session, runs `1 + 1` and "
        "deletes it; it can take minutes and uses cluster resources.",
        "**Knox and EMR:** set the gateway URL and the login it expects (basic or Kerberos).",
    ],
    "sparkconnect": [
        "**`sc://host:15002`** is the default Spark Connect port; Databricks endpoints need "
        "TLS, a token and the cluster id header.",
        "**Linux packages need glibc 2.28+** because of the gRPC and Arrow wheels.",
        "**Version skew:** the client is Spark 4; older Spark 3.4/3.5 servers may refuse "
        "newer plans.",
    ],
    "sqlite": [
        "**Read-only:** the file is opened with `mode=ro`, so nothing changes.",
        "**Access checks** open the file for reading and writing without changing it, and "
        "create a temporary file in the folder, so Windows permissions are honoured.",
        "**Network shares:** SQLite locking is unreliable on SMB/NFS; checks pass but "
        "concurrent writers can corrupt the file.",
    ],
    "teradata": [
        "**Logon mechanisms:** TD2 (default), LDAP, KRB5, TDNEGO and JWT, set with "
        "`TERADATA_LOGMECH`.",
        "**TLS:** `TERADATA_SSLMODE` from DISABLE to VERIFY-FULL; Vantage Cloud usually needs "
        "REQUIRE or stronger.",
        "**Error 8017** is a wrong user or password; **3032** a locked user.",
    ],
    "trino": [
        "**HTTPS is needed for passwords and JWT;** Trino refuses credentials over HTTP.",
        "**Starburst Galaxy:** port 443, user `email/role`, HTTPS on.",
        "**Catalogs** listed are those the user may see; access control can hide others.",
    ],
    "vertica": [
        "**TLS modes:** disable, prefer (default), require, verify-ca, verify-full.",
        "**Connection load balancing** may move the session to another node; that node must be "
        "reachable too.",
        "**Error 28000** is an authentication failure (wrong password or client auth rules).",
    ],
    "webhdfs": [
        "**HA NameNodes:** list both URLs; the check finds the active one and warns about the "
        "standby.",
        "**Writes go to DataNodes:** the write test follows the redirect to a DataNode, so "
        "DataNode ports (9864) must be reachable too. Through HttpFS or Knox they are not "
        "needed.",
        "**Security:** `simple` sends the user name; Kerberos (`SPNEGO`) needs `kinit`. "
        "Delegation tokens in URLs are scrubbed from output.",
    ],
    "zookeeper": [
        "**Ensemble string:** `zk1:2181,zk2:2181,zk3:2181`; the session moves between servers.",
        "**TLS** uses the secure client port (often 2281) and needs `ZK_TLS=1`.",
        "**`four letter words`** (srvr, mntr) may be disabled by `4lw.commands.whitelist`; the "
        "server facts then show as not visible.",
        "**Write test** creates an ephemeral sequential znode that disappears with the session.",
    ],
}

# Notes for utilities in toolkit/utils, same rules as NOTES.
UTIL_NOTES: dict[str, list[str]] = {
    "httptrace": [
        "**Reading the timings:** a slow `dns` points at the resolver (try dnscheck), a slow "
        "`connect` at the network path, a slow `tls` at the server or a TLS-inspecting proxy, "
        "and a slow `first_byte` at the application itself.",
        "**Proxies:** it uses HTTPS_PROXY, HTTP_PROXY and NO_PROXY like curl does. "
        "`HTTPTRACE_PROXY=none` goes direct, to compare the two paths.",
        "**Secrets:** Authorization, Cookie and token headers are sent but never shown; "
        "response cookies show their names only.",
    ],
    "firewallmatrix": [
        "**Input:** any CSV with a host column (host, target, destination, ip...) and a port "
        "column (port, ports). Ports can be lists and ranges: `443,8080-8082`. An optional "
        "`expect` column marks rows that should be closed (deny, block, drop).",
        "**Run it on every source server** of the request; each result row records the "
        "machine and IP address it ran from, so the files can be merged.",
        "**Filtered vs refused:** refused means the firewall let the packet through but nothing "
        "listens; filtered means it was dropped on the way.",
    ],
    "certexpiry": [
        "**On a schedule:** `./run.sh --quiet` prints only `ok` or the problems and exits 1 when "
        "something expires within CERTEXPIRY_DAYS, which suits cron or Task Scheduler.",
        "**Endpoints** report the certificate they serve, trusted or not; to check trust and the "
        "chain use tlsinspect.",
        "**Java keystores** are read by keystore (`keystore.py show app.jks`).",
    ],
    "keystore": [
        "**Passwords** come from KEYSTORE_PASSWORD (to read) and KEYSTORE_OUT_PASSWORD (to "
        "write), never from the command line, so they stay out of shell history.",
        "**PEM keys are written unencrypted** unless KEYSTORE_OUT_PASSWORD is set, because "
        "nginx and most servers need them that way; the file is made readable by you only.",
        "**JKS** is read and written without Java (key and trusted entries). JCEKS is refused; "
        "convert it with `keytool -importkeystore -deststoretype pkcs12`.",
        "**A PFX holds one key.** When a JKS has several, pick one with `--alias`.",
    ],
    "vntext": [
        "**Which encoding?** Text typed with .VnTime fonts is TCVN3 (ABC); with VNI-Times fonts "
        "it is VNI. Auto detection picks the one that yields more Vietnamese letters; name it "
        "with `--from` when a short text is ambiguous.",
        "**TCVN3 upper case:** TCVN3 used one code for a toned letter in both cases (the font "
        "decided), so `TRƯỜNG` typed in .VnTimeH comes out as `TRườNG`; fix the case afterwards.",
        "**Excel files:** save as CSV, run `--file data.csv --out fixed.csv`, open the result. "
        "Text already in Unicode is left alone, so mixed files are safe.",
        "**Search keys:** `--strip` turns `Đường Hồ Chí Minh` into `Duong Ho Chi Minh`.",
    ],
    "snapshot": [
        "**Before sending it outside,** open the zip: secrets are hidden by variable name and by "
        "pattern (password=, token:, Bearer, JWTs, user:password@ in URLs), but a log can hold "
        "a secret in a shape nothing can recognise.",
        "**More words to hide:** SNAPSHOT_HIDE=customer_id,iban hides variables and log values "
        "with those names too.",
        "**Logs** keep their last SNAPSHOT_LOG_LINES lines (200 by default) so the zip stays "
        "small enough to attach.",
    ],
    "proxycheck": [
        "**Which path, and why:** the line under the settings says whether the URL goes through "
        "the proxy or direct, and names the NO_PROXY entry that sent it direct. The `*` marks "
        "the path programs on this box really use.",
        "**Both paths are tried,** so when only the other one works the fix is in HTTP_PROXY or "
        "NO_PROXY, not in the firewall.",
        "**Egress IPs** come from PROXYCHECK_ECHO_URL (api.ipify.org by default): give those to "
        "the partner who has to allow-list you. `--no-egress` skips the call.",
    ],
    "netpath": [
        "**When ping is blocked** (common between data centres), add `--port` with a port the "
        "target listens on: TCP connect times show the latency and jitter instead.",
        "**Path MTU below 1500** usually means a VPN or tunnel; large packets that hang (TLS "
        "handshakes, big queries) while small ones work point there.",
        "**No admin rights needed:** it runs the system's ping and tracepath, traceroute or "
        "tracert, whichever is installed.",
    ],
    "ntpcheck": [
        "**Five minutes** is Kerberos' default limit: past it, Active Directory, Hadoop and "
        "Oracle Kerberos logins fail with confusing errors. The check fails at NTPCHECK_MAX "
        "(300 s) and warns from NTPCHECK_WARN (1 s).",
        "**In a Windows domain** ask the domain controllers (`ntpcheck.py dc1.corp.local`); "
        "`w32tm /query /source` shows which one Windows uses.",
        "**No answer** usually means UDP 123 is blocked on the way, not that the server is down.",
    ],
    "sshcheck": [
        "**Compare the fingerprint** with the one the server's admin sends (`ssh-keygen -lf "
        "/etc/ssh/ssh_host_ed25519_key.pub` on the server) and put it in SSHCHECK_FINGERPRINT "
        "so later runs fail if it ever changes.",
        "**Login methods** come from the server before any password is sent. A partner SFTP "
        "that offers only `publickey` will never accept a password, whatever it is.",
        "**Old algorithms** are listed as a warning: some clients (new OpenSSH, Java) refuse "
        "them, which shows up as a handshake failure on one side only.",
    ],
    "tcprelay": [
        "**Data passes untouched:** TLS stays end to end, so certificates are checked against "
        "the real server name; point the client at the relay but keep the original host name "
        "where the client allows it (hosts file, SNI setting).",
        "**Limit who may use it** with TCPRELAY_ALLOW, and stop it when done: `--duration` "
        "ends it on its own.",
        "**A target that refuses** is logged as `failed` and the client is closed; the relay "
        "keeps serving the next connection.",
    ],
    "wsprobe": [
        "**HTTP 101** means the upgrade worked. A 200, 404 or 502 instead usually means a proxy "
        "or load balancer in front does not pass WebSockets on that path.",
        "**Tokens:** put them in WSPROBE_HEADERS (`Authorization: Bearer <token>`); the value "
        "is never printed.",
        "**`--wait`** waits for the first message the server pushes, for feeds that send "
        "without being asked.",
    ],
    "oauthtoken": [
        "**403 from the API but a token is issued?** Compare `aud` and `roles` / `scp` in the "
        "claims with what the API expects; a wrong scope gives a valid token for another API.",
        "**Azure AD:** OAUTHTOKEN_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0 and "
        "OAUTHTOKEN_SCOPE=api://<app-id>/.default for client credentials.",
        "**The token stays hidden** unless you ask for it with `--show-token`; then treat the "
        "output like a password.",
    ],
    "kerberoscheck": [
        "**Your own tickets are safe:** kinit writes to a temporary cache that is deleted at the "
        "end, never to the default one.",
        "**Preauthentication failed with a keytab** usually means the account's password changed "
        "after the keytab was made: the kvno in `klist -k` no longer matches.",
        "**Clock skew too great:** run `ntpcheck.py` against a domain controller; Kerberos "
        "allows five minutes.",
    ],
    "secretscan": [
        "**Found one?** Removing it from the file is not enough: it stays in git history and in "
        "every clone. Rotate the secret first, then clean the history if you must.",
        "**False alarms** (test fixtures, documented examples): add the `#fingerprint` from the "
        "report to `.secretscan-ignore` in the scanned folder, with a comment saying why.",
        "**The report is safe to share:** only the first four characters and the length of "
        "each finding are shown.",
    ],
    "hashverify": [
        "**Both ends:** run `write` before sending a folder, send SHA256SUMS with it (or "
        "separately), and run `check` where it lands.",
        "**Other tools' manifests work:** `sha256sum`, `md5sum`, BSD `shasum -a 256 --tag` and "
        "PowerShell output saved as `hash *path` lines.",
        "**Extra files** (in the folder but not in the manifest) are a warning, not a failure.",
    ],
    "passgen": [
        "**Symbols are shell-safe:** no quotes, backslashes or spaces, so the result can go "
        "into a .env file or a command line. Use PASSGEN_SYMBOLS when a system accepts fewer.",
        "**Passphrases** use made-up pronounceable words; five words are about 98 bits, "
        "stronger than a 14-character password and easier to type.",
        "**Nothing is stored or logged;** the values are only printed.",
    ],
    "filecrypt": [
        "**Send the passphrase another way** than the file: a call, an SMS, a different chat. "
        "Make one with `passgen.py --kind passphrase`.",
        "**The other side needs this script** (or the zip from `kit fetch`) to decrypt; the "
        "format is AES-256-GCM in 1 MiB segments with an scrypt key.",
        "**Wrong passphrase or damaged file** are told apart: exit 3 for the passphrase, exit 1 "
        "when the file was changed or cut short.",
    ],
    "samldecode": [
        "**Where to get the value:** the browser's developer tools, Network tab, the POST to "
        "the app's ACS URL (form field SAMLResponse), or the IdP URL with SAMLRequest=.",
        "**Common causes it shows:** the audience is not the app's entity ID, the Recipient "
        "is another URL, the assertion expired because a clock is off, or the status is not "
        "Success.",
        "**Signatures are not verified;** it shows whether one is present. Real assertions "
        "contain personal data: do not paste them into public tools.",
    ],
    "dataprofile": [
        "**One pass per file:** counts, nulls, distinct values, min and max, mean, the most "
        "common values and the value shapes (`999-AAA`), so odd formats stand out.",
        "**Old encodings:** `--encoding cp1258` (or latin-1) for exports from older systems.",
    ],
    "convert": [
        "**Formats come from the file names:** CSV, TSV, Parquet, JSON, JSON Lines, Excel and "
        "Arrow/Feather. Globs read many files as one table.",
        "**Safe by default:** an existing output needs `--force`, outputs are written to a "
        "staged file first, and Excel output over 1,048,575 rows is refused before writing.",
    ],
    "fileql": [
        "**Every file becomes a view** named after the file (odd names cleaned up), so a "
        "folder of extracts can be joined with SQL without loading anything.",
        "**Results go to the screen or to `--out`** as CSV, Parquet or Excel.",
    ],
    "schemainfer": [
        "**Reads a sample and writes CREATE TABLE** for Oracle, PostgreSQL, SQL Server, MySQL "
        "or Spark. Lengths are rounded up, and NOT NULL is only added when no null was seen.",
        "**Check the DDL before running it:** a sample can miss rare long values or nulls.",
    ],
    "piiscan": [
        "**What it looks for:** e-mails, Vietnamese mobile numbers, CCCD and CMND numbers, "
        "tax codes (MST, check digit tested), card numbers (Luhn tested), and column names "
        "such as ho_ten, dia_chi or ngay_sinh.",
        "**Examples are masked** (`a***@corp.vn`), so the report can go into a ticket. Exit 1 "
        "means something was found, which suits a pre-share check in a script.",
    ],
    "fixedwidth": [
        "**Layout CSV:** a header `name,start,length,type,scale,format`; `end` may replace "
        "`length`. Start is 1-based. Types: text, int, decimal (implied decimals with `scale`), "
        "date (`YYYYMMDD` unless `format` says otherwise; all-zero dates become empty).",
        "**Rejects:** lines that are too short, too long or hold a bad value go to "
        "`<out>.rejects.txt` with their line number and reason, and the run exits 1. `--pad` "
        "accepts lines whose trailing spaces were trimmed.",
    ],
    "parquetmeta": [
        "**Reads only the footers,** so it is quick even on large files and on a glob of many.",
        "**Flags:** many tiny files (compact them), small or uneven row groups, uncompressed "
        "columns, and columns without statistics (engines cannot skip row groups for them).",
    ],
    "jsonflatten": [
        '**Nested names:** `{"customer": {"id": 7}}` becomes a `customer.id` column. Arrays '
        "you do not `--explode` are kept as JSON text in one cell.",
        "**Memory:** JSON Lines is streamed. A single JSON document is read whole, so for very "
        "large API dumps ask for JSON Lines if the source can give it.",
    ],
    "xmltable": [
        "**Path rules** are relative to the row: `Amt`, `@Ccy`, `Amt/@Ccy`, "
        "`Party[@role='payer']/Nm`. Namespaces need no prefix.",
        "**Streams the file** and frees each row once written, so large statements fit in "
        "memory. External entities are never fetched.",
    ],
    "splitfile": [
        "**Header in every part;** quoted fields with line breaks stay in one row.",
        "**`--by` values become file names,** cleaned to letters, digits, `.`, `-` and `_`; "
        "two values that clean to the same name get `~2`. Parts keep the input encoding.",
    ],
    "sample": [
        "**Repeatable:** the same `--seed` gives the same rows on any machine; rows keep their "
        "order from the file.",
        "**Stratified with `--by`:** each value keeps its share, and a group too small for its "
        "share still keeps one row.",
    ],
    "dedupe": [
        "**Never changes the source:** it writes `keep.csv` and `drop.csv`; `_row` is the "
        "1-based row in the file and `_dup_of` the row that was kept.",
        "**Cleaning:** spaces, case and Vietnamese accents are ignored unless `--strict`. Rows "
        "whose key columns are all empty are never treated as duplicates.",
        "**Fuzzy cost:** pairs are only compared inside a block (`--key` columns plus `--block`, "
        "or the first three letters), so pick a block that keeps groups small.",
    ],
    "rowcountcompare": [
        "**`--schema` mode** finds each source table on the target without regard to case, so "
        "Oracle `ORDERS` matches PostgreSQL `orders`. A table missing on the target is listed.",
        "**Counts only.** Equal counts do not prove equal data: run `tablechecksum` for that.",
    ],
    "schemadiff": [
        "**Same engine:** type names are compared exactly. **Different engines:** types are "
        "compared by family (text, integer, decimal, float, date, datetime, boolean, binary) "
        "plus length, precision and scale. An Oracle `DATE` counts as a date and time.",
        "**Names** of tables and columns are matched without regard to case.",
    ],
    "grantdiff": [
        "**Oracle needs the DBA views** (`DBA_SYS_PRIVS`, `DBA_TAB_PRIVS`, `DBA_ROLE_PRIVS`): "
        "use a DBA login or one with `SELECT ANY DICTIONARY`; otherwise it exits 3 and says so.",
        "**Roles are listed, not expanded:** two users with different roles that grant the "
        "same thing still show as different. MySQL accounts are `user` or `user@host`.",
    ],
    "seqcheck": [
        "**Percent used** is how far the current value is through the range, for ascending "
        "and descending sequences. Identity columns count from 0 to the type's maximum.",
        "**Cycling sequences** are listed but do not fail the check: they wrap and reuse values "
        "instead of failing. MySQL counters are read fresh (stats cache turned off for the "
        "session).",
    ],
    "sqlformat": [
        "**Comments are kept** (written as `/* ... */`). Several statements in one file are "
        "kept apart with `;`.",
        "**`--check`** fails when a file would change or has a finding, which suits a pull "
        "request gate. **`--write`** rewrites files in place, atomically.",
    ],
    "sqltranslate": [
        "**Exit 1 does not mean nothing was written:** the translation is complete; the list "
        "names what a person must check, statement by statement.",
        "**Checked by hand on top of sqlglot:** `CONNECT BY`, `ROWNUM`, `(+)` outer joins, "
        "`seq.NEXTVAL`, and unknown functions copied as they are.",
    ],
    "invalidobjects": [
        "**Oracle only.** Other engines do not keep compiled objects in an invalid state.",
        "**The script is for a person to run:** types first, then package specs and stand-alone "
        "code, then package bodies (`COMPILE BODY`), views and triggers. Objects with no "
        "`ALTER ... COMPILE` are listed as comments.",
    ],
    "charsetcheck": [
        "**Two round trips:** as a bind value (driver encoding) and as a literal in the SQL "
        "(client character set). On SQL Server a plain `'...'` literal is also tried; if only "
        "that one breaks it is a warning, because `N'...'` and NVARCHAR are the fix.",
        "**Nothing is stored:** it selects the text back, so it is safe on production.",
    ],
    "dbspace": [
        "**Limits:** Oracle tablespaces and SQL Server files with a maximum size have a known "
        "limit and can fail the check; PostgreSQL, MySQL and SQLite show size only.",
        "**Oracle without `SELECT_CATALOG_ROLE`** shows the login's own segments, with a warning.",
    ],
    "sessiontop": [
        "**Rights:** Oracle needs `SELECT_CATALOG_ROLE` (exit 3 without it); SQL Server shows "
        "only your own sessions without `VIEW SERVER STATE`; MySQL blockers need the `sys` "
        "schema (MariaDB has none).",
        "**SQL text** is cut to 300 characters and passwords in it are masked.",
    ],
    "explain": [
        "**Never runs the statement:** only SELECT, WITH, INSERT, UPDATE, DELETE and MERGE are "
        "accepted, one at a time, and only the plan is asked for. Oracle writes the plan to "
        "`PLAN_TABLE` and the tool rolls that back.",
        "**Full scans** are listed as warnings; on a small table they are fine, on a big one "
        "they are the first thing to check. The exit code is 0 either way.",
    ],
    "ddldump": [
        "**Layout:** `<out>/<schema>/<kind>/<object>.sql`, plus `_all.sql` with everything in "
        "creation order (sequences, tables, indexes, views, routines, triggers, grants). Dump two "
        "environments and compare them with `diff -r`.",
        "**Where the DDL comes from:** Oracle `DBMS_METADATA` (storage clauses left out), MySQL "
        "`SHOW CREATE`; PostgreSQL and SQL Server tables are rebuilt from the catalog (columns, "
        "defaults, identity, keys), so storage options and partitions are not included.",
        "**Objects it cannot read** (wrapped code, missing rights) are listed and the run exits "
        "1; every other file is still written.",
    ],
    "sqlrun": [
        "**Rolled back unless `--commit`:** a plain run is a rehearsal. Oracle and MySQL commit "
        "DDL on their own, so a warning names those statements before anything runs; PostgreSQL, "
        "SQL Server and SQLite roll DDL back too.",
        "**Splitting** follows each engine's own client: `/` after PL/SQL blocks (SQL*Plus lines "
        "such as `SET DEFINE OFF` and `PROMPT` are skipped), `GO` between T-SQL batches, "
        "`DELIMITER` for MySQL, `$$` bodies for PostgreSQL. Check it first with `--dry-run`.",
        "**Errors:** the run stops at the first failing statement, names its number and line and "
        "rolls back. `--continue` runs the rest and still commits with `--commit`.",
        "**Results:** `--out` writes one CSV per result set (`003.csv`, or `003_1.csv` and "
        "`003_2.csv` when a statement returns several), at most `--max-rows` rows each.",
    ],
    "kafkalag": [
        "**Rights:** Describe on the consumer groups and on their topics. Nothing joins a group "
        "or commits, so running it cannot move a consumer.",
        "**No commit** means the group reads the partition but never committed an offset there; "
        "the whole partition counts as lag, as it would after a restart from the beginning.",
        "**In a scheduler:** `--warn 1000` exits 1 when any partition is 1000 or more behind.",
    ],
    "kafkatopics": [
        "**Health checks:** a partition with no leader (offline) or with fewer in-sync replicas "
        "than `min.insync.replicas` exits 1, because producers with `acks=all` fail there. "
        "Replicas out of sync, leaders off their preferred broker and leader skew are warnings.",
        "**Configs:** a `*` marks a value set on the topic rather than inherited. Reading configs "
        "needs DescribeConfigs; without it the configs are skipped with a warning.",
    ],
    "kafkaproduce": [
        "**The one Kafka tool that writes.** Topics are never created, every line is checked "
        "before the first message is sent, and `--dry-run` sends nothing.",
        "**File formats:** `lines` (one message per line), `jsonl` (each line a JSON value, "
        'sent compact) or `envelope` (`{"key": ..., "value": ..., "headers": {...}, '
        '"partition": n}` per line). `.jsonl` and `.ndjson` files default to `jsonl`.',
        "**Delivery:** `acks=all`; the run waits for every confirmation and lists the errors of "
        "any message that was not confirmed.",
    ],
    "schemaregistry": [
        "**Before you register:** `--check new.avsc` asks the registry itself whether the "
        "schema is compatible with the latest version under the subject's rule (BACKWARD, "
        "FULL, ...), and prints its reasons when it is not. Nothing is registered.",
        "**Works with** Confluent Platform and Cloud, Redpanda, Karapace and other registries "
        "that speak the Confluent API. `.proto` and `.json` files are sent as Protobuf and "
        "JSON Schema.",
    ],
    "avrodecode": [
        "**Input:** a file with the raw bytes, `--hex` or `--base64` (kafkatail shows values it "
        "cannot decode as hex). Avro container files (`Obj` header) carry their own schema.",
        "**Protobuf** is decoded without the `.proto` file: fields are listed by number with "
        "their wire type, nested messages and text are recognised. Compare the numbers with "
        "the schema the registry shows (`schemaregistry <subject>`).",
        "**Leftover bytes** after an Avro record mean the schema is not the one the producer "
        "used; check the schema id in the message.",
    ],
    "queuedepth": [
        "**Brokers:** RabbitMQ through the management API (the login needs the `monitoring` "
        "tag), ActiveMQ Classic and Artemis through the web console's Jolokia endpoint (port "
        "8161), Amazon SQS through the AWS API with the usual credential chain.",
        "**Columns:** waiting is ready to deliver; in flight is delivered but not yet "
        "acknowledged (SQS: not visible). SQS cannot count consumers, so it shows `-`.",
        "**In a scheduler:** `--warn 1000` exits 1 when a queue has 1000 or more waiting; "
        "`--require-consumers` exits 1 when a queue has messages and no consumer.",
    ],
    "airflowstatus": [
        "**Airflow 2 and 3:** it asks `/api/v2/version` first (Airflow 3, which trades the "
        "login for a token at `/auth/token`) and falls back to `/api/v1` with basic auth. "
        "Set `AIRFLOW_API` to skip the question, or `AIRFLOW_TOKEN` to use a ready token.",
        "**Exit 1** when a component is unhealthy, a DAG file fails to import, or a DAG run "
        "failed in the window (`--since 24h` by default). A triggerer or DAG processor that "
        "never reported is a warning, since not every install runs one.",
        "**Rights:** the Viewer role is enough.",
    ],
    "sparklog": [
        "**Where the log is:** the folder in `spark.eventLog.dir` (the history server reads "
        "the same files). Plain, `.gz`, `.bz2` and `.zstd` files and `eventlog_v2_*` rolling "
        "folders work; lz4, snappy and lzf use Spark-only framing and are refused.",
        "**Skew:** a stage is listed when its slowest successful task takes `--skew` times "
        "(default 3) the median and at least a second, with the executor and the shuffle "
        "read of that task next to the median's.",
        "**Settings:** only a short list of sizing settings is printed, because Spark "
        "properties can hold passwords and keys.",
    ],
    "cronexplain": [
        "**Format:** five fields (minute, hour, day of month, month, day of week) with `*`, "
        "lists, ranges, steps and names (`MON-FRI`, `JAN`), or `@hourly`, `@daily`, "
        "`@weekly`, `@monthly`, `@yearly`. A leading `CRON_TZ=Zone` is understood. Quartz "
        "strings with seconds are refused with a hint.",
        "**Day rule:** when both day of month and day of week are restricted, either one is "
        "enough (`0 0 13 * 5` is the 13th and every Friday), as in Vixie cron.",
        "**Daylight saving:** a run time the clocks skip is listed as skipped. Exit 1 when the "
        "string matches no date (`0 0 31 2 *`).",
    ],
    "backfillplan": [
        "**Ends:** a date (`2024-01-31`) or month (`2024-03`) as the end is included; a time "
        "(`2024-02-01T00:00`) is where the range stops. Windows line up with the calendar "
        "(weeks start on Monday) unless `--no-align`, and the first and last are cut to the "
        "range and marked partial.",
        "**Templates:** `{start}` and `{end}` (end not included), `{last}` (last day or "
        "second included), `{partition}` (`2024-01-31`, `2024-W05`, `2024-01`, `2024-Q1`), "
        "`{index}` and `{count}`; `{start:%Y%m%d}` picks another date format.",
        "**Scripts:** `--as bash`, `powershell` or `cmd` writes a script that prints each "
        "step and stops at the first failing command. Nothing is run by the tool itself.",
    ],
    "s3du": [
        "**Settings:** the same `S3_` names as the `s3` connection check, so one `.env` serves "
        "both; works with AWS and S3-compatible storage through `S3_ENDPOINT`.",
        "**Why is the bucket bigger than its files?** `--versions` adds old versions and "
        "delete markers, which a plain listing never shows. `--by-class` splits the size by "
        "storage class.",
        "**Big buckets:** listing reads 1000 keys per request; `--max-objects` stops early "
        "and exits 1 so a partial total is never mistaken for the whole.",
    ],
    "s3synccheck": [
        "**How content is compared:** the S3 ETag is the file's MD5, or for multipart uploads "
        "the MD5 of the parts' MD5s with the part count. The tool recomputes it with the part "
        "sizes common clients use (8, 16, 5, 64 MiB ...) or `--part-size`.",
        "**Not comparable:** objects encrypted with SSE-KMS or SSE-C have ETags that are not "
        "MD5s; same-size files of that kind are listed apart and do not fail the run.",
        "**Exit 1** when a file is missing on either side or differs in size or content.",
    ],
    "objectfind": [
        "**Filters:** `--name` matches the file name, `--key` the path below the prefix "
        "(both shell patterns, repeatable); `--since`/`--until` take `24h`, `7d` or a date; "
        "`--min-size`/`--max-size` take `500`, `20MB`, `1.5GB`; `--class` a storage class.",
        "**Exit 1** when nothing matches, so `objectfind s3://in/today --name '*.csv' "
        "--since 24h` can gate a job on a file's arrival.",
    ],
    "bucketaudit": [
        "**Fails (exit 1)** when a bucket policy or ACL makes a bucket public. **Warns** when "
        "Block Public Access is not fully on, there is no default encryption, versioning is "
        "off, or versioning keeps old versions forever with no lifecycle rule to expire them. "
        "`--strict` makes warnings fail too.",
        "**Unknown** means the credentials may not read that setting (it needs "
        "`s3:GetBucket*` read rights) or the storage does not implement it, as many "
        "S3-compatible stores do not.",
    ],
    "iamwhoami": [
        "**Credentials:** the usual chain of each cloud: AWS variables, profiles, SSO and "
        "roles; Azure variables, managed identity or `az login`; GCP "
        "`GOOGLE_APPLICATION_CREDENTIALS`, `gcloud auth application-default login` or the "
        "metadata server. Tokens and keys are never printed.",
        "**Probes:** AWS tries three read-only calls (account alias, list buckets, list "
        "regions); Azure lists the subscriptions; GCP asks `testIamPermissions` on the project "
        "which of six common permissions you hold.",
        "**Exit codes:** with no cloud named, clouds without credentials are skipped and the "
        "run fails only when none answer; a named cloud's failure is the exit code.",
    ],
    "registrycheck": [
        "**What it checks:** the tag (or digest) exists, which platforms it is built for, the "
        "size and build date of the chosen platform (default `linux/amd64`), and that the "
        "first layer can really be fetched, so `docker pull` will work. `--tags` lists the "
        "repository's tags in natural order.",
        "**Login:** `REGISTRYCHECK_USER` and `_PASSWORD`, or the entry for that registry in "
        "`~/.docker/config.json`. Credential helpers (`credsStore`) are not run; you get a "
        "warning and an anonymous check. Docker Hub, GHCR, ECR, ACR, GAR, Harbor and "
        "`registry:2` all use the same token flow.",
        "**Plain HTTP:** only for `localhost` and `127.0.0.1`, or with "
        "`REGISTRYCHECK_PLAIN_HTTP=1`.",
    ],
    "presign": [
        "**Clouds:** `s3://` (AWS and S3-compatible storage, SigV4), `gs://` (V4 signed URL) "
        "and `az://` or the blob URL (SAS). The settings are all `PRESIGN_...`, one block per "
        "cloud. Upload links are made with `--put`; a download link is fetched once (the first "
        "byte only) before it is shown, and `--no-try` skips that.",
        "**Signing without a key:** GCS signs through the IAM API when the login has no "
        "private key (`PRESIGN_GCS_SIGNER`, needs Service Account Token Creator). Azure uses a "
        "user delegation key from the Entra login when no account key is set.",
        "**The link is a credential:** anyone who has it can use it until it expires, and "
        "seven days is the most any of the three allows. A link signed with temporary AWS "
        "credentials carries the session token and dies with the session.",
    ],
    "costpeek": [
        "**Sources:** AWS Cost Explorer (`ce:GetCostAndUsage`, USD 0.01 per request, about one "
        "request per run), Azure Cost Management query API on `COSTPEEK_AZURE_SCOPE` (Cost "
        "Management Reader), and the GCP billing export in BigQuery (`COSTPEEK_GCP_TABLE`; the "
        "query is billed to `COSTPEEK_GCP_PROJECT` and scans the export).",
        "**Numbers:** AWS unblended cost, Azure actual cost, GCP cost plus credits. Cost data "
        "lags by up to a day, so today's figure is incomplete.",
        "**Estimate and budget:** for this month the estimate is a straight line (spend so "
        "far / days so far x days in the month). `--budget` judges the estimate when there is "
        "one, otherwise the period's total.",
    ],
    "k8speek": [
        "**Problems (exit 1):** pods failed, unschedulable, waiting in CrashLoopBackOff, "
        "ImagePullBackOff and similar, OOM-killed, at or above `--restarts`, or running but "
        "not ready; deployments with fewer ready replicas than wanted; nodes not Ready, "
        "cordoned or under memory, disk or PID pressure.",
        "**Warning events** of the last `--since` are listed but do not fail the run.",
        "**Access:** the kubeconfig's current context (or `--context`), or the pod's service "
        "account inside a cluster. Listing every namespace needs cluster-wide `list` on pods, "
        "deployments and events; nodes are skipped with a warning when they cannot be listed.",
    ],
    "notify": [
        "**Channels:** Slack incoming webhook, a Teams workflow webhook (Adaptive Card), a "
        "Telegram bot, email over SMTP (STARTTLS, SSL or plain) and any JSON webhook. Every "
        "channel whose settings are filled in gets the message, or only those named in `--to`.",
        "**Failures:** a channel that fails is a warning naming the HTTP status or the error, "
        "never the URL (webhook URLs carry their token). The run fails only when no channel "
        "took the message.",
        "**Same block:** jobnotify, uptimewatch and filewatch send through the same code, "
        "each with its own prefix (`JOBNOTIFY_SLACK_WEBHOOK`, ...).",
    ],
    "retry": [
        "**Waits:** `--delay` doubles each time (`--backoff`) up to `--max-delay`. Full jitter "
        "picks each wait between half and all of it, so retrying jobs spread out; "
        "`--no-jitter` waits exactly.",
        "**When to stop:** after `--attempts`, when the next wait would pass `--deadline`, or "
        "at once when the exit code is not in `--retry-on`. `--timeout` kills one attempt "
        "that hangs (it counts as exit -1).",
        "**Output:** the command's output passes straight through; with `--json` it goes to "
        "stderr so stdout stays one JSON report.",
    ],
    "jobnotify": [
        "**What the message holds:** the job name, `failed (exit N)`, `timed out` or "
        "`succeeded`, how long it ran, the host, the command line and the last `--tail` lines "
        "of its output (stdout and stderr together). Settings values that are secret are "
        "masked in the tail and in the echoed output.",
        "**Exit code:** 1 when the command fails or times out, so the scheduler sees it; 0 "
        "otherwise, even if no channel took the message (that is a warning).",
    ],
    "heartbeat": [
        "**Targets:** a JSON file rewritten atomically (`name`, `host`, `pid`, `beat`, "
        "`time`), a URL pinged with GET, HEAD or POST (the beat as JSON), and a SQLite row per "
        "name that counts beats. Use any mix.",
        "**The other end:** healthchecks.io, Uptime Kuma push monitors and Cronitor alert "
        "when pings stop; for the file, `filewatch --stale` does the same.",
        "**Failures** are logged per beat and the next beat is tried; the run fails only "
        "when no beat reached any target. The ping URL is secret and never printed.",
    ],
    "uptimewatch": [
        "**Targets:** `https://host/path`, with `=301` for an exact status or `~text` for a "
        "word the page must contain, and `host:port` for a TCP connect. Plain URLs are up on "
        "any 2xx or 3xx (redirects are followed).",
        "**Alerts:** one message when a target has failed `--fails` checks in a row, one "
        "when it is back (with how long it was down). Nothing in between.",
        "**`--once`** checks once, alerts on anything down and exits 1, for cron or a scheduler.",
    ],
    "filewatch": [
        "**`--by HH:MM`:** after that local time, alerts once a day when no matching file "
        "has been modified since midnight, and again when it lands. A file modified in the "
        "last `--settle` seconds (30) is still being written and does not count yet.",
        "**`--stale`:** alerts when the newest matching file is older than the duration "
        "(or there are none), and again when a new one arrives.",
        "**Patterns:** a folder means every file in it; otherwise a glob such as "
        "`/data/in/sales_*.csv`. `**` matches subfolders with `--recursive`.",
    ],
    "loggrep": [
        "**Records, not lines:** a line that starts with a timestamp starts a record; lines "
        "without one (stack traces, wrapped messages) belong to it, so filters see and print "
        "the whole record.",
        "**Timestamps:** ISO 8601 and log4j (`2026-12-06 01:05:00,123`), Apache and nginx "
        "(`[06/Dec/2026:01:05:00 +0000]`), syslog (`Dec  6 01:05:00`, this year) and JSON lines "
        "(`time`, `ts`, `@timestamp`, epoch seconds or millis). Times without a zone are in "
        "`LOGGREP_TZ`, or this computer's zone.",
        "**Files:** plain, `.gz`, `.bz2` and `.xz`; folders and globs expand; `-` reads "
        "stdin. Exit 1 when nothing matched.",
    ],
    "timeline": [
        "**Order:** each log is read in its own order and the records are merged by time, so "
        "a log that is not in time order merges only roughly. Records before a log's first "
        "timestamp are left out (and counted in a warning).",
        "**Zones:** `TIMELINE_TZ` applies to stamps without a zone; `file@+02:00` overrides it "
        "for one file. Output times are in the local zone, or UTC with `--utc`.",
        "**Same reader as loggrep:** formats, compression and multi-line records work the same.",
    ],
    "errorgroup": [
        "**Masking:** timestamps, UUIDs, e-mail addresses, IP addresses, hex ids, quoted values "
        "and numbers become `<time>`, `<uuid>`, `<email>`, `<ip>`, `<hex>`, `<str>` and `<n>`; "
        "the level word is dropped. For JSON lines the `msg` or `message` field is used.",
        "**Stack traces:** the example keeps up to 40 lines of the first record; `cause` is "
        "the last `...Exception`/`...Error` line. `--by-cause` groups on that line instead of "
        "the first, which separates one log statement with different causes.",
        "**Levels:** errors and worse by default, `--level warn` adds warnings, `--all` takes "
        "every record (use `-e` to pick).",
    ],
    "portwho": [
        "**Admin rights:** without them, Linux and Windows still list every socket but hide the "
        "process of other users' sockets (shown as `pid hidden`); macOS refuses the list "
        "entirely. Run it with `sudo` or as administrator to see everything.",
        "**Secrets:** values after `--password`, `--token`, `-p` and passwords inside URLs on "
        "a command line are replaced with `***` in all output.",
        "**Free ports:** a port nobody holds is listed under `free`, so the same command answers "
        "'is 8080 free?'.",
    ],
    "diskhog": [
        "**Sizes include sub-folders:** a folder's size is everything below it, so the top of "
        "the list is often the root itself; read down the list to find where the space goes.",
        "**Safe walk:** it never follows symbolic links or junctions and stays on the file "
        "system it started on, so mounted shares are not counted.",
        "**Growth:** `--save` writes folder sizes to a small JSON file (written atomically); "
        "`--compare` with that file on a later run lists what grew most. Save and compare in "
        "one run to keep a rolling snapshot.",
    ],
    "envaudit": [
        "**What is hidden:** values of names containing password, secret, token, key, auth, "
        "credential, cookie, session, private or sig, names matching `ENVAUDIT_HIDE`, and "
        "passwords inside URLs and connection strings. Hidden values show their length only.",
        "**Shadowed commands:** a command found in two PATH folders runs from the first one; "
        "use `whichall` to see each copy's version.",
        "**Windows:** PATH folders compare case-insensitively and commands are found by "
        "`PATHEXT` (`.exe`, `.cmd` and so on).",
    ],
    "whichall": [
        "**Order:** copies are listed in PATH order and the `*` marks the one that runs; the "
        "real location follows symbolic links (for example `/usr/bin/java` to the JDK).",
        "**Versions:** each copy is run once with `--version` (or `--version-flag`), with no "
        "input and a timeout of `WHICHALL_TIMEOUT` seconds. Use `--no-version` to run nothing.",
        "**Exit code:** 1 when any command is not on PATH at all, so scripts can test for it.",
    ],
    "javacheck": [
        "**Where it looks:** JAVA_HOME, the `java` on PATH (links followed to the real JDK), "
        "`/usr/lib/jvm`, `/Library/Java/JavaVirtualMachines`, `C:\\Program Files\\Java` and "
        "other vendor folders, SDKMAN and `~/.jdks`, plus `JAVACHECK_DIRS`.",
        "**Truststore:** read with that JDK's own `keytool -list -rfc`, so JKS and PKCS12 both "
        "work. The password goes to keytool through an environment variable, never the command "
        "line; `changeit` (Java's published default) is used when `JAVACHECK_STOREPASS` is "
        "empty.",
        '**Corporate CA:** `--find "Corp Root"` exits 1 when no CA\'s name or alias contains '
        "the text, so it works as a check in scripts.",
    ],
    "pythoncheck": [
        "**Pythons:** every `python`, `python3` and `python3.N` on PATH (links to the same "
        "file count once) and, on Windows, the `py` launcher's list. Each one is run once with "
        "`-I` to read its version, OpenSSL, pip and certifi.",
        "**Bundles:** `PIP_CERT`, `REQUESTS_CA_BUNDLE`, `SSL_CERT_FILE`, each Python's certifi "
        "and pip's own vendored copy. `--ca` passes when every certificate in your file is in "
        "a bundle; `--url` tries a real handshake with each (through `HTTPS_PROXY` when set).",
        "**Fixing a missing CA:** point `PIP_CERT` and `REQUESTS_CA_BUNDLE` at a bundle that "
        "has it, or install `truststore` so Python uses the system store.",
    ],
    "limits": [
        "**Open files:** each process's count is compared with its own soft `nofile` limit "
        "(Linux), which may differ from your shell's `ulimit -n` when a service sets its own.",
        "**Without admin rights** other users' processes cannot be read; they are counted in "
        "a warning. Run with `sudo` for the full list.",
        "**Windows:** no ulimits; it lists handle counts and the dynamic port range from "
        "`netsh`. Ephemeral ports in use count local ports in that range, not listeners.",
    ],
    "procwatch": [
        "**Picking processes:** `--pid` (repeatable) watches those until they exit; `--name` "
        "is a regex on the name or command line and also catches processes started later.",
        "**CPU:** percent of one core over the interval, so a busy multithreaded process can "
        "show more than 100.",
        "**CSV:** appended with a header when the file is new, one row per process per round, "
        "flushed each round so you can chart it while it runs. Command lines are not written.",
    ],
    "webhookcatch": [
        "**Safe default:** it listens on 127.0.0.1 only. Use `--host 0.0.0.0` (and open the "
        "firewall) when the sender is another machine.",
        "**Secrets:** values of `Authorization`, `Cookie`, API key, token and signature "
        "headers, and of token-like query values, are replaced with `***` on screen and in "
        "saved files.",
        "**Answer:** every request gets `WEBHOOKCATCH_STATUS` (200) and `WEBHOOKCATCH_REPLY`; "
        "use `--status 500` to test the sender's retries.",
    ],
    "mockapi": [
        "**Layout:** `users.json` answers `GET /users`, `users/7.json` answers `GET /users/7`, "
        "`users/_id.json` answers any `GET /users/<x>`, `users.POST.json` answers "
        "`POST /users`, and `index.json` answers a folder's own path. Unknown paths get 404 "
        "with the list of routes.",
        '**Status and headers:** a fixture like `{"$mock": {"status": 409, "headers": '
        '{"Retry-After": "5"}, "delay": 1, "body": {...}}}` controls its answer. POST answers '
        "201 by default.",
        "**Chaos:** `--delay 0.2-1.0` adds a random delay and `--error-rate 0.1` answers 10% "
        "of requests with 500; `--seed` makes both repeatable. Paths cannot leave the folder.",
    ],
    "httpbench": [
        "**Percentiles** use the nearest-rank method over successful round trips (any status "
        "code); connection errors count as failures but not in latency.",
        "**Pass limits:** by default any failed request (connection error or status 400 and "
        "above) fails the run; `--max-errors 0.01` allows 1%. `--max-p95-ms` fails a slow run.",
        "**Limits:** at most 100,000 requests and 200 workers, from one machine. Only test "
        "services you own or are allowed to test.",
    ],
    "harreplay": [
        "**Saving a HAR:** in Chrome or Edge DevTools, Network tab, right-click a request, "
        "Save all as HAR with content. Firefox: the gear menu, Save All As HAR.",
        "**What is sent:** the recorded method, URL, headers and body; pseudo-headers "
        "(`:authority`), `Host`, `Content-Length` and `Accept-Encoding` are left for the "
        "client to set. `--no-cookies` drops cookies and `-H` replaces a header.",
        "**Secrets:** HAR files hold live cookies and tokens. They are hidden in the output, "
        "but treat the file itself like a password and delete it when done.",
    ],
    "openapitry": [
        "**Specs:** OpenAPI 3 and Swagger 2, JSON or YAML, from a file or an address. Local "
        "`$ref`s to shared parameters are followed; the base address comes from the first "
        "`servers` entry (or `host` and `basePath`), or `--base`.",
        "**Parameters:** `-p name=value` goes into the path, a header or the query, as the "
        "spec says; names the spec does not know go into the query. Path parameters are "
        "always required.",
        "**Token:** `OPENAPITRY_TOKEN` is sent as a Bearer header, or as-is in "
        "`OPENAPITRY_AUTH_HEADER` (for example `X-API-Key`). It never appears in the output.",
    ],
    "graphqltry": [
        "**Introspection** is often turned off in production. Then ask the team for the "
        "schema file (SDL) or try a test server; queries still work without it.",
        "**Variables:** `--var id=42` is sent as the number 42 and `--var flag=true` as a "
        "boolean; quote JSON for strings that look like numbers, or use `--vars`.",
        "**Exit code:** 1 when the answer has `errors`, even with partial data, so scripts notice.",
    ],
    "soapcall": [
        "**WSDL 1.1** with SOAP 1.1 or 1.2 bindings, document or RPC style. The input's "
        "fields come from the schema in the WSDL's `types` (one level); imported XSD files "
        "are not followed, so use `--body` for deep or imported structures.",
        "**Skeleton:** `--skeleton` prints the envelope it would send, so you can copy it into "
        "a file, fill the nested parts and send it with `--body @file.xml`.",
        "**Faults:** a SOAP fault exits 1 and shows its code and text, whatever the HTTP "
        "status. `SOAPCALL_PASSWORD` is sent with HTTP Basic and never printed.",
    ],
    "curlconvert": [
        "**Copy as cURL:** browsers copy requests with many headers (cookies, `sec-ch-*`); "
        "the code keeps them all, so delete the ones the API does not need.",
        "**Secrets:** `Authorization`, `Cookie`, API key headers and `-u` passwords become "
        "`os.environ[...]` lookups and are hidden in the output; set those variables before "
        "running the code, or pass `--keep-secrets`.",
        "**Supported:** `-X -H -d --data-raw --data-binary --data-urlencode --json -F -u -b "
        "-A -e -k -L -G -m -x --url`. Other options stop with `UNSUPPORTED` and name the "
        "option. `--to-curl` reads literal values only.",
    ],
    "llmping": [
        "**Providers:** `openai` covers OpenAI and compatible servers (vLLM, Ollama, LiteLLM, "
        "LM Studio: set `LLMPING_BASE_URL` to their `/v1`), `anthropic` the Anthropic API, "
        "`azure` Azure OpenAI (the model is the deployment name).",
        "**Cost:** the tiny call asks for at most 16 tokens and is billed like any request; "
        "`--no-call` only lists models and spends nothing.",
        "**Reasons:** 401 means a wrong or revoked key, 403 no access to that model or "
        "region, 404 a wrong address, model or deployment, 429 a rate limit or an empty "
        "quota or credit balance.",
    ],
    "linkcheck": [
        "**Depth:** the start page is depth 0. Pages up to `--depth` links away are fetched "
        "and their links are checked; links on the deepest pages are checked with HEAD but "
        "not followed.",
        "**Politeness:** it honours `robots.txt`, sends `User-Agent: debox-kit-linkcheck`, uses "
        "4 parallel requests and stops at `LINKCHECK_MAX_PAGES`. Use `--ignore-robots` only "
        "on your own site.",
        "**HEAD refused:** servers that answer 403, 405 or 501 to HEAD are asked again with "
        "GET before a link is called broken.",
    ],
    "diffdir": [
        "Files are compared by SHA-256. `--quick` compares sizes only, which is faster on big"
        " trees but misses an edit that keeps the size.",
        "Paths are matched case-insensitively on Windows. `--ignore` takes a name or a glob and"
        " applies at any depth; `DIFFDIR_IGNORE` holds the defaults, comma separated.",
    ],
    "encode": [
        "`basic` asks for the password (or reads `ENCODE_PASSWORD`) and prints the whole header;"
        " `basic -d` shows the user and only the password's length.",
        "Binary output (for example `gzip -d`) needs `-o FILE`, so it never garbles the terminal.",
        "`base85` is the RFC 1924 alphabet that git and Python use; `ascii85` is the PDF and"
        " PostScript one, with or without `<~ ~>`.",
    ],
    "envdiff": [
        "Reads `.env`, `.properties`, YAML (every document merged in order), JSON and TOML,"
        " flattened to dotted keys, so `server.port` in YAML matches `server.port=` in"
        " properties.",
        "Values stay hidden unless you pass `--show-values`; keys that look like secrets"
        " (password, token, key, secret) stay hidden even then.",
    ],
    "jsonyaml": [
        "YAML is read with the safe loader, so tags like `!!python/object` are refused.",
        "TOML has no null and needs a table at the top; such input fails with `CANNOT_CONVERT`"
        " instead of being changed quietly.",
    ],
    "regextest": [
        "Uses Python's `re`. `(?<name>...)` from other languages is read as `(?P<name>...)` with"
        " a warning; PCRE-only syntax such as `\\h` or `[[:digit:]]` is flagged.",
        "`--expect` makes a missing match exit 1, which suits CI checks.",
    ],
    "epoch": [
        "Numbers are read as seconds, millis, micros or nanos from their size (below 1e11 is"
        " seconds). Say `--unit` when a value is ambiguous, such as a small millisecond count.",
        "ISO text without an offset is read in the chosen zone (`--tz`, `EPOCH_TZ`, or this"
        " computer's), which is what a person usually means.",
    ],
    "fileshare": [
        "Every request needs the password. Without `FILESHARE_PASSWORD`, a new one is made at"
        " each start and shown once; pass it on to whoever downloads.",
        "Dotfiles, links that point outside the folder and `..` paths are refused. Uploads are"
        " off unless `--upload`, never overwrite (a copy gets ` (1)`), and stop at"
        " `FILESHARE_MAX_MB`.",
        "It is plain HTTP: use it on a network you trust, and stop it when done (`--duration`).",
    ],
    "freeport": [
        "A port is free when this computer lets the script bind it, so a port held by another"
        " program, or reserved by Windows, counts as taken.",
        "`--check` exits 1 when any port is taken, which suits a start script.",
    ],
    "gitstats": [
        "Merge commits are left out, because their diff repeats work already counted. Binary"
        " files count as touched but add no lines.",
        "Names come from git, so a `.mailmap` in the repository merges an author's aliases.",
    ],
    "render": [
        "Templates run in Jinja's sandbox, and a missing value is an error, not an empty string.",
        "With `--csv`, every row is rendered before any file is written, so one bad row leaves"
        " nothing half done. File names stay inside the output folder.",
    ],
    "textclean": [
        "The default clean: control characters (not tabs or line breaks), invisible characters"
        " (zero-width space, BOM, soft hyphen, direction marks) and odd spaces go; line endings"
        " become `\\n`; Unicode becomes NFC; lines are trimmed; empty lines at the start and"
        " end go. The zero-width joiner stays, because emoji need it.",
        "Every step has a switch (`--keep-controls`, `--keep-invisible`, `--keep-spaces`,"
        " `--trim`, `--empty-lines`, `--normalize`) and the last three have settings in `.env`.",
        "It warns with a count of each hidden character it removed; `--reveal` shows them in"
        " place as `<U+200B>` without changing anything.",
    ],
    "fakedata": [
        "People are consistent within a row: name, gender, birth date, email and CCCD belong to"
        " one person, and the CCCD carries that person's gender, century and birth year. Tax"
        " codes carry a valid check digit.",
        "Emails use example domains and English phones use 555 numbers, so nothing can reach a"
        " real person. CSV files get a BOM so Excel shows Vietnamese correctly (`--no-bom` to"
        " drop it).",
    ],
    "loadtable": [
        "Batches go in one transaction: a refused batch rolls everything back and names the"
        " rows. A table made by `--create` stays, because most databases commit DDL at once.",
        "`--create` sizes text columns at twice the longest value in the file (at least 50), so"
        " check the CREATE statement with `--dry-run` before loading real volumes.",
    ],
    "masker": [
        "Masking is deterministic for one `MASKER_KEY`: the same input always gives the same"
        " output, so masked keys still join across tables and runs. Keep the key secret; anyone"
        " with it can test guesses against tokens.",
        "`--auto` reads column names (email, phone, cccd, ho_ten, dia_chi, ngay_sinh, luong, ...)"
        " and always shows its plan; check it with `--dry-run`, because a column it does not"
        " recognise is kept as it is.",
    ],
    "subset": [
        "Parents of every row come along, up to the top; parents never fan out to their other"
        " children, so the slice stays small. `--children N` adds child rows down N levels.",
        "The target's tables must already exist. Rows go in parent-first order in one"
        " transaction; a foreign key cycle needs the target to defer its checks.",
    ],
    "numwords": [
        "Writes amounts the way Vietnamese invoices and cheques do: `1.250.000` becomes"
        ' "Một triệu hai trăm năm mươi nghìn đồng". Dots, commas and spaces in the number are'
        " ignored.",
        "Regional words are switches: `--zero-tens linh` instead of `lẻ`, `--thousand ngàn`"
        ' instead of `nghìn`, and `--even` adds "chẵn" to round amounts.',
    ],
    "vnlunar": [
        "Uses Hồ Ngọc Đức's astronomical algorithm for UTC+7, so leap months and Tết match the"
        " Vietnamese calendar, which differs from the Chinese one in some years (Tết 1985).",
        "`--lunar 15/8/2026` converts back to a solar date; add `--leap` for a leap month. A"
        " lunar date that does not exist is refused, not guessed.",
    ],
    "workdays": [
        "Public holidays follow the Labour Code: New Year, Tết (eve plus four days), Giỗ Tổ,"
        " 30/4, 1/5, 2 September plus the day next to it, and 24/11 from 2026. A holiday on a"
        " weekend gives a compensatory day off.",
        "The government moves days each year (bridge days and make-up Saturdays). Put them in"
        " `WORKDAYS_EXTRA_OFF` and `WORKDAYS_EXTRA_WORK`; it warns while both are empty.",
    ],
    "vnid": [
        "Checks shape and the parts that can be checked offline: CCCD province, gender and"
        " century digit; the MST check digit; mobile prefixes and carriers; Luhn for cards. A"
        " valid number may still not be issued to anyone.",
        "With `--file` it adds `vnid_valid`, `vnid_kind` and `vnid_detail` columns and exits 1"
        " when any value is invalid, so it can gate an import.",
    ],
    "vietqr": [
        "The payload follows the NAPAS VietQR (EMVCo) format with a CRC16 checksum; any"
        " Vietnamese banking app scans it. With `--amount` the code is dynamic and the payer"
        " cannot change the amount.",
        'Messages lose their accents ("Hóa đơn" becomes "Hoa don"), because bank apps show'
        " only plain characters reliably. Images need `segno`, which `uv run` installs.",
        "`--decode` checks the checksum before it shows anything, so a changed or cut payload"
        " is refused.",
    ],
    "tzconvert": [
        "A time without an offset is read in the `--from` zone (default this computer's);"
        " daylight saving is applied for the date given, so the same meeting can shift by an"
        " hour between March and November.",
        '"Outside working hours" means before or after `--hours` (default 9-18) or on a'
        " weekend. `--find` lists the whole hours of a day, in the first zone, that suit"
        " everyone.",
        "City aliases cover common business cities; any IANA name works, and `--zones` searches"
        " both.",
    ],
    "bulkrename": [
        "Nothing changes without `--apply`; the preview is the same list, so check it first.",
        "It refuses the whole batch when two files would get one name, a new name is taken,"
        " or a name Windows cannot hold (`con.txt`, `a?.txt`, a trailing dot). Names that"
        " differ only in case count as the same, as on Windows and macOS.",
        "Renames go through temporary names, so swaps and case-only changes work. If a rename"
        " fails midway, files not yet renamed are put back. `--undo undo.csv` writes a map that"
        " `--map undo.csv --apply` reverses.",
    ],
    "excelcompare": [
        "Cells are compared by position; inserting a row shifts everything below it, so it"
        " shows as many changes. Trailing spaces and empty text are ignored unless you add"
        " `--keep-spaces`.",
        "By default formulas are compared as written. `--values` compares the results Excel"
        " last saved; files saved by scripts may hold no results.",
        "It exits 1 when the workbooks differ and 0 when they match, so it can gate a script.",
    ],
    "excelmerge": [
        "Values are copied, not formatting, formulas or charts; a formula cell keeps the result"
        " Excel last saved.",
        "`--stack` matches columns by header name and warns when the inputs' headers differ;"
        " a column missing from one input is left empty for its rows.",
        "Sheet names are cut to Excel's 31 characters and made unique; characters Excel does"
        " not allow in sheet or file names become `_`.",
    ],
    "qr": [
        "The Wi-Fi password comes from `QR_WIFI_PASSWORD` or a prompt and is never printed;"
        " anyone who scans the code can read it, so print it only where guests should join.",
        "Error level M (the default) survives a smudge; use H for codes printed small or on"
        " rough surfaces, L to fit more text.",
    ],
    "imageshrink": [
        "Copies go to `-o`; originals change only with `--in-place`. Phone photos are turned"
        " upright before EXIF (camera, time, GPS) is removed, so they do not end up sideways.",
        "Colour profiles are kept. Transparent images saved as JPEG get a white background."
        " Animated GIFs are left alone.",
    ],
    "pdftools": [
        "Pages are counted from 1, and lists keep your order: `--pages 3,1-2,10-` puts page 3"
        " first. `rotate` turns clockwise.",
        "`text` reads the text layer only; a scanned PDF has none and needs OCR, which it"
        " warns about. `tables` finds tables drawn with lines best.",
        "Protected files open with `PDFTOOLS_PASSWORD`; outputs are written without protection.",
    ],
    "mailsend": [
        "It really sends a message; `--dry-run` builds it and checks the settings without"
        " connecting.",
        "SMTP logs in only over TLS unless `MAILSEND_ALLOW_PLAIN=1`. Microsoft 365 may need SMTP"
        " AUTH turned on for the mailbox; Graph needs an app with the Mail.Send application"
        " permission and admin consent, and sends at most 3 MB of attachments.",
        "Passwords, client secrets and tokens are never printed.",
    ],
    "portscan": [
        "**Open, refused, filtered:** open means something accepted the connection; refused "
        "means the host answered but nothing listens on that port (the firewall is fine); "
        "filtered means no answer before the timeout, almost always a firewall dropping it.",
        "**Proving a firewall request:** put the rows of the request in a file, run "
        "`./run.sh --file request.txt --json > result.json` from the source machine and attach "
        "the result to the ticket.",
        "**Only TCP connects** are made and nothing is sent, so it is safe against databases "
        "and production services. For UDP use the listener on the far side.",
    ],
    "dnscheck": [
        "**Split-horizon DNS:** a company DNS often answers inside names with private addresses "
        "and the internet with public ones. Compare `--servers 10.0.0.53,8.8.8.8` to see both.",
        "**The `os` line** is what programs actually get: it includes the hosts file and VPN "
        "resolvers. When it differs from `system`, look at the hosts file first.",
        "**SRV records** (`_ldap._tcp.corp.example`, `_kerberos._udp...`) show which domain "
        "controllers a Windows domain advertises.",
    ],
    "csvdoctor": [
        "**Never changes the original.** `--fix` writes `<name>.fixed.csv` (UTF-8, `\\n`, the "
        "same delimiter) and `<name>.rejects.csv` with the line number of each broken row.",
        "**Vietnamese files from old Windows tools** are often cp1258 or cp1252; when the "
        "guessed encoding shows wrong letters, pass `--encoding cp1258`.",
        "**For Excel,** add `--bom`: Excel needs the byte order mark to read UTF-8 accents.",
        "**A broken row** usually has a delimiter or a line break inside a value that was not "
        "quoted; fix the export to quote text, or repair the rows listed in the rejects file.",
    ],
    "diffdata": [
        "**CSV values are compared as text,** so `007` and `7` differ and `1.50` and `1.5` "
        "differ; add `--numeric` to compare numbers by value.",
        "**The key must be unique** on both sides; when it is not, add columns "
        "(`--key order_id,line_no`) instead of getting a wrong diff.",
        "**Big files** work: DuckDB streams them, so files larger than memory are fine.",
        "**`--out diff/`** writes `added.csv`, `removed.csv` and `changed.csv` (one row per "
        "changed value, with the key, the column, the old and the new value).",
    ],
    "tablechecksum": [
        "**Only SELECT runs.** Every row is read once (twice for tables that differ), so run "
        "it off-peak on very large tables.",
        "**Across engines** values are compared by meaning: `1.50` = `1.5`, a date = a "
        "timestamp at midnight, `true` = `1`, time zones converted to UTC.",
        "**Oracle quirks:** `TABLECHECKSUM_EMPTY_IS_NULL=1` because Oracle stores `''` as NULL; "
        "`TABLECHECKSUM_TRIM=1` when CHAR columns became VARCHAR.",
        "**Floating point:** FLOAT and BINARY_DOUBLE values that were rounded by the migration "
        "show as changed; leave such columns out with TABLECHECKSUM_IGNORE when that is expected.",
        "**Passwords** go in TABLECHECKSUM_SOURCE_PASSWORD and _TARGET_PASSWORD, not in the "
        "URLs, and are never printed.",
    ],
    "kafkatail": [
        "**Safe on production:** a new throwaway consumer group each run, offsets never "
        "committed, so no real consumer moves.",
        "**Where to start:** `end-10` (default) shows the last 10 per partition; `beginning`, an "
        "offset, an ISO time or an age like `15m` or `2h` also work.",
        "**Avro** in the Confluent wire format needs KAFKATAIL_REGISTRY_URL; without it the "
        "message shows as `avro?` with its schema id.",
        "**Logins:** plain and SCRAM over TLS. For OAuth or Kerberos, check the connection with "
        "the `kafka` tool first.",
    ],
    "sysinfo": [
        "**For a ticket:** `./run.sh --json > facts.json` and attach it; run it on the working "
        "and the broken machine and diff the two files.",
        "**Safe to share:** proxy passwords are replaced by `***`. Host names, user name and IP "
        "addresses are shown, so check before posting publicly.",
        "**Java:** shows the `java` on PATH and JAVA_HOME separately; when they differ, tools "
        "that use JAVA_HOME (Spark, Maven, many launchers) run another Java than your shell.",
        "**ODBC:** on Windows the 64-bit drivers registered in the registry; on Linux and macOS "
        "the sections of `odbcinst.ini`.",
        "**Disks:** mounts under 1 GB (snap, squashfs) are left out; add a folder to "
        "SYSINFO_PATHS to see the space where it lives.",
    ],
    "certgen": [
        "**Self-signed or a local CA?** A self-signed certificate must be trusted one by one. "
        "For a team, make one CA (`--mode ca`), trust its `.crt` once on each machine, and sign "
        "every server with `--mode signed`; servers then send `*.fullchain.crt`.",
        "**Trusting the CA:** Windows `certutil -addstore Root team-dev-ca.crt` (admin); macOS "
        "Keychain Access, System, Always Trust; Linux copy to `/usr/local/share/ca-certificates/` "
        "and run `update-ca-certificates`; Java `keytool -importcert -cacerts -file ...`.",
        "**For a real CA:** `--mode csr` writes the key and the CSR; send only the `.csr`. The "
        "key never leaves this machine and is written readable by you only.",
        "**Windows, IIS and Java** take the `.pfx` (`--pfx`). Set `CERTGEN_PFX_PASSWORD` in the "
        "environment; without one the PFX is unprotected.",
        "**Browsers** refuse server certificates valid for more than 397 days and always check "
        "the names in CERTGEN_SANS, not the common name.",
    ],
    "uuidulid": [
        "**Which version for database keys?** v7 (or a ULID): random enough to be unguessable, "
        "but ordered by time, so B-tree indexes stay compact. v4 is fully random; v1 and v6 "
        "carry the machine's MAC address unless it is random.",
        "**Repeatable IDs:** v5 (SHA-1) or v3 (MD5) always give the same UUID for the same "
        "namespace and name, e.g. `--namespace url --name https://example.com/order/42`.",
        "**ULID vs UUID:** a ULID is the same 128 bits written as 26 Crockford base32 letters; "
        "`decode` shows the UUID form, which fits a `uuid` column.",
        "**Windows GUIDs:** `--upper --braces` prints `{XXXXXXXX-...}`; decode accepts braces, "
        "`urn:uuid:` and hex without dashes.",
        "**Bulk:** `--count 100000` writes one per line, ready to pipe into a file or a loader.",
    ],
    "jwtdecode": [
        "**The token stays private.** It is never printed, and neither is the secret. The claims "
        "are, so mind what you paste them into: they can hold names and emails.",
        "**Keep it out of shell history:** `pbpaste | ./run.sh -` (macOS), `Get-Clipboard | "
        "run.cmd -` (Windows) or `xclip -o | ./run.sh -`. A leading `Bearer ` is ignored.",
        "**Azure AD / Entra, Keycloak, Okta:** use the issuer's JWKS URL, e.g. "
        "`https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys` or "
        "`https://<keycloak>/realms/<realm>/protocol/openid-connect/certs`.",
        "**Expired is not an error:** an expired token decodes with a warning and exit 0, so "
        "you can still read it. A wrong signature, audience or issuer exits 3.",
        "**JWE tokens** (five parts) are encrypted; only their header can be read without the "
        "private key.",
    ],
    "peek": [
        "**Nothing leaves the machine.** The file is read locally by DuckDB; only what you see "
        "on screen is produced.",
        "**Old Vietnamese or Windows exports:** pass `--encoding cp1258` (Vietnamese Windows), "
        "`--encoding latin-1` or `--encoding utf-16`. Any codec Python knows works; the file is "
        "converted to UTF-8 in a temporary folder first.",
        "**Big files:** the row count reads the whole file, but nothing is loaded into memory "
        "at once; Parquet counts come from its metadata and are instant.",
        "**Reusing the CSV options:** the sniffed delimiter, quote and header are printed and "
        "are in `--json` (`csv_options`), ready for a loader or `read_csv` call.",
        "**Excel:** formulas show their last saved values. Old `.xls` files are not read; save "
        "them as `.xlsx` first.",
    ],
    "tlsinspect": [
        "**Browser happy, Java or Python not?** Look for `missing_intermediate`: browsers fetch "
        "a missing intermediate certificate themselves, other clients do not. The fix is on the "
        "server: serve the full chain (leaf, then intermediates).",
        "**Private CA:** `--ca corp-root.pem` (or `TLSINSPECT_CA`) trusts your company root "
        "instead of this machine's store; that is what `trusted` then means.",
        "**Old protocols:** `not testable here` means this machine's OpenSSL will not even try "
        'TLS 1.0/1.1, so the answer is unknown, not "refused".',
        "**Behind a proxy:** port 443 goes through `HTTPS_PROXY` with CONNECT unless "
        "`NO_PROXY` covers the host or `TLSINSPECT_DIRECT=1`. Other ports always connect directly.",
        "**Database and LDAP ports** (Oracle TCPS 2484, LDAPS 636, Kafka 9093) speak TLS from "
        "the first byte and work. Protocols that start in plain text and upgrade (SMTP "
        "STARTTLS, Postgres) show `NO_TLS`.",
    ],
    "oracleunwrap": [
        "**Your code only.** Wrapping is how vendors protect their packages, and many licences "
        "forbid reverse engineering. Use this to recover source your team wrote and lost.",
        "**Which versions?** Code wrapped by Oracle 10g and later (including 19c, 21c and 23ai) "
        "uses the format this tool decodes. Oracle 9i and older wrapped differently; those files "
        "are reported as `OLD_FORMAT`.",
        "**From the database:** `--db` reads `ALL_SOURCE`, so the account must see the object "
        "(its owner, or `SELECT ANY DICTIONARY`/`DBA` rights for other schemas). `OWNER.*` "
        "unwraps every wrapped object of a schema.",
        "**Output:** each object becomes a `CREATE OR REPLACE ... /` script you can run in "
        "SQL*Plus or SQLcl. Comments inside the original are kept; the original formatting may "
        "differ where `wrap` normalised it.",
        "**Encoding:** source is written as UTF-8. Text that is not valid UTF-8 is read as "
        "Latin-1 rather than failing.",
    ],
    "listener": [
        "**The usual test:** run it on the target machine (`./run.sh --tcp 1521`), then from the "
        "source machine `telnet <target> 1521`, `nc -vz <target> 1521` or, on Windows, "
        "`Test-NetConnection <target> -Port 1521`. A banner or `TcpTestSucceeded: True` means the "
        "path is open; the listener's log shows the caller's address as the target sees it (NAT "
        "and proxies show up here).",
        "**Nothing arrives?** Check the host firewall on the listener's side first: Windows asks "
        "once to allow Python or uv through the firewall; on Linux check `firewall-cmd` or "
        "`iptables`. A cloud security group or a network firewall can drop it too.",
        "**Testing the real port while the service is down:** stop the service first, because "
        "two programs cannot hold one port (`PORT_IN_USE`). Ports below 1024 need admin rights.",
        "**UDP has no handshake:** a UDP test only proves something if the listener logs the "
        "datagram, or the sender gets the banner back. `nc -u <target> 514` then type a line.",
        "**TLS:** `LISTEN_TLS=1` makes a throwaway self-signed certificate for the machine's "
        "names and addresses; use `curl -k` or `openssl s_client -connect <target>:8443` to test.",
    ],
}
