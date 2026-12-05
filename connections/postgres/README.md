# PostgreSQL tools

The PostgreSQL adapter (`debox.modules.database.types.postgres.adapter.PostgresAdapter`)
provides the same engine-neutral operations as Oracle with `platform` set to `postgres`:
a staged **connection test**, an account **permissions report**, a **catalog snapshot** and
**extracts** into Parquet dataset versions. It uses [psycopg 3](https://www.psycopg.org/psycopg3/).
Connections run in autocommit mode with `default_transaction_read_only=on`, so nothing
can write. DDL export is not provided: `db ddl --platform postgres` reports `unsupported`
(exit code 4).

```sh
uv sync --extra postgres --extra data
```

## Connection settings

| Setting | Flag | Environment variable |
| --- | --- | --- |
| Database | `--dsn host[:port]/database` or `--host`, `--port` (default 5432), `--database` | `DEBOX_POSTGRES_DSN` |
| User | `--user` | `DEBOX_POSTGRES_USER` |
| Password | none, by design | `DEBOX_POSTGRES_PASSWORD`, or another variable named with `--password-env`; otherwise the vault or a prompt on a terminal |

`--dsn` accepts only `host[:port]/database`. URIs (`postgresql://…`), key/value strings
and anything holding a user, password or options are refused, so a secret can never
travel in a connection string.

```sh
debox db test-connection --platform postgres --dsn localhost:5433/debox --user debox_reader
debox db permissions --platform postgres --dsn localhost:5433/debox --user debox_reader \
    --table debox_owner.customers --table debox_owner.transactions \
    --routine debox_owner.account_count --require-privilege CREATEDB
debox db catalog --platform postgres --dsn localhost:5433/debox --user debox_reader \
    --schema debox_owner
debox db extract --platform postgres --dsn localhost:5433/debox --user debox_reader \
    --table debox_owner.customers --where "country_code = %(cc)s" --bind cc=VN --dataset vn
```

Names fold to lowercase unless quoted (`debox_owner.customers`, `s."MixedCase"`).

* **Connection test**: the Oracle stages, with TLS skipped (libpq negotiates it during
  login; the `session` stage reports whether TLS is in use). Errors are classified by
  SQLSTATE: `28P01`/`28000` authentication, `42501` permission, `42P01`/`3F000` not
  visible (permission), `08*` network, `3D000` unknown database and `42601` syntax
  (invalid input), `57014` timeout or cancel.
* **Permissions**: role memberships (direct and inherited), role attributes, database
  privileges, table and routine grants (`information_schema.role_*_grants`), probes of
  `pg_catalog` and monitoring views, and `--table` / `--routine` checks through
  `has_table_privilege`, `has_function_privilege` and `has_schema_privilege`. Missing access
  gets proposed grants, including `GRANT USAGE ON SCHEMA` when that is missing too.
  `--require-privilege` takes a role attribute (`CREATEDB`, ...) or a database privilege
  (`CONNECT`, `CREATE`, `TEMPORARY`).
* **Catalog**: read from `pg_catalog`, which lists every object regardless of grants
  (visibility `all`). Partitions are listed in `partitions`, not `objects`; `source_code`
  holds view, function and trigger definitions; `dependencies` holds view references only.
* **Extract**: a server-side cursor read with an explicit Arrow schema. Integers keep their
  width, `numeric(p,s)` is `decimal128(p,s)` (`decimal256` above 38 digits), and `numeric`
  without precision follows the Oracle `NUMBER` policy (`--number-as`, `--number-scale`).
  `timestamptz` becomes UTC, `date` is `date32`, `bytea` is binary, and other types (json,
  uuid, arrays, interval, enums, ...) are read as their text form. The row limit is pushed
  down as `LIMIT`. `--call-timeout` sets `statement_timeout`.
  **Binds use psycopg placeholders**: `%(name)s` in `--where` and in `--sql-file`, and a
  literal `%` must be written `%%` whenever binds are given (always for `--table`).

## Disposable test database

`docker-compose.yml` runs PostgreSQL 17 on port 5433 and `fixture/setup.sql` creates the
same small synthetic banking model as the Oracle fixture:

| Account | Access |
| --- | --- |
| `debox_owner` | Owns schema `debox_owner`: `customers`, `accounts`, `transactions`, a range-partitioned `daily_balances`, a view, a function, a sequence, a trigger and extra indexes and constraints |
| `debox_reader` | `CONNECT` plus `debox_read_role`: USAGE on the schema, SELECT on `customers`, `accounts` and the view, EXECUTE on the function, and deliberately no access to `transactions` |
| `debox_minimal` | `CONNECT` only |

The passwords in the fixture are throwaway values for this container only.

```sh
docker compose -f connections/postgres/docker-compose.yml up -d --wait
docker exec -i debox-postgres psql -U postgres -d debox -v ON_ERROR_STOP=1 \
    < connections/postgres/fixture/setup.sql
DEBOX_TEST_POSTGRES_DSN=localhost:5433/debox uv run pytest -m postgres
```

The test session reloads the fixture itself as the superuser, so the `psql` step is only
needed to try the tools by hand. Without `DEBOX_TEST_POSTGRES_DSN` the tests are skipped.
Set `DEBOX_POSTGRES_PORT` or `DEBOX_POSTGRES_SUPERUSER_PASSWORD` before `docker compose up`
to change the port or superuser password, and `DEBOX_TEST_POSTGRES_SUPERUSER_PASSWORD` to
match it for the tests.

```sh
docker compose -f connections/postgres/docker-compose.yml down   # removes the container and its data
```
