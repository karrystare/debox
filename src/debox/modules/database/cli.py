"""`debox db ...` subcommands.

They only map arguments to an operation name and params; the Dispatcher runs
the handlers in ``debox.modules.database.handlers``, which pick the adapter named by
``--platform``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(subparsers: argparse._SubParsersAction) -> None:
    db = subparsers.add_parser(
        "db",
        help="database connection test, permissions, catalog, extract and DDL (any platform)",
    )
    commands = db.add_subparsers(dest="db_command", metavar="COMMAND")

    test = commands.add_parser(
        "test-connection",
        allow_abbrev=False,  # so "--password" is never read as "--password-env"
        help="test DNS, TCP, TLS, login and session setup stage by stage",
        description="Test a database connection stage by stage. Read-only.",
    )
    _connection_arguments(test)
    test.set_defaults(build=lambda args: ("db.connection_test", _connection_params(args)))

    perms = commands.add_parser(
        "permissions",
        allow_abbrev=False,
        help="report roles and privileges and probe what the account can do",
        description=(
            "Report the account's roles, system and object privileges, and read-only "
            "capability probes. Proposes grants for anything required but missing; "
            "never runs them."
        ),
    )
    _connection_arguments(perms)
    perms.add_argument(
        "--table",
        dest="tables",
        action="append",
        default=[],
        metavar="OWNER.NAME",
        help="table or view that needs SELECT access (repeatable)",
    )
    perms.add_argument(
        "--routine",
        dest="routines",
        action="append",
        default=[],
        metavar="OWNER.NAME",
        help="package, procedure or function that needs EXECUTE access (repeatable)",
    )
    perms.add_argument(
        "--require-privilege",
        dest="required_privileges",
        action="append",
        default=[],
        metavar="PRIVILEGE",
        help='system privilege the account needs, e.g. "CREATE TABLE" (repeatable)',
    )
    perms.set_defaults(
        build=lambda args: (
            "db.permissions",
            {
                **_connection_params(args),
                "tables": args.tables,
                "routines": args.routines,
                "required_privileges": args.required_privileges,
            },
        )
    )

    catalog = commands.add_parser(
        "catalog",
        allow_abbrev=False,
        help="collect a normalized catalog snapshot with coverage",
        description=(
            "Collect schemas, objects, columns, constraints, indexes, partitions, statistics, "
            "source code and dependencies into a catalog snapshot directory (JSON Lines plus "
            "snapshot.json). Read-only."
        ),
    )
    _connection_arguments(catalog)
    catalog.add_argument(
        "--schema",
        dest="schemas",
        action="append",
        default=[],
        metavar="NAME",
        help="schema to collect (repeatable; default: every visible user schema)",
    )
    catalog.add_argument(
        "--output",
        metavar="DIR",
        help="snapshot directory, which must not exist or be empty "
        "(default: $DEBOX_HOME/artifacts/catalog/<run id>, DEBOX_HOME defaults to ~/.debox)",
    )
    catalog.set_defaults(
        build=lambda args: (
            "db.catalog",
            {
                **_connection_params(args),
                "schemas": args.schemas,
                **({"output": args.output} if args.output else {}),
            },
        )
    )

    extract = commands.add_parser(
        "extract",
        allow_abbrev=False,
        help="extract a table or query into a new Parquet dataset version",
        description=(
            "Read a table or query with exact column types into a new, immutable Parquet "
            "dataset version under $DEBOX_HOME/datasets/<dataset>/. Reads only; row and "
            "byte limits are always on. Bind values are never stored."
        ),
    )
    _connection_arguments(extract)
    source = extract.add_mutually_exclusive_group(required=True)
    source.add_argument("--table", metavar="OWNER.NAME", help="table or view to extract")
    source.add_argument(
        "--sql-file", dest="sql", type=_read_sql, metavar="FILE", help="file holding one query"
    )
    extract.add_argument("--dataset", required=True, help="dataset name (lowercase a-z, 0-9, _.-)")
    extract.add_argument("--where", help="row filter for --table; put values in --bind")
    extract.add_argument(
        "--bind",
        dest="binds",
        action="append",
        default=[],
        type=_bind,
        metavar="NAME=VALUE",
        help="bind value, passed as a string (repeatable)",
    )
    extract.add_argument(
        "--column", dest="columns", action="append", default=[], help="column to keep (repeatable)"
    )
    extract.add_argument(
        "--exclude-column",
        dest="exclude_columns",
        action="append",
        default=[],
        help="column to leave out, e.g. one of an unsupported type (repeatable)",
    )
    extract.add_argument("--max-rows", type=int, help="row limit (default 1,000,000)")
    extract.add_argument("--max-bytes", type=int, help="in-memory size limit (default 2 GiB)")
    extract.add_argument(
        "--number-as",
        choices=["decimal", "double"],
        help="type for NUMBER without precision (default decimal; double may lose precision)",
    )
    extract.add_argument(
        "--number-scale", type=int, help="decimal scale for NUMBER without precision (default 10)"
    )
    extract.add_argument("--call-timeout", type=float, help="per-call timeout in seconds")
    extract.add_argument("--run-date", help="business date recorded in the manifest")
    extract.add_argument(
        "--dry-run", action="store_true", help="show the plan and column types; fetch nothing"
    )
    extract.add_argument(
        "--reuse",
        action="store_true",
        help="reuse the newest identical, intact version instead of extracting again",
    )
    extract.add_argument("--ttl", help="with --reuse: only versions newer than this (24h, 7d)")
    extract.add_argument(
        "--freshness-sql",
        help="with --reuse: a one-value query (no binds) that must return what it did before",
    )
    extract.add_argument(
        "--verify", action="store_true", help="with --reuse: re-hash files, not just sizes"
    )
    extract.set_defaults(build=_extract_request)

    dump = commands.add_parser(
        "dump",
        allow_abbrev=False,
        help="every table of a schema into a storage scope (dumps/...), with dump.json",
        description="Extract each table of a schema to dumps/<profile>/<date>-<run8>/<SCHEMA>/"
        "<TABLE>/part-0000.parquet with the extract type rules and limits. A failed table "
        "makes the run partial; --resume RUN_ID skips tables whose files verify.",
    )
    _connection_arguments(dump)
    dump.add_argument("--schema", required=True)
    dump.add_argument("--include", action="append", default=[], help="table glob (repeatable)")
    dump.add_argument("--exclude", action="append", default=[], help="table glob (repeatable)")
    dump.add_argument("--with-ddl", action="store_true", help="add ddl.sql per table")
    dump.add_argument("--jobs", type=int, help="tables at once, one connection each (default 2)")
    dump.add_argument("--resume", metavar="RUN_ID", help="continue an earlier dump")
    dump.add_argument("--publish", action="store_true", help="also publish each table")
    dump.add_argument("--max-rows", type=int, help="row limit per table (default 1,000,000)")
    dump.add_argument("--max-bytes", type=int, help="in-memory limit per table (default 2 GiB)")
    dump.set_defaults(
        build=lambda a: (
            "db.dump",
            {
                **_connection_params(a),
                "schema": a.schema,
                **{
                    k: v
                    for k, v in {
                        "include": a.include,
                        "exclude": a.exclude,
                        "with_ddl": a.with_ddl,
                        "jobs": a.jobs,
                        "resume": a.resume,
                        "publish": a.publish,
                        "max_rows": a.max_rows,
                        "max_bytes": a.max_bytes,
                    }.items()
                    if v
                },
            },
        )
    )

    diff = commands.add_parser(
        "catalog-diff",
        help="compare two catalog snapshots (local; coverage-aware)",
        description="Compare two catalog snapshots. A is the older, B the newer. The result "
        "is published as a dataset version; removals the newer snapshot could not see are "
        "reported as uncertain_removal.",
    )
    diff.add_argument("a", help="older snapshot directory")
    diff.add_argument("b", help="newer snapshot directory")
    diff.add_argument("--dataset", help="dataset name (default catalog-diff.<a>.<b>)")
    diff.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print the structured execution result on stdout",
    )
    diff.set_defaults(
        build=lambda args: (
            "db.catalog_diff",
            {"a": args.a, "b": args.b, **({"dataset": args.dataset} if args.dataset else {})},
        )
    )

    ddl = commands.add_parser(
        "ddl",
        allow_abbrev=False,
        help="export object DDL in dependency order as a dataset version",
        description=(
            "Export the DDL of tables, views, indexes, sequences, code and triggers into "
            "$DEBOX_HOME/datasets/<dataset>/, one file per object plus order.txt, which "
            "creates every dependency first. Read-only."
        ),
    )
    _connection_arguments(ddl)
    ddl.add_argument(
        "--schema",
        dest="schemas",
        action="append",
        default=[],
        metavar="NAME",
        help="schema to export (repeatable; default: every visible user schema)",
    )
    ddl.add_argument("--dataset", default="ddl", help="dataset name (default: ddl)")
    ddl.set_defaults(
        build=lambda args: (
            "db.ddl",
            {**_connection_params(args), "schemas": args.schemas, "dataset": args.dataset},
        )
    )


def _extract_request(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    params: dict[str, Any] = {
        **_connection_params(args),
        "dataset": args.dataset,
        "binds": dict(args.binds),
        "columns": args.columns,
        "exclude_columns": args.exclude_columns,
        "dry_run": args.dry_run,
    }
    if args.reuse:
        params["reuse"] = True
    if args.verify:
        params["verify"] = True
    for key in (
        "ttl",
        "freshness_sql",
        "table",
        "sql",
        "where",
        "max_rows",
        "max_bytes",
        "number_as",
        "number_scale",
        "call_timeout",
        "run_date",
    ):
        if getattr(args, key) is not None:
            params[key] = getattr(args, key)
    return "db.extract", params


def _read_sql(path: str) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise argparse.ArgumentTypeError(f"cannot read {path}: {exc.strerror}") from exc
    return text.strip().rstrip(";")  # drivers refuse a trailing terminator


def _bind(text: str) -> tuple[str, str]:
    name, sep, value = text.partition("=")
    if not sep or not name:
        raise argparse.ArgumentTypeError("expected NAME=VALUE")
    return name, value


def _connection_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("connection")
    group.add_argument(
        "--platform",
        help="database platform, e.g. oracle or postgres (see `debox operations`); taken from "
        "--profile when given",
    )
    group.add_argument(
        "--dsn",
        help="Oracle: Easy Connect string, TNS alias or descriptor; "
        "PostgreSQL: host[:port]/database",
    )
    group.add_argument("--host", help="database host (with --service or --database)")
    group.add_argument("--port", type=int, help="listener port (default 1521 or 5432)")
    group.add_argument("--service", dest="service_name", help="Oracle service name (with --host)")
    group.add_argument("--database", help="PostgreSQL database name (with --host)")
    group.add_argument("--user", help="database user")
    group.add_argument("--path", help="SQLite: a database file, or scope:<scope>/<file>")
    group.add_argument(
        "--password-env",
        metavar="VAR",
        help="environment variable holding the password (default DEBOX_ORACLE_PASSWORD or "
        "DEBOX_POSTGRES_PASSWORD); without it, you are prompted on a terminal",
    )
    group.add_argument("--timeout", type=float, help="connect timeout in seconds (default 10)")
    group.add_argument(
        "--profile",
        help="saved connection profile (see `debox vault`); other options override its values",
    )
    # Also accept --json after the subcommand; SUPPRESS keeps the top-level value otherwise.
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print the structured execution result on stdout",
    )


def _connection_params(args: argparse.Namespace) -> dict[str, Any]:
    params = {
        "platform": args.platform,
        "dsn": args.dsn,
        "host": args.host,
        "port": args.port,
        "service_name": args.service_name,
        "database": args.database,
        "user": args.user,
        "path": args.path,
        "password_env": args.password_env,
        "timeout": args.timeout,
        "profile": args.profile,
    }
    return {k: v for k, v in params.items() if v is not None}
