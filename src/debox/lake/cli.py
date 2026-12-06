"""`debox lake ...`: maps arguments to the ``lake.*`` operations. Writes come from Python."""

from __future__ import annotations

import argparse
import json
from typing import Any


def register(subparsers: argparse._SubParsersAction) -> None:
    lake = subparsers.add_parser("lake", help="Delta tables in lake scopes: list, read, history")
    commands = lake.add_subparsers(dest="lake_command", metavar="COMMAND")

    tables = _command(commands, "tables", "every table of every lake, with size and version")
    tables.add_argument("--lake", help="only this lake (its alias)")
    tables.set_defaults(build=lambda a: ("lake.tables", _drop_none(lake=a.lake)))

    describe = _command(commands, "describe", "a table's columns, size and recent commits")
    describe.add_argument("table", help="LAKE.TABLE")
    describe.set_defaults(build=lambda a: ("lake.describe", {"table": a.table}))

    read = _command(commands, "read", "the first rows of a table (optionally at a version)")
    read.add_argument("table", help="LAKE.TABLE")
    read.add_argument("--version", type=int)
    read.add_argument("--limit", type=int, default=20, help="rows to print (default 20)")
    read.set_defaults(
        build=lambda a: (
            "lake.read",
            _drop_none(table=a.table, version=a.version, preview=a.limit),
        )
    )

    sql = _command(commands, "sql", "query every lake table with DuckDB (read-only by default)")
    sql.add_argument(
        "query", help='e.g. "SELECT * FROM sales.orders o JOIN crm.customer c USING (id)"'
    )
    sql.add_argument("--limit", type=int, default=20, help="rows to print (default 20)")
    sql.add_argument("--max-rows", type=int, help="refuse results larger than this")
    sql.add_argument(
        "--scratch",
        action="store_true",
        help="allow CREATE/INSERT/... in the scratch database (files/duckdb/debox.duckdb)",
    )
    sql.set_defaults(
        build=lambda a: (
            "lake.sql",
            _drop_none(sql=a.query, preview=a.limit, max_rows=a.max_rows)
            | ({"scratch": True} if a.scratch else {}),
        )
    )

    refresh = _command(commands, "refresh", "rebuild the views (other sessions' writes)")
    refresh.set_defaults(build=lambda a: ("lake.refresh", {}))

    history = _command(commands, "history", "a table's Delta commits, newest first")
    history.add_argument("table", help="LAKE.TABLE")
    history.add_argument("--limit", type=int)
    history.set_defaults(build=lambda a: ("lake.history", _drop_none(table=a.table, limit=a.limit)))

    drop = _command(commands, "drop", "move a table to the storage trash (storage restore undoes)")
    drop.add_argument("table", help="LAKE.TABLE")
    drop.set_defaults(build=lambda a: ("lake.drop", {"table": a.table}))

    doctor = _command(commands, "doctor", "report what in a lake is not a healthy Delta table")
    doctor.add_argument("--lake", help="only this lake (its alias)")
    doctor.set_defaults(build=lambda a: ("lake.doctor", _drop_none(lake=a.lake)))

    profile = _command(commands, "profile", "summarize every column of a table")
    profile.add_argument("table", help="LAKE.TABLE")
    profile.add_argument("--version", type=int)
    profile.set_defaults(
        build=lambda a: ("lake.profile", _drop_none(table=a.table, version=a.version))
    )

    check = _command(commands, "check", "run quality rules over a table (exit 5 on failure)")
    check.add_argument("table", help="LAKE.TABLE")
    check.add_argument("--version", type=int)
    source = check.add_mutually_exclusive_group(required=True)
    source.add_argument("--rules", type=_rules_json, help='JSON list, e.g. [{"type":"unique",...}]')
    source.add_argument("--rules-file", help="TOML file with [[rules]] tables")
    check.set_defaults(
        build=lambda a: (
            "lake.check",
            _drop_none(table=a.table, version=a.version, rules=a.rules, rules_file=a.rules_file),
        )
    )


def _rules_json(text: str) -> Any:
    try:
        return json.loads(text)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"not valid JSON: {exc}") from exc


def register_notebook(subparsers: argparse._SubParsersAction) -> None:
    notebook = subparsers.add_parser(
        "notebook", help="open JupyterLab on the workspace scope (a blank notebook into debox)"
    )
    notebook.add_argument("--no-start", action="store_true", help="only write the config")
    notebook.add_argument(
        "--wait", action="store_true", help="run the server in this window until Ctrl-C"
    )
    notebook.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    notebook.set_defaults(
        build=lambda a: (
            "notebook.open",
            {"start": not a.no_start} | ({"wait": True} if a.wait else {}),
        )
    )


def _command(commands: argparse._SubParsersAction, name: str, help_text: str):
    parser = commands.add_parser(name, help=help_text, description=help_text.capitalize() + ".")
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print the structured execution result on stdout",
    )
    return parser


def _drop_none(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}
