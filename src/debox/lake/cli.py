"""`debox lake ...`: maps arguments to the ``lake.*`` operations. Writes come from Python."""

from __future__ import annotations

import argparse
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

    history = _command(commands, "history", "a table's Delta commits, newest first")
    history.add_argument("table", help="LAKE.TABLE")
    history.add_argument("--limit", type=int)
    history.set_defaults(build=lambda a: ("lake.history", _drop_none(table=a.table, limit=a.limit)))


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
