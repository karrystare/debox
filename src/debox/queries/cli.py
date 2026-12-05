"""`debox query ...`: maps arguments to the ``query.*`` operations."""

from __future__ import annotations

import argparse
from pathlib import Path

from debox.modules.database.cli import _bind, _connection_arguments, _connection_params


def register(subparsers: argparse._SubParsersAction) -> None:
    query = subparsers.add_parser(
        "query", help="saved, revisioned SQL: save, list, show, rename, run"
    )
    commands = query.add_subparsers(dest="query_command", metavar="COMMAND")

    save = _command(commands, "save", "save SQL as a new revision of NAME")
    save.add_argument("name")
    save.add_argument("file", type=Path, help="SQL file")
    save.add_argument("--engine", required=True, choices=("oracle", "postgres", "sqlite", "http"))
    save.add_argument("--description")
    save.add_argument("--tag", action="append", dest="tags", help="tag (repeatable)")
    save.set_defaults(build=_save)

    ls = _command(commands, "list", "saved queries, or those matching --text")
    ls.add_argument("--text", help="full-text search over name, description, tags and SQL")
    ls.set_defaults(build=lambda a: ("query.list", {"text": a.text} if a.text else {}))

    show = _command(commands, "show", "a query (NAME or NAME@REV) with its SQL and revisions")
    show.add_argument("name")
    show.set_defaults(build=lambda a: ("query.show", {"name": a.name}))

    rename = _command(commands, "rename", "rename a saved query, keeping every revision")
    rename.add_argument("name")
    rename.add_argument("new_name")
    rename.set_defaults(build=lambda a: ("query.rename", {"name": a.name, "new_name": a.new_name}))

    run = commands.add_parser(
        "run",
        help="extract a saved query into a dataset version",
        description="Extract a saved query into a dataset version.",
    )
    run.add_argument("name", help="NAME or NAME@REV")
    run.add_argument(
        "--bind",
        dest="binds",
        action="append",
        default=[],
        type=_bind,
        metavar="NAME=VALUE",
        help="bind value, passed as a string (repeatable)",
    )
    run.add_argument("--dataset", help="dataset name (default: the query name)")
    run.add_argument("--max-rows", type=int, help="row limit (default 1,000,000)")
    _connection_arguments(run)
    run.set_defaults(build=_run)


def _save(args: argparse.Namespace):
    try:
        sql = args.file.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"debox: cannot read {args.file}: {exc.strerror}") from exc
    params = {"name": args.name, "engine": args.engine, "sql": sql}
    if args.description:
        params["description"] = args.description
    if args.tags:
        params["tags"] = args.tags
    return "query.save", params


def _run(args: argparse.Namespace):
    params = {"name": args.name, "binds": dict(args.binds), **_connection_params(args)}
    if args.dataset:
        params["dataset"] = args.dataset
    if args.max_rows is not None:
        params["max_rows"] = args.max_rows
    return "query.run", params


def _command(commands: argparse._SubParsersAction, name: str, help_text: str):
    parser = commands.add_parser(name, help=help_text, description=help_text.capitalize() + ".")
    # Also accept --json after the subcommand; SUPPRESS keeps the top-level value otherwise.
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print the structured execution result on stdout",
    )
    return parser
