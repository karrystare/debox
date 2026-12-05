"""`debox mapping ...`: maps arguments to the ``mapping.*`` operations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def register(subparsers: argparse._SubParsersAction) -> None:
    mapping = subparsers.add_parser("mapping", help="mapping projects: create, show, edit, compare")
    commands = mapping.add_subparsers(dest="mapping_command", metavar="COMMAND")

    create = _command(commands, "create", "start a project from a source to a target")
    create.add_argument("project")
    create.add_argument("--source", required=True, help="source dataset (name, name@N or id)")
    create.add_argument(
        "--target", required=True, help="target dataset, or catalog:<snapshot_id>/SCHEMA.TABLE"
    )
    create.add_argument("--note")
    create.set_defaults(
        build=lambda a: (
            "mapping.create",
            {"project": a.project, "source": a.source, "target": a.target}
            | ({"note": a.note} if a.note else {}),
        )
    )

    show = _command(commands, "show", "a project, its revisions and one revision's rules")
    show.add_argument("project")
    show.add_argument("--rev", type=int, help="revision (default the latest)")
    show.set_defaults(
        build=lambda a: ("mapping.show", {"project": a.project} | ({"rev": a.rev} if a.rev else {}))
    )

    edit = _command(commands, "edit", "apply a JSON patch as a new draft revision")
    edit.add_argument("project")
    edit.add_argument("--patch", required=True, type=Path, metavar="FILE", help="patch JSON")
    edit.add_argument("--from", dest="base", type=int, help="base revision (default the latest)")
    edit.add_argument("--note")
    edit.set_defaults(build=_edit)

    cmp = _command(commands, "compare", "what changed between two revisions")
    cmp.add_argument("project")
    cmp.add_argument("a", type=int)
    cmp.add_argument("b", type=int)
    cmp.set_defaults(
        build=lambda a: ("mapping.compare", {"project": a.project, "a": a.a, "b": a.b})
    )


def _edit(args: argparse.Namespace):
    try:
        patch = json.loads(args.patch.read_text(encoding="utf-8"))
    except OSError as exc:
        raise SystemExit(f"debox: cannot read {args.patch}: {exc.strerror}") from exc
    except json.JSONDecodeError as exc:
        raise SystemExit(f"debox: {args.patch} is not JSON: {exc.msg}") from exc
    params = {"project": args.project, "patch": patch}
    if args.base:
        params["from"] = args.base
    if args.note:
        params["note"] = args.note
    return "mapping.edit", params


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
