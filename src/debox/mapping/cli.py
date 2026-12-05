"""`debox mapping ...`: maps arguments to the ``mapping.*`` operations."""

from __future__ import annotations

import argparse
import json
from pathlib import Path


def register(subparsers: argparse._SubParsersAction) -> None:
    mapping = subparsers.add_parser(
        "mapping", help="mapping projects: create, edit, compare, validate and approve"
    )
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

    val = _command(commands, "validate", "findings for a revision (exit 5 on errors)")
    val.add_argument("project")
    val.add_argument("--rev", type=int, help="revision (default the latest)")
    val.set_defaults(
        build=lambda a: (
            "mapping.validate",
            {"project": a.project} | ({"rev": a.rev} if a.rev else {}),
        )
    )
    for name, help_text in (
        ("submit", "send a draft for review"),
        ("approve", "approve a revision in review (refused on any error, exit 5)"),
        ("reject", "reject a revision, saying why"),
    ):
        cmd = _command(commands, name, help_text)
        cmd.add_argument("project")
        cmd.add_argument("rev", type=int)
        cmd.add_argument("--note", required=name == "reject")
        cmd.set_defaults(
            build=lambda a, op=f"mapping.{name}": (
                op,
                {"project": a.project, "rev": a.rev} | ({"note": a.note} if a.note else {}),
            )
        )

    exp = _command(commands, "export-review", "write a revision and its findings to .xlsx")
    exp.add_argument("project")
    exp.add_argument("--to", required=True, metavar="FILE.xlsx")
    exp.add_argument("--rev", type=int, help="revision (default the latest)")
    exp.set_defaults(
        build=lambda a: (
            "mapping.export_review",
            {"project": a.project, "to": a.to} | ({"rev": a.rev} if a.rev else {}),
        )
    )
    imp = _command(commands, "import-review", "turn a reviewed .xlsx into a new draft")
    imp.add_argument("file")
    imp.add_argument("--note")
    imp.set_defaults(
        build=lambda a: (
            "mapping.import_review",
            {"file": a.file} | ({"note": a.note} if a.note else {}),
        )
    )

    sc = _command(commands, "suggest-columns", "draft direct rules from names, synonyms and types")
    sc.add_argument("project")
    sc.add_argument("--from", dest="base", type=int, help="base revision (default the latest)")
    sc.set_defaults(
        build=lambda a: (
            "mapping.suggest_columns",
            {"project": a.project} | ({"from": a.base} if a.base else {}),
        )
    )
    sv = _command(commands, "suggest-values", "draft lookup entries from a reference dataset")
    sv.add_argument("project")
    sv.add_argument("--lookup", required=True)
    sv.add_argument("--reference", required=True, help="dataset holding the target values")
    sv.add_argument("--match-column", required=True, help="reference column to match on")
    sv.add_argument("--value-column", help="reference column to map to (default the match)")
    sv.set_defaults(
        build=lambda a: (
            "mapping.suggest_values",
            {
                "project": a.project,
                "lookup": a.lookup,
                "reference": a.reference,
                "match_column": a.match_column,
            }
            | ({"value_column": a.value_column} if a.value_column else {}),
        )
    )
    gen = _command(commands, "generate", "SQL or Python from an approved revision")
    gen.add_argument("project")
    gen.add_argument("rev", type=int)
    gen.add_argument("--format", choices=("sql", "python"), default="sql")
    gen.add_argument("--to", metavar="FILE", help="write here (default: report field code)")
    gen.set_defaults(
        build=lambda a: (
            "mapping.generate",
            {"project": a.project, "rev": a.rev, "format": a.format}
            | ({"to": a.to} if a.to else {}),
        )
    )
    app = _command(commands, "apply", "run an approved revision and publish the result")
    app.add_argument("project")
    app.add_argument("rev", type=int)
    app.add_argument("--dataset", required=True, help="name of the published result")
    app.add_argument("--input", help="source dataset version (default the pinned source)")
    app.set_defaults(
        build=lambda a: (
            "mapping.apply",
            {"project": a.project, "rev": a.rev, "dataset": a.dataset}
            | ({"input": a.input} if a.input else {}),
        )
    )
    rep = _command(commands, "report", "coverage, findings and decisions")
    rep.add_argument("project")
    rep.add_argument("--rev", type=int)
    rep.set_defaults(
        build=lambda a: (
            "mapping.report",
            {"project": a.project} | ({"rev": a.rev} if a.rev else {}),
        )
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
