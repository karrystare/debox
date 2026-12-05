"""`debox dataset ...`: maps arguments to the ``dataset.*`` operations."""

from __future__ import annotations

import argparse
from typing import Any

REF_HELP = "dataset name (newest version), NAME@VERSION or a version id"


def register(subparsers: argparse._SubParsersAction) -> None:
    dataset = subparsers.add_parser("dataset", help="published datasets: find, inspect, annotate")
    commands = dataset.add_subparsers(dest="dataset_command", metavar="COMMAND")

    ls = _command(commands, "list", "list datasets with their newest version")
    ls.add_argument("--tag")
    ls.set_defaults(build=lambda a: ("dataset.list", _drop_none(tag=a.tag)))

    search = _command(commands, "search", "find datasets by name, purpose, tag or class")
    search.add_argument("text", nargs="+")
    search.set_defaults(build=lambda a: ("dataset.search", {"text": " ".join(a.text)}))

    for name, help_text in (
        ("show", "a dataset and its versions, or one version with its columns"),
        ("validate", "re-hash a version's files against its manifest"),
        ("expire", "mark a version, or every version of a dataset, expired (files stay)"),
    ):
        cmd = _command(commands, name, help_text)
        cmd.add_argument("dataset", help=REF_HELP)
        cmd.set_defaults(build=lambda a, name=name: (f"dataset.{name}", {"dataset": a.dataset}))

    preview = _command(commands, "preview", "the first rows of a version")
    preview.add_argument("dataset", help=REF_HELP)
    preview.add_argument("--limit", type=int, default=20, help="rows (default 20, max 100)")
    preview.set_defaults(
        build=lambda a: ("dataset.preview", {"dataset": a.dataset, "limit": a.limit})
    )

    annotate = _command(commands, "annotate", "set a dataset's tags, purpose, class or retention")
    annotate.add_argument("dataset")
    annotate.add_argument("--tag", action="append", dest="tags", help="tag (repeatable; replaces)")
    annotate.add_argument("--purpose")
    annotate.add_argument(
        "--classification", choices=("public", "internal", "confidential", "restricted")
    )
    annotate.add_argument("--retention-days", type=int)
    annotate.set_defaults(
        build=lambda a: (
            "dataset.annotate",
            _drop_none(
                dataset=a.dataset,
                tags=a.tags,
                purpose=a.purpose,
                classification=a.classification,
                retention_days=a.retention_days,
            ),
        )
    )

    clean = _command(commands, "clean-staging", "delete abandoned staging folders")
    clean.add_argument("--older-than", default="24h", help="untouched for this long (24h)")
    clean.add_argument("--dry-run", action="store_true", help="only list what would go")
    clean.set_defaults(
        build=lambda a: (
            "dataset.clean_staging",
            {"older_than": a.older_than, **({"dry_run": True} if a.dry_run else {})},
        )
    )

    prof = _command(commands, "profile", "per-column statistics over every row")
    prof.add_argument("dataset", help=REF_HELP)
    prof.set_defaults(build=lambda a: ("dataset.profile", {"dataset": a.dataset}))

    chk = _command(commands, "check", "run quality rules (exit 5 when any fails)")
    chk.add_argument("dataset", help=REF_HELP)
    chk.add_argument("--rules", required=True, metavar="FILE", help="TOML file of [[rules]]")
    chk.set_defaults(
        build=lambda a: ("dataset.check", {"dataset": a.dataset, "rules_file": a.rules})
    )

    rec = _command(commands, "reconcile", "compare two versions row by row (exit 5 on differences)")
    rec.add_argument("left", help=REF_HELP)
    rec.add_argument("right", help=REF_HELP)
    rec.add_argument("--key", action="append", dest="keys", required=True, help="key column")
    rec.add_argument("--group-by", help="comma-separated group columns, with --measure")
    rec.add_argument("--measure", action="append", dest="measures", help="decimal to sum")
    rec.add_argument("--exclude", action="append", help="column to leave out (repeatable)")
    rec.add_argument("--float-tolerance", type=float, help="absolute (default 1e-9)")
    rec.add_argument("--dataset", help="report name (default reconcile.<left>.<right>)")
    rec.set_defaults(
        build=lambda a: (
            "dataset.reconcile",
            _drop_none(
                left=a.left,
                right=a.right,
                keys=a.keys,
                group_by=a.group_by.split(",") if a.group_by else None,
                measures=a.measures,
                exclude=a.exclude,
                float_tolerance=a.float_tolerance,
                dataset=a.dataset,
            ),
        )
    )

    rebuild = _command(commands, "rebuild", "re-index every published version from its manifest")
    rebuild.set_defaults(build=lambda a: ("dataset.rebuild", {}))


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


def _drop_none(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}
