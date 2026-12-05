"""`debox ws ...`: maps arguments to the ``ws.*`` operations."""

from __future__ import annotations

import argparse
import sys
from typing import Any


def register(subparsers: argparse._SubParsersAction) -> None:
    ws = subparsers.add_parser("ws", help="DuckDB workspaces over datasets and scope files")
    commands = ws.add_subparsers(dest="ws_command", metavar="COMMAND")

    create = _command(commands, "create", "create a workspace")
    create.add_argument("workspace")
    create.add_argument(
        "--classification", choices=("public", "internal", "confidential", "restricted")
    )
    create.add_argument("--description")
    create.set_defaults(
        build=lambda a: (
            "ws.create",
            _drop_none(
                workspace=a.workspace, classification=a.classification, description=a.description
            ),
        )
    )

    ls = _command(commands, "list", "list workspaces")
    ls.set_defaults(build=lambda a: ("ws.list", {}))

    show = _command(commands, "show", "a workspace's inputs and exports")
    show.add_argument("workspace")
    show.set_defaults(build=lambda a: ("ws.show", {"workspace": a.workspace}))

    attach = _command(commands, "attach", "pin and attach a dataset or scope files as a view")
    attach.add_argument("workspace")
    source = attach.add_mutually_exclusive_group(required=True)
    source.add_argument("--dataset", help="NAME, NAME@VERSION or a version id")
    source.add_argument("--scope", help="storage scope; use with --pattern")
    source.add_argument("--all", action="store_true", help="re-create every view from the pins")
    attach.add_argument("--pattern", help="glob inside the scope, e.g. '**/*.csv'")
    attach.add_argument("--as", dest="view", help="view name (default from the source)")
    attach.add_argument(
        "--as-schema", dest="as_schema", help="a db dump scope: one view per table in this schema"
    )
    attach.set_defaults(
        build=lambda a: (
            "ws.attach",
            _drop_none(
                workspace=a.workspace,
                dataset=a.dataset,
                scope=a.scope,
                pattern=a.pattern,
                as_schema=a.as_schema,
                all=a.all or None,
                **{"as": a.view},
            ),
        )
    )

    sql = _command(commands, "sql", "run a read-only query")
    sql.add_argument("workspace")
    sql.add_argument("sql", help="the query, or - to read it from stdin")
    sql.add_argument("--limit", type=int, default=100, help="rows (default 100, max 10000)")
    _param_option(sql)
    sql.set_defaults(
        build=lambda a: (
            "ws.sql",
            _drop_none(
                workspace=a.workspace, sql=_text(a.sql), limit=a.limit, params=_params(a.param)
            ),
        )
    )

    mat = _command(commands, "materialize", "publish a query's result as a dataset version")
    mat.add_argument("workspace")
    mat.add_argument("dataset")
    mat.add_argument("sql", help="the query, or - to read it from stdin")
    mat.add_argument("--as", dest="view")
    _param_option(mat)
    mat.set_defaults(
        build=lambda a: (
            "ws.materialize",
            _drop_none(
                workspace=a.workspace,
                dataset=a.dataset,
                sql=_text(a.sql),
                params=_params(a.param),
                **{"as": a.view},
            ),
        )
    )

    load = _command(commands, "load-file", "copy a csv/parquet/json file in and attach it")
    load.add_argument("workspace")
    load.add_argument("file")
    load.add_argument("--as", dest="view")
    load.set_defaults(
        build=lambda a: (
            "ws.load_file",
            _drop_none(workspace=a.workspace, file=a.file, **{"as": a.view}),
        )
    )

    export = _command(commands, "export", "write a query's result to the workspace's exports/")
    export.add_argument("workspace")
    export.add_argument("name", help="file name without extension")
    export.add_argument("sql", help="the query, or - to read it from stdin")
    export.add_argument("--format", choices=("parquet", "csv", "json"), default="parquet")
    export.add_argument(
        "--allow-classification",
        action="store_true",
        help="export even when the inputs are confidential or restricted",
    )
    export.set_defaults(
        build=lambda a: (
            "ws.export",
            _drop_none(
                workspace=a.workspace,
                name=a.name,
                sql=_text(a.sql),
                format=a.format,
                allow_classification=a.allow_classification or None,
            ),
        )
    )

    nb = _command(commands, "notebook", "copy the notebook template in and start JupyterLab")
    nb.add_argument("workspace")
    nb.add_argument("--name", help="notebook file name (default: the workspace name)")
    nb.add_argument("--no-start", action="store_true", help="only create the notebook")
    nb.set_defaults(
        build=lambda a: (
            "ws.notebook",
            _drop_none(workspace=a.workspace, name=a.name, start=False if a.no_start else None),
        )
    )

    _register_nb(subparsers)
    _register_recipe(subparsers)


def _register_nb(subparsers: argparse._SubParsersAction) -> None:
    nb = subparsers.add_parser("nb", help="notebooks: reproduce a run")
    commands = nb.add_subparsers(dest="nb_command", metavar="COMMAND")
    rep = _command(commands, "reproduce", "re-run a notebook in a fresh kernel")
    rep.add_argument("path")
    rep.set_defaults(build=lambda a: ("nb.reproduce", {"path": a.path}))


def _register_recipe(subparsers: argparse._SubParsersAction) -> None:
    recipe = subparsers.add_parser("recipe", help="saved, re-runnable workspace results")
    commands = recipe.add_subparsers(dest="recipe_command", metavar="COMMAND")

    save = _command(commands, "save", "save how a materialized dataset was made")
    save.add_argument("name")
    save.add_argument("--from", dest="source", required=True, help="DATASET, DATASET@N or id")
    save.add_argument(
        "--latest",
        action="append",
        metavar="VIEW",
        help="use the newest version of this input on each run (repeatable; '*' for all)",
    )
    save.add_argument("--replace", action="store_true")
    _param_option(save)
    save.set_defaults(
        build=lambda a: (
            "recipe.save",
            _drop_none(
                name=a.name,
                latest=a.latest,
                params=_params(a.param),
                replace=a.replace or None,
                **{"from": a.source},
            ),
        )
    )

    run = _command(commands, "run", "re-run a recipe headless")
    run.add_argument("name")
    _param_option(run)
    run.set_defaults(
        build=lambda a: ("recipe.run", _drop_none(name=a.name, params=_params(a.param)))
    )

    ls = _command(commands, "list", "list recipes")
    ls.set_defaults(build=lambda a: ("recipe.list", {}))

    show = _command(commands, "show", "a recipe's inputs and steps")
    show.add_argument("name")
    show.set_defaults(build=lambda a: ("recipe.show", {"name": a.name}))


def _param_option(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--param",
        action="append",
        metavar="NAME=VALUE",
        help="DuckDB variable, read with getvariable('NAME') (repeatable)",
    )


def _params(values: list[str] | None) -> dict[str, str] | None:
    if not values:
        return None
    out = {}
    for item in values:
        key, sep, value = item.partition("=")
        if not sep:
            raise SystemExit(f"--param needs NAME=VALUE, got {item!r}")
        out[key] = value
    return out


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


def _text(value: str) -> str:
    return sys.stdin.read() if value == "-" else value


def _drop_none(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}
