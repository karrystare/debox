"""`debox storage ...`: maps arguments to the ``storage.*`` operations."""

from __future__ import annotations

import argparse
from typing import Any


def register(subparsers: argparse._SubParsersAction) -> None:
    storage = subparsers.add_parser(
        "storage", help="storage scopes: persistent folders for files tools fetch or write"
    )
    commands = storage.add_subparsers(dest="storage_command", metavar="COMMAND")

    create = _command(
        commands,
        "create",
        "create a scope: a folder, or `create lake SCOPE` / `create project SCOPE` "
        "(the kind is fixed once created)",
    )
    create.add_argument(
        "words", nargs="+", metavar="[lake|project] SCOPE", help="scope path, e.g. downloads/bank"
    )
    create.add_argument("--purpose")
    create.add_argument(
        "--classification", choices=("public", "internal", "confidential", "restricted")
    )
    create.add_argument("--alias", help="lake: its schema name in DuckDB (default: last segment)")
    create.add_argument("--python", help="project: Python version (default 3.12)")
    create.add_argument("--dep", action="append", help="project: a dependency (repeat)")
    create.add_argument("--task", action="append", help="project: NAME=COMMAND (repeat)")
    create.add_argument("--env", action="append", help="project: NAME=VALUE, not secret (repeat)")
    create.add_argument(
        "--secret", action="append", help="project: PREFIX=PROFILE, a vault profile (repeat)"
    )
    create.set_defaults(build=_create)

    ls_scopes = _command(commands, "list", "list scopes, open ones first")
    ls_scopes.add_argument("--status", choices=("open", "done", "archived"))
    ls_scopes.set_defaults(build=lambda a: ("storage.list", _drop_none(status=a.status)))

    show = _command(commands, "show", "show a scope: status, size, children and folder")
    show.add_argument("scope")
    show.add_argument("--files", action="store_true", help="projects: which run produced each file")
    show.set_defaults(
        build=lambda a: ("storage.show", {"scope": a.scope, **({"files": True} if a.files else {})})
    )

    ls = _command(commands, "ls", "list a folder inside a scope")
    ls.add_argument("scope")
    ls.add_argument("path", nargs="?")
    ls.set_defaults(build=lambda a: ("storage.ls", _drop_none(scope=a.scope, path=a.path)))

    search = _command(commands, "search", "find files by name, age, size or text")
    search.add_argument("--scope", help="only this scope and its children")
    search.add_argument("--name", help="file name glob, e.g. 'stmt*.csv'")
    search.add_argument("--text", help="text the file contains (files up to 10 MiB)")
    search.add_argument("--newer-than", help="age such as 30m, 24h or 7d")
    search.add_argument("--older-than", help="age such as 30m, 24h or 7d")
    search.add_argument("--min-bytes", type=int)
    search.add_argument("--max-bytes", type=int)
    search.add_argument("--limit", type=int, help="at most this many hits (max 200)")
    search.set_defaults(
        build=lambda a: (
            "storage.search",
            _drop_none(
                scope=a.scope,
                name=a.name,
                text=a.text,
                newer_than=a.newer_than,
                older_than=a.older_than,
                min_bytes=a.min_bytes,
                max_bytes=a.max_bytes,
                limit=a.limit,
            ),
        )
    )

    mkdir = _command(commands, "mkdir", "create a folder inside a scope")
    mkdir.add_argument("scope")
    mkdir.add_argument("path")
    mkdir.set_defaults(build=lambda a: ("storage.mkdir", {"scope": a.scope, "path": a.path}))

    move = _command(commands, "move", "move a file or folder; never overwrites")
    move.add_argument("scope")
    move.add_argument("path")
    move.add_argument("to_path")
    move.add_argument("--to-scope", help="move into another scope")
    move.set_defaults(
        build=lambda a: (
            "storage.move",
            _drop_none(scope=a.scope, path=a.path, to_path=a.to_path, to_scope=a.to_scope),
        )
    )

    delete = _command(commands, "delete", "move a file, folder or whole scope to the trash")
    delete.add_argument("scope")
    delete.add_argument("path", nargs="?")
    delete.add_argument("--force", action="store_true", help="delete a project with unsaved work")
    delete.set_defaults(
        build=lambda a: (
            "storage.delete",
            {**_drop_none(scope=a.scope, path=a.path), **({"force": True} if a.force else {})},
        )
    )

    restore = _command(commands, "restore", "restore from the trash (no id: list the trash)")
    restore.add_argument("trash_id", nargs="?")
    restore.set_defaults(build=lambda a: ("storage.restore", _drop_none(trash_id=a.trash_id)))

    rename = _command(commands, "rename", "move a scope (children, records, history) to a new name")
    rename.add_argument("scope")
    rename.add_argument("new_name")
    rename.set_defaults(
        build=lambda a: ("storage.rename", {"scope": a.scope, "new_name": a.new_name})
    )

    mark = _command(commands, "mark", "set a scope's status, or a lake's alias")
    mark.add_argument("scope")
    mark.add_argument("status", nargs="?", choices=("open", "done", "archived"))
    mark.add_argument("--alias", help="a lake's name in DuckDB (default: its last segment)")
    mark.set_defaults(
        build=lambda a: (
            "storage.mark",
            _drop_none(scope=a.scope, status=a.status, alias=a.alias),
        )
    )

    approve = _command(
        commands,
        "approve-secrets",
        "approve the vault profiles a project's [tool.debox.secrets] names, for storage run",
    )
    approve.add_argument("scope")
    approve.set_defaults(build=lambda a: ("storage.approve_secrets", {"scope": a.scope}))

    run = _command(
        commands, "run", "run a command in a project's own uv runtime (never pass secrets here)"
    )
    run.add_argument("scope")
    run.add_argument("--task", help="a task from [tool.debox.tasks] in pyproject.toml")
    run.add_argument("--timeout", type=int, help="seconds (default 3600, max 86400)")
    run.add_argument("--in", dest="subdir", help="working folder inside the project")
    run.add_argument(
        "--secrets",
        nargs="+",
        metavar="PROFILE",
        help="vault profiles to pass as DEBOX_SECRET_<NAME>_*",
    )
    run.add_argument("command", nargs="*", help="after --: the command and its arguments")
    run.set_defaults(
        build=lambda a: (
            "storage.run",
            _drop_none(
                scope=a.scope,
                task=a.task,
                timeout=a.timeout,
                subdir=a.subdir,
                secrets=a.secrets,
                command=(a.command[1:] if a.command[:1] == ["--"] else a.command) or None,
            ),
        )
    )

    runs = _command(commands, "runs", "a project's runs, newest first")
    runs.add_argument("scope")
    runs.add_argument("--limit", type=int)
    runs.set_defaults(build=lambda a: ("storage.runs", _drop_none(scope=a.scope, limit=a.limit)))

    status = _command(
        commands, "status", "a project's changes since its last run, unknown files, stale inputs"
    )
    status.add_argument("scope")
    status.set_defaults(build=lambda a: ("storage.status", {"scope": a.scope}))

    copy_in = _command(
        commands, "copy-in", "copy a dataset version or a scope's file into a project"
    )
    copy_in.add_argument("scope", help="the project")
    copy_in.add_argument(
        "source", nargs="?", help="dataset (name, name@3, version id) or SCOPE:PATH"
    )
    copy_in.add_argument("--to", help="destination inside the project (default inputs/<name>)")
    copy_in.add_argument("--replace", action="store_true", help="overwrite the destination")
    copy_in.add_argument(
        "--allow-classification",
        action="store_true",
        help="copy confidential data into a project that has a git remote",
    )
    copy_in.add_argument(
        "--refresh", action="store_true", help="re-copy inputs whose dataset has a newer version"
    )
    copy_in.set_defaults(
        build=lambda a: (
            "storage.copy_in",
            {
                **_drop_none(scope=a.scope, source=a.source, to=a.to),
                **{
                    k: True for k in ("replace", "allow_classification", "refresh") if getattr(a, k)
                },
            },
        )
    )

    notebook = _command(
        commands, "notebook", "open JupyterLab on a project with its own environment as kernel"
    )
    notebook.add_argument("scope")
    notebook.add_argument(
        "--no-start", action="store_true", help="only write the kernel spec and config"
    )
    notebook.set_defaults(
        build=lambda a: (
            "storage.notebook",
            {"scope": a.scope, **({"start": False} if a.no_start else {})},
        )
    )

    sync = _command(commands, "sync", "uv sync a project; report its Python and lock state")
    sync.add_argument("scope")
    sync.set_defaults(build=lambda a: ("storage.sync", {"scope": a.scope}))

    open_ = _command(commands, "open", "open a scope's folder in an editor")
    open_.add_argument("scope")
    open_.add_argument("--editor", help="command on PATH (default: code)")
    open_.set_defaults(build=lambda a: ("storage.open", _drop_none(scope=a.scope, editor=a.editor)))

    gc = _command(commands, "gc", "empty trash older than storage.trash_days")
    gc.add_argument("--dry-run", action="store_true")
    gc.set_defaults(build=lambda a: ("storage.gc", {"dry_run": a.dry_run}))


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


def _create(a: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    words = a.words
    if len(words) == 2 and words[0] in ("folder", "lake", "project"):
        kind, scope = words
    elif len(words) == 1 and words[0] in ("lake", "project"):
        raise SystemExit(
            f"debox storage create {words[0]} SCOPE: give the scope (a folder named "
            f"{words[0]!r}: storage create folder {words[0]})"
        )
    elif len(words) == 1:
        kind, scope = "folder", words[0]
    else:
        raise SystemExit("usage: debox storage create [lake|project] SCOPE")
    return (
        "storage.create",
        _drop_none(
            scope=scope,
            kind=None if kind == "folder" else kind,
            purpose=a.purpose,
            classification=a.classification,
            alias=a.alias,
            python=a.python,
            dependencies=a.dep,
            tasks=_pairs(a.task, "--task"),
            env=_pairs(a.env, "--env"),
            secrets=_pairs(a.secret, "--secret"),
        ),
    )


def _pairs(values: list[str] | None, flag: str) -> dict[str, str] | None:
    if not values:
        return None
    out = {}
    for value in values:
        name, sep, rest = value.partition("=")
        if not sep or not name:
            raise SystemExit(f"{flag} takes NAME=VALUE, got {value!r}")
        out[name] = rest
    return out
