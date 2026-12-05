"""`debox transfer ...`: maps arguments to the ``transfer.*`` operations."""

from __future__ import annotations

import argparse
from typing import Any

from debox.runs.cli import _command, _key_value


def register(subparsers: argparse._SubParsersAction) -> None:
    transfer = subparsers.add_parser("transfer", help="remote files: test, list, fetch")
    commands = transfer.add_subparsers(dest="transfer_command", metavar="COMMAND")

    test = _command(commands, "test", "check that the transport connects")
    _connection(test)
    test.set_defaults(build=lambda a: ("transfer.test", _params(a)))

    ls = _command(commands, "list", "remote files under a location (metadata only)")
    _connection(ls)
    _where(ls)
    ls.set_defaults(build=lambda a: ("transfer.list", _params(a, "location", "pattern", "since")))

    fetch = _command(commands, "fetch", "copy remote files into a storage scope")
    _connection(fetch)
    _where(fetch)
    fetch.add_argument("--scope", help="target scope (default transfer/<date>/<run>)")
    fetch.add_argument(
        "--skip-fetched",
        action="store_true",
        help="skip files already fetched unchanged into this scope",
    )
    fetch.add_argument("--resume", action="store_true", help="continue .part files")
    fetch.add_argument("--max-files", type=int)
    fetch.add_argument("--max-bytes", type=int)
    fetch.set_defaults(
        build=lambda a: (
            "transfer.fetch",
            _params(
                a,
                "location",
                "pattern",
                "since",
                "scope",
                "skip_fetched",
                "resume",
                "max_files",
                "max_bytes",
            ),
        )
    )


def _connection(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--platform", help="transport, e.g. local or sftp; taken from --profile")
    parser.add_argument("--profile", help="saved connection profile (see `debox vault`)")
    parser.add_argument(
        "--param",
        action="append",
        type=_key_value,
        default=[],
        metavar="NAME=VALUE",
        help="transport setting (repeatable)",
    )


def _where(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--path", dest="location", help="remote folder")
    parser.add_argument("--glob", dest="pattern", help="file name pattern, e.g. '*.csv'")
    parser.add_argument("--since", help="only files modified since: an age (7d) or ISO date")


def _params(args: argparse.Namespace, *keys: str) -> dict[str, Any]:
    params: dict[str, Any] = dict(args.param)
    for key in ("platform", "profile", *keys):
        value = getattr(args, key)
        if value not in (None, False):
            params[key] = value
    return params
