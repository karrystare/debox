"""`debox file ...`: maps arguments to the ``file.*`` operations."""

from __future__ import annotations

import argparse
import json
from typing import Any

from debox.runs.cli import _command


def register(subparsers: argparse._SubParsersAction) -> None:
    files = subparsers.add_parser("file", help="files in a storage scope: inspect, ingest, unpack")
    commands = files.add_subparsers(dest="file_command", metavar="COMMAND")

    inspect = _command(commands, "inspect", "format, columns and a 20-row sample")
    inspect.add_argument("scope")
    inspect.add_argument("path", help="file path inside the scope")
    _reading(inspect)
    inspect.set_defaults(build=lambda a: ("file.inspect", _params(a, "scope", "path")))

    ingest = _command(commands, "ingest", "read files into a new dataset version")
    ingest.add_argument("scope")
    which = ingest.add_mutually_exclusive_group(required=True)
    which.add_argument("--path", help="one file inside the scope")
    which.add_argument("--glob", dest="pattern", help="files inside the scope, e.g. '**/*.csv'")
    ingest.add_argument("--dataset", required=True)
    _reading(ingest)
    ingest.set_defaults(
        build=lambda a: ("file.ingest", _params(a, "scope", "path", "pattern", "dataset"))
    )

    unpack = _command(commands, "unpack", "extract a zip or tar archive into a child scope")
    unpack.add_argument("scope")
    unpack.add_argument("path", help="archive path inside the scope")
    unpack.add_argument("--into", help="target scope (default: <scope>/<archive stem>)")
    unpack.add_argument("--depth", type=int, help="also unpack nested archives, N levels")
    unpack.set_defaults(
        build=lambda a: (
            "file.unpack",
            {k: getattr(a, k) for k in ("scope", "path", "into", "depth") if getattr(a, k)},
        )
    )


def _reading(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--format", help="reader to use (default: by extension or content)")
    parser.add_argument("--options-json", help="reader options as a JSON object")


def _params(args: argparse.Namespace, *keys: str) -> dict[str, Any]:
    params = {k: getattr(args, k) for k in (*keys, "format") if getattr(args, k, None)}
    if args.options_json:
        try:
            params["options"] = json.loads(args.options_json)
        except json.JSONDecodeError as exc:
            raise SystemExit(f"debox: --options-json is not JSON: {exc.msg}") from exc
    return params
