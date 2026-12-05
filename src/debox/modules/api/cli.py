"""`debox api fetch`: maps arguments to ``api.fetch``."""

from __future__ import annotations

import argparse

from debox.modules.database.cli import _bind
from debox.modules.transfer.cli import _key_value
from debox.runs.cli import _command


def register(subparsers: argparse._SubParsersAction) -> None:
    api = subparsers.add_parser("api", help="HTTP APIs: fetch a saved endpoint into a scope")
    commands = api.add_subparsers(dest="api_command", metavar="COMMAND")
    fetch = _command(commands, "fetch", "fetch a saved endpoint (query save --engine http)")
    fetch.add_argument("name", help="saved endpoint NAME or NAME@REV")
    fetch.add_argument("--profile", help="http connection profile (see `debox vault`)")
    fetch.add_argument(
        "--param",
        action="append",
        type=_key_value,
        default=[],
        metavar="NAME=VALUE",
        help="http setting, e.g. base_url (repeatable)",
    )
    fetch.add_argument(
        "--bind",
        dest="binds",
        action="append",
        default=[],
        type=_bind,
        metavar="NAME=VALUE",
        help="template value (repeatable)",
    )
    fetch.add_argument("--scope", help="target scope (default api/<date>/<run>)")
    fetch.add_argument("--max-pages", type=int, help="page limit (default 100)")
    fetch.add_argument("--max-bytes", type=int, help="byte limit (default 1 GiB)")
    fetch.add_argument(
        "--allow-insecure-tls",
        action="store_true",
        help="accept a profile with verify_tls=false for this run",
    )
    fetch.add_argument("--ingest", action="store_true", help="then ingest the pages")
    fetch.add_argument("--dataset", help="dataset name for --ingest")
    fetch.set_defaults(build=_build)


def _build(a: argparse.Namespace):
    params = {**dict(a.param), "name": a.name, "binds": dict(a.binds)}
    for key in (
        "profile",
        "scope",
        "max_pages",
        "max_bytes",
        "allow_insecure_tls",
        "ingest",
        "dataset",
    ):
        value = getattr(a, key)
        if value not in (None, False):
            params[key] = value
    return "api.fetch", params
