"""`debox toolkit ...`: maps arguments to the ``toolkit.*`` operations."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def register(subparsers: argparse._SubParsersAction) -> None:
    toolkit = subparsers.add_parser(
        "toolkit", help="instant toolkit: self-contained check scripts as ready-to-copy zips"
    )
    commands = toolkit.add_subparsers(dest="toolkit_command", metavar="COMMAND")

    ls = commands.add_parser("list", help="list the tools")
    ls.add_argument("--tag", help="only tools with this tag")
    ls.add_argument("--engine", help="only tools for this engine")
    ls.add_argument("--kind", choices=("tool", "utility"), help="only tools, or only utilities")
    _common(ls)
    ls.set_defaults(
        build=lambda a: (
            "toolkit.list",
            _drop_none(tools_dir=a.tools_dir, tag=a.tag, engine=a.engine, kind=a.kind),
        )
    )

    show = commands.add_parser("show", help="a tool's details, settings and run commands")
    show.add_argument("name")
    show.add_argument("--file", help="include one of the tool's files")
    _common(show)
    show.set_defaults(
        build=lambda a: (
            "toolkit.show",
            _drop_none(name=a.name, file=a.file, tools_dir=a.tools_dir),
        )
    )

    fetch = commands.add_parser("fetch", help="write tools' zips to ./dist")
    fetch.add_argument("names", nargs="*", metavar="name")
    fetch.add_argument("--all", action="store_true", help="every tool and utility")
    fetch.add_argument(
        "--kind", choices=("tool", "utility"), help="with --all: only tools, or only utilities"
    )
    fetch.add_argument("--mode", default="slim", help="slim (default), box or package")
    fetch.add_argument("--target", help="linux or windows (default: this machine)")
    fetch.add_argument("--out", help="output folder (default: ./dist)")
    fetch.add_argument("--force", action="store_true", help="replace an existing zip")
    fetch.add_argument(
        "--with-client", action="store_true", help="package mode: add Oracle Instant Client"
    )
    _common(fetch)
    fetch.set_defaults(build=_fetch)

    verify = commands.add_parser("verify", help="check a fetched zip")
    verify.add_argument("zip")
    _common(verify)
    verify.set_defaults(
        build=lambda a: (
            "toolkit.verify",
            _drop_none(zip=str(Path(a.zip).absolute()), tools_dir=a.tools_dir),
        )
    )

    cache = commands.add_parser("cache", help="show or clean the download cache")
    cache.add_argument("action", nargs="?", choices=("list", "clean"), default="list")
    cache.add_argument("--what", default="all", help="all, uv, python, wheels or instantclient")
    cache.set_defaults(build=lambda a: ("toolkit.cache", {"action": a.action, "what": a.what}))

    doctor = commands.add_parser("doctor", help="check what fetching needs")
    doctor.add_argument("--offline", action="store_true", help="skip the network checks")
    _common(doctor)
    doctor.set_defaults(
        build=lambda a: (
            "toolkit.doctor",
            _drop_none(offline=a.offline, tools_dir=a.tools_dir),
        )
    )


def _common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tools-dir", help="read tools from this folder")


def _fetch(args: argparse.Namespace) -> tuple[str, dict[str, Any]]:
    out = Path(args.out) if args.out else Path("dist")
    if not out.is_absolute():
        out = Path.cwd() / out
    names = list(args.names)
    one = {"name": names[0]} if len(names) == 1 and not args.all else {"names": names}
    return "toolkit.fetch", _drop_none(
        **one,
        all=args.all or None,
        kind=args.kind,
        mode=args.mode,
        target=args.target,
        out_dir=str(out),
        force=args.force,
        with_client=args.with_client,
        tools_dir=args.tools_dir,
    )


def _drop_none(**params: Any) -> dict[str, Any]:
    return {k: v for k, v in params.items() if v is not None}
