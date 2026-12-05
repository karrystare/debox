"""``kit``: list, show and fetch instant-toolkit scripts.

Human output by default; ``--json`` prints one JSON document on stdout. Exit codes: 0 ok,
1 failure while working (for example a download), 2 invalid input.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from debox_kit import __version__, api
from debox_kit.errors import KitError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kit", description="Instant toolkit scripts.")
    parser.add_argument("--version", action="version", version=f"kit {__version__}")
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--tools-dir", type=Path, help="read tools from this folder")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    sub.add_parser("list", help="list the tools")

    show = sub.add_parser("show", help="a tool's details, settings and run commands")
    show.add_argument("name")
    show.add_argument("--file", help="print one of the tool's files")

    fetch = sub.add_parser("fetch", help="write a tool's zip to ./dist")
    fetch.add_argument("name")
    fetch.add_argument("--mode", default="slim", help="slim (default), box or package")
    fetch.add_argument("--target", help="linux or windows (default: this machine)")
    fetch.add_argument("--out", type=Path, help="output folder (default: ./dist)")
    fetch.add_argument("--force", action="store_true", help="replace an existing zip")
    fetch.add_argument(
        "--with-client", action="store_true", help="package mode: add Oracle Instant Client"
    )
    return parser


def _print_list(data: dict[str, Any]) -> None:
    tools = data["tools"]
    width = max((len(t["name"]) for t in tools), default=4)
    for tool in tools:
        print(f"{tool['name']:<{width}}  {tool['engine']:<8}  {tool['summary']}")
    if not tools:
        print("no tools found")
    for problem in data.get("problems", []):
        print(f"warning: {problem['code']}: {problem['message']}", file=sys.stderr)
    print(f"(from {data['source']['path']}, {data['source']['origin']})", file=sys.stderr)


def _print_show(data: dict[str, Any]) -> None:
    if "content" in data:
        sys.stdout.write(data["content"])
        return
    print(f"{data['name']}: {data['title']}")
    print(f"  {data['summary']}")
    print(f"  engine: {data['engine']}   dependencies: {', '.join(data['dependencies']) or '-'}")
    print(f"  files: {', '.join(data['files'])}")
    source, prov = data["source"], data["provenance"]
    commit = (prov["commit"] or "")[:12] or "not in Git"
    state = ", uncommitted changes" if prov["dirty"] else ""
    print(f"  from: {source['path']} ({source['origin']}), commit {commit}{state}")
    print("\nSettings (.env)")
    for entry in data["env"]:
        comment = f"  # {entry['comment']}" if entry["comment"] else ""
        print(f"  {entry['key']}{comment}")
    run = data["run"]
    print("\nRun after unzipping")
    print(f"  slim:    {run['slim']}")
    for mode in ("box", "package"):
        print(f"  {mode + ':':<8} {run[mode]['linux']} (Linux), {run[mode]['windows']} (Windows)")
    if data["client"]:
        print("  package mode can add Oracle Instant Client with --with-client")


def _print_fetch(data: dict[str, Any]) -> None:
    for warning in data["warnings"]:
        print(f"warning: {warning}", file=sys.stderr)
    print(f"wrote {data['path']} ({data['files']} files, {data['bytes']:,} bytes)")
    print(f"run: unzip it, fill in .env, then {data['run_command']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    progress = None if args.json else (lambda message: print(message, file=sys.stderr))
    try:
        if args.command == "list":
            data = api.list_tools(tools_dir=args.tools_dir)
            printer = _print_list
        elif args.command == "show":
            data = api.show_tool(args.name, file=args.file, tools_dir=args.tools_dir)
            printer = _print_show
        else:
            data = api.fetch_tool(
                args.name,
                mode=args.mode,
                target=args.target,
                out_dir=args.out,
                force=args.force,
                with_client=args.with_client,
                tools_dir=args.tools_dir,
                progress=progress,
            )
            printer = _print_fetch
    except KitError as exc:
        if args.json:
            print(json.dumps({"error": {"code": exc.code, "message": exc.message}}))
        else:
            print(f"kit: error: {exc.code}: {exc.message}", file=sys.stderr)
        return exc.exit_code
    except Exception as exc:  # noqa: BLE001 - never a traceback, never details
        if args.json:
            print(json.dumps({"error": {"code": "UNEXPECTED", "message": type(exc).__name__}}))
        else:
            print(f"kit: error: UNEXPECTED: {type(exc).__name__}", file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(data, indent=2))
    else:
        printer(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
