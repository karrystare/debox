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
from debox_kit.catalog import KINDS
from debox_kit.errors import InvalidInput, KitError


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="kit", description="Instant toolkit scripts.")
    parser.add_argument("--version", action="version", version=f"kit {__version__}")
    parser.add_argument("--json", action="store_true", help="print JSON on stdout")
    parser.add_argument("--tools-dir", type=Path, help="read tools from this folder")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    ls = sub.add_parser("list", help="list the tools and utilities")
    ls.add_argument("--tag", help="only tools with this tag (database, messaging...)")
    ls.add_argument("--engine", help="only tools for this engine")
    ls.add_argument("--kind", choices=KINDS, help="only connection checks, or only utilities")

    show = sub.add_parser("show", help="a tool's details, settings and run commands")
    show.add_argument("name")
    show.add_argument("--file", help="print one of the tool's files")

    fetch = sub.add_parser("fetch", help="write tools' zips to ./dist")
    fetch.add_argument("names", nargs="*", metavar="name")
    fetch.add_argument("--all", action="store_true", help="every tool and utility")
    fetch.add_argument("--kind", choices=KINDS, help="with --all: only tools, or only utilities")
    fetch.add_argument("--mode", default="slim", help="slim (default), box or package")
    fetch.add_argument("--target", help="linux or windows (default: this machine)")
    fetch.add_argument("--out", type=Path, help="output folder (default: ./dist)")
    fetch.add_argument("--force", action="store_true", help="replace an existing zip")
    fetch.add_argument(
        "--with-client", action="store_true", help="package mode: add Oracle Instant Client"
    )

    verify = sub.add_parser("verify", help="check a fetched zip: checksum, settings, staleness")
    verify.add_argument("zip", type=Path)

    cache = sub.add_parser("cache", help="show or clean the download cache")
    cache.add_argument("action", nargs="?", choices=("list", "clean"), default="list")
    cache.add_argument("--what", default="all", help="all, uv, python, wheels or instantclient")

    doctor = sub.add_parser("doctor", help="check what fetching needs (uv, cache, network)")
    doctor.add_argument("--offline", action="store_true", help="skip the network checks")
    return parser


def _print_list(data: dict[str, Any]) -> None:
    tools = data["tools"]
    width = max((len(t["name"]) for t in tools), default=4)
    for tool in tools:
        print(f"{tool['name']:<{width}}  {tool['kind']:<7}  {tool['engine']:<8}  {tool['summary']}")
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
    kind = data["kind"] + (f" ({data['shape']})" if data.get("shape") else "")
    print(f"  kind: {kind}")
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
    print(f"  sha256 {data['sha256']} (also in {Path(data['path']).name}.sha256)")
    print(f"run: unzip it, fill in .env, then {data['run_command']}")


def _print_fetch_many(data: dict[str, Any]) -> None:
    for result in data["results"]:
        _print_fetch(result)
    for error in data["errors"]:
        print(f"kit: error: {error['tool']}: {error['code']}: {error['message']}", file=sys.stderr)
    print(f"{len(data['results'])} written, {len(data['errors'])} failed")


def _print_verify(data: dict[str, Any]) -> None:
    built = f"commit {(data['commit'] or 'unknown')[:12]}" + (", dirty" if data["dirty"] else "")
    target = f"/{data['target']}" if data["target"] else ""
    print(f"{data['tool']} {data['mode']}{target}, {built}, kit {data['kit']}")
    checksum = {True: "matches", False: "DOES NOT MATCH", None: "no .sha256 file"}
    print(f"  checksum: {checksum[data['checksum_ok']]}")
    stale = {True: "STALE", False: "same as the source", None: "tool not in this source"}
    print(f"  source:   {stale[data['stale']]}")
    for problem in data["problems"]:
        print(f"problem: {problem}", file=sys.stderr)
    print("ok" if data["ok"] else "not ok")


def _print_cache(data: dict[str, Any]) -> None:
    if "removed" in data:
        print(f"removed {data['removed']} from {data['path']} ({data['bytes']:,} bytes)")
        return
    print(f"{data['path']} ({data['bytes']:,} bytes)")
    for part in data["parts"]:
        entries = ", ".join(part["entries"]) or "-"
        print(f"  {part['name']:<14} {part['bytes']:>14,}  {entries}")


def _print_doctor(data: dict[str, Any]) -> None:
    for check in data["checks"]:
        print(f"[{check['status']}] {check['name']}: {check['detail']}")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help(sys.stderr)
        return 2
    progress = None if args.json else (lambda message: print(message, file=sys.stderr))
    try:
        failed = False
        if args.command == "list":
            data = api.list_tools(
                tools_dir=args.tools_dir, tag=args.tag, engine=args.engine, kind=args.kind
            )
            printer = _print_list
        elif args.command == "show":
            data = api.show_tool(args.name, file=args.file, tools_dir=args.tools_dir)
            printer = _print_show
        elif args.command == "verify":
            data = api.verify_zip(args.zip, tools_dir=args.tools_dir)
            printer, failed = _print_verify, not data["ok"]
        elif args.command == "cache":
            data = api.cache_clean(args.what) if args.action == "clean" else api.cache_info()
            printer = _print_cache
        elif args.command == "doctor":
            data = api.doctor(tools_dir=args.tools_dir, network=not args.offline)
            printer, failed = _print_doctor, not data["ok"]
        else:
            if args.kind and not args.all:
                raise InvalidInput("BAD_KIND", "--kind goes with --all")
            options = {
                "mode": args.mode,
                "target": args.target,
                "out_dir": args.out,
                "force": args.force,
                "with_client": args.with_client,
                "tools_dir": args.tools_dir,
                "progress": progress,
            }
            if len(args.names) == 1 and not args.all:
                data = api.fetch_tool(args.names[0], **options)
                printer = _print_fetch
            else:
                data = api.fetch_tools(args.names, all_tools=args.all, kind=args.kind, **options)
                printer, failed = _print_fetch_many, bool(data["errors"])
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
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
