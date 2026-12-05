"""`debox items ...`: maps arguments to the ``items.*`` operations."""

from __future__ import annotations

import argparse
from typing import Any

KINDS = ("profile", "query", "scope", "dataset", "workspace")


def register(subparsers: argparse._SubParsersAction) -> None:
    items = subparsers.add_parser(
        "items", help="recents, pins, categories and notes across profiles, queries, storage..."
    )
    commands = items.add_subparsers(dest="items_command", metavar="COMMAND")

    recent = _command(commands, "recent", "what you used last, newest first")
    recent.add_argument("--kind", choices=KINDS)
    recent.add_argument("--scope", help="only what was used together with this scope")
    recent.add_argument("--limit", type=int)
    recent.add_argument("--all", action="store_true", help="include archived items")
    recent.set_defaults(
        build=lambda a: (
            "items.recent",
            _drop_none(kind=a.kind, scope=a.scope, limit=a.limit) | _flag(all=a.all),
        )
    )

    find = _command(commands, "find", "search every registry, notes and categories")
    find.add_argument("text")
    find.add_argument("--limit", type=int)
    find.add_argument("--all", action="store_true", help="include archived items")
    find.set_defaults(
        build=lambda a: ("items.find", _drop_none(text=a.text, limit=a.limit) | _flag(all=a.all))
    )

    get = _command(commands, "get", "one item: record, marks, use and what it was used with")
    get.add_argument("kind", choices=KINDS)
    get.add_argument("name")
    get.set_defaults(build=lambda a: ("items.get", {"kind": a.kind, "name": a.name}))

    set_ = _command(commands, "set", "pin, categorise or annotate an item")
    set_.add_argument("kind", choices=KINDS)
    set_.add_argument("name")
    pin = set_.add_mutually_exclusive_group()
    pin.add_argument("--pin", dest="pin", action="store_true", default=None)
    pin.add_argument("--unpin", dest="pin", action="store_false")
    set_.add_argument("--category", help="free text; empty clears it")
    set_.add_argument("--note", help="why it exists, how to use it; empty clears it")
    set_.set_defaults(
        build=lambda a: (
            "items.set",
            _drop_none(kind=a.kind, name=a.name, pin=a.pin, category=a.category, note=a.note),
        )
    )

    ls = _command(commands, "list", "marked items, pinned first")
    ls.add_argument("--kind", choices=KINDS)
    ls.add_argument("--category")
    ls.add_argument("--pinned", action="store_true")
    ls.set_defaults(
        build=lambda a: (
            "items.list",
            {
                **_drop_none(kind=a.kind, category=a.category),
                **({"pinned": True} if a.pinned else {}),
            },
        )
    )

    arch = _command(commands, "archive", "hide an item from recents and search")
    arch.add_argument("kind", choices=KINDS)
    arch.add_argument("name")
    arch.add_argument("--undo", action="store_true", help="bring it back")
    arch.set_defaults(
        build=lambda a: ("items.archive", {"kind": a.kind, "name": a.name} | _flag(undo=a.undo))
    )

    sup = _command(commands, "supersede", "record that NEW replaces NAME, and archive NAME")
    sup.add_argument("kind", choices=KINDS)
    sup.add_argument("name")
    sup.add_argument("new")
    sup.set_defaults(
        build=lambda a: ("items.supersede", {"kind": a.kind, "name": a.name, "new": a.new})
    )


def _flag(**values: bool) -> dict[str, bool]:
    return {k: True for k, v in values.items() if v}


def _command(commands: argparse._SubParsersAction, name: str, help_text: str):
    parser = commands.add_parser(name, help=help_text, description=help_text.capitalize() + ".")
    parser.add_argument(
        "--json",
        action="store_true",
        default=argparse.SUPPRESS,
        help="print the structured execution result on stdout",
    )
    return parser


def _drop_none(**values: Any) -> dict[str, Any]:
    return {k: v for k, v in values.items() if v is not None}
