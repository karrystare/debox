"""``items.*`` operations: recents, search, get and set across every registry. Local (S0)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ErrorCategory
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths

from . import core

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

LIMIT_MAX = 200


class ItemsHandler(Handler):
    safety_tier = "S0"  # local state only
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        for key, value in params.items():
            if key == "limit":
                if isinstance(value, bool) or not isinstance(value, int) or not value >= 1:
                    raise _invalid("INVALID_PARAMS", "limit must be a positive integer")
            elif key in ("pinned", "pin", "all", "undo"):
                if not isinstance(value, bool):
                    raise _invalid("INVALID_PARAMS", f"{key} must be true or false")
            elif not isinstance(value, str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        if "kind" in params:
            core.check_kind(params["kind"])
        self.home = paths.home(self.context.settings)
        if params.get("kind") == "profile":  # marks are kept under the current name
            params = {
                **params,
                **{
                    k: core.canonical(self.home, "profile", params[k])
                    for k in ("name", "new")
                    if k in params
                },
            }
        return self.run(params)

    def run(self, params: Mapping[str, Any]) -> Outcome:
        raise NotImplementedError


class RecentHandler(ItemsHandler):
    """Items by last use (from run history), newest first."""

    name = "items.recent"
    accepts = frozenset({"kind", "scope", "limit", "all"})

    def run(self, params):
        rows = core.recent(
            self.home,
            kind=params.get("kind"),
            scope=params.get("scope"),
            limit=min(params.get("limit", 20), LIMIT_MAX),
            archived=params.get("all", False),
        )
        return Outcome(metrics={"items": len(rows)}, report={"items": rows})


class FindHandler(ItemsHandler):
    name = "items.find"
    requires = frozenset({"text"})
    accepts = frozenset({"limit", "all"})

    def run(self, params):
        rows = core.find(
            self.home,
            params["text"],
            limit=min(params.get("limit", 50), LIMIT_MAX),
            archived=params.get("all", False),
        )
        return Outcome(metrics={"items": len(rows)}, report={"items": rows})


class GetHandler(ItemsHandler):
    """One item: its own record, its marks, its use and what it was used with."""

    name = "items.get"
    requires = frozenset({"kind", "name"})

    def run(self, params):
        kind, name = params["kind"], params["name"]
        report = {
            **core.describe(self.home, kind, name),
            **core.mark_view(core.marks(self.home).get((kind, name))),
            **core.last_use(self.home, kind, name),
            "renamed_from": core.renamed_from(self.home, kind, name),
            "supersedes": core.supersedes(self.home, kind, name),
            "used_with": core.used_with(self.home, kind, name),
        }
        return Outcome(report=report)


class SetHandler(ItemsHandler):
    """Pin, categorise or annotate an item; only the given fields change."""

    name = "items.set"
    requires = frozenset({"kind", "name"})
    accepts = frozenset({"pin", "category", "note"})

    def run(self, params):
        if not set(params) & self.accepts:
            raise _invalid("MISSING_PARAMS", "Nothing to change: give pin, category or note.")
        mark = core.set_mark(
            self.home,
            params["kind"],
            params["name"],
            pinned=params.get("pin"),
            category=params.get("category"),
            note=params.get("note"),
        )
        return Outcome(report={"kind": params["kind"], "name": params["name"], **mark})


class ListHandler(ItemsHandler):
    """Marked items: pinned first; filter by kind, category or pinned."""

    name = "items.list"
    accepts = frozenset({"kind", "category", "pinned"})

    def run(self, params):
        rows = core.listing(
            self.home,
            kind=params.get("kind"),
            category=params.get("category"),
            pinned=params.get("pinned", False),
        )
        categories = sorted({r["category"] for r in core.listing(self.home) if r["category"]})
        return Outcome(
            metrics={"items": len(rows)}, report={"items": rows, "categories": categories}
        )


class ArchiveHandler(ItemsHandler):
    """Hide an item from recents and search (``undo`` brings it back). Nothing is deleted."""

    name = "items.archive"
    requires = frozenset({"kind", "name"})
    accepts = frozenset({"undo"})

    def run(self, params):
        mark = core.archive(
            self.home, params["kind"], params["name"], undo=params.get("undo", False)
        )
        return Outcome(report={"kind": params["kind"], "name": params["name"], **mark})


class SupersedeHandler(ItemsHandler):
    """Record that ``new`` replaces ``name``, and archive ``name``."""

    name = "items.supersede"
    requires = frozenset({"kind", "name", "new"})

    def run(self, params):
        mark = core.supersede(self.home, params["kind"], params["name"], params["new"])
        return Outcome(report={"kind": params["kind"], "name": params["name"], **mark})


HANDLERS = (
    RecentHandler,
    FindHandler,
    GetHandler,
    SetHandler,
    ListHandler,
    ArchiveHandler,
    SupersedeHandler,
)


def register(dispatcher: Dispatcher) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, cls, safety_tier=cls.safety_tier)


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
