"""``debox.Items``: the everyday helpers (``items.*``) from a notebook or script.

Every call dispatches the matching operation (never a core function). Results are plain
lists and dicts that also render as tables in Jupyter.

    from debox import Items

    items = Items()
    items.recent(kind="query")
    items.find("ledger")
    items.set("query", "orders", pin=True, note="Q3 close")
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any

from debox.api import session
from debox.contracts import Status
from debox.runtime import Dispatcher

COLUMNS = (
    ("", "pinned"),
    ("kind", "kind"),
    ("name", "name"),
    ("category", "category"),
    ("about", "summary"),
    ("last used", "last_used"),
    ("uses", "uses"),
)


class Items:
    """Recents, search, pins, categories, notes, archive and supersede across registries."""

    def __init__(
        self, *, settings: Mapping[str, Any] | None = None, dispatcher: Dispatcher | None = None
    ) -> None:
        self._own = dispatcher is None
        self._dispatcher = dispatcher if dispatcher is not None else session(settings)

    def recent(
        self,
        *,
        kind: str | None = None,
        scope: str | None = None,
        limit: int | None = None,
        all: bool = False,
    ) -> ItemList:
        return ItemList(
            self._call("items.recent", kind=kind, scope=scope, limit=limit, all=all or None)[
                "items"
            ]
        )

    def find(self, text: str, *, limit: int | None = None, all: bool = False) -> ItemList:
        return ItemList(self._call("items.find", text=text, limit=limit, all=all or None)["items"])

    def get(self, kind: str, name: str) -> Item:
        return Item(self._call("items.get", kind=kind, name=name))

    def set(
        self,
        kind: str,
        name: str,
        *,
        pin: bool | None = None,
        category: str | None = None,
        note: str | None = None,
    ) -> Item:
        return Item(
            self._call("items.set", kind=kind, name=name, pin=pin, category=category, note=note)
        )

    def list(
        self, *, kind: str | None = None, category: str | None = None, pinned: bool = False
    ) -> ItemList:
        report = self._call("items.list", kind=kind, category=category, pinned=pinned or None)
        return ItemList(report["items"])

    def archive(self, kind: str, name: str, *, undo: bool = False) -> Item:
        return Item(self._call("items.archive", kind=kind, name=name, undo=undo or None))

    def supersede(self, kind: str, name: str, new: str) -> Item:
        return Item(self._call("items.supersede", kind=kind, name=name, new=new))

    def close(self) -> None:
        if self._own:
            self._dispatcher.shutdown()

    def __enter__(self) -> Items:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _call(self, operation: str, **params: Any) -> dict[str, Any]:
        from debox.workbench.facade import OperationError

        out = self._dispatcher.dispatch(
            operation, {k: v for k, v in params.items() if v is not None}
        )
        if out.result.status is Status.FAILED:
            raise OperationError(out.result)
        return dict(out.report)


class ItemList(list):
    """A list of item rows that renders as a table in Jupyter."""

    def _repr_html_(self) -> str:
        if not self:
            return "<p><em>No items.</em></p>"
        head = "".join(f"<th>{html.escape(title)}</th>" for title, _ in COLUMNS)
        body = "".join(
            "<tr>" + "".join(f"<td>{_cell(row, key)}</td>" for _, key in COLUMNS) + "</tr>"
            for row in self
        )
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


class Item(dict):
    """One item (``items.get`` or a mark) that renders as a small card in Jupyter."""

    def _repr_html_(self) -> str:
        title = f"{_text(self.get('kind'))} <b>{_text(self.get('name'))}</b>"
        if self.get("pinned"):
            title = "&#9733; " + title
        rows = "".join(
            f"<tr><th style='text-align:left'>{html.escape(key)}</th><td>{_value(value)}</td></tr>"
            for key, value in self.items()
            if key not in ("kind", "name", "pinned") and value not in (None, [], "")
        )
        return f"<div><p>{title}</p><table>{rows}</table></div>"


def _cell(row: Mapping[str, Any], key: str) -> str:
    if key == "pinned":
        return "&#9733;" if row.get("pinned") else ""
    if key == "summary":
        return _text(row.get("note") or row.get("summary"))
    return _text(row.get(key))


def _value(value: Any) -> str:
    if isinstance(value, list) and value and isinstance(value[0], Mapping):
        return "<br>".join(
            _text(f"{v.get('kind', '')} {v.get('name', '')} ({v.get('runs', '')})") for v in value
        )
    if isinstance(value, list):
        return _text(", ".join(str(v) for v in value))
    return _text(value)


def _text(value: Any) -> str:
    return "" if value is None else html.escape(str(value))
