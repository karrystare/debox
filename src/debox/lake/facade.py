"""``debox.Datasets``: lake tables from a notebook or script, as Arrow tables.

Every call dispatches a ``lake.*`` operation through one Dispatcher session, which keeps one
DuckDB connection across calls (opened by the first query).

    from debox import Datasets

    with Datasets() as ds:
        ds.tables()
        t = ds.sql("SELECT * FROM sales.orders o JOIN crm.customer c USING (id)")
        ds.write("sales.orders_clean", t, mode="overwrite")
"""

from __future__ import annotations

import html
from collections.abc import Mapping
from typing import Any

from debox.api import session
from debox.contracts import Status
from debox.items.facade import Item
from debox.runtime import Dispatcher


class Datasets:
    """Read, query and write the Delta tables of every lake scope."""

    def __init__(
        self, *, settings: Mapping[str, Any] | None = None, dispatcher: Dispatcher | None = None
    ) -> None:
        self._own = dispatcher is None
        self._dispatcher = dispatcher if dispatcher is not None else session(settings)

    def tables(self, *, lake: str | None = None) -> Rows:
        return Rows(self._call("lake.tables", lake=lake).report["tables"])

    def describe(self, table: str) -> Item:
        return Item(
            {"kind": "table", "name": table, **self._call("lake.describe", table=table).report}
        )

    def sql(self, query: str, *, max_rows: int | None = None, scratch: bool = False):
        """The result as a ``pyarrow.Table`` (``None`` for a statement without rows)."""
        return self._call("lake.sql", sql=query, max_rows=max_rows, scratch=scratch or None).value

    def read(self, table: str, *, version: int | None = None):
        return self._call("lake.read", table=table, version=version).value

    def write(
        self,
        table: str,
        data: Any,
        *,
        mode: str = "append",
        allow_classification: bool = False,
    ) -> Item:
        out = self._call(
            "lake.write",
            value=data,
            table=table,
            mode=mode,
            allow_classification=allow_classification or None,
        )
        return Item({"kind": "table", "name": table, **out.report})

    def history(self, table: str, *, limit: int | None = None) -> Rows:
        return Rows(self._call("lake.history", table=table, limit=limit).report["commits"])

    def drop(self, table: str) -> Item:
        """Move a table to the storage trash; ``storage restore TRASH_ID`` brings it back."""
        return Item({"kind": "table", "name": table, **self._call("lake.drop", table=table).report})

    def doctor(self, *, lake: str | None = None) -> Rows:
        """Problems found in the lakes, one row each (empty: every lake is healthy)."""
        out = self._call("lake.doctor", lake=lake)
        return Rows({"code": w.code, "message": w.message} for w in out.result.warnings)

    def profile(self, table: str, *, version: int | None = None) -> Rows:
        """One row per column (DuckDB SUMMARIZE), of the table at ``version`` (default latest)."""
        return Rows(self._call("lake.profile", table=table, version=version).report["columns"])

    def check(self, table: str, rules: Any, *, version: int | None = None) -> Rows:
        """One row per rule verdict; failing error-level rules are in the rows, not raised."""
        out = self._dispatcher.dispatch(
            "lake.check",
            {"table": table, "rules": rules, "version": version}
            if version is not None
            else {"table": table, "rules": rules},
        )
        if out.report is None or "rules" not in out.report:
            from debox.workbench.facade import OperationError

            raise OperationError(out.result)
        return Rows(out.report["rules"])

    def refresh(self) -> list[str]:
        return list(self._call("lake.refresh").report["tables"])

    def close(self) -> None:
        if self._own:
            self._dispatcher.shutdown()

    def __enter__(self) -> Datasets:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _call(self, operation: str, *, value: Any = None, **params: Any):
        from debox.workbench.facade import OperationError

        out = self._dispatcher.dispatch(
            operation, {k: v for k, v in params.items() if v is not None}, value=value
        )
        if out.result.status is Status.FAILED:
            raise OperationError(out.result)
        return out


class Rows(list):
    """Report rows (plain dicts) that render as a table in Jupyter, every value escaped."""

    def _repr_html_(self) -> str:
        if not self:
            return "<p><em>None.</em></p>"
        keys = list(dict.fromkeys(k for row in self for k in row))
        head = "".join(f"<th>{html.escape(str(k))}</th>" for k in keys)
        body = "".join(
            "<tr>"
            + "".join(
                f"<td>{'' if row.get(k) is None else html.escape(str(row.get(k)))}</td>"
                for k in keys
            )
            + "</tr>"
            for row in self
        )
        return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"
