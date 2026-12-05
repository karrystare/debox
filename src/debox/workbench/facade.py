"""``debox.Workspace``: notebook-friendly calls over ``ws.*`` and ``db.extract``.

Each method dispatches an operation through one ``debox.session`` (CLAUDE.md: never call
core functions directly). A failed operation raises ``OperationError`` carrying the full
``ExecutionResult``; a successful one returns its report.

    from debox import Workspace

    with Workspace("customer_reconciliation") as ws:
        ws.extract(connection="oracle-dw-dev", query="SELECT * FROM CUSTOMER "
                   "WHERE RUNDATE = :run_date", params={"run_date": "2026-12-04"},
                   name="source_customers")
        ws.load_file("adjustments.csv", name="adjustments")
        ws.materialize("customer_reconciliation", query=sql)
        ws.export(dataset="customer_reconciliation", format="csv")
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from debox.api import session
from debox.contracts import ExecutionResult, Status
from debox.items.facade import Items
from debox.modules.database import AdapterRegistry
from debox.runtime import Dispatcher


class OperationError(Exception):
    """An operation failed; ``result`` holds its errors, warnings and run id."""

    def __init__(self, result: ExecutionResult) -> None:
        self.result = result
        first = result.errors[0] if result.errors else None
        detail = f"{first.code}: {first.message}" if first else result.status.value
        super().__init__(f"{result.tool} failed ({detail})")


class Workspace:
    """A workspace, created on first use. Use it in a ``with`` block, or call ``close()``."""

    def __init__(
        self,
        name: str,
        *,
        settings: Mapping[str, Any] | None = None,
        adapters: AdapterRegistry | None = None,
        classification: str | None = None,
    ) -> None:
        self.name = name
        self._dispatcher: Dispatcher = session(settings, adapters=adapters)
        if not any(w["name"] == name for w in self._call("ws.list", {})["workspaces"]):
            self._call(
                "ws.create",
                {
                    "workspace": name,
                    **({"classification": classification} if classification else {}),
                },
            )

    def extract(
        self,
        *,
        name: str,
        connection: str | None = None,
        query: str | None = None,
        table: str | None = None,
        params: Mapping[str, Any] | None = None,
        **options: Any,
    ) -> dict[str, Any]:
        """``db.extract`` into dataset ``name``, then attach that version as view ``name``.

        ``connection`` is a vault profile; ``params`` are bind values; other ``db.extract``
        params (``platform``, ``max_rows``, ``run_date``...) pass through ``options``.
        """
        request = {"dataset": name, **options}
        for key, value in (
            ("profile", connection),
            ("sql", query),
            ("table", table),
            ("binds", dict(params) if params else None),
        ):
            if value is not None:
                request[key] = value
        report = self._call("db.extract", request)
        self._ws("ws.attach", dataset=report["version_id"], **{"as": _view(name)})
        return report

    def attach(self, dataset: str, *, name: str | None = None) -> dict[str, Any]:
        """Pin a published dataset (``name``, ``name@3`` or a version id) as a view."""
        return self._ws("ws.attach", dataset=dataset, **({"as": name} if name else {}))

    def load_file(self, path: str, *, name: str | None = None) -> dict[str, Any]:
        return self._ws("ws.load_file", file=str(path), **({"as": name} if name else {}))

    def materialize(self, name: str, *, query: str) -> dict[str, Any]:
        return self._ws("ws.materialize", dataset=name, sql=query, **{"as": _view(name)})

    def sql(self, query: str, *, limit: int = 100) -> list[dict[str, Any]]:
        return self._ws("ws.sql", sql=query, limit=limit)["rows"]

    def export(
        self,
        *,
        dataset: str | None = None,
        query: str | None = None,
        name: str | None = None,
        format: str = "parquet",
        allow_classification: bool = False,
    ) -> dict[str, Any]:
        """Export a view (``dataset``) or a ``query`` to ``exports/<name>.<format>``."""
        if (dataset is None) == (query is None):
            raise ValueError("give exactly one of dataset or query")
        if name is None and dataset is None:
            raise ValueError("an exported query needs a name")
        params: dict[str, Any] = {
            "sql": query if query is not None else f'SELECT * FROM "{_view(dataset)}"',
            "name": name or dataset,
            "format": format,
        }
        if allow_classification:
            params["allow_classification"] = True
        return self._ws("ws.export", **params)

    def run_in(
        self,
        scope: str,
        *command: str,
        task: str | None = None,
        timeout: int | None = None,
        secrets: list[str] | None = None,
    ) -> dict[str, Any]:
        """``storage.run``: run a command (or a named task) in a project's own runtime."""
        params: dict[str, Any] = {"scope": scope}
        for key, value in (
            ("command", list(command) or None),
            ("task", task),
            ("timeout", timeout),
            ("secrets", secrets),
        ):
            if value is not None:
                params[key] = value
        return self._call("storage.run", params)

    def open_project(self, scope: str, *, start: bool = True) -> dict[str, Any]:
        """``storage.notebook``: JupyterLab on a project, its environment as the kernel."""
        return self._call("storage.notebook", {"scope": scope, "start": start})

    def show(self) -> dict[str, Any]:
        return self._ws("ws.show")

    @property
    def items(self) -> Items:
        """``debox.Items`` on this workspace's session: recents, search, pins and notes."""
        return Items(dispatcher=self._dispatcher)

    def close(self) -> None:
        self._dispatcher.shutdown()

    def __enter__(self) -> Workspace:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _ws(self, operation: str, **params: Any) -> dict[str, Any]:
        return self._call(operation, {"workspace": self.name, **params})

    def _call(self, operation: str, params: Mapping[str, Any]) -> dict[str, Any]:
        out = self._dispatcher.dispatch(operation, params)
        if out.result.status is Status.FAILED:
            raise OperationError(out.result)
        return dict(out.report)


def _view(name: str) -> str:
    return "".join(c if c.isalnum() or c == "_" else "_" for c in name.lower())
