"""``debox.Storage``: storage scopes from a notebook or script.

from debox import LakeConfig, ProjectConfig, Storage

st = Storage()
st.create_lake("work/sales", LakeConfig(alias="sales", classification="confidential"))
st.create_project("jobs/fx", ProjectConfig(dependencies=("httpx",), tasks={"run": "python -m fx"}))
"""

from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from typing import Any

from debox.api import session
from debox.contracts import Status
from debox.items.facade import Item
from debox.lake.facade import Rows
from debox.runtime import Dispatcher

from .config import LakeConfig, ProjectConfig


class Storage:
    """Create and look at storage scopes; every call is a ``storage.*`` operation."""

    def __init__(
        self, *, settings: Mapping[str, Any] | None = None, dispatcher: Dispatcher | None = None
    ) -> None:
        self._own = dispatcher is None
        self._dispatcher = dispatcher if dispatcher is not None else session(settings)

    def create(
        self, scope: str, *, purpose: str | None = None, classification: str | None = None
    ) -> Item:
        """A plain folder scope."""
        return self._item(
            self._call(
                "storage.create", scope=scope, purpose=purpose, classification=classification
            )
        )

    def create_lake(self, scope: str, config: LakeConfig | None = None) -> Item:
        params = dataclasses.asdict(config or LakeConfig())
        return self._item(self._call("storage.create", scope=scope, kind="lake", **params))

    def create_project(self, scope: str, config: ProjectConfig | None = None) -> Item:
        params = dataclasses.asdict(config or ProjectConfig())
        params["dependencies"] = list(params["dependencies"]) or None
        for key in ("tasks", "env", "secrets"):
            params[key] = dict(params[key]) or None
        return self._item(self._call("storage.create", scope=scope, kind="project", **params))

    def show(self, scope: str) -> Item:
        return self._item(self._call("storage.show", scope=scope))

    def list(self, *, status: str | None = None) -> Rows:
        return Rows(self._call("storage.list", status=status)["scopes"])

    def close(self) -> None:
        if self._own:
            self._dispatcher.shutdown()

    def __enter__(self) -> Storage:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    @staticmethod
    def _item(report: Mapping[str, Any]) -> Item:
        return Item({"kind": "scope", "name": report["scope"], **report})

    def _call(self, operation: str, **params: Any) -> Mapping[str, Any]:
        from debox.workbench.facade import OperationError

        out = self._dispatcher.dispatch(
            operation, {k: v for k, v in params.items() if v is not None}
        )
        if out.result.status is Status.FAILED:
            raise OperationError(out.result)
        return out.report
