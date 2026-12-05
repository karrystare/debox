"""``lake.*`` operations over the Delta tables of lake scopes.

Data moves in and out through the in-process ``value`` (Arrow tables) and never reaches
run history: reports and metrics carry names, versions and counts only.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ErrorCategory
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths

from . import core

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

MODES = ("append", "overwrite")
HISTORY_LIMIT = 50


class LakeHandler(Handler):
    safety_tier = "S0"
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()
    integers: ClassVar[tuple[str, ...]] = ("version", "limit", "preview")
    booleans: ClassVar[tuple[str, ...]] = ("allow_classification",)

    def on_init(self, context) -> None:
        core.deltalake_module()  # DATA_EXTRA_MISSING before any work

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        for key, value in params.items():
            if key in self.integers:
                if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                    raise _invalid("INVALID_PARAMS", f"{key} must be a non-negative integer")
            elif key in self.booleans:
                if not isinstance(value, bool):
                    raise _invalid("INVALID_PARAMS", f"{key} must be true or false")
            elif not isinstance(value, str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        self.home = paths.home(self.context.settings)
        self.request = request
        return self.run(params)

    def run(self, params: Mapping[str, Any]) -> Outcome:
        raise NotImplementedError


class TablesHandler(LakeHandler):
    """Every table of every lake (or one lake), with size and Delta version."""

    name = "lake.tables"
    accepts = frozenset({"lake"})

    def run(self, params):
        refs, issues = core.tables(self.home, params.get("lake"))
        rows = [_summary(ref) for ref in refs]
        return Outcome(
            metrics={"tables": len(rows)}, warnings=tuple(issues), report={"tables": rows}
        )


class DescribeHandler(LakeHandler):
    name = "lake.describe"
    requires = frozenset({"table"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        schema = _delta(ref).to_pyarrow_dataset().schema
        return Outcome(
            report={
                **_summary(ref),
                "columns": [{"name": f.name, "type": str(f.type)} for f in schema],
                "commits": _history(ref, 10),
            }
        )


class ReadHandler(LakeHandler):
    """A whole table (optionally at a Delta version) as an in-process Arrow table."""

    name = "lake.read"
    requires = frozenset({"table"})
    accepts = frozenset({"version", "preview"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        delta = _delta(ref, params.get("version"))
        data = core.stamp(delta.to_pyarrow_dataset().to_table(), ref.scope.classification())
        report = {"table": ref.name, "version": delta.version(), "rows": data.num_rows}
        if params.get("preview"):  # for the CLI; reports are printed, never stored
            report["preview"] = data.slice(0, params["preview"]).to_pylist()
        return Outcome(
            metrics={"rows": data.num_rows, "columns": data.num_columns},
            report=report,
            value=data,
        )


class WriteHandler(LakeHandler):
    """Append to or overwrite a table (created if missing) from an in-process Arrow table."""

    name = "lake.write"
    safety_tier = "S1"  # writes local files
    requires = frozenset({"table"})
    accepts = frozenset({"mode", "allow_classification"})

    def run(self, params):
        import pyarrow as pa

        deltalake = core.deltalake_module()
        data = self.request.value
        if not isinstance(data, pa.Table):
            raise _invalid("INVALID_PARAMS", "lake.write needs an Arrow table as its value")
        mode = params.get("mode", "append")
        if mode not in MODES:
            raise _invalid("INVALID_PARAMS", f"mode must be one of {', '.join(MODES)}")
        ref = core.resolve(self.home, params["table"], must_exist=False)
        source = core.classification_of(data)
        target = ref.scope.classification() or "internal"
        if (
            source is not None
            and core.stricter(source, target) == source
            and source != target
            and not params.get("allow_classification")
        ):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "CLASSIFICATION_BLOCKED",
                f"This data is {source}; lake {ref.alias} is {target}. "
                "Pass allow_classification to write it anyway.",
            )
        try:
            deltalake.write_deltalake(
                str(ref.path),
                data.replace_schema_metadata(None),
                mode=mode,
                commit_properties=deltalake.CommitProperties(
                    custom_metadata={core.RUN_ID_KEY: self.request.run_id}
                ),
            )
        except deltalake.exceptions.SchemaMismatchError as exc:
            raise _invalid(
                "SCHEMA_MISMATCH",
                f"The data's columns don't match {ref.name}; overwrite it, or write another table.",
            ) from exc
        version = _delta(ref).version()
        return Outcome(
            metrics={"rows": data.num_rows, "columns": data.num_columns},
            report={"table": ref.name, "version": version, "rows": data.num_rows, "mode": mode},
        )


class HistoryHandler(LakeHandler):
    """The table's Delta commits, newest first: when, what, rows, and the debox run."""

    name = "lake.history"
    requires = frozenset({"table"})
    accepts = frozenset({"limit"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        commits = _history(ref, min(params.get("limit", HISTORY_LIMIT), 1000) or 1)
        return Outcome(
            metrics={"commits": len(commits)}, report={"table": ref.name, "commits": commits}
        )


HANDLERS = (TablesHandler, DescribeHandler, ReadHandler, WriteHandler, HistoryHandler)


def register(dispatcher: Dispatcher) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, cls, safety_tier=cls.safety_tier)


def _delta(ref: core.TableRef, version: int | None = None):
    deltalake = core.deltalake_module()
    try:
        return deltalake.DeltaTable(str(ref.path), version=version)
    except Exception as exc:  # deltalake raises its own types for a missing version
        raise _invalid(
            "TABLE_NOT_FOUND", f"{ref.name} has no version {version} ({type(exc).__name__})."
        ) from exc


def _summary(ref: core.TableRef) -> dict[str, Any]:
    import pyarrow as pa

    delta = _delta(ref)
    actions = pa.table(delta.get_add_actions(flatten=True))
    records = actions.column("num_records").to_pylist() if actions.num_rows else []
    rows = (
        sum(records)
        if all(r is not None for r in records)
        else delta.to_pyarrow_dataset().count_rows()
    )
    bytes_ = sum(actions.column("size_bytes").to_pylist()) if actions.num_rows else 0
    record = ref.scope.record()
    return {
        "table": ref.name,
        "lake": ref.alias,
        "scope": ref.scope.name,
        "version": delta.version(),
        "rows": rows,
        "bytes": bytes_,
        "files": actions.num_rows,
        "purpose": record.get("purpose"),
        "classification": ref.scope.classification(),
    }


def _history(ref: core.TableRef, limit: int) -> list[dict[str, Any]]:
    commits = []
    for entry in _delta(ref).history(limit):
        metrics = entry.get("operationMetrics") or {}
        stamp = entry.get("timestamp")
        commits.append(
            {
                "version": entry.get("version"),
                "at": datetime.fromtimestamp(stamp / 1000, UTC).isoformat(timespec="seconds")
                if isinstance(stamp, int | float)
                else None,
                "operation": entry.get("operation"),
                "rows": metrics.get("num_added_rows"),
                "run_id": entry.get(core.RUN_ID_KEY),
            }
        )
    return commits


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
