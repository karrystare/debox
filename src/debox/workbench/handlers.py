"""``ws.*``: DuckDB workspaces over pinned dataset versions and scope files. Local (S0).

Every view is re-created from ``workspace.toml``; ``workspace.duckdb`` holds nothing else,
so ``ws.attach --all`` rebuilds it. Results become datasets (``ws.materialize``) or files
in ``exports/`` (``ws.export``); neither lives only in the DuckDB file.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ColumnSchema, ErrorCategory, SourceReference
from debox.datasets.publish import DatasetWriter, check_dataset_name, parquet_module
from debox.datasets.registry import DatasetIndex
from debox.registry.db import open_registry
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.sqlite import transaction
from debox.storage.scope import Scope, open_scope

from .workspace import (
    Workspace,
    check_view_name,
    format_of,
    literal,
    sha256,
)

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

SQL_ROWS_DEFAULT, SQL_ROWS_MAX = 100, 10_000
EXPORT_FORMATS = {
    "parquet": "(FORMAT parquet)",
    "csv": "(FORMAT csv, HEADER)",
    "json": "(FORMAT json)",
}
GUARDED = ("confidential", "restricted")
VARIABLE = re.compile(r"^[a-z_][a-z0-9_]{0,62}$")


class WorkbenchHandler(Handler):
    safety_tier = "S0"  # local files only
    requires: ClassVar[frozenset[str]] = frozenset({"workspace"})
    accepts: ClassVar[frozenset[str]] = frozenset()
    needs_duckdb: ClassVar[bool] = True

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        for key in ("sql", "dataset", "scope", "pattern", "as", "file", "format", "name"):
            if key in params and not isinstance(params[key], str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        if self.needs_duckdb:
            _duckdb()
        self.home = paths.home(self.context.settings)
        ws = Workspace(self.home, params["workspace"]) if "workspace" in params else None
        if ws is not None and self.name != "ws.create" and not ws.exists():
            raise _invalid("WORKSPACE_NOT_FOUND", f"No workspace {ws.name!r}. Try ws create.")
        return self.run(ws, params, request)

    def run(self, ws: Workspace, params: Mapping[str, Any], request: Request) -> Outcome:
        raise NotImplementedError

    def index(self) -> tuple[Any, DatasetIndex]:
        con = open_registry(self.home)
        return con, DatasetIndex(con, self.home)

    def attach(self, ws: Workspace, views: Mapping[str, Mapping[str, Any]], *, verify: bool):
        attach_views(ws, views, verify=verify)


class CreateHandler(WorkbenchHandler):
    name = "ws.create"
    accepts = frozenset({"classification", "description"})
    needs_duckdb = False

    def run(self, ws, params, request):
        definition = ws.create(
            classification=params.get("classification"), description=params.get("description")
        )
        return Outcome(report={**definition, "path": str(ws.dir)})


class ListHandler(WorkbenchHandler):
    name = "ws.list"
    requires = frozenset()
    needs_duckdb = False

    def run(self, ws, params, request):
        root = self.home / "workspaces"
        rows = []
        for path in sorted(root.glob("*/workspace.toml")) if root.is_dir() else []:
            definition = Workspace(self.home, path.parent.name).load()
            rows.append(
                {
                    "name": definition["name"],
                    "classification": definition.get("classification"),
                    "description": definition.get("description"),
                    "inputs": len(definition["inputs"]),
                }
            )
        return Outcome(metrics={"workspaces": len(rows)}, report={"workspaces": rows})


class ShowHandler(WorkbenchHandler):
    name = "ws.show"
    needs_duckdb = False

    def run(self, ws, params, request):
        exports = sorted(p.name for p in ws.exports.iterdir()) if ws.exports.is_dir() else []
        return Outcome(report={**ws.load(), "path": str(ws.dir), "exports": exports})


class AttachHandler(WorkbenchHandler):
    """Pin and attach a dataset version, or scope files (``scope`` + ``pattern``).

    ``all`` re-creates every view from ``workspace.toml``, checking pinned scope files.
    """

    name = "ws.attach"
    accepts = frozenset({"dataset", "scope", "pattern", "as", "as_schema", "all"})

    def run(self, ws, params, request):
        sources = [k for k in ("dataset", "scope", "all") if params.get(k)]
        if len(sources) != 1:
            raise _invalid("INVALID_PARAMS", "Give exactly one of dataset, scope or all.")
        definition = ws.load()
        if params.get("all"):
            self.attach(ws, definition["inputs"], verify=True)
            views = sorted(definition["inputs"])
            return Outcome(metrics={"views": len(views)}, report={"views": views})
        if "dataset" in params:
            con, index = self.index()
            try:
                version = index.resolve(params["dataset"])
            finally:
                con.close()
            spec = {"dataset": version["dataset"], "version_id": version["version_id"]}
            default = version["dataset"]
        elif "as_schema" in params:
            return self._dump(ws, definition, params)
        else:
            if "pattern" not in params:
                raise _invalid("MISSING_PARAMS", "A scope input needs a pattern (a glob).")
            scope = open_scope(self.home, params["scope"])
            files = list(scope.files(params["pattern"]))
            if not files:
                raise _invalid("NO_FILES", f"No files match {params['pattern']!r}.")
            formats = {format_of(f.name) for f in files}
            if len(formats) > 1:
                raise _invalid("MIXED_FORMATS", "The pattern matches files of several formats.")
            spec = {
                "scope": scope.name,
                "format": formats.pop(),
                "files": [
                    {"path": f.relative_to(scope.root).as_posix(), "sha256": sha256(f)}
                    for f in files
                ],
            }
            default = scope.name.rsplit("/", 1)[-1]
        view = check_view_name(params.get("as") or re.sub(r"[^a-z0-9_]", "_", default))
        self.attach(ws, {view: spec}, verify=False)
        definition["inputs"][view] = spec
        ws.save(definition)
        return Outcome(report={"view": view, "input": spec})

    def _dump(self, ws, definition, params):
        """One view per finished table of a ``db.dump`` scope, in DuckDB schema ``as_schema``."""
        schema = check_view_name(params["as_schema"])
        scope = open_scope(self.home, params["scope"])
        try:
            dump = json.loads(scope.path("dump.json", parents=False).read_text(encoding="utf-8"))
        except FileNotFoundError as exc:
            raise _invalid("NOT_A_DUMP", f"{scope.name} has no dump.json.") from exc
        views = {}
        for table in dump.get("tables", []):
            if table.get("status") in ("ok", "truncated") and table.get("files"):
                name = check_view_name(re.sub(r"[^a-z0-9_]", "_", table["table"].lower()))
                views[f"{schema}.{name}"] = {
                    "scope": scope.name,
                    "format": "parquet",
                    "files": [{"path": f["path"], "sha256": f["sha256"]} for f in table["files"]],
                }
        if not views:
            raise _invalid("NO_FILES", f"{scope.name} has no finished tables.")
        self.attach(ws, views, verify=True)
        definition["inputs"].update(views)
        ws.save(definition)
        return Outcome(metrics={"views": len(views)}, report={"views": sorted(views)})


class SqlHandler(WorkbenchHandler):
    """Run a query on a read-only connection; return up to ``limit`` rows."""

    name = "ws.sql"
    requires = frozenset({"workspace", "sql"})
    accepts = frozenset({"limit", "params"})

    def run(self, ws, params, request):
        limit = _limit(params.get("limit", SQL_ROWS_DEFAULT), SQL_ROWS_MAX)
        variables = check_variables(params.get("params", {}))
        con = ws.connect(read_only=True)
        try:
            for key, value in variables.items():
                con.execute(f"SET VARIABLE {key} = ?", [value])
            cursor = con.execute(params["sql"])
            names = [d[0] for d in cursor.description or ()]
            rows = cursor.fetchmany(limit + 1)
        except _duckdb().Error as exc:
            raise _sql_error(exc) from exc
        finally:
            con.close()
        truncated = len(rows) > limit
        return Outcome(
            metrics={"rows": min(len(rows), limit)},
            report={
                "columns": names,
                "rows": [dict(zip(names, r, strict=True)) for r in rows[:limit]],
                "truncated": truncated,
            },
        )


class MaterializeHandler(WorkbenchHandler):
    """Publish a query's result as a dataset version, then attach it.

    ``params`` become DuckDB variables: ``SET VARIABLE run_date = ...``, read in the SQL
    with ``getvariable('run_date')``.
    """

    name = "ws.materialize"
    requires = frozenset({"workspace", "sql", "dataset"})
    accepts = frozenset({"as", "params"})

    def run(self, ws, params, request):
        return materialize(
            ws,
            sql=params["sql"],
            dataset=params["dataset"],
            view=params.get("as"),
            run_id=request.run_id,
            variables=check_variables(params.get("params", {})),
        )


def materialize(
    ws: Workspace,
    *,
    sql: str,
    dataset: str,
    view: str | None,
    run_id: str,
    variables: Mapping[str, Any],
    recipe: dict[str, str] | None = None,
) -> Outcome:
    """``COPY (sql)`` to staging → published, indexed version → attached as ``view``.

    The SQL is kept in ``queries/<sha256>.sql`` (the manifest holds the hash), so
    ``recipe.save`` can find it again.
    """
    check_dataset_name(dataset)
    view = check_view_name(view or re.sub(r"[^a-z0-9_]", "_", dataset))
    pq = parquet_module()
    definition = ws.load()
    writer = DatasetWriter(ws.home, dataset, run_id)
    try:
        target = writer.staging / "part-0000.parquet"
        con = ws.connect(read_only=True)
        try:
            for key, value in variables.items():
                con.execute(f"SET VARIABLE {key} = ?", [value])
            con.execute(f"COPY ({sql}) TO {literal(str(target))} (FORMAT parquet)")
        except _duckdb().Error as exc:
            raise _sql_error(exc) from exc
        finally:
            con.close()
        with pq.ParquetFile(target) as meta:  # closed before publish renames (Windows)
            columns = [ColumnSchema(f.name, str(f.type)) for f in meta.schema_arrow]
            row_count = meta.metadata.num_rows
        inputs = tuple(
            spec["version_id"]
            for name, spec in sorted(definition["inputs"].items())
            # shortcut: a word match on view names, not a SQL parse; may over-declare
            if "version_id" in spec and re.search(rf"\b{name}\b", sql, re.I)
        )
        query_hash = hashlib.sha256(sql.encode()).hexdigest()
        saved = ws.dir / "queries" / f"{query_hash}.sql"
        saved.parent.mkdir(parents=True, exist_ok=True)
        if not saved.exists():
            saved.write_text(sql, encoding="utf-8")
        manifest, final = writer.publish(
            row_count=row_count,
            columns=columns,
            source=SourceReference(
                connection=f"workspace:{ws.name}", query_hash=query_hash, input_version_ids=inputs
            ),
            tool=MaterializeHandler.name,
            recipe=recipe,
        )
    except BaseException:
        writer.discard()
        raise
    con = open_registry(ws.home)
    try:
        DatasetIndex(con, ws.home).index(final)
    finally:
        con.close()
    spec = {"dataset": manifest.dataset, "version_id": manifest.version_id}
    attach_views(ws, {view: spec}, verify=False)
    definition["inputs"][view] = spec
    ws.save(definition)
    return Outcome(
        metrics={"rows": manifest.row_count},
        report={
            "version_id": manifest.version_id,
            "view": view,
            "inputs": list(inputs),
            "row_count": manifest.row_count,
        },
    )


def attach_views(ws: Workspace, views: Mapping[str, Mapping[str, Any]], *, verify: bool) -> None:
    con = ws.connect()
    try:
        for view, spec in views.items():
            ws.input_files(spec, verify=verify)
            try:
                con.execute(ws.view_sql(view, spec))
            except _duckdb().Error as exc:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "INPUT_UNREADABLE",
                    f"{view}: {str(exc).splitlines()[0][:300]}",
                ) from exc
    finally:
        con.close()


def check_variables(values: Any) -> dict[str, Any]:
    if not isinstance(values, Mapping) or not all(
        isinstance(k, str) and VARIABLE.match(k) for k in values
    ):
        raise _invalid("INVALID_PARAMS", "params must map names (a-z, 0-9, _) to values")
    for key, value in values.items():
        if not isinstance(value, str | int | float | bool) and value is not None:
            raise _invalid("INVALID_PARAMS", f"params.{key} must be a string, number or bool")
    return dict(values)


class LoadFileHandler(WorkbenchHandler):
    """Copy a local file into the workspace's scope and attach it, pinned."""

    name = "ws.load_file"
    requires = frozenset({"workspace", "file"})
    accepts = frozenset({"as"})

    def run(self, ws, params, request):
        source = Path(params["file"]).expanduser()
        if source.suffix.lower() in (".xlsx", ".xlsm", ".xls"):
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "UNSUPPORTED_FORMAT",
                "Excel files are read by the excel format (plan task 3.15); "
                "save the sheet as CSV for now.",
            )
        fmt = format_of(source.name)
        if not source.is_file():
            raise _invalid("FILE_NOT_FOUND", f"No file {source.name!r}.")
        scope = open_scope(
            self.home,
            f"workspaces/{ws.name}",
            create=True,
            purpose=f"files loaded into workspace {ws.name}",
        )
        target = scope.path(f"loaded/{source.name}")
        if target.exists():
            raise _invalid("FILE_EXISTS", f"{source.name} is already loaded; rename it first.")
        shutil.copyfile(source, target)
        spec = {
            "scope": scope.name,
            "format": fmt,
            "files": [{"path": f"loaded/{source.name}", "sha256": sha256(target)}],
        }
        view = check_view_name(
            params.get("as") or re.sub(r"[^a-z0-9_]", "_", source.stem.lower()) or "file"
        )
        definition = ws.load()
        try:
            self.attach(ws, {view: spec}, verify=False)
        except BaseException:
            target.unlink(missing_ok=True)
            raise
        definition["inputs"][view] = spec
        ws.save(definition)
        return Outcome(report={"view": view, "input": spec})


class ExportHandler(WorkbenchHandler):
    """Write a query's result to ``exports/<name>.<format>``; record it as an artifact."""

    name = "ws.export"
    requires = frozenset({"workspace", "sql", "name"})
    accepts = frozenset({"format", "allow_classification"})

    def run(self, ws, params, request):
        fmt = params.get("format", "parquet")
        if fmt not in EXPORT_FORMATS:
            raise _invalid("INVALID_PARAMS", f"format must be one of {', '.join(EXPORT_FORMATS)}")
        check_dataset_name(params["name"])
        level = self.classification(ws)
        if level in GUARDED and not params.get("allow_classification"):
            raise HandlerError(
                ErrorCategory.PERMISSION,
                "CLASSIFICATION_BLOCKED",
                f"The inputs are {level}; pass allow_classification to export them.",
            )
        ws.exports.mkdir(parents=True, exist_ok=True)
        target = ws.exports / f"{params['name']}.{fmt}"
        if target.exists():
            raise _invalid("FILE_EXISTS", f"{target.name} already exists in exports.")
        con = ws.connect(read_only=True)
        try:
            con.execute(f"COPY ({params['sql']}) TO {literal(str(target))} {EXPORT_FORMATS[fmt]}")
            types = con.execute(f"DESCRIBE ({params['sql']})").fetchall()
        except _duckdb().Error as exc:
            target.unlink(missing_ok=True)
            raise _sql_error(exc) from exc
        finally:
            con.close()
        sidecar = None
        if fmt != "parquet":  # CSV and JSON lose types; keep them next to the file
            sidecar = target.with_name(target.name + ".types.json")
            sidecar.write_text(
                json.dumps({"columns": [{"name": r[0], "type": r[1]} for r in types]}, indent=2)
                + "\n",
                encoding="utf-8",
            )
        digest, size = sha256(target), target.stat().st_size
        relative = target.relative_to(ws.home).as_posix()
        con, _ = self.index()
        try:
            with transaction(con):
                con.execute(
                    "INSERT OR REPLACE INTO artifacts (path, sha256, bytes, run_id, kind, "
                    "classification, created_at) VALUES (?, ?, ?, ?, 'export', ?, ?)",
                    (
                        relative,
                        digest,
                        size,
                        request.run_id,
                        level,
                        datetime.now(UTC).isoformat(timespec="seconds"),
                    ),
                )
        finally:
            con.close()
        return Outcome(
            metrics={"bytes": size},
            report={
                "path": str(target),
                "classification": level,
                "sha256": digest,
                "types_file": sidecar.name if sidecar else None,
            },
        )

    def classification(self, ws: Workspace) -> str:
        """The highest of the workspace's, its datasets' and its scopes' classifications."""
        levels: list[str | None] = []
        con, _ = self.index()
        try:
            for spec in ws.load()["inputs"].values():
                if "version_id" in spec:
                    row = con.execute(
                        "SELECT classification FROM datasets WHERE name = ?", (spec["dataset"],)
                    ).fetchone()
                    levels.append(row[0] if row else None)
                else:
                    levels.append(Scope(self.home, spec["scope"]).classification())
        finally:
            con.close()
        return ws.classification(levels)


HANDLERS = (
    CreateHandler,
    ListHandler,
    ShowHandler,
    AttachHandler,
    SqlHandler,
    MaterializeHandler,
    LoadFileHandler,
    ExportHandler,
)


def register(dispatcher: Dispatcher) -> None:
    from .notebook import HANDLERS as notebook_handlers
    from .recipes import HANDLERS as recipe_handlers

    for cls in HANDLERS + recipe_handlers + notebook_handlers:
        dispatcher.register(cls.name, cls, safety_tier=cls.safety_tier)


def _duckdb():
    try:
        import duckdb
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "Workspaces need DuckDB: install the 'data' extra (uv sync --extra data).",
        ) from exc
    return duckdb


def _sql_error(exc: Exception) -> HandlerError:
    # DuckDB messages name the user's own objects and files, never secrets
    first = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
    return HandlerError(ErrorCategory.INVALID_INPUT, "SQL_FAILED", first[:500])


def _limit(value: Any, top: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= top:
        raise _invalid("INVALID_PARAMS", f"limit must be an integer from 1 to {top}")
    return value


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
