"""``lake.*`` operations over the Delta tables of lake scopes.

Data moves in and out through the in-process ``value`` (Arrow tables) and never reaches
run history: reports and metrics carry names, versions and counts only.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from contextlib import ExitStack
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ErrorCategory, Issue, Status
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.storage import scope as scopes
from debox.storage.config import LAKE_TOML, OS_LITTER, read_lake_toml

from . import core, rules
from .engine import SCRATCH, LakeEngine

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

VIEW = "__lake_target"
MODES = ("append", "overwrite")
HISTORY_LIMIT = 50
MAX_ROWS = 1_000_000
SCRATCH_STATEMENTS = frozenset(
    {"SELECT", "CREATE", "INSERT", "UPDATE", "DELETE", "DROP", "ALTER", "EXPLAIN"}
)


class LakeHandler(Handler):
    safety_tier = "S0"
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()
    integers: ClassVar[tuple[str, ...]] = ("version", "limit", "preview", "max_rows")
    booleans: ClassVar[tuple[str, ...]] = ("allow_classification", "scratch")
    structured: ClassVar[tuple[str, ...]] = ("rules",)  # checked by their own loader

    def __init__(self, engine: LakeEngine | None = None) -> None:
        super().__init__()
        self.engine = engine if engine is not None else LakeEngine()

    def on_init(self, context) -> None:
        core.deltalake_module()  # DATA_EXTRA_MISSING before any work

    def on_shutdown(self) -> None:
        self.engine.close()  # idempotent; reopened lazily if the session goes on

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
            elif key not in self.structured and not isinstance(value, str):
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
        rows = []
        for ref in refs:
            try:
                rows.append(_summary(ref))
            except Exception as exc:  # one unreadable table must not hide the rest
                issues.append(
                    Issue("BAD_TABLE", f"{ref.name} can't be read ({type(exc).__name__}).")
                )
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
                # overwrite replaces the table, columns included; old versions stay readable
                **({"schema_mode": "overwrite"} if mode == "overwrite" else {}),
                commit_properties=deltalake.CommitProperties(
                    custom_metadata={core.RUN_ID_KEY: self.request.run_id}
                ),
            )
        except deltalake.exceptions.SchemaMismatchError as exc:
            raise _invalid(
                "SCHEMA_MISMATCH",
                f"The data's columns don't match {ref.name}; write with mode overwrite to replace "
                "the table, or write another table.",
            ) from exc
        version = _delta(ref).version()
        self.engine.refresh_table(ref)  # this session's view sees the new commit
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


class SqlHandler(LakeHandler):
    """A query over every lake table, as an in-process Arrow table.

    Read-only unless ``scratch``: then the scratch file in the built-in ``duckdb`` scope is
    attached and becomes the default database, so ``CREATE TABLE t AS ...`` keeps ``t``.
    """

    name = "lake.sql"
    requires = frozenset({"sql"})
    accepts = frozenset({"max_rows", "scratch", "preview"})

    def run(self, params):
        import duckdb

        con = self.engine.connection(self.home)
        try:
            statements = con.extract_statements(params["sql"])
        except duckdb.Error as exc:
            raise _sql_error(exc) from exc
        if not statements:
            raise _invalid("INVALID_PARAMS", "sql is empty")
        scratch = params.get("scratch", False)
        allowed = SCRATCH_STATEMENTS if scratch else {"SELECT"}
        refused = sorted({s.type.name for s in statements} - allowed)
        if refused:
            raise _invalid(
                "READ_ONLY_SQL",
                f"Not allowed here: {', '.join(refused)}. Plain queries are SELECT only; "
                "scratch queries may also create and change tables in the scratch database. "
                "Lake tables change only through lake.write.",
            )
        limit = params.get("max_rows", MAX_ROWS) or MAX_ROWS
        if scratch:
            self.engine.attach_scratch(write=True)
            # before running: a statement that commits and a later one that fails must not
            # leave stricter data in a scratch file still marked less strict
            _raise_scratch_classification(self.home, self.engine)
        reading = False
        if not scratch and re.search(rf"(?<![\w\"]){SCRATCH}\"?\s*\.", params["sql"].lower()):
            # read-only and only for this call, so other sessions can still write scratch
            reading = self.engine.attach_scratch(write=False)
        classification = self.engine.classification()  # while scratch is attached
        try:
            if scratch:
                # new tables land in scratch; lake views (in memory) still resolve
                con.execute(f"USE {SCRATCH}")
                aliases = sorted({name.split(".")[0] for name in self.engine.versions})
                path = ",".join(
                    [f"{SCRATCH}.main", "memory.main", *(f"memory.{a}" for a in aliases)]
                )
                con.execute(f"SET search_path = '{path}'")
            before = _lake_objects(con) if scratch else None
            try:
                for statement in statements[:-1]:
                    con.execute(statement.query)
                relation = con.sql(statements[-1].query)
                data = relation.limit(limit + 1).to_arrow_table() if relation is not None else None
            finally:
                if scratch:
                    con.execute("USE memory")
                    con.execute("RESET search_path")
                    if _lake_objects(con) != before:
                        # a statement reached the in-memory lake views: start a clean session
                        self.engine.close()
                        raise _invalid(
                            "LAKE_VIEWS_CHANGED",
                            "Scratch queries may not change the lake views (memory.*); the "
                            "session was reset. Lake tables change only through lake.write.",
                        )
                if reading:
                    self.engine.detach_scratch()
        except duckdb.Error as exc:
            raise _sql_error(exc) from exc
        if data is not None and data.num_rows > limit:
            raise _invalid("ROW_LIMIT", f"The query returned more than {limit} rows; narrow it.")
        used = self.engine.referenced(params["sql"])
        report: dict[str, Any] = {
            "rows": data.num_rows if data is not None else 0,
            "columns": data.column_names if data is not None else [],
            "versions": {name: self.engine.versions[name] for name in used},
            "classification": classification,
        }
        if data is not None and params.get("preview"):
            report["preview"] = data.slice(0, params["preview"]).to_pylist()
        return Outcome(
            metrics={"rows": report["rows"], "columns": len(report["columns"])},
            warnings=tuple(self.engine.issues),
            report=report,
            value=core.stamp(data, classification) if data is not None else None,
        )


class RefreshHandler(LakeHandler):
    """Rebuild this session's views: picks up other sessions' writes and new lakes."""

    name = "lake.refresh"

    def run(self, params):
        self.engine.connection(self.home)
        names = self.engine.refresh()
        return Outcome(
            metrics={"tables": len(names)},
            warnings=tuple(self.engine.issues),
            report={"tables": names},
        )


class DropHandler(LakeHandler):
    """Move a table to the storage trash (``storage restore`` brings it back)."""

    name = "lake.drop"
    safety_tier = "S1"  # changes local files
    requires = frozenset({"table"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        # shortcut: no lock against another session writing the same table at that moment;
        # add a per-table lock if concurrent writers become real
        trash_id = scopes.trash(ref.scope, ref.table, lake_table=True)
        if self.engine.home is not None:
            self.engine.refresh()  # this session stops seeing it at once
        return Outcome(report={"table": ref.name, "trash_id": trash_id})


class DoctorHandler(LakeHandler):
    """Read-only health report: what in a lake is not a readable, well-named Delta table, and
    whether ``lake.toml`` still matches the scope record."""

    name = "lake.doctor"
    accepts = frozenset({"lake"})

    def run(self, params):
        deltalake = core.deltalake_module()
        if params.get("lake") is not None:
            core.lake_scope(self.home, params["lake"])  # LAKE_NOT_FOUND for an unknown alias
        lakes, issues = [], []
        for scope in scopes.lakes(self.home):
            if params.get("lake") not in (None, scope.alias) or not scope.root.is_dir():
                continue
            found: list[Issue] = []
            tables = 0
            for entry in sorted(scope.root.iterdir()):
                where = f"{scope.name}/{entry.name}"
                if entry.name in (LAKE_TOML, core.TABLES_TOML) or entry.name in OS_LITTER:
                    continue
                if not (entry / core.DELTA_LOG).is_dir():
                    found.append(Issue("STRAY_ENTRY", f"{where} is not a Delta table."))
                elif not core.LAKE_NAME.match(entry.name):
                    found.append(
                        Issue("BAD_TABLE_NAME", f"{where}: table names are a-z, 0-9, '_' or '-'.")
                    )
                else:
                    try:
                        deltalake.DeltaTable(str(entry))
                        tables += 1
                    except Exception as exc:  # any deltalake error: the table can't be read
                        found.append(
                            Issue("BAD_TABLE", f"{where} can't be read ({type(exc).__name__}).")
                        )
            record = scope.record()
            mirror = read_lake_toml(scope.root)
            if mirror is None or any(
                mirror.get(key) != record.get(key) for key in ("alias", "classification")
            ):
                found.append(
                    Issue(
                        "LAKE_TOML_DRIFT",
                        f"{scope.name}/{LAKE_TOML} is missing or doesn't match the scope; "
                        "storage mark --alias rewrites it.",
                    )
                )
            lakes.append(
                {"lake": scope.alias, "scope": scope.name, "tables": tables, "issues": len(found)}
            )
            issues += found
        return Outcome(
            metrics={"lakes": len(lakes), "issues": len(issues)},
            warnings=tuple(issues),
            report={"lakes": lakes},
        )


class ProfileHandler(LakeHandler):
    """DuckDB ``SUMMARIZE`` of a table version: one row per column."""

    name = "lake.profile"
    requires = frozenset({"table"})
    accepts = frozenset({"version"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        delta = _delta(ref, params.get("version"))
        con = self.engine.connection(self.home)
        with self.engine.temp_view(VIEW, delta):
            cursor = con.execute(f"SUMMARIZE SELECT * FROM {VIEW}")
            names = [d[0] for d in cursor.description]
            columns = [dict(zip(names, row, strict=True)) for row in cursor.fetchall()]
            count = con.execute(f"SELECT count(*) FROM {VIEW}").fetchall()[0][0]
        return Outcome(
            metrics={"rows": count, "columns": len(columns)},
            report={
                "table": ref.name,
                "version": delta.version(),
                "classification": ref.scope.classification(),
                "rows": count,
                "columns": columns,
            },
        )


class CheckHandler(LakeHandler):
    """Quality rules over a table version; FAILED when an error-level rule fails."""

    name = "lake.check"
    accepts = frozenset({"table", "rules", "rules_file", "version"})
    requires = frozenset({"table"})

    def run(self, params):
        ref = core.resolve(self.home, params["table"])
        loaded = rules.load_rules(params)
        delta = _delta(ref, params.get("version"))
        targets = {
            r["to"]: core.resolve(self.home, r["to"]) for r in loaded if r["type"] == "relationship"
        }
        con = self.engine.connection(self.home)
        views = {to: f"__lake_check_ref{n}" for n, to in enumerate(targets)}
        with ExitStack() as stack:
            stack.callback(con.execute, "DROP VIEW IF EXISTS temp.main.data")
            stack.enter_context(self.engine.temp_view(VIEW, delta))
            for to, target in targets.items():
                stack.enter_context(self.engine.temp_view(views[to], _delta(target)))
            verdicts = rules.evaluate(con, VIEW, loaded, datetime.now(UTC), views=views)
        level = ref.scope.classification()
        for target in targets.values():
            level = core.stricter(level, target.scope.classification())
        if any(r["type"] == "sql" for r in loaded):  # user SQL can read any lake view
            level = core.stricter(level, self.engine.classification())
        errors, warnings = [], []
        for v in verdicts:
            if not v["passed"]:
                text = f"{v['rule']}: {v['violations']} violating rows"
                if v["level"] == "error":
                    errors.append(Issue("RULE_FAILED", text, ErrorCategory.QUALITY))
                else:
                    warnings.append(Issue("RULE_WARNING", text))
        return Outcome(
            status=Status.FAILED if errors else Status.SUCCESS,
            metrics={"rules": len(verdicts), "failed": len(errors)},
            errors=tuple(errors),
            warnings=tuple(warnings),
            report={
                "table": ref.name,
                "version": delta.version(),
                "classification": level,
                "rules": verdicts,
            },
        )


HANDLERS = (
    TablesHandler,
    DescribeHandler,
    ReadHandler,
    WriteHandler,
    HistoryHandler,
    SqlHandler,
    RefreshHandler,
    DropHandler,
    DoctorHandler,
    ProfileHandler,
    CheckHandler,
)


def register(dispatcher: Dispatcher) -> None:
    engine = LakeEngine()  # one DuckDB connection per Dispatcher session, shared by lake.*
    for cls in HANDLERS:
        dispatcher.register(cls.name, lambda cls=cls: cls(engine), safety_tier=cls.safety_tier)
    from .notebook import OpenHandler

    dispatcher.register(OpenHandler.name, OpenHandler, safety_tier=OpenHandler.safety_tier)


# errors about the SQL text and the schema, never about row values: their message is kept
SQL_TEXT_ERRORS = ("ParserException", "BinderException", "CatalogException")


def _sql_error(exc: Exception) -> HandlerError:
    """Errors are stored in run history, and DuckDB puts row values in conversion, constraint
    and range errors (quoted, double-quoted or bare), so only SQL-text errors keep their
    message; masking quotes was not enough."""
    kind = type(exc).__name__
    if kind in SQL_TEXT_ERRORS:
        text = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
        return HandlerError(ErrorCategory.INVALID_INPUT, "SQL_ERROR", f"{kind}: {text}")
    return HandlerError(
        ErrorCategory.INVALID_INPUT,
        "SQL_ERROR",
        f"{kind}: the query failed on the data; its message may hold row values, so it is "
        "not kept. Run the query in a notebook to see it.",
    )


def _lake_objects(con) -> list[tuple]:
    """Everything in the in-memory catalog that holds the lake views."""
    return con.execute(
        "SELECT schema_name, view_name, sql FROM duckdb_views() "
        "WHERE database_name = 'memory' AND NOT internal "
        "UNION ALL SELECT schema_name, table_name, sql FROM duckdb_tables() "
        "WHERE database_name = 'memory' ORDER BY ALL"
    ).fetchall()


def _raise_scratch_classification(home, engine: LakeEngine) -> None:
    """The scratch file can hold copies of any lake: keep it at least as strict as they are."""
    from debox.storage import scope as scopes

    strictest = engine.classification()
    scope = scopes.system_scope(home, "duckdb")
    current = scope.record().get("classification")
    if strictest and core.stricter(strictest, current) != current:
        scope.set_classification(strictest)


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
