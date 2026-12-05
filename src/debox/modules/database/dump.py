"""``db.dump`` (S2): every table of a schema into a storage scope.

The scope is ``dumps/<profile or platform>/<yyyy-mm-dd>-<run8>``. Each table lands in
``<SCHEMA>/<TABLE>/part-0000.parquet`` through the adapter's ``extract`` capability (same
type rules and limits as ``db.extract``), and ``dump.json`` records per table: status
(``ok``, ``truncated`` or ``failed``), rows, columns with native types, files with
sha256, warnings and the error. A failed table makes the run ``partial``; the others
still complete. ``with_ddl`` adds ``ddl.sql`` per table through the ``ddl`` capability.

``resume`` (a run id) reuses that run's scope and skips tables whose files still verify.
``jobs`` tables run at once, each on its own connection (default 2, at most 8).
``publish`` also makes each finished table a dataset version (``<schema>.<table>``,
lower case), hard-linked from the scope. Attach a dump to a workspace with
``ws.attach --scope <dump scope> --as-schema S``.
"""

from __future__ import annotations

import contextlib
import fnmatch
import json
import os
import re
import shutil
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from debox.contracts import ColumnSchema, ErrorCategory, Issue, SourceReference, Status
from debox.contracts.manifest import sha256_file
from debox.datasets.publish import DATASET_NAME, DatasetWriter, parquet_module
from debox.runtime import HandlerError, Outcome, Request
from debox.state.guard import ensure_outside_worktree
from debox.storage.scope import open_scope

from .adapter import CATALOG, EXTRACT
from .handlers import DatabaseHandler, _check_disk_budget, _extract_spec, _strings

DUMP_FILE = "dump.json"
SAFE_NAME = re.compile(r"^[A-Za-z0-9_$#][A-Za-z0-9_$#.-]{0,127}$")
MAX_JOBS = 8


def register(dispatcher, adapters, profiles, datasets) -> None:
    dispatcher.register(
        DumpHandler.name,
        lambda: DumpHandler(adapters, profiles, datasets),
        safety_tier=DumpHandler.safety_tier,
    )


class DumpHandler(DatabaseHandler):
    name = "db.dump"
    safety_tier = "S2"  # reads row data and writes local files
    capability = EXTRACT
    extra_params = frozenset(
        {
            "schema",
            "include",
            "exclude",
            "with_ddl",
            "jobs",
            "resume",
            "publish",
            "max_rows",
            "max_bytes",
            "batch_size",
            "number_as",
            "number_scale",
            "call_timeout",
        }
    )

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        adapter, reader = self._adapter(params)
        if adapter.capability(CATALOG) is None:
            raise _bad(
                "UNSUPPORTED_OPERATION",
                "db.dump lists tables with the catalog capability, which this platform lacks",
                ErrorCategory.UNSUPPORTED,
            )
        spec = _extract_spec(
            {
                **{
                    k: params[k]
                    for k in (
                        "max_rows",
                        "max_bytes",
                        "batch_size",
                        "number_as",
                        "number_scale",
                        "call_timeout",
                    )
                    if k in params
                },
                "dataset": "dump",
                "table": "x",
            }
        )
        jobs = params.get("jobs", 2)
        if isinstance(jobs, bool) or not isinstance(jobs, int) or not 1 <= jobs <= MAX_JOBS:
            raise _bad("INVALID_PARAMS", f"jobs must be an integer from 1 to {MAX_JOBS}")
        for flag in ("with_ddl", "publish"):
            if not isinstance(params.get(flag, False), bool):
                raise _bad("INVALID_PARAMS", f"{flag} must be true or false")
        include, exclude = _strings(params, "include"), _strings(params, "exclude")
        if not isinstance(params.get("schema"), str):
            raise _bad("MISSING_PARAMS", "db.dump needs schema")
        home = ensure_outside_worktree(self._home())
        _check_disk_budget(home, spec["max_bytes"])
        settings = self._settings(adapter, params)
        target = settings.result_target()
        try:
            (schema,) = adapter.catalog.parse_schemas([params["schema"]])
        except ValueError as exc:
            raise _bad("INVALID_PARAMS", str(exc)) from exc

        scope, previous = self._scope(home, settings, params.get("resume"), request.run_id)
        try:
            connection = self._connect(adapter, settings)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(
                    adapter.diagnose(exc, settings).to_issue("LOGIN_FAILED", "login failed: "),
                ),
            )
        try:
            tables, ddl = self._tables(
                adapter, connection, schema, include, exclude, params.get("with_ddl", False)
            )
        except HandlerError:
            raise
        except Exception as exc:  # noqa: BLE001
            return Outcome(
                status=Status.FAILED,
                target=target,
                errors=(adapter.diagnose(exc, settings).to_issue("LISTING_FAILED"),),
            )
        finally:
            self._release(connection)
        if not tables and not self._invisible:
            raise _bad("NO_TABLES", f"No tables in {schema} match the include/exclude patterns.")

        done = {t["table"]: t for t in previous.get("tables", []) if _intact(scope.root, t)}
        todo = [t for t in tables if t not in done]

        def work(table):
            return self._table(
                adapter,
                settings,
                reader,
                scope.root,
                schema,
                table,
                spec,
                ddl.get(table),
            )

        pool = ThreadPoolExecutor(max_workers=jobs, thread_name_prefix="debox-dump")
        try:
            results = dict(zip(todo, pool.map(work, todo), strict=True))
        except BaseException:
            pool.shutdown(wait=False, cancel_futures=True)
            raise
        pool.shutdown()
        entries = [done.get(t) or results[t] for t in tables] + [
            {
                "table": name,
                "status": "failed",
                "rows": 0,
                "columns": [],
                "files": [],
                "warnings": [],
                "ddl": None,
                "error": _error(
                    "TABLE_NOT_VISIBLE",
                    "not visible to this account: missing, or no SELECT grant",
                    ErrorCategory.PERMISSION,
                ),
            }
            for name in self._invisible
        ]

        document = {
            "schema_version": 1,
            "platform": adapter.platform,
            "profile": getattr(settings, "profile", None),
            "schema": schema,
            "run_id": previous.get("run_id", request.run_id),
            "resumed_by": [*previous.get("resumed_by", []), request.run_id] if previous else [],
            "finished_at": datetime.now(UTC).isoformat(timespec="seconds"),
            "tables": entries,
        }
        (scope.root / DUMP_FILE).write_text(
            json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8"
        )
        warnings = [
            Issue(w["code"], f"{e['table']}: {w['message']}")
            for e in entries
            for w in e["warnings"]
        ]
        if self._reduced and not include:
            warnings.append(
                Issue(
                    "VISIBILITY_REDUCED",
                    "Only tables this account can read are "
                    "listed; name others in include to have them reported.",
                )
            )
        if params.get("with_ddl") and adapter.ddl is None:
            warnings.append(Issue("DDL_UNSUPPORTED", f"{adapter.platform} has no DDL export"))
        published = []
        if params.get("publish"):
            for entry in entries:
                if entry["status"] != "failed":
                    version, issues = self._publish(
                        home, scope, schema, entry, settings, request.run_id
                    )
                    published.append(version)
                    warnings += issues
        failed = [e for e in entries if e["status"] == "failed"]
        errors = tuple(
            Issue(
                e["error"]["code"],
                f"{e['table']}: {e['error']['message']}",
                ErrorCategory(e["error"]["category"]),
            )
            for e in failed
        )
        status = (
            Status.FAILED
            if len(failed) == len(entries)
            else Status.PARTIAL
            if failed or any(e["status"] == "truncated" for e in entries)
            else Status.SUCCESS
        )
        return Outcome(
            status=status,
            target=target,
            warnings=tuple(warnings),
            errors=errors,
            metrics={
                "tables": len(entries),
                "failed": len(failed),
                "skipped": len(done),
                "rows": sum(e["rows"] for e in entries),
            },
            report={
                "scope": scope.name,
                "schema": schema,
                "skipped": sorted(done),
                "failed": [e["table"] for e in failed],
                "published": published,
                "tables": [{k: e[k] for k in ("table", "status", "rows")} for e in entries],
            },
        )

    def _scope(self, home, settings, resume, run_id):
        owner = re.sub(
            r"[^a-z0-9_.-]+",
            "-",
            (getattr(settings, "profile", None) or settings.result_target().platform).lower(),
        )
        if resume is None:
            name = (
                f"dumps/{owner.strip('.-') or 'db'}/{datetime.now(UTC):%Y-%m-%d}-"
                f"{run_id[:8].lower()}"
            )
            return open_scope(
                home, name, create=True, purpose=self.name, created_by=f"{self.name} {run_id}"
            ), {}
        if not isinstance(resume, str) or len(resume) < 8:
            raise _bad("INVALID_PARAMS", "resume must be the run id of an earlier dump")
        root = home / "files" / "dumps"
        found = sorted(root.glob(f"*/*-{resume[:8].lower()}/{DUMP_FILE}")) if root.is_dir() else []
        if len(found) != 1:
            raise _bad("DUMP_NOT_FOUND", f"No dump from run {resume[:8]}.")
        scope = open_scope(home, found[0].parent.relative_to(home / "files").as_posix())
        return scope, json.loads(found[0].read_text(encoding="utf-8"))

    def _tables(self, adapter, connection, schema, include, exclude, with_ddl):
        collection = adapter.catalog.collect(connection, (schema,))
        coverage = collection.coverage_of("objects")
        if coverage is not None and coverage.status == "denied":
            raise _bad(
                "CATALOG_DENIED",
                f"The tables of {schema} cannot be listed.",
                ErrorCategory.PERMISSION,
            )
        tables = sorted(
            o["name"]
            for o in collection.rows.get("objects", [])
            if o["object_type"] == "table" and o["schema"] == schema
        )

        def match(name, patterns):
            return any(fnmatch.fnmatchcase(name.upper(), p.upper()) for p in patterns)

        tables = [t for t in tables if (not include or match(t, include)) and not match(t, exclude)]
        # An exact name the account cannot see is reported, not silently left out.
        self._invisible = sorted(
            p
            for p in include
            if not any(c in p for c in "*?[") and not any(t.upper() == p.upper() for t in tables)
        )
        self._reduced = coverage is not None and coverage.visibility == "accessible"
        ddl = {}
        if with_ddl and adapter.ddl is not None:
            objects, _ = adapter.ddl.list_objects(connection, (schema,))
            for obj in objects:
                if obj.object_type.lower() == "table" and obj.name in tables:
                    with contextlib.suppress(Exception):  # missing DDL is noted per table
                        ddl[obj.name] = adapter.ddl.ddl(connection, obj)
        return tables, ddl

    def _table(self, adapter, settings, reader, root, schema, table, spec, ddl) -> dict:
        entry: dict[str, Any] = {
            "table": table,
            "status": "failed",
            "rows": 0,
            "columns": [],
            "files": [],
            "warnings": [],
            "error": None,
            "ddl": None,
        }
        if not SAFE_NAME.match(table) or table in (".", ".."):
            entry["error"] = _error(
                "UNSAFE_NAME", "the name cannot be a folder", ErrorCategory.UNSUPPORTED
            )
            return entry
        dest = root / schema / table
        tmp = root / schema / f".{table}.partial"
        shutil.rmtree(tmp, ignore_errors=True)
        tmp.mkdir(parents=True)
        connection = None
        try:
            connection = self._connect(adapter, settings)
            plan = reader.plan_table(
                connection,
                f"{schema}.{table}",
                columns=None,
                exclude=[],
                where=None,
                binds={},
                limit=spec["max_rows"] + 1,
                options=spec["options"],
            )
            entry["columns"] = [c.to_dict() for c in plan.columns]
            entry["warnings"] = [{"code": w.code, "message": w.message} for w in plan.warnings]
            rows, truncated = _write(reader, connection, plan, tmp / "part-0000.parquet", spec)
            if ddl is not None:
                (tmp / "ddl.sql").write_text(ddl, encoding="utf-8")
                entry["ddl"] = f"{schema}/{table}/ddl.sql"
            shutil.rmtree(dest, ignore_errors=True)
            os.replace(tmp, dest)
            path = dest / "part-0000.parquet"
            entry.update(
                status="truncated" if truncated else "ok",
                rows=rows,
                files=[
                    {
                        "path": f"{schema}/{table}/part-0000.parquet",
                        "sha256": sha256_file(path),
                        "bytes": path.stat().st_size,
                    }
                ],
            )
            if truncated:
                entry["warnings"].append(
                    {"code": "TRUNCATED", "message": f"stopped at a limit after {rows} rows"}
                )
        except ValueError as exc:
            entry["error"] = _error("INVALID_EXTRACT", str(exc), ErrorCategory.INVALID_INPUT)
        except Exception as exc:  # noqa: BLE001 - classified by the adapter
            issue = adapter.diagnose(exc, settings).to_issue("EXTRACT_FAILED")
            entry["error"] = _error(issue.code, issue.message, issue.category)
        finally:
            if connection is not None:
                self._release(connection)
            shutil.rmtree(tmp, ignore_errors=True)
        return entry

    def _publish(self, home, scope, schema, entry, settings, run_id):
        name = re.sub(r"[^a-z0-9_.-]+", "_", f"{schema}.{entry['table']}".lower())[:100]
        if not DATASET_NAME.match(name):
            return None, (Issue("PUBLISH_SKIPPED", f"{entry['table']}: no valid dataset name"),)
        writer = DatasetWriter(home, name, run_id)
        try:
            for f in entry["files"]:
                source = scope.root / f["path"]
                try:
                    os.link(source, writer.staging / Path(f["path"]).name)
                except OSError:
                    shutil.copyfile(source, writer.staging / Path(f["path"]).name)
            manifest, final = writer.publish(
                row_count=entry["rows"],
                columns=[ColumnSchema.from_dict(c, "dump.json") for c in entry["columns"]],
                source=SourceReference(
                    connection=getattr(settings, "profile", None),
                    files={
                        "scope_uri": f"scope:{scope.name}",
                        "inputs": [
                            {"path": f["path"], "sha256": f["sha256"]} for f in entry["files"]
                        ],
                        "format": "parquet",
                        "options": {},
                    },
                ),
                tool=self.name,
                tool_version=self.version,
            )
        except BaseException:
            writer.discard()
            raise
        return manifest.version_id, self._index(final)


def _write(reader, connection, plan, path, spec) -> tuple[int, bool]:
    pq = parquet_module()
    rows = nbytes = 0
    truncated = False
    sink = pq.ParquetWriter(path, plan.schema)
    try:
        batches = reader.batches(connection, plan, spec["batch_size"])
        with contextlib.closing(batches):
            for batch in batches:
                if batch.schema != plan.schema:
                    batch = batch.cast(plan.schema)
                room = spec["max_rows"] - rows
                if batch.num_rows > room:
                    batch, truncated = batch.slice(0, room), True
                sink.write_table(batch)
                rows += batch.num_rows
                nbytes += batch.nbytes
                if truncated or nbytes > spec["max_bytes"]:
                    return rows, True
    finally:
        sink.close()
    return rows, truncated


def _intact(root: Path, entry: dict) -> bool:
    if entry.get("status") not in ("ok", "truncated"):
        return False
    return all(
        (root / f["path"]).is_file() and sha256_file(root / f["path"]) == f["sha256"]
        for f in entry.get("files", [])
    )


def _error(code: str, message: str, category: ErrorCategory) -> dict[str, str]:
    return {"code": code, "message": message, "category": category.value}


def _bad(code, message, category=ErrorCategory.INVALID_INPUT) -> HandlerError:
    return HandlerError(category, code, message)
