"""``query.*``: a registry of saved SQL, run through ``db.extract``.

``query.save`` writes the text to ``$DEBOX_HOME/queries/<engine>/<name>.<rev12>.sql``
(immutable; the revision is the text's sha256) and indexes it in ``registry.sqlite``.
``query.run`` checks that the binds given are exactly the names the query declares,
then dispatches ``db.extract`` with the saved SQL; values travel only as binds.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from debox.contracts import ErrorCategory
from debox.datasets.publish import DATASET_NAME
from debox.registry.db import open_registry
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.inventory import PRIMARY, StateItem
from debox.state.sqlite import transaction

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

STATE_ITEMS = (StateItem("queries", PRIMARY, "dir", "saved query texts, one file per revision"),)

# shortcut: these also match a bind-like token inside a string literal or comment;
# switch to SQLGlot if that bites.
BINDS = {
    "oracle": re.compile(r"(?<![:\w]):([A-Za-z][A-Za-z0-9_$#]*)"),
    "postgres": re.compile(r"%\(([A-Za-z_][A-Za-z0-9_]*)\)s"),
    "sqlite": re.compile(r"(?<![:\w]):([A-Za-z_][A-Za-z0-9_]*)"),
    "http": re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}"),  # api.fetch templates
}
# Given by the saved query itself, so not accepted by query.run.
OWN_PARAMS = {"sql", "table", "where"}


def declared_binds(engine: str, sql: str) -> list[str]:
    return sorted(set(BINDS[engine].findall(sql)))


class QueryHandler(Handler):
    safety_tier = "S0"

    def _open(self):
        home = paths.home(self.context.settings)
        return home, open_registry(home)

    def _query(self, con, name: Any) -> dict[str, Any]:
        return find(con, name)


class RenameHandler(QueryHandler):
    """Rename a saved query with every revision, tag and description. Revision files keep
    their paths (each revision row stores its own)."""

    name = "query.rename"

    def on_handle(self, request: Request) -> Outcome:
        from debox.items import core as items

        params = _only(request.params, {"name", "new_name"}, set())
        old, new = params["name"], params["new_name"]
        if not isinstance(new, str) or not DATASET_NAME.match(new):
            raise _invalid(
                "BAD_QUERY_NAME", "Query names are 1-100 characters of a-z, 0-9, '_', '.' or '-'."
            )
        _, con = self._open()
        try:
            if not isinstance(old, str) or "@" in old:
                raise _invalid("INVALID_PARAMS", "name must be a query name without a revision")
            self._query(con, old)  # QUERY_NOT_FOUND
            if con.execute("SELECT 1 FROM queries WHERE name = ?", (new,)).fetchone():
                raise _invalid("QUERY_EXISTS", f"A saved query {new!r} already exists.")
            with transaction(con):  # new row first: query_revisions references queries(name)
                con.execute(
                    "INSERT INTO queries SELECT ?, engine, description, tags_json, revision, "
                    "updated_at FROM queries WHERE name = ?",
                    (new, old),
                )
                con.execute("UPDATE query_revisions SET name = ? WHERE name = ?", (new, old))
                con.execute("DELETE FROM queries WHERE name = ?", (old,))
                con.execute("UPDATE queries_fts SET name = ? WHERE name = ?", (new, old))
                items.record_rename(con, "query", old, new)
            return Outcome(report={**self._query(con, new), "renamed_from": old})
        finally:
            con.close()


def find(con, name: Any) -> dict[str, Any]:
    """A saved query (``NAME`` or ``NAME@REV``) with its revision row."""
    if not isinstance(name, str):
        raise _invalid("INVALID_PARAMS", "name must be a string")
    name, _, rev = name.partition("@")
    row = con.execute("SELECT * FROM queries WHERE name = ?", (name,)).fetchone()
    if row is None:
        raise _invalid("QUERY_NOT_FOUND", f"No saved query {name!r}.")
    revision = row["revision"]
    if rev:
        found = con.execute(
            "SELECT revision FROM query_revisions WHERE name = ? AND revision LIKE ?",
            (name, rev + "%"),
        ).fetchall()
        if len(found) != 1:
            raise _invalid("QUERY_NOT_FOUND", f"No single revision {rev!r} of {name!r}.")
        revision = found[0][0]
    rev_row = con.execute(
        "SELECT * FROM query_revisions WHERE name = ? AND revision = ?", (name, revision)
    ).fetchone()
    return {
        "name": name,
        "engine": row["engine"],
        "description": row["description"],
        "tags": json.loads(row["tags_json"]),
        "revision": revision,
        "latest": revision == row["revision"],
        "binds": json.loads(rev_row["binds_json"]),
        "path": rev_row["path"],
        "created_at": rev_row["created_at"],
    }


class SaveHandler(QueryHandler):
    name = "query.save"

    def on_handle(self, request: Request) -> Outcome:
        params = _only(request.params, {"name", "engine", "sql"}, {"description", "tags"})
        name, engine, sql = params["name"], params["engine"], params["sql"]
        if not isinstance(name, str) or not DATASET_NAME.match(name):
            raise _invalid(
                "BAD_QUERY_NAME", "Query names are 1-100 characters of a-z, 0-9, '_', '.' or '-'."
            )
        if engine not in BINDS:
            raise _invalid("INVALID_PARAMS", f"engine must be one of {', '.join(BINDS)}")
        if not isinstance(sql, str) or not sql.strip():
            raise _invalid("INVALID_PARAMS", "sql must be non-empty text")
        tags = params.get("tags", [])
        if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
            raise _invalid("INVALID_PARAMS", "tags must be a list of strings")
        if engine == "http":
            from debox.modules.api import template

            template.parse(sql)  # INVALID_TEMPLATE before anything is saved
        revision = hashlib.sha256(sql.encode()).hexdigest()
        relative = f"queries/{engine}/{name}.{revision[:12]}.sql"
        binds = declared_binds(engine, sql)
        now = datetime.now(UTC).isoformat(timespec="seconds")
        home, con = self._open()
        try:
            old = con.execute("SELECT engine FROM queries WHERE name = ?", (name,)).fetchone()
            if old is not None and old["engine"] != engine:
                raise _invalid("ENGINE_MISMATCH", f"{name!r} is saved for {old['engine']}.")
            path = home / relative
            if not path.exists():  # revisions are immutable: same text, same file
                path.parent.mkdir(parents=True, exist_ok=True)
                tmp = path.with_suffix(".tmp")
                tmp.write_text(sql, encoding="utf-8")
                tmp.replace(path)
            with transaction(con):
                con.execute(
                    "INSERT INTO queries (name, engine, description, tags_json, revision, "
                    "updated_at) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (name) DO UPDATE SET "
                    "description = coalesce(excluded.description, description), "
                    "tags_json = excluded.tags_json, revision = excluded.revision, "
                    "updated_at = excluded.updated_at",
                    (
                        name,
                        engine,
                        params.get("description"),
                        json.dumps(sorted(set(tags))),
                        revision,
                        now,
                    ),
                )
                new = con.execute(
                    "INSERT OR IGNORE INTO query_revisions VALUES (?, ?, ?, ?, ?)",
                    (name, revision, relative, json.dumps(binds), now),
                ).rowcount
                con.execute("DELETE FROM queries_fts WHERE name = ?", (name,))
                con.execute(
                    "INSERT INTO queries_fts SELECT name, coalesce(description, ''), tags_json, ? "
                    "FROM queries WHERE name = ?",
                    (sql, name),
                )
            return Outcome(report={**self._query(con, name), "new_revision": bool(new)})
        finally:
            con.close()


class ListHandler(QueryHandler):
    name = "query.list"

    def on_handle(self, request: Request) -> Outcome:
        params = _only(request.params, set(), {"text"})
        _, con = self._open()
        try:
            if "text" in params:
                if not isinstance(params["text"], str) or not params["text"].strip():
                    raise _invalid("INVALID_PARAMS", "text must not be empty")
                terms = " ".join('"' + t.replace('"', '""') + '"' for t in params["text"].split())
                names = [
                    r[0]
                    for r in con.execute(
                        "SELECT name FROM queries_fts WHERE queries_fts MATCH ? ORDER BY rank",
                        (terms,),
                    )
                ]
            else:
                names = [r[0] for r in con.execute("SELECT name FROM queries ORDER BY name")]
            rows = [self._query(con, n) for n in names]
        finally:
            con.close()
        return Outcome(metrics={"queries": len(rows)}, report={"queries": rows})


class ShowHandler(QueryHandler):
    """A query (``name`` or ``name@rev``) with its text and every revision."""

    name = "query.show"

    def on_handle(self, request: Request) -> Outcome:
        params = _only(request.params, {"name"}, set())
        home, con = self._open()
        try:
            query = self._query(con, params["name"])
            revisions = [
                dict(r)
                for r in con.execute(
                    "SELECT revision, created_at FROM query_revisions WHERE name = ? "
                    "ORDER BY created_at DESC, revision",
                    (query["name"],),
                )
            ]
        finally:
            con.close()
        sql = (home / query["path"]).read_text(encoding="utf-8")
        return Outcome(report={**query, "sql": sql, "revisions": revisions})


class RunHandler(QueryHandler):
    """Run a saved query: ``db.extract`` with its SQL. Other params go to ``db.extract``."""

    name = "query.run"

    def __init__(self, dispatcher: Dispatcher) -> None:
        super().__init__()
        self._dispatcher = dispatcher

    def on_handle(self, request: Request) -> Outcome:
        params = dict(request.params)
        given = set(params) & OWN_PARAMS
        if given:
            raise _invalid("UNKNOWN_PARAMS", f"query.run takes these from the query: {given}")
        if "name" not in params:
            raise _invalid("MISSING_PARAMS", "query.run needs: name")
        binds = params.pop("binds", {})
        if not isinstance(binds, Mapping):
            raise _invalid("INVALID_PARAMS", "binds must map names to values")
        home, con = self._open()
        try:
            query = self._query(con, params.pop("name"))
        finally:
            con.close()
        if sorted(binds) != query["binds"]:
            raise _invalid(
                "BIND_MISMATCH",
                f"{query['name']} declares binds [{', '.join(query['binds'])}]; "
                f"got [{', '.join(sorted(binds))}]",
            )
        if query["engine"] == "http":
            raise _invalid(
                "ENGINE_MISMATCH", f"{query['name']} is an HTTP endpoint; run it with api fetch"
            )
        if params.pop("platform", query["engine"]) != query["engine"]:
            raise _invalid("ENGINE_MISMATCH", f"{query['name']} is saved for {query['engine']}.")
        sql = (home / query["path"]).read_text(encoding="utf-8")
        params.setdefault("dataset", query["name"])
        child = self._dispatcher.dispatch(
            "db.extract", {**params, "platform": query["engine"], "sql": sql, "binds": dict(binds)}
        )
        result = child.result
        return Outcome(
            status=result.status,
            target=result.target,
            metrics=dict(result.metrics),
            warnings=result.warnings,
            errors=result.errors,
            artifacts=result.artifacts,
            report={
                "query": query["name"],
                "revision": query["revision"],
                "extract_run_id": result.run_id,
                "report": dict(child.report),
            },
        )


def register(dispatcher: Dispatcher) -> None:
    for cls in (SaveHandler, ListHandler, ShowHandler, RenameHandler):
        dispatcher.register(cls.name, cls, safety_tier="S0")
    # Like runs.retry: the extract it dispatches carries its own tier.
    dispatcher.register(RunHandler.name, lambda: RunHandler(dispatcher))


def _only(params: Mapping[str, Any], required: set[str], optional: set[str]) -> Mapping:
    unknown = set(params) - required - optional
    if unknown:
        raise _invalid("UNKNOWN_PARAMS", f"Not accepted: {', '.join(sorted(unknown))}")
    missing = required - set(params)
    if missing:
        raise _invalid("MISSING_PARAMS", f"Needs: {', '.join(sorted(missing))}")
    return params


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
