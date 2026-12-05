"""``mapping.*``: create projects, show, edit (a new draft from a patch) and compare (S0).

A patch is a JSON object with any of:

* ``fields``: rules to add or replace, matched by ``target``; ``{"target": t, "remove": true}``
  removes the rule for ``t``;
* ``lookups``: name to a lookup table (added or replaced), or ``null`` to remove it;
* ``unmapped``: entries matched by ``source``, or ``{"source": s, "remove": true}``.

Every expression must compile (``debox.mapping.dsl``) using only its rule's ``source``.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from pathlib import Path
from typing import TYPE_CHECKING, Any

from debox.contracts import (
    ColumnSchema,
    ContractError,
    ErrorCategory,
    Issue,
    SourceReference,
    Status,
)
from debox.contracts.mapping import check_revision
from debox.datasets.publish import DatasetWriter, check_dataset_name, parquet_module
from debox.datasets.quality import attach, connect
from debox.datasets.registry import DatasetIndex
from debox.registry.db import open_registry
from debox.registry.lookups import LookupStore
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.guard import ensure_outside_worktree

from . import dsl, generate, review, suggest
from .store import MappingStore
from .validate import unmapped_values, validate

if TYPE_CHECKING:
    from debox.runtime import Dispatcher


class MappingHandler(Handler):
    safety_tier = "S0"
    required: frozenset[str] = frozenset()
    optional: frozenset[str] = frozenset()

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.required - self.optional
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"Not accepted: {', '.join(sorted(unknown))}")
        missing = self.required - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"Needs: {', '.join(sorted(missing))}")
        for key in (
            "project",
            "source",
            "target",
            "note",
            "lookup",
            "reference",
            "dataset",
            "input",
            "match_column",
            "value_column",
        ):
            if key in params and not isinstance(params[key], str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        self.request_run_id = request.run_id
        home = paths.home(self.context.settings)
        con = open_registry(home)
        try:
            return self.run(MappingStore(con, home), params)
        finally:
            con.close()

    def run(self, store: MappingStore, params: Mapping[str, Any]) -> Outcome:
        raise NotImplementedError


class CreateHandler(MappingHandler):
    """A project from a source dataset version to a target (dataset or catalog object)."""

    name = "mapping.create"
    required = frozenset({"project", "source", "target"})
    optional = frozenset({"note"})

    def run(self, store, params):
        source = store.pin_dataset(params["source"])
        target = store.pin_target(params["target"])
        revision = store.create(params["project"], source, target, params.get("note"))
        return Outcome(report={"revision": revision, **store.project(params["project"])})


class ShowHandler(MappingHandler):
    """A project with its revisions, and one revision's content (default the latest)."""

    name = "mapping.show"
    required = frozenset({"project"})
    optional = frozenset({"rev"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params.get("rev")))
        return Outcome(
            report={
                **store.project(params["project"]),
                "revision": revision,
                "status": row["status"],
                "intact": row["intact"],
            }
        )


class EditHandler(MappingHandler):
    """Apply ``patch`` to revision ``from`` (default the latest): a new draft revision."""

    name = "mapping.edit"
    required = frozenset({"project", "patch"})
    optional = frozenset({"from", "note"})

    def run(self, store, params):
        base, _ = store.load(params["project"], _rev(params.get("from")))
        revision = apply_patch(base, params["patch"])
        revision = store.add_revision({**revision, "parent": base["rev"]}, params.get("note"))
        return Outcome(report={"revision": revision, "changes": compare(base, revision)})


class CompareHandler(MappingHandler):
    name = "mapping.compare"
    required = frozenset({"project", "a", "b"})

    def run(self, store, params):
        a, _ = store.load(params["project"], _rev(params["a"]))
        b, _ = store.load(params["project"], _rev(params["b"]))
        changes = compare(a, b)
        return Outcome(
            metrics={"changes": len(changes)},
            report={"a": a["rev"], "b": b["rev"], "changes": changes},
        )


def apply_patch(base: Mapping[str, Any], patch: Any) -> dict[str, Any]:
    if not isinstance(patch, Mapping) or not patch:
        raise _invalid("INVALID_PATCH", "patch must be a non-empty JSON object")
    unknown = set(patch) - {"fields", "lookups", "unmapped"}
    if unknown:
        raise _invalid("INVALID_PATCH", f"patch keys are fields, lookups, unmapped: {unknown}")
    revision = copy.deepcopy(dict(base))
    for section, key in (("fields", "target"), ("unmapped", "source")):
        items = patch.get(section, [])
        if not isinstance(items, list) or not all(
            isinstance(i, Mapping) and isinstance(i.get(key), str) for i in items
        ):
            raise _invalid("INVALID_PATCH", f"{section}: a list of objects with {key!r}")
        current = {i[key]: i for i in revision[section]}
        for item in items:
            if item.get("remove") is True:
                if current.pop(item[key], None) is None:
                    raise _invalid("INVALID_PATCH", f"{section}: nothing to remove for {item[key]}")
            else:
                current[item[key]] = dict(item)
        revision[section] = list(current.values())
    lookups = patch.get("lookups", {})
    if not isinstance(lookups, Mapping):
        raise _invalid("INVALID_PATCH", "lookups: an object of name to lookup (or null)")
    for name, lookup in lookups.items():
        if lookup is None:
            revision["lookups"].pop(name, None)
        else:
            revision["lookups"][name] = lookup
    return _checked(revision)


def _checked(revision: dict[str, Any]) -> dict[str, Any]:
    """Structure and expressions, before anything is written."""
    try:
        check_revision(revision)
    except ContractError as exc:
        raise _invalid("INVALID_MAPPING", str(exc)) from exc
    for rule in revision["fields"]:
        if rule["kind"] == "expression":
            try:
                dsl.parse(rule["expr"], rule["source"])
            except dsl.ExpressionError as exc:
                raise _invalid("INVALID_EXPRESSION", f"{rule['target']}: {exc}") from exc
    return revision


def compare(a: Mapping[str, Any], b: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What changed from ``a`` to ``b``: one row per field rule, lookup entry or decision."""
    changes: list[dict[str, Any]] = []

    def diff(kind: str, old: Mapping[str, Any], new: Mapping[str, Any]) -> None:
        for key in sorted(set(old) | set(new), key=str):
            before, after = old.get(key), new.get(key)
            if before != after:
                status = "added" if before is None else "removed" if after is None else "changed"
                changes.append(
                    {"kind": kind, "key": key, "status": status, "old": before, "new": after}
                )

    for side in ("source", "target"):
        diff(side, {"ref": a[side]["ref"]}, {"ref": b[side]["ref"]})
    diff("field", {f["target"]: f for f in a["fields"]}, {f["target"]: f for f in b["fields"]})
    diff(
        "unmapped", {u["source"]: u for u in a["unmapped"]}, {u["source"]: u for u in b["unmapped"]}
    )
    for name in sorted(set(a["lookups"]) | set(b["lookups"])):
        la, lb = a["lookups"].get(name), b["lookups"].get(name)
        if la is None or lb is None:
            diff("lookup", {name: la} if la else {}, {name: lb} if lb else {})
            continue
        diff(
            "lookup",
            {name: {k: v for k, v in la.items() if k != "entries"}},
            {name: {k: v for k, v in lb.items() if k != "entries"}},
        )
        diff(f"lookup:{name}", _entries(la), _entries(lb))
    return changes


def _entries(lookup: Mapping[str, Any]) -> dict[str, Any]:
    """Entries by source key; a key given twice keeps every target (see mapping.validate)."""
    out: dict[str, Any] = {}
    for entry in lookup["entries"]:
        key = "|".join(map(str, entry["source"]))
        out[key] = entry["target"] if key not in out else [*_list(out[key]), entry["target"]]
    return out


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


def _rev(value: Any) -> int | None:
    if value is None:
        return None
    if isinstance(value, str) and value.removeprefix("r").isdigit():
        return int(value.removeprefix("r"))
    if isinstance(value, bool) or not isinstance(value, int):
        raise _invalid("INVALID_PARAMS", "revisions are numbers, like 3 or r3")
    return value


class ValidateHandler(MappingHandler):
    """Findings for a revision (default the latest). Errors make the result ``failed``."""

    name = "mapping.validate"
    required = frozenset({"project"})
    optional = frozenset({"rev"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params.get("rev")))
        return _verdict(revision, row, validate(store, revision, strict=False))


class SubmitHandler(MappingHandler):
    """Draft to ``in_review``."""

    name = "mapping.submit"
    required = frozenset({"project", "rev"})
    optional = frozenset({"note"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params["rev"]))
        _expect(row, "draft")
        store.set_status(params["project"], revision["rev"], "in_review", params.get("note"))
        return Outcome(
            report={"project": params["project"], "rev": revision["rev"], "status": "in_review"}
        )


class ApproveHandler(MappingHandler):
    """Re-validate (unmapped sources are errors now) and approve only with no errors."""

    name = "mapping.approve"
    required = frozenset({"project", "rev"})
    optional = frozenset({"note"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params["rev"]))
        _expect(row, "in_review")
        if not row["intact"]:
            raise HandlerError(
                ErrorCategory.EXECUTION,
                "INTEGRITY_FAILED",
                f"r{revision['rev']} changed on disk since it was written.",
            )
        findings = validate(store, revision, strict=True)
        if not any(f["level"] == "error" for f in findings):
            store.set_status(params["project"], revision["rev"], "approved", params.get("note"))
            row = {**row, "status": "approved"}
        return _verdict(revision, row, findings)


class RejectHandler(MappingHandler):
    name = "mapping.reject"
    required = frozenset({"project", "rev", "note"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params["rev"]))
        _expect(row, "draft", "in_review")
        if not params["note"].strip():
            raise _invalid("INVALID_PARAMS", "note must say why")
        store.set_status(params["project"], revision["rev"], "rejected", params["note"])
        return Outcome(
            report={"project": params["project"], "rev": revision["rev"], "status": "rejected"}
        )


class ExportReviewHandler(MappingHandler):
    """Write a revision with its findings to an ``.xlsx`` file outside any Git worktree."""

    name = "mapping.export_review"
    required = frozenset({"project", "to"})
    optional = frozenset({"rev"})

    def run(self, store, params):
        if not isinstance(params["to"], str) or not params["to"].lower().endswith(".xlsx"):
            raise _invalid("UNSUPPORTED_FORMAT", "to must be an .xlsx path")
        path = ensure_outside_worktree(Path(params["to"]))
        if path.exists():
            raise _invalid("OUTPUT_EXISTS", f"{path.name} already exists.")
        revision, row = store.load(params["project"], _rev(params.get("rev")))
        findings = validate(store, revision, strict=False)
        review.export(path, revision, row, findings)
        return Outcome(
            report={
                "project": revision["project"],
                "rev": revision["rev"],
                "path": str(path),
                "findings": len(findings),
            }
        )


class ImportReviewHandler(MappingHandler):
    """A reviewed sheet becomes a new draft whose parent is the revision in its meta."""

    name = "mapping.import_review"
    required = frozenset({"file"})
    optional = frozenset({"note"})

    def run(self, store, params):
        if not isinstance(params["file"], str):
            raise _invalid("INVALID_PARAMS", "file must be a path")
        meta, body = review.read(Path(params["file"]).expanduser())
        parent, _ = store.load(meta["project"], meta["rev"])
        revision = _checked({**copy.deepcopy(parent), **body})
        latest = max(r["rev"] for r in store.project(meta["project"])["revisions"])
        revision = store.add_revision(
            {**revision, "parent": parent["rev"]},
            params.get("note") or f"imported from {Path(params['file']).name}",
        )
        findings = validate(store, revision, strict=False)
        warnings = (
            [Issue("STALE_PARENT", f"r{parent['rev']} is not the latest (r{latest})")]
            if latest != parent["rev"]
            else []
        )
        warnings += [
            Issue(f["code"], f"{f['where']}: {f['message']}")
            for f in findings
            if f["level"] == "error"
        ]
        return Outcome(
            warnings=tuple(warnings),
            metrics={"errors": sum(f["level"] == "error" for f in findings)},
            report={
                "project": revision["project"],
                "rev": revision["rev"],
                "parent": parent["rev"],
                "status": "draft",
                "findings": findings,
                "changes": compare(parent, revision),
            },
        )


class SuggestColumnsHandler(MappingHandler):
    """A draft with a ``direct`` rule (flagged ``suggested``) per unmapped target column."""

    name = "mapping.suggest_columns"
    required = frozenset({"project"})
    optional = frozenset({"from"})

    def run(self, store, params):
        base, _ = store.load(params["project"], _rev(params.get("from")))
        try:
            words = suggest.synonyms(LookupStore(store.con).get("mappings", "synonyms")["value"])
        except HandlerError:
            words = {}
        ranked = suggest.columns(
            store.columns(base["source"]),
            store.columns(base["target"]),
            taken_sources={c.lower() for f in base["fields"] for c in f["source"]},
            taken_targets={f["target"].lower() for f in base["fields"]},
            words=words,
        )
        if not ranked:
            return Outcome(report={"suggestions": [], "rev": None})
        rules, used = [], set()
        for s in sorted(ranked, key=lambda s: -s["candidates"][0]["score"]):
            pick = next((c["source"] for c in s["candidates"] if c["source"] not in used), None)
            if pick is not None:  # each source column feeds at most one suggestion
                used.add(pick)
                rules.append(
                    {
                        "target": s["target"].lower(),
                        "kind": "direct",
                        "source": [pick],
                        "suggested": True,
                    }
                )
        revision = store.add_revision(
            {**apply_patch(base, {"fields": rules}), "parent": base["rev"]}, "suggested columns"
        )
        return Outcome(
            metrics={"suggested": len(rules)},
            report={"rev": revision["rev"], "suggestions": ranked},
        )


class SuggestValuesHandler(MappingHandler):
    """Add entries to a one-column lookup by matching observed source values to a
    reference dataset's ``match_column`` (exact, case, trimmed); the entry's target is
    ``value_column`` (default the matched value)."""

    name = "mapping.suggest_values"
    required = frozenset({"project", "lookup", "reference", "match_column"})
    optional = frozenset({"value_column", "from"})

    def run(self, store, params):
        base, _ = store.load(params["project"], _rev(params.get("from")))
        lookup = base["lookups"].get(params["lookup"])
        if lookup is None or len(lookup["key"]) != 1:
            raise _invalid("INVALID_PARAMS", "lookup must name a one-column lookup")
        known = {str(e["source"][0]) for e in lookup["entries"]}
        index = DatasetIndex(store.con, store.home)
        ref = index.resolve(params["reference"])
        source_dir, _ = store.source_files(base["source"])
        con = connect([source_dir, store.home / ref["path"]])
        try:
            attach(con, index, base["source"].get("version_id") or base["source"]["ref"], "s")
            attach(con, index, ref["version_id"], "r")
            match = _ident(params["match_column"])
            value = _ident(params.get("value_column", params["match_column"]))
            observed = [
                r[0]
                for r in con.execute(
                    f"SELECT DISTINCT CAST({_ident(lookup['key'][0])} AS VARCHAR) AS v FROM s "
                    "WHERE v IS NOT NULL ORDER BY v"
                ).fetchall()
            ]
            reference = con.execute(f"SELECT DISTINCT {match}, {value} FROM r").fetchall()
        except _duckdb_error() as exc:
            raise _invalid("INVALID_PARAMS", str(exc).splitlines()[0][:200]) from exc
        finally:
            con.close()
        found = suggest.values([v for v in observed if v not in known], reference)
        if not found:
            return Outcome(report={"rev": None, "matched": [], "observed": len(observed)})
        patch = {
            "lookups": {
                params["lookup"]: {
                    **lookup,
                    "entries": [
                        *lookup["entries"],
                        *(
                            {"source": e["source"], "target": e["target"], "suggested": e["match"]}
                            for e in found
                        ),
                    ],
                }
            }
        }
        revision = store.add_revision(
            {**apply_patch(base, patch), "parent": base["rev"]},
            f"suggested values for {params['lookup']}",
        )
        return Outcome(
            metrics={"suggested": len(found)},
            report={"rev": revision["rev"], "observed": len(observed), "matched": found},
        )


class GenerateHandler(MappingHandler):
    """DuckDB SQL or Python from an approved revision, in the report or written to ``to``."""

    name = "mapping.generate"
    required = frozenset({"project", "rev"})
    optional = frozenset({"format", "to"})

    def run(self, store, params):
        revision, row = _approved(store, params)
        fmt = params.get("format", "sql")
        if fmt not in ("sql", "python"):
            raise _invalid("INVALID_PARAMS", "format must be sql or python")
        code = (generate.to_sql if fmt == "sql" else generate.to_python)(revision, row["sha256"])
        report = {"project": revision["project"], "rev": revision["rev"], "format": fmt}
        if "to" in params:
            if not isinstance(params["to"], str):
                raise _invalid("INVALID_PARAMS", "to must be a path")
            path = ensure_outside_worktree(Path(params["to"]))
            if path.exists():
                raise _invalid("OUTPUT_EXISTS", f"{path.name} already exists.")
            path.write_text(code, encoding="utf-8")
            return Outcome(report={**report, "path": str(path)})
        return Outcome(report={**report, "code": code})


class ApplyHandler(MappingHandler):
    """Run the approved SQL over ``input`` (default the pinned source); publish ``dataset``."""

    name = "mapping.apply"
    required = frozenset({"project", "rev", "dataset"})
    optional = frozenset({"input"})

    def run(self, store, params):
        revision, row = _approved(store, params)
        check_dataset_name(params["dataset"])
        index = DatasetIndex(store.con, store.home)
        source = index.resolve(params.get("input") or revision["source"]["version_id"])
        sql = generate.to_sql(revision, row["sha256"])
        pq = parquet_module()
        writer = DatasetWriter(store.home, params["dataset"], self.request_run_id)
        try:
            target = writer.staging / "part-0000.parquet"
            con = connect([store.home / source["path"], writer.staging])
            try:
                attach(con, index, source["version_id"], "src")
                con.execute(f"COPY ({sql}) TO '{_quote(target)}' (FORMAT parquet)")
            except _duckdb_error() as exc:
                message = str(exc).splitlines()[0][:300]
                if generate.MISSING in message:
                    raise HandlerError(
                        ErrorCategory.QUALITY, "LOOKUP_MISSING", generate.MISSING
                    ) from exc
                raise HandlerError(ErrorCategory.EXECUTION, "APPLY_FAILED", message) from exc
            finally:
                con.close()
            with pq.ParquetFile(target) as meta:  # closed before publish renames (Windows)
                columns = [ColumnSchema(f.name, str(f.type)) for f in meta.schema_arrow]
                rows = meta.metadata.num_rows
            manifest, final = writer.publish(
                row_count=rows,
                columns=columns,
                tool="mapping.apply",
                source=SourceReference(input_version_ids=(source["version_id"],)),
                mapping={
                    "project": revision["project"],
                    "rev": revision["rev"],
                    "sha256": row["sha256"],
                },
            )
        except BaseException:
            writer.discard()
            raise
        index.index(final)
        return Outcome(
            metrics={"rows": rows},
            report={
                "version_id": manifest.version_id,
                "path": str(final),
                "input": source["version_id"],
                "rows": rows,
            },
        )


class ReportHandler(MappingHandler):
    """Coverage of target columns and lookup values, findings and decisions."""

    name = "mapping.report"
    required = frozenset({"project"})
    optional = frozenset({"rev"})

    def run(self, store, params):
        revision, row = store.load(params["project"], _rev(params.get("rev")))
        source_cols = {c["name"].lower(): c for c in store.columns(revision["source"])}
        targets = {c["name"].lower() for c in store.columns(revision["target"])}
        mapped = targets & {f["target"].lower() for f in revision["fields"]}
        lookups = {}
        for name, lk in revision["lookups"].items():
            if any(k.lower() not in source_cols for k in lk["key"]):
                continue
            known = {tuple(e["source"]) for e in lk["entries"]}
            missing, sample, total = unmapped_values(store, revision, lk, source_cols, known)
            lookups[name] = {
                "observed": total,
                "covered": total - missing,
                "percent": _percent(total - missing, total),
                "missing": sample,
            }
        findings = validate(store, revision, strict=False)
        return Outcome(
            report={
                "project": revision["project"],
                "rev": revision["rev"],
                "status": row["status"],
                "targets": {
                    "columns": len(targets),
                    "mapped": len(mapped),
                    "percent": _percent(len(mapped), len(targets)),
                    "unmapped": sorted(targets - mapped),
                },
                "lookups": lookups,
                "decisions": revision["unmapped"],
                "findings": findings,
            }
        )


def _approved(store, params):
    revision, row = store.load(params["project"], _rev(params["rev"]))
    if row["status"] != "approved":
        raise HandlerError(
            ErrorCategory.QUALITY,
            "NOT_APPROVED",
            f"r{revision['rev']} is {row['status']}; only approved revisions run.",
        )
    if not row["intact"]:
        raise HandlerError(
            ErrorCategory.EXECUTION,
            "INTEGRITY_FAILED",
            f"r{revision['rev']} changed on disk since it was written.",
        )
    return revision, row


def _percent(part: int, whole: int) -> float:
    return round(100 * part / whole, 1) if whole else 100.0


def _ident(name: Any) -> str:
    if not isinstance(name, str) or not name:
        raise _invalid("INVALID_PARAMS", "column names must be strings")
    return '"' + name.replace('"', '""') + '"'


def _quote(path: Path) -> str:
    return str(path).replace("'", "''")


def _duckdb_error():
    import duckdb  # the 'data' extra; connect() has checked it

    return duckdb.Error


def _verdict(revision, row, findings) -> Outcome:
    errors = [f for f in findings if f["level"] == "error"]
    return Outcome(
        status=Status.FAILED if errors else Status.SUCCESS,
        metrics={"errors": len(errors), "warnings": len(findings) - len(errors)},
        errors=tuple(
            Issue(f["code"], f"{f['where']}: {f['message']}", ErrorCategory.QUALITY) for f in errors
        ),
        report={
            "project": revision["project"],
            "rev": revision["rev"],
            "status": row["status"],
            "findings": findings,
        },
    )


def _expect(row, *statuses: str) -> None:
    if row["status"] not in statuses:
        raise _invalid(
            "WRONG_STATUS", f"r{row['rev']} is {row['status']}, not " + " or ".join(statuses)
        )


HANDLERS = (
    CreateHandler,
    ShowHandler,
    EditHandler,
    CompareHandler,
    ValidateHandler,
    SubmitHandler,
    ApproveHandler,
    RejectHandler,
    ExportReviewHandler,
    ImportReviewHandler,
    SuggestColumnsHandler,
    SuggestValuesHandler,
    GenerateHandler,
    ApplyHandler,
    ReportHandler,
)


def register(dispatcher: Dispatcher) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, cls, safety_tier=cls.safety_tier)


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
