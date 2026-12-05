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

from debox.contracts import ContractError, ErrorCategory, Issue, Status
from debox.contracts.mapping import check_revision
from debox.registry.db import open_registry
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state.guard import ensure_outside_worktree

from . import dsl, review
from .store import MappingStore
from .validate import validate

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
        for key in ("project", "source", "target", "note"):
            if key in params and not isinstance(params[key], str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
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
)


def register(dispatcher: Dispatcher) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, cls, safety_tier=cls.safety_tier)


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
