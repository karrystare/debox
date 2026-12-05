"""Spreadsheet review: export a revision to ``.xlsx`` and import an edited copy as a draft.

Sheets: ``meta`` (project, rev, sha256, ...), ``fields`` (target, kind, source, expr,
lookup), ``lookups`` (lookup, key, on_missing, source, target), ``unmapped`` (source,
decision, note) and ``findings`` (read-only; ignored on import). Lists of column names
are comma-separated. A lookup's ``source`` cell holds the key value; with a key of more
than one column it holds a JSON array of values.
"""

from __future__ import annotations

import json
import zipfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from debox.contracts import ErrorCategory
from debox.contracts.mapping import MAPPING_SCHEMA_VERSION
from debox.runtime import HandlerError

SHEETS = {
    "fields": ("target", "kind", "source", "expr", "lookup"),
    "lookups": ("lookup", "key", "on_missing", "source", "target"),
    "unmapped": ("source", "decision", "note"),
    "findings": ("level", "code", "where", "message"),
}


def openpyxl_module():
    try:
        import openpyxl
    except ImportError as exc:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "DRIVER_MISSING",
            "Spreadsheets need openpyxl: install the 'data' extra (uv sync --extra data).",
        ) from exc
    return openpyxl


def export(
    path: Path, revision: Mapping[str, Any], row: Mapping[str, Any], findings: list[dict[str, Any]]
) -> None:
    openpyxl = openpyxl_module()
    book = openpyxl.Workbook()
    meta = book.active
    meta.title = "meta"
    for key, value in (
        ("project", revision["project"]),
        ("rev", revision["rev"]),
        ("sha256", row["sha256"]),
        ("status", row["status"]),
        ("source", revision["source"]["ref"]),
        ("target", revision["target"]["ref"]),
        ("schema_version", MAPPING_SCHEMA_VERSION),
    ):
        meta.append([key, value])
    rows = {
        "fields": [
            [f["target"], f["kind"], ", ".join(f["source"]), f.get("expr"), f.get("lookup")]
            for f in revision["fields"]
        ],
        "lookups": [
            [
                name,
                ", ".join(lk["key"]),
                lk["on_missing"],
                e["source"][0] if len(e["source"]) == 1 else json.dumps(e["source"]),
                e["target"],
            ]
            for name, lk in revision["lookups"].items()
            for e in lk["entries"] or [{"source": [None] * len(lk["key"]), "target": None}]
        ],
        "unmapped": [[u["source"], u["decision"], u.get("note")] for u in revision["unmapped"]],
        "findings": [[f["level"], f["code"], f["where"], f["message"]] for f in findings],
    }
    for name, header in SHEETS.items():
        sheet = book.create_sheet(name)
        sheet.append(list(header))
        for values in rows[name]:
            sheet.append(values)
    tmp = path.with_name(path.name + ".tmp")
    book.save(tmp)
    tmp.replace(path)


def read(path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """``(meta, revision body)``: fields, lookups and unmapped from an edited sheet."""
    openpyxl = openpyxl_module()
    try:
        book = openpyxl.load_workbook(path, read_only=True, data_only=True)
    except (OSError, ValueError, KeyError, zipfile.BadZipFile) as exc:
        raise _invalid("REVIEW_UNREADABLE", f"{path.name}: {type(exc).__name__}") from exc
    try:
        missing = {"meta", *SHEETS} - {"findings"} - set(book.sheetnames)
        if missing:
            raise _invalid("REVIEW_UNREADABLE", f"missing sheets: {', '.join(sorted(missing))}")
        meta = {r[0]: r[1] for r in book["meta"].iter_rows(values_only=True) if r and r[0]}
        tables = {
            name: _rows(book[name], SHEETS[name]) for name in ("fields", "lookups", "unmapped")
        }
    finally:
        book.close()
    if not isinstance(meta.get("project"), str) or not isinstance(meta.get("rev"), int):
        raise _invalid("REVIEW_UNREADABLE", "meta needs project and rev")

    fields = []
    for f in tables["fields"]:
        rule = {
            "target": _text(f["target"]),
            "kind": _text(f["kind"]),
            "source": _names(f["source"]),
        }
        if f["expr"] is not None:
            rule["expr"] = str(f["expr"])
        if f["lookup"] is not None:
            rule["lookup"] = _text(f["lookup"])
        fields.append(rule)
    lookups: dict[str, dict[str, Any]] = {}
    for e in tables["lookups"]:
        key = _names(e["key"])
        lookup = lookups.setdefault(
            _text(e["lookup"]), {"key": key, "on_missing": _text(e["on_missing"]), "entries": []}
        )
        if e["source"] is None and e["target"] is None:
            continue  # the placeholder row of an empty lookup
        source = e["source"]
        if len(key) > 1:
            try:
                source = json.loads(source)
            except (TypeError, ValueError) as exc:
                raise _invalid(
                    "REVIEW_UNREADABLE", f"lookups.{e['lookup']}: source must be a JSON array"
                ) from exc
        lookup["entries"].append(
            {"source": source if len(key) > 1 else [source], "target": e["target"]}
        )
    unmapped = [
        {
            "source": _text(u["source"]),
            "decision": _text(u["decision"]),
            "note": "" if u["note"] is None else str(u["note"]),
        }
        for u in tables["unmapped"]
    ]
    return meta, {"fields": fields, "lookups": lookups, "unmapped": unmapped}


def _rows(sheet, header: tuple[str, ...]) -> list[dict[str, Any]]:
    rows = sheet.iter_rows(values_only=True)
    found = [str(h).strip().lower() if h is not None else "" for h in next(rows, ())]
    if found[: len(header)] != list(header):
        raise _invalid(
            "REVIEW_UNREADABLE", f"sheet {sheet.title}: header must be {', '.join(header)}"
        )
    return [
        dict(zip(header, r, strict=False))
        for r in rows
        if any(v is not None for v in r[: len(header)])
    ]


def _text(value: Any) -> Any:
    return value.strip() if isinstance(value, str) else value


def _names(value: Any) -> list[str]:
    return [n.strip() for n in str(value or "").split(",") if n.strip()]


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
