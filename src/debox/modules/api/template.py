"""Endpoint templates: saved with ``query.save --engine http`` as a JSON document.

```json
{"method": "GET", "path": "/v1/accounts/{{branch}}/transactions",
 "query": {"since": "{{since}}", "limit": "100"}, "body": null,
 "records": "data.items",
 "pagination": {"style": "cursor", "path": "meta.next_cursor", "param": "cursor"}}
```

Binds are ``{{name}}`` and are filled as values, never spliced as text: a path segment
is percent-encoded, query values are URL-encoded and a body value that is exactly
``{{name}}`` keeps its JSON type. ``pagination.style`` is ``none`` (default),
``link_header``, ``cursor`` (``path`` to the next cursor, sent as ``param``),
``offset`` (``param``, ``limit_param``, ``limit``) or ``page`` (``param``, ``start``).
``records`` is the dotted path to the record array; ``offset`` and ``page`` count it, and
``api.fetch --ingest`` uses it as the JSON ``record_path``.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from typing import Any

from debox.contracts import ErrorCategory
from debox.runtime import HandlerError

BIND = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
STYLES = ("none", "link_header", "cursor", "offset", "page")
METHODS = ("GET", "POST")


def parse(text: str) -> dict[str, Any]:
    """The validated template; raises ``INVALID_TEMPLATE``."""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _bad(f"not JSON (line {exc.lineno})") from exc
    if not isinstance(doc, dict):
        raise _bad("the template must be a JSON object")
    doc.setdefault("method", "GET")
    if doc["method"] not in METHODS:
        raise _bad(f"method must be one of {', '.join(METHODS)}")
    if not isinstance(doc.get("path"), str) or not doc["path"].startswith("/"):
        raise _bad("path must start with '/'")
    if not isinstance(doc.setdefault("query", {}), dict):
        raise _bad("query must be an object")
    paging = doc.setdefault("pagination", {"style": "none"})
    if not isinstance(paging, dict) or paging.setdefault("style", "none") not in STYLES:
        raise _bad(f"pagination.style must be one of {', '.join(STYLES)}")
    if paging["style"] == "cursor" and not (paging.get("path") and paging.get("param")):
        raise _bad("cursor pagination needs path and param")
    if paging["style"] in ("offset", "page") and not (paging.get("param") and doc.get("records")):
        raise _bad(f"{paging['style']} pagination needs param and a records path")
    return doc


def binds(text: str) -> list[str]:
    return sorted(set(BIND.findall(text)))


def render(doc: dict[str, Any], values: dict[str, Any]) -> tuple[str, dict, bytes | None]:
    """``(path, query, body)`` with every bind filled as a value."""

    def fill(value: Any) -> Any:
        if isinstance(value, str):
            whole = BIND.fullmatch(value)
            if whole:
                return values[whole[1]]
            return BIND.sub(lambda m: _text(values[m[1]]), value)
        if isinstance(value, list):
            return [fill(v) for v in value]
        if isinstance(value, dict):
            return {k: fill(v) for k, v in value.items()}
        return value

    path = "/".join(
        urllib.parse.quote(_text(fill(part)), safe="") if part else ""
        for part in doc["path"].split("/")
    )
    query = {k: _text(fill(v)) for k, v in doc["query"].items()}
    body = doc.get("body")
    data = json.dumps(fill(body), ensure_ascii=False).encode() if body is not None else None
    return path, query, data


def lookup(document: Any, path: str | None) -> Any:
    """The value at a dotted path (``meta.next``); ``None`` when absent."""
    for key in (path or "").split(".") if path else []:
        if isinstance(document, dict):
            document = document.get(key)
        elif isinstance(document, list) and key.isdigit() and int(key) < len(document):
            document = document[int(key)]
        else:
            return None
    return document


def _text(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    return "" if value is None else str(value)


def _bad(message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_TEMPLATE", message)
