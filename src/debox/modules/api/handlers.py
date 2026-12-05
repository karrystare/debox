"""``api.fetch`` (S2): run a saved HTTP endpoint template, page by page, into a scope.

Each page is saved raw as ``page-0001.json`` with a line in ``responses.jsonl``
(page, status, URL without its query, query keys, bytes, sha256), so a run can be
ingested again offline. ``max_pages`` (100) and ``max_bytes`` (1 GiB) stop a run as
``partial`` with ``TRUNCATED``. 429 and 5xx are retried with backoff and
``Retry-After``. ``ingest`` (with ``dataset``) then runs ``file.ingest`` over the pages.
"""

from __future__ import annotations

import json
import urllib.parse
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from debox.connectors import ProfileParams
from debox.contracts import ErrorCategory, Issue, Status
from debox.contracts.manifest import sha256_file
from debox.modules.transfer.adapter import PROBE
from debox.modules.transfer.handlers import TransferHandler, _invalid, _positive
from debox.queries.handlers import find
from debox.registry.db import open_registry
from debox.runtime import HandlerError, Outcome, Request
from debox.state import paths

from . import template

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

RESPONSES = "responses.jsonl"


class FetchHandler(TransferHandler):
    name = "api.fetch"
    safety_tier = "S2"  # reads data and writes local files
    capability = PROBE  # any http profile; the request itself is built here
    extra_params = frozenset(
        {
            "name",
            "binds",
            "scope",
            "max_pages",
            "max_bytes",
            "allow_insecure_tls",
            "ingest",
            "dataset",
        }
    )

    def __init__(self, transports, profiles, storage, dispatcher: Dispatcher) -> None:
        super().__init__(transports, profiles, storage)
        self._dispatcher = dispatcher

    def on_handle(self, request: Request) -> Outcome:
        params = self._params(request)
        if params.get("platform", "http") != "http":
            raise _invalid("INVALID_PARAMS", "api.fetch runs over an http profile")
        if "platform" not in params:
            merged = ProfileParams({**params, "platform": "http"})
            for attr in ("secret_ref", "profile_id", "classification"):
                setattr(merged, attr, getattr(params, attr, None))
            params = merged
        adapter, _ = self._adapter(params)
        doc, values = self._template(params)
        max_pages = _positive(params, "max_pages", 100)
        max_bytes = _positive(params, "max_bytes", 1024**3)
        if params.get("ingest") and not params.get("dataset"):
            raise _invalid("MISSING_PARAMS", "ingest needs dataset")
        settings = self._settings(adapter, params)
        if not settings.verify_tls and params.get("allow_insecure_tls") is not True:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "INSECURE_TLS_REFUSED",
                "The profile turns TLS verification off; pass allow_insecure_tls "
                "to accept that for this run.",
            )
        client = self._guarded(adapter, settings, lambda: self._connect(adapter, settings))
        scope = self._storage.for_run(
            self.context.settings, self.name, request.run_id, params.get("scope")
        )
        try:
            pages, total, truncated = self._pages(
                adapter, settings, client, scope, doc, values, max_pages, max_bytes
            )
        finally:
            self._release(client)
        warnings: tuple[Issue, ...] = ()
        if truncated:
            warnings = (Issue("TRUNCATED", f"Stopped at {truncated} after {pages} pages."),)
        report: dict[str, Any] = {
            "scope": scope.name,
            "pages": pages,
            "bytes": total,
            "truncated": bool(truncated),
        }
        status = Status.PARTIAL if truncated else Status.SUCCESS
        errors: tuple[Issue, ...] = ()
        if params.get("ingest"):
            options = {"record_path": doc["records"]} if doc.get("records") else {}
            child = self._dispatcher.dispatch(
                "file.ingest",
                {
                    "scope": scope.name,
                    "pattern": "page-*.json",
                    "dataset": params["dataset"],
                    "format": "json",
                    "options": options,
                },
            )
            report["ingest"] = {"run_id": child.result.run_id, **dict(child.report)}
            warnings += child.result.warnings
            errors = child.result.errors
            if child.result.status is Status.FAILED:
                status = Status.FAILED
        return Outcome(
            status=status,
            target=settings.result_target(),
            warnings=warnings,
            errors=errors,
            metrics={"pages": pages, "bytes": total},
            report=report,
        )

    def _template(self, params: Mapping[str, Any]):
        if not isinstance(params.get("name"), str):
            raise _invalid("MISSING_PARAMS", "api.fetch needs the saved endpoint name")
        values = params.get("binds") or {}
        if not isinstance(values, Mapping):
            raise _invalid("INVALID_PARAMS", "binds must map names to values")
        home = paths.home(self.context.settings)
        con = open_registry(home)
        try:
            saved = find(con, params["name"])
        finally:
            con.close()
        if saved["engine"] != "http":
            raise _invalid(
                "ENGINE_MISMATCH",
                f"{saved['name']} is a {saved['engine']} query; run it with query run",
            )
        if sorted(values) != saved["binds"]:
            raise _invalid(
                "BIND_MISMATCH",
                f"{saved['name']} declares binds "
                f"[{', '.join(saved['binds'])}]; got [{', '.join(sorted(values))}]",
            )
        return template.parse((home / saved["path"]).read_text(encoding="utf-8")), dict(values)

    def _pages(self, adapter, settings, client, scope, doc, values, max_pages, max_bytes):
        path, query, body = template.render(doc, values)
        paging = doc["pagination"]
        style = paging["style"]
        if style == "offset":
            query.setdefault(paging["param"], "0")
            if paging.get("limit_param"):
                query.setdefault(paging["limit_param"], str(paging.get("limit", 100)))
        if style == "page":
            query.setdefault(paging["param"], str(paging.get("start", 1)))
        url = settings.base_url + path + ("?" + urllib.parse.urlencode(query) if query else "")
        headers = {"Content-Type": "application/json"} if body is not None else {}
        log = scope.path(RESPONSES)
        pages = total = 0
        while True:
            if pages >= max_pages:
                return pages, total, "max_pages"
            status, reply_headers, data = self._guarded(
                adapter, settings, lambda u=url: client.send(doc["method"], u, body, headers)
            )
            pages += 1
            name = f"page-{pages:04d}.json"
            target = scope.path(name)
            target.write_bytes(data)
            total += len(data)
            parts = urllib.parse.urlsplit(url)
            entry = {
                "page": pages,
                "status": status,
                "url": f"{parts.scheme}://{parts.netloc}{parts.path}",
                "query_keys": sorted(urllib.parse.parse_qs(parts.query)),
                "bytes": len(data),
                "sha256": sha256_file(target),
                "file": name,
            }
            with log.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry) + "\n")
            if total > max_bytes:
                return pages, total, "max_bytes"
            if style == "none":
                return pages, total, None
            if style == "link_header":
                url = _next_link(reply_headers.get("Link"), url)
                if url is None:
                    return pages, total, None
                continue
            try:
                document = json.loads(data)
            except json.JSONDecodeError as exc:
                raise HandlerError(
                    ErrorCategory.EXECUTION,
                    "NOT_JSON",
                    f"page {pages} is not JSON; cannot follow {style}",
                ) from exc
            current = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
            if style == "cursor":
                cursor = template.lookup(document, paging["path"])
                if cursor in (None, "", False):
                    return pages, total, None
                current[paging["param"]] = str(cursor)
            else:
                records = template.lookup(document, doc["records"])
                count = len(records) if isinstance(records, list) else 0
                if style == "offset":
                    limit = int(
                        current.get(paging.get("limit_param", ""), paging.get("limit", 100))
                    )
                    if count < limit:
                        return pages, total, None
                    current[paging["param"]] = str(int(current[paging["param"]]) + count)
                else:
                    if count == 0:
                        return pages, total, None
                    current[paging["param"]] = str(int(current[paging["param"]]) + 1)
            url = urllib.parse.urlunsplit(parts._replace(query=urllib.parse.urlencode(current)))


def _next_link(header: str | None, current: str) -> str | None:
    for part in (header or "").split(","):
        if 'rel="next"' in part or "rel=next" in part:
            target = part.split(";")[0].strip().strip("<>")
            return urllib.parse.urljoin(current, target)
    return None


def register(dispatcher, transports, profiles, storage) -> None:
    dispatcher.register(
        FetchHandler.name,
        lambda: FetchHandler(transports, profiles, storage, dispatcher),
        safety_tier=FetchHandler.safety_tier,
    )
