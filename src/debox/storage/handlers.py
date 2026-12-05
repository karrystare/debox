"""``storage.*`` operations: manage storage scopes. Local only (S0)."""

from __future__ import annotations

import shutil
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ErrorCategory, Status
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import settings as settings_file

from . import project as projects
from . import scope as scopes
from .provider import StorageProvider

if TYPE_CHECKING:
    from debox.runtime import Dispatcher

DEFAULT_TRASH_DAYS = 7


class StorageHandler(Handler):
    safety_tier = "S0"  # local only
    requires: ClassVar[frozenset[str]] = frozenset()
    accepts: ClassVar[frozenset[str]] = frozenset()
    integers: ClassVar[tuple[str, ...]] = ("min_bytes", "max_bytes", "limit")
    booleans: ClassVar[tuple[str, ...]] = ("dry_run", "force", "files")

    def __init__(self, storage: StorageProvider) -> None:
        super().__init__()
        self._storage = storage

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
        return self.run(params)

    def run(self, params: Mapping[str, Any]) -> Outcome:
        raise NotImplementedError

    @property
    def home(self):
        return self._storage.home(self.context.settings)

    def _scope(self, name: str) -> scopes.Scope:
        return self._storage.scope(self.context.settings, name)


class CreateHandler(StorageHandler):
    name = "storage.create"
    requires = frozenset({"scope"})
    accepts = frozenset({"purpose", "classification", "kind", "template"})

    def run(self, params):
        if scopes.Scope(self.home, scopes.check_scope_name(params["scope"])).record_path.exists():
            raise _invalid("SCOPE_EXISTS", f"Scope {params['scope']!r} already exists.")
        kind = params.get("kind", "folder")
        if kind not in scopes.KINDS:
            raise _invalid("INVALID_PARAMS", f"kind must be one of {', '.join(scopes.KINDS)}")
        template = params.get("template")
        if template is not None and (kind != "project" or template != "python"):
            raise _invalid("INVALID_PARAMS", "template 'python' is for --kind project only")
        scope = self._storage.scope(
            self.context.settings,
            params["scope"],
            create=True,
            purpose=params.get("purpose"),
            classification=params.get("classification"),
        )
        written: list[str] = []
        if kind == "project":
            if template:
                written = projects.write_template(
                    scope.root, scope.name.rsplit("/", 1)[-1], params.get("purpose")
                )
            _make_project(scope)
        report = {**scope.summary(), "path": str(scope.root)}
        if written:
            report["template_files"] = written
        return Outcome(report=report)


class ListHandler(StorageHandler):
    """Every scope, open ones first, with size, file count and age."""

    name = "storage.list"
    accepts = frozenset({"status"})

    def run(self, params):
        status = params.get("status")
        if status is not None and status not in scopes.STATUSES:
            raise _invalid("INVALID_PARAMS", f"status must be one of {', '.join(scopes.STATUSES)}")
        rows = [s.summary() for s in scopes.all_scopes(self.home)]
        if status:
            rows = [r for r in rows if r["status"] == status]
        rows.sort(key=lambda r: (scopes.STATUSES.index(r["status"]), r["scope"]))
        open_count = sum(r["status"] == "open" for r in rows)
        return Outcome(metrics={"scopes": len(rows), "open": open_count}, report={"scopes": rows})


class ShowHandler(StorageHandler):
    name = "storage.show"
    requires = frozenset({"scope"})

    accepts = frozenset({"files"})

    def run(self, params):
        scope = self._scope(params["scope"])
        report = {
            **scope.summary(),
            "path": str(scope.root),
            "children": [c.name for c in scopes.children(scope)],
        }
        if scope.kind == "project":
            report.update(
                git=projects.git_info(scope.root),
                runtime=projects.runtime(scope.root),
                disk=projects.disk_use(scope.root),
            )
        return Outcome(report=report)


class LsHandler(StorageHandler):
    name = "storage.ls"
    requires = frozenset({"scope"})
    accepts = frozenset({"path"})

    def run(self, params):
        entries = self._scope(params["scope"]).entries(params.get("path"))
        return Outcome(metrics={"entries": len(entries)}, report={"entries": entries})


class SearchHandler(StorageHandler):
    """Files by name glob, age, size or contained text; every scope unless one is named."""

    name = "storage.search"
    accepts = frozenset(
        {"scope", "name", "text", "newer_than", "older_than", "min_bytes", "max_bytes", "limit"}
    )

    def run(self, params):
        if "scope" in params:
            targets = [self._scope(params["scope"])]  # its children are under its folder
        else:
            targets = [s for s in scopes.all_scopes(self.home) if "/" not in s.name]
        limit = min(params.get("limit", scopes.SEARCH_LIMIT), scopes.SEARCH_LIMIT)
        filters = {k: params[k] for k in params if k not in ("scope", "limit")}
        hits, truncated = [], False
        for scope in targets:
            found, truncated = scope.search(**filters, limit=limit - len(hits))
            hits += found
            if truncated:
                break
        return Outcome(
            status=Status.SUCCESS,
            metrics={"files": len(hits)},
            report={"files": hits, "truncated": truncated},
        )


class MkdirHandler(StorageHandler):
    name = "storage.mkdir"
    requires = frozenset({"scope", "path"})

    def run(self, params):
        folder = self._scope(params["scope"]).path(params["path"])
        folder.mkdir(exist_ok=True)
        return Outcome(report={"scope": params["scope"], "path": params["path"]})


class MoveHandler(StorageHandler):
    """Move a file or folder within a scope or into another; never overwrites."""

    name = "storage.move"
    requires = frozenset({"scope", "path", "to_path"})
    accepts = frozenset({"to_scope"})

    def run(self, params):
        source = self._scope(params["scope"]).path(params["path"], parents=False)
        if not source.exists():
            raise _invalid("NOT_FOUND", f"No {params['path']!r} in scope {params['scope']}.")
        target_scope = self._scope(params.get("to_scope", params["scope"]))
        target = target_scope.path(params["to_path"])
        if target.exists():
            raise _invalid("FILE_EXISTS", f"{target_scope.name}/{params['to_path']} exists.")
        shutil.move(source, target)
        return Outcome(
            report={
                "from": {"scope": params["scope"], "path": params["path"]},
                "to": {"scope": target_scope.name, "path": params["to_path"]},
            }
        )


class DeleteHandler(StorageHandler):
    """Move a file, folder or whole scope (with its children) to the trash."""

    name = "storage.delete"
    requires = frozenset({"scope"})
    accepts = frozenset({"path", "force"})

    def run(self, params):
        scope = self._scope(params["scope"])
        if scope.kind == "project" and not params.get("path") and not params.get("force"):
            lost = projects.unsaved_work(scope.root)
            if lost:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "PROJECT_UNSAVED_WORK",
                    f"{scope.name} has work that exists nowhere else ("
                    + ", ".join(f"{k}: {v}" for k, v in lost.items())
                    + "). Commit and push it, or delete with force.",
                )
        trash_id = scopes.trash(scope, params.get("path"))
        return Outcome(report={"trash_id": trash_id})


class RestoreHandler(StorageHandler):
    name = "storage.restore"
    accepts = frozenset({"trash_id"})

    def run(self, params):
        if "trash_id" not in params:  # list what can be restored
            items = scopes.trash_items(self.home)
            return Outcome(metrics={"items": len(items)}, report={"trash": items})
        item = scopes.restore(self.home, params["trash_id"])
        return Outcome(report={"restored": {"scope": item["scope"], "path": item["path"]}})


class MarkHandler(StorageHandler):
    name = "storage.mark"
    requires = frozenset({"scope"})
    accepts = frozenset({"status", "kind"})

    def run(self, params):
        if "status" not in params and "kind" not in params:
            raise _invalid("MISSING_PARAMS", "storage.mark needs a status or a kind")
        scope = self._scope(params["scope"])
        if "status" in params:
            scope.mark(params["status"])
        if "kind" in params and params["kind"] != scope.kind:
            if params["kind"] == "project":
                _make_project(scope)
            else:
                scope.set_kind(params["kind"])
        return Outcome(report=scope.summary())


class GcHandler(StorageHandler):
    """Empty trash items older than ``storage.trash_days``."""

    name = "storage.gc"
    accepts = frozenset({"dry_run"})

    def run(self, params):
        days = _setting(self.home, "trash_days", DEFAULT_TRASH_DAYS)
        removed = scopes.empty_trash(self.home, days, dry_run=bool(params.get("dry_run")))
        return Outcome(
            metrics={"removed": len(removed)},
            report={"removed": removed, "dry_run": bool(params.get("dry_run")), "days": days},
        )


HANDLERS = (
    CreateHandler,
    ListHandler,
    ShowHandler,
    LsHandler,
    SearchHandler,
    MkdirHandler,
    MoveHandler,
    DeleteHandler,
    RestoreHandler,
    MarkHandler,
    GcHandler,
)


def register(dispatcher: Dispatcher, storage: StorageProvider) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, lambda cls=cls: cls(storage), safety_tier=cls.safety_tier)


def _make_project(scope: scopes.Scope) -> None:
    """Mark as project, git init, and fill an empty purpose from the project's own files."""
    scope.set_kind("project")
    projects.git_init(scope.root)
    record = scope.record()
    if not record.get("purpose") and (purpose := projects.fill_purpose(scope.root)):
        scope._write_record({**record, "purpose": purpose})


def _setting(home, key: str, default: int) -> int:
    path = home / "config" / "settings.toml"
    if not path.exists():
        return default
    return settings_file.load(path).get("storage", {}).get(key, default)


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
