"""``storage.*`` operations: manage storage scopes. Local only (S0)."""

from __future__ import annotations

import dataclasses
import importlib.util
import re
import shutil
import subprocess
import sys
import time
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import ErrorCategory, Issue, Status
from debox.datasets.registry import DatasetIndex
from debox.items import core as items
from debox.registry.db import open_registry
from debox.runs.store import redact_argv
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import settings as settings_file
from debox.state.sqlite import transaction

from . import config, jupyter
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
    integers: ClassVar[tuple[str, ...]] = ("min_bytes", "max_bytes", "limit", "timeout")
    booleans: ClassVar[tuple[str, ...]] = (
        "dry_run", "force", "files", "replace", "allow_classification", "refresh", "start",
    )  # fmt: skip
    lists: ClassVar[tuple[str, ...]] = ("command", "secrets")
    mappings: ClassVar[tuple[str, ...]] = ()

    def __init__(self, storage: StorageProvider, profiles: Any = None) -> None:
        super().__init__()
        self._storage = storage
        self._profiles = profiles

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.requires - self.accepts
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        self.request = request
        for key, value in params.items():
            if key in self.mappings:
                if not isinstance(value, Mapping) or not all(
                    isinstance(k, str) and isinstance(v, str) for k, v in value.items()
                ):
                    raise _invalid("INVALID_PARAMS", f"{key} must map names to strings")
            elif key in self.lists:
                if not isinstance(value, list | tuple) or not all(
                    isinstance(v, str) for v in value
                ):
                    raise _invalid("INVALID_PARAMS", f"{key} must be a list of strings")
            elif key in self.integers:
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
    """Create a scope. Its kind is set here, once: a lake gets ``lake.toml`` and an alias, a
    project gets its whole layout from a ``ProjectConfig`` (see ``storage/config.py``)."""

    name = "storage.create"
    requires = frozenset({"scope"})
    accepts = frozenset(
        {"purpose", "classification", "kind", "alias", "python", "dependencies", "tasks"}
        | {"env", "secrets"}
    )
    lists = ("dependencies",)
    mappings = ("tasks", "env", "secrets")
    LAKE_ONLY = frozenset({"alias"})
    PROJECT_ONLY = frozenset({"python", "dependencies", "tasks", "env", "secrets"})

    def run(self, params):
        if scopes.Scope(self.home, scopes.check_scope_name(params["scope"])).record_path.exists():
            raise _invalid("SCOPE_EXISTS", f"Scope {params['scope']!r} already exists.")
        kind = params.get("kind", "folder")
        if kind not in scopes.KINDS:
            raise _invalid("INVALID_PARAMS", f"kind must be one of {', '.join(scopes.KINDS)}")
        wrong = (self.LAKE_ONLY if kind != "lake" else frozenset()) | (
            self.PROJECT_ONLY if kind != "project" else frozenset()
        )
        if wrong & set(params):
            raise _invalid(
                "INVALID_PARAMS", f"{_names(wrong & set(params))} can't be used for a {kind}"
            )
        project = config.from_params(config.ProjectConfig, params) if kind == "project" else None
        folder = scopes.Scope(self.home, params["scope"]).root
        if (
            kind == "lake"
            and folder.is_dir()
            and any(p.name not in config.OS_LITTER for p in folder.iterdir())
        ):
            raise _invalid(
                "LAKE_FOLDER_NOT_EMPTY",
                f"{params['scope']} already holds files; a lake holds only tables. Create the "
                "lake elsewhere and write the data in with Datasets.",
            )
        scope = self._storage.scope(
            self.context.settings,
            params["scope"],
            create=True,
            purpose=params.get("purpose"),
            classification=params.get("classification"),
        )
        report: dict[str, Any] = {}
        warnings: list[Issue] = []
        try:
            if kind == "lake":
                scope.set_kind("lake")
                if params.get("alias"):
                    scope.set_alias(params["alias"])
            if kind == "project":
                report["files"], kept = _make_project(scope, project)
                if kept:
                    report["kept"] = kept
                    warnings.append(
                        Issue(
                            "FILES_KEPT",
                            f"{len(kept)} file(s) already existed and were left as they were: "
                            + ", ".join(kept[:5]),
                        )
                    )
        except BaseException:
            scope.record_path.unlink(missing_ok=True)  # a half-made lake or project is no kind
            if kind == "lake":
                (scope.root / config.LAKE_TOML).unlink(missing_ok=True)
            raise
        return Outcome(
            warnings=tuple(warnings),
            report={**scope.summary(), "path": str(scope.root), **report},
        )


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
                settings=_project_overview(scope),
                last_run=next(iter(_brief(projects.read_lines(scope, RUNS_FILE))), None),
                came_from=_came_from(scope),
            )
            if params.get("files"):
                report["produced_by"] = _produced_by(scope)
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
        origin = self._scope(params["scope"])
        origin.check_writable("moving files out")
        source = origin.path(params["path"], parents=False)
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
        if not params.get("path"):
            scopes.refuse_system(scope, "deleted")
        going = [] if params.get("path") else [scope, *scopes.children(scope)]
        for project in (s for s in going if s.kind == "project"):
            if projects.busy(project):
                raise _invalid("PROJECT_BUSY", f"{project.name} is running something.")
            scaffold = (projects.load_state(project, SCAFFOLD_FILE) or {}).get("commit")
            lost = {} if params.get("force") else projects.unsaved_work(project.root, scaffold)
            if lost:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "PROJECT_UNSAVED_WORK",
                    f"{project.name} has work that may exist nowhere else ("
                    + ", ".join(f"{k}: {v}" for k, v in lost.items())
                    + "). Commit and push it, or delete with force.",
                )
        trash_id = scopes.trash(scope, params.get("path"))
        return Outcome(report={"trash_id": trash_id})


class RenameHandler(StorageHandler):
    """Move a scope (with its children, records, project state and item marks) to a new name.
    Run history keeps the old name; ``items`` counts it toward the new one."""

    name = "storage.rename"
    requires = frozenset({"scope", "new_name"})

    def run(self, params):
        scope = self._scope(params["scope"])
        scopes.refuse_system(scope, "renamed")
        moving = [scope, *scopes.children(scope)]
        for project in (s for s in moving if s.kind == "project"):
            if projects.busy(project):
                raise _invalid("PROJECT_BUSY", f"{project.name} is running something.")
        target = scopes.rename(scope, params["new_name"])
        con = open_registry(self.home)
        try:
            with transaction(con):
                items.record_rename(con, "scope", scope.name, target.name)
        finally:
            con.close()
        warnings = [
            Issue(
                "VENV_MOVED",
                f"{s.name}: the .venv holds absolute paths; run storage sync to rebuild it.",
            )
            for s in scopes.all_scopes(self.home)
            if s.name == target.name or s.name.startswith(target.name + "/")
            if s.kind == "project" and (s.root / ".venv").exists()
        ]
        return Outcome(
            report={"renamed": {"from": scope.name, "to": target.name}}, warnings=warnings
        )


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
    accepts = frozenset({"status", "kind", "alias"})

    def run(self, params):
        if "kind" in params:
            raise _invalid(
                "KIND_FIXED",
                "A scope's kind is set when it is created and never changes. Create a new "
                "scope of that kind (storage create lake|project SCOPE) and move the data in.",
            )
        if not {"status", "alias"} & set(params):
            raise _invalid("MISSING_PARAMS", "storage.mark needs a status or an alias")
        scope = self._scope(params["scope"])
        if "status" in params:
            scope.mark(params["status"])
        if "alias" in params:
            scope.set_alias(params["alias"])
        return Outcome(report=scope.summary())


class RunHandler(StorageHandler):
    """Run a command in a project's own uv runtime, as a separate process.

    The process gets an allow-listed environment (no ``DEBOX_*``, no debox venv), its
    output goes to ``logs/runs/<run_id>.log``, and the files it created, changed or
    deleted are recorded in the project's run history.
    """

    name = "storage.run"
    requires = frozenset({"scope"})
    accepts = frozenset({"command", "task", "timeout", "subdir", "secrets"})

    def run(self, params):
        scope = _runnable(self._scope(params["scope"]))
        if ("command" in params) == ("task" in params):
            raise _invalid("INVALID_PARAMS", "give exactly one of command or task")
        if "task" in params:
            known = projects.tasks(scope.root)
            if params["task"] not in known:
                raise _invalid(
                    "TASK_NOT_FOUND",
                    f"No task {params['task']!r} in [tool.debox.tasks]; "
                    f"known: {', '.join(sorted(known)) or 'none'}.",
                )
            command = known[params["task"]]
        else:
            command = list(params["command"])
        if not command:
            raise _invalid("INVALID_PARAMS", "command must not be empty")
        timeout = params.get("timeout", RUN_TIMEOUT)
        if not 1 <= timeout <= RUN_TIMEOUT_MAX:
            raise _invalid("INVALID_PARAMS", f"timeout must be 1 to {RUN_TIMEOUT_MAX} seconds")
        cwd = scope.path(params["subdir"], parents=False) if "subdir" in params else scope.root
        if not cwd.is_dir():
            raise _invalid("NOT_FOUND", f"No folder {params['subdir']!r} in {scope.name}.")
        uv = _uv()
        settings = config.project_settings(scope.root)
        _check_approved(scope, settings["secrets"])
        secret_env = {
            **settings["env"],
            **self._secret_env(params.get("secrets", [])),
            **self._secret_env(list(settings["secrets"].values()), settings["secrets"]),
        }
        run_id = self.request.run_id
        log = self.home / "logs" / "runs" / f"{run_id}.log"
        with projects.run_lock(scope):
            before = projects.walk(scope.root)
            git = projects.git_info(scope.root) or {}
            started = time.monotonic()
            record: dict[str, Any] = {
                "run_id": run_id,
                "at": projects.now(),
                "command": redact_argv(command),
                "task": params.get("task"),
                "secrets": sorted([*params.get("secrets", []), *settings["secrets"].values()]),
                "git_commit": git.get("commit"),
                "dirty": git.get("dirty"),
            }
            exit_code: int | None = None
            try:
                exit_code = projects.launch(
                    [uv, "run", "--project", str(scope.root), "--", *command],
                    cwd=cwd,
                    env=projects.clean_env(secret_env),
                    log=log,
                    timeout=timeout,
                    tick=lambda elapsed: self.context.progress(
                        elapsed_s=round(elapsed), log_bytes=log.stat().st_size
                    ),
                )
            finally:  # also on KeyboardInterrupt: the record is written, then it propagates
                after = projects.walk(scope.root)
                changes = projects.diff(before, after)
                hidden = projects.ignored(scope.root)
                record["ignored"] = sorted(
                    p for p in changes["created"] + changes["changed"] if p in hidden
                )
                record.update(
                    exit_code=exit_code,
                    status="success" if exit_code == 0 else "failed",
                    duration_s=round(time.monotonic() - started, 3),
                    **changes,
                )
                projects.append_line(scope, RUNS_FILE, record)
                projects.save_snapshot(scope, after)
        report = {
            **{
                k: v
                for k, v in record.items()
                if k not in ("created", "changed", "deleted", "ignored")
            },
            "ignored": record["ignored"][: projects.LIST_CAP],
            **{k: v[: projects.LIST_CAP] for k, v in changes.items()},
            "totals": {k: len(v) for k, v in changes.items()},
            "bytes": sum(after[p][0] for p in changes["created"] + changes["changed"]),
            "log": str(log),
        }
        metrics = {**report["totals"], "exit_code": exit_code if exit_code is not None else -1}
        if exit_code == 0:
            return Outcome(metrics=metrics, report=report)
        issue = (
            Issue("CANCELLED", f"Timed out after {timeout} s.", ErrorCategory.EXECUTION)
            if exit_code is None
            else Issue(
                "RUN_EXIT_NONZERO", f"Exited with code {exit_code}.", ErrorCategory.EXECUTION
            )
        )
        return Outcome(status=Status.FAILED, metrics=metrics, errors=(issue,), report=report)

    def _secret_env(
        self, names: list[str], named: Mapping[str, str] | None = None
    ) -> dict[str, str]:
        """Profile params as env vars: ``DEBOX_SECRET_<PROFILE>_*``, or ``<PREFIX>_*`` for the
        ``named`` prefixes of ``[tool.debox.secrets]`` (prefix -> profile)."""
        if named is not None:
            names = list(named.values())
        if names and self._profiles is None:
            raise HandlerError(ErrorCategory.UNSUPPORTED, "NO_VAULT", "No vault is available.")
        env: dict[str, str] = {}
        prefixes: dict[str, str] = {}
        for given in named.items() if named is not None else ((None, n) for n in names):
            own_prefix, name = given
            profile = self._profiles.resolve(
                self.context.settings, name, operation=self.name, run_id=self.request.run_id
            )
            prefix = own_prefix or "DEBOX_SECRET_" + re.sub(r"[^A-Z0-9]", "_", profile.name.upper())
            if prefixes.setdefault(prefix, profile.name) != profile.name:
                raise _invalid(
                    "INVALID_PARAMS",
                    f"{prefixes[prefix]!r} and {profile.name!r} give the same {prefix}_* names.",
                )
            for key, value in (profile.params or {}).items():
                if value is not None and not isinstance(value, dict | list):
                    env[f"{prefix}_{re.sub(r'[^A-Z0-9]', '_', str(key).upper())}"] = str(value)
            if profile.secret_ref:
                env[f"{prefix}_PASSWORD"] = self._profiles.secret(profile.secret_ref)
        return env


class RunsHandler(StorageHandler):
    """A project's runs, newest first (without their file lists)."""

    name = "storage.runs"
    requires = frozenset({"scope"})
    accepts = frozenset({"limit"})

    def run(self, params):
        scope = _project(self._scope(params["scope"]))
        rows = _brief(projects.read_lines(scope, RUNS_FILE))[: params.get("limit", 20)]
        return Outcome(metrics={"runs": len(rows)}, report={"runs": rows})


class StatusHandler(StorageHandler):
    """What to look at before committing: changes since the last run, files of unknown
    origin, stale inputs and git's uncommitted work."""

    name = "storage.status"
    requires = frozenset({"scope"})

    def run(self, params):
        scope = _project(self._scope(params["scope"]))
        now = projects.walk(scope.root)
        snapshot = projects.load_snapshot(scope)
        changed = projects.diff(snapshot, now) if snapshot is not None else None
        known = set(_produced_by(scope)) | {
            f for r in projects.read_lines(scope, RECEIPTS_FILE) for f in r.get("files", [])
        }
        unknown = sorted(p for p in projects.untracked(scope.root) if p in now and p not in known)
        git = projects.git_info(scope.root) or {}
        report = {
            "scope": scope.name,
            "changed_since_last_run": changed,
            "unknown_origin": unknown[: projects.LIST_CAP],
            "unknown_origin_total": len(unknown),
            "stale_inputs": self._stale_inputs(scope),
            "git": {"dirty": git.get("dirty"), "ahead": git.get("ahead")},
        }
        return Outcome(metrics={"unknown_origin": len(unknown)}, report=report)

    def _stale_inputs(self, scope: scopes.Scope) -> list[dict[str, Any]]:
        return _stale_inputs(self.home, scope)


class CopyInHandler(StorageHandler):
    """Copy a dataset version or a file/folder from another scope into a project.

    The workspace is the only side that reaches out: the project gets verified copies, a
    receipt in its state folder, and the destination listed in ``.git/info/exclude``.
    """

    name = "storage.copy_in"
    requires = frozenset({"scope"})
    accepts = frozenset({"source", "to", "replace", "allow_classification", "refresh"})

    def run(self, params):
        scope = _project(self._scope(params["scope"]))
        if params.get("refresh"):
            if "source" in params or "to" in params:
                raise _invalid("INVALID_PARAMS", "refresh takes no source or to")
            return self._refresh(scope, params)
        if "source" not in params:
            raise _invalid("MISSING_PARAMS", "storage.copy_in needs a source (or refresh)")
        receipt, warnings = self._copy(scope, params["source"], params)
        return Outcome(
            metrics={"files": len(receipt["files"]), "bytes": receipt["bytes"]},
            warnings=warnings,
            report=receipt,
        )

    def _copy(self, scope, source: str, params, to: str | None = None, replace=None):
        if ":" in source:
            pairs, meta, default, classification = self._scope_source(source, scope)
        else:
            pairs, meta, default, classification = self._dataset_source(source)
        to = to or params.get("to") or default
        relative = scopes.check_relative(to).as_posix()
        target = scope.path(relative)
        if (
            classification in ("confidential", "restricted")
            and (projects.git_info(scope.root) or {}).get("remote")
            and not params.get("allow_classification")
        ):
            raise HandlerError(
                ErrorCategory.PERMISSION,
                "CLASSIFICATION_BLOCKED",
                f"{source} is {classification} and {scope.name} has a git remote; "
                "pass allow_classification to copy it anyway.",
            )
        run8 = self.request.run_id[:8]
        copied = projects.copy_verified(
            pairs,
            target,
            target.with_name(f"{target.name}.partial-{run8}"),
            replace=params.get("replace", False) if replace is None else replace,
        )
        warnings = ()
        if not projects.exclude(scope.root, relative):
            warnings = (
                Issue("NOT_EXCLUDED", f"{scope.name} has no .git; {relative} is not excluded."),
            )
        names = [f"{relative}/{c['path']}" if c["path"] else relative for c in copied]
        receipt = {
            "run_id": self.request.run_id,
            "at": projects.now(),
            "source": source,
            **meta,
            "to": relative,
            "files": names,
            "bytes": sum(c["bytes"] for c in copied),
            "sha256": {n: c["sha256"] for n, c in zip(names, copied, strict=True)},
        }
        projects.append_line(scope, RECEIPTS_FILE, receipt)
        return receipt, warnings

    def _dataset_source(self, ref: str):
        con = open_registry(self.home)
        try:
            index = DatasetIndex(con, self.home)
            version = index.resolve(ref)
            manifest, directory = index.manifest(version)
            classification = index.dataset(version["dataset"])["classification"]
        finally:
            con.close()
        pairs = [(directory / f.path, f.path, f.sha256) for f in manifest.files]
        meta = {
            "kind": "dataset",
            "dataset": version["dataset"],
            "version": version["version"],
            "version_id": version["version_id"],
        }
        return pairs, meta, f"inputs/{version['dataset']}", classification

    def _scope_source(self, source: str, project: scopes.Scope):
        name, _, relative = source.partition(":")
        origin = self._scope(name)
        path = origin.path(relative, parents=False) if relative else origin.root
        if not path.exists():
            raise _invalid("NOT_FOUND", f"No {relative!r} in scope {origin.name}.")
        # Child scopes live inside their parent's folder: every scope the copy reaches
        # into counts, for the project rule and for the strictest classification.
        reached = [origin] + [c for c in scopes.children(origin) if _overlaps(c.root, path)]
        if any(s.kind == "project" for s in reached) or project.name in {s.name for s in reached}:
            raise _invalid("INVALID_PARAMS", "copy from a folder scope, not from a project")
        if path.is_file():
            pairs = [(path, "", None)]
        else:
            pairs = [
                (p, p.relative_to(path).as_posix(), None)
                for p in sorted(path.rglob("*"))
                if p.is_file()
                and not p.is_symlink()
                and scopes.SKIP_DIRS.isdisjoint(p.relative_to(path).parts)
                and origin._inside(p)
            ]
        levels = [s.classification() or "internal" for s in reached]
        strictest = max(levels, key=scopes.CLASSIFICATIONS.index)
        meta = {"kind": "file" if path.is_file() else "folder", "scope": origin.name}
        return pairs, meta, f"inputs/{path.name}", strictest

    def _refresh(self, scope, params):
        refreshed, warnings = [], ()
        for stale in _stale_inputs(self.home, scope):
            receipt, more = self._copy(
                scope, stale["dataset"], params, to=stale["to"], replace=True
            )
            warnings += more
            refreshed.append(
                {"to": stale["to"], "from": stale["version_id"], "now": receipt["version_id"]}
            )
        return Outcome(
            metrics={"refreshed": len(refreshed)},
            warnings=warnings,
            report={"refreshed": refreshed},
        )


class NotebookHandler(StorageHandler):
    """Open JupyterLab on a project, with the project's environment as the only kernel."""

    name = "storage.notebook"
    requires = frozenset({"scope"})
    accepts = frozenset({"start"})

    def run(self, params):
        scope = _runnable(self._scope(params["scope"]))
        if params.get("start", True) and importlib.util.find_spec("jupyterlab") is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "DRIVER_MISSING",
                "JupyterLab is not installed: install the 'notebook' extra "
                "(uv sync --extra notebook).",
            )
        prefix = jupyter.check_kernel(scope.root, _uv())
        config = jupyter.write_config(scope, prefix)
        report: dict[str, Any] = {
            "scope": scope.name,
            "root": str(scope.root),
            "kernel": jupyter.KERNEL,
            "offline": "--offline" in prefix,
            "pid": None,
        }
        if params.get("start", True):
            log = self.home / "logs" / "runs" / f"{self.request.run_id}.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            with open(log, "wb") as out:  # the server must not hold the caller's pipes
                process = subprocess.Popen(  # left running for the user; not a child we wait on
                    [sys.executable, "-m", "jupyterlab", f"--config={config}"],
                    cwd=scope.root,
                    env=projects.clean_env(
                        {"JUPYTER_PATH": str(config.parent), "PYTHONNOUSERSITE": "1"}
                    ),
                    stdin=subprocess.DEVNULL,
                    stdout=out,
                    stderr=subprocess.STDOUT,
                    **_detached(),
                )
            report.update(pid=process.pid, log=str(log))
        return Outcome(report=report)


class SyncHandler(StorageHandler):
    """``uv sync`` a project's environment; report its Python and whether the lock is current."""

    name = "storage.sync"
    requires = frozenset({"scope"})

    def run(self, params):
        scope = _runnable(self._scope(params["scope"]))
        uv, root, env = _uv(), str(scope.root), projects.clean_env()
        log = self.home / "logs" / "runs" / f"{self.request.run_id}.log"
        code = projects.launch(
            [uv, "sync", "--project", root],
            cwd=scope.root,
            env=env,
            log=log,
            timeout=SYNC_TIMEOUT,
            tick=lambda elapsed: self.context.progress(elapsed_s=round(elapsed)),
        )
        if code != 0:
            raise HandlerError(
                ErrorCategory.EXECUTION, "SYNC_FAILED", f"uv sync failed; see {log}."
            )
        version = subprocess.run(
            [uv, "run", "--project", root, "python", "-c", PRINT_VERSION],
            cwd=scope.root, env=env, capture_output=True, text=True, timeout=120, check=False,
        )  # fmt: skip
        lock = subprocess.run(
            [uv, "lock", "--check", "--project", root],
            cwd=scope.root, env=env, capture_output=True, timeout=120, check=False,
        )  # fmt: skip
        return Outcome(
            report={
                "scope": scope.name,
                "python": version.stdout.strip() or None,
                "lock_current": lock.returncode == 0,
                "log": str(log),
            }
        )


class OpenHandler(StorageHandler):
    """Open a project (or any scope) in an editor, with the cleaned environment."""

    name = "storage.open"
    requires = frozenset({"scope"})
    accepts = frozenset({"editor"})

    def run(self, params):
        scope = self._scope(params["scope"])
        editor = params.get("editor", "code")
        exe = shutil.which(editor)
        if exe is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED, "EDITOR_MISSING", f"No {editor!r} on PATH."
            )
        process = subprocess.Popen(
            [exe, str(scope.root)],
            env=projects.clean_env(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            **_detached(),
        )
        return Outcome(report={"scope": scope.name, "editor": editor, "pid": process.pid})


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
    RenameHandler,
    MarkHandler,
    GcHandler,
    RunHandler,
    RunsHandler,
    StatusHandler,
    CopyInHandler,
    NotebookHandler,
    SyncHandler,
    OpenHandler,
)
SYNC_TIMEOUT = 1800
PRINT_VERSION = "import sys; print(sys.version.split()[0])"
RUNS_FILE = "runs.jsonl"
SCAFFOLD_FILE = "scaffold.json"  # the commit debox made when it created the project
SECRETS_FILE = "secrets.json"  # [tool.debox.secrets] as approved through debox
RECEIPTS_FILE = "receipts.jsonl"
RUN_TIMEOUT = 3600
RUN_TIMEOUT_MAX = 86400


def register(dispatcher: Dispatcher, storage: StorageProvider, profiles: Any = None) -> None:
    for cls in (*HANDLERS, ApproveSecretsHandler):
        dispatcher.register(
            cls.name, lambda cls=cls: cls(storage, profiles), safety_tier=cls.safety_tier
        )


def _stale_inputs(home, scope: scopes.Scope) -> list[dict[str, Any]]:
    """Dataset inputs whose dataset now has a newer unexpired version (newest receipt per
    destination wins)."""
    latest: dict[str, dict[str, Any]] = {}
    for receipt in projects.read_lines(scope, RECEIPTS_FILE):  # newest first
        latest.setdefault(receipt.get("to"), receipt)
    dataset_receipts = [r for r in latest.values() if r.get("kind") == "dataset"]
    if not dataset_receipts:
        return []
    con = open_registry(home)
    try:
        index = DatasetIndex(con, home)
        stale = []
        for r in dataset_receipts:
            try:
                newest = index.resolve(r["dataset"])
            except HandlerError:
                continue  # dataset gone or expired: nothing newer to copy
            if newest["version"] > r["version"]:
                stale.append(
                    {
                        "to": r["to"],
                        "dataset": r["dataset"],
                        "version_id": r["version_id"],
                        "have": r["version"],
                        "newest": newest["version"],
                    }
                )
        return stale
    finally:
        con.close()


def _project(scope: scopes.Scope) -> scopes.Scope:
    if scope.kind != "project":
        raise _invalid(
            "NOT_A_PROJECT", f"{scope.name} is a folder; see storage mark --kind project."
        )
    return scope


def _overlaps(a, b) -> bool:
    """Whether one of two paths is the other or contains it."""
    a, b = a.resolve(), b.resolve()
    return a == b or a in b.parents or b in a.parents


def _runnable(scope: scopes.Scope) -> scopes.Scope:
    _project(scope)
    if projects.runtime(scope.root) == "none":
        raise _invalid("NO_RUNTIME", f"{scope.name} has no pyproject.toml to run with.")
    return scope


def _detached() -> dict[str, Any]:
    if sys.platform == "win32":
        flags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS  # type: ignore[attr-defined]
        return {"creationflags": flags}
    return {"start_new_session": True}


def _uv() -> str:
    uv = shutil.which("uv")
    if uv is None:
        raise HandlerError(ErrorCategory.UNSUPPORTED, "UV_MISSING", "uv is not installed.")
    return uv


def _brief(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    lists = ("created", "changed", "deleted")
    return [
        {
            **{k: v for k, v in r.items() if k not in lists},
            "files": sum(len(r.get(k, [])) for k in lists),
        }
        for r in records
    ]


def _came_from(scope: scopes.Scope) -> list[dict[str, Any]]:
    """The newest receipt per destination: what the project was given, and from where."""
    latest: dict[str, dict[str, Any]] = {}
    for r in projects.read_lines(scope, RECEIPTS_FILE):  # newest first
        latest.setdefault(r.get("to"), r)
    keys = ("to", "source", "kind", "dataset", "version", "scope", "at", "bytes")
    return [{k: r[k] for k in keys if k in r} for _, r in sorted(latest.items())]


def _produced_by(scope: scopes.Scope) -> dict[str, str]:
    """Each file a run created or changed → the newest such run (only files still there)."""
    out: dict[str, str] = {}
    for record in projects.read_lines(scope, RUNS_FILE):  # newest first
        for path in record.get("created", []) + record.get("changed", []):
            out.setdefault(path, record["run_id"])
    present = projects.walk(scope.root)
    return {p: r for p, r in sorted(out.items()) if p in present}


def _make_project(
    scope: scopes.Scope, project: config.ProjectConfig
) -> tuple[list[str], list[str]]:
    """Set the kind, write the layout (existing files kept), git init and commit what debox
    wrote, and fill an empty purpose from the project's own files."""
    scope.set_kind("project")
    if project.purpose is None and scope.record().get("purpose"):
        project = dataclasses.replace(project, purpose=scope.record()["purpose"])
    name = scope.name.rsplit("/", 1)[-1]
    existing_purpose = projects.fill_purpose(scope.root)
    written, kept = projects.scaffold(scope.root, config.project_files(name, project))
    for folder in config.PROJECT_FOLDERS:  # empty: inputs/ and outputs/ are git-ignored
        (scope.root / folder).mkdir(exist_ok=True)
    made = projects.git_init(scope.root)
    projects.save_state(scope, SECRETS_FILE, dict(project.secrets))  # approved by creating
    if made:  # never commit in a repo the user already had
        commit = projects.initial_commit(scope.root, written)
        if commit:
            projects.save_state(scope, SCAFFOLD_FILE, {"commit": commit})
    record = scope.record()
    purpose = existing_purpose or projects.fill_purpose(scope.root)
    if not record.get("purpose") and purpose:
        scope._write_record({**record, "purpose": purpose})
    return written, kept


def _check_approved(scope: scopes.Scope, wanted: Mapping[str, str]) -> None:
    """pyproject.toml is project code (a run or a git pull can change it), so it may only
    use vault profiles approved through debox: at create, or by storage approve-secrets."""
    approved = projects.load_state(scope, SECRETS_FILE) or {}
    new = sorted(f"{p} = {n!r}" for p, n in wanted.items() if approved.get(p) != n)
    if new:
        raise HandlerError(
            ErrorCategory.PERMISSION,
            "SECRET_NOT_APPROVED",
            f"[tool.debox.secrets] in {scope.name} names vault profiles debox hasn't approved "
            f"for it: {', '.join(new)}. This is the owner's decision, not the caller's: the "
            f"owner checks them and runs debox storage approve-secrets {scope.name}",
        )


class ApproveSecretsHandler(StorageHandler):
    """Approve the project's current ``[tool.debox.secrets]`` for storage run."""

    name = "storage.approve_secrets"
    requires = frozenset({"scope"})

    def run(self, params):
        scope = _project(self._scope(params["scope"]))
        secrets = config.project_settings(scope.root)["secrets"]
        previous = projects.load_state(scope, SECRETS_FILE) or {}
        projects.save_state(scope, SECRETS_FILE, secrets)
        return Outcome(
            report={
                "scope": scope.name,
                "secrets": dict(sorted(secrets.items())),
                "previous": dict(sorted(previous.items())),  # what this approval changed
            }
        )


def _project_overview(scope: scopes.Scope) -> dict[str, Any]:
    """What ``storage run`` uses from pyproject.toml: task names, env names, secret prefixes."""
    try:
        settings = config.project_settings(scope.root)
    except HandlerError as exc:
        return {"error": exc.message}
    return {
        "tasks": sorted(projects.tasks(scope.root)),
        "env": sorted(settings["env"]),
        "secrets": dict(sorted(settings["secrets"].items())),
    }


def _setting(home, key: str, default: int) -> int:
    path = home / "config" / "settings.toml"
    if not path.exists():
        return default
    return settings_file.load(path).get("storage", {}).get(key, default)


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
