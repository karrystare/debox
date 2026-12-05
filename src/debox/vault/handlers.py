"""``vault.*`` operations: manage connection profiles. Local only (S0).

Params are checked against the platform adapter's ``connection_params``, which come
from the ``ConnectorRegistry`` (databases and transports) injected by ``build_dispatcher``.
"""

from __future__ import annotations

from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any, ClassVar

from debox.contracts import Artifact, ErrorCategory, Issue, Status
from debox.runtime import Handler, HandlerError, Outcome, Request
from debox.state import paths
from debox.state import settings as settings_file
from debox.state.files import write_new

from . import portable, secrets
from .profiles import Profile, ProfileStore, check_params

if TYPE_CHECKING:
    from debox.modules.database import AdapterRegistry
    from debox.runtime import Dispatcher

DEFAULT_CLASSIFICATION = "internal"
MAX_JOBS = 16


class VaultHandler(Handler):
    safety_tier = "S0"  # local only
    accepts: ClassVar[frozenset[str]] = frozenset()
    requires: ClassVar[frozenset[str]] = frozenset()

    def __init__(self, adapters: AdapterRegistry) -> None:
        super().__init__()
        self._adapters = adapters

    def on_handle(self, request: Request) -> Outcome:
        params = request.params
        unknown = set(params) - self.accepts - self.requires
        if unknown:
            raise _invalid("UNKNOWN_PARAMS", f"{self.name} does not accept: {_names(unknown)}")
        missing = self.requires - set(params)
        if missing:
            raise _invalid("MISSING_PARAMS", f"{self.name} needs: {_names(missing)}")
        for key in (
            "name",
            "new_name",
            "platform",
            "environment",
            "classification",
            "text",
            "tag",
            "path",
            "on_conflict",
        ):
            if key in params and not isinstance(params[key], str):
                raise _invalid("INVALID_PARAMS", f"{key} must be a string")
        if "value" in params and not isinstance(params["value"], str):
            raise _invalid("INVALID_PARAMS", "value must be text")
        if "tags" in params and not _is_strings(params["tags"]):
            raise _invalid("INVALID_PARAMS", "tags must be a list of strings")
        self.run_id = request.run_id
        self.home = home = paths.home(self.context.settings)
        with ProfileStore.open(home) as store:
            return self.run(store, params)

    def run(self, store: ProfileStore, params: Mapping[str, Any]) -> Outcome:
        raise NotImplementedError

    def _params(self, platform: str, params: Any) -> dict[str, Any]:
        return check_params(params, self._adapters.get(platform).connection_params)

    def _classification(self, environment: str | None) -> str:
        """``classification.by_environment`` from settings.toml, else ``internal``."""
        path = paths.home(self.context.settings) / "config" / "settings.toml"
        if environment is None or not path.exists():
            return DEFAULT_CLASSIFICATION
        by_env = settings_file.load(path).get("classification", {}).get("by_environment", {})
        return by_env.get(environment, DEFAULT_CLASSIFICATION)


def _one(store: ProfileStore, profile: Profile) -> Outcome:
    return Outcome(report={**profile.to_dict(), "aliases": store.aliases(profile.id)})


def _many(profiles: list[Profile]) -> Outcome:
    return Outcome(
        metrics={"profiles": len(profiles)}, report={"profiles": [p.to_dict() for p in profiles]}
    )


class AddHandler(VaultHandler):
    name = "vault.add"
    requires = frozenset({"name", "platform"})
    accepts = frozenset({"params", "environment", "classification", "tags"})

    def run(self, store, params):
        environment = params.get("environment")
        profile = store.add(
            params["name"],
            params["platform"],
            self._params(params["platform"], params.get("params", {})),
            environment=environment,
            classification=params.get("classification") or self._classification(environment),
            tags=params.get("tags", ()),
        )
        return _one(store, profile)


class ListHandler(VaultHandler):
    name = "vault.list"
    accepts = frozenset({"include_archived", "environment", "tag"})

    def run(self, store, params):
        return _many(
            store.find(
                include_archived=bool(params.get("include_archived")),
                environment=params.get("environment"),
                tag=params.get("tag"),
            )
        )


class ShowHandler(VaultHandler):
    name = "vault.show"
    requires = frozenset({"name"})

    def run(self, store, params):
        return _one(store, store.get(params["name"]))


class SearchHandler(VaultHandler):
    name = "vault.search"
    requires = frozenset({"text"})
    accepts = frozenset({"include_archived"})

    def run(self, store, params):
        if not params["text"].strip():
            raise _invalid("INVALID_PARAMS", "text must not be empty")
        return _many(
            store.find(text=params["text"], include_archived=bool(params.get("include_archived")))
        )


class EditHandler(VaultHandler):
    """``params`` are merged into the stored ones; a ``None`` value removes a key."""

    name = "vault.edit"
    requires = frozenset({"name"})
    accepts = frozenset({"params", "environment", "classification", "tags"})

    def run(self, store, params):
        profile = store.get(params["name"])
        fields = {k: params[k] for k in ("environment", "classification", "tags") if k in params}
        if "params" in params:
            changes = params["params"]
            if not isinstance(changes, Mapping):
                raise _invalid("INVALID_PARAMS", "params must be a mapping")
            merged = {**profile.params, **changes}
            fields["params"] = self._params(
                profile.platform, {k: v for k, v in merged.items() if v is not None}
            )
        if not fields:
            raise _invalid("MISSING_PARAMS", "Nothing to change.")
        return _one(store, store.update(profile.id, **fields))


class RenameHandler(VaultHandler):
    name = "vault.rename"
    requires = frozenset({"name", "new_name"})

    def run(self, store, params):
        from debox.items import core as items
        from debox.registry.db import open_registry
        from debox.state.sqlite import transaction

        old = store.get(params["name"]).name
        profile = store.rename(params["name"], params["new_name"])
        if profile.name != old and (self.home / "state").is_dir():  # marks follow the name
            con = open_registry(self.home)
            try:
                with transaction(con):
                    items.record_rename(con, "profile", old, profile.name)
            finally:
                con.close()
        return _one(store, profile)


class CloneHandler(VaultHandler):
    name = "vault.clone"
    requires = frozenset({"name", "new_name"})

    def run(self, store, params):
        return _one(store, store.clone(params["name"], params["new_name"]))


class ArchiveHandler(VaultHandler):
    name = "vault.archive"
    requires = frozenset({"name"})

    def run(self, store, params):
        return _one(store, store.archive(params["name"]))


class BindHandler(VaultHandler):
    """Store a profile's secret in the OS keyring. The value never reaches a result."""

    name = "vault.bind"
    requires = frozenset({"name", "value"})

    def run(self, store, params):
        profile = store.get(params["name"])
        secrets.store(profile.id, params["value"])
        return _one(store, store.update(profile.id, secret_ref=secrets.ref_for(profile.id)))


class RotateHandler(VaultHandler):
    """Replace a bound secret, but only once the new one passes a connection test."""

    name = "vault.rotate"
    safety_tier = "S1"  # connects: metadata reads only
    requires = frozenset({"name", "value"})

    def run(self, store, params):
        profile = store.get(params["name"])
        if profile.secret_ref is None:
            raise _invalid("NOT_BOUND", f"Profile {profile.name!r} has no secret; use vault bind.")
        candidate = profile.id + secrets.NEXT
        secrets.store(candidate, params["value"])  # survives a crash; doctor reports leftovers
        try:
            report = _probe(self._adapters, profile, params["value"])
            failure = report.failure
            if failure is not None:
                issue = (
                    failure.error.to_issue("", prefix=f"{failure.name} stage failed: ")
                    if failure.error is not None
                    else Issue("", f"{failure.name} stage failed", ErrorCategory.EXECUTION)
                )
                raise HandlerError(
                    issue.category or ErrorCategory.EXECUTION,
                    "ROTATION_FAILED",
                    f"The new secret was not saved; the old one is kept. {issue.message}",
                )
            secrets.store(profile.id, params["value"])
        finally:
            secrets.delete(candidate)
        store.record_access(profile.id, self.name, self.run_id)
        return _one(store, profile)


class ConnectionTestsHandler(VaultHandler):
    """Test one profile, or every profile with a tag or environment, in parallel."""

    name = "vault.test"
    safety_tier = "S1"  # connects: metadata reads only
    accepts = frozenset({"name", "tag", "environment", "jobs"})

    def run(self, store, params):
        jobs = params.get("jobs", 4)
        if isinstance(jobs, bool) or not isinstance(jobs, int) or not 1 <= jobs <= MAX_JOBS:
            raise _invalid("INVALID_PARAMS", f"jobs must be an integer from 1 to {MAX_JOBS}")
        if "name" in params:
            profiles = [store.get(params["name"])]
        else:
            profiles = store.find(environment=params.get("environment"), tag=params.get("tag"))
        if not profiles:
            raise _invalid("NO_PROFILES", "No profile matches.")

        with ThreadPoolExecutor(max_workers=min(jobs, len(profiles))) as pool:
            results = list(pool.map(lambda p: _test_one(self._adapters, p), profiles))

        rows, errors = [], []
        for profile, (status, code, issue) in zip(profiles, results, strict=True):
            store.record_test(f"{self.run_id}:{profile.id}", profile.id, status, code)
            store.record_access(profile.id, self.name, self.run_id)
            rows.append({"profile": profile.name, "status": status, "error_code": code})
            if issue is not None:
                errors.append(Issue(issue.code, f"{profile.name}: {issue.message}", issue.category))
        passed = sum(r["status"] == "passed" for r in rows)
        return Outcome(
            status=Status.SUCCESS
            if passed == len(rows)
            else (Status.PARTIAL if passed else Status.FAILED),
            metrics={"profiles": len(rows), "passed": passed, "failed": len(rows) - passed},
            errors=tuple(errors),
            report={"results": rows},
        )


def _probe(adapters: AdapterRegistry, profile: Profile, secret: str | None) -> Any:
    adapter = adapters.get(profile.platform)
    adapter.check_driver()
    if adapter.connection_probe is None:
        raise HandlerError(
            ErrorCategory.UNSUPPORTED,
            "UNSUPPORTED_OPERATION",
            f"Connection tests are not supported for platform {profile.platform!r}.",
        )
    settings = adapter.resolve_settings(
        {**profile.params, "profile": profile.name}, secret=secret, prompt=False
    )
    return adapter.connection_probe.run(settings)


def _test_one(adapters: AdapterRegistry, profile: Profile) -> tuple[str, str | None, Any]:
    """(status, error code, issue); failures stay with their profile."""
    try:
        secret = secrets.load(profile.secret_ref) if profile.secret_ref else None
        report = _probe(adapters, profile, secret)
    except HandlerError as exc:
        return "failed", exc.code, exc.to_issue()
    except Exception as exc:  # noqa: BLE001 - reported by type name only
        return "failed", "UNEXPECTED", Issue("UNEXPECTED", type(exc).__name__)
    failure = report.failure
    if failure is None:
        return "passed", None, None
    if failure.error is not None:
        issue = failure.error.to_issue(f"{failure.name.upper()}_FAILED")
    else:
        issue = Issue(f"{failure.name.upper()}_FAILED", f"{failure.name} stage failed")
    return "failed", issue.code, issue


class ExportHandler(VaultHandler):
    """Write profiles (never secrets) to a new JSON file outside any Git worktree."""

    name = "vault.export"
    requires = frozenset({"path"})
    accepts = frozenset({"names", "tag", "environment", "include_archived"})

    def run(self, store, params):
        names = params.get("names")
        if names is not None and not _is_strings(names):
            raise _invalid("INVALID_PARAMS", "names must be a list of strings")
        if names:
            profiles = [store.get(n) for n in names]
        else:
            profiles = store.find(
                include_archived=bool(params.get("include_archived")),
                environment=params.get("environment"),
                tag=params.get("tag"),
            )
        if not profiles:
            raise _invalid("NO_PROFILES", "No profile matches.")
        document = portable.export_profiles(store, profiles)
        path = write_new(params["path"], document)
        rebind = [p["name"] for p in document["profiles"] if p["rebind_required"]]
        return Outcome(
            metrics={"profiles": len(profiles)},
            artifacts=(Artifact("profiles", "json", str(path)),),
            report={
                "path": str(path),
                "profiles": [p.name for p in profiles],
                "rebind_required": rebind,
            },
        )


class ImportHandler(VaultHandler):
    """Import an export file. Conflicts without ``on_conflict`` write nothing."""

    name = "vault.import"
    requires = frozenset({"path"})
    accepts = frozenset({"on_conflict"})

    def run(self, store, params):
        entries = portable.read_export(params["path"])
        report = portable.import_profiles(
            store,
            entries,
            on_conflict=params.get("on_conflict"),
            check_params=self._params,
        )
        warnings = ()
        if report["rebind_required"]:
            warnings = (
                Issue(
                    "REBIND_REQUIRED",
                    "Bind secrets with `debox vault bind NAME` for: "
                    + ", ".join(report["rebind_required"]),
                ),
            )
        return Outcome(
            metrics={k: len(report[k]) for k in ("added", "replaced", "renamed", "skipped")},
            warnings=warnings,
            report=report,
        )


HANDLERS = (
    AddHandler,
    ListHandler,
    ShowHandler,
    SearchHandler,
    EditHandler,
    RenameHandler,
    CloneHandler,
    ArchiveHandler,
    BindHandler,
    RotateHandler,
    ConnectionTestsHandler,
    ExportHandler,
    ImportHandler,
)


def register(dispatcher: Dispatcher, adapters: AdapterRegistry) -> None:
    for cls in HANDLERS:
        dispatcher.register(cls.name, lambda cls=cls: cls(adapters), safety_tier=cls.safety_tier)


def _is_strings(value: Any) -> bool:
    return isinstance(value, list | tuple) and all(isinstance(v, str) for v in value)


def _names(keys: set[str]) -> str:
    return ", ".join(sorted(keys))


def _invalid(code: str, message: str) -> HandlerError:
    return HandlerError(ErrorCategory.INVALID_INPUT, code, message)
