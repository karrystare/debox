"""Connectors: database adapters and transports behind one registry and handler base.

A connector is anything reached through a saved profile: a database (``db.*``) or a
transport (``transfer.*``). Both kinds expose ``platform``, ``connection_params``,
``check_driver``, ``resolve_settings``, ``connect``, ``diagnose`` and ``capability``, so
the vault checks profile params and runs connection tests the same way for either.
``ConnectorHandler`` holds what their handlers share: profile expansion, adapter lookup,
settings and the connections a request has open.
"""

from __future__ import annotations

import contextlib
import threading
from collections.abc import Iterable, Iterator, Mapping
from pathlib import Path
from typing import Any, ClassVar, Protocol

from debox.contracts import ErrorCategory
from debox.runtime import Handler, HandlerContext, HandlerError, Request


class ProfileResolver(Protocol):
    """Looks up a stored connection profile (``debox.vault``) and records its use."""

    def resolve(
        self, settings: Mapping[str, Any], ref: str, *, operation: str, run_id: str | None
    ) -> Any:
        """An object with ``name``, ``platform``, ``params`` and ``secret_ref``."""
        ...

    def secret(self, ref: str) -> str:
        """The secret behind ``secret_ref``; raises ``HandlerError`` if unavailable."""
        ...

    def store_secret(self, ref: str, value: str) -> None:
        """Replace the secret behind ``secret_ref`` (e.g. a rotated OAuth refresh token)."""
        ...


class ProfileParams(dict):
    """Merged request params. Profile facts ride along as attributes, never as params."""

    secret_ref: str | None = None
    profile_id: str | None = None
    classification: str | None = None


class ConnectorRegistry:
    """Every connector by platform: the vault's view over database and transport registries."""

    def __init__(self, *registries: Iterable[Any]) -> None:
        self._registries = registries

    def get(self, platform: str | None) -> Any:
        for registry in self._registries:
            if platform in registry.platforms():
                return registry.get(platform)
        raise HandlerError(
            ErrorCategory.UNSUPPORTED if platform else ErrorCategory.INVALID_INPUT,
            "UNKNOWN_PLATFORM" if platform else "PLATFORM_REQUIRED",
            f"No connector for platform {platform!r}. Available: {', '.join(self.platforms())}.",
        )

    def platforms(self) -> list[str]:
        return sorted({p for r in self._registries for p in r.platforms()})

    def __iter__(self) -> Iterator[Any]:
        return iter(self.get(p) for p in self.platforms())


class ConnectorHandler(Handler):
    """Shared lifecycle: injected adapters, profile expansion and tracked connections.

    Connections are closed at the end of each request and, if a request was
    interrupted, by ``on_shutdown``.
    """

    capability: ClassVar[str]
    extra_params: ClassVar[frozenset[str]] = frozenset()
    kind: ClassVar[str] = "connector"

    def __init__(self, adapters: Any, profiles: ProfileResolver | None = None) -> None:
        super().__init__()
        self._adapters = adapters
        self._profiles = profiles
        self._connections: list[Any] = []
        self._connections_lock = threading.Lock()

    @property
    def open_connections(self) -> int:
        return len(self._connections)

    def on_init(self, context: HandlerContext) -> None:
        if not any(a.capability(self.capability) for a in self._adapters):
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "NO_ADAPTER",
                f"No registered {self.kind} adapter supports {self.name}.",
            )

    def on_shutdown(self) -> None:
        with self._connections_lock:
            connections, self._connections = self._connections, []
        for connection in connections:
            with contextlib.suppress(Exception):
                connection.close()

    # -- helpers for subclasses -------------------------------------------------------

    def _params(self, request: Request) -> Mapping[str, Any]:
        """Request params with a ``profile`` expanded: stored params under explicit ones.

        Without a resolver, ``profile`` is only a label for the result's target.
        """
        params, ref = request.params, request.params.get("profile")
        if self._profiles is None or ref is None:
            return params
        if not isinstance(ref, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "profile must be a string"
            )
        profile = self._profiles.resolve(
            self.context.settings, ref, operation=self.name, run_id=request.run_id
        )
        platform = params.get("platform", profile.platform)
        if platform != profile.platform:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "PROFILE_PLATFORM_MISMATCH",
                f"Profile {profile.name!r} is for {profile.platform!r}, not {platform!r}.",
            )
        merged = ProfileParams(
            {**profile.params, **params, "platform": platform, "profile": profile.name}
        )
        if "password_env" not in params:  # an explicit env var wins over the keyring
            merged.secret_ref = profile.secret_ref
        merged.profile_id = getattr(profile, "id", None)
        merged.classification = getattr(profile, "classification", None)
        return merged

    def _adapter(self, params: Mapping[str, Any]) -> tuple[Any, Any]:
        """Resolve the adapter and its capability component, then check the driver."""
        platform = params.get("platform")
        if platform is not None and not isinstance(platform, str):
            raise HandlerError(
                ErrorCategory.INVALID_INPUT, "INVALID_PARAMS", "platform must be a string"
            )
        adapter = self._adapters.get(platform)
        component = adapter.capability(self.capability)
        if component is None:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "UNSUPPORTED_OPERATION",
                f"{self.name} is not supported for platform {adapter.platform!r}.",
            )
        unknown = set(params) - {"platform"} - adapter.connection_params - self.extra_params
        if unknown:
            raise HandlerError(
                ErrorCategory.INVALID_INPUT,
                "UNKNOWN_PARAMS",
                f"{self.name} does not accept: {', '.join(sorted(unknown))}",
            )
        adapter.check_driver()
        return adapter, component

    def _settings(self, adapter: Any, params: Mapping[str, Any]) -> Any:
        connection_params = {k: v for k, v in params.items() if k in adapter.connection_params}
        path = connection_params.get("path")
        if isinstance(path, str) and path.startswith("scope:"):
            connection_params["path"] = str(scope_file(self.context.settings, path))
        secret_ref = getattr(params, "secret_ref", None)
        if secret_ref is None or self._profiles is None:
            return adapter.resolve_settings(connection_params)
        settings = adapter.resolve_settings(
            connection_params, secret=self._profiles.secret(secret_ref)
        )
        if hasattr(settings, "save_secret"):  # token rotation goes back to the keyring
            profiles = self._profiles
            settings.save_secret = lambda value: profiles.store_secret(secret_ref, value)
        return settings

    def _connect(self, adapter: Any, settings: Any) -> Any:
        connection = adapter.connect(settings)
        with self._connections_lock:
            self._connections.append(connection)
        return connection

    def _release(self, connection: Any) -> None:
        with self._connections_lock:
            if connection in self._connections:
                self._connections.remove(connection)
        with contextlib.suppress(Exception):
            connection.close()


def scope_file(settings: Mapping[str, Any] | None, uri: str) -> Path:
    """``scope:<scope>/<file>``: the longest existing scope prefix, then the file in it."""
    from debox.state import paths
    from debox.storage.scope import open_scope

    parts = uri.removeprefix("scope:").split("/")
    home = paths.home(settings)
    for cut in range(len(parts) - 1, 0, -1):
        try:
            scope = open_scope(home, "/".join(parts[:cut]))
        except HandlerError:
            continue
        scope.check_writable("opening a database file")  # SQLite creates and writes files
        return scope.path("/".join(parts[cut:]), parents=False)
    raise HandlerError(
        ErrorCategory.INVALID_INPUT,
        "SCOPE_NOT_FOUND",
        f"No scope in {uri!r}; give scope:<scope>/<file>.",
    )
