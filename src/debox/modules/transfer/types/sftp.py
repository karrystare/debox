"""``sftp`` transport (paramiko, the ``sftp`` extra): list and fetch files over SSH.

Params: ``host``, ``port`` (22), ``user``, ``key_file`` (its passphrase, if any, is the
profile secret), ``host_key_sha256``, ``base_dir``, ``timeout`` (10 s) and
``password_env``. Without ``key_file`` the secret (keyring, or the ``password_env``
variable) is the password.

**Host keys are verified, never added.** The server key must match ``host_key_sha256``
(``SHA256:…`` as ``ssh-keygen -l`` prints it) or an entry in ``~/.ssh/known_hosts``. An
unknown key fails ``HOST_KEY_UNKNOWN`` with its fingerprint; a different key fails
``HOST_KEY_CHANGED``. debox never writes ``known_hosts``.
"""

from __future__ import annotations

import base64
import contextlib
import errno
import fnmatch
import hashlib
import os
import socket
import stat
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import Any

from debox.contracts import ErrorCategory, Target
from debox.modules.database import diagnostics as d
from debox.modules.database.diagnostics import Diagnosis
from debox.modules.database.reports import FAILED, PASSED, ConnectionReport, Stage
from debox.runtime import HandlerError

from ..adapter import RemoteEntry, TransportAdapter

KNOWN_HOSTS = Path.home() / ".ssh" / "known_hosts"
CHUNK = 1 << 20


@dataclass(frozen=True)
class SftpSettings:
    host: str
    port: int
    user: str
    key_file: str | None = None
    host_key_sha256: str | None = None
    base_dir: str = "."
    timeout: float = 10.0
    profile: str | None = None
    secret: str | None = field(default=None, repr=False)

    def target(self) -> dict[str, Any]:
        return {
            "platform": "sftp",
            "host": self.host,
            "port": self.port,
            "user": self.user,
            "base_dir": self.base_dir,
            **({"profile": self.profile} if self.profile else {}),
        }

    def result_target(self) -> Target:
        return Target(platform="sftp", profile=self.profile, catalog=self.host, user=self.user)

    def folder(self, location: str | None) -> str:
        if location is None:
            return self.base_dir
        return location if location.startswith("/") else str(PurePosixPath(self.base_dir, location))


def fingerprint(key_bytes: bytes) -> str:
    return "SHA256:" + base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")


def check_host_key(settings: SftpSettings, key, known_hosts: Path | None = None) -> str:
    """The key's fingerprint if trusted; raises ``HOST_KEY_UNKNOWN`` / ``HOST_KEY_CHANGED``."""
    import paramiko

    seen = fingerprint(key.asbytes())
    hint = (
        f"If {seen} is the server's real key (ask its administrator), run `debox vault "
        f"edit <profile> --param host_key_sha256={seen}`."
    )
    if settings.host_key_sha256:
        if settings.host_key_sha256.rstrip("=") == seen:
            return seen
        raise HandlerError(
            ErrorCategory.PERMISSION,
            "HOST_KEY_CHANGED",
            f"{settings.host} presented {seen}, not the pinned key. "
            "Do not connect until the change is explained.",
        )
    path = known_hosts or KNOWN_HOSTS
    keys = paramiko.HostKeys(str(path)) if path.is_file() else paramiko.HostKeys()
    name = settings.host if settings.port == 22 else f"[{settings.host}]:{settings.port}"
    entry = keys.lookup(name)
    if entry and key.get_name() in entry:
        if entry[key.get_name()].asbytes() == key.asbytes():
            return seen
        raise HandlerError(
            ErrorCategory.PERMISSION,
            "HOST_KEY_CHANGED",
            f"{settings.host} presented {seen}, which differs from known_hosts. "
            "Do not connect until the change is explained.",
        )
    raise HandlerError(
        ErrorCategory.PERMISSION,
        "HOST_KEY_UNKNOWN",
        f"{settings.host} is not a known host (key {seen}). {hint}",
    )


class _Session:
    def __init__(self, transport, sftp, settings) -> None:
        self.transport, self.sftp, self.settings = transport, sftp, settings

    def close(self) -> None:
        for thing in (self.sftp, self.transport):
            with contextlib.suppress(Exception):
                thing.close()


def open_session(settings: SftpSettings, stages: list[Stage] | None = None) -> _Session:
    """Connect, verify the host key, log in and open SFTP; record stages when asked."""
    import paramiko

    def timed(name, work):
        start = time.perf_counter()
        result = work()
        if stages is not None:
            stages.append(Stage(name, PASSED, (time.perf_counter() - start) * 1000))
        return result

    sock = timed(
        "tcp",
        lambda: socket.create_connection((settings.host, settings.port), timeout=settings.timeout),
    )
    transport = paramiko.Transport(sock)
    try:
        timed("ssh", lambda: transport.start_client(timeout=settings.timeout))
        timed("host_key", lambda: check_host_key(settings, transport.get_remote_server_key()))

        def login():
            if settings.key_file:
                key = paramiko.PKey.from_path(
                    os.path.expanduser(settings.key_file), passphrase=settings.secret
                )
                transport.auth_publickey(settings.user, key)
            elif settings.secret is not None:
                transport.auth_password(settings.user, settings.secret)
            else:
                raise HandlerError(
                    ErrorCategory.INVALID_INPUT,
                    "MISSING_SECRET",
                    "Give key_file, a keyring secret or password_env.",
                )

        timed("login", login)
        sftp = paramiko.SFTPClient.from_transport(transport)
        sftp.get_channel().settimeout(settings.timeout)
        return _Session(transport, sftp, settings)
    except BaseException:
        transport.close()
        raise


class _Probe:
    def run(self, settings: SftpSettings) -> ConnectionReport:
        stages: list[Stage] = []
        order = ["tcp", "ssh", "host_key", "login", "list"]
        session = None
        try:
            session = open_session(settings, stages)
            start = time.perf_counter()
            count = len(session.sftp.listdir(settings.base_dir))
            stages.append(
                Stage("list", PASSED, (time.perf_counter() - start) * 1000, {"entries": count})
            )
        except HandlerError as exc:
            stages.append(
                Stage(
                    order[len(stages)],
                    FAILED,
                    error=Diagnosis(
                        exc.code,
                        d.PERMISSION
                        if exc.category is ErrorCategory.PERMISSION
                        else d.CONFIGURATION,
                        exc.message,
                        None,
                    ),
                )
            )
        except Exception as exc:  # noqa: BLE001 - classified
            stages.append(Stage(order[len(stages)], FAILED, error=diagnose(exc, settings)))
        finally:
            if session is not None:
                session.close()
        return ConnectionReport(stages)


class _Files:
    def list(self, session: _Session, location, pattern):
        root = session.settings.folder(location)
        out: list[RemoteEntry] = []

        def walk(folder: str, prefix: str) -> None:
            for attr in sorted(session.sftp.listdir_attr(folder), key=lambda a: a.filename):
                path, relative = f"{folder.rstrip('/')}/{attr.filename}", prefix + attr.filename
                mode = attr.st_mode or 0
                if stat.S_ISLNK(mode):
                    continue  # links are not followed
                if stat.S_ISDIR(mode):
                    walk(path, relative + "/")
                elif stat.S_ISREG(mode) and (not pattern or fnmatch.fnmatch(relative, pattern)):
                    modified = (
                        datetime.fromtimestamp(attr.st_mtime, UTC).isoformat()
                        if attr.st_mtime is not None
                        else None
                    )
                    out.append(RemoteEntry(path, relative, attr.st_size, modified))

        walk(root, "")
        return out

    def fetch(self, session: _Session, entry: RemoteEntry, dest: Path, *, resume: bool):
        offset = dest.stat().st_size if resume and dest.exists() else 0
        with session.sftp.open(entry.id, "rb") as src, open(dest, "ab" if offset else "wb") as out:
            src.seek(offset)
            src.prefetch(max((entry.size or 0) - offset, 0) or None)
            while chunk := src.read(CHUNK):
                out.write(chunk)


def diagnose(exc: BaseException, settings: Any = None) -> Diagnosis:
    try:
        import paramiko
    except ImportError:  # pragma: no cover
        paramiko = None
    if isinstance(exc, HandlerError):
        return Diagnosis(
            exc.code,
            d.PERMISSION if exc.category is ErrorCategory.PERMISSION else d.CONFIGURATION,
            exc.message,
            None,
        )
    if paramiko and isinstance(exc, paramiko.AuthenticationException):
        return Diagnosis("AUTH_FAILED", d.AUTHENTICATION, "the server refused the login", None)
    if (
        paramiko
        and isinstance(exc, paramiko.PasswordRequiredException | paramiko.SSHException)
        and "key" in str(exc).lower()
        and "passphrase" in str(exc).lower()
    ):
        return Diagnosis(
            "KEY_LOCKED",
            d.CONFIGURATION,
            "the key file needs its passphrase (the profile secret)",
            None,
        )
    if isinstance(exc, FileNotFoundError) or getattr(exc, "errno", None) == errno.ENOENT:
        return Diagnosis("NOT_FOUND", d.CONFIGURATION, "no such remote path", None)
    if isinstance(exc, PermissionError) or getattr(exc, "errno", None) == errno.EACCES:
        return Diagnosis("PERMISSION_DENIED", d.PERMISSION, "the server denied access", None)
    if isinstance(exc, OSError | EOFError) or (paramiko and isinstance(exc, paramiko.SSHException)):
        return Diagnosis("TRANSPORT_FAILED", d.NETWORK, type(exc).__name__, None)
    return Diagnosis(None, d.EXECUTION, type(exc).__name__, None)


class SftpTransport(TransportAdapter):
    platform = "sftp"
    connection_params = frozenset(
        {
            "host",
            "port",
            "user",
            "key_file",
            "host_key_sha256",
            "base_dir",
            "timeout",
            "password_env",
            "profile",
        }
    )

    def __init__(self) -> None:
        self.connection_probe = _Probe()
        self.lister = _Files()
        self.fetcher = self.lister

    def check_driver(self) -> None:
        try:
            import paramiko  # noqa: F401
        except ImportError as exc:
            raise HandlerError(
                ErrorCategory.UNSUPPORTED,
                "DRIVER_MISSING",
                "paramiko is not installed: uv sync --extra sftp",
            ) from exc

    def resolve_settings(self, params, *, secret=None, prompt=True) -> SftpSettings:
        def bad(message):
            return HandlerError(ErrorCategory.INVALID_INPUT, "INVALID_SETTINGS", message)

        host, user = params.get("host"), params.get("user")
        if not isinstance(host, str) or not host or not isinstance(user, str) or not user:
            raise bad("sftp needs host and user")
        try:
            port, timeout = int(params.get("port", 22)), float(params.get("timeout", 10.0))
        except (TypeError, ValueError) as exc:
            raise bad("port and timeout must be numbers") from exc
        if secret is None and params.get("password_env"):
            secret = os.environ.get(params["password_env"])
            if secret is None:
                raise bad(f"{params['password_env']} is not set")
        return SftpSettings(
            host,
            port,
            user,
            params.get("key_file"),
            params.get("host_key_sha256"),
            params.get("base_dir", "."),
            timeout,
            params.get("profile"),
            secret,
        )

    def connect(self, settings: SftpSettings) -> _Session:
        return open_session(settings)

    def diagnose(self, exc, settings=None) -> Diagnosis:
        return diagnose(exc, settings)
