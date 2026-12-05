"""Connection settings for PostgreSQL.

Passwords never come from command-line flags or the DSN: they are read from the vault,
an environment variable or a terminal prompt, and kept out of ``repr`` and every output.
The DSN is deliberately narrow (``host[:port]/database``) so it can never carry a secret.
"""

from __future__ import annotations

import getpass
import os
import re
import sys
from dataclasses import dataclass, field

from debox.contracts import Target

DEFAULT_PORT = 5432
DEFAULT_PASSWORD_ENV = "DEBOX_POSTGRES_PASSWORD"
DSN_ENV = "DEBOX_POSTGRES_DSN"
USER_ENV = "DEBOX_POSTGRES_USER"

_DSN = re.compile(
    r"^(?P<host>\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(?::(?P<port>\d{1,5}))?/(?P<database>[^\s/@:?=]+)$"
)


class SettingsError(ValueError):
    """The supplied connection settings are invalid or incomplete."""


@dataclass(frozen=True)
class PostgresSettings:
    host: str
    port: int
    database: str
    user: str
    password: str = field(repr=False)
    connect_timeout: float = 10.0
    profile: str | None = None

    def connect_params(self) -> dict:
        return {
            "host": self.host,
            "port": self.port,
            "dbname": self.database,
            "user": self.user,
            "password": self.password,
            # libpq takes whole seconds and treats values below 2 as 2.
            "connect_timeout": max(2, round(self.connect_timeout)),
            "application_name": "debox",
            # Every debox operation only reads; refuse writes at the session level too.
            "options": "-c default_transaction_read_only=on",
            "autocommit": True,
        }

    def result_target(self) -> Target:
        return Target(
            platform="postgres",
            profile=self.profile,
            catalog=self.database,
            schema=None,  # the session's current schema is only known once connected
            user=self.user,
        )

    def target(self) -> dict:
        """Description of the target that is safe to persist (no password)."""
        target = {
            "platform": "postgres",
            "profile": self.profile,
            "user": self.user,
            "host": self.host,
            "port": self.port,
            "database": self.database,
        }
        return {k: v for k, v in target.items() if v is not None}


def parse_dsn(dsn: str) -> tuple[str, int, str]:
    """``host[:port]/database`` as (host, port, database). Anything else is refused.

    The message never repeats the DSN, because a refused one may hold a password.
    """
    match = _DSN.match(dsn.strip())
    if not match:
        raise SettingsError(
            "The PostgreSQL DSN must be host[:port]/database, with no user, password, "
            "URI scheme or options; give the user with --user and the password in "
            f"{DEFAULT_PASSWORD_ENV}."
        )
    port = int(match["port"] or DEFAULT_PORT)
    if not 0 < port < 65536:
        raise SettingsError("The port must be from 1 to 65535.")
    return match["host"].strip("[]"), port, match["database"]


def resolve_settings(
    *,
    dsn: str | None = None,
    host: str | None = None,
    port: int | None = None,
    database: str | None = None,
    user: str | None = None,
    password_env: str = DEFAULT_PASSWORD_ENV,
    prompt: bool = True,
    connect_timeout: float = 10.0,
    profile: str | None = None,
    environ: dict | None = None,
    password: str | None = None,
) -> PostgresSettings:
    """Build settings from flags, then environment variables, then a prompt.

    ``password`` (from the vault's keyring) takes the place of the env var and prompt.
    """
    env = os.environ if environ is None else environ

    if dsn and host:
        raise SettingsError("Use either --dsn or --host/--port/--database, not both.")
    if host:
        if not database:
            raise SettingsError("--database is required with --host.")
        dsn = f"{host}:{port or DEFAULT_PORT}/{database}"
    dsn = dsn or env.get(DSN_ENV)
    if not dsn:
        raise SettingsError(
            f"No database given. Pass --dsn or --host/--database, or set {DSN_ENV}."
        )
    host, port, database = parse_dsn(dsn)

    user = user or env.get(USER_ENV)
    if not user:
        raise SettingsError(f"No user given. Pass --user or set {USER_ENV}.")

    if password is None:
        password = env.get(password_env)
    if password is None:
        if prompt and sys.stdin.isatty():
            password = getpass.getpass(f"Password for {user}: ")
        else:
            raise SettingsError(
                f"No password available. Set {password_env} or run from a terminal to be prompted."
            )

    if connect_timeout <= 0:
        raise SettingsError("--timeout must be positive.")

    return PostgresSettings(
        host=host,
        port=port,
        database=database,
        user=user,
        password=password,
        connect_timeout=connect_timeout,
        profile=profile,
    )
