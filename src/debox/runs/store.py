"""Persistent run history in ``state/registry.sqlite`` (registry migration 2).

The Dispatcher calls ``started``, ``progress``, ``finished`` and ``cancelled``. Params are
sanitized before they are stored: bind values, password and secret keys and the
``value`` of ``vault.*`` operations become ``sha256:<hex>``, so a retry must supply
them again. Events are also appended to ``logs/<run_id>.jsonl``.

Nothing is recorded until ``DEBOX_HOME`` exists (``debox init`` or the first profile),
so a stray command never creates it. A run left ``running`` by a process that no longer
exists (a crash or kill) is marked ``abandoned`` when the history is next read.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from debox.contracts import ExecutionResult
from debox.registry.db import open_registry
from debox.runtime import Request
from debox.state import paths
from debox.state.inventory import REBUILDABLE, StateItem
from debox.state.sqlite import transaction
from debox.vault.profiles import SECRET_KEY

STATE_ITEMS = (StateItem("logs", REBUILDABLE, "dir", "per-run event logs"),)

HASH_PREFIX = "sha256:"
STALE_HEARTBEAT = timedelta(hours=24)  # also covers a pid reused by another process


def sanitize(operation: str, params: Any, _key: str | None = None) -> Any:
    """``params`` with secret values replaced by their sha256."""
    if isinstance(params, Mapping):
        out = {}
        for key, value in params.items():
            if key == "binds" and isinstance(value, Mapping):
                out[key] = {k: _hash(v) for k, v in value.items()}
            elif (
                key == "command"
                and isinstance(value, list | tuple)
                and all(isinstance(v, str) for v in value)
            ):
                # A command that needed masking is stored as a hash, so a retry asks for it
                # again instead of running the masked text.
                masked = redact_argv(list(value))
                out[key] = masked if masked == list(value) else _hash(value)
            elif SECRET_KEY.match(str(key)) or (
                key == "value" and operation.startswith("vault.") and _key is None
            ):
                out[key] = _hash(value)
            else:
                out[key] = sanitize(operation, value, key)
        return out
    if isinstance(params, list | tuple):
        return [sanitize(operation, v, _key) for v in params]
    return params


# Argument names whose value is masked: the vault's secret keys plus common CLI spellings
# (``-p`` included; masking a port now and then is the safe side).
SECRET_ARG = re.compile(
    r"^(password|passwd|pwd|pass|p|secret.*|.*token|.*api[-_]?key|auth.*|credentials?)$",
    re.IGNORECASE,
)


def redact_argv(argv: list[str]) -> list[str]:
    """Mask secret ``key=value`` pairs, the value after a secret ``--flag``, URL userinfo."""
    out: list[str] = []
    mask_next = False
    for arg in argv:
        if mask_next:
            out.append("***")
            mask_next = False
            continue
        key, eq, _ = arg.partition("=")
        if eq and SECRET_ARG.match(key.lstrip("-")):
            out.append(f"{key}=***")
        elif arg.startswith("-") and SECRET_ARG.match(arg.lstrip("-")):
            out.append(arg)
            mask_next = True
        else:  # up to the last '@': a password may itself hold '@' or '/'
            out.append(re.sub(r"://\S*@", "://", arg))
    return out


def hashed_paths(params: Any, prefix: tuple[str, ...] = ()) -> list[tuple[str, ...]]:
    """Where ``sanitize`` put a hash: these must be supplied again to retry."""
    if isinstance(params, Mapping):
        return [p for k, v in params.items() for p in hashed_paths(v, (*prefix, k))]
    if isinstance(params, str) and params.startswith(HASH_PREFIX):
        return [prefix]
    return []


class RunStore:
    """Opens the registry for each call, so one store serves many dispatches."""

    def __init__(self, home: Path | None = None, settings: Mapping[str, Any] | None = None):
        self._home = home
        self._settings = settings

    @property
    def home(self) -> Path:
        return Path(self._home) if self._home is not None else paths.home(self._settings)

    # -- dispatcher hooks -------------------------------------------------------------

    def started(self, request: Request, *, safety_tier: str | None, attempt_of: str | None) -> None:
        if not self.home.exists():  # history starts once DEBOX_HOME exists
            return
        now = _now()
        params = json.dumps(sanitize(request.operation, request.params), default=str)
        with self._db() as con, transaction(con):
            con.execute(
                "INSERT INTO runs (run_id, operation, status, attempt_of, params_json, pid, "
                "heartbeat_at, safety_tier, started_at) VALUES (?, ?, 'running', ?, ?, ?, ?, ?, ?)",
                (
                    request.run_id,
                    request.operation,
                    attempt_of,
                    params,
                    os.getpid(),
                    now,
                    safety_tier,
                    now,
                ),
            )

    def progress(self, run_id: str, counters: Mapping[str, int | float]) -> None:
        if not self.home.exists():  # history starts once DEBOX_HOME exists
            return
        self._event(run_id, "progress", dict(counters), heartbeat=True)

    def finished(self, result: ExecutionResult) -> None:
        if not self.home.exists():  # history starts once DEBOX_HOME exists
            return
        error = result.errors[0].code if result.errors else None
        with self._db() as con, transaction(con):
            con.execute(
                "UPDATE runs SET status = ?, duration_ms = ?, error_code = ?, result_json = ?, "
                "heartbeat_at = ? WHERE run_id = ?",
                (
                    result.status.value,
                    result.duration_ms,
                    error,
                    result.to_json(),
                    _now(),
                    result.run_id,
                ),
            )

    def cancelled(self, run_id: str, reason: str) -> None:
        if not self.home.exists():  # history starts once DEBOX_HOME exists
            return
        self._event(run_id, "cancel", {"reason": reason})
        with self._db() as con, transaction(con):
            con.execute(
                "UPDATE runs SET status = 'failed', error_code = 'CANCELLED', heartbeat_at = ? "
                "WHERE run_id = ? AND status = 'running'",
                (_now(), run_id),
            )

    # -- reads ------------------------------------------------------------------------

    def recent(
        self, *, failed: bool = False, operation: str | None = None, limit: int = 50
    ) -> list[dict[str, Any]]:
        self.reap()
        sql, args = "SELECT * FROM runs WHERE 1 = 1", []
        if failed:
            sql += " AND status IN ('failed', 'abandoned', 'partial')"
        if operation is not None:
            sql += " AND operation = ?"
            args.append(operation)
        with self._db() as con:
            rows = con.execute(
                sql + " ORDER BY started_at DESC, rowid DESC LIMIT ?", (*args, limit)
            ).fetchall()
        return [_summary(r) for r in rows]

    def get(self, run_id: str) -> dict[str, Any] | None:
        self.reap()
        with self._db() as con:
            row = con.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
            if row is None:
                return None
            events = con.execute(
                "SELECT at, kind, detail_json FROM run_events WHERE run_id = ? ORDER BY at, rowid",
                (run_id,),
            ).fetchall()
        return {
            **_summary(row),
            "params": json.loads(row["params_json"]),
            "result": json.loads(row["result_json"]) if row["result_json"] else None,
            "events": [
                {"at": e["at"], "kind": e["kind"], "detail": json.loads(e["detail_json"] or "{}")}
                for e in events
            ],
        }

    def reap(self) -> int:
        """Mark runs whose process is gone (or silent for a day) as abandoned."""
        stale = (datetime.now(UTC) - STALE_HEARTBEAT).isoformat(timespec="microseconds")
        with self._db() as con, transaction(con):
            rows = con.execute(
                "SELECT run_id, pid, heartbeat_at FROM runs WHERE status = 'running'"
            ).fetchall()
            gone = [
                r["run_id"]
                for r in rows
                if (r["pid"] != os.getpid() and not pid_alive(r["pid"]))
                or (r["heartbeat_at"] or "") < stale
            ]
            for run_id in gone:
                con.execute(
                    "UPDATE runs SET status = 'abandoned', error_code = 'ABANDONED' "
                    "WHERE run_id = ?",
                    (run_id,),
                )
        return len(gone)

    # -- helpers ----------------------------------------------------------------------

    def _db(self) -> _Closing:
        con = open_registry(self.home)
        return _Closing(con)

    def _event(self, run_id: str, kind: str, detail: dict, *, heartbeat: bool = False) -> None:
        now = _now()
        text = json.dumps(detail, default=str)
        with self._db() as con, transaction(con):
            con.execute(
                "INSERT INTO run_events (run_id, at, kind, detail_json) VALUES (?, ?, ?, ?)",
                (run_id, now, kind, text),
            )
            if heartbeat:
                con.execute("UPDATE runs SET heartbeat_at = ? WHERE run_id = ?", (now, run_id))
        log = self.home / "logs" / f"{run_id}.jsonl"
        log.parent.mkdir(parents=True, exist_ok=True)
        with log.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": now, "kind": kind, "detail": detail}, default=str) + "\n")


class _Closing:
    """``with`` support that closes the connection (sqlite3's own only ends a transaction)."""

    def __init__(self, con: sqlite3.Connection) -> None:
        self.con = con

    def __enter__(self) -> sqlite3.Connection:
        return self.con

    def __exit__(self, *exc: object) -> None:
        self.con.close()


def pid_alive(pid: int | None) -> bool:
    if not pid:
        return False
    if sys.platform == "win32":
        return _windows_pid_alive(pid)
    try:
        os.kill(pid, 0)  # signal 0: existence check only (never use this on Windows)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True  # exists, owned by someone else
    return True


def _windows_pid_alive(pid: int) -> bool:
    import ctypes

    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return False
    try:
        code = ctypes.c_ulong()
        if not kernel32.GetExitCodeProcess(handle, ctypes.byref(code)):
            return False
        return code.value == 259  # STILL_ACTIVE
    finally:
        kernel32.CloseHandle(handle)


def _summary(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "run_id": row["run_id"],
        "operation": row["operation"],
        "status": row["status"],
        "attempt_of": row["attempt_of"],
        "started_at": row["started_at"],
        "duration_ms": row["duration_ms"],
        "error_code": row["error_code"],
        "safety_tier": row["safety_tier"],
    }


def _hash(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, default=str)
    return HASH_PREFIX + hashlib.sha256(text.encode()).hexdigest()


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")
