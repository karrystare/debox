"""Milestone 2 acceptance against the disposable Oracle database.

init → vault profile with a keyring-bound password → extract → workspace → notebook;
then the keyring and password variable are gone and ``nb.reproduce`` still works,
because the notebook only reads pinned local data. Also: an interrupted extract
publishes nothing and ``clean_staging`` removes what it left; ``--reuse`` hits; the
password appears in no file; every file is a known state item; the source tree is
untouched.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import pytest

import debox
from debox.contracts import Status
from debox.datasets.publish import DatasetWriter
from debox.modules.database import AdapterRegistry
from debox.modules.database.types.oracle.adapter import OracleAdapter
from debox.state.inventory import classify

keyring = pytest.importorskip("keyring")
pytest.importorskip("nbconvert")
pytest.importorskip("duckdb")
from keyring.backend import KeyringBackend  # noqa: E402

PASSWORD = "debox_reader_pw"
REPO = Path(__file__).parents[3]


class MemoryKeyring(KeyringBackend):
    priority = 1

    def __init__(self) -> None:
        super().__init__()
        self.items: dict[tuple[str, str], str] = {}

    def get_password(self, service, username):
        return self.items.get((service, username))

    def set_password(self, service, username, password):
        self.items[(service, username)] = password

    def delete_password(self, service, username):
        self.items.pop((service, username), None)


def untracked() -> set[str]:
    out = subprocess.run(
        ["git", "ls-files", "--others", "--exclude-standard"],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
    )
    return set(out.stdout.splitlines())


class Interrupting:
    """The real Oracle reader, interrupted after its first batch (like Ctrl-C)."""

    def __init__(self, reader):
        self.reader = reader

    def __getattr__(self, name):
        return getattr(self.reader, name)

    def batches(self, connection, plan, size):
        for batch in self.reader.batches(connection, plan, 1):
            yield batch
            raise KeyboardInterrupt


def test_milestone_2(oracle_fixture, tmp_path, monkeypatch):
    before = untracked()
    home = tmp_path / "home"
    settings = {"home": str(home)}
    adapters = AdapterRegistry([OracleAdapter()])
    ring = MemoryKeyring()
    previous = keyring.get_keyring()
    keyring.set_keyring(ring)
    monkeypatch.delenv("DEBOX_ORACLE_PASSWORD", raising=False)

    def run(operation, **params):
        out = debox.run(operation, params, settings=settings, adapters=adapters)
        assert out.result.status is Status.SUCCESS, (operation, out.result.errors)
        return out.report

    try:
        run("state.init")
        run(
            "vault.add",
            name="fixture",
            platform="oracle",
            params={"dsn": oracle_fixture, "user": "debox_reader"},
        )
        run("vault.bind", name="fixture", value=PASSWORD)
        extracted = run(
            "db.extract",
            profile="fixture",
            table="DEBOX_OWNER.CUSTOMERS",
            dataset="customers",
            reuse=True,
        )
        assert extracted["cache"]["reason"] == "NO_PREVIOUS_VERSION"
        again = run(
            "db.extract",
            profile="fixture",
            table="DEBOX_OWNER.CUSTOMERS",
            dataset="customers",
            reuse=True,
        )
        assert again["cache"]["hit"] and again["version_id"] == extracted["version_id"]

        run("ws.create", workspace="m2")
        run("ws.attach", workspace="m2", dataset="customers")
        notebook = Path(run("ws.notebook", workspace="m2", start=False)["path"])
        nb = json.loads(notebook.read_text(encoding="utf-8"))
        cell = next(c for c in nb["cells"] if "SELECT 42" in "".join(c["source"]))
        cell["source"] = [
            'n = ws.sql("SELECT count(*) AS n FROM customers")[0]["n"]\n',
            f"assert n == {extracted['row_count']}, n\n",
        ]
        notebook.write_text(json.dumps(nb), encoding="utf-8")

        # Offline: no keyring entry, no password variable, no keyring backend for the kernel.
        ring.items.clear()
        monkeypatch.setenv("PYTHON_KEYRING_BACKEND", "keyring.backends.fail.Keyring")
        out = run("nb.reproduce", path=str(notebook))
        assert Path(out["output"]).is_file()
    finally:
        keyring.set_keyring(previous)

    # An interrupted extract publishes nothing; a crash that skipped cleanup leaves staging.
    adapter = OracleAdapter()
    adapter.extract = Interrupting(adapter.extract)
    with monkeypatch.context() as m, pytest.raises(KeyboardInterrupt):
        m.setattr(DatasetWriter, "discard", lambda self: None)
        m.setenv("M2_PASSWORD", PASSWORD)
        debox.run(
            "db.extract",
            {
                "platform": "oracle",
                "dsn": oracle_fixture,
                "user": "debox_reader",
                "password_env": "M2_PASSWORD",
                "table": "DEBOX_OWNER.CUSTOMERS",
                "dataset": "interrupted",
            },
            settings=settings,
            adapters=AdapterRegistry([adapter]),
        )
    assert not list((home / "datasets").glob("interrupted/interrupted-v*"))
    staged = list((home / "datasets" / ".staging").iterdir())
    assert [p.name.startswith("interrupted--") for p in staged] == [True]
    cleaned = run("dataset.clean_staging", older_than="0m")
    assert cleaned["removed"] == [staged[0].name]

    # No password anywhere; every file is a known state item; the repo is untouched.
    for path in home.rglob("*"):
        if path.is_file():
            assert PASSWORD.encode() not in path.read_bytes(), path
            relative = path.relative_to(home).as_posix()
            assert classify(relative) is not None, relative
    assert untracked() == before
