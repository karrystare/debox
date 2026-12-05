from __future__ import annotations

import json
import sqlite3

import pytest

from tool_harness import load_script

sq = load_script("sqlite")


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.setattr(sq, "DEFAULT_ENV", tmp_path / "none")
    path = tmp_path / "demo.db"
    conn = sqlite3.connect(path)
    conn.execute("create table t(a)")
    conn.commit()
    conn.close()
    return path


def _run(argv, env, capsys):
    code = sq.main(["--json", *argv], environ=env)
    return code, json.loads(capsys.readouterr().out)


def test_sqlite_ok_read_only_and_file_untouched(db, capsys):
    before = db.stat().st_mtime_ns
    code, data = _run(["--all"], {"SQLITE_PATH": str(db)}, capsys)
    assert code == 0 and data["steps"][-1]["detail"] == "1 tables"
    names = {i["name"]: i for i in data["info"] + data["permissions"]}
    assert names["page_size"]["status"] == "ok" and names["query_only"]["value"] is True
    assert db.stat().st_mtime_ns == before


@pytest.mark.parametrize(
    ("env", "code"),
    [
        ({}, "MISSING_SETTING"),
        ({"SQLITE_PATH": "<path/to/file.db>"}, "PLACEHOLDER_SETTING"),
        ({"SQLITE_PATH": "/no/such/file.db"}, "FILE_NOT_FOUND"),
        ({"SQLITE_TIMEOUT": "0"}, "BAD_SETTING"),
    ],
)
def test_sqlite_settings_errors_exit_2(db, env, code, capsys):
    env = {"SQLITE_PATH": str(db), **env} if "SQLITE_TIMEOUT" in env else env
    exit_code, data = _run([], env, capsys)
    assert exit_code == 2 and data["error"]["code"] == code


def test_sqlite_folder_and_non_database(db, tmp_path, capsys):
    assert _run([], {"SQLITE_PATH": str(tmp_path)}, capsys)[1]["error"]["code"] == "NOT_A_FILE"
    bad = tmp_path / "bad.db"
    bad.write_text("hello, not sqlite")
    code, data = _run([], {"SQLITE_PATH": str(bad)}, capsys)
    assert code == 2 and data["error"]["code"] == "NOT_A_DATABASE"


@pytest.mark.parametrize(
    ("text", "code", "exit_code"),
    [
        ("database is locked", "LOCKED", 1),
        ("file is not a database", "NOT_A_DATABASE", 2),
        ("unable to open database file", "CANNOT_OPEN", 2),
        ("disk I/O error", "IO_ERROR", 1),
    ],
)
def test_sqlite_rules(db, text, code, exit_code, capsys):
    class Driver:
        sqlite_version = "3"

        @staticmethod
        def connect(*a, **k):
            raise sqlite3.OperationalError(text)

    exit_ = sq.main(["--json"], driver=Driver, environ={"SQLITE_PATH": str(db)})
    data = json.loads(capsys.readouterr().out)
    assert (exit_, data["error"]["code"]) == (exit_code, code)
