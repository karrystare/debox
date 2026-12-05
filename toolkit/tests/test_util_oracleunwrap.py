from __future__ import annotations

import base64
import hashlib
import json
import zlib

import pytest

from tool_harness import FakeConnection, load_util

uw = load_util("oracleunwrap")
INVERSE = bytes(uw.TABLE.index(b) for b in range(256))
SOURCE = (
    "PACKAGE BODY demo_pkg IS\n"
    "  PROCEDURE hello IS BEGIN dbms_output.put_line('xin chào'); END;\n"
    "END demo_pkg;"
)


def wrap(source: str, header: str = "create or replace package body demo_pkg wrapped") -> str:
    """What Oracle's wrap produces (10g+), built with the inverse table."""
    compressed = zlib.compress(source.encode("utf-8") + b"\0")
    payload = hashlib.sha1(compressed).digest() + bytes(INVERSE[b] for b in compressed)
    text = base64.b64encode(payload).decode()
    body = "\n".join(text[i : i + 72] for i in range(0, len(text), 72))
    return (
        f"{header} \na000000\n1f\n" + "abcd\n" * 15 + "b\n"
        f"{len(source):x} {len(text):x}\n{body}\n\n/\n"
    )


def test_table_is_a_permutation_with_the_published_start():
    assert len(uw.TABLE) == 256 and len(set(uw.TABLE)) == 256
    assert uw.TABLE[:4] == bytes([0x3D, 0x65, 0x85, 0xB3])


def test_round_trip_writes_runnable_script(tmp_path, capsys):
    path = tmp_path / "demo.plb"
    path.write_text(wrap(SOURCE), encoding="utf-8")
    assert uw.main(["--json", str(path)], {}) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["result"]["unwrapped"] == 1
    out = (tmp_path / "demo.sql").read_text(encoding="utf-8")
    assert out.startswith("CREATE OR REPLACE PACKAGE BODY demo_pkg IS")
    assert "xin chào" in out and out.endswith("END demo_pkg;\n/\n")
    assert data["result"]["objects"][0]["kind"] == "PACKAGE BODY"
    assert data["result"]["objects"][0]["name"] == "demo_pkg"


def test_crlf_and_several_units_in_one_file(tmp_path, capsys):
    text = wrap("PROCEDURE a IS BEGIN NULL; END;", "create or replace procedure scott.a wrapped")
    text += wrap("FUNCTION b RETURN NUMBER IS BEGIN RETURN 1; END;", "CREATE FUNCTION b wrapped")
    path = tmp_path / "all.sql"
    path.write_bytes(text.replace("\n", "\r\n").encode())
    out_dir = tmp_path / "out"
    assert uw.main(["--json", str(path), "--out", str(out_dir)], {}) == 0
    names = sorted(p.name for p in out_dir.iterdir())
    assert names == ["b.function.sql", "scott.a.procedure.sql"]


def test_plain_file_is_not_wrapped(tmp_path, capsys):
    path = tmp_path / "plain.sql"
    path.write_text("create or replace procedure p is begin null; end;\n/\n")
    assert uw.main(["--json", str(path)], {}) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["error"]["code"] == "NOT_WRAPPED"


def test_old_9i_format_is_reported(tmp_path, capsys):
    path = tmp_path / "old.plb"
    path.write_text("create or replace procedure p wrapped\na000000\n1\nabcd\n0\n3\n7\n9200000\n")
    assert uw.main(["--json", str(path)], {}) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "OLD_FORMAT"


def test_corrupt_payload(tmp_path, capsys):
    text = wrap(SOURCE)
    lines = text.splitlines()
    lines[20] = "A" * len(lines[20])  # damage the compressed data, keep valid base64
    path = tmp_path / "bad.plb"
    path.write_text("\n".join(lines) + "\n")
    assert uw.main(["--json", str(path)], {}) == 1
    assert json.loads(capsys.readouterr().out)["error"]["code"] == "CORRUPT"


def test_binary_junk_does_not_crash(tmp_path, capsys):
    path = tmp_path / "junk.plb"
    path.write_bytes(bytes(range(256)) * 10)
    assert uw.main(["--json", str(path)], {}) == 1


def test_existing_output_needs_force(tmp_path, capsys):
    path = tmp_path / "demo.plb"
    path.write_text(wrap(SOURCE))
    (tmp_path / "demo.sql").write_text("keep me")
    assert uw.main([str(path)], {}) == 1
    assert (tmp_path / "demo.sql").read_text() == "keep me"
    assert uw.main([str(path), "--force"], {}) == 0
    assert "demo_pkg" in (tmp_path / "demo.sql").read_text()


def test_stdout_mode_writes_nothing(tmp_path, capsys):
    path = tmp_path / "demo.plb"
    path.write_text(wrap(SOURCE))
    assert uw.main([str(path), "--stdout"], {}) == 0
    assert "PACKAGE BODY demo_pkg" in capsys.readouterr().out
    assert sorted(p.name for p in tmp_path.iterdir()) == ["demo.plb"]


def test_no_input_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")
    assert uw.main([], {}) == 2
    assert "MISSING_INPUT" in capsys.readouterr().err


class Driver:
    def __init__(self, answers, error=None):
        self.answers, self.error, self.calls = answers, error, []

    def connect(self, **kwargs):
        self.calls.append(kwargs)
        if self.error:
            raise self.error
        return FakeConnection(self.answers)


def _db_env(tmp_path, objects="SCOTT.DEMO_PKG"):
    return {
        "UNWRAP_DSN": "db:1521/free",
        "UNWRAP_USER": "scott",
        "UNWRAP_PASSWORD": "Tiger#Secret1",
        "UNWRAP_OBJECTS": objects,
        "UNWRAP_OUT": str(tmp_path),
    }


def test_db_mode_reads_all_source(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")
    lines = wrap(SOURCE, "package body demo_pkg wrapped").splitlines(keepends=True)
    driver = Driver({"from all_source": [("PACKAGE BODY", line) for line in lines]})
    code = uw.main(["--json", "--db"], _db_env(tmp_path), driver=driver)
    out = capsys.readouterr().out
    assert code == 0, out
    assert (tmp_path / "SCOTT.DEMO_PKG.package_body.sql").is_file()
    assert "Tiger#Secret1" not in out


def test_db_mode_login_failure_is_exit_3(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")
    driver = Driver({}, error=RuntimeError("ORA-01017: invalid username/password Tiger#Secret1"))
    code = uw.main(["--json", "--db"], _db_env(tmp_path), driver=driver)
    out, err = capsys.readouterr()
    assert code == 3 and json.loads(out)["error"]["code"] == "LOGIN_FAILED"
    assert "Tiger#Secret1" not in out + err


def test_db_mode_missing_object(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")
    code = uw.main(["--json", "--db"], _db_env(tmp_path), driver=Driver({"from all_source": []}))
    assert code == 1 and json.loads(capsys.readouterr().out)["error"]["code"] == "NOT_FOUND"


@pytest.mark.parametrize("objects", ["DEMO", "a.b.c"])
def test_bad_object_names_exit_2(objects, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(uw, "DEFAULT_ENV", tmp_path / "none")
    assert uw.main(["--db"], _db_env(tmp_path, objects), driver=Driver({})) == 2


def test_self_test(capsys):
    assert uw.main(["--self-test"], {}) == 0
