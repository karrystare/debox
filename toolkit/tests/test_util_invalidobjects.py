from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

io = load_util("invalidobjects")

OBJECTS = [("PACKAGE BODY", "PKG_BILLING"), ("VIEW", "V_ORDERS"), ("TYPE", "T_ADDR"),
           ("JAVA CLASS", "Foo")]  # fmt: skip
ERRORS = [("VIEW", "V_ORDERS", 0, 0, "ORA-00942: table or view does not exist"),
          ("PACKAGE BODY", "PKG_BILLING", 12, 5, "PLS-00201: identifier 'X' must be declared"),
          ("PROCEDURE", "OTHER", 1, 1, "not invalid any more")]  # fmt: skip


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(io, "DEFAULT_ENV", tmp_path / "none")


class FakeCon:
    def __init__(self, objects):
        self.objects, self.log = objects, []

    def cursor(self):
        con = self

        class Cur:
            def execute(self, sql, params=None):
                con.log.append((sql, params))
                self.rows = (con.objects if "all_objects" in sql else
                             ERRORS if "all_errors" in sql else [("APP",)])  # fmt: skip

            def fetchall(self):
                return self.rows

            def close(self):
                pass

        return Cur()

    def close(self):
        pass


def install(monkeypatch, objects):
    con = FakeCon(objects)
    monkeypatch.setattr(io, "connect", lambda target, timeout: con)
    return con


ENV = {"INVALIDOBJECTS_URL": "oracle://app@db:1521/svc", "INVALIDOBJECTS_PASSWORD": "s3cr3t-pw"}


def test_lists_errors_and_writes_script(monkeypatch, tmp_path, capsys):
    con = install(monkeypatch, OBJECTS)
    out = tmp_path / "recompile.sql"
    code, data, text = run_util(io, ["--schema", "app", "--out", str(out)], ENV, capsys)
    assert code == 1 and data["error"]["code"] == "INVALID_FOUND"
    by = {o["name"]: o for o in data["result"]["invalid"]}
    assert by["PKG_BILLING"]["errors"] == [
        {"line": 12, "column": 5, "text": "PLS-00201: identifier 'X' must be declared"}
    ]
    assert con.log[0][1] == ("APP",)
    lines = [ln for ln in out.read_text(encoding="utf-8").splitlines() if ln.startswith("ALTER")]
    assert lines == ['ALTER TYPE "APP"."T_ADDR" COMPILE;',
                     'ALTER PACKAGE "APP"."PKG_BILLING" COMPILE BODY;',
                     'ALTER VIEW "APP"."V_ORDERS" COMPILE;']  # fmt: skip
    assert "-- JAVA CLASS APP.Foo" in out.read_text(encoding="utf-8")
    assert "s3cr3t-pw" not in text + str(data)


def test_clean_schema_exits_0(monkeypatch, capsys):
    install(monkeypatch, [])
    code, data, _ = run_util(io, [], ENV, capsys)
    assert code == 0 and data["result"]["schema"] == "APP" and data["result"]["invalid"] == []


def test_existing_script_needs_force(monkeypatch, tmp_path, capsys):
    install(monkeypatch, OBJECTS)
    out = tmp_path / "r.sql"
    out.write_text("keep", encoding="utf-8")
    code, data, _ = run_util(io, ["--out", str(out)], ENV, capsys)
    assert code == 2 and data["error"]["code"] == "OUTPUT_EXISTS"
    assert run_util(io, ["--out", str(out), "--force"], ENV, capsys)[0] == 1


def test_other_engines_unsupported(tmp_path, capsys):
    environ = {"INVALIDOBJECTS_URL": "postgresql://u@h/db"}
    code, data, _ = run_util(io, [], environ, capsys)
    assert code == 2 and data["error"]["code"] == "UNSUPPORTED"
    assert run_util(io, [], {}, capsys)[1]["error"]["code"] == "MISSING_SETTING"


@pytest.mark.parametrize(
    ("owner", "kind", "name", "line"),
    [("PUBLIC", "SYNONYM", "S", 'ALTER PUBLIC SYNONYM "S" COMPILE;'),
     ("APP", "TYPE BODY", "T", 'ALTER TYPE "APP"."T" COMPILE BODY;'),
     ("APP", "MATERIALIZED VIEW", "MV", 'ALTER MATERIALIZED VIEW "APP"."MV" COMPILE;')],
)  # fmt: skip
def test_recompile_lines(owner, kind, name, line):
    assert io.recompile_line(owner, kind, name) == line
