from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

rd = load_util("render")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(rd, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.chdir(tmp_path)


def write(path, text):
    path.write_text(text, encoding="utf-8")
    return str(path)


GRANT = "GRANT SELECT ON {{ schema }}.{{ table }} TO {{ user }};\n"


def test_values_file_and_set(tmp_path, capsys):
    template = write(tmp_path / "g.sql.j2", GRANT)
    values = write(tmp_path / "v.env", "schema=SALES\nuser=svc\n")
    code, data, _ = run_util(rd, [template, "--values", values, "--set", "table=ORDERS"], {},
                             capsys)  # fmt: skip
    assert code == 0 and data["result"]["output"] == "GRANT SELECT ON SALES.ORDERS TO svc;\n"


def test_csv_one_file_per_row(tmp_path, capsys):
    template = write(tmp_path / "g.sql.j2", GRANT)
    rows = write(tmp_path / "t.csv", "table,user\nA,u1\nB,u2\n")
    code, data, _ = run_util(rd, [template, "--csv", rows, "--name", "{{ table|lower }}.sql",
                                  "--set", "schema=S", "--out", "out"], {}, capsys)  # fmt: skip
    assert code == 0 and data["result"]["written"] == ["a.sql", "b.sql"]
    assert (tmp_path / "out" / "b.sql").read_text(
        encoding="utf-8"
    ) == "GRANT SELECT ON S.B TO u2;\n"


def test_missing_value_fails_and_writes_nothing(tmp_path, capsys):
    template = write(tmp_path / "g.sql.j2", GRANT)
    rows = write(tmp_path / "t.csv", "table,user\nA,u1\n")
    code, data, _ = run_util(rd, [template, "--csv", rows, "--name", "{{ table }}.sql"], {},
                             capsys)  # fmt: skip
    assert (
        code == 1
        and data["error"]["code"] == "MISSING_VALUE"
        and "schema" in data["error"]["message"]
    )
    assert not (tmp_path / "rendered").exists()


def test_names_cannot_leave_the_output_folder(tmp_path, capsys):
    template = write(tmp_path / "x.j2", "x")
    rows = write(tmp_path / "t.csv", "n\n../../evil\n")
    code, data, _ = run_util(rd, [template, "--csv", rows, "--name", "{{ n }}.txt"], {}, capsys)
    assert code == 3 and data["error"]["code"] == "OUTSIDE_OUTPUT"
    assert not (tmp_path.parent / "evil.txt").exists()


def test_sandbox_refuses_python_internals(tmp_path, capsys):
    template = write(tmp_path / "x.j2", "{{ ''.__class__.__mro__[1].__subclasses__() }}")
    code, data, _ = run_util(rd, [template], {}, capsys)
    assert code == 1 and data["error"]["code"] in ("UNSAFE", "MISSING_VALUE")


def test_existing_output_needs_force(tmp_path, capsys):
    template = write(tmp_path / "x.j2", "{{ a }}")
    out = tmp_path / "o.txt"
    out.write_text("old", encoding="utf-8")
    code, data, _ = run_util(rd, [template, "--set", "a=1", "-o", str(out)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"
    assert run_util(rd, [template, "--set", "a=1", "-o", str(out), "--force"], {}, capsys)[0] == 0
    assert out.read_text(encoding="utf-8") == "1"


def test_duplicate_names_refused(tmp_path, capsys):
    template = write(tmp_path / "x.j2", "{{ a }}")
    rows = write(tmp_path / "t.csv", "a\n1\n1\n")
    code, data, _ = run_util(rd, [template, "--csv", rows, "--name", "{{ a }}"], {}, capsys)
    assert code == 2 and "same file name" in data["error"]["message"]


@pytest.mark.parametrize("argv", [[], ["missing.j2"], ["SELF", "--csv", "t.csv"],
                                  ["SELF", "--set", "novalue"]])  # fmt: skip
def test_bad_input(tmp_path, argv, capsys):
    template = write(tmp_path / "x.j2", "{% if %}")
    argv = [template if a == "SELF" else a for a in argv]
    code, data, _ = run_util(rd, argv, {}, capsys)
    assert code == 2


def test_syntax_error_names_the_line(tmp_path, capsys):
    template = write(tmp_path / "x.j2", "ok\n{% if %}\n")
    code, data, _ = run_util(rd, [template], {}, capsys)
    assert data["error"]["code"] == "TEMPLATE_ERROR" and "line 2" in data["error"]["message"]
