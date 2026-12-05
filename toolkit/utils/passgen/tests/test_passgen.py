from __future__ import annotations

import re
import string

import pytest

from tool_harness import load_util, run_util

pg = load_util("passgen")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(pg, "DEFAULT_ENV", tmp_path / "none")


def test_password_has_every_class_and_the_length(capsys):
    code, data, _ = run_util(pg, ["--length", "16", "--count", "50"], {}, capsys)
    assert code == 0
    values = data["result"]["values"]
    assert len(values) == 50 and len(set(values)) == 50
    for value in values:
        assert len(value) == 16
        assert any(c.isupper() for c in value) and any(c.islower() for c in value)
        assert any(c.isdigit() for c in value) and any(c in pg.SYMBOLS for c in value)
    assert data["result"]["bits"] > 90


def test_no_symbols_and_readable(capsys):
    code, data, _ = run_util(pg, ["--no-symbols", "--readable", "--count", "50"], {}, capsys)
    assert code == 0
    for value in data["result"]["values"]:
        assert set(value) <= set(string.ascii_letters + string.digits) - pg.AMBIGUOUS


def test_custom_symbol_set_from_settings(capsys):
    code, data, _ = run_util(pg, ["--count", "20"], {"PASSGEN_SYMBOLS": "#!"}, capsys)
    assert code == 0
    for value in data["result"]["values"]:
        assert set(value) - set(string.ascii_letters + string.digits) <= {"#", "!"}


def test_passphrase_shape(capsys):
    code, data, _ = run_util(pg, ["--kind", "passphrase", "--words", "5", "--sep", "."], {}, capsys)
    assert code == 0
    (value,) = data["result"]["values"]
    parts = value.split(".")
    assert len(parts) == 6 and parts[-1].isdigit()
    assert sum(p[0].isupper() for p in parts[:-1]) == 1
    assert all(re.fullmatch(r"[a-zA-Z]{6}", p) for p in parts[:-1])


@pytest.mark.parametrize(
    ("argv", "pattern"),
    [
        (["--kind", "apikey", "--prefix", "etl_"], r"etl_[A-Za-z0-9]{40}"),
        (["--kind", "hex", "--length", "16"], r"[0-9a-f]{32}"),
        (["--kind", "base64url"], r"[A-Za-z0-9_-]{43}"),
    ],
)
def test_other_kinds(argv, pattern, capsys):
    code, data, _ = run_util(pg, argv, {}, capsys)
    assert code == 0
    assert re.fullmatch(pattern, data["result"]["values"][0])


def test_short_secret_warns(capsys):
    code, data, _ = run_util(pg, ["--length", "6"], {}, capsys)
    assert code == 0 and data["warnings"]


@pytest.mark.parametrize("argv", [["--length", "0"], ["--length", "2"], ["--count", "0"]])
def test_impossible_settings_exit_2(argv, capsys):
    code, data, _ = run_util(pg, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"
