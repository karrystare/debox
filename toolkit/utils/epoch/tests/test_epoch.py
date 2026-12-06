from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

ep = load_util("epoch")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(ep, "DEFAULT_ENV", tmp_path / "none")


@pytest.mark.parametrize(("raw", "unit"), [
    ("1767225600", "s"), ("1767225600000", "ms"), ("1767225600000000", "us"),
    ("1767225600000000000", "ns"),
])  # fmt: skip
def test_units_are_guessed(raw, unit, capsys):
    code, data, _ = run_util(ep, [raw, "--tz", "UTC"], {}, capsys)
    row = data["result"]["values"][0]
    assert code == 0 and row["read_as"] == f"epoch {unit}"
    assert row["utc"] == "2026-01-01T00:00:00Z" and row["epoch_s"] == 1767225600


def test_zone_and_iso_round_trip(capsys):
    code, data, _ = run_util(ep, ["2026-12-06T10:45:00+07:00", "1767225600.5"],
                             {"EPOCH_TZ": "Asia/Ho_Chi_Minh"}, capsys)  # fmt: skip
    first, second = data["result"]["values"]
    assert first["epoch_s"] == 1796528700 and first["utc"] == "2026-12-06T03:45:00Z"
    assert first["weekday"] == "Sunday" and first["zone"] == "Asia/Ho_Chi_Minh"
    assert second["epoch_ms"] == 1767225600500 and second["local"].endswith("+07:00")


def test_iso_without_offset_is_read_in_the_zone(capsys):
    code, data, _ = run_util(ep, ["2026-01-01 00:00", "--tz", "Asia/Ho_Chi_Minh"], {}, capsys)
    assert data["result"]["values"][0]["utc"] == "2025-12-31T17:00:00Z"


def test_unit_can_be_forced_and_now_works(capsys):
    code, data, _ = run_util(ep, ["1767225600", "--unit", "ms", "now"], {}, capsys)
    forced, now = data["result"]["values"]
    assert forced["utc"].startswith("1970-01-21") and now["read_as"] == "now"


@pytest.mark.parametrize(("argv", "error"), [
    (["yesterday"], "BAD_INPUT"), (["1", "--tz", "Mars/Base"], "BAD_ZONE"),
    (["1e30", "--unit", "s"], "BAD_INPUT"),
])  # fmt: skip
def test_bad_input(argv, error, capsys):
    code, data, _ = run_util(ep, argv, {}, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_nothing_given(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    assert run_util(ep, [], {}, capsys)[0] == 2
