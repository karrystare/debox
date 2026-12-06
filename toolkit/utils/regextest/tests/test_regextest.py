from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

rt = load_util("regextest")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(rt, "DEFAULT_ENV", tmp_path / "none")


def test_groups_named_and_numbered(capsys):
    code, data, _ = run_util(rt, [r"(?<year>\d{4})-(\d{2})", "order 2026-12 shipped", "none"],
                             {}, capsys)  # fmt: skip
    assert code == 0, data["error"]
    first, second = data["result"]["results"]
    match = first["matches"][0]
    assert match["match"] == "2026-12" and match["span"] == [6, 13]
    assert match["groups"] == ["2026", "12"] and match["named"] == {"year": "2026"}
    assert second["matches"] == [] and data["result"]["matched"] == 1
    assert any("(?P<name>" in w for w in data["warnings"])


def test_all_sub_and_flags(capsys):
    code, data, _ = run_util(rt, ["a+", "AaA baa", "--all", "-i", "--sub", "_"], {}, capsys)
    entry = data["result"]["results"][0]
    assert [m["match"] for m in entry["matches"]] == ["AaA", "aa"]
    assert entry["replaced"] == "_ b_"


def test_matching_only_and_file(tmp_path, capsys):
    path = tmp_path / "log.txt"
    path.write_text("INFO ok\nERROR E42 boom\nERROR E7 bang\n", encoding="utf-8")
    code, data, _ = run_util(rt, [r"ERROR (?P<code>E\d+)", "--file", str(path), "--matching"],
                             {}, capsys)  # fmt: skip
    assert [r["line"] for r in data["result"]["results"]] == [2, 3]


def test_expect_fails_without_match(capsys):
    code, data, _ = run_util(rt, ["xyz", "abc", "--expect"], {}, capsys)
    assert code == 1 and data["error"]["code"] == "NO_MATCH"


def test_foreign_syntax_warned(capsys):
    code, data, _ = run_util(rt, [r"[[:digit:]]+\h", "1 2"], {}, capsys)
    assert any("POSIX" in w for w in data["warnings"]) and any("\\h" in w for w in data["warnings"])


def test_bad_pattern(capsys):
    code, data, _ = run_util(rt, ["(unclosed", "x"], {}, capsys)
    assert (
        code == 2
        and data["error"]["code"] == "BAD_PATTERN"
        and "position" in data["error"]["message"]
    )
