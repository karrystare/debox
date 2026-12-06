from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

tc = load_util("textclean")
MESSY = "﻿\n\n  Hello​  world \x07 \r\n\r\n\r\n  “quoted” — Đường  \n\n"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(tc, "DEFAULT_ENV", tmp_path / "none")


def messy_file(tmp_path):
    path = tmp_path / "in.txt"
    path.write_bytes(MESSY.encode("utf-8"))
    return str(path)


def test_default_clean_counts_what_it_removed(tmp_path, capsys):
    code, data, _ = run_util(tc, ["--file", messy_file(tmp_path)], {}, capsys)
    result = data["result"]
    assert code == 0
    assert result["output"] == "Hello  world\n\n\n“quoted” — Đường\n"
    assert result["removed"] == {"U+FEFF ZERO WIDTH NO-BREAK SPACE": 1,
                                 "U+200B ZERO WIDTH SPACE": 1, "U+0007 control": 1}  # fmt: skip
    assert any("removed 3 hidden characters" in w for w in data["warnings"])


def test_helpers_together(tmp_path, capsys):
    argv = ["--file", messy_file(tmp_path), "--squeeze", "--plain-punct", "--ascii",
            "--empty-lines", "collapse"]  # fmt: skip
    code, data, _ = run_util(tc, argv, {}, capsys)
    assert data["result"]["output"] == 'Hello world\n\n"quoted" - Duong\n'


@pytest.mark.parametrize(("how", "expected"), [
    ("both", "a\nb"), ("start", "a  \nb"), ("end", "  a\n\tb"), ("none", "  a  \n\tb"),
])  # fmt: skip
def test_trim_settings(how, expected, capsys):
    code, data, _ = run_util(tc, ["  a  \n\tb"], {"TEXTCLEAN_TRIM": how}, capsys)
    assert data["result"]["output"] == expected


@pytest.mark.parametrize(("how", "expected"), [
    ("keep", "\na\n\n\nb\n"), ("edges", "a\n\n\nb\n"), ("collapse", "a\n\nb\n"),
    ("remove", "a\nb\n"),
])  # fmt: skip
def test_empty_line_settings(how, expected, capsys):
    code, data, _ = run_util(tc, ["\na\n\n\nb\n", "--empty-lines", how, "--trim", "none"], {},
                             capsys)  # fmt: skip
    assert data["result"]["output"] == expected


def test_keep_switches(capsys):
    text = "a​b c\x01"
    code, data, _ = run_util(tc, [text, "--keep-invisible", "--keep-spaces", "--keep-controls"],
                             {}, capsys)  # fmt: skip
    assert data["result"]["output"] == text and data["result"]["removed"] == {}


def test_emoji_joiner_survives(capsys):
    family = "\U0001f468‍\U0001f469‍\U0001f467"
    assert run_util(tc, [family], {}, capsys)[1]["result"]["output"] == family


def test_nfkc_folds_full_width(capsys):
    code, data, _ = run_util(tc, ["ＡＢＣ１２３ ﬁ", "--normalize", "nfkc"], {}, capsys)
    assert data["result"]["output"] == "ABC123 fi"


@pytest.mark.parametrize(("case", "expected"), [
    ("snake", "order_id_total_amount"), ("kebab", "order-id-total-amount"),
    ("camel", "orderIdTotalAmount"), ("pascal", "OrderIdTotalAmount"),
    ("upper", "ORDERID TOTAL_AMOUNT"),
])  # fmt: skip
def test_cases(case, expected, capsys):
    code, data, _ = run_util(tc, ["orderId total_amount", "--case", case], {}, capsys)
    assert data["result"]["output"] == expected


def test_slug_sort_unique(capsys):
    code, data, _ = run_util(tc, ["Đường Hồ Chí Minh!"], {}, capsys)
    code, data, _ = run_util(tc, ["Đường Hồ Chí Minh!", "--slug"], {}, capsys)
    assert data["result"]["output"] == "duong-ho-chi-minh"
    code, data, _ = run_util(tc, ["bé\nAn\nbe\nAn\nạ", "--sort", "--unique"], {}, capsys)
    assert data["result"]["output"] == "An\nạ\nbe\nbé"


def test_reveal_changes_nothing(tmp_path, capsys):
    code, data, _ = run_util(tc, ["--file", messy_file(tmp_path), "--reveal"], {}, capsys)
    output = data["result"]["output"]
    assert "<U+FEFF>" in output and "<U+200B><U+00A0>" in output and "<U+000D>" in output
    assert "U+0007 control" in data["result"]["hidden"]


def test_output_file_and_force(tmp_path, capsys):
    out = tmp_path / "out.txt"
    assert run_util(tc, [" x ", "-o", str(out)], {}, capsys)[0] == 0
    assert out.read_text(encoding="utf-8") == "x"
    code, data, _ = run_util(tc, [" y ", "-o", str(out)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "EXISTS"


def test_other_encodings(tmp_path, capsys):
    path = tmp_path / "w.txt"
    path.write_bytes("café\n".encode("cp1252"))
    code, data, _ = run_util(tc, ["--file", str(path)], {}, capsys)
    assert code == 2 and "--encoding" in data["error"]["hint"]
    code, data, _ = run_util(tc, ["--file", str(path), "--encoding", "cp1252"], {}, capsys)
    assert data["result"]["output"] == "café\n"


def test_bad_setting(capsys):
    code, data, _ = run_util(tc, ["x"], {"TEXTCLEAN_TRIM": "sideways"}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_SETTING"


def test_no_input(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin.isatty", lambda: True, raising=False)
    assert run_util(tc, [], {}, capsys)[0] == 2
