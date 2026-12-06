from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

pytest.importorskip("segno")
qr = load_util("qr")


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(qr, "DEFAULT_ENV", tmp_path / "none")


def go(args, capsys, env=None):
    return run_util(qr, args, env or {}, capsys)


def test_url_to_png_and_svg(tmp_path, capsys):
    png, svg = tmp_path / "a.png", tmp_path / "a.svg"
    code, data, _ = go(["https://example.com/menu", "-o", str(png)], capsys)
    assert code == 0 and png.read_bytes()[:4] == b"\x89PNG"
    assert data["result"]["payload"] == "https://example.com/menu"
    code, _, _ = go(["hi", "-o", str(svg), "--error", "H"], capsys)
    assert code == 0 and b"<svg" in svg.read_bytes()


def test_wifi_payload_escapes_and_hides_password(tmp_path, capsys):
    password = "pw-" + "office;1"
    out = tmp_path / "w.png"
    code, data, raw = go(["--wifi", "Office:Guest", "-o", str(out)], capsys,
                         {"QR_WIFI_PASSWORD": password})  # fmt: skip
    assert code == 0 and "payload" not in data["result"]
    assert "office" not in str(data) and "office" not in raw
    assert qr.wifi_payload("Office:Guest", password, "WPA", True) == (
        "WIFI:T:WPA;S:Office\\:Guest;P:pw-office\;1;H:true;;"
    )


def test_open_wifi_needs_no_password(tmp_path, capsys):
    code, data, _ = go(["--wifi", "Cafe", "--security", "nopass", "-o", str(tmp_path / "c.png")],
                       capsys)  # fmt: skip
    assert code == 0 and data["result"]["payload"] == "WIFI:T:nopass;S:Cafe;;"


def test_short_wpa_password_warns(tmp_path, capsys):
    code, data, _ = go(["--wifi", "X", "-o", str(tmp_path / "x.png")], capsys,
                       {"QR_WIFI_PASSWORD": "short"})  # fmt: skip
    assert code == 0 and data["warnings"]


def test_contact_card(tmp_path, capsys):
    code, data, _ = go(["--contact", "--name", "Nguyễn Văn An", "--phone", "0901234567",
                        "--org", "A, B", "-o", str(tmp_path / "c.png")], capsys)  # fmt: skip
    card = data["result"]["payload"]
    assert code == 0 and "N:Nguyễn;Văn An;;;" in card and "ORG:A\\, B" in card
    assert card.startswith("BEGIN:VCARD\r\n") and card.endswith("END:VCARD")


def test_too_long(tmp_path, capsys):
    code, data, _ = go(["x" * 3000, "--error", "H", "-o", str(tmp_path / "l.png")], capsys)
    assert code == 2 and data["error"]["code"] == "TOO_LONG"


@pytest.mark.parametrize("args", [
    ["hello"], ["-o", "{tmp}/a.png"], ["hi", "-o", "{tmp}/a.gif"], ["--wifi", "", "--show"],
    ["--contact", "--show"], ["--wifi", "X", "--show"], ["hi", "-o", "{tmp}/taken.png"],
    ["hi", "--scale", "0", "--show"],
])  # fmt: skip
def test_bad_input(args, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(qr.sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(qr.getpass, "getpass", lambda prompt: "")
    (tmp_path / "taken.png").write_bytes(b"x")
    code, data, _ = go([a.format(tmp=tmp_path) for a in args], capsys)
    assert code == 2 and data["error"]["code"] == "BAD_INPUT"
    assert (tmp_path / "taken.png").read_bytes() == b"x"
