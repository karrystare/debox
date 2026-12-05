"""kit list filters, several fetches, verify, cache, doctor, README files and the build stamp."""

from __future__ import annotations

import json
import tomllib
import zipfile

import pytest

from debox_kit import api
from debox_kit.cli import main
from debox_kit.errors import InvalidInput
from tool_harness import load_script


def _fetch(make_tool, tmp_path, **files):
    tool = make_tool(files=files or None)
    out = tmp_path / "dist"
    api.fetch_tool(tool.name, tools_dir=tool.parent, out_dir=out)
    return tool, out / f"{tool.name}-slim.zip"


def test_list_filters_by_tag_and_engine(make_tool, tmp_path):
    make_tool("a", kit={"tags": ["database", "sql"], "engine": "pg"})
    make_tool("b", kit={"tags": ["messaging"], "engine": "kafka"})
    tools_dir = tmp_path / "tools"
    names = lambda **kw: [t["name"] for t in api.list_tools(tools_dir=tools_dir, **kw)["tools"]]  # noqa: E731
    assert names(tag="SQL") == ["a"] and names(engine="kafka") == ["b"] and names() == ["a", "b"]


def test_readme_ships_and_shows(make_tool, tmp_path):
    tool, path = _fetch(make_tool, tmp_path, **{"README.md": "# Demo\n"})
    with zipfile.ZipFile(path) as z:
        assert "demo/README.md" in z.namelist()
    data = api.show_tool("demo", tools_dir=tool.parent, file="README.md")
    assert data["content"] == "# Demo\n" and "README.md" in data["files"]


def test_zip_has_sha256_file_and_build_stamp(make_tool, tmp_path):
    _, path = _fetch(make_tool, tmp_path)
    sums = path.with_name(path.name + ".sha256").read_text().split()
    from debox_kit.bundle import sha256_file

    assert sums == [sha256_file(path), path.name]
    with zipfile.ZipFile(path) as z:
        meta = tomllib.loads(z.read("demo/pyproject.toml").decode())
    assert meta["tool"]["kit"]["build"]["mode"] == "slim"
    assert meta["tool"]["kit"]["script"] == "demo.py"  # the original table is intact


def test_bom_cannot_hide_a_real_value(make_tool, tmp_path):
    tool = make_tool()
    (tool / ".env").write_bytes("﻿DEMO_VALUE=real-secret\n".encode())
    with pytest.raises(InvalidInput) as err:
        api.fetch_tool("demo", tools_dir=tool.parent, out_dir=tmp_path / "d")
    assert err.value.code == "ENV_NOT_PLACEHOLDER"


def test_unreadable_env_line_is_refused(make_tool, tmp_path):
    tool = make_tool()
    (tool / ".env").write_text("DEMO_VALUE=<value>\npassword: hunter2\n")
    with pytest.raises(InvalidInput) as err:
        api.fetch_tool("demo", tools_dir=tool.parent, out_dir=tmp_path / "d")
    assert err.value.code == "ENV_NOT_UNDERSTOOD" and "2" in err.value.message


def test_fetch_several_and_all(make_tool, tmp_path, capsys):
    make_tool("a")
    make_tool("b")
    tools = str(tmp_path / "tools")
    out = str(tmp_path / "out")
    assert main(["--tools-dir", tools, "fetch", "a", "nope", "--out", out]) == 1
    captured = capsys.readouterr()
    assert "1 written, 1 failed" in captured.out and "UNKNOWN_TOOL" in captured.err
    assert main(["--json", "--tools-dir", tools, "fetch", "--all", "--out", out, "--force"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert sorted(r["tool"] for r in data["results"]) == ["a", "b"] and data["errors"] == []


def test_verify_ok_then_stale_then_tampered(make_tool, tmp_path):
    tool, path = _fetch(make_tool, tmp_path)
    data = api.verify_zip(path, tools_dir=tool.parent)
    assert data["ok"] and data["checksum_ok"] is True and data["stale"] is False
    (tool / "demo.py").write_text("print('changed')\n")
    data = api.verify_zip(path, tools_dir=tool.parent)
    assert not data["ok"] and data["stale"] and data["changed_files"] == ["demo.py"]
    with zipfile.ZipFile(path, "a") as z:
        z.writestr("demo/extra.txt", "x")
    assert api.verify_zip(path, tools_dir=tool.parent)["checksum_ok"] is False


def test_verify_flags_real_values_and_foreign_zips(tmp_path):
    path = tmp_path / "x.zip"
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("t/.env", "T_PASSWORD=hunter2\n")
        z.comment = b"kit:t mode=slim target=- commit=- dirty=false kit=0.1.0"
    data = api.verify_zip(path, tools_dir=tmp_path)
    assert not data["ok"] and "T_PASSWORD" in data["problems"][0]
    other = tmp_path / "other.zip"
    with zipfile.ZipFile(other, "w") as z:
        z.writestr("a.txt", "a")
    with pytest.raises(InvalidInput):
        api.verify_zip(other)


def test_verify_cli_exit_codes(make_tool, tmp_path, capsys):
    tool, path = _fetch(make_tool, tmp_path)
    assert main(["--tools-dir", str(tool.parent), "verify", str(path)]) == 0
    assert "same as the source" in capsys.readouterr().out
    (tool / "demo.py").write_text("print('changed')\n")
    assert main(["--tools-dir", str(tool.parent), "verify", str(path)]) == 1


def test_cache_list_and_clean(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DEBOX_KIT_CACHE", str(tmp_path))
    (tmp_path / "wheels" / "x").mkdir(parents=True)
    (tmp_path / "wheels" / "x" / "a.whl").write_bytes(b"12345")
    info = api.cache_info()
    assert info["bytes"] == 5 and [p for p in info["parts"] if p["name"] == "wheels"][0][
        "entries"
    ] == ["x"]
    assert main(["cache", "clean", "--what", "wheels"]) == 0
    assert "removed wheels" in capsys.readouterr().out
    assert not (tmp_path / "wheels").exists()
    with pytest.raises(InvalidInput):
        api.cache_clean("everything")


def test_doctor_offline(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("DEBOX_KIT_CACHE", str(tmp_path / "cache"))
    monkeypatch.setenv("HTTPS_PROXY", "http://u:pw123@proxy:3128")
    data = api.doctor(network=False)
    names = {c["name"]: c for c in data["checks"]}
    assert {"uv", "git", "cache", "proxy", "tools"} <= set(names)
    assert names["cache"]["status"] == "ok" and "pw123" not in names["proxy"]["detail"]
    main(["doctor", "--offline"])
    assert "[ok] cache" in capsys.readouterr().out


def test_self_test_imports_only_the_drivers_the_check_uses(capsys):
    sqlite = load_script("sqlite")
    assert sqlite._driver_imports(set()) == ["sqlite3"]
    httpapi = load_script("httpapi")
    used = httpapi._driver_imports({"requests", "requests_ntlm", "botocore"})
    assert "requests" in used and "botocore.session" in used
    assert "requests_gssapi" not in used  # optional, installed with --with
    assert sqlite.main(["--self-test"], environ={}) == 0
    assert "sqlite3 loads" in capsys.readouterr().out
