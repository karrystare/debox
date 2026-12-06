"""The utilities' shared block (template/kit_util.py)."""

from __future__ import annotations

import json
import threading
import time

import pytest

from tool_harness import load_util_template

ku = load_util_template()


def _run(work, argv=(), environ=None, shape="oneshot", **kw):
    return ku.run("demo", work, argv=list(argv), environ=dict(environ or {}), shape=shape, **kw)


@pytest.mark.parametrize(
    "raw,ports",
    [("80", [80]), ("80, 8080-8082", [80, 8080, 8081, 8082]), ("22,22", [22])],
)
def test_parse_ports(raw, ports):
    assert ku.parse_ports(raw) == ports


@pytest.mark.parametrize("raw", ["0", "70000", "9-3", "http", "1-5000"])
def test_bad_ports_exit_2(raw):
    with pytest.raises(ku.UtilError) as e:
        ku.parse_ports(raw)
    assert e.value.exit_code == 2 and e.value.code == "BAD_SETTING"


def test_placeholder_setting_exits_2(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")

    def work(ctx):
        ctx.env.get("DEMO_HOST")

    assert _run(work, environ={"DEMO_HOST": "<host>"}) == 2
    assert "PLACEHOLDER_SETTING" in capsys.readouterr().err


def test_json_report_shape(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")

    def work(ctx):
        ctx.report.result["answer"] = 42
        ctx.report.warn("careful")

    assert _run(work, ["--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["schema"] == "kit-utility-report" and data["schema_version"] == 1
    assert {
        "tool",
        "build",
        "kind",
        "shape",
        "ok",
        "exit_code",
        "result",
        "warnings",
        "error",
        "duration_ms",
    } <= set(data)
    assert data["kind"] == "utility" and data["result"] == {"answer": 42}
    assert data["warnings"] == ["careful"]


def test_secrets_are_scrubbed_everywhere(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")

    def work(ctx):
        secret = ctx.env.secret("DEMO_PASSWORD")
        ctx.report.say(f"line {secret}")
        ctx.report.result["v"] = f"x{secret}x"
        ctx.report.warn(f"w {secret}")
        raise ku.UtilError("BAD", 1, f"m {secret}", f"h {secret}")

    assert _run(work, environ={"DEMO_PASSWORD": "hunter22"}) == 1
    out, err = capsys.readouterr()
    assert "hunter22" not in out + err and "***" in out
    assert _run(work, ["--json"], environ={"DEMO_PASSWORD": "hunter22"}) == 1
    out, err = capsys.readouterr()
    assert "hunter22" not in out + err


def test_unexpected_exception_reports_type_only(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")

    def work(ctx):
        raise ValueError("secret detail")

    assert _run(work) == 1
    err = capsys.readouterr().err
    assert "UNEXPECTED: ValueError" in err and "secret detail" not in err


def test_version_and_help(capsys):
    assert _run(lambda ctx: None, ["--version"]) == 0
    assert "not fetched with kit" in capsys.readouterr().out
    assert _run(lambda ctx: None, ["--help"]) == 0
    assert _run(lambda ctx: None, ["--nope"]) == 2


def test_server_has_duration_and_serve_stops():
    started = time.monotonic()
    assert ku.serve(ku.Report(), 0.2) == "duration"
    assert 0.15 < time.monotonic() - started < 2
    stop = threading.Event()
    threading.Timer(0.1, stop.set).start()
    assert ku.serve(ku.Report(), None, stop) == "stopped"


def test_server_events_are_json_lines(capsys, monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")

    def work(ctx):
        ctx.report.event("connect", "from 1.2.3.4", peer="1.2.3.4")
        ctx.report.result["connections"] = 1

    assert _run(work, ["--json", "--duration", "1"], shape="server") == 0
    lines = capsys.readouterr().out.splitlines()
    assert json.loads(lines[0])["event"] == "connect"
    assert json.loads(lines[-1])["result"] == {"connections": 1}


def test_env_file_and_relative_paths(tmp_path, monkeypatch):
    env_file = tmp_path / "x.env"
    env_file.write_text('DEMO_DIR="out dir" # comment\nDEMO_N=5\n')
    seen = {}

    def work(ctx):
        seen["dir"] = ctx.env.path("DEMO_DIR")
        seen["n"] = ctx.env.integer("DEMO_N", 1)

    assert _run(work, ["--env", str(env_file)]) == 0
    assert seen["dir"] == ku.SCRIPT_DIR / "out dir" and seen["n"] == 5
    assert _run(work, ["--env", str(tmp_path / "missing.env")]) == 2


def test_options_between_optional_positionals(capsys, monkeypatch, tmp_path):
    # Python 3.12.3's parse_args leaves the second "?" positional unmatched after an option.
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")
    seen = {}

    def add(parser):
        parser.add_argument("kind", nargs="?")
        parser.add_argument("text", nargs="?")
        parser.add_argument("-d", action="store_true")

    def work(ctx):
        seen.update(vars(ctx.args))

    code = _run(work, ["--json", "hex", "-d", "41"], add_arguments=add)
    assert code == 0 and (seen["kind"], seen["text"], seen["d"]) == ("hex", "41", True)


def test_remainder_still_parses(monkeypatch, tmp_path):
    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")
    seen = {}

    def add(parser):
        parser.add_argument("command", nargs="...")

    def work(ctx):
        seen["command"] = ctx.args.command

    assert _run(work, ["--", "echo", "-n", "x"], add_arguments=add) == 0
    assert seen["command"][-3:] == ["echo", "-n", "x"]


def test_non_utf8_stdout_still_prints_vietnamese(monkeypatch, tmp_path):
    """A redirected stdout on Windows is cp1252; help and output in Vietnamese must not crash."""
    import io

    monkeypatch.setattr(ku, "DEFAULT_ENV", tmp_path / "none")
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(ku.sys, "stdout", stream)

    def work(ctx):
        ctx.report.say("Một triệu đồng")

    def add(parser):
        parser.add_argument("--unit", help="đơn vị, mặc định đồng")

    assert ku.run("tiền", work, argv=["--help"], environ={}, shape="oneshot",
                  add_arguments=add) == 0  # fmt: skip
    assert _run(work) == 0
    ku.sys.stdout.flush()
    text = raw.getvalue().decode("utf-8")
    assert "mặc định đồng" in text and "Một triệu đồng" in text
