from __future__ import annotations

import json
import socket

import pytest

from tool_harness import load_template, no_network

kc = load_template()


def test_load_env_quoted_value_then_comment(tmp_path):
    p = tmp_path / ".env"
    p.write_text('A="a #b" # note\nB=\'x y\'#c\nC=plain # note\nD="unterminated\nE=v#notcomment\n')
    env: dict[str, str] = {}
    kc.load_env(p, env)
    assert env == {"A": "a #b", "B": "x y", "C": "plain", "D": '"unterminated', "E": "v#notcomment"}


def test_load_env_real_environment_wins_and_later_lines_override(tmp_path):
    p = tmp_path / ".env"
    p.write_text("A=1\nB=2\nB=3\nexport C=4\n")
    env = {"A": "x"}
    kc.load_env(p, env)
    assert env == {"A": "x", "B": "3", "C": "4"}


def test_env_placeholder_exit_2():
    with pytest.raises(kc.CheckError) as err:
        kc.Env({"X_HOST": "<host>"}).get("X_HOST")
    assert err.value.exit_code == 2 and "X_HOST" in err.value.message


def test_env_secret_placeholder_and_scrub_list():
    env = kc.Env({"P": " s3cret "})
    assert env.secret("P") == " s3cret " and env.secrets == [" s3cret "]
    with pytest.raises(kc.CheckError):
        kc.Env({"P": "<password>"}).secret("P")


def test_env_require_lists_all_missing():
    with pytest.raises(kc.CheckError) as err:
        kc.Env({"A": "1"}).require("A", "B", "C")
    assert err.value.message == "Missing settings: B, C."


@pytest.mark.parametrize(
    ("method", "args", "raw"),
    [
        ("port", (5432,), "70000"),
        ("port", (5432,), "abc"),
        ("seconds", (10.0,), "-1"),
        ("seconds", (10.0,), "x"),
        ("choice", (("a", "b"), "a"), "c"),
    ],
)
def test_env_typed_errors(method, args, raw):
    with pytest.raises(kc.CheckError) as err:
        getattr(kc.Env({"K": raw}), method)("K", *args)
    assert err.value.exit_code == 2


def test_env_typed_defaults_and_flag():
    env = kc.Env({"F": "yes", "C": "B"})
    assert env.port("P", 1) == 1 and env.seconds("S", 2.0) == 2.0
    assert env.flag("F") and not env.flag("G") and env.choice("C", ("a", "b"), "a") == "b"


def test_env_path_relative_to_script_and_must_exist(tmp_path):
    with pytest.raises(kc.CheckError) as err:
        kc.Env({"F": "missing.pem"}).path("F")
    assert err.value.code == "FILE_NOT_FOUND"
    (tmp_path / "ca.pem").write_text("x")
    assert kc.Env({"F": str(tmp_path / "ca.pem")}).path("F") == str(tmp_path / "ca.pem")
    assert kc.Env({"F": "x.pem"}).path("F", must_exist=False) == str(kc.SCRIPT_DIR / "x.pem")


def test_parse_endpoints():
    assert kc.parse_endpoints("a:1, b ,[::1]:3,[fe80::1]", 5432) == [
        ("a", 1),
        ("b", 5432),
        ("::1", 3),
        ("fe80::1", 5432),
    ]
    with pytest.raises(kc.CheckError):
        kc.parse_endpoints("a:99999", 1)
    with pytest.raises(kc.CheckError):
        kc.parse_endpoints(" , ", 1)


def test_check_tcp_any_endpoint(monkeypatch):
    class Sock:
        def close(self):
            pass

    def connect(address, timeout):
        if address[0] == "dead":
            raise ConnectionRefusedError
        return Sock()

    monkeypatch.setattr(socket, "create_connection", connect)
    report = kc.Report()
    kc.check_tcp([("dead", 1), ("live", 2)], 1.0, report)
    assert report.steps[0]["detail"] == "live:2 reachable"
    assert report.warnings == ["dead:1 is not reachable (ConnectionRefusedError)."]


def test_check_tcp_none_exit_1(monkeypatch):
    def connect(address, timeout):
        raise TimeoutError

    monkeypatch.setattr(socket, "create_connection", connect)
    with pytest.raises(kc.CheckError) as err:
        kc.check_tcp([("a", 1), ("b", 2)], 1.0, kc.Report())
    assert err.value.exit_code == 1 and err.value.code == "TCP_TIMEOUT"
    assert "a:1: no answer; b:2: no answer" in err.value.message


def test_classify_scrubs_secrets():
    exc = RuntimeError("failed for postgres://u:p%40ss@h/db and p@ss")
    err = kc.classify_error(exc, (), ["p@ss"])
    assert "p@ss" not in err.message and "p%40ss" not in err.message and "***" in err.message


def test_classify_short_secret_not_scrubbed():
    assert "ab" in kc.classify_error(RuntimeError("ab"), (), ["ab"]).message


def test_classify_tool_rules_before_common():
    rules = (("28P01", "AUTH", 3, "Wrong password.", "Check X_PASSWORD."),)
    err = kc.classify_error(RuntimeError("FATAL 28P01 timed out"), rules, [])
    assert (err.code, err.exit_code, err.hint) == ("AUTH", 3, "Check X_PASSWORD.")


@pytest.mark.parametrize(
    ("exc", "code", "exit_code"),
    [
        (ConnectionRefusedError("[Errno 111] Connection refused"), "TCP_REFUSED", 1),
        (socket.gaierror("Name or service not known"), "DNS_FAILED", 1),
        (OSError("[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"), "TLS_CERT", 2),
        (TimeoutError("timed out"), "TIMEOUT", 1),
    ],
)
def test_classify_common_network_rules(exc, code, exit_code):
    err = kc.classify_error(exc, (), [])
    assert (err.code, err.exit_code) == (code, exit_code)


def test_classify_unknown_keeps_type_and_first_line():
    err = kc.classify_error(ValueError("first\nsecond"), (), [])
    assert (err.code, err.message) == ("UNEXPECTED", "ValueError: first")


def test_probe_denied_is_not_visible_and_errors_are_kept():
    items: list = []
    kc.probe(items, "a", lambda: 1)
    kc.probe(
        items,
        "b",
        lambda: (_ for _ in ()).throw(RuntimeError("permission denied")),
        denied=(r"permission denied",),
    )
    kc.probe(
        items, "c", lambda: (_ for _ in ()).throw(RuntimeError("boom s3cret")), secrets=["s3cret"]
    )
    assert [(i.name, i.status) for i in items] == [
        ("a", "ok"),
        ("b", "not visible"),
        ("c", "error"),
    ]
    assert "s3cret" not in items[2].value


def _check_ok(ctx):
    ctx.env.require("DEMO_HOST")
    ctx.report.step("login", "fine")
    closed = []
    ctx.stack.callback(lambda: closed.append(True))
    ctx.stack.callback(lambda: 1 / 0)  # a failing close must not hide the result
    if ctx.show_info:
        ctx.probe(ctx.report.info, "version", lambda: "1.0")


def test_run_json_shape(capsys, tmp_path):
    env = {"DEMO_HOST": "h", "SHOW_INFO": "1"}
    code = kc.run("demo", _check_ok, argv=["--json", "--env", str(tmp_path / "none")], environ=env)
    data = json.loads(capsys.readouterr().out)
    assert code == 0 and data["ok"] and data["info"][0]["value"] == "1.0"
    assert set(data) == {"ok", "exit_code", "steps", "info", "permissions", "warnings", "error"}


def test_run_settings_error_exit_2(capsys, tmp_path):
    code = kc.run("demo", _check_ok, argv=["--env", str(tmp_path / "none")], environ={})
    assert code == 2
    assert "Missing settings: DEMO_HOST." in capsys.readouterr().err


def test_run_unexpected_exception_scrubbed(capsys, tmp_path):
    def check(ctx):
        ctx.env.secret("DEMO_PASSWORD")
        raise KeyError("oops hunter2")

    env = {"DEMO_PASSWORD": "hunter2"}
    code = kc.run("demo", check, argv=["--env", str(tmp_path / "none")], environ=env)
    err = capsys.readouterr().err
    assert code == 1 and "hunter2" not in err and "KeyError" in err


def test_no_network_helper(monkeypatch):
    no_network(monkeypatch, kc)
    report = kc.Report()
    kc.check_tcp([("x", 1)], 1.0, report)
    assert report.steps


def test_require_driver_skips_the_script_folder(tmp_path, monkeypatch):
    (tmp_path / "json.py").write_text("raise RuntimeError('imported the script itself')\n")
    monkeypatch.setattr(kc, "SCRIPT_DIR", tmp_path.resolve())
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(__import__("sys").modules, "json")
    assert kc.require_driver("json", "json.py").dumps(1) == "1"


def test_require_driver_missing_exit_4():
    with pytest.raises(kc.CheckError) as err:
        kc.require_driver("no_such_driver_xyz", "x.py")
    assert err.value.exit_code == 4 and "uv run x.py" in err.value.hint
