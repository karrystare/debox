from __future__ import annotations

import json
import socket

import pytest

from tool_harness import load_util, run_util

kc = load_util("kerberoscheck")

PASSWORD = "Krb-Pass-551"

KRB5_CONF = """[libdefaults]
    default_realm = CORP.LOCAL   # the company realm
[realms]
    CORP.LOCAL = {
        kdc = {kdc}
        admin_server = dc1.corp.local
    }
    OTHER.ORG = {
        kdc = k.other.org
    }
"""

MIT_KLIST = """Ticket cache: FILE:/tmp/cc
Default principal: svc_etl@CORP.LOCAL

Valid starting       Expires              Service principal
12/05/2026 10:00:00  12/05/2026 20:00:00  krbtgt/CORP.LOCAL@CORP.LOCAL
\trenew until 12/12/2026 10:00:00
12/05/2026 10:00:05  12/05/2026 20:00:00  HTTP/app.corp.local@CORP.LOCAL
"""

KEYTAB = """Keytab name: FILE:/etc/svc.keytab
KVNO Timestamp           Principal
---- ------------------- ------------------------------------------------------
   3 12/01/2026 09:00:00 svc_etl@CORP.LOCAL (aes256-cts-hmac-sha1-96)
   3 12/01/2026 09:00:00 svc_etl@CORP.LOCAL (aes128-cts-hmac-sha1-96)
"""


@pytest.fixture
def kdc():
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    yield f"127.0.0.1:{server.getsockname()[1]}"
    server.close()


@pytest.fixture
def setup(tmp_path, monkeypatch, kdc):
    monkeypatch.setattr(kc, "DEFAULT_ENV", tmp_path / "none")
    conf = tmp_path / "krb5.conf"
    conf.write_text(KRB5_CONF.replace("{kdc}", kdc), encoding="utf-8")
    keytab = tmp_path / "svc.keytab"
    keytab.write_bytes(b"\x05\x02")
    calls = []
    answers = {
        "klist -k": (0, KEYTAB),
        "kinit": (0, ""),
        "klist": (0, MIT_KLIST),
        "kvno": (0, "kvno = 3"),
    }

    def fake(argv, extra, stdin, timeout):
        calls.append((argv, dict(extra), stdin))
        key = "klist -k" if argv[:2] == ["klist", "-k"] else argv[0]
        return answers.get(key)

    monkeypatch.setattr(kc, "run_command", fake)
    environ = {
        "KRB5_CONFIG": str(conf),
        "KERBEROSCHECK_PRINCIPAL": "svc_etl",
        "KERBEROSCHECK_KEYTAB": str(keytab),
    }
    return environ, calls, answers


def test_krb5_conf_parsing_ignores_comments():
    default, kdcs = kc.parse_krb5_conf(KRB5_CONF.replace("{kdc}", "dc1.corp.local:88"))
    assert default == "CORP.LOCAL"
    assert kdcs == {"CORP.LOCAL": ["dc1.corp.local:88"], "OTHER.ORG": ["k.other.org"]}


def test_ticket_and_keytab_parsing():
    tickets = kc.parse_tickets(MIT_KLIST)
    assert [t["service"] for t in tickets] == [
        "krbtgt/CORP.LOCAL@CORP.LOCAL",
        "HTTP/app.corp.local@CORP.LOCAL",
    ]
    assert tickets[0]["end"] == "12/05/2026 20:00:00"
    heimdal = (
        "  Issued                Expires               Principal\n"
        "Dec  5 10:00:00 2026  Dec  5 20:00:00 2026  krbtgt/X@X\n"
    )
    (ticket,) = kc.parse_tickets(heimdal)
    assert ticket == {
        "start": "Dec  5 10:00:00 2026",
        "end": "Dec  5 20:00:00 2026",
        "service": "krbtgt/X@X",
    }
    entries = kc.parse_keytab(KEYTAB)
    assert entries[0] == {
        "kvno": 3,
        "principal": "svc_etl@CORP.LOCAL",
        "enctype": "aes256-cts-hmac-sha1-96",
    }


@pytest.mark.skipif(kc.os.name == "nt", reason="the POSIX kinit path")
def test_full_run_with_keytab_and_spn(setup, capsys):
    environ, calls, _ = setup
    code, data, err = run_util(kc, ["--spn", "HTTP/app.corp.local"], environ, capsys)
    assert code == 0, err
    result = data["result"]
    assert result["realm"] == "CORP.LOCAL" and result["kdc_source"] == "krb5.conf"
    assert result["kdcs"][0]["reachable"] is True
    assert result["login"] == {"principal": "svc_etl@CORP.LOCAL", "method": "keytab"}
    assert len(result["keytab"]) == 2 and result["spns"][0]["ok"] is True
    kinit = next(c for c in calls if c[0][0] == "kinit")
    assert kinit[0][:3] == ["kinit", "-k", "-t"]
    assert kinit[1]["KRB5CCNAME"].startswith("FILE:") and "kerberoscheck-" in kinit[1]["KRB5CCNAME"]


@pytest.mark.skipif(kc.os.name == "nt", reason="the POSIX kinit path")
def test_password_goes_on_stdin_and_is_never_printed(setup, capsys):
    environ, calls, answers = setup
    environ = {k: v for k, v in environ.items() if k != "KERBEROSCHECK_KEYTAB"}
    environ["KERBEROSCHECK_PASSWORD"] = PASSWORD
    answers["kinit"] = (
        1,
        f"kinit: Preauthentication failed while getting initial credentials {PASSWORD}",
    )
    code, data, err = run_util(kc, [], environ, capsys)
    assert code == 3 and data["error"]["code"] == "BAD_CREDENTIALS"
    kinit = next(c for c in calls if c[0][0] == "kinit")
    assert kinit[2] == PASSWORD + "\n" and PASSWORD not in kinit[0]
    assert PASSWORD not in json.dumps(data) + err


@pytest.mark.parametrize(
    ("output", "code", "exit_code"),
    [
        ("kinit: Clock skew too great while getting initial credentials", "CLOCK_SKEW", 1),
        ("kinit: Client 'x@CORP.LOCAL' not found in Kerberos database", "PRINCIPAL_UNKNOWN", 3),
        ("kinit: Cannot contact any KDC for realm 'CORP.LOCAL'", "KDC_UNREACHABLE", 1),
        ("kinit: Keytab contains no suitable keys for x@CORP.LOCAL", "KINIT_FAILED", 3),
        (
            "kinit: Key table entry not found while getting initial credentials",
            "KEYTAB_MISMATCH",
            2,
        ),
    ],
)
def test_kinit_errors_are_explained(output, code, exit_code):
    error = kc.kinit_error(output)
    assert (error.code, error.exit_code) == (code, exit_code)


def test_unreachable_kdcs_exit_1(setup, capsys):
    environ, _, _ = setup
    probe = socket.socket()
    probe.bind(("127.0.0.1", 0))
    dead = f"127.0.0.1:{probe.getsockname()[1]}"
    probe.close()
    code, data, _ = run_util(kc, ["--no-kinit"], environ | {"KERBEROSCHECK_KDC": dead}, capsys)
    assert code == 1 and data["error"]["code"] == "KDC_UNREACHABLE"


def test_srv_records_when_krb5_conf_has_no_kdc(setup, monkeypatch, kdc, capsys):
    environ, _, _ = setup
    monkeypatch.setattr(kc, "srv_kdcs", lambda realm, timeout: [kdc])
    environ = environ | {"KERBEROSCHECK_REALM": "NEW.REALM", "KERBEROSCHECK_PRINCIPAL": ""}
    code, data, _ = run_util(kc, ["--no-kinit"], environ, capsys)
    assert code == 0
    assert data["result"]["kdc_source"] == "DNS SRV"


@pytest.mark.skipif(kc.os.name == "nt", reason="the POSIX kinit path")
def test_missing_kinit_is_a_warning(setup, capsys):
    environ, _, answers = setup
    answers.clear()
    code, data, _ = run_util(kc, [], environ, capsys)
    assert code == 0
    assert any("kinit is not installed" in w for w in data["warnings"])


def test_no_realm_exits_2(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(kc, "DEFAULT_ENV", tmp_path / "none")
    code, data, _ = run_util(kc, [], {"KRB5_CONFIG": str(tmp_path / "missing")}, capsys)
    assert code == 2 and data["error"]["code"] == "MISSING_SETTING"
