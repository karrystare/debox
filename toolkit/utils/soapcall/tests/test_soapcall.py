from __future__ import annotations

import base64
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from tool_harness import load_util, run_util

sc = load_util("soapcall")
SEEN = []
WSDL = """<?xml version="1.0"?>
<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"
    xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/"
    xmlns:soap12="http://schemas.xmlsoap.org/wsdl/soap12/"
    xmlns:xs="http://www.w3.org/2001/XMLSchema"
    xmlns:tns="urn:bank" targetNamespace="urn:bank">
  <types>
    <xs:schema targetNamespace="urn:bank">
      <xs:element name="GetBalance">
        <xs:complexType><xs:sequence>
          <xs:element name="accountId" type="xs:string"/>
          <xs:element name="currency" type="xs:string"/>
        </xs:sequence></xs:complexType>
      </xs:element>
    </xs:schema>
  </types>
  <message name="GetBalanceIn"><part name="parameters" element="tns:GetBalance"/></message>
  <portType name="BankPort">
    <operation name="GetBalance"><input message="tns:GetBalanceIn"/></operation>
  </portType>
  <binding name="BankSoap" type="tns:BankPort">
    <soap:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetBalance"><soap:operation soapAction="urn:bank/GetBalance"/></operation>
  </binding>
  <binding name="BankSoap12" type="tns:BankPort">
    <soap12:binding style="document" transport="http://schemas.xmlsoap.org/soap/http"/>
    <operation name="GetBalance"><soap12:operation soapAction="urn:bank/GetBalance12"/></operation>
  </binding>
  <service name="Bank">
    <port name="BankSoap" binding="tns:BankSoap"><soap:address location="{url}"/></port>
    <port name="BankSoap12" binding="tns:BankSoap12"><soap12:address location="{url}12"/></port>
  </service>
</definitions>
"""
OK = (b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
      b'<GetBalanceResponse xmlns="urn:bank"><balance>10.50</balance></GetBalanceResponse>'
      b"</s:Body></s:Envelope>")  # fmt: skip
FAULT = (b'<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault>'
         b"<faultcode>s:Client</faultcode><faultstring>Unknown account</faultstring>"
         b"</s:Fault></s:Body></s:Envelope>")  # fmt: skip


class Service(BaseHTTPRequestHandler):
    def do_POST(self):  # noqa: N802
        body = self.rfile.read(int(self.headers["Content-Length"]))
        SEEN.append(
            {
                "path": self.path,
                "body": body,
                "headers": {k.lower(): v for k, v in self.headers.items()},
            }
        )
        fault = b"bad" in body
        self.send_response(500 if fault else 200)
        self.send_header("Content-Type", "text/xml")
        self.end_headers()
        self.wfile.write(FAULT if fault else OK)

    def log_message(self, *args):
        pass


@pytest.fixture(autouse=True)
def _isolated(monkeypatch, tmp_path):
    monkeypatch.setattr(sc, "DEFAULT_ENV", tmp_path / "none")
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.setenv(name, "127.0.0.1,localhost")
    SEEN.clear()


@pytest.fixture
def wsdl(tmp_path):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Service)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    path = tmp_path / "bank.wsdl"
    path.write_text(WSDL.replace("{url}", f"http://127.0.0.1:{server.server_port}/bank"),
                    encoding="utf-8")  # fmt: skip
    yield path
    server.shutdown()


def test_lists_operations_with_fields(wsdl, capsys):
    code, data, _ = run_util(sc, [str(wsdl)], {}, capsys)
    assert code == 0, data["error"]
    ops = data["result"]["operations"]
    assert [(o["name"], o["version"]) for o in ops] == [
        ("GetBalance", "1.1"),
        ("GetBalance", "1.2"),
    ]
    assert ops[0]["fields"] == ["accountId", "currency"]
    assert ops[0]["action"] == "urn:bank/GetBalance" and ops[0]["element"] == "{urn:bank}GetBalance"


def test_call_builds_envelope_and_sends_basic_auth(wsdl, capsys):
    secret = "pw-" + "soap1"
    env = {"SOAPCALL_USER": "teller", "SOAPCALL_PASSWORD": secret}
    argv = [str(wsdl), "--call", "GetBalance", "--arg", "accountId=42&<x>"]
    code, data, err = run_util(sc, argv, env, capsys)
    assert code == 0, data["error"]
    sent = SEEN[0]
    assert sent["path"] == "/bank" and sent["headers"]["soapaction"] == '"urn:bank/GetBalance"'
    assert b"<m:accountId>42&amp;&lt;x&gt;</m:accountId>" in sent["body"]
    assert b'xmlns:m="urn:bank"' in sent["body"]
    expected = base64.b64encode(f"teller:{secret}".encode()).decode()
    assert sent["headers"]["authorization"] == f"Basic {expected}"
    assert "10.50" in data["result"]["body"]
    assert secret not in str(data) + err and expected not in str(data) + err


def test_fault_is_reported(wsdl, capsys):
    code, data, _ = run_util(sc, [str(wsdl), "--call", "GetBalance", "--arg", "accountId=bad"], {},
                             capsys)  # fmt: skip
    assert code == 1 and data["error"]["code"] == "SOAP_FAULT"
    assert data["result"]["fault"] == {"code": "s:Client", "text": "Unknown account"}


def test_skeleton_sends_nothing(wsdl, capsys):
    code, data, _ = run_util(sc, [str(wsdl), "--call", "getbalance", "--skeleton"], {}, capsys)
    assert code == 0 and "<m:currency></m:currency>" in data["result"]["envelope"] and not SEEN


def test_own_body_and_endpoint_override(wsdl, tmp_path, capsys):
    body = tmp_path / "req.xml"
    body.write_text('<GetBalance xmlns="urn:bank"><accountId>1</accountId></GetBalance>',
                    encoding="utf-8")  # fmt: skip
    url = sc.parse_wsdl(wsdl.read_bytes())[0].endpoint + "?alt=1"
    code, _, _ = run_util(sc, [str(wsdl), "--call", "GetBalance", "--body", f"@{body}",
                               "--endpoint", url], {}, capsys)  # fmt: skip
    assert code == 0 and SEEN[0]["path"] == "/bank?alt=1"
    assert b"<accountId>1</accountId>" in SEEN[0]["body"]


@pytest.mark.parametrize(("argv", "error"), [
    (["--call", "Nope"], "NO_OPERATION"),
    (["--call", "GetBalance", "--arg", "branch=1"], "BAD_INPUT"),
])  # fmt: skip
def test_bad_choices(wsdl, argv, error, capsys):
    code, data, _ = run_util(sc, [str(wsdl), *argv], {}, capsys)
    assert code == 2 and data["error"]["code"] == error


def test_not_a_wsdl(tmp_path, capsys):
    path = tmp_path / "x.wsdl"
    path.write_text("<html/>", encoding="utf-8")
    code, data, _ = run_util(sc, [str(path)], {}, capsys)
    assert code == 2 and data["error"]["code"] == "BAD_WSDL"


def test_soap12_binding(wsdl, capsys):
    argv = [str(wsdl), "--call", "GetBalance", "--soap-version", "1.2", "--arg", "accountId=1"]
    code, data, _ = run_util(sc, argv, {}, capsys)
    assert code == 0, data["error"]
    sent = SEEN[0]
    assert sent["path"] == "/bank12" and "soapaction" not in sent["headers"]
    assert 'action="urn:bank/GetBalance12"' in sent["headers"]["content-type"]
    assert b"http://www.w3.org/2003/05/soap-envelope" in sent["body"]
