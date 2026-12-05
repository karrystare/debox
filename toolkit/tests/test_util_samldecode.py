from __future__ import annotations

import base64
import datetime as dt
import urllib.parse
import zlib

import pytest

from tool_harness import load_util, run_util

sd = load_util("samldecode")


@pytest.fixture(autouse=True)
def _no_env(monkeypatch, tmp_path):
    monkeypatch.setattr(sd, "DEFAULT_ENV", tmp_path / "none")


def stamp(minutes: int) -> str:
    moment = dt.datetime.now(dt.UTC) + dt.timedelta(minutes=minutes)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


EMAIL = "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"


def response(not_after: int = 5, status: str = "Success", signed: bool = True) -> str:
    signature = '<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#"/>' if signed else ""
    return f"""<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
  xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="_r1" Version="2.0"
  IssueInstant="{stamp(-1)}" Destination="https://app.corp/acs" InResponseTo="_req9">
  <saml:Issuer>https://idp.corp/</saml:Issuer>
  <samlp:Status>
    <samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:{status}"/>
  </samlp:Status>
  <saml:Assertion ID="_a1" Version="2.0" IssueInstant="{stamp(-1)}">
    <saml:Issuer>https://idp.corp/</saml:Issuer>{signature}
    <saml:Subject>
      <saml:NameID Format="{EMAIL}">an@corp.vn</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData Recipient="https://app.corp/acs"
          NotOnOrAfter="{stamp(not_after)}"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="{stamp(-2)}" NotOnOrAfter="{stamp(not_after)}">
      <saml:AudienceRestriction><saml:Audience>https://app.corp/</saml:Audience></saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AttributeStatement>
      <saml:Attribute Name="groups"><saml:AttributeValue>etl</saml:AttributeValue>
        <saml:AttributeValue>dw-read</saml:AttributeValue></saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>"""


REQUEST = (
    '<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" ID="_req9" '
    'AssertionConsumerServiceURL="https://app.corp/acs"><saml:Issuer '
    'xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion">https://app.corp/</saml:Issuer>'
    "</samlp:AuthnRequest>"
)


def deflate(text: str) -> str:
    packer = zlib.compressobj(wbits=-15)
    return base64.b64encode(packer.compress(text.encode()) + packer.flush()).decode()


def test_post_binding_response(capsys):
    value = base64.b64encode(response().encode()).decode()
    code, data, _ = run_util(sd, [value], {}, capsys)
    assert code == 0
    result = data["result"]
    assert result["binding"] == "post" and result["type"] == "Response"
    assert result["status"] == "Success" and result["issuer"] == "https://idp.corp/"
    (assertion,) = result["assertions"]
    assert assertion["subject"] == "an@corp.vn" and assertion["signed"] is True
    assert assertion["audiences"] == ["https://app.corp/"]
    assert assertion["attributes"] == {"groups": ["etl", "dw-read"]}
    assert data["warnings"] == []


def test_redirect_url(capsys):
    url = (
        "https://idp.corp/sso?SAMLRequest=" + urllib.parse.quote(deflate(REQUEST)) + "&RelayState=x"
    )
    code, data, _ = run_util(sd, [url], {}, capsys)
    assert code == 0
    assert data["result"]["binding"] == "redirect" and data["result"]["type"] == "AuthnRequest"
    assert data["result"]["acs_url"] == "https://app.corp/acs"


def test_file_with_xml_and_pretty_output(tmp_path, capsys):
    path = tmp_path / "saml.xml"
    path.write_text(response(), encoding="utf-8")
    code, data, _ = run_util(sd, [str(path), "--xml"], {}, capsys)
    assert code == 0 and data["result"]["binding"] == "xml"
    assert "<saml:Audience>" in data["result"]["xml"] or "Audience" in data["result"]["xml"]


def test_expired_and_failed_status_warn(capsys):
    value = base64.b64encode(response(not_after=-10, status="Responder").encode()).decode()
    code, data, _ = run_util(sd, [value], {}, capsys)
    assert code == 0
    text = " ".join(data["warnings"])
    assert "expired" in text and "Responder" in text


def test_doctype_is_refused(capsys):
    evil = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>' + REQUEST
    code, data, _ = run_util(sd, [base64.b64encode(evil.encode()).decode()], {}, capsys)
    assert code == 2 and data["error"]["code"] == "UNSAFE_XML"


def test_encrypted_assertion_is_reported(capsys):
    xml = (
        response()
        .replace("<saml:Assertion ", "<saml:EncryptedAssertion ")
        .replace("</saml:Assertion>", "</saml:EncryptedAssertion>")
    )
    code, data, _ = run_util(sd, [base64.b64encode(xml.encode()).decode()], {}, capsys)
    assert code == 0 and data["result"]["encrypted_assertions"] == 1


@pytest.mark.parametrize("value", ["not base64 at all!", base64.b64encode(b"<html/>").decode()])
def test_not_saml_exits_2(value, capsys):
    code, data, _ = run_util(sd, [value], {}, capsys)
    assert code == 2 and data["error"]["code"] == "NOT_SAML"
