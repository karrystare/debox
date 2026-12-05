from __future__ import annotations

import pytest

from tool_harness import load_util, run_util

dc = load_util("dnscheck")
resolver = pytest.importorskip("dns.resolver")


class Rdata:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class Answer(list):
    def __init__(self, items, canonical):
        super().__init__(Rdata(t) for t in items)
        self.canonical_name = canonical


class FakeResolver:
    """Zone per server: {(name, type): [answers] | exception class}."""

    zones: dict[str | None, dict] = {}

    def __init__(self, server):
        self.zone = self.zones.get(server, {})

    def resolve(self, name, rtype):
        value = self.zone.get((name, rtype), resolver.NoAnswer)
        if isinstance(value, type) and issubclass(value, Exception):
            raise value()
        canonical = self.zone.get((name, "canonical"), name)
        return Answer(value, canonical + ".")


@pytest.fixture(autouse=True)
def fakes(monkeypatch, tmp_path):
    monkeypatch.setattr(dc, "DEFAULT_ENV", tmp_path / "none")
    monkeypatch.setattr(dc, "make_resolver", lambda server, timeout: FakeResolver(server))
    monkeypatch.setattr(dc, "os_addresses", lambda name: ["10.0.0.5"] if "app" in name else [])
    FakeResolver.zones = {
        None: {
            ("app.corp", "A"): ["10.0.0.5"],
            ("app.corp", "canonical"): "lb.corp",
            ("app.corp", "MX"): ["10 mail.corp."],
            ("5.0.0.10.in-addr.arpa.", "PTR"): ["app.corp."],
            ("gone.corp", "A"): resolver.NXDOMAIN,
            ("gone.corp", "AAAA"): resolver.NXDOMAIN,
            ("gone.corp", "CNAME"): resolver.NXDOMAIN,
        },
        "8.8.8.8": {("app.corp", "A"): ["203.0.113.9"], ("app.corp", "AAAA"): resolver.NXDOMAIN},
    }


def test_records_and_canonical_name(capsys):
    code, data, _ = run_util(dc, ["app.corp", "--types", "A,MX"], capsys=capsys)
    assert code == 0
    (entry,) = data["result"]["names"]
    assert entry["os"] == ["10.0.0.5"]
    system = entry["views"]["system"]
    assert system["A"] == {"status": "ok", "answers": ["10.0.0.5"], "canonical": "lb.corp"}
    assert system["MX"]["answers"] == ["10 mail.corp."]


def test_ip_gets_reverse_lookup(capsys):
    code, data, _ = run_util(dc, ["10.0.0.5"], capsys=capsys)
    assert code == 0
    view = data["result"]["names"][0]["views"]["system"]
    assert list(view) == ["PTR"] and view["PTR"]["answers"] == ["app.corp."]


def test_split_horizon_is_a_warning(capsys):
    env = {"DNSCHECK_SERVERS": "8.8.8.8"}
    code, data, _ = run_util(dc, ["app.corp", "--types", "A"], env, capsys=capsys)
    assert code == 0
    assert data["result"]["names"][0]["views"]["8.8.8.8"]["A"]["answers"] == ["203.0.113.9"]
    assert any("split-horizon" in w and "app.corp A" in w for w in data["warnings"])


def test_name_that_does_not_exist_exits_1(capsys):
    code, data, _ = run_util(dc, ["gone.corp"], capsys=capsys)
    assert code == 1 and data["error"]["code"] == "NOT_RESOLVED"
    assert data["result"]["names"][0]["views"]["system"]["A"]["status"] == "nxdomain"


@pytest.mark.parametrize(
    ("argv", "env", "error"),
    [
        ([], {}, "MISSING_INPUT"),
        (["x.corp", "--types", "A,BOGUS"], {}, "BAD_TYPE"),
        (["x.corp"], {"DNSCHECK_SERVERS": "not-an-ip"}, "BAD_SERVER"),
    ],
)
def test_input_errors(argv, env, error, capsys):
    code, data, _ = run_util(dc, argv, env, capsys=capsys)
    assert code == 2 and data["error"]["code"] == error


def test_timeout_is_reported_per_view(capsys):
    FakeResolver.zones[None][("slow.corp", "A")] = resolver.LifetimeTimeout
    code, data, _ = run_util(dc, ["slow.corp", "--types", "A"], capsys=capsys)
    assert code == 1
    assert data["result"]["names"][0]["views"]["system"]["A"]["status"] == "timeout"
