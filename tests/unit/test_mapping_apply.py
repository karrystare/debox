"""Suggestions, generation, apply and report; Milestone 3 mapping acceptance."""

from __future__ import annotations

import importlib.util
from datetime import date
from pathlib import Path

import pytest
from test_quality import publish

import debox
from debox.contracts import DatasetManifest, ErrorCategory, ExitCode, Status

pa = pytest.importorskip("pyarrow")
pv = pytest.importorskip("pyarrow.csv")
FIXTURES = Path(__file__).parents[1] / "fixtures" / "mapping"
PROJECT = "customer-migration"
RULES = {
    "fields": [
        {"target": "customer_id", "kind": "direct", "source": ["CLIENT_NO"]},
        {
            "target": "full_name",
            "kind": "expression",
            "source": ["CLIENT_NM"],
            "expr": "trim(CLIENT_NM)",
        },
        {
            "target": "birth_date",
            "kind": "expression",
            "source": ["DOB"],
            "expr": "parse_date(DOB, '%Y%m%d')",
        },
        {"target": "branch_id", "kind": "lookup", "source": ["BRANCH_CD"], "lookup": "branch"},
    ],
    "lookups": {
        "branch": {
            "key": ["BRANCH_CD"],
            "on_missing": "error",
            "entries": [
                {"source": ["001"], "target": 10},
                {"source": ["002"], "target": 20},
                {"source": ["003"], "target": 30},
            ],
        }
    },
    "unmapped": [{"source": "CUSTOMER_GRP", "decision": "ignore", "note": "not migrated"}],
}


def csv(name, types):
    options = pv.ConvertOptions(column_types=types, strings_can_be_null=False)
    return pv.read_csv(FIXTURES / name, convert_options=options)


@pytest.fixture
def home(tmp_path):
    home = tmp_path / "home"
    publish(
        home,
        "legacy_clients",
        csv(
            "legacy_clients.csv",
            {
                "CLIENT_NO": pa.int64(),
                "CLIENT_NM": pa.string(),
                "DOB": pa.string(),
                "BRANCH_CD": pa.string(),
                "CUSTOMER_GRP": pa.string(),
            },
        ),
    )
    publish(
        home,
        "customers_expected",
        csv(
            "customers_expected.csv",
            {
                "customer_id": pa.int64(),
                "full_name": pa.string(),
                "birth_date": pa.date32(),
                "branch_id": pa.int64(),
            },
        ),
    )
    assert (
        run(
            home,
            "mapping.create",
            project=PROJECT,
            source="legacy_clients",
            target="customers_expected",
        ).result.status
        is Status.SUCCESS
    )
    return home


def run(home, operation, **params):
    return debox.run(operation, params, settings={"home": str(home)})


def approved(home):
    rev = run(home, "mapping.edit", project=PROJECT, patch=RULES).report["revision"]["rev"]
    refused = run(home, "mapping.generate", project=PROJECT, rev=rev)
    assert refused.result.errors[0].code == "NOT_APPROVED"
    assert refused.result.exit_code is ExitCode.QUALITY
    run(home, "mapping.submit", project=PROJECT, rev=rev)
    out = run(home, "mapping.approve", project=PROJECT, rev=rev)
    assert out.result.status is Status.SUCCESS, out.result.errors
    return rev


def test_milestone3_apply_the_docs_example_and_reconcile(home):
    rev = approved(home)
    out = run(home, "mapping.apply", project=PROJECT, rev=rev, dataset="customers_migrated")
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert out.report["rows"] == 4
    manifest = DatasetManifest.load(Path(out.report["path"]) / "manifest.json")
    assert manifest.mapping["project"] == PROJECT and manifest.mapping["rev"] == rev
    assert manifest.source.input_version_ids == (out.report["input"],)
    rec = run(
        home,
        "dataset.reconcile",
        left="customers_migrated",
        right="customers_expected",
        keys=["customer_id"],
    )
    assert rec.result.status is Status.SUCCESS, rec.report["mismatches"]
    assert rec.report["summary"]["matched_keys"] == 4


def test_generated_python_matches(home, tmp_path):
    rev = approved(home)
    out = run(
        home,
        "mapping.generate",
        project=PROJECT,
        rev=rev,
        format="python",
        to=str(tmp_path / "transform.py"),
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    spec = importlib.util.spec_from_file_location("transform", tmp_path / "transform.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    legacy = csv(
        "legacy_clients.csv",
        {"CLIENT_NO": pa.int64(), "BRANCH_CD": pa.string(), "DOB": pa.string()},
    ).to_pylist()
    assert module.transform(legacy[2]) == {
        "customer_id": 3,
        "full_name": "O'Brien",
        "birth_date": date(2000, 2, 29),
        "branch_id": 10,
    }
    sql = run(home, "mapping.generate", project=PROJECT, rev=rev).report["code"]
    assert sql.startswith(f"-- debox mapping {PROJECT} r{rev} sha256 ")


def test_apply_stops_on_a_key_without_an_entry(home):
    rev = approved(home)
    publish(
        home,
        "legacy_clients",
        csv(
            "legacy_clients.csv",
            {
                "CLIENT_NO": pa.int64(),
                "DOB": pa.string(),
                "CUSTOMER_GRP": pa.string(),
                "BRANCH_CD": pa.string(),
            },
        ).set_column(3, "BRANCH_CD", pa.array(["001", "002", "009", "003"])),
    )
    out = run(
        home,
        "mapping.apply",
        project=PROJECT,
        rev=rev,
        dataset="customers_migrated",
        input="legacy_clients@2",
    )
    assert out.result.errors[0].code == "LOOKUP_MISSING"
    assert out.result.errors[0].category is ErrorCategory.QUALITY


def test_suggest_columns_with_synonyms(home):
    def suggested():
        out = run(home, "mapping.suggest_columns", project=PROJECT, **{"from": 1})
        assert out.result.status is Status.SUCCESS, out.result.errors
        fields = run(home, "mapping.show", project=PROJECT).report["revision"]["fields"]
        assert all(f["suggested"] for f in fields)
        return {f["target"]: f["source"][0] for f in fields}

    assert suggested() == {}  # BRANCH_CD is text, branch_id an integer: a lookup's job
    run(
        home,
        "registry.set",
        namespace="mappings",
        key="synonyms",
        value={"customer": ["client"], "id": ["no"], "name": ["nm"]},
    )
    # CLIENT_NM is not offered for customer_id: a string does not go to an integer
    assert suggested() == {"customer_id": "CLIENT_NO"}


def test_suggest_values_and_report(home):
    publish(home, "branches", pa.table({"code": ["001", "002 ", "X"], "id": [10, 20, 99]}))
    run(
        home,
        "mapping.edit",
        project=PROJECT,
        patch={**RULES, "lookups": {"branch": {**RULES["lookups"]["branch"], "entries": []}}},
    )
    out = run(
        home,
        "mapping.suggest_values",
        project=PROJECT,
        lookup="branch",
        reference="branches",
        match_column="code",
        value_column="id",
    )
    assert out.result.status is Status.SUCCESS, out.result.errors
    assert [(m["source"], m["target"], m["match"]) for m in out.report["matched"]] == [
        (["001"], 10, "exact"),
        (["002"], 20, "trimmed"),
    ]
    report = run(home, "mapping.report", project=PROJECT).report
    assert report["targets"]["percent"] == 100.0
    assert report["lookups"]["branch"] == {
        "observed": 3,
        "covered": 2,
        "percent": 66.7,
        "missing": [["003"]],
    }
