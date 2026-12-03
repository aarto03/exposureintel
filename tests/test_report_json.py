import json
from datetime import UTC, datetime

from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component
from exposureintel.report.json_report import SCHEMA_VERSION, build_report, render_json
from exposureintel.score import score_findings

VECTOR = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

FIXED_TIME = datetime(2026, 12, 2, 12, 0, 0, 123456, tzinfo=UTC)


def make_findings():
    c1 = Component("requests", "2.19.0", "PyPI", "pkg:pypi/requests@2.19.0", True)
    c2 = Component("lodash", "4.17.15", "npm", "pkg:npm/lodash@4.17.15", False)
    v1 = Vulnerability(
        "GHSA-aaa", ("CVE-2099-0001",), "Bad thing", (VECTOR,), None, ("2.20.0",), None, None
    )
    v2 = Vulnerability("GHSA-bbb", (), "Other thing", (), "MODERATE", (), None, None)
    intel = {
        "GHSA-aaa": Intel(("CVE-2099-0001",), True, "2022-01-01", "2022-01-22", False, 0.9, 0.99),
        "GHSA-bbb": Intel(),
    }
    return score_findings([c1, c2], {c1.purl: [v1], c2.purl: [v2]}, intel)


def make_report(**kwargs):
    findings = make_findings()
    components = [f.component for f in findings]
    return build_report(findings, components, generated_at=FIXED_TIME, **kwargs)


def test_top_level_shape_and_summary():
    report = make_report(source="in.json")
    assert report["schema_version"] == SCHEMA_VERSION
    assert report["generated_at"] == "2026-12-02T12:00:00+00:00"
    assert report["input"] == {"path": "in.json", "components": 2}
    assert report["summary"]["findings"] == 2
    assert report["summary"]["tiers"] == {"P0": 1, "P1": 0, "P2": 0, "P3": 1}
    assert report["summary"]["incomplete"] == 1


def test_finding_fields_keep_unknown_as_null():
    first, second = make_report()["findings"]
    assert first["tier"] == "P0"
    assert first["advisory"] == "CVE-2099-0001"
    assert first["cvss"] == 9.8
    assert first["cvss_approximate"] is False
    assert first["in_kev"] is True
    assert first["fix"] == "2.20.0"
    assert second["in_kev"] is None  # unknown stays unknown, never false
    assert second["epss"] is None
    assert second["cvss_approximate"] is True
    assert second["incomplete"] is True
    assert second["reasons"]


def test_upgrades_unchecked_and_warnings_are_included():
    findings = make_findings()
    report = build_report(
        findings,
        [f.component for f in findings],
        unchecked=[findings[0].component],
        warnings=["EPSS unavailable"],
        generated_at=FIXED_TIME,
    )
    assert report["upgrades"][0]["package"] == "requests"
    assert report["upgrades"][0]["target"] == "2.20.0"
    assert report["unchecked"] == [{"package": "requests", "version": "2.19.0"}]
    assert report["warnings"] == ["EPSS unavailable"]


def test_render_json_round_trips():
    report = make_report()
    assert json.loads(render_json(report)) == report
