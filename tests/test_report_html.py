from datetime import UTC, datetime

from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component
from exposureintel.report.html_report import render_html
from exposureintel.report.json_report import build_report
from exposureintel.score import score_findings

VECTOR = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
NOW = datetime(2026, 12, 2, tzinfo=UTC)


def make_report(summary="Bad thing", name="requests", **kwargs):
    c1 = Component(name, "2.19.0", "PyPI", f"pkg:pypi/{name}@2.19.0", True)
    v1 = Vulnerability("GHSA-aaa", ("CVE-2099-0001",), summary, (VECTOR,), None, ("2.20.0",), None, None)
    intel = {"GHSA-aaa": Intel(("CVE-2099-0001",), True, "2022-01-01", "2022-01-22", False, 0.9, 0.99)}
    findings = score_findings([c1], {c1.purl: [v1]}, intel)
    return build_report(findings, [c1], generated_at=NOW, **kwargs)


def test_page_contains_key_content():
    page = render_html(make_report(source="in.json"))
    assert page.startswith("<!doctype html>")
    assert "ExposureIntel report" in page
    assert "CVE-2099-0001" in page
    assert "https://osv.dev/vulnerability/GHSA-aaa" in page
    assert "Upgrade plan" in page
    assert "2.20.0" in page
    assert "Why this tier" in page


def test_untrusted_text_is_escaped():
    page = render_html(make_report(summary="<script>alert(1)</script>", name="<img src=x>"))
    assert "<script>alert(1)</script>" not in page
    assert "<img src=x>" not in page
    assert "&lt;script&gt;" in page


def test_page_is_self_contained():
    page = render_html(make_report())
    assert "src='http" not in page and 'src="http' not in page
    assert "<link" not in page
    assert "Content-Security-Policy" in page


def test_empty_report_says_nothing_found_is_not_proof_of_safety():
    report = build_report([], [], generated_at=NOW)
    page = render_html(report)
    assert "does not prove the software is safe" in page
    assert "id='findings'" not in page


def test_notes_for_unchecked_and_warnings():
    c = Component("pkg", "1.0.0", "PyPI", "pkg:pypi/pkg@1.0.0")
    report = make_report(unchecked=[c], warnings=["EPSS unavailable"])
    page = render_html(report)
    assert "Not checked (offline" in page
    assert "EPSS unavailable" in page
