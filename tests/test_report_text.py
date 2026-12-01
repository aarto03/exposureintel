from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component
from exposureintel.report import render_explain, render_summary, render_table
from exposureintel.score import score_findings

VECTOR = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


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
    by_purl = {c1.purl: [v1], c2.purl: [v2]}
    return score_findings([c1, c2], by_purl, intel)


def test_table_has_header_rows_and_legend():
    table = render_table(make_findings())
    lines = table.splitlines()
    assert lines[0].split()[:3] == ["Tier", "Package", "Version"]
    assert lines[2].startswith("P0")
    assert "CVE-2099-0001" in lines[2]
    assert "YES" in lines[2]
    assert "9.8" in lines[2]
    assert "2.20.0" in lines[2]
    assert "~5.5" in lines[3]  # approximate score from a severity label
    assert "?" in lines[3]  # unknown KEV status
    assert "known ransomware use" in lines[-1]


def test_summary_counts_and_incomplete_note():
    summary = render_summary(make_findings(), 2)
    assert "Scanned 2 components: 2 findings" in summary
    assert "P0 fix now" in summary
    assert "incomplete intel" in summary


def test_explain_lists_reasons():
    text = render_explain(make_findings())
    assert "[P0] requests 2.19.0  CVE-2099-0001" in text
    assert "    - " in text


def test_long_names_are_clipped():
    c = Component("x" * 60, "1.0.0", "PyPI", "pkg:pypi/x@1.0.0")
    v = Vulnerability("GHSA-ccc", (), "", (), None, (), None, None)
    table = render_table(score_findings([c], {c.purl: [v]}, {}))
    assert "..." in table
    assert "x" * 60 not in table
