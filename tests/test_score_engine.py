import pytest

from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component
from exposureintel.score import DEFAULT_POLICY, ScoringPolicy, score_findings
from exposureintel.score.engine import classify, suggest_fix

CRITICAL = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")  # 9.8
HIGH = ("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N")  # 7.5
MEDIUM = ("CVSS_V3", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N")  # 5.9
LOW = ("CVSS_V3", "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N")  # under 3


def comp(name="pkg", version="1.0.0", direct=None):
    return Component(name, version, "PyPI", f"pkg:pypi/{name}@{version}", direct)


def vuln(vuln_id, vector=None, aliases=(), fixed=(), label=None):
    vectors = (vector,) if vector else ()
    return Vulnerability(
        vuln_id, tuple(aliases), "summary", vectors, label, tuple(fixed), None, None
    )


def intel(**kwargs):
    return Intel(cves=("CVE-2099-0001",), **kwargs)


def tier_of(vector, **kwargs):
    c = comp()
    v = vuln("GHSA-1", vector, aliases=("CVE-2099-0001",))
    found = score_findings([c], {c.purl: [v]}, {v.id: intel(**kwargs)})
    return found[0].tier


def test_kev_is_p0_regardless_of_severity():
    assert tier_of(LOW, in_kev=True, epss=0.001) == "P0"


def test_high_epss_is_p1():
    assert tier_of(LOW, in_kev=False, epss=0.5) == "P1"


def test_critical_with_some_epss_is_p1():
    assert tier_of(CRITICAL, in_kev=False, epss=0.02) == "P1"


def test_critical_with_tiny_epss_is_p2():
    assert tier_of(CRITICAL, in_kev=False, epss=0.005) == "P2"


def test_high_severity_is_p2():
    assert tier_of(HIGH, in_kev=False, epss=0.001) == "P2"


def test_moderate_epss_is_p2():
    assert tier_of(MEDIUM, in_kev=False, epss=0.02) == "P2"


def test_low_everything_is_p3():
    assert tier_of(MEDIUM, in_kev=False, epss=0.001) == "P3"


def test_no_data_at_all_is_flagged_not_ignored():
    c = comp()
    v = vuln("GHSA-2")
    f = score_findings([c], {c.purl: [v]}, {})[0]
    assert f.tier == "P2"
    assert f.incomplete is True
    assert any("review manually" in r for r in f.reasons)


def test_unscored_critical_escalates_to_p1():
    assert classify(9.8, Intel(), DEFAULT_POLICY)[0] == "P1"
    off = ScoringPolicy(escalate_unscored_critical=False)
    assert classify(9.8, Intel(), off)[0] == "P2"


def test_policy_thresholds_are_adjustable():
    strict = ScoringPolicy(p1_epss=0.8)
    assert classify(5.0, intel(in_kev=False, epss=0.5), strict)[0] != "P1"
    assert classify(5.0, intel(in_kev=False, epss=0.5), DEFAULT_POLICY)[0] == "P1"


def test_ranking_orders_tiers_then_score_then_direct():
    c = comp("a")
    low_a = vuln("GHSA-low-a", MEDIUM, aliases=("CVE-2099-0002",))
    kev_a = vuln("GHSA-kev", MEDIUM, aliases=("CVE-2099-0003",))
    d = comp("b", direct=True)
    t = comp("c", direct=False)
    tie_d = vuln("GHSA-tie-d", HIGH, aliases=("CVE-2099-0004",))
    tie_t = vuln("GHSA-tie-t", HIGH, aliases=("CVE-2099-0005",))
    sample = Intel(in_kev=False, epss=0.001, epss_percentile=0.2)
    by_purl = {
        c.purl: [low_a, kev_a],
        d.purl: [tie_d],
        t.purl: [tie_t],
    }
    by_id = {
        "GHSA-low-a": sample,
        "GHSA-kev": Intel(in_kev=True, epss=0.9, epss_percentile=0.99),
        "GHSA-tie-d": sample,
        "GHSA-tie-t": sample,
    }
    ranked = score_findings([t, c, d], by_purl, by_id)
    assert [f.vuln.id for f in ranked] == ["GHSA-kev", "GHSA-tie-d", "GHSA-tie-t", "GHSA-low-a"]


def test_ransomware_kev_sorts_first_within_p0():
    a, b = comp("a"), comp("b")
    va = vuln("GHSA-a", CRITICAL, aliases=("CVE-2099-0006",))
    vb = vuln("GHSA-b", LOW, aliases=("CVE-2099-0007",))
    by_id = {
        "GHSA-a": Intel(in_kev=True, kev_ransomware=False, epss=0.9, epss_percentile=0.99),
        "GHSA-b": Intel(in_kev=True, kev_ransomware=True, epss=0.1, epss_percentile=0.5),
    }
    ranked = score_findings([a, b], {a.purl: [va], b.purl: [vb]}, by_id)
    assert [f.vuln.id for f in ranked] == ["GHSA-b", "GHSA-a"]


def test_reasons_explain_the_decision():
    c = comp("requests", "2.19.0", direct=True)
    v = vuln("GHSA-3", CRITICAL, aliases=("CVE-2099-0008",), fixed=("2.20.0",))
    i = Intel(
        cves=("CVE-2099-0008",),
        in_kev=True,
        kev_date_added="2022-01-01",
        kev_due_date="2022-01-22",
        kev_ransomware=True,
        epss=0.97,
        epss_percentile=0.999,
    )
    f = score_findings([c], {c.purl: [v]}, {v.id: i})[0]
    text = "\n".join(f.reasons)
    assert f.advisory == "CVE-2099-0008"
    assert f.fix == "2.20.0"
    assert f.incomplete is False
    assert "2022-01-01" in text
    assert "ransomware" in text
    assert "97.0%" in text
    assert "higher than 99% of scored CVEs" in text
    assert "9.8" in text
    assert "direct dependency" in text


def test_kev_unknown_when_source_down():
    c = comp()
    v = vuln("GHSA-4", HIGH, aliases=("CVE-2099-0009",))
    f = score_findings([c], {c.purl: [v]}, {v.id: intel(epss=0.001)})[0]
    assert f.incomplete is True
    assert any("KEV status unknown" in r for r in f.reasons)


@pytest.mark.parametrize(
    ("installed", "fixed", "expected"),
    [
        ("1.0.0", ("2.0.0", "1.2.5"), "1.2.5"),  # smallest fix above the installed version
        ("1.3.0", ("1.2.5",), None),  # already past every listed fix
        ("1.0.0", (), None),
        ("1.0.0", ("not-a-version",), "not-a-version"),  # cannot compare, show as listed
        ("weird!", ("2.0.0",), "2.0.0"),
    ],
)
def test_suggest_fix(installed, fixed, expected):
    assert suggest_fix(installed, fixed) == expected


def test_duplicate_advisories_for_one_cve_become_one_finding():
    c = comp("urllib3", "1.24.1", direct=False)
    ghsa = vuln("GHSA-aaaa", HIGH, aliases=("CVE-2099-0100",), fixed=("1.26.17",))
    pysec = vuln(
        "PYSEC-2099-1", MEDIUM, aliases=("CVE-2099-0100", "GHSA-aaaa"), fixed=("1.26.18",)
    )
    bare = vuln("PYSEC-2099-2", aliases=("CVE-2099-0100",))
    by_id = {v.id: intel(in_kev=False, epss=0.02) for v in (ghsa, pysec, bare)}
    found = score_findings([c], {c.purl: [pysec, bare, ghsa]}, by_id)
    assert len(found) == 1
    f = found[0]
    assert f.vuln.id == "GHSA-aaaa"  # the GHSA record is the representative
    assert f.cvss == pytest.approx(7.5)  # the highest score wins
    assert set(f.vuln.aliases) >= {"CVE-2099-0100", "PYSEC-2099-1", "PYSEC-2099-2"}
    assert f.fix == "1.26.17"
    assert any("Also published as" in r for r in f.reasons)


def test_different_cves_stay_separate():
    c = comp()
    a = vuln("GHSA-a", HIGH, aliases=("CVE-2099-0201",))
    b = vuln("GHSA-b", HIGH, aliases=("CVE-2099-0202",))
    assert len(score_findings([c], {c.purl: [a, b]}, {})) == 2


def test_advisories_without_a_cve_are_not_merged():
    c = comp()
    a, b = vuln("GHSA-x", HIGH), vuln("GHSA-y", HIGH)
    assert len(score_findings([c], {c.purl: [a, b]}, {})) == 2


def test_shared_cve_links_advisories_transitively():
    c = comp()
    a = vuln("GHSA-a", HIGH, aliases=("CVE-2099-0301",))
    b = vuln("GHSA-b", HIGH, aliases=("CVE-2099-0301", "CVE-2099-0302"))
    d = vuln("GHSA-d", HIGH, aliases=("CVE-2099-0302",))
    assert len(score_findings([c], {c.purl: [a, b, d]}, {})) == 1


def test_merged_finding_keeps_the_most_alarming_intel():
    c = comp()
    a = vuln("GHSA-a", MEDIUM, aliases=("CVE-2099-0401",))
    b = vuln("PYSEC-b", aliases=("CVE-2099-0401",))
    by_id = {
        "GHSA-a": Intel(("CVE-2099-0401",), False, epss=0.001),
        "PYSEC-b": Intel(("CVE-2099-0401",), True, "2022-01-01", "2022-01-22", False, 0.5, 0.9),
    }
    found = score_findings([c], {c.purl: [a, b]}, by_id)
    assert [f.tier for f in found] == ["P0"]


def test_merge_uses_the_highest_severity_label():
    c = comp()
    a = vuln("GHSA-a", aliases=("CVE-2099-0501",), label="LOW")
    b = vuln("PYSEC-b", aliases=("CVE-2099-0501",), label="HIGH")
    found = score_findings([c], {c.purl: [a, b]}, {})
    assert found[0].cvss == pytest.approx(8.0)
