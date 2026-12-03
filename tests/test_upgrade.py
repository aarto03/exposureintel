from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component
from exposureintel.report import render_upgrades
from exposureintel.score import plan_upgrades, score_findings


def vuln(vid, fixed, label="HIGH"):
    return Vulnerability(vid, (), "", (), label, tuple(fixed), None, None)


def plan(component, vulns):
    findings = score_findings([component], {component.purl: vulns}, {v.id: Intel() for v in vulns})
    return plan_upgrades(findings)


def comp(name="pkg", version="1.0.0"):
    return Component(name, version, "PyPI", f"pkg:pypi/{name}@{version}", True)


def test_takes_the_highest_of_the_minimum_fixes():
    c = comp()
    [u] = plan(c, [vuln("GHSA-a", ["1.1.0"]), vuln("GHSA-b", ["1.5.0", "2.0.0"])])
    assert u.target == "1.5.0"
    assert u.resolves == 2
    assert u.unfixed == 0
    assert not u.major_bump


def test_prefers_stable_over_prerelease():
    c = comp()
    [u] = plan(c, [vuln("GHSA-a", ["2.0.0-beta", "2.0.1"])])
    assert u.target == "2.0.1"
    assert not u.prerelease_only


def test_flags_prerelease_only_fix():
    c = comp()
    [u] = plan(c, [vuln("GHSA-a", ["2.0.0-beta"])])
    assert u.target == "2.0.0-beta"
    assert u.prerelease_only


def test_flags_major_version_bump():
    c = comp(version="0.4.0")
    [u] = plan(c, [vuln("GHSA-a", ["4.2.2"])])
    assert u.major_bump


def test_no_fix_available_is_reported_not_hidden():
    c = comp()
    [u] = plan(c, [vuln("GHSA-a", [])])
    assert u.target is None
    assert u.unfixed == 1
    assert u.resolves == 0


def test_partial_fix_counts_unfixed():
    c = comp()
    [u] = plan(c, [vuln("GHSA-a", ["1.2.0"]), vuln("GHSA-b", [])])
    assert u.target == "1.2.0"
    assert (u.resolves, u.unfixed) == (1, 1)


def test_ignores_fixed_versions_at_or_below_installed():
    c = comp(version="3.0.0")
    [u] = plan(c, [vuln("GHSA-a", ["1.0.0", "3.0.0", "3.1.0"])])
    assert u.target == "3.1.0"


def test_unparsable_installed_version_gives_no_target():
    c = comp(version="not-a-version")
    [u] = plan(c, [vuln("GHSA-a", ["2.0.0"])])
    assert u.target is None


def test_one_upgrade_per_component_ordered_by_worst_tier():
    a, b = comp("aaa"), comp("bbb")
    kev = {"GHSA-k": Intel(("CVE-2099-1",), True, epss=0.9)}
    k = Vulnerability("GHSA-k", ("CVE-2099-1",), "", (), None, ("2.0.0",), None, None)
    low = vuln("GHSA-l", ["1.1.0"], label="LOW")
    by_purl = {a.purl: [low], b.purl: [k]}
    intel = {"GHSA-l": Intel(), **kev}
    plans = plan_upgrades(score_findings([a, b], by_purl, intel))
    assert [u.component.name for u in plans] == ["bbb", "aaa"]
    assert plans[0].worst_tier == "P0"


def test_render_upgrades_mentions_notes():
    c = comp(version="0.4.0")
    text = render_upgrades(plan(c, [vuln("GHSA-a", ["4.2.2"]), vuln("GHSA-b", [])]))
    assert "4.2.2" in text
    assert "major version bump" in text
    assert "1 finding(s) have no fix" in text
