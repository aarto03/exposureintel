"""Turn vulnerabilities plus threat intel into ranked, explained findings (tiers P0-P3)."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from exposureintel.enrich import Intel, Vulnerability
from exposureintel.ingest import Component

from .cvss import best_cvss
from .dedupe import merge_advisories

TIERS = ("P0", "P1", "P2", "P3")
TIER_LABELS = {"P0": "Fix now", "P1": "Fix soon", "P2": "Plan", "P3": "Monitor"}


@dataclass(frozen=True)
class ScoringPolicy:
    """Every threshold in one place, so the README (and your evaluation) can justify them."""

    p1_epss: float = 0.10  # EPSS at or above this is P1
    p1_cvss: float = 9.0  # a critical CVSS score ...
    p1_cvss_epss_floor: float = 0.01  # ... together with at least this EPSS is P1
    p2_cvss: float = 7.0  # CVSS at or above this is at least P2
    p2_epss: float = 0.01  # EPSS at or above this is at least P2
    escalate_unscored_critical: bool = True  # critical CVSS but no EPSS data counts as P1
    unrated_tier: str = "P2"  # tier for findings with no severity and no exploit data
    exploit_weight: float = 0.6  # sort-score weights (only used to order findings in a tier)
    severity_weight: float = 0.4


DEFAULT_POLICY = ScoringPolicy()


@dataclass(frozen=True)
class Finding:
    """One vulnerability affecting one component, with its tier and the reasons for it."""

    component: Component
    vuln: Vulnerability
    intel: Intel
    tier: str
    cvss: float | None
    cvss_source: str
    sort_score: float
    reasons: tuple[str, ...]
    incomplete: bool  # KEV or EPSS data was unavailable for this finding
    fix: str | None

    @property
    def advisory(self) -> str:
        return self.vuln.cve_ids[0] if self.vuln.cve_ids else self.vuln.id

    @property
    def dependency(self) -> str:
        return {True: "direct", False: "transitive", None: "unknown"}[self.component.direct]


def classify(cvss: float | None, intel: Intel, policy: ScoringPolicy) -> tuple[str, str]:
    """Return (tier, the rule that decided it)."""
    epss = intel.epss
    if intel.in_kev:
        return "P0", "listed in CISA's Known Exploited Vulnerabilities catalog"
    if epss is not None and epss >= policy.p1_epss:
        return "P1", f"EPSS {epss:.3f} is at or above {policy.p1_epss}"
    if (
        cvss is not None
        and cvss >= policy.p1_cvss
        and epss is not None
        and epss >= policy.p1_cvss_epss_floor
    ):
        floor = policy.p1_cvss_epss_floor
        return "P1", f"critical severity (CVSS {cvss:.1f}) and EPSS at or above {floor}"
    if (
        policy.escalate_unscored_critical
        and cvss is not None
        and cvss >= policy.p1_cvss
        and epss is None
    ):
        return "P1", f"critical severity (CVSS {cvss:.1f}) and no exploit-likelihood data"
    if (cvss is not None and cvss >= policy.p2_cvss) or (
        epss is not None and epss >= policy.p2_epss
    ):
        return "P2", "high severity or non-trivial exploit likelihood"
    if cvss is None and epss is None:
        return policy.unrated_tier, "no severity or exploit data available; review manually"
    return "P3", "low severity and low exploit likelihood"


def sort_score(cvss: float | None, intel: Intel, policy: ScoringPolicy) -> float:
    """0-100 number that orders findings inside a tier (never decides the tier)."""
    if intel.epss_percentile is not None:
        exploit = intel.epss_percentile
    else:
        exploit = intel.epss if intel.epss is not None else 0.0
    exploit = min(max(exploit, 0.0), 1.0)
    severity = min(max((cvss or 0.0) / 10, 0.0), 1.0)
    return round(100 * (policy.exploit_weight * exploit + policy.severity_weight * severity), 1)


def suggest_fix(installed: str, fixed_versions: tuple[str, ...]) -> str | None:
    """Pick the lowest fixed version above the installed one (None if there isn't one)."""
    if not fixed_versions:
        return None
    try:
        current = Version(installed)
    except InvalidVersion:
        return ", ".join(fixed_versions)  # cannot compare, so show everything
    newer: list[tuple[Version, str]] = []
    unparsed = False
    for text in fixed_versions:
        try:
            candidate = Version(text)
        except InvalidVersion:
            unparsed = True
            continue
        if candidate > current:
            newer.append((candidate, text))
    if newer:
        return min(newer)[1]
    return ", ".join(fixed_versions) if unparsed else None


def _reasons(
    tier: str,
    rule: str,
    cvss: float | None,
    source: str,
    intel: Intel,
    comp: Component,
    vuln: Vulnerability,
) -> tuple[str, ...]:
    reasons = [f"{tier} ({TIER_LABELS[tier]}): {rule}"]
    if intel.in_kev:
        reasons.append(
            f"CISA KEV: added {intel.kev_date_added or 'unknown date'}, "
            f"federal due date {intel.kev_due_date or 'unknown'}"
        )
        if intel.kev_ransomware:
            reasons.append("CISA reports known use in ransomware campaigns")
    elif intel.in_kev is False:
        reasons.append("Not in CISA KEV (no confirmed exploitation catalogued)")
    elif intel.cves:
        reasons.append("CISA KEV status unknown (data source unavailable)")
    else:
        reasons.append("No CVE id, so KEV and EPSS cannot be checked")

    if intel.epss is not None:
        text = f"EPSS {intel.epss:.1%} estimated chance of exploitation in the next 30 days"
        if intel.epss_percentile is not None:
            higher_than = int(intel.epss_percentile * 100 + 1e-9)
            text += f" (higher than {higher_than}% of scored CVEs)"
        reasons.append(text)
    elif intel.cves:
        reasons.append("No EPSS score available")

    if cvss is not None:
        reasons.append(f"Severity {cvss:.1f} from {source}")
    else:
        reasons.append("No severity data in the advisory")
    siblings = [a for a in vuln.aliases if not a.startswith("CVE-")]
    if siblings:
        reasons.append(f"Also published as {', '.join(siblings)}")
    reasons.append(f"{comp.name} is a {_dependency_word(comp)} dependency")
    return tuple(reasons)


def _dependency_word(comp: Component) -> str:
    return {True: "direct", False: "transitive", None: "direct-or-transitive (unknown)"}[
        comp.direct
    ]


def score_findings(
    components: Iterable[Component],
    vulns_by_purl: Mapping[str, list[Vulnerability]],
    intel_by_id: Mapping[str, Intel],
    policy: ScoringPolicy = DEFAULT_POLICY,
) -> list[Finding]:
    """Score every (component, vulnerability) pair and return them ranked, worst first."""
    findings: list[Finding] = []
    for comp in components:
        for vuln, intel in merge_advisories(vulns_by_purl.get(comp.purl, []), intel_by_id):
            cvss, source = best_cvss(vuln.severity_vectors, vuln.db_severity)
            tier, rule = classify(cvss, intel, policy)
            findings.append(
                Finding(
                    component=comp,
                    vuln=vuln,
                    intel=intel,
                    tier=tier,
                    cvss=cvss,
                    cvss_source=source,
                    sort_score=sort_score(cvss, intel, policy),
                    reasons=_reasons(tier, rule, cvss, source, intel, comp, vuln),
                    incomplete=intel.in_kev is None or intel.epss is None,
                    fix=suggest_fix(comp.version, vuln.fixed_versions),
                )
            )
    findings.sort(key=_rank_key)
    return findings


def _rank_key(f: Finding) -> tuple:
    direct_rank = {True: 0, None: 1, False: 2}[f.component.direct]
    ransomware = 0 if f.intel.kev_ransomware else 1
    return (
        TIERS.index(f.tier),
        ransomware,
        -f.sort_score,
        direct_rank,
        f.component.name,
        f.vuln.id,
    )
