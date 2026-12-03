"""Machine-readable report. The HTML report is rendered from this same structure."""

import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from importlib.metadata import PackageNotFoundError, version

from exposureintel.ingest import Component
from exposureintel.score import TIER_LABELS, TIERS, Finding, plan_upgrades

SCHEMA_VERSION = 1


def _tool_version() -> str:
    try:
        return version("exposureintel")
    except PackageNotFoundError:
        return "unknown"


def _finding_dict(f: Finding) -> dict:
    ids = list(dict.fromkeys([f.vuln.id, *f.vuln.aliases]))
    return {
        "tier": f.tier,
        "tier_label": TIER_LABELS[f.tier],
        "package": f.component.name,
        "version": f.component.version,
        "ecosystem": f.component.ecosystem,
        "purl": f.component.purl,
        "dependency": f.dependency,
        "advisory": f.advisory,
        "osv_id": f.vuln.id,
        "ids": ids,
        "summary": f.vuln.summary,
        "cvss": f.cvss,
        "cvss_source": f.cvss_source,
        "cvss_approximate": "label" in f.cvss_source,
        "epss": f.intel.epss,
        "epss_percentile": f.intel.epss_percentile,
        "epss_date": f.intel.epss_date,
        "in_kev": f.intel.in_kev,
        "kev_date_added": f.intel.kev_date_added,
        "kev_due_date": f.intel.kev_due_date,
        "kev_ransomware": f.intel.kev_ransomware,
        "sort_score": f.sort_score,
        "fix": f.fix,
        "incomplete": f.incomplete,
        "reasons": list(f.reasons),
    }


def build_report(
    findings: Sequence[Finding],
    components: Sequence[Component],
    *,
    source: str | None = None,
    unchecked: Iterable[Component] = (),
    warnings: Iterable[str] = (),
    generated_at: datetime | None = None,
) -> dict:
    """Everything a person or a CI job needs, as plain dicts and lists."""
    moment = generated_at or datetime.now(UTC)
    counts = dict.fromkeys(TIERS, 0)
    for f in findings:
        counts[f.tier] += 1
    unchecked_list = list(unchecked)
    upgrades = plan_upgrades(findings)
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "exposureintel", "version": _tool_version()},
        "generated_at": moment.replace(microsecond=0).isoformat(),
        "input": {"path": source, "components": len(components)},
        "summary": {
            "findings": len(findings),
            "tiers": counts,
            "incomplete": sum(1 for f in findings if f.incomplete),
            "unchecked": len(unchecked_list),
        },
        "findings": [_finding_dict(f) for f in findings],
        "upgrades": [
            {
                "package": u.component.name,
                "ecosystem": u.component.ecosystem,
                "installed": u.component.version,
                "target": u.target,
                "resolves": u.resolves,
                "unfixed": u.unfixed,
                "worst_tier": u.worst_tier,
                "major_bump": u.major_bump,
                "prerelease_only": u.prerelease_only,
            }
            for u in upgrades
        ],
        "unchecked": [{"package": c.name, "version": c.version} for c in unchecked_list],
        "warnings": list(warnings),
    }


def render_json(report: dict) -> str:
    return json.dumps(report, indent=2, ensure_ascii=False) + "\n"
