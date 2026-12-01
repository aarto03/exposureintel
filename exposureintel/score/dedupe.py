"""Merge advisories that describe the same CVE (e.g. a GHSA record and a PYSEC record)."""

from collections.abc import Iterable, Mapping, Sequence

from exposureintel.enrich import Intel, Vulnerability

from .cvss import label_score


def _unique(items: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(items))


def _groups(vulns: Sequence[Vulnerability]) -> list[list[Vulnerability]]:
    """Group advisories that share at least one CVE id; the rest stay on their own."""
    parent = list(range(len(vulns)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first_seen: dict[str, int] = {}
    for i, vuln in enumerate(vulns):
        for cve in vuln.cve_ids:
            if cve in first_seen:
                parent[find(i)] = find(first_seen[cve])
            else:
                first_seen[cve] = i

    groups: dict[int, list[Vulnerability]] = {}
    for i, vuln in enumerate(vulns):
        groups.setdefault(find(i), []).append(vuln)
    return list(groups.values())


def _merge(group: list[Vulnerability]) -> Vulnerability:
    """Combine duplicate advisories into one record that keeps the most alarming data."""
    rep = min(group, key=lambda v: (not v.id.startswith("GHSA-"), v.id))
    if len(group) == 1:
        return rep
    ordered = [rep, *(v for v in group if v is not rep)]
    labels = [v.db_severity for v in group if v.db_severity]
    return Vulnerability(
        id=rep.id,
        aliases=_unique(i for v in ordered for i in (v.id, *v.aliases) if i != rep.id),
        summary=next((v.summary for v in ordered if v.summary), ""),
        severity_vectors=_unique_pairs(s for v in ordered for s in v.severity_vectors),
        db_severity=max(labels, key=lambda label: label_score(label) or 0.0, default=None),
        fixed_versions=_unique(f for v in ordered for f in v.fixed_versions),
        published=min((v.published for v in group if v.published), default=None),
        modified=max((v.modified for v in group if v.modified), default=None),
    )


def _unique_pairs(items: Iterable[tuple[str, str]]) -> tuple[tuple[str, str], ...]:
    return tuple(dict.fromkeys(items))


def _best_intel(group: list[Vulnerability], intel_by_id: Mapping[str, Intel]) -> Intel:
    candidates = [intel_by_id[v.id] for v in group if v.id in intel_by_id]
    if not candidates:
        return Intel()
    return max(
        candidates,
        key=lambda i: (i.in_kev is True, i.epss if i.epss is not None else -1.0, len(i.cves)),
    )


def merge_advisories(
    vulns: Sequence[Vulnerability], intel_by_id: Mapping[str, Intel]
) -> list[tuple[Vulnerability, Intel]]:
    """One (vulnerability, intel) pair per distinct CVE, however many advisories describe it."""
    return [(_merge(group), _best_intel(group, intel_by_id)) for group in _groups(vulns)]
