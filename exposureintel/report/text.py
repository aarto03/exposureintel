"""Plain-text output for the terminal: a ranked table, a summary, and per-finding reasons."""

from collections.abc import Sequence

from exposureintel.score import TIER_LABELS, TIERS, Finding, Upgrade

HEADERS = ("Tier", "Package", "Version", "Advisory", "CVSS", "EPSS", "KEV", "Fix", "Dep")
MAX_WIDTHS = {"Package": 28, "Version": 14, "Advisory": 22, "Fix": 14}


def _clip(text: str, width: int | None) -> str:
    if width is None or len(text) <= width:
        return text
    return text[: width - 3] + "..."


def _row(f: Finding) -> tuple[str, ...]:
    if f.cvss is None:
        cvss = "-"
    else:
        approx = "~" if "label" in f.cvss_source else ""
        cvss = f"{approx}{f.cvss:.1f}"
    epss = f"{f.intel.epss:.3f}" if f.intel.epss is not None else "-"
    if f.intel.in_kev is None:
        kev = "?"
    elif f.intel.in_kev:
        kev = "YES (R)" if f.intel.kev_ransomware else "YES"
    else:
        kev = "no"
    return (
        f.tier,
        f.component.name,
        f.component.version,
        f.advisory,
        cvss,
        epss,
        kev,
        f.fix or "none",
        f.dependency,
    )


def render_table(findings: Sequence[Finding]) -> str:
    rows = [_row(f) for f in findings]
    clipped = [
        tuple(_clip(cell, MAX_WIDTHS.get(HEADERS[i])) for i, cell in enumerate(row))
        for row in rows
    ]
    widths = [max(len(h), *(len(r[i]) for r in clipped)) for i, h in enumerate(HEADERS)]

    def line(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    out = [line(HEADERS), line(["-" * w for w in widths])]
    out.extend(line(r) for r in clipped)
    out.append("")
    out.append("(R) known ransomware use   ~ approximate CVSS from severity label   ? unknown")
    return "\n".join(out)


def render_summary(findings: Sequence[Finding], component_count: int) -> str:
    counts = {tier: 0 for tier in TIERS}
    for f in findings:
        counts[f.tier] += 1
    lines = [f"Scanned {component_count} components: {len(findings)} findings"]
    for tier in TIERS:
        lines.append(f"  {tier} {TIER_LABELS[tier].lower():<9}{counts[tier]:>4}")
    incomplete = sum(1 for f in findings if f.incomplete)
    if incomplete:
        lines.append(f"{incomplete} finding(s) have incomplete intel (shown as - or ? above)")
    return "\n".join(lines)


def render_explain(findings: Sequence[Finding]) -> str:
    blocks = []
    for f in findings:
        head = f"[{f.tier}] {f.component.name} {f.component.version}  {f.advisory}"
        if f.vuln.summary:
            head += f"  {_clip(f.vuln.summary, 70)}"
        blocks.append("\n".join([head, *(f"    - {reason}" for reason in f.reasons)]))
    return "\n\n".join(blocks)


def render_upgrades(upgrades: Sequence[Upgrade]) -> str:
    """One line per package: what to upgrade to and what that fixes."""
    headers = ("Tier", "Package", "Installed", "Upgrade to", "Fixes", "Notes")
    rows = []
    for u in upgrades:
        notes = []
        if u.major_bump:
            notes.append("major version bump")
        if u.prerelease_only:
            notes.append("pre-release only")
        if u.unfixed:
            notes.append(f"{u.unfixed} finding(s) have no fix")
        rows.append(
            (
                u.worst_tier,
                _clip(u.component.name, MAX_WIDTHS["Package"]),
                _clip(u.component.version, MAX_WIDTHS["Version"]),
                _clip(u.target or "none", MAX_WIDTHS["Fix"]),
                str(u.resolves),
                "; ".join(notes),
            )
        )
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(headers)]

    def line(cells: Sequence[str]) -> str:
        return "  ".join(cell.ljust(widths[i]) for i, cell in enumerate(cells)).rstrip()

    out = [line(headers), line(["-" * w for w in widths])]
    out.extend(line(r) for r in rows)
    return "\n".join(out)
