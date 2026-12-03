"""Collapse many findings into one recommended upgrade per package."""

from collections.abc import Iterable
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version

from exposureintel.ingest import Component

from .engine import TIERS, Finding


@dataclass(frozen=True)
class Upgrade:
    """What to upgrade a single installed component to, and what that achieves."""

    component: Component
    target: str | None  # None when no usable fixed version exists
    resolves: int  # findings that the target fixes
    unfixed: int  # findings with no fixed version we can recommend
    worst_tier: str  # worst tier among all of this component's findings
    major_bump: bool  # the target is a new major version (may break things)
    prerelease_only: bool  # the only fix available is a pre-release


def _pick_fix(installed: Version, fixed_versions: Iterable[str]) -> tuple[Version, str] | None:
    """Lowest fixed version above the installed one, preferring stable releases."""
    stable: list[tuple[Version, str]] = []
    pre: list[tuple[Version, str]] = []
    for text in fixed_versions:
        try:
            candidate = Version(text)
        except InvalidVersion:
            continue
        if candidate <= installed:
            continue
        (pre if candidate.is_prerelease else stable).append((candidate, text))
    if stable:
        return min(stable)
    if pre:
        return min(pre)
    return None


def plan_upgrades(findings: Iterable[Finding]) -> list[Upgrade]:
    """One upgrade per component: the highest of the minimum fixes for its findings."""
    by_component: dict[str, list[Finding]] = {}
    for f in findings:
        by_component.setdefault(f.component.purl, []).append(f)

    plans: list[Upgrade] = []
    for group in by_component.values():
        component = group[0].component
        worst = min(group, key=lambda f: TIERS.index(f.tier)).tier
        try:
            installed: Version | None = Version(component.version)
        except InvalidVersion:
            installed = None

        picks: list[tuple[Version, str]] = []
        if installed is not None:
            for f in group:
                pick = _pick_fix(installed, f.vuln.fixed_versions)
                if pick is not None:
                    picks.append(pick)

        if picks:
            target_version, target_text = max(picks)
            assert installed is not None
            plans.append(
                Upgrade(
                    component=component,
                    target=target_text,
                    resolves=len(picks),
                    unfixed=len(group) - len(picks),
                    worst_tier=worst,
                    major_bump=target_version.major > installed.major,
                    prerelease_only=target_version.is_prerelease,
                )
            )
        else:
            plans.append(
                Upgrade(component, None, 0, len(group), worst, False, False),
            )

    plans.sort(key=lambda u: (TIERS.index(u.worst_tier), -u.resolves, u.component.name))
    return plans
