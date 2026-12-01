"""Small CVSS v3 base-score calculator, plus a fallback for advisories without a usable vector."""

import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}

# Advisory severity labels carry no exact number, so use a representative score for each band.
_LABEL_SCORES = {"LOW": 3.0, "MODERATE": 5.5, "MEDIUM": 5.5, "HIGH": 8.0, "CRITICAL": 9.5}


def _roundup(value: float) -> float:
    """The CVSS v3.1 'Roundup' function (avoids floating-point surprises)."""
    whole = round(value * 100000)
    if whole % 10000 == 0:
        return whole / 100000.0
    return (math.floor(whole / 10000) + 1) / 10.0


def v3_base_score(vector: str) -> float | None:
    """Compute the base score of a CVSS v3.0/v3.1 vector, or None if it can't be read."""
    parts = vector.strip().split("/")
    if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        return None
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or key in metrics:
            return None
        metrics[key] = value
    try:
        scope_changed = {"U": False, "C": True}[metrics["S"]]
        privileges = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        exploitability = (
            8.22 * _AV[metrics["AV"]] * _AC[metrics["AC"]] * privileges * _UI[metrics["UI"]]
        )
        iss = 1 - (1 - _CIA[metrics["C"]]) * (1 - _CIA[metrics["I"]]) * (1 - _CIA[metrics["A"]])
    except KeyError:
        return None

    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    total = impact + exploitability
    if scope_changed:
        total *= 1.08
    return _roundup(min(total, 10.0))


def label_score(label: str | None) -> float | None:
    """Map a severity label such as 'HIGH' to a representative score."""
    return _LABEL_SCORES.get(label.strip().upper()) if label else None


def best_cvss(
    vectors: tuple[tuple[str, str], ...], db_label: str | None
) -> tuple[float | None, str]:
    """Pick the best available severity score and say where it came from.

    Preference order: the highest computed CVSS v3 score among the vectors, then the
    advisory's severity label. CVSS v4 and v2 vectors are not computed here; advisories
    that only have those use the label instead.
    """
    scored: list[tuple[float, str]] = []
    for kind, vector in vectors:
        value = v3_base_score(vector) if kind == "CVSS_V3" else None
        if value is not None:
            scored.append((value, vector))
    if scored:
        score, best_vector = max(scored)
        return score, best_vector.split("/")[0].replace("CVSS:", "CVSS v") + " base score"
    approx = label_score(db_label)
    if approx is not None:
        return approx, f"advisory severity label '{(db_label or '').upper()}' (approximate)"
    return None, "no severity data"
