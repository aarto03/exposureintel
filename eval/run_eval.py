import argparse
import csv
import json
import time
from pathlib import Path

import httpx

from exposureintel.enrich import Cache, Intel, find_vulnerabilities
from exposureintel.enrich.epss import CHUNK, EPSS_URL
from exposureintel.enrich.http import fetch_json
from exposureintel.enrich.kev import kev_url
from exposureintel.ingest import load_components
from exposureintel.score import score_findings


def fetch_kev_split(cutoff: str) -> tuple[dict[str, tuple[str, str, bool]], set[str]]:
    """Return (past_kev_by_cve, future_kev_cves) split at cutoff YYYY-MM-DD."""
    with httpx.Client(timeout=30.0) as client:
        data = fetch_json(client, kev_url(), source="CISA KEV")
    past: dict[str, tuple[str, str, bool]] = {}
    future: set[str] = set()
    for entry in data.get("vulnerabilities") or []:
        cve = (entry.get("cveID") or "").upper()
        added = entry.get("dateAdded") or ""
        if not cve or not added:
            continue
        if added <= cutoff:
            past[cve] = (added, entry.get("dueDate") or "", entry.get("knownRansomwareCampaignUse") == "Known")
        else:
            future.add(cve)
    return past, future


def fetch_historical_epss(cves: list[str], cutoff: str, cache_path: Path) -> dict[str, tuple[float | None, float | None, str | None]]:
    """Fetch EPSS scores as of cutoff date, cached in a local JSON file."""
    cached: dict[str, list] = json.loads(cache_path.read_text()) if cache_path.exists() else {}
    todo = [c for c in sorted(set(cves)) if c not in cached]
    if todo:
        with httpx.Client(timeout=30.0) as client:
            for i in range(0, len(todo), CHUNK):
                chunk = todo[i : i + CHUNK]
                data = fetch_json(
                    client,
                    EPSS_URL,
                    source="FIRST EPSS",
                    params={"cve": ",".join(chunk), "date": cutoff, "limit": len(chunk)},
                )
                returned = {}
                for row in data.get("data") or []:
                    cve = row["cve"].upper()
                    returned[cve] = [
                        float(row["epss"]) if row.get("epss") is not None else None,
                        float(row["percentile"]) if row.get("percentile") is not None else None,
                        row.get("date"),
                    ]
                for cve in chunk:
                    cached[cve] = returned.get(cve, [None, None, None])
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        cache_path.write_text(json.dumps(cached))
    return {k: (v[0], v[1], v[2]) for k, v in cached.items()}


def cvss_only_tier(cvss: float | None) -> str:
    if cvss is None:
        return "P2"
    if cvss >= 9.0:
        return "P0"
    if cvss >= 7.0:
        return "P1"
    if cvss >= 4.0:
        return "P2"
    return "P3"


def epss_only_tier(epss: float | None) -> str:
    if epss is None:
        return "P2"
    if epss >= 0.50:
        return "P0"
    if epss >= 0.10:
        return "P1"
    if epss >= 0.01:
        return "P2"
    return "P3"


def kev_only_tier(in_kev: bool | None) -> str:
    return "P0" if in_kev else "P3"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--targets-dir", default="eval/targets")
    parser.add_argument("--cutoff", default="2024-06-01")
    parser.add_argument("--cache", default="eval/eval_cache.sqlite")
    args = parser.parse_args()

    targets = sorted(
        p for p in Path(args.targets_dir).iterdir() if p.is_file() and p.suffix in {".json", ".txt"}
    )
    if not targets:
        raise SystemExit(f"No .json or .txt targets found in {args.targets_dir}")

    past_kev, future_kev = fetch_kev_split(args.cutoff)
    all_rows = []
    epss_cache_file = Path(f"eval/epss_{args.cutoff}.json")

    with Cache(args.cache) as cache:
        # First pass: ingest & OSV lookup (time-sliced to published <= cutoff)
        project_data = []
        all_cves: set[str] = set()
        for path in targets:
            t0 = time.perf_counter()
            comps = load_components(path)
            osv_res = find_vulnerabilities(comps, cache)
            elapsed = time.perf_counter() - t0
            sliced_vulns = {}
            for purl, vulns in osv_res.vulns.items():
                kept = [v for v in vulns if not v.published or v.published[:10] <= args.cutoff]
                sliced_vulns[purl] = kept
                for v in kept:
                    all_cves.update(c.upper() for c in v.cve_ids)
            project_data.append((path.name, comps, sliced_vulns, elapsed))

        epss_map = fetch_historical_epss(sorted(all_cves), args.cutoff, epss_cache_file)

        # Second pass: build time-sliced Intel and score all 4 policies
        for name, comps, sliced_vulns, elapsed in project_data:
            intel_by_id: dict[str, Intel] = {}
            for vulns in sliced_vulns.values():
                for v in vulns:
                    cves = tuple(c.upper() for c in v.cve_ids)
                    hits = [past_kev[c] for c in cves if c in past_kev]
                    scored = [epss_map[c] for c in cves if c in epss_map and epss_map[c][0] is not None]
                    best_epss = max(scored, key=lambda r: r[0] or 0.0) if scored else (None, None, None)
                    earliest_kev = min(hits, key=lambda h: h[0]) if hits else None
                    intel_by_id[v.id] = Intel(
                        cves=cves,
                        in_kev=bool(hits) if cves else None,
                        kev_date_added=earliest_kev[0] if earliest_kev else None,
                        kev_due_date=earliest_kev[1] if earliest_kev else None,
                        kev_ransomware=any(h[2] for h in hits) if hits else None,
                        epss=best_epss[0],
                        epss_percentile=best_epss[1],
                        epss_date=best_epss[2],
                    )

            findings = score_findings(comps, sliced_vulns, intel_by_id)
            for f in findings:
                is_future_kev = any(c.upper() in future_kev for c in f.vuln.cve_ids)
                all_rows.append({
                    "project": name,
                    "components": len(comps),
                    "osv_sec": round(elapsed, 2),
                    "package": f.component.name,
                    "version": f.component.version,
                    "advisory": f.advisory,
                    "cvss": f.cvss,
                    "epss": f.intel.epss,
                    "in_past_kev": bool(f.intel.in_kev),
                    "future_kev": is_future_kev,
                    "exposureintel": f.tier,
                    "cvss_only": cvss_only_tier(f.cvss),
                    "epss_only": epss_only_tier(f.intel.epss),
                    "kev_only": kev_only_tier(f.intel.in_kev),
                })

    # Write detailed findings CSV
    out_dir = Path("eval")
    with (out_dir / "findings.csv").open("w", newline="") as fp:
        if all_rows:
            writer = csv.DictWriter(fp, fieldnames=list(all_rows[0].keys()))
            writer.writeheader()
            writer.writerows(all_rows)

    # Print and save policy comparison
    total_findings = len(all_rows)
    total_future_kev = sum(1 for r in all_rows if r["future_kev"])
    print(f"\n=== Retrospective Eval (cutoff={args.cutoff}) ===")
    print(f"Projects: {len(project_data)} | Findings: {total_findings} | Post-cutoff KEV CVEs: {total_future_kev}\n")
    print(f"{'Policy':<15} {'P0+P1 Alerts':>13} {'vs CVSS-only':>13} {'Future KEV Caught':>18} {'Recall':>8}")
    print("-" * 72)

    cvss_alerts = sum(1 for r in all_rows if r["cvss_only"] in {"P0", "P1"})
    summary_rows = []
    for policy in ("exposureintel", "cvss_only", "epss_only", "kev_only"):
        alerts = [r for r in all_rows if r[policy] in {"P0", "P1"}]
        caught = sum(1 for r in alerts if r["future_kev"])
        delta = f"{((len(alerts) - cvss_alerts) / cvss_alerts * 100):+.1f}%" if cvss_alerts else "n/a"
        recall = f"{(caught / total_future_kev * 100):.1f}%" if total_future_kev else "n/a"
        print(f"{policy:<15} {len(alerts):>13} {delta:>13} {caught:>18} {recall:>8}")
        summary_rows.append({
            "policy": policy,
            "p0_p1_alerts": len(alerts),
            "vs_cvss_only": delta,
            "future_kev_caught": caught,
            "recall": recall,
        })

    with (out_dir / "summary.csv").open("w", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(summary_rows[0].keys()))
        writer.writeheader()
        writer.writerows(summary_rows)


if __name__ == "__main__":
    main()