import argparse
import logging
import sys

from exposureintel.enrich import (
    Cache,
    OsvError,
    default_cache_path,
    enrich_vulnerabilities,
    find_vulnerabilities,
)
from exposureintel.ingest import IngestError, load_components
from exposureintel.report import render_explain, render_summary, render_table
from exposureintel.score import TIERS, score_findings


def main() -> None:
    parser = argparse.ArgumentParser(prog="exposureintel")
    parser.add_argument("sbom", help="Path to SBOM or lockfile")
    parser.add_argument("--offline", action="store_true", help="Use only cached data")
    parser.add_argument("--refresh", action="store_true", help="Ignore cached query results")
    parser.add_argument("--cache-path", help="Location of the SQLite cache file")
    parser.add_argument("--explain", action="store_true", help="Show the reasons for each finding")
    parser.add_argument(
        "--fail-on",
        choices=TIERS,
        help="Exit with code 1 if any finding is at this tier or worse (for CI)",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.WARNING, format="warning: %(message)s")
    try:
        components = load_components(args.sbom)
        with Cache(args.cache_path or default_cache_path()) as cache:
            result = find_vulnerabilities(
                components, cache, offline=args.offline, refresh=args.refresh
            )
            all_vulns = [v for vulns in result.vulns.values() for v in vulns]
            intel = enrich_vulnerabilities(
                all_vulns, cache, offline=args.offline, refresh=args.refresh
            )
    except IngestError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(2)
    except OsvError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(3)

    findings = score_findings(components, result.vulns, intel.intel)

    print(render_summary(findings, len(components)))
    if findings:
        print()
        print(render_table(findings))
        if args.explain:
            print()
            print(render_explain(findings))
    else:
        print("\nNo known vulnerabilities found. That does not prove the software is safe.")

    if result.unchecked:
        names = ", ".join(f"{c.name} {c.version}" for c in result.unchecked)
        print(f"\nNot checked (offline, nothing cached): {names}")
    for warning in intel.warnings:
        print(f"warning: {warning}", file=sys.stderr)

    if args.fail_on:
        limit = TIERS.index(args.fail_on)
        failing = [f for f in findings if TIERS.index(f.tier) <= limit]
        if failing:
            print(
                f"error: {len(failing)} finding(s) at {args.fail_on} or worse", file=sys.stderr
            )
            sys.exit(1)


if __name__ == "__main__":
    main()
