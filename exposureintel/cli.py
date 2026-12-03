import argparse
import logging
import sys
from pathlib import Path

from exposureintel.enrich import (
    Cache,
    OsvError,
    default_cache_path,
    enrich_vulnerabilities,
    find_vulnerabilities,
)
from exposureintel.ingest import IngestError, load_components
from exposureintel.report import (
    render_explain,
    render_summary,
    render_table,
    render_upgrades,
)
from exposureintel.report.html_report import render_html
from exposureintel.report.json_report import build_report, render_json
from exposureintel.score import TIERS, plan_upgrades, score_findings


def main() -> None:
    parser = argparse.ArgumentParser(prog="exposureintel")
    parser.add_argument("sbom", help="Path to SBOM or lockfile")
    parser.add_argument("--offline", action="store_true", help="Use only cached data")
    parser.add_argument("--refresh", action="store_true", help="Ignore cached query results")
    parser.add_argument("--cache-path", help="Location of the SQLite cache file")
    parser.add_argument("--explain", action="store_true", help="Show the reasons for each finding")
    parser.add_argument(
        "--upgrades", action="store_true", help="Also print one upgrade target per package"
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "html"),
        default="text",
        help="Output format (default: text)",
    )
    parser.add_argument(
        "-o", "--output", help="Write the json or html report to this file instead of stdout"
    )
    parser.add_argument(
        "--fail-on",
        choices=TIERS,
        help="Exit with code 1 if any finding is at this tier or worse (for CI)",
    )
    args = parser.parse_args()
    if args.output and args.format == "text":
        parser.error("--output needs --format json or --format html")

    logging.basicConfig(level=logging.WARNING, format="warning: %(message)s")
    try:
        components = load_components(args.sbom)
        if not components:
            raise IngestError(f"no components found in {args.sbom}, so nothing was checked")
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

    # When a json/html report goes to stdout, keep stdout clean and send chatter to stderr.
    report_on_stdout = args.format != "text" and not args.output
    info = sys.stderr if report_on_stdout else sys.stdout

    if args.format == "text":
        print(render_summary(findings, len(components)))
        if findings:
            print()
            print(render_table(findings))
            if args.upgrades:
                print()
                print(render_upgrades(plan_upgrades(findings)))
            if args.explain:
                print()
                print(render_explain(findings))
        else:
            print("\nNo known vulnerabilities found. That does not prove the software is safe.")
    else:
        report = build_report(
            findings,
            components,
            source=args.sbom,
            unchecked=result.unchecked,
            warnings=intel.warnings,
        )
        content = render_json(report) if args.format == "json" else render_html(report)
        if args.output:
            try:
                Path(args.output).write_text(content, encoding="utf-8")
            except OSError as exc:
                print(f"error: cannot write {args.output}: {exc}", file=sys.stderr)
                sys.exit(2)
            print(render_summary(findings, len(components)), file=info)
            print(f"\nReport written to {args.output}", file=info)
        else:
            sys.stdout.write(content)
            print(render_summary(findings, len(components)), file=info)

    if args.format == "text" and result.unchecked:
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
