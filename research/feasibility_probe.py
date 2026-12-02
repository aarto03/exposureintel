"""Feasibility probe for the retrospective evaluation (research question 2).

Counts how many CVEs that affect PyPI/npm packages appear in CISA's KEV catalog, and how many
entered KEV after a chosen snapshot date. Standard library only.

Usage:
    python3 research/feasibility_probe.py --snapshot 2026-01-01
"""

import argparse
import csv
import json
import sys
import urllib.request
import zipfile
from collections import Counter, defaultdict
from pathlib import Path

HEADERS = {"User-Agent": "exposureintel-research/0.1"}
ECOSYSTEMS = ("PyPI", "npm")
KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)
DUMP_URL = "https://storage.googleapis.com/osv-vulnerabilities/{eco}/all.zip"


def download(eco: str, dest: Path) -> None:
    if dest.exists():
        print(f"  using existing {dest}")
        return
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = DUMP_URL.format(eco=eco)
    print(f"  downloading {url} (this can take a while)")
    request = urllib.request.Request(url, headers=HEADERS)
    partial = dest.with_suffix(".part")
    with urllib.request.urlopen(request, timeout=60) as response, open(partial, "wb") as out:
        while chunk := response.read(1 << 20):
            out.write(chunk)
    partial.rename(dest)


def load_kev(path: Path) -> dict[str, str]:
    """{CVE id: date added}, from the CISA feed (downloaded once, then reused)."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        print(f"  downloading {KEV_URL}")
        request = urllib.request.Request(KEV_URL, headers=HEADERS)
        with urllib.request.urlopen(request, timeout=60) as response:
            path.write_bytes(response.read())
    data = json.loads(path.read_text())
    kev = {v["cveID"].upper(): v["dateAdded"] for v in data.get("vulnerabilities", [])}
    if not kev:
        raise SystemExit(f"No vulnerabilities found in {path}")
    return kev


def scan_dump(zip_path: Path) -> dict[str, str]:
    """{CVE id: earliest published date} for non-withdrawn advisories that carry a CVE id."""
    first_published: dict[str, str] = {}
    with zipfile.ZipFile(zip_path) as archive:
        for name in archive.namelist():
            base = name.rsplit("/", 1)[-1]
            if not base.endswith(".json") or base.startswith("MAL-"):
                continue  # malware reports never carry CVEs, so skip parsing them
            try:
                record = json.loads(archive.read(name))
            except ValueError:
                continue
            if not isinstance(record, dict) or record.get("withdrawn"):
                continue
            ids = [record.get("id", ""), *(record.get("aliases") or [])]
            cves = {i.upper() for i in ids if isinstance(i, str) and i.upper().startswith("CVE-")}
            published = str(record.get("published") or "")[:10]
            if not cves or not published:
                continue
            for cve in cves:
                if cve not in first_published or published < first_published[cve]:
                    first_published[cve] = published
    return first_published


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--snapshot", required=True, help="Snapshot date T, as YYYY-MM-DD")
    parser.add_argument(
        "--kev-file", default=str(Path.home() / "osv-dumps/kev.json"),
        help="Where to keep the downloaded KEV feed",
    )
    parser.add_argument("--dumps", default=str(Path.home() / "osv-dumps"), help="Dump folder")
    parser.add_argument("--out", default="research/out", help="Where to write the CSV")
    parser.add_argument("--no-download", action="store_true", help="Use dumps already on disk")
    args = parser.parse_args()

    snapshot = args.snapshot
    if len(snapshot) != 10 or snapshot[4] != "-" or snapshot[7] != "-":
        raise SystemExit("--snapshot must look like 2026-01-01")

    kev = load_kev(Path(args.kev_file))
    print(f"KEV catalog: {len(kev)} CVEs")

    published: dict[str, str] = {}
    ecosystems_of: dict[str, set[str]] = defaultdict(set)
    for eco in ECOSYSTEMS:
        dump = Path(args.dumps) / f"{eco}.zip"
        if args.no_download:
            if not dump.exists():
                raise SystemExit(f"{dump} not found (drop --no-download to fetch it)")
        else:
            download(eco, dump)
        found = scan_dump(dump)
        print(f"  {eco}: {len(found)} distinct CVEs with advisories")
        for cve, date in found.items():
            ecosystems_of[cve].add(eco)
            published[cve] = min(date, published.get(cve, date))

    in_kev = sorted(cve for cve in published if cve in kev)
    print(f"\nCVEs with a PyPI/npm advisory: {len(published)}")
    print(f"  of which ever listed in KEV:  {len(in_kev)}")
    by_year = Counter(kev[cve][:4] for cve in in_kev)
    print("  KEV additions by year:", dict(sorted(by_year.items())) or "none")

    eligible = [cve for cve, date in published.items() if date < snapshot]
    already = [cve for cve in eligible if cve in kev and kev[cve] <= snapshot]
    events = [cve for cve in eligible if cve in kev and kev[cve] > snapshot]
    print(f"\nSnapshot {snapshot}:")
    print(f"  CVEs with an advisory published before it: {len(eligible)}")
    print(f"  already in KEV at the snapshot:            {len(already)}")
    print(f"  entered KEV afterwards (the 'events'):     {len(events)}")
    if eligible:
        print(f"  event rate among all eligible CVEs:        {len(events) / len(eligible):.3%}")
    if len(events) < 10:
        print(
            "\nHEADS-UP: very few events. Coverage statistics would be weak; consider an earlier\n"
            "snapshot, or lean on the workload comparison and case studies instead."
        )

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"kev_in_pypi_npm_{snapshot}.csv"
    with open(out_file, "w", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(
            ["cve", "ecosystems", "advisory_published", "kev_date_added", "vs_snapshot"]
        )
        for cve in in_kev:
            added = kev[cve]
            relation = "after" if added > snapshot else "on_or_before"
            writer.writerow([
                cve, "+".join(sorted(ecosystems_of[cve])), published[cve], added, relation,
            ])
    print(f"\nWrote {out_file}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit(130)
