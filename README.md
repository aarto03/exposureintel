# ExposureIntel

**ExposureIntel** is an exploit-aware vulnerability prioritization CLI for PyPI and npm software supply chains. It ingests SBOMs or lockfiles, matches package versions against [OSV.dev](https://osv.dev/), enriches CVEs with [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [FIRST EPSS](https://www.first.org/epss/), deduplicates overlapping advisories, and ranks findings into explainable priority tiers (`P0`–`P3`) with nearest fix-version guidance.

## Quick Start (< 5 Minutes)

### Option A: Docker (Recommended)

    docker pull ghcr.io/aarto03/exposureintel:latest
    docker run --rm -v "$PWD":/data:ro ghcr.io/aarto03/exposureintel:latest /data/demo/requirements.txt --explain

### Option B: Local Python (3.11+)

    git clone https://github.com/aarto03/exposureintel.git
    cd exposureintel
    python -m venv .venv && source .venv/bin/activate
    pip install -r requirements.txt && pip install --no-deps .
    exposureintel demo/requirements.txt --explain

### Common Flags
* `--explain` — Print per-finding tier rationales, KEV dates, EPSS percentiles, and aliases
* `--fail-on {P0,P1,P2,P3}` — Exit with code `1` if any finding meets or exceeds the tier (for CI)
* `--offline` / `--refresh` — Run strictly from the local SQLite cache or force fresh API lookups
* `--cache-path PATH` — Override the SQLite cache location

Supported inputs: **CycloneDX JSON**, **SPDX JSON**, **npm `package-lock.json` (v2/v3)**, and **pinned `requirements.txt`**.

## Priority Tiers

| Tier | Label | Rule |
| :--- | :--- | :--- |
| **P0** | Fix now | Listed in CISA's Known Exploited Vulnerabilities (KEV) catalog |
| **P1** | Fix soon | `EPSS >= 0.10`, or (`CVSS >= 9.0` and `EPSS >= 0.01`), or unscored `CVSS >= 9.0` |
| **P2** | Plan | `CVSS >= 7.0`, or `EPSS >= 0.01`, or missing both severity and exploit data |
| **P3** | Monitor | Low severity and low exploit likelihood |

## Evaluation Results (10 Open-Source Projects)

Evaluated across **10 public PyPI and npm repositories** (`mlflow`, `gradio`, `superset`, `streamlit`, `langchain`, `juice-shop`, `next.js`, `vite`, `n8n`, `strapi`) snapshotted before `2024-06-01`, using a **retrospective time split at `2025-12-01`** (`1,396` total findings; OSV, KEV, and EPSS frozen to `2025-12-01`, with post-cutoff KEV additions held out as ground truth):

| Policy | P0 | P1 | P2 | P3 | P0+P1 Alerts | vs. CVSS-only |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **ExposureIntel** | 1 | 110 | 606 | 679 | **111** | **-83.4%** |
| **CVSS-only** (`>= 7.0` = P0/P1) | 119 | 548 | 617 | 112 | 667 | +0.0% |
| **EPSS-only** (`>= 0.10` = P0/P1) | 41 | 45 | 164 | 1,146 | 86 | -87.1% |
| **KEV-only** | 1 | 0 | 0 | 1,395 | 1 | -99.9% |

* **62.2% of CVSS Critical (`>= 9.0`) findings (`74 / 119`)** had `EPSS < 0.01` and were **not** in CISA KEV.
* **Post-cutoff KEV case study (`CVE-2025-31125`):** Affecting `vite` (`5.2.9` / `5.2.11` in `gradio`), this CVE had CVSS `5.3` and EPSS `0.03446` on `2025-12-01` before entering CISA KEV on `2026-01-22`. `cvss_only` missed it in `P0+P1` despite 667 alerts, `kev_only` ranked it lowest (`P3`), and `exposureintel` placed it in `P2` (`Plan`).
* **Cache performance (`juice-shop` `package-lock.json`, 1,104 components):** `38.92s` cold → `17.46s` warm (`2.2x` faster) → `8.50s` `--offline` (`4.6x` faster).

## Limitations & Future Work

* **No reachability analysis:** ExposureIntel scores package versions in the dependency graph rather than static/dynamic call-graph reachability.
* **Ecosystem scope:** Currently supports PyPI and npm (`requirements.txt`, `package-lock.json` v2/v3, CycloneDX, SPDX); Cargo, Go, and Maven PURLs are skipped.
* **KEV sparsity for libraries:** CISA KEV focuses heavily on OS/network appliances rather than language libraries, making post-cutoff KEV ground truth sparse for PyPI/npm.
* **SBOM provenance loss:** CycloneDX/SPDX inputs do not always encode direct vs. transitive dependency flags, whereas native `package-lock.json` parsing retains them.
* **Future work:** Add reachability filtering, support additional ecosystems (Go, Cargo, Maven), and integrate `--format json` / HTML output for richer CI dashboards.
