"""A single self-contained HTML page: sortable, filterable, with the reasons for every tier."""

from html import escape
from urllib.parse import quote

TIER_ORDER = ("P0", "P1", "P2", "P3")

CSS = """
:root{--bg:#fafafa;--fg:#1d1d1f;--muted:#5f6368;--card:#fff;--line:#dcdde1;--accent:#0b5cad;
--p0:#b3261e;--p1:#b45309;--p2:#8a6d00;--p3:#3f6b3f;--chip:#eef1f5}
@media (prefers-color-scheme:dark){:root:not([data-theme=light]){--bg:#121316;--fg:#ececf0;
--muted:#a0a4ad;--card:#1b1c21;--line:#33353d;--accent:#7db7f5;--p0:#ff8a80;--p1:#ffb74d;
--p2:#e6c84a;--p3:#8fcf8f;--chip:#262830}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
main{max-width:1200px;margin:0 auto;padding:24px 16px}
h1{font-size:1.5rem;margin:0 0 4px}h2{font-size:1.15rem;margin:32px 0 8px}
.muted{color:var(--muted);font-size:.9rem}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px}
.card b{display:block;font-size:1.6rem}
.note{background:var(--card);border:1px solid var(--line);border-left:4px solid var(--accent);
border-radius:6px;padding:10px 14px;margin:12px 0}
.tools{display:flex;flex-wrap:wrap;gap:12px;align-items:center;margin:12px 0}
.tools label{display:inline-flex;gap:4px;align-items:center}
input[type=search]{padding:6px 10px;border:1px solid var(--line);border-radius:6px;
background:var(--card);color:var(--fg);min-width:220px}
.wrap{overflow-x:auto;border:1px solid var(--line);border-radius:8px;background:var(--card)}
table{border-collapse:collapse;width:100%}
th,td{padding:8px 10px;text-align:left;border-bottom:1px solid var(--line);vertical-align:top}
th{font-size:.8rem;text-transform:uppercase;letter-spacing:.04em;color:var(--muted);
white-space:nowrap}
th button{all:unset;cursor:pointer;font:inherit;text-transform:inherit;letter-spacing:inherit}
th button:focus-visible{outline:2px solid var(--accent)}
th[aria-sort=ascending] button::after{content:" \\25B2"}
th[aria-sort=descending] button::after{content:" \\25BC"}
tbody.f tr.main{cursor:pointer}
tbody.f tr.main:hover{background:var(--chip)}
tr.why{display:none}tbody.f.open tr.why{display:table-row}
tr.why td{background:var(--chip);font-size:.9rem}
tr.why ul{margin:4px 0 0 18px;padding:0}
.tier{font-weight:700;white-space:nowrap}
.tier.P0{color:var(--p0)}.tier.P1{color:var(--p1)}.tier.P2{color:var(--p2)}.tier.P3{color:var(--p3)}
.num{font-variant-numeric:tabular-nums;white-space:nowrap}
a{color:var(--accent)}
.hide{display:none!important}
@media print{.tools{display:none}tr.why{display:table-row!important}.wrap{overflow:visible}}
"""

JS = """
(function () {
  var table = document.getElementById('findings');
  if (!table) return;
  var bodies = Array.prototype.slice.call(table.querySelectorAll('tbody.f'));
  var heads = table.querySelectorAll('th[data-col]');
  var boxes = document.querySelectorAll('input[data-tier]');
  var search = document.getElementById('q');
  var count = document.getElementById('shown');

  function cell(body, col) {
    var td = body.querySelector('tr.main').children[col];
    return td.getAttribute('data-v') !== null ? td.getAttribute('data-v') : td.textContent;
  }
  function apply() {
    var on = {};
    boxes.forEach(function (b) { on[b.getAttribute('data-tier')] = b.checked; });
    var q = search.value.trim().toLowerCase();
    var shown = 0;
    bodies.forEach(function (body) {
      var ok = on[body.getAttribute('data-tier')] &&
        (!q || body.textContent.toLowerCase().indexOf(q) !== -1);
      body.classList.toggle('hide', !ok);
      if (ok) shown++;
    });
    count.textContent = shown;
  }
  heads.forEach(function (th) {
    th.querySelector('button').addEventListener('click', function () {
      var col = parseInt(th.getAttribute('data-col'), 10);
      var numeric = th.getAttribute('data-num') === '1';
      var dir = th.getAttribute('aria-sort') === 'ascending' ? -1 : 1;
      heads.forEach(function (h) { h.removeAttribute('aria-sort'); });
      th.setAttribute('aria-sort', dir === 1 ? 'ascending' : 'descending');
      bodies.sort(function (a, b) {
        var x = cell(a, col), y = cell(b, col);
        var r = numeric ? parseFloat(x) - parseFloat(y) : x.localeCompare(y);
        if (isNaN(r) || r === 0) r = a.getAttribute('data-rank') - b.getAttribute('data-rank');
        return r * dir;
      });
      bodies.forEach(function (body) { table.appendChild(body); });
    });
  });
  bodies.forEach(function (body) {
    body.querySelector('tr.main').addEventListener('click', function (e) {
      if (e.target.tagName !== 'A') body.classList.toggle('open');
    });
  });
  boxes.forEach(function (b) { b.addEventListener('change', apply); });
  search.addEventListener('input', apply);
  apply();
})();
"""


def _e(value: object) -> str:
    return escape("" if value is None else str(value), quote=True)


def _cvss(f: dict) -> tuple[str, str]:
    if f["cvss"] is None:
        return "-", "-1"
    mark = "~" if f["cvss_approximate"] else ""
    return f"{mark}{f['cvss']:.1f}", str(f["cvss"])


def _kev(f: dict) -> str:
    if f["in_kev"] is None:
        return "unknown"
    if f["in_kev"]:
        return "YES (ransomware)" if f["kev_ransomware"] else "YES"
    return "no"


def _finding_rows(f: dict, rank: int) -> str:
    cvss_text, cvss_value = _cvss(f)
    epss = "-" if f["epss"] is None else f"{f['epss']:.3f}"
    epss_value = "-1" if f["epss"] is None else str(f["epss"])
    link = f"https://osv.dev/vulnerability/{quote(f['osv_id'], safe='')}"
    summary = f"<br><span class='muted'>{_e(f['summary'])}</span>" if f["summary"] else ""
    reasons = "".join(f"<li>{_e(r)}</li>" for r in f["reasons"])
    return (
        f"<tbody class='f' data-tier='{_e(f['tier'])}' data-rank='{rank}'>"
        "<tr class='main'>"
        f"<td data-v='{TIER_ORDER.index(f['tier'])}'><span class='tier {_e(f['tier'])}'>"
        f"{_e(f['tier'])}</span> <span class='muted'>{_e(f['tier_label'])}</span></td>"
        f"<td>{_e(f['package'])}</td>"
        f"<td>{_e(f['version'])}</td>"
        f"<td><a href='{link}' rel='noopener noreferrer'>{_e(f['advisory'])}</a>{summary}</td>"
        f"<td class='num' data-v='{cvss_value}'>{_e(cvss_text)}</td>"
        f"<td class='num' data-v='{epss_value}'>{_e(epss)}</td>"
        f"<td>{_e(_kev(f))}</td>"
        f"<td>{_e(f['fix'] or 'none')}</td>"
        f"<td>{_e(f['dependency'])}</td>"
        "</tr>"
        f"<tr class='why'><td colspan='9'><b>Why this tier</b><ul>{reasons}</ul></td></tr>"
        "</tbody>"
    )


def _upgrade_rows(report: dict) -> str:
    rows = []
    for u in report["upgrades"]:
        notes = []
        if u["major_bump"]:
            notes.append("major version bump")
        if u["prerelease_only"]:
            notes.append("pre-release only")
        if u["unfixed"]:
            notes.append(f"{u['unfixed']} finding(s) have no fix")
        rows.append(
            "<tr>"
            f"<td><span class='tier {_e(u['worst_tier'])}'>{_e(u['worst_tier'])}</span></td>"
            f"<td>{_e(u['package'])}</td><td>{_e(u['installed'])}</td>"
            f"<td>{_e(u['target'] or 'none')}</td><td class='num'>{_e(u['resolves'])}</td>"
            f"<td>{_e('; '.join(notes))}</td></tr>"
        )
    return "".join(rows)


def render_html(report: dict) -> str:
    summary = report["summary"]
    tiers = summary["tiers"]
    labels = {"P0": "Fix now", "P1": "Fix soon", "P2": "Plan", "P3": "Monitor"}
    cards = "".join(
        f"<div class='card'><span class='tier {t}'>{t}</span> "
        f"<span class='muted'>{labels[t]}</span><b>{_e(tiers[t])}</b></div>"
        for t in TIER_ORDER
    )
    boxes = "".join(
        f"<label><input type='checkbox' data-tier='{t}' checked> {t}</label>" for t in TIER_ORDER
    )
    finding_rows = "".join(_finding_rows(f, i) for i, f in enumerate(report["findings"]))
    notes = []
    if summary["incomplete"]:
        notes.append(
            f"{summary['incomplete']} finding(s) have incomplete threat intelligence "
            "(shown as - or unknown). Unknown is never treated as safe."
        )
    if summary["unchecked"]:
        names = ", ".join(f"{u['package']} {u['version']}" for u in report["unchecked"])
        notes.append(f"Not checked (offline, nothing cached): {names}")
    notes.extend(report["warnings"])
    note_html = "".join(f"<div class='note'>{_e(n)}</div>" for n in notes)
    upgrades = report["upgrades"]
    upgrade_section = (
        "<h2>Upgrade plan</h2><p class='muted'>One target per package: the lowest version that "
        "fixes everything fixable, preferring stable releases.</p><div class='wrap'><table>"
        "<thead><tr><th>Tier</th><th>Package</th><th>Installed</th><th>Upgrade to</th>"
        f"<th>Fixes</th><th>Notes</th></tr></thead><tbody>{_upgrade_rows(report)}</tbody>"
        "</table></div>"
        if upgrades
        else ""
    )
    columns = [
        ("Tier", False),
        ("Package", False),
        ("Version", False),
        ("Advisory", False),
        ("CVSS", True),
        ("EPSS", True),
        ("KEV", False),
        ("Fix", False),
        ("Dependency", False),
    ]
    head = "".join(
        f"<th data-col='{i}' data-num='{1 if num else 0}'><button type='button'>{name}</button></th>"
        for i, (name, num) in enumerate(columns)
    )
    if report["findings"]:
        findings_section = (
            "<h2>Findings</h2>"
            "<p class='muted'>Click a row for the reasons behind its tier; click a column "
            "heading to sort. ~ means the CVSS score is approximated from a severity label.</p>"
            f"<div class='tools'>{boxes}<input type='search' id='q' placeholder='Filter...' "
            "aria-label='Filter findings'><span class='muted'>Showing <span id='shown'></span>"
            f" of {len(report['findings'])}</span></div>"
            f"<div class='wrap'><table id='findings'><thead><tr>{head}</tr></thead>"
            f"{finding_rows}</table></div>"
        )
    else:
        findings_section = (
            "<div class='note'>No known vulnerabilities found. That does not prove the "
            "software is safe.</div>"
        )
    source = report["input"]["path"] or "input"
    return (
        "<!doctype html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width,initial-scale=1'>"
        "<meta http-equiv='Content-Security-Policy' content=\"default-src 'none'; "
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'\">"
        "<title>ExposureIntel report</title>"
        f"<style>{CSS}</style></head><body><main>"
        "<h1>ExposureIntel report</h1>"
        f"<div class='muted'>{_e(source)} &middot; {_e(report['input']['components'])} "
        f"components &middot; generated {_e(report['generated_at'])} &middot; "
        f"exposureintel {_e(report['tool']['version'])}</div>"
        f"<div class='cards'>{cards}</div>{note_html}"
        f"{upgrade_section}{findings_section}"
        f"<script>{JS}</script></main></body></html>\n"
    )
