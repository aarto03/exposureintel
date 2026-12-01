import sys

import pytest

from exposureintel import cli
from exposureintel.enrich import Intel, IntelResult, OsvResult, Vulnerability
from exposureintel.ingest import Component

COMP = Component("requests", "2.19.0", "PyPI", "pkg:pypi/requests@2.19.0", True)
VULN = Vulnerability("GHSA-aaa", ("CVE-2099-0001",), "Bad", (), "HIGH", ("2.20.0",), None, None)


def run(monkeypatch, tmp_path, extra, intel):
    monkeypatch.setattr(cli, "load_components", lambda path: [COMP])
    monkeypatch.setattr(
        cli,
        "find_vulnerabilities",
        lambda comps, cache, **kw: OsvResult(vulns={COMP.purl: [VULN]}),
    )
    monkeypatch.setattr(
        cli,
        "enrich_vulnerabilities",
        lambda vulns, cache, **kw: IntelResult(intel={VULN.id: intel}),
    )
    argv = ["exposureintel", "in.json", "--cache-path", str(tmp_path / "c.sqlite"), *extra]
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()


def test_prints_summary_and_table(monkeypatch, tmp_path, capsys):
    run(monkeypatch, tmp_path, [], Intel(("CVE-2099-0001",), False, epss=0.001))
    out = capsys.readouterr().out
    assert "Scanned 1 components: 1 findings" in out
    assert "requests" in out
    assert "P2" in out


def test_explain_flag(monkeypatch, tmp_path, capsys):
    run(monkeypatch, tmp_path, ["--explain"], Intel(("CVE-2099-0001",), False, epss=0.001))
    assert "    - " in capsys.readouterr().out


def test_fail_on_trips_at_or_above_threshold(monkeypatch, tmp_path):
    kev = Intel(("CVE-2099-0001",), True, "2022-01-01", "2022-01-22", False, 0.9, 0.99)
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, tmp_path, ["--fail-on", "P1"], kev)
    assert exc.value.code == 1


def test_fail_on_passes_below_threshold(monkeypatch, tmp_path):
    quiet = Intel(("CVE-2099-0001",), False, epss=0.001)  # HIGH label (8.0) means P2
    run(monkeypatch, tmp_path, ["--fail-on", "P1"], quiet)  # P2 is below P1, so no exit
