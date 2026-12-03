import json
import sys

import pytest

from exposureintel import cli
from exposureintel.enrich import Intel, IntelResult, OsvResult, Vulnerability
from exposureintel.ingest import Component

COMP = Component("requests", "2.19.0", "PyPI", "pkg:pypi/requests@2.19.0", True)
VULN = Vulnerability("GHSA-aaa", ("CVE-2099-0001",), "Bad", (), "HIGH", ("2.20.0",), None, None)
QUIET = Intel(("CVE-2099-0001",), False, epss=0.001)


def run(monkeypatch, tmp_path, extra, components=None):
    comps = [COMP] if components is None else components
    monkeypatch.setattr(cli, "load_components", lambda path: comps)
    monkeypatch.setattr(
        cli,
        "find_vulnerabilities",
        lambda c, cache, **kw: OsvResult(vulns={COMP.purl: [VULN]}),
    )
    monkeypatch.setattr(
        cli,
        "enrich_vulnerabilities",
        lambda v, cache, **kw: IntelResult(intel={VULN.id: QUIET}),
    )
    argv = ["exposureintel", "in.json", "--cache-path", str(tmp_path / "c.sqlite"), *extra]
    monkeypatch.setattr(sys, "argv", argv)
    cli.main()


def test_json_to_stdout_is_pure_json(monkeypatch, tmp_path, capsys):
    run(monkeypatch, tmp_path, ["--format", "json"])
    captured = capsys.readouterr()
    report = json.loads(captured.out)  # nothing but JSON on stdout
    assert report["summary"]["findings"] == 1
    assert report["findings"][0]["package"] == "requests"
    assert "Scanned 1 components" in captured.err


def test_html_written_to_file(monkeypatch, tmp_path, capsys):
    out = tmp_path / "report.html"
    run(monkeypatch, tmp_path, ["--format", "html", "-o", str(out)])
    assert out.read_text(encoding="utf-8").startswith("<!doctype html>")
    assert "Report written to" in capsys.readouterr().out


def test_json_file_output(monkeypatch, tmp_path):
    out = tmp_path / "report.json"
    run(monkeypatch, tmp_path, ["--format", "json", "-o", str(out)])
    assert json.loads(out.read_text(encoding="utf-8"))["input"]["path"] == "in.json"


def test_output_flag_needs_a_report_format(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, tmp_path, ["-o", str(tmp_path / "x.txt")])
    assert exc.value.code == 2


def test_upgrades_flag_prints_plan(monkeypatch, tmp_path, capsys):
    run(monkeypatch, tmp_path, ["--upgrades"])
    out = capsys.readouterr().out
    assert "Upgrade to" in out
    assert "2.20.0" in out


def test_no_components_is_an_error_not_a_clean_bill(monkeypatch, tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, tmp_path, [], components=[])
    assert exc.value.code == 2
    assert "nothing was checked" in capsys.readouterr().err


def test_fail_on_still_works_with_json(monkeypatch, tmp_path):
    with pytest.raises(SystemExit) as exc:
        run(monkeypatch, tmp_path, ["--format", "json", "--fail-on", "P2"])
    assert exc.value.code == 1
