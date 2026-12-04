import json
import shutil
import sys
from pathlib import Path

import pytest

from app.cli import main
from app.taint import TaintConfig, analyze_project
from app.taint.report import explain, to_json, to_sarif, to_text

FIXTURES = Path(__file__).parent / "fixtures" / "injection"
SCHEMA = Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json"


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    root = tmp_path_factory.mktemp("fixtures")
    for case in FIXTURES.glob("*.py"):
        shutil.copy(case, root / case.name)
    return root


@pytest.fixture(scope="module")
def report(project):
    return analyze_project(project, TaintConfig())


def test_json_is_deterministic(project, report):
    first = to_json(report)
    assert first == to_json(analyze_project(project, TaintConfig()))
    data = json.loads(first)
    assert first == json.dumps(data, indent=2, sort_keys=True) + "\n"
    assert data["tool"] == "Taint" and len(data["findings"]) == len(report.findings) > 0
    assert len({f["fingerprint"] for f in data["findings"]}) == len(data["findings"])


def test_sarif_validates_and_carries_code_flows(report):
    jsonschema = pytest.importorskip("jsonschema")
    sarif = to_sarif(report)
    jsonschema.validate(sarif, json.loads(SCHEMA.read_text()))
    results = sarif["runs"][0]["results"]
    assert len(results) == len(report.findings)
    kinds = [loc["kinds"] for r in results for loc in r["codeFlows"][0]["threadFlows"][0]["locations"]]
    assert ["source"] in kinds and ["sink"] in kinds and ["assumption"] in kinds


def test_text_marks_assumed_steps_and_explain_finds_fingerprint(report):
    text = to_text(report)
    assert "injection.cmd" in text and "~ " in text
    data = json.loads(to_json(report))
    finding = report.findings[0]
    assert finding.fingerprint in explain(data, finding.fingerprint[:12])
    with pytest.raises(KeyError):
        explain(data, "0" * 64)


def _run(monkeypatch, *argv):
    monkeypatch.setattr(sys, "argv", ["aegis", "taint", *argv])
    return main()


def test_cli_scan_blocks_on_high_findings_and_writes_outputs(monkeypatch, tmp_path, capsys):
    target = tmp_path / "repo"
    target.mkdir()
    shutil.copy(FIXTURES / "sql_dbapi_fstring.py", target)
    out = tmp_path / "out"
    assert _run(monkeypatch, "scan", str(target), "--output", str(out), "--sarif", str(tmp_path / "t.sarif")) == 1
    assert "injection.sql.dbapi" in capsys.readouterr().out
    stored = json.loads((out / "taint-report.json").read_text())
    assert json.loads((tmp_path / "t.sarif").read_text())["version"] == "2.1.0"
    fingerprint = stored["findings"][0]["fingerprint"]
    assert _run(monkeypatch, "explain", fingerprint, "--report", str(out / "taint-report.json")) == 0
    assert "cur.execute(query)" in capsys.readouterr().out


def test_cli_scan_allows_clean_and_medium_only_code(monkeypatch, tmp_path, capsys):
    shutil.copy(FIXTURES / "sql_safe_guard.py", tmp_path)
    shutil.copy(FIXTURES / "sql_unknown_receiver.py", tmp_path)
    assert _run(monkeypatch, "scan", str(tmp_path), "--json") == 0
    assert json.loads(capsys.readouterr().out)["findings"][0]["confidence"] == "MEDIUM"


def test_cli_scan_assume_and_errors(monkeypatch, tmp_path, capsys):
    (tmp_path / "app.py").write_text(
        "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\nMODE = os.getenv('MODE')\n\n\n"
        "@app.get('/x')\ndef x():\n    if MODE == 'vulnerable':\n        os.system(request.args['c'])\n    return ''\n"
    )
    assert _run(monkeypatch, "scan", str(tmp_path), "--assume", "app.MODE=fixed") == 0
    assert _run(monkeypatch, "scan", str(tmp_path / "missing")) == 2
    assert _run(monkeypatch, "scan", str(tmp_path), "--assume", "no-equals") == 2
    assert _run(monkeypatch, "explain", "abc", "--report", str(tmp_path / "missing.json")) == 2
