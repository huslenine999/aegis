import re
import shutil
from collections import Counter
from pathlib import Path

import pytest

from app.taint import TaintConfig, analyze_project

FIXTURES = Path(__file__).parent / "fixtures" / "injection"
CASES = sorted(FIXTURES.glob("*.py"))
EXPECT = re.compile(r"#\s*expect:\s*([\w.]+)(?:\s+(high|medium|low))?")
SINK_CLASSES = ("sql", "cmd", "code", "path", "ssrf", "deser", "ssti", "redirect", "xpath", "ldap", "xxe", "xss")


def _expected(case: Path) -> list[tuple[str, int, str]]:
    return sorted(
        (m.group(1), number, (m.group(2) or "high").upper())
        for number, line in enumerate(case.read_text().splitlines(), 1)
        for m in EXPECT.finditer(line)
    )


def _analyze(case: Path, tmp_path: Path):
    shutil.copy(case, tmp_path / case.name)
    return analyze_project(tmp_path, TaintConfig())


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_injection_fixture(case, tmp_path):
    report = _analyze(case, tmp_path)
    found = sorted((f.rule_id.removeprefix("injection."), f.line, f.confidence) for f in report.findings)
    assert found == _expected(case)


def test_every_sink_class_has_three_vulnerable_and_three_safe_fixtures():
    vulnerable, safe = Counter(), Counter()
    for case in CASES:
        kind = case.stem.split("_")[0]
        if _expected(case):
            vulnerable[kind] += 1
        elif "_safe_" in case.stem:
            safe[kind] += 1
    for kind in SINK_CLASSES:
        assert vulnerable[kind] >= 3 and safe[kind] >= 3, kind


def test_flow_runs_from_source_through_helpers_to_sink(tmp_path):
    report = _analyze(FIXTURES / "sql_helper_summary.py", tmp_path)
    (finding,) = report.findings
    roles = [step.role for step in finding.flow]
    assert roles[0] == "source" and roles[-1] == "sink"
    assert "flask.request.args" in finding.flow[0].note
    assert any(step.role == "call" and "run_query" in step.code for step in finding.flow)
    assert finding.function.endswith("run_query")
    assert finding.endpoint == "GET /t"
    assert finding.cwe == 89 and finding.severity == "HIGH"


def test_namespace_helpers_and_app_parameter_routes(tmp_path):
    """`helpers/` without __init__.py (PEP 420), a request wrapper class, a helper's return type, `def register(app)`."""
    shutil.copytree(FIXTURES.parent / "namespace", tmp_path, dirs_exist_ok=True)
    report = analyze_project(tmp_path, TaintConfig())
    (finding,) = report.findings
    assert (finding.rule_id, finding.path, finding.line) == ("injection.ldap", "web.py", 12)
    assert finding.confidence == "HIGH" and finding.endpoint == "GET /people"
    assert "self.request.args" in finding.flow[0].note


def test_assumed_step_lowers_confidence(tmp_path):
    report = _analyze(FIXTURES / "cmd_assumed_propagation.py", tmp_path)
    (finding,) = report.findings
    assert finding.confidence == "MEDIUM"
    assert any(step.assumed and "mylib.normalize" in step.note for step in finding.flow)


def test_assumptions_prune_dead_branches(tmp_path):
    (tmp_path / "app.py").write_text(
        "import os\nfrom flask import Flask, request\n\napp = Flask(__name__)\nMODE = os.getenv('MODE')\n\n\n"
        "@app.get('/x')\ndef x():\n    if MODE == 'vulnerable':\n        os.system(request.args['c'])\n    return ''\n"
    )
    assert len(analyze_project(tmp_path, TaintConfig()).findings) == 1
    report = analyze_project(tmp_path, TaintConfig(assume={"app.MODE": "fixed"}))
    assert report.findings == () and report.assumptions == {"app.MODE": "fixed"}


def test_hostile_input_is_bounded(tmp_path):
    (tmp_path / "deep.py").write_text("x = " + "(" * 100 + "1" + ")" * 100 + "\n")
    (tmp_path / "big.py").write_text("y = 1\n" * 50)
    (tmp_path / "loop.py").write_text(
        "from flask import request\n\ndef f():\n    s = request.args['a']\n    while True:\n        s = s + s\n"
    )
    report = analyze_project(tmp_path, TaintConfig(max_file_bytes=250))
    assert "big.py" in report.skipped_large and report.findings == ()
