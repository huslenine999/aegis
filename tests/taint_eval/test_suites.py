"""Harness suites E3 (advisories), E4 (ablation), E6 (fusion) on dev data only; held-out runs need the freeze tag."""

import importlib.util
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("run_taint_benchmark", ROOT / "scripts" / "run_taint_benchmark.py")
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)
RENDER_SPEC = importlib.util.spec_from_file_location("render_taint_results", ROOT / "scripts" / "render_taint_results.py")
render = importlib.util.module_from_spec(RENDER_SPEC)
RENDER_SPEC.loader.exec_module(render)

APP = """from flask import Flask, request
import sqlite3

app = Flask(__name__)


@app.get("/search")
def search():
    term = request.args["q"]
    return {{"rows": sqlite3.connect("a.db").execute({query}).fetchall()}}
"""


def _git(*args, cwd):
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True,
                          capture_output=True, text=True).stdout.strip()


@pytest.mark.parametrize("suite", ["advisories", "ablation", "fusion"])
def test_new_suites_refuse_to_run_without_freeze(tmp_path, suite):
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "run_taint_benchmark.py"), "run", "--suite", suite,
                             "--output", str(tmp_path / "out")],
                            capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert result.returncode != 0 and "frozen" in result.stderr
    assert not (tmp_path / "out").exists()


def test_kept_pairs_follow_the_screening_notes():
    kept = {p["ghsa_id"]: p["class"] for p in bench.kept_pairs()}
    assert len(kept) == 11 and list(kept.values()).count("authz") == 6
    assert "GHSA-r2h2-g46h-8mx8" not in kept  # pretix: y / y but dropped (rule b)


def test_advisory_pair_flagged_on_vuln_and_silent_on_fix(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    _git("init", "-q", cwd=source)
    (source / "app.py").write_text(APP.format(query='"SELECT * FROM t WHERE v = \'" + term + "\'"'))
    _git("add", "-A", cwd=source)
    _git("commit", "-qm", "vuln", cwd=source)
    vuln = _git("rev-parse", "HEAD", cwd=source)
    (source / "app.py").write_text("# fixed\n" + APP.format(query='"SELECT * FROM t WHERE v = ?", (term,)'))
    _git("commit", "-qam", "fix", cwd=source)
    fix = _git("rev-parse", "HEAD", cwd=source)
    cache = tmp_path / "cache"
    _git("clone", "-q", "--no-checkout", str(source), str(cache / "o__r"), cwd=tmp_path)
    monkeypatch.setenv("AEGIS_ADVISORY_REPOS", str(cache))
    pair = {"ghsa_id": "GHSA-test", "class": "injection", "repo": "o/r", "vuln_sha": vuln, "fix_sha": fix,
            "functions": [{"file": "app.py", "function": "search", "line": 7, "end_line": 10}]}
    monkeypatch.setattr(bench, "kept_pairs", lambda: [pair])
    result = bench.run_advisories(["aegis"], tmp_path / "work")
    entry = result["pairs"][0]
    assert entry["vuln_spans"] == [("app.py", 7, 10)] and entry["fix_spans"] == [("app.py", 8, 11)]  # found by name at fix
    assert entry["detectors"]["aegis-all"] == {"vuln": [("app.py", 10)], "fix": []}
    assert result["scores"]["aegis-all"]["all"] == result["scores"]["aegis-all"]["injection"]
    assert {k: result["scores"]["aegis-all"]["all"][k] for k in ("n", "flagged_on_vuln", "silent_on_fix", "both")} == {
        "n": 1, "flagged_on_vuln": 1, "silent_on_fix": 1, "both": 1}
    assert result["scores"]["aegis-all"]["authz"]["n"] == 0
    assert _git("worktree", "list", "--porcelain", cwd=cache / "o__r").count("worktree ") == 1  # checkouts removed
    rows = render.advisories_tables(result)["advisories"]
    assert (rows[0]["detector"], rows[0]["class"], rows[0]["pairs"]) == ("aegis-all", "all", 1)
    assert rows[0]["both"].startswith("1/1 [")


def test_ablation_suite_runs_every_lever(tmp_path, monkeypatch):
    seen = []

    def owasp(checkout, split, detectors, work, ablate):
        seen.append(("owasp", split, tuple(detectors), tuple(sorted(ablate))))
        return {"scores": {"aegis-all": {"overall": {}}}}

    def authz(repos, detectors, work, ablate):
        seen.append(("authz", tuple(detectors), tuple(sorted(ablate))))
        return {"targets": {"vampi": {"modes": {"vuln=1": {}}}}}

    monkeypatch.setattr(bench, "run_owasp", owasp)
    monkeypatch.setattr(bench, "run_authz_targets", authz)
    result = bench.run_ablation(tmp_path, "heldout", tmp_path / "work")
    assert list(result["levers"]) == ["none", "kinds", "guards", "dnf", "interproc", "assume"]
    assert ("owasp", "heldout", ("aegis",), ("dnf",)) in seen and ("authz", ("aegis",), ()) in seen
    assert result["levers"]["kinds"]["authz-targets"] == {"vampi": {"vuln=1": {}}}


def test_fusion_on_the_lab(tmp_path):
    result = bench._lab_fusion(tmp_path, frozenset())["modes"]
    vulnerable, fixed = result["vulnerable"], result["fixed"]
    assert len(vulnerable["violations"]) == 9 and fixed["violations"] == []
    for approach in ("static-only", "dynamic-only", "fused"):
        assert len(vulnerable[approach]["blocked_correct"]) == 9, approach
        assert not vulnerable[approach]["blocked_wrong"] and not fixed[approach]["blocked_wrong"], approach
    assert vulnerable["fused"]["requests"] == vulnerable["dynamic-only"]["requests"] > 0  # every endpoint is a suspect
    assert fixed["fused"]["cases"] == fixed["fused"]["requests"] == 0 < fixed["dynamic-only"]["requests"]
    rows = render.fusion_tables({"targets": {"lab": {"modes": result}}})["fusion"]
    assert [(r["mode"], r["approach"], r["blocked_correct"], r["http_requests"]) for r in rows][:2] == [
        ("fixed", "static-only", 0, "–"), ("fixed", "dynamic-only", 0, fixed["dynamic-only"]["requests"])]
