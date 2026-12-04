"""Taint in the Aegis gate (plan §10.1-10.2): blocking, errors, suppressions, evidence, SARIF, hook."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
import yaml  # type: ignore[import-untyped]

import app.cli as cli
from app.cli import execute_scan, install_hook
from app.cli_reports import verify_evidence_manifest

ROOT = Path(__file__).resolve().parents[2]
AUTHZ = Path(__file__).parent / "fixtures" / "authz"
VULNERABLE = """import os
from flask import Flask, request

app = Flask(__name__)


@app.get("/run")
def run():
    os.system("echo " + request.args["x"])
    return "ok"
"""
FIXED = VULNERABLE.replace('os.system("echo " + request.args["x"])\n    return "ok"', 'return {"x": request.args["x"]}')


def _fake_scanner(command, *, stdout=None, stdout_output_path=None, label="", **_):
    if stdout_output_path:
        Path(stdout_output_path).write_text("[]" if label == "Ruff" else '{"results": {}}')
    elif stdout is not None:
        stdout.write('{"results": {}}')
    return 0


def _project(tmp_path: Path, files: dict[str, str]) -> Path:
    target = tmp_path / "repo"
    target.mkdir()
    for name, text in files.items():
        (target / name).write_text(text)
    return target


def _scan(tmp_path: Path, target: Path, config: dict | None = None, **kwargs):
    config_path = None
    if config is not None:
        config_path = tmp_path / "aegis.yml"
        config_path.write_text(yaml.safe_dump(config))
    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=_fake_scanner):
        return execute_scan(
            str(target), **{"preset": "quick", "strict": True, "quiet": True, "return_summary": True, "tool_timeout": 60,
                            "output_dir": str(tmp_path / "out"), "config_path": str(config_path) if config_path else None,
                            **kwargs},
        )


def _taint(summary: dict) -> dict:
    return next(r for r in summary["results"] if r["tool"] == "Taint")


def test_high_finding_blocks_with_flow_signed_evidence_and_sarif_code_flows(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    summary = _scan(tmp_path, _project(tmp_path, {"app.py": VULNERABLE}), sarif=True)
    assert summary["exit_code"] == 1
    taint = _taint(summary)
    assert taint["status"] == "FAIL" and taint["blocking_issues"] == 1
    (finding,) = taint["findings"]
    assert finding["test_id"] == "injection.cmd" and finding["confidence"] == "HIGH"
    assert [s["role"] for s in finding["flow"]][::len(finding["flow"]) - 1] == ["source", "sink"]
    out = tmp_path / "out"
    assert json.loads((out / "taint-report.json").read_text())["findings"][0]["rule_id"] == "injection.cmd"
    manifest = json.loads((out / "scan-manifest.json").read_text())
    assert "taint-report.json" in {a["name"] for a in manifest["artifacts"]}
    assert verify_evidence_manifest(out / "scan-manifest.json", trust_embedded_key=True)[0]
    (result,) = [r for r in json.loads((out / "aegis.sarif").read_text())["runs"][0]["results"] if r["properties"]["tool"] == "Taint"]
    locations = result["codeFlows"][0]["threadFlows"][0]["locations"]
    assert locations[0]["kinds"] == ["source"] and locations[-1]["kinds"] == ["sink"]
    assert "Flow" in (out / "report.md").read_text()
    assert "Source-to-sink path" in (out / "report.html").read_text()


def test_fixed_code_passes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    summary = _scan(tmp_path, _project(tmp_path, {"app.py": FIXED}))
    assert summary["exit_code"] == 0
    assert _taint(summary)["status"] == "PASS"


def test_engine_fault_is_an_operational_error_under_strict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = _project(tmp_path, {"app.py": FIXED})
    with patch("app.taint.engine.Engine.run", side_effect=RuntimeError("boom")):
        summary = _scan(tmp_path, target)
    assert summary["exit_code"] == 2
    assert "Taint" in summary["operational_failures"]
    with patch("app.taint.engine.Engine.run", side_effect=RuntimeError("boom")):
        assert _scan(tmp_path, target, strict=False)["exit_code"] == 0


def test_limit_in_a_changed_file_is_an_error_under_strict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    shutil.copy(ROOT / "tests/taint/fixtures/injection/sql_recursion.py", tmp_path / "app.py")
    target = _project(tmp_path, {"app.py": (tmp_path / "app.py").read_text()})
    config = {"taint": {"max_summary_iterations": 1}}
    with patch("app.taint.incremental.changed_files", return_value=frozenset({"app.py"})):
        summary = _scan(tmp_path, target, config, changed=True, push_refs="")
    assert summary["exit_code"] == 2 and "Taint" in summary["operational_failures"]


def test_unanalysed_file_is_an_error_under_strict(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = _project(tmp_path, {"app.py": FIXED, "broken.py": "def (:\n"})
    summary = _scan(tmp_path, target)
    assert summary["exit_code"] == 2 and "Taint" in summary["operational_failures"]
    assert _scan(tmp_path, target, strict=False)["exit_code"] == 0


def test_suppression_applies_to_taint_findings(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = {"scan": {"suppressions": [{
        "tool": "Taint", "rule": "injection.cmd", "path": "app.py", "reason": "Reviewed fixture.",
        "approved_by": "security-owner", "ticket": "SEC-1", "expires_at": "2099-01-01",
    }]}}
    summary = _scan(tmp_path, _project(tmp_path, {"app.py": VULNERABLE}), config)
    assert summary["exit_code"] == 0
    applied = json.loads((tmp_path / "out" / "suppressions-report.json").read_text())["applied"]
    assert [a["rule"] for a in applied] == ["injection.cmd"]


def test_block_on_sets_the_confidence_floor(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    target = _project(tmp_path, {"app.py": (AUTHZ / "flask_unbound.py").read_text()})
    summary = _scan(tmp_path, target)
    assert summary["exit_code"] == 0
    assert _taint(summary)["findings"][0]["confidence"] == "MEDIUM"
    shutil.rmtree(tmp_path / "out")
    assert _scan(tmp_path, target, {"taint": {"block_on": "medium"}})["exit_code"] == 1


def test_disabled_taint_is_skipped(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    summary = _scan(tmp_path, _project(tmp_path, {"app.py": VULNERABLE}), {"taint": {"enabled": False}})
    assert summary["exit_code"] == 0
    assert "Taint" not in {r["tool"] for r in summary["results"]}
    assert next(t for t in summary["tools"] if t["name"] == "Taint")["status"] == "skipped"


@pytest.mark.parametrize(("mode", "exit_code"), [("vulnerable", 1), ("fixed", 0)])
def test_lab_with_approved_policy(tmp_path, monkeypatch, mode, exit_code):
    monkeypatch.chdir(tmp_path)
    target = _project(tmp_path, {"bac_lab.py": (ROOT / "app" / "bac_lab.py").read_text()})
    policy = yaml.safe_load((ROOT / "rules/taint/policies/bac-lab.authz.yml").read_text())
    (tmp_path / "lab.authz.yml").write_text(yaml.safe_dump({**policy, "approved_by": "reviewer"}))
    summary = _scan(tmp_path, target, {"taint": {"policy": "lab.authz.yml", "assume": {"mode": mode}}})
    assert summary["exit_code"] == exit_code
    blocking = {f["test_id"] for f in _taint(summary)["findings"] if f["blocking"]}
    assert ("authz.bola.late" in blocking) == (mode == "vulnerable")


def test_scan_cli_flags(monkeypatch, tmp_path):
    seen = {}

    def fake(path, **kwargs):
        seen.update(kwargs)
        return 0

    monkeypatch.setattr(cli, "execute_scan", fake)
    monkeypatch.setattr(sys, "stdin", type("In", (), {"read": lambda self: "a b c d\n"})())
    monkeypatch.setattr(sys, "argv", ["aegis", "scan", str(tmp_path), "--no-strict", "--changed", "--push-refs-stdin"])
    assert cli.main() == 0
    assert seen["strict"] is False and seen["changed"] is True and seen["push_refs"] == "a b c d\n"
    monkeypatch.setattr(sys, "argv", ["aegis", "scan", str(tmp_path)])
    cli.main()
    assert seen["strict"] is None and seen["changed"] is False and seen["push_refs"] is None


def _git(cwd: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, env=env)


def test_pre_push_hook_blocks_a_vulnerable_push(tmp_path, monkeypatch):
    remote, repo, bin_dir = tmp_path / "remote.git", tmp_path / "repo", tmp_path / "bin"
    assert _git(tmp_path, "init", "-q", "--bare", str(remote)).returncode == 0
    repo.mkdir()
    bin_dir.mkdir()
    shim = bin_dir / "aegis"
    shim.write_text(f'#!/bin/sh\nPYTHONPATH="{ROOT}" exec "{sys.executable}" -P -m app.cli "$@"\n')
    shim.chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}", "XDG_CACHE_HOME": str(tmp_path / "cache")}
    for args in (("init", "-q", "-b", "main"), ("config", "user.email", "t@example.invalid"), ("config", "user.name", "t"),
                 ("remote", "add", "origin", str(remote))):
        assert _git(repo, *args).returncode == 0
    monkeypatch.chdir(repo)
    assert install_hook() == 0
    hook = (repo / ".git" / "hooks" / "pre-push").read_text()
    assert "--preset quick --changed --push-refs-stdin --strict" in hook

    (repo / "app.py").write_text(FIXED)
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-qm", "fixed")
    clean = _git(repo, "push", "-q", "origin", "main", env=env)
    assert clean.returncode == 0, clean.stdout + clean.stderr

    (repo / "app.py").write_text(VULNERABLE)
    _git(repo, "commit", "-qam", "vulnerable")
    blocked = _git(repo, "push", "-q", "origin", "main", env=env)
    assert blocked.returncode != 0
    assert "injection.cmd" in blocked.stdout + blocked.stderr
    assert _git(remote, "log", "--oneline", "main").stdout.count("\n") == 1
