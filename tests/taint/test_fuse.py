"""Dynamic proof and fusion (plan §3.9, §11): target-case emission, the fusion table, the lab end to end, VAmPI smoke."""

import json
import os
import shutil
import sys
from pathlib import Path

import pytest

from app.bac_lab import local_bac_lab
from app.bac_target import run_target, validate_target
from app.cli import main
from app.cli_reports import verify_evidence_manifest
from app.taint import TaintConfig, analyze_project
from app.taint.fuse import emit_target_cases, export_fused, fuse
from app.taint.policy import load_policy
from app.taint.report import to_dict

ROOT = Path(__file__).resolve().parents[2]
LAB_POLICY = ROOT / "rules" / "taint" / "policies" / "bac-lab.authz.yml"
VAMPI_TARGET = ROOT / "benchmarks" / "taint" / "targets" / "vampi-v1.json"


@pytest.fixture(scope="module")
def lab_root(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab")
    shutil.copy(ROOT / "app" / "bac_lab.py", root / "bac_lab.py")
    return root


@pytest.fixture(scope="module")
def lab_reports(lab_root):
    policy = load_policy(LAB_POLICY)
    return {mode: to_dict(analyze_project(lab_root, TaintConfig(assume={"mode": mode}), policy=policy))
            for mode in ("vulnerable", "fixed")}


def _finding(endpoint, label="AUTHN_ONLY", rule_id="authz.bola.authn_only", **changes):
    return {"rule_id": rule_id, "label": label, "endpoint": endpoint, "confidence": "MEDIUM", "severity": "HIGH",
            "kind": "UNBOUND_OBJ", "cwe": 639, "flow": [], "fingerprint": f"fp-{endpoint}-{label}", "path": "a.py",
            "line": 1, "function": "f", "fix_hint": "", "leaky": [], "tool": "Taint", **changes}


def _result(method, path, status, expected_allowed=False, case_id=None):
    return {"id": case_id or f"{method}-{path}".replace("/", "-").strip("-"), "method": method, "path": path,
            "status": status, "expected_allowed": expected_allowed}


def _fused(findings, results):
    return {f["endpoint"] or f["fingerprint"]: f for f in fuse({"findings": findings}, {"target_id": "t", "status": "blocked", "results": results})["findings"]}


def test_emission_covers_every_lab_suspect_unreviewed_in_a_safe_order(lab_reports):
    policy = load_policy(LAB_POLICY)
    target = emit_target_cases(lab_reports["vulnerable"], policy)
    assert target["reviewed"] is False
    validate_target(target)
    endpoints = {f["endpoint"] for f in lab_reports["vulnerable"]["findings"] if f["rule_id"].startswith("authz.")}
    assert len(target["cases"]) == len(endpoints) == 9
    # Reads first, then object writes, the delete, and the function-level write that disables the owner last.
    assert [case["method"] for case in target["cases"]] == ["GET"] * 5 + ["PATCH", "PUT", "DELETE", "POST"]
    assert [case["path"] for case in target["cases"][-2:]] == ["/documents/alice-private-1", "/admin/users/alice/disable"]
    assert all(case["actor"] == "bob" and not case["expected_allowed"] for case in target["cases"])
    bodies = [case["body"]["title"] for case in target["cases"] if case["method"] in {"PUT", "PATCH"}]
    assert len(set(bodies)) == len(bodies)  # each write leaves a distinct mark on the owner's view
    assert emit_target_cases(lab_reports["fixed"], policy) is None


@pytest.mark.parametrize(("label", "status", "verdict", "confidence"), [
    ("AUTHN_ONLY", "violation", "PROVEN", "HIGH"),
    ("LATE", "violation", "PROVEN", "HIGH"),
    ("UNBOUND", "no_violation", "SUSPECT", "MEDIUM"),
    ("UNBOUND", "inconclusive", "SUSPECT", "MEDIUM"),
    ("OPAQUE", "violation", "PROVEN", "HIGH"),
    ("OPAQUE", "no_violation", "PASS", "LOW"),
])
def test_fusion_table(label, status, verdict, confidence):
    fused = _fused([_finding("GET /docs/{doc_id}", label)], [_result("GET", "/docs/alice-1", status)])
    finding = fused["GET /docs/{doc_id}"]
    assert (finding["verdict"], finding["confidence"], finding["static_confidence"]) == (verdict, confidence, "MEDIUM")
    assert finding["dynamic_cases"] == ["GET--docs-alice-1"]


def test_fusion_matches_templates_by_whole_segments_and_ignores_controls():
    fused = _fused([_finding("GET /docs/{doc_id}"), _finding("GET /docs/{doc_id}/export")], [
        _result("GET", "/docs/a/export", "violation"),
        _result("GET", "/docs/a", "violation", expected_allowed=True),
        _result("DELETE", "/docs/a", "violation"),
    ])
    assert fused["GET /docs/{doc_id}"]["proof"] == "untested"
    assert fused["GET /docs/{doc_id}/export"]["verdict"] == "PROVEN"
    assert fused["DELETE /docs/a"]["verdict"] == "WRONG_CHECK"  # proven at runtime, no static suspect


def test_fusion_keeps_injection_findings_and_is_deterministic():
    injection = _finding("", "", rule_id="injection.sql", confidence="HIGH", kind="USER", fingerprint="inj")
    static, dynamic = {"findings": [injection]}, {"target_id": "t", "status": "allowed", "results": []}
    first = fuse(static, dynamic)
    assert first["findings"] == [injection]
    assert json.dumps(first, sort_keys=True) == json.dumps(fuse(static, dynamic), sort_keys=True)


def test_export_signs_and_gates_like_static_findings(tmp_path):
    fused = fuse({"findings": [_finding("GET /docs/{doc_id}")]},
                 {"target_id": "t", "status": "blocked", "results": [_result("GET", "/docs/a", "violation")]})
    exit_code, manifest = export_fused(fused, tmp_path / "out")
    assert exit_code == 1
    assert verify_evidence_manifest(manifest, trust_embedded_key=True)[0]
    assert json.loads((tmp_path / "out" / "taint-fused.json").read_text()) == fused
    suspect = fuse({"findings": [_finding("GET /docs/{doc_id}")]}, {"target_id": "t", "status": "allowed", "results": []})
    assert export_fused(suspect, tmp_path / "suspect")[0] == 0
    errored = fuse({"findings": []}, {"target_id": "t", "status": "error", "results": []})
    assert export_fused(errored, tmp_path / "errored")[0] == 2


def _prove(mode: str, cases: dict, monkeypatch, tmp_path) -> dict:
    with local_bac_lab(mode) as lab:
        for actor in ("alice", "bob", "admin"):
            monkeypatch.setenv(f"AEGIS_BAC_{actor.upper()}", f"Bearer {lab.tokens[actor]}")
        return run_target(target={**cases, "base_url": lab.base_url, "reviewed": True}, allow_writes=True,
                          output_dir=tmp_path / mode)


def test_lab_vulnerable_suspects_are_proven_and_fixed_has_none(lab_reports, monkeypatch, tmp_path):
    cases = emit_target_cases(lab_reports["vulnerable"], load_policy(LAB_POLICY))
    vulnerable = fuse(lab_reports["vulnerable"], _prove("vulnerable", cases, monkeypatch, tmp_path))
    authz = [f for f in vulnerable["findings"] if f["rule_id"].startswith("authz.")]
    assert authz and {f["verdict"] for f in authz} == {"PROVEN"}
    assert vulnerable["counts"]["PROVEN"] == len(authz)
    fixed_dynamic = _prove("fixed", cases, monkeypatch, tmp_path)
    assert {r["status"] for r in fixed_dynamic["results"]} == {"no_violation"}
    fixed = fuse(lab_reports["fixed"], fixed_dynamic)
    assert not any(f.get("verdict") in {"PROVEN", "WRONG_CHECK"} for f in fixed["findings"])


def test_cli_emits_cases_and_fuses(lab_root, lab_reports, tmp_path, monkeypatch, capsys):
    cases = tmp_path / "cases.json"
    monkeypatch.setattr(sys, "argv", ["aegis", "taint", "scan", str(lab_root), "--assume", "mode=vulnerable",
                                      "--policy", str(LAB_POLICY), "--emit-target-cases", str(cases),
                                      "--output", str(tmp_path / "static")])
    main()
    assert json.loads(cases.read_text()) == emit_target_cases(lab_reports["vulnerable"], load_policy(LAB_POLICY))
    dynamic = tmp_path / "dynamic.json"
    dynamic.write_text(json.dumps({"target_id": "t", "status": "allowed", "results": []}))
    monkeypatch.setattr(sys, "argv", ["aegis", "taint", "fuse", "--static", str(tmp_path / "static" / "taint-report.json"),
                                      "--dynamic", str(dynamic), "--output", str(tmp_path / "fused")])
    assert main() == 0  # lab policy unapproved: static MEDIUM, nothing proven → SUSPECT warnings
    assert "SUSPECT" in capsys.readouterr().out
    assert (tmp_path / "fused" / "scan-manifest.json").is_file()


def test_vampi_target_is_valid_and_unreviewed():
    target = json.loads(VAMPI_TARGET.read_text())
    assert target["reviewed"] is False
    validate_target(target)


@pytest.mark.skipif(not os.environ.get("AEGIS_VAMPI_SMOKE"), reason="needs a running VAmPI (scripts/vampi_setup.sh)")
def test_vampi_pipeline_smoke(tmp_path):
    """Pipeline only: one case through run_target and fuse; verdicts are held-out and not asserted (plan §13.1)."""
    target = json.loads(VAMPI_TARGET.read_text())
    target = {**target, "reviewed": True, "cases": target["cases"][:1]}
    dynamic = run_target(target=target, allow_writes=False, output_dir=tmp_path / "dynamic")
    static = to_dict(analyze_project(Path(os.environ["AEGIS_VAMPI_SMOKE"]), TaintConfig(assume={"vuln": 1})))
    exit_code, manifest = export_fused(fuse(static, dynamic), tmp_path / "fused")
    assert exit_code in {0, 1, 2} and verify_evidence_manifest(manifest, trust_embedded_key=True)[0]
