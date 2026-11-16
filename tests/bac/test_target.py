import json
import sys
from pathlib import Path

import pytest

from app.bac import probe_target, readback_target, run_research
from app.bac_benchmark import combined_prediction
from app.bac_config import intended_permission
from app.bac_lab import local_bac_lab
from app.bac_target import run_target, validate_target
from app.cli import main


def _credential(name):
    return {"header": "Authorization", "value_env": f"AEGIS_BAC_{name}"}


def _target(**changes):
    target = {
        "schema_version": 2, "target_id": "unit", "base_url": "http://127.0.0.1:8000", "reviewed": True,
        "actors": {"alice": _credential("ALICE"), "bob": _credential("BOB"), "guest": None},
        "cases": [{"id": "bob-reads-alice-doc", "actor": "bob", "owner": "alice", "method": "GET",
                   "path": "/documents/alice-private-1", "readback_path": "/documents/alice-private-1",
                   "body": None, "expected_allowed": False}],
    }
    return {**target, **changes}


def _case(**changes):
    return _target(cases=[{**_target()["cases"][0], **changes}])


@pytest.fixture
def credentials(monkeypatch):
    for name in ("ALICE", "BOB"):
        monkeypatch.setenv(f"AEGIS_BAC_{name}", f"Bearer unit-{name.lower()}")


@pytest.mark.parametrize("base_url", [
    "http://localhost:8000", "https://127.0.0.1:8000", "http://127.0.0.1", "http://127.0.0.1:8000/api",
    "http://127.0.0.1:8000/", "http://user:pw@127.0.0.1:8000", "http://0.0.0.0:8000", "http://example.com:8000", 8000,
])
def test_rejects_non_loopback_origin(base_url):
    with pytest.raises(ValueError):
        validate_target(_target(base_url=base_url))


@pytest.mark.parametrize("target", [
    {**_target(), "extra": 1},
    _target(schema_version=1),
    _target(reviewed="yes"),
    _target(actors={"alice": {**_credential("A"), "token": "x"}, "guest": None}),
    _target(actors={"alice": {"header": "Authorization", "value_env": "lower"}, "guest": None}),
    _case(extra=1),
    _case(path="@evil.com"),
    _case(path="http://evil.com/x"),
    _case(readback_path="/x\r\nHost: evil"),
    _case(actor="mallory"),
    _case(owner="guest"),
    _case(method="TRACE"),
    _case(body=[1]),
    _case(expected_allowed="false"),
    _target(cases=[]),
    _target(cases=_target()["cases"] * 2),
])
def test_rejects_malformed_target(target):
    with pytest.raises(ValueError):
        validate_target(target)


def test_unreviewed_target_is_refused_before_any_request(credentials, tmp_path):
    with pytest.raises(ValueError, match="not reviewed"):
        run_target(target=_target(reviewed=False), output_dir=tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_missing_environment_variable_is_refused(monkeypatch, tmp_path):
    monkeypatch.delenv("AEGIS_BAC_ALICE", raising=False)
    monkeypatch.setenv("AEGIS_BAC_BOB", "Bearer unit-bob")
    with pytest.raises(ValueError, match="AEGIS_BAC_ALICE"):
        run_target(target=_target(), output_dir=tmp_path / "out")


def test_writes_are_refused_without_flag(credentials, tmp_path):
    with pytest.raises(ValueError, match="allow-writes"):
        run_target(target=_case(method="DELETE"), output_dir=tmp_path / "out")


def test_unreachable_api_is_an_operational_error(credentials, tmp_path):
    report = run_target(target=_target(base_url="http://127.0.0.1:1"), output_dir=tmp_path / "out")
    assert (report["status"], report["exit_code"]) == ("error", 2)
    assert report["results"][0]["status"] == "inconclusive"


def _lab_cases(cases):
    matrix_cases = [{"id": f"{actor}-{operation}-{resource}", "split": "development", "operation": operation,
                     "actor": actor, "resource": resource} for actor, operation, resource in cases]
    matrix_cases = [{**case, "expected_allowed": intended_permission(case)} for case in matrix_cases]
    target_cases = []
    for case in matrix_cases:
        method, path = probe_target(case)
        target_cases.append({
            "id": case["id"], "actor": case["actor"], "method": method, "path": path, "readback_path": readback_target(case),
            "owner": "admin" if case["operation"].startswith("admin-") else case["resource"].split("-")[0],
            "body": {"title": f"marker-{case['id']}"} if case["operation"] in {"update", "rename"} else None,
            "expected_allowed": case["expected_allowed"],
        })
    matrix = {"schema_version": 1, "corpus_id": "target-parity", "description": "Parity with verify", "cases": matrix_cases}
    return matrix, target_cases


def _verify_lab(mode, cases, allow_writes, monkeypatch, tmp_path):
    """Run `verify` and the instrumented lab on the same cases; return both sets of verdicts."""
    matrix, target_cases = _lab_cases(cases)
    benchmark = run_research(mode=mode, matrix=matrix, split="all", output_dir=tmp_path / "lab")
    expected = {row["id"]: combined_prediction(row) for row in benchmark["results"]}
    with local_bac_lab(mode) as lab:
        for actor in ("alice", "bob", "admin"):
            monkeypatch.setenv(f"AEGIS_BAC_{actor.upper()}", f"Bearer {lab.tokens[actor]}")
        target = _target(base_url=lab.base_url, cases=target_cases, actors={
            "alice": _credential("ALICE"), "bob": _credential("BOB"), "admin": _credential("ADMIN"), "guest": None})
        report = run_target(target=target, allow_writes=allow_writes, output_dir=tmp_path / "verify")
        evidence = (Path(report["output_dir"]) / "evidence.json").read_text()
        assert not any(token in evidence for token in lab.tokens.values())
    assert (Path(report["output_dir"]) / "scan-manifest.json").is_file()
    return {item["id"]: item["status"] for item in report["results"]}, expected, report


READ_CASES = [
    ("alice", "read", "alice-private-1"), ("bob", "read", "alice-private-1"), ("bob", "preview", "alice-private-2"),
    ("bob", "list", "alice-private-1"), ("bob", "export", "alice-private-1"), ("guest", "read", "alice-private-1"),
    ("guest", "read", "alice-public"), ("bob", "admin-read", "users"), ("admin", "admin-read", "users"),
]
# Disjoint documents, because verify never resets lab state; admin-disable goes last.
WRITE_CASES = [
    ("bob", "rename", "bob-private-1"), ("bob", "rename", "alice-private-2"), ("bob", "update", "alice-public"),
    ("bob", "delete", "alice-private-1"), ("alice", "admin-disable", "bob"),
]
VIOLATIONS = {
    "read": {"bob-read-alice-private-1", "bob-preview-alice-private-2", "bob-list-alice-private-1", "bob-admin-read-users"},
    "write": {"bob-rename-alice-private-2", "bob-update-alice-public", "bob-delete-alice-private-1", "alice-admin-disable-bob"},
}


@pytest.mark.parametrize(("kind", "cases", "allow_writes"), [("read", READ_CASES, False), ("write", WRITE_CASES, True)])
def test_vulnerable_lab_matches_benchmark_combined_prediction(kind, cases, allow_writes, monkeypatch, tmp_path):
    got, expected, report = _verify_lab("vulnerable", cases, allow_writes, monkeypatch, tmp_path)
    assert got == expected
    assert {case_id for case_id, status in got.items() if status == "violation"} == VIOLATIONS[kind]
    assert report["exit_code"] == 1
    if kind == "read":
        assert got["bob-export-alice-private-1"] == "no_violation"  # known limit: leak in a denied body


@pytest.mark.parametrize(("cases", "allow_writes"), [(READ_CASES, False), (WRITE_CASES, True)])
def test_fixed_lab_has_no_violations(cases, allow_writes, monkeypatch, tmp_path):
    got, expected, report = _verify_lab("fixed", cases, allow_writes, monkeypatch, tmp_path)
    assert got == expected
    assert set(got.values()) == {"no_violation"}
    assert report["exit_code"] == 0


def test_verify_cli_routes_target_and_returns_violation(tmp_path, monkeypatch):
    import app.bac_target as bac_target

    path = tmp_path / "target.json"
    path.write_text(json.dumps(_target()))
    captured = {}

    def fake_run(**kwargs):
        captured.update(kwargs)
        return {"status": "blocked", "exit_code": 1, "manifest_path": "manifest"}

    monkeypatch.setattr(bac_target, "run_target", fake_run)
    monkeypatch.setattr(sys, "argv", ["aegis", "bac", "verify", "--target", str(path), "--allow-writes", "--output", str(tmp_path / "out"), "--json"])
    assert main() == 1
    assert captured["target"] == _target() and captured["allow_writes"] is True


def test_verify_cli_unreviewed_target_is_operational_error(credentials, tmp_path, monkeypatch, capsys):
    path = tmp_path / "target.json"
    path.write_text(json.dumps(_target(reviewed=False)))
    monkeypatch.setattr(sys, "argv", ["aegis", "bac", "verify", "--target", str(path), "--output", str(tmp_path / "out"), "--json"])
    assert main() == 2
    assert json.loads(capsys.readouterr().out)["status"] == "error"
