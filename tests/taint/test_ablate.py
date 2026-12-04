"""E4 ablation levers (plan §13.4) on dev fixtures: each lever changes the result it should; the default is unchanged."""

import shutil
import sys
from pathlib import Path

import pytest

from app.cli import main
from app.taint import TaintConfig, analyze_project
from app.taint.policy import load_policy

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures"
LAB_POLICY = ROOT / "rules" / "taint" / "policies" / "bac-lab.authz.yml"


def _found(case: str, tmp_path: Path, ablate: frozenset[str] = frozenset()) -> list[tuple[str, int]]:
    root = tmp_path / Path(case).stem
    root.mkdir(exist_ok=True)
    shutil.copy(FIXTURES / case, root / Path(case).name)
    report = analyze_project(root, TaintConfig(), ablate=ablate)
    return sorted((f.rule_id, f.line) for f in report.findings)


def test_kinds_lets_a_route_converter_clean_the_object_reference(tmp_path):
    assert _found("authz/flask_unbound.py", tmp_path) == [("authz.bola.unbound", 10)]
    assert _found("authz/flask_unbound.py", tmp_path, frozenset({"kinds"})) == []


def test_guards_drops_guard_sanitizers_and_counts_a_late_check(tmp_path):
    assert _found("injection/sql_safe_guard.py", tmp_path) == []
    assert _found("injection/sql_safe_guard.py", tmp_path, frozenset({"guards"})) == [("injection.sql.dbapi", 13)]
    assert _found("authz/flask_late.py", tmp_path) == [("authz.bola.late", 12)]
    assert _found("authz/flask_late.py", tmp_path, frozenset({"guards"})) == []


def test_dnf_accepts_a_leaky_disjunct_that_mentions_the_owner(tmp_path):
    shutil.copy(ROOT / "app" / "bac_lab.py", tmp_path / "bac_lab.py")
    policy = load_policy(LAB_POLICY)

    def read_document(ablate: frozenset[str]) -> set[str]:
        report = analyze_project(tmp_path, TaintConfig(assume={"mode": "vulnerable"}), policy=policy, ablate=ablate)
        return {f.label for f in report.findings if f.function.endswith(".read_document")}

    assert read_document(frozenset()) == {"AUTHN_ONLY"}
    assert read_document(frozenset({"dnf"})) == set()


def test_interproc_treats_project_calls_as_unknown(tmp_path):
    assert _found("injection/sql_chain3_sink.py", tmp_path) == [("injection.sql.dbapi", 8)]
    assert _found("injection/sql_chain3_sink.py", tmp_path, frozenset({"interproc"})) == []
    assert _found("authz/fastapi_chain3.py", tmp_path, frozenset({"interproc"})) == []  # fetch helper is unknown too


def test_assume_keeps_constant_branches(tmp_path):
    assert _found("injection/cmd_safe_local_constant_branch.py", tmp_path) == []
    assert _found("injection/cmd_safe_local_constant_branch.py", tmp_path, frozenset({"assume"})) == [("injection.cmd", 15)]


def test_unknown_lever_is_refused_and_cli_passes_levers(tmp_path, monkeypatch, capsys):
    with pytest.raises(ValueError, match="unknown ablation"):
        analyze_project(tmp_path, TaintConfig(), ablate=frozenset({"typo"}))
    shutil.copy(FIXTURES / "authz" / "flask_unbound.py", tmp_path / "flask_unbound.py")
    monkeypatch.setattr(sys, "argv", ["aegis", "taint", "scan", str(tmp_path), "--ablate", "kinds"])
    assert main() == 0
    assert "authz" not in capsys.readouterr().out
    monkeypatch.setattr(sys, "argv", ["aegis", "taint", "scan", str(tmp_path), "--ablate", "typo"])
    assert main() == 2
