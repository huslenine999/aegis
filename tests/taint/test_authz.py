import json
import textwrap
import re
import shutil
from dataclasses import replace
from pathlib import Path

import pytest

from app.cli import main
from app.taint import TaintConfig, analyze_project
from app.taint.policy import PolicyError, check_cases, load_policy, parse_policy

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).parent / "fixtures" / "authz"
CASES = sorted(FIXTURES.glob("*.py"))
LAB = ROOT / "app" / "bac_lab.py"
LAB_POLICY = ROOT / "rules" / "taint" / "policies" / "bac-lab.authz.yml"
MATRIX = ROOT / "rules" / "bac-matrix-v2.json"
EXPECT = re.compile(r"#\s*expect:\s*([\w.]+)(?:\s+(high|medium|low))?")

# Plan §7.7: (handler, fixed, vulnerable); None = BOUND.
LAB_TRUTH = [
    ("read_document", None, "AUTHN_ONLY"),
    ("preview_document", None, "AUTHN_ONLY"),
    ("list_documents", None, "AUTHN_ONLY"),
    ("export_document", None, "AUTHN_ONLY"),
    ("rename_document", None, "LATE"),
    ("update_document", None, "AUTHN_ONLY"),
    ("delete_document", None, "AUTHN_ONLY"),
    ("read_users", None, "AUTHN_ONLY"),
    ("disable_user", None, "AUTHN_ONLY"),
]


def _expected(case: Path) -> list[tuple[str, int, str]]:
    return sorted(
        (m.group(1), number, (m.group(2) or "high").upper())
        for number, line in enumerate(case.read_text().splitlines(), 1)
        for m in EXPECT.finditer(line)
    )


@pytest.fixture(scope="module")
def lab_reports(tmp_path_factory):
    root = tmp_path_factory.mktemp("lab")
    shutil.copy(LAB, root / "bac_lab.py")
    policy = load_policy(LAB_POLICY)
    return {mode: analyze_project(root, TaintConfig(assume={"mode": mode}), policy=policy) for mode in ("fixed", "vulnerable")}


def _labels(report, handler: str) -> set[str]:
    return {f.label for f in report.findings if f.rule_id.startswith("authz.") and f.function.endswith(f".{handler}")}


@pytest.mark.parametrize(("handler", "fixed", "vulnerable"), LAB_TRUTH, ids=[t[0] for t in LAB_TRUTH])
def test_lab_truth_table(lab_reports, handler, fixed, vulnerable):
    assert _labels(lab_reports["fixed"], handler) == ({fixed} if fixed else set())
    assert _labels(lab_reports["vulnerable"], handler) == ({vulnerable} if vulnerable else set())


def test_lab_findings_carry_leaky_disjunct_policy_and_flow(lab_reports):
    report = lab_reports["vulnerable"]
    read = next(f for f in report.findings if f.function.endswith(".read_document"))
    assert read.rule_id == "authz.bola.authn_only" and read.cwe == 639
    assert read.endpoint == "GET /documents/{document_id}"
    assert any("AUTHN(actor != 'guest')" in d and "REL" not in d for d in read.leaky)
    assert [s.role for s in read.flow][0] == "source" and read.flow[-1].role == "sink"
    rename = next(f for f in report.findings if f.function.endswith(".rename_document"))
    assert rename.line == 214 and "line 215" in rename.fix_hint
    assert any(s.role == "guard" and s.line == 215 for s in rename.flow)
    admin = next(f for f in report.findings if f.function.endswith(".read_users"))
    assert admin.rule_id == "authz.bfla.authn_only"
    export = next(f for f in report.findings if f.function.endswith(".export_document"))
    assert export.line == 201
    assert all(f.confidence == "HIGH" for f in report.findings if f.rule_id.startswith("authz."))  # policy approved
    assert report.assumptions == {"mode": "vulnerable"}


def test_otherwise_fields_allow_masked_preview(tmp_path):
    shutil.copy(LAB, tmp_path / "bac_lab.py")
    policy = load_policy(LAB_POLICY)
    stripped = replace(policy, operations=tuple(replace(op, otherwise_fields=()) for op in policy.operations))
    report = analyze_project(tmp_path, TaintConfig(assume={"mode": "fixed"}), policy=stripped)
    assert _labels(report, "preview_document") == {"AUTHN_ONLY"}


def test_approved_policy_makes_lab_findings_high(tmp_path):
    shutil.copy(LAB, tmp_path / "bac_lab.py")
    policy = replace(load_policy(LAB_POLICY), approved_by="reviewer")
    report = analyze_project(tmp_path, TaintConfig(assume={"mode": "vulnerable"}), policy=policy)
    assert {f.confidence for f in report.findings if f.rule_id.startswith("authz.")} == {"HIGH"}


@pytest.mark.parametrize("case", CASES, ids=lambda p: p.stem)
def test_authz_fixture(case, tmp_path):
    shutil.copy(case, tmp_path / case.name)
    report = analyze_project(tmp_path, TaintConfig())
    found = sorted((f.rule_id, f.line, f.confidence) for f in report.findings)
    assert found == _expected(case)


def test_every_label_has_a_fixture():
    labels = {rule.rsplit(".", 1)[1] for case in CASES for rule, _, _ in _expected(case)}
    assert labels >= {"unbound", "authn_only", "late", "opaque"}
    assert any(not _expected(case) for case in CASES)


def test_policy_check_matches_bac_matrix():
    cases = json.loads(MATRIX.read_text())["cases"]
    assert check_cases(load_policy(LAB_POLICY), cases, seed="lab") == []


def test_policy_check_reports_mismatch():
    policy = load_policy(LAB_POLICY)
    wrong = replace(policy, operations=tuple(
        replace(op, allow=("owner",)) if op.case == "delete" else op for op in policy.operations
    ))
    cases = json.loads(MATRIX.read_text())["cases"]
    assert [m.split(":")[0] for m in check_cases(wrong, cases, seed="lab")] == ["dev-admin-private-delete"]


@pytest.mark.parametrize(("case", "without", "declared"), [
    ("flask", [("authz.bfla.unbound", "app.py", 18), ("authz.bfla.unbound", "app.py", 24), ("authz.bola.unbound", "app.py", 12)],
     [("authz.bfla.authn_only", "app.py", 24)]),
    ("aiohttp", [("authz.bfla.unbound", "shop/views.py", n) for n in (20, 21, 27, 28)],
     [("authz.bfla.authn_only", "shop/views.py", n) for n in (27, 28)]),
])
def test_policy_entry_decorators(case, without, declared):
    """A project's own login decorator binds as authn; with its kwarg condition (`ensure_admin=True`) as a role."""
    root = Path(__file__).parent / "fixtures" / "entry_decorators" / case
    policy = load_policy(root / "policy.yml")
    for p, expected in ((replace(policy, entry_decorators=()), without), (policy, declared)):
        assert sorted((f.rule_id, f.path, f.line) for f in analyze_project(root, TaintConfig(), policy=p).findings) == expected


@pytest.mark.parametrize(("text", "message"), [
    ("schema_version: 2\noperations: []\n", "schema_version"),
    ("schema_version: 1\noperations:\n  - {endpoint: 'GET /x', op: read, allow: [everyone]}\n", "allow"),
    ("schema_version: 1\noperations:\n  - {endpoint: 'GET /x', op: steal, allow: [owner]}\n", "op"),
    ("schema_version: 1\noperations:\n  - {endpoint: 'nospace', op: read, allow: [owner]}\n", "endpoint"),
    ("schema_version: 1\noperations:\n  - {endpoint: 'GET /x', op: read, object: doc, allow: [owner]}\n", "object"),
    ("schema_version: 1\noperations:\n  - {endpoint: 'POST /x', op: write, allow: [public]}\n", "public"),
    ("- not a mapping\n", "mapping"),
    ("schema_version: 1\nprincipal:\n  entry_decorators:\n    - {name: auth.login, gives: 'role:boss'}\noperations: []\n", "entry_decorators"),
])
def test_policy_schema_errors(text, message):
    with pytest.raises(PolicyError, match=message):
        parse_policy(text)


def _run(monkeypatch, *argv):
    monkeypatch.setattr("sys.argv", ["aegis", "taint", *argv])
    return main()


def test_cli_policy_check_and_scan_with_policy(monkeypatch, tmp_path, capsys):
    assert _run(monkeypatch, "policy", "check", "--policy", str(LAB_POLICY), "--cases", str(MATRIX), "--seed", "lab") == 0
    assert "40/40" in capsys.readouterr().out
    bad = tmp_path / "bad.yml"
    bad.write_text("schema_version: 9\n")
    assert _run(monkeypatch, "policy", "check", "--policy", str(bad), "--cases", str(MATRIX), "--seed", "lab") == 2
    shutil.copy(LAB, tmp_path / "bac_lab.py")
    assert _run(monkeypatch, "scan", str(tmp_path), "--policy", str(LAB_POLICY), "--assume", "mode=vulnerable", "--json") == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["label"] for f in data["findings"] if f["rule_id"].startswith("authz.")} == {"AUTHN_ONLY", "LATE"}


def test_dnf_algebra():
    from app.taint.guards import CAPPED, FALSE, TRUE, Atom, binds, conj, disj, lit

    rel, admin = Atom("REL", "p == o.owner"), Atom("ROLE", "p == 'admin'", role="admin")
    assert conj(lit(rel), lit(Atom("REL", "p == o.owner", False))) == FALSE  # contradiction
    assert disj(lit(rel), conj(lit(rel), lit(admin))) == lit(rel)  # absorption
    assert conj(TRUE, lit(rel)) == lit(rel) and disj(FALSE, lit(rel)) == lit(rel)
    wide = conj(*(disj(lit(Atom("OTHER", f"a{i}")), lit(Atom("OTHER", f"b{i}"))) for i in range(7)))
    assert wide == CAPPED  # 2**7 disjuncts
    assert binds(frozenset({admin}), ("admin",), "write") and not binds(frozenset({admin}), ("owner",), "write")
    assert not binds(frozenset({Atom("PUBLIC", "o.public")}), ("public",), "write")


def test_policy_infer_drafts_owner_policy_from_models_and_routes(tmp_path, monkeypatch):
    (tmp_path / "models.py").write_text(textwrap.dedent("""
        from django.conf import settings
        from django.db import models
        from sqlalchemy import Column, ForeignKey, Integer
        from sqlalchemy.orm import declarative_base

        Base = declarative_base()

        class Note(models.Model):
            owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
            public = models.BooleanField(default=False)

        class Tag(models.Model):
            name = models.CharField(max_length=20)

        class Item(Base):
            __tablename__ = "item"
            id = Column(Integer, primary_key=True)
            user_id = Column(Integer, ForeignKey("user.id"))
        """))
    (tmp_path / "views.py").write_text(textwrap.dedent("""
        from django.shortcuts import get_object_or_404
        from django.urls import path
        from models import Note, Tag

        def note(request, pk):
            return get_object_or_404(Note, pk=pk)

        def tags(request):
            return Tag.objects.all()

        urlpatterns = [path("notes/<int:pk>/", note), path("tags/", tags)]
        """))
    out = tmp_path / "draft.authz.yml"
    assert _run(monkeypatch, "policy", "infer", str(tmp_path), "--output", str(out)) == 0
    policy = load_policy(out)
    assert policy.approved_by is None
    assert policy.objects["note"].owner_fields == ("owner",) and policy.objects["note"].public_flag == "public"
    assert policy.objects["item"].owner_fields == ("user_id",)
    assert "tag" not in policy.objects
    ops = {op.endpoint: op for op in policy.operations}
    assert (ops["GET /notes/{pk}/"].op, ops["GET /notes/{pk}/"].object, ops["GET /notes/{pk}/"].allow) == ("read", "note", ("owner",))
    assert (ops["POST /notes/{pk}/"].op, ops["POST /notes/{pk}/"].allow) == ("write", ("owner",))
    assert ops["GET /tags/"].op == "none"


@pytest.mark.parametrize("body", [
    "    note.body = " + " + ".join(["request.args['a']"] * 3000) + "\n",  # expression too deep (authz)
    "    if note_id == 0:\n        pass\n" + "".join(f"    elif note_id == {i}:\n        pass\n" for i in range(1, 3000)),  # CFG
], ids=["expression", "elif-chain"])
def test_recursion_limit_is_opaque_low_not_a_crash(tmp_path, body):
    (tmp_path / "app.py").write_text(
        "from flask import Flask, request\nfrom flask_login import login_required\nfrom models import Note\n"
        "app = Flask(__name__)\n\n\n@app.put('/notes/<int:note_id>')\n@login_required\ndef edit(note_id):\n"
        "    note = Note.query.get_or_404(note_id)\n" + body
    )
    report = analyze_project(tmp_path, TaintConfig())
    assert ("app.edit", "recursion_limit") in report.limits
    assert [(f.rule_id, f.label, f.confidence, f.line) for f in report.findings] == [("authz.bola.opaque", "OPAQUE", "LOW", 9)]


def test_assumptions_prune_authz_and_self_scoped_handlers_bind():
    """`assume app.vuln` prunes the authz pass too (dead assignments bind nothing); a fetch filtered by a relationship
    to the principal's own object is scoped; a deny response is not a function op's effect."""
    root = Path(__file__).parent / "fixtures" / "assume_authz"
    policy = load_policy(root / "policy.yml")
    found = {v: sorted((f.rule_id, f.line) for f in analyze_project(root, TaintConfig(assume={"app.vuln": v}), policy=policy).findings)
             for v in (0, 1)}
    assert found == {0: [], 1: [("authz.bola.authn_only", 15)]}
