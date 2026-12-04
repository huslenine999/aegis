"""B3 advisory collection (plan §13.5): selection only, offline (GitHub calls are replaced)."""

import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("collect_advisories", ROOT / "scripts" / "collect_advisories.py")
adv = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(adv)

VIEW_FIXED = b"from flask import abort\nfrom app import db\n\ndef view(i):\n    if not db.owns(i):\n        abort(403)\n    return db.get(i)\n"
VIEW_VULN = b"from flask import abort\nfrom app import db\n\ndef view(i):\n    return db.get(i)\n"


def _advisory(ghsa, cwe, refs, package="app", source="https://github.com/o/app"):
    return {"ghsa_id": ghsa, "cve_id": None, "summary": "s", "cwes": [{"cwe_id": f"CWE-{cwe}"}], "references": refs,
            "source_code_location": source, "vulnerabilities": [{"package": {"name": package}}]}


def _fake_github(monkeypatch, commits, files):
    monkeypatch.setattr(adv, "fetch_commit", lambda repo, sha: commits.get((repo, sha)))
    monkeypatch.setattr(adv, "fetch_file", lambda repo, sha, path: files.get((repo, sha, path)))


def test_fix_commit_prefers_the_advisorys_own_repository():
    a = _advisory("G", 862, ["https://github.com/fork/app/commit/aaaaaaa", "https://github.com/O/App/commit/bbbbbbb", "https://x.org/"],
                  source="https://github.com/o/app")
    assert adv.fix_commit(a) == ("O/App", "bbbbbbb")
    assert adv.fix_commit(_advisory("G", 862, ["https://github.com/fork/app/commit/aaaaaaa"])) == ("fork/app", "aaaaaaa")
    assert adv.fix_commit(_advisory("G", 862, ["https://github.com/o/app/pull/1"])) is None


def test_classify_and_test_files():
    assert adv.classify(_advisory("G", 862, [])) == "authz"
    assert adv.classify({"cwes": [{"cwe_id": "CWE-89"}, {"cwe_id": "CWE-639"}]}) == "authz"
    assert adv.classify(_advisory("G", 89, [])) == "injection"
    assert adv.is_test("pkg/tests/x.py") and adv.is_test("test_x.py") and adv.is_test("a/conftest.py")
    assert not adv.is_test("pkg/latest.py")


def test_funnel_stages_and_reasons(monkeypatch):
    commit = lambda sha, files, parents=1: {"sha": sha * 40, "parents": [{"sha": "p" * 40}] * parents, "files": files}  # noqa: E731
    modified = {"filename": "app/views.py", "status": "modified"}
    commits = {
        ("o/web", "1111111"): commit("1", [modified, {"filename": "tests/test_views.py", "status": "modified"}]),
        ("o/merge", "2222222"): commit("2", [modified], parents=2),
        ("o/lib", "3333333"): commit("3", [modified]),
        ("o/broken", "4444444"): commit("4", [modified]),
        ("o/docs", "5555555"): commit("5", [{"filename": "README.md", "status": "modified"}]),
        ("flask/flask", "6666666"): commit("6", [modified]),
    }
    files = {
        ("o/web", "1" * 40, "app/views.py"): VIEW_FIXED, ("o/web", "p" * 40, "app/views.py"): VIEW_VULN,
        ("o/lib", "3" * 40, "app/views.py"): b"import os\n", ("o/lib", "p" * 40, "app/views.py"): b"import os\n",
        ("o/broken", "4" * 40, "app/views.py"): VIEW_FIXED, ("o/broken", "p" * 40, "app/views.py"): b"def (:\n",
        ("flask/flask", "6" * 40, "app/views.py"): b"from flask import x\n", ("flask/flask", "p" * 40, "app/views.py"): b"",
    }
    _fake_github(monkeypatch, commits, files)
    url = "https://github.com/{}/commit/{}".format
    advisories = [
        _advisory("GHSA-1", 862, [url("o/web", "1111111")], source="https://github.com/o/web"),
        _advisory("GHSA-2", 89, [url("o/merge", "2222222")]),
        _advisory("GHSA-3", 89, [url("o/lib", "3333333")]),
        _advisory("GHSA-4", 89, [url("o/broken", "4444444")]),
        _advisory("GHSA-5", 89, [url("o/docs", "5555555")]),
        _advisory("GHSA-6", 89, [url("flask/flask", "6666666")], package="Flask"),
        _advisory("GHSA-7", 89, ["https://example.org/x"]),
        _advisory("GHSA-8", 89, [url("o/gone", "7777777")]),
    ]
    result = adv.collect(advisories)
    assert result["funnel"] == {"found": 8, "with_fix_commit": 5, "web_app": 2, "parseable": 1, "included": 1}
    [included] = result["included"]
    assert included["ghsa_id"] == "GHSA-1" and included["class"] == "authz" and included["frameworks"] == ["flask"]
    assert included["fix_sha"] == "1" * 40 and included["vuln_sha"] == "p" * 40 and included["changed_files"] == ["app/views.py"]
    assert "label" not in json.dumps(included)
    reasons = {e["ghsa_id"]: (e["stopped_after"], e["reason"]) for e in result["excluded"]}
    assert reasons["GHSA-2"] == ("found", "commit o/merge@2222222 has 2 parents")
    assert reasons["GHSA-3"][1] == "no flask / django / fastapi / aiohttp import in changed files"
    assert reasons["GHSA-4"] == ("web_app", "does not parse: vuln:app/views.py")
    assert reasons["GHSA-5"][1] == "no changed non-test .py file"
    assert reasons["GHSA-6"][1] == "the package is the framework itself"
    assert reasons["GHSA-7"] == ("found", "no github.com commit URL in references")
    assert reasons["GHSA-8"] == ("found", "commit o/gone@7777777 does not resolve")


def test_selection_is_seeded_one_per_repository_and_capped():
    pool = [{"ghsa_id": f"G{i:02d}", "class": "authz" if i % 2 else "injection", "repo": f"o/r{i % 7}"} for i in range(30)]
    chosen = adv.select(pool, seed=adv.SEED, per_class=3)
    assert chosen == adv.select(list(reversed(pool)), seed=adv.SEED, per_class=3)
    assert len(chosen) == 6 and len({c["repo"] for c in chosen}) == 6
    assert sum(c["class"] == "authz" for c in chosen) == 3


TRUTH_SPEC = importlib.util.spec_from_file_location("advisory_truth", ROOT / "scripts" / "advisory_truth.py")
truth = importlib.util.module_from_spec(TRUTH_SPEC)
TRUTH_SPEC.loader.exec_module(truth)

OLD = """import x

class V:
    def get(self, i):
        return db.get(i)

    def put(self, i):
        db.put(i)

def helper():
    pass
"""
NEW = """import x
import y

class V:
    @login_required
    def get(self, i):
        return db.get(i)

    def put(self, i):
        db.put(i)
        audit(i)

def helper():
    return None
"""


def test_changed_functions_from_the_fix_diff():
    functions, outside = truth.changed_functions(OLD, NEW)
    assert [name for name, _, _ in functions] == ["V.get", "V.put", "helper"]  # decorator, appended line, replaced line
    assert outside == [1]  # `import y` after line 1


def test_checked_in_advisory_truth_takes_the_first_ten_per_class_in_seeded_order():
    data = json.loads((ROOT / "benchmarks" / "truth" / "advisories-v1.json").read_text())
    assert [(p["class"], p["rank"]) for p in data["pairs"]] == [(c, r) for c in ("authz", "injection") for r in range(1, 11)]
    included = {c["ghsa_id"]: c for c in json.loads(adv.OUTPUT.read_text())["included"]}
    assert all(included[p["ghsa_id"]]["fix_sha"] == p["fix_sha"] for p in data["pairs"])
    sheet = (ROOT / "benchmarks" / "truth" / "advisories-screening-v1.csv").read_text().splitlines()
    assert len(sheet) == 21
