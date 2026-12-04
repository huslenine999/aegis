"""Stream B harness (plan §13, Phase E B0-B1): statistics, OWASP split and scoring, baseline parsers, authz scoring, guards."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("run_taint_benchmark", ROOT / "scripts" / "run_taint_benchmark.py")
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)
OWASP = Path(os.environ["AEGIS_TAINT_REPOS"]) / "BenchmarkPython" if os.environ.get("AEGIS_TAINT_REPOS") else None

CSV = """# test name, category, real vulnerability, cwe, Benchmark version: 0.1, 2026-01-9
{rows}
"""


def _csv(tmp_path, counts):
    rows, n = [], 0
    for category, cwe, positives, negatives in counts:
        for real in [True] * positives + [False] * negatives:
            n += 1
            rows.append(f"BenchmarkTest{n:05d},{category},{str(real).lower()},{cwe}")
    path = tmp_path / "expectedresults-0.1.csv"
    path.write_text(CSV.format(rows="\n".join(rows)))
    return path


# --- statistics -------------------------------------------------------------------------------------------------

def test_wilson_interval():
    low, high = bench.wilson(0, 10)
    assert low == 0 and high == pytest.approx(0.2775, abs=1e-4)
    low, high = bench.wilson(5, 10)
    assert (low, high) == (pytest.approx(0.2366, abs=1e-4), pytest.approx(0.7634, abs=1e-4))
    assert bench.wilson(0, 0) is None


def test_mcnemar_exact():
    assert bench.mcnemar_exact(0, 6) == pytest.approx(0.03125)
    assert bench.mcnemar_exact(3, 3) == 1.0
    assert bench.mcnemar_exact(0, 0) == 1.0


def test_cohen_kappa():
    assert bench.cohen_kappa(["a", "a", "b", "b"], ["a", "a", "b", "b"]) == 1.0
    assert bench.cohen_kappa(["a", "b", "a", "b"], ["a", "a", "b", "b"]) == 0.0
    assert bench.cohen_kappa(["a", "a"], ["a", "a"]) == 1.0  # a single label: perfect agreement
    with pytest.raises(ValueError):
        bench.cohen_kappa(["a"], ["a", "b"])


# --- OWASP Benchmark Python ---------------------------------------------------------------------------------------

def test_split_is_stratified_deterministic_and_disjoint(tmp_path):
    cases = bench.load_expected(_csv(tmp_path, [("sqli", 89, 5, 11), ("cmdi", 78, 13, 7)]))
    split = bench.make_split(cases, seed=bench.SEED)
    assert split == bench.make_split(cases, seed=bench.SEED)
    assert set(split["dev"]).isdisjoint(split["heldout"]) and len(split["dev"]) + len(split["heldout"]) == 36
    by_name = {case["test"]: case["category"] for case in cases}
    assert sorted(by_name[name] for name in split["dev"]).count("sqli") == 5  # round(16 * 0.3)
    assert sorted(by_name[name] for name in split["dev"]).count("cmdi") == 6
    assert split["dev"] != bench.make_split(cases, seed=1)["dev"]


def test_scoring_per_category_with_intervals(tmp_path):
    cases = bench.load_expected(_csv(tmp_path, [("sqli", 89, 2, 2), ("cmdi", 78, 1, 1)]))
    # sqli: 1,2 real; 3,4 not. cmdi: 5 real, 6 not. A CWE from another category never counts.
    flagged = {"BenchmarkTest00001": {89}, "BenchmarkTest00003": {89}, "BenchmarkTest00006": {89}}
    score = bench.score_owasp(cases, flagged)
    sqli = score["categories"]["sqli"]
    assert (sqli["tp"], sqli["fn"], sqli["fp"], sqli["tn"]) == (1, 1, 1, 1)
    assert sqli["tpr"] == 0.5 and sqli["fpr"] == 0.5 and sqli["score"] == 0.0 and sqli["too_few"]
    assert score["categories"]["cmdi"]["fp"] == 0
    assert score["categories"]["sqli"]["tpr_ci"] == pytest.approx(list(bench.wilson(1, 2)))


def test_paired_comparison_counts_discordant_cases(tmp_path):
    cases = bench.load_expected(_csv(tmp_path, [("sqli", 89, 3, 3)]))
    aegis = {"BenchmarkTest00001": {89}, "BenchmarkTest00002": {89}, "BenchmarkTest00003": {89}}
    other = {"BenchmarkTest00001": {89}, "BenchmarkTest00004": {89}}
    paired = bench.paired(cases, aegis, other)
    # correct only for aegis: 2, 3 (TP) and 4 (TN); only for other: none
    assert paired["sqli"] == {"aegis_only": 3, "other_only": 0, "p_value": pytest.approx(0.25)}


def test_parsers_map_findings_to_cases_and_cwes():
    semgrep = {"results": [{"path": "testcode/BenchmarkTest00001.py", "start": {"line": 3}, "extra": {"metadata": {"cwe": ["CWE-89: SQL Injection"]}}},
                           {"path": "helpers/utils.py", "start": {"line": 1}, "extra": {"metadata": {"cwe": "CWE-78: x"}}}]}
    assert bench.parse_semgrep(semgrep)[0] == ("testcode/BenchmarkTest00001.py", 3, 89)
    assert bench._collect(bench.parse_semgrep(semgrep)) == {"BenchmarkTest00001": {89}}
    bandit = {"results": [{"filename": "/x/testcode/BenchmarkTest00002.py", "line_number": 5, "issue_cwe": {"id": 78}}]}
    assert bench._collect(bench.parse_bandit(bandit)) == {"BenchmarkTest00002": {78}}
    ruff = [{"filename": "/x/testcode/BenchmarkTest00003.py", "location": {"row": 2}, "code": "S608"},
            {"filename": "/x/testcode/BenchmarkTest00003.py", "location": {"row": 4}, "code": "S999"}]
    assert bench.parse_ruff(ruff) == [("/x/testcode/BenchmarkTest00003.py", 2, 89), ("/x/testcode/BenchmarkTest00003.py", 4, None)]
    assert bench._collect(bench.parse_ruff(ruff)) == {"BenchmarkTest00003": {89}}
    sarif = {"runs": [{"tool": {"driver": {"rules": [{"id": "py/sql-injection", "properties": {"tags": ["external/cwe/cwe-089"]}}]}},
                       "results": [{"ruleId": "py/sql-injection", "locations": [{"physicalLocation": {
                           "artifactLocation": {"uri": "testcode/BenchmarkTest00004.py"}, "region": {"startLine": 7}}}]}]}]}
    assert bench.parse_sarif(sarif) == [("testcode/BenchmarkTest00004.py", 7, 89)]
    assert bench._collect(bench.parse_sarif(sarif)) == {"BenchmarkTest00004": {89}}
    taint = {"findings": [{"path": "testcode/BenchmarkTest00005.py", "cwe": 95, "confidence": "MEDIUM"},
                          {"path": "testcode/BenchmarkTest00006.py", "cwe": 78, "confidence": "HIGH"}]}
    assert bench.parse_taint(taint) == {"BenchmarkTest00005": {95}, "BenchmarkTest00006": {78}}
    assert bench.parse_taint(taint, high_only=True) == {"BenchmarkTest00006": {78}}


def test_staging_copies_only_the_split_and_aegis_detects(tmp_path):
    checkout = tmp_path / "checkout"
    (checkout / "testcode").mkdir(parents=True)
    (checkout / "helpers").mkdir()
    (checkout / "helpers" / "utils.py").write_text("X = 1\n")
    body = ("import os\nfrom flask import request\n\ndef init(app):\n    @app.route('/t', methods=['POST'])\n"
            "    def t():\n        os.system('echo ' + request.form['x'])\n        return 'ok'\n")
    (checkout / "testcode" / "BenchmarkTest00001.py").write_text(body)
    (checkout / "testcode" / "BenchmarkTest00002.py").write_text(body)
    staged = bench.stage(checkout, ["BenchmarkTest00001"], tmp_path / "staged")
    assert sorted(p.name for p in (staged / "testcode").iterdir()) == ["BenchmarkTest00001.py"]
    detected, meta = bench.run_aegis(staged)
    assert detected["all"] == {"BenchmarkTest00001": {78}}
    assert meta["models_hash"]


# --- data roles ---------------------------------------------------------------------------------------------------

def test_heldout_needs_frozen_tag(tmp_path):
    with pytest.raises(SystemExit, match="frozen"):
        bench.require_frozen(None, post_freeze=False)
    with pytest.raises(SystemExit, match="unknown"):
        bench.require_frozen("no-such-tag-xyz", post_freeze=False)


def test_cli_refuses_heldout_owasp_run_without_freeze(tmp_path):
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "run_taint_benchmark.py"), "run", "--suite", "owasp-python",
                             "--split", "heldout", "--output", str(tmp_path / "out")],
                            capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert result.returncode != 0 and "frozen" in result.stderr
    assert not (tmp_path / "out").exists()


# --- authorization targets ----------------------------------------------------------------------------------------

TRUTH = {"schema_version": 1, "target": "t", "labeler": "a", "endpoints": [
    {"endpoint": "GET /books/{t}", "labels": {"vuln=1": "AUTHN_ONLY", "vuln=0": "BOUND"}, "allow": ["owner", "public"], "reason": "", "lines": []},
    {"endpoint": "PUT /users/{u}/password", "labels": {"vuln=1": "UNBOUND", "vuln=0": "UNBOUND"}, "allow": ["owner"], "reason": "", "lines": []},
    {"endpoint": "GET /me", "labels": {"vuln=1": "BOUND", "vuln=0": "BOUND"}, "allow": ["none"], "reason": "", "lines": []},
]}


def _authz(endpoint, label, confidence="HIGH"):
    return {"rule_id": f"authz.bola.{label.lower()}", "endpoint": endpoint, "label": label, "confidence": confidence}


def test_authz_scoring_per_endpoint():
    findings = [_authz("GET /books/{t}", "AUTHN_ONLY"), _authz("GET /me", "UNBOUND", "MEDIUM"), _authz("GET /other", "UNBOUND")]
    score = bench.score_authz(TRUTH["endpoints"], "vuln=1", findings)
    assert score["all"]["found"] == ["GET /books/{t}"] and score["all"]["missed"] == ["PUT /users/{u}/password"]
    assert score["all"]["false_alarms"] == ["GET /me"] and score["all"]["exact_label_agreement"] == 1
    assert score["high"]["false_alarms"] == [] and score["unlabeled_findings"] == ["GET /other"]


def test_kappa_between_two_labelers():
    other = json.loads(json.dumps(TRUTH))
    other["endpoints"][2]["labels"]["vuln=1"] = "UNBOUND"
    result = bench.labeler_agreement(TRUTH, other)
    assert result["vuln=0"]["agree"] == 3 and result["vuln=1"]["disagreements"] == ["GET /me"]
    assert result["vuln=1"]["kappa_binary"] == pytest.approx(0.0)
    assert result["allow"] == {"endpoints": 3, "agree": 3, "kappa": 1.0, "disagreements": []}
    other["endpoints"][0]["allow"] = ["public", "owner", "admin"]
    other["endpoints"][1]["allow"] = ["admin", "owner"]
    allow = bench.labeler_agreement(TRUTH, other)["allow"]
    assert allow["agree"] == 1 and allow["disagreements"] == ["GET /books/{t}", "PUT /users/{u}/password"]
    swapped = json.loads(json.dumps(TRUTH))
    swapped["endpoints"][0]["allow"] = ["public", "owner"]  # order does not matter
    assert bench.labeler_agreement(TRUTH, swapped)["allow"]["agree"] == 3


def test_truth_validation_rejects_unknown_labels():
    bad = json.loads(json.dumps(TRUTH))
    bad["endpoints"][0]["labels"]["vuln=1"] = "maybe"
    with pytest.raises(ValueError):
        bench.validate_truth(bad)


@pytest.mark.parametrize(("index", "allow"), [
    (0, None), (0, []), (0, ["friends"]), (0, ["owner", "owner"]), (0, ["any", "owner"]), (2, ["none", "admin"]),
    (1, ["public"]),  # public is for reads only
])
def test_truth_validation_checks_allow(index, allow):
    bad = json.loads(json.dumps(TRUTH))
    bad["endpoints"][index]["allow"] = allow
    with pytest.raises(ValueError, match="allow|public"):
        bench.validate_truth(bad)


def test_policy_from_truth_writes_a_loadable_unapproved_policy(tmp_path):
    from app.taint.policy import load_policy

    truth = json.loads(json.dumps(TRUTH))
    truth["endpoints"] += [
        {"endpoint": "POST /admin/users/<int:u>/disable", "labels": {"vuln=1": "UNBOUND", "vuln=0": "BOUND"}, "allow": ["admin"]},
        {"endpoint": "DELETE /books/{t}", "labels": {"vuln=1": "UNBOUND", "vuln=0": "BOUND"}, "allow": ["owner", "admin"]},
        {"endpoint": "GET /feed", "labels": {"vuln=1": "BOUND", "vuln=0": "BOUND"}, "allow": ["authenticated"]},
        {"endpoint": "GET /health", "labels": {"vuln=1": "BOUND", "vuln=0": "BOUND"}, "allow": ["any"]},
    ]
    source = tmp_path / "t-truth-v1.json"
    source.write_text(json.dumps(truth))
    out = bench.policy_from_truth(source, tmp_path / "policies")
    assert out == tmp_path / "policies" / "t.authz.yml"
    policy = load_policy(out)
    assert policy.target == "t" and policy.approved_by is None
    ops = {op.endpoint: (op.op, op.allow) for op in policy.operations}
    assert ops == {
        "GET /books/{t}": ("read", ("owner", "public")), "PUT /users/{u}/password": ("write", ("owner",)),
        "GET /me": ("none", ()), "POST /admin/users/{u}/disable": ("function", ("admin",)),
        "DELETE /books/{t}": ("delete", ("admin", "owner")), "GET /feed": ("read", ("authenticated",)),
        "GET /health": ("read", ("any",)),
    }
    assert policy.match("POST", "/admin/users/<int:u>/disable").op == "function"
    with pytest.raises(SystemExit, match="exists"):
        bench.policy_from_truth(source, tmp_path / "policies")


def test_policy_from_truth_refuses_blank_sheets(tmp_path):
    with pytest.raises(ValueError):
        bench.policy_from_truth(ROOT / "benchmarks" / "truth" / "sheets" / "vampi-A.json", tmp_path)
    assert not list(tmp_path.iterdir())


FLASK_APP = """from flask import Flask
app = Flask(__name__)


@app.route('/books/<int:b>')
def book(b):
    return str(b)


@app.route('/me')
def me():
    return 'me'
"""


def test_endpoint_handlers_and_baseline_flags_per_endpoint(tmp_path):
    (tmp_path / "app.py").write_text(FLASK_APP)
    handlers = bench.endpoint_handlers(tmp_path)
    assert handlers == [{"endpoint": "GET /books/{b}", "handlers": [{"handler": "app.book", "file": "app.py", "line": 6, "end_line": 7}]},
                        {"endpoint": "GET /me", "handlers": [{"handler": "app.me", "file": "app.py", "line": 11, "end_line": 12}]}]
    hits = [(str(tmp_path / "app.py"), 7, 639), ("app.py", 11, None), ("app.py", 1, 862), ("other.py", 6, 639)]
    flagged = bench.flag_endpoints(handlers, hits, tmp_path)
    assert flagged == {"GET /books/{b}": {639}, "GET /me": {None}}
    truth = [{"endpoint": "GET /books/{b}", "labels": {"m": "BOUND"}}, {"endpoint": "GET /me", "labels": {"m": "UNBOUND"}}]
    assert bench.score_baseline_authz(truth, "m", flagged) == {
        "endpoints": 2, "found": [], "missed": ["GET /me"], "false_alarms": ["GET /books/{b}"],
        "any_finding": ["GET /books/{b}", "GET /me"]}


INJECTION_APP = """from flask import Flask, request
import db

app = Flask(__name__)


def find(name):
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'")


@app.route('/users/<name>')
def user(name):
    return find(name)
"""


def test_documented_injection_is_scored_in_the_endpoint_reach(tmp_path):
    (tmp_path / "app.py").write_text(INJECTION_APP)
    reach = bench.endpoint_reach(tmp_path)
    assert reach == {"GET /users/{name}": {("app.py", 7, 8), ("app.py", 12, 13)}}
    truth = [{"endpoint": "GET /users/<name>", "labels": {"on": "UNDOCUMENTED", "off": "UNDOCUMENTED"}, "documented": [
        {"vulnerability": "SQLi Injection", "authz": False, "modes": ["on"]},
        {"vulnerability": "Stored XSS", "authz": False, "modes": ["on", "off"]}]}]
    from app.taint import TaintConfig, analyze_project
    from app.taint.report import to_dict

    findings = to_dict(analyze_project(tmp_path, TaintConfig()))["findings"]
    hits = [(f["path"], f["line"], f["cwe"]) for f in findings]
    assert (str(tmp_path / "app.py"), 8, 89) in [(str(tmp_path / p), line, c) for p, line, c in hits]
    assert bench.score_injection(truth, "on", reach, hits, tmp_path) == {
        "documented": 1, "found": ["GET /users/{name}"], "missed": [], "false_alarms": []}
    assert bench.score_injection(truth, "off", reach, hits, tmp_path) == {
        "documented": 0, "found": [], "missed": [], "false_alarms": ["GET /users/{name}"]}
    assert bench.score_injection(truth, "on", reach, [("app.py", 8, 78), ("other.py", 8, 89)], tmp_path)["missed"] == ["GET /users/{name}"]


def test_sheets_are_blank_and_never_overwritten(tmp_path, monkeypatch):
    repo = tmp_path / "repos" / "App"
    repo.mkdir(parents=True)
    (repo / "app.py").write_text(FLASK_APP)
    git = ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "."], check=True)
    subprocess.run([*git, "commit", "-qm", "c"], check=True)
    commit = subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    (tmp_path / "repositories.json").write_text(json.dumps({"repositories": [{"name": "App", "commit": commit}]}))
    (tmp_path / "targets.json").write_text(json.dumps({"targets": [{"name": "app", "repo": "App", "modes": {"vuln=1": {}, "vuln=0": {}}}]}))
    monkeypatch.setattr(bench, "REPOSITORIES", tmp_path / "repositories.json")
    monkeypatch.setattr(bench, "AUTHZ_TARGETS", tmp_path / "targets.json")
    written = bench.write_sheets(tmp_path / "repos", tmp_path / "sheets")
    assert [p.name for p in written] == ["app-A.json", "app-B.json"]
    sheet = json.loads(written[0].read_text())
    assert sheet["labeler"] == "A" and sheet["commit"] == commit and sheet["modes"] == ["vuln=0", "vuln=1"]
    assert sheet["endpoints"][0] == {"endpoint": "GET /books/{b}", "handlers": [{"handler": "app.book", "file": "app.py", "line": 6}],
                                     "labels": {"vuln=1": None, "vuln=0": None}, "allow": None, "reason": "", "lines": []}
    with pytest.raises(SystemExit, match="exists"):
        bench.write_sheets(tmp_path / "repos", tmp_path / "sheets")


def test_cli_refuses_authz_targets_without_freeze(tmp_path):
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / "run_taint_benchmark.py"), "run", "--suite", "authz-targets",
                             "--detectors", "semgrep,bandit,codeql", "--output", str(tmp_path / "out")],
                            capture_output=True, text=True, cwd=ROOT, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert result.returncode != 0 and "frozen" in result.stderr
    assert not (tmp_path / "out").exists()


def test_checked_in_sheets_are_blank():
    sheets = sorted((ROOT / "benchmarks" / "truth" / "sheets").glob("*.json"))
    assert {p.name for p in sheets} >= {f"{t}-{x}.json" for t in ("vampi", "fastapi-template", "pygoat", "dvpwa") for x in "AB"}
    for path in sheets:
        sheet = json.loads(path.read_text())
        assert all(set(e) == {"endpoint", "handlers", "labels", "allow", "reason", "lines"} for e in sheet["endpoints"])
        assert all(label is None for e in sheet["endpoints"] for label in e["labels"].values())
        assert all(e["allow"] is None for e in sheet["endpoints"])
        assert not any(e["reason"] or e["lines"] for e in sheet["endpoints"])


REPOS = Path(os.environ.get("AEGIS_TAINT_REPOS", Path.home() / ".cache" / "aegis-taint-repos"))


def test_undocumented_endpoints_are_not_violations():
    endpoints = [{"endpoint": "GET /a", "labels": {"default": "UNDOCUMENTED"}}, {"endpoint": "GET /b", "labels": {"default": "VIOLATION"}}]
    score = bench.score_authz(bench.validate_truth({"schema_version": 1, "endpoints": endpoints})["endpoints"], "default",
                              [_authz("GET /a", "UNBOUND"), _authz("GET /b", "UNBOUND")])
    assert score["all"]["found"] == ["GET /b"] and score["all"]["false_alarms"] == ["GET /a"]
    assert score["all"]["exact_label_agreement"] == 1


@pytest.mark.parametrize("target", ["vampi", "dvpwa", "fastapi-template"])
def test_documented_truth_and_approved_policy(target):
    from app.taint.policy import load_policy

    spec = {t["name"]: t for t in json.loads(bench.AUTHZ_TARGETS.read_text())["targets"]}
    assert set(spec) == {"vampi", "dvpwa", "fastapi-template"}
    data = bench.validate_truth(json.loads((ROOT / spec[target]["truth"]).read_text()))
    sheet = json.loads((ROOT / "benchmarks" / "truth" / "sheets" / f"{target}-A.json").read_text())
    assert [e["endpoint"] for e in data["endpoints"]] == [e["endpoint"] for e in sheet["endpoints"]]
    assert data["commit"] == sheet["commit"] and sorted(data["modes"]) == sorted(spec[target]["modes"])
    for entry in data["endpoints"]:
        for mode in data["modes"]:
            documented = any(d["authz"] and mode in d["modes"] for d in entry["documented"])
            assert entry["labels"][mode] == ("VIOLATION" if documented else "UNDOCUMENTED"), entry["endpoint"]
    policy = load_policy(ROOT / spec[target]["policy"])
    assert policy.approved_by  # approved 2026-12-04 (TAINT_DECISIONS.md)
    assert all(policy.match(*e["endpoint"].split(" ", 1)) for e in data["endpoints"])
    checkout = REPOS / spec[target]["repo"]
    if not (checkout / ".git").exists():
        pytest.skip("target checkout not available; quotes not checked")
    for item in data["global"] + [d for e in data["endpoints"] for d in e["documented"]]:
        assert item["quote"] in (checkout / item["source"]).read_text(), item["quote"]
        if "switch" in item:
            line = (checkout / item["switch"]["file"]).read_text().splitlines()[item["switch"]["line"] - 1]
            assert line.strip() == item["switch"]["text"] and "vuln" in line

# --- speed (E5) ---------------------------------------------------------------------------------------------------

def test_speed_replay_checks_incremental_equals_full(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    git = ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q"], check=True)
    for i, line in enumerate(["x = 1", "import os\nfrom flask import request\nos.system(request.args['a'])", "y = 2"]):
        (repo / f"m{i}.py").write_text(line + "\n")
        subprocess.run([*git, "add", "."], check=True)
        subprocess.run([*git, "commit", "-qm", f"c{i}"], check=True)
    result = bench.replay(repo, commits=2, work=tmp_path / "work")
    assert len(result["pushes"]) == 2 and all(push["incremental_equals_full"] for push in result["pushes"])
    assert result["median_changed_seconds"] >= 0 and result["peak_rss_mb"] > 0


# --- pinned inputs ------------------------------------------------------------------------------------------------

def test_checked_in_split_and_pins_are_consistent():
    pin = json.loads((ROOT / "benchmarks" / "taint" / "owasp-python-v1.json").read_text())
    split = json.loads(bench.SPLIT.read_text())
    assert split["seed"] == bench.SEED and split["source"] == {"commit": pin["commit"], "expected_sha256": pin["expected_sha256"]}
    assert len(split["dev"]) + len(split["heldout"]) == pin["cases"]


@pytest.mark.skipif(OWASP is None or not (OWASP / "expectedresults-0.1.csv").exists(), reason="needs AEGIS_TAINT_REPOS/BenchmarkPython")
def test_checked_in_split_regenerates_from_the_pinned_checkout():
    assert bench.make_split(bench.load_expected(OWASP / "expectedresults-0.1.csv"), seed=bench.SEED, source=bench.owasp_source(OWASP)) \
        == json.loads(bench.SPLIT.read_text())
