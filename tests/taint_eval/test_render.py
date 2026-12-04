"""render_taint_results.py: tables are copied from result JSON; figures when matplotlib is installed."""

import csv
import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("render_taint_results", ROOT / "scripts" / "render_taint_results.py")
render = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(render)

RATES = {"n": 4, "tp": 1, "fn": 1, "fp": 1, "tn": 1, "tpr": 0.5, "fpr": 0.5, "score": 0.0,
         "tpr_ci": [0.1, 0.9], "fpr_ci": [0.1, 0.9], "too_few": True}
PROVENANCE = {"role": "development", "frozen": None, "engine_version": "0.5.1", "engine_commit": "abc", "engine_dirty": False}
OWASP = {"suite": "owasp-python", "split": "dev", "cases": 4, "errors": {"pysa": "cut"}, "provenance": PROVENANCE,
         "scores": {"aegis-all": {"categories": {"sqli": RATES}, "overall": RATES},
                    "bandit": {"categories": {"sqli": RATES}, "overall": RATES}},
         "paired": {"aegis-all vs bandit": {"sqli": {"aegis_only": 1, "other_only": 0, "p_value": 1.0},
                                            "overall": {"aegis_only": 1, "other_only": 0, "p_value": 1.0}}}}
AUTHZ = {"suite": "authz-targets", "provenance": {**PROVENANCE, "role": "held-out", "frozen": "taint-freeze-v1"}, "targets": {"vampi": {"modes": {"vuln=1": {
    "aegis": {"high": {"endpoints": 3, "found": ["a"], "missed": ["b"], "false_alarms": [], "opaque": [], "exact_label_agreement": 2},
              "all": {"endpoints": 3, "found": ["a", "b"], "missed": [], "false_alarms": ["c"], "opaque": [], "exact_label_agreement": 2}},
    "semgrep": {"endpoints": 3, "found": [], "missed": ["a", "b"], "false_alarms": [], "any_finding": ["c"]}}},
    "injection": {"vuln=1": {"aegis-all": {"documented": 1, "found": ["d"], "missed": [], "false_alarms": []}}}}}}


def _write(tmp_path, **results):
    source = tmp_path / "results"
    source.mkdir()
    for suite, result in results.items():
        (source / f"{suite}.json").write_text(json.dumps(result))
    return source


def test_tables_and_csv_copy_the_numbers(tmp_path):
    source = _write(tmp_path, **{"owasp-python": OWASP, "authz-targets": AUTHZ})
    written = render.render(source, tmp_path / "out", None)
    assert {p.name for p in written} == {"results.md", "owasp-scores.csv", "owasp-paired.csv", "authz-endpoints.csv",
                                         "authz-injection.csv"}
    md = (tmp_path / "out" / "results.md").read_text()
    assert "| aegis-all | sqli | 4 | 1 | 1 | 1 | 1 | 50.0% [10.0, 90.0] | 50.0% [10.0, 90.0] | 0.0% | too few cases to compare |" in md
    assert "frozen `taint-freeze-v1`" in md and "- pysa: cut" in md
    rows = list(csv.DictReader((tmp_path / "out" / "authz-endpoints.csv").open()))
    assert [(r["detector"], r["found"], r["missed"], r["false_alarms"], r["any_finding"]) for r in rows] == [
        ("aegis-high", "1", "1", "0", "–"), ("aegis-all", "2", "0", "1", "–"), ("semgrep", "0", "2", "0", "1")]
    rows = list(csv.DictReader((tmp_path / "out" / "authz-injection.csv").open()))
    assert [(r["detector"], r["documented"], r["found"], r["missed"]) for r in rows] == [("aegis-all", "1", "1", "0")]


def test_refuses_an_empty_source(tmp_path):
    (tmp_path / "empty").mkdir()
    with pytest.raises(SystemExit, match="no result JSON"):
        render.render(tmp_path / "empty", tmp_path / "out", None)


def test_figures(tmp_path):
    pytest.importorskip("matplotlib")
    source = _write(tmp_path, **{"owasp-python": OWASP, "authz-targets": AUTHZ})
    written = render.render(source, tmp_path / "out", tmp_path / "fig")
    assert sorted(p.name for p in written if p.suffix == ".png") == [
        "taint-authz-endpoints.png", "taint-owasp-dev-categories.png", "taint-owasp-dev-tpr-fpr.png"]
