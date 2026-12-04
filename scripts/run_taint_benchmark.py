#!/usr/bin/env python3
"""Taint-engine evaluation harness (plan §13, Stream B).

  split  --checkout DIR                       pin OWASP Benchmark Python and write the stratified dev / held-out split
  kappa  A.json B.json                        agreement of two independent authz truth files (before adjudication)
  run    --suite owasp-python|authz-targets|speed|gate|advisories|ablation|fusion|all --output DIR [--split dev|heldout]
         [--frozen TAG] [--ablate LEVERS]
  sheets                                      blank labeling sheets (endpoint, handler file:line) for the authz targets
  policy-from-truth TRUTH.json                adjudicated truth's "allow" column -> rules/taint/policies/<target>.authz.yml

Held-out data (the OWASP held-out split, every authz target, every repository except the dev ones) runs only
against a frozen tag (`--frozen taint-freeze-v1`); engine or rule changes since the tag need `--post-freeze`
and are reported as such (plan §0.3 rule 6, §13.1). Every result records its inputs, tools and command line.
"""

from __future__ import annotations

import argparse
import ast
import csv
import hashlib
import json
import math
import os
import platform
import random
import re
import resource
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA = PROJECT_ROOT / "benchmarks" / "taint"
OWASP_PIN = DATA / "owasp-python-v1.json"
SPLIT = DATA / "owasp-python-split-v1.json"
BASELINES = DATA / "baselines-v1.json"
AUTHZ_TARGETS = DATA / "authz-targets-v1.json"
REPOSITORIES = PROJECT_ROOT / "benchmarks" / "repositories-v1.json"
SEED = 20261204
DEV_FRACTION = 0.3
TOO_FEW = 20
EXPECTED_FILE = "expectedresults-0.1.csv"
# A case counts as flagged when a detector reports one of its category's CWEs in the case's own file.
CWE_ALIASES = {"codeinj": {95}}
RUFF_CWE = {
    "S102": 94, "S307": 94, "S301": 502, "S302": 502, "S506": 502, "S602": 78, "S604": 78, "S605": 78, "S606": 78,
    "S607": 78, "S608": 89, "S610": 89, "S611": 89, "S313": 611, "S314": 611, "S315": 611, "S316": 611, "S317": 611,
    "S318": 611, "S319": 611, "S320": 611, "S303": 328, "S324": 328, "S311": 330, "S701": 79, "S704": 79, "S308": 79,
}
DEV_REPOS = frozenset({"microblog"})
SPEED_REPOS = ("VAmPI", "dvpwa", "microblog", "full-stack-fastapi-template", "pygoat")
# UNDOCUMENTED: no authorization vulnerability documented by the target's authors (E2 truth, time-cut plan).
TRUTH_LABELS = frozenset({"BOUND", "UNBOUND", "AUTHN_ONLY", "LATE", "VIOLATION", "UNDOCUMENTED"})
SAFE_LABELS = frozenset({"BOUND", "UNDOCUMENTED"})
VIOLATION_LABELS = frozenset({"UNBOUND", "AUTHN_ONLY", "LATE"})
AUTHZ_CWES = frozenset({639, 862, 863, 285, 284, 425})
# Documented non-authz E2 entries that are injection (taint) bugs, by the CWE a detector must report. Stored XSS and
# session fixation stay out (second-order / not taint).
DOCUMENTED_INJECTION = {"SQLi Injection": 89, "SQL Injection": 89}
SHEETS = PROJECT_ROOT / "benchmarks" / "truth" / "sheets"
POLICIES = PROJECT_ROOT / "rules" / "taint" / "policies"
# Who may perform an endpoint's operation by intent (plan §8.1 `allow`); `none`: no object or function to protect.
ALLOW = frozenset({"owner", "admin", "public", "authenticated", "any", "none"})
GATE_TESTS = ("tests/taint/test_gate.py", "tests/test_cli.py")
SUITES = ("owasp-python", "authz-targets", "speed", "gate", "advisories", "ablation", "fusion")
HELDOUT_SUITES = frozenset({"authz-targets", "advisories", "ablation", "fusion"})
ADVISORY_TRUTH = PROJECT_ROOT / "benchmarks" / "truth" / "advisories-v1.json"
SCREENING = PROJECT_ROOT / "benchmarks" / "truth" / "advisories-screening-v1.csv"
ADVISORY_TIMEOUT = 900  # seconds per analysis: advisory repositories are whole products
LAB_POLICY = POLICIES / "bac-lab.authz.yml"
VAMPI_TARGET = DATA / "targets" / "vampi-v1.json"
VAMPI_SETUP = PROJECT_ROOT / "scripts" / "vampi_setup.sh"
CODEQL_SUITE = "codeql/python-queries:codeql-suites/python-security-extended.qls"


# --- statistics ---------------------------------------------------------------------------------------------------

def wilson(successes: int, n: int, z: float = 1.959963984540054) -> tuple[float, float] | None:
    if n == 0:
        return None
    p = successes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return max(0.0, centre - half), min(1.0, centre + half)


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p-value from the discordant counts."""
    n = b + c
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(min(b, c) + 1)) / 2 ** n)


def cohen_kappa(first: list, second: list) -> float:
    if len(first) != len(second) or not first:
        raise ValueError("kappa needs two equally long, nonempty label lists")
    n = len(first)
    observed = sum(a == b for a, b in zip(first, second)) / n
    expected = sum((first.count(label) / n) * (second.count(label) / n) for label in set(first) | set(second))
    return 1.0 if expected == 1 else (observed - expected) / (1 - expected)


# --- provenance and data roles ------------------------------------------------------------------------------------

def _git(*args: str, cwd: Path = PROJECT_ROOT, check: bool = True) -> str:
    git = shutil.which("git")
    if not git:
        raise SystemExit("git executable not found")
    return subprocess.run([git, *args], cwd=cwd, capture_output=True, text=True, check=check).stdout.strip()


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def provenance(**extra) -> dict:
    from app.taint.engine import ENGINE_VERSION

    return {
        "engine_commit": _git("rev-parse", "HEAD"), "engine_version": ENGINE_VERSION,
        "engine_dirty": bool(_git("status", "--porcelain", "--", "app/taint", "rules/taint")),
        "command": sys.argv, "python": platform.python_version(),
        "hardware": {"system": platform.system(), "machine": platform.machine(), "cpus": os.cpu_count()},
        **extra,
    }


def require_frozen(tag: str | None, *, post_freeze: bool) -> dict:
    """Refuse held-out data unless the engine and rules are those of a freeze tag (or the run says post-freeze)."""
    if not tag:
        raise SystemExit("held-out data needs --frozen <tag> (plan §13.1); develop on the dev split / dev repos")
    commit = _git("rev-parse", "--verify", "-q", f"{tag}^{{commit}}", check=False)
    if not commit:
        raise SystemExit(f"unknown freeze tag {tag!r}")
    diff = _git("diff", "--stat", tag, "--", "app/taint", "rules/taint")
    if diff and not post_freeze:
        raise SystemExit(f"app/taint or rules/taint differ from {tag}; pass --post-freeze to report this run as post-freeze")
    return {"frozen": tag, "frozen_commit": commit, "post_freeze": bool(diff), "post_freeze_diff": diff}


# --- OWASP Benchmark Python (E1) ----------------------------------------------------------------------------------

def load_expected(path: Path) -> list[dict]:
    rows = [row for row in csv.reader(path.read_text().splitlines()) if row and not row[0].startswith("#")]
    return [{"test": name.strip(), "category": category.strip(), "real": real.strip() == "true", "cwe": int(cwe)}
            for name, category, real, cwe in rows]


def owasp_source(checkout: Path) -> dict:
    return {"commit": _git("rev-parse", "HEAD", cwd=checkout), "expected_sha256": _sha256(checkout / EXPECTED_FILE)}


def make_split(cases: list[dict], *, seed: int, source: dict | None = None) -> dict:
    """Stratified by category: round(30%) of each category's cases (sorted, then shuffled with one seeded RNG) are dev."""
    rng = random.Random(seed)
    dev, heldout, counts = [], [], {}
    for category in sorted({case["category"] for case in cases}):
        names = sorted(case["test"] for case in cases if case["category"] == category)
        rng.shuffle(names)
        k = round(len(names) * DEV_FRACTION)
        dev += names[:k]
        heldout += names[k:]
        counts[category] = {"dev": k, "heldout": len(names) - k}
    return {"schema_version": 1, "seed": seed, "dev_fraction": DEV_FRACTION, "source": source,
            "categories": counts, "dev": sorted(dev), "heldout": sorted(heldout)}


def _flagged(case: dict, detected: dict[str, set[int]]) -> bool:
    return bool(detected.get(case["test"], set()) & ({case["cwe"]} | CWE_ALIASES.get(case["category"], set())))


def _rates(rows: list[tuple[bool, bool]]) -> dict:
    tp = sum(real and flag for real, flag in rows)
    fn = sum(real and not flag for real, flag in rows)
    fp = sum(flag and not real for real, flag in rows)
    tn = sum(not real and not flag for real, flag in rows)
    tpr = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    return {"n": len(rows), "tp": tp, "fn": fn, "fp": fp, "tn": tn, "tpr": tpr, "fpr": fpr,
            "score": None if tpr is None or fpr is None else tpr - fpr,
            "tpr_ci": list(ci) if (ci := wilson(tp, tp + fn)) else None,
            "fpr_ci": list(ci) if (ci := wilson(fp, fp + tn)) else None, "too_few": len(rows) < TOO_FEW}


def score_owasp(cases: list[dict], detected: dict[str, set[int]]) -> dict:
    rows = {case["test"]: (case["real"], _flagged(case, detected)) for case in cases}
    return {
        "categories": {category: _rates([rows[c["test"]] for c in cases if c["category"] == category])
                       for category in sorted({c["category"] for c in cases})},
        "overall": _rates(list(rows.values())),
    }


def paired(cases: list[dict], first: dict[str, set[int]], second: dict[str, set[int]]) -> dict:
    """Exact McNemar on per-case correctness, per category and overall (same cases for both detectors)."""
    def counts(group: list[dict]) -> dict:
        right = [(_flagged(c, first) == c["real"], _flagged(c, second) == c["real"]) for c in group]
        b, c = sum(a and not o for a, o in right), sum(o and not a for a, o in right)
        return {"aegis_only": b, "other_only": c, "p_value": mcnemar_exact(b, c)}

    result = {category: counts([c for c in cases if c["category"] == category]) for category in sorted({c["category"] for c in cases})}
    return {**result, "overall": counts(cases)}


def _case(path: str) -> str | None:
    file = Path(path)
    return file.stem if file.parent.name == "testcode" and file.stem.startswith("BenchmarkTest") else None


def _collect(hits) -> dict[str, set[int]]:
    detected: dict[str, set[int]] = {}
    for path, _line, cwe in hits:
        if (case := _case(path)) and cwe is not None:
            detected.setdefault(case, set()).add(int(cwe))
    return detected


def _cwes(value) -> list[int]:
    return [int(n) for n in re.findall(r"CWE-0*(\d+)", json.dumps(value), flags=re.IGNORECASE)]


Hit = tuple[str, int, int | None]  # path, line, CWE (None: the finding names no CWE)


def _hits(path: str, line: int, cwes: list) -> list[Hit]:
    return [(path, line, int(cwe)) for cwe in cwes] or [(path, line, None)]


def parse_semgrep(data: dict) -> list[Hit]:
    return [hit for r in data.get("results", [])
            for hit in _hits(r["path"], r["start"]["line"], _cwes(r.get("extra", {}).get("metadata", {}).get("cwe")))]


def parse_bandit(data: dict) -> list[Hit]:
    return [hit for r in data.get("results", [])
            for hit in _hits(r["filename"], r["line_number"], [c for c in [(r.get("issue_cwe") or {}).get("id")] if c])]


def parse_ruff(data: list) -> list[Hit]:
    return [hit for r in data for hit in _hits(r["filename"], r["location"]["row"], [c for c in [RUFF_CWE.get(r.get("code") or "")] if c])]


def parse_sarif(data: dict) -> list[Hit]:
    hits: list[Hit] = []
    for run in data.get("runs", []):
        rules = {rule["id"]: [int(m) for tag in rule.get("properties", {}).get("tags", [])
                              for m in re.findall(r"external/cwe/cwe-0*(\d+)", tag)]
                 for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            for location in result.get("locations", [])[:1]:
                physical = location["physicalLocation"]
                line = physical.get("region", {}).get("startLine", 0)
                hits += _hits(physical["artifactLocation"]["uri"], line, rules.get(result.get("ruleId"), []))
    return hits


def parse_taint(report: dict, *, high_only: bool = False) -> dict[str, set[int]]:
    return _collect((f["path"], None, f["cwe"]) for f in report["findings"] if not high_only or f["confidence"] == "HIGH")


def stage(checkout: Path, names: list[str], destination: Path) -> Path:
    """Copy only the chosen cases (plus shared helpers), so no detector output exists for the other split."""
    (destination / "testcode").mkdir(parents=True)
    shutil.copytree(checkout / "helpers", destination / "helpers")
    for name in names:
        shutil.copy2(checkout / "testcode" / f"{name}.py", destination / "testcode" / f"{name}.py")
    return destination


def run_aegis(root: Path, ablate: frozenset[str] = frozenset()) -> tuple[dict[str, dict[str, set[int]]], dict]:
    from app.taint import TaintConfig, analyze_project
    from app.taint.report import to_dict

    started = time.monotonic()
    report = to_dict(analyze_project(root, TaintConfig(), ablate=ablate))
    return ({"high": parse_taint(report, high_only=True), "all": parse_taint(report)},
            {"models_hash": report["models_hash"], "engine_version": report["engine_version"],
             "seconds": round(time.monotonic() - started, 3), "parse_errors": len(report["parse_errors"])})


def _version(command: list[str]) -> str:
    match = re.search(r"\d+\.\d+(?:\.\d+)?", subprocess.run(command, capture_output=True, text=True).stdout)
    return match.group(0) if match else "unknown"


def _tool(name: str) -> str:
    return os.environ.get(f"AEGIS_{name.upper()}") or shutil.which(name) or str(Path(sys.executable).parent / name)


def run_baseline(name: str, root: Path, pins: dict, work: Path) -> tuple[list[Hit], dict]:
    if name == "codeql":
        from app.codeql_scanner import run_codeql_scan_isolated

        image = os.environ.get("AEGIS_CODEQL_IMAGE", "")
        run_codeql_scan_isolated(root, work / "codeql", image=image, query_suites={"python": CODEQL_SUITE},
                                 only_languages={"python"})
        sarif = work / "codeql" / "codeql.sarif"
        return parse_sarif(json.loads(sarif.read_text())), {"image": image, "suite": CODEQL_SUITE, "sarif_sha256": _sha256(sarif)}
    binary = _tool(name)
    version = _version([binary, "--version"])
    if version != pins[name]["version"]:
        raise RuntimeError(f"{name} {version} is not the pinned {pins[name]['version']}")
    meta: dict = {"version": version}
    if name == "semgrep":
        snapshot = Path(os.environ.get("AEGIS_SEMGREP_SNAPSHOT", Path.home() / ".cache" / "aegis-eval" / "semgrep-p-python.yml"))
        if not snapshot.is_file() or _sha256(snapshot) != pins["semgrep"]["p_python_sha256"]:
            raise RuntimeError(f"Semgrep p/python snapshot {snapshot} is missing or not the pinned one")
        aegis_rules = PROJECT_ROOT / pins["semgrep"]["aegis_rules"]
        meta |= {"p_python_sha256": _sha256(snapshot), "aegis_rules_sha256": _sha256(aegis_rules)}
        command = [binary, "scan", "--config", str(snapshot), "--config", str(aegis_rules), "--json", "--quiet",
                   "--metrics=off", "--disable-version-check", str(root)]
        parser = parse_semgrep
    elif name == "bandit":
        command, parser = [binary, "-r", str(root), "-f", "json", "-q"], parse_bandit
    else:
        command, parser = [binary, "check", "--isolated", "--no-cache", "--select", "S", "--output-format", "json",
                           "--exit-zero", str(root)], parse_ruff
    started = time.monotonic()
    completed = subprocess.run(command, capture_output=True, text=True, cwd=root)
    if completed.returncode not in (0, 1):
        raise RuntimeError(f"{name} failed ({completed.returncode}): {completed.stderr[-500:]}")
    return parser(json.loads(completed.stdout)), {**meta, "seconds": round(time.monotonic() - started, 3)}


def run_owasp(checkout: Path, split_name: str, detectors: list[str], work: Path, ablate: frozenset[str] = frozenset()) -> dict:
    pin = json.loads(OWASP_PIN.read_text())
    source = owasp_source(checkout)
    if source != {"commit": pin["commit"], "expected_sha256": pin["expected_sha256"]}:
        raise SystemExit(f"{checkout} is not the pinned OWASP Benchmark Python ({pin['commit']})")
    names = set(json.loads(SPLIT.read_text())[split_name])
    cases = [case for case in load_expected(checkout / EXPECTED_FILE) if case["test"] in names]
    root = stage(checkout, sorted(names), work / "staged")
    detected, tools, errors = {}, {}, {}
    if "aegis" in detectors:
        tiers, tools["aegis"] = run_aegis(root, ablate)
        detected |= {f"aegis-{tier}": found for tier, found in tiers.items()}
    pins = json.loads(BASELINES.read_text())
    for name in [d for d in detectors if d != "aegis"]:
        try:
            hits, tools[name] = run_baseline(name, root, pins, work)
            detected[name] = _collect(hits)
        except Exception as exc:  # a missing baseline is reported, never silently dropped
            errors[name] = str(exc)
    comparisons = {f"{aegis} vs {other}": paired(cases, detected[aegis], detected[other])
                   for aegis in ("aegis-high", "aegis-all") if aegis in detected
                   for other in detected if not other.startswith("aegis")}
    return {"suite": "owasp-python", "split": split_name, "cases": len(cases), "source": source,
            "split_sha256": _sha256(SPLIT), "tools": tools, "errors": errors,
            "scores": {name: score_owasp(cases, found) for name, found in detected.items()}, "paired": comparisons}


# --- authorization targets (E2) -----------------------------------------------------------------------------------

def validate_truth(truth: dict) -> dict:
    endpoints = truth.get("endpoints")
    if truth.get("schema_version") != 1 or not isinstance(endpoints, list) or not endpoints:
        raise ValueError("truth needs schema_version 1 and a nonempty endpoints list")
    seen = set()
    for entry in endpoints:
        endpoint, labels = entry.get("endpoint"), entry.get("labels")
        if not isinstance(endpoint, str) or not re.fullmatch(r"[A-Z]+ /\S*", endpoint) or endpoint in seen:
            raise ValueError(f"endpoint {endpoint!r} must be a unique 'METHOD /path'")
        if not isinstance(labels, dict) or not labels or not set(labels.values()) <= TRUTH_LABELS:
            raise ValueError(f"{endpoint}: labels must map each mode to one of {sorted(TRUTH_LABELS)}")
        if "allow" not in entry:  # documented-vulnerability truth has no allow column; policies come from the docs
            seen.add(endpoint)
            continue
        allow = entry["allow"]
        if (not isinstance(allow, list) or not allow or not set(allow) <= ALLOW or len(set(allow)) != len(allow)
                or (len(allow) > 1 and {"any", "none"} & set(allow))):
            raise ValueError(f"{endpoint}: allow must be a nonempty list of {sorted(ALLOW)}; any / none stand alone")
        if "public" in allow and not endpoint.startswith(("GET ", "HEAD ")):
            raise ValueError(f"{endpoint}: public is allowed for reads only")
        seen.add(endpoint)
    return truth


def _normalize(endpoint: str) -> str:
    from app.taint.policy import normalize_path

    method, _, path = endpoint.partition(" ")
    return f"{method} {normalize_path(path)}"


_LABEL_RANK = {"LATE": 0, "AUTHN_ONLY": 1, "UNBOUND": 2, "OPAQUE": 3}


def score_authz(endpoints: list[dict], mode: str, findings: list[dict]) -> dict:
    authz = [f for f in findings if f["rule_id"].startswith("authz.") and f["endpoint"]]
    labeled = {_normalize(e["endpoint"]) for e in endpoints}
    result: dict = {"unlabeled_findings": sorted({_normalize(f["endpoint"]) for f in authz} - labeled)}
    for tier in ("high", "all"):
        predicted: dict[str, str] = {}
        for f in authz:
            if tier == "all" or f["confidence"] == "HIGH":
                key = _normalize(f["endpoint"])
                predicted[key] = min(predicted.get(key, f["label"]), f["label"], key=_LABEL_RANK.__getitem__)
        found, missed, false_alarms, opaque, exact = [], [], [], [], 0
        for entry in endpoints:
            key, truth = _normalize(entry["endpoint"]), entry["labels"][mode]
            label = predicted.get(key, "BOUND")
            violation, flagged = truth not in SAFE_LABELS, label in VIOLATION_LABELS
            if label == "OPAQUE":
                opaque.append(key)
            if violation and flagged:
                found.append(key)
            elif violation:
                missed.append(key)
            elif flagged:
                false_alarms.append(key)
            exact += label == truth or (truth == "VIOLATION" and flagged) or (truth == "UNDOCUMENTED" and not flagged)
        result[tier] = {"endpoints": len(endpoints), "found": found, "missed": missed, "false_alarms": false_alarms,
                        "opaque": opaque, "exact_label_agreement": exact}
    return result


def endpoint_handlers(root: Path) -> list[dict]:
    """Every discovered endpoint with its handlers' file and line span: route discovery only, no analysis findings."""
    from app.taint.callgraph import build_callgraph
    from app.taint.frameworks import discover_routes
    from app.taint.loader import load_project

    cg = build_callgraph(load_project(root))
    rows: dict[str, list[dict]] = {}
    for route in discover_routes(cg):
        fn = cg.functions.get(route.handler)
        node = fn.node if fn and not isinstance(fn.node, ast.Module) else None
        where = (fn.module.path, node.lineno, node.end_lineno or node.lineno) if fn and node else (route.file, route.line, route.line)
        rows.setdefault(f"{route.method} {route.path}", []).append(dict(zip(("handler", "file", "line", "end_line"), (route.handler, *where))))
    return [{"endpoint": endpoint, "handlers": rows[endpoint]} for endpoint in sorted(rows)]


def _rel(path: str, root: Path) -> str:
    """A detector's path (absolute, or relative to `root`) as a root-relative POSIX path."""
    return Path(path).resolve().relative_to(root.resolve()).as_posix() if Path(path).is_absolute() else path.removeprefix("./")


def flag_endpoints(handlers: list[dict], hits: list[Hit], root: Path) -> dict[str, set[int | None]]:
    """CWEs a baseline reports inside each endpoint's handler (paths absolute or relative to `root`)."""
    flagged: dict[str, set[int | None]] = {}
    for path, line, cwe in hits:
        rel = _rel(path, root)
        for entry in handlers:
            if any(h["file"] == rel and h["line"] <= line <= h["end_line"] for h in entry["handlers"]):
                flagged.setdefault(entry["endpoint"], set()).add(cwe)
    return flagged


def endpoint_reach(root: Path) -> dict[str, set[tuple[str, int, int]]]:
    """Per endpoint, the spans of its handlers and of the project functions they call directly (where a sink sits)."""
    from app.taint.callgraph import build_callgraph
    from app.taint.frameworks import discover_routes
    from app.taint.loader import load_project

    cg = build_callgraph(load_project(root))
    reach: dict[str, set[tuple[str, int, int]]] = {}
    for route in discover_routes(cg):
        for qual in {route.handler} | {c.callee for c in cg.calls if c.caller == route.handler and c.callee}:
            fn = cg.functions.get(qual)
            if fn is not None and not isinstance(fn.node, ast.Module):
                reach.setdefault(_normalize(f"{route.method} {route.path}"), set()).add(
                    (fn.module.path, fn.node.lineno, fn.node.end_lineno or fn.node.lineno))
    return reach


def score_injection(endpoints: list[dict], mode: str, reach: dict[str, set[tuple[str, int, int]]], hits: list[Hit],
                    root: Path) -> dict:
    """Documented injection entries: found when the detector reports the CWE in the endpoint's reach (handler or a
    direct callee); a flag in a mode the entry is not documented for is a false alarm."""
    found: list[str] = []
    missed: list[str] = []
    false_alarms: list[str] = []
    for entry in endpoints:
        key = _normalize(entry["endpoint"])
        for doc in entry.get("documented", ()):
            cwe = DOCUMENTED_INJECTION.get(doc["vulnerability"])
            if cwe is None:
                continue
            flagged = any(c == cwe and any(f == _rel(path, root) and a <= line <= b for f, a, b in reach.get(key, ()))
                          for path, line, c in hits)
            if mode in doc["modes"]:
                (found if flagged else missed).append(key)
            elif flagged:
                false_alarms.append(key)
    return {"documented": len(found) + len(missed), "found": found, "missed": missed, "false_alarms": false_alarms}


def score_baseline_authz(endpoints: list[dict], mode: str, flagged: dict[str, set[int | None]]) -> dict:
    """An endpoint is flagged when the baseline reports an authorization CWE in its handler; any finding is listed too."""
    authz = {_normalize(e) for e, cwes in flagged.items() if cwes & AUTHZ_CWES}
    found, missed, false_alarms = [], [], []
    for entry in endpoints:
        key, violation = _normalize(entry["endpoint"]), entry["labels"][mode] not in SAFE_LABELS
        if violation:
            (found if key in authz else missed).append(key)
        elif key in authz:
            false_alarms.append(key)
    return {"endpoints": len(endpoints), "found": found, "missed": missed, "false_alarms": false_alarms,
            "any_finding": sorted(_normalize(e) for e in flagged)}


def write_sheets(repos: Path, destination: Path = SHEETS) -> list[Path]:
    """Blank sheets for two independent labelers (plan §13.2): endpoint and handler location, labels left null."""
    destination.mkdir(parents=True, exist_ok=True)
    written = []
    for target in json.loads(AUTHZ_TARGETS.read_text())["targets"]:
        checkout = _pinned_checkout(repos, target["repo"])
        endpoints = [{"endpoint": e["endpoint"], "handlers": [{k: h[k] for k in ("handler", "file", "line")} for h in e["handlers"]],
                      "labels": dict.fromkeys(target["modes"]), "allow": None, "reason": "", "lines": []} for e in endpoint_handlers(checkout)]
        for labeler in ("A", "B"):
            path = destination / f"{target['name']}-{labeler}.json"
            if path.exists():
                raise SystemExit(f"{path} exists; sheets are written once, never over a labeler's work")
            path.write_text(json.dumps({"schema_version": 1, "target": target["name"], "repo": target["repo"],
                                        "commit": _git("rev-parse", "HEAD", cwd=checkout), "labeler": labeler,
                                        "modes": sorted(target["modes"]), "endpoints": endpoints}, indent=2) + "\n")
            written.append(path)
    return written


def labeler_agreement(first: dict, second: dict) -> dict:
    """Per mode: exact and violation-vs-bound agreement, Cohen's kappa, disagreements (plan §13.2); the same for the
    mode-independent `allow` column (compared as sets)."""
    a = {e["endpoint"]: e["labels"] for e in validate_truth(first)["endpoints"]}
    b = {e["endpoint"]: e["labels"] for e in validate_truth(second)["endpoints"]}
    allow_a = {e["endpoint"]: "+".join(sorted(e["allow"])) for e in first["endpoints"]}
    allow_b = {e["endpoint"]: "+".join(sorted(e["allow"])) for e in second["endpoints"]}
    if a.keys() != b.keys():
        raise ValueError(f"labelers covered different endpoints: {sorted(a.keys() ^ b.keys())}")
    endpoints = sorted(a)
    result = {}
    for mode in sorted({m for labels in a.values() for m in labels}):
        left, right = [a[e][mode] for e in endpoints], [b[e][mode] for e in endpoints]
        result[mode] = {
            "endpoints": len(endpoints), "agree": sum(x == y for x, y in zip(left, right)),
            "kappa_exact": cohen_kappa(left, right),
            "kappa_binary": cohen_kappa([x != "BOUND" for x in left], [y != "BOUND" for y in right]),
            "disagreements": [e for e, x, y in zip(endpoints, left, right) if x != y],
        }
    left, right = [allow_a[e] for e in endpoints], [allow_b[e] for e in endpoints]
    result["allow"] = {"endpoints": len(endpoints), "agree": sum(x == y for x, y in zip(left, right)),
                       "kappa": cohen_kappa(left, right), "disagreements": [e for e, x, y in zip(endpoints, left, right) if x != y]}
    return result


def policy_from_truth(path: Path, destination: Path = POLICIES) -> Path:
    """Draft intent policy from an adjudicated truth file's `allow` column (plan §13.2); a human approves it."""
    from app.taint.policy import parse_policy

    truth = validate_truth(json.loads(path.read_text()))
    target = truth.get("target")
    if not isinstance(target, str) or not re.fullmatch(r"[\w.-]+", target):
        raise ValueError("truth needs a target name")
    out = destination / f"{target}.authz.yml"
    if out.exists():
        raise SystemExit(f"{out} exists; edit it by hand instead of regenerating")
    lines = [
        f"# Intent policy for {target}, generated from the `allow` column of {path.name} "
        f"(sha256 {_sha256(path)}) by run_taint_benchmark.py policy-from-truth.",
        "# Operations follow the HTTP method (GET/HEAD read, DELETE delete, else write); admin-only endpoints are",
        "# function-level. Add objects / principal sections if the defaults do not fit; then approve.",
        "schema_version: 1", f"target: {json.dumps(target)}", "approved_by: null", "approved_at: null", "operations:",
    ]
    for entry in truth["endpoints"]:
        endpoint, allow = _normalize(entry["endpoint"]), sorted(entry["allow"])
        method = endpoint.partition(" ")[0]
        if allow == ["none"]:
            op = "none"
        elif allow == ["admin"]:
            op = "function"
        else:
            op = {"GET": "read", "HEAD": "read", "DELETE": "delete"}.get(method, "write")
        spec = f"endpoint: {json.dumps(endpoint)}, op: {op}" + (f", allow: [{', '.join(allow)}]" if op != "none" else "")
        lines.append(f"  - {{{spec}}}")
    text = "\n".join(lines) + "\n"
    parse_policy(text)
    destination.mkdir(parents=True, exist_ok=True)
    out.write_text(text)
    return out


def _pinned_checkout(repos: Path, name: str) -> Path:
    commit = next(r["commit"] for r in json.loads(REPOSITORIES.read_text())["repositories"] if r["name"] == name)
    checkout = repos / name
    if _git("rev-parse", "HEAD", cwd=checkout) != commit:
        raise SystemExit(f"{checkout} is not at the pinned commit {commit}")
    return checkout


def run_authz_targets(repos: Path, detectors: list[str], work: Path, ablate: frozenset[str] = frozenset()) -> dict:
    from app.taint import TaintConfig, analyze_project
    from app.taint.policy import load_policy
    from app.taint.report import to_dict

    spec = json.loads(AUTHZ_TARGETS.read_text())
    missing = [str(path) for t in spec["targets"] for path in (t["policy"], t["truth"]) if not (PROJECT_ROOT / path).is_file()]
    if missing:
        raise SystemExit("authz targets need approved policies and frozen truth first (B2): missing " + ", ".join(missing))
    targets = {}
    pins = json.loads(BASELINES.read_text())
    for target in spec["targets"]:
        checkout = _pinned_checkout(repos, target["repo"])
        handlers = endpoint_handlers(checkout)
        reach = endpoint_reach(checkout)
        policy = load_policy(PROJECT_ROOT / target["policy"])
        truth = validate_truth(json.loads((PROJECT_ROOT / target["truth"]).read_text()))
        modes: dict = {}
        injection: dict = {}
        for mode, assume in target["modes"].items():
            report = to_dict(analyze_project(checkout, TaintConfig(assume=assume), policy=policy, ablate=ablate))
            modes[mode] = {"aegis": score_authz(truth["endpoints"], mode, report["findings"])}
            injection[mode] = {f"aegis-{tier}": score_injection(truth["endpoints"], mode, reach, [
                (f["path"], f["line"], f["cwe"]) for f in report["findings"] if tier == "all" or f["confidence"] == "HIGH"
            ], checkout) for tier in ("high", "all")}
        tools, errors = {}, {}
        for name in [d for d in detectors if d != "aegis"]:
            try:
                hits, tools[name] = run_baseline(name, checkout, pins, work / target["name"] / name)
            except Exception as exc:  # a missing baseline is reported, never silently dropped
                errors[name] = str(exc)
                continue
            flagged = flag_endpoints(handlers, hits, checkout)
            for mode in modes:
                modes[mode][name] = score_baseline_authz(truth["endpoints"], mode, flagged)
                injection[mode][name] = score_injection(truth["endpoints"], mode, reach, hits, checkout)
        targets[target["name"]] = {"policy_hash": policy.digest, "policy_approved_by": policy.approved_by,
                                   "truth_sha256": _sha256(PROJECT_ROOT / target["truth"]), "tools": tools,
                                   "errors": errors, "modes": modes, "injection": injection}
    return {"suite": "authz-targets", "targets": targets}


# --- advisory pairs (E3) ------------------------------------------------------------------------------------------

def kept_pairs() -> list[dict]:
    """Truth pairs a team member kept in the screening sheet (note starting with KEEP)."""
    with SCREENING.open(newline="") as handle:
        kept = {row["ghsa_id"] for row in csv.DictReader(handle) if row["note"].startswith("KEEP")}
    pairs = [pair for pair in json.loads(ADVISORY_TRUTH.read_text())["pairs"] if pair["ghsa_id"] in kept]
    if not pairs:
        raise SystemExit(f"no pair is kept in {SCREENING.name}; screen the pairs first")
    return pairs


def advisory_checkout(repo: str, sha: str, cache_root: Path, destination: Path) -> Path:
    """`repo` at `sha` as a detached worktree of a cached blobless clone."""
    cache = cache_root / repo.replace("/", "__")
    if not cache.exists():
        _git("clone", "-q", "--filter=blob:none", "--no-checkout", f"https://github.com/{repo}.git", str(cache))
    if not _git("rev-parse", "--verify", "-q", f"{sha}^{{commit}}", cwd=cache, check=False):
        _git("fetch", "-q", "origin", sha, cwd=cache)
    _git("worktree", "add", "-q", "--detach", "-f", str(destination), sha, cwd=cache)
    return destination


def function_spans(root: Path, functions: list[dict]) -> list[tuple[str, int, int]]:
    """Where each truth function (file, qualified name) is in `root`; a deleted file or function has no span."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from advisory_truth import _functions

    spans = []
    for f in functions:
        path = root / f["file"]
        try:
            found = _functions(ast.parse(path.read_bytes())) if path.is_file() else []
        except (SyntaxError, ValueError):
            found = []
        spans += [(f["file"], start, end) for name, start, end, _ in found if name == f["function"]]
    return spans


def _inside(hits: list[tuple[str, int]], spans: list[tuple[str, int, int]]) -> list[tuple[str, int]]:
    return sorted({(p, n) for p, n in hits for file, start, end in spans if p == file and start <= n <= end})


def advisory_hits(root: Path, detectors: list[str], pins: dict, work: Path, ablate: frozenset[str]) -> tuple[dict, dict]:
    """Root-relative (path, line) of every finding per detector (Aegis per tier), and detector errors."""
    from app.taint import TaintConfig, analyze_project

    hits: dict[str, list[tuple[str, int]]] = {}
    errors: dict[str, str] = {}
    for name in detectors:
        try:
            if name == "aegis":
                report = analyze_project(root, TaintConfig(timeout_seconds=ADVISORY_TIMEOUT), ablate=ablate)
                hits["aegis-all"] = [(f.path, f.line) for f in report.findings]
                hits["aegis-high"] = [(f.path, f.line) for f in report.findings if f.confidence == "HIGH"]
            else:
                found, _ = run_baseline(name, root, pins, work / name)
                hits[name] = [(_rel(path, root), line) for path, line, _ in found]
        except Exception as exc:  # a detector failure on one pair is reported, never silently dropped
            errors[name] = f"{type(exc).__name__}: {exc}"
    return hits, errors


def score_advisories(pairs: list[dict]) -> dict:
    """Per detector (and class): flagged on vuln, silent on fix, both; pairs where it failed are left out."""
    detectors = sorted({d for p in pairs for d in p["detectors"]})
    out: dict = {}
    for detector in detectors:
        out[detector] = {}
        for group in ("all", "authz", "injection"):
            rows = [p["detectors"][detector] for p in pairs if detector in p["detectors"] and group in ("all", p["class"])]
            n = len(rows)
            counts = {"flagged_on_vuln": sum(bool(r["vuln"]) for r in rows), "silent_on_fix": sum(not r["fix"] for r in rows),
                      "both": sum(bool(r["vuln"]) and not r["fix"] for r in rows)}
            out[detector][group] = {"n": n, **counts, **{f"{k}_ci": list(ci) if (ci := wilson(v, n)) else None for k, v in counts.items()},
                                    "too_few": n < TOO_FEW}
    return out


def run_advisories(detectors: list[str], work: Path, ablate: frozenset[str] = frozenset()) -> dict:
    cache_root = Path(os.environ.get("AEGIS_ADVISORY_REPOS", Path.home() / ".cache" / "aegis-eval" / "advisory-repos"))
    cache_root.mkdir(parents=True, exist_ok=True)
    pins = json.loads(BASELINES.read_text())
    results = []
    for pair in kept_pairs():
        entry = {k: pair[k] for k in ("ghsa_id", "class", "repo", "vuln_sha", "fix_sha")} | {"detectors": {}, "errors": {}}
        found: dict[str, dict] = {}
        for side in ("vuln", "fix"):
            sha = pair[f"{side}_sha"]
            destination = work / pair["ghsa_id"] / side
            try:
                root = advisory_checkout(pair["repo"], sha, cache_root, destination)
            except subprocess.CalledProcessError as exc:
                entry["errors"]["checkout"] = f"{side}: {exc.stderr or exc}"
                break
            spans = function_spans(root, pair["functions"])
            hits, errors = advisory_hits(root, detectors, pins, work / pair["ghsa_id"] / f"{side}-tools", ablate)
            entry["errors"] |= {name: f"{side}: {message}" for name, message in errors.items()}
            for name, found_hits in hits.items():
                found.setdefault(name, {})[side] = _inside(found_hits, spans)
            entry[f"{side}_spans"] = spans
            _git("worktree", "remove", "--force", str(destination), cwd=cache_root / pair["repo"].replace("/", "__"))
        entry["detectors"] = {name: sides for name, sides in found.items()
                              if set(sides) == {"vuln", "fix"} and name.split("-")[0] not in entry["errors"]}
        results.append(entry)
    return {"suite": "advisories", "screening_sha256": _sha256(SCREENING), "truth_sha256": _sha256(ADVISORY_TRUTH),
            "pairs": results, "scores": score_advisories(results)}


# --- ablations (E4) -----------------------------------------------------------------------------------------------

def run_ablation(repos: Path, split_name: str, work: Path) -> dict:
    """Aegis alone, with no lever and with each lever switched off, on the OWASP split and the authz targets."""
    from app.taint import ABLATIONS

    levers = {}
    for lever in ("none", *ABLATIONS):
        ablate = frozenset() if lever == "none" else frozenset({lever})
        owasp = run_owasp(repos / "BenchmarkPython", split_name, ["aegis"], work / lever / "owasp", ablate)
        authz = run_authz_targets(repos, ["aegis"], work / lever / "authz", ablate)
        levers[lever] = {"owasp-python": owasp["scores"], "authz-targets": {name: t["modes"] for name, t in authz["targets"].items()}}
    return {"suite": "ablation", "split": split_name, "levers": levers}


# --- static vs dynamic vs fused (E6) ------------------------------------------------------------------------------

# Plan §7.7: every policy endpoint of the lab is violated in vulnerable mode and none in fixed mode.
LAB_TRUTH_MODES = {"vulnerable": True, "fixed": False}


def _endpoint(endpoint: str, templates: list[str]) -> str:
    """A finding or request endpoint as the truth template it hits (else as it is)."""
    from app.taint.fuse import matches

    method, _, path = endpoint.partition(" ")
    return _normalize(next((t for t in templates if matches(t, method, path)), endpoint))


def score_blocking(blocked: set[str], violations: set[str]) -> dict:
    return {"blocked_correct": sorted(blocked & violations), "blocked_wrong": sorted(blocked - violations),
            "missed": sorted(violations - blocked)}


def _requests(dynamic: dict) -> int:
    return sum(len(result.get("evidence", {})) for result in dynamic.get("results", []))


def compare_fusion(static: dict, matrix: dict, run, templates: list[str], violations: set[str], work: Path) -> dict:
    """static-only (HIGH findings), dynamic-only (every matrix case), fused (only cases hitting a static suspect)."""
    from app.taint.fuse import SUSPECT_LABELS, fuse, matches

    suspects = {f["endpoint"] for f in static["findings"] if f["rule_id"].startswith("authz.") and f["label"] in SUSPECT_LABELS and f["endpoint"]}
    subset = {**matrix, "cases": [c for c in matrix["cases"] if not c["expected_allowed"]
                                  and any(matches(e, c["method"], c["path"]) for e in suspects)]}
    full = run(matrix, work / "dynamic")
    proof = run(subset, work / "fused") if subset["cases"] else {"status": "allowed", "results": []}
    fused = fuse(static, proof)

    def blocked(findings: list[dict]) -> set[str]:
        return {_endpoint(f["endpoint"], templates) for f in findings
                if f["rule_id"].startswith("authz.") and f["confidence"] == "HIGH" and f["endpoint"]}

    dynamic_blocked = {_endpoint(f"{r['method']} {r['path']}", templates) for r in full["results"] if r["status"] == "violation"}
    return {
        "violations": sorted(violations),
        "static-only": score_blocking(blocked(static["findings"]), violations),
        "dynamic-only": {**score_blocking(dynamic_blocked, violations), "cases": len(matrix["cases"]), "requests": _requests(full),
                         "status": full["status"]},
        "fused": {**score_blocking(blocked(fused["findings"]), violations), "cases": len(subset["cases"]), "requests": _requests(proof),
                  "status": proof["status"], "counts": fused["counts"]},
    }


def _lab_fusion(work: Path, ablate: frozenset[str]) -> dict:
    from app.bac_lab import local_bac_lab
    from app.bac_target import run_target
    from app.taint import TaintConfig, analyze_project
    from app.taint.fuse import emit_target_cases
    from app.taint.policy import load_policy
    from app.taint.report import to_dict

    policy = load_policy(LAB_POLICY)
    templates = [op.endpoint for op in policy.operations if op.op != "none" and not op.internal]
    # The full matrix: one emitted case per policy endpoint, as if every endpoint were a suspect (our own lab, so the
    # emitted cases count as reviewed).
    matrix = emit_target_cases({"findings": [{"rule_id": "authz.all", "label": "UNBOUND", "endpoint": e} for e in templates]}, policy)
    if matrix is None:
        raise ValueError("the lab policy has no fixtures for any endpoint")
    root = work / "lab-source"
    root.mkdir(parents=True)
    shutil.copy(PROJECT_ROOT / "app" / "bac_lab.py", root / "bac_lab.py")
    out = {}
    for mode, violated in LAB_TRUTH_MODES.items():
        static = to_dict(analyze_project(root, TaintConfig(assume={"mode": mode}), policy=policy, ablate=ablate))

        def run(target: dict, output: Path, mode: str = mode) -> dict:
            with local_bac_lab(mode) as lab:
                os.environ.update({f"AEGIS_BAC_{a.upper()}": f"Bearer {lab.tokens[a]}" for a in ("alice", "bob", "admin")})
                return run_target(target={**target, "base_url": lab.base_url, "reviewed": True}, allow_writes=True, output_dir=output)

        violations = {_normalize(t) for t in templates} if violated else set()
        out[mode] = compare_fusion(static, matrix, run, templates, violations, work / "lab" / mode)
    return {"policy_hash": policy.digest, "modes": out}


def _vampi_fusion(repos: Path, work: Path, ablate: frozenset[str]) -> dict:
    from app.bac_target import load_target, run_target
    from app.taint import TaintConfig, analyze_project
    from app.taint.policy import load_policy
    from app.taint.report import to_dict

    spec = next(t for t in json.loads(AUTHZ_TARGETS.read_text())["targets"] if t["name"] == "vampi")
    checkout = _pinned_checkout(repos, spec["repo"])
    policy = load_policy(PROJECT_ROOT / spec["policy"])
    truth = validate_truth(json.loads((PROJECT_ROOT / spec["truth"]).read_text()))
    matrix = load_target(VAMPI_TARGET)
    templates = [e["endpoint"] for e in truth["endpoints"]]
    out = {}
    for mode, assume in spec["modes"].items():
        static = to_dict(analyze_project(checkout, TaintConfig(assume=assume), policy=policy, ablate=ablate))

        def run(target: dict, output: Path, flag: str = mode.removeprefix("vuln=")) -> dict:
            # A fresh VAmPI per run: the write cases change the owner's account.
            started = subprocess.run([str(VAMPI_SETUP), "start", str(checkout), flag], capture_output=True, text=True, check=True)
            os.environ.update(re.findall(r"^export (AEGIS_VAMPI_\w+)='(.*)'$", started.stdout, flags=re.MULTILINE))
            try:
                return run_target(target=target, allow_writes=True, output_dir=output)
            finally:
                subprocess.run([str(VAMPI_SETUP), "stop"], check=False)

        violations = {_normalize(e["endpoint"]) for e in truth["endpoints"] if e["labels"][mode] not in SAFE_LABELS}
        out[mode] = compare_fusion(static, matrix, run, templates, violations, work / "vampi" / mode)
    return {"policy_hash": policy.digest, "policy_approved_by": policy.approved_by, "target_sha256": _sha256(VAMPI_TARGET),
            "truth_sha256": _sha256(PROJECT_ROOT / spec["truth"]), "modes": out}


def run_fusion(repos: Path, work: Path, ablate: frozenset[str] = frozenset()) -> dict:
    targets, errors = {}, {}
    for name, runner in (("lab", lambda: _lab_fusion(work, ablate)), ("vampi", lambda: _vampi_fusion(repos, work, ablate))):
        try:
            targets[name] = runner()
        except Exception as exc:  # a target that cannot run is reported, never silently dropped
            errors[name] = f"{type(exc).__name__}: {exc}"
    return {"suite": "fusion", "targets": targets, "errors": errors}


# --- speed (E5) and gate (E7) -------------------------------------------------------------------------------------

def _peak_rss_mb() -> float:
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return round(peak / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)


def replay(repo: Path, *, commits: int, work: Path) -> dict:
    """Replay the last `commits` first-parent commits as pushes: cached (`--changed`) vs full, results compared."""
    from app.taint import TaintConfig, analyze_project
    from app.taint.report import to_dict

    clone, cache = work / "clone", work / "cache"
    _git("clone", "-q", str(repo), str(clone))
    revs = _git("rev-list", "--first-parent", "-n", str(commits + 1), "HEAD", cwd=clone).split()[::-1]

    def analyze(cached: bool) -> tuple[dict, float]:
        started = time.monotonic()
        data = to_dict(analyze_project(clone, TaintConfig(), cache_dir=cache if cached else None))
        return {k: data[k] for k in ("findings", "parse_errors", "limits", "skipped_large")}, time.monotonic() - started

    _git("checkout", "-q", revs[0], cwd=clone)
    analyze(cached=True)  # the base of the first push warms the cache
    pushes = []
    for rev in revs[1:]:
        _git("checkout", "-q", rev, cwd=clone)
        incremental, changed_seconds = analyze(cached=True)
        full, full_seconds = analyze(cached=False)
        pushes.append({"commit": rev, "changed_seconds": round(changed_seconds, 3), "full_seconds": round(full_seconds, 3),
                       "incremental_equals_full": json.dumps(incremental, sort_keys=True) == json.dumps(full, sort_keys=True)})
    times = sorted(push["changed_seconds"] for push in pushes)
    return {
        "pushes": pushes, "median_changed_seconds": statistics.median(times) if times else None,
        "p95_changed_seconds": times[math.ceil(0.95 * len(times)) - 1] if times else None,
        "median_full_seconds": statistics.median(p["full_seconds"] for p in pushes) if pushes else None,
        "peak_rss_mb": _peak_rss_mb(), "cache_bytes": sum(f.stat().st_size for f in cache.rglob("*") if f.is_file()),
    }


def run_speed(repos: Path, names: list[str], commits: int, work: Path) -> dict:
    results = {}
    for name in names:
        checkout = _pinned_checkout(repos, name)
        results[name] = replay(checkout, commits=commits, work=work / name)
    return {"suite": "speed", "commits": commits, "repositories": results}


def run_gate(work: Path) -> dict:
    junit = work / "gate-junit.xml"
    completed = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *GATE_TESTS,
                                f"--junitxml={junit}"], cwd=PROJECT_ROOT, capture_output=True, text=True)
    cases = [{"test": f"{case.get('classname')}::{case.get('name')}",
              "outcome": "failed" if case.find("failure") is not None or case.find("error") is not None
              else "skipped" if case.find("skipped") is not None else "passed"}
             for case in ET.parse(junit).getroot().iter("testcase")]
    return {"suite": "gate", "exit_code": completed.returncode, "tests": cases}


# --- command line -------------------------------------------------------------------------------------------------

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    split = commands.add_parser("split", help="Pin OWASP Benchmark Python and write the stratified split")
    split.add_argument("--checkout", type=Path, required=True)
    kappa = commands.add_parser("kappa", help="Agreement of two independent truth files")
    kappa.add_argument("first", type=Path)
    kappa.add_argument("second", type=Path)
    sheets = commands.add_parser("sheets", help="Write blank labeling sheets for the authz targets")
    sheets.add_argument("--repos", type=Path, default=Path(os.environ.get("AEGIS_TAINT_REPOS", Path.home() / ".cache" / "aegis-taint-repos")))
    from_truth = commands.add_parser("policy-from-truth", help="Draft rules/taint/policies/<target>.authz.yml from adjudicated truth")
    from_truth.add_argument("truth", type=Path)
    run = commands.add_parser("run", help="Run evaluation suites")
    run.add_argument("--suite", choices=(*SUITES, "all"), required=True)
    run.add_argument("--split", choices=("dev", "heldout"), default="dev")
    run.add_argument("--frozen", help="Freeze tag; required for held-out data")
    run.add_argument("--post-freeze", action="store_true", help="Allow engine / rule changes since the tag; reported")
    run.add_argument("--repos", type=Path, default=Path(os.environ.get("AEGIS_TAINT_REPOS", Path.home() / ".cache" / "aegis-taint-repos")))
    run.add_argument("--detectors", default="aegis,semgrep,bandit,ruff", help="Comma list; add codeql with AEGIS_CODEQL_IMAGE")
    run.add_argument("--speed-repos", default=",".join(SPEED_REPOS))
    run.add_argument("--commits", type=int, default=30)
    run.add_argument("--ablate", default="", help="Comma list of levers to switch off in every Aegis run (E4)")
    run.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)

    if args.command == "split":
        cases = load_expected(args.checkout / EXPECTED_FILE)
        source = owasp_source(args.checkout)
        OWASP_PIN.write_text(json.dumps({
            "schema_version": 1, "name": "OWASP Benchmark for Python", "version": "0.1",
            "url": "https://github.com/OWASP-Benchmark/BenchmarkPython.git", "commit": source["commit"],
            "expected_file": EXPECTED_FILE, "expected_sha256": source["expected_sha256"], "cases": len(cases),
            "license": "GPL-3.0; cloned by commit, never vendored",
        }, indent=2) + "\n")
        SPLIT.write_text(json.dumps(make_split(cases, seed=SEED, source=source), indent=2) + "\n")
        print(f"split sha256 {_sha256(SPLIT)}")
        return 0
    if args.command == "kappa":
        print(json.dumps(labeler_agreement(json.loads(args.first.read_text()), json.loads(args.second.read_text())), indent=2))
        return 0

    if args.command == "sheets":
        print("\n".join(map(str, write_sheets(args.repos))))
        return 0
    if args.command == "policy-from-truth":
        print(policy_from_truth(args.truth))
        return 0

    suites = SUITES if args.suite == "all" else (args.suite,)
    split_name = "heldout" if args.suite == "all" else args.split
    speed_repos = [name for name in args.speed_repos.split(",") if name]
    ablate = frozenset(filter(None, args.ablate.split(",")))
    heldout = ((("owasp-python" in suites and split_name == "heldout") or bool(HELDOUT_SUITES & set(suites))
                or ("speed" in suites and set(speed_repos) - DEV_REPOS)))
    freeze = require_frozen(args.frozen, post_freeze=args.post_freeze) if heldout else {"frozen": None}
    if args.output.exists() and any(args.output.iterdir()):
        raise SystemExit(f"{args.output} must be new or empty")
    args.output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="aegis-taint-eval-") as tmp:
        work = Path(tmp)
        for suite in suites:
            if suite == "owasp-python":
                result = run_owasp(args.repos / "BenchmarkPython", split_name, args.detectors.split(","), work / suite, ablate)
            elif suite == "authz-targets":
                result = run_authz_targets(args.repos, args.detectors.split(","), work / suite, ablate)
            elif suite == "advisories":
                result = run_advisories(args.detectors.split(","), work / suite, ablate)
            elif suite == "ablation":
                result = run_ablation(args.repos, split_name, work / suite)
            elif suite == "fusion":
                result = run_fusion(args.repos, work / suite, ablate)
            elif suite == "speed":
                result = run_speed(args.repos, speed_repos, args.commits, work / suite)
            else:
                result = run_gate(work)
            result["provenance"] = provenance(**freeze, role="held-out" if heldout else "development", ablate=sorted(ablate))
            (args.output / f"{suite}.json").write_text(json.dumps(result, indent=2, sort_keys=True, default=sorted) + "\n")
            print(f"{suite}: {args.output / f'{suite}.json'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
