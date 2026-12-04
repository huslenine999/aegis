"""JSON, text and SARIF codeFlows output; fix hints."""

import json
from dataclasses import asdict
from typing import Any

from app.taint.model import TaintReport

_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}


def to_dict(report: TaintReport) -> dict[str, Any]:
    return json.loads(json.dumps(asdict(report)))


def to_json(report: TaintReport) -> str:
    """Byte-stable: sorted keys, no timestamps, findings already in a fixed order."""
    return json.dumps(to_dict(report), indent=2, sort_keys=True) + "\n"


def _finding_text(finding: dict[str, Any]) -> list[str]:
    where = f"{finding['path']}:{finding['line']}"
    endpoint = f" ({finding['endpoint']})" if finding["endpoint"] else ""
    lines = [
        f"[{finding['confidence']}] {finding['rule_id']} CWE-{finding['cwe']} {finding['severity']} at {where}"
        f" in {finding['function']}{endpoint}"
    ]
    if finding["leaky"]:
        lines.append(f"  label {finding['label']}; disjuncts that bind nothing:")
        lines += [f"    {d}" for d in finding["leaky"]]
    for step in finding["flow"]:
        mark = "~" if step["assumed"] else " "
        lines.append(f"  {mark} {step['role']:<6} {step['file']}:{step['line']}  {step['code']}  # {step['note']}")
    lines += [f"    fix: {finding['fix_hint']}", f"    fingerprint: {finding['fingerprint']}"]
    return lines


def to_text(report: TaintReport) -> str:
    data = to_dict(report)
    lines = [f"Aegis taint {data['engine_version']}: {len(data['findings'])} finding(s)"]
    if data["assumptions"]:
        lines.append("assumptions: " + ", ".join(f"{k}={v!r}" for k, v in data["assumptions"].items()))
    for finding in data["findings"]:
        lines += ["", *_finding_text(finding)]
    for path, error in data["parse_errors"]:
        lines.append(f"parse error: {path}: {error}")
    for function, reason in data["limits"]:
        lines.append(f"limit: {function}: {reason}")
    return "\n".join(lines) + "\n"


def explain(data: dict[str, Any], fingerprint: str) -> str:
    """Text for the one finding in a loaded taint-report.json whose fingerprint starts with `fingerprint`."""
    matches = [f for f in data["findings"] if fingerprint and f["fingerprint"].startswith(fingerprint)]
    if len(matches) != 1:
        raise KeyError(f"{len(matches)} findings match fingerprint {fingerprint!r}")
    return "\n".join(_finding_text(matches[0])) + "\n"


def _location(file: str, line: int, col: int, message: str = "") -> dict[str, Any]:
    location: dict[str, Any] = {
        "physicalLocation": {"artifactLocation": {"uri": file}, "region": {"startLine": max(line, 1), "startColumn": col + 1}}
    }
    if message:
        location["message"] = {"text": message}
    return location


def to_sarif(report: TaintReport) -> dict[str, Any]:
    data = to_dict(report)
    rules: dict[str, dict[str, Any]] = {}
    results = []
    for finding in data["findings"]:
        rules.setdefault(finding["rule_id"], {
            "id": finding["rule_id"],
            "shortDescription": {"text": (
                f"Request data reaches a {finding['rule_id'].removeprefix('injection.')} sink"
                if finding["rule_id"].startswith("injection.")
                else f"Object or function reached without binding to the caller ({finding['label']})"
            )},
            "help": {"text": finding["fix_hint"]},
            "properties": {"tags": ["security", f"external/cwe/cwe-{finding['cwe']}"]},
        })
        flow = [
            {
                "location": _location(s["file"], s["line"], s["col"], s["note"]),
                "kinds": ["assumption"] if s["assumed"] else [s["role"]],
            }
            for s in finding["flow"]
        ]
        results.append({
            "ruleId": finding["rule_id"],
            "level": _LEVEL[finding["confidence"]],
            "message": {"text": f"{finding['flow'][0]['note']} reaches {finding['flow'][-1]['note']}"},
            "locations": [_location(finding["path"], finding["line"], finding["flow"][-1]["col"])],
            "partialFingerprints": {"aegisTaint/v1": finding["fingerprint"]},
            "codeFlows": [{"threadFlows": [{"locations": flow}]}],
            "properties": {k: finding[k] for k in ("confidence", "cwe", "endpoint", "function", "label", "leaky", "severity")},
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Aegis Taint", "version": data["engine_version"], "rules": sorted(rules.values(), key=lambda r: r["id"])}},
            "results": results,
            "properties": {"modelsHash": data["models_hash"], "assumptions": data["assumptions"]},
        }],
    }
