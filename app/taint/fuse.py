"""Dynamic proof glue: target cases for static authz suspects (plan §11.4), static x dynamic fusion (§3.9), signed output."""

import hashlib
import re
from pathlib import Path
from typing import Any

from app.taint.policy import AuthzPolicy

SUSPECT_LABELS = frozenset({"UNBOUND", "AUTHN_ONLY", "LATE", "OPAQUE"})
VERDICTS = ("PROVEN", "WRONG_CHECK", "SUSPECT", "PASS")
_CONFIDENCE = {"PROVEN": "HIGH", "WRONG_CHECK": "HIGH", "SUSPECT": "MEDIUM", "PASS": "LOW"}
_PARAM = re.compile(r"\{(\w+)\}")


def emit_target_cases(report: dict[str, Any], policy: AuthzPolicy) -> dict[str, Any] | None:
    """A `bac verify` target with one case per suspect endpoint, `reviewed: false`; None when there is no suspect.

    The policy's `fixtures` name the actors, the attacker, and per object (or `function`) the owner, path
    parameter values and the owner's read-back path. Endpoints without fixtures are left out.
    """
    from app.bac_target import validate_target

    fixtures = policy.fixtures
    planned = []
    for endpoint in sorted({f["endpoint"] for f in report["findings"]
                            if f["rule_id"].startswith("authz.") and f["label"] in SUSPECT_LABELS and f["endpoint"]}):
        method, path = endpoint.split(" ", 1)
        op = policy.match(method, path)
        spec = (fixtures.get("objects") or {}).get((op.object or "function") if op else None)
        params = (spec or {}).get("params") or {}
        if not spec or any(name not in params for name in _PARAM.findall(path)):
            continue
        concrete = _PARAM.sub(lambda m: str(params[m.group(1)]), path)
        function_write = op is not None and op.op == "function" and method != "GET"
        # Reads, then object writes, deletes, and function-level writes (which may disable an owner) last.
        planned.append(((method != "GET", function_write, method == "DELETE", endpoint), method, concrete, spec))
    cases = []
    for index, (_, method, concrete, spec) in enumerate(sorted(planned, key=lambda item: item[0]), 1):
        case_id = re.sub(r"[^A-Za-z0-9_-]+", "-", f"taint-{index:02d}-{method}-{concrete}").strip("-")[:64]
        body = {key: f"{value}-{case_id}" if isinstance(value, str) else value
                for key, value in (fixtures.get("body") or {}).items()} if method in {"POST", "PUT", "PATCH"} else None
        cases.append({"id": case_id, "actor": fixtures["attacker"], "owner": spec["owner"], "method": method,
                      "path": concrete, "readback_path": spec["readback"], "body": body or None, "expected_allowed": False})
    if not cases:
        return None
    return validate_target({
        "schema_version": 2, "target_id": fixtures.get("target_id", policy.target), "base_url": fixtures["base_url"],
        "reviewed": False, "actors": fixtures["actors"], "cases": cases,
    })


def _sha256(value: dict[str, Any]) -> str:
    from app.evidence import canonical_json

    return hashlib.sha256(canonical_json(value)).hexdigest()


def matches(endpoint: str, method: str, path: str) -> bool:
    """A request `method path` hits the endpoint template `METHOD /a/{p}` (`{p}` = one path segment)."""
    want, template = endpoint.split(" ", 1)
    pattern = "".join("[^/]+" if i % 2 else re.escape(part) for i, part in enumerate(_PARAM.split(template)))
    return want == method and re.fullmatch(pattern, path.split("?", 1)[0]) is not None


def fuse(static: dict[str, Any], dynamic: dict[str, Any]) -> dict[str, Any]:
    """Apply the §3.9 table: each authz finding gets proof, verdict and a gate confidence; others pass through."""
    attacks = [r for r in dynamic.get("results", []) if not r.get("expected_allowed")]
    matched: set[str] = set()
    findings = []
    for finding in static["findings"]:
        if not finding["rule_id"].startswith("authz."):
            findings.append(finding)
            continue
        cases = [r for r in attacks if finding["endpoint"] and matches(finding["endpoint"], r["method"], r["path"])]
        matched.update(r["id"] for r in cases)
        proven = any(r["status"] == "violation" for r in cases)
        verdict = "PROVEN" if proven else "PASS" if finding["label"] == "OPAQUE" else "SUSPECT"
        findings.append({
            **finding, "verdict": verdict, "proof": "proven" if proven else "not_proven" if cases else "untested",
            "dynamic_cases": sorted(r["id"] for r in cases),
            # No dynamic case ran: absence of proof must not lower the static confidence.
            "static_confidence": finding["confidence"], "confidence": _CONFIDENCE[verdict] if cases else finding["confidence"],
        })
    unmatched: dict[str, list[str]] = {}
    for r in attacks:
        if r["status"] == "violation" and r["id"] not in matched:
            unmatched.setdefault(f"{r['method']} {r['path']}", []).append(r["id"])
    for endpoint, ids in sorted(unmatched.items()):
        findings.append({
            "tool": "Taint", "rule_id": "authz.wrong_check", "kind": "UNBOUND_OBJ", "label": "WRONG_CHECK", "cwe": 639,
            "severity": "HIGH", "endpoint": endpoint, "function": "", "path": "", "line": 0, "flow": [], "leaky": [],
            "fix_hint": f"Runtime proof ({', '.join(sorted(ids))}) shows this request takes effect for a non-owner, "
                        "but static analysis found no unbound access; review the check that should bind it.",
            "fingerprint": hashlib.sha256(f"authz.wrong_check|{endpoint}".encode()).hexdigest(),
            "verdict": "WRONG_CHECK", "proof": "proven", "dynamic_cases": sorted(ids),
            "static_confidence": None, "confidence": "HIGH",
        })
    return {
        "schema_version": 1, "kind": "taint-fused", "target_id": dynamic.get("target_id"),
        "dynamic_status": dynamic.get("status"), "engine_version": static.get("engine_version"),
        "policy_hash": static.get("policy_hash"), "static_sha256": _sha256(static), "dynamic_sha256": _sha256(dynamic),
        "counts": {v: sum(f.get("verdict") == v for f in findings) for v in VERDICTS},
        "findings": findings,
    }


def export_fused(fused: dict[str, Any], output_dir: str | Path) -> tuple[int, Path]:
    """Write taint-fused.json and a signed manifest; the exit code comes from the same Taint gate as static findings."""
    from policy_engine import analyze_taint

    from app.bac_reports import validate_output_directory
    from app.evidence import sign_manifest
    from app.safe_output import SafeOutputRoot
    from app.version import get_package_version

    output = SafeOutputRoot(validate_output_directory(output_dir))
    output.write_bounded_json("taint-fused.json", fused)
    gate = analyze_taint(fused)
    # An inconclusive proof run must not pass silently: the CI stage fails closed.
    exit_code = 2 if fused["dynamic_status"] == "error" or gate["status"] == "ERROR" else 1 if gate["blocking_issues"] else 0
    content = output.file("taint-fused.json").read_bytes()
    manifest = sign_manifest({
        "schema_version": 2, "evidence_type": "taint-fused", "aegis_version": get_package_version(),
        "status": ("allowed", "blocked", "error")[exit_code], "exit_code": exit_code,
        "static_sha256": fused["static_sha256"], "dynamic_sha256": fused["dynamic_sha256"],
        "source_attestation": "not-claimed",
        "artifacts": [{"name": "taint-fused.json", "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}],
    })
    output.write_bounded_json("scan-manifest.json", manifest)
    return exit_code, output.root / "scan-manifest.json"
