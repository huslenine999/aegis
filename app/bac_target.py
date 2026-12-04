"""Black-box permission checks against a reviewed numeric-loopback API described by a target file."""

from __future__ import annotations

import hashlib
import json
import os
import re
import time
import uuid
from copy import deepcopy
from pathlib import Path

import requests

from .bac import MAX_RESPONSE_BYTES, RUN_TIMEOUT_SECONDS, _finding, _timestamp, check_loopback_origin
from .bac_benchmark import content_leak_prediction, differential_prediction, readback_prediction, volatile_paths
from .bac_config import _IDENTIFIER, MAX_CASES, MAX_MATRIX_BYTES, research_versions
from .bac_reports import export_report, redact, validate_output_directory
from .evidence import canonical_json
from .resource_budgets import load_bounded_json


MAX_BODY_BYTES = 4096
_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})
_PATH = re.compile(r"/[A-Za-z0-9._~%/?&=:@+,-]{0,255}\Z")
_HEADER = re.compile(r"[A-Za-z0-9-]{1,64}\Z")
_ENV_NAME = re.compile(r"[A-Z_][A-Z0-9_]{0,63}\Z")
_TARGET_FIELDS = {"schema_version", "target_id", "base_url", "reviewed", "actors", "cases"}
_CASE_FIELDS = {"id", "actor", "owner", "method", "path", "readback_path", "body", "expected_allowed"}
_EFFECT_FIELDS = {"actor", "method", "path", "body", "expect_status"}
_UNJUDGEABLE = {301, 302, 303, 307, 308, 429}


def _matches(value: object, pattern: re.Pattern) -> bool:
    return isinstance(value, str) and pattern.fullmatch(value) is not None


def validate_target(target: dict) -> dict:
    """Reject ambiguous input and return a fresh copy; credentials are named, never stored."""
    if not isinstance(target, dict) or set(target) != _TARGET_FIELDS:
        raise ValueError("BAC target must contain schema_version, target_id, base_url, reviewed, actors, and cases only.")
    if type(target["schema_version"]) is not int or target["schema_version"] != 2:
        raise ValueError("BAC target schema_version must be 2.")
    if not _matches(target["target_id"], _IDENTIFIER):
        raise ValueError("BAC target_id must be a bounded identifier.")
    if not isinstance(target["base_url"], str):
        raise ValueError("BAC base_url must be text.")
    check_loopback_origin(target["base_url"])
    if type(target["reviewed"]) is not bool:
        raise ValueError("BAC reviewed must be a boolean.")
    actors = target["actors"]
    if not isinstance(actors, dict) or not 2 <= len(actors) <= 8 or not all(_matches(name, _IDENTIFIER) for name in actors):
        raise ValueError("BAC actors must be 2–8 bounded identifiers.")
    for credential in actors.values():
        if credential is not None and (
            not isinstance(credential, dict) or set(credential) != {"header", "value_env"}
            or not _matches(credential["header"], _HEADER) or not _matches(credential["value_env"], _ENV_NAME)
        ):
            raise ValueError("BAC actor credentials must be null or a header name and an environment variable name.")
    cases = target["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        raise ValueError(f"BAC target must contain 1–{MAX_CASES} cases.")
    for case in cases:
        _validate_case(case, actors)
    if len({case["id"] for case in cases}) != len(cases):
        raise ValueError("BAC case identifiers must be unique.")
    return deepcopy(target)


def _validate_case(case: dict, actors: dict) -> None:
    if not isinstance(case, dict) or set(case) - {"effect"} != _CASE_FIELDS:
        raise ValueError("BAC target cases must contain only the documented fields.")
    if not _matches(case["id"], _IDENTIFIER):
        raise ValueError("BAC case id must be a bounded, header-safe identifier.")
    if not isinstance(case["actor"], str) or case["actor"] not in actors:
        raise ValueError("BAC case actor must be one of the target actors.")
    if not isinstance(case["owner"], str) or actors.get(case["owner"]) is None:
        raise ValueError("BAC case owner must be a target actor with credentials.")
    if not isinstance(case["method"], str) or case["method"] not in _METHODS:
        raise ValueError("BAC case method must be GET, POST, PUT, PATCH, or DELETE.")
    if not _matches(case["path"], _PATH) or not _matches(case["readback_path"], _PATH):
        raise ValueError("BAC case paths must be bounded absolute paths, never URLs.")
    _validate_body(case["body"])
    if type(case["expected_allowed"]) is not bool:
        raise ValueError("BAC expected_allowed must be a boolean, not text or a number.")
    effect = case.get("effect")
    if effect is None:
        return
    # An effect probe observes a change the owner's view cannot show, e.g. a login with the attacker's new password.
    if (not isinstance(effect, dict) or set(effect) - {"expect_body_keys"} != _EFFECT_FIELDS or effect["actor"] not in actors
            or effect["method"] not in _METHODS or not _matches(effect["path"], _PATH)
            or type(effect["expect_status"]) is not int or not 100 <= effect["expect_status"] <= 599):
        raise ValueError("BAC case effect must name a target actor, method, path, body, and an integer expect_status.")
    keys = effect.get("expect_body_keys", ["-"])
    if not isinstance(keys, list) or not keys or not all(isinstance(k, str) and k for k in keys):
        raise ValueError("BAC case effect expect_body_keys must be a non-empty list of key names.")
    _validate_body(effect["body"])


def _validate_body(body: object) -> None:
    if body is not None and (not isinstance(body, dict) or len(canonical_json(body)) > MAX_BODY_BYTES):
        raise ValueError("BAC case body must be null or a small JSON object.")


def load_target(path: str | Path) -> dict:
    return validate_target(load_bounded_json(Path(path).expanduser(), max_bytes=MAX_MATRIX_BYTES))


def _verdict(case: dict, evidence: dict, authenticated: set[str]) -> dict:
    probe = evidence["probe"]
    if case["expected_allowed"]:
        if type(probe["status_code"]) is int and 200 <= probe["status_code"] < 300:
            return {"status": "no_violation", "reason": "The allowed control completed."}
        return {"status": "inconclusive", "reason": "An allowed control did not return 2xx."}
    for name, trace in evidence.items():
        code = trace["status_code"]
        if name == "effect":  # judged by status alone; its body may be empty or not JSON
            if type(code) is not int:
                return {"status": "inconclusive", "reason": "The effect probe got no HTTP response."}
            continue
        # An owner whose own account the attack changed may legitimately get 401 afterwards.
        if (trace["error"] or code in _UNJUDGEABLE or code >= 500
                or (code == 401 and name != "readback_after" and trace["actor"] in authenticated)
                or (name in {"baseline", "readback_before", "readback_calibration"} and not 200 <= code < 300)):
            return {"status": "inconclusive", "reason": f"The {name} request gave no judgeable JSON response."}
    volatile = volatile_paths(evidence["readback_before"]["body"], evidence["readback_calibration"]["body"])
    result = {"status": "no_violation", "expected_allowed": False, "evidence": evidence, "volatile": volatile,
              "resource": case["path"], "actor": case["actor"]}
    verdicts = {readback_prediction(result)}
    if case["method"] == "GET":
        verdicts.add(differential_prediction(result))
        if not 200 <= probe["status_code"] < 300:  # a denial whose body repeats the owner's values still leaks
            verdicts.add(content_leak_prediction(result))
    # Some targets answer 200 to a failed login too: `expect_body_keys` also requires those keys in the JSON body.
    if "effect" in evidence and evidence["effect"]["status_code"] == case["effect"]["expect_status"] and all(
            isinstance(evidence["effect"]["body"], dict) and k in evidence["effect"]["body"]
            for k in case["effect"].get("expect_body_keys", ())):
        verdicts.add("violation")
    if "violation" in verdicts:
        return {"status": "violation", "volatile": volatile,
                "reason": "A forbidden request matched or leaked the owner's response, changed the owner's view, or had its effect."}
    if "inconclusive" in verdicts:
        return {"status": "inconclusive", "volatile": volatile, "reason": "The evidence could not be compared."}
    return {"status": "no_violation", "volatile": volatile, "reason": "No forbidden effect was observed for this permission scenario."}


def _run_case(send, case: dict, authenticated: set[str]) -> dict:
    started = time.monotonic()
    evidence = {}
    if not case["expected_allowed"]:
        evidence["readback_before"] = send(case["owner"], "GET", case["readback_path"])
        # A second read marks values that change on their own (timestamps, nonces); the diff ignores them.
        evidence["readback_calibration"] = send(case["owner"], "GET", case["readback_path"])
        if case["method"] == "GET":
            evidence["baseline"] = send(case["owner"], "GET", case["path"])
    evidence["probe"] = send(case["actor"], case["method"], case["path"], case["body"])
    if not case["expected_allowed"]:
        evidence["readback_after"] = send(case["owner"], "GET", case["readback_path"])
        if effect := case.get("effect"):
            evidence["effect"] = send(effect["actor"], effect["method"], effect["path"], effect["body"])
    return {
        **case, "operation": case["method"], "resource": case["path"],
        **_verdict(case, evidence, authenticated), "http_status": evidence["probe"]["status_code"],
        "duration_seconds": round(time.monotonic() - started, 6), "evidence": evidence,
    }


def run_target(*, target: dict, allow_writes: bool = False, output_dir: str | Path) -> dict:
    approved = validate_target(target)
    if not approved["reviewed"]:
        raise ValueError("BAC target is not reviewed; a human must review it and set reviewed to true.")
    if not allow_writes and any(method != "GET" for case in approved["cases"]
                                for method in (case["method"], (case.get("effect") or {}).get("method", "GET"))):
        raise ValueError("BAC target has state-changing cases; pass --allow-writes only for a disposable target.")
    headers: dict[str, dict[str, str]] = {}
    for name, credential in approved["actors"].items():
        value = os.environ.get(credential["value_env"]) if credential else None
        if credential and not value:
            raise ValueError(f"Environment variable {credential['value_env']} for actor {name} is not set.")
        headers[name] = {credential["header"]: value} if credential and value else {}
    authenticated = {name for name, header in headers.items() if header}
    secrets = tuple({part for header in headers.values() for value in header.values() for part in (value, value.rsplit(" ", 1)[-1])})
    validate_output_directory(output_dir)
    started_at = _timestamp()
    deadline = time.monotonic() + RUN_TIMEOUT_SECONDS
    with requests.Session() as session:
        session.trust_env = False

        def send(actor: str, method: str, path: str, body: dict | None = None) -> dict:
            trace = {
                "request_id": uuid.uuid4().hex, "timestamp": _timestamp(), "actor": actor,
                "method": method, "path": path, "request_body": body,
                "request_headers": redact(headers[actor], secrets),
                "status_code": None, "body": None, "error": None,
            }
            session.cookies.clear()
            try:
                if time.monotonic() >= deadline:
                    raise TimeoutError("BAC run deadline exceeded.")
                with session.request(method, approved["base_url"] + path, headers=headers[actor], json=body,
                                     timeout=2, allow_redirects=False, stream=True) as response:
                    trace = {**trace, "status_code": response.status_code}
                    chunks, size = [], 0
                    for chunk in response.iter_content(chunk_size=1024):
                        size += len(chunk)
                        if size > MAX_RESPONSE_BYTES or time.monotonic() >= deadline:
                            raise ValueError("BAC response budget exceeded.")
                        chunks.append(chunk)
                    if not chunks:
                        return redact(trace, secrets)
                    if "application/json" not in response.headers.get("Content-Type", "").lower():
                        raise ValueError("BAC response must be JSON.")
                    parsed = json.loads(b"".join(chunks))
                    if not isinstance(parsed, dict):
                        raise ValueError("BAC response must be an object.")
                    trace = {**trace, "body": parsed}
            except (requests.RequestException, ValueError, TimeoutError, UnicodeDecodeError):
                trace = {**trace, "error": "Incomplete or invalid HTTP response."}
            finally:
                session.cookies.clear()
            return redact(trace, secrets)

        results = [_run_case(send, case, authenticated) for case in approved["cases"]]
    findings = [{**_finding(result), "title": "Broken access control observed on loopback target"}
                for result in results if result["status"] == "violation"]
    incomplete = any(result["status"] == "inconclusive" for result in results)
    status, code = ("error", 2) if incomplete else ("blocked", 1) if findings else ("allowed", 0)
    report = {
        "schema_version": 1, "kind": "bac-target-verify", "run_id": uuid.uuid4().hex,
        "target_id": approved["target_id"], "base_url": approved["base_url"], "allow_writes": allow_writes,
        "matrix_sha256": hashlib.sha256(canonical_json(approved)).hexdigest(),
        "started_at": started_at, "completed_at": _timestamp(), "versions": research_versions(),
        "status": status, "exit_code": code, "results": results, "findings": findings,
        "metrics": {"cases": len(results), "violations": len(findings), "inconclusive": sum(item["status"] == "inconclusive" for item in results)},
        "limitations": [
            "HTTP only: no snapshots or oracle; verdicts are differential and read-back.",
            "A leak is detected only as the owner's own values (8+ characters) inside a denied (non-2xx) response.",
            "Owner-view values that change between two owner reads are treated as volatile and ignored.",
            "Denied cases need JSON object responses; anything else is inconclusive.",
            "Loopback target reviewed by a human; no claim of real-world detection accuracy.",
        ],
    }
    return export_report(report, approved, output_dir)
