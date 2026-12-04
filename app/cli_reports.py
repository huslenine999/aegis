import hashlib
import hmac
import importlib.metadata
import json
import os
import subprocess
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from .artifact_storage import artifact_limits
from .cli_config import (
    DEFAULT_SCAN_DIR,
    EXIT_ALLOWED,
    EXIT_OPERATIONAL_ERROR,
    PROJECT_ROOT,
)
from .evidence import (
    classify_source_attestation,
    is_development_key,
    verify_manifest,
    verify_source_descriptor,
)
from .resource_budgets import (
    ResourceLimitError,
    iter_file_bytes,
    load_bounded_json,
)
from .safe_output import SafeOutputRoot
from .scan_engine import SEMGREP_VERSION
from .scanners import find_runtime_executable


def write_json(
    path: Path,
    data,
    *,
    safe_output: SafeOutputRoot | None = None,
):
    if safe_output is not None:
        safe_output.write_json_path(path, data)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        temporary_path.write_text(f"{json.dumps(data, indent=2)}\n")
        temporary_path.replace(path)
    finally:
        temporary_path.unlink(missing_ok=True)


def read_json(path: Path):
    try:
        return load_bounded_json(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ResourceLimitError):
        return None


def utc_timestamp() -> str:
    return datetime.now(timezone.utc).isoformat()


# CVSS-style scores GitHub code scanning maps to Critical/High/Medium/Low.
SARIF_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}


def write_sarif_report(
    path: Path,
    results: list[dict],
    base_path: Path | None = None,
    *,
    safe_output: SafeOutputRoot | None = None,
):
    severity_to_level = {
        "HIGH": "error",
        "CRITICAL": "error",
        "MEDIUM": "warning",
        "LOW": "note",
    }
    sarif_results = []
    rules: dict[str, dict] = {}

    for tool_result in results or []:
        tool_name = tool_result.get("tool", "Aegis")
        issues = tool_result.get("findings") or tool_result.get("examples", [])
        for issue in issues or []:
            rule_id = str(issue.get("test_id") or issue.get("vulnerability_id") or issue.get("rule") or tool_name)
            message = str(issue.get("issue_text") or issue.get("description") or issue.get("package_name") or "Aegis finding")
            severity = str(issue.get("severity") or "MEDIUM").upper()
            filename = issue.get("filename") or issue.get("path") or "requirements.txt"
            artifact_uri = str(filename)
            if base_path:
                try:
                    artifact_uri = str(Path(artifact_uri).resolve().relative_to(base_path.resolve()))
                except ValueError:
                    artifact_uri = str(filename)
            line = issue.get("line_number") or issue.get("start_line") or 1
            end_line = issue.get("end_line") or line
            rule = rules.setdefault(rule_id, {
                "id": rule_id,
                "name": rule_id,
                "shortDescription": {"text": message[:120]},
                "properties": {"tags": ["security"], "security-severity": "0.0"},
            })
            # GitHub code scanning ranks security alerts by the highest
            # security-severity of the rule, so keep the most severe observation.
            score = SARIF_SECURITY_SEVERITY.get(severity, "5.5")
            if float(score) > float(rule["properties"]["security-severity"]):
                rule["properties"]["security-severity"] = score
            sarif_results.append({
                "ruleId": rule_id,
                "level": severity_to_level.get(severity, "warning"),
                "message": {"text": message},
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {
                            "startLine": int(line) if str(line).isdigit() else 1,
                            "endLine": int(end_line) if str(end_line).isdigit() else int(line) if str(line).isdigit() else 1,
                        },
                    }
                }],
                **({"partialFingerprints": {"aegisOccurrence/v1": issue["occurrence"]}} if issue.get("occurrence") else {}),
                **({"codeFlows": [{"threadFlows": [{"locations": [
                    {
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": {"uri": step["file"]},
                                "region": {"startLine": max(int(step["line"]), 1)},
                            },
                            "message": {"text": step["note"]},
                        },
                        "kinds": ["assumption"] if step.get("assumed") else [step["role"]],
                    }
                    for step in issue["flow"]
                ]}]}]} if tool_name == "Taint" and issue.get("flow") else {}),
                "properties": {
                    "tool": tool_name,
                    "severity": severity,
                    **({
                        "framework": issue.get("framework"),
                        "resource": issue.get("resource"),
                        "unmanaged_suppression": bool(issue.get("unmanaged_suppression")),
                    } if tool_name == "IaC" else {}),
                },
            })

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "Aegis",
                    "informationUri": "https://github.com/huslenine999/aegis",
                    "rules": list(rules.values()),
                }
            },
            "results": sarif_results,
        }],
    }
    write_json(path, sarif, safe_output=safe_output)


def run_doctor(json_output: bool = False) -> int:
    checks = []

    def add_check(name, ok, detail):
        checks.append({"name": name, "ok": bool(ok), "detail": detail})

    add_check("python", True, sys.version.split()[0])
    add_check("project_root", PROJECT_ROOT.exists(), str(PROJECT_ROOT))
    def package_version(name):
        try:
            return importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            return None

    for name in ("ruff", "detect-secrets"):
        version = package_version(name)
        add_check(name, version is not None, version or "python module missing")

    semgrep_bin = find_runtime_executable("semgrep")
    semgrep_version = package_version("semgrep")
    if not semgrep_bin:
        add_check("semgrep", False, "not found")
    elif semgrep_version != SEMGREP_VERSION:
        # Aegis relies on Semgrep flags (for example --x-ignore-semgrepignore-files) checked on this release.
        add_check("semgrep", False, f"{semgrep_version or 'unknown version'} at {semgrep_bin}; Aegis is tested with {SEMGREP_VERSION}")
    else:
        add_check("semgrep", True, f"{semgrep_version} at {semgrep_bin}")
    codeql_bin = find_runtime_executable("codeql")
    add_check("codeql", False, f"{codeql_bin or 'not found'}; isolated runtime not provisioned")

    required = {"python", "project_root", "ruff", "detect-secrets"}
    ok = all(check["ok"] for check in checks if check["name"] in required)
    payload = {"status": "ok" if ok else "degraded", "checks": checks}

    if json_output:
        print(json.dumps(payload, indent=2))
    else:
        print(f"Aegis doctor: {payload['status']}")
        for check in checks:
            marker = "OK" if check["ok"] else "WARN"
            print(f"  [{marker}] {check['name']}: {check['detail']}")
    return 0 if ok else 1


def find_report_file(report_dir: str | None = None, *, markdown: bool = False) -> Path | None:
    filename = "report.md" if markdown else "report.html"
    if report_dir:
        candidate = Path(report_dir).expanduser().resolve() / filename
        return candidate if candidate.exists() else None
    candidates = [
        Path.cwd() / DEFAULT_SCAN_DIR / filename,
        PROJECT_ROOT / DEFAULT_SCAN_DIR / filename,
        PROJECT_ROOT / "scans" / filename,
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    return None


def open_report_file(path: Path) -> int:
    if sys.platform == "darwin":
        command = ["open", str(path)]
    elif os.name == "nt":
        command = ["cmd", "/c", "start", "", str(path)]
    else:
        command = ["xdg-open", str(path)]
    try:
        return subprocess.run(command, check=False).returncode
    except FileNotFoundError:
        return 1


def run_report(report_dir: str | None = None, *, markdown: bool = False, open_report: bool = False, path_only: bool = False) -> int:
    report_path = find_report_file(report_dir, markdown=markdown)
    if not report_path:
        searched = Path(report_dir).expanduser().resolve() if report_dir else Path.cwd() / DEFAULT_SCAN_DIR
        print(f"No Aegis report found. Run `aegis scan .` first or pass --dir. Checked: {searched}")
        return 1

    if path_only:
        print(report_path)
    else:
        print(f"Aegis report: {report_path}")

    if open_report:
        cli_module = sys.modules.get("app.cli")
        open_fn = cli_module.open_report_file if cli_module else open_report_file
        result = open_fn(report_path)
        if result != 0:
            print(f"Failed to open report automatically: {report_path}")
        return result
    return 0


def create_demo_target(target_dir: Path) -> None:
    target_dir.mkdir(parents=True, exist_ok=True)
    (target_dir / "app.py").write_text(
        "from flask import Flask, request\n"
        "\n"
        "app = Flask(__name__)\n"
        "\n"
        "@app.get('/calculate')\n"
        "def calculate():\n"
        "    return str("
        "eval("
        "request.args.get('expr', '1+1')))\n"
        "\n"
        "@app.get('/health')\n"
        "def health():\n"
        "    return {'status': 'ok'}\n"
    )
    (target_dir / "requirements.txt").write_text("Flask==3.1.3\n")
    (target_dir / "README.md").write_text(
        "# Aegis demo target\n\n"
        "This tiny app intentionally includes an unsafe `eval` route so Aegis can show a blocking finding quickly.\n"
    )


def run_demo(*, execute_scan_fn, open_report: bool = False, output_dir: str | None = None) -> int:
    demo_root = Path.cwd() / ".aegis"
    target_dir = demo_root / "demo-target"
    report_dir = Path(output_dir).expanduser().resolve() if output_dir else demo_root / "demo-report"
    create_demo_target(target_dir)

    print(f"Created demo target: {target_dir}")
    print("Running a quick local scan...")
    try:
        summary = execute_scan_fn(
            str(target_dir),
            output_dir=str(report_dir),
            fast=True,
            quiet=True,
            return_summary=True,
        )
    except Exception as exc:
        print(f"Aegis demo failed: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR

    status = summary.get("status", "unknown")
    report_path = Path(summary.get("html_report", report_dir / "report.html"))
    markdown_path = Path(summary.get("markdown_report", report_dir / "report.md"))
    print(f"Demo verdict: {status.upper()}")
    print(f"HTML report: {report_path}")
    print(f"Markdown report: {markdown_path}")
    print("The demo target intentionally contains an unsafe eval route, so a blocked verdict is expected.")

    if open_report:
        cli_module = sys.modules.get("app.cli")
        open_fn = cli_module.open_report_file if cli_module else open_report_file
        result = open_fn(report_path)
        if result != 0:
            print(f"Failed to open report automatically: {report_path}", file=sys.stderr)
            return result
    return 0


def verify_evidence_manifest(
    manifest_path: str | Path,
    public_key: str | None = None,
    *,
    trust_embedded_key: bool = False,
) -> tuple[bool, str]:
    """Verify a signed manifest and every artifact beside it.

    Returns ``(True, summary)`` or ``(False, reason)``.
    """
    path = Path(manifest_path).expanduser().resolve()
    try:
        manifest = load_bounded_json(path)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ResourceLimitError) as exc:
        return False, str(exc)
    if not public_key and not trust_embedded_key:
        return False, (
            "--public-key is required. "
            "Use --trust-embedded-key only for non-authoritative local checks."
        )
    if public_key and is_development_key(public_key):
        return False, (
            "the pinned key is the published development key, so anyone can forge this manifest. "
            "Scan with AEGIS_EVIDENCE_SIGNING_KEY set and pin its public key."
        )
    if not isinstance(manifest, dict) or not verify_manifest(
        manifest, public_key, allow_embedded_key=trust_embedded_key
    ):
        return False, "manifest signature is invalid."
    for artifact in manifest.get("artifacts", []):
        name = str(artifact.get("name", ""))
        if Path(name).name != name:
            return False, "unsafe artifact name."
        artifact_path = path.parent / name
        digest, size = hashlib.sha256(), 0
        try:
            for chunk in iter_file_bytes(
                artifact_path, max_bytes=artifact_limits()["per_artifact"], chunk_size=1024 * 1024
            ):
                digest.update(chunk)
                size += len(chunk)
        except (OSError, ResourceLimitError):
            return False, f"missing artifact {name}."
        if size != int(artifact.get("size", -1)) or not hmac.compare_digest(
            digest.hexdigest(), str(artifact.get("sha256", ""))
        ):
            return False, f"artifact mismatch for {name}."
    source_status = classify_source_attestation(manifest)
    if source_status == "invalid":
        return False, "source attestation is invalid."
    if source_status == "source-bound":
        if not any(
            isinstance(artifact, dict)
            and artifact.get("name") == "source-descriptor.json"
            for artifact in manifest.get("artifacts", [])
        ):
            return False, "source descriptor is not attested as an artifact."
        try:
            descriptor = load_bounded_json(path.parent / "source-descriptor.json")
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ResourceLimitError):
            return False, "source descriptor is missing or invalid."
        if not isinstance(descriptor, dict) or not verify_source_descriptor(manifest, descriptor):
            return False, "source descriptor mismatch."
    return True, (
        "Ed25519 signature and "
        f"{len(manifest.get('artifacts', []))} artifact hashes are valid; "
        f"source attestation: {source_status}."
    )


def run_verify_evidence(
    manifest_path: str,
    public_key: str | None = None,
    *,
    trust_embedded_key: bool = False,
) -> int:
    verified, message = verify_evidence_manifest(
        manifest_path, public_key, trust_embedded_key=trust_embedded_key
    )
    if not verified:
        print(f"Evidence verification failed: {message}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
    print(f"Evidence verified: {message}")
    return EXIT_ALLOWED


def verify_evidence_tree(scans_root: Path, public_key: str) -> dict:
    """Verify every signed scan run under a scans directory.

    Runs without a manifest were still in progress, or failed before signing,
    when the files were copied; they are listed but carry no evidence claim.
    """
    root = Path(scans_root).resolve()
    runs: list[dict[str, str | None]] = []
    for manifest in sorted(root.rglob("scan-manifest.json")):
        if manifest.is_symlink():
            runs.append({"run": manifest.parent.relative_to(root).as_posix(), "status": "failed",
                         "detail": "manifest is a symbolic link."})
            continue
        verified, message = verify_evidence_manifest(manifest, public_key)
        runs.append({
            "run": manifest.parent.relative_to(root).as_posix(),
            "status": "verified" if verified else "failed",
            "detail": None if verified else message,
            "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
        })
    signed = {item["run"] for item in runs}
    unsigned = sorted(
        directory.relative_to(root).as_posix()
        for directory in root.rglob("*")
        if directory.is_dir() and directory.parent.name == "runs"
        and directory.relative_to(root).as_posix() not in signed
    )
    return {
        "schema_version": 1,
        "verified": sum(item["status"] == "verified" for item in runs),
        "failed": sum(item["status"] == "failed" for item in runs),
        "unsigned": unsigned,
        "runs": runs,
    }
