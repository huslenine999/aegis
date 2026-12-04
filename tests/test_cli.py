import os
import sys
import json
import hashlib
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

# Ensure we can import app.cli
sys.path.append(str(Path(__file__).resolve().parent.parent))
sys.path.append(str(Path(__file__).resolve().parent.parent / "app"))

from app.cli import install_hook, uninstall_hook, execute_scan, main, run_demo, run_doctor, run_report
import app.cli as cli
from tests.conftest import TEST_EVIDENCE_SEED


def fake_scanner_command(
    command,
    *,
    stdout=None,
    output_path=None,
    stdout_output_path=None,
    timeout=120,
    label="Scanner",
    accepted_return_codes=None,
    cwd=None,
    sandbox_target=None,
    sandbox_rules=None,
):
    report_path = Path(stdout_output_path or output_path) if (stdout_output_path or output_path) else None
    if "ruff" in command:
        output_path = report_path
        target_index = command.index("--exclude") - 1 if "--exclude" in command else -1
        target_path = Path(command[target_index])
        findings = []
        if target_path.read_text(errors="ignore").find("eval(") >= 0:
            findings.append({
                "code": "S307",
                "filename": str(target_path),
                "location": {"row": 1, "column": 1},
                "message": "Use of possibly insecure function; consider using ast.literal_eval",
            })
        output_path.write_text(json.dumps(findings))
    elif report_path is not None and label != "Semgrep":
        Path(report_path).write_text(json.dumps([]))
    elif stdout is not None:
        stdout.write('{"results": {}}')
    return 0

def test_install_uninstall_hook(tmp_path, monkeypatch):
    # Setup mock git repository directory structure
    git_dir = tmp_path / ".git"
    git_dir.mkdir()
    
    # Change working directory to tmp_path so .git is detected locally
    monkeypatch.chdir(tmp_path)
    
    # Install the hook
    assert install_hook() == 0
    
    pre_push_hook = git_dir / "hooks" / "pre-push"
    assert pre_push_hook.exists()
    
    # Check that hook has execution permissions
    assert os.access(pre_push_hook, os.X_OK)
    assert pre_push_hook.stat().st_mode & 0o777 == 0o700
    
    # Uninstall the hook
    assert uninstall_hook() == 0
    assert not pre_push_hook.exists()


def test_start_generates_private_config_and_launches_complete_stack(tmp_path, monkeypatch):
    (tmp_path / "docker-compose.yml").write_text("services: {}\n")
    env_file = tmp_path / ".env.aegis"
    monkeypatch.setattr(cli, "PROJECT_ROOT", tmp_path)
    monkeypatch.setattr(cli, "LOCAL_ENV_FILE", env_file)
    monkeypatch.setattr(cli.shutil, "which", lambda command: "/usr/local/bin/docker")
    monkeypatch.setattr(cli, "_port_is_available", lambda port: True)
    monkeypatch.setattr(cli, "_wait_for_dashboard", lambda url: True)
    opened = []
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)

    def fake_run(command, **kwargs):
        if command[:3] == ["docker", "compose", "version"]:
            return SimpleNamespace(returncode=0, stdout="Docker Compose version v2", stderr="")
        if "ps" in command:
            return SimpleNamespace(returncode=0, stdout="", stderr="")
        assert "up" in command
        assert "--build" in command
        assert "-d" in command
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(cli.subprocess, "run", fake_run)

    assert cli.run_start() == 0
    values = cli._read_environment_file(env_file)
    assert values["AEGIS_ENV"] == "development"
    assert len(values["AEGIS_SESSION_SECRET"]) >= 32
    assert len(values["AEGIS_SETUP_TOKEN"]) >= 32
    assert len(values["AEGIS_ENCRYPTION_KEY"]) >= 32
    assert env_file.stat().st_mode & 0o777 == 0o600
    assert opened == [f"http://localhost/setup#{values['AEGIS_SETUP_TOKEN']}"]


def test_deep_runtime_enables_compose_profile():
    assert cli.cli_stack._profile_arguments({"AEGIS_ALLOW_DEEP_SCANS": "true"}) == [
        "--profile", "deep"
    ]
    assert cli.cli_stack._profile_arguments({"AEGIS_ALLOW_DEEP_SCANS": "false"}) == []

def test_execute_scan_safe_target(tmp_path, monkeypatch):
    # Setup a safe python target file
    target_file = tmp_path / "safe.py"
    target_file.write_text("def add(a, b):\n    return a + b\n")
    
    monkeypatch.chdir(tmp_path)
    
    # Run scan on safe.py
    # Since there are no vulnerability issues in safe.py, it should exit with 0 (ALLOWED)
    # We mock query_osv_vulnerabilities and other docker checks to be fast and deterministic
    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        assert execute_scan(str(target_file), tool_timeout=5) == 0

def test_execute_scan_unsafe_target(tmp_path, monkeypatch):
    # Setup an unsafe python target file with eval payload (which Semgrep/Bandit/YARA/ClamAV fallbacks will flag)
    target_file = tmp_path / "unsafe.py"
    target_file.write_text("eval(request.args.get('code'))\n")
    
    monkeypatch.chdir(tmp_path)
    
    # Run scan on unsafe.py
    # Since there are vulnerabilities in unsafe.py, it should exit with 1 (BLOCKED)
    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        assert execute_scan(str(target_file), tool_timeout=5) == 1

def test_execute_scan_custom_output_summary(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")

    monkeypatch.chdir(tmp_path)

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    assert summary["scan_dir"] == str(output_dir.resolve())
    assert (output_dir / "report.md").exists()
    assert (output_dir / "report.html").exists()
    manifest = json.loads((output_dir / "scan-manifest.json").read_text())
    assert manifest["status"] == "allowed"
    assert manifest["exit_code"] == 0
    assert manifest["schema_version"] == 3
    assert manifest["source"]["attestation"]["status"] == "source-bound"
    descriptor_path = output_dir / "source-descriptor.json"
    assert descriptor_path.exists()
    assert manifest["source"]["attestation"]["descriptor_sha256"] == hashlib.sha256(
        json.dumps(
            json.loads(descriptor_path.read_text()),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        ).encode()
    ).hexdigest()
    assert (
        manifest["source"]["attestation"]["policy_sha256"]
        == manifest["policy_definition_sha256"]
    )
    assert any(
        artifact["name"] == "source-descriptor.json"
        for artifact in manifest["artifacts"]
    )
    assert any(tool["name"] == "Ruff" for tool in manifest["tools"])
    semgrep_result = next(result for result in summary["results"] if result["tool"] == "Semgrep")
    assert semgrep_result["status"] == "ERROR"
    assert any(timing["name"] == "Ruff" for timing in summary["timings"])
    assert any(timing["name"] == "Total" for timing in summary["timings"])


def test_execute_scan_ignores_target_local_execution_and_output_config(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    target_file.write_text("def add(a, b):\n    return a + b\n")
    (tmp_path / "aegis.yml").write_text(
        "scan:\n"
        "  no_docker: true\n"
        "  fail_on: critical\n"
        "  output_dir: ../attacker-controlled-output\n"
    )

    monkeypatch.chdir(tmp_path)

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            quiet=True,
            return_summary=True,
        )

    expected_output = (tmp_path / ".aegis" / "scans").resolve()
    assert summary["scan_dir"] == str(expected_output)
    assert not (tmp_path.parent / "attacker-controlled-output").exists()


def test_execute_scan_uses_config_for_sarif_and_excludes(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "configured-reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")
    config_path = tmp_path / "aegis.yml"
    config_path.write_text(
        "scan:\n"
        "  output_dir: configured-reports\n"
        "  preset: standard\n"
        "  sarif: results.sarif\n"
        "  exclude_paths:\n"
        "    - ignored_lab.py\n"
    )

    monkeypatch.chdir(tmp_path)
    commands = []

    def record_scanner_command(
        command,
        *,
        stdout=None,
        output_path=None,
        stdout_output_path=None,
        timeout=120,
        label="Scanner",
        accepted_return_codes=None,
        cwd=None,
        sandbox_target=None,
        sandbox_rules=None,
    ):
        commands.append(command)
        return fake_scanner_command(
            command,
            stdout=stdout,
            output_path=output_path,
            stdout_output_path=stdout_output_path,
            timeout=timeout,
            label=label,
            accepted_return_codes=accepted_return_codes,
        )

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=record_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=None,
            config_path=str(config_path),
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    assert summary["scan_dir"] == str(output_dir.resolve())
    assert summary["sarif_report"] == str((output_dir / "results.sarif").resolve())
    assert (output_dir / "results.sarif").exists()
    ruff_command = next(command for command in commands if "ruff" in command)
    assert "ignored_lab.py" in " ".join(ruff_command)
    assert "--isolated" in ruff_command
    assert "--ignore-noqa" in ruff_command
    secrets_command = next(command for command in commands if "detect_secrets" in command)
    assert "configured\\-reports" in secrets_command[secrets_command.index("--exclude-files") + 1]


def test_sarif_contains_all_iac_findings_with_framework_metadata(tmp_path):
    output = tmp_path / "aegis.sarif"
    cli.write_sarif_report(output, [{
        "tool": "IaC",
        "findings": [{
            "test_id": f"CKV_TF_{index}",
            "issue_text": "Configuration finding",
            "severity": "HIGH",
            "filename": "main.tf",
            "line_number": index,
            "end_line": index + 1,
            "framework": "terraform",
            "resource": "aws_s3_bucket.logs",
        } for index in range(1, 8)],
    }], base_path=tmp_path)

    sarif = json.loads(output.read_text())
    results = sarif["runs"][0]["results"]
    assert len(results) == 7
    assert results[0]["properties"]["framework"] == "terraform"
    assert results[0]["locations"][0]["physicalLocation"]["region"]["endLine"] == 2


def test_sarif_rules_carry_github_security_severity(tmp_path):
    output = tmp_path / "aegis.sarif"
    cli.write_sarif_report(output, [{
        "tool": "Semgrep",
        "examples": [
            {"test_id": "aegis.js-eval", "issue_text": "eval", "severity": "MEDIUM", "filename": "a.js", "line_number": 1},
            {"test_id": "aegis.js-eval", "issue_text": "eval", "severity": "CRITICAL", "filename": "b.js", "line_number": 2},
            {"test_id": "aegis.weak-hash", "issue_text": "md5", "severity": "LOW", "filename": "c.js", "line_number": 3},
        ],
    }], base_path=tmp_path)

    rules = {rule["id"]: rule for rule in json.loads(output.read_text())["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["aegis.js-eval"]["properties"] == {"tags": ["security"], "security-severity": "9.5"}
    assert rules["aegis.weak-hash"]["properties"]["security-severity"] == "3.0"


def test_execute_scan_applies_config_suppressions(tmp_path, monkeypatch):
    target_file = tmp_path / "unsafe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("eval(input())\n")
    config_path = tmp_path / "aegis.yml"
    config_path.write_text(
        "scan:\n"
        "  fail_on: medium,high,critical\n"
        "  suppressions:\n"
        "    - tool: Ruff\n"
        "      rule: S307\n"
        "      path: unsafe.py\n"
        "      reason: Regression fixture for suppression behavior.\n"
        "      approved_by: security-reviewer\n"
        "      ticket: SEC-123\n"
        "      expires_at: 2099-12-31\n"
    )

    monkeypatch.chdir(tmp_path)

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            config_path=str(config_path),
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    suppressions = json.loads((output_dir / "suppressions-report.json").read_text())
    assert suppressions == {
        "schema_version": 2,
        "applied": [{
            "tool": "Ruff",
            "rule": "S307",
            "path": str(target_file),
            # Read from the scan snapshot and keyed on the target-relative path.
            "fingerprint": cli.occurrence_fingerprint("Ruff", "S307", "unsafe.py", "eval(input())", 1),
            "reason": "Regression fixture for suppression behavior.",
            "approved_by": "security-reviewer",
            "ticket": "SEC-123",
            "expires_at": "2099-12-31",
        }],
        "expired": [],
        "invalid": [],
    }


def test_folder_suppression_covers_only_files_under_that_folder(tmp_path):
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()
    finding = {"rule_id": "py/sql-injection", "severity": "HIGH", "line_number": 1}
    (scan_dir / "codeql-report.json").write_text(json.dumps({"findings": [
        {**finding, "filename": name} for name in ("tests/test_db.py", "src/tests/db.py", "app/tests_helper.py")
    ]}))
    suppressions = cli.normalize_suppressions({
        "_config_path": str(tmp_path / "aegis.yml"),
        "scan": {"suppressions": [{
            "path": "tests/",
            "reason": "Test fixtures run only in CI and never ship.",
            "approved_by": "security-reviewer",
            "ticket": "SEC-101",
            "expires_at": "2099-01-01",
        }]},
    }, tmp_path)

    cli.apply_suppressions(scan_dir, suppressions)

    kept = json.loads((scan_dir / "codeql-report.json").read_text())["findings"]
    assert [item["filename"] for item in kept] == ["app/tests_helper.py"]
    applied = json.loads((scan_dir / "suppressions-report.json").read_text())["applied"]
    assert {item["approved_by"] for item in applied} == {"security-reviewer"}


def test_fingerprint_suppression_hides_only_that_occurrence(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "jobs.py").write_text("import os\nos.system(cmd)\nos.system(other)\nos.system(cmd)\n")
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()

    def write_report():
        (scan_dir / "semgrep-report.json").write_text(json.dumps({"results": [
            {"check_id": "rules.python-rce", "path": str(source / "jobs.py"), "start": {"line": line}}
            for line in (2, 3, 4)
        ]}))

    write_report()
    cli.apply_suppressions(scan_dir, [], source_root=source)
    tagged = [item["aegis_occurrence"] for item in json.loads((scan_dir / "semgrep-report.json").read_text())["results"]]
    # The repeated line gets its own fingerprint, so a copy of reviewed code is not covered.
    assert len(set(tagged)) == 3

    suppressions = cli.normalize_suppressions({"scan": {"suppressions": [{
        "tool": "Semgrep",
        "rule": "python-rce",
        "fingerprint": tagged[0],
        "reason": "cmd is a fixed maintenance command chosen at deploy time.",
        "approved_by": "security-reviewer",
        "ticket": "SEC-102",
        "expires_at": "2099-01-01",
    }]}}, source)
    write_report()
    cli.apply_suppressions(scan_dir, suppressions, source_root=source)

    kept = json.loads((scan_dir / "semgrep-report.json").read_text())["results"]
    assert [item["start"]["line"] for item in kept] == [3, 4]
    applied = json.loads((scan_dir / "suppressions-report.json").read_text())["applied"]
    assert [item["fingerprint"] for item in applied] == [tagged[0]]


def test_malformed_fingerprint_suppression_is_invalid(tmp_path):
    suppressions = cli.normalize_suppressions({"scan": {"suppressions": [{
        "tool": "Semgrep",
        "fingerprint": "jobs.py:2",
        "reason": "Reviewed maintenance command.",
        "approved_by": "security-reviewer",
        "ticket": "SEC-103",
        "expires_at": "2099-01-01",
    }]}}, tmp_path)

    assert suppressions[0]["status"] == "invalid"


def test_suppression_needs_a_selector_and_an_exact_tool(tmp_path):
    approval = {"reason": "Reviewed maintenance command.", "approved_by": "security-reviewer",
                "ticket": "SEC-104", "expires_at": "2099-01-01"}
    typo, partial, short = cli.normalize_suppressions({"scan": {"suppressions": [
        {**approval, "rules": "S307"}, {**approval, "tool": "s"}, {**approval, "tool": "OSV"},
    ]}}, tmp_path)

    assert typo["status"] == "invalid"
    assert not cli.suppression_matches(partial, tool="Ruff", rule="S307")
    assert cli.suppression_matches(short, tool="OSV Dependency Audit", rule="GHSA-1")


def test_expired_suppression_is_reported_and_does_not_hide_finding(tmp_path):
    target_file = tmp_path / "unsafe.py"
    target_file.write_text("eval(input())\n")
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()
    (scan_dir / "ruff-report.json").write_text(json.dumps([{
        "code": "S307",
        "filename": str(target_file),
        "location": {"row": 1, "column": 1},
        "message": "unsafe eval",
    }]))
    suppressions = cli.normalize_suppressions({
        "_config_path": str(tmp_path / "aegis.yml"),
        "scan": {"suppressions": [{
            "tool": "Ruff",
            "rule": "S307",
            "path": "unsafe.py",
            "reason": "Previously reviewed test finding.",
            "approved_by": "security-reviewer",
            "ticket": "SEC-100",
            "expires_at": "2020-01-01",
        }]},
    }, target_file)

    cli.apply_suppressions(scan_dir, suppressions)

    assert len(json.loads((scan_dir / "ruff-report.json").read_text())) == 1
    report = json.loads((scan_dir / "suppressions-report.json").read_text())
    assert report["applied"] == []
    assert report["expired"][0]["ticket"] == "SEC-100"
    assert report["invalid"] == []


def test_governed_suppression_can_disposition_an_osv_advisory(tmp_path):
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()
    (scan_dir / "osv-report.json").write_text(json.dumps([{
        "id": "GHSA-example",
        "package": "scanner-helper",
        "version": "1.0.0",
    }]))
    suppressions = cli.normalize_suppressions({
        "scan": {"suppressions": [{
            "tool": "OSV Dependency Audit",
            "rule": "GHSA-example",
            "reason": "Feature is not loaded by the isolated scanner process.",
            "approved_by": "application-security",
            "ticket": "UPSTREAM-7",
            "expires_at": "2099-12-31",
        }]},
    }, tmp_path)

    cli.apply_suppressions(scan_dir, suppressions)

    assert json.loads((scan_dir / "osv-report.json").read_text()) == []
    report = json.loads((scan_dir / "suppressions-report.json").read_text())
    assert report["applied"][0]["rule"] == "GHSA-example"


def test_governed_suppression_matches_an_osv_advisory_alias(tmp_path):
    scan_dir = tmp_path / "reports"
    scan_dir.mkdir()
    (scan_dir / "osv-report.json").write_text(json.dumps([{
        "id": "PYSEC-2099-1",
        "aliases": ["GHSA-example"],
        "package": "scanner-helper",
        "version": "1.0.0",
    }]))
    suppressions = cli.normalize_suppressions({
        "scan": {"suppressions": [{
            "tool": "OSV Dependency Audit",
            "rule": "GHSA-example",
            "reason": "Feature is not loaded by the isolated scanner process.",
            "approved_by": "application-security",
            "ticket": "UPSTREAM-8",
            "expires_at": "2099-12-31",
        }]},
    }, tmp_path)

    cli.apply_suppressions(scan_dir, suppressions)

    assert json.loads((scan_dir / "osv-report.json").read_text()) == []
    report = json.loads((scan_dir / "suppressions-report.json").read_text())
    assert report["applied"][0]["rule"] == "GHSA-example"


def test_execute_scan_fast_mode_skips_slow_scanners(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")

    monkeypatch.chdir(tmp_path)
    labels = []

    def record_scanner_command(
        command,
        *,
        stdout=None,
        output_path=None,
        stdout_output_path=None,
        timeout=120,
        label="Scanner",
        accepted_return_codes=None,
        cwd=None,
        sandbox_target=None,
        sandbox_rules=None,
    ):
        labels.append(label)
        return fake_scanner_command(
            command,
            stdout=stdout,
            output_path=output_path,
            stdout_output_path=stdout_output_path,
            timeout=timeout,
            label=label,
            accepted_return_codes=accepted_return_codes,
        )

    with patch("app.cli_runner.query_osv_vulnerabilities") as osv_query, \
         patch("app.cli_runner.run_scanner_command", side_effect=record_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            fast=True,
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    assert labels == ["Ruff", "Secrets"]
    osv_query.assert_not_called()

def test_standard_scan_has_no_retired_scanner_artifacts(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")
    output_dir.mkdir()
    for name in ("codeql.sarif", "codeql-report.json", "yara-report.json"):
        (output_dir / name).write_text("stale")

    monkeypatch.chdir(tmp_path)
    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    assert not {"codeql.sarif", "codeql-report.json", "yara-report.json"}.intersection(
        path.name for path in output_dir.iterdir()
    )
    retired = {"safety-report.json", "trivy-report.json", "clamav-report.json", "zap-report.json", "iac-report.json"}
    assert not retired.intersection(path.name for path in output_dir.iterdir())
    manifest = json.loads((output_dir / "scan-manifest.json").read_text())
    assert not retired.intersection(item["name"] for item in manifest["artifacts"])
    assert not {"Safety", "Trivy", "ClamAV", "DAST", "IaC"}.intersection(
        item["name"] for item in manifest["tools"]
    )

def test_main_json_scan_outputs_machine_readable_summary(tmp_path, monkeypatch, capsys):
    target_file = tmp_path / "safe.py"
    target_file.write_text("def add(a, b):\n    return a + b\n")

    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", ["aegis", "scan", str(target_file), "--preset", "quick", "--json"])

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        assert main() == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "allowed"
    assert payload["target"] == str(target_file.resolve())
    assert any(timing["name"] == "Total" for timing in payload["timings"])


def test_strict_scan_returns_operational_error_for_invalid_scanner_output(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")

    def failing_ruff(
        command,
        *,
        stdout=None,
        output_path=None,
        stdout_output_path=None,
        timeout=120,
        label="Scanner",
        accepted_return_codes=None,
        cwd=None,
        sandbox_target=None,
        sandbox_rules=None,
    ):
        if label == "Secrets" and stdout is not None:
            stdout.write('{"results": {}}')
            return 0
        return 127 if label == "Ruff" else 0

    monkeypatch.chdir(tmp_path)
    with patch("app.cli_runner.run_scanner_command", side_effect=failing_ruff):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            fast=True,
            strict=True,
            quiet=True,
            return_summary=True,
        )

    assert summary["exit_code"] == 2
    assert summary["status"] == "error"
    assert summary["policy_status"] == "ERROR"
    assert summary["operational_failures"] == ["Ruff"]


def test_non_strict_scan_surfaces_operational_failures(tmp_path, monkeypatch):
    target_file = tmp_path / "safe.py"
    output_dir = tmp_path / "reports"
    target_file.write_text("def add(a, b):\n    return a + b\n")

    monkeypatch.chdir(tmp_path)

    def invalid_ruff(
        command,
        *,
        stdout=None,
        output_path=None,
        stdout_output_path=None,
        timeout=120,
        label="Scanner",
        accepted_return_codes=None,
        cwd=None,
        sandbox_target=None,
        sandbox_rules=None,
    ):
        if label == "Ruff":
            return 2
        return fake_scanner_command(
            command,
            stdout=stdout,
            output_path=output_path,
            stdout_output_path=stdout_output_path,
            timeout=timeout,
            label=label,
            accepted_return_codes=accepted_return_codes,
        )

    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=invalid_ruff):
        summary = execute_scan(
            str(target_file),
            tool_timeout=5,
            output_dir=str(output_dir),
            quiet=True,
            strict=False,
            return_summary=True,
        )

    assert summary["exit_code"] == 0
    assert "Ruff" in summary["operational_failures"]
    manifest = json.loads((output_dir / "scan-manifest.json").read_text())
    assert "Ruff" in manifest["operational_failures"]
    assert next(tool for tool in manifest["tools"] if tool["name"] == "Ruff")["status"] == "failed"


def test_main_json_reports_configuration_errors_without_traceback(tmp_path, monkeypatch, capsys):
    target_file = tmp_path / "safe.py"
    target_file.write_text("print('safe')\n")
    missing_config = tmp_path / "missing.yml"
    monkeypatch.setattr(
        sys,
        "argv",
        ["aegis", "scan", str(target_file), "--config", str(missing_config), "--json"],
    )

    assert main() == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "error"
    assert payload["exit_code"] == 2
    assert "Config file does not exist" in payload["error"]

def test_report_command_prints_and_opens_report(tmp_path, capsys):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    report_path = report_dir / "report.html"
    report_path.write_text("<html>Aegis</html>")

    assert run_report(report_dir=str(report_dir), path_only=True) == 0
    assert capsys.readouterr().out.strip() == str(report_path.resolve())

    with patch("app.cli.open_report_file", return_value=0) as open_report:
        assert run_report(report_dir=str(report_dir), open_report=True) == 0
    open_report.assert_called_once_with(report_path.resolve())

def test_report_command_markdown_and_missing_report(tmp_path, capsys):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    md_path = report_dir / "report.md"
    md_path.write_text("# Aegis")

    assert run_report(report_dir=str(report_dir), markdown=True, path_only=True) == 0
    assert capsys.readouterr().out.strip() == str(md_path.resolve())

    assert run_report(report_dir=str(tmp_path / "missing")) == 1
    assert "No Aegis report found" in capsys.readouterr().out


def test_demo_command_creates_sample_and_reports_expected_block(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)

    def fake_execute_scan(path, **kwargs):
        report_dir = Path(kwargs["output_dir"])
        report_dir.mkdir(parents=True)
        (report_dir / "report.html").write_text("<html>blocked</html>")
        (report_dir / "report.md").write_text("# blocked\n")
        return {
            "status": "blocked",
            "html_report": str(report_dir / "report.html"),
            "markdown_report": str(report_dir / "report.md"),
        }

    monkeypatch.setattr(cli, "execute_scan", fake_execute_scan)

    assert run_demo() == 0
    output = capsys.readouterr().out
    assert "Demo verdict: BLOCKED" in output
    assert (tmp_path / ".aegis" / "demo-target" / "app.py").exists()
    assert (tmp_path / ".aegis" / "demo-target" / "requirements.txt").exists()


def test_doctor_and_version_commands(monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["aegis", "version"])
    assert main() == 0
    assert capsys.readouterr().out.strip()

    assert run_doctor(json_output=True) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] in {"ok", "degraded"}
    assert any(check["name"] == "python" for check in payload["checks"])


def test_semgrep_version_constant_matches_the_pinned_scanner_extra():
    import tomllib

    from app.scan_engine import SEMGREP_VERSION

    pyproject = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text())
    assert f"semgrep=={SEMGREP_VERSION}" in pyproject["project"]["optional-dependencies"]["scanner"]

def test_print_ascii_report(capsys):
    from app.cli import print_ascii_report
    results = [
        {"tool": "Ruff (SAST)", "status": "PASS", "total_issues": 0, "blocking_issues": 0},
        {"tool": "Secrets Scanner", "status": "FAIL", "total_issues": 3, "blocking_issues": 3}
    ]
    print_ascii_report(results, "BLOCKED", "Blocking issues found by: Secrets Scanner", 60.0)
    captured = capsys.readouterr()
    
    # Assert ASCII borders and headers exist
    assert "╔════════════" in captured.out
    assert "A E G I S   S E C U R I T Y" in captured.out
    assert "Ruff (SAST)" in captured.out
    assert "Secrets Scanner" in captured.out
    assert "VERDICT:" in captured.out and "DEPLOYMENT BLOCKED" in captured.out
    assert "REASON:" in captured.out and "Blocking issues found by: Secrets Scanner" in captured.out

    print_ascii_report([], "ERROR", "Semgrep failed", 0.0)
    assert "SCAN INCOMPLETE" in capsys.readouterr().out


def test_ascii_report_lists_blocking_findings_with_aligned_boxes(capsys, tmp_path, monkeypatch):
    from app.cli import print_ascii_report
    from app.version import get_package_version

    monkeypatch.setenv("NO_COLOR", "1")
    findings = [
        {"severity": "HIGH", "test_id": "python-rce", "filename": str(tmp_path / "web" / "views.py"),
         "line_number": 5, "issue_text": "Command injection", "blocking": True},
        {"severity": "LOW", "test_id": "low-rule", "filename": str(tmp_path / "web" / "views.py"),
         "line_number": 9, "issue_text": "Minor", "blocking": False},
    ]
    results = [{"tool": "Semgrep", "status": "FAIL", "total_issues": 2, "blocking_issues": 1, "findings": findings}]
    print_ascii_report(results, "BLOCKED", "Blocking security issues found by: Semgrep " * 3, 87.5, base=tmp_path)
    out = capsys.readouterr().out

    assert "\033[" not in out
    assert f"v{get_package_version()}" in out
    assert "web/views.py" in out and "L5" in out and "python-rce [Semgrep]" in out
    assert "low-rule" not in out and "1 non-blocking" in out
    boxed = [line for line in out.splitlines() if line.lstrip().startswith(("║", "╔", "╚"))]
    assert boxed and len({len(line) for line in boxed}) == 1


def test_sarif_includes_every_finding_not_only_examples(tmp_path):
    from app.cli_reports import write_sarif_report

    findings = [{"severity": "HIGH", "test_id": "S", "filename": "a.py", "line_number": n} for n in range(1, 9)]
    sarif_path = tmp_path / "aegis.sarif"
    write_sarif_report(sarif_path, [{"tool": "Ruff (SAST)", "examples": findings[:5], "findings": findings}])

    assert len(json.loads(sarif_path.read_text())["runs"][0]["results"]) == 8


def test_hook_commands_leave_foreign_pre_push_hooks_alone(tmp_path, monkeypatch):
    hooks = tmp_path / ".git" / "hooks"
    hooks.mkdir(parents=True)
    foreign = hooks / "pre-push"
    foreign.write_text("#!/bin/sh\nmake lint\n")
    monkeypatch.chdir(tmp_path)

    assert install_hook() == 1
    assert uninstall_hook() == 0
    assert foreign.read_text() == "#!/bin/sh\nmake lint\n"


def _stack_stub(tmp_path):
    from types import SimpleNamespace

    env_file = tmp_path / ".env.aegis"
    env_file.write_text(f"AEGIS_EVIDENCE_SIGNING_KEY={TEST_EVIDENCE_SEED}\n")
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        if "pg_dump" in command:
            return SimpleNamespace(returncode=0, stdout=b"-- dump\n")
        return SimpleNamespace(returncode=0)

    return env_file, calls, SimpleNamespace(run=run), SimpleNamespace(which=lambda _: "/usr/bin/docker")


def test_backup_archive_is_private(tmp_path):
    from app.cli_stack import run_backup

    env_file, _, subprocess_stub, shutil_stub = _stack_stub(tmp_path)
    destination = tmp_path / "backup.zip"
    assert run_backup(
        project_root=tmp_path, local_env_file=env_file, subprocess_module=subprocess_stub,
        shutil_module=shutil_stub, package_version="test", output=str(destination),
    ) == 0
    assert destination.stat().st_mode & 0o777 == 0o600


def test_restore_stops_on_sql_errors_and_reports_failed_report_copy(tmp_path):
    import zipfile

    from app.cli_stack import EXIT_OPERATIONAL_ERROR, run_restore

    from app.evidence import sign_manifest

    archive = tmp_path / "backup.zip"
    with zipfile.ZipFile(archive, "w") as bundle:
        bundle.writestr("database.sql", "SELECT 1;\n")
        bundle.writestr("manifest.json", json.dumps(sign_manifest({"database_sha256": hashlib.sha256(b"SELECT 1;\n").hexdigest()})))
        bundle.writestr("scans/report.html", "<p>report</p>")
    scans_source = None
    env_file, calls, subprocess_stub, shutil_stub = _stack_stub(tmp_path)
    original_run = subprocess_stub.run

    def run(command, **kwargs):
        nonlocal scans_source
        if command[-1] == "dashboard:/data/":
            scans_source = command[-2]
            calls.append(command)
            return type("Result", (), {"returncode": 1})()
        return original_run(command, **kwargs)

    subprocess_stub.run = run
    assert run_restore(
        str(archive), project_root=tmp_path, local_env_file=env_file,
        subprocess_module=subprocess_stub, shutil_module=shutil_stub, confirmed=True,
    ) == EXIT_OPERATIONAL_ERROR
    psql = next(command for command in calls if "psql" in command)
    assert ["-v", "ON_ERROR_STOP=1", "--single-transaction"] == psql[psql.index("psql") + 1:psql.index("psql") + 4]
    assert scans_source is not None


def test_cli_secrets_scan_finds_keys_in_a_target_outside_the_working_directory(tmp_path, monkeypatch, capsys):
    """Regression: detect-secrets returned nothing for targets outside its cwd, so every scan passed."""
    target = tmp_path / "target"
    target.mkdir()
    (target / "settings.py").write_text('AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # pragma: allowlist secret\n')
    output = tmp_path / "out"
    monkeypatch.chdir(tmp_path / "..")
    monkeypatch.setattr(sys, "argv", ["aegis", "scan", str(target), "--preset", "quick", "--output", str(output), "--json"])
    assert main() == 1
    secrets = json.loads((output / "secrets-report.json").read_text())
    assert [item["type"] for item in secrets["results"]["settings.py"]] == ["AWS Access Key"]


def test_cli_secrets_scan_ignores_commit_sha_pins_but_not_tokens(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.mkdir()
    sha = "0123456789abcdef0123456789abcdef01234567"
    (target / "ci.yml").write_text(
        f"steps:\n  - uses: actions/checkout@{sha} # v4\n    with:\n      ref: {sha}\n      token: {sha}\n"
    )
    output = tmp_path / "out"
    monkeypatch.setattr(sys, "argv", ["aegis", "scan", str(target), "--preset", "quick", "--output", str(output), "--json"])
    main()
    secrets = json.loads((output / "secrets-report.json").read_text())
    assert [item["line_number"] for item in secrets["results"]["ci.yml"]] == [5]


def test_findings_output_drops_terminal_control_characters(capsys):
    from app.cli_output import print_findings

    print_findings([{"tool": "Semgrep", "status": "FAIL", "findings": [{
        "filename": "evil\x1b[2K\x1b[1A.py", "test_id": "rule\x07", "issue_text": "fake\x1b]0;title\x07 PASS",
    }]}])

    out = capsys.readouterr().out
    assert "evil[2K[1A.py" in out and "\x07" not in out and "\x1b[2K" not in out


def test_fail_on_is_per_scan_not_global(tmp_path, monkeypatch):
    import policy_engine

    target = tmp_path / "app.py"
    target.write_text("def add(a, b):\n    return a + b\n")
    monkeypatch.chdir(tmp_path)
    with patch("app.cli_runner.query_osv_vulnerabilities", return_value=[]), \
         patch("app.cli_runner.run_scanner_command", side_effect=fake_scanner_command):
        execute_scan(str(target), fail_on="critical", quiet=True, return_summary=True, output_dir=str(tmp_path / "out"))

    assert policy_engine.FAIL_ON_SEVERITIES == {"MEDIUM", "HIGH", "CRITICAL"}
    assert "FAIL_ON" not in os.environ
