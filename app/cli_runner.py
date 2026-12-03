import contextlib
import hashlib
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from policy_engine import run_policy_engine, query_osv_vulnerabilities
from .artifact_storage import artifact_limits, validate_artifact_sizes
from .cli_config import (
    DEFAULT_TOOL_TIMEOUT,
    EXCLUDE_FILES_PATTERN,
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_OPERATIONAL_ERROR,
    IGNORED_DIRS,
    PROJECT_ROOT,
    apply_suppressions,
    config_value,
    get_config_base,
    get_config_section,
    normalize_suppressions,
    resolve_exclude_paths,
    validate_fail_on,
)
from .cli_output import print_ascii_report, print_timing_summary, step
from .cli_reports import read_json, utc_timestamp, write_json, write_sarif_report
from .codeql_scanner import CodeQLScanError, import_codeql_sarif, operator_runtime_configuration, run_codeql_scan_isolated
from .config import config_bool, load_advisory_config, load_config
from .dependencies import discover_dependency_manifests, first_requirements_manifest
from .evidence import canonical_json, sign_manifest
from .resource_budgets import (
    ResourceLimitError,
    iter_file_bytes,
    run_bounded_subprocess,
    run_bounded_subprocess_stdout_to_file,
    run_bounded_subprocess_to_file,
)
from .safe_output import SafeOutputRoot
from .sandbox import (
    validate_untrusted_tree,
)
from .scan_engine import (
    CliEventSink,
    ScanEvent,
    ScanRunner,
    DETECT_SECRETS_TRUSTED_FLAGS,
    SCAN_PROFILE_VERSION,
    add_semgrep_excludes,
    detect_secrets_target,
    build_ruff_command,
)
from .scan_status import ToolStatusTracker
from .scanner_sandbox import run_in_sandbox, sandbox_enabled
from .scanners import (
    configure_semgrep_environment,
    find_runtime_executable,
    run_yara_scan as shared_run_yara_scan,
    semgrep_coverage_gaps,
)
from .source_attestation import (
    SourceSnapshot,
    create_source_snapshot,
    normalize_scan_report_paths,
)
from .taint import TaintConfig, analyze_project, incremental
from .taint.policy import load_policy
from .taint.report import to_json as taint_json
from .version import get_package_version


def record_timing(timings: list[dict], name: str, start: float, status: str = "completed"):
    timings.append({
        "name": name,
        "seconds": round(time.perf_counter() - start, 3),
        "status": status,
    })


@contextlib.contextmanager
def timed_step(timings: list[dict], name: str, status: str = "completed"):
    start = time.perf_counter()
    try:
        yield
    finally:
        record_timing(timings, name, start, status)


def set_fail_on_env(severities: str):
    severity_set = {
        severity.strip().upper()
        for severity in severities.split(",")
        if severity.strip()
    }
    normalized = ",".join(sorted(severity_set))
    if normalized:
        os.environ["FAIL_ON"] = normalized
        os.environ["FAIL_ON_RUFF"] = normalized
        os.environ["FAIL_ON_SEMGREP"] = normalized
        import policy_engine
        policy_engine.FAIL_ON_SEVERITIES = severity_set
        policy_engine.FAIL_ON_RUFF_SEVERITIES = severity_set
        policy_engine.FAIL_ON_SEMGREP_SEVERITIES = severity_set


def build_scan_summary(target_path: Path, scan_dir: Path, exit_code: int, policy_summary: dict, timings: list[dict] | None = None) -> dict:
    status = {
        EXIT_ALLOWED: "allowed",
        EXIT_BLOCKED: "blocked",
        EXIT_OPERATIONAL_ERROR: "error",
    }.get(exit_code, "error")
    return {
        "target": str(target_path),
        "scan_dir": str(scan_dir),
        "html_report": str(scan_dir / "report.html"),
        "markdown_report": str(scan_dir / "report.md"),
        "manifest": str(scan_dir / "scan-manifest.json"),
        "exit_code": exit_code,
        "status": status,
        "timings": timings or [],
        **policy_summary,
    }


def _cli_evidence_artifacts(scan_dir: Path) -> list[dict]:
    names = {
        "report.html",
        "report.md",
        "aegis.sarif",
        "sbom.json",
        "suppressions-report.json",
        "ruff-report.json",
        "semgrep-report.json",
        "osv-report.json",
        "secrets-report.json",
        "yara-report.json",
        "codeql.sarif",
        "codeql-report.json",
        "source-descriptor.json",
        "taint-report.json",
    }
    artifacts = []
    for name in sorted(names):
        path = scan_dir / name
        if not path.is_file():
            continue
        digest = hashlib.sha256()
        size = 0
        for chunk in iter_file_bytes(path, max_bytes=artifact_limits()["per_artifact"]):
            size += len(chunk)
            digest.update(chunk)
        validate_artifact_sizes([(name, size)])
        artifacts.append(
            {
                "name": name,
                "size": size,
                "sha256": digest.hexdigest(),
            }
        )
    return artifacts


def run_scanner_command(
    command,
    *,
    stdout=None,
    output_path: Path | None = None,
    stdout_output_path: Path | None = None,
    accepted_return_codes: set[int] | None = None,
    timeout: int = DEFAULT_TOOL_TIMEOUT,
    label: str = "Scanner",
    cwd: Path | None = None,
    sandbox_target: Path | None = None,
    sandbox_rules: Path | None = None,
) -> int:
    try:
        if output_path is not None and stdout_output_path is not None:
            raise ValueError("Choose one scanner output transport.")
        if stdout_output_path is not None and sandbox_target is not None:
            result = run_in_sandbox(
                command,
                sandbox_target,
                stdout_output_path,
                timeout=timeout,
                rules=sandbox_rules,
                accepted_return_codes=accepted_return_codes,
            )
        elif stdout_output_path is not None:
            result = run_bounded_subprocess_stdout_to_file(
                command,
                stdout_output_path,
                timeout=timeout,
                accepted_return_codes=accepted_return_codes,
            )
        elif output_path is not None:
            result = run_bounded_subprocess_to_file(
                command,
                output_path,
                timeout=timeout,
                accepted_return_codes=accepted_return_codes,
            )
        else:
            result = run_bounded_subprocess(
                command,
                cwd=cwd,
                stdout_sink=stdout,
                timeout=timeout,
            )
        return result.returncode
    except ResourceLimitError as exc:
        step(label, f"output budget exceeded: {exc}", "warn")
    except subprocess.TimeoutExpired:
        step(label, f"timed out after {timeout}s; continuing with available results", "warn")
    except FileNotFoundError:
        step(label, "executable not found; skipped", "warn")
    except Exception as e:
        step(label, f"failed to run: {e}", "error")
    return 1


def log_scanner_event(message: str, level: str = "info"):
    colors = {
        "error": "\033[91m",
        "match": "\033[93m",
        "muted": "\033[90m",
    }
    color = colors.get(level, "")
    reset = "\033[0m" if color else ""
    print(f"  {color}{message}{reset}")


def _emit_cli_event(event: ScanEvent) -> None:
    if event.event_type != "log":
        return
    text = event.data.get("text")
    if isinstance(text, str):
        level = event.data.get("level", "info")
        log_scanner_event(text, level if isinstance(level, str) else "info")


def execute_scan(
    target_path_str: str,
    *,
    use_docker: bool = True,
    preset: str | None = None,
    enable_yara: bool = False,
    tool_timeout: int | None = DEFAULT_TOOL_TIMEOUT,
    output_dir: str | None = None,
    json_output: bool = False,
    quiet: bool = False,
    fail_on: str | None = None,
    fast: bool = False,
    config_path: str | None = None,
    sarif: str | bool | None = None,
    strict: bool | None = None,
    return_summary: bool = False,
    codeql_sarif: list[str] | None = None,
    changed: bool = False,
    push_refs: str | None = None,
):
    """Admit the source once, then run every scanner against its stable copy."""
    submitted_target = Path(target_path_str).expanduser().absolute()
    snapshot = None
    # A missing target or config file is reported by _execute_scan itself.
    if submitted_target.exists() and not (
        config_path and not Path(config_path).expanduser().is_file()
    ):
        source_path = submitted_target.resolve()
        trusted_config = load_config(source_path, config_path)
        snapshot = create_source_snapshot(
            source_path,
            ignored_names=IGNORED_DIRS,
            excluded_paths=resolve_exclude_paths(trusted_config, source_path),
        )
    try:
        return _execute_scan(
            target_path_str,
            use_docker=use_docker,
            preset=preset,
            enable_yara=enable_yara,
            tool_timeout=tool_timeout,
            output_dir=output_dir,
            json_output=json_output,
            quiet=quiet,
            fail_on=fail_on,
            fast=fast,
            config_path=config_path,
            sarif=sarif,
            strict=strict,
            return_summary=return_summary,
            codeql_sarif=codeql_sarif,
            changed=changed,
            push_refs=push_refs,
            _source_snapshot=snapshot,
        )
    finally:
        if snapshot is not None:
            snapshot.cleanup()


def _cli_func(name: str, default):
    cli_mod = sys.modules.get("app.cli")
    if cli_mod and hasattr(cli_mod, name):
        return getattr(cli_mod, name)
    return default


def _execute_scan(
    target_path_str: str,
    *,
    use_docker: bool = True,
    preset: str | None = None,
    enable_yara: bool = False,
    tool_timeout: int | None = DEFAULT_TOOL_TIMEOUT,
    output_dir: str | None = None,
    json_output: bool = False,
    quiet: bool = False,
    fail_on: str | None = None,
    fast: bool = False,
    config_path: str | None = None,
    sarif: str | bool | None = None,
    strict: bool | None = None,
    return_summary: bool = False,
    codeql_sarif: list[str] | None = None,
    changed: bool = False,
    push_refs: str | None = None,
    _source_snapshot: SourceSnapshot | None = None,
):
    timings: list[dict] = []
    total_start = time.perf_counter()
    started_at = utc_timestamp()
    tool_statuses = ToolStatusTracker()
    runner = ScanRunner(CliEventSink(_emit_cli_event), tool_statuses)
    mark_tool = runner.mark_tool

    submitted_target = Path(target_path_str).expanduser().absolute()
    if not submitted_target.exists():
        print(f"Error: path '{submitted_target}' does not exist.")
        if return_summary:
            return {
                "target": str(submitted_target),
                "exit_code": EXIT_OPERATIONAL_ERROR,
                "status": "error",
                "error": "target_not_found",
            }
        return EXIT_OPERATIONAL_ERROR
    validate_untrusted_tree(submitted_target, ignored_names=IGNORED_DIRS)
    source_path = submitted_target.resolve()
    target_path = source_path
    runner.transition("running", 0)

    if config_path and not Path(config_path).expanduser().is_file():
        raise ValueError(f"Config file does not exist: {Path(config_path).expanduser()}")
    config = load_config(source_path, config_path)
    load_advisory_config(source_path)
    if "scan" in config and not isinstance(config["scan"], dict):
        raise ValueError("Aegis config key 'scan' must be a mapping.")
    if config:
        if fail_on is None:
            fail_on = config_value(config, "fail_on")
        if output_dir is None:
            output_dir = config_value(config, "output_dir")
        if sarif is None:
            sarif = config_value(config, "sarif", None)
        if tool_timeout is None:
            tool_timeout = int(config_value(config, "timeout", DEFAULT_TOOL_TIMEOUT))
        if strict is None:
            strict = config_bool(get_config_section(config), "strict", config_bool(config, "strict", False))
        fast = fast or config_bool(get_config_section(config), "fast", config_bool(config, "fast", False))
        if "no_docker" in config or "no_docker" in get_config_section(config):
            raise ValueError("The no_docker option was removed; use scan.preset: quick or --preset quick.")

    if tool_timeout is None:
        tool_timeout = DEFAULT_TOOL_TIMEOUT
    if tool_timeout <= 0:
        raise ValueError("--timeout must be greater than zero.")
    strict = bool(strict)
    if "safety" in config or "safety" in get_config_section(config):
        raise ValueError("The Safety option was removed; OSV provides dependency auditing.")
    taint_section = config.get("taint") or {}
    if not isinstance(taint_section, dict):
        raise ValueError("Aegis config key 'taint' must be a mapping.")
    taint_block_on = str(taint_section.get("block_on", "high")).lower()
    if taint_block_on not in {"high", "medium", "low"}:
        raise ValueError("taint.block_on must be high, medium, or low.")
    if not use_docker:
        raise ValueError("--no-docker was removed; choose --preset quick for a shorter scan.")
    if preset is None:
        preset = config_value(config, "preset", "standard")
    if preset not in {"quick", "standard", "deep"}:
        raise ValueError("--preset must be quick, standard, or deep.")
    if fast:
        if preset != "standard":
            raise ValueError("--fast cannot be combined with --preset; use --preset quick.")
        preset = "quick"
    fast = preset == "quick"
    fail_on = validate_fail_on(fail_on)
    if fail_on:
        set_fail_on_env(str(fail_on))

    configured_excluded_paths = resolve_exclude_paths(config, source_path)
    excluded_paths = (
        _source_snapshot.map_excluded_paths(configured_excluded_paths)
        if _source_snapshot
        else configured_excluded_paths
    )
    suppressions = normalize_suppressions(config, source_path)
    if _source_snapshot:
        target_path = _source_snapshot.scan_path

    print(f"Aegis {get_package_version()} · {preset} scan · {source_path}\n")

    dependency_manifests = discover_dependency_manifests(target_path)
    requirements_manifest = first_requirements_manifest(dependency_manifests)
    req_file = requirements_manifest.path if requirements_manifest else None

    if output_dir:
        scan_dir = Path(output_dir).expanduser()
    elif source_path.is_dir():
        scan_dir = source_path / ".aegis" / "scans"
    else:
        scan_dir = source_path.parent / ".aegis" / "scans"
    safe_output = SafeOutputRoot(scan_dir)
    scan_dir = safe_output.root

    # The CLI reuses this directory; optional reports must belong to this run.
    for filename in ("codeql.sarif", "codeql-report.json", "yara-report.json", "taint-report.json"):
        safe_output.file(filename).unlink(missing_ok=True)

    placeholder_reports = {
        "ruff-report.json": [],
        "secrets-report.json": {"results": {}},
        "semgrep-report.json": {"results": []},
        "osv-report.json": [],
    }
    for filename, default_data in placeholder_reports.items():
        write_json(scan_dir / filename, default_data, safe_output=safe_output)

    # 1. Dependency analysis (OSV)
    if fast:
        step("OSV", "skipped (quick preset)")
        record_timing(timings, "OSV", time.perf_counter(), "skipped")
        mark_tool("OSV", "skipped", detail="fast mode")
    elif dependency_manifests:
        with timed_step(timings, "OSV"):
            manifest_names = ", ".join(sorted({manifest.kind for manifest in dependency_manifests}))
            step("OSV", f"auditing dependencies ({manifest_names})")
            osv_report_path = safe_output.file("osv-report.json")
            try:
                osv_findings = _cli_func("query_osv_vulnerabilities", query_osv_vulnerabilities)(dependency_manifests, raise_on_error=strict)
                write_json(osv_report_path, osv_findings, safe_output=safe_output)
                mark_tool("OSV", "completed")
            except Exception as e:
                step("OSV", f"query failed: {e}", "warn")
                mark_tool("OSV", "failed", detail=str(e))
    else:
        step("OSV", "skipped (no dependency manifest found)")
        record_timing(timings, "OSV", time.perf_counter(), "skipped")
        mark_tool("OSV", "skipped", detail="dependency manifest not found")

    sandbox = sandbox_enabled()
    sandbox_target = Path(target_path) if sandbox else None
    detail = "sandboxed" if sandbox else None

    # 2. Python SAST (Ruff)
    with timed_step(timings, "Ruff"):
        step("Ruff", "checking Python code")
        ruff_report_path = safe_output.file("ruff-report.json")
        ruff_excludes = sorted(IGNORED_DIRS | excluded_paths)
        ruff_cmd = build_ruff_command("python" if sandbox else sys.executable, str(target_path), ruff_excludes)
        ruff_report_path.unlink(missing_ok=True)
        ruff_return_code = _cli_func("run_scanner_command", run_scanner_command)(
            ruff_cmd,
            stdout_output_path=ruff_report_path,
            accepted_return_codes={0, 1},
            timeout=tool_timeout,
            label="Ruff",
            sandbox_target=sandbox_target,
        )
        ruff_report = read_json(ruff_report_path)
        if ruff_return_code in {0, 1} and isinstance(ruff_report, list):
            mark_tool("Ruff", "completed", detail=detail, return_code=ruff_return_code)
        else:
            write_json(ruff_report_path, [], safe_output=safe_output)
            mark_tool(
                "Ruff",
                "failed",
                detail="scanner did not produce a valid report",
                return_code=ruff_return_code,
            )

    # 3. Multi-language SAST (Semgrep)
    semgrep_report_path = safe_output.file("semgrep-report.json")
    semgrep_rules_path = PROJECT_ROOT / "rules" / "semgrep_rules.yaml"

    semgrep_bin = "semgrep" if sandbox else find_runtime_executable("semgrep")
    if fast:
        step("Semgrep", "skipped (quick preset)")
        record_timing(timings, "Semgrep", time.perf_counter(), "skipped")
        mark_tool("Semgrep", "skipped", detail="fast mode")
    elif not semgrep_rules_path.is_file():
        step("Semgrep", "Aegis rules are missing; reinstall Aegis", "error")
        record_timing(timings, "Semgrep", time.perf_counter(), "failed")
        mark_tool("Semgrep", "failed", detail="rules file missing")
    elif semgrep_bin:
        with timed_step(timings, "Semgrep"):
            step("Semgrep", "running Aegis rules")
            configure_semgrep_environment()
            semgrep_cmd = [
                semgrep_bin,
                "scan",
                "--metrics",
                "off",
                "--disable-version-check",
                "--config",
                str(semgrep_rules_path),
                "--json",
            ]
            add_semgrep_excludes(semgrep_cmd)
            for excluded_path in sorted(excluded_paths):
                semgrep_cmd.extend(["--exclude", excluded_path])
            semgrep_cmd.append(str(target_path))
            semgrep_report_path.unlink(missing_ok=True)
            semgrep_return_code = _cli_func("run_scanner_command", run_scanner_command)(
                semgrep_cmd,
                stdout_output_path=semgrep_report_path,
                timeout=tool_timeout,
                label="Semgrep",
                sandbox_target=sandbox_target,
                sandbox_rules=semgrep_rules_path,
            )
            semgrep_report = read_json(semgrep_report_path)
            gaps = semgrep_coverage_gaps(semgrep_report) if isinstance(semgrep_report, dict) else []
            if semgrep_return_code == 0 and isinstance(semgrep_report, dict) and gaps:
                mark_tool("Semgrep", "failed", detail="incomplete coverage: " + "; ".join(gaps[:5]),
                          return_code=semgrep_return_code)
            elif semgrep_return_code == 0 and isinstance(semgrep_report, dict):
                mark_tool("Semgrep", "completed", detail=detail, return_code=semgrep_return_code)
            else:
                write_json(semgrep_report_path, {"results": []}, safe_output=safe_output)
                mark_tool(
                    "Semgrep",
                    "failed",
                    detail="scanner did not produce a valid report",
                    return_code=semgrep_return_code,
                )
    else:
        step("Semgrep", "executable not found; skipped", "warn")
        record_timing(timings, "Semgrep", time.perf_counter(), "skipped")
        mark_tool("Semgrep", "failed", detail="executable not found")

    # 4. Secret Auditing (detect-secrets)
    step("Secrets", "looking for hardcoded credentials")
    secrets_report_path = safe_output.file("secrets-report.json")
    secrets_excludes = [
        EXCLUDE_FILES_PATTERN,
        *[re.escape(path) for path in sorted(excluded_paths)],
    ]
    scan_root = source_path if source_path.is_dir() else source_path.parent
    try:
        output_relative_path = scan_dir.relative_to(scan_root).as_posix()
        secrets_excludes.append(re.escape(output_relative_path))
    except ValueError:
        pass
    secrets_root, secrets_target = detect_secrets_target(target_path)
    secrets_cmd = [
        "python" if sandbox else sys.executable,
        "-I",
        "-m",
        "detect_secrets",
        "scan",
        "--all-files",
        "--exclude-files",
        "|".join(secrets_excludes),
        "--no-verify",
        *DETECT_SECRETS_TRUSTED_FLAGS,
        secrets_target,
    ]
    with timed_step(timings, "Secrets"):
        secrets_raw_path = safe_output.file("secrets-report.raw.json")
        try:
            if sandbox:
                secrets_return_code = _cli_func("run_scanner_command", run_scanner_command)(
                    secrets_cmd,
                    stdout_output_path=secrets_raw_path,
                    timeout=tool_timeout,
                    label="Secrets",
                    sandbox_target=sandbox_target,
                )
            else:
                with secrets_raw_path.open("w") as f:
                    secrets_return_code = _cli_func("run_scanner_command", run_scanner_command)(
                        secrets_cmd,
                        stdout=f,
                        timeout=tool_timeout,
                        label="Secrets",
                        cwd=secrets_root,
                    )
            secrets_report = read_json(secrets_raw_path)
            if secrets_return_code == 0 and isinstance(secrets_report, dict):
                write_json(secrets_report_path, secrets_report, safe_output=safe_output)
                mark_tool("Secrets", "completed", detail=detail, return_code=secrets_return_code)
            else:
                write_json(secrets_report_path, {"results": {}}, safe_output=safe_output)
                mark_tool(
                    "Secrets",
                    "failed",
                    detail="scanner did not produce a valid report",
                    return_code=secrets_return_code,
                )
        except Exception as e:
            step("Secrets", f"failed to run detect-secrets: {e}", "error")
            write_json(secrets_report_path, {"results": {}}, safe_output=safe_output)
            mark_tool("Secrets", "failed", detail=str(e))
        finally:
            secrets_raw_path.unlink(missing_ok=True)

    # Optional signature analysis is enabled only by the CLI operator.
    if enable_yara:
        with timed_step(timings, "YARA"):
            step("YARA", "running signature analysis")
            try:
                yara_findings = shared_run_yara_scan(
                    target_path,
                    ignored_paths=set(excluded_paths),
                    log=log_scanner_event,
                )
                safe_output.write_bounded_json("yara-report.json", yara_findings)
                mark_tool("YARA", "completed")
            except Exception as exc:
                step("YARA", f"report discarded: {exc}", "warn")
                mark_tool("YARA", "failed", detail=str(exc))
    else:
        mark_tool("YARA", "skipped", detail="optional signature analysis disabled")

    if codeql_sarif:
        with timed_step(timings, "CodeQL"):
            step("CodeQL", "importing your SARIF")
            try:
                import_codeql_sarif([Path(path) for path in codeql_sarif], Path(target_path), scan_dir)
                mark_tool("CodeQL", "completed", detail="imported SARIF")
            except (CodeQLScanError, OSError) as exc:
                step("CodeQL", str(exc), "error")
                mark_tool("CodeQL", "failed", detail=str(exc))
    elif preset == "deep":
        with timed_step(timings, "CodeQL"):
            step("CodeQL", "running deep analysis in the offline container")
            try:
                image, suites = operator_runtime_configuration()
                run_codeql_scan_isolated(Path(target_path), scan_dir, image=image, query_suites=suites)
                mark_tool("CodeQL", "completed")
            except (CodeQLScanError, OSError, ResourceLimitError, subprocess.SubprocessError) as exc:
                step("CodeQL", str(exc), "error")
                mark_tool("CodeQL", "failed", detail=str(exc))
    else:
        mark_tool("CodeQL", "skipped", detail="scan preset")

    # Authorization-aware taint analysis runs in every preset: the pre-push hook is the point.
    if not config_bool(taint_section, "enabled", True):
        step("Taint", "skipped (disabled in config)")
        mark_tool("Taint", "skipped", detail="disabled in config")
    elif not source_path.is_dir():
        step("Taint", "skipped (directory targets only)")
        mark_tool("Taint", "skipped", detail="directory targets only")
    else:
        with timed_step(timings, "Taint"):
            step("Taint", "tracing request data and object access")
            try:
                taint_report = _taint_report(
                    Path(target_path), source_path, config, taint_section, configured_excluded_paths,
                    tool_timeout, changed=changed, push_refs=push_refs,
                )
                safe_output.write_text("taint-report.json", taint_json(taint_report))
                limited = taint_report.stats.get("changed_limits", 0)
                if strict and limited:
                    step("Taint", f"analysis limit hit in {limited} changed function(s)", "error")
                    mark_tool("Taint", "failed", detail=f"analysis limit hit in {limited} changed function(s)")
                else:
                    mark_tool("Taint", "completed")
            except Exception as exc:
                step("Taint", f"failed: {exc}", "error")
                mark_tool("Taint", "failed", detail=str(exc))

    # 8. Run Policy Engine
    step("Policy", "evaluating results against the gate")
    html_report = safe_output.file("report.html")
    md_report = safe_output.file("report.md")
    policy_summary = {}
    if _source_snapshot:
        safe_output.write_json("source-descriptor.json", _source_snapshot.descriptor)
        normalize_scan_report_paths(scan_dir, _source_snapshot, safe_output)
    apply_suppressions(
        scan_dir, suppressions, safe_output=safe_output, read_json_fn=read_json, write_json_fn=write_json,
        source_root=source_path, content_root=_source_snapshot.scan_path if _source_snapshot else None,
    )

    def capture_policy_summary(results, final_status, reason, exploitability_score):
        policy_summary.update({
            "policy_status": final_status,
            "reason": reason,
            "exploitability_score": exploitability_score,
            "risk_index": exploitability_score,
            "results": results,
        })
        if not json_output and not quiet:
            print_ascii_report(results, final_status, reason, exploitability_score, base=source_path)
    
    pre_policy_failures = tool_statuses.failures()
    with timed_step(timings, "Policy Engine"):
        policy_exit_code = run_policy_engine(
            scan_dir=scan_dir,
            html_path=html_report,
            md_path=md_report,
            req_path=req_file,
            dependency_manifests=dependency_manifests,
            reporter_callback=capture_policy_summary,
            operational_failures=pre_policy_failures if strict else None,
            tool_states=tool_statuses.states(),
            fail_on_scanner_errors=strict,
            output_root=safe_output,
            taint_block_on=taint_block_on,
        )
    record_timing(timings, "Total", total_start)
    mark_tool("Policy Engine", "completed", return_code=policy_exit_code)

    sarif_path = None
    if sarif:
        if isinstance(sarif, str) and sarif not in {"1", "true", "yes", "on"}:
            candidate = Path(sarif)
            sarif_path = safe_output.file_path(candidate)
        else:
            sarif_path = safe_output.file("aegis.sarif")
        sarif_base = source_path if source_path.is_dir() else source_path.parent
        write_sarif_report(
            sarif_path,
            policy_summary.get("results", []),
            base_path=sarif_base,
            safe_output=safe_output,
        )
        policy_summary["sarif_report"] = str(sarif_path)

    failed_tools = tool_statuses.failures()
    exit_code = policy_exit_code
    policy_summary["operational_failures"] = failed_tools
    if strict and failed_tools:
        exit_code = EXIT_OPERATIONAL_ERROR

    policy_contract = {
        "schema_version": 2,
        "scan_profile_version": SCAN_PROFILE_VERSION,
        "preset": preset,
        "fail_on_severities": sorted(
            severity.strip().upper()
            for severity in str(fail_on or "").split(",")
            if severity.strip()
        ),
        "strict": strict,
        "fast": fast,
        "excluded_paths": sorted(configured_excluded_paths),
        "suppressions": suppressions,
    }
    policy_definition_sha256 = hashlib.sha256(
        canonical_json(policy_contract)
    ).hexdigest()
    if _source_snapshot:
        source_revision = (
            f"sha256:{_source_snapshot.descriptor['files'][0]['sha256']}"
            if _source_snapshot.descriptor["root_kind"] == "file"
            else "local-worktree"
        )
        source_record = _source_snapshot.manifest_source(
            identity=source_path.name,
            revision=source_revision,
            policy_sha256=policy_definition_sha256,
        )
    else:
        source_record = {
            "identity": source_path.name,
            "revision": (
                f"sha256:{hashlib.sha256(source_path.read_bytes()).hexdigest()}"
                if source_path.is_file()
                else "local-worktree"
            ),
        }
    manifest = sign_manifest({
        "schema_version": 3 if _source_snapshot else 2,
        "aegis_version": get_package_version(),
        "target": str(source_path),
        "source": source_record,
        "started_at": started_at,
        "completed_at": utc_timestamp(),
        "strict": strict,
        "fast": fast,
        "preset": preset,
        "scan_profile_version": SCAN_PROFILE_VERSION,
        "policy_exit_code": policy_exit_code,
        "exit_code": exit_code,
        "status": {
            EXIT_ALLOWED: "allowed",
            EXIT_BLOCKED: "blocked",
            EXIT_OPERATIONAL_ERROR: "error",
        }.get(exit_code, "error"),
        "risk_index": policy_summary.get("risk_index", policy_summary.get("exploitability_score", 0.0)),
        "operational_failures": failed_tools,
        "tools": tool_statuses.records,
        "policy_sha256": hashlib.sha256(canonical_json(policy_summary)).hexdigest(),
        "policy_definition_sha256": policy_definition_sha256,
        "artifacts": _cli_evidence_artifacts(scan_dir),
    })
    write_json(scan_dir / "scan-manifest.json", manifest, safe_output=safe_output)
    policy_summary["tools"] = tool_statuses.records

    print(f"\nFull report: {html_report}")
    if not json_output and not quiet:
        print_timing_summary(timings)
    if return_summary:
        return build_scan_summary(source_path, scan_dir, exit_code, policy_summary, timings)
    return exit_code


def _taint_report(scan_path: Path, source_path: Path, config: dict, section: dict, excluded_paths, timeout: int,
                  *, changed: bool, push_refs: str | None):
    assume = section.get("assume") or {}
    if not isinstance(assume, dict):
        raise ValueError("taint.assume must be a mapping.")
    taint_config = TaintConfig(
        exclude_paths=tuple(sorted(p for p in excluded_paths if not Path(p).is_absolute())),
        assume=assume,
        principal_sources=tuple(section.get("principal_sources") or ()),
        deny_statuses=frozenset(int(status) for status in section.get("deny_statuses") or (401, 403, 404)),
        max_file_bytes=int(section.get("max_file_bytes", 1_000_000)),
        max_summary_iterations=int(section.get("max_summary_iterations", 50)),
        timeout_seconds=int(section.get("timeout", timeout)),
    )
    policy = load_policy(get_config_base(config, source_path) / section["policy"]) if section.get("policy") else None
    return analyze_project(
        scan_path,
        taint_config,
        policy=policy,
        changed=incremental.changed_files(source_path, push_refs) if push_refs is not None else None,
        cache_dir=incremental.default_cache_dir(source_path) if changed else None,
    )


AEGIS_HOOK_MARKER = "# Aegis Security Gate Pre-Push Hook"


def install_hook():
    git_dir = Path(".git")
    if not git_dir.exists() or not git_dir.is_dir():
        print("❌ Error: Not a Git repository (no .git directory found).")
        return 1
        
    hook_dir = git_dir / "hooks"
    hook_dir.mkdir(exist_ok=True)
    
    pre_push_path = hook_dir / "pre-push"
    if pre_push_path.exists() and AEGIS_HOOK_MARKER not in pre_push_path.read_text(errors="replace"):
        print("❌ Error: .git/hooks/pre-push already exists and was not installed by Aegis. Remove it first.")
        return 1
    
    hook_content = f"""#!/bin/bash
{AEGIS_HOOK_MARKER}
echo "🛡️ Running Aegis pre-push security scans..."

# Get the directory of the repository
REPO_DIR="$(git rev-parse --show-toplevel)"

# Run Aegis scan; git passes the pushed refs on stdin. --strict: a scanner that
# cannot finish blocks the push instead of letting it through.
aegis scan "$REPO_DIR" --preset quick --changed --push-refs-stdin --strict
RESULT=$?

if [ $RESULT -ne 0 ]; then
  echo "❌ DEPLOYMENT BLOCKED: Aegis security scans failed."
  exit 1
fi

echo "✅ Aegis security scans passed. Proceeding with push."
exit 0
"""
    
    pre_push_path.write_text(hook_content)
    pre_push_path.chmod(0o700)
    print("✅ Aegis Git pre-push hook installed successfully at .git/hooks/pre-push")
    return 0


def uninstall_hook():
    pre_push_path = Path(".git/hooks/pre-push")
    if pre_push_path.exists() and AEGIS_HOOK_MARKER in pre_push_path.read_text(errors="replace"):
        pre_push_path.unlink()
        print("✅ Aegis Git pre-push hook uninstalled successfully.")
    else:
        print("ℹ️ Aegis Git pre-push hook is not currently installed.")
    return 0
