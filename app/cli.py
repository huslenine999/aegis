import argparse
import contextlib
import json
import os
import shutil
import subprocess
import sys
import uuid
import webbrowser
from pathlib import Path

# Re-export scanner primitives for existing CLI integrations.
from policy_engine import query_osv_vulnerabilities, run_policy_engine
from .scanners import (
    run_yara_scan as shared_run_yara_scan,
)

# Re-export configuration & suppression primitives
from .cli_config import (
    DEFAULT_SCAN_DIR,
    DEFAULT_TOOL_TIMEOUT,
    EXCLUDE_FILES_PATTERN,
    EXIT_ALLOWED,
    EXIT_BLOCKED,
    EXIT_OPERATIONAL_ERROR,
    FAST_MODE_SKIPPED_SCANNERS,
    IGNORED_DIRS,
    LOCAL_ENV_FILE,
    PROJECT_ROOT,
    VALID_SEVERITIES,
    apply_suppressions,
    config_value,
    get_config_base,
    get_config_section,
    is_excluded_path,
    normalize_suppressions,
    occurrence_fingerprint,
    resolve_exclude_paths,
    should_skip_path,
    suppression_matches,
    validate_fail_on,
)

# Re-export output formatting
from .cli_output import (
    format_cell,
    format_duration,
    print_ascii_report,
    print_timing_summary,
)

# Re-export reporting & verification helpers
from .cli_reports import (
    create_demo_target,
    find_report_file,
    hmac_compare_digest,
    open_report_file,
    read_json,
    run_doctor,
    run_report,
    run_verify_evidence,
    utc_timestamp,
    write_json,
    write_sarif_report,
)
from .cli_reports import (
    run_demo as _cli_reports_run_demo,
)

# Re-export runner & execution pipeline
from .cli_runner import (
    _cli_evidence_artifacts,
    _emit_cli_event,
    _execute_scan,
    build_scan_summary,
    execute_scan,
    install_hook,
    log_scanner_event,
    record_timing,
    run_scanner_command,
    set_fail_on_env,
    timed_step,
    uninstall_hook,
)

# Re-export stack management
from . import cli_stack
from .version import get_package_version

__all__ = [
    "DEFAULT_SCAN_DIR",
    "DEFAULT_TOOL_TIMEOUT",
    "EXCLUDE_FILES_PATTERN",
    "EXIT_ALLOWED",
    "EXIT_BLOCKED",
    "EXIT_OPERATIONAL_ERROR",
    "FAST_MODE_SKIPPED_SCANNERS",
    "IGNORED_DIRS",
    "LOCAL_ENV_FILE",
    "PROJECT_ROOT",
    "VALID_SEVERITIES",
    "_cli_evidence_artifacts",
    "_docker_compose_command",
    "_emit_cli_event",
    "_execute_scan",
    "_local_environment_values",
    "_port_is_available",
    "_read_environment_file",
    "_require_local_stack",
    "_wait_for_dashboard",
    "_write_environment_file",
    "apply_suppressions",
    "build_scan_summary",
    "config_value",
    "create_demo_target",
    "execute_scan",
    "find_report_file",
    "format_cell",
    "format_duration",
    "get_config_base",
    "get_config_section",
    "hmac_compare_digest",
    "install_hook",
    "is_excluded_path",
    "log_scanner_event",
    "main",
    "normalize_suppressions",
    "occurrence_fingerprint",
    "open_report_file",
    "print_ascii_report",
    "print_timing_summary",
    "query_osv_vulnerabilities",
    "read_json",
    "record_timing",
    "resolve_exclude_paths",
    "run_backup",
    "run_demo",
    "run_doctor",
    "run_policy_engine",
    "run_report",
    "run_restore",
    "run_scanner_command",
    "run_stack_logs",
    "run_start",
    "run_stop",
    "run_upgrade",
    "run_verify_evidence",
    "set_fail_on_env",
    "shared_run_yara_scan",
    "should_skip_path",
    "suppression_matches",
    "timed_step",
    "uninstall_hook",
    "utc_timestamp",
    "validate_fail_on",
    "write_json",
    "write_sarif_report",
]


def run_demo(*, open_report: bool = False, output_dir: str | None = None) -> int:
    return _cli_reports_run_demo(
        execute_scan_fn=execute_scan,
        open_report=open_report,
        output_dir=output_dir,
    )


def _local_environment_values() -> dict[str, str]:
    return cli_stack.local_environment_values()


def _read_environment_file(path: Path) -> dict[str, str]:
    return cli_stack.read_environment_file(path)


def _write_environment_file(path: Path, values: dict[str, str]) -> None:
    cli_stack.write_environment_file(path, values)


def _docker_compose_command(env_file: Path, *arguments: str) -> list[str]:
    return cli_stack.docker_compose_command(PROJECT_ROOT, env_file, *arguments)


def _port_is_available(port: int) -> bool:
    return cli_stack.port_is_available(port)


def _wait_for_dashboard(url: str, timeout: int = 180) -> bool:
    return cli_stack.wait_for_dashboard(url, timeout)


def run_start(*, no_open: bool = False, foreground: bool = False, regenerate_secrets: bool = False) -> int:
    return cli_stack.run_start(
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
        webbrowser_module=webbrowser,
        no_open=no_open,
        foreground=foreground,
        regenerate_secrets=regenerate_secrets,
        is_port_available=_port_is_available,
        wait_for_ready=_wait_for_dashboard,
    )


def _require_local_stack() -> bool:
    return cli_stack.require_local_stack(local_env_file=LOCAL_ENV_FILE, shutil_module=shutil)


def run_stop() -> int:
    return cli_stack.run_stop(
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
    )


def run_stack_logs(*, follow: bool = False) -> int:
    return cli_stack.run_stack_logs(
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
        follow=follow,
    )


def run_upgrade(*, no_start: bool = False) -> int:
    return cli_stack.run_upgrade(
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
        webbrowser_module=webbrowser,
        run_start_callback=run_start,
        no_start=no_start,
    )


def run_backup(output: str | None = None, public_key: str | None = None) -> int:
    return cli_stack.run_backup(
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
        package_version=get_package_version(),
        output=output,
        public_key=public_key,
    )


def run_restore(
    archive_path: str,
    *,
    confirmed: bool = False,
    public_key: str | None = None,
    allow_evidence_failures: bool = False,
) -> int:
    return cli_stack.run_restore(
        archive_path,
        project_root=PROJECT_ROOT,
        local_env_file=LOCAL_ENV_FILE,
        subprocess_module=subprocess,
        shutil_module=shutil,
        confirmed=confirmed,
        public_key=public_key,
        allow_evidence_failures=allow_evidence_failures,
    )


def _run_taint(args) -> int:
    from .taint import TaintConfig, analyze_project
    from .taint.fuse import emit_target_cases, export_fused, fuse
    from .taint.policy import check_cases, infer_policy, load_policy
    from .taint.report import explain, to_dict, to_json, to_sarif, to_text

    try:
        if args.taint_command == "explain":
            print(explain(json.loads(Path(args.report).read_text()), args.fingerprint), end="")
            return EXIT_ALLOWED
        if args.taint_command == "fuse":
            fused = fuse(json.loads(Path(args.static).read_text()), json.loads(Path(args.dynamic).read_text()))
            exit_code, manifest = export_fused(fused, args.output)
            print(", ".join(f"{verdict} {count}" for verdict, count in fused["counts"].items()))
            print(f"Signed evidence: {manifest}")
            return exit_code
        if args.taint_command == "policy" and args.policy_command == "infer":
            Path(args.output).write_text(infer_policy(Path(args.path)))
            print(f"Draft policy written to {args.output} (approved_by: null; review before use)")
            return EXIT_ALLOWED
        if args.taint_command == "policy":
            cases = json.loads(Path(args.cases).read_text())["cases"]
            mismatches = check_cases(load_policy(Path(args.policy)), cases, seed=args.seed)
            print("\n".join(mismatches) or f"policy agrees with {len(cases)}/{len(cases)} cases")
            return EXIT_BLOCKED if mismatches else EXIT_ALLOWED
        assume: dict[str, object] = {}
        for item in args.assume:
            key, sep, raw = item.partition("=")
            if not sep or not key:
                raise ValueError(f"--assume needs KEY=VALUE, got {item!r}")
            try:
                assume[key] = json.loads(raw)
            except json.JSONDecodeError:
                assume[key] = raw
        policy = load_policy(Path(args.policy)) if args.policy else None
        ablate = frozenset(filter(None, args.ablate.split(",")))
        report = analyze_project(Path(args.path), TaintConfig(assume=assume), policy=policy, ablate=ablate)
        if args.output:
            Path(args.output).mkdir(parents=True, exist_ok=True)
            (Path(args.output) / "taint-report.json").write_text(to_json(report))
        if args.sarif:
            Path(args.sarif).write_text(json.dumps(to_sarif(report), indent=2, sort_keys=True) + "\n")
        if args.emit_target_cases:
            if policy is None:
                raise ValueError("--emit-target-cases needs --policy with a fixtures block")
            target = emit_target_cases(to_dict(report), policy)
            if target is None:
                print("No authorization suspects: no target cases written.", file=sys.stderr)
            else:
                Path(args.emit_target_cases).write_text(json.dumps(target, indent=2) + "\n")
                print(f"{len(target['cases'])} target case(s) written to {args.emit_target_cases} (reviewed: false)",
                      file=sys.stderr)
        print(to_json(report) if args.json else to_text(report), end="")
    except (ValueError, OSError, KeyError) as exc:
        print(f"Aegis taint error: {exc}", file=sys.stderr)
        return EXIT_OPERATIONAL_ERROR
    return EXIT_BLOCKED if any(f.confidence == "HIGH" for f in report.findings) else EXIT_ALLOWED


def main():
    parser = argparse.ArgumentParser(description="Aegis DevSecOps Console CLI Scanner")
    subparsers = parser.add_subparsers(dest="command")

    scan_parser = subparsers.add_parser("scan", help="Run in-process security audit scan")
    scan_parser.add_argument("path", nargs="?", default=".", help="Target path to scan (defaults to current directory)")
    scan_parser.add_argument("--no-docker", action="store_true", help="Removed option; use --preset quick")
    scan_parser.add_argument("--preset", choices=("quick", "standard", "deep"), help="Scan profile (default: standard)")
    scan_parser.add_argument("--yara", action="store_true", help="Run optional YARA signature analysis")
    scan_parser.add_argument(
        "--codeql-sarif", action="append", metavar="FILE",
        help="Gate on CodeQL SARIF from your own run (for example GitHub code scanning) instead of running CodeQL; "
             "repeat once per language",
    )
    scan_parser.add_argument("--timeout", type=int, default=None, help="Per-tool timeout in seconds")
    scan_parser.add_argument("--output", help="Directory for generated scan reports")
    scan_parser.add_argument("--json", action="store_true", help="Print machine-readable JSON summary to stdout")
    scan_parser.add_argument("--quiet", action="store_true", help="Suppress scan progress output")
    scan_parser.add_argument("--fail-on", help="Comma-separated severities that should block, e.g. high,critical")
    scan_parser.add_argument(
        "--config",
        help="Explicit operator-selected trusted aegis.yml config file",
    )
    scan_parser.add_argument("--sarif", nargs="?", const="aegis.sarif", help="Write SARIF output, optionally to the given filename")
    scan_parser.add_argument(
        "--strict",
        action="store_true",
        default=None,
        help="Fail with exit code 2 when a requested scanner cannot complete reliably",
    )
    scan_parser.add_argument("--no-strict", dest="strict", action="store_false", help="Opt out of a configured strict mode")
    scan_parser.add_argument("--changed", action="store_true", help="Reuse cached taint summaries of unchanged code")
    scan_parser.add_argument(
        "--push-refs-stdin", action="store_true",
        help="Read git pre-push refs from stdin; an analysis limit in a pushed file is an error under --strict",
    )
    scan_parser.add_argument(
        "--fast",
        action="store_true",
        help=f"Run a quicker local scan by skipping {FAST_MODE_SKIPPED_SCANNERS}",
    )

    subparsers.add_parser("install-hook", help="Install Aegis Git pre-push hook")
    subparsers.add_parser("uninstall-hook", help="Uninstall Aegis Git pre-push hook")
    start_parser = subparsers.add_parser("start", help="Start the complete local Aegis stack")
    start_parser.add_argument("--no-open", action="store_true", help="Do not open the setup page")
    start_parser.add_argument("--foreground", action="store_true", help="Run Compose in the foreground")
    start_parser.add_argument(
        "--regenerate-secrets",
        action="store_true",
        help="Replace the local environment file (intended for a fresh installation)",
    )
    subparsers.add_parser("stop", help="Stop the local Aegis stack without deleting data")
    logs_parser = subparsers.add_parser("logs", help="Show local stack logs")
    logs_parser.add_argument("--follow", action="store_true", help="Continue streaming logs")
    upgrade_parser = subparsers.add_parser("upgrade", help="Upgrade Aegis and rebuild the local stack")
    upgrade_parser.add_argument("--no-start", action="store_true", help="Upgrade without restarting")
    backup_parser = subparsers.add_parser("backup", help="Back up PostgreSQL and generated reports")
    backup_parser.add_argument("--output", help="Backup zip path")
    backup_parser.add_argument("--public-key", help="Evidence public key (default: derived from the local stack)")
    restore_parser = subparsers.add_parser("restore", help="Restore a backup archive")
    restore_parser.add_argument("archive", help="Backup zip path")
    restore_parser.add_argument("--yes", action="store_true", help="Confirm replacement of current state")
    restore_parser.add_argument("--public-key", help="Pinned evidence public key (default: derived from the local stack)")
    restore_parser.add_argument(
        "--allow-evidence-failures", action="store_true",
        help="Restore even if signed evidence in the backup fails verification",
    )
    evidence_parser = subparsers.add_parser(
        "verify-evidence", help="Verify a signed scan manifest and its artifacts"
    )
    evidence_parser.add_argument("manifest", help="Path to scan-manifest.json")
    evidence_parser.add_argument(
        "--public-key",
        help="Pinned URL-safe base64 Ed25519 public key (recommended)",
    )
    evidence_parser.add_argument(
        "--trust-embedded-key",
        action="store_true",
        help="Trust the manifest's embedded key (local integrity check only)",
    )
    doctor_parser = subparsers.add_parser("doctor", help="Check local scanner dependencies")
    doctor_parser.add_argument("--json", action="store_true", help="Print doctor output as JSON")
    report_parser = subparsers.add_parser("report", help="Show or open the latest Aegis scan report")
    report_parser.add_argument("--dir", help="Directory containing report.html or report.md")
    report_parser.add_argument("--markdown", action="store_true", help="Use report.md instead of report.html")
    report_parser.add_argument("--open", action="store_true", help="Open the report with the system default app")
    report_parser.add_argument("--path", action="store_true", help="Print only the report path")
    demo_parser = subparsers.add_parser("demo", help="Create a tiny sample app, scan it, and print the report path")
    demo_parser.add_argument("--output", help="Directory for generated demo reports")
    demo_parser.add_argument("--open", action="store_true", help="Open the generated HTML report")
    bac_parser = subparsers.add_parser("bac", help="Run isolated broken-access-control research experiments")
    bac_commands = bac_parser.add_subparsers(dest="bac_command", required=True)
    bac_run = bac_commands.add_parser("run", help="Test the owned temporary loopback BAC lab")
    bac_run.add_argument("--mode", choices=("fixed", "vulnerable"), required=True, help="Explicit synthetic lab variant")
    bac_benchmark = bac_commands.add_parser("benchmark", help="Evaluate paired fixed/vulnerable lab trials")
    bac_freeze = bac_commands.add_parser("freeze", help="Sign a local study definition without running the lab")
    bac_verify = bac_commands.add_parser("verify", help="Check a reviewed numeric-loopback API against its permission target file")
    bac_verify.add_argument("--target", required=True, help="Reviewed JSON target file (schema_version 2)")
    bac_verify.add_argument("--allow-writes", action="store_true", help="Run state-changing cases; the target must be disposable")
    bac_verify.add_argument("--output", help="Output directory (new or empty)")
    bac_verify.add_argument("--json", action="store_true", help="Print the complete machine-readable research report")
    for command in (bac_benchmark, bac_freeze):
        command.add_argument("--repeats", type=int, default=3, help="Paired repeats (1–20; repeated trials are not independent cases)")
    bac_benchmark.add_argument("--protocol", help="Signed study-protocol.json; refuse input/software drift before starting")
    for command in (bac_run, bac_benchmark, bac_freeze):
        command.add_argument("--matrix", help="Operator-selected JSON permission matrix (default: bundled synthetic corpus)")
        command.add_argument("--split", choices=("development", "evaluation", "all"), default="all" if command is bac_run else "evaluation")
        command.add_argument("--output", help="Output directory (run/freeze: new/empty; benchmark: parent for a unique experiment)")
        command.add_argument("--json", action="store_true", help="Print the complete machine-readable research report")
    taint_parser = subparsers.add_parser("taint", help="Static taint analysis of Python web code")
    taint_commands = taint_parser.add_subparsers(dest="taint_command", required=True)
    taint_scan = taint_commands.add_parser("scan", help="Find request data reaching injection sinks")
    taint_scan.add_argument("path", help="Project directory (parsed only, never imported)")
    taint_scan.add_argument("--assume", action="append", default=[], metavar="KEY=VALUE", help="Constant to fold, e.g. app.vuln=1")
    taint_scan.add_argument("--policy", help="Intent policy (aegis-authz.yml) for authorization analysis")
    taint_scan.add_argument("--ablate", default="", metavar="LEVERS",
                            help="Evaluation only: comma list of kinds,guards,dnf,interproc,assume to switch off")
    taint_scan.add_argument("--json", action="store_true", help="Print taint-report.json to stdout")
    taint_scan.add_argument("--sarif", help="Write SARIF 2.1.0 with codeFlows to this file")
    taint_scan.add_argument("--output", help="Directory for taint-report.json")
    taint_scan.add_argument("--emit-target-cases", metavar="FILE",
                            help="Write a `bac verify` target (reviewed: false) for every authorization suspect")
    taint_fuse = taint_commands.add_parser("fuse", help="Fuse static findings with a `bac verify` report (signed)")
    taint_fuse.add_argument("--static", required=True, help="taint-report.json")
    taint_fuse.add_argument("--dynamic", required=True, help="bac verify report.json")
    taint_fuse.add_argument("--output", required=True, help="New or empty directory for taint-fused.json")
    taint_explain = taint_commands.add_parser("explain", help="Show the flow of one finding")
    taint_explain.add_argument("fingerprint", help="Fingerprint or unique prefix")
    taint_explain.add_argument("--report", default="taint-report.json", help="taint-report.json to read")
    taint_policy = taint_commands.add_parser("policy", help="Intent policy tools")
    policy_commands = taint_policy.add_subparsers(dest="policy_command", required=True)
    policy_check = policy_commands.add_parser("check", help="Compare a policy with a case list's expected decisions")
    policy_check.add_argument("--policy", required=True, help="aegis-authz.yml")
    policy_check.add_argument("--cases", required=True, help="Case list, e.g. rules/bac-matrix-v2.json")
    policy_check.add_argument("--seed", default="lab", help="Fixture ownership the cases refer to (lab)")
    policy_infer = policy_commands.add_parser("infer", help="Draft a policy from routes and ORM models")
    policy_infer.add_argument("path", help="Project directory (parsed only, never imported)")
    policy_infer.add_argument("--output", required=True, help="Draft aegis-authz.yml to write")
    subparsers.add_parser("version", help="Print Aegis version")

    args = parser.parse_args()

    if args.command == "scan":
        push_refs = sys.stdin.read() if args.push_refs_stdin else None
        try:
            if args.json or args.quiet:
                sink = sys.stderr if args.json else open(os.devnull, "w")
                try:
                    with contextlib.redirect_stdout(sink):
                        summary = execute_scan(
                            args.path,
                            use_docker=not args.no_docker,
                            preset=args.preset,
                            enable_yara=args.yara,
                            tool_timeout=args.timeout,
                            output_dir=args.output,
                            json_output=args.json,
                            quiet=args.quiet,
                            fail_on=args.fail_on,
                            fast=args.fast,
                            config_path=args.config,
                            sarif=args.sarif,
                            strict=args.strict,
                            codeql_sarif=args.codeql_sarif,
                            changed=args.changed,
                            push_refs=push_refs,
                            return_summary=True,
                        )
                finally:
                    if not args.json:
                        sink.close()
                if args.json:
                    print(json.dumps(summary, indent=2))
                return summary.get("exit_code", EXIT_OPERATIONAL_ERROR)
            return execute_scan(
                args.path,
                use_docker=not args.no_docker,
                preset=args.preset,
                enable_yara=args.yara,
                tool_timeout=args.timeout,
                output_dir=args.output,
                fail_on=args.fail_on,
                fast=args.fast,
                config_path=args.config,
                sarif=args.sarif,
                strict=args.strict,
                codeql_sarif=args.codeql_sarif,
                changed=args.changed,
                push_refs=push_refs,
            )
        except Exception as exc:
            error_summary = {
                "target": str(Path(args.path).expanduser().resolve()),
                "status": "error",
                "exit_code": EXIT_OPERATIONAL_ERROR,
                "error": str(exc),
            }
            if args.json:
                print(json.dumps(error_summary, indent=2))
            else:
                print(f"Aegis operational error: {exc}", file=sys.stderr)
            return EXIT_OPERATIONAL_ERROR
    elif args.command == "install-hook":
        return install_hook()
    elif args.command == "uninstall-hook":
        return uninstall_hook()
    elif args.command == "start":
        return run_start(
            no_open=args.no_open,
            foreground=args.foreground,
            regenerate_secrets=args.regenerate_secrets,
        )
    elif args.command == "stop":
        return run_stop()
    elif args.command == "logs":
        return run_stack_logs(follow=args.follow)
    elif args.command == "upgrade":
        return run_upgrade(no_start=args.no_start)
    elif args.command == "backup":
        return run_backup(args.output, public_key=args.public_key)
    elif args.command == "restore":
        return run_restore(
            args.archive,
            confirmed=args.yes,
            public_key=args.public_key,
            allow_evidence_failures=args.allow_evidence_failures,
        )
    elif args.command == "verify-evidence":
        return run_verify_evidence(
            args.manifest,
            args.public_key,
            trust_embedded_key=args.trust_embedded_key,
        )
    elif args.command == "doctor":
        return run_doctor(json_output=args.json)
    elif args.command == "report":
        return run_report(
            report_dir=args.dir,
            markdown=args.markdown,
            open_report=args.open,
            path_only=args.path,
        )
    elif args.command == "demo":
        return run_demo(open_report=args.open, output_dir=args.output)
    elif args.command == "bac":
        from .bac import load_matrix, run_research
        from .bac_benchmark import run_benchmark
        from .bac_reports import freeze_protocol
        from .bac_target import load_target, run_target

        try:
            if args.bac_command == "verify":
                output = args.output or str(Path.cwd() / ".aegis" / "bac-verify" / uuid.uuid4().hex)
                result = run_target(target=load_target(args.target), allow_writes=args.allow_writes, output_dir=output)
            elif args.bac_command == "run":
                output = args.output or str(Path.cwd() / ".aegis" / "bac-runs" / uuid.uuid4().hex)
                result = run_research(mode=args.mode, matrix=load_matrix(args.matrix), split=args.split, output_dir=output)
            elif args.bac_command == "freeze":
                output = args.output or str(Path.cwd() / ".aegis" / "bac-protocols" / uuid.uuid4().hex)
                result = freeze_protocol(matrix=load_matrix(args.matrix), split=args.split, repeats=args.repeats, output_dir=output)
            else:
                output = args.output or str(Path.cwd() / ".aegis" / "bac-benchmarks")
                result = run_benchmark(matrix=load_matrix(args.matrix), split=args.split, repeats=args.repeats, output_dir=output,
                                       **({"protocol": args.protocol} if args.protocol is not None else {}))
        except (ValueError, OSError, RuntimeError) as exc:
            result = {"status": "error", "exit_code": EXIT_OPERATIONAL_ERROR, "error": str(exc)}
        if args.json:
            print(json.dumps(result, indent=2))
        elif result.get("error"):
            print(f"Aegis BAC operational error: {result['error']}", file=sys.stderr)
        else:
            print(f"Aegis BAC {args.bac_command}: {result['status']}")
            label = "Signed protocol" if args.bac_command == "freeze" else "Signed evidence"
            print(f"{label}: {result['manifest_path']}")
        return result.get("exit_code", EXIT_OPERATIONAL_ERROR)
    elif args.command == "taint":
        return _run_taint(args)
    elif args.command == "version":
        print(get_package_version())
        return 0
    else:
        parser.print_help()
        return 1


if __name__ == "__main__":
    sys.exit(main())
