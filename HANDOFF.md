# Aegis — Engineering Handoff

Date: 2026-12-03
Branch: `taint-engine` (worktree `../aegis-taint`), from `main` @ `ea83a7f`. Version 2.6.0 (tagged as `v2.6.0`; see `CHANGELOG.md`). MIT.
Author: Khuslen Gan-Ochir.

## What Aegis is

Private, explainable release-security gates for small engineering teams. One
workflow: scan a repository → evaluate against a versioned policy → allow /
block / error decision with an explanation → durable findings with owners and
due dates → Ed25519-signed evidence manifests verifiable offline.

Ships three ways:

1. CLI (`aegis scan . --strict`) — exit codes 0=allow, 1=blocked, 2=error
2. GitHub Action (`action.yml`) — fail-closed PR gate, installs from
   `requirements.txt` (hash-pinned `uv export`)
3. Self-hosted workbench — FastAPI dashboard + PostgreSQL + Redis/RQ workers +
   notifier + evidence signer + GitHub credential broker + Caddy
   (`docker-compose.yml`; each service has its own PostgreSQL login)

Scanners: Ruff, Semgrep (Aegis rules for Python, JS/TS, Go, Java), OSV
prioritized with CISA KEV and EPSS, secret detection, optional YARA. Deep scans add
an offline, pinned CodeQL container on a dedicated worker (`make codeql-setup`).
Checkov, Safety, ClamAV, Trivy, and the custom DAST probes were retired; see
`docs/SCANNER_MIGRATION_PLAN.md`.

The repository also hosts a Broken Access Control (BAC) research lab
(`aegis bac ...`) used for the bachelor's thesis. Research material lives in
`docs/research/`.

## Repository map

```
app/
  main.py              App factory
  web_common.py        Shared web state: access-control deps, templates, JSON body parsing
  routes/              Domain routers (auth, projects, github, admin, artifacts, scan)
  cli.py               CLI facade; cli_config.py, cli_reports.py, cli_runner.py, cli_stack.py
  scan_engine.py       Shared job payload, event sinks, semgrep/exclude helpers
  worker.py            RQ scan pipeline (sandbox -> scanners -> policy -> evidence)
  codeql_scanner.py    Deep-scan CodeQL runner
  findings.py          Finding normalization, durable fingerprints, lifecycle
  finding_queries.py   Filtered, tenant-scoped finding queries
  database.py          Raw-SQL adapter over SQLite (dev) / PostgreSQL (prod), migrations
  bac*.py              BAC research lab, imports, benchmark, reports
policy_engine.py       Standalone verdict engine; fail-closed decision at
                       evaluate_policy_results() (importable without package context)
rules/                 Semgrep YAML + YARA signature packs
tests/                 Unit, integration (Compose lifecycle), BAC, Playwright e2e
docs/                  Operations, security, and deployment documentation
docs/research/         Thesis outline, team guide, BAC protocol, capstone review
```

## Current verification status (2026-12-03, `taint-engine` @ P4)

```
pytest:      1367 passed, 20 skipped (opt-in or root-only)
             includes Hypothesis fuzz tests and a 500-request API monkey test
PostgreSQL:  the full suite passes with AEGIS_TEST_POSTGRES_URL on PostgreSQL 16
             (Linux x86_64), including per-service login checks
e2e:         35 passed (Playwright, Chromium; also 35 with AEGIS_E2E_DEEP=1)
coverage:    93.0% over the gated modules
ruff:        clean
mypy:        clean (configured modules)
```

Deeper fuzzing: `AEGIS_FUZZ_EXAMPLES=5000 pytest tests/test_fuzz_inputs.py` and
`AEGIS_MONKEY_REQUESTS=20000 pytest tests/test_api_monkey.py` (add
`AEGIS_TEST_POSTGRES_URL` for an empty PostgreSQL database).

Run everything: `make verify` (adds e2e; needs `npm ci` + `npx playwright install chromium` once). Quick loop: `make verify-fast`.

## Open work

0. **Authorization-aware taint engine (thesis, due 2026-12-11).** Plan:
   `docs/research/TAINT_ENGINE_PLAN.md` — run one phase per session with the
   §0.4 prompt; each phase ends at its §14 acceptance criteria. State:
   - **P0 done** (`208a7ae`, tag `taint-protocol-v1`, both local, not pushed).
     `bac-phase0-target-runner` fast-forwarded in (`aegis bac verify --target`
     now on this branch); its 4 mypy errors fixed. `app/taint/` holds
     docstring-only skeletons; `aegis.yml` `taint.enabled: false`.
   - **P1 done** (`taint(p1):` commit): loader, CFG, dominance, consts
     (assumption pruning), callgraph (closures, imports, MRO, partial,
     decorators, `Depends`, SCCs) and Flask / FastAPI / connexion route
     discovery. `tests/taint/` runs the real-repo goldens and survival tests only
     with `AEGIS_TAINT_REPOS=<dir>` holding the pinned checkouts of
     `benchmarks/repositories-v1.json` (otherwise skipped).
   - **P2 done** (`taint(p2):` commit): USER-kind engine with guard sanitizers,
     summaries over SCCs, models in `rules/taint/models/*.yml`, JSON / text / SARIF
     codeFlows (`app/taint/report.py`), `aegis taint scan` / `explain`. 60 injection
     fixtures in `tests/taint/fixtures/injection/` (sink lines marked `# expect:`).
     Open: OWASP dev-split run waits for Stream B's harness.
   - **P3 done** (`taint(p3):` commit): principal sources, DNF guards, authz labels
     (UNBOUND / AUTHN_ONLY / LATE / OPAQUE; BOLA + BFLA + BOPLA `otherwise_fields`), fetches for
     dict stores / SQLAlchemy / DB-API, `rules/taint/policies/bac-lab.authz.yml`,
     `aegis taint scan --policy`, `aegis taint policy check`. Lab 18/18. The lab policy has
     `approved_by: null` until a team member approves it (findings stay MEDIUM).
   - **P4 done** (`taint(p4):` commit): 3-deep and recursion fixtures, `Taint` in every
     `aegis scan` preset (`analyze_taint`, `taint.block_on`, suppressions, SARIF `codeFlows`,
     flow in `report.md` / `report.html`, `taint-report.json` signed), `scan --changed
     --push-refs-stdin --no-strict`, strict pre-push hook, SCC summary cache outside the repo
     (`app/taint/incremental.py`; Hypothesis `incremental == full`). `aegis.yml` now has
     `scan.strict: true`; `taint.enabled` was `false` until the pre-freeze guard fix.
   - **P5 done** (`taint(p5):` commit): aiohttp and Django / DRF routes (urls, CBVs, routers,
     `@action`), synthetic generic-view handlers, DRF permissions, Django ORM fetches, placeholder-aware
     raw-SQL scoping, `aegis taint policy infer`. Engine survives pygoat / dvpwa (no labels read).
     Pinned checkouts for `AEGIS_TAINT_REPOS` now live in `~/.cache/aegis-taint-repos`.
   - **P6 done** (`taint(p6):` commit): owner-view diff with volatile calibration, generic `effect` probes, denied-body
     leak check in `aegis bac verify`; `aegis taint scan --emit-target-cases` (policy `fixtures:`), `aegis taint fuse`
     (signed `taint-fused.json`, same Taint gate). Lab: every vulnerable suspect PROVEN, fixed none.
     `scripts/vampi_setup.sh` + `benchmarks/taint/targets/vampi-v1.json` (`reviewed: false`, team must review);
     VAmPI smoke ran end to end, no verdict recorded.
   - **Next: Checkpoint B / FREEZE** (tag `taint-freeze-v1`), then P7 held-out runs.
   - **Stream B** (eval harness, branch `taint-eval`): B0–B1 done and merged (`aaef3ab`,
     merge `07014ac`): OWASP Benchmark Python pinned, split hash in `TAINT_DECISIONS.md`,
     `scripts/run_taint_benchmark.py`, baselines, stats. Open: B2 truth labels, B3
     advisories, B4 dry run.
   - **Pre-freeze fixes** (`taint(pre-freeze):` commit): PEP 758 parse, `MAP.get` / `not in MAP`
     allowlist guards, REL bound to the sink's object. `aegis.yml` `taint.enabled: true` (the
     `app/resource_budgets.py` false positive is gone; Taint passes the self-scan).
   - Team should review `docs/research/TAINT_PROTOCOL.md` before pushing the
     protocol tag (re-tag is cheap while local).
   - Deviations go in `docs/research/TAINT_DECISIONS.md`.
   - `main` checkout has unrelated uncommitted edits (21 files, incl.
     `app/findings.py`, `policy_engine.py`, `app/cli_runner.py`, which P4
     touches); commit or rebase them before P4 to avoid conflicts.
1. **Thesis evaluation.** Confirm the reframed question (black-box methods vs.
   instrumented oracle) with the professor, freeze, run the final BAC
   evaluation, and fill the `RESULTS_PENDING` / `CONCLUSION_PENDING` markers in
   `docs/research/THESIS_OUTLINE.md`. The generic loopback target runner is on
   `taint-engine`; VAmPI targets come in taint P6 (plan §11).
   Training runs and passing tests are not final results.
2. **Drop the semgrep-bound dependency suppressions.** Both CI pins point at
   reviewed commit `bcca71d` (2026-10-28). `certifi` is upgraded. `mcp` 1.29.0
   (GHSA-84m7-p3x7-pcfv, GHSA-5h93-6whr-6q8j, GHSA-rwrf-2pqf-9j8j,
   GHSA-w4fh-qvv9-3v23) and `opentelemetry-api` 1.37.0 (GHSA-xcq7-p3pf-p88h)
   are suppressed in `aegis.yml` (`AEGIS-RISK-017` to `-021`, expiring
   2027-01-27) because semgrep pins both, even in 1.182.1. When a semgrep
   release allows `mcp>=1.30` and a fixed OpenTelemetry, upgrade and delete the
   entries. After any later pin change, update both SHAs and
   `tests/test_action.py` (`docs/RELEASE_CHECKLIST.md` step 12).
3. **First PyPI release.** `v2.5.0` is tagged locally. Register the PyPI
   Trusted Publisher (see `docs/RELEASE_CHECKLIST.md`), push `main` and the
   tag, and confirm `pipx install aegis-security-console` works.
4. **Deep-scan assurance.** On 2026-10-26 (Docker 29.9.2, Mac, image rebuilt
   as `aegis-codeql@sha256:cdb756b8…`) the Deep browser flow passed (35/35,
   twice), the isolation probes
   (`AEGIS_CODEQL_ISOLATION=1 pytest tests/integration/test_codeql_isolation.py`)
   passed, and `pilot_readiness.py --docker-smoke` passed, including backup,
   restore and restart. Re-run after image, engine, or launch-flag changes. The fresh v2 corpus
   and a pinned real-repository inventory are in `benchmarks/results/`. The
   remaining work is a second-reviewer triage and labels for the training
   labs.
5. **Per-job OS sandbox (F06).** Ruff, Semgrep and detect-secrets now run in an
   offline scanner container when `AEGIS_SANDBOX_SCANNERS=true` and
   `AEGIS_SCANNER_IMAGE` is set (`make scanner-setup`;
   `docs/research/SCANNER_SANDBOX_DESIGN.md`). Isolation probes:
   `AEGIS_SCANNER_ISOLATION=1 pytest tests/integration/test_scanner_isolation.py`
   (passed 2026-10-28, Docker 29.9.2, Mac). Open: only the Deep worker and CLI
   have the Docker socket, so standard Compose scans stay unsandboxed; the
   supervisor is still privileged; no gVisor/seccomp; record the image digest
   per tool; re-run the browser/Compose flow with the flag on.
6. **Large modules.** `app/database.py` and `app/worker.py` are the next split
   candidates if merge conflicts become a problem.
7. **Held-out v3 done (2026-10-28).** Semgrep caught 13/14 with 0 false alarms,
   CodeQL 9/14 (misses all Starlette), combined 14/14. The Semgrep miss (Koa open
   redirect) is closed by a `ctx` source added after the run, covered by a
   fixture and 14/14 on v3 as a regression check only. v3 is a regression set;
   measure Koa recall and further rule changes on a new corpus. See
   `benchmarks/results/README.md`.

## Environment gotchas

- macOS/zsh; Makefile recipes use `/bin/sh` (no process substitution).
- `uv` may be missing from PATH. Workaround: a shim that drops `run`, sets
  `PYTHONPATH` to the worktree and execs `../aegis/.venv/bin/<cmd>`, then
  `make verify-fast UV=<shim>`. The shared `.venv` is an editable install of
  the main checkout, so `PYTHONPATH` must point at the worktree.
- `uv export` writes its own output path into the file header — never byte-compare two exports from different paths (see `lock-check` for the normalized header filter).
- Dynamic mock patching on `app.cli`: submodules look up attributes via `sys.modules.get("app.cli")` during scan execution so `unittest.mock.patch("app.cli.<func>")` takes effect.
