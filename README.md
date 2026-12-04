# Aegis

Private, explainable security gates for small engineering teams.

Aegis scans source code, dependencies, and secrets, and follows request data
through Python web handlers with its own authorization-aware taint engine. It
turns the results into an allow, block, or operational-error decision, signs
the evidence, and keeps it in a self-hosted project workspace.

Use it as:

- a local command-line scanner and Git pre-push gate;
- a pull-request security gate;
- or a self-hosted workbench for findings, policy, evidence, and remediation.

> [!IMPORTANT]
> Aegis is ready for local evaluation. Controlled single-customer pilots require
> an operator to provision secrets, backups, and monitoring and complete the
> validation described below. Deep scans require a separately provisioned
> CodeQL runtime. This release is not a public shared multi-tenant service.

## Why Aegis?

Many small teams want a dependable release-security check without sending
private source code to another hosted platform or assembling five unrelated
scanner reports by hand.

Aegis provides one workflow:

1. scan an approved repository;
2. evaluate it against an explicit policy version;
3. explain why the release passed, was blocked, or could not be evaluated;
4. track findings until they are fixed or formally accepted;
5. export signed evidence that can be verified independently.

## Choose your path

| Goal | Start here | Requirements |
| --- | --- | --- |
| Try the scanner | [CLI evaluation](#cli-evaluation) | Python 3.11–3.13 |
| Run the complete workbench locally | [Local workbench](#local-workbench) | Source checkout, Docker, Compose v2 |
| Gate a repository in CI | [GitHub Action](#github-action) | A GitHub workflow |
| Operate an internal pilot | [Production pilot](#production-pilot) | DNS, TLS, PostgreSQL, Redis, workers, backups |

## CLI evaluation

Install a published Aegis release in an isolated environment:

```bash
pipx install aegis-security-console
```

Aegis needs Python 3.11–3.13 (`yara-python` has no wheels for newer versions).
If pipx defaults to a newer Python, add `--python python3.13`.

For Standard scans with Semgrep included, install the scanner extra:

```bash
pipx install "aegis-security-console[scanner]"
```

Check the available scanner dependencies, then run the built-in demonstration:

```bash
aegis doctor
aegis demo --open
```

The demo creates a tiny intentionally vulnerable application. A blocked verdict
is expected.

Scan your own repository:

```bash
cd your-project
aegis scan . --fast
```

For a release or CI gate, use strict mode so missing scanner evidence is never
treated as a clean result:

```bash
aegis scan . \
  --strict \
  --fail-on medium,high,critical \
  --output .aegis/reports \
  --sarif .aegis/reports/aegis.sarif
```

Exit codes are stable and intended for automation:

| Code | Decision |
| ---: | --- |
| `0` | Allowed by policy |
| `1` | Blocked by security findings |
| `2` | Scanner, configuration, or operational failure |

Other useful commands:

```bash
aegis scan . --preset quick     # Ruff security rules, detect-secrets, taint engine
aegis scan . --yara            # Optional YARA signature analysis
aegis scan . --json --quiet     # Machine-readable result
aegis report --open             # Open the latest HTML report
aegis install-hook              # Add a Git pre-push gate
aegis taint scan .              # Taint engine only (Python web code)
aegis verify-evidence ./scan-manifest.json --public-key YOUR_PINNED_KEY
```

## Local workbench

The full workbench is started from a source checkout because the scanner-only
Python package does not include the Compose topology and deployment
configuration.

```bash
git clone https://github.com/huslenine999/aegis.git
cd aegis

make setup
source .venv/bin/activate
aegis start
```

`aegis start` checks Docker and local ports, generates owner-only development
secrets in `.env.aegis`, starts the stack, waits for readiness, and opens the
one-time setup wizard at [http://localhost](http://localhost).

To leave the browser closed or inspect startup directly:

```bash
./.venv/bin/aegis start --no-open
./.venv/bin/aegis logs --follow
```

After signing in:

1. open **Projects**;
2. create a project with its GitHub repository or connect GitHub and import one;
3. choose Quick or Standard scanning, or Deep after
   [enabling CodeQL](#enable-deep-codeql-scans);
4. run a scan from **Scan history**, then open its report in the browser;
5. review the policy decision and durable findings, assign owners, and create
   GitHub remediation issues;
6. download the evidence bundle, including its signed manifest, when needed.

A project can be created as a draft without a repository, for example to import
BAC research. Before a source scan, add its GitHub HTTPS URL in **Settings**.
Once bound, the repository cannot be changed; create a new project for another
repository. Local filesystem scans use the CLI.

### Enable Deep CodeQL scans

CodeQL is optional because its bundle is large and its license depends on the
repository being scanned. Review the [GitHub CodeQL availability and terms](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/scan-from-the-command-line/set-up-codeql-cli), then provision the pinned local runtime:

```bash
make codeql-setup
aegis start --no-open
```

The setup command verifies the official CodeQL 2.27.0 bundle checksum, builds a
pinned local image, and enables the dedicated `deep` worker profile. In the
website, open **Projects**, select a project, choose **Deep** under **Project
settings**, save, then use **Run scan** in **Scan history**. Deep supports Python
and JavaScript/TypeScript; a repository with neither language fails explicitly.

Stop the stack without deleting its data:

```bash
./.venv/bin/aegis stop
```

## What the workbench adds

The web application turns one-off scanner output into an operational workflow:

- project workspaces with viewer, operator, and administrator roles;
- immutable policy versions bound to individual scans;
- durable finding fingerprints, occurrences, owners, due dates, and event history;
- expiring accepted-risk and false-positive decisions with required rationale;
- GitHub repository import, pull-request checks, and remediation issues;
- cancellable Redis/RQ jobs with authenticated live progress;
- HTML, Markdown, JSON, SARIF, CycloneDX SBOM, and ZIP evidence exports;
- Ed25519-signed manifests and SHA-256 artifact integrity checks;
- Slack, Teams Workflow, email, and signed webhook notifications;
- local authentication with TOTP MFA, plus optional enterprise OIDC;
- append-only audit-chain verification, metrics, diagnostics, and API tokens;
- local or S3-compatible artifact storage with optional KMS and object lock.

## Scan presets

| Preset | Intended use | Runtime expectation |
| --- | --- | --- |
| **Quick** | Developer feedback and the pre-push hook | Ruff security rules for Python, detect-secrets, and the taint engine |
| **Standard** | Pull requests and branch gates | Quick plus Aegis Semgrep rules (Python, JavaScript/TypeScript, Go, Java) and OSV dependency audit |
| **Deep** | Controlled release audit | Standard plus CodeQL for Python and JavaScript/TypeScript |

Deep scans are unavailable in the default local topology. `make codeql-setup`
provisions the pinned local image and trusted query suites for the optional
Deep worker. An unavailable runtime is an operational error, never a pass.

Teams that already run CodeQL (for example GitHub code scanning) can gate on
that SARIF instead: `aegis scan . --codeql-sarif python.sarif --codeql-sarif
javascript.sarif`. It works with any preset and replaces the CodeQL run. Every
Python and JavaScript/TypeScript language in the target needs a completed
CodeQL run, or the scan is an operational error. Scan the same repository root
and commit that CodeQL analyzed: Aegis checks that paths stay inside the
target, but it cannot tell which commit produced the SARIF. The CodeQL report
records `"isolation": "imported"`.
Test folders (`test/`, `tests/`, `testsuite/`, `*_test.go`) are scanned and
block like any other code. To make a test root non-blocking, add a suppression
with a folder path such as `path: tests/` to the trusted config.

## Scanner coverage

| Area | Implementation |
| --- | --- |
| Python security analysis | Ruff security rules |
| Pattern and taint rules | Semgrep with Aegis-owned rules for Python, JavaScript/TypeScript, Go, and Java |
| Injection and authorization flows | Aegis taint engine for Python web code, judged against an optional intent policy (`aegis-authz.yml`) |
| Dependency vulnerabilities | OSV, prioritized with CISA KEV and FIRST EPSS |
| Secrets | detect-secrets |
| Deeper source analysis | CodeQL in the isolated Deep profile |
| Optional signatures | YARA, only when explicitly enabled |
| Correlation and gating | Versioned severity policy and audited suppressions |

The bundled Semgrep rules cover the high-impact classes for each language:
injection (SQL, OS command, eval), request input reaching file paths, outbound
URLs, or redirects, unescaped HTML sinks, unsafe deserialization, XML external
entities, disabled TLS verification, hard-coded JWT secrets, and weak hashing.
Every rule has labeled vulnerable and safe samples in
`tests/fixtures/semgrep/`, and the test suite fails on any missed or extra
match. They are a focused rule set, not a replacement for a full SAST
ruleset; Deep scans add CodeQL data-flow analysis for Python and
JavaScript/TypeScript. For Python web code, every preset also runs the
[taint engine](#taint-engine).

### Exploit-aware dependency severity

A CVSS score says how bad a vulnerability *could* be. Aegis also checks whether
it is being exploited:

| Evidence | Effect on severity |
| --- | --- |
| The CVE is in the [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog | Raised to **CRITICAL** |
| The [FIRST EPSS](https://www.first.org/epss/) probability of exploitation in the next 30 days is at least 10% | Raised to at least **HIGH** |
| Neither | CVSS-based severity |

Severity is only ever raised, never lowered. Each dependency finding records
the KEV catalog version or EPSS score date it was judged on, and the report
explains why a severity was raised. In strict mode, feed data older than 7 days
is an operational error, so a known-exploited dependency cannot pass because a
feed was unreachable.

Infrastructure, container-image, live-endpoint, and malware detection are
outside the current default scanner coverage. Optional YARA reports signature
matches, not confirmed malware. A finding is a lead for review, not proof of
exploitation.

Requested scanner failures are recorded as operational failures. Use strict mode
for any release decision.

### Broken-access-control research lab

The separate `aegis bac` workflow tests an owned, temporary synthetic API lab,
not arbitrary applications or existing production deployments. It includes
permission scenarios, fixed/vulnerable variants, state-confirmed outcomes,
redacted HTTP/server evidence, signed exports, and a paired evaluation against
an explicitly limited HTTP-status-only baseline.

```bash
aegis bac run --mode vulnerable
aegis bac run --mode fixed
aegis bac benchmark --split evaluation --repeats 3
```

A vulnerable run normally exits `1` because a violation was confirmed; a
complete fixed run exits `0`. Incomplete testing exits `2`. A benchmark exits
`0` when the enhanced detector matches its seeded labels, even though vulnerable
trials contain expected findings. These synthetic results do not establish
real-world detection accuracy. See [the research protocol](docs/research/BAC_RESEARCH.md).
BAC does not change Quick, Standard, or Deep scanner coverage.

`aegis bac verify --target FILE` runs the same differential and read-back
checks against a reviewed API that listens on a numeric loopback address, over
HTTP only. Tokens come from environment variables named in the target file,
state-changing cases need `--allow-writes` and a disposable target, and the
evidence is signed. The taint engine can write such a target file (below).

## Taint engine

The taint engine is Aegis's own static analyzer for Python web applications.
It parses the project and never imports or runs it. It finds request handlers
in Flask, FastAPI, Connexion, aiohttp, and Django / Django REST Framework,
builds control-flow and call graphs, and follows request data through
assignments, calls, and return values using per-function summaries. It looks
for two kinds of defect.

**Injection.** Request data that reaches a sink without a sanitizer for that
sink's class. There are 12 classes: SQL, OS command, code evaluation, file
path, outbound URL (SSRF), deserialization, server-side template, redirect,
HTML output (XSS), XML external entities, LDAP, and XPath. Sources, sinks,
sanitizers, and propagators are data files in `rules/taint/models/`.

**Authorization.** An object read or changed through an ID the caller chose,
on a path where no check binds it to the caller. The engine tracks what the
caller *controls* (a value's content) separately from what the caller
*selects* (which object an ID points to), so an integer ID that is safe for
SQL is still followed as an object reference. For each read or change it
collects the checks that dominate it and requires every branch of them to
compare the object's owner with the caller, require a role the operation
allows, or, for a read, test the object's public flag. Each finding carries a
label:

| Label | Meaning |
| --- | --- |
| `UNBOUND` | Nothing ties the object to the caller |
| `AUTHN_ONLY` | The only check proves the caller is logged in |
| `LATE` | The change happens before the check that should guard it |
| `OPAQUE` | A check exists but could not be classified, for example an unresolved helper |

Who may do what comes from an intent policy, `aegis-authz.yml`. Without one,
the engine assumes reads are open to the owner, an admin, or a public object,
and changes to the owner or an admin, and its authorization findings are
`medium` confidence. Draft a policy from the routes and ORM models, review it,
and record the reviewer:

```bash
aegis taint policy infer . --output aegis-authz.yml
```

```yaml
schema_version: 1
target: my-api
approved_by: Jane Reviewer      # null until a person has reviewed the draft
approved_at: "2026-12-04"
principal:
  sources:
    - expr: "current_user(request)"
  roles:
    admin: {equals_literal: "admin"}
objects:
  document:
    owner_fields: [owner_id]
    public_flag: public
operations:
  - {endpoint: "GET /documents/{id}",    object: document, op: read,   allow: [owner, admin, public]}
  - {endpoint: "DELETE /documents/{id}", object: document, op: delete, allow: [owner, admin]}
  - {endpoint: "GET /admin/users",       op: function, allow: [admin]}
  - {endpoint: "GET /health",            op: none}
```

`rules/taint/policies/` has complete examples. Reference the policy from the
trusted configuration; its path is relative to the configuration file:

```yaml
taint:
  enabled: true
  policy: aegis-authz.yml
  block_on: high
```

Every Taint finding has a confidence. `high` is a complete flow to a sink
matched by type, or an authorization finding under an approved policy.
`medium` means a step was assumed, the sink matched by method name only, the
policy is missing or unapproved, or the check is `OPAQUE`. `low` means an
analysis limit was reached. In `aegis scan`, a Taint finding blocks when its
severity is in `fail_on` and its confidence is at least `taint.block_on`
(default `high`); lower tiers are warnings, with their flow in `report.md` and
in SARIF `codeFlows`. `taint-report.json` is signed into the evidence
manifest, and Taint findings take the usual suppressions. The `taint:`
section also accepts `assume` (constants to fold), `principal_sources`,
`deny_statuses` (default 401, 403, 404), `max_file_bytes`, and `timeout`.

The pre-push hook from `aegis install-hook` runs `aegis scan --preset quick
--changed --push-refs-stdin --strict`. It reads the pushed refs from Git,
re-analyzes only what changed, and reuses cached function summaries kept
outside the repository (`~/.cache/aegis/taint`); the result equals a full
scan. Like any scan, the hook ignores configuration inside the repository, so
without `--config` it blocks on injection findings and shows authorization
findings as warnings. To gate pushes on an approved policy, add `--config`
with a trusted configuration to the `aegis scan` line in
`.git/hooks/pre-push`.

Run the engine on its own, or explain one finding:

```bash
aegis taint scan . --policy aegis-authz.yml --sarif taint.sarif
aegis taint explain 3f9c2a1b       # one finding's flow, by fingerprint prefix
```

**Runtime proof.** A static authorization finding is a suspect. With a
`fixtures:` block in the policy (base URL, actors, the attacker, and one owned
object per kind), `aegis taint scan --emit-target-cases target.json` writes a
`bac verify` target with a case for each suspect, marked `reviewed: false`.
After review, run it against a disposable test instance and fuse the reports:

```bash
aegis bac verify --target target.json --allow-writes --output bac-run/
aegis taint fuse --static taint-report.json --dynamic bac-run/report.json --output fused/
```

| Verdict | Meaning |
| --- | --- |
| `PROVEN` | The suspect's request took effect for a non-owner at runtime |
| `SUSPECT` | Not confirmed at runtime: tested without a violation (MEDIUM), or not tested (keeps its static confidence) |
| `WRONG_CHECK` | A runtime violation where static analysis saw a binding check: the check binds the wrong thing |
| `PASS` | An `OPAQUE` finding that runtime testing did not confirm |

The fused report is signed. The engine covers Python only and does not follow
data through databases, queues, or other services; other languages stay with
Semgrep and CodeQL. The protocol, design decisions, and frozen evaluation are
in [the taint protocol](docs/research/TAINT_PROTOCOL.md) and
[decision log](docs/research/TAINT_DECISIONS.md).

## Project configuration

Aegis accepts `aegis.yml`, `aegis.yaml`, `.aegis.yml`, or `.aegis.yaml` as a
trusted configuration only when an operator selects it explicitly with
`--config` (the GitHub Action supplies its reviewed bundled configuration).
Target-local configuration discovered automatically is advisory-only and
cannot change scan execution, policy thresholds, suppressions, or output paths.
Command-line options override an explicitly selected configuration.

```sh
aegis scan . --config ./aegis.yml
```

```yaml
scan:
  fail_on: medium,high,critical
  timeout: 120
  sarif: .aegis/reports/aegis.sarif
  exclude_paths:
    - tests/fixtures
  suppressions:
    - tool: Ruff
      rule: S103
      path: app/cli.py
      reason: Required executable permission for the generated Git hook.
      approved_by: application-security
      ticket: SEC-123
      expires_at: 2027-07-20
```

A suppression is active only when it includes a meaningful reason, approver,
tracking ticket, and future ISO-8601 expiry. Applied, invalid, and expired
exceptions are written to `suppressions-report.json`; malformed exceptions never
hide findings. A `path` that ends in `/` covers every file under that folder.

A `path` suppression also hides any new finding of the same rule in that file.
To accept one finding only, use its `fingerprint` instead of `path`. The
suppression example in `report.md` and the SARIF `partialFingerprints` show it
for the findings they list, and every entry in the scanner reports
(`*-report.json`) carries it as `aegis_occurrence`. It is built from the tool, rule, repository-relative path and the text of
the flagged line, so it survives line moves. Editing that line, or copying it
elsewhere in the file, produces a finding the suppression does not cover.

```yaml
    - tool: Semgrep
      rule: python-rce
      fingerprint: 3f9c2a1b7d4e8f60
      reason: cmd is a fixed maintenance command chosen at deploy time.
      approved_by: application-security
      ticket: SEC-124
      expires_at: 2027-07-20
```

Each completed scan also writes `source-descriptor.json` and a schema-3,
source-bound `scan-manifest.json`. The descriptor records the admitted regular
files and their content digests; scanners run against a stable copy so later
checkout changes cannot alter the evidence. Older schema-2 manifests remain
verifiable but are reported as `legacy-source-unbound` evidence.

## GitHub Action

Use the repository Action as a fail-closed pull-request gate:

```yaml
name: security

on:
  pull_request:

permissions:
  contents: read
  security-events: write   # only needed for upload-sarif

jobs:
  aegis:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<reviewed-commit-sha>
      - name: Aegis security gate
        uses: huslenine999/aegis@<reviewed-commit-sha>
        with:
          scan-target: .
          fail-on: medium,high,critical
          upload-sarif: true
```

With `upload-sarif: true`, findings are published to GitHub code scanning, so
they appear as annotations on the pull-request diff and in the repository's
**Security** tab. The upload also runs when the gate blocks, so the findings
that caused the block are visible on the diff. Publishing is reporting only: a
failed upload (for example, a pull request from a fork, whose token is
read-only) is a warning and never changes the gate decision. Code scanning
matches file paths from the repository root, so keep `scan-target: .` when
uploading. Code scanning on private repositories requires GitHub Advanced
Security or GitHub Code Security.

To add CodeQL findings without provisioning CodeQL, run GitHub's CodeQL
analysis first and pass its SARIF directory:

```yaml
      - uses: github/codeql-action/init@<reviewed-commit-sha>
        with:
          languages: python, javascript-typescript
          build-mode: none
          queries: security-extended
      - uses: github/codeql-action/analyze@<reviewed-commit-sha>
        with:
          output: codeql-results
      - name: Aegis security gate
        uses: huslenine999/aegis@<reviewed-commit-sha>
        with:
          codeql-sarif: codeql-results
```

Pin Aegis and every third-party Action to reviewed immutable commit SHAs in a
protected production workflow.

For repository import, exact-head pull-request checks, and remediation tickets,
follow the [GitHub integration guide](docs/GITHUB.md).

## Production pilot

The supported production shape is one isolated Aegis deployment per customer or
trust boundary.

Start with the environment template:

```bash
cp .env.production.example .env
```

Replace every placeholder, point `AEGIS_DOMAIN` at the host, and validate the
configuration before exposing the service:

```bash
docker compose config
docker compose up --build -d

curl https://aegis.example.com/health
curl https://aegis.example.com/ready
```

Production mode fails closed when required authentication, PostgreSQL, Redis,
workers, notifier, host/origin allowlists, or secrets are missing.

Before giving a team access, complete all of the following:

- run a real backup and restore rehearsal;
- run `scripts/pilot_readiness.py` and a canary repository scan;
- configure metrics, logs, queue-age alerts, and notification failure alerts;
- pin and escrow the evidence-signing and encryption keys;
- verify GitHub permissions using known safe and vulnerable pull requests;
- configure S3/KMS/object lock if local artifact storage is not acceptable;
- configure and test OIDC and a break-glass administrator procedure if required;
- provision an isolated CodeQL runtime before enabling `AEGIS_ALLOW_DEEP_SCANS`.

S3 and OIDC adapters are included, but Aegis does not provision the provider,
bucket, KMS policy, DNS, TLS, CodeQL isolation, or disaster-recovery environment
for you. Those controls must be configured and reviewed in the deployment where
Aegis runs.

See the [production guide](docs/PRODUCTION.md), [operations and recovery
runbook](docs/OPERATIONS.md), and [controlled pilot runbook](docs/PILOT_RUNBOOK.md).

## Architecture

```mermaid
flowchart LR
    User["Browser / API"] --> Proxy["Caddy TLS proxy"]
    GitHub["GitHub App / OAuth"] --> Proxy
    Proxy --> API["FastAPI dashboard"]
    API --> DB["PostgreSQL"]
    API --> Redis["Redis queues and live state"]
    Redis --> Worker["Standard scan worker"]
    Redis --> Deep["Worker with isolated CodeQL child runtime"]
    Redis --> Notifier["Notifier worker"]
    Redis --> Signer["Evidence signer (holds the signing key)"]
    Redis --> Broker["GitHub credential broker"]
    Worker --> Evidence["Local or S3 evidence"]
    Deep --> Evidence
    Signer -. reads, verifies .-> Evidence
    API --> Evidence
    Notifier --> Channels["Slack / Teams / Email / Webhooks"]
```

The dashboard authorizes users and projects. Scanner workers process untrusted
source. The notifier owns outbound notification credentials. The evidence
signer alone holds the Ed25519 signing key, and the GitHub credential broker
alone (besides the dashboard) holds the GitHub App key. PostgreSQL stores
identity, project, policy, finding, audit, and scan metadata. Redis contains
bounded transient job state rather than authoritative evidence.

## Security model

Important controls include:

- project-scoped RBAC and tenant consistency guards;
- revocable server-side sessions, CSRF checks, login lockout, and TOTP MFA;
- OIDC authorization code flow with PKCE, state, nonce, issuer, audience, and
  signing-key validation;
- encrypted GitHub and notification credentials;
- replay-resistant GitHub webhooks and exact-head check runs;
- request limits, scanner deadlines, workspace limits, and fail-closed evidence;
- trusted scanner policy: the scanned repository cannot change scanner
  configuration or hide code with inline suppressions (`noqa`, `nosemgrep`,
  `pragma: allowlist secret`) or ignore files, and a scanner that times out
  on a file fails the run instead of completing;
- signed manifests, artifact hashes, and append-only audit-chain verification;
- a separate notifier process that does not expose SMTP credentials to scanners;
- a separate evidence signer: scanner workers never hold the signing key, and
  the signer signs a manifest only for an in-progress run, once, after
  re-hashing the stored artifacts and checking the source attestation;
- a GitHub credential broker that gives workers only read-only,
  repository-scoped clone tokens for runs in progress;
- a separate least-privilege PostgreSQL login per service, and database
  triggers that make finished runs immutable;
- production host and CORS allowlists with no wildcard defaults.

Aegis still executes security tooling against untrusted source. The disposable
CodeQL child has no application credentials, network, or host filesystem mounts.
Its trusted Deep-worker supervisor still has access to the local Docker
socket, and workers have a restricted database login. A compromised worker
could misreport a scan that is in progress; it cannot steal the signing,
GitHub App, or encryption keys, change finished scans, or get altered
artifacts signed. There is no per-job OS sandbox yet. Review the
[threat model](docs/THREAT_MODEL.md) before deployment.

## Operations

Common stack commands:

```bash
aegis logs --follow
aegis backup --output backups/aegis.zip
aegis restore backups/aegis.zip --yes
aegis upgrade
aegis stop
```

Health and monitoring endpoints:

| Endpoint | Purpose |
| --- | --- |
| `/health` | Process liveness |
| `/ready` | Database, Redis, standard worker, notifier, and enabled deep-worker readiness |
| `/metrics` | Bearer-protected Prometheus metrics |

Open `/admin` for users, roles, API tokens, audit verification, diagnostics, and
recent request telemetry. Redis events are transient and are not included in
backups.

## Verification and development

Install development and browser dependencies:

```bash
make setup
source .venv/bin/activate
npm ci
npx playwright install chromium
```

Run the complete repository readiness gate with one command:

```bash
make verify
```

For a quick local loop without browser tests or mypy, run `make verify-fast`.
Before a controlled pilot, also generate the operator-facing readiness artifact:

```bash
aegis doctor
python scripts/pilot_readiness.py \
  --output .aegis/pilot-readiness.json
```

The test suite covers property-based fuzz tests of untrusted-input parsers, an
API monkey test across every route and role, an end-to-end scan of a repository
that tries known scanner-evasion tricks, and browser tests for setup, access
control, the dashboard, accessibility, and output escaping. CI runs it, with
Ruff, mypy, and a coverage gate, on every pull request and release. The
PostgreSQL integration tests, including each service's least-privilege login,
pass on PostgreSQL 16.

Benchmark results are in [`benchmarks/results/`](benchmarks/results/README.md):

- The 30-case release corpus (`benchmarks/corpus-v1.json`) exercises the Quick
  Python scanner, and every release build must pass it.
- Held-out CodeQL corpus v2, 28 cases: CodeQL 2.27.0 found 14/14 vulnerable
  cases, and its only alerts on safe cases were two unrelated rate-limiting
  alerts. The Aegis Semgrep rules found 7/14 with 3 false alarms.
- Held-out corpus v3, 28 cases: the Aegis Semgrep rules found 13/14 with 0
  false alarms, and CodeQL found 9/14. The Koa rules changed after this run,
  so v3 is now a regression set.
- A pinned seven-repository inventory and a first triage. In the 2026-10-28
  re-run, 14 of the 16 Semgrep ERROR findings were true; on the three
  maintained applications, 1 of 2 was. Seven release-blocking false alarms
  found in that run were fixed before the final run.
- Taint engine, frozen at tag `taint-freeze-v1` before the held-out run
  ([results](benchmarks/results/taint-2026-12-04/results.md)): on the 861-case
  evaluation split of OWASP Benchmark Python, a true-positive rate of 50.5%
  and a false-positive rate of 3.1% (score 47.4%, the highest of the five tools
  compared), with 157 of the 166 in-scope vulnerable cases found. It found
  every documented authorization flaw in VAmPI; the other tools reported none.
  Replaying 128 commits from five repositories, incremental analysis took a
  median of at most 0.37 s per push and matched a full analysis every time. It
  detected the vulnerable version in only 3 of 11 real advisory fix pairs.
  Two post-freeze fixes (tags `taint-postfreeze-v1` and `-v2`) cut
  authorization false alarms to 0 on VAmPI and 1 on dvpwa; the second was
  diagnosed on VAmPI code, so those numbers are not held-out results.

Docker-level isolation probes of the CodeQL analysis container pass with the
pinned image (`aegis-codeql@sha256:74982310…`, which adds Node.js for TypeScript). The Deep worker that starts the container is still privileged
(F06). See the [capstone review](docs/research/CAPSTONE_REVIEW.md) and
[scanner migration plan](docs/SCANNER_MIGRATION_PLAN.md) for the open security
questions and release gates.

## Documentation

- [Quick start](docs/QUICKSTART.md)
- [Production deployment](docs/PRODUCTION.md)
- [GitHub integration](docs/GITHUB.md)
- [Operations and recovery](docs/OPERATIONS.md)
- [Controlled pilot runbook](docs/PILOT_RUNBOOK.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Scanner migration plan](docs/SCANNER_MIGRATION_PLAN.md)
- [Hardening baseline](docs/HARDENING.md)
- [Release checklist](docs/RELEASE_CHECKLIST.md)
- [Security policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

Research (`docs/research/`):

- [BAC research protocol](docs/research/BAC_RESEARCH.md)
- [Taint engine protocol](docs/research/TAINT_PROTOCOL.md)
- [Taint engine decision log](docs/research/TAINT_DECISIONS.md)
- [Taint engine plan](docs/research/TAINT_ENGINE_PLAN.md)
- [Thesis team guide](docs/research/THESIS_TEAM_GUIDE.md)
- [Thesis outline](docs/research/THESIS_OUTLINE.md)
- [Capstone review](docs/research/CAPSTONE_REVIEW.md)

## License

[MIT](LICENSE)
