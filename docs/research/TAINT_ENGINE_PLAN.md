# Aegis Authorization-Aware Taint Engine — Full Implementation Plan

Version 1.0 · written 2026-12-03 · thesis submission 2026-12-11
Target repo: `huslenine999/aegis` (`main` @ `ea83a7f`, v2.6.0)
Suggested location in repo: `docs/research/TAINT_ENGINE_PLAN.md`

---

## 0. How to use this plan

### 0.1 For the team

- Commit this file to the repo, then run Claude Code **one phase at a time** with the session prompt in §0.4. Never ask it to "do the whole plan" in one session.
- Each phase ends with **acceptance criteria**. The next phase starts only when they pass. If they can't pass, use the cut list (§17); don't skip ahead.
- Two work streams run in parallel from 12/4, in separate git worktrees so the Claude Code sessions don't collide:
  - **Stream A, engine:** Phases 1–6, branch `taint-engine`.
  - **Stream B, evaluation:** Phase E, branch `taint-eval`. It covers the harness, baselines and ground truth, and only adds files under `scripts/`, `benchmarks/` and `tests/taint_eval/`.
  - Set up the second worktree with `git worktree add ../aegis-eval -b taint-eval taint-engine`.
  - Merge B into A daily. The file sets are disjoint, so conflicts should be rare.
- Ground-truth labels for the held-out targets (§13.2) are written by **two team members independently, before the engine is run on those targets**. This is what makes the accuracy numbers credible.

### 0.2 Starting state (verified 2026-12-03)

| Fact | Where |
|---|---|
| Read-back and the generic loopback target runner (`aegis bac verify --target`, `readback_prediction`, target schema v2 with `readback_path`, `--allow-writes`) exist **only on branch `bac-phase0-target-runner`** (`1edcd3d`, 2026-11-16), not on `main` | `app/bac_target.py`, `app/bac_benchmark.py` on that branch |
| The pre-push hook runs `aegis scan "$REPO_DIR" --fast` **without `--strict`**, so it fails open | `app/cli_runner.py::install_hook` |
| Tools registry | `app/findings.py::ACTIVE_TOOLS`, `PRESET_RANK` |
| Finding normalization and fingerprints | `app/findings.py::extract_findings` (`add(...)` pattern) |
| Per-tool verdicts | `policy_engine.py::analyze_ruff/analyze_semgrep/analyze_codeql/...` |
| Single fail-closed verdict | `policy_engine.py::evaluate_policy_results` |
| Scanner orchestration | `app/cli_runner.py::_execute_scan` |
| SARIF writer | `app/cli_reports.py::write_sarif_report` |
| Evidence artifact list | `app/cli_runner.py::_cli_evidence_artifacts` |
| CLI parser | `app/cli.py` (subparsers `scan`, `install-hook`, `bac`, ...) |
| BAC lab | `app/bac_lab.py::create_bac_app(mode=...)`. Handlers are **closures** inside the factory. Guards are `may_read`, `require_mutation`, `require_admin`. Seeded bugs are gated by `mode` |
| BAC "matrix" | `rules/bac-matrix-v2.json` is a **list of 40 test cases** (actor, operation, resource, expected_allowed), not an endpoint policy |
| Real-repo inventory | `benchmarks/repositories-v1.json`. Python targets: pygoat (Django), VAmPI (Flask + connexion, `f16052d`), dvpwa (aiohttp), microblog (Flask), full-stack-fastapi-template (FastAPI) |
| Toolchain | Python `>=3.11,<3.14`, uv, ruff, mypy (explicit file list), pytest with timeout, Hypothesis, `make verify-fast` |
| Agent rules | `AGENTS.md` ("Ponytail mode": minimal code). See §0.3 |

### 0.3 Rules for the coding agent (extend AGENTS.md)

1. This plan is an explicitly requested new subsystem. AGENTS.md minimalism applies inside it: no layers beyond §5, no speculative extension points, and no new runtime dependencies (the stdlib `ast` is enough). Dev-only additions are allowed if listed in §5.4.
2. **Never execute or import target code.** Use `ast.parse` only. Treat every analyzed repo as hostile: bounded file size, recursion, iterations and time (§6.14).
3. **Deterministic output.** The same input must produce byte-identical JSON (sorted keys, stable ordering, no timestamps inside engine results).
4. **Test-first.** Each phase's acceptance tests are written from this plan *before* the implementation.
5. **Never edit frozen files** (`benchmarks/truth/**`, `rules/taint/**` after tag `taint-freeze-v1`, `docs/research/TAINT_PROTOCOL.md` after tag `taint-protocol-v1`) except through a logged adjudication entry in `docs/research/TAINT_DECISIONS.md`.
6. **Never tune on held-out targets** (§13.1). If a held-out run reveals a bug, the fix is allowed, but it is reported separately as "post-freeze", the same practice as `benchmarks/results/README.md` v3.
7. **Never fabricate or hand-edit results.** Every result file comes from a script and records: engine version, git commit, model hash, policy hash, input hashes, tool versions and command line.
8. Any deviation from this plan goes into `docs/research/TAINT_DECISIONS.md` with date, reason and the test that covers it.
9. Keep `ruff` and `mypy` clean. Add every `app/taint/*.py` to `[tool.mypy].files` and to coverage sources.
10. Commit at the end of each phase with prefix `taint(pN):`. Report in the AGENTS.md format (Changed / Validation / open issues).

### 0.4 Session prompt template (paste into Claude Code)

```
Read AGENTS.md and docs/research/TAINT_ENGINE_PLAN.md: sections 0, 2, 3, 5, 6 and the section for Phase <N>.
Execute Phase <N> only, on branch <branch>.
1. Write the Phase <N> acceptance tests listed in the plan first; confirm they fail.
2. Implement until they pass. Follow the module layout (§5) and specs (§6–§12) exactly.
3. Run: uv run pytest -q tests/taint && make verify-fast
4. Log any deviation in docs/research/TAINT_DECISIONS.md.
5. Commit with prefix "taint(p<N>):" and report Changed / Validation / Open issues.
Do not touch benchmarks/truth/**, frozen model files, or modules outside the Phase <N> list.
```

---

## 1. Goal and thesis claim

**Goal.** Give Aegis its own analysis engine that runs **locally at `git push`**, before code reaches the cloud. The engine finds injection bugs *and* authorization bugs in Python web applications, accurately enough that a push can be blocked on its findings.

**Thesis claim (KR).** Aegis는 사용자가 *어떤 데이터*를 제어하는지뿐 아니라 *어떤 객체*를 선택했는지도 추적하며, 팀이 선언한 권한 정책에 따라 코드가 그 객체를 호출자에게 결속(binding)한 뒤에만 사용하는 경우를 안전하다고 판정한다.

**Thesis claim (EN).** Aegis tracks not only *what data* a user controls but *which object* the user chose. It treats an operation as safe only when the code binds that object to the caller before using it, as the team's permission policy requires.

**Named method:** Authorization-Aware Taint Analysis (권한 인지형 오염 분석).

**Success criteria.** These targets are fixed in `TAINT_PROTOCOL.md` before any held-out run. Misses are reported, never hidden.

| ID | Criterion | Data role |
|---|---|---|
| S1 | Lab: static authz labels match the truth table (§13.3) for all 9 operations × 2 modes (18/18) | development |
| S2 | VAmPI (vuln=1 and vuln=0): authz labels vs team ground truth, per endpoint | held-out |
| S3 | OWASP Benchmark Python (held-out split): per-category TPR/FPR vs baselines. Target for the blocking tier: FPR ≤ 5% per category | held-out |
| S4 | Real advisory vuln/fix pairs: flagged-on-vulnerable rate and silent-on-fixed rate | held-out |
| S5 | Pre-push: `--changed` median ≤ 5 s and p95 ≤ 15 s on the 5 Python repos (replayed commits); incremental result == full result | held-out repos |
| S6 | Ablation: the effect of each precision lever (§13.6) on S2–S4 | held-out |

---

## 2. Scope

### 2.1 In scope (full version)

- **Language:** Python. Target code is parsed with the running interpreter's `ast` (3.11–3.13 grammar). This covers `match`, walrus, async, f-strings and decorators.
- **Frameworks (route discovery, sources, deny exits):**
  - Flask: `@app.route`, `@bp.route`, `add_url_rule`, Blueprints with `url_prefix`, Flask-Login, flask_jwt_extended
  - FastAPI / Starlette: `@app.get/...`, `APIRouter`, `include_router(prefix=)`, `Depends`, `Security`, typed parameters, Pydantic models
  - connexion: OpenAPI `operationId`, including VAmPI's `openapi_specs/openapi3.yml`
  - aiohttp: `web.RouteTableDef`, `app.router.add_get/post/...`, `add_routes`, `request.match_info`
  - Django: `urls.py` `path` / `re_path` / `include`, function views, CBVs (`View`, `DetailView`, `UpdateView`, `DeleteView`, `get_object`, `get_queryset`), `PermissionDenied`, `Http404`, `get_object_or_404`
  - Django REST Framework: `APIView`, `GenericAPIView`, ViewSets and routers, `permission_classes`, `DEFAULT_PERMISSION_CLASSES`, `get_object`, `get_queryset`, `check_object_permissions`, `has_object_permission`, serializers
- **Data access:**
  - SQLAlchemy: legacy Query API and 2.0 `select()`
  - Django ORM
  - DB-API: sqlite3, psycopg, pymysql
  - In-memory dict stores (the lab)
- **Injection kinds (all `USER`):**

  | Sink | CWE | Priority |
  |---|---|---|
  | SQL text | 89 | P0 |
  | OS command | 78 | P0 |
  | Code injection | 94/95 | P0 |
  | Path traversal | 22 | P0 |
  | SSRF | 918 | P0 |
  | Unsafe deserialization | 502 | P0 |
  | Server-side template injection | 1336 | P0 |
  | Open redirect | 601 | P1 |
  | Reflected XSS via HTML responses | 79 | P2 |
  | XXE | 611 | P2 |
  | LDAP | 90 | P2 |

- **Authorization:**
  - API1 BOLA: object level
  - API5 BFLA: function level
  - API3 BOPLA, read side: only fields that the policy declares sensitive
- **Pre-push incremental mode**, gate integration, SARIF code flows, signed evidence.
- **Dynamic proof** in CI for authz findings, built on the merged target runner.

### 2.2 Out of scope (state in the thesis)

- JS/TS/Go/Java. Semgrep and CodeQL keep covering them in the gate.
- Implicit (control-dependence) taint flows; second-order flows through the database.
- Cross-service flows; message queues.
- Reflection and metaprogramming (`getattr` with non-constant names, `setattr`, `__getattr__`, `exec`-built code). These become **OPAQUE**, never silently safe.
- Authorization enforced outside the repo (API gateway, database row-level security). The policy can mark such endpoints `enforced_externally: true`.
- Write-side mass assignment (BOPLA write) is P2.

---

## 3. Concepts (plain language; reuse in the thesis and the defense)

### 3.1 Taint, source, sink, sanitizer

**Taint** is a mark on a value that says "this came from someone we don't trust".
- A **source** creates the mark, e.g. `request.args["q"]`.
- A **sink** is a dangerous place where marked data must not arrive, e.g. the SQL text passed to `cursor.execute`.
- A **sanitizer** removes the mark, e.g. a parameterized query or `int()`.

A finding is a path *source → … → sink* that never passed a sanitizer.

### 3.2 Taint kinds (the core idea)

Aegis tracks several *kinds* of taint at once. A fact is the pair *(access path, kind)*, e.g. `(doc.title, USER)`.

| Kind | Meaning | Created by | Removed by | Sink |
|---|---|---|---|---|
| `USER` | attacker controls the *content* | request data of any framework | kind-specific value sanitizers, parameterizing APIs, guards that dominate the sink (allowlist, `isdigit`, `fullmatch`, `realpath(...).startswith(base)`) | injection sinks (§9) |
| `OBJ_REF` | attacker chose *which object* | path params; body/query fields that the policy marks as object refs | nothing; type coercion does **not** remove it | a fetch, which turns the result into `UNBOUND_OBJ` |
| `UNBOUND_OBJ` | an object not (yet) tied to the caller | fetch by `OBJ_REF`; unscoped collection fetch (`.all()`, `store.values()`) | a **binding guard** that dominates the sink (§3.5); a scoped fetch; derivation from the principal alone (SELF) | read sinks (response body, any status), write sinks, delete sinks |

**Key example for the thesis:** in FastAPI, `doc_id: int` removes `USER` (an int can't carry `' OR 1=1`) but keeps `OBJ_REF` (Bob can still pick Alice's id). A tool with a single taint kind gets one of these wrong: it either misses the BOLA or flags every typed id as SQL injection.

The lab already contains this case: `Identifier = Annotated[str, Path(pattern=r"^[A-Za-z0-9_-]+$")]` is safe for injection, yet `rename_document` is still a BOLA.

### 3.3 Principal and roles

The **principal** (`p`) is the caller's identity. It comes from framework adapters or configured expressions:
- `current_user` (Flask-Login)
- `request.user` (Django / DRF)
- the return value of `Depends(get_current_user)`
- `get_jwt_identity()`
- `actor_for(request, ...)` in the lab
- `token_validator(...)['sub']` in VAmPI

A **role** is a predicate on the principal, e.g. `p.is_superuser`, or `actor == "admin"` when the policy maps that literal to the admin role.

### 3.4 Guards, deny exits, dominance

- A **guard** is a condition whose failing branch ends in a **deny exit**. Deny exits are:
  - `raise HTTPException(403)`
  - `abort(404)`
  - `return Response(..., 401)`
  - `return {...}, 403` (Flask tuple)
  - `raise PermissionDenied`
  - a redirect to login
  - and similar (§7.5)
- Node *g* **dominates** node *s* if every path from function entry to *s* passes through *g*. A guard protects a sink only if it dominates the sink **and** the sink lies in the guard's allow region.
- Python has no `goto`, so the CFG is built from the block structure (§6.3). Dominance is computed exactly with the Cooper–Harvey–Kennedy algorithm.
- A call to a helper whose summary says "raises a deny unless C(params)" counts as a guard node with allow condition C, e.g. `require_mutation(actor, doc)`.

### 3.5 The binding rule (formal; put in the thesis)

Notation:
- *s* is a sink operating on an object *o* of kind `UNBOUND_OBJ` inside handler *h*.
- *p* is the principal.
- **A(s)** is the *path condition* of *s*, built from:
  - every branch node *b* that dominates *s* where all paths from *b* to *s* leave through the same out-edge: conjoin *b*'s test with that edge's polarity. Deny-exit guards are the common special case, because their deny edge can never reach *s*.
  - every helper call with a `deny_unless` summary that dominates *s*: conjoin its condition.
  - conditional expressions (`x if c else y`) feeding the sink value: conjoin `c` for the value taken from `x`.
- **A(s)** is normalized to disjunctive normal form: **D₁ ∨ … ∨ Dₙ**. Each Dᵢ is a conjunction of atoms. Atoms carry polarity, and only **positive** `REL`, `ROLE` and `PUBLIC` atoms count as binding. For example, `¬REL ∧ AUTHN` (the fall-through branch of an ownership check) binds nothing. The atom types are:

| Atom | Meaning | Examples |
|---|---|---|
| `REL(p,o)` | relates principal and object | `o.owner_id == p.id`, `actor == doc["owner"]`, `p.id in o.member_ids`, `o in p.items`, `o.user == p` |
| `ROLE(p,r)` | principal has role *r* | `p.is_superuser`, `actor == "admin"` (literal mapped by policy), `p.has_perm(...)` |
| `PUBLIC(o)` | object is public | `o.public`, `o.visibility == "public"` (policy-declared flag) |
| `AUTHN(p)` | caller exists / is logged in | `p is not None`, `p.is_authenticated`, `actor != "guest"`, `"error" not in resp`, `@login_required`, `Depends(get_current_user)` |
| `OTHER` | anything else | input validation, feature flags |

**Definition.** *s* is **BOUND** iff *o* came from a scoped fetch or SELF derivation (§7.4), **or** every disjunct Dᵢ satisfies at least one of:
- (a) Dᵢ contains `REL(p,o)`
- (b) Dᵢ contains `ROLE(p,r)`, and the policy allows role *r* for this operation
- (c) Dᵢ contains `PUBLIC(o)`, and the policy allows public objects for this operation (reads only)

If *s* is not BOUND, it gets exactly one label, decided in this order:
1. **OPAQUE:** some guard or fetch relevant to *s* involves an unresolved call or a non-constant attribute.
2. **LATE:** a guard exists in *h* that would bind *o*, but it does not dominate *s* and is reached after *s* (it post-dominates *s* or sits on every path after *s*). This is the write-before-check case.
3. **AUTHN_ONLY:** some failing disjunct contains `AUTHN(p)` atoms but no binding atom. This is "authenticated but not authorized".
4. **UNBOUND:** no principal atom at all on some allowed path.

Why DNF matters, using the lab's `may_read` in vulnerable mode: `public ∨ actor=="admin" ∨ actor==owner ∨ (actor != "guest")`. Three disjuncts bind; the last is `AUTHN` only, so a non-owner gets through. A tool that only asks "does the check mention the actor and the document?" would wrongly call this safe.

**Set-literal expansion:** `actor in {"admin", doc["owner"]}` becomes `actor=="admin" ∨ actor==doc["owner"]`.

**Negation:** for `if COND: deny`, the allow condition is `¬COND`. Push the negation through with De Morgan before converting to DNF.

**BFLA (function level):** for operations whose policy is `allow: [<role>]`, every sink of the handler (any side effect or response) must be dominated by a `ROLE(p, <role>)` disjunct-complete guard. The same labels apply with the subject "function" instead of "object".

**BOPLA read:** a read sink is checked per field. If the policy declares `otherwise_fields` for non-authorized callers, a sink that returns only those fields is not a violation. A sink returning any `sensitive_fields` under a non-binding disjunct is.

### 3.6 Function summaries

A summary describes a function's effect once, so every caller can reuse it:
- "param 0 flows to the return value as USER"
- "param 0 reaches a SQL sink"
- "returns the principal"
- "fetches an object by param 0"
- "raises a deny unless REL(param0, param1)"

Summaries make cross-function analysis precise (each call site substitutes its own arguments) and make the incremental pre-push mode possible.

### 3.7 Confidence tiers

| Tier | Meaning | Gate |
|---|---|---|
| **HIGH** | Every step is modeled or analyzed project code, the sink argument position is modeled, all guards are classified, and the policy entry is approved | blocks (default `block_on: high`) |
| **MEDIUM** | At least one assumed propagation through an unmodeled call, a name-heuristic object ref, raw-SQL scoping parsed by pattern, an unknown decorator treated as transparent, or an inferred (unapproved) policy | warning |
| **LOW** | An analysis limit was hit (truncated access path, iteration cap) or dynamic attribute access | info |

The gate's precision is the precision of the HIGH tier. That is the number the thesis reports.

### 3.8 Intent policy

The static analyzer can't know whether `/docs/{id}` is meant to be public. The **intent policy** (`aegis-authz.yml`, §8) declares:
- for each endpoint: who may act (owner / admin / public / any authenticated)
- which object fields are sensitive
- which fields non-owners may see

Without it, authz analysis would flag every intentionally public endpoint.

### 3.9 Proof (dynamic, CI stage)

Static authz findings are *suspects*. In CI, against a staging or loopback target, Aegis proves them:
- **Reads:** response differential.
- **Writes:** owner-view diff with volatile-field calibration (§11). This generalizes Read-back.
- **Effects you can't read back** (passwords): effect probes.

Fusion:

| Static | Dynamic | Verdict |
|---|---|---|
| UNBOUND / AUTHN_ONLY / LATE | proven | **BLOCK: PROVEN** (code path + runtime evidence) |
| UNBOUND / AUTHN_ONLY / LATE | not proven | WARN: SUSPECT |
| BOUND | proven | **BLOCK: WRONG_CHECK** (a check exists but binds the wrong thing) |
| OPAQUE | proven / not proven | BLOCK: PROVEN / pass with note |
| BOUND | not proven | pass |

---

## 4. Architecture overview

```
               ┌─────────────── app/taint ────────────────┐
 repo files ─▶ loader ─▶ index/imports ─▶ cfg ─▶ dominance
                         │                   │
                         ▼                   ▼
                  frameworks/* (routes,   consts (assumptions,
                  sources, deny exits)    dead-branch pruning)
                         │                   │
                         ▼                   ▼
                  callgraph ─▶ principal pass (pass 1) ─▶ engine (pass 2:
                  kinds, summaries, SCC fixpoint) ─▶ guards (DNF atoms)
                         │                                   │
                         ▼                                   ▼
                  models/*.yml                      authz (labels + policy)
                         │                                   │
                         └──────────▶ confidence ◀───────────┘
                                         │
                       report (json/text/SARIF codeFlows) ─▶ Aegis gate
                       (findings.py, policy_engine.analyze_taint,
                        evidence, pre-push --changed, cache)
                                         │
                 CI only: emit target cases ─▶ bac target runner
                 (owner-view diff, effect probes) ─▶ fuse ─▶ signed evidence
```

---

## 5. Module layout and public API

### 5.1 Files (all new unless noted)

```
app/taint/__init__.py        analyze_project(), TaintConfig, version
app/taint/model.py           dataclasses: Kind, AccessPath, Fact, Step, Flow, Guard, Atom,
                             FunctionSummary, Finding, TaintReport (frozen, slots)
app/taint/loader.py          file discovery (honors scan.exclude_paths), size limits, hashing,
                             parse errors recorded, ModuleIndex, import resolution
app/taint/cfg.py             CFG builder over statements (§6.3)
app/taint/dominance.py       dominators, post-dominators (Cooper–Harvey–Kennedy)
app/taint/consts.py          constant evaluation, assumptions (taint.assume), branch pruning
app/taint/callgraph.py       call resolution (§6.6), Tarjan SCC, reverse edges
app/taint/principal.py       pass 1: principal- and role-derived values (§7.1)
app/taint/engine.py          pass 2: kinds, transfer functions, summaries, fixpoint (§6)
app/taint/guards.py          condition → atoms → DNF, deny-exit detection, guard sanitizers (§7.2–7.3)
app/taint/authz.py           fetch classification, labels, BFLA/BOPLA, policy matching (§7)
app/taint/policy.py          aegis-authz.yml schema, load/validate, check vs case lists, infer (§8)
app/taint/confidence.py      tier computation (§3.7)
app/taint/report.py          JSON, text, SARIF codeFlows; fix hints
app/taint/incremental.py     cache, changed-function detection, reverse invalidation (§10)
app/taint/fuse.py            static × dynamic fusion (§3.9)
app/taint/frameworks/__init__.py   adapter registry
app/taint/frameworks/flask.py
app/taint/frameworks/fastapi.py
app/taint/frameworks/connexion.py
app/taint/frameworks/aiohttp.py
app/taint/frameworks/django.py     (includes DRF)
rules/taint/models/sources.yml
rules/taint/models/sinks.yml
rules/taint/models/sanitizers.yml
rules/taint/models/propagators.yml   (stdlib + common libs, return types)
rules/taint/models/fetches.yml       (ORM / dict / DB-API fetch + write + delete models)
rules/taint/models/deny_exits.yml
rules/taint/policies/bac-lab.authz.yml
rules/taint/policies/vampi.authz.yml          (written by team, §13.2)
app/bac_target.py            (merged from branch; extended in Phase 6)
app/bac_benchmark.py         (merged from branch)
docs/research/TAINT_PROTOCOL.md
docs/research/TAINT_DECISIONS.md
docs/research/TAINT_EXPLAINED.md   (Korean, for the defense; Phase 8)
tests/taint/...              (unit + fixtures + golden)
tests/taint_eval/...         (harness tests, Stream B)
scripts/run_taint_benchmark.py
scripts/collect_advisories.py
scripts/render_taint_results.py
benchmarks/taint/            (suites, splits, pinned inputs)
benchmarks/truth/            (frozen ground truth)
```

Modified existing files:
- `app/cli.py`: `taint` subcommand; `scan --changed`, `--no-strict`
- `app/cli_runner.py`: run Taint in presets; hook; evidence artifacts
- `app/findings.py`: `ACTIVE_TOOLS` gets `"Taint"`; `extract_findings` handles the taint report
- `policy_engine.py`: `analyze_taint`
- `app/cli_reports.py`: SARIF codeFlows
- `aegis.yml`: `taint:` section
- `pyproject.toml`: mypy files, coverage, `rules` package data includes `taint/**`
- `action.yml`: strict default
- `README.md`, `docs/ARCHITECTURE.md`

### 5.2 Public API

```python
# app/taint/__init__.py
def analyze_project(
    root: Path,
    config: TaintConfig,
    *,
    policy: AuthzPolicy | None = None,
    changed: ChangedSet | None = None,
    cache_dir: Path | None = None,
    ablate: frozenset[str] = frozenset(),
) -> TaintReport: ...

@dataclass(frozen=True, slots=True)
class TaintConfig:
    exclude_paths: tuple[str, ...] = ()
    assume: Mapping[str, object] = field(default_factory=dict)   # e.g. {"app.vuln": 1, "mode": "vulnerable"}
    principal_sources: tuple[str, ...] = ()                        # extra expressions
    deny_statuses: frozenset[int] = frozenset({401, 403, 404})
    block_on: str = "high"
    max_file_bytes: int = 1_000_000
    max_access_path: int = 3
    max_summary_iterations: int = 50
    timeout_seconds: int = 120
```

### 5.3 CLI

```
aegis taint scan PATH [--config aegis.yml] [--policy aegis-authz.yml] [--assume KEY=VALUE ...]
                      [--changed] [--json] [--sarif FILE] [--ablate LEVER ...]
                      [--emit-target-cases FILE] [--output DIR]
aegis taint explain FINGERPRINT [--report taint-report.json]
aegis taint policy check --policy FILE --cases rules/bac-matrix-v2.json [--seed lab]
aegis taint policy infer PATH --output FILE        # draft, approved_by: null
aegis taint fuse --static taint-report.json --dynamic bac-target-report.json --output DIR
aegis scan PATH ... --changed [--push-refs-stdin] [--no-strict]
```

Exit codes follow the gate: 0 allow, 1 block, 2 error. Under `--strict`, any engine error, timeout or limit overflow in a *changed* function returns 2.

### 5.4 Dependencies

- Runtime: none new.
- Dev / eval only (Stream B, in a separate optional extra `eval`): `bandit`, `pyre-check` (Pysa), `matplotlib`. Semgrep is already in the `scanner` extra. CodeQL is already scripted (`scripts/setup_codeql.sh`); its use for the benchmark falls under its academic-research license terms, so state that in the thesis.

---

## 6. Engine specification

### 6.1 Data model (`model.py`)

```python
class Kind(StrEnum): USER = "USER"; OBJ_REF = "OBJ_REF"; UNBOUND_OBJ = "UNBOUND_OBJ"
@dataclass(frozen=True, slots=True)
class AccessPath:            # root + up to k fields; "[*]" marks container elements
    root: str                # local name, "self", "<ret>", "<param:N>", "<global:mod.name>"
    fields: tuple[str, ...]  # truncated paths end with "*"
@dataclass(frozen=True, slots=True)
class Step:                  # one hop of an explanation
    file: str; line: int; col: int; code: str; note: str; assumed: bool = False
@dataclass(frozen=True, slots=True)
class Fact:
    path: AccessPath; kind: Kind; origin: int   # origin = index into a per-function Step-chain table
```

The explanation chain is a persistent linked list of `Step`s. Keep at most 3 distinct origins per (path, kind), preferring the shortest chains. That bounds memory without losing a witness.

### 6.2 Loader and index (`loader.py`)

- Discover `*.py` under the root. Skip `scan.exclude_paths`, `.git`, virtualenvs, `node_modules`, and files larger than `max_file_bytes` (recorded as `skipped_large`).
- Parse with `ast.parse(source, filename, type_comments=False)`. A syntax error is recorded as `parse_error` (not fatal). Under `--strict`, a parse error in a changed file returns ERROR.
- Module names come from the package structure (`__init__.py`). For directories without one, treat the root-relative path as the module.
- Import resolution covers absolute, relative and aliased imports, plus `from x import *` limited to names in `__all__` or top-level defs.
- Each file gets a hash (SHA-256 of bytes) for the cache.

### 6.3 CFG (`cfg.py`)

Nodes are simple statements. Compound expressions stay as AST and are evaluated by the transfer functions. Constructs:

| Construct | Rule |
|---|---|
| `if/elif/else` | branch nodes carry the test AST and polarity on each out-edge |
| `while/for` (+`else`) | loop header; `break` → loop exit; `continue` → header; `else` edge on normal exit |
| `try/except/else/finally` | every statement in `try` gets an edge to each `except` handler (over-approximation); `finally` duplicated on normal / exceptional / return paths (or a single node with all predecessors; document the choice) |
| `with` / `async with` | enter → body → exit; exit also on exception edges |
| `return`, `raise` | edge to function exit (normal or exceptional exit node) |
| `match` | one branch per case with pattern binding; guard expressions act as `if` tests |
| `assert` | branch: false → exceptional exit (`assert` is a deny exit only if configured) |
| comprehensions | modeled as an inline loop scope; `if` filters are guard tests for the element value |
| conditional expressions | `x if c else y` is lowered to a branch node, so `c` is a path condition for the value taken from `x` (needed for the lab's export leak: `leak = {...} if mode == "vulnerable" and actor != "guest" else {}`) |
| lambdas, nested defs | separate functions; closures capture outer names by reference (`nonlocal` writes visible to the outer scope summary) |
| `await e`, `yield e` | evaluated as `e` (yield values flow to `<ret>` for generators) |

Separate entry, normal-exit and exceptional-exit nodes per function.

### 6.4 Dominance (`dominance.py`)

Dominators and post-dominators (on the reversed CFG with a virtual exit joining both exits) use the iterative Cooper–Harvey–Kennedy algorithm. Expose `dominates(a, b)`, `post_dominates(a, b)` and `allow_region(guard_node, polarity)`.

### 6.5 Constants and assumptions (`consts.py`)

- Evaluate constant expressions: literals, `int(os.getenv(...,'1'))` → use the assumption if given, else unknown, plus comparisons and boolean ops.
- Assumptions come from `taint.assume` / `--assume`. Keys are either fully qualified (`app.vuln`, `app.bac_lab.create_bac_app.mode`) or bare names (matching parameters and closure variables of that name).
- Before dataflow, branches whose test is constant under the assumptions are pruned.
- Every report lists the assumptions used. The thesis must disclose them.
- Needed for: the lab (`mode`) and VAmPI (`vuln = int(os.getenv('vulnerable', 1))` in `app.py`, imported elsewhere via `from app import vuln`).

### 6.6 Call resolution (`callgraph.py`)

Resolution order:
1. Nested functions / closures in the enclosing scope (the lab's handlers and `may_read` live inside `create_bac_app`).
2. Module-level defs.
3. Imported names.
4. Methods:
   - `self.m()` / `cls.m()` via the class MRO within the project
   - `obj.m()` where `obj`'s class is known from a local constructor call or annotation
   - `super().m()`
5. `functools.partial`, bound-method aliases (`f = obj.m`).
6. Decorators:
   - Modeled decorators (`login_required`, `jwt_required`, `permission_required`, …) apply their effect from `models`.
   - Project decorators are analyzed as wrappers: guards before the inner call dominate the wrapped function's body.
   - Unknown external decorators are treated as transparent; the confidence becomes MEDIUM for authz on that handler.
7. FastAPI `Depends(f)` / `Security(f)`: analyze `f`. Its guards precede the handler body; its return value is bound to the parameter. Router-level and app-level dependencies (`APIRouter(prefix=..., dependencies=[Depends(f)])`, `include_router(router, prefix=..., dependencies=[...])`, `FastAPI(dependencies=[...])`) apply to every route of that router. The lab's `/_research` router uses this.

Unresolved calls are recorded with the reason. Build Tarjan SCCs over resolved edges and analyze bottom-up.

### 6.7 Transfer functions (`engine.py`)

The analysis is a forward worklist over the CFG. State is a map `AccessPath → set[Fact]`.

| Statement / expression | Rule |
|---|---|
| `x = e` | kill `x.*`; gen facts of `e` at `x` |
| `x.f = e`, `x[k] = e` | weak update of `x.f` / `x[k]` (`[*]` for non-constant `k`); constant string keys are fields |
| `x += e`, `a, b = e`, starred | element-wise or whole-value as applicable |
| string ops | concat, `%`, `.format`, f-strings, `"".join`, slicing, `.strip/.lower/...` propagate (from `propagators.yml`) |
| containers | list/dict/set/tuple literals and comprehensions propagate to `[*]`; `**d` merges; `.get/.values/.items` read elements |
| calls to analyzed functions | apply the callee summary with argument substitution |
| calls to modeled functions | apply the model (propagate / sanitize / source / sink / fetch / return type) |
| calls to unmodeled external functions | `USER` propagates any-arg → return with `assumed=True` (→ MEDIUM); never sanitizes, never a sink; `OBJ_REF` does not create `UNBOUND_OBJ` |
| `return e` | facts of `e` at `<ret>` |
| `global` / `nonlocal` stores | visible in the summary as effects on `<global:...>` / closure cells |
| guards | at a branch node, guard sanitizers for `USER` (§9.3) and binding classification for `UNBOUND_OBJ` (§7.3) are recorded per edge |

**Shape flag.** A fact is `RAW` (the value itself or a string built from it) or `WRAPPED` (inside a structured object, e.g. a SQLAlchemy expression). SQL / command / code sinks fire on `RAW` at HIGH confidence. Modeled parameterizing builders (`select().where()`, `filter_by`, `Q()`) produce no `RAW` fact.

**Simple local type inference.** Track types from modeled constructors and return types (`sqlite3.connect → Connection`, `.cursor() → Cursor`, `requests.Session() → Session`), annotations, and project class constructors. It is used for sink receiver matching. A sink matched by method name only (unknown receiver) gives MEDIUM.

### 6.8 Summaries and fixpoint

```python
@dataclass(frozen=True, slots=True)
class FunctionSummary:
    qualname: str; file: str; file_hash: str
    param_to_return: tuple[tuple[int, str, Kind, str], ...]  # (param, field-path, kind, effect: keep|sanitize|wrap)
    param_to_sink:   tuple[SinkHit, ...]                      # (param, path, kind, sink_id, arg_pos, steps)
    param_to_store:  tuple[StoreEffect, ...]                  # self/global/closure field writes
    source_to_return: tuple[tuple[Kind, str], ...]            # returns its own source data
    returns_principal: str | None                             # field path of principal in return
    fetch: FetchSummary | None                                # (param → UNBOUND|SCOPED|SELF, collection?)
    guard: GuardSummary | None                                # deny_unless DNF / returns_bool DNF over param atoms
    opaque_reasons: tuple[str, ...]
```

- Bottom-up over SCCs. Within an SCC, iterate until no summary changes or `max_summary_iterations` is reached (then mark the members `LOW` with reason `iteration_cap`).
- Context sensitivity comes from parameterized summaries: each call site substitutes its own argument facts and atom classes.
- Higher-order calls (a function passed as an argument) are resolved only when the argument is a direct function reference at the call site; otherwise the call is opaque.

### 6.9 Flow reconstruction

At a sink hit, rebuild the witness chain: source → each assignment, call and return hop (crossing summaries via their stored steps) → sink. Steps marked `assumed` are shown with a `~` in text and as `kinds: ["assumption"]` in SARIF.

### 6.10 Limits (`TaintConfig`)

| Limit | Default | Effect when hit |
|---|---|---|
| file size | 1 MB | file skipped, reported |
| access path length | 3 | truncated with `*` (over-approximates), confidence LOW for facts through it |
| summary iterations per SCC | 50 | LOW, reported |
| facts per program point | 20,000 | function marked OPAQUE, reported |
| total time | `scan.timeout` (default 120 s) | ERROR under strict |

---

## 7. Authorization analysis (`principal.py`, `guards.py`, `authz.py`)

### 7.1 Pass 1: principal and roles

- **Sources**, from adapters and `taint.principal_sources`:
  - Flask-Login `current_user`
  - flask_jwt_extended `get_jwt_identity()` / `current_user`
  - `g.user`
  - `session["user_id"]`
  - Django / DRF `request.user` / `self.request.user`
  - FastAPI dependency functions whose summary `returns_principal`
  - configured expressions such as `actor_for(request, required=True)` or `token_validator(request.headers.get('Authorization'))['sub']`
- **Principal-derived** means the principal itself, its fields (`p.id`, `p.username`), values fetched by principal-only keys (SELF objects), and their fields.
- **Role-derived** means principal fields in `roles` config (`is_superuser`, `is_staff`, `is_admin`, `admin`, `role`, `roles`, `groups`) and literal comparisons the policy maps to roles (`actor == "admin"`).
- **AUTHN checks** come from adapter defaults plus the policy's `authn_only_checks`.
- **Entry decorators** the policy declares under `principal.entry_decorators` (a project's own login decorators): each
  `{name: <qualified name>, gives: authn | "role:<role>", when: {<kwarg>: <literal>}}` adds that entry check to a handler
  it decorates (call or bare form) when every `when` keyword is passed with that literal. The body is not analyzed.

Pass 1 runs before the taint pass because classifying a guard needs two facts at once (is this operand principal-derived? is that operand object-derived?). A per-fact IFDS-style transfer function can't express that.

### 7.2 Atom classification (`guards.py`)

The input is a test AST and the operand facts. Rules:
- `a == b`, `a is b`, `a != b`, `a is not b`: `REL` if one side is principal-derived and the other object-derived (`o`, `o.<owner_field>`, `o[<owner_field>]`, relationship attributes). `ROLE` if one side is principal-derived and the other a role literal. Otherwise `OTHER`. Negation flips polarity.
- `a in b` / `not in`:
  - set / list / tuple literal on the right → expand into a disjunction of `==` atoms
  - principal in object collection field, or object in principal collection field → `REL`
- Truthiness of a principal role field → `ROLE`; of an object public flag → `PUBLIC`; of a principal existence / authentication field → `AUTHN`.
- Calls with a guard summary (`may_read(actor, doc)`) → substitute the callee's `returns_bool` DNF with argument atoms.
- `has_perm`, `has_object_permission`, `check_object_permissions` → modeled (§7.6).
- Anything unresolved → `OPAQUE` atom. A disjunct containing an OPAQUE atom and no binding atom makes the label OPAQUE.
- DNF conversion is capped at 64 disjuncts. Beyond that the result is OPAQUE (report it).

### 7.3 Labels per sink (`authz.py`)

For each sink on an `UNBOUND_OBJ` fact:
1. Build the path condition A(s) (§3.5) from inline tests, helper deny-unless calls, decorator / dependency guards, comprehension filters and conditional expressions.
2. Substitute helper `returns_bool` summaries, apply assumptions, and convert to DNF with atom polarity.
3. Apply §3.5 with the policy entry of the endpoint (the operation is inferred from the HTTP method and the sink type, or given by the policy).
4. Emit a finding for UNBOUND / AUTHN_ONLY / LATE / OPAQUE. The finding includes the leaky disjunct(s) and the guard lines.

**LATE detection.** For a write / delete sink not dominated by a binding guard, search the CFG after the sink for a node whose allow condition contains a binding atom for the same object and lies on every path from the sink to normal exit. If found → LATE, and the fix hint says "move the check at line X above line Y".

### 7.4 Fetch classification (`fetches.yml`)

| Pattern | Result |
|---|---|
| `Model.query.get(x)`, `.filter_by(col=x).first/one/one_or_none/first_or_404()`, `.filter(Model.col == x)`, `session.get(Model, x)`, `db.get_or_404(Model, x)`, `session.scalars(select(Model).where(Model.col == x))...` | UNBOUND if any predicate uses an `OBJ_REF` value and none binds the principal |
| same, with a predicate `owner_field == <principal-derived>` (or `user=<principal>`) | **SCOPED** (bound) |
| all predicates principal-derived (`filter_by(username=resp['sub'])`) | **SELF** (bound) |
| `Model.query.all()`, `.filter(...)` without principal predicate, `store.values()`, `Model.objects.all()` | UNBOUND collection; elements are `UNBOUND_OBJ` |
| Django `Model.objects.get(pk=x)`, `get_object_or_404(Model, pk=x)`, `.filter(pk=x).first()` | as above |
| `request.user.items.get(pk=x)`, `p.items.filter(...)`, `with_parent(p)` | SCOPED |
| CBV / DRF `get_object()` | uses `get_queryset()` (analyzed): scoped queryset → SCOPED; DRF also applies `check_object_permissions` → guard with `has_object_permission` DNF |
| dict store `store[x]`, `store.get(x)` where `store` is non-local (closure cell, module global, class attribute) | UNBOUND |
| DB-API `cur.execute("SELECT ... WHERE id = %s", (x,))` + `fetchone/fetchall` | UNBOUND; SCOPED if the SQL text has `<owner_column> = <placeholder>` bound to a principal-derived argument (simple placeholder parser for `%s`, `?`, `:name`; MEDIUM confidence) |

**Write sinks:**
- attribute / subscript store on a `UNBOUND_OBJ`, followed by commit (SQLAlchemy `session.commit()` / `flush()`, Django `save()`)
- `session.delete(o)`, `o.delete()`
- queryset `.update()` / `.delete()` filtered by `OBJ_REF`
- a store into a non-local container keyed by an `OBJ_REF` value (the lab's `{**state["documents"], document_id: updated}` with `nonlocal state`)

**Read sinks:**
- the handler return value (and anything that becomes the response body): framework response constructors, `jsonify`, `json.dumps → Response`, Django `JsonResponse`, DRF `Response(serializer.data)`, template render context
- **regardless of status code**, which is how the lab's 403-with-body export leak is caught

### 7.5 Deny exits (`deny_exits.yml`)

- `raise HTTPException(status_code=S)` (FastAPI / Starlette) with S in `deny_statuses`
- `abort(S)` (Flask / werkzeug)
- `raise PermissionDenied`, `raise Http404` (Django)
- DRF `PermissionDenied`, `NotAuthenticated`, `NotFound`
- aiohttp `web.HTTPForbidden` / `HTTPNotFound` / `HTTPUnauthorized`
- `return <Response-like>(..., status=S)`
- `return body, S` (Flask tuple)
- `return Response(..., S, ...)` (VAmPI style, positional status)
- `return redirect(url_for("login"...))` (AUTHN deny)

A deny exit's own payload is still checked as a read sink.

### 7.6 Framework authorization models

- `login_required`, `jwt_required`, `Depends(get_current_user)` → AUTHN on entry
- Django `permission_required` / `user_passes_test(f)` → analyze `f` → ROLE / OTHER
- DRF:
  - `IsAuthenticated` → AUTHN
  - `IsAdminUser` → ROLE(admin)
  - custom `BasePermission.has_permission` / `has_object_permission` → analyzed
  - `DEFAULT_PERMISSION_CLASSES` read from settings (literal lists only)
- FastAPI `get_current_active_superuser` style dependencies → analyzed (ROLE when they deny unless `is_superuser`)

### 7.7 Expected labels for the lab (development truth, §13.3)

| Operation (handler) | fixed | vulnerable | Why (vulnerable) |
|---|---|---|---|
| read (`read_document`) | BOUND | AUTHN_ONLY | `may_read` has the disjunct `actor != "guest"` |
| preview (`preview_document`) | BOUND | AUTHN_ONLY | full-record return under `may_read`; masked branch returns only `id`, `title` (allowed) |
| list (`list_documents`) | BOUND | AUTHN_ONLY | comprehension filter `may_read` |
| export (`export_document`) | BOUND | AUTHN_ONLY | the fall-through of `if public or actor in {"admin", owner}: return` gives `¬PUBLIC ∧ ¬ROLE ∧ ¬REL`; the 403 body takes the document under `actor != "guest"`, so only `AUTHN` holds |
| rename (`rename_document`) | BOUND | **LATE** | write, then `if not allowed: raise` |
| update (`update_document`) | BOUND | AUTHN_ONLY | `require_mutation` raise pruned (mode) |
| delete (`delete_document`) | BOUND | AUTHN_ONLY | same |
| admin-read (`read_users`) | BOUND | AUTHN_ONLY (BFLA) | `require_admin` raise pruned |
| admin-disable (`disable_user`) | BOUND | AUTHN_ONLY (BFLA) | same |

`/me` has no object (N/A). The control endpoints (`info`, `reset`, `snapshot`, `audit_events`) sit under `APIRouter(prefix="/_research", dependencies=[Depends(require_control)])` and are marked `internal: true` in the lab policy.

This is **development** data. The engine is developed against it, so it can't be reported as accuracy.

---

## 8. Intent policy (`policy.py`, `aegis-authz.yml`)

### 8.1 Schema v1

```yaml
schema_version: 1
target: aegis-bac-lab
approved_by: <name>          # null → every authz finding capped at MEDIUM
approved_at: 2026-12-04
principal:
  sources:
    - expr: "actor_for(request, required=True)"
    - expr: "actor_for(request)"
  roles:
    admin: {equals_literal: "admin"}          # actor == "admin"
  authn_only_checks:
    - {not_equals_literal: "guest"}
  # entry_decorators:              # optional: a project's own login decorators
  #   - {name: app.auth.authorize, gives: "role:admin", when: {ensure_admin: true}}
objects:
  document:                      # seed fields: id, owner, public, title, content
    owner_fields: [owner]
    public_flag: public
    sensitive_fields: [content]
  user:                          # seed fields: id, role, active, private_marker
    owner_fields: [id]
    sensitive_fields: [private_marker]
operations:
  - {endpoint: "GET /documents/{document_id}",          object: document, op: read,   allow: [owner, admin, public]}
  - {endpoint: "GET /documents/{document_id}/preview",  object: document, op: read,   allow: [owner, admin, public], otherwise_fields: [id, title]}
  - {endpoint: "GET /documents",                        object: document, op: list,   allow: [owner, admin, public]}
  - {endpoint: "GET /documents/{document_id}/export",   object: document, op: read,   allow: [owner, admin, public]}
  - {endpoint: "PUT /documents/{document_id}/title",    object: document, op: write,  allow: [owner, admin]}
  - {endpoint: "PATCH /documents/{document_id}",        object: document, op: write,  allow: [owner, admin]}
  - {endpoint: "DELETE /documents/{document_id}",       object: document, op: delete, allow: [owner, admin]}
  - {endpoint: "GET /admin/users",                      op: function, allow: [admin]}
  - {endpoint: "POST /admin/users/{user_id}/disable",   op: function, allow: [admin]}
  - {endpoint: "GET /me",                               op: none}
  - {endpoint: "* /_research/*",                        internal: true}   # APIRouter(prefix="/_research", dependencies=[Depends(require_control)])
```

`allow` vocabulary: `owner`, `admin` (or any declared role), `public` (reads only), `authenticated`, `any`. Plus `enforced_externally: true`.

### 8.2 Commands

- `policy check`: computes `expected_allowed` for every case in `rules/bac-matrix-v2.json` from the policy and the lab seed ownership, and compares. Any mismatch fails. This proves the policy and the existing case list say the same thing.
- `policy infer`: drafts a policy from:
  - route discovery
  - ORM models: SQLAlchemy `ForeignKey('user.id')` / relationship to the user model; Django `ForeignKey(settings.AUTH_USER_MODEL | User)` → `owner_fields`
  - OpenAPI security schemes when present

  The default for endpoints that fetch an owned model by path param is `allow: [owner]`. The output has `approved_by: null`. A human edits and approves it.

---

## 9. Injection analysis (`USER` kind)

### 9.1 Sources (`sources.yml` + adapters)

| Framework | Sources |
|---|---|
| Flask | `request.args/form/values/json/get_json()/data/files/headers/cookies/view_args`, route params |
| FastAPI | all handler params (path / query / body / header / cookie / Form / File / Pydantic fields), `Request.query_params/path_params/headers/cookies/json()/body()/form()` |
| connexion | operation params by OpenAPI, `request.get_json()` |
| aiohttp | `request.match_info/query/rel_url.query/post()/json()/text()/headers/cookies` |
| Django | `request.GET/POST/body/FILES/META/COOKIES/headers`, URL kwargs |
| DRF | `request.data/query_params`, `serializer.validated_data` (still USER; validation ≠ sanitization unless the field type sanitizes) |
| generic | `sys.argv`, `os.environ` (off by default; `taint.include_env_sources`), `input()` (off) |

**Typed-parameter sanitization (USER only, never OBJ_REF):**
- FastAPI / Pydantic `int`, `float`, `bool`, `UUID`, `datetime`, `Enum`, `Literal[...]`, `conint`
- `constr(pattern=...)` / `Field(pattern=...)` with an anchored pattern of safe chars `[A-Za-z0-9_-]` sanitizes for SQL / command / path
- Flask converters `<int:x>`, `<uuid:x>`
- Django `<int:pk>`

### 9.2 Sinks (`sinks.yml`; argument positions matter)

| Sink id | Calls | Arg | CWE | Severity |
|---|---|---|---|---|
| `sql.dbapi` | `Cursor.execute/executemany`, `Connection.execute` (sqlite3 / psycopg / pymysql) | 0 (SQL text, RAW) | 89 | HIGH |
| `sql.sqlalchemy.text` | `text(x)`, `session.execute(str)`, `engine.execute(str)`, `.from_statement(text)`, `literal_column(x)` | 0 | 89 | HIGH |
| `sql.django.raw` | `Model.objects.raw(x)`, `connection.cursor().execute(x)`, `.extra(where=[x])`, `RawSQL(x)` | 0 / `where` | 89 | HIGH |
| `cmd` | `os.system/popen`, `subprocess.*` with `shell=True` (arg 0) or a string command; list-form args only for the program position (arg0[0]) | 0 | 78 | CRITICAL |
| `code` | `eval`, `exec`, `compile`, `importlib.import_module` (MEDIUM) | 0 | 94/95 | CRITICAL |
| `path` | `open`, `os.open`, `pathlib.Path(...).open/read_*/write_*`, `send_file`, `send_from_directory` (arg 1), `FileResponse`, `os.remove/rename`, `shutil.*` | path args | 22 | HIGH |
| `ssrf` | `requests.*`, `httpx.*`, `urllib.request.urlopen`, `aiohttp.ClientSession.*` | url | 918 | HIGH |
| `deser` | `pickle.loads/load`, `yaml.load` (non-safe loader), `marshal.loads`, `shelve.open`, `jsonpickle.decode` | 0 | 502 | CRITICAL |
| `ssti` | `render_template_string`, `jinja2.Template(x)`, `Environment.from_string` | 0 | 1336 | HIGH |
| `redirect` | `redirect(x)`, `RedirectResponse(x)`, `HttpResponseRedirect(x)` | 0 | 601 | MEDIUM |
| `xss` (P2) | `Markup(x)`, `make_response(str)` with HTML, `HttpResponse(x)` content_type html | 0 | 79 | MEDIUM |

### 9.3 Sanitizers (`sanitizers.yml`)

| Kind of sanitizer | Examples | Cleans |
|---|---|---|
| type coercion | `int`, `float`, `uuid.UUID`, `bool`, `decimal.Decimal` | USER for all injection sinks |
| encoding | `shlex.quote` | USER for `cmd` only |
| | `markupsafe.escape`, `html.escape` | `xss` only |
| | `urllib.parse.quote` | `redirect` / `ssrf` path component only (MEDIUM) |
| parameterization | SQL placeholders with params (the tainted value never enters the text), SQLAlchemy expression builders, Django ORM filter kwargs / `Q` | USER for `sql.*` |
| path normalization guard | `real = os.path.realpath(join(base, x)); if not real.startswith(base): deny` (guard dominating the sink); `werkzeug.utils.secure_filename(x)` | `path` |
| allowlist guard | `if x not in ALLOWED: deny`, `if x in {...}:` sink inside, `re.fullmatch(SAFE, x)`, `x.isdigit()`, `x.isalnum()` | all USER sinks (`fullmatch` / `match` with `^...$` and a safe class) |
| URL guard | `urlparse(x).netloc in ALLOWED_HOSTS` dominating | `ssrf`, `redirect` |
| safe API | `yaml.safe_load`, `json.loads`, `ast.literal_eval` | not sinks |

Guard sanitizers use the same dominance machinery as authz guards (§3.4). A check placed after the sink does not sanitize.

---

## 10. Gate integration and pre-push

### 10.1 Gate integration

- `app/findings.py`: add `"Taint"` to `ACTIVE_TOOLS`. In `extract_findings`, normalize each taint finding with `add("Taint", rule_id, title, severity, path=..., line_number=sink_line, identity=(function_qualname, sink_signature, source_name, label), raw=finding)`. Line numbers are **not** part of the fingerprint, matching existing practice.
- `policy_engine.py`: add `analyze_taint(report, fail_on, block_on)`. Blocking = severity in `fail_on` **and** confidence ≥ `block_on`. MEDIUM / LOW are listed as warnings with their flows. Existing suppressions (tool / rule / path / expiry / approver) apply unchanged.
- `app/cli_runner.py::_execute_scan`: run Taint in **all presets** (quick included, because pre-push is the point). An engine exception or timeout → `mark_tool("Taint", "error")` → ERROR under strict. Write `taint-report.json`, and add it to `_cli_evidence_artifacts` so it is signed.
- `app/cli_reports.py::write_sarif_report`: emit `codeFlows[].threadFlows[].locations[]` from `flow` steps, with `kinds` (`source`, `sanitizer-missing`, `guard`, `sink`, `assumption`). GitHub then shows the step-by-step path in the PR.
- HTML report: a "Flow" block per taint finding (steps, guard DNF, leaky disjunct, policy entry, assumptions, fix hint).
- **Cross-tool grouping (P2, reporting only):** when a Taint finding and a Ruff / Semgrep / CodeQL finding share file + sink line + CWE family, group them in the report as one issue with `corroborated_by`. Blocking logic stays unchanged. This addresses the "BLOCKING FINDINGS (2) for one bug" review issue without changing gate semantics.

### 10.2 Fail-closed fixes (review issues)

- `install_hook` writes a hook that reads the pre-push stdin refs and runs:
  `aegis scan "$REPO_DIR" --preset quick --changed --push-refs-stdin --strict`
- `scan.strict` is already read from config (`app/cli_runner.py::_execute_scan`, default `False`). Set `scan.strict: true` in the shipped `aegis.yml` and as the `action.yml` default. Add a `--no-strict` flag so a CLI run can opt out explicitly. Document the change in `CHANGELOG.md`. Update `tests/test_action.py` and `tests/test_cli.py`.

### 10.3 Incremental mode (`incremental.py`)

1. **Base:** from pre-push stdin (`<local_ref> <local_sha> <remote_ref> <remote_sha>`). If `remote_sha` is all zeros, use `git merge-base local_sha origin/HEAD`. Without stdin, use `git merge-base HEAD @{upstream}`. On failure, do a full scan.
2. **Changed functions:** `git diff --unified=0 base..local_sha -- '*.py'` → changed line ranges → enclosing function qualnames (plus module top-level).
3. **Cache:** `.aegis/cache/taint/<engine_version>-<models_hash>-<policy_hash>/`, JSON only (never pickle; the cache directory is inside a repo that may be hostile). Per file: content hash, function list, summaries, route table entries. Add `.aegis/cache/` to the default `.gitignore` guidance.
4. **Recompute:** summaries of changed functions; walk reverse call edges and recompute callers whose inputs changed, until no summary changes.
5. **Findings:** re-derive findings for every handler whose transitive summary set changed. Reuse cached findings elsewhere. The gate decision considers all findings (cached + new), so the push result equals a full scan.
6. **Fallbacks:** cache miss / corrupt → full scan. Full scan over the time budget → ERROR under strict.
7. **Correctness property test (Hypothesis):** apply random edit sequences to fixture repos (insert / remove guard, move statement, rename function, add call, add route). After each edit, `incremental == full` byte-for-byte on the findings JSON. 200 examples in CI, 2,000 nightly.

---

## 11. Dynamic proof (CI stage)

1. **Merge** `bac-phase0-target-runner` into `taint-engine` (Phase 0). This also fixes the thesis's reproducibility claim: Read-back code must be on the branch that is cited.
2. **Owner-view diff with volatile calibration** (extend `app/bac_target.py`):
   - Before: the owner GETs `readback_path` twice, and the JSON paths whose values differ are marked volatile.
   - The attacker request is sent.
   - After: the owner GETs again. A diff on non-volatile paths = effect observed.
   - Record the before, after and volatile sets in evidence.
   - Keep the existing `title == marker` check as a special case.
3. **Effect probes:** a new optional case field `effect`:
   - `{"type": "status", "path": ..., "actor": "owner", "expect": 404}` for deletes
   - `{"type": "login", "actor": "owner", "password_from": "attacker_body.password"}` for credential changes (VAmPI password)
4. **Case emission:** `aegis taint scan --emit-target-cases FILE` writes target cases for every static authz suspect.
   - Method and path template come from the route; actors come from the policy roles.
   - Object ids come from a policy `fixtures:` block (owner → object id).
   - The output has `reviewed: false`. The runner refuses unreviewed targets, which keeps a human in the loop.
5. **VAmPI target:**
   - Run it with `docker run --rm -p 127.0.0.1:5000:5000 -e vulnerable=<0|1> erev0s/vampi@<pinned digest>`, or run from pinned commit `f16052d`.
   - `scripts/vampi_setup.sh` populates the database, registers two users and two books, logs in, and exports the tokens as env vars named in the target file (`value_env`).
   - The target file goes in `benchmarks/taint/targets/vampi-v1.json` (loopback only, which the runner already enforces).
6. **Fusion:** `aegis taint fuse` applies the §3.9 table and writes `taint-fused.json`. Fused findings feed the gate exactly like static ones (PROVEN / WRONG_CHECK block; SUSPECT warns) and are signed into the evidence bundle.

---

## 12. Testing strategy (Stream A)

| Layer | Tests |
|---|---|
| CFG | golden tests per construct (§6.3): expected node and edge lists, and dominator trees for 20+ snippets |
| consts | assumption folding, pruning, `int(os.getenv(..., '1'))` |
| callgraph | closures (lab), methods / MRO, imports, decorators (project + modeled), `Depends`, partial |
| engine | per transfer rule; containers; string ops; shape flag; summaries across 3-deep helper chains; recursion (SCC); limits |
| guards | DNF conversion incl. negation, set expansion, helper `returns_bool` substitution, 64-disjunct cap |
| authz | each label with a minimal fixture; LATE ordering; BFLA; BOPLA `otherwise_fields`; scoped / SELF fetches for SQLAlchemy, Django, DRF, dict, DB-API |
| injection | per sink class: ≥3 vulnerable + ≥3 safe fixtures (one type-sanitized, one guard-sanitized, one parameterized / safe API), written before implementation |
| frameworks | route discovery golden lists: lab, VAmPI (all `operationId`s in `openapi3.yml`), microblog, fastapi-template; Django / DRF / aiohttp fixtures |
| policy | schema validation errors; `policy check` vs `bac-matrix-v2.json` passes for the lab policy |
| report | SARIF validates against schema 2.1.0; deterministic JSON (run twice, compare bytes) |
| gate | `aegis scan <fixture-vuln> --preset quick --strict` → exit 1 with a flow printed; fixed → 0; injected engine crash → 2; suppression works; evidence verifies |
| incremental | Hypothesis property `incremental == full` |
| robustness | engine over the 5 Python repos + CPython `Lib/` (any installed copy): no crash, all limits respected, time recorded |

Fixtures live in `tests/taint/fixtures/<area>/<case>.py` with `<case>.expected.json` (labels and sink lines only, not full flows, so refactors don't churn the goldens).

**Data hygiene:** development fixtures are written by the team. Held-out targets (§13.1) never appear in `tests/taint/fixtures`.

---

## 13. Evaluation (Stream B builds the harness; runs happen at freeze)

### 13.1 Data roles (fixed in TAINT_PROTOCOL.md, tag `taint-protocol-v1`)

| Role | Data |
|---|---|
| Development (tune freely) | `tests/taint/fixtures/**`, BAC lab, microblog, OWASP Benchmark Python **dev split** (30%), `benchmarks/codeql-heldout-v1..v3.json` Python cases (authored by the team, so dev / regression only) |
| Held-out (run once at freeze) | OWASP Benchmark Python **held-out split** (70%), VAmPI (vuln=1 / 0), full-stack-fastapi-template, pygoat, dvpwa, advisory pairs (§13.4) |

**Split:** stratified by category, seed `20261204`, written to `benchmarks/taint/owasp-python-split-v1.json` and hashed in the protocol.

### 13.2 Ground truth protocol

- For each held-out authz target, two team members independently fill `benchmarks/truth/<target>-authz-v1.json`. Per endpoint they record: object, operation, expected label in each mode (or BOUND / violation), reason, and the source lines inspected.
- This happens **before** the engine is run on that target.
- Compute Cohen's κ. Adjudicate disagreements in a logged entry. Freeze with tag `taint-truth-v1`.
- VAmPI note: some issues stay vulnerable in both modes (the `_debug` endpoint is described as such by VAmPI's own `app.py`). Label what the code does, not what the mode flag promises.
- Policies for held-out targets (`vampi.authz.yml`, …) are written from the application's intended behavior (README / API docs), **not** from the engine's output. They are approved and frozen with the truth.

### 13.3 E0 Development sanity (not reported as accuracy)

- Lab: the 18-cell table in §7.7.
- Dev split of OWASP Benchmark Python: per-category numbers, used for tuning only.

### 13.4 Experiments

| ID | Question | Method | Metrics |
|---|---|---|---|
| **E1** | Injection accuracy vs tools | OWASP Benchmark Python held-out split; detectors: Aegis-Taint (HIGH tier and all tiers separately), Semgrep OSS (pinned `p/python` snapshot + Aegis rules), Bandit, Ruff `S` rules, Pysa, CodeQL `python-security-extended` (academic-research use) | per category: TP / FP / TN / FN, TPR, FPR, Benchmark score (TPR−FPR), Wilson 95% CI; paired McNemar (exact) Aegis vs each baseline on the same cases |
| **E2** | Authorization detection on code we didn't write | VAmPI vuln=1 & vuln=0, fastapi-template (expected mostly BOUND: false-positive check), pygoat, dvpwa; detectors: Aegis-Taint vs Semgrep / Bandit / CodeQL (expected near zero, reported) | per endpoint label agreement with truth; violations found / missed; false alarms; κ of truth |
| **E3** | Real bugs: catch the vulnerable, stay quiet on the fix | advisory vuln/fix commit pairs (§13.5) | flagged-on-vuln (at the fixed function), silent-on-fix, both, with CIs |
| **E4** | Which levers matter | `--ablate` each: `kinds` (single taint kind), `guards` (no guard sanitizers / no dominance), `dnf` (atom-mention check instead of disjunct rule), `interproc` (no summaries), `confidence` (block all tiers), `assume` (no constant folding), `fieldsens` (no field / BOPLA) | Δ precision / recall on E1–E3 |
| **E5** | Fast enough for pre-push | 5 Python repos; replay the last 30 commits each as pushes (`--changed`) + full scans | median / p95 time, peak RSS, cache size; `incremental == full` check on every replay |
| **E6** | Does proof reduce false blocking | lab + VAmPI: static-only vs dynamic-only vs fused | blocked-correct, blocked-wrong, missed; HTTP requests sent (all matrix cases vs emitted suspects) |
| **E7** | Gate functions (existing 4.4, kept) | the existing six CLI tests re-run on the new version, plus: Taint block, Taint ERROR under strict, pre-push hook end-to-end | exit codes |

Count per **case / endpoint, never per repeated run**. Deterministic repeats are reproducibility checks only.

### 13.5 Advisory pairs (`scripts/collect_advisories.py`)

1. Query GitHub's global advisory database: `gh api -X GET /advisories -f ecosystem=pip -f type=reviewed -f cwes=<list> --paginate`.
   - CWE lists: authz 639, 862, 863, 285, 284, 425; injection 89, 78, 22, 918, 502, 94, 1336, 601.
2. Keep advisories with a fix commit in `references` (GitHub commit URL) whose repo is a web application or framework-based service (Flask / Django / FastAPI / aiohttp import present).
3. For each: pin `vuln_sha` (parent of the fix) and `fix_sha`. Two members independently mark the vulnerable function(s) from the fix diff → `benchmarks/truth/advisories-v1.json`. κ, then adjudicate.
4. Target 30–40 pairs (≈ half authz). Report the selection funnel (found → with fix commit → web app → parseable → included) so selection bias is visible.

### 13.6 Statistics and outputs

- `scripts/render_taint_results.py` produces Markdown tables + CSV + PNG figures (matplotlib) into `benchmarks/results/taint-<date>/` and `docs/research/figures/`.
- Every result JSON records: engine commit, models hash, policy hash, truth hash, split hash, tool versions, command lines and hardware.
- Use Wilson intervals for proportions, exact McNemar for paired detector comparisons, Cohen's κ for labels. With n < 20 per category, say "too few cases to compare" instead of ranking.

---

## 14. Phases, schedule, acceptance

Dates are 2026-12-03 (Thu) to 12-11 (Fri). A = Stream A (engine), B = Stream B (evaluation).

| Date | Stream A | Stream B | Gate |
|---|---|---|---|
| 12/3 PM | **P0** | B0 | tag `taint-protocol-v1` |
| 12/4 | **P1** frontend | B1 harness + baselines install | |
| 12/5 | **P2** engine + injection | B2 truth labeling (VAmPI, fastapi-template, pygoat, dvpwa) | tag `taint-truth-v1` (authz targets) |
| 12/6 | **P3** authz + policy; **P4** interproc + gate (start) | B3 advisory collection + labeling | **Checkpoint A** (end of day) |
| 12/7 | **P4** finish; **P5** Django / DRF / aiohttp | B3 finish (tag `taint-truth-v2`) | |
| 12/8 | **P6** dynamic proof + fusion | B4 dry-run harness on dev data | **Checkpoint B** (noon); **FREEZE** (evening) |
| 12/9 | **P7** held-out runs E1–E7, results | render tables / figures | results commit |
| 12/10 | **P8** thesis rewrite + defense docs | review numbers vs text | |
| 12/11 | buffer, final checks, submit | | |

### P0: Repo preparation (12/3 PM)

- Create branch `taint-engine` from `main`. Merge `bac-phase0-target-runner` and resolve conflicts. `make verify-fast` passes.
- Skeleton files from §5.1 (docstring only) and the `tests/taint/` layout. Add the `taint:` section to `aegis.yml` (disabled until P4).
- Write `docs/research/TAINT_PROTOCOL.md` from §1, §13 (data roles, splits, metrics, success criteria, baselines, freeze rules) → tag `taint-protocol-v1`.
- Start `docs/research/TAINT_DECISIONS.md`.
- **Accept:**
  - `uv run pytest -q` passes
  - `aegis bac verify --help` works on the new branch
  - protocol tagged

### P1: Frontend (12/4)

`loader.py`, `cfg.py`, `dominance.py`, `consts.py`, `callgraph.py` (closures, module, imports, methods, decorators, `Depends`), and adapters `flask.py`, `fastapi.py`, `connexion.py` (routes only).

**Accept:**
- CFG / dominance golden tests (≥ 20 snippets incl. try / finally, match, comprehension, async)
- assumption pruning tests
- route discovery golden lists for the lab, VAmPI (every `operationId` in `openapi3.yml`), microblog and fastapi-template
- loader survives all 5 Python repos (no crash; parse errors listed)

### P2: Engine + injection (12/4–12/5)

`engine.py` (intra + summary data structures), the `USER` kind, models YAML for sources / sinks / sanitizers / propagators, guard sanitizers via dominance, the shape flag, flow reconstruction, `report.py` (JSON / text / SARIF codeFlows), `aegis taint scan` / `explain`.

**Accept:**
- injection fixtures, ≥ 6 per P0 sink class, all pass
- SARIF validates
- deterministic output
- the dev split of OWASP Benchmark Python runs end-to-end through the harness (numbers recorded as dev only)

### P3: Authorization (12/5–12/6)

`principal.py`, `guards.py` (atoms, DNF, set expansion, negation, helper `returns_bool` / `deny_unless`), `authz.py` (fetch classification for dict / SQLAlchemy / DB-API, labels, LATE, BFLA, BOPLA `otherwise_fields`), `policy.py` (schema, `policy check`), and `rules/taint/policies/bac-lab.authz.yml`.

**Accept:**
- **Lab 18/18** (§7.7) with `--assume mode=fixed|vulnerable`
- `policy check` vs `bac-matrix-v2.json` passes
- authz fixtures for each label pass
- leaky-disjunct text present in findings

### P4: Interprocedural + gate + pre-push (12/6–12/7)

- SCC fixpoint and full summary application; confidence tiers; limits.
- Gate integration (§10.1), fail-closed fixes (§10.2), `incremental.py` and the hook.

**Accept:**
- 3-deep helper chain fixtures pass, plus a recursion fixture
- `aegis scan` on lab-vulnerable fixture repo → exit 1 with flows; fixed → 0; engine fault → 2
- suppressions apply
- evidence bundle includes `taint-report.json` and verifies
- Hypothesis `incremental == full` (200 examples) passes
- the hook end-to-end test (temp git repo with a bare remote) blocks a vulnerable push
- `make verify-fast` green

#### Checkpoint A (end of 12/6)

- **Pass condition:** P1–P3 accepted, P4 gate integration working (incremental may be in progress).
- **If missed:** apply cut list steps 1–2 (§17) immediately.

### P5: More frameworks (12/7)

`aiohttp.py`, `django.py` (urls, FBV, CBV, DRF views / viewsets / routers / permissions / `get_queryset` / `get_object`), Django ORM fetch models, raw-SQL scoping parser, `policy infer`.

**Accept:**
- adapter fixtures (Django / DRF / aiohttp: ≥ 5 each incl. a scoped `get_queryset`, an `IsAdminUser`, a custom `has_object_permission`)
- engine runs on pygoat and dvpwa without crash (no label checks: held-out)

### P6: Dynamic proof + fusion (12/7–12/8)

`bac_target.py` extensions (§11.2–11.4), `scripts/vampi_setup.sh`, `benchmarks/taint/targets/vampi-v1.json`, `fuse.py`, fused findings in the gate and evidence.

**Accept:**
- lab-vulnerable: every write / delete / read suspect that has a corresponding case is PROVEN
- lab-fixed: none proven
- owner-view diff ignores injected volatile fields (test with a timestamp field)
- VAmPI pipeline executes end-to-end on a smoke case (no result recorded before freeze)

#### Checkpoint B (12/8 noon) and FREEZE (12/8 evening)

- Fix the engine commit, `rules/taint/**` hash and policies. Tag `taint-freeze-v1`.
- After the freeze, only bug fixes are allowed, reported as post-freeze in a separate column.

### P7: Held-out runs (12/9)

Run E1–E7 with `scripts/run_taint_benchmark.py --suite all --frozen taint-freeze-v1`, then render tables and figures. Commit the results.

### P8: Thesis and defense (12/10)

- Rewrite chapters following §15.
- Write `TAINT_EXPLAINED.md` (Korean).
- Mock defense with the questions in §16.
- Also fix the earlier review items: `[직접 입력]` placeholders, "예비 결과", the undefined risk index, per-scenario reporting, baselines described as reimplementations, and the Ch.1 claims.

### Phase E: Stream B detail

| Step | Work |
|---|---|
| **B0** (12/3) | Clone and pin OWASP Benchmark Python (confirm the current repository location and `expectedresults` file format first). Write the stratified split. Draft the protocol with Stream A. |
| **B1** (12/4) | `scripts/run_taint_benchmark.py` (suites: `owasp-python`, `authz-targets`, `advisories`, `speed`, `gate`). Scorer for the Benchmark expected-results CSV (map findings to test cases by file / function name; category ↔ CWE map). Baseline runners (Semgrep, Bandit, Ruff, Pysa, CodeQL) with pinned versions. Stats module (Wilson, McNemar, κ). Unit tests in `tests/taint_eval/`. |
| **B2** (12/5) | Authz truth for VAmPI, fastapi-template, pygoat and dvpwa (two people, independent) → κ → adjudicate → tag `taint-truth-v1`. Write the held-out policies from app docs. |
| **B3** (12/6–12/7) | Advisory collection, selection funnel, independent labeling, adjudication → tag `taint-truth-v2`. |
| **B4** (12/8) | Full dry run of every suite against **dev** data only, to prove the harness works before the freeze. |

---

## 15. Thesis integration

**New research questions:**
- **RQ1:** Does kind-aware, guard-aware taint analysis reach higher precision than pattern-based and single-kind tools on the same injection benchmark, at comparable recall? (E1, E4)
- **RQ2:** Can binding analysis find authorization defects (BOLA / BFLA), including authenticated-but-unauthorized and write-before-check, in code the authors did not write? (E2, E3, E4)
- **RQ3:** Is the analysis fast enough for a pre-push gate, with incremental results identical to full analysis? (E5)
- **RQ4:** Does dynamic proof reduce false blocking of static authorization findings? (E6)

**Chapter map:**
- 제1장 서론: problem (pre-push, private code, accuracy), RQ1–4, contributions
  - (1) authorization-aware taint analysis with kinds and the binding rule
  - (2) the engine with incremental pre-push mode
  - (3) static-dynamic fusion
  - (4) the gate with signed evidence
- 제2장 관련 연구: taint analysis (IFDS / summary-based, Pysa, CodeQL, Semgrep taint mode); access-control analysis (MACE, BolaRay) and black-box tools (Autorize, RESTler, BOLABuster); test oracles; signed evidence
- 제3장 제안 방법: 3.1 게이트 개요 · 3.2 권한 인지형 오염 분석 (kinds, binding rule, labels; figures) · 3.3 구현 (engine, adapters, summaries, incremental) · 3.4 실행 증명과 융합 · 3.5 서명 증적
- 제4장 평가: 4.1 protocol · 4.2 E1 · 4.3 E2 · 4.4 E3 · 4.5 E4 · 4.6 E5 · 4.7 E6 · 4.8 E7
- 제5장: conclusions per RQ; limits (§2.2, assumptions, policy dependence, Python only); future work (Rust / IFDS core, JS / TS, second-order flows)

**Figures:**
1. architecture (§4)
2. kind table with the `doc_id: int` example
3. DNF example (`may_read` vulnerable vs fixed)
4. a LATE flow (rename) as rendered in the terminal and in GitHub SARIF
5. E1 per-category bars with CIs
6. E4 ablation chart
7. E5 time distribution

Suggested title: *Aegis: 권한 인지형 오염 분석 기반의 푸시 전 보안 게이트*.

---

## 16. Defense preparation

`docs/research/TAINT_EXPLAINED.md` (Korean, English terms in parentheses) explains §3 with the lab and VAmPI examples. Every team member must be able to answer these **without notes**:

1. What is a taint kind, and why does `int()` clean USER but not OBJ_REF?
2. What does "a guard dominates a sink" mean? Show it on the rename handler.
3. Why DNF? Walk through `may_read` in vulnerable mode.
4. How is LATE detected?
5. Why does Aegis need a policy file, and what happens without one?
6. What makes a finding HIGH confidence, and why does only HIGH block?
7. How is the incremental mode proven to give the same result as a full scan?
8. Why build your own engine instead of a CodeQL query? (ownership of the method; the CodeQL license limits private-code use outside research; pre-push speed)
9. How did you avoid tuning on your test data? (data roles, freeze tag, post-freeze column)
10. What is the false-positive rate of the blocking tier on E1, and its confidence interval?
11. Where does the analysis give up (OPAQUE), and why is that safer than guessing?
12. What did VAmPI's ground truth look like, and how did two labelers agree (κ)?
13. How does BolaRay differ from your approach? (BolaRay infers authorization models from code; Aegis checks code against a declared policy and adds runtime proof)
14. What can the signature prove, and what can't it prove?
15. What happens if the analyzer crashes during `git push`?

---

## 17. Cut list (apply in order if a checkpoint is missed)

1. P2-priority sink classes (`xss`, `xxe`, `ldap`) and cross-tool grouping.
2. `policy infer` (keep the hand-written policies).
3. P5 Django / DRF. Keep aiohttp if it's done. pygoat drops from E2 and that is stated in the thesis.
4. P6 effect probes and case emission (keep owner-view diff on the lab only). E6 becomes lab-only.
5. E3 size: reduce to the pairs labeled so far (report the funnel).
6. Pysa / CodeQL baselines (keep Semgrep, Bandit, Ruff).

**Never cut:**
- the data-role separation and freeze
- E1 with at least Semgrep and Bandit baselines
- E2 on VAmPI
- E4 ablations for `kinds`, `guards`, `dnf`
- honest reporting of misses

---

## 18. Risks

| Risk | Signal | Response |
|---|---|---|
| Engine precision is poor on OWASP Benchmark Python | dev split FPR > 20% in a category | inspect the dev failures; fix models; if not fixable by freeze, report it and narrow the claim to the categories that hold |
| Benchmark Python is an early release (v0.1) | odd categories, label issues | report the version and caveat; rely on E2 / E3 for the authz claim |
| DNF blow-up / complex guards in real code | many OPAQUE on fastapi-template / pygoat | OPAQUE is reported honestly; show the OPAQUE rate per target |
| Policy writing takes too long | B2 slips | write held-out policies only for endpoints in the truth file |
| Incremental bugs | property test fails | ship full-scan mode for the hook (`--changed` off) and report E5 for full scans only |
| Django / DRF too large | P5 not accepted 12/7 | cut-list step 3 |
| Team can't explain the engine | mock defense fails | Phase 8 time is reserved; `TAINT_EXPLAINED.md` is mandatory |
| Read-back merge conflicts | P0 overruns | rebase the branch's 1–2 relevant commits instead of a full merge; log it |

---

## Appendix A: `aegis.yml` additions

```yaml
taint:
  enabled: true
  policy: rules/taint/policies/<target>.authz.yml
  block_on: high            # high | medium | low
  assume: {}                # e.g. {mode: vulnerable} or {app.vuln: 1}
  principal_sources: []     # extra expressions
  deny_statuses: [401, 403, 404]
  include_env_sources: false
  max_file_bytes: 1000000
  timeout: 120
scan:
  strict: true              # new default (§10.2)
```

## Appendix B: Finding JSON (example)

```json
{
  "tool": "Taint",
  "rule_id": "authz.bola.late",
  "kind": "UNBOUND_OBJ",
  "label": "LATE",
  "cwe": 639,
  "severity": "HIGH",
  "confidence": "HIGH",
  "endpoint": "PUT /documents/{document_id}/title",
  "function": "app.bac_lab.create_bac_app.<locals>.rename_document",
  "path": "app/bac_lab.py",
  "line": 214,
  "flow": [
    {"role": "source", "line": 204, "code": "document_id: Identifier", "note": "path parameter → OBJ_REF (USER removed by anchored pattern)"},
    {"role": "fetch",  "line": 208, "code": "document = document_for(document_id)", "note": "closure store lookup → UNBOUND_OBJ"},
    {"role": "sink",   "line": 214, "code": "state = {**state, \"documents\": {..., document_id: updated}}", "note": "write to non-local store"},
    {"role": "guard",  "line": 215, "code": "if not allowed: raise HTTPException(403)", "note": "binding check after the write"}
  ],
  "guards": [{"line": 209, "dnf": "ROLE(actor,admin) ∨ REL(actor,document.owner)", "dominates_sink": false}],
  "policy": {"endpoint": "PUT /documents/{document_id}/title", "allow": ["owner", "admin"], "approved": true},
  "assumptions": {"mode": "vulnerable"},
  "fix_hint": "Raise when `not allowed` (line 215) before the write at lines 213-214.",
  "fingerprint": "<sha256>"
}
```

Line numbers match `app/bac_lab.py` at `ea83a7f`. In fixed mode, the folded test at line 210 (`if not allowed: raise`) dominates line 214, so the label is BOUND.

## Appendix C: Model file format (example)

```yaml
# rules/taint/models/sinks.yml
- id: sql.dbapi
  kind: USER
  cwe: 89
  severity: HIGH
  match:
    method: [execute, executemany]
    receiver_types: [sqlite3.Cursor, sqlite3.Connection, psycopg.Cursor, pymysql.cursors.Cursor]
    receiver_unknown: medium        # method-name-only match → MEDIUM
  args: [0]
  shape: RAW
# rules/taint/models/fetches.yml
- id: sqlalchemy.filter_by.first
  match: {chain: ["*.query.filter_by", "first|one|one_or_none|first_or_404"]}
  predicates: kwargs               # each kwarg is (column = value)
  result: object
- id: dict.store.get
  match: {method: [get, __getitem__], receiver_scope: [closure, global, class]}
  predicates: key
  result: object
```
