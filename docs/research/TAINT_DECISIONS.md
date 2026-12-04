# Taint Engine Decisions Log

Deviations from `TAINT_ENGINE_PLAN.md`, adjudications and freeze-file changes.
Format: date · decision · reason · covering test.

## 2026-12-03 · P0

- **Read-back merge was a fast-forward.** `bac-phase0-target-runner` (`1edcd3d`) is
  one commit ahead of `main` (`ea83a7f`), so `taint-engine` fast-forwards to it; no
  conflicts. Covered by `tests/bac/test_target.py`.
- **Stream A works in worktree `../aegis-taint`.** The primary checkout had unrelated
  uncommitted edits on `main`; a separate worktree keeps them out of the branch.
- **OWASP split hash recorded on generation, not in the protocol text.** The split is
  produced in B0 after the protocol tag. It is deterministic in (pinned Benchmark
  commit, seed `20261204`); its SHA-256 is appended here when generated
  (`TAINT_PROTOCOL.md` §4).
- **`app.taint` joins coverage `source` in P1, not P0.** Skeleton modules hold only
  docstrings; adding them before they have code adds nothing to the measured set.
- **`taint.enabled: false` and `taint.policy` omitted in `aegis.yml`** until P4 wires
  the engine into the gate and P3 adds the lab policy (plan §14 P0).

## 2026-12-03 · P1

- **`finally` is one node set, not duplicated** (the §6.3 option to document). Normal,
  return, raise, break and continue paths all join at its first statement; each pending
  jump leaves from its end. Edges carrying an exception into it are labeled `exc`.
  Covered by `tests/taint/test_cfg.py` (`try_finally_return`, `try_except_finally_reraise`,
  `break_through_finally`).
- **Implicit exceptions only inside `try` bodies.** Every node in a `try` body gets an
  `exc` edge to each handler (stopping at a bare / `Exception` / `BaseException`
  handler); elsewhere only `raise` and a failing `assert` reach the exceptional exit.
  The `with` exit node sits on the normal path only. Covered by `try_handlers_catch_all`, `with`.
- **Unreachable statements keep their nodes but lose their edges**, both after `return`
  and after assumption pruning, so node ids stay stable. Covered by
  `test_unreachable_node_is_not_dominated`, `test_pruned_branch_body_is_unreachable`.
- **Assumption scope.** Bare keys match only parameters and closure variables; module
  globals need the qualified key (`app.vuln`), as §6.5 says. Besides assumptions,
  pruning folds module globals assigned exactly once to a constant (`DEBUG = False`);
  any `global` rebinding disqualifies them. Class-attribute defaults
  (`settings.API_V1_STR`) are never folded for pruning, because the environment may
  override them, but route discovery reads them as the declared path. Covered by
  `tests/taint/test_consts.py`.
- **Imports are collected module-wide**, including function-local ones (microblog
  registers blueprints from imports inside `create_app`). Star imports bring in
  `__all__`, or else every public top-level name (assignments too, not only defs:
  VAmPI's `from api_views.json_schemas import *` imports assignments). Covered by
  `tests/taint/test_loader.py`.
- **Module names** walk up through `__init__.py` packages; a file outside any package
  is named by its stem (`backend/app/...` → `app....`, matching how the template
  imports itself). A name collision falls back to the root-relative dotted path.
- **Code units.** Module bodies are units (qualname = module name); lambdas are named
  `<lambda@line:col>`; for conditional duplicate defs the first one wins. Calls inside
  class bodies (not methods) are not recorded. `obj.m()` is also resolved when `obj`
  is a module-level `obj = Class()` instance.
- **fastapi-template `backend/app/api/deps.py` does not parse on Python 3.11–3.13.** It
  uses PEP 758 `except A, B:` (3.14). It is listed as a parse error, so the template's
  `Depends(...)` targets in `deps.py` cannot be resolved and that route golden omits
  dependencies. Dependency discovery is covered by fixtures
  (`test_fastapi_router_prefixes_and_dependencies`, `test_fastapi_depends_default_and_annotated_alias`).
- **Real-repository route goldens live in `tests/taint/golden/`, not
  `tests/taint/fixtures/`.** They are route lists (method, path, handler) checked by
  hand against the pinned sources, with no labels, so §12's data hygiene for held-out
  targets holds. The pinned checkouts are not vendored. Tests read them from
  `$AEGIS_TAINT_REPOS/<name>` (cloned at the `benchmarks/repositories-v1.json`
  commits) and skip otherwise.
- **connexion specs** are read with `yaml.safe_load` only when they resolve inside the
  project root and are at most 1 MB. A route's line is that of its `operationId`.

## 2026-12-03 · P2

- **Guard sanitizers refine the branch edge, not a separate dominance query.** A guard's
  cleaned value flows along the edge where the guard holds; at joins it is unioned with
  uncleaned values. So a sink sees only cleaned facts iff every path to it crossed the
  guard edge, which is §3.4's "dominates and lies in the allow region". A check after
  the sink does not sanitize. Covered by `sql_guard_after_sink`, `*_safe_allowlist`,
  `*_safe_guard`, `code_safe_fullmatch`, `path_safe_realpath_guard`.
- **Noreturn calls start `deny_exits.yml` now.** `abort()` / `sys.exit()` end a path;
  without that, `if not ok: abort(400)` cannot sanitize. P3 extends the file with deny
  exits. Comprehension `if` filters and `x if c else y` tests do not sanitize yet.
- **Fixture expectations are inline `# expect: <rule> [confidence]` markers**, not
  `<case>.expected.json`. Same content (rule and sink line), half the files, and the
  line can't drift from the code. Covered by `test_injection_fixture`.
- **Sink model deviations from §9.2.** `send_from_directory` is not a path sink (Werkzeug
  `safe_join` rejects traversal). `cmd` and `path` are two YAML entries each (shell vs
  list form; one- vs two-path calls); `importlib.import_module` is `code.import` (MEDIUM
  severity). `xss` (marked P2-priority in §9.2) is deferred. Env sources (`sys.argv`,
  `os.environ`, off by default) wait for the P4 config wiring.
- **Summaries are applied already.** `param→return`, `param→sink` and `source→return`
  compose at call sites with argument substitution, bottom-up over SCCs
  (`sql_helper_summary`). Store/closure effects and the 3-deep tests stay in P4.
- **API grows by phase.** `analyze_project(root, config)` only; `policy`, `changed`,
  `cache_dir`, `ablate` arrive with P3/P4/E4. `TaintConfig` omits `principal_sources` and
  `deny_statuses` until P3.
- **One witness per (origin, shape, cleaned) key**, the shortest (ties broken by step
  order), instead of up to three origins per path. Deterministic and bounded.
- **Limits.** 20,000 facts per point or 50 worklist steps per CFG node → function marked
  (`facts_cap` / `iteration_cap`), findings through it LOW. Access paths are truncated at
  `max_access_path` without a LOW downgrade yet.
- **Fingerprint identity** = rule, sink function, sink callee + argument, sink code text,
  source kind (no line numbers). Two textually identical sinks in one function merge.
- **connexion parameters are all USER** (OpenAPI types are not read for sanitization).
- **`aegis taint scan` exits 1 on any HIGH-confidence finding**, 0 otherwise, 2 on error.
- **SARIF schema vendored** (`tests/taint/golden/sarif-schema-2.1.0.json`, OASIS errata01);
  `jsonschema` comes from the `scanner` extra, so the test uses `importorskip`.
- **Known false positive:** allowlisting by `v = TABLE.get(name); if not v: deny` is not
  a guard yet (seen in `app/routes/artifact_routes.py`); candidate for P3's guard work.
- **Robustness:** CPython 3.13 `Lib/` (568 modules, 14,868 functions): 16 s, 445 MB RSS,
  no limits hit, no crash. This repo: 5.7 s.
- **Not done in P2:** the OWASP Benchmark Python dev-split run needs Stream B's harness
  (`taint-eval`, not started). Real-repo checkouts (`AEGIS_TAINT_REPOS`) were not on disk.

## 2026-12-03 · P3

- **Lab 18/18** (§7.7) with `--assume mode=fixed|vulnerable` and `rules/taint/policies/bac-lab.authz.yml`.
  Covered by `tests/taint/test_authz.py::test_lab_truth_table`.
- **Authz runs as its own per-handler pass (`authz.py`), not inside the USER worklist.** A `Scope`
  is one function under one binding of its parameters: pruned CFG, dominators, and a
  flow-insensitive map from local names to value tags (principal, OBJ_REF, unbound object /
  collection, object field, object data). Helpers are evaluated in their own Scope under the
  call site's argument tags and constant arguments, memoized per (function, arguments, policy
  vocabulary), inlining depth ≤ 4. That memo is the §6.8 parameterized summary for authz; no
  separate `FunctionSummary` type. Recursion returns TRUE / no tags at the cycle.
- **Object data remembers where it was read.** A data tag carries the CFG nodes it passed
  through; a read sink's A(s) conjoins A(n) for each, so `x if c else y` and comprehension
  filters condition the value (the export leak, `list_documents`). Containers and calls copy
  data but drop object identity, so `dict(document)` taken in a dead branch does not resurface.
- **REL binds any object fetched in the handler**, not the specific object the sink touches.
  Sufficient for single-object handlers; multi-object handlers can be over-approved.
- **Policy `case:` field** maps each operation to the `rules/bac-matrix-v2.json` operation
  name. `policy check --seed lab` reads the lab's own `_seed()` (Aegis code, not a target).
  Covered by `test_policy_check_matches_bac_matrix`, `test_policy_check_reports_mismatch`.
- **Lab policy ships `approved_by: null`**, so lab findings stay MEDIUM until a team member
  approves it; `test_approved_policy_makes_lab_findings_high` covers the HIGH path.
- **Principal sources are matched by shape, ignoring arguments** (`actor_for(request)` and
  `actor_for(request, required=True)` match either entry). Defaults in `sources.yml`
  (`principal:`): Flask-Login / JWT names, `get_current_user()`-style dependencies. A FastAPI
  `Depends(f)` parameter is the principal when `f` matches a shape or returns the principal.
  Inside a principal-source helper, the returned name is the principal (that is how
  `actor_for(..., required=True)` yields AUTHN).
- **No policy:** reads allow owner / admin / public, writes owner / admin; owner fields and
  public flags from `fetches.yml`; findings MEDIUM. Function-level (BFLA) checks need a
  policy `op: function` entry.
- **Deny exits.** Inside a handler, guards need no deny-exit model: a branch edge that ends in
  `raise` / `abort()` / any `return` simply never reaches the sink (dominance). Noreturn calls
  are rewired to the exceptional exit. For helper allow-conditions, returns with a status in
  `deny_statuses` (`return body, 403`, `Response(..., 403)`, `status_code=403`) are not normal
  returns. `deny_exits.yml` is unchanged.
- **LATE** also requires that the guard's failing edge reaches no normal return, so `if
  allowed: notify()` after a write is not mistaken for a late check.
- **Preview without `otherwise_fields` is AUTHN_ONLY, not UNBOUND**: the masked branch is
  reached by authenticated non-owners. `test_otherwise_fields_allow_masked_preview`.
- **BOPLA uses `otherwise_fields` only**; `sensitive_fields` is parsed but not yet used.
- **Not in P3:** `has_perm` / DRF permission models (P5), OBJ_REF from policy-declared body
  fields, write sinks inside helpers and SCC fixpoint for authz (P4), DB-API SCOPED → MEDIUM
  (a scoped fetch yields no finding, so there is nothing to downgrade yet).
- **`TaintReport.policy_hash`** (SHA-256 of the policy text) added; engine version 0.3.0;
  `fetches.yml` joins the models hash.
- **Robustness:** this repo 5.4 s (29 MEDIUM authz findings without a policy, mostly the lab
  with no mode assumption); CPython `Lib/` of the local pyenv (1,720 modules incl.
  site-packages, no routes) 74 s, no crash.
- **mypy:** `app/bac_target.py` reports 4 errors that already exist at the P2 commit (file
  unchanged in P3); left for a separate fix.

## 2026-12-03 · P4

- **P3 re-checked before P4:** lab 18/18, `policy check` 40/40, a fixture per label, leaky
  disjuncts in findings (`tests/taint/test_authz.py`, all green).
- **SCC fixpoint and summary application were already complete from P2**; P4 adds the
  acceptance fixtures: `sql_chain3_sink`, `sql_chain3_return`, `sql_safe_chain3_sanitized`,
  `sql_recursion` (self and mutual recursion) and `authz/fastapi_chain3` (3-deep fetch and
  3-deep guard helpers). A `get_current_user` dependency that never denies gives no AUTHN atom,
  so an unchecked handler behind it is UNBOUND, not AUTHN_ONLY.
- **Incremental unit is the SCC, invalidated by content, not by `git diff` line ranges.**
  A function's cached result is reused when its file hash, the project skeleton digest (all
  signatures, decorators, class bodies, module-level statements and `global` names; what
  resolution, routes and constant folding read across files), its handler framework, and the
  digest of every callee summary it applied match. That is §10.3 steps 2 and 4 with early
  cutoff, and it also covers uncommitted edits. Authz re-runs in full (≈0.4 s on this repo).
  Covered by `test_incremental_equals_full_after_random_edits` (Hypothesis, 200 examples by
  default, `AEGIS_TAINT_INCREMENTAL_EXAMPLES` for nightly 2,000); dropping either the deps check
  or the framework term from the key makes it fail (checked by mutation).
- **Cache lives outside the scanned repo** (`$XDG_CACHE_HOME` or `~/.cache` /
  `aegis/taint/<sha256(repo path)[:16]>`), not `.aegis/cache/taint/`: a cache committed to a
  hostile repository could otherwise mark a vulnerable function as clean. JSON only; a corrupt
  file is a full scan. One file per (engine version, models hash, assumptions, limits).
- **`--push-refs-stdin` only scopes the strict limit rule.** The changed `.py` files of the pushed
  ranges (§10.3 step 1 bases) feed `stats.changed_limits`; under `--strict` a limit in a changed
  file makes Taint an operational error (exit 2). Unknown base (no `origin/HEAD`, no upstream) →
  no changed set, so limits stay LOW findings rather than errors. The scan itself is still of the
  working tree, as before.
- **Gate.** `Taint` runs in every preset unless `taint.enabled: false` (default on when the section
  is absent); directory targets only. Blocking = severity in `fail_on` and confidence ≥
  `taint.block_on`. `taint.policy` is resolved against the config file's directory. Engine
  exceptions and timeouts mark the tool failed (exit 2 under strict). Finding fingerprints use
  the engine fingerprint (no line numbers). SARIF `codeFlows`, `report.md` and `report.html`
  show the flow, label and leaky disjuncts.
- **Shipped `aegis.yml`: `scan.strict: true`; `taint.enabled` stays `false` for the self-scan**
  until the team decides on the one HIGH finding it raises: `app/resource_budgets.py:263`
  (`injection.path`) via `project_scan_artifact`'s `artifact_name`. It is the P2 false positive
  (dict-lookup allowlist `artifact_types.get(name)` checked after the path is built), so it needs
  either an approved suppression or the guard model. `action.yml` already defaulted to strict.
- **Hook does not pass `--config`.** Target-local config stays untrusted (existing design), so the
  hook gates on injection (HIGH without a policy) and reports authz as MEDIUM warnings unless the
  operator wires a trusted config.
- **Not done in P4:** access-path truncation still does not lower confidence to LOW; store /
  closure effects (`param_to_store`) are not summarized; cross-tool grouping (§10.1, P2-priority).
- **Timing:** this repo full 6.6 s, warm cache 4.8 s (parse + callgraph + routes dominate),
  cache 7 MB.

## 2026-12-03 · P5

- **Generic views get synthetic methods, not a separate analysis path.** A project class whose
  MRO has a DRF / Django generic base (`ModelViewSet`, `RetrieveAPIView`, `DetailView`, ...) gets
  the framework's default action (`retrieve`, `get`, ...) and, unless the project defines one,
  `get_object` as parsed stubs registered on the class itself (`callgraph.add_function`). So
  `self.get_object()` / `self.get_queryset()` dispatch to project overrides and the existing
  authz and taint passes run unchanged. Stub nodes carry the class's line, so generic-view
  findings point at the `class` line. Not synthesized: `create` (no object), `get_queryset`
  (an unresolved `self.get_queryset()` / `super().get_queryset()` / `self.queryset` is the
  unscoped default collection). Covered by `drf_*` and `django_cbv` fixtures.
- **DRF permissions.** Entry = conjunction of `has_permission` over `@permission_classes`, the
  class's `permission_classes` (MRO), else `REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"]`
  (literal lists only), else `AllowAny`. `self.check_object_permissions(request, obj)` (in
  the synthetic `get_object` or project code) adds each class's `has_object_permission` with
  `obj` bound. Built-ins: `AllowAny` any, `IsAuthenticated` AUTHN, `IsAdminUser` ROLE(admin),
  `IsAuthenticatedOrReadOnly` AUTHN for unsafe methods. `&` / `|` compose; unknown external
  classes are OPAQUE. Lists never get object permissions (DRF semantics), so an unscoped list
  behind `IsOwner` is reported.
- **`request.method` folds to the route's method on Django routes** (and `SAFE_METHODS` to
  `(GET, HEAD, OPTIONS)`), so `IsOwnerOrReadOnly` binds writes and a FBV's
  `if request.method == "POST":` branch is analyzed only on the POST route. Not applied to
  Flask / FastAPI routes (P1–P4 behavior unchanged). Plain FBVs get GET and POST routes;
  `@api_view` / `@require_*` narrow them.
- **Django decorators / mixins:** `login_required`, `LoginRequiredMixin` → AUTHN;
  `staff_member_required` → ROLE(admin); `user_passes_test(f)` → f's truth with its first
  parameter bound to the principal (lambda or def); `permission_required` → AUTHN ∧ OTHER
  (a model permission is not ownership). `method_decorator` on CBVs is not modeled.
- **Writes:** `obj.save()` and queryset `.update()` / `.delete()` are write sinks. A store
  followed by `save()` on the same unbound object gives two findings (store and commit),
  see `django_writes.update_on_post`; the synthetic update actions use `save()`.
- **OBJ_REF from URL-kwargs mappings:** `self.kwargs[...]`, `request.match_info[...]`
  (and `.get`). aiohttp handlers have no path parameters, so this is their only OBJ_REF.
- **Request sources by shape** (`request.GET`, `request.data`, `request.match_info`,
  `request.post()`, ...; `rules/taint/models/sources.yml` `request_shapes`): any variable
  named `request` / `self.request`. Django URL kwargs are USER unless an `int` / `uuid`
  converter or a `\d+` regex group coerces them (`Route.safe`).
- **Raw-SQL scoping maps placeholders to parameters.** An `owner_column = ?|%s|:name|%(name)s`
  scopes the fetch only if *that* placeholder's parameter (by position, or by key for a dict /
  `dict(...)`) is principal-derived. Before, any principal parameter anywhere scoped it, so
  `WHERE owner_id = ? AND id = ?` with `(note_id, user.id)` was a false SCOPED. Also applies to
  Django `Model.objects.raw(sql, params)`.
- **Deny responses by type:** `HttpResponseForbidden` / `HttpResponseNotFound`, aiohttp
  `HTTPForbidden` / `HTTPNotFound` / `HTTPUnauthorized` returned; `status.HTTP_403_FORBIDDEN`
  style names read as their code.
- **`policy infer`:** owned models = SQLAlchemy / SQLModel / Django classes with a
  `ForeignKey` / `OneToOneField` / `relationship` / `Field(foreign_key=)` to a user model
  (`user.*`, `User`, `settings.AUTH_USER_MODEL`, `get_user_model()`); `public` / `is_public`
  columns become the public flag. An endpoint naming exactly one owned model (in the handler or
  the view's `queryset` / `model`) is drafted `allow: [owner]`; all others `op: none` for
  review. OpenAPI security schemes are **not** read yet (plan §8.2 bullet 3; cut-list step 2
  item).
- **aiohttp:** `RouteTableDef` decorators, `router.add_*` / `add_route`, `web.get(...)` route
  defs, `web.View` classes. `add_subapp` prefixes are not followed.
- **Held-out runs (pygoat, dvpwa):** crash check only (`test_engine_survives_heldout_repositories`),
  stats inspected, findings not read (§13.1). pygoat 258 routes, dvpwa 12; no parse errors,
  no limits. ENGINE_VERSION 0.5.0.

## 2026-12-03 · P6

- **Owner-view diff with volatile calibration.** The runner reads the owner's `readback_path` twice before the
  attack (`readback_before`, `readback_calibration`); JSON paths that differ are `volatile` (stored on the result)
  and ignored by both the read-back and the differential comparison (`app/bac_benchmark.py::volatile_paths`).
  Without a `volatile` key the comparison is unchanged, so the lab benchmark keeps its numbers. Covered by
  `test_owner_view_diff_ignores_volatile_fields` (a per-request `fetched_at`).
- **Effect probes are one generic request, not `status` / `login` types.** Optional case field
  `effect: {actor, method, path, body, expect_status}` is sent after `readback_after`; a matching status is a
  violation. A delete check is `GET <path>` expecting 404; a credential change is `POST /login` with the
  attacker's password expecting 200 (VAmPI's spec: 200 success, 400 fail). `password_from` is dropped: the
  target author writes the same literal in both bodies. A non-GET effect needs `--allow-writes`.
- **Denied-body leaks are now detected.** For GET cases the runner adds the lab's `content_leak_prediction`, but only
  when the probe was denied (non-2xx): a 2xx masked response (`preview` `otherwise_fields`) or a list sharing public
  records would otherwise be a false alarm. This proves the lab's export leak, the old documented runner limit.
  `test_vulnerable_lab_matches_benchmark_combined_prediction` now expects `bob-export` as a violation (the lab's own
  combined prediction still says no_violation; it has no leak check).
- **Empty responses** (e.g. VAmPI's 204 password change) are recorded with `body: null`, not as errors.
- **Case emission needs a policy `fixtures:` block** (`base_url`, `actors` with credential env names, `attacker`,
  per object or `function`: `owner`, `params`, `readback`, and a write `body`). One case per suspect endpoint;
  endpoints without fixtures are skipped. Order: reads, object writes, deletes, function-level writes (the lab's
  disable-user runs last because it locks out the owner). Each string in the write body gets the case id appended,
  so successive writes to one object leave distinct marks. Output is validated and `reviewed: false`.
- **Fusion** (`app/taint/fuse.py`, `aegis taint fuse`): dynamic results match a finding when the method is equal and
  the path fullmatches the endpoint template (`{p}` → one segment). Controls (`expected_allowed: true`) are ignored.
  Verdict confidence feeds the unchanged `analyze_taint` gate: PROVEN / WRONG_CHECK HIGH (block), SUSPECT MEDIUM
  (warn), OPAQUE-not-proven PASS LOW. A finding no dynamic case tested keeps its static confidence, so an empty run
  cannot clear it. The static report has no BOUND findings, so WRONG_CHECK = a dynamic violation
  matching no static suspect (also covers endpoints the engine did not reach). Injection findings pass through.
  A dynamic report with status `error` makes the fuse exit 2 (fail closed). Output: `taint-fused.json` plus a signed
  `scan-manifest.json` (`evidence_type: taint-fused`, static / dynamic SHA-256). Fusion is a CI command, not part of
  `aegis scan` (the pre-push gate has no running target).
- **VAmPI:** `scripts/vampi_setup.sh` runs the pinned commit from a `git archive` copy in a cached venv (Docker was not
  available), bound to 127.0.0.1:5002 with `tokentimetolive=3600`, registers `aegis-alice` / `aegis-bob`, adds one
  book, and prints `export AEGIS_VAMPI_*` lines. `benchmarks/taint/targets/vampi-v1.json` is written from VAmPI's
  README / OpenAPI only and stays `reviewed: false` until a team member reviews it. The smoke test
  (`AEGIS_VAMPI_SMOKE=<checkout>`) runs the first (GET) case, the static scan and fusion, and asserts only that the
  pipeline completes and the evidence verifies; no verdict was read or recorded (§13.1).

## 2026-12-03 · Stream B (B0-B1, branch `taint-eval`)

- **OWASP Benchmark Python pinned**: `f1291485808b66e20ddb6b01b10dc71b3df8c8ba` (v0.1, 1230 cases,
  `expectedresults-0.1.csv` sha256 `6396f37c…bb0c`), cloned by commit, never vendored (GPL-3.0).
  `benchmarks/taint/owasp-python-v1.json`.
- **Split** `benchmarks/taint/owasp-python-split-v1.json`, **sha256
  `d24c32b73d788a4be4b656959dad7ca6bc30411919a19e4bb839cf1986eb7b68`**: seed 20261204, per category the
  case names are sorted, shuffled with one `random.Random(seed)` in sorted category order, and the first
  `round(0.3 n)` (Python rounding) are dev. All 14 categories are split, including those outside the engine's
  scope (hash, weakrand, securecookie, trustbound, xpathi); they are reported, marked out of scope.
  Dev 369 / held-out 861. Regenerating from the checkout is a test (`test_checked_in_split_regenerates…`).
- **Matching rule (E1):** a case is flagged when a detector reports one of the case's CWE in the case's own
  `testcode/BenchmarkTestNNNNN.py`; the only alias is code injection CWE-95 → 94. CWEs are taken as each tool
  reports them (Bandit tags `eval` as CWE-78, so it does not count for codeinj); Ruff `S` codes map through a
  fixed table in the script. Each run stages only the split's case files plus `helpers/`, so no detector output
  exists for the other split.
- **Baselines are pinned binaries, not a pyproject `eval` extra** (plan §5.4): keeps Stream B inside
  `scripts/`, `benchmarks/`, `tests/taint_eval/` and needs no lock change. `benchmarks/taint/baselines-v1.json`
  pins Semgrep 1.179.0 + the `p/python` snapshot (sha256 `de5bc79d…23f5`, fetched 2026-12-03, kept in
  `~/.cache/aegis-eval/`, not vendored) + Aegis rules, Bandit 1.8.6 (`~/.cache/aegis-eval-venv`), Ruff 0.15.17.
  A version or snapshot mismatch is a recorded detector error, never a silent run.
- **Pysa cut** (cut list §17 step 6), decided at B1 because its setup (pyre config, models, typeshed) does not
  fit the schedule. **CodeQL** is wired through `run_codeql_scan_isolated` (opt-in `--detectors …,codeql` with
  `AEGIS_CODEQL_IMAGE`) but not yet run: the Docker daemon was down. Only its SARIF parser is tested.
- **Held-out guard:** `run` refuses the held-out OWASP split, every authz target and every non-dev repository
  without `--frozen <tag>`; engine / rule diffs since the tag need `--post-freeze` and are stored in provenance.
  Dev repositories: microblog only.
- **Not yet built:** the `advisories` suite and `scripts/collect_advisories.py` (B3); Semgrep / Bandit / CodeQL
  as E2 authz baselines (only Aegis is scored per endpoint); `scripts/render_taint_results.py` (12/9).
  `authz-targets` refuses to run until the B2 policies and truth files exist.
- **Truth format** (`benchmarks/truth/<target>-authz-v1.json`, one file per labeler, then adjudicated):
  `{schema_version: 1, target, labeler, endpoints: [{endpoint: "METHOD /path", labels: {<mode>: BOUND |
  UNBOUND | AUTHN_ONLY | LATE | VIOLATION}, reason, lines}]}`; modes as in `authz-targets-v1.json`.
  `run_taint_benchmark.py kappa A B` gives exact and violation-vs-bound κ and the disagreements.
- **Dry run on dev data** (B1 smoke, not B4): OWASP dev split with Aegis, Semgrep, Bandit, Ruff completed
  without errors; speed on microblog (10 pushes, incremental == full on all); gate suite 47/47. Dev numbers
  are not committed.

## 2026-12-03 · P6 cleanup (branch `taint-engine`)

- **mypy** 0 errors: `app/bac_target.py` annotates actor headers as `dict[str, dict[str, str]]` and only builds a
  header when the credential value is set (the missing-value case already raises). No global type loosening.
- **SARIF validation offline:** `jsonschema==4.25.1` added to the `dev` extra only (runtime and scanner exports
  unchanged). The official SARIF 2.1.0 schema (errata01, sha256 `c3b4bb2d…682e`, identical to the OASIS copy) moved
  from `tests/taint/golden/` to `tests/taint/fixtures/`; `test_sarif_validates_and_carries_code_flows` now runs
  instead of skipping.
- **Pinned checkouts** of pygoat, VAmPI, dvpwa, microblog, full-stack-fastapi-template and BenchmarkPython were
  fetched by commit into `~/aegis-taint-repos`. `AEGIS_TAINT_REPOS=~/aegis-taint-repos uv run pytest -q tests/taint
  tests/taint_eval -rs`: 255 passed, 1 skipped (VAmPI smoke). No fixes needed. Held-out repos were only run
  through the existing route-list and no-crash tests; no authorization label or finding was printed or read.
- **VAmPI smoke not run:** the Docker daemon was down. Nothing recorded.

## 2026-12-03 · Pre-freeze fixes (branch `taint-engine`)

Dev fixtures only. full-stack-fastapi-template was run only through its route golden and the
no-crash test; no authz finding was printed or read.

- **PEP 758 `except A, B:` parses.** On a `SyntaxError` the loader retries once with every
  unparenthesized `except[*] A, B:` header rewritten to `except (A, B):`; if the retry also fails,
  the original error is listed. Module hash stays that of the original bytes; columns after the
  inserted `(` on a rewritten line shift by one. The template's `backend/app/api/deps.py` now parses
  (0 parse errors); its route golden (no dependencies) is unchanged. Supersedes the P1 entry.
  Covered by `test_pep758_unparenthesized_except_parses`.
- **Dict-key allowlists are USER guards.** `if x not in M: deny`, `if not M.get(x): deny` and
  `v = M.get(x)` … `if not v: deny` clean `x` on the allow edge when `M`'s keys are fixed: a set /
  tuple / list constant, a dict literal with constant keys, a single-assigned name for one of those
  (followed through imports), or `a if c else b` of two such. `.get` with a truthy default is not a
  guard. The `v` form needs `v` single-assigned in the same function and outside any loop, and `x`
  never rebound after the lookup (a parameter: no store at all; a local: one store). Known gap:
  mutation of the map (`M[k] = …`, `M.update`) is not detected, as for set allowlists before.
- **A guard on an unrebound parameter also cleans values derived from it.** A parameter with no
  store anywhere in the function holds one value, so its source facts (by origin) are cleaned in every
  variable on the guard's allow edge, e.g. `path = BASE / name` computed before the check. Other
  variables keep the old per-path cleaning.
  Covered by `path_safe_map_get_guard`, `path_safe_not_in_map` (safe) and `path_map_get_default`,
  `path_map_get_reassigned`, `path_map_get_param_rebound` (vulnerable).
- **Self-scan:** the P4 `app/resource_budgets.py:263` `injection.path` finding is gone; Taint passes
  (23 findings, 0 blocking: authz MEDIUM confidence, no policy). So `aegis.yml` `taint.enabled: true`.
  The full `aegis scan . --preset quick` still blocks on pre-existing, unrelated items: Ruff S607 in
  `app/taint/incremental.py` and Secrets hits in `benchmarks/taint/*.json`. No suppression was added
  (needs an owner's approval).
- **REL binds the sink's own object** (replaces P3 "REL binds any object fetched in the handler").
  REL atoms carry the oids of their object side; a read sink binds through a REL atom only if the
  returned data comes from one of those objects, a write only if it stores into one. A REL with no
  known object, or a write that names its object by key (an OBJ_REF or a collection, as in the lab's
  `delete_document`), binds as before. Lab 18/18 unchanged. Covered by
  `authz/flask_two_objects` (wrong object checked → AUTHN_ONLY for read and write; right object
  checked but the other object's data returned → AUTHN_ONLY; both checked → nothing).
- `ENGINE_VERSION` 0.5.1 (invalidates incremental caches). No policy approved, no target file
  marked reviewed.

## 2026-12-04 · Dev-split tuning (branch `taint-engine`)

OWASP Benchmark Python **dev split only** (369 cases), staged by the harness; held-out cases were never
opened, run or printed. Every rule is generic (no Benchmark file, test or path names); every fix has its own
fixture under `tests/taint/fixtures/`. ENGINE_VERSION 0.6.0.

- **Dev causes found** (Aegis-all misses / false alarms, 120 / 16 before): routes = 0 (`def init(app):
  @app.route(...)` not discovered); `helpers/` has no `__init__.py`, so `import helpers.x` did not resolve
  (request wrapper, `get_connection()`); `self.request.args` in a wrapper class not a source; mutators
  (`lst.append(p)`, `conf.set(s, k, p)`, `buf.write(p)`) did not taint the receiver; local constants not
  folded (`num = 106; if 7*42 - num > 200`, `x if <const> else p`, `match possible[0]`, `bar = "..."; if
  "should" in bar`); `request.query_string` not a source; sinks missing (`codecs.open`, `os.path.exists`,
  `Path.exists`, LDAP, XPath, XSS); guards missing (`if "../" in x: deny`, `u = urlparse(x); if u.netloc not
  in A or ...`, `if "'" in x: deny`, `x.replace("'", "&apos;")`); whole-list taint (`lst[1]` after
  `append`s) gave the last 6 false alarms.
- **Local constant folding (§6.5):** `prune` folds a name local to the function (not `nonlocal` anywhere in
  it) when every assignment reaching the node is a plain `name = <constant>` with one value (backward walk
  over the CFG; any other store, an `exc` edge into a store, or ENTRY gives UNKNOWN). Constant subscripts
  (`"ABC"[1]`) evaluate; a `case` with literal / `|` patterns is pruned for a constant subject (type
  mismatch stays UNKNOWN); a conditional expression takes the arm its folded test selects. Authz pruning is
  unchanged. Covered by `cmd_safe_local_constant_branch`, `code_safe_local_ifexp`, `path_local_ifexp`,
  `sql_safe_match_constant`, `cmd_safe_constant_membership`, `cmd_local_constant_reassigned` and
  `test_evaluate`.
- **`a if c else b` carries the taint of its arms only** (before: also of `c`).
- **Helper-module resolution:** files under a directory without `__init__.py` also answer to their
  root-relative dotted path (PEP 420), so `import helpers.x` resolves to module `x`. `type_of` follows a
  project function to the single type all its returns have. Flask routes registered on an unannotated
  parameter (`def init(app): @app.route`) count when the module imports flask (Benchmark dev: 0 → 738
  routes). `self.request.{args,form,values,cookies,headers,files,json}` are request shapes;
  `flask.request.query_string` is a source. Covered by `test_namespace_helpers_and_app_parameter_routes`,
  `ldap_helper_connection`, `sql_query_string`. Route goldens of the pinned repositories are unchanged.
- **Container models:** `append/extend/insert/add/update/appendleft/extendleft/write/writelines` taint the
  receiver (whole object); typed keyed stores `configparser.ConfigParser.set(s, k, v)` / `.get(s, k)` use
  the field path `conf.[s].[k]`. A **simple local list** (`xs = []`, then only top-level `xs.append(e)` /
  `xs.pop(<int>)` statements and constant-index reads in the same block, no other use) gets one element path
  per append, so `xs[1]` reads only that element; any other use keeps whole-list taint. Covered by
  `cmd_list_position`, `cmd_safe_list_position`, `code_list_whole`, `sql_config_key`, `sql_safe_config_key`,
  `xpath_stringio`.
- **Guards:** a disjunction cleans what every disjunct cleans (intersection); `u.netloc` / `u.hostname` with
  `u = urlparse(x)` single-assigned cleans x for ssrf / redirect unless x is stored again at or after the
  parse line; `str(p).startswith(...)` tests p. **Deny-substring marks are context-sensitive** (model
  `excluded` in `sanitizers.yml`): `if ".." in x: deny` (also `"../"`) only marks x `path.relative`, which
  string building promotes to a `path` clean when a non-empty constant prefix precedes x
  (`f"{BASE}/{x}"`); `os.path.join(BASE, x)` or `open(x)` still report, since an absolute x escapes.
  `if "'" in x: deny` and one-character `x.replace("'", "&apos;")` mark `xpath.quote'`, promoted only
  between constants ending / starting with `'`. Covered by `path_safe_dotdot_guard`, `path_dotdot_guard_join`,
  `path_dotdot_long_token`, `path_safe_either_predicate`, `path_safe_resolved_startswith`,
  `ssrf_safe_parsed_netloc`, `redirect_parsed_netloc_rebound`, `xpath_safe_quote_guard`,
  `xpath_safe_quote_escape`, `xpath_quote_guard_other_quote`.
- **New sinks** (all with 3+ vulnerable and 3+ safe fixtures, `SINK_CLASSES` extended):
  `xpath` (CWE-643): `lxml.etree.XPath/ETXPath(x)`, `<lxml tree/element>.xpath(x)` (typed receivers from
  `lxml.etree.parse/fromstring/XML/getroot`), `elementpath.select/iter_select(root, x)`; XPath variables
  (`root.xpath(expr, n=v)`) stay safe. `ldap` (CWE-90): `ldap3.Connection.search` filter (arg 1 /
  `search_filter`), python-ldap `search*` filterstr (arg 2) on `ldap.initialize(...)`; sanitizers
  `escape_filter_chars` (ldap3, python-ldap) and `ldap.filter.filter_format`. Typed receivers only: `.search`
  on an unknown receiver (regex objects) is not a sink. `xxe` (CWE-611): `lxml.etree.fromstring/XML/parse`
  of request data with a parser argument built by `lxml.etree.XMLParser(resolve_entities=True)` (directly or
  through a single-assigned name); the default parser and `xml.sax` / minidom are not modeled. `xss`
  (CWE-79, MEDIUM): a Flask handler's returned text (not a call, dict, list or tuple: `jsonify`,
  `render_template`, `redirect`, JSON dicts stay out), `flask.make_response(x)`, `markupsafe.Markup(x)`;
  escape sanitizers `markupsafe.escape`, `html.escape`, `flask.escape`, `django.utils.html.escape`, plus
  `ord` as an int coercion so per-character escapers (`c.isalnum() or c in SAFE` → keep, else `&#...;`) are
  clean. `code_import_module` now also expects `xss medium` (`return module.__name__`).
  Path sinks add `codecs.open`, `os.path.exists/isfile/isdir/getsize`, `os.stat`, `Path.exists/is_file/
  is_dir/stat`; `Path.resolve/absolute/joinpath` return `Path`.
- **Known gaps:** `%` and `.format` string building do not promote the deny-guard marks (stay reported);
  quote checks on `"` and `'` are separate; list precision needs the exact pattern above.
- **Dev results** (TP / real, FP / safe; Aegis all tiers; same staged cases for every tool):

  | category | Aegis before | Aegis after | Aegis HIGH after | Bandit | Ruff S | Semgrep |
  |---|---|---|---|---|---|---|
  | cmdi | 1/4, 0/2 | 4/4, 0/2 | 4/4, 0/2 | 4/4, 2/2 | 1/4, 2/2 | 1/4, 2/2 |
  | codeinj | 2/6, 2/10 | 6/6, 0/10 | 4/6, 0/10 | 0/6, 0/10 | 6/6, 10/10 | 0/6, 0/10 |
  | deserialization | 8/9, 1/7 | 9/9, 0/7 | 9/9, 0/7 | 7/9, 1/7 | 9/9, 2/7 | 5/9, 1/7 |
  | ldapi | 0/5, 0/4 | 5/5, 0/4 | 4/5, 0/4 | 0/5, 0/4 | 0/5, 0/4 | 0/5, 0/4 |
  | pathtraver | 7/18, 9/32 | 18/18, 0/32 | 16/18, 0/32 | 0/18, 0/32 | 0/18, 0/32 | 4/18, 4/32 |
  | redirect | 2/2, 4/8 | 2/2, 0/8 | 2/2, 0/8 | 0/2, 0/8 | 0/2, 0/8 | 0/2, 0/8 |
  | sqli | 1/3, 0/2 | 3/3, 0/2 | 3/3, 0/2 | 3/3, 2/2 | 3/3, 0/2 | 0/3, 0/2 |
  | xpathi | 0/19, 0/37 | 19/19, 0/37 | 18/19, 0/37 | 0/19, 0/37 | 0/19, 0/37 | 0/19, 0/37 |
  | xss | 0/8, 0/19 | 8/8, 0/19 | 8/8, 0/19 | 0/8, 0/19 | 0/8, 0/19 | 0/8, 0/19 |
  | xxe | 0/0, 0/8 | 0/0, 0/8 | 0/0, 0/8 | 0/0, 0/8 | 0/0, 8/8 | 0/0, 0/8 |
  | out of scope (hash, weakrand, securecookie, trustbound) | 0/67, 0/99 | 0/67, 0/99 | 0/67, 0/99 | 21/67, 0/99 | 38/67, 0/99 | 0/67, 0/99 |
  | **overall** | 21/141, 16/228 | 74/141, 0/228 | 68/141, 0/228 | 35/141, 5/228 | 57/141, 22/228 | 10/141, 7/228 |

  Perfect in-scope dev numbers are tuning results, not accuracy; they say nothing about the held-out split.
- **Self-scan:** `app/taint/incremental.py` resolves git with `shutil.which("git")` (as `app/worker.py`;
  no git → changed files unknown → full scan); `scripts/run_taint_benchmark.py` does the same. Suppressions
  AEGIS-RISK-024..027 (Secrets in `benchmarks/taint/{baselines-v1,owasp-python-split-v1,owasp-python-v1}.json`,
  `targets/vampi-v1.json`; 022 / 023 were already used) and, approved by the owner on 2026-12-04, 028..030
  (`TAINT_ENGINE_PLAN.md` field name, `scripts/vampi_setup.sh` lab fixture, Ruff S314 on the harness's own
  JUnit XML). `uv run aegis scan . --preset quick --config aegis.yml` exits 0 (Taint 25 findings, 0
  blocking). Without `--config` the repository's `aegis.yml` is untrusted by design (`app/config.py`), so the
  bare command applies no suppressions or excludes and cannot pass.

## 2026-12-04 · Stream B (B3, E2 baselines, renderer, sheets; branch `taint-eval`)

`taint-engine` merged first (fast-forward to `707d2a2`).

- **B3 candidates** (`scripts/collect_advisories.py` → `benchmarks/taint/advisories-candidates-v1.json`). Selection
  only; nothing labeled. Query as plan §13.5 (pip, reviewed, the 14 CWEs, one request with all of them). Stages:
  *with fix commit* = a `github.com/<o>/<r>/commit/<sha>` reference (the advisory's own repository preferred, else
  the first) that resolves to a commit with one parent; `vuln_sha` is that parent. *Web app* = a changed non-test
  `.py` file at the fix imports flask / django / fastapi / aiohttp, and the advisory's package is not that framework
  itself (framework code has no routes to analyze); test files (`test*/` dirs, `test_*.py`, `*_test.py`,
  `conftest.py`) are ignored. *Parseable* = every such file parses with the engine's loader at both commits; a
  commit with more than 40 changed `.py` files (or GitHub's truncated 300-file list) stops before *web app*.
  *Included* = per class (authz if any authz CWE, else injection) a `random.Random(20261204)` shuffle of the
  parseable pairs sorted by GHSA id, at most one pair per repository (authz drawn first), up to 20 per class.
  Every excluded advisory is listed with the stage it stopped after and why. Responses are cached in
  `~/.cache/aegis-eval/advisories` (the database changes, so the file records the fetch date).
  **Funnel (fetched 2026-12-04): found 2209 → with fix commit 1180 → web app 364 → parseable 363 → included 40**
  (authz 137 parseable / 20 included, injection 226 / 20). Main losses: 926 without a commit reference, 706 without
  a framework import in the changed files, 29 framework-own packages. Known noise for the labelers to screen
  before labeling: the import test accepts extensions (e.g. flask-cors) and aiohttp used only as an HTTP client
  (e.g. langchain); no pair was removed by hand.
- **E2 baselines** (code only; `authz-targets` still refuses to run without `--frozen`). `run --suite authz-targets
  --detectors aegis,semgrep,bandit,codeql` runs each non-Aegis detector once per target (the code is the same in
  every mode) and maps each finding to the endpoints whose handler span (`def` line to `end_lineno`) contains it.
  An endpoint is flagged when a finding there carries an authorization CWE (639, 862, 863, 285, 284, 425); scored
  as found / missed / false alarm against the truth per mode. `any_finding` lists endpoints with any finding at
  all, so a tool that reports nothing authz-related is visibly not silent. Parsers now return `(path, line, CWE)`
  hits; E1 collapses them to cases as before. Smoke on microblog (dev): the three tools' paths (absolute for
  Semgrep / Bandit, root-relative for CodeQL) map to handlers. Known gap: a Django class-based view's synthesized
  handler spans only the class line.
- **CodeQL on the OWASP dev split** ran: `make codeql-setup` pinned CodeQL 2.27.0 as
  `aegis-codeql@sha256:4dab23a4…c8a5`. Docker Desktop's socket is `~/.docker/run/docker.sock`, so runs need
  `AEGIS_CODEQL_DOCKER_HOST=unix://$HOME/.docker/run/docker.sock` (the default `/var/run/docker.sock` failed with
  "Local Docker socket is unavailable"). Dev run with Aegis, Semgrep, Bandit, Ruff and CodeQL: no detector
  errors. Dev numbers are not committed.
- **Renderer** `scripts/render_taint_results.py`: Markdown + one CSV per table (OWASP scores with Wilson CIs and
  the n < 20 note, paired McNemar, authz per endpoint and detector, speed, gate) and PNG figures (OWASP TPR/FPR,
  per-category score, authz stacked bars, speed). Copies numbers from the result JSON; recomputes nothing.
  matplotlib 3.10.7 lives in `~/.cache/aegis-eval-venv` like the other eval-only tools (no lock change);
  `--no-figures` needs none, and the figure test skips without it.
- **Blank labeling sheets** `benchmarks/truth/sheets/<target>-<A|B>.json` for vampi (modes vuln=1 / vuln=0),
  fastapi-template, pygoat and dvpwa, written by `run_taint_benchmark.py sheets` (refuses to overwrite). Each
  endpoint lists its handlers (qualified name, file, `def` line) and null labels: route discovery only, no taint
  analysis, no finding. pygoat has five endpoints served by more than one handler (its separate lab apps); they
  are listed together under one endpoint, not dropped. Counts: vampi 14, fastapi-template 23, pygoat 253
  (258 handlers), dvpwa 12. Pinned commits are recorded in each sheet. Written before tag `taint-truth-v1`.

## 2026-12-04 · Dev precision (microblog)

Dev data only: microblog (`a975ef6`), own fixtures, OWASP dev split. No held-out target was run or read.
Before: microblog gave 8 findings, all false alarms (4 authz UNBOUND, 3 redirect, 1 ssrf).

- **SSRF after a fixed host (§9.3):** a part of a URL built after a constant prefix that already fixes
  `scheme://host[:port]` followed by `/`, `?` or `#` is clean for `ssrf`: f-strings and `+` (`Engine._concat`,
  prefix = the leading constant parts), `"<template>".format(...)` and `"<template>" % ...` (prefix = template text
  before the first `{` / `%`). A host-only prefix (`"https://api.x.com" + p`) stays reported (`p = "@evil"`), as do
  scheme / host placeholders and `urljoin(BASE, x)`. Covered by `ssrf_safe_fixed_host`, `ssrf_host_influenced`.
- **Same-site URL builders:** `flask.url_for` and `django.urls.reverse` clean `redirect` (sanitizers.yml); a raw
  `redirect(x)` still reports. Covered by `redirect_safe_url_for`, `redirect_safe_django_reverse`,
  `redirect_url_for_raw_next`.
- **Flask-HTTPAuth (§7.6):** on a module value built by `HTTPTokenAuth` / `HTTPBasicAuth` / `MultiAuth`
  (`principal.httpauth` in sources.yml), `@auth.login_required` (bare or `()`) is AUTHN on entry and
  `auth.current_user()` is the principal. `login_required(optional=True / role=...)` is not modeled (no entry atom).
  Covered by `flask_httpauth`.
- **Binding on the fetch key (§3.5, §7.4):** a single-object fetch whose OBJ_REF key name (never re-stored in the
  handler) is equal to the principal itself or its `id` / `pk` on every path to the fetch (the fetch lies in the
  allow region of `p.id == key` / `p.id != key`, e.g. `if current_user.id != id: abort(403)`) is SELF. A check on
  another parameter, one without a deny exit, or a re-bound key keeps the object unbound. A check placed after the
  fetch still does not bind the fetch (conservative). Covered by `flask_self_key`.
- **Dev policy** `rules/taint/policies/microblog.authz.yml`, written from microblog's intended behaviour, not from
  engine output: profiles / followers / following / follow / message open to any authenticated user,
  `PUT /api/users/{id}` owner only, the remaining routes act on the caller's own data (`op: none`). Every route in
  `routes-microblog.json` matches an entry. `approved_by: null`.
- **Results.** microblog with the policy: 0 findings. Without it: 0 injection findings; 3 authz AUTHN_ONLY
  (`GET /api/users/{id}`, `/followers`, `/following`; severity HIGH, confidence MEDIUM, non-blocking), which is
  the no-policy default (reads allow owner / admin / public), so nothing at the HIGH gate tier. OWASP dev split
  unchanged: all tiers 74/141 TP, 0/228 FP; HIGH 68/141, 0/228. Lab 18/18. ENGINE_VERSION 0.6.1.

## 2026-12-04 · Truth `allow` column and policy-from-truth (branch `taint-eval`)

`taint-engine` merged first (fast-forward to `3ae8b4b`).

- **`allow` per endpoint** in every sheet `benchmarks/truth/sheets/*.json`, next to `labels`, left `null`: who may
  perform the endpoint's operation by intent, one list for all modes, from `owner`, `admin`, `public`,
  `authenticated`, `any`, `none` (`none`: no object or function to protect). `any` and `none` stand alone; `public`
  only on GET / HEAD (as the policy schema). A truth file now needs it on every endpoint (`validate_truth`). Only the
  key was added to the sheets; no labels, no target code read.
- **`kappa` reports `allow` agreement** (`result["allow"]`: agree, Cohen's κ over the sorted value sets,
  disagreements) besides the per-mode label agreement.
- **`policy-from-truth TRUTH.json`** writes `rules/taint/policies/<target>.authz.yml` (refuses to overwrite) with
  `approved_by: null`: one operation per endpoint (path normalized), `op` from the method (GET / HEAD read, DELETE
  delete, else write), `["admin"]` alone → `function`, `["none"]` → `op: none`. The header records the truth file's
  sha256. No `objects` / `principal` sections: engine defaults apply until a person adds them and approves. The
  output is parsed with the policy loader before it is written.
- Covered by `test_kappa_between_two_labelers`, `test_truth_validation_checks_allow`,
  `test_policy_from_truth_writes_a_loadable_unapproved_policy`, `test_policy_from_truth_refuses_blank_sheets`,
  `test_sheets_are_blank_and_never_overwritten`, `test_checked_in_sheets_are_blank`.

## 2026-12-04 · Held-out policies (logged before any held-out labeling or adjudication)

Held-out policies = adjudicated allow column (policy-from-truth) + objects/principal/roles sections written by the
two labelers together during adjudication, optionally seeded from `aegis taint policy infer` output (schema only:
routes and ORM ownership; no authz analysis is run). The team approves each policy before tag taint-truth-v1.

- Note: `infer` output also drafts `operations` with `allow: [owner]` guesses (handler names exactly one owned
  model); only its `objects` / `principal` sections may seed. Operations come from policy-from-truth alone.

## 2026-12-04 · Time-cut plan (logged before any held-out labeling, truth or policy work)

Supersedes the two-labeler truth for E2 / E3 and the previous entry's held-out policy procedure.

- **E2 targets:** VAmPI (vuln=1 / vuln=0), dvpwa, full-stack-fastapi-template. pygoat leaves E2 (crash / speed
  only).
- **E2 truth** = vulnerabilities documented by each target's own authors (VAmPI README + its vulnerable switch;
  dvpwa README). Endpoints not documented as vulnerable are "no documented vulnerability". fastapi-template: none
  documented, all expected safe.
- After the held-out run, every Aegis finding not in the truth is checked by a team member and reported as
  "new true finding" or "false alarm".
- **E3 truth** = the functions changed by each advisory's fix commit (vuln_sha → fix_sha diff), computed
  automatically. 20 pairs: first 10 authz + 10 injection in the seeded order. A team member screens out non-web
  and CWE-mismatched pairs.
- **Held-out policies** drafted only from each project's README / API docs and ORM models (no engine analysis on
  them), approved by a team member.

## 2026-12-04 · Time-cut truth and draft policies (branch `taint-eval`)

No engine run on any held-out target. Target checkouts were read only for README / API docs, ORM models and the
VAmPI `vuln` switch lines.

- **E2 truth** `benchmarks/truth/{vampi,dvpwa,fastapi-template}-authz-v1.json`: endpoints from the sheets; per mode
  `VIOLATION` (an authz vulnerability the authors document there) or the new label `UNDOCUMENTED` (scored as not a
  violation, like `BOUND`; an Aegis hit there lands in `false_alarms` and is what the team checks as "new true
  finding" / "false alarm"). Each endpoint's `documented` list quotes the README line verbatim, with the `vuln`
  switch line for VAmPI; non-endpoint items (rate limiting, weak JWT key, md5, CSRF) are under `global`. These files
  carry no `allow` column; `validate_truth` checks `allow` only when present.
  VAmPI authz: BOLA `GET /books/v1/{book_title}` (vuln=1), unauthorized password change
  `PUT /users/v1/{username}/password` (vuln=1), debug data exposure `GET /users/v1/_debug` (both modes: no switch).
  Mass assignment, enumeration, RegexDOS, SQLi recorded as non-authz. dvpwa: no documented authz vulnerability
  (session fixation, SQLi, stored XSS recorded as non-authz). fastapi-template: none documented.
  `authz-targets-v1.json` drops pygoat.
- **E3 truth** `scripts/advisory_truth.py` → `benchmarks/truth/advisories-v1.json`: ranks 1-10 per class. The
  seeded order is now stored as `rank` in `advisories-candidates-v1.json` (regenerated 2026-12-04: identical apart
  from `rank`). Changed function = innermost `def` (decorators included) at vuln_sha whose lines the fix deletes or
  replaces, inside which it inserts, or right above which it inserts only decorators (difflib over both files).
  Other changes are listed as `outside_functions`. Screening sheet `benchmarks/truth/advisories-screening-v1.csv`
  (written once).
- **Draft policies** `rules/taint/policies/{vampi,dvpwa,fastapi-template}.authz.yml` (`approved_by: null`), each
  header names its doc sources. No `principal.sources` drafted (the docs do not name the identity expression);
  `roles.admin` from the ORM admin column.


## 2026-12-04 · Team review step done by Claude (owner's request, time-cut plan)

The owner asked Claude (claude.ai session, not the Claude Code engine sessions) to do the team review step because of the
deadline. Recorded here so the thesis can disclose it.

- **Advisory screening** (`benchmarks/truth/advisories-screening-v1.csv`), one rule for all 20 pairs, fixed before
  screening: drop a pair if (a) the vulnerable code does not run in an HTTP server the project itself ships (a
  library, extension or middleware that runs inside other apps, or HTTP used only as a client), (b) the fix changes
  0 or more than 5 functions, or (c) the fix does not change an authorization check (authz class) or the named sink /
  its sanitization (injection class). Kept 11 (authz: open-webui, pyload, mlflow, PraisonAI, wger, airflow;
  injection: calibre-web, nicegui, LLaMA-Factory, fugue, lmdeploy). Dropped: pretix (b, 7 functions), sentry (c,
  CORS), superset (b, 0), fastapi-users (a, b), django-s3file (a), langchain (a), xmpp-http-upload (b, 6), MobSF (b,
  15), flask-cors (a). pyload's cwe_match was checked against the fix diff (adds an admin-role check to
  `Api.set_config_value`). Known truth noise: fugue's fix changes server setup, so its pickle sink may sit outside the
  truth functions; lmdeploy's fix also changes two unrelated config functions.
- **Truth check** (`benchmarks/truth/{vampi,dvpwa,fastapi-template}-authz-v1.json`): every quote matches the pinned
  README (VAmPI `f16052d`, dvpwa `a1d8f89`); every VAmPI switch line matches the code (books.py:50, users.py:60,
  users.py:186, user_model.py:71). Calls confirmed: VAmPI `_debug` is a function-level authorization violation in both
  modes; Mass Assignment is write-side property-level (out of scope, plan §2.2). dvpwa documents no authorization
  vulnerability (its SQLi, stored XSS and session fixation are non-authz).
- **VAmPI target** `benchmarks/taint/targets/vampi-v1.json` reviewed against the README and set `reviewed: true`. The
  five cases match VAmPI's intended behaviour. Note: no case covers `GET /users/v1/_debug`, so E6 can prove at most
  the two other VAmPI violations; `_debug` is covered statically only.
- **Approved** `bac-lab.authz.yml` and `microblog.authz.yml` (owner's name, review by Claude). The three held-out
  policies wait for their principal sections.

## 2026-12-04 · Pre-freeze: ablations, E3 / E4 / E6 suites, principal sections, held-out script (branch `taint-engine`)

Nothing was run on held-out data. Dev checks only: fixtures, the lab, the OWASP dev split (ablation dry run, numbers
not committed). VAmPI / dvpwa / fastapi-template were read only in their authentication code (below).

- **`ablate` (E4)** on `analyze_project(..., ablate=frozenset)`, `aegis taint scan --ablate a,b` and the harness
  (`run --ablate`, recorded in provenance). Default behaviour unchanged; unknown levers are refused (CLI exit 2); the
  lever set joins the incremental cache key.
  - `kinds`: OBJ_REF is USER, so a coercion cleans it: path parameters a route converter / type annotation coerces
    (those `handler_sources` does not report) are not OBJ_REF, and a call to an `all` sanitizer (`int(ref)`) has no tags.
  - `guards`: no guard sanitizers (`_refine` is a no-op), and in authz no dominance: a sink is bound when a branch test
    (either polarity) or a helper call anywhere in the handler has a disjunct that binds, whatever the object.
  - `dnf`: a sink is bound when any atom of its condition, in any disjunct and of either polarity, would bind alone
    (oids ignored); otherwise the usual labels.
  - `interproc`: project calls are unknown calls: no summary application in the USER pass; in authz no helper inlining
    (`Scope.target` is None), so a helper fetch is an unknown call and a helper check is OTHER / OPAQUE. Entry
    dependencies, decorators and DRF permission classes stay modeled (framework wiring, not calls).
  - `assume`: no assumptions, no pruning, no constant folding: names never fold (also in guard patterns and URL
    templates held by a name); literals still evaluate.
  Covered by `tests/taint/test_ablate.py` (one dev fixture per lever). Dev split dry run: all levers ran.
- **`fuse.matches(endpoint, method, path)`** factored out of `fuse()` (same rule) for the E6 suite.
- **E3 `advisories` suite:** pairs whose screening note starts with `KEEP` (11; pretix is y / y but DROP). Each repo is a
  cached blobless clone (`$AEGIS_ADVISORY_REPOS`, default `~/.cache/aegis-eval/advisory-repos`); vuln_sha and fix_sha are
  detached worktrees, removed after use. Flagged-on-vuln = any finding (path, line) inside a truth function's span at
  vuln_sha; silent-on-fix = none inside the same functions at fix_sha, found by file + qualified name (a function or
  file the fix deleted has no span, so it is silent). No CWE match is required. Aegis per tier, timeout 900 s per
  analysis; a detector that fails on either side drops that pair for that detector (listed in `errors`). Wilson CIs per
  detector, overall and per class.
- **E4 `ablation` suite:** Aegis alone, `none` plus each lever, on the OWASP split (`all` → held-out) and every authz
  target; scores as in E1 / E2.
- **E6 `fusion` suite:** blocked = HIGH confidence, the gate's rule. Static-only = HIGH authz findings (an unapproved
  policy blocks nothing); dynamic-only = every matrix case (violation results); fused = only the matrix's attack cases
  that hit a static suspect, then `fuse()` (PROVEN / WRONG_CHECK). Scored per endpoint as blocked-correct / -wrong /
  missed, with cases and HTTP requests (evidence entries per result). Lab: matrix = one emitted case per non-`none`
  policy endpoint (our own lab, so marked reviewed); truth = §7.7 (all 9 violated in vulnerable, none in fixed); a fresh
  lab per run. VAmPI: matrix = `vampi-v1.json` (must be `reviewed: true`), truth = `vampi-authz-v1.json`, a fresh
  `scripts/vampi_setup.sh` instance per run (writes change the owner). A failing target is listed in `errors`.
- **Renderer** tables `advisories`, `advisories-errors`, `ablation-owasp`, `ablation-authz`, `fusion` (no figures).
- **Principal sections** from authentication code only (no handler authorization logic read): VAmPI
  `token_validator(request.headers.get('Authorization'))` (api_views/users.py, the decoded JWT payload); dvpwa
  `get_auth_user(request)` (sqli/utils/auth.py; gap: its `@authorize(ensure_admin=...)` decorator is not a modeled
  entry check); fastapi-template `get_current_user(session, token)` and `get_current_active_superuser(current_user)`
  (backend/app/api/deps.py). VAmPI `_debug` was already `op: function, allow: [admin]`. `approved_by` stays null, so
  their findings stay MEDIUM and E6 static-only / fused block nothing on VAmPI until a team member approves.
- **`scripts/run_heldout.sh`:** refuses unless HEAD carries tag `taint-freeze-v1` and `git status --porcelain` is
  empty (checked: refuses now, no tag). Then `run --suite all --frozen taint-freeze-v1 --detectors
  aegis,semgrep,bandit,ruff,codeql` with `AEGIS_CODEQL_DOCKER_HOST=unix://$HOME/.docker/run/docker.sock` (image from
  `AEGIS_CODEQL_IMAGE` or `aegis-codeql:2.27.0`), Semgrep / Bandit checked first, into
  `benchmarks/results/taint-<date>/`, then `render_taint_results.py` into the same directory.
- **Self-scan** (`aegis scan . --preset quick --config aegis.yml`): Taint passes (25 findings, 0 blocking); the gate
  blocks on Stream B files merged before this session: Secrets in `benchmarks/taint/advisories-candidates-v1.json`
  (commit SHAs) and Ruff S607 / S310 in `scripts/collect_advisories.py`. No suppression added (needs the owner).

- **Held-out policies approved** (same delegated review, 2026-12-04): `vampi.authz.yml`, `fastapi-template.authz.yml`,
  `dvpwa.authz.yml`. Checked against each project's README / API docs / models: VAmPI (JWT `sub` caller,
  `User.admin`, `Book.user_id`; endpoint intents match the README actions table and OpenAPI summaries),
  fastapi-template (superuser = admin, `Item.owner_id`, user management admin-only, `GET /users/{id}` owner or admin),
  dvpwa (no owned objects; permissive reading of thin docs, so it cannot add false violations). Known gap at approval:
  dvpwa's project decorator `@authorize` is not modeled as an entry check.

## 2026-12-04 · Pre-freeze: entry decorators, self-scan green, E2 injection entries (branch `taint-engine`)

Nothing was run on held-out data. dvpwa was read only in `sqli/utils/auth.py`.

- **`principal.entry_decorators`** (policy key): `{name: <qualified name>, gives: authn | "role:<role>", when: {<kwarg>:
  <literal>}}`. A handler decorated by `name` (bare or called) gets that entry check (AUTHN, or ROLE with the role)
  when every `when` keyword is passed with that literal; the role must be `admin` or one the policy declares. The
  decorator body is not analyzed; positional arguments are not matched. Dev fixtures
  `tests/taint/fixtures/entry_decorators/{flask,aiohttp}` (a bare login decorator; a decorator factory with
  `ensure_admin`, in a package laid out like dvpwa's).
- **dvpwa `@authorize` declared** in `dvpwa.authz.yml` from `sqli/utils/auth.py` only (no handler code): authn, plus
  `role:admin` when `ensure_admin=True`. Added after the policy's approval; reviewed and accepted by the same reviewer
  (Claude, at the owner's request). The qualified name `sqli.utils.auth.authorize` was not checked against dvpwa's
  call graph (that would be a run on held-out code); the aiohttp fixture checks the same module layout.
- **Held-out policy test** now asserts the three policies are approved (it asserted drafts).
- **Self-scan green** (`aegis scan . --preset quick --config aegis.yml` exits 0): `scripts/collect_advisories.py`
  resolves `gh` (its only subprocess executable; there is no `git` call) with `shutil.which` and builds the
  `https://raw.githubusercontent.com/...` request inline in `urlopen`, so S607 / S310 no longer fire. Secrets
  suppressions (owner-approved 2026-12-04, `approved_by: security-owner`): AEGIS-RISK-031 for
  `benchmarks/taint/advisories-candidates-v1.json` (fix_sha / vuln_sha); AEGIS-RISK-032 for the folder
  `benchmarks/truth/` (52 more commit SHAs in the truth files and sheets, which also blocked; the owner chose one
  folder entry over twelve).
- **E2 injection entries** in the `authz-targets` suite: `targets.<name>.injection.<mode>.<detector>` scores the
  documented non-authz entries whose vulnerability is in `DOCUMENTED_INJECTION` ("SQLi Injection", "SQL Injection" →
  CWE-89): VAmPI `GET /users/v1/{username}` (documented for vuln=1) and dvpwa `POST /students/`. Stored XSS and session
  fixation are out of scope (second-order / not taint). Found = the detector reports that CWE inside the endpoint's
  reach: its handlers or a project function a handler calls directly (`endpoint_reach`; VAmPI's sink is in
  `User.get_user`, not the view). A flag in a mode the entry is not documented for (VAmPI vuln=0) is a false alarm.
  Aegis per tier (`aegis-high`, `aegis-all`), baselines from the same hits as the authz scoring. Renderer table
  `authz-injection`.

## 2026-12-04 · Post-freeze session (logged before any post-freeze change or run)

Everything below is after the held-out run at `taint-freeze-v1` (`benchmarks/results/taint-2026-12-04/`, never
edited). Each result here is post-freeze and is reported in its own labeled column / directory, never merged into the
frozen numbers.

1. **E5 speed rerun** (engine unchanged, `--suite speed --frozen taint-freeze-v1`): the pinned held-out checkouts were
   depth-1, so the frozen run replayed 0 pushes. Deepened with `git fetch --depth 60 <url> <pinned sha>`; HEAD stays
   the pinned commit. Output `benchmarks/results/taint-2026-12-04-speed/`.
2. **E3 CodeQL rerun** (baseline environment, engine unchanged): fix "Required CodeQL languages or query suites are
   unavailable", rerun only the `codeql` detector on `advisories`. Output `benchmarks/results/taint-2026-12-04-codeql/`.
3. **Engine fixes, developed on dev fixtures only:** (a) RecursionError on large repos becomes a bounded / iterative
   walk that marks the function OPAQUE / LOW instead of crashing; (b) `assume` on imported module constants (`from app
   import vuln` with `assume app.vuln`); (c) ROLE atoms on a field of the SELF object (fetched by the principal's own
   key, e.g. `user = User.query.filter_by(username=principal).first(); if user.admin`).
4. **Policy keyword correction, intent unchanged:** in `vampi.authz.yml` and `dvpwa.authz.yml`, reads whose own comment
   says anyone may read used `public` (reserved for objects with a public flag); changed to `any`.
5. **VAmPI target effect probe:** the password probe checked only HTTP 200, but VAmPI answers 200 to failed logins
   too; the probe now also requires an expected body (`auth_token` present).
6. Tag `taint-postfreeze-v1`; run `authz-targets`, `advisories`, `fusion` with `--post-freeze` into
   `benchmarks/results/taint-2026-12-04-postfreeze/`, then render.

### Post-freeze session: done so far

- **E5 speed:** pushes replayed VAmPI 30, dvpwa 14 (its whole history), fastapi-template 30, microblog 24, pygoat 30.
  Incremental results equal full results on every push. Engine unchanged: `post_freeze: false`.
- **E3 CodeQL:** the cause was in the environment, not the engine. Advisory repos also hold JS / TS, and
  `run_codeql_scan_isolated` fails closed unless every detected language has a suite. New `only_languages` argument
  (the harness passes `{"python"}`); the default behavior is unchanged. Test in `tests/test_codeql_scanner.py`.
- **3a:** a RecursionError while building the CFG (`_Analysis`) records `recursion_limit` with no summary, so findings
  that pass through it are LOW. A RecursionError in an authz handler records the limit and emits one
  `authz.*.opaque` finding at LOW confidence at the `def`. The bound is Python's recursion limit. Tests:
  `test_recursion_limit_is_opaque_low_not_a_crash` (3000-term expression; 3000-branch elif).
- **3b:** no engine change. Every dev shape probed already folds `assume app.vuln`: module or local import, alias,
  `import app`, static method, closure, `not`, `and`. Added the end-to-end dev test
  `test_imported_global_assumption_end_to_end`.
- **3c:** a SELF fetch (by principal predicates, or by an OBJ_REF that a check proves equal to the principal's id) is
  now tagged `("principal", "")` instead of being left untagged. Its fields then classify as principal fields (ROLE via
  `role_fields`, AUTHN). Fixture `tests/taint/fixtures/authz/flask_self_role.py`.
- **4 · Keyword correction, intent unchanged:** `public` grants a read only through an object's `public_flag`, and
  neither `vampi.authz.yml` nor `dvpwa.authz.yml` declares one. Every `public` in them could therefore only have meant
  "anyone may read", as their comments or the policy header say ("an unregistered user can see minimal
  information", "no security in the spec"; dvpwa: a permissive reading of thin docs). All eight became `any`
  (VAmPI: `GET /users/v1`, `GET /users/v1/{username}`, `GET /books/v1`; dvpwa: `GET /students/`, `/students/{id}`,
  `/courses/`, `/courses/{id}`, `/courses/{course_id}/review`). No other line changed. Approval fields kept: this is a
  keyword correction, not a new intent.
- **5 · VAmPI effect probe:** VAmPI answers 200 to a failed login too, so a status-only probe saw the password effect
  whether or not it happened. New optional effect field `expect_body_keys` (`app/bac_target.py`): the effect counts
  only when the status matches and the JSON body has every listed key. `vampi-v1.json` now uses
  `expect_body_keys: [auth_token]`. The test stub answers 200 to every login, as VAmPI does. With the field the failed
  login is `no_violation`; with status alone it is a (wrong) `violation` (`tests/bac/test_target.py`).
- **6 · Post-freeze run:** tag `taint-postfreeze-v1` (`d3fce3b`). `authz-targets`, `advisories` and `fusion` ran
  `--frozen taint-freeze-v1 --post-freeze` with the frozen run's detectors, from a clean worktree at the tag, into
  `benchmarks/results/taint-2026-12-04-postfreeze/` (provenance `post_freeze: true`). Tables were rendered with
  `--no-figures`, so the untracked `docs/research/figures/` was left alone. Each frozen → post-freeze change below
  combines items 3–5 and is not attributed to one item:
  - Authz false alarms: VAmPI vuln=0 4 → 3, vuln=1 2 → 1, dvpwa 4 → 1. Found and missed are unchanged.
  - E6 VAmPI fused blocked-wrong: vuln=0 1 → 0.
  - E3: no detector errors; Aegis scores 11 pairs instead of 9 (no RecursionError).
  The speed and CodeQL reruns have their own directories (`-speed`, `-codeql`), rendered the same way.

## 2026-12-04 · Post-freeze fix 2 (logged before any change or run)

Post-freeze. Results go only in `benchmarks/results/taint-2026-12-04-postfreeze2/`. Disclosed: diagnosis reads and runs
the engine on the held-out VAmPI checkout. Fixes are developed against dev fixtures first.

1. Aegis's VAmPI authz findings are the same for `app.vuln=0` and `app.vuln=1`, and the `assume` ablation changes
   nothing, while the injection pass folds `app.vuln`. Goal: the authz pass applies the same assumptions and pruning
   to an imported module constant. Check on VAmPI: books / password are BOUND in vuln=0.
2. Explain why `DELETE /users/v1/{username}` is still flagged (SELF user, `if user.admin:`, then
   `User.delete_user(username)`). Fix only a general gap, with a dev fixture.
3. Tag `taint-postfreeze-v2`; rerun `authz-targets` and `fusion` `--post-freeze`; render.

### Post-freeze fix 2: diagnosis and changes

- **1 · Why vuln=0 matched vuln=1:** the authz pass already pruned with the same `assumption_lookup` as the injection
  pass, which is why the flagged lines differed (books 70 vs 58, password 195 vs 189). But `Scope._build_env` read
  every assignment in the function, including those in pruned branches. In vuln=0 the dead `if vuln:` fetch
  (`User.query.filter_by(username=username)`, users.py:187; books.py:51) still tagged `user` / `book` as an unbound
  object. **Fix:** assignments in CFG nodes unreachable after pruning bind nothing.
- **Books, the second gap on the same endpoint:** the vuln=0 branch is `Book.query.filter_by(user=<SELF user>,
  book_title=...)`, a filter on the relationship whose foreign key is the owner field `user_id`. **Fix (general):** a
  predicate `col=<the principal object itself>` is scoped when `col` or `col_id` is an owner field. It applies only to
  the bare principal / SELF object, never to one of its fields.
- **2 · DELETE /users/v1/{username}:** the role check worked (`user.admin`, SELF, which is post-freeze fix 3c). The
  admin-only success return (users.py:218) was never flagged. The two flagged lines were the denial returns
  `return Response(..., 401)` (users.py:209 token error; :222 "Only Admins"). For `op: function` every return was a
  sink, but `allow()` and `_late` already skip `deny_return`. **Fix (general):** a deny return is not a function op's
  effect.
- **Dev fixture first:** `tests/taint/fixtures/assume_authz/` (a VAmPI-like `from app import vuln` with SELF password
  write, a relationship-scoped book read, and an admin delete with a 401 return), tested by
  `test_assumptions_prune_authz_and_self_scoped_handlers_bind`. Removing any one of the three fixes makes the test
  fail.
- **VAmPI check (disclosed, post-freeze):** vuln=0 flags only `GET /users/v1/_debug` (books and password BOUND,
  DELETE not flagged). vuln=1 flags books (:58), password (:189) and `_debug`.
- **3 · Post-freeze-2 run:** tag `taint-postfreeze-v2` (`1ff98e9`). `authz-targets` and `fusion` ran `--post-freeze`
  from a clean worktree at the tag into `benchmarks/results/taint-2026-12-04-postfreeze2/`. Tables only
  (`--no-figures`).
  - Aegis authz on VAmPI: vuln=0 found 1/1, 0 false alarms, 14/14 exact labels (post-freeze 1: 3 false alarms);
    vuln=1 found 3/3, 0 false alarms, 14/14 (post-freeze 1: 1).
  - dvpwa: 1 false alarm left (`POST /students/{student_id}/evaluate/{course_id}`, not part of this fix).
  - fastapi-template unchanged.
  - E6 VAmPI static-only blocked-wrong: 0 in both modes (post-freeze 1: 3 / 1).
