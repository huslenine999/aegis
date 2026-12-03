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
