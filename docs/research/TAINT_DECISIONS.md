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
