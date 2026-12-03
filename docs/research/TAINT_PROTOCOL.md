# Taint Engine Evaluation Protocol

Version 1 · fixed 2026-12-03 · tag `taint-protocol-v1`

This file is frozen at tag `taint-protocol-v1`. Any change after the tag goes
through a dated entry in `docs/research/TAINT_DECISIONS.md` (plan §0.3 rule 5).
Source: `docs/research/TAINT_ENGINE_PLAN.md` §1 and §13.

## 1. Claim

Aegis tracks not only *what data* a user controls but *which object* the user
chose. It treats an operation as safe only when the code binds that object to
the caller before using it, as the team's permission policy requires.
Method name: Authorization-Aware Taint Analysis.

## 2. Success criteria

Targets are fixed here before any held-out run. Misses are reported, never hidden.

| ID | Criterion | Data role |
|---|---|---|
| S1 | Lab: static authz labels match the truth table (plan §7.7) for 9 operations × 2 modes (18/18) | development |
| S2 | VAmPI (vuln=1 and vuln=0): authz labels vs team ground truth, per endpoint | held-out |
| S3 | OWASP Benchmark Python held-out split: per-category TPR/FPR vs baselines; blocking tier (HIGH) target FPR ≤ 5% per category | held-out |
| S4 | Real advisory vuln/fix pairs: flagged-on-vulnerable rate and silent-on-fixed rate | held-out |
| S5 | Pre-push `--changed`: median ≤ 5 s and p95 ≤ 15 s on the 5 Python repos (replayed commits); incremental result == full result | held-out repos |
| S6 | Ablation: effect of each precision lever on S2–S4 | held-out |

The gate's precision is the precision of the HIGH tier; that is the reported number.

## 3. Data roles

| Role | Data |
|---|---|
| Development (tune freely) | `tests/taint/fixtures/**`, BAC lab, microblog, OWASP Benchmark Python **dev split** (30%), Python cases of `benchmarks/codeql-heldout-v1..v3.json` (team-authored, so dev / regression only) |
| Held-out (run once at freeze) | OWASP Benchmark Python **held-out split** (70%), VAmPI (vuln=1 / vuln=0), full-stack-fastapi-template, pygoat, dvpwa, advisory pairs (§6) |

Rules:
- Held-out targets never appear in `tests/taint/fixtures`.
- The engine is never tuned on held-out targets. A bug fix found during a
  held-out run is allowed but reported in a separate "post-freeze" column.
- Every result file comes from a script; none is hand-edited.

## 4. OWASP Benchmark Python split

- Stratified by category, 30% dev / 70% held-out, seed `20261204`.
- Written to `benchmarks/taint/owasp-python-split-v1.json`. Its SHA-256 and
  the pinned Benchmark commit are recorded in `TAINT_DECISIONS.md` when the
  file is generated; the split is a deterministic function of (pinned commit,
  seed), so the hash is checkable.

## 5. Ground truth

- For each held-out authz target, two team members independently fill
  `benchmarks/truth/<target>-authz-v1.json` **before** the engine runs on that
  target. Per endpoint: object, operation, expected label per mode (or BOUND /
  violation), reason, source lines inspected.
- Agreement: Cohen's κ. Disagreements are adjudicated in a logged
  `TAINT_DECISIONS.md` entry. Freeze: tag `taint-truth-v1` (authz targets),
  `taint-truth-v2` (advisories).
- Label what the code does, not what a mode flag promises (e.g. VAmPI `_debug`
  is vulnerable in both modes).
- Held-out policies (`rules/taint/policies/<target>.authz.yml`) are written from
  the application's documented intent (README / API docs), not from engine
  output, and are approved and frozen with the truth.

## 6. Advisory pairs

1. `gh api -X GET /advisories -f ecosystem=pip -f type=reviewed -f cwes=<list> --paginate`.
   CWEs — authz: 639, 862, 863, 285, 284, 425; injection: 89, 78, 22, 918, 502, 94, 1336, 601.
2. Keep advisories with a GitHub fix commit whose repo is a web app or
   framework-based service (Flask / Django / FastAPI / aiohttp import present).
3. Pin `vuln_sha` (parent of fix) and `fix_sha`. Two members independently mark
   the vulnerable function(s) → `benchmarks/truth/advisories-v1.json`; κ; adjudicate.
4. Target 30–40 pairs (≈ half authz). Report the funnel: found → with fix
   commit → web app → parseable → included.

## 7. Experiments

| ID | Question | Method | Metrics |
|---|---|---|---|
| E1 | Injection accuracy vs tools | OWASP Benchmark Python held-out split. Detectors: Aegis-Taint (HIGH tier and all tiers), Semgrep OSS (pinned `p/python` snapshot + Aegis rules), Bandit, Ruff `S`, Pysa, CodeQL `python-security-extended` (academic-research licence use, stated in thesis) | per category TP / FP / TN / FN, TPR, FPR, Benchmark score (TPR−FPR), Wilson 95% CI; exact McNemar Aegis vs each baseline |
| E2 | Authz detection on code we didn't write | VAmPI vuln=1/0, fastapi-template (false-positive check), pygoat, dvpwa. Aegis-Taint vs Semgrep / Bandit / CodeQL | per-endpoint label agreement with truth; violations found / missed; false alarms; truth κ |
| E3 | Catch the vulnerable, stay quiet on the fix | advisory pairs (§6) | flagged-on-vuln (at the fixed function), silent-on-fix, both; CIs |
| E4 | Which levers matter | `--ablate` each of `kinds`, `guards`, `dnf`, `interproc`, `confidence`, `assume`, `fieldsens` | Δ precision / recall on E1–E3 |
| E5 | Fast enough for pre-push | 5 Python repos; replay last 30 commits each as `--changed` pushes + full scans | median / p95 time, peak RSS, cache size; `incremental == full` on every replay |
| E6 | Does proof reduce false blocking | lab + VAmPI: static-only vs dynamic-only vs fused | blocked-correct, blocked-wrong, missed; HTTP requests sent |
| E7 | Gate functions | existing six CLI tests + Taint block, Taint ERROR under strict, pre-push hook end-to-end | exit codes |

Count per case / endpoint, never per repeated run. Deterministic repeats are
reproducibility checks only.

## 8. Statistics and provenance

- Wilson intervals for proportions; exact McNemar for paired detector
  comparisons; Cohen's κ for labels. With n < 20 per category, report "too few
  cases to compare" instead of ranking.
- Every result JSON records: engine commit, models hash, policy hash, truth
  hash, split hash, tool versions, command lines, hardware.
- Outputs: `scripts/render_taint_results.py` → `benchmarks/results/taint-<date>/`
  and `docs/research/figures/`.

## 9. Freeze

- `taint-freeze-v1` (planned 2026-12-08 evening) fixes the engine commit, the
  `rules/taint/**` hash and the policies. Held-out runs (E1–E7) use only that
  tag: `scripts/run_taint_benchmark.py --suite all --frozen taint-freeze-v1`.
- After the freeze only bug fixes are allowed, reported as post-freeze.
- Never cut: data-role separation and freeze, E1 with at least Semgrep and
  Bandit, E2 on VAmPI, E4 ablations for `kinds` / `guards` / `dnf`, honest
  reporting of misses.
