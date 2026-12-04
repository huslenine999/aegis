#!/usr/bin/env python3
"""Markdown tables, CSV and PNG figures from `run_taint_benchmark.py run` output (plan §13.6).

  render_taint_results.py RESULT_DIR [--output DIR] [--figures DIR] [--no-figures]

Reads owasp-python.json, authz-targets.json, speed.json, gate.json, advisories.json, ablation.json and fusion.json where
present. Writes results.md and one CSV per
table into --output (default benchmarks/results/taint-<date>), PNG figures into --figures (default docs/research/figures).
Numbers are copied from the result files, never recomputed or edited.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from datetime import date
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
TOO_FEW_NOTE = "too few cases to compare"


def _pct(value: float | None, ci: list | None = None) -> str:
    if value is None:
        return "–"
    return f"{100 * value:.1f}%" + (f" [{100 * ci[0]:.1f}, {100 * ci[1]:.1f}]" if ci else "")


def owasp_tables(result: dict) -> dict[str, list[dict]]:
    scores = []
    for detector, score in sorted(result["scores"].items()):
        for category, rates in [*sorted(score["categories"].items()), ("overall", score["overall"])]:
            scores.append({"detector": detector, "category": category, **{k: rates[k] for k in ("n", "tp", "fn", "fp", "tn")},
                           "tpr": _pct(rates["tpr"], rates["tpr_ci"]), "fpr": _pct(rates["fpr"], rates["fpr_ci"]),
                           "score": _pct(rates["score"]), "note": TOO_FEW_NOTE if rates["too_few"] else ""})
    paired = [{"comparison": name, "category": category, "aegis_only": counts["aegis_only"],
               "other_only": counts["other_only"], "p_value": f"{counts['p_value']:.4g}"}
              for name, groups in sorted(result["paired"].items()) for category, counts in groups.items()]
    return {"owasp-scores": scores, "owasp-paired": paired}


def authz_tables(result: dict) -> dict[str, list[dict]]:
    rows = []
    for target, data in sorted(result["targets"].items()):
        for mode, detectors in sorted(data["modes"].items()):
            for detector, score in sorted(detectors.items()):
                for tier, s in ([("high", score["high"]), ("all", score["all"])] if "high" in score else [("", score)]):
                    rows.append({"target": target, "mode": mode, "detector": detector + (f"-{tier}" if tier else ""),
                                 "endpoints": s["endpoints"], "found": len(s["found"]), "missed": len(s["missed"]),
                                 "false_alarms": len(s["false_alarms"]),
                                 "exact_label_agreement": s.get("exact_label_agreement", "–"),
                                 "any_finding": len(s["any_finding"]) if "any_finding" in s else "–"})
    injection = [{"target": target, "mode": mode, "detector": detector, "documented": s["documented"],
                  "found": len(s["found"]), "missed": len(s["missed"]), "false_alarms": len(s["false_alarms"])}
                 for target, data in sorted(result["targets"].items())
                 for mode, detectors in sorted(data.get("injection", {}).items()) for detector, s in sorted(detectors.items())]
    return {"authz-endpoints": rows, "authz-injection": injection}


def speed_tables(result: dict) -> dict[str, list[dict]]:
    return {"speed": [{"repository": name, "pushes": len(r["pushes"]), "median_changed_s": r["median_changed_seconds"],
                       "p95_changed_s": r["p95_changed_seconds"], "median_full_s": r["median_full_seconds"],
                       "peak_rss_mb": r["peak_rss_mb"], "cache_bytes": r["cache_bytes"],
                       "incremental_equals_full": f"{sum(p['incremental_equals_full'] for p in r['pushes'])}/{len(r['pushes'])}"}
                      for name, r in sorted(result["repositories"].items())]}


def gate_tables(result: dict) -> dict[str, list[dict]]:
    outcomes = [t["outcome"] for t in result["tests"]]
    return {"gate": [{"exit_code": result["exit_code"], "tests": len(outcomes),
                      **{o: outcomes.count(o) for o in ("passed", "failed", "skipped")}}]}


def _count(k: int, n: int, ci: list | None) -> str:
    return f"{k}/{n}" + (f" [{100 * ci[0]:.1f}, {100 * ci[1]:.1f}]" if ci else "")


def advisories_tables(result: dict) -> dict[str, list[dict]]:
    rows = [{"detector": detector, "class": group, "pairs": s["n"],
             **{k: _count(s[k], s["n"], s[f"{k}_ci"]) for k in ("flagged_on_vuln", "silent_on_fix", "both")},
             "note": TOO_FEW_NOTE if s["too_few"] else ""}
            for detector, groups in sorted(result["scores"].items()) for group, s in groups.items()]
    errors = [{"ghsa_id": p["ghsa_id"], "detector": name, "error": message}
              for p in result["pairs"] for name, message in sorted(p["errors"].items())]
    return {"advisories": rows, "advisories-errors": errors}


def ablation_tables(result: dict) -> dict[str, list[dict]]:
    owasp, authz = [], []
    for lever, data in result["levers"].items():
        for detector, score in sorted(data["owasp-python"].items()):
            o = score["overall"]
            owasp.append({"lever": lever, "detector": detector, **{k: o[k] for k in ("n", "tp", "fn", "fp", "tn")},
                          "tpr": _pct(o["tpr"], o["tpr_ci"]), "fpr": _pct(o["fpr"], o["fpr_ci"]), "score": _pct(o["score"])})
        for target, modes in sorted(data["authz-targets"].items()):
            for mode, detectors in sorted(modes.items()):
                for tier in ("high", "all"):
                    s = detectors["aegis"][tier]
                    authz.append({"lever": lever, "target": target, "mode": mode, "tier": tier, "endpoints": s["endpoints"],
                                  "found": len(s["found"]), "missed": len(s["missed"]), "false_alarms": len(s["false_alarms"])})
    return {"ablation-owasp": owasp, "ablation-authz": authz}


def fusion_tables(result: dict) -> dict[str, list[dict]]:
    return {"fusion": [{"target": target, "mode": mode, "approach": approach, "violations": len(m["violations"]),
                        **{k: len(a[k]) for k in ("blocked_correct", "blocked_wrong", "missed")},
                        "cases": a.get("cases", "–"), "http_requests": a.get("requests", "–")}
                       for target, data in sorted(result["targets"].items()) for mode, m in sorted(data["modes"].items())
                       for approach in ("static-only", "dynamic-only", "fused") for a in [m[approach]]]}


TABLES = {"owasp-python": owasp_tables, "authz-targets": authz_tables, "speed": speed_tables, "gate": gate_tables,
          "advisories": advisories_tables, "ablation": ablation_tables, "fusion": fusion_tables}


def markdown(rows: list[dict]) -> str:
    if not rows:
        return "_no rows_\n"
    columns = list(rows[0])
    lines = ["| " + " | ".join(columns) + " |", "|" + "---|" * len(columns)]
    lines += ["| " + " | ".join(str(row[c]) for c in columns) + " |" for row in rows]
    return "\n".join(lines) + "\n"


def provenance_line(suite: str, result: dict) -> str:
    p = result.get("provenance", {})
    frozen = f"frozen `{p['frozen']}`" + (" (post-freeze)" if p.get("post_freeze") else "") if p.get("frozen") else "not frozen"
    return (f"- `{suite}`: role {p.get('role', '?')}, {frozen}, engine `{p.get('engine_version', '?')}` "
            f"@ `{str(p.get('engine_commit', '?'))[:12]}`" + (" (dirty)" if p.get("engine_dirty") else ""))


def figures(results: dict[str, dict], destination: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    destination.mkdir(parents=True, exist_ok=True)
    written = []

    def save(fig, name: str) -> None:
        path = destination / f"taint-{name}.png"
        fig.tight_layout()
        fig.savefig(path, dpi=150, metadata={"Software": None})
        plt.close(fig)
        written.append(path)

    if owasp := results.get("owasp-python"):
        fig, ax = plt.subplots(figsize=(5, 5))
        for detector, score in sorted(owasp["scores"].items()):
            overall = score["overall"]
            if overall["tpr"] is not None and overall["fpr"] is not None:
                ax.scatter(overall["fpr"], overall["tpr"])
                ax.annotate(detector, (overall["fpr"], overall["tpr"]), textcoords="offset points", xytext=(4, 4))
        ax.plot([0, 1], [0, 1], linestyle=":", color="grey")
        ax.set(xlim=(0, 1), ylim=(0, 1), xlabel="false positive rate", ylabel="true positive rate",
               title=f"OWASP Benchmark Python, {owasp['split']} split (n={owasp['cases']})")
        save(fig, f"owasp-{owasp['split']}-tpr-fpr")

        categories = sorted({c for s in owasp["scores"].values() for c in s["categories"]})
        detectors = sorted(owasp["scores"])
        fig, ax = plt.subplots(figsize=(max(6, len(categories)), 4))
        width = 0.8 / max(1, len(detectors))
        for i, detector in enumerate(detectors):
            values = [(owasp["scores"][detector]["categories"].get(c) or {}).get("score") or 0 for c in categories]
            ax.bar([x + i * width for x in range(len(categories))], values, width, label=detector)
        ax.set_xticks([x + 0.4 - width / 2 for x in range(len(categories))], categories, rotation=45, ha="right")
        ax.axhline(0, color="grey", linewidth=0.5)
        ax.set(ylabel="Benchmark score (TPR − FPR)", title=f"Per category, {owasp['split']} split")
        ax.legend(fontsize="small")
        save(fig, f"owasp-{owasp['split']}-categories")

    if authz := results.get("authz-targets"):
        rows = authz_tables(authz)["authz-endpoints"]
        labels = [f"{r['target']} {r['mode']}\n{r['detector']}" for r in rows]
        fig, ax = plt.subplots(figsize=(max(6, 0.6 * len(rows)), 4))
        bottom = [0] * len(rows)
        for key in ("found", "missed", "false_alarms"):
            values = [r[key] for r in rows]
            ax.bar(range(len(rows)), values, bottom=bottom, label=key.replace("_", " "))
            bottom = [b + v for b, v in zip(bottom, values)]
        ax.set_xticks(range(len(rows)), labels, rotation=90, fontsize="x-small")
        ax.set(ylabel="endpoints", title="Authorization targets per endpoint")
        ax.legend(fontsize="small")
        save(fig, "authz-endpoints")

    if speed := results.get("speed"):
        rows = speed_tables(speed)["speed"]
        fig, ax = plt.subplots(figsize=(6, 4))
        xs = range(len(rows))
        for offset, key in ((-0.2, "median_changed_s"), (0.2, "p95_changed_s")):
            ax.bar([x + offset for x in xs], [r[key] or 0 for r in rows], 0.4, label=key.replace("_", " "))
        ax.set_xticks(list(xs), [r["repository"] for r in rows], rotation=30, ha="right")
        ax.set(ylabel="seconds", title="Pre-push (--changed) time per push")
        ax.legend(fontsize="small")
        save(fig, "speed")
    return written


def render(source: Path, output: Path, figure_dir: Path | None) -> list[Path]:
    results = {suite: json.loads((source / f"{suite}.json").read_text()) for suite in TABLES if (source / f"{suite}.json").is_file()}
    if not results:
        raise SystemExit(f"no result JSON ({', '.join(TABLES)}) in {source}")
    output.mkdir(parents=True, exist_ok=True)
    written, sections = [], [f"# Taint evaluation results\n\nSource: `{source}`\n", *(provenance_line(s, r) for s, r in results.items()), ""]
    for suite, result in results.items():
        for name, rows in TABLES[suite](result).items():
            path = output / f"{name}.csv"
            with path.open("w", newline="") as handle:
                writer = csv.DictWriter(handle, fieldnames=list(rows[0]) if rows else [])
                writer.writeheader()
                writer.writerows(rows)
            written.append(path)
            sections += [f"## {name}\n", markdown(rows)]
        if result.get("errors"):
            sections += ["Detector errors:\n", *(f"- {k}: {v}" for k, v in sorted(result["errors"].items())), ""]
    if figure_dir is not None:
        written += figures(results, figure_dir)
    (output / "results.md").write_text("\n".join(sections))
    return [output / "results.md", *written]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("source", type=Path)
    parser.add_argument("--output", type=Path, default=PROJECT_ROOT / "benchmarks" / "results" / f"taint-{date.today().isoformat()}")
    parser.add_argument("--figures", type=Path, default=PROJECT_ROOT / "docs" / "research" / "figures")
    parser.add_argument("--no-figures", action="store_true", help="Tables only (no matplotlib needed)")
    args = parser.parse_args(argv)
    for path in render(args.source, args.output, None if args.no_figures else args.figures):
        print(path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
