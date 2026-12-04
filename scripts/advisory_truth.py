#!/usr/bin/env python3
"""E3 truth (plan §13.5, time-cut): the functions each advisory's fix commit changes, computed from the vuln_sha → fix_sha
diff of every changed non-test .py file, for the first PER_CLASS pairs of each class in the seeded order (`rank`).

A function (innermost `def`, decorators included) at vuln_sha is changed when the fix deletes or replaces one of its
lines, inserts lines inside it, or inserts decorators right above it. Other changes are listed as outside functions.
Writes benchmarks/truth/advisories-v1.json and, once, a screening sheet for the team (never over their marks).
"""

from __future__ import annotations

import argparse
import ast
import csv
import difflib
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import collect_advisories as adv  # noqa: E402

TRUTH = adv.PROJECT_ROOT / "benchmarks" / "truth" / "advisories-v1.json"
SCREENING = adv.PROJECT_ROOT / "benchmarks" / "truth" / "advisories-screening-v1.csv"
PER_CLASS = 10


def _functions(tree: ast.Module) -> list[tuple[str, int, int, int]]:
    """(qualified name, first line with decorators, end line, def column) for every function, outermost first."""
    found = []

    def visit(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}{child.name}"
                if not isinstance(child, ast.ClassDef):
                    start = min([child.lineno, *(d.lineno for d in child.decorator_list)])
                    found.append((name, start, child.end_lineno, child.col_offset))
                visit(child, name + ".")
            else:
                visit(child, prefix)

    visit(tree, "")
    return found


def changed_functions(old: str, new: str) -> tuple[list[tuple[str, int, int]], list[int]]:
    """Functions of `old` the change touches, and the `old` lines (insertion points) outside any function."""
    old_lines, new_lines = old.splitlines(), new.splitlines()
    functions = _functions(ast.parse(old))
    hit, outside = set(), set()

    def innermost(test) -> tuple[str, int, int] | None:
        inside = [f for f in functions if test(f)]
        return max(inside, key=lambda f: f[1])[:3] if inside else None

    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False).get_opcodes():
        if tag in ("replace", "delete"):
            for line in range(i1 + 1, i2 + 1):
                f = innermost(lambda f, line=line: f[1] <= line <= f[2])
                hit.add(f) if f else outside.add(line)
        elif tag == "insert":  # between old lines i1 and i1 + 1 (1-based)
            added = [s for s in new_lines[j1:j2] if s.strip()]
            indent = min((len(s) - len(s.lstrip()) for s in added), default=0)
            f = innermost(lambda f: f[1] <= i1 < f[2] or (i1 == f[2] and indent > f[3]))
            if f is None and added and all(s.lstrip().startswith("@") for s in added):
                f = innermost(lambda f: f[1] == i1 + 1)
            if f:
                hit.add(f)
            elif added:
                outside.add(i1)
    return sorted(hit, key=lambda f: f[1]), sorted(outside)


def pair_truth(candidate: dict) -> dict:
    commit = adv.fetch_commit(candidate["repo"], candidate["fix_sha"])
    functions, outside, added = [], [], []
    for path, old in adv.changed_python(commit):
        if old is None:
            added.append(path)
            continue
        before = adv.fetch_file(candidate["repo"], candidate["vuln_sha"], old).decode()
        after = adv.fetch_file(candidate["repo"], candidate["fix_sha"], path).decode()
        changed, lines = changed_functions(before, after)
        functions += [{"file": old, "function": name, "line": start, "end_line": end} for name, start, end in changed]
        if lines:
            outside.append({"file": old, "lines": lines})
    keys = ("rank", "class", "ghsa_id", "cve_id", "cwes", "summary", "repo", "vuln_sha", "fix_sha", "fix_commit_url")
    return {**{k: candidate[k] for k in keys}, "functions": functions, "outside_functions": outside, "added_files": added}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args(argv)
    candidates = json.loads(adv.OUTPUT.read_bytes())
    chosen = sorted((c for c in candidates["included"] if c["rank"] <= PER_CLASS), key=lambda c: (c["class"] != "authz", c["rank"]))
    pairs = [pair_truth(c) for c in chosen]
    TRUTH.write_text(json.dumps({
        "schema_version": 1, "candidates": adv.OUTPUT.relative_to(adv.PROJECT_ROOT).as_posix(),
        "candidates_sha256": hashlib.sha256(adv.OUTPUT.read_bytes()).hexdigest(), "per_class": PER_CLASS,
        "rule": "functions at vuln_sha changed by the vuln_sha -> fix_sha diff (scripts/advisory_truth.py); "
                "a team member screens pairs in advisories-screening-v1.csv", "pairs": pairs}, indent=2) + "\n")
    print(TRUTH)
    if SCREENING.exists():
        print(f"{SCREENING} exists; left as is (team marks)")
        return 0
    with SCREENING.open("w", newline="") as out:
        writer = csv.writer(out)
        writer.writerow(["class", "rank", "ghsa_id", "cwes", "repo", "summary", "changed_functions", "outside_functions",
                         "web_app (y/n)", "cwe_match (y/n)", "note"])
        for p in pairs:
            writer.writerow([p["class"], p["rank"], p["ghsa_id"], " ".join(p["cwes"]), p["repo"], p["summary"],
                             len(p["functions"]), sum(len(o["lines"]) for o in p["outside_functions"]), "", "", ""])
    print(SCREENING)
    return 0


if __name__ == "__main__":
    sys.exit(main())
