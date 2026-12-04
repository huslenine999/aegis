#!/usr/bin/env python3
"""Advisory vuln/fix pair candidates for E3 (plan §13.5, Stream B step B3). Selects only; never labels.

Funnel, each stage on the previous one:
  found            reviewed pip advisories in GitHub's database with one of the authz / injection CWEs
  with_fix_commit  a github.com commit URL in `references` that resolves to a commit with exactly one parent
  web_app          a changed non-test .py file imports flask / django / fastapi / aiohttp, and the package is not that framework
  parseable        every changed non-test .py file (at most MAX_FILES) parses with the engine's loader at vuln and fix
  included         per class, seeded shuffle, one pair per repository, up to PER_CLASS pairs (`rank`: seeded order)

Writes benchmarks/taint/advisories-candidates-v1.json. Responses are cached under ~/.cache/aegis-eval/advisories.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import random
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path, PurePosixPath

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))
OUTPUT = PROJECT_ROOT / "benchmarks" / "taint" / "advisories-candidates-v1.json"
CACHE = Path.home() / ".cache" / "aegis-eval" / "advisories"
AUTHZ_CWES = (639, 862, 863, 285, 284, 425)
INJECTION_CWES = (89, 78, 22, 918, 502, 94, 1336, 601)
FRAMEWORKS = frozenset({"flask", "django", "fastapi", "aiohttp"})
SEED = 20261204
PER_CLASS = 20
MAX_FILES = 40
COMMIT_URL = re.compile(r"https://github\.com/([\w.-]+/[\w.-]+)/commit/([0-9a-f]{7,40})\b")


def _cached(key: str, produce) -> bytes | None:
    path = CACHE / hashlib.sha256(key.encode()).hexdigest()
    if path.exists():
        data = path.read_bytes()
        return None if data == b"\0missing" else data
    data = produce()
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(f"{path.name}.{threading.get_ident()}")
    partial.write_bytes(b"\0missing" if data is None else data)
    partial.replace(path)
    return data


def _gh() -> str:
    found = shutil.which("gh")
    if found is None:
        raise SystemExit("the GitHub CLI `gh` is not on PATH")
    return found


def fetch_advisories() -> list[dict]:
    completed = subprocess.run(
        [_gh(), "api", "-X", "GET", "/advisories", "-f", "ecosystem=pip", "-f", "type=reviewed",
         "-f", "cwes=" + ",".join(map(str, AUTHZ_CWES + INJECTION_CWES)), "-f", "per_page=100", "--paginate", "--slurp"],
        capture_output=True, text=True, check=True)
    return sorted((a for page in json.loads(completed.stdout) for a in page), key=lambda a: a["ghsa_id"])


def fetch_commit(repo: str, sha: str) -> dict | None:
    def produce() -> bytes | None:
        completed = subprocess.run([_gh(), "api", f"/repos/{repo}/commits/{sha}"], capture_output=True)
        return completed.stdout if completed.returncode == 0 else None

    data = _cached(f"commit {repo} {sha}", produce)
    return json.loads(data) if data else None


def fetch_file(repo: str, sha: str, path: str) -> bytes | None:
    def produce() -> bytes | None:
        try:
            with urllib.request.urlopen(urllib.request.Request(f"https://raw.githubusercontent.com/{repo}/{sha}/{path}",
                                                               headers={"User-Agent": "aegis-eval"}), timeout=60) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            raise

    return _cached(f"file {repo} {sha} {path}", produce)


def classify(advisory: dict) -> str:
    cwes = {int(c["cwe_id"].split("-")[1]) for c in advisory.get("cwes") or []}
    return "authz" if cwes & set(AUTHZ_CWES) else "injection"


def fix_commit(advisory: dict) -> tuple[str, str] | None:
    """The first commit URL in the advisory's own repository, else the first commit URL at all."""
    found = [(m.group(1), m.group(2)) for ref in advisory.get("references") or [] if (m := COMMIT_URL.match(ref))]
    own = (advisory.get("source_code_location") or "").removeprefix("https://github.com/").strip("/").lower()
    return next((f for f in found if f[0].lower() == own), found[0] if found else None)


def is_test(path: str) -> bool:
    p = PurePosixPath(path)
    return bool({"test", "tests", "testing"} & set(p.parts[:-1])) or p.name.startswith("test_") \
        or p.name.endswith("_test.py") or p.name == "conftest.py"


def changed_python(commit: dict) -> list[tuple[str, str | None]]:
    """(path at fix, path at vuln or None if added) for each changed non-test .py file still present at fix."""
    return [(f["filename"], None if f["status"] == "added" else f.get("previous_filename", f["filename"]))
            for f in commit.get("files") or []
            if f["filename"].endswith(".py") and f["status"] != "removed" and not is_test(f["filename"])]


def frameworks(trees: list[ast.Module]) -> set[str]:
    found = set()
    for tree in trees:
        for node in ast.walk(tree):
            names = [a.name for a in node.names] if isinstance(node, ast.Import) else \
                [node.module] if isinstance(node, ast.ImportFrom) and node.module and not node.level else []
            found |= {n.split(".")[0] for n in names} & FRAMEWORKS
    return found


def parse_files(files: dict[str, bytes]):
    from app.taint.loader import load_project

    with tempfile.TemporaryDirectory(prefix="aegis-adv-") as tmp:
        for path, data in files.items():
            (Path(tmp) / path).parent.mkdir(parents=True, exist_ok=True)
            (Path(tmp) / path).write_bytes(data)
        return load_project(Path(tmp))


def examine(advisory: dict) -> tuple[str, str, dict]:
    """(last stage passed, reason if it stopped there, candidate fields)."""
    fix = fix_commit(advisory)
    if not fix:
        return "found", "no github.com commit URL in references", {}
    repo, short = fix
    commit = fetch_commit(repo, short)
    if commit is None:
        return "found", f"commit {repo}@{short} does not resolve", {}
    if len(commit.get("parents") or []) != 1:
        return "found", f"commit {repo}@{short} has {len(commit.get('parents') or [])} parents", {}
    fix_sha, vuln_sha = commit["sha"], commit["parents"][0]["sha"]
    info = {"repo": repo, "fix_sha": fix_sha, "vuln_sha": vuln_sha, "fix_commit_url": f"https://github.com/{repo}/commit/{fix_sha}"}
    files = changed_python(commit)
    if not files:
        return "with_fix_commit", "no changed non-test .py file", info
    if len(files) > MAX_FILES or len(commit.get("files") or []) >= 300:
        return "with_fix_commit", f"{len(files)} changed .py files (more than {MAX_FILES} or a truncated file list)", info
    fixed = {path: data for path, _ in files if (data := fetch_file(repo, fix_sha, path)) is not None}
    vulnerable = {old: data for _, old in files if old and (data := fetch_file(repo, vuln_sha, old)) is not None}
    fix_index, vuln_index = parse_files(fixed), parse_files(vulnerable)
    used = frameworks([m.tree for m in fix_index.modules.values()])
    package = {v["package"]["name"].lower() for v in advisory.get("vulnerabilities") or []}
    info |= {"frameworks": sorted(used), "changed_files": sorted(p for p, _ in files)}
    if not used - package:
        reason = "the package is the framework itself" if used else "no flask / django / fastapi / aiohttp import in changed files"
        return "with_fix_commit", reason, info
    errors = [f"fix:{p}" for p, _ in fix_index.parse_errors] + [f"vuln:{p}" for p, _ in vuln_index.parse_errors]
    missing = [p for p, _ in files if p not in fixed]
    if errors or missing:
        return "web_app", "does not parse: " + ", ".join(errors + [f"fix:{p} missing" for p in missing]), info
    return "parseable", "", info


def select(candidates: list[dict], *, seed: int, per_class: int) -> list[dict]:
    rng, chosen, repos = random.Random(seed), [], set()
    for cls in ("authz", "injection"):
        pool = sorted((c for c in candidates if c["class"] == cls), key=lambda c: c["ghsa_id"])
        rng.shuffle(pool)
        taken = 0
        for candidate in pool:
            if taken < per_class and candidate["repo"].lower() not in repos:
                chosen.append({**candidate, "rank": taken + 1})  # position in the class's seeded order
                repos.add(candidate["repo"].lower())
                taken += 1
    return sorted(chosen, key=lambda c: c["ghsa_id"])


STAGES = ("found", "with_fix_commit", "web_app", "parseable", "included")


def collect(advisories: list[dict]) -> dict:
    candidates, excluded = [], []
    reached = dict.fromkeys(STAGES, 0)
    with ThreadPoolExecutor(max_workers=8) as pool:
        examined = list(pool.map(examine, advisories))
    for advisory, (stage, reason, info) in zip(advisories, examined):
        for name in STAGES[:STAGES.index(stage) + 1]:
            reached[name] += 1
        record = {"ghsa_id": advisory["ghsa_id"], "cve_id": advisory.get("cve_id"), "class": classify(advisory),
                  "cwes": sorted(c["cwe_id"] for c in advisory.get("cwes") or []), "summary": advisory.get("summary"),
                  "packages": sorted({v["package"]["name"] for v in advisory.get("vulnerabilities") or []}), **info}
        if stage == "parseable":
            candidates.append(record)
        else:
            excluded.append({**record, "stopped_after": stage, "reason": reason})
        print(f"{advisory['ghsa_id']} {stage} {reason}", file=sys.stderr)
    included = select(candidates, seed=SEED, per_class=PER_CLASS)
    reached["included"] = len(included)
    by_class = {cls: {"parseable": sum(c["class"] == cls for c in candidates), "included": sum(c["class"] == cls for c in included)}
                for cls in ("authz", "injection")}
    return {"funnel": reached, "by_class": by_class, "included": included,
            "parseable_not_included": [c["ghsa_id"] for c in candidates if c["ghsa_id"] not in {i["ghsa_id"] for i in included}], "excluded": excluded}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args(argv)
    advisories = fetch_advisories()
    gh = subprocess.run([_gh(), "--version"], capture_output=True, text=True).stdout.splitlines()[0]
    result = {
        "schema_version": 1, "fetched": date.today().isoformat(), "tool": gh, "command": sys.argv,
        "query": {"endpoint": "/advisories", "ecosystem": "pip", "type": "reviewed", "authz_cwes": AUTHZ_CWES,
                  "injection_cwes": INJECTION_CWES},
        "selection": {"seed": SEED, "per_class": PER_CLASS, "max_changed_py_files": MAX_FILES, "one_per_repository": True},
        "labels": "none here; scripts/advisory_truth.py computes the E3 truth (functions changed by the fix) for the first 10 per class by rank",
        **collect(advisories),
    }
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps(result["funnel"]), json.dumps(result["by_class"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
