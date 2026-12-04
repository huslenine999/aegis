#!/usr/bin/env bash
# The one held-out run (plan §14 P7): every suite on held-out data with the frozen engine and CodeQL, then tables and
# figures (render_taint_results.py) into benchmarks/results/taint-<date>/.
#
#   scripts/run_heldout.sh
#
# Refuses unless HEAD is tagged taint-freeze-v1 and the working tree is clean. Needs the pinned checkouts
# ($AEGIS_TAINT_REPOS, default ~/aegis-taint-repos), Docker Desktop with the `make codeql-setup` image, Semgrep and
# Bandit (AEGIS_SEMGREP / AEGIS_BANDIT, else PATH / ~/.cache/aegis-eval-venv), Python 3.12 for VAmPI (fusion) and
# network access for the advisory repositories.
set -euo pipefail
cd "$(dirname "$0")/.."

TAG=taint-freeze-v1
git tag --points-at HEAD | grep -qx "$TAG" || { echo "HEAD is not tagged $TAG; refusing the held-out run" >&2; exit 2; }
[ -z "$(git status --porcelain)" ] || { echo "working tree is not clean; refusing the held-out run" >&2; exit 2; }

export AEGIS_CODEQL_DOCKER_HOST="unix://$HOME/.docker/run/docker.sock"
export AEGIS_CODEQL_IMAGE="${AEGIS_CODEQL_IMAGE:-$(DOCKER_HOST=$AEGIS_CODEQL_DOCKER_HOST docker image inspect aegis-codeql:2.27.0 \
  --format '{{index .RepoDigests 0}}' 2>/dev/null || true)}"
[ -n "$AEGIS_CODEQL_IMAGE" ] || { echo "no CodeQL image: start Docker and run make codeql-setup" >&2; exit 2; }
export AEGIS_SEMGREP="${AEGIS_SEMGREP:-$(command -v semgrep || true)}"
export AEGIS_BANDIT="${AEGIS_BANDIT:-$(command -v bandit || echo "$HOME/.cache/aegis-eval-venv/bin/bandit")}"
for tool in "$AEGIS_SEMGREP" "$AEGIS_BANDIT"; do
  [ -x "$tool" ] || { echo "baseline not found: '${tool}' (set AEGIS_SEMGREP / AEGIS_BANDIT)" >&2; exit 2; }
done
export AEGIS_TAINT_REPOS="${AEGIS_TAINT_REPOS:-$HOME/aegis-taint-repos}"

OUT="benchmarks/results/taint-$(date +%F)"
uv run python scripts/run_taint_benchmark.py run --suite all --frozen "$TAG" \
  --detectors aegis,semgrep,bandit,ruff,codeql --output "$OUT"
"${AEGIS_EVAL_PYTHON:-$HOME/.cache/aegis-eval-venv/bin/python}" scripts/render_taint_results.py "$OUT" --output "$OUT"
echo "Held-out results: $OUT" >&2
