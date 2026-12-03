"""Authorization-aware taint engine: analyze_project(), TaintConfig, version (plan §5.2)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from app.taint.model import TaintReport
from app.taint.policy import AuthzPolicy


@dataclass(frozen=True, slots=True)
class TaintConfig:
    exclude_paths: tuple[str, ...] = ()
    assume: Mapping[str, object] = field(default_factory=dict)  # e.g. {"app.vuln": 1, "mode": "vulnerable"}
    principal_sources: tuple[str, ...] = ()  # extra principal expressions, e.g. "token_validator(request)['sub']"
    deny_statuses: frozenset[int] = frozenset({401, 403, 404})
    block_on: str = "high"
    max_file_bytes: int = 1_000_000
    max_access_path: int = 3
    max_summary_iterations: int = 50
    timeout_seconds: int = 120


def analyze_project(
    root: Path,
    config: TaintConfig,
    *,
    policy: AuthzPolicy | None = None,
    changed: frozenset[str] | None = None,
    cache_dir: Path | None = None,
) -> TaintReport:
    """Statically analyze every Python file under `root`; target code is parsed, never imported or run.

    `changed` (root-relative paths) adds `stats["changed_limits"]`; `cache_dir` enables incremental reuse.
    """
    from app.taint.engine import Engine

    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    return Engine(root, config, policy, changed=changed, cache_dir=cache_dir).run()
