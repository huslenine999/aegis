"""Authorization-aware taint engine: analyze_project(), TaintConfig, version (plan §5.2)."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path

from app.taint.model import TaintReport


@dataclass(frozen=True, slots=True)
class TaintConfig:
    exclude_paths: tuple[str, ...] = ()
    assume: Mapping[str, object] = field(default_factory=dict)  # e.g. {"app.vuln": 1, "mode": "vulnerable"}
    block_on: str = "high"
    max_file_bytes: int = 1_000_000
    max_access_path: int = 3
    max_summary_iterations: int = 50
    timeout_seconds: int = 120


def analyze_project(root: Path, config: TaintConfig) -> TaintReport:
    """Statically analyze every Python file under `root`; target code is parsed, never imported or run."""
    from app.taint.engine import Engine

    root = Path(root)
    if not root.is_dir():
        raise ValueError(f"not a directory: {root}")
    return Engine(root, config).run()
