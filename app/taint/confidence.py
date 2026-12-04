"""Confidence tier computation (plan §3.7)."""

from collections.abc import Sequence

from app.taint.model import Step


def tier(flow: Sequence[Step], base: str, *, limited: bool = False) -> str:
    """LOW when an analysis limit was hit; MEDIUM for an assumed step or a name-only sink match; else HIGH."""
    if limited:
        return "LOW"
    if base != "HIGH" or any(step.assumed for step in flow):
        return "MEDIUM"
    return "HIGH"
