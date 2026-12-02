"""Check registration and the shared check interface.

A *check* is a pure, read-only function that inspects the evidence gathered for
one owned asset and returns Findings. Checks never connect to, probe, or modify
anything — the collector gathers evidence; checks only reason about it. This
keeps the defensive tool incapable of offensive action by construction.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from ..core.models import Finding

CheckFn = Callable[[str, dict, dict], list[Finding]]

_REGISTRY: dict[str, "Check"] = {}


@dataclass
class Check:
    id: str
    title: str
    fn: CheckFn


def check(check_id: str, title: str) -> Callable[[CheckFn], CheckFn]:
    """Decorator registering a check function under a stable id."""

    def _wrap(fn: CheckFn) -> CheckFn:
        if check_id in _REGISTRY:
            raise ValueError(f"duplicate check id: {check_id}")
        _REGISTRY[check_id] = Check(id=check_id, title=title, fn=fn)
        return fn

    return _wrap


def all_checks() -> dict[str, Check]:
    # Import side-effect modules so their @check decorators run.
    from . import (  # noqa: F401
        access,
        auth,
        credentials,
        misconfig,
        network_exposure,
        patching,
    )

    return dict(_REGISTRY)


def evidence_for(asset_evidence: dict, key: str, default: Any = None) -> Any:
    return asset_evidence.get(key, default)
