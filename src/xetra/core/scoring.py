"""Prioritisation: rank gaps by how much they shrink ARTEX's attack surface.

The score combines three defensive factors:
  * severity       - how damaging the gap is if ARTEX reaches it
  * foothold value - earlier kill-chain phases score higher, because stopping
                     ARTEX at recon/foothold denies everything downstream
  * exposure       - a gap on an internet-reachable / owned-critical asset
                     outranks the same gap on an internal, low-value one

The result is a single 0-100 "attack-surface reduction" score so operators can
remediate in the order that most quickly denies ARTEX a foothold.
"""
from __future__ import annotations

from .models import Finding, Severity

# Earlier phases get a higher multiplier: deny the foothold, deny the chain.
_PHASE_WEIGHT = {
    "recon": 1.1,
    "foothold": 1.3,
    "escalate": 1.0,
    "persist": 0.8,
}

_SEVERITY_BASE = {
    Severity.CRITICAL: 90,
    Severity.HIGH: 70,
    Severity.MEDIUM: 45,
    Severity.LOW: 20,
    Severity.INFO: 5,
}


def score_finding(finding: Finding, phase: str | None, exposure: float = 1.0) -> int:
    """Return a 0-100 priority score for a gap finding.

    exposure is a 0..1.5 multiplier supplied by the engine from asset metadata
    (e.g. internet_facing + owned_critical push it up).
    """
    base = _SEVERITY_BASE.get(finding.severity, 30)
    phase_weight = _PHASE_WEIGHT.get(phase or "", 1.0)
    score = base * phase_weight * exposure
    return max(0, min(100, round(score)))


def exposure_multiplier(asset_meta: dict) -> float:
    """Derive an exposure multiplier from owned-asset metadata."""
    mult = 1.0
    if asset_meta.get("internet_facing"):
        mult += 0.3
    if asset_meta.get("critical"):
        mult += 0.2
    if asset_meta.get("environment") == "production":
        mult += 0.1
    return min(1.5, mult)
