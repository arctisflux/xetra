"""Assessment engine: run checks over owned assets and build a Report.

The engine is deliberately inert toward the network. It consumes an inventory
of *owned* assets plus evidence that was gathered read-only (by the collector or
supplied directly) and produces Findings. It performs no scanning, probing, or
exploitation itself.
"""
from __future__ import annotations

from datetime import datetime, timezone

from ..checks.base import all_checks
from .catalogue import catalogue_version, load_catalogue, techniques_for_check
from .models import Finding, Report, Severity, Status
from .scoring import exposure_multiplier, score_finding


class ScopeError(Exception):
    """Raised when an asset is not confirmed as owned/in-scope."""


def _assert_in_scope(asset: dict) -> None:
    if not asset.get("owned"):
        raise ScopeError(
            f"Asset '{asset.get('name', '<unnamed>')}' is not marked `owned: true`. "
            "Xetra only assesses assets the operator owns and is authorised to test."
        )


def run_assessment(inventory: dict, catalogue_path: str | None = None) -> Report:
    catalogue = load_catalogue(catalogue_path)
    checks = all_checks()

    assets = inventory.get("assets", [])
    findings: list[Finding] = []
    coverage: dict[str, bool] = {tid: False for tid in catalogue}
    scope_assets: list[str] = []

    for asset in assets:
        _assert_in_scope(asset)
        name = asset["name"]
        scope_assets.append(name)
        meta = asset.get("meta", {})
        evidence = asset.get("evidence", {})
        exposure = exposure_multiplier(meta)

        for check_id, check in checks.items():
            technique_ids = techniques_for_check(check_id, catalogue)
            for tid in technique_ids:
                coverage[tid] = True
            results = check.fn(name, meta, evidence)
            for f in results:
                f.technique_ids = technique_ids
                # attach priority score into evidence for reporters
                phase = None
                if technique_ids:
                    phase = catalogue[technique_ids[0]].phase
                f.evidence = {
                    **f.evidence,
                    "priority_score": score_finding(f, phase, exposure) if f.is_gap else 0,
                    "phase": phase,
                }
                findings.append(f)

    return Report(
        generated_at=datetime.now(timezone.utc).isoformat(),
        scope_assets=scope_assets,
        findings=findings,
        catalogue_version=catalogue_version(catalogue_path),
        coverage=coverage,
    )


def sorted_gaps(report: Report) -> list[Finding]:
    """Gaps ordered by priority score (desc), then severity."""
    return sorted(
        report.gaps,
        key=lambda f: (f.evidence.get("priority_score", 0), f.severity.rank),
        reverse=True,
    )
