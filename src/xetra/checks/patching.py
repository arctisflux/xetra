"""Patch-posture checks (ARTEX foothold phase: known-CVE exploitation)."""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check


@check("patching.outdated_packages", "Outdated software with known vulnerabilities")
def outdated_packages(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    outdated = evidence.get("outdated_packages")
    if outdated is None:
        return [Finding(
            check_id="patching.outdated_packages", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Patch state unknown",
            detail="No package/patch evidence supplied for this asset.",
            remediation="Record outdated packages with known CVEs "
                        "(`outdated_packages: [{name, installed, fixed, cve}]`).",
        )]
    if outdated:
        critical = [p for p in outdated if p.get("severity", "").lower() in ("critical", "high")]
        sev = Severity.CRITICAL if critical else Severity.MEDIUM
        sample = ", ".join(
            f"{p.get('name')} {p.get('installed')} (fix {p.get('fixed', '?')})"
            for p in outdated[:5]
        )
        return [Finding(
            check_id="patching.outdated_packages", asset=asset,
            status=Status.GAP, severity=sev,
            title=f"{len(outdated)} package(s) with known vulnerabilities",
            detail=f"Outdated software ARTEX can match to public CVEs: {sample}"
                   + ("..." if len(outdated) > 5 else "") + ".",
            remediation="Patch or upgrade listed packages to the fixed versions; "
                        "prioritise internet-reachable services.",
            evidence={"count": len(outdated), "packages": outdated},
        )]
    return [Finding(
        check_id="patching.outdated_packages", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No known-vulnerable packages reported",
        detail="No outdated packages with known CVEs reported.",
    )]


@check("patching.eol_software", "End-of-life / unsupported software")
def eol_software(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    eol = evidence.get("eol_software")
    if eol is None:
        return [Finding(
            check_id="patching.eol_software", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="End-of-life software state unknown",
            detail="No EOL-software evidence supplied.",
            remediation="Record unsupported/EOL software (`eol_software: [name, ...]`).",
        )]
    if eol:
        return [Finding(
            check_id="patching.eol_software", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="End-of-life software in use",
            detail=f"Unsupported software receiving no security fixes: {', '.join(eol)}. "
                   "ARTEX targets EOL software because no patch will ever close the gap.",
            remediation="Upgrade to a supported release or isolate/retire the asset.",
            evidence={"software": eol},
        )]
    return [Finding(
        check_id="patching.eol_software", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No end-of-life software reported",
        detail="No unsupported/EOL software reported on this asset.",
    )]
