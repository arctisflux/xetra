"""Authentication checks (ARTEX foothold phase)."""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check


@check("auth.unauthenticated_services", "Services without authentication")
def unauthenticated_services(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    services = evidence.get("unauthenticated_services")
    if services is None:
        return [Finding(
            check_id="auth.unauthenticated_services", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Unauthenticated-service state unknown",
            detail="No evidence on services lacking authentication.",
            remediation="Record services exposing data/functions without auth "
                        "(`unauthenticated_services: [name, ...]`).",
        )]
    if services:
        return [Finding(
            check_id="auth.unauthenticated_services", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Services expose functions without authentication",
            detail=f"Unauthenticated services: {', '.join(services)}. ARTEX uses "
                   "anonymous access as a direct entry point.",
            remediation="Require authentication on all services; disable anonymous "
                        "access; front internal APIs with an authenticating gateway.",
            evidence={"services": services},
        )]
    return [Finding(
        check_id="auth.unauthenticated_services", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No unauthenticated services reported",
        detail="All reported services require authentication.",
    )]


@check("auth.mfa_gaps", "MFA coverage on privileged/remote access")
def mfa_gaps(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    mfa = evidence.get("mfa")
    if mfa is None:
        return [Finding(
            check_id="auth.mfa_gaps", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="MFA coverage unknown",
            detail="No MFA evidence supplied.",
            remediation="Record MFA coverage (`mfa: {admin: bool, remote_access: bool}`).",
        )]
    gaps = []
    if not mfa.get("admin"):
        gaps.append("administrative access without MFA")
    if not mfa.get("remote_access"):
        gaps.append("remote access without MFA")
    if gaps:
        return [Finding(
            check_id="auth.mfa_gaps", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Missing MFA on privileged/remote access",
            detail="; ".join(gaps) + ". Single-factor admin/remote access is a "
                   "foothold ARTEX exploits after obtaining a password.",
            remediation="Enforce phishing-resistant MFA on all administrative and "
                        "remote access.",
            evidence={"gaps": gaps},
        )]
    return [Finding(
        check_id="auth.mfa_gaps", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="MFA enforced where required",
        detail="MFA is enforced on administrative and remote access.",
    )]
