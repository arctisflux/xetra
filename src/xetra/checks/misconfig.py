"""Misconfiguration checks (ARTEX recon / foothold / persistence phases)."""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check

_WEAK_TLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1"}


@check("misconfig.weak_tls", "Weak TLS protocols/ciphers")
def weak_tls(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    tls = evidence.get("tls")
    if tls is None:
        return [Finding(
            check_id="misconfig.weak_tls", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="TLS posture unknown",
            detail="No TLS evidence supplied.",
            remediation="Record enabled TLS protocols and cert expiry "
                        "(`tls: {protocols: [...], cert_expired: bool}`).",
        )]
    protocols = set(tls.get("protocols", []))
    issues = []
    weak = protocols & _WEAK_TLS
    if weak:
        issues.append("weak protocols enabled: " + ", ".join(sorted(weak)))
    if tls.get("cert_expired"):
        issues.append("certificate expired")
    if issues:
        return [Finding(
            check_id="misconfig.weak_tls", asset=asset,
            status=Status.GAP, severity=Severity.MEDIUM,
            title="Weak TLS configuration",
            detail="; ".join(issues) + ". ARTEX recon profiles these to select "
                   "downgrade/interception avenues.",
            remediation="Disable TLS < 1.2 (prefer 1.3 only), remove weak ciphers, "
                        "and renew/automate certificates.",
            evidence={"issues": issues},
        )]
    return [Finding(
        check_id="misconfig.weak_tls", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="TLS configuration acceptable",
        detail="No weak TLS protocols or expired certificates reported.",
    )]


@check("misconfig.verbose_banners", "Verbose version banners / headers")
def verbose_banners(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    banners = evidence.get("verbose_banners")
    if banners is None:
        return [Finding(
            check_id="misconfig.verbose_banners", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Banner/header verbosity unknown",
            detail="No banner evidence supplied.",
            remediation="Record whether services leak version banners/headers.",
        )]
    if banners:
        return [Finding(
            check_id="misconfig.verbose_banners", asset=asset,
            status=Status.GAP, severity=Severity.LOW,
            title="Services leak version information",
            detail="Version banners/headers are exposed, letting ARTEX fingerprint "
                   "software and match CVEs faster.",
            remediation="Suppress version banners and server headers where supported.",
        )]
    return [Finding(
        check_id="misconfig.verbose_banners", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No verbose version banners",
        detail="Services do not leak version information.",
    )]


@check("misconfig.debug_endpoints", "Exposed debug/admin endpoints")
def debug_endpoints(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    endpoints = evidence.get("debug_endpoints")
    if endpoints is None:
        return [Finding(
            check_id="misconfig.debug_endpoints", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Debug-endpoint state unknown",
            detail="No evidence on exposed debug/admin endpoints.",
            remediation="Record exposed debug/admin endpoints "
                        "(`debug_endpoints: [path, ...]`).",
        )]
    if endpoints:
        return [Finding(
            check_id="misconfig.debug_endpoints", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Debug/admin endpoints exposed",
            detail=f"Exposed endpoints: {', '.join(map(str, endpoints))}. ARTEX uses "
                   "debug consoles and open admin panels for foothold.",
            remediation="Disable debug endpoints in production; put admin panels "
                        "behind authentication and network allow-lists.",
            evidence={"endpoints": endpoints},
        )]
    return [Finding(
        check_id="misconfig.debug_endpoints", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No exposed debug/admin endpoints",
        detail="No debug or open admin endpoints reported.",
    )]


@check("misconfig.logging_gaps", "Logging & alerting coverage")
def logging_gaps(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    logging = evidence.get("logging") or {}
    if not logging:
        return [Finding(
            check_id="misconfig.logging_gaps", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Logging posture unknown",
            detail="No logging/alerting evidence supplied.",
            remediation="Record `logging: {central: bool, auth_events: bool}`.",
        )]
    issues = []
    if not logging.get("central"):
        issues.append("no central log collection")
    if not logging.get("auth_events"):
        issues.append("authentication events not logged")
    if issues:
        return [Finding(
            check_id="misconfig.logging_gaps", asset=asset,
            status=Status.GAP, severity=Severity.MEDIUM,
            title="Logging/alerting blind spots",
            detail="; ".join(issues) + ". ARTEX favours blind spots to extend dwell time.",
            remediation="Ship logs centrally, capture authentication and admin events, "
                        "and alert on anomalous access.",
            evidence={"issues": issues},
        )]
    return [Finding(
        check_id="misconfig.logging_gaps", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="Logging coverage acceptable",
        detail="Central logging and authentication-event capture are in place.",
    )]
