"""Credential-hygiene checks (ARTEX foothold / lateral phases)."""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check


@check("credentials.default_accounts", "Default/known credentials present")
def default_accounts(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    accounts = evidence.get("default_credentials")
    if accounts is None:
        return [Finding(
            check_id="credentials.default_accounts", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Default-credential state unknown",
            detail="No evidence on default/vendor credentials for this asset.",
            remediation="Record services still using vendor/default credentials "
                        "(`default_credentials: [service, ...]`).",
        )]
    if accounts:
        return [Finding(
            check_id="credentials.default_accounts", asset=asset,
            status=Status.GAP, severity=Severity.CRITICAL,
            title="Default or vendor credentials still active",
            detail=f"Services still using default credentials: {', '.join(accounts)}. "
                   "Default creds are ARTEX's single highest-yield foothold.",
            remediation="Rotate all default/vendor credentials immediately; disable "
                        "built-in default accounts where possible.",
            evidence={"services": accounts},
        )]
    return [Finding(
        check_id="credentials.default_accounts", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No default credentials reported",
        detail="No services report active default/vendor credentials.",
    )]


@check("credentials.weak_password_policy", "Password policy strength")
def weak_password_policy(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    policy = evidence.get("password_policy") or {}
    if not policy:
        return [Finding(
            check_id="credentials.weak_password_policy", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Password policy unknown",
            detail="No password-policy evidence supplied.",
            remediation="Record `password_policy` (min_length, lockout_threshold).",
        )]
    issues = []
    if policy.get("min_length", 0) < 12:
        issues.append(f"minimum length {policy.get('min_length', 0)} < 12")
    if not policy.get("lockout_threshold"):
        issues.append("no account lockout threshold")
    if issues:
        return [Finding(
            check_id="credentials.weak_password_policy", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Weak password policy enables credential attacks",
            detail="Policy weaknesses: " + "; ".join(issues) + ". ARTEX's access "
                   "agent runs credential-guessing where policy is weak.",
            remediation="Enforce a 12+ character minimum, account lockout, and "
                        "breached-password screening.",
            evidence={"issues": issues},
        )]
    return [Finding(
        check_id="credentials.weak_password_policy", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="Password policy meets baseline",
        detail="Password policy meets the 12+ length and lockout baseline.",
    )]


@check("credentials.exposed_secrets", "Secrets exposed in config/artefacts")
def exposed_secrets(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    secrets = evidence.get("exposed_secrets")
    if secrets is None:
        return [Finding(
            check_id="credentials.exposed_secrets", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Secret-exposure state unknown",
            detail="No secret-scanning evidence supplied.",
            remediation="Scan owned config/artefacts with the collector; record "
                        "`exposed_secrets` count/locations.",
        )]
    if secrets:
        locs = secrets if isinstance(secrets, list) else [str(secrets)]
        return [Finding(
            check_id="credentials.exposed_secrets", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Secrets exposed in configuration or artefacts",
            detail=f"Hardcoded secrets detected in: {', '.join(map(str, locs))}. "
                   "ARTEX harvests these during recon to seed later agents.",
            remediation="Move secrets to a vault/secret manager; rotate anything "
                        "exposed; add pre-commit secret scanning.",
            evidence={"locations": locs},
        )]
    return [Finding(
        check_id="credentials.exposed_secrets", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No exposed secrets found",
        detail="No hardcoded secrets detected in scanned artefacts.",
    )]


@check("credentials.credential_reuse", "Credential reuse across assets")
def credential_reuse(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    reuse = evidence.get("credential_reuse")
    if reuse is None:
        return [Finding(
            check_id="credentials.credential_reuse", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Credential-reuse state unknown",
            detail="No evidence on shared/local admin credential reuse.",
            remediation="Record whether local admin or service credentials are "
                        "reused across assets (`credential_reuse: true/false`).",
        )]
    if reuse:
        return [Finding(
            check_id="credentials.credential_reuse", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Reused credentials enable lateral movement",
            detail="Shared/local admin credentials are reused across assets, which "
                   "ARTEX uses to pivot from one foothold to many.",
            remediation="Use unique per-host local admin passwords (e.g. LAPS); "
                        "separate service accounts; no shared admin credentials.",
        )]
    return [Finding(
        check_id="credentials.credential_reuse", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No credential reuse reported",
        detail="Credentials are not reported as reused across assets.",
    )]
