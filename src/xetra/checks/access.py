"""Access/privilege checks (ARTEX escalation phase)."""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check


@check("access.excessive_privilege", "Excessive / standing privilege")
def excessive_privilege(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    admins = evidence.get("admin_accounts")
    if admins is None:
        return [Finding(
            check_id="access.excessive_privilege", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Privilege distribution unknown",
            detail="No evidence on administrative account counts.",
            remediation="Record administrative accounts "
                        "(`admin_accounts: {count, total_accounts}`).",
        )]
    count = admins.get("count", 0)
    total = admins.get("total_accounts", 0) or 1
    ratio = count / total
    if ratio > 0.2 and count > 2:
        return [Finding(
            check_id="access.excessive_privilege", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Excessive administrative privilege",
            detail=f"{count} of {total} accounts hold admin rights ({ratio:.0%}). "
                   "Broad standing privilege gives ARTEX more escalation paths.",
            remediation="Apply least privilege; use just-in-time elevation; reduce "
                        "standing admin accounts to the minimum required.",
            evidence={"admin_accounts": count, "total": total},
        )]
    return [Finding(
        check_id="access.excessive_privilege", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="Administrative privilege within bounds",
        detail=f"{count} of {total} accounts hold admin rights.",
    )]


@check("access.stale_accounts", "Stale / dormant accounts")
def stale_accounts(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    stale = evidence.get("stale_accounts")
    if stale is None:
        return [Finding(
            check_id="access.stale_accounts", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Stale-account state unknown",
            detail="No evidence on dormant/disabled-but-present accounts.",
            remediation="Record dormant accounts (no login in 90+ days) "
                        "(`stale_accounts: [name, ...]` or a count).",
        )]
    count = len(stale) if isinstance(stale, list) else int(stale)
    if count:
        return [Finding(
            check_id="access.stale_accounts", asset=asset,
            status=Status.GAP, severity=Severity.MEDIUM,
            title="Stale/dormant accounts present",
            detail=f"{count} dormant account(s) still enabled. ARTEX targets "
                   "forgotten accounts, which rarely have MFA or monitoring.",
            remediation="Disable or remove dormant accounts; automate joiner/mover/"
                        "leaver deprovisioning.",
            evidence={"count": count},
        )]
    return [Finding(
        check_id="access.stale_accounts", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No stale accounts reported",
        detail="No dormant accounts remain enabled.",
    )]
