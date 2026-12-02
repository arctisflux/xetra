"""Network-exposure checks (ARTEX recon / foothold / lateral phases).

All checks reason over already-collected, read-only evidence of the operator's
own assets. They never scan or connect out.
"""
from __future__ import annotations

from ..core.models import Finding, Severity, Status
from .base import check

# Services that should never be reachable from untrusted networks.
_RISKY_MGMT_PORTS = {
    22: "SSH",
    23: "Telnet",
    3389: "RDP",
    5900: "VNC",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
    2375: "Docker API (unencrypted)",
}


@check("network_exposure.listening_services", "Listening network services inventory")
def listening_services(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    ports = evidence.get("listening_ports") or []
    if not ports:
        return [Finding(
            check_id="network_exposure.listening_services", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="No listening-port evidence collected",
            detail="Provide collected listening ports to assess exposure.",
            remediation="Run the Xetra collector on this owned asset, or add "
                        "`listening_ports` to its inventory evidence.",
        )]
    legacy = [p for p in ports if int(p) in (23, 2375)]
    if legacy:
        names = ", ".join(f"{p}/{_RISKY_MGMT_PORTS.get(int(p), 'unknown')}" for p in legacy)
        return [Finding(
            check_id="network_exposure.listening_services", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Legacy/plaintext service listening",
            detail=f"Legacy or unencrypted services are listening: {names}. "
                   "ARTEX recon favours these as low-effort footholds.",
            remediation="Disable Telnet and unauthenticated Docker API. Replace "
                        "with SSH and TLS-protected equivalents.",
            evidence={"ports": legacy},
        )]
    return [Finding(
        check_id="network_exposure.listening_services", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No legacy plaintext services listening",
        detail=f"{len(ports)} listening ports inventoried; no plaintext legacy services.",
    )]


@check("network_exposure.management_exposed", "Management services exposed to untrusted networks")
def management_exposed(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    internet_facing = bool(meta.get("internet_facing"))
    exposed = evidence.get("internet_reachable_ports")
    if exposed is None:
        if not internet_facing:
            return [Finding(
                check_id="network_exposure.management_exposed", asset=asset,
                status=Status.OK, severity=Severity.INFO,
                title="Asset not internet-facing",
                detail="Asset is declared internal; no internet-reachable management surface.",
            )]
        return [Finding(
            check_id="network_exposure.management_exposed", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Internet-reachable port set unknown",
            detail="Asset is internet-facing but reachable ports were not supplied.",
            remediation="Add `internet_reachable_ports` evidence for this owned asset.",
        )]
    risky = [p for p in exposed if int(p) in _RISKY_MGMT_PORTS]
    if risky:
        names = ", ".join(f"{p}/{_RISKY_MGMT_PORTS[int(p)]}" for p in risky)
        return [Finding(
            check_id="network_exposure.management_exposed", asset=asset,
            status=Status.GAP, severity=Severity.CRITICAL,
            title="Management/database service reachable from untrusted network",
            detail=f"Management or database services are internet-reachable: {names}. "
                   "This is ARTEX's highest-yield initial foothold.",
            remediation="Move management and database ports behind a VPN/bastion or "
                        "allow-list. Never expose SSH/RDP/DB ports directly.",
            evidence={"ports": risky},
        )]
    return [Finding(
        check_id="network_exposure.management_exposed", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="No management services internet-reachable",
        detail="No risky management/database ports reachable from untrusted networks.",
    )]


@check("network_exposure.flat_network", "Network segmentation for lateral movement")
def flat_network(asset: str, meta: dict, evidence: dict) -> list[Finding]:
    segmented = evidence.get("segmented")
    if segmented is None:
        return [Finding(
            check_id="network_exposure.flat_network", asset=asset,
            status=Status.UNKNOWN, severity=Severity.INFO,
            title="Segmentation posture unknown",
            detail="No segmentation evidence supplied for this asset.",
            remediation="Record whether this asset sits in a segmented zone "
                        "(`segmented: true/false`).",
        )]
    if not segmented and meta.get("critical"):
        return [Finding(
            check_id="network_exposure.flat_network", asset=asset,
            status=Status.GAP, severity=Severity.HIGH,
            title="Critical asset on a flat/unsegmented network",
            detail="A critical asset shares an unsegmented network, letting ARTEX "
                   "pivot from any low-value foothold straight to it.",
            remediation="Place critical assets in their own segment with default-deny "
                        "east-west rules; require explicit allow-lists between zones.",
        )]
    return [Finding(
        check_id="network_exposure.flat_network", asset=asset,
        status=Status.OK, severity=Severity.INFO,
        title="Segmentation acceptable",
        detail="Asset is segmented or not marked critical.",
    )]
