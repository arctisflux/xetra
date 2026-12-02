"""Local, read-only evidence collector.

This gathers facts about *the host it runs on* only. It opens no outbound
connections, sends no packets to other hosts, and changes nothing. Its output is
an `evidence` block you can drop into an inventory entry for that owned asset.

By design it cannot scan or probe third parties: it reads local OS state only.
Anything it cannot determine is simply omitted, so the engine reports it as
`unknown` rather than guessing.
"""
from __future__ import annotations

import platform
import shutil
import socket
import subprocess


def _listening_ports() -> list[int] | None:
    """Return local listening TCP ports, read-only, via ss/netstat."""
    cmd = None
    if shutil.which("ss"):
        cmd = ["ss", "-tlnH"]
    elif shutil.which("netstat"):
        cmd = ["netstat", "-tln"]
    if not cmd:
        return None
    try:
        out = subprocess.run(
            cmd, capture_output=True, text=True, timeout=10, check=False
        ).stdout
    except Exception:
        return None
    ports: set[int] = set()
    for line in out.splitlines():
        parts = line.split()
        for token in parts:
            if ":" in token:
                maybe_port = token.rsplit(":", 1)[-1]
                if maybe_port.isdigit():
                    ports.add(int(maybe_port))
    return sorted(ports) if ports else []


def collect_local() -> dict:
    """Return an evidence dict for the local host (read-only)."""
    evidence: dict = {}
    ports = _listening_ports()
    if ports is not None:
        evidence["listening_ports"] = ports
    return evidence


def collect_local_asset(name: str | None = None) -> dict:
    """Return a full inventory asset entry for the local host."""
    return {
        "name": name or socket.gethostname(),
        "owned": True,
        "meta": {
            "platform": platform.system(),
            "internet_facing": False,  # operator must confirm/override
        },
        "evidence": collect_local(),
    }
