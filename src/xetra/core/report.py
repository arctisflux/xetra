"""Render an assessment Report as Markdown, JSON, or HTML.

The report is the product an operator hands to whoever patches the systems:
a prioritised, plain-English remediation plan that explains, for each gap, which
ARTEX technique it would let through and exactly what to do about it.
"""
from __future__ import annotations

import html
import json
from dataclasses import asdict

from .catalogue import load_catalogue
from .engine import sorted_gaps
from .models import Report, Severity, Status

_SEV_LABEL = {
    Severity.CRITICAL: "CRITICAL",
    Severity.HIGH: "HIGH",
    Severity.MEDIUM: "MEDIUM",
    Severity.LOW: "LOW",
    Severity.INFO: "INFO",
}


def _summary(report: Report) -> dict:
    counts = {s.value: 0 for s in Severity}
    for f in report.gaps:
        counts[f.severity.value] += 1
    exercised = sum(1 for v in report.coverage.values() if v)
    return {
        "assets": len(report.scope_assets),
        "gaps": len(report.gaps),
        "by_severity": counts,
        "techniques_covered": exercised,
        "techniques_total": len(report.coverage),
        "unknowns": sum(1 for f in report.findings if f.status is Status.UNKNOWN),
    }


def to_json(report: Report) -> str:
    gaps = sorted_gaps(report)
    payload = {
        "generated_at": report.generated_at,
        "catalogue_version": report.catalogue_version,
        "scope_assets": report.scope_assets,
        "summary": _summary(report),
        "coverage": report.coverage,
        "findings": [
            {
                **{k: v for k, v in asdict(f).items() if k not in ("severity", "status")},
                "severity": f.severity.value,
                "status": f.status.value,
            }
            for f in report.findings
        ],
        "prioritised_gaps": [
            {
                "priority": f.evidence.get("priority_score", 0),
                "asset": f.asset,
                "title": f.title,
                "severity": f.severity.value,
                "techniques": list(f.technique_ids),
                "remediation": f.remediation,
            }
            for f in gaps
        ],
    }
    return json.dumps(payload, indent=2)


def to_markdown(report: Report) -> str:
    cat = load_catalogue()
    s = _summary(report)
    gaps = sorted_gaps(report)
    lines: list[str] = []
    lines.append("# Xetra Blue-Team Assessment — ARTEX Exposure Report")
    lines.append("")
    lines.append(f"_Generated {report.generated_at} · catalogue v{report.catalogue_version}_")
    lines.append("")
    lines.append("> Xetra maps the gaps an ARTEX-style autonomous agent would exploit on "
                 "assets you own, and tells you what to fix first to deny it a foothold.")
    lines.append("")
    lines.append("## Summary")
    lines.append("")
    lines.append(f"- Assets assessed: **{s['assets']}**")
    lines.append(f"- Gaps found: **{s['gaps']}** "
                 f"(critical {s['by_severity']['critical']}, high {s['by_severity']['high']}, "
                 f"medium {s['by_severity']['medium']}, low {s['by_severity']['low']})")
    lines.append(f"- ARTEX techniques exercised: **{s['techniques_covered']}/{s['techniques_total']}**")
    if s["unknowns"]:
        lines.append(f"- Items needing more evidence: **{s['unknowns']}** "
                     "(reported below, never silently passed)")
    lines.append("")
    lines.append("## Prioritised remediation plan")
    lines.append("")
    if not gaps:
        lines.append("No gaps found in scope. ✅")
    else:
        lines.append("Fix in this order — each row is ranked by how much it shrinks the "
                     "attack surface ARTEX would use.")
        lines.append("")
        lines.append("| # | Priority | Asset | Gap | Severity | ARTEX technique |")
        lines.append("|---|----------|-------|-----|----------|-----------------|")
        for i, f in enumerate(gaps, 1):
            techs = ", ".join(f.technique_ids) or "-"
            lines.append(
                f"| {i} | {f.evidence.get('priority_score', 0)} | {f.asset} | "
                f"{f.title} | {_SEV_LABEL[f.severity]} | {techs} |"
            )
    lines.append("")
    lines.append("## Findings in detail")
    lines.append("")
    for f in gaps:
        lines.append(f"### [{f.evidence.get('priority_score', 0)}] {f.title} — `{f.asset}`")
        lines.append("")
        lines.append(f"- **Severity:** {_SEV_LABEL[f.severity]}")
        if f.technique_ids:
            tdesc = []
            for tid in f.technique_ids:
                t = cat.get(tid)
                if t:
                    tdesc.append(f"{tid} ({t.name}; MITRE {', '.join(t.mitre)})")
            lines.append(f"- **ARTEX technique defended:** {'; '.join(tdesc)}")
        lines.append(f"- **What ARTEX would do:** {f.detail}")
        lines.append(f"- **Remediation:** {f.remediation}")
        lines.append("")
    # Unknowns section
    unknowns = [f for f in report.findings if f.status is Status.UNKNOWN]
    if unknowns:
        lines.append("## Needs more evidence")
        lines.append("")
        lines.append("These checks could not reach a verdict. Supply the evidence noted "
                     "to get full ARTEX coverage.")
        lines.append("")
        for f in unknowns:
            lines.append(f"- `{f.asset}` — {f.title}: {f.remediation}")
        lines.append("")
    return "\n".join(lines)


def to_html(report: Report) -> str:
    md_text = to_markdown(report)
    body = html.escape(md_text)
    return (
        "<!DOCTYPE html>\n<html lang='en'><head><meta charset='utf-8'>"
        "<title>Xetra ARTEX Exposure Report</title>"
        "<style>body{font:15px/1.6 system-ui,sans-serif;max-width:900px;margin:2rem auto;"
        "padding:0 1rem;color:#1a1a1a}pre{white-space:pre-wrap}</style></head>"
        f"<body><pre>{body}</pre></body></html>"
    )


def render(report: Report, fmt: str) -> str:
    fmt = fmt.lower()
    if fmt == "json":
        return to_json(report)
    if fmt in ("md", "markdown"):
        return to_markdown(report)
    if fmt == "html":
        return to_html(report)
    raise ValueError(f"unknown report format: {fmt}")
