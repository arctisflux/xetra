"""Xetra command-line interface.

Commands:
  xetra assess   -i inventory.yaml [-f md|json|html] [-o out]
  xetra collect  [--name NAME] [-o out.yaml]   # local, read-only evidence
  xetra catalogue                               # list ARTEX techniques & coverage
"""
from __future__ import annotations

import argparse
import sys

import yaml

from .checks.base import all_checks
from .collector import collect_local_asset
from .core.catalogue import load_catalogue, techniques_for_check
from .core.engine import ScopeError, run_assessment
from .core.report import render


def _cmd_assess(args: argparse.Namespace) -> int:
    with open(args.inventory, "r", encoding="utf-8") as fh:
        inventory = yaml.safe_load(fh) or {}
    try:
        report = run_assessment(inventory)
    except ScopeError as exc:
        print(f"Scope error: {exc}", file=sys.stderr)
        return 2
    output = render(report, args.format)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(output)
        print(f"Wrote {args.format} report to {args.output} "
              f"({len(report.gaps)} gap(s) across {len(report.scope_assets)} asset(s)).")
    else:
        print(output)
    # Non-zero exit if critical gaps exist, so CI/pipelines can gate on it.
    if any(f.severity.value == "critical" for f in report.gaps):
        return 1
    return 0


def _cmd_collect(args: argparse.Namespace) -> int:
    asset = collect_local_asset(args.name)
    doc = {"assets": [asset]}
    text = yaml.safe_dump(doc, sort_keys=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote local read-only evidence to {args.output}. "
              "Review and confirm `internet_facing`/`critical` before assessing.")
    else:
        print(text)
    return 0


def _cmd_catalogue(args: argparse.Namespace) -> int:
    cat = load_catalogue()
    checks = all_checks()
    print(f"ARTEX technique catalogue ({len(cat)} techniques)\n")
    for tid, t in cat.items():
        impl = [c for c in t.checks if c in checks]
        status = "✓" if impl else "·"
        print(f"  {status} {tid}  [{t.phase}]  {t.name}")
        print(f"      MITRE: {', '.join(t.mitre)}")
        print(f"      checks: {', '.join(t.checks)}")
    # coverage audit
    uncovered = [tid for tid, t in cat.items()
                 if not any(c in checks for c in t.checks)]
    print(f"\nCoverage: {len(cat) - len(uncovered)}/{len(cat)} techniques have an implemented check.")
    if uncovered:
        print("Uncovered: " + ", ".join(uncovered))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="xetra",
        description="Xetra — blue-team gap-mapper for the ARTEX AI pentest framework. "
                    "Read-only; assesses only assets you own.",
    )
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("assess", help="assess an inventory and produce a remediation report")
    a.add_argument("-i", "--inventory", required=True, help="inventory YAML of owned assets")
    a.add_argument("-f", "--format", default="md", choices=["md", "markdown", "json", "html"])
    a.add_argument("-o", "--output", help="write report to file instead of stdout")
    a.set_defaults(func=_cmd_assess)

    c = sub.add_parser("collect", help="gather local read-only evidence for this host")
    c.add_argument("--name", help="asset name (defaults to hostname)")
    c.add_argument("-o", "--output", help="write evidence YAML to file")
    c.set_defaults(func=_cmd_collect)

    cat = sub.add_parser("catalogue", help="list ARTEX techniques and check coverage")
    cat.set_defaults(func=_cmd_catalogue)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
