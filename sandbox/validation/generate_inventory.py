"""Turn the lab target's intentional-weakness profile into a Xetra inventory.

Read-only: reads the target's declared profile and emits a Xetra inventory YAML
describing that single owned, in-lab asset. This is the bridge that lets Xetra
assess the deliberately-vulnerable target end-to-end.

Run with -I (isolated) since it reads a file from the sandbox tree.
"""
import argparse
import sys

import yaml


def build_inventory(profile: dict) -> dict:
    evidence: dict = {}
    for w in profile.get("intentional_weaknesses", []):
        evidence[w["evidence_key"]] = w["value"]
    asset = {
        "name": profile.get("name", "xetra-target"),
        "owned": bool(profile.get("owned", True)),
        "meta": profile.get("meta", {}),
        "evidence": evidence,
    }
    return {"assets": [asset]}


def expected_techniques(profile: dict) -> list:
    return sorted({w["artex"] for w in profile.get("intentional_weaknesses", [])})


def main(argv=None):
    p = argparse.ArgumentParser(description="Generate a Xetra inventory from a lab target profile.")
    p.add_argument("-p", "--profile", required=True)
    p.add_argument("-o", "--output", help="write inventory YAML here (default stdout)")
    args = p.parse_args(argv)

    with open(args.profile, "r", encoding="utf-8") as fh:
        profile = yaml.safe_load(fh)

    inv = build_inventory(profile)
    text = yaml.safe_dump(inv, sort_keys=False)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(text)
        print(f"Wrote inventory to {args.output}")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
