#!/usr/bin/env bash
# End-to-end validation: prove Xetra detects the lab target's intentional gaps.
#
# 1. generate a Xetra inventory from the target's declared weakness profile
# 2. run `xetra assess` on it (JSON)
# 3. assert every intended ARTEX technique shows up as a flagged gap
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
PROFILE="${HERE}/../target/profile.yaml"
INV="$(mktemp)"
REPORT="$(mktemp)"
trap 'rm -f "$INV" "$REPORT"' EXIT

python3 -I "${HERE}/generate_inventory.py" -p "$PROFILE" -o "$INV"
xetra assess -i "$INV" -f json -o "$REPORT" || true   # non-zero exit = critical gaps found (expected)

python3 -I - "$PROFILE" "$REPORT" <<'PY'
import json, sys, yaml
profile = yaml.safe_load(open(sys.argv[1]))
report = json.load(open(sys.argv[2]))
expected = sorted({w["artex"] for w in profile.get("intentional_weaknesses", [])})
flagged = set()
for g in report["prioritised_gaps"]:
    flagged.update(g["techniques"])
missing = [t for t in expected if t not in flagged]
print(f"Expected ARTEX techniques: {len(expected)}  |  flagged by Xetra: {len(flagged)}")
if missing:
    print("FAIL — Xetra did not flag:", ", ".join(missing))
    sys.exit(1)
print("PASS — Xetra flagged every intentional ARTEX weakness in the lab target.")
PY
