"""End-to-end validation in-process: Xetra must detect every intentional gap
the deliberately-vulnerable lab target declares.
"""
import importlib.util
import os

import yaml

from xetra.core.engine import run_assessment
from xetra.core.report import to_json
import json

_HERE = os.path.dirname(__file__)
_PROFILE = os.path.join(_HERE, "..", "sandbox", "target", "profile.yaml")
_GEN = os.path.join(_HERE, "..", "sandbox", "validation", "generate_inventory.py")


def _load_generator():
    spec = importlib.util.spec_from_file_location("generate_inventory", _GEN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _profile():
    with open(_PROFILE, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_target_profile_asset_is_owned():
    assert _profile().get("owned") is True


def test_xetra_flags_every_intentional_technique():
    gen = _load_generator()
    profile = _profile()
    inventory = gen.build_inventory(profile)
    report = run_assessment(inventory)
    data = json.loads(to_json(report))

    flagged = set()
    for g in data["prioritised_gaps"]:
        flagged.update(g["techniques"])

    expected = set(gen.expected_techniques(profile))
    missing = expected - flagged
    assert not missing, f"Xetra failed to flag intentional techniques: {sorted(missing)}"


def test_target_has_critical_gaps():
    gen = _load_generator()
    report = run_assessment(gen.build_inventory(_profile()))
    assert any(f.severity.value == "critical" for f in report.gaps)
