from xetra.checks.base import all_checks
from xetra.core.catalogue import load_catalogue


def test_catalogue_loads():
    cat = load_catalogue()
    assert cat, "catalogue should not be empty"
    assert "ARTEX-FOOT-01" in cat


def test_every_technique_has_an_implemented_check():
    cat = load_catalogue()
    checks = all_checks()
    for tid, tech in cat.items():
        implemented = [c for c in tech.checks if c in checks]
        assert implemented, f"technique {tid} has no implemented check"


def test_every_check_maps_to_a_technique():
    cat = load_catalogue()
    checks = all_checks()
    mapped = {c for t in cat.values() for c in t.checks}
    for check_id in checks:
        assert check_id in mapped, f"check {check_id} is not tied to any ARTEX technique"


def test_every_technique_has_mitre_mapping():
    cat = load_catalogue()
    for tid, tech in cat.items():
        assert tech.mitre, f"technique {tid} missing MITRE mapping"
