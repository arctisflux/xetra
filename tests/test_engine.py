import pytest

from xetra.core.engine import ScopeError, run_assessment, sorted_gaps
from xetra.core.models import Severity, Status


def _asset(**evidence):
    return {
        "name": "t1",
        "owned": True,
        "meta": {"internet_facing": True, "critical": True, "environment": "production"},
        "evidence": evidence,
    }


def test_refuses_unowned_assets():
    inv = {"assets": [{"name": "not-mine", "owned": False}]}
    with pytest.raises(ScopeError):
        run_assessment(inv)


def test_default_credentials_flagged_critical():
    inv = {"assets": [_asset(default_credentials=["postgres"])]}
    report = run_assessment(inv)
    gaps = [f for f in report.gaps if f.check_id == "credentials.default_accounts"]
    assert gaps and gaps[0].severity is Severity.CRITICAL
    assert "ARTEX-FOOT-01" in gaps[0].technique_ids


def test_clean_asset_produces_no_gap_for_that_check():
    inv = {"assets": [_asset(default_credentials=[])]}
    report = run_assessment(inv)
    statuses = {f.status for f in report.findings if f.check_id == "credentials.default_accounts"}
    assert Status.OK in statuses
    assert Status.GAP not in statuses


def test_missing_evidence_reports_unknown_not_silent():
    inv = {"assets": [_asset()]}  # no evidence at all
    report = run_assessment(inv)
    assert any(f.status is Status.UNKNOWN for f in report.findings)


def test_internet_exposed_db_port_is_critical():
    inv = {"assets": [_asset(internet_reachable_ports=[5432])]}
    report = run_assessment(inv)
    gaps = [f for f in report.gaps if f.check_id == "network_exposure.management_exposed"]
    assert gaps and gaps[0].severity is Severity.CRITICAL


def test_prioritisation_orders_critical_first():
    inv = {"assets": [_asset(
        default_credentials=["admin"],         # critical
        verbose_banners=True,                  # low
    )]}
    report = run_assessment(inv)
    gaps = sorted_gaps(report)
    assert gaps[0].severity is Severity.CRITICAL
    scores = [g.evidence["priority_score"] for g in gaps]
    assert scores == sorted(scores, reverse=True)


def test_coverage_tracks_exercised_techniques():
    inv = {"assets": [_asset(default_credentials=["admin"])]}
    report = run_assessment(inv)
    assert report.coverage["ARTEX-FOOT-01"] is True
