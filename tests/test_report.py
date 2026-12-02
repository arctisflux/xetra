import json

from xetra.core.engine import run_assessment
from xetra.core.report import render, to_json


def _inventory():
    return {"assets": [{
        "name": "web1",
        "owned": True,
        "meta": {"internet_facing": True, "critical": True},
        "evidence": {
            "default_credentials": ["tomcat"],
            "internet_reachable_ports": [3389],
            "verbose_banners": True,
        },
    }]}


def test_json_report_is_valid_and_prioritised():
    report = run_assessment(_inventory())
    data = json.loads(to_json(report))
    assert data["summary"]["gaps"] >= 2
    prios = [g["priority"] for g in data["prioritised_gaps"]]
    assert prios == sorted(prios, reverse=True)


def test_markdown_report_mentions_artex_and_remediation():
    report = run_assessment(_inventory())
    md = render(report, "md")
    assert "ARTEX" in md
    assert "Remediation" in md
    assert "Prioritised remediation plan" in md


def test_html_report_renders():
    report = run_assessment(_inventory())
    out = render(report, "html")
    assert out.startswith("<!DOCTYPE html>")
