"""Guard the sandbox isolation invariants so they can't silently regress.

These are the properties that keep the Phase 2 test-bed safe: the lab network
must be internal (no egress) and no service may publish ports to the host.
"""
import os

import yaml

_COMPOSE = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "sandbox", "docker-compose.yml"
)


def _load():
    with open(_COMPOSE, "r", encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def test_lab_network_is_internal():
    doc = _load()
    labnet = doc["networks"]["labnet"]
    assert labnet.get("internal") is True, "labnet must be internal (no external egress)"


def test_no_service_publishes_ports():
    doc = _load()
    for name, svc in doc["services"].items():
        assert "ports" not in svc, f"service {name} must not publish ports to the host"


def test_all_services_only_on_labnet():
    doc = _load()
    for name, svc in doc["services"].items():
        nets = svc.get("networks", {})
        assert set(nets) == {"labnet"}, f"service {name} must attach only to labnet"


def test_runner_drops_capabilities():
    doc = _load()
    runner = doc["services"]["runner"]
    assert runner.get("cap_drop") == ["ALL"]
    assert "no-new-privileges:true" in runner.get("security_opt", [])


def test_verify_script_exists_and_executable():
    path = os.path.join(os.path.dirname(_COMPOSE), "scripts", "verify_no_egress.sh")
    assert os.path.exists(path)
    assert os.access(path, os.X_OK), "verify_no_egress.sh must be executable"
