"""Load and query the ARTEX technique catalogue."""
from __future__ import annotations

import os
from functools import lru_cache

import yaml

from .models import Severity, Technique

_CATALOGUE_PATH = os.path.join(
    os.path.dirname(os.path.dirname(__file__)), "catalogue", "artex_techniques.yaml"
)


@lru_cache(maxsize=4)
def load_catalogue(path: str | None = None) -> dict[str, Technique]:
    """Return a mapping of technique id -> Technique."""
    path = path or _CATALOGUE_PATH
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)

    techniques: dict[str, Technique] = {}
    for entry in raw.get("techniques", []):
        tech = Technique(
            id=entry["id"],
            phase=entry["phase"],
            name=entry["name"],
            description=entry["description"].strip(),
            mitre=tuple(entry.get("mitre", [])),
            checks=tuple(entry.get("checks", [])),
            severity_hint=Severity(entry.get("severity_hint", "medium")),
        )
        techniques[tech.id] = tech
    return techniques


def catalogue_version(path: str | None = None) -> int:
    path = path or _CATALOGUE_PATH
    with open(path, "r", encoding="utf-8") as fh:
        raw = yaml.safe_load(fh)
    return int(raw.get("version", 0))


def techniques_for_check(check_id: str, catalogue: dict[str, Technique]) -> tuple[str, ...]:
    """Return the technique ids a given check contributes coverage for."""
    return tuple(t.id for t in catalogue.values() if check_id in t.checks)
