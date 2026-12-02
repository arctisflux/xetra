# Sandbox validation (Phase 3)

Proves the blue-team tool works end-to-end: the deliberately-vulnerable lab
target declares a set of intentional weaknesses, and Xetra must detect every one
and map it to the right ARTEX technique.

## Run it

```bash
# in-process (no Docker needed)
./sandbox/validation/validate.sh

# or via the full container target
docker compose -f sandbox/docker-compose.yml --profile target up -d
```

## How it works

1. `generate_inventory.py` reads `sandbox/target/profile.yaml` (the target's
   declared intentional weaknesses) and emits a Xetra inventory.
2. `xetra assess` scores that inventory.
3. The check asserts every ARTEX technique the target intends to expose appears
   as a flagged gap. If Xetra ever stops detecting one, the check fails.

The same assertion runs in CI via `tests/test_validation.py`.

## Scope

The target is a validation fixture that exists only inside the no-egress
sandbox. It ships no exploit code; its "vulnerabilities" are declared
configuration present solely to validate Xetra's detection.
