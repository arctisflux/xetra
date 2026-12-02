# Xetra Architecture

Xetra turns the **ARTEX** offensive AI pentest framework on its head: instead of
*finding* a foothold, it finds — on assets you own — the gaps ARTEX *would* use,
and tells you what to fix first. Three parts work together.

```
                         ARTEX technique catalogue
                     (recon → foothold → escalate → persist,
                             each mapped to MITRE ATT&CK)
                                      │
                                      ▼
   owned-asset        ┌──────────────────────────────┐      prioritised
   inventory  ───────▶│  Phase 1: gap-mapper engine   │────▶ remediation
   (+ evidence)       │  read-only · owned-only        │      report (md/json/html)
                      └──────────────────────────────┘
                                      ▲
                                      │ validated by
                      ┌──────────────────────────────┐
                      │  Phase 2: no-egress sandbox   │
                      │  (internal Docker network)     │
                      │   ┌───────────┐  ┌───────────┐ │
                      │   │  runner   │  │  target   │ │  Phase 3: deliberately
                      │   │ (Xetra +  │  │ (declares │ │  vulnerable target;
                      │   │  your own │  │ intentional│ │  end-to-end check that
                      │   │  ARTEX)   │  │  gaps)    │ │  Xetra catches them all
                      │   └───────────┘  └───────────┘ │
                      └──────────────────────────────┘
```

## The through-line: the ARTEX technique catalogue

`src/xetra/catalogue/artex_techniques.yaml` is the spine of the whole project.
Each entry is one ARTEX capability (what the offensive framework attempts),
tagged with its kill-chain phase, its MITRE ATT&CK technique(s), and the Xetra
checks that detect the gap it would exploit. Everything else references it:

- the **engine** runs checks and records which techniques were exercised,
- the **report** explains each gap in terms of the ARTEX technique it defends,
- the **sandbox target** declares its weaknesses by ARTEX technique id,
- the **tests** fail the build if any technique loses a check or MITRE mapping.

That keeps Xetra's coverage auditable against ARTEX, which was Will's core
requirement.

## Phase 1 — Blue-team gap-mapper

A read-only assessment tool. It consumes an inventory of **owned** assets plus
evidence (gathered read-only), runs defensive checks, and emits a prioritised
remediation report.

- `core/engine.py` — orchestrates checks over assets; raises `ScopeError` on any
  asset not marked `owned: true`. Performs no network activity.
- `checks/` — six modules (network exposure, credentials, patching, misconfig,
  auth, access), each check a pure function over evidence, each tied to an ARTEX
  technique.
- `core/scoring.py` — ranks gaps by *attack-surface reduction*: severity ×
  kill-chain phase (earlier = higher, because denying the foothold denies the
  chain) × exposure (internet-facing / critical / production).
- `core/report.py` — Markdown / JSON / HTML; `assess` exits non-zero on a
  critical gap so it can gate a pipeline.
- `collector.py` — optional, reads the **local host only**, no outbound
  connections.

## Phase 2 — Isolated, no-egress sandbox

`sandbox/docker-compose.yml` defines an `internal: true` network so containers
cannot reach the internet or host, publishes no ports, and runs the harness
non-root with all capabilities dropped. `scripts/verify_no_egress.sh` actively
proves isolation; `up.sh` runs it on start. This is where an operator may run
their own copy of ARTEX against the Phase 3 target — never anything outside the
lab. The harness ships no ARTEX and no offensive tooling.

## Phase 3 — Deliberately-vulnerable target + end-to-end validation

`sandbox/target/` is a validation fixture that declares its intentional
weaknesses (`profile.yaml`), each mapped to an ARTEX technique, and runs a
trivial HTTP listener so the lab has an observable service. It ships no exploit
code. `sandbox/validation/` turns that profile into a Xetra inventory, runs the
assessment, and asserts every intended ARTEX technique is flagged — closing the
loop: the tool is proven to catch what the vulnerable target exposes. The same
assertion runs in CI (`tests/test_validation.py`).

## Safety properties (enforced, not aspirational)

| Property | Where it's enforced |
|----------|---------------------|
| Owned assets only | `ScopeError` in `core/engine.py`; tested |
| No scanning / exploitation | checks are pure functions over evidence; collector is local-only |
| No offensive payloads | no ARTEX logic reproduced anywhere in the tree |
| Sandbox cannot egress | `internal: true` network + `verify_no_egress.sh`; tested invariants |
| Unknowns reported, never guessed | `Status.UNKNOWN` findings; tested |

See [`SCOPE_AND_ETHICS.md`](SCOPE_AND_ETHICS.md) and
[`ARTEX_MAPPING.md`](ARTEX_MAPPING.md).

## Typical workflow

1. Inventory your owned assets (`examples/inventory.example.yaml`), adding
   evidence from `xetra collect`, your CMDB, or existing authorised scanners.
2. `xetra assess -i inventory.yaml -f md -o report.md` — get the remediation plan.
3. Work the plan top-down; each row denies ARTEX a specific technique.
4. Validate the tool itself in the sandbox: `./sandbox/validation/validate.sh`.
