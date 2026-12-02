# Xetra

**Blue-team gap-mapper for the ARTEX AI penetration-testing framework.**

Xetra is the *defensive mirror* of [ARTEX](https://oodaloop.com/briefs/technology/how-open-source-ai-pen-testing-framework-artex-rapidly-morph-into-a-hackers-weapon/),
the open-source autonomous AI pentest framework that is being used against
organisations. Xetra does **not** attack anything. It takes ARTEX's technique
catalogue, finds — on assets **you own** — the gaps an ARTEX-style agent chain
would exploit, and produces a **prioritised remediation report** telling you
exactly what to patch, update, or reconfigure to deny it a foothold.

> Scope is enforced in code: Xetra refuses to assess any asset not marked
> `owned: true`, performs no scanning or exploitation, and its collector reads
> only the local host. See [`docs/SCOPE_AND_ETHICS.md`](docs/SCOPE_AND_ETHICS.md).

For how the three phases fit together, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## How it ties to ARTEX

Every check Xetra runs is mapped to an ARTEX technique and to MITRE ATT&CK, so
coverage against ARTEX can be audited. See
[`docs/ARTEX_MAPPING.md`](docs/ARTEX_MAPPING.md) and run `xetra catalogue`.

## Install

```bash
pip install -e .
```

## Use

```bash
# 1. (optional) gather read-only evidence for the local host
xetra collect -o my-host.yaml

# 2. assess an inventory of OWNED assets and get a remediation report
xetra assess -i examples/inventory.example.yaml -f md -o report.md

# 3. audit which ARTEX techniques are covered
xetra catalogue
```

`assess` exits non-zero if any **critical** gap is found, so it can gate a
pipeline. Reports render as Markdown, JSON, or HTML.

**Full walkthrough (real use + the Docker test-bed): [`docs/USAGE.md`](docs/USAGE.md).**

**Testing Xetra (start with the built-in sandbox): [`docs/TESTING.md`](docs/TESTING.md).**

## What's here

**Phase 1 — blue-team gap-mapper**
- **ARTEX technique catalogue** (`src/xetra/catalogue/artex_techniques.yaml`) —
  the defensive mirror of ARTEX's recon → foothold → escalate → persist chain.
- **Read-only assessment engine** that reasons over owned-asset evidence.
- **Checks** across network exposure, credentials, patching, misconfiguration,
  authentication, and access — each tied to an ARTEX technique.
- **Prioritised remediation report** ranked by attack-surface reduction.

**Phase 2 — isolated sandbox** (`sandbox/`)
- Docker Compose test-bed on an `internal: true` network with **no external
  egress**; `scripts/verify_no_egress.sh` proves isolation and `scripts/up.sh`
  runs it on start. See [`sandbox/README.md`](sandbox/README.md).

**Phase 3 — vulnerable target + end-to-end validation** (`sandbox/target/`, `sandbox/validation/`)
- A deliberately-vulnerable lab target (declared weaknesses, no exploit code) and
  a validation step proving Xetra flags every ARTEX technique it exposes.
  Run `./sandbox/validation/validate.sh`.

```bash
# bring up the isolated sandbox (builds, starts, verifies no egress)
./sandbox/scripts/up.sh

# prove Xetra catches the vulnerable target's gaps end-to-end
./sandbox/validation/validate.sh
```

## Tests & CI

`pytest` runs the suite; GitHub Actions runs it on Python 3.9/3.11/3.12 on every
push and PR, alongside an ARTEX-catalogue coverage audit and sandbox checks.

## Licence

MIT. See [`LICENSE`](LICENSE).
