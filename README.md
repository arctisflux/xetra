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

## What's here (Phase 1)

- **ARTEX technique catalogue** (`src/xetra/catalogue/artex_techniques.yaml`) —
  the defensive mirror of ARTEX's recon → foothold → escalate → persist chain.
- **Read-only assessment engine** that reasons over owned-asset evidence.
- **Checks** across network exposure, credentials, patching, misconfiguration,
  authentication, and access — each tied to an ARTEX technique.
- **Prioritised remediation report** ranked by attack-surface reduction.

## Roadmap

- **Phase 2:** isolated, no-egress Docker Compose sandbox/test-bed.
- **Phase 3:** a deliberately vulnerable target inside that sandbox to validate
  Xetra's detection end-to-end.

## Licence

MIT. See [`LICENSE`](LICENSE).
