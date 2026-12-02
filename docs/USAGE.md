# Xetra Usage Guide

This guide covers two things:

- **Part A — Using Xetra for real:** assess systems you own and get a
  remediation report.
- **Part B — The Docker test-bed:** what the sandbox spins up, how to validate
  Xetra against the deliberately-vulnerable target, and how to run your own copy
  of ARTEX safely inside it.

If you just want the shortest path, jump to [Quick start](#quick-start).

---

## Prerequisites

- **Python 3.9+** (for the tool itself).
- **Docker + Docker Compose** (only for Part B, the sandbox).
- The repo cloned locally:
  ```bash
  git clone https://github.com/arctisflux/xetra
  cd xetra
  ```

## Install

```bash
pip install -e .
```

This puts the `xetra` command on your PATH. Check it:

```bash
xetra --help
xetra catalogue      # lists every ARTEX technique Xetra defends against
```

---

## Quick start

```bash
# 1. install
pip install -e .

# 2. see what it checks for
xetra catalogue

# 3. assess the bundled example and read a report
xetra assess -i examples/inventory.example.yaml -f md -o report.md
less report.md

# 4. (optional) spin up the Docker test-bed and prove detection end-to-end
./sandbox/scripts/up.sh
./sandbox/validation/validate.sh
./sandbox/scripts/down.sh
```

Everything below explains these steps in practice.

---

# Part A — Using Xetra for real

Xetra does not scan your network. You give it an **inventory** of assets you own
plus **evidence** about each one, and it tells you which gaps an ARTEX-style
agent would exploit and what to fix first. This keeps it safe and auditable: it
can only reason about facts you supply or that its local collector reads.

The workflow is three steps: **gather evidence → build an inventory → assess.**

## Step 1 — Gather evidence

You have three ways to get evidence, and you can mix them:

1. **The local collector (read-only).** On a host you own, run:
   ```bash
   xetra collect -o my-host.yaml
   ```
   This reads *only the local machine* (listening ports, etc.), opens no
   outbound connections, and writes a starter inventory entry. Review it and
   fill in the fields it couldn't know (see Step 2).

2. **Your existing tooling / CMDB.** If you already run authorised scanners,
   vulnerability management, or keep a config database, copy the relevant facts
   into the evidence fields below. You don't need to re-scan.

3. **By hand.** For a first pass, you can fill the inventory in manually from
   what your team knows.

> Anything you leave out is reported as `unknown` — never guessed and never
> silently passed — so a partial inventory still gives useful results and tells
> you what to supply next.

## Step 2 — Build an inventory

An inventory is a YAML file listing owned assets. Start from the worked example:

```bash
cp examples/inventory.example.yaml my-inventory.yaml
```

Each asset looks like this:

```yaml
assets:
  - name: web-prod-01
    owned: true            # REQUIRED — Xetra refuses anything not owned
    meta:
      internet_facing: true   # raises priority of exposed gaps
      critical: true
      environment: production
    evidence:
      # supply what you know; omit the rest (reported as "unknown")
      listening_ports: [80, 443, 22]
      internet_reachable_ports: [80, 443, 22]
      tls: { protocols: [TLSv1.2, TLSv1.3], cert_expired: false }
      outdated_packages:
        - { name: openssl, installed: "1.1.1f", fixed: "3.0.13", severity: high }
      eol_software: []
      default_credentials: []
      password_policy: { min_length: 14, lockout_threshold: 5 }
      mfa: { admin: true, remote_access: true }
      unauthenticated_services: []
      debug_endpoints: []
      verbose_banners: false
      logging: { central: true, auth_events: true }
      segmented: true
      admin_accounts: { count: 2, total_accounts: 40 }
      stale_accounts: []
      credential_reuse: false
      exposed_secrets: []
```

### Evidence field reference

| Field | Type | Means |
|-------|------|-------|
| `listening_ports` | list[int] | Local listening TCP ports |
| `internet_reachable_ports` | list[int] | Ports reachable from untrusted networks |
| `tls` | `{protocols: [..], cert_expired: bool}` | Enabled TLS protocols + cert state |
| `outdated_packages` | list of `{name, installed, fixed, severity}` | Known-vulnerable software |
| `eol_software` | list[str] | Unsupported / end-of-life software |
| `default_credentials` | list[str] | Services still on vendor/default creds |
| `password_policy` | `{min_length, lockout_threshold}` | Password policy |
| `mfa` | `{admin: bool, remote_access: bool}` | MFA coverage |
| `unauthenticated_services` | list[str] | Services with no auth / anonymous access |
| `debug_endpoints` | list[str] | Exposed debug/admin endpoints |
| `verbose_banners` | bool | Services leak version info |
| `logging` | `{central: bool, auth_events: bool}` | Log collection + auth-event capture |
| `segmented` | bool | Asset sits in a segmented network zone |
| `admin_accounts` | `{count, total_accounts}` | Privilege distribution |
| `stale_accounts` | list[str] or int | Dormant accounts still enabled |
| `credential_reuse` | bool | Shared/local-admin creds reused across hosts |
| `exposed_secrets` | list[str] | Hardcoded secrets found in config/artefacts |

To see which ARTEX technique each field feeds, run `xetra catalogue` or read
[`ARTEX_MAPPING.md`](ARTEX_MAPPING.md).

## Step 3 — Assess and read the report

```bash
xetra assess -i my-inventory.yaml -f md -o report.md     # Markdown
xetra assess -i my-inventory.yaml -f html -o report.html # HTML
xetra assess -i my-inventory.yaml -f json -o report.json # JSON (for pipelines)
```

The report gives you:

- a **summary** (gaps by severity, ARTEX techniques exercised),
- a **prioritised remediation plan** — a table ranked by how much each fix
  shrinks the attack surface ARTEX would use, so you work **top-down**,
- **per-gap detail**: what ARTEX would do, which technique/MITRE ID it is, and
  the specific remediation,
- a **needs-more-evidence** section listing what to supply for fuller coverage.

### Using it in a pipeline

`xetra assess` exits **non-zero if any critical gap is found**, so you can gate
CI/CD or a scheduled job:

```bash
xetra assess -i my-inventory.yaml -f json -o report.json || echo "Critical gaps — see report.json"
```

### A realistic cadence

1. Build the inventory once; keep it in version control.
2. Re-run `xetra assess` whenever evidence changes (new scan results, a patch
   cycle, a config change), or on a schedule.
3. Work the remediation plan top-down; each row you close denies ARTEX a
   specific technique.
4. Watch the summary's "techniques exercised" climb as you add evidence.

---

# Part B — The Docker test-bed

The sandbox is for **validating Xetra** and for **safely running ARTEX** against
a target — never for touching production. Its defining property is **no external
network egress**: the `labnet` network is `internal: true`, so nothing inside
can reach the internet or your host/LAN.

## What `up.sh` spins up

```bash
./sandbox/scripts/up.sh
```

This builds and starts:

- **`runner`** — a neutral harness container (Python + Xetra). It ships **no
  ARTEX and no offensive tooling**. This is where you run assessments or your
  own ARTEX copy, inside the isolated network.

It then **automatically runs the egress check** and only reports success if the
sandbox is provably isolated. The **`target`** container (the deliberately-
vulnerable lab target) is behind a compose profile and starts only when you ask
for it (see below).

Verify isolation at any time:

```bash
./sandbox/scripts/verify_no_egress.sh
```

This actively tries DNS, raw TCP, and HTTPS to the outside and **fails loudly**
if anything gets through.

## Validate Xetra end-to-end

This proves the blue-team tool actually catches what a vulnerable target
exposes:

```bash
./sandbox/validation/validate.sh
```

It reads the lab target's declared weakness profile
(`sandbox/target/profile.yaml`), turns it into a Xetra inventory, runs an
assessment, and asserts **every intended ARTEX technique is flagged**. Expected
output:

```
Expected ARTEX techniques: 10  |  flagged by Xetra: 10
PASS — Xetra flagged every intentional ARTEX weakness in the lab target.
```

(The same assertion runs in CI, so detection can't silently regress.)

## Bring up the vulnerable target container

```bash
docker compose -f sandbox/docker-compose.yml --profile target up -d
```

This starts the `target` container on `labnet`. It's a validation fixture: it
declares its intentional weaknesses and runs a trivial HTTP listener so the lab
has an observable service. It ships no exploit code and is reachable only from
inside the lab (hostname `target`, `172.31.66.20`).

## Running your own ARTEX in the sandbox

Xetra does **not** bundle ARTEX. If you want to exercise ARTEX against the lab
target:

1. Put your own, separately-obtained copy of ARTEX in `sandbox/artex/` (it
   mounts **read-only** into the runner at `/opt/artex`).
2. Bring the lab up with the target:
   ```bash
   ./sandbox/scripts/up.sh
   docker compose -f sandbox/docker-compose.yml --profile target up -d
   ```
3. Exec into the runner and work from there:
   ```bash
   docker compose -f sandbox/docker-compose.yml exec runner bash
   # inside: ARTEX is at /opt/artex, the target is reachable as `target`
   ```

Because the network has no egress, ARTEX can only reach the lab target — never
anything outside the sandbox. That's the whole point: you can observe ARTEX's
behaviour and confirm Xetra's remediations hold, without risk to third parties.

## Tear down

```bash
./sandbox/scripts/down.sh        # stops everything and removes volumes
```

---

## Troubleshooting

- **`ScopeError: ... not marked owned: true`** — every asset must set
  `owned: true`. This is intentional; Xetra only assesses assets you own.
- **Lots of `unknown` findings** — you haven't supplied evidence for those
  checks yet. The report's "needs more evidence" section lists exactly what to
  add.
- **`verify_no_egress.sh` reports FAIL** — do **not** run ARTEX; your Docker
  setup is routing the internal network. Check that `labnet` still has
  `internal: true` and that no other compose override added a gateway.
- **`up.sh` can't reach Docker** — ensure the Docker daemon is running; the
  sandbox needs a working Docker + Compose.

## See also

- [`README.md`](../README.md) — overview
- [`ARCHITECTURE.md`](ARCHITECTURE.md) — how the pieces fit together
- [`ARTEX_MAPPING.md`](ARTEX_MAPPING.md) — technique-to-check mapping
- [`SCOPE_AND_ETHICS.md`](SCOPE_AND_ETHICS.md) — the safety guarantees
- [`../sandbox/README.md`](../sandbox/README.md) — sandbox details
