# Testing Xetra

The fastest, safest way to test Xetra needs **no external infrastructure** —
everything runs locally in the bundled, no-egress Docker sandbox. This is the
recommended starting point. Later sections cover broader targets if you want
them.

## Prerequisites

- **Docker + Docker Compose** installed and the Docker daemon running.
- The repo cloned, and Xetra installed (`pip install -e .`).

Check Docker is up:

```bash
docker info >/dev/null && echo "Docker OK"
```

---

## 1. The built-in sandbox (start here)

This spins up an isolated test-bed and proves Xetra detects the gaps a
deliberately-vulnerable target exposes — with zero setup and no internet access.

### Step 1 — Bring up the sandbox

```bash
./sandbox/scripts/up.sh
```

This builds and starts the `runner` container on an `internal: true` network
(no external egress) and **automatically verifies isolation**. You should see
the egress check pass:

```
RESULT: PASS — no external egress from the sandbox.
```

You can re-run the isolation check any time:

```bash
./sandbox/scripts/verify_no_egress.sh
```

### Step 2 — Run the end-to-end validation

```bash
./sandbox/validation/validate.sh
```

This takes the vulnerable lab target's declared weaknesses, builds a Xetra
inventory from them, runs an assessment, and asserts every intended ARTEX
technique is flagged. Expected:

```
Expected ARTEX techniques: 10  |  flagged by Xetra: 10
PASS — Xetra flagged every intentional ARTEX weakness in the lab target.
```

If you see `PASS`, Xetra is working: it detected every gap the target exposes.

### Step 3 — Look at what it found

Generate a full report from the same target profile and read it:

```bash
python3 -I sandbox/validation/generate_inventory.py -p sandbox/target/profile.yaml -o /tmp/target-inventory.yaml
xetra assess -i /tmp/target-inventory.yaml -f md -o /tmp/target-report.md
less /tmp/target-report.md
```

The report shows the prioritised remediation plan — exactly what you'd hand to
whoever fixes the systems. This is the real output of the tool.

### Step 4 — (optional) bring up the target container

To have the vulnerable target actually running inside the lab (a reachable
service on the isolated network):

```bash
docker compose -f sandbox/docker-compose.yml --profile target up -d
docker compose -f sandbox/docker-compose.yml exec runner bash
# inside the runner, the target is reachable as `target` on the labnet
```

### Step 5 — Tear down

```bash
./sandbox/scripts/down.sh
```

### What "testing" means here

Xetra is **evidence-based**: it reasons over facts about assets you own, it does
not scan. So testing it means feeding it an inventory and confirming the report
flags the right gaps. The sandbox does that automatically against a known target,
which is why it's the best first test — you get a definite pass/fail.

---

## 2. Going further (optional)

Only if you want targets beyond the built-in one. All of these are things you
run and own.

| Option | Cost | Effort | Best for |
|--------|------|--------|----------|
| Known-vulnerable Docker images locally (Vulhub, DVWA, OWASP Juice Shop, Metasploitable2) | free | ~1 hr | varied, realistic gaps without leaving your machine |
| VMs (VirtualBox/UTM, or Proxmox for a mini-lab) with Metasploitable/VulnHub images | free | an evening | full-OS/service-level realism |
| A cloud VM you own (e.g. DigitalOcean), firewalled to your own IP | ~$6/mo | ~30 min | testing genuinely internet-facing exposure |

For any of these, gather evidence about the target (from your own authorised
scanners or by hand), put it in a Xetra inventory with `owned: true`, and run
`xetra assess`. See [`USAGE.md`](USAGE.md) for the evidence-field reference.

## Safety

- The built-in sandbox has **no external egress** by design — nothing in it can
  reach the internet or third parties.
- If you ever run an actual **ARTEX** copy (not just Xetra), keep it in the
  no-egress sandbox **only** — never on a public/cloud host. Running an
  offensive framework on an internet-connected machine risks hitting third
  parties and breaching provider terms.
- Xetra itself is read-only and owned-assets-only, so it is safe to run
  anywhere you own. See [`SCOPE_AND_ETHICS.md`](SCOPE_AND_ETHICS.md).

## Troubleshooting

- **`up.sh` can't reach Docker** — the Docker daemon isn't running; start Docker
  Desktop / the `docker` service and retry.
- **`verify_no_egress.sh` reports FAIL** — do not run ARTEX; a compose override
  or custom network has given the lab a route out. Confirm `labnet` still has
  `internal: true`.
- **`validate.sh` fails** — means Xetra missed a technique the target declares.
  That's a real signal; capture the output and open an issue.
