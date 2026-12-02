# Xetra Sandbox (Phase 2)

An **isolated, self-contained test-bed** for exercising ARTEX-style testing and
validating Xetra's detection — with **no external network egress**, so nothing
inside can reach the internet, the host, or any third-party system.

## Isolation model

- **`labnet` is `internal: true`.** Docker attaches no gateway, so containers on
  it cannot route to the internet or the host LAN. This is the core control.
- **No published ports.** Nothing in the lab is reachable from outside the host.
  You interact via `docker exec`.
- **Least privilege.** The runner drops all capabilities and runs non-root.
- **Verified, not assumed.** `scripts/verify_no_egress.sh` actively tries to
  reach the outside and fails loudly if anything gets through.

## Usage

```bash
# Build, start, and automatically verify isolation
./sandbox/scripts/up.sh

# Prove no egress at any time
./sandbox/scripts/verify_no_egress.sh

# Work inside the lab
docker compose -f sandbox/docker-compose.yml exec runner bash

# Tear down (removes volumes)
./sandbox/scripts/down.sh
```

## What runs here

- **`runner`** — a neutral harness with Python + Xetra. It ships **no offensive
  tooling and no copy of ARTEX**. If you want to run ARTEX against the Phase 3
  target, drop your own separately-obtained copy into `sandbox/artex/` (mounted
  read-only at `/opt/artex`). It will only ever run on `labnet`.
- **`target`** — the deliberately-vulnerable lab target (Phase 3). A validation
  fixture that declares its intentional weaknesses in `target/profile.yaml`;
  Xetra must detect all of them. Ships no exploit code. Enable with
  `docker compose -f sandbox/docker-compose.yml --profile target up -d`, and
  validate detection with `./sandbox/validation/validate.sh`. See
  `sandbox/validation/README.md`.

## Scope

Everything here is confined to this compose project and to assets you own.
Running ARTEX, or any testing tool, against anything outside this sandbox is out
of scope and the no-egress design is there to make it impractical.
