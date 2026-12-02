# Scope & Ethics

Xetra is a **defensive** tool. It exists to help an organisation close the gaps
that the ARTEX offensive framework would exploit. It is deliberately built so it
**cannot** be turned into an attack tool.

## Guarantees enforced in code

1. **Owned assets only.** `run_assessment` raises `ScopeError` for any asset not
   marked `owned: true`. There is no flag to disable this.
2. **No scanning, probing, or exploitation.** The engine and checks never open a
   network connection. Checks are pure functions over evidence that was already
   gathered. The only evidence-gathering component, the collector, reads **local
   host state only** (`xetra collect`) and opens no outbound connections.
3. **No offensive payloads.** Xetra reproduces none of ARTEX's exploitation
   logic. It catalogues adversary *preconditions* for defensive coverage only.
4. **Unknowns are reported, never guessed.** Missing evidence yields an explicit
   `unknown` finding rather than a silent pass or a fabricated result.

## Intended use

- An operator inventories assets **they own and are authorised to test**.
- Evidence comes from read-only sources: `xetra collect`, a CMDB, or existing
  authorised scanners the operator already runs.
- Xetra produces a remediation plan for the operator to act on.

## Out of scope

- Assessing or probing third-party systems.
- Active exploitation, credential attacks, or any live testing.
- Anything beyond the Phase 2 sandbox when running ARTEX itself (that sandbox
  has no external network egress, by design).
