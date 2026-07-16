<!-- ARI-REPORT-SCHEMA: ari.report.v1 -->
<!-- ARI-PASS-ID: {{PASS_ID}} -->
<!-- ARI-RUN-ID: {{RUN_ID}} -->
<!-- ARI-SNAPSHOT-ID: {{SNAPSHOT_ID}} -->
<!-- ARI-PROFILE: {{PROFILE}} -->
<!-- ARI-TOPOLOGY: {{TOPOLOGY}} -->
<!-- ARI-UNIVERSE-ID: {{UNIVERSE_ID}} -->
<!-- ARI-INVENTORY-ID: {{INVENTORY_ID}} -->
<!-- ARI-SECTION-ID: {{SECTION_ID}} -->
<!-- ARI-EXAMINER-ID: {{EXAMINER_ID}} -->
<!-- ARI-CONTEXT-ID: {{CONTEXT_ID}} -->
<!-- ARI-MODEL-IDENTITY: {{MODEL_IDENTITY}} -->
<!-- ARI-LANE: {{LANE}} -->
<!-- ARI-UNIT-IDS: {{UNIT_IDS_JSON}} -->
<!-- ARI-UNIT-DIGEST: {{UNIT_DIGEST}} -->
<!-- ARI-CLAIM-IDS: {{CLAIM_IDS_JSON}} -->
<!-- ARI-CLAIM-DISPOSITION-DIGEST: {{CLAIM_DISPOSITION_DIGEST}} -->

# ARI Examiner Report

## Receipt

| Receipt field | Recorded value |
|---|---|
| Run / universe / snapshot / inventory | |
| Section / units / pass / lane | |
| Examiner / context / model / method family | |
| Host and tool versions | |
| Started / completed | |
| Actions performed and authorization basis | |
| Sensitive or redacted evidence created | |

## Actual responsibility and reachability

State what the assigned surface owns and how it is reached.

## Entry points and runtime lifecycle

Trace every entry point through its lifecycle variants.

## Processing model and state effects

Follow inputs through processing to their outputs. Record state transitions and
external effects.

## Dependency and boundary handshakes

For each edge, record its endpoint and trigger conditions. Add the schema
version, trust boundary and ordering behavior. State transaction behavior and
failure recovery, cite evidence IDs and identify unreconciled endpoints.

## Configuration and trust context

Trace settings from their source through the behavior they control. Record the
environment and each trust transition.

## Runtime resilience and observability

Explain concurrency and failure recovery. Connect observable signals to the
conditions they establish.

## Tests and authorized observations

Separate static test declarations from observations captured during this pass.

## Drift and negative-space analysis

Record documentation conflicts and unreachable or duplicate behavior. Bound
each absence statement by its exact search universe and method. State the
exclusions and evasion limits.

## Proposed atomic claims

Provide `ari.claim.v1` objects or an unambiguous field-complete equivalent. Do
not upgrade a state based on agreement alone.

## Evidence receipts

Provide `ari.evidence.v1` objects/paths. Never copy secret values.

## Counterevidence and open questions

Preserve disputes and unknowns. Ask only owner questions that could change a
claim or disposition.

## Discovery delta

| Delta field | Result |
|---|---|
| New units | |
| New edges | |
| Ownership conflicts | |
| Suggested universe revision | |

## Confidence vector

| Confidence dimension | Assessment |
|---|---|
| Evidence strength | |
| Examiner independence | |
| Method diversity | |
| Applicability | |
| Freshness | |
| Counterevidence severity | |
| Exact facts that would change the conclusions | |

## Self-audit

| Done | Requirement |
|---|---|
| [ ] | Every owned unit reached required intensity or has a reasoned disposition. |
| [ ] | Every known edge was traced to a stable contract or explicit unknown. |
| [ ] | New units, edges and boundary handoffs are complete. |
| [ ] | Counterevidence and documentation drift remain visible. |
| [ ] | Negative claims are bounded. |
| [ ] | No other lane's findings influenced this pre-crossing report. |
| [ ] | No secret value was reproduced. |
| [ ] | Report matches the assigned snapshot. |
