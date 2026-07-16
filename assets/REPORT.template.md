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

- Run / universe / snapshot / inventory:
- Section / units / pass / lane:
- Examiner / context / model / method family / host / tool versions:
- Started / completed:
- Actions performed and authorization basis:
- Sensitive/redacted evidence created:

## Actual responsibility and reachability

## Entry points, lifecycle, and variants

## Inputs, processing, outputs, state, and side effects

## Dependencies, consumers, and boundary handshakes

For each edge, include endpoint, trigger/conditions, schema/version, trust,
timing/order/retry, state/transaction, failure/recovery, evidence IDs, and
whether the opposite endpoint still needs reconciliation.

## Configuration, environment, and trust

## Concurrency, failure, recovery, and observability

## Tests and authorized observations

## Documentation drift, dead paths, duplicate paths, and negative space

Bound all absence statements by exact search universe, methods, exclusions, and
evasion limitations.

## Proposed atomic claims

Provide `ari.claim.v1` objects or an unambiguous field-complete equivalent. Do
not upgrade a state based on agreement alone.

## Evidence receipts

Provide `ari.evidence.v1` objects/paths. Never copy secret values.

## Counterevidence, disputes, unknowns, and owner questions

## Discovery delta

- New units:
- New edges:
- Ownership conflicts:
- Suggested universe revision:

## Confidence vector

- Evidence strength:
- Examiner independence:
- Method diversity:
- Applicability:
- Freshness:
- Counterevidence severity:
- Exact facts that would change the conclusions:

## Self-audit

- [ ] Every owned unit reached required intensity or has a reasoned disposition.
- [ ] Every known edge was traced to a stable contract or explicit unknown.
- [ ] New units/edges and boundary handoffs are complete.
- [ ] Counterevidence and documentation drift remain visible.
- [ ] Negative claims are bounded.
- [ ] No other lane's findings influenced this pre-crossing report.
- [ ] No secret value was reproduced.
- [ ] Report matches the assigned snapshot.
