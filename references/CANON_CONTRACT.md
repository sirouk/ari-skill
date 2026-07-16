# ARI Canon Contract

## Contents

| Stage | Sections |
|---|---|
| Establish the document | [Purpose](#purpose) · [Authority and provenance](#authority-and-provenance) · [Required structure](#required-document-structure) |
| Author grounded chapters | [Component chapter](#invariant-component-chapter) · [Citation rules](#citation-and-prose-rules) · [Unknowns and disputes](#unknowns-disputes-and-negative-claims) |
| Close and publish | [Coverage and status](#coverage-and-status) · [Publishing and locking](#publishing-and-locking) · [Refresh and annotations](#refresh-and-manual-annotations) |
| Verify the result | [Quality gate](#quality-gate) · [Survey example](#complete-survey-authoring-example) |

## Purpose

Use `CANON.md` as the human-readable reconstruction of the machine ledgers. It
is a navigable professional reference for maintainers, reviewers, operators,
and future agents. It is not an aspirational architecture document and never
becomes evidence for itself.

Write what current receipts support. Distinguish actual behavior, configured
but unobserved behavior, declared intent, conditional behavior, and unknowns.
Make the document useful without hiding qualifications.

## Authority and provenance

The claim/evidence graph is authoritative for factual status. `CANON.md`
renders and connects those facts. If prose and ledger conflict, validation must
fail; do not silently prefer the prose.

Begin with a compact status table:

| Status field | Required content |
|---|---|
| Result | ARI status and qualification |
| Run custody | Run, universe and snapshot IDs; inventory ID and digests |
| Method | Profile and topology |
| Subject | Project roots and represented ref or dirty state |
| Freshness | Opening and closing time with the freshness result |
| ARI version | Payload commit and manifest hash |
| Refresh basis | Prior canon lock when applicable |
| Navigation | Paths to coverage, disagreements and the evidence index |

State that closure applies only to the declared universe and methods. Never use
`fully understood`, `absolute truth`, `proven safe`, or `100% complete` without
the exact bounded metric immediately attached.

## Required document structure

Adapt detail to the project, but retain these surfaces or mark them
`Not applicable` with a claim/disposition.

Under strict validation for every profile, retain the exact level-two headings
from `assets/CANON.template.md`, fill every surface, and remove every template
marker and scaffold instruction. Survey may use honest `Unknown` or `Not
applicable` preliminary bodies but must declare `DRAFT`. Canon and above
declare the intended `CURRENT / CLOSED` or `CURRENT / QUALIFIED` status. The
validator rejects wording that does not match the profile/computed status.

| Order | Required surface |
|---:|---|
| 1 | Canon status, snapshot, profile, topology, and freshness |
| 2 | Scope, exclusions, permissions, opaque surfaces, and limitations |
| 3 | Executive system model |
| 4 | Actors, system context, trust zones, and external dependencies |
| 5 | Repository/component atlas and ownership |
| 6 | Startup, lifecycle, and execution model |
| 7 | End-to-end request, command, event, job, UI, and data flows |
| 8 | Per-component chapters |
| 9 | Interfaces, APIs, schemas, commands, events, and compatibility contracts |
| 10 | Data model, persistence, caches, migrations, and consistency |
| 11 | Configuration, environment, flags, secrets references, and variants |
| 12 | Identity, authentication, authorization, trust, and privilege |
| 13 | Concurrency, queues, scheduling, ordering, idempotency, and cancellation |
| 14 | Failure modes, retries, fallback, recovery, rollback, backup, and restore |
| 15 | Build, development, testing, fixtures, and code generation |
| 16 | CI, release, deployment, infrastructure, and environment promotion |
| 17 | Observability, alerting, operations, and runbooks |
| 18 | Dependencies, supply chain, licenses, generated/vendor/binary artifacts |
| 19 | Documentation/implementation contradictions and dead/duplicate paths |
| 20 | Unknowns, disputes, exclusions, owner questions, and deciding evidence |
| 21 | Coverage, overlap, validation, saturation, and freshness |
| 22 | Change report for incremental runs |

The prose headings are only one side of this contract. For every full profile,
`sections.json.canon_surfaces` must contain exactly one record for each of
these 22 headings, using the validator-defined `ARI-SURF-*` ID and exact heading
text. No missing, duplicate, extra, or renamed surface is accepted. Each
record has one machine disposition:

- `SUPPORTED`: unique material `claim_ids`, no disagreement IDs, reciprocal
  `surface_ids` on every claim, and those exact claim citations in that
  chapter;
- `NOT_APPLICABLE`: the same reciprocal claim binding plus a reason and current
  `negative_search` evidence;
- `UNKNOWN` or `DISPUTED`: a reason, unresolved `disagreement_ids`, reciprocal
  `surface_ids` on every disagreement, and those exact citations in the
  chapter;
- `VALIDATOR_DERIVED`: no semantic claim/disagreement references and only for
  Canon status, Scope, Coverage, or Change report.

Every claim and disagreement in a full-profile ledger carries a non-empty,
unique `surface_ids` array. A citation copied into another chapter cannot make
the claim applicable there: prose citations, the surface record, and the
claim/disagreement backreference must agree exactly.

The Scope surface is a stricter validator-derived case. Its record binds the
exact `scope.json` SHA-256 and the validator's canonical scope-summary digest;
its prose is the deterministic scope rendering, including canonical root,
include/exclude policy, omission policy IDs, allowed/denied actions,
confidentiality, external roots, materiality/stop policy, and derived
limitations. Handwritten scope prose, even if plausible, cannot substitute for
that custody. The first-run Change report likewise uses only the exact
`No prior canon baseline` marker; incremental change reports are supported by
their machine delta rather than this first-run shortcut.

Use `python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" derive --run "$ARI_RUN"`
to emit the deterministic `ari.authoring-scaffold.v1` JSON. It contains all 22
exact surface records, the Scope file and summary hashes, and
`exact_canon_bodies`. Use `--format scope-markdown` for only the exact Scope
body, or `--output /absolute/private/path.json` for a generated file outside
both run and subject. The helper never edits `sections.json` or
`CANON.draft.md`: copy its records/body deliberately, replace every invalid
`AUTHOR_REQUIRED` sentinel with real supported/not-applicable/unknown/disputed
custody, then seal with `ready`. Never treat the generated scaffold as evidence.

Use diagrams only when they clarify multi-hop topology or lifecycle. Every
diagram node/edge carrying a material factual assertion needs resolvable claim
IDs in its caption or adjacent text. Do not let a diagram imply stronger
certainty than the ledger.

### Terminal human briefing layer

At the end of synthesis, compile the already-settled claim/evidence/edge graph
into the five compact blocks under Executive system model plus the Grounding
block under Coverage. This rendering pass uses settled evidence. It does not
start another analysis phase: do not rescan the repository, launch another swarm, repeat
adversarial review, create a parallel model, or let memorable language alter a
claim. If a required upstream fact is absent, preserve it as unknown/disputed
or omit the unsupported view.

Keep the package deliberately small:

1. **TL;DR:** 100–150 words answering project, users, function, architecture
   shape, strongest evidenced strength, greatest evidenced risk, and the one
   thing to remember, in language a technically literate high-school reader
   can follow without flattening the technical truth.
2. **One-page executive brief:** mission, major parts, representative flow, up
   to three strengths/risks/invariants, most consequential unknown, and the
   best evidence-backed starting point for a new engineer.
3. **System heartbeat:** one established trigger-to-result flow (up to three
   only when genuinely co-primary), including validation, state/external
   effects, failure path, and applicable conditions.
4. **Memory palace — analogy and reality bridge:** one coherent metaphor and
   4–9 locations, with fewer allowed for a genuinely small project. Every room
   maps to an actual section/component/edge and carries claim IDs; the final
   bridge table makes that mapping literal. Memory imagery may decorate labels,
   never invent responsibility, behavior, dependency, risk, or topology.
5. **Grounded architecture diagram:** one useful Mermaid view, embedded for
   GitHub/editor rendering. Every node/edge resolves to real section, edge, and
   claim IDs. Mark conditional/disputed relationships, omit unsupported views,
   and do not generate multiple renderer formats without a real consumer. It
   must fit normal page width and remain readable without zooming or horizontal
   scrolling.

#### Diagram readability budget

The default diagram is a briefing view. A complete dependency graph belongs in
the supporting atlas and ledgers. Apply these source-level constraints before
publication:

- choose one architectural altitude and no more than 12 major nodes;
- default flowcharts with more than four nodes to portrait `TB` or `TD`;
- use `LR` only for a compact view of four or fewer nodes, never a long chain;
- keep sequence diagrams to six or fewer participants;

Labels and supporting detail have their own limits:

- use short noun-phrase labels of at most 32 visible characters per line,
  wrapping at natural boundaries with `<br/>`; keep sequence messages at 48
  characters or fewer;
- move explanations, evidence citations, and long paths/identifiers into the
  adjacent prose or reality-bridge table; and
- never use reduced font-size configuration, dense cross-links, or decorative
  nodes to force an oversized model into the viewport.

If the established architecture exceeds the budget, raise the abstraction of
the single default diagram. Preserve the omitted detail in the component atlas,
flow chapters, edge ledger, and cited prose. Do not solve overflow by making
text smaller, exporting a wall-sized image, or requiring pan/zoom.

The Grounding footer records run/snapshot/profile/status, the relevant
claim states/evidence bases, material unknowns/disputes, ledger/coverage paths,
and the exact staleness/regeneration rule. The briefing may link into detailed
chapters instead of repeating their evidence. It must remain crisp: no invented
scores, generic architecture filler, marketing prose, or independent summary
facts. All six blocks derive from the same closing ledgers and are re-rendered
before the final `ready` handoff whenever those ledgers change.

## Invariant component chapter

Use the same shape for each component so readers can compare responsibilities
and contracts.

### Identity and responsibility

- stable section/unit IDs;
- actual responsibility and non-responsibilities;
- owned artifacts/symbols/processes;
- reachability and lifecycle.

### Inputs and entry points

- callers/actors/triggers;
- schemas, commands, routes, events, schedules, and flags;
- validation, authorization, and preconditions.

### Processing and invariants

- main control and data transformations;
- algorithms/policies and ordering;
- state transitions and invariants;
- concurrency/cancellation behavior.

### Outputs, state, and side effects

- return/events/files/network/process effects;
- persistence/cache ownership and consistency;
- idempotency, retries, and transaction boundaries.

### Dependencies and consumers

- internal and external dependencies;
- inbound/outbound edge IDs;
- contract versions and environment variants;
- assumptions made by both endpoints.

### Failure and recovery

- expected errors, timeout, partial failure, fallback, retry, rollback, and
  observability;
- operational ownership and recovery path.

### Validation and evidence

- relevant tests/fixtures/static checks/runtime observations;
- claim IDs and strongest applicable evidence basis;
- inspection intensity and independent passes.

### Unknowns and drift

- docs-versus-code mismatches;
- dead, duplicate, conditional, generated, opaque, or inaccessible behavior;
- disagreement IDs, owner questions, and exact deciding evidence.

### Closing examinations versus history

Every full-profile section pass explicitly sets `closure_pass` to a boolean.
Exactly one `closure_pass: true` record per required lane may satisfy closing
intensity, overlap, and unit coverage. It binds the closing snapshot and the
section's exact unit set, meets the selected-profile intensity, and its sealed
report independently disposes every material claim owned by that section
exactly once. Report markers bind the exact claim-ID set and the digest of the
machine `claim_dispositions` array.

A `closure_pass: false` record is preserved historical/discovery custody. It
may remain useful at `I1` or above, but never counts toward current overlap,
required lane coverage, or closure. Do not relabel an older pass as closing
after the fact.

Packets and reports have different temporal roles. A packet is the sealed
pre-analysis assignment: identity, ownership/boundaries, rails, required
examination, and deliverables. It must not contain post-analysis claim
conclusions or dispositions. Those conclusions belong in the independently
sealed report and the pass ledger. This separation prevents the assignment
from leaking the synthesis it is supposed to test.

## Citation and prose rules

Use atomic citations in the form `[ARI-C-0001]`. A citation refers to the claim
record, which in turn points to evidence. Do not cite a file path in prose as a
substitute for a claim; include navigation paths alongside the claim.

Under strict Canon/Deep/Assurance validation:

- Give every material factual paragraph, table row, list item, diagram caption,
  and summary assertion at least one applicable claim citation.
- Put citations immediately after the assertion they support.
- Do not cite one broad claim for multiple unrelated facts.
- Keep declared intent visibly labeled and cite the declaration claim.

State and counterevidence rules complete the prose contract:

- Label inference/conditionality in prose when the claim is `TENTATIVE`,
  `CONDITIONAL`, `UNKNOWN`, `DISPUTED`, or `STALE`.
- Do not omit contrary evidence from the nearest relevant section.
- Do not use a `CORROBORATED` adjective unless the claim ledger passes that
  exact gate.
- Do not quote secret values or sensitive raw output.

Headings, navigation text, table headers, and purely editorial transitions do
not need citations. Validator heuristics cannot prove prose truth; the
coordinator must run an adversarial citation sweep.

## Unknowns, disputes, and negative claims

Give every material unknown/dispute a dedicated entry with:

- disagreement ID and affected claim/edge/section IDs;
- exact question or competing propositions;
- evidence for each side and steps already attempted;

Decision fields state the consequence and path to resolution:

- operational/design consequence;
- whether load-bearing;
- permission, owner answer, artifact, environment, or probe needed to resolve.

Keep owner statements in a separate `Declared intent / attestation` subfield.
Do not silently convert an owner answer into runtime truth.

Write negative claims with a bounded form:

> No matching in-scope implementation was found in universe `ARI-U-...` using
> methods M1/M2 over paths P, subject to exclusions E and dynamic limitations L.

Never write simply `There is no ...` when dynamic/external/opaque behavior could
exist.

## Coverage and status

Copy counts from `coverage.json`; never hand-calculate or self-report them. Show
separate numerators/denominators for:

- disposition;
- examination intensity;
- independent overlap;
- boundary accounting and boundary reconciliation;
- material-claim evidence;

Validation and saturation remain separate dimensions:

- authorized validation scenarios;
- canon citations;
- discovery saturation/challenge yield.

Explain every excluded/blocked class that affects interpretation. Show both
qualified and reconciled boundary counts. A percentage without raw counts and
a universe/profile reference is invalid.

Strict drafts use one `Dimension: numerator/denominator` line for disposition,
examination, overlap, boundary, evidence, validation, citation, saturation, and
freshness. The validator compares every line with machine-computed counts.
On the first validation pass, use provisional values, read the emitted
`coverage.json`, copy its exact counts, and validate again; do not guess the
closing values.

Machine coverage also carries `required` and `applicable` flags. Survey reports
overlap, authorized validation, and saturation as `required=false`,
`applicable=false`, and `0/0`; an optional same-lane gap sweep is recorded
separately and never changes those closure counts.

Status language:

- `DRAFT`: Survey or work still in progress.
- `CURRENT / CLOSED`: all selected-profile gates pass for this snapshot.
- `CURRENT / QUALIFIED`: procedural closure passes with explicit material
  limitations that do not violate a mandatory gate.

Non-closing states distinguish incomplete work from stale custody:

- `PARTIAL`: required coverage/overlap/boundary/evidence/challenge gate fails.
- `STALE`: represented source, environment, or receipt freshness drifted.
- `BLOCKED`: permission, evidence, peer, or operator decision prevents progress.

Do not use `CURRENT / CLOSED` when any load-bearing disagreement is open,
required independent overlap is missing, the closing snapshot drifted, or an
external root remains `OPAQUE_ATTESTED`. A valid opaque-root attestation permits
only `CURRENT / QUALIFIED`; a missing, expired, unbound, or claim-detached
attestation blocks closure.

## Publishing and locking

Author only `CANON.draft.md` in the external run workspace while analysis is in
progress. Do not repeatedly rewrite the subject project's `CANON.md`; that
contaminates the scan and risks presenting unfinished work as current.

Survey is not publishable. A Canon-or-higher result follows this ordered gate:

| Gate | Publication action |
|---:|---|
| 1 | Complete authored ledgers and examiner artifacts, then seal the draft with `ari_run.py ready`. Full-profile closure requires exact `state=status=READY_FOR_VALIDATION`, current scope and snapshot custody, live inventory/universe IDs, matching timestamps, the fixed author assertion and the authored-tree digest. This is a custody-bound handoff to validation. |
| 2 | Validate all ledgers and citations. |
| 3 | Recompute the closing snapshot and inventory. |
| 4 | Run and record the required final zero-yield challenge sweep. |
| 5 | Produce `coverage.json` and `validation.json`. |
| 6 | Hash the exact draft bytes. |
| 7 | Publish through the finalizer with same-directory staging and atomic replacement. |
| 8 | Write `canon.lock.json` with output and draft hashes, run identities, validator result, coverage and ledger hashes, evidence-index hash and publication time. |

Any authored byte change after `ready` breaks the submission seal and requires
another explicit `ari_run.py ready` handoff. `refresh` always returns the run to
`DRAFT`, clears readiness, changes the current snapshot binding, and marks the
analysis stale until affected work is re-authored and resealed.

If the requested canon lives inside the subject project, declare that exact
path as a derived publication output before the closing inventory. The
finalizer excludes only that named output from its post-publication drift
comparison and records the exclusion in the lock. It must reject any output
path already represented by the closing snapshot; a canon publication can
never overwrite source, configuration, evidence, or another inventoried
artifact. Keep `canon.lock.json` in the external run workspace, never inside
the subject project, so sealing the result cannot itself mutate the imaged
universe.

Freeze publication before the first inventory in `scope.json.publication` and
bind the same absolute `intended_output` in `run.json.options`. Record whether
the destination existed, whether `output_replace` was authorized, and whether
the exact path is an in-project derived exclusion. The finalizer accepts only
that frozen path; choosing `--output` later cannot redirect publication.

When the output existed at freeze, copy its exact bytes into the external run
as `DECLARED` navigation with path, size, and SHA-256 custody. Replacement
requires both frozen `output_replace` authorization and an explicit
finalization `--force`; immediately before backup the destination must still
equal the captured prior bytes. A canon absent at freeze is always published
with atomic create-if-absent semantics, even if `--force` is needed to replace
an old external lock.

Bind output and lock parents through stable, no-follow directory descriptors
and verify every physical ancestor identity before and after each visible
mutation. Parent rename/symlink redirection is a hard failure. If publication
fails after one artifact becomes visible, rollback may restore only bytes still
proven to be finalizer-owned. Move uncertain bytes to preservation quarantine;
never overwrite or delete a concurrent owner edit merely to make rollback look
clean.

Atomicity applies to each artifact. The canon and lock do not form a
crash-atomic transaction. Process death between the two atomic publications can leave a new canon
without its matching lock; treat any absent or mismatched lock as incomplete
publication, preserve the visible bytes, and re-enter finalization only after
fresh custody checks. Force replacement also assumes cooperative destination
writers: no portable cross-platform compare-and-swap closes the final
check-to-rename window. Coordinate external writers or qualify that threat;
never describe the pair as transactionally atomic.

Refuse to overwrite an existing canon unless the operator authorized refresh
or replacement. On replacement, preserve the prior canon and any prior lock in
the external run workspace's descriptor-bound `backups/` custody, and record
each exact backup path and SHA-256 in the new lock; never create a persistent
backup sibling inside the imaged subject or silently discard manual content.
Same-directory staging remains necessary for atomic per-artifact publication,
and a rollback quarantine can remain beside a destination only when preserving
an unproven concurrent owner edit requires it.

A post-publication byte change invalidates the lock until explicitly imported,
grounded, revalidated, and resealed.

## Refresh and manual annotations

Treat an existing canon and human edits as navigation or declarations. They do
not supply evidence. Diff them for operator intent, then re-ground affected
statements.

Prefer clearly separated regions:

- ARI-generated, validator-controlled content;
- operator annotations with author/time/provenance;
- unresolved proposals not represented as current facts.

Never let regeneration silently delete operator annotations. Import them into
the new run, label as `DECLARED`, and either ground, dispute, retain as an
annotation, or ask the operator.

For incremental runs, include:

- baseline lock and represented snapshot;
- inventory and methodology delta;
- added, removed, changed, revived, stale, and disputed claims;

Impact and retention fields complete the refresh account:

- sections/edges invalidated through dependency propagation;
- runtime/external receipts expired by TTL;
- unchanged claims retained and why their evidence/applicability stayed valid.

The machine ledger for an incremental run also binds a prior canon lock and
inventory diff by path/SHA-256, uses a baseline snapshot distinct from the
current snapshot, enumerates each claim/section/edge invalidation class, records
retention reasons, and records TTL-expiry review. Dependency propagation is
validator-derived; an authored `dependency_invalidation_complete` value is
never accepted as proof. The validator rejects malformed or cyclic prior and
current claim DAGs, seeds semantic change/removal/dispute plus inventory,
scope/omission/issue, invalid-receipt, and effective-expiry changes, computes
the reverse-transitive closure, and requires the declared
`invalidated_claim_ids`, `invalidated_section_ids`, and
`invalidated_edge_ids` to equal the result exactly. The validator parses those
bytes. The lock must be a structurally complete,
publishable `ari.canon_lock.v1`; its run/profile/topology, validator, times,
canon/coverage/validation, evidence index, universe, publication boundary,
snapshot, inventory, and complete finalizer ledger hash set are load-bearing.
`prior_ledgers` must provide current path/SHA-256 custody for every ledger and
match the lock hashes exactly. The stored baseline snapshot must hash-bind the
stored baseline inventory, and `ari.inventory-diff.v1` must reproduce the
actual baseline-to-closing inventory delta. Hash custody around arbitrary or
schema-minimal bytes is insufficient.

The claim delta is an exhaustive, disjoint two-sided partition. Every prior
claim appears exactly once in removed, changed, stale, disputed, or retained;
every current claim appears exactly once in added, changed, revived, disputed,
or retained. Retained claims require one non-empty retention reason and must be
semantically unchanged; changed claims must have a semantic delta. Bind the
partition basis and `partition_complete=true`. Empty arrays are valid only
when both represented claim universes are actually empty.

Semantic comparison includes the proposition and its `assertion_class`,
`subject_class`, materiality, state/basis/applicability, conditions,
limitations, dependencies, disagreement and subject bindings,
supersession/revival relationships, and terminal semantics. Current-only
claims default to added unless revival is custody-proven from prior incremental
stale/removal history. Prior-only claims default to stale unless all bound paths
were removed or a current superseding claim supplies valid closing-snapshot
negative-search evidence. An invalidated retained claim is permitted only when
its retention reason accompanies fresh current claim/evidence gates and fresh
required `closure_pass: true` examinations for its owning section. Every
affected current section must be reclosed, and every affected current edge must
be reconciled or explicitly discrepant at the closing snapshot.

## Quality gate

Before publishing, challenge the draft as a skeptical maintainer:

- Can a new engineer trace every principal actor-to-side-effect path?
- Can an operator trace build-to-release-to-deploy-to-observe-to-rollback?
- Can a reviewer locate state ownership, trust boundaries, external contracts,
  and failure behavior?
- Can every material statement be followed to current evidence?
- Are configured, reachable, observed, declared, and unknown behaviors distinct?

The remaining questions test visibility and reproducibility:

- Are contradictions and inaccessible surfaces prominent rather than buried?
- Are section boundaries stable contracts with reciprocal handshakes?
- Does the executive summary preserve the caveats of its load-bearing claims?
- Does coverage name exact universes and denominators?
- Can another agent reproduce the scan from the run artifacts without trusting
  the prose?

If any answer is no, keep the canon draft/partial and continue imaging.

## Complete Survey authoring example

This compact example is structurally complete. Real IDs, counts, preliminary
claims, and `Unknown`/`Not applicable` reasons must come from the run.

```json
{
  "profile": "survey",
  "topology": "solo-single",
  "validation_plan": {
    "scenarios": [],
    "results": [],
    "final_zero_yield_challenge_sweep_required": false,
    "challenge_sweep": {
      "required": false,
      "applicable": false,
      "closure_evidence": false,
      "optional_same_lane": true
    }
  }
}
```

Each behavioral section contains exactly one sealed `I1`-or-higher pass, and
all sections use the same lane:

```json
{
  "id": "ARI-P-S001",
  "lane": "anatomy",
  "examiner_id": "survey/examiner",
  "context_id": "survey-context",
  "model_identity": "provider/model",
  "topology": "solo-single",
  "snapshot_id": "ARI-S-example",
  "unit_ids": ["ARI-U-one", "ARI-U-two", "ARI-U-three"],
  "unit_digest": "<sha256-of-compact-sorted-unit-id-array>",
  "intensity": "I1",
  "boundary_checked": true,
  "negative_space_checked": true,
  "sealed_at": "2026-01-01T00:00:00Z",
  "report_path": "reports/ARI-P-S001.md",
  "report_sha256": "<64-lowercase-hex>",
  "packet_path": "packets/ARI-P-S001.md",
  "packet_sha256": "<64-lowercase-hex>"
}
```

A minimal completed `CANON.draft.md` retains all 22 exact headings:

```markdown
# Project Canon

## Canon status

| Field | Value |
|---|---|
| ARI status | `DRAFT` |
| Run ID | `ARI-R-example` |
| Snapshot ID | `ARI-S-example` |
| Profile | `survey` |
| Topology | `solo-single` |
| Discovery universe | `ARI-U-example` |
| Closing freshness | `VERIFY` |

## Scope, permissions, and limitations

Static project files were included; runtime systems remain unknown. [ARI-C-S001]

## Executive system model

The preliminary model identifies one application component. [ARI-C-S001]

## System context and external dependencies

External runtime dependencies are unknown at Survey depth. [ARI-C-S001]

## Repository and component atlas

The final inventory maps all three units to one section. [ARI-C-S001]

## Startup, lifecycle, and execution model

The Survey did not establish startup behavior; a physiology trace remains
required. [ARI-C-S001]

## End-to-end control and data flows

End-to-end flows are unknown at this preliminary depth. [ARI-C-S001]

## Components

The application section owns the three inventoried units. [ARI-C-S001]

## Interfaces, APIs, commands, events, and contracts

No interface was classified in the Survey lane. [ARI-C-S001]

## Data model, persistence, caches, and migrations

Not applicable to evidence available in this Survey. [ARI-C-S001]

## Configuration, environment, feature flags, and secrets flow

This preliminary anatomy pass did not establish configuration behavior.
[ARI-C-S001]

## Identity, authorization, trust, and privilege boundaries

The available Survey evidence does not establish trust behavior. [ARI-C-S001]

## Concurrency, jobs, queues, scheduling, and ordering

Not applicable to evidence available in this Survey. [ARI-C-S001]

## Failure modes, retries, recovery, and resilience

Failure handling requires deeper tracing than this Survey provides.
[ARI-C-S001]

## Build, development, testing, and code generation

Build behavior remains an explicit preliminary unknown. [ARI-C-S001]

## CI, release, deployment, infrastructure, and rollback

No delivery behavior was established at the selected depth. [ARI-C-S001]

## Observability and operations

Operational behavior remains unknown at Survey depth. [ARI-C-S001]

## Dependencies, supply chain, licenses, generated and opaque artifacts

Supply-chain behavior remains outside the evidence established by this pass.
[ARI-C-S001]

## Documentation and implementation contradictions

No contradiction was classified by the single Survey lane. [ARI-C-S001]

## Unknowns, disputes, exclusions, and owner questions

Canon-depth behavior and independent verification remain intentionally unknown. [ARI-C-S001]

## Coverage, overlap, validation, and freshness

Each line is an integer numerator/denominator copied from coverage output. [ARI-C-S001]

| Coverage line |
|---|
| Disposition: 3/3 |
| Examination: 3/3 |
| Overlap: 0/0 |
| Boundary: 0/0 |
| Evidence: 1/1 |
| Validation: 0/0 |
| Citation: 1/1 |
| Saturation: 0/0 |
| Freshness: 2/2 |

## Change report

This first Survey has no prior canon baseline. [ARI-C-S001]
```

The validator may accept the Survey contract while still returning
`status=DRAFT` and `ok=false`; that is the intended non-publishable result.
