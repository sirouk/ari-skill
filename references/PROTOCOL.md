# ARI Imaging Protocol

## Contents

| Stage | Sections |
|---|---|
| Establish authority | [Purpose and guarantee](#purpose-and-guarantee) · [Roles and custody](#roles-and-custody) · [Calibration contract](#calibration-contract) |
| Acquire and divide | [Discovery acquisition](#discovery-acquisition) · [Universe and intensity](#universe-and-inspection-intensity) · [Segmentation](#segmentation-and-ownership) |
| Examine and reconcile | [Canon surface ledger](#canon-surface-ledger) · [Imaging lanes](#independent-imaging-lanes) · [Boundary handshakes](#boundary-handshakes) · [Disagreement](#resonance-and-disagreement) |
| Close or refresh | [Saturation and closure](#saturation-and-closure) · [Incremental refresh](#incremental-refresh) · [Scale and failure](#scale-and-failure-behavior) |

## Purpose and guarantee

Use ARI to create a reproducible image of a declared project state. Bind the
image to a snapshot, a finite versioned discovery universe, explicit methods,
and a claim/evidence graph. Make every limitation inspectable.

The guarantee is procedural and auditable. For the named universe and frozen
snapshot, every discovered unit receives a recorded disposition. The selected
profile, topology and methods determine the required section and boundary
examination. Every material canon claim remains traceable to current evidence,
and every known qualification remains visible.

Do not interpret that as proof that the project is correct, secure, free of
dead code, or semantically exhausted. Dynamic loading, external services,
runtime state, credentials, generated/native artifacts, environment-specific
behavior, and inaccessible systems may limit what can be established.

## Roles and custody

- **Operator**: Set goals, scope, confidentiality boundary, risk tolerance,
  budget, and authorization gates.
- **Coordinator**: Freeze scope, own the run ledger, partition work, prevent
  premature cross-lane leakage, rederive load-bearing receipts, reconcile
  claims, run validation, and publish atomically.
- **Examiner**: Independently inspect an assigned unit or section and seal a
  report with claims, receipts, boundaries, discoveries, and unknowns.
- **Verifier**: Independently reconstruct the same section through the other
  lane and challenge the examiner's packet after both are sealed. This role is
  not required or applicable to Survey.
- **Probe owner**: Run one bounded authorized experiment and produce a receipt.

Do not allow concurrent writers to shared ledgers. Examiners write only their
own packet/report paths. The coordinator ingests reports after hashing them.
Preserve raw reports; a summary must not become the only copy of evidence.

Record agent, model and tool identity as provenance. Those identities grant no
authority. A model's stated confidence is a hypothesis about its analysis.
Evidence and applicability control claim status.

## Calibration contract

Before acquisition, record the following in `scope.json` and `run.json`.

### Subject

- Exactly one canonical absolute filesystem root and the logical project name.
- Requested ref, actual commit/tree, branch, index/worktree state, untracked
  state, nested repositories, worktrees, and submodule refs.
- Whether the subject includes local-only files, ignored files, build outputs,
  deployed state, databases, infrastructure accounts, or external repositories.
- Prior canon/run used as an incremental baseline, if any.

Record every external root separately under `scope.json.root_model`; never add
it to the canonical inventory by implication. Give each one a unique safe ID
and stable locator. Select `OPAQUE_ATTESTED` only with a current, expiring,
locator-bound attestation plus reciprocal material claim dependencies and
explicit limitations. Select `SEPARATELY_IMAGED` only after importing the exact
`ari.inventory.v1` bytes at `external-roots/<id>/inventory.json` and binding its
hash, represented root, inventory ID, universe ID, and mandatory `captured_at`.
Treat that image only as inventory-as-of: its capture expires under the frozen
external TTL, and closure requires a current reciprocal capture attestation
that binds the exact image bytes/IDs/root/time plus a material
`EXTERNAL_STATE`/`EXTERNAL_ACTOR` claim with exact `external_root_ids`,
`external_root_as_of`, surfaces, evidence backreferences, and a shared explicit
as-of limitation. A valid external image always qualifies the canon; it never
proves live state or runtime behavior. See
[EVIDENCE.md](EVIDENCE.md#root-model-and-external-custody) for the executable
field contract.

### Discovery policy

- Treatment of generated, vendored, binary, encrypted, compressed, symlinked,
  large, unreadable, and external content.
- Default exclusions and operator exclusions, each with a reason and terminal
  disposition. Never hide an exclusion in an ignore pattern alone.
- Materiality rules for claims and boundaries.
- Evidence freshness/TTL rules for runtime, deployment, external, and human
  attestation receipts.

### Action policy

Record separate authorization for:

- static reads and metadata hashing;
- VCS inspection;
- local build/test execution;
- repository or package-manager scripts;

Actions that reach outside static project custody need separate gates:

- dependency installation and network access;
- containers, emulators, services, databases, and migrations;
- credentials, live cloud/production inspection, and external model sharing;
- final output replacement.

An authorization for reading source is not authorization to execute it. An
authorization for a local test is not authorization for production inspection.

### Confidentiality policy

Classify evidence storage and peer destinations. Do not send proprietary source
or receipts to external peers without permission. Never copy `.env` values,
tokens, private keys, cookies, credentials, customer data, or secret-bearing
command output. Redact values before hashing the redacted artifact and record
that the receipt is redacted.

### Freeze

Capture an opening snapshot with:

- repository commit/tree and dirty-state digest when VCS exists;
- stable inventory digest and per-file hashes for in-scope regular files;
- submodule/nested-repository identifiers;

Record tool and dependency identity in the same snapshot:

- lockfile and manifest hashes;
- ARI payload/version hash;
- relevant tool versions and redacted environment descriptors.

When the snapshot records a Git HEAD, closing validation must read the current
local HEAD directly with a non-shell, read-only Git invocation. A
capture-time `current_git_head` field is not a closing receipt; an allow-empty
commit or ref-only change is still snapshot drift even when file bytes match.

Exclude the external run workspace from the subject. If policy forces state
inside the root, record and exclude it before the opening snapshot.

## Discovery acquisition

Use orthogonal acquisition methods because no single inventory exposes all
behavior. Record each method and command alongside its result.

### Filesystem and VCS

Reconcile:

- filesystem entries;
- tracked, staged, unstaged, untracked, and ignored paths;
- symlinks without following cycles or escaping scope;
- submodules, nested repositories, sparse checkout, and worktrees;
- generated, vendor, cache, binary, archive, encrypted, and unreadable roots.

Record a terminal disposition for omitted roots. Do not descend an enormous
vendor tree merely to improve a percentage; define and expose the excluded
universe honestly.

### Build and dependency surfaces

Find language manifests, lockfiles, compilers/interpreters, build graphs, task
runners, scripts, code generators, native bindings, package workspaces,
dependency overrides, patches, registries, license metadata, and supply-chain
verification.

### Runtime and interface surfaces

Find startup/shutdown hooks, application and worker entry points, commands,
routes, RPC/GraphQL schemas, message topics, queues, schedules, plugins,
reflection, dynamic imports, registries, feature switches, filesystem/network
effects, subprocesses, callbacks, webhooks, UI navigation, and externally
consumed contracts.

### State and operations surfaces

Find schemas, models, migrations, object stores, caches, search indexes,
temporary state, configuration reads, secret references, identity/privilege
boundaries, retries, idempotency, recovery, logs, metrics, traces, alerts,
runbooks, CI, release, deploy, infrastructure, rollback, backup, and restore.

### Validation and intent surfaces

Find tests, fixtures, mocks, snapshots, examples, benchmarks, lint/type rules,
docs, ADRs, changelogs, comments, tickets exported into the repository, and
owner notes. Keep observed behavior separate from declared intent.

Every acquisition lane emits new units and edges into universe version `U(n+1)`.
Keep each lane's independent discovery set so later saturation claims are
auditable.

## Universe and inspection intensity

Assign every discovered item a stable ID and kind. Units may represent:

- artifact or artifact group;
- runtime component/process;
- interface or contract;
- state store/model;

Cross-cutting and external units use the remaining kinds:

- build, validation, delivery, or operational surface;
- execution, data, configuration, trust, or deployment edge;
- external/opaque dependency;
- validation scenario.

Give every unit exactly one terminal accounting outcome: either one primary
section owner, which places it in the examination denominator, or one reasoned
terminal non-examined disposition such as:

- `inventory-only`;
- `excluded`;
- `generated`;
- `vendored`;
- `binary`;

Unavailable or external content remains explicit:

- `opaque`;
- `unreadable`;
- `external`;
- `not-applicable`.

The `ownership` map and the owning section's unit list must name each other
reciprocally. Every terminal non-examined disposition requires an exact frozen
policy selector that applies to the item's path/kind/status, an exact
scope-field/value rule applicable to the item, or claim/evidence custody bound
to the same unit and explicitly supporting the exact state and reason. An
action-policy flag authorizes the action. It does not prove the disposition. Excluded
and inaccessible units remain visible, qualify the result, and cannot inflate
or shrink examination coverage.

Record intensity independently:

- `I0 DISCOVERED`: inventoried but not semantically read.
- `I1 CLASSIFIED`: read enough to classify purpose and ownership.
- `I2 TRACED`: semantics, reachability, inputs/outputs, state, side effects,
  failure, and boundaries traced.
- `I3 OBSERVED`: exercised or directly observed under a captured environment.

Profiles set a fail-closed minimum for every section in validator schema v1.
Canon requires anatomy and physiology at `I2`. Deep adds an independent
contrast/negative-space lane at `I2` and closes all authorized dynamic
scenarios. Assurance requires all three independent lanes at `I3` with
cross-model-cross-method topology. Incremental inherits an explicitly bound
prior/target grade and otherwise uses Canon gates. Never mark an unauthorized
scenario `I3`.

Survey requires one sealed pass at `I1` or higher for every behavioral section
in the final universe. Select anatomy or physiology once for the run and use
that lane consistently. Do not require or report independent verifier overlap.

Authorized validation coverage is derived only from unique records, never
from self-reported integers. Each `validation_plan.scenarios[]` object binds a
unique `ARI-SC-*` ID, authorization, snapshot, section/unit subset, bounded
purpose, and frozen action classes. A matching `results[]` object counts only
when terminal and backed by current execution evidence that binds the exact
scenario, section, unit coverage, and action classes. A receipt cannot complete
two unrelated scenarios. Deep cannot close with an empty plan while dynamic
validation is authorized; Assurance always requires completed scenarios whose
observed unit union covers every section unit. `I3` is derived from this
custody, never from a pass label.

## Segmentation and ownership

Build graphs before dividing work. Use stable behavioral contracts as seams.
Avoid making one section per directory when runtime responsibility crosses
directories, and avoid one giant section when independent contracts exist.

Use the strongest capable reasoning model and highest justified effort
available within the operator's cost, privacy, and host constraints for
material examinations. Scale the number of examiners only while the
coordinator can preserve packet scope, raw receipts, and graph-wide context;
record actual model/context identities instead of implying unavailable effort.

Each unit has exactly one primary section. Cross-cutting sections own their own
claims and reference component artifacts instead of double-counting them.
Shared libraries receive a primary section; consumers document their usage and
assumptions.

Each section packet must include:

- section/unit identifiers and exact owned paths/surfaces;
- intended intensity and materiality;
- known neighbors and open boundary hypotheses;
- allowed/forbidden actions and sensitive-data rules;

Delivery and custody fields complete the packet:

- required output schemas and report path;
- snapshot and inventory fingerprints;
- examiner identity, pass method, and independence topology.

Both packet and report machine markers bind run, profile, topology, universe,
inventory, snapshot, section, pass, lane, examiner, context, model, exact
assigned unit IDs, and a validator-derived digest of that sorted ID list. Each
required lane must cover its section unit set exactly once. Challenge artifacts
use `ARI-ALL` and bind the entire final universe. Examiner reports live only in
`reports/`; runtime/redacted artifacts live only in `evidence/` so one file
cannot occupy both evidentiary roles.

Keep the packet temporally pre-analytic. It may state the assignment, known
boundaries, authority rails, required methods, and deliverables, but it must not
contain the post-analysis claim conclusions or dispositions it is meant to
elicit. Put proposed claims, counterevidence, and the exact disposition of
every section material claim in the sealed report. For a closing pass, bind
that report conclusion set through `ARI-CLAIM-IDS` and the
`ARI-CLAIM-DISPOSITION-DIGEST` marker.

Every full-profile pass declares `closure_pass` explicitly. Exactly one
`closure_pass: true` pass in each profile-required lane may count toward
closing intensity, independent overlap, and exact unit coverage. A
`closure_pass: false` pass remains immutable historical/discovery custody and
may use the historical `I1` floor, but it never counts toward current closure.
Do not promote a historical pass by changing its label; rerun and reseal a
current-snapshot closing examination.

Require the examiner to sweep beyond owned paths until a stable consumer or
producer contract is reached. Stop at a real behavioral boundary. A folder edge
alone cannot end the trace. Return newly discovered ownership conflicts to the
coordinator.

## Canon surface ledger

For full profiles, treat the 22 required `CANON.draft.md` headings as a machine
ledger as well as a prose outline. `sections.json.canon_surfaces` contains
exactly one record for every validator-defined `ARI-SURF-*` ID and exact
heading. Give each record one disposition: `SUPPORTED`, `NOT_APPLICABLE`,
`UNKNOWN`, `DISPUTED`, or the narrowly allowed `VALIDATOR_DERIVED`.

`SUPPORTED`/`NOT_APPLICABLE` surfaces list their exact material claim IDs;
`UNKNOWN`/`DISPUTED` surfaces list their exact unresolved disagreement IDs.
Every referenced claim or disagreement reciprocally names that chapter in its
non-empty `surface_ids`, and the prose chapter cites exactly the IDs in its
surface record. `NOT_APPLICABLE` additionally requires a reason and current
bounded `negative_search` evidence. A copied citation or a self-labeled
disposition cannot manufacture surface coverage.

Reserve `VALIDATOR_DERIVED` for Canon status, Scope, Coverage, and Change
report, with no semantic claim/disagreement references. The Scope record and
chapter are deterministic custody: bind the exact `scope.json` SHA-256 and
validator-derived scope-summary digest, then render the canonical root,
include/exclude and omission policies, allowed/denied actions,
confidentiality, external roots, materiality/stop policy, and explicit
limitations exactly. Do not paraphrase that chapter. On a first nonincremental
run, the validator-derived Change report is exactly `No prior canon baseline`;
incremental change prose is supported by its derived delta.

Generate those values with the public, deterministic derivation command rather
than recreating validator logic by hand:

```sh
python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" derive \
  --run "$ARI_RUN" \
  --output /absolute/private/ari/authoring-scaffold.json

python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" derive \
  --run "$ARI_RUN" \
  --format scope-markdown
```

The `ari.authoring-scaffold.v1` JSON exposes all 22 exact surface IDs/headings,
the exact Scope body and both Scope hashes, plus the first-run Change body when
applicable. Copy `canon_surfaces` into `sections.json`, then replace every
`AUTHOR_REQUIRED` sentinel with an evidence-backed machine disposition and
reciprocal IDs. `AUTHOR_REQUIRED` is deliberately invalid for closure. The
command mutates neither run nor subject; `--output` must name an external file,
refuses replacement unless `--force` is explicit, and stdout is always
available. The scaffold is a deterministic authoring aid, never project
evidence.

## Independent imaging lanes

### Anatomy pass

Begin from artifacts and trace outward. Establish:

- actual responsibility and reachability;
- symbols, entry points, callers/callees, imports and dynamic loading;
- inputs, outputs, state, side effects, invariants, and failure behavior;

Complete the anatomy pass with configuration and verification:

- configuration, flags, environment, versions, generated code, and dependencies;
- inbound/outbound edges and the next stable contracts;
- tests, dead/duplicate paths, and implementation/documentation drift.

### Physiology pass

Begin from actors and observable flows and trace inward. Establish:

- lifecycle from bootstrap through shutdown;
- end-to-end request, event, job, CLI, UI, and data flows;
- persistence, caching, concurrency, ordering, retry, idempotency, and recovery;

Complete the physiology pass across trust and release behavior:

- trust/privilege transitions and external contracts;
- build-to-release-to-deploy-to-operate path;
- configured variants and environment-conditioned behavior.

### Contrast pass

Target blind spots and counterexamples:

- routes/commands/jobs declared but unreachable, and reachable paths absent from
  docs or tests;
- multiple producers/consumers with incompatible contracts;
- fallback, error, timeout, cancellation, partial-failure, and rollback paths;
- code generation, reflection, plugin loading, native/binary/opaque components;

Configuration and trust probes complete the contrast pass:

- unused flags, stale config, shadow implementations, dead migrations, and
  deployment drift;
- privilege escalation, trust-boundary ambiguity, secret flow, and supply-chain
  overrides;
- bounded negative searches and what would evade them.

Seal each lane's report and hash before cross-pollination. The second lane may
share the opening inventory but must independently inspect source and discover
omissions. If the same agent repeats both lanes, isolate work packets and label
the topology `solo-repeat`.

Survey is the deliberate single-lane exception: use topology `solo-single`,
record exactly one sealed anatomy-or-physiology pass per behavioral section,
and do not create a verifier pass. A Survey same-lane gap sweep may discover
omissions, but it remains part of the original lane. It cannot establish
independent overlap.

## Boundary handshakes

Give every edge one ID, one type, one source, and one destination. Analyze it
from both endpoints.

The source examiner traces forward until it establishes the destination's
stable contract. The destination examiner reverse-traces until it establishes
the producer's stable contract. Reconcile at least:

- trigger and reachability conditions;
- schema/types/encoding/versioning;
- authentication, authorization, identity, and trust;
- timing, concurrency, ordering, retries, deduplication, and idempotency;

State and failure fields complete the handshake:

- side effects, state ownership, transactions, and consistency;
- error, timeout, cancellation, partial-failure, and recovery behavior;
- monitoring and operational ownership.

Close an edge only when both endpoints agree with receipts, or link it to an
explicit disagreement/unknown. For an external endpoint, both its claim and
evidence records bind that exact `EXTERNAL:*` ID, and the evidence is a
represented-side attestation artifact or live observation; a project-side
controlled runtime receipt cannot impersonate the remote endpoint. Internal
section/unit binding is derived from claim ownership and evidence related to a
unit owned by that endpoint. A copied `endpoint_ids` label cannot establish the
binding. If no
stable contract can be drawn, repartition the sections or keep the edge
disputed.

## Resonance and disagreement

After reports are sealed, merge the union of discoveries before comparing
conclusions. New units change the universe denominator and must be examined by
all required lanes.

Cross-pollinate receipt-bound claims. For each material delta, ask the receiving
lane to `accept`, `dispute`, `narrow`, or `replace`, and require its own reason
and evidence. Do not average confidence scores or vote.

Classify disagreement:

- snapshot/version mismatch;
- factual implementation disagreement;
- reachability/environment disagreement;

Classify policy and interpretation disputes separately:

- scope/taxonomy disagreement;
- interpretation disagreement;
- materiality/risk disagreement.

Resolve in this order:

| Order | Resolution action |
|---:|---|
| 1 | Normalize the snapshot and definitions. Align the build, flags and environment. |
| 2 | Compare exact receipts and derivation chains. |
| 3 | Re-read source independently. |
| 4 | Seek orthogonal static evidence. |
| 5 | Run the smallest controlled authorized probe. |
| 6 | Inspect an applicable live environment when authorized. |
| 7 | Ask an owner and record the response as intent or attestation. |
| 8 | If still unresolved, preserve both claims and their consequences. State the evidence required to decide. |

Treat disputes about entry points, external contracts, persisted data, trust,
release/deploy, destructive behavior, or summary invariants as load-bearing
unless proven otherwise.

## Saturation and closure

Track discovery yield per resonance cycle, but treat the table as a rendered
view of validator-derived receipt data:

```text
cycle | universe_before | new_units | new_edges | universe_after | methods
```

For Canon and above, run a final challenge packet that asks an independent lane
to find omitted units/edges, challenge all exclusions, inspect dynamic/negative
space, and test the weakest load-bearing claims. Method names, `new_units`,
`new_edges`, discovery arrays, and a `zero_yield` flag are not proof. Every
sweep cites unique `method_evidence_ids`; every cited current
`ari.evidence.v1` receipt points back with the exact `challenge_id`, names the
same examiner and snapshot, and seals a canonical `ari.challenge-method.v1`
artifact. That artifact binds the sweep's input/resulting universe and
inventory IDs plus exact input unit/edge sets and digests. Its receipt must be
captured no later than `sealed_at`, remain valid under the frozen TTL policy,
and hold the contract artifact reciprocally under `evidence/`.

The required structured `inventory_rescan` command binds the challenge ID,
input universe/inventory IDs, and unit/edge digests in `argv`; its contract
records canonical observed unit/edge arrays, their digests, and
`scan_errors=[]`. The validator derives discoveries by set difference. The
final sweep also requires a separate `negative_space_search` method backed by
a fully valid hardened `negative_search` receipt for that exact input universe.
Zero matches are derived from the sealed invocation and result artifacts.
Prose cannot establish that result.
Both method kinds need distinct validator-derived custody. The challenge report
lists the exact sorted IDs in `ARI-METHOD-EVIDENCE-IDS`; the pre-examination
packet does not claim the later results. Any optional authored counters, arrays,
or `methods` list must exactly mirror the derived values or validation fails.
A receipt-derived zero-yield result supports saturation only under these exact
methods and recorded limitations. Survey sets challenge
`required=false`, `applicable=false`, and `closure_evidence=false`; an optional
same-lane gap sweep may improve the draft but never satisfies closure or
saturation evidence.

Do not rewrite a sealed historical challenge to pretend it knew what it later
discovered. Each sweep records exact `unit_ids`/`edge_ids` and digests for its
then-current input, input/resulting universe and inventory IDs, and at least one
structured `inventory_rescan` receipt. Receipt-derived discoveries must be
absent from that input, present in the closing ledgers, and incorporated into
the derived result sets. Those sets and resulting IDs become the next sweep's
exact inputs. A zero-yield sweep cannot invent a revision; a discovery sweep
must advance the universe and, for new units, the inventory. Historical
reports bind their actual input and cite their method receipts. Only the final
zero-yield sweep binds the exact closing unit and edge ledgers, universe, and
inventory, and it must include both required method kinds.

Closing validation re-enumerates the entire frozen include/exclude universe;
hashing only paths already named in `snapshot.files` cannot establish absence
of added files. Snapshot file rows and hash-bearing inventory rows must match
in both directions, and `run.json` binds the exact current snapshot digest.
Before invoking that validator, the author must run `ari_run.py ready`. The
transition verifies scope/snapshot custody plus live freshness and records the
exact full-profile lifecycle `state=status=READY_FOR_VALIDATION`. Its readiness
object binds current scope and snapshot hashes, snapshot ID, live inventory and
universe IDs, one matching RFC3339 `ready_at`/`verified_at`, the fixed author
assertion, and the digest plus file count of the exact authored submission
tree. This marker seals the submission. It provides no closure evidence.

Any authored ledger, draft, packet, report, or evidence-receipt byte change
afterward breaks the submission seal; rerun `ari_run.py ready` rather than
editing readiness fields. `refresh` always reopens the run as `DRAFT`, clears
the readiness object and timestamps, advances the snapshot binding, and marks
analysis stale. Even a byte-clean new snapshot ID requires affected work to be
rechecked and an explicit new author handoff.

Survey never closes and always returns `DRAFT`. For Canon and above, do not
close until:

- every current unit has exactly one primary owner or one reasoned terminal
  non-examined disposition;
- required intensity and independent overlap are complete;
- every edge is reconciled or explicitly qualified;
- every material claim meets its evidence gate;

Reference and freshness gates complete closure:

- every contradiction and unknown is dispositioned;
- every claim/evidence/edge/canon reference resolves;
- opening and closing snapshots match;
- the final challenge sweep yields no new in-scope items.

Budget exhaustion, tool failure, peer loss, or context limits produce `PARTIAL`
or `BLOCKED`, never forced convergence.

## Incremental refresh

Start from a validated lock and dependency index. Re-inventory before trusting
any prior claim. Incremental work is a new examination over a smaller proven
impact set. A retained label cannot carry conclusions into the new snapshot.

1. Diff sources, config, manifests, lockfiles, generators, generated output,
   submodules, nested repos, inventory methods, ARI version, and time-sensitive
   observations.
2. Build the prior and current claim dependency DAGs from the custody-bound
   ledgers. Reject contradictory dependency arrays, duplicate or dangling
   references, self-dependencies, and every direct or indirect cycle.
3. Seed invalidation from semantic claim change, prior-claim disappearance,
   and prior/current disputes; from every added, changed, or removed inventory
   path; from scope, omission, and inventory-issue change; and from every
   invalid or effectively expired current receipt. An added path also
   invalidates claims supported by negative-search evidence. A nonterminal
   material path that cannot be mapped through unit ownership, claim units,
   source receipts, or inline evidence references is an incomplete result.
4. Compute reverse-transitive closure over the union of the prior and current
   dependency DAGs. Derive impacted sections from claim and inventory
   ownership, then derive impacted edges from claim references and either
   endpoint. Never accept an authored propagation-complete assertion in place
   of this calculation.
5. Rescan changed units and impacted neighbors through the required independent
   lanes.
6. Run global rediscovery when roots, manifests, build/codegen, entry points,
   ignore policy, registries, dynamic loading, taxonomy, or ARI methodology
   changed.
7. Emit added, removed, changed, revived, disputed, unresolved, and stale claim
   sets.

Claim semantics are structural. A prose comparison alone cannot establish
equivalence. The semantics include
the statement, `assertion_class`, `subject_class`, materiality, state, evidence
basis, applicability, conditions, limitations, claim dependencies,
disagreement binding, endpoint/item/surface/external-root binding,
supersession/revival relationships, and terminal semantics. Snapshot and
receipt identifiers do not by themselves make the same proposition a changed
claim; receipt validity, effective expiry, and represented inventory changes
remain independent invalidation seeds.

The machine delta's `invalidated_claim_ids`, `invalidated_section_ids`, and
`invalidated_edge_ids` are exact validator-derived sets: neither omissions nor
speculative extras are accepted. A `dependency_invalidation_complete` field,
when present, is only author-workflow telemetry and is ignored as proof.
Affected current sections must have fresh `closure_pass: true` records at the
closing snapshot in every profile-required lane, covering exactly the owned
unit set at the required intensity. Affected current edges must bind that
snapshot and be reconciled or carry an explicit discrepancy.

Machine closure additionally requires a hash-bound prior canon lock and
inventory diff, a baseline snapshot distinct from the current snapshot,
retention reasons, exact claim/section/edge invalidations, independently
derived reverse-dependency propagation, and runtime/external TTL review.

Parse and validate those bound artifacts semantically: the prior artifact must
be an `ari.canon_lock.v1` in a publishable current state that hash-binds the
baseline snapshot and inventory, and the diff must be an
`ari.inventory-diff.v1` whose baseline/current endpoints and recomputed content
match the stored inventories. An arbitrary hash-bound file is not a baseline or
an inventory diff.

The claim partition is exhaustive and disjoint on each side. Every prior claim
appears exactly once in removed, changed, stale, disputed, or retained; every
current claim appears exactly once in added, changed, revived, disputed, or
retained. Shared semantic changes are exactly `changed` unless currently
disputed. A current-only claim is `added` unless its `revival_of_claim_id`
resolves to custody-bound stale/removal history from the prior incremental run.
A prior-only claim is `stale` unless removal is machine-proven because every
bound path was removed, or a current superseding claim carries valid
closing-snapshot negative-search evidence. Naming, comments, or absence from
the new ledger never prove removal.

Invalidation and the claim partition answer different questions, so an
invalidated claim may be retained only with its required non-empty retention
reason and a fresh successful current claim gate, reciprocal current-snapshot
evidence, and freshly closed owning section. Otherwise retention is rejected.

Never use old `CANON.md` as evidence. Imported manual notes remain declarations
until re-grounded. Never silently combine receipts from different snapshots.

## Scale and failure behavior

Partition recursively by graph cohesion and context limits. Use hierarchy
`coordinator -> domain lead -> section owner -> bounded probe`. Require every
level to preserve IDs and raw report paths.

Do not fan out into more agents than the coordinator can reconcile. Prefer
small packets with explicit boundaries over broad summaries. For tiny projects,
still preserve the two independent methods even if one examiner owns several
sections.

On analyzer crash, timeout, malformed output, permission failure, unreadable
input, mid-scan mutation, or missing tool:

- preserve the error receipt;
- mark affected units/claims incomplete or unknown;
- do not silently retry with broader permissions;
- continue independent work that remains valid;
- fail the relevant closure gate.

Treat local hashes as tamper-evident custody. They cannot authenticate evidence
against a fully privileged same-host adversary. Raise assurance with an out-of-process witness
or signature only when the operator's threat model warrants it.
