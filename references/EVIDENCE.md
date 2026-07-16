# ARI Evidence and Ledger Contract

## Contents

1. [Epistemic model](#epistemic-model)
2. [Artifact set](#artifact-set)
3. [Identity and schema rules](#identity-and-schema-rules)
4. [Root model and external custody](#root-model-and-external-custody)
5. [Claim contract](#claim-contract)
6. [Evidence receipt contract](#evidence-receipt-contract)
7. [Sections and passes](#sections-and-passes)
8. [Edges and handshakes](#edges-and-handshakes)
9. [Disagreements and unknowns](#disagreements-and-unknowns)
10. [Coverage contract](#coverage-contract)
11. [Freshness and dependency invalidation](#freshness-and-dependency-invalidation)
12. [Validation invariants](#validation-invariants)

## Epistemic model

Keep four dimensions separate: evidence basis, resolution state, applicability,
and freshness. Do not encode them as one false-precision confidence score.

### Evidence basis

- `DECLARED`: docs, comments, names, examples, tickets, owner statements.
- `STATIC_DIRECT`: exact source, config, schema, manifest, or artifact receipt.
- `STATIC_DERIVED`: a listed multi-hop derivation from direct receipts.

Observed and attested bases carry different custody:

- `OBSERVED_CONTROLLED`: captured behavior in an authorized controlled run.
- `OBSERVED_LIVE`: captured behavior in an authorized applicable environment.
- `EXTERNAL_ATTESTED`: an upstream or human assertion that ARI cannot directly
  observe.

### Resolution state

- `CORROBORATED`: current admissible evidence plus independent examination;
  no unresolved material counterevidence.
- `SUPPORTED`: current admissible evidence from one examination or method.
- `TENTATIVE`: plausible inference with an incomplete derivation or uncertain
  applicability.

Unresolved or expired states remain explicit:

- `UNKNOWN`: evidence absent, inaccessible, or insufficient.
- `DISPUTED`: credible current evidence supports incompatible claims.
- `STALE`: the evidence no longer matches snapshot or freshness policy.

### Applicability

- `EXACT`: receipt applies to the represented artifact/build/environment.
- `CONDITIONAL`: applies only under listed flags, inputs, versions, or state.
- `UNCERTAIN`: applicability cannot be established.

### Confidence vector

Record, do not average:

- evidence strength;
- examiner independence;
- method diversity;

The remaining axes preserve context that an average would erase:

- applicability;
- freshness;
- counterevidence severity.

A human `high/medium/low` summary may be derived. The vector remains
authoritative. A summary cannot exceed its weakest load-bearing claim.

## Artifact set

Keep one secure run directory outside the subject by default:

```text
run.json                 ari.run.v1
scope.json               ari.scope.v1
snapshot.json            ari.snapshot.v1
inventory.json           ari.inventory.v1
sections.json            ari.sections.v1
edges.jsonl              one ari.edge.v1 object per line
claims.jsonl             one ari.claim.v1 object per line
disagreements.jsonl      one ari.disagreement.v1 object per line
evidence/                 ari.evidence.v1 receipts and redacted artifacts
packets/                  immutable examiner work packets
reports/                  sealed examiner reports
CANON.draft.md            unpublished reconstruction
coverage.json             ari.coverage.v1 validator output
validation.json           ari.validation.v1 exact validation findings
canon.lock.json           ari.canon_lock.v1 after successful publication
```

Use JSON with UTF-8, sorted keys where tools write it, and a trailing newline.
Use JSONL only for append/merge-oriented ledgers. A malformed non-empty JSONL
line is a hard error; never skip it.

Artifact roles are disjoint. Examiner and challenge reports are physical,
no-follow regular files under `reports/`; packets are under `packets/`; command,
trace, attestation, and redacted artifacts are under `evidence/`. A single file
cannot satisfy two roles merely because both records repeat its hash. Symlinked
or special-file custody anywhere in the run is invalid.

## Identity and schema rules

Use stable IDs that remain unchanged during a run:

- run: `ARI-R-...`;
- universe: `ARI-U-...`;
- snapshot: `ARI-S-...`;
- unit: `ARI-U-NNNN`;

Semantic ledgers use these object IDs:

- section: `ARI-SEC-NNN`;
- edge: `ARI-E-NNNN`;
- claim: `ARI-C-NNNN`;
- evidence: `ARI-V-NNNN`;

Review custody uses two additional IDs:

- disagreement: `ARI-D-NNNN`;
- pass: `ARI-P-NNNN`.

Do not reuse an ID for a different object. Record supersession explicitly.
Version the universe when units, edges, inclusion policy, or taxonomy change.

Every top-level JSON object includes a supported exact `schema` value. Reject
unknown major schemas rather than guessing. Treat paths as root-relative POSIX
paths in ledgers; keep the absolute root only in scope/snapshot metadata.

## Root model and external custody

`scope.json.root_model` is mandatory. Set `canonical_root_count` to the exact
JSON integer `1`, bind `canonical_filesystem_root` to the same absolute physical
root as the snapshot, and make `external_roots` an array. External roots never
join or enlarge the canonical filesystem inventory. Give every represented
external root one unique safe `id`, one non-empty `locator`, and exactly one of
these representations.

### Opaque attested root

Use `representation: "OPAQUE_ATTESTED"` only when direct imaging is outside the
authority boundary. Supply at least one current `ari.evidence.v1` attestation
whose structured binding is exact:

```json
{
  "kind": "attestation",
  "represented_external_root": {
    "id": "billing",
    "locator": "https://billing.example.invalid"
  },
  "expires_at": "2026-12-31T23:59:59Z"
}
```

The receipt must also satisfy the ordinary attestation contract: snapshot,
issuer, represented intent, direct-evidence unavailability, examiner,
applicability, conditions, limitations, claim backreferences, and a hash-bound
artifact under `evidence/`. Use `ttl_seconds` anchored to `captured_at` instead
of `expires_at` when appropriate. An unbounded, expired, invalid, uncertain, or
locator-mismatched receipt is not current external-root custody.

Every opaque root must have at least one reciprocal dependent claim. Put its ID
in the claim's non-empty `external_root_ids`; cite one of the root's current
attestation receipts in `evidence_ids`; make the receipt link back through
`claim_ids`; mark the claim explicitly material; and preserve a non-empty
attestation limitation. A valid opaque root makes the canon
`CURRENT / QUALIFIED`; it can never close as unqualified merely because the
owner statement sounds confident.

### Separately imaged root

Use `representation: "SEPARATELY_IMAGED"` (`IMAGED` is accepted as a schema
alias) only for an imported `ari.inventory.v1`. Store its exact bytes at
`external-roots/<id>/inventory.json` and record:

```json
{
  "id": "worker",
  "locator": "/absolute/represented/worker",
  "representation": "SEPARATELY_IMAGED",
  "inventory_id": "ARI-INV-...",
  "universe_id": "ARI-U-...",
  "custody": {
    "path": "external-roots/worker/inventory.json",
    "sha256": "..."
  }
}
```

The validator requires that exact path and hash, parses the imported schema,
matches the record's locator/inventory/universe fields to the imported object,
rejects an imported root that aliases the canonical root, and independently
recomputes both imported identities from semantic inventory content. Changing
the image and merely refreshing its outer hash therefore cannot preserve stale
or forged inventory IDs.

An image records inventory at one capture time. It never proves live or current
runtime behavior. The imported inventory's `captured_at` is mandatory
RFC3339-with-timezone data and expires under the frozen
`scope.json.analysis_policy.ttl.external_receipt_seconds` maximum. Bind the
capture with a current `attestation` receipt whose ordinary TTL cannot exceed
that same maximum and whose structured custody is exact:

```json
{
  "kind": "attestation",
  "captured_at": "2026-07-16T12:00:00Z",
  "represented_external_root": {
    "id": "worker",
    "locator": "/absolute/represented/worker"
  },
  "captured_external_inventory": {
    "path": "external-roots/worker/inventory.json",
    "sha256": "<exact imported bytes>",
    "inventory_id": "ARI-INV-...",
    "universe_id": "ARI-U-...",
    "root": "/absolute/represented/worker",
    "captured_at": "2026-07-16T12:00:00Z"
  },
  "limitations": [
    "External filesystem inventory is represented only as of 2026-07-16T12:00:00Z; it is not evidence of live/current state or runtime behavior."
  ]
}
```

The receipt's `captured_at` and all six capture fields must exactly match the
imported bytes and frozen root record. This separate reciprocal custody is why
editing `captured_at` alone cannot renew an old image.

Every imaged root also needs a current reciprocal material claim. The claim
must name the root exactly in `external_root_ids`, map it to the exact capture
time in `external_root_as_of`, cite the capture receipt while the receipt links
back, carry non-empty exact `surface_ids`, classify the assertion as
`EXTERNAL_STATE` of an `EXTERNAL_ACTOR`, and preserve a shared limitation that
contains both `as of` and the exact capture timestamp. Even a valid image forces
`CURRENT / QUALIFIED`; acquiring a new image is the way to advance its as-of
boundary.

## Claim contract

Each `ari.claim.v1` line must carry at least:

```json
{
  "schema": "ari.claim.v1",
  "id": "ARI-C-0001",
  "section_id": "ARI-SEC-001",
  "statement": "Bounded, atomic factual statement",
  "assertion_class": "STRUCTURE",
  "subject_class": "PROJECT",
  "material": true,
  "basis": ["STATIC_DIRECT"],
  "state": "SUPPORTED",
  "applicability": "EXACT",
  "evidence_ids": ["ARI-V-0001"],
  "depends_on_claims": [],
  "counterevidence_checked": true,
  "examiner_ids": ["lane-a/examiner-1"],
  "conditions": [],
  "limitations": [],
  "surface_ids": ["ARI-SURF-repository-and-component-atlas"],
  "disagreement_id": null,
  "snapshot_id": "ARI-S-..."
}
```

Requirements:

- Keep one falsifiable proposition per material claim.
- Give every claim exactly one supported assertion class and subject class.
- Give every claim one or more exact `ARI-SURF-*` IDs for the canon chapters
  where its semantics apply. Copying a citation into another chapter does not
  make it applicable there.
- Bound absence statements with searched universe and methods.

Evidence-state requirements follow:

- Keep intent claims distinct from implementation/behavior claims.
- List the complete derivation for `STATIC_DERIVED`.
- Require at least one current admissible receipt for `SUPPORTED`.
- Canon-grade material claims use `evidence_ids`; inline path/hash evidence is
  provisional Survey data and cannot close a canon.
- `TENTATIVE` material claims require current evidence plus an explicit
  condition or limitation; evidence-free hypotheses remain incomplete.

Independent closure adds these checks:

- Require independent examination and no unresolved counterevidence for
  `CORROBORATED`.
- For `CORROBORATED`, require two validator-derived method families that are
  each semantically admissible for the assertion class. Static evidence cannot
  masquerade as a second runtime method, and runtime or negative-search output
  cannot masquerade as a second structure method.
- Do not treat two citations to the same artifact as method diversity.

Unknown and aging claims retain explicit custody:

- Link `UNKNOWN` and `DISPUTED` material claims to a disagreement record.
- Mark a claim `STALE` before reusing it when dependencies, applicability,
  evidence hash, snapshot, or TTL changes.
- Cite every material claim in `CANON.draft.md` with its literal ID in brackets,
  for example `[ARI-C-0001]`.

Never upgrade a claim merely because two agents agree. Never downgrade or
delete counterevidence during synthesis; supersede it with a receipt-backed
resolution.

The validator derives method family and custody identity from receipt kind,
source path/hash, execution subject/argv, and artifact hashes. Free-form
`method` or `independence_key` labels cannot turn duplicate evidence into
diversity.

The validator also derives the admissible `basis` set from the cited receipt
kinds. A claim must not relabel source as declared intent, controlled output as
live observation, or duplicate static receipts as a derivation. Claim
applicability may be narrower than its evidence, never broader: an `EXACT`
claim cannot rest on `CONDITIONAL` or `UNCERTAIN` evidence, and every receipt
condition and limitation must remain visible on the claim.

The assertion/subject matrix is closed and mandatory:

- `STRUCTURE` + `PROJECT` requires `STATIC_DIRECT`.
- `IMPLEMENTATION_BEHAVIOR` + `PROJECT` requires direct static, controlled, or
  live evidence; a declaration or attestation cannot prove implementation.
- `RUNTIME_BEHAVIOR` requires `OBSERVED_CONTROLLED` or `OBSERVED_LIVE`.

Absence and externally sourced assertions use separate rules:

- `ABSENCE` requires `STATIC_DERIVED` from a current structured
  `negative_search` receipt.
- `EXTERNAL_STATE` uses subject `EXTERNAL_ACTOR`, binds an `EXTERNAL:*`
  endpoint or represented external root, and requires `OBSERVED_LIVE` or
  `EXTERNAL_ATTESTED`. Attestation-only external state is always qualified.
- `DECLARED_INTENT` uses subject `OWNER_INTENT` or `EXTERNAL_ACTOR` and only
  `DECLARED`/`EXTERNAL_ATTESTED` evidence. A material intent-only claim is
  qualified.

The only subject classes are `PROJECT`, `OPERATING_ENVIRONMENT`,
`EXTERNAL_ACTOR`, and `OWNER_INTENT`. External attestation cannot be the sole
basis for a structure, implementation, runtime, or absence assertion.

## Evidence receipt contract

Store each receipt as an `ari.evidence.v1` JSON file. Keep potentially large or
sensitive output in a separate redacted artifact and bind it by hash.

Time-sensitive runtime/live and attestation receipts are bounded by frozen
`scope.analysis_policy.ttl.runtime_receipt_seconds` or
`external_receipt_seconds`. An explicit `ttl_seconds`/`expires_at` cannot exceed
that maximum or contradict each other; when both are absent the frozen maximum
is the effective TTL. Future-dated, expired, malformed, or overlong receipts
are inadmissible.

Common fields:

```json
{
  "schema": "ari.evidence.v1",
  "id": "ARI-V-0001",
  "claim_ids": ["ARI-C-0001"],
  "snapshot_id": "ARI-S-...",
  "kind": "source",
  "examiner_id": "lane-a/examiner-1",
  "captured_at": "RFC3339 UTC",
  "independence_key": "source:src/main.py:sha256",
  "applicability": "EXACT",
  "conditions": [],
  "limitations": [],
  "sensitive": false,
  "redacted": false
}
```

### Source/config/schema receipt

Add:

- root-relative path;
- file SHA-256 from the frozen inventory;
- symbol and line locator when meaningful;
- optional normalized excerpt hash, never a secret value;
- whether the artifact is generated, vendored, binary, or opaque.

Line numbers are navigation hints. The file hash is the freshness binding.
Re-derive load-bearing source receipts at validation.

### Command/test/runtime receipt

Add:

- argv as a JSON array, never only an ambiguous shell string;
- canonical absolute working directory inside the frozen project root;
- allowlisted/redacted environment names and relevant versions;
- start/end time, timeout, exit/signal, and executor identity;

Output and execution context require their own custody:

- stdout/stderr artifact paths and SHA-256 values;
- fixture/input/build/container/deployment identity;
- side effects and cleanup result;
- whether the result is controlled or live;

Freshness and authorization complete the receipt:

- TTL/freshness policy when time-sensitive.
- `action_classes` naming every exercised authorization class and an
  `authorization_basis` containing the corresponding exact
  `scope.action_policy.<class>=true` bindings; every class must be `true` in
  frozen `scope.action_policy`;
- a redacted `environment` object, `executor_identity`, `subject_identity`,
  explicit `side_effects`, and `cleanup_result`.

`subject_identity` is an object whose `snapshot_id` equals the closing
snapshot. `side_effects` is an array and `cleanup_result` is a non-empty string.
Every stdout/stderr/trace/redacted artifact must resolve physically beneath the
run's `evidence/` directory; a report, packet, ledger, or arbitrary hash-bound
run file cannot masquerade as command output.

When a receipt completes an authorized scenario, it also binds one exact
`scenario_id`, that scenario's `section_id`, its covered `unit_ids`, and the
same action-class set. Completing receipts must collectively cover the exact
scenario unit set. A receipt bound to another scenario, section, unit set, or
authorization cannot be reused as proof merely because its command succeeded.

Example custody fields:

```json
{
  "action_classes": ["build_test"],
  "authorization_basis": "scope.action_policy.build_test=true",
  "started_at": "RFC3339 UTC",
  "ended_at": "RFC3339 UTC",
  "timeout_seconds": 120,
  "exit_code": 0,
  "environment": {"runtime": "redacted/version-only"},
  "executor_identity": "lane-b/runner-1",
  "subject_identity": {"snapshot_id": "ARI-S-...", "build": "..."},
  "execution_scope": "controlled",
  "side_effects": [],
  "cleanup_result": "not_required"
}
```

Do not execute a command because it appears in a receipt. Validators only read
and hash receipts/artifacts.

### Documentation/attestation receipt

Record exact source/hash/locator, author/issuer when known, date, represented
intent, and why direct evidence is unavailable. These receipts cannot by
themselves establish current implementation or runtime state.

### Negative-search receipt

`negative_search` requires a structured execution receipt. Prose that merely
says “we searched” establishes no custody. The receipt satisfies the complete
command/runtime contract above and also records:

```json
{
  "kind": "negative_search",
  "query": "bounded semantic question",
  "patterns": ["literal-or-regex-1", "literal-or-regex-2"],
  "searched_universe_id": "ARI-U-...",
  "searched_paths": ["every", "inventory", "path"],
  "searched_paths_sha256": "<SHA-256 of compact ordered path-array JSON>",
  "excluded_paths": ["exact", "scope.exclude_globs", "order"],
  "case_sensitive": true,
  "encoding": "UTF-8 plus binary-name scan",
  "tool": {
    "name": "bounded-search-runner",
    "version": "...",
    "no_match_exit_codes": [0]
  },
  "search_errors": [],
  "evasion_limits": ["computed names", "encrypted payloads"],
  "result": "NO_MATCHES",
  "matches": [],
  "exit_classification": "NO_MATCH",
  "path_binding": {
    "mode": "artifact",
    "artifact": {"path": "evidence/ARI-V-....paths.json", "sha256": "..."},
    "argv_path_index": 10,
    "argv_sha256_index": 12
  },
  "pattern_binding": {"mode": "argv", "argv_indices": [14, 16]},
  "contract_binding": {"argv_path_index": 2, "argv_sha256_index": 4},
  "result_binding": {"argv_path_index": 22},
  "argv_template": [
    "bounded-search-runner",
    "--ari-invocation",
    "evidence/ARI-V-....invocation.json",
    "--ari-invocation-sha256",
    "{{ARI_NEGATIVE_SEARCH_INVOCATION_SHA256}}",
    "... exact remaining semantic arguments ..."
  ],
  "invocation_contract": {"schema": "ari.negative-search-invocation.v1"},
  "invocation_contract_sha256": "...",
  "invocation_contract_artifact": {
    "path": "evidence/ARI-V-....invocation.json",
    "sha256": "..."
  },
  "stdout": {"path": "evidence/ARI-V-....result.json", "sha256": "..."}
}
```

`searched_paths` is the exact closing inventory universe; `excluded_paths` is
the frozen exclusion array. The canonical `ari.negative-search-paths.v1`
artifact repeats the universe, ordered full path list/digest, and exclusions;
both its path and hash are exact `argv` elements. Every pattern is either an
exact indexed `argv` value or appears in a canonical
`ari.negative-search-patterns.v1` artifact whose path and hash are likewise
argv-bound.

The canonical `ari.negative-search-invocation.v1` artifact is a pre-execution
contract. It repeats tool/version and permitted no-match exit codes, the argv
template, all semantic search fields and bindings, expected no-match semantics,
and result-artifact path. Its template contains exactly one digest placeholder;
actual `argv` must be the exact template with that placeholder replaced by the
contract hash, so the runner receives the contract, full path custody, patterns,
query, universe, case/encoding policy, and output location. `tool.name` equals
the executable basename.

The `stdout` reference is not free-form prose. It is canonical
`ari.negative-search-result.v1` JSON that links the invocation-contract digest,
universe/path digest, actual allowed exit code/classification, `NO_MATCHES`,
empty matches, and empty errors. Every evasion limit is repeated in
`limitations`. State only that this exact invocation found no match in this
exact universe. These hashes expose accidental substitution; they do not defeat
a fully privileged same-host fabricator, which requires an independent witness
or signature outside ARI's local custody model.

## Sections and passes

`sections.json` uses schema `ari.sections.v1` and contains the current universe
ID, section list, and disposition rules. Each section records:

- stable ID/title/kind;
- owned unit IDs and path rules;
- materiality and required intensity;

The remaining fields bind boundaries and examination:

- inbound/outbound edge IDs;
- status and examiner passes;
- report paths and report SHA-256 values.

### Semantic canon-surface ledger

For Canon and above, `sections.json.canon_surfaces` contains exactly one record
for each of the 22 level-two headings in `assets/CANON.template.md`. The static
`ARI-SURFACE-ID` comments in that template are the exact IDs. Claims and
disagreements carry non-empty, unique `surface_ids` arrays, and each chapter
may cite only IDs declared in its own surface record.

Use one of these dispositions:

```json
{"surface_id":"ARI-SURF-repository-and-component-atlas","heading":"Repository and component atlas","state":"SUPPORTED","claim_ids":["ARI-C-0001"],"disagreement_ids":[]}
{"surface_id":"ARI-SURF-ci-release-deployment-infrastructure-and-rollback","heading":"CI, release, deployment, infrastructure, and rollback","state":"NOT_APPLICABLE","reason":"Bounded negative search found no such mechanism","claim_ids":["ARI-C-0002"],"disagreement_ids":[]}
{"surface_id":"ARI-SURF-system-context-and-external-dependencies","heading":"System context and external dependencies","state":"UNKNOWN","reason":"Remote contract is outside authorized custody","claim_ids":[],"disagreement_ids":["ARI-D-0001"]}
```

`SUPPORTED` requires current material claims. `NOT_APPLICABLE` additionally
requires a current structured negative-search receipt and reason. `UNKNOWN` or
`DISPUTED` requires a reason plus current unresolved disagreements. If such a
surface also lists claims, each is current/material, surface-reciprocal, cited
there, and a competing side of one of those disagreements. Claim and
disagreement references are reciprocal with `surface_ids`, appear in that
chapter's prose, and no undeclared semantic citation may appear there.

Only Canon status, scope, coverage, and change report may use
`VALIDATOR_DERIVED`, with no claim/disagreement IDs. Scope additionally binds
the exact `scope.json` hash, validator summary hash, and generated prose. Change
report may be validator-derived only for the exact first-run text
`No prior canon baseline`.

### Independent examination passes

Each sealed pass records:

```json
{
  "id": "ARI-P-0001",
  "lane": "anatomy",
  "examiner_id": "lane-a/examiner-1",
  "context_id": "sealed-context-fingerprint",
  "model_identity": "provider/model-or-agent-build",
  "method_family": "static-structure-trace",
  "topology": "cross-model",
  "independence": "independent-context",
  "closure_pass": true,
  "report_path": "reports/ARI-P-0001.md",
  "report_sha256": "...",
  "packet_path": "packets/ARI-P-0001.md",
  "packet_sha256": "...",
  "snapshot_id": "ARI-S-...",
  "unit_ids": ["ARI-U-..."],
  "unit_digest": "sha256(compact JSON of sorted unique unit_ids)",
  "claim_dispositions": [
    {
      "claim_id": "ARI-C-0001",
      "state": "ACCEPTED",
      "evidence_ids": ["ARI-V-0001"],
      "disagreement_ids": []
    }
  ],
  "claim_disposition_digest": "sha256(canonical normalized dispositions)",
  "intensity": "I2",
  "boundary_checked": true,
  "negative_space_checked": true,
  "sealed_at": "RFC3339 UTC"
}
```

Canon requires sealed anatomy and physiology passes at `I2` or higher for
every applicable section. Deep adds a distinct contrast/negative-space lane at
`I2` or higher and closes every authorized dynamic scenario. Assurance
requires anatomy, physiology, and contrast lanes at `I3`, topology
`cross-model-cross-method`, distinct examiner/context/model identities, and
distinct method families across all three lanes. Incremental inherits an
explicitly bound target or baseline grade and otherwise defaults to the Canon
gate; the word `incremental` never weakens inspection.

Examiners must be distinct for an independent overlap gate. Whenever the
selected topology is `cross-model-cross-method`, every required lane records a
non-empty `method_family` and those families are mutually distinct; topology
labels cannot substitute for method provenance.
`solo-repeat` may retain both methods but does not pass independent overlap.
Packets and reports must carry the machine markers from the supplied templates,
contain no placeholders, and bind schema, pass, run, snapshot, profile,
topology, universe, inventory, section, examiner, context, model, lane, exact
assigned unit IDs, and the validator-derived unit-list digest. Each required
lane must cover its section's unit set exactly once; splitting, duplicating,
dropping, or relabeling unit assignments cannot shrink the examination
denominator. Challenge packets/reports use section `ARI-ALL` and bind every
unit in the final universe. All artifact bytes remain hash-identical to their
ledger receipts.

For each required lane, exactly one `closure_pass: true` independently
disposes every material claim owned by that section exactly once. `ACCEPTED`
requires a current non-unknown claim and reciprocal current evidence authored
by that pass's examiner. `DISPUTED` requires the claim itself to be
`UNKNOWN`/`DISPUTED`, the exact singleton unresolved `disagreement_id`, and the
claim plus every pass-cited receipt to be competing sides of that disagreement.
Disposition disagreement/evidence arrays are unique. The examiner must appear
in the claim's `examiner_ids` in either case.

Normalize each disposition to sorted keys
`claim_id, disagreement_ids, evidence_ids, state`, sort records by `claim_id`,
serialize compact ASCII JSON, and SHA-256 those bytes. The closure report—not
the pre-examination packet—carries `ARI-CLAIM-IDS` and
`ARI-CLAIM-DISPOSITION-DIGEST` markers matching that normalized result. A
preserved historical discovery pass declares `closure_pass: false`, may use
I1, and never counts toward closing overlap; it cannot be relabeled as another
closing pass.

Challenge yield is receipt-derived, never self-attested. Each sweep lists
unique `method_evidence_ids`; each valid current receipt reciprocates the exact
`challenge_id`, examiner, and snapshot and seals a canonical
`ari.challenge-method.v1` artifact under `evidence/`. The contract binds
input/resulting universe and inventory IDs, canonical input unit/edge arrays,
and their digests. An `inventory_rescan` command additionally seals observed
unit/edge arrays and `scan_errors=[]`; the validator computes discoveries by
set difference. Final closure also requires a separate hardened
`negative_search` receipt represented as `negative_space_search`. The final
report carries `ARI-METHOD-EVIDENCE-IDS`; authored method labels, zero flags,
counts, and discovery arrays are only checked mirrors and cannot create proof.

Historical challenge artifacts bind their exact then-current input universe,
inventory, units, and edges. Receipt-derived discoveries must be absent from
that input, present in the final ledgers, and integrated into the derived
result before the next sweep. Result sets and
`resulting_universe_id`/`resulting_inventory_id` chain into the next sweep's
inputs. Only the final receipt-derived zero-yield challenge binds the complete
closing unit/edge ledgers and requires both method kinds; mutating older sealed
history is a custody violation.

Survey instead requires exactly one sealed pass at intensity `I1` or higher per
behavioral section. Choose anatomy or physiology once for the run, use it for
every section, and bind each pass to topology `solo-single` when the default is
used. `independence` and a verifier pass are not required. An optional
same-lane gap sweep is a discovery aid only and cannot be counted as overlap,
saturation, or closure evidence.

Every inventory entry must have exactly one terminal accounting outcome:
either one primary owner whose section remains in the examination denominator,
or one reasoned terminal non-examined disposition. The `ownership` map and the
owning section's `item_ids` must reciprocally name the same unit and owner;
removing a unit from either representation is an error and cannot reduce the
denominator. Zero owners without a lawful disposition is an orphan; multiple
primary owners are a double-ownership error.

Terminal dispositions use a bounded state (`BINARY`, `DUPLICATE`, `EXCLUDED`,
`GENERATED`, `INACCESSIBLE`, `INVENTORY_ONLY`, `OPAQUE`, `OUT_OF_SCOPE`,
`SYMLINK`, or `VENDORED`), a reason, and a policy/scope or claim/evidence
basis. A free-form status plus reason cannot erase a unit from the examination
denominator. Action authorization only says whether an attempted observation
was permitted; it never proves that the exact unit had the asserted terminal
state. Any valid non-examined terminal unit is an explicit canon qualification,
not silent `CURRENT_CLOSED` coverage.

Every `policy_id` identifies a frozen `scope.omission_policies` entry whose
selector kind actually matches that exact item's path/kind/status. Every
scope/action reference uses an exact `scope.<field>=<JSON value>` binding and
must apply to that item. Every claim/evidence ID identifies a
current valid record explicitly related to the same unit by unit/path/subject
custody and carry `terminal_disposition_support` with the exact unit ID, state,
and reason. Field existence, a real but unrelated policy, an action permission,
or an unrelated receipt is not authority. A terminally dispositioned unit
cannot simultaneously provide source evidence for a material canon claim.

## Edges and handshakes

Each `ari.edge.v1` line records:

- ID, type, source section/unit, destination section/unit/external actor;
- trigger/conditions and contract summary;
- producer claim/evidence IDs;
- consumer claim/evidence IDs;

Reconciliation fields close the record:

- producer and consumer reconciliation states;
- applicability and snapshot;
- final state: `RECONCILED`, `UNKNOWN`, `DISPUTED`, or `STALE`;
- disagreement ID for non-reconciled material edges.

Require both endpoint receipts for `RECONCILED`. A single examiner cannot close
both sides merely by restating the same source. External edges may use an
explicit `EXTERNAL` endpoint and remain conditional/unknown when the remote
contract cannot be observed.
An external edge may be `RECONCILED` only when its claim names the exact
`EXTERNAL:*` actor and its endpoint evidence is either an attestation artifact
from that represented side or a live observation. A controlled project-side
runtime receipt plus a copied endpoint label cannot impersonate the remote
actor. Otherwise its state remains `UNKNOWN` or `DISPUTED` with a linked
disagreement. Every internal endpoint identifies a current section or
inventory unit. Its claim binding is derived from `section_id` or explicit
unit custody, and its evidence identifies a unit owned by that endpoint. The
edge ID must appear in the source section's outputs and destination
section's inputs. `UNCERTAIN` applicability is an explicit qualification, never
silent closure.

## Disagreements and unknowns

Each `ari.disagreement.v1` line records:

- ID, kind, materiality/load-bearing flag, summary;
- competing claim and evidence IDs;
- one or more exact `surface_ids` for every affected canon chapter;
- exact normalized question;
- attempted resolution steps;

Resolution fields preserve the decision path:

- state: `OPEN`, `RESOLVED`, `ACCEPTED_QUALIFICATION`, or `BLOCKED`;
- resolution/superseding IDs when resolved;
- evidence or permission required to decide;
- owner-facing question and consequences.

Do not delete resolved disagreement history. A load-bearing `OPEN` or `BLOCKED`
record prevents `CURRENT / CLOSED`. A fully disclosed non-blocking
`ACCEPTED_QUALIFICATION` may permit `CURRENT / QUALIFIED`.

## Coverage contract

Emit separate integer numerators and denominators in `ari.coverage.v1`:

- **disposition**: units with exactly one lawful terminal accounting outcome
  (one primary owner or one reasoned terminal non-examined disposition) / all
  units in the final universe;
- **examination**: units at required intensity / applicable units;
- **overlap**: units/sections with required independent sealed passes / units
  or sections requiring overlap;
- **boundary**: reconciled or explicitly qualified discovered edges /
  discovered edges, plus a separate reconciled-only count;

Claim and validation dimensions are reported separately:

- **evidence**: material claims meeting their state gate / material claims;
- **validation**: unique authorized scenarios with one terminal, evidence-bound
  result / unique authorized scenario records;
- **citation**: material claims cited in canon / material canon claims;
- **saturation**: final challenge discoveries integrated / discoveries yielded,
  plus zero-yield boolean and methods.

Every coverage dimension records boolean `required` and `applicable` flags.
For Survey, overlap, authorized validation, and saturation are not applicable:
each must report `required=false`, `applicable=false`, and honest `0/0` counts.
Do not turn an inapplicable zero denominator into completion. If a Survey
same-lane gap sweep is recorded, preserve its observations separately from the
closure numerator and denominator.

Always print raw counts next to any percentage. Define zero denominators
explicitly; never silently convert them to 100%. Do not combine dimensions into
one score.

Validation counts are never accepted as asserted integers. `validation_plan`
contains `scenarios` and `results` arrays. Every authorized scenario has a
unique `ARI-SC-*` ID, closing snapshot, section/unit assignment, bounded
purpose, and action classes permitted by frozen scope. Every completed result
binds the same snapshot and cites current execution evidence. Duplicate IDs,
strings standing in for records, and path/hash-free results do not count.
Deep requires at least one such completed scenario whenever frozen scope
authorizes a dynamic validation class. Assurance always requires one or more,
and the union of their evidence-bound unit IDs must equal every section unit;
an `intensity: I3` string is never observation evidence by itself.

## Freshness and dependency invalidation

Bind source receipts to file hashes and all receipts to a snapshot. Maintain
reverse dependencies from evidence to claims, claims to claims, claims to
sections, and edges to both endpoints.

Invalidate when:

- a referenced artifact/hash changes or disappears;
- a supporting claim changes;
- an edge endpoint or contract changes;
- applicability conditions change;

Time and methodology changes also invalidate custody:

- a time-sensitive TTL expires;
- the inventory/discovery method changes in a way that affects absence claims;
- the ARI schema/methodology changes incompatibly.

Revalidation may retain an unaffected static claim only when evidence hashes,
dependencies, applicability, and schema remain identical. Runtime/deployment
claims may expire with no source change.

## Validation invariants

Fail closed on any of these:

- unsupported/unknown schema or malformed JSONL;
- snapshot/root mismatch or opening/closing drift;
- a live local Git HEAD that differs from the snapshot-bound HEAD, even when
  the worktree bytes and tree are otherwise identical;
- inventory error hidden as omission;

Fail on accounting or authority defects:

- orphan/double-owned unit or missing disposition reason;
- non-reciprocal ownership or an attempted examination-denominator shrink;
- unresolved terminal-disposition authority or material evidence sourced from
  a terminally dispositioned unit;
- missing/changed report, receipt, or redacted artifact;

Fail on semantic-reference defects:

- duplicate ID or dangling claim/evidence/edge/section/disagreement reference;
- state stronger than its evidence/independence/applicability permits;
- material canon prose without resolvable claim IDs under strict validation;
- edge marked reconciled without both endpoint handshakes;

Fail on closure or publication defects:

- external edge marked reconciled without endpoint-bound claim/evidence
  custody;
- concealed load-bearing disagreement;
- coverage numerator exceeding denominator or self-reported closure inconsistent
  with underlying ledgers;
- final canon bytes differing from `canon.lock.json`.

Warnings may lower status but must never be discarded. Preserve a machine
validation report with exact codes and affected IDs.
