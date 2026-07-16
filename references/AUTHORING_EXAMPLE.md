# ARI machine-ledger authoring example

This is a field-complete authoring map for an ARI v1 run. It is not evidence
about a real project. Replace every illustrative ID, path, timestamp, hash, and
statement with values derived from the frozen run. Never copy a placeholder
into a closure candidate.

## Contents

| Stage | Sections |
|---|---|
| Establish custody | [Freeze the run](#freeze-the-run) · [Author in dependency order](#author-in-dependency-order) · [Examiner identity](#examiner-packet-and-report-identity) |
| Author ledgers | [Evidence receipts](#evidence-receipts) · [Claims](#claims) · [Edges](#edges) · [Disagreements](#disagreements-and-qualifications) |
| Close coverage | [Sections and passes](#sections-and-independent-passes) · [Validation scenarios](#authorized-validation-scenarios) · [Challenge sweep](#challenge-sweep) |
| Publish or refresh | [Incremental refresh](#incremental-refresh) · [Terminal briefing](#render-the-terminal-human-briefing) · [Seal and validate](#seal-and-validate) |

## Freeze the run

Declare policy before discovery. First run the installed skill's update
preflight outside both the subject and run directory. Resolve the skill root
from the currently loaded `SKILL.md`; create the receipt's parent as a private
`0700` directory before this example:

```sh
ARI_SKILL_ROOT=/absolute/path/to/installed/ari
ARI_UPDATE_RECEIPT=/absolute/private/ari/update-preflight.json
"$ARI_SKILL_ROOT/install.sh" status \
  --dest "$ARI_SKILL_ROOT" \
  --source https://github.com/sirouk/ari-skill.git \
  --ref main \
  --receipt "$ARI_UPDATE_RECEIPT"
```

If an update is available, apply it, reload the skill instructions in a fresh
agent turn/context, choose a new absent receipt path, and run
`status --receipt` again. The closing receipt must
say `up_to_date`, bind the exact installed payload, and remain within its
freshness window. `ari_run.py` stays offline and imports that receipt; it never
self-attests update status. The commands below show the no-update decision;
after a real update/reload, substitute
`--update-decision auto_updated_reloaded_before_run`.

```sh
python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" start \
  --root /absolute/project \
  --profile canon \
  --topology cross-model-cross-method \
  --output /absolute/project/CANON.md \
  --materiality-policy "Behavior, trust, data, deployment, and operator-decision surfaces are material" \
  --budget-minutes 240 \
  --stop-policy "Stop only at evidence-defined closure or a recorded authority boundary" \
  --runtime-ttl-seconds 86400 \
  --external-ttl-seconds 604800 \
  --confidentiality-boundary "local private workspace" \
  --external-sharing-boundary "no project content leaves the local boundary" \
  --environment runtime="container image digest sha256:..." \
  --tool-descriptor python="CPython 3.x.y" \
  --external-root billing="opaque service; owner attestation required" \
  --allow-action build_test \
  --update-receipt "$ARI_UPDATE_RECEIPT" \
  --update-source https://github.com/sirouk/ari-skill.git \
  --update-ref main \
  --update-decision continue_without_update
```

The start command prints the private run directory; bind that exact path as
`ARI_RUN`. Before authoring the surface ledger, generate the deterministic
authoring scaffold outside the subject and run:

```sh
ARI_RUN=/absolute/private/path/printed/by/start
python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" derive \
  --run "$ARI_RUN" \
  --output /absolute/private/ari/authoring-scaffold.json

python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" derive \
  --run "$ARI_RUN" \
  --format scope-markdown
```

The stable `ari.authoring-scaffold.v1` output supplies all 22 exact
`canon_surfaces` IDs/headings, the exact Scope record and chapter body, the
Scope file/summary hashes, and the exact first-run Change body. Copy those
values into `sections.json` and `CANON.draft.md`; do not paraphrase the Scope
body. Replace every `AUTHOR_REQUIRED` sentinel with the applicable evidence-
backed disposition and reciprocal claim/disagreement IDs. The sentinel is
intentionally rejected by validation. `derive` does not edit run or subject,
and its output is an authoring aid rather than evidence.

`scope.json` is the frozen authority boundary. `inventory.json` has exactly one
canonical filesystem root. `root_model.external_roots` are either
`OPAQUE_ATTESTED` or `SEPARATELY_IMAGED`; they never silently expand the
canonical root. The validator requires the exact JSON integer
`canonical_root_count: 1` and unique external-root IDs.

For an opaque root, author an expiring `attestation` receipt with
`represented_external_root: {"id": "billing", "locator": "..."}`. A material
claim must reciprocally cite that receipt, name `billing` in
`external_root_ids`, and carry the attestation limitation. This honestly makes
the canon `CURRENT / QUALIFIED`. For an imaged root, use
`--external-root-image worker=/path/to/inventory.json`; ARI imports the exact
bytes to `external-roots/worker/inventory.json`, and closure checks the path,
hash, schema, root, inventory ID, universe ID, and internally recomputed image
identities. The imported `captured_at` expires under the frozen external TTL;
it establishes inventory at its capture time. It does not establish current
runtime behavior. Add a current `attestation`
receipt with `captured_external_inventory` binding those exact bytes, IDs,
root, and capture time. A reciprocal material claim must be
`EXTERNAL_STATE`/`EXTERNAL_ACTOR`, name `worker` in `external_root_ids`, bind its
exact time in `external_root_as_of`, cite that receipt from a real canon
surface, and repeat the receipt's explicit `as of <captured_at>` limitation.
Declare `CURRENT / QUALIFIED`, even when every binding validates. See
[EVIDENCE.md](EVIDENCE.md#root-model-and-external-custody) for the complete
records.

If the declared output already exists, its exact bytes are
copied into private run custody as `DECLARED` navigation. Those bytes cannot
support a claim and replacement still requires `output_replace` authorization
plus the finalizer's force confirmation.

## Author in dependency order

Use this order so every reference resolves when validation runs:

| Order | Authoring action |
|---:|---|
| 1 | Repartition `sections.json` by behavioral responsibility. Assign each inventory item once or give it a policy-resolved terminal disposition. |
| 2 | Create independent packet/report pairs and complete their examinations. |
| 3 | Write evidence artifacts followed by their `ari.evidence.v1` receipts. |
| 4 | Write atomic claims and edge records. Add disagreement records where findings conflict. |
| 5 | Reconcile both endpoints of each internal edge. |
| 6 | Record authorized scenario results and the challenge history. |
| 7 | Synthesize `CANON.draft.md` from the ledgers. Cite material claim IDs and every open or accepted disagreement ID. |
| 8 | Render the terminal human briefing from those settled ledgers. |
| 9 | Refresh and validate. Correct any defect, validate again and then finalize. |

JSONL means one complete JSON object per line. Do not wrap a ledger in an
array. Compute each SHA-256 from exact file bytes. A remembered command output
cannot establish the digest.

## Examiner packet and report identity

Every packet and report begins with this full marker set. `UNIT-IDS` is compact
JSON for the sorted unique assigned IDs. `UNIT-DIGEST` is SHA-256 of those exact
UTF-8 bytes. A challenge artifact uses section `ARI-ALL` and every final-universe
unit.

```text
<!-- ARI-REPORT-SCHEMA: ari.report.v1 -->
<!-- ARI-PASS-ID: ARI-P-0001 -->
<!-- ARI-RUN-ID: ARI-R-example -->
<!-- ARI-SNAPSHOT-ID: ARI-S-example -->
<!-- ARI-PROFILE: canon -->
<!-- ARI-TOPOLOGY: cross-model-cross-method -->
<!-- ARI-UNIVERSE-ID: ARI-U-example -->
<!-- ARI-INVENTORY-ID: ARI-INV-example -->
<!-- ARI-SECTION-ID: ARI-SEC-application -->
<!-- ARI-EXAMINER-ID: lane-a/examiner-1 -->
<!-- ARI-CONTEXT-ID: context-anatomy-1 -->
<!-- ARI-MODEL-IDENTITY: model-a-version -->
<!-- ARI-LANE: anatomy -->
<!-- ARI-UNIT-IDS: ["ARI-U-one","ARI-U-two"] -->
<!-- ARI-UNIT-DIGEST: <sha256-of-compact-unit-id-array> -->
<!-- ARI-CLAIM-IDS: ["ARI-C-0001","ARI-C-0002"] -->
<!-- ARI-CLAIM-DISPOSITION-DIGEST: <sha256-of-normalized-dispositions> -->
```

The last two markers belong to a closure report only. They bind the sorted
section material-claim set and the final independent conclusions; omit them
from the pre-examination packet. For Survey or historical non-closure reports,
use `[]` plus the digest of an empty normalized disposition array when starting
from the supplied report template. Every body heading must contain substantive,
section-specific content. A heading-only or placeholder-padded artifact is not
a sealed examination.

## Evidence receipts

A static source receipt binds exact snapshot bytes. `conditions` and
`limitations` are arrays even when empty.

```json
{
  "schema": "ari.evidence.v1",
  "id": "ARI-V-0001",
  "claim_ids": ["ARI-C-0001"],
  "snapshot_id": "ARI-S-example",
  "kind": "source",
  "examiner_id": "lane-a/examiner-1",
  "captured_at": "2026-07-16T12:00:00Z",
  "independence_key": "static:src/app.py",
  "applicability": "EXACT",
  "conditions": [],
  "limitations": [],
  "sensitive": false,
  "redacted": false,
  "path": "src/app.py",
  "sha256": "<snapshot-file-sha256>",
  "generated": false,
  "vendored": false,
  "binary": false,
  "opaque": false
}
```

An execution receipt additionally proves the invocation, authority, subject,
timing, termination, side effects, cleanup, and captured artifacts. Environment
values are descriptors or hashes; never store secret values.

```json
{
  "schema": "ari.evidence.v1",
  "id": "ARI-V-0002",
  "scenario_id": "ARI-SC-0001",
  "section_id": "ARI-SEC-application",
  "unit_ids": ["ARI-U-one"],
  "claim_ids": ["ARI-C-0001"],
  "snapshot_id": "ARI-S-example",
  "kind": "runtime",
  "examiner_id": "lane-b/examiner-2",
  "captured_at": "2026-07-16T12:00:03Z",
  "independence_key": "runtime:answer:controlled",
  "applicability": "EXACT",
  "conditions": ["fixture database was empty"],
  "limitations": ["does not represent production latency"],
  "sensitive": false,
  "redacted": true,
  "argv": ["python3", "-m", "pytest", "tests/test_answer.py", "-q"],
  "cwd": "/absolute/project",
  "started_at": "2026-07-16T12:00:01Z",
  "ended_at": "2026-07-16T12:00:02Z",
  "exit_code": 0,
  "timeout_seconds": 60,
  "environment": {"python": "3.x.y", "secrets": "redacted-not-recorded"},
  "executor_identity": "lane-b/controlled-runner",
  "subject_identity": {
    "snapshot_id": "ARI-S-example",
    "root": "/absolute/project",
    "entrypoint": "tests/test_answer.py"
  },
  "execution_scope": "controlled",
  "side_effects": ["temporary test cache under authorized workspace"],
  "cleanup_result": "temporary test cache removed",
  "action_classes": ["build_test"],
  "authorization_basis": "scope.action_policy.build_test=true",
  "ttl_seconds": 86400,
  "stdout": {
    "path": "evidence/ARI-V-0002.stdout.txt",
    "sha256": "<exact-artifact-sha256>"
  }
}
```

A negative claim uses a complete execution receipt plus an exact search
contract; a sentence saying “searched the repository” is not custody:

```json
{
  "schema": "ari.evidence.v1",
  "id": "ARI-V-0003",
  "claim_ids": ["ARI-C-0002"],
  "snapshot_id": "ARI-S-example",
  "kind": "negative_search",
  "examiner_id": "lane-a/examiner-1",
  "captured_at": "2026-07-16T12:00:06Z",
  "independence_key": "negative-search:complete-inventory",
  "applicability": "EXACT",
  "conditions": ["complete frozen inventory universe"],
  "limitations": ["computed names", "encrypted payloads"],
  "query": "bounded question whose absence is asserted",
  "patterns": ["literal-one", "literal-two"],
  "searched_universe_id": "ARI-U-example",
  "searched_paths": ["every exact path from inventory.json"],
  "searched_paths_sha256": "<sha256-of-compact-ordered-path-array>",
  "excluded_paths": [],
  "case_sensitive": false,
  "encoding": "utf-8-and-binary-name-scan",
  "search_errors": [],
  "tool": {
    "name": "bounded-search-runner",
    "version": "exact-version",
    "no_match_exit_codes": [0]
  },
  "evasion_limits": ["computed names", "encrypted payloads"],
  "result": "NO_MATCHES",
  "matches": [],
  "path_binding": {
    "mode": "artifact",
    "artifact": {
      "path": "evidence/ARI-V-0003.paths.json",
      "sha256": "<canonical-path-artifact-sha256>"
    },
    "argv_path_index": 10,
    "argv_sha256_index": 12
  },
  "pattern_binding": {"mode": "argv", "argv_indices": [14, 16]},
  "contract_binding": {"argv_path_index": 2, "argv_sha256_index": 4},
  "result_binding": {"argv_path_index": 22},
  "argv_template": [
    "bounded-search-runner",
    "--ari-invocation",
    "evidence/ARI-V-0003.invocation.json",
    "--ari-invocation-sha256",
    "{{ARI_NEGATIVE_SEARCH_INVOCATION_SHA256}}",
    "--query",
    "bounded question whose absence is asserted",
    "--universe",
    "ARI-U-example",
    "--paths",
    "evidence/ARI-V-0003.paths.json",
    "--paths-sha256",
    "<canonical-path-artifact-sha256>",
    "--pattern",
    "literal-one",
    "--pattern",
    "literal-two",
    "--case-sensitive",
    "false",
    "--encoding",
    "utf-8-and-binary-name-scan",
    "--result",
    "evidence/ARI-V-0003.result.json"
  ],
  "argv": [
    "bounded-search-runner",
    "--ari-invocation",
    "evidence/ARI-V-0003.invocation.json",
    "--ari-invocation-sha256",
    "<invocation-contract-sha256>",
    "--query",
    "bounded question whose absence is asserted",
    "--universe",
    "ARI-U-example",
    "--paths",
    "evidence/ARI-V-0003.paths.json",
    "--paths-sha256",
    "<canonical-path-artifact-sha256>",
    "--pattern",
    "literal-one",
    "--pattern",
    "literal-two",
    "--case-sensitive",
    "false",
    "--encoding",
    "utf-8-and-binary-name-scan",
    "--result",
    "evidence/ARI-V-0003.result.json"
  ],
  "cwd": "/absolute/project",
  "started_at": "2026-07-16T12:00:05Z",
  "ended_at": "2026-07-16T12:00:06Z",
  "exit_code": 0,
  "exit_classification": "NO_MATCH",
  "timeout_seconds": 60,
  "environment": {"locale": "C.UTF-8"},
  "executor_identity": "lane-a/negative-search-runner",
  "subject_identity": {"snapshot_id": "ARI-S-example", "root": "/absolute/project"},
  "execution_scope": "controlled",
  "side_effects": [],
  "cleanup_result": "not_required",
  "action_classes": ["static_reads"],
  "authorization_basis": "scope.action_policy.static_reads=true",
  "invocation_contract": {
    "schema": "ari.negative-search-invocation.v1",
    "tool": {
      "name": "bounded-search-runner",
      "version": "exact-version",
      "no_match_exit_codes": [0]
    },
    "argv_template": [
      "bounded-search-runner",
      "--ari-invocation",
      "evidence/ARI-V-0003.invocation.json",
      "--ari-invocation-sha256",
      "{{ARI_NEGATIVE_SEARCH_INVOCATION_SHA256}}",
      "--query",
      "bounded question whose absence is asserted",
      "--universe",
      "ARI-U-example",
      "--paths",
      "evidence/ARI-V-0003.paths.json",
      "--paths-sha256",
      "<canonical-path-artifact-sha256>",
      "--pattern",
      "literal-one",
      "--pattern",
      "literal-two",
      "--case-sensitive",
      "false",
      "--encoding",
      "utf-8-and-binary-name-scan",
      "--result",
      "evidence/ARI-V-0003.result.json"
    ],
    "contract_binding": {"argv_path_index": 2, "argv_sha256_index": 4},
    "query": "bounded question whose absence is asserted",
    "patterns": ["literal-one", "literal-two"],
    "pattern_binding": {"mode": "argv", "argv_indices": [14, 16]},
    "searched_universe_id": "ARI-U-example",
    "searched_paths": ["every exact path from inventory.json"],
    "searched_paths_sha256": "<sha256-of-compact-ordered-path-array>",
    "path_binding": {
      "mode": "artifact",
      "artifact": {
        "path": "evidence/ARI-V-0003.paths.json",
        "sha256": "<canonical-path-artifact-sha256>"
      },
      "argv_path_index": 10,
      "argv_sha256_index": 12
    },
    "excluded_paths": [],
    "case_sensitive": false,
    "encoding": "utf-8-and-binary-name-scan",
    "expected_no_match": {
      "exit_codes": [0],
      "exit_classification": "NO_MATCH",
      "result": "NO_MATCHES",
      "matches": [],
      "search_errors": []
    },
    "result_artifact_path": "evidence/ARI-V-0003.result.json",
    "result_binding": {"argv_path_index": 22}
  },
  "invocation_contract_sha256": "<invocation-contract-sha256>",
  "invocation_contract_artifact": {
    "path": "evidence/ARI-V-0003.invocation.json",
    "sha256": "<invocation-contract-sha256>"
  },
  "stdout": {
    "path": "evidence/ARI-V-0003.result.json",
    "sha256": "<canonical-result-artifact-sha256>"
  }
}
```

Replace `searched_paths` with every exact closing inventory path and
`excluded_paths` with the frozen exclusion array in its original order. Set
`searched_paths_sha256` to SHA-256 of compact JSON for that ordered array. The
canonical `ari.negative-search-paths.v1` artifact repeats the universe, paths,
digest, and exclusions; its path and digest must occupy the declared argv
indices. Every pattern is similarly bound by argv index or by a canonical
pattern artifact whose path/digest are argv-bound.

The invocation artifact's bytes are compact, key-sorted ASCII JSON plus one
newline for the complete object shown above; actual `argv` exactly instantiates
its template by replacing the sole placeholder with that artifact's SHA-256.
The result path contains canonical `ari.negative-search-result.v1` JSON binding
that invocation digest, universe/path digest, actual exit code and `NO_MATCH`
classification, `NO_MATCHES`, `matches: []`, and `search_errors: []`. In this
example the runner declares exit code `0` for no match, so set the receipt's
actual `exit_code` to `0` as well. A runner such as `rg` may instead declare
`[1]`; never reinterpret an error exit as absence.

For a Canon closure pass in the second lane, rerun the bounded search independently as
`ARI-V-0004`, with that examiner and distinct command/artifact custody; do not
copy or relabel `ARI-V-0003`.

## Claims

Each material claim is atomic, snapshot-bound, section-owned, cited by evidence,
and explicit about applicability and counterevidence. Agreement between agents
is not an evidence basis.

```json
{
  "schema": "ari.claim.v1",
  "id": "ARI-C-0001",
  "section_id": "ARI-SEC-application",
  "statement": "The answer entry point returns 42 under the captured controlled invocation.",
  "assertion_class": "IMPLEMENTATION_BEHAVIOR",
  "subject_class": "PROJECT",
  "material": true,
  "basis": ["STATIC_DIRECT", "OBSERVED_CONTROLLED"],
  "state": "CORROBORATED",
  "applicability": "EXACT",
  "evidence_ids": ["ARI-V-0001", "ARI-V-0002"],
  "depends_on_claims": [],
  "counterevidence_checked": true,
  "examiner_ids": ["lane-a/examiner-1", "lane-b/examiner-2"],
  "conditions": ["captured snapshot and invocation", "fixture database was empty"],
  "limitations": ["does not represent production latency"],
  "endpoint_ids": ["ARI-SEC-application", "EXTERNAL:caller"],
  "surface_ids": [
    "ARI-SURF-startup-lifecycle-and-execution-model",
    "ARI-SURF-interfaces-apis-commands-events-and-contracts"
  ],
  "disagreement_id": null,
  "snapshot_id": "ARI-S-example"
}
```

`assertion_class`, `subject_class`, and `surface_ids` are mandatory. The
validator derives `basis` from receipt kinds and rejects a class that outruns
those receipts; see [EVIDENCE.md](EVIDENCE.md#claim-contract) for the closed
class matrix.

For a bounded negative surface, the reciprocal claim is explicit:

```json
{
  "schema": "ari.claim.v1",
  "id": "ARI-C-0002",
  "section_id": "ARI-SEC-application",
  "statement": "No separate CI or deployment mechanism was found by the recorded complete-universe search.",
  "assertion_class": "ABSENCE",
  "subject_class": "PROJECT",
  "material": true,
  "basis": ["STATIC_DERIVED"],
  "state": "SUPPORTED",
  "applicability": "EXACT",
  "evidence_ids": ["ARI-V-0003", "ARI-V-0004"],
  "depends_on_claims": [],
  "counterevidence_checked": true,
  "examiner_ids": ["lane-a/examiner-1", "lane-b/examiner-2"],
  "conditions": ["complete frozen inventory universe"],
  "limitations": ["computed names", "encrypted payloads"],
  "surface_ids": ["ARI-SURF-ci-release-deployment-infrastructure-and-rollback"],
  "disagreement_id": null,
  "snapshot_id": "ARI-S-example"
}
```

## Edges

An internal edge is closed only when both endpoints independently reconcile the
same contract. An external endpoint is named with `EXTERNAL:` and the project
endpoint still supplies its half of the custody. A reconciled external half
requires a represented-side attestation artifact or live observation; a
controlled project receipt with an `endpoint_ids` label is not remote custody.
Internal endpoint custody is derived from claim ownership and evidence tied to
owned units, so endpoint labels alone do not close it.

```json
{
  "schema": "ari.edge.v1",
  "id": "ARI-E-0001",
  "source": "ARI-SEC-application",
  "destination": "EXTERNAL:caller",
  "type": "call",
  "conditions": ["captured controlled invocation"],
  "contract_summary": "The repository exposes answer, but the remote caller contract is not directly observable.",
  "applicability": "UNCERTAIN",
  "snapshot_id": "ARI-S-example",
  "state": "UNKNOWN",
  "disagreement_id": "ARI-D-0001",
  "producer": {
    "state": "RECONCILED",
    "claim_ids": ["ARI-C-0001"],
    "evidence_ids": ["ARI-V-0001"]
  },
  "consumer": {
    "state": "UNKNOWN",
    "claim_ids": [],
    "evidence_ids": []
  }
}
```

## Disagreements and qualifications

Do not average incompatible findings. Preserve the competing claims/evidence
and either resolve them or accept an explicit non-load-bearing qualification.

```json
{
  "schema": "ari.disagreement.v1",
  "id": "ARI-D-0001",
  "kind": "external_contract_unknown",
  "state": "accepted_qualification",
  "material": true,
  "load_bearing": false,
  "summary": "The remote caller contract is not observable in repository or authorized runtime evidence.",
  "competing_claim_ids": ["ARI-C-0001"],
  "competing_evidence_ids": ["ARI-V-0001"],
  "normalized_question": "Which remote caller versions invoke answer, under what retry and failure contract?",
  "attempted_resolution_steps": [
    "searched the frozen repository universe for caller identifiers",
    "checked the declared external-root boundary for separately imaged custody"
  ],
  "resolution": "Canon states the bounded external unknown and does not infer remote behavior.",
  "evidence_required": "A snapshot-bound remote contract or authorized endpoint observation.",
  "owner_question": "Can the owner provide the deployed caller contract and version identity?",
  "consequences": "Caller compatibility, retry, and failure behavior remain qualified.",
  "surface_ids": [
    "ARI-SURF-system-context-and-external-dependencies",
    "ARI-SURF-unknowns-disputes-exclusions-and-owner-questions"
  ]
}
```

`CANON.draft.md` must cite `[ARI-D-0001]` while that qualification remains.

## Sections and independent passes

`sections.json` binds schema/run/inventory/universe IDs, the reciprocal
`ownership` map, `issue_dispositions`, the exact 22-entry `canon_surfaces`
ledger, and the `sections` array. Use the static `ARI-SURFACE-ID` comments in
`assets/CANON.template.md`; these examples show the disposition shapes:

```json
[
  {
    "surface_id": "ARI-SURF-canon-status",
    "heading": "Canon status",
    "state": "VALIDATOR_DERIVED",
    "claim_ids": [],
    "disagreement_ids": []
  },
  {
    "surface_id": "ARI-SURF-interfaces-apis-commands-events-and-contracts",
    "heading": "Interfaces, APIs, commands, events, and contracts",
    "state": "SUPPORTED",
    "claim_ids": ["ARI-C-0001"],
    "disagreement_ids": []
  },
  {
    "surface_id": "ARI-SURF-system-context-and-external-dependencies",
    "heading": "System context and external dependencies",
    "state": "UNKNOWN",
    "reason": "The remote caller contract is outside authorized custody.",
    "claim_ids": [],
    "disagreement_ids": ["ARI-D-0001"]
  },
  {
    "surface_id": "ARI-SURF-ci-release-deployment-infrastructure-and-rollback",
    "heading": "CI, release, deployment, infrastructure, and rollback",
    "state": "NOT_APPLICABLE",
    "reason": "The complete bounded search found no separate mechanism.",
    "claim_ids": ["ARI-C-0002"],
    "disagreement_ids": []
  }
]
```

The chapter body cites exactly the semantic IDs listed by its surface record;
claims/disagreements reciprocally list that surface ID. `NOT_APPLICABLE`
requires a reason and current structured negative-search claim. Only status,
scope, coverage, and change report may be `VALIDATOR_DERIVED`; scope has its
additional exact hash/prose contract, and first-run change text is exactly
`No prior canon baseline`.

Every pass assigns the section's exact unit set and binds it with the compact
list digest. Report/packet hashes are computed only after their final bytes are
sealed. A section record looks like this:

```json
{
  "id": "ARI-SEC-application",
  "title": "Application contract",
  "status": "examined",
  "required_intensity": "I2",
  "item_ids": ["ARI-U-one", "ARI-U-two"],
  "passes": [
    {
      "id": "ARI-P-0001",
      "lane": "anatomy",
      "examiner_id": "lane-a/examiner-1",
      "context_id": "context-anatomy-1",
      "model_identity": "model-a-version",
      "method_family": "static-implementation-trace",
      "topology": "cross-model-cross-method",
      "independence": "independent-context",
      "closure_pass": true,
      "unit_ids": ["ARI-U-one", "ARI-U-two"],
      "unit_digest": "<sha256-of-compact-sorted-unit-id-array>",
      "report_path": "reports/ARI-P-0001.md",
      "report_sha256": "<exact-report-sha256>",
      "packet_path": "packets/ARI-P-0001.md",
      "packet_sha256": "<exact-packet-sha256>",
      "snapshot_id": "ARI-S-example",
      "claim_dispositions": [
        {
          "claim_id": "ARI-C-0001",
          "state": "ACCEPTED",
          "evidence_ids": ["ARI-V-0001"],
          "disagreement_ids": []
        },
        {
          "claim_id": "ARI-C-0002",
          "state": "ACCEPTED",
          "evidence_ids": ["ARI-V-0003"],
          "disagreement_ids": []
        }
      ],
      "claim_disposition_digest": "<sha256-of-normalized-dispositions>",
      "intensity": "I2",
      "boundary_checked": true,
      "negative_space_checked": true,
      "sealed_at": "2026-07-16T12:10:00Z"
    },
    {
      "id": "ARI-P-0002",
      "lane": "physiology",
      "examiner_id": "lane-b/examiner-2",
      "context_id": "context-physiology-1",
      "model_identity": "model-b-version",
      "method_family": "controlled-runtime-flow-trace",
      "topology": "cross-model-cross-method",
      "independence": "independent-context",
      "closure_pass": true,
      "unit_ids": ["ARI-U-one", "ARI-U-two"],
      "unit_digest": "<sha256-of-compact-sorted-unit-id-array>",
      "report_path": "reports/ARI-P-0002.md",
      "report_sha256": "<exact-report-sha256>",
      "packet_path": "packets/ARI-P-0002.md",
      "packet_sha256": "<exact-packet-sha256>",
      "snapshot_id": "ARI-S-example",
      "claim_dispositions": [
        {
          "claim_id": "ARI-C-0001",
          "state": "ACCEPTED",
          "evidence_ids": ["ARI-V-0002"],
          "disagreement_ids": []
        },
        {
          "claim_id": "ARI-C-0002",
          "state": "ACCEPTED",
          "evidence_ids": ["ARI-V-0004"],
          "disagreement_ids": []
        }
      ],
      "claim_disposition_digest": "<sha256-of-normalized-dispositions>",
      "intensity": "I2",
      "boundary_checked": true,
      "negative_space_checked": true,
      "sealed_at": "2026-07-16T12:11:00Z"
    }
  ],
  "boundary": {"inputs": [], "outputs": ["ARI-E-0001"]}
}
```

Every required lane has exactly one closure pass, and each closure pass
independently disposes every section material claim. Its evidence is current,
reciprocal, and authored by that pass's examiner; the examiner also appears on
the claim. Normalize dispositions as described in
[EVIDENCE.md](EVIDENCE.md#independent-examination-passes), then bind the digest
in both the pass and closure report. A historical discovery pass uses
`closure_pass: false`, may retain I1 custody, and never counts toward closure.

The physiology pass uses a distinct context, model, and method family. A second
label in the same context or the same method under a new name is not overlap.

## Authorized validation scenarios

Counts are derived. Never write claimed `planned_authorized` or
`completed_authorized` integers. Put scenarios and terminal results under
`run.json.validation_plan`; an empty authorized set is represented by two empty
arrays.

```json
{
  "scenarios": [
    {
      "id": "ARI-SC-0001",
      "authorized": true,
      "snapshot_id": "ARI-S-example",
      "section_id": "ARI-SEC-application",
      "unit_ids": ["ARI-U-one"],
      "action_classes": ["build_test"],
      "purpose": "Observe the material answer contract under a controlled fixture."
    }
  ],
  "results": [
    {
      "scenario_id": "ARI-SC-0001",
      "state": "completed",
      "snapshot_id": "ARI-S-example",
      "evidence_ids": ["ARI-V-0002"]
    }
  ]
}
```

## Challenge sweep

Keep every sweep in order. Every discovery from an earlier sweep must exist in
the final universe/edge ledger and be recorded as integrated. Only the final
independent sweep may establish zero yield. A historical packet/report binds
the exact input universe it actually received; its newly discovered IDs are
disjoint from that assignment, and resulting universe/inventory IDs chain into
the next sweep. Do not edit sealed history to list later discoveries.

```json
{
  "id": "ARI-CH-0001",
  "run_id": "ARI-R-example",
  "profile": "canon",
  "section_id": "ARI-ALL",
  "examiner_id": "lane-c/examiner-3",
  "context_id": "context-challenge-1",
  "model_identity": "model-c-version",
  "topology": "cross-model-cross-method",
  "independence": "independent-context",
  "sealed_at": "2026-07-16T12:20:00Z",
  "snapshot_id": "ARI-S-example",
  "input_universe_id": "ARI-U-example",
  "resulting_universe_id": "ARI-U-example",
  "input_inventory_id": "ARI-INV-example",
  "resulting_inventory_id": "ARI-INV-example",
  "unit_ids": ["ARI-U-one", "ARI-U-two"],
  "unit_digest": "<sha256-of-full-compact-sorted-unit-id-array>",
  "edge_ids": ["ARI-E-call"],
  "edge_digest": "<sha256-of-full-compact-sorted-edge-id-array>",
  "method_evidence_ids": ["ARI-V-CH-SCAN", "ARI-V-CH-NEG"],
  "methods": ["inventory_rescan", "negative_space_search"],
  "new_units": 0,
  "new_edges": 0,
  "new_unit_ids": [],
  "new_edge_ids": [],
  "discoveries_integrated": 0,
  "report_path": "reports/ARI-CH-0001.md",
  "report_sha256": "<exact-report-sha256>",
  "packet_path": "packets/ARI-CH-0001.md",
  "packet_sha256": "<exact-packet-sha256>"
}
```

The counters, discovery arrays, and `methods` list above are optional mirrors;
the validator derives them from the receipts and rejects any mismatch. Each
named receipt has `challenge_id: "ARI-CH-0001"`, the same examiner/snapshot,
`applicability: "EXACT"`, current custody, and a canonical contract artifact:

```json
{
  "schema": "ari.challenge-method.v1",
  "challenge_id": "ARI-CH-0001",
  "method_kind": "inventory_rescan",
  "examiner_id": "lane-c/examiner-3",
  "snapshot_id": "ARI-S-example",
  "input_universe_id": "ARI-U-example",
  "resulting_universe_id": "ARI-U-example",
  "input_inventory_id": "ARI-INV-example",
  "resulting_inventory_id": "ARI-INV-example",
  "input_unit_ids": ["ARI-U-one", "ARI-U-two"],
  "input_unit_digest": "<sha256>",
  "input_edge_ids": ["ARI-E-call"],
  "input_edge_digest": "<sha256>",
  "observed_unit_ids": ["ARI-U-one", "ARI-U-two"],
  "observed_unit_digest": "<sha256>",
  "observed_edge_ids": ["ARI-E-call"],
  "observed_edge_digest": "<sha256>",
  "scan_errors": []
}
```

Seal that exact object as canonical JSON and bind its path/hash in both
`challenge_method_artifact` and the receipt's `artifacts`; bind its digest as
`challenge_method_sha256`. The command `argv` includes the challenge ID,
input universe/inventory IDs, and both input digests. `ARI-V-CH-NEG` uses the
same common fields with `method_kind: "negative_space_search"` and
`negative_search_evidence_id: "ARI-V-CH-NEG"`; its receipt must independently
pass the hardened negative-search invocation/result contract for the exact
input universe.

The challenge packet/report uses the same full marker set shown above, with
pass ID `ARI-CH-0001`, section ID `ARI-ALL`, lane `challenge`, and the complete
input unit list/digest. The report additionally carries
`<!-- ARI-METHOD-EVIDENCE-IDS: ["ARI-V-CH-NEG","ARI-V-CH-SCAN"] -->`; the
pre-examination packet does not claim those later results. Historical sweeps
may cite only a structured inventory rescan, but their receipt-derived result
sets and revision IDs must chain exactly into the next sweep. The final sweep
requires both method kinds and receipt-derived zero yield.

## Incremental refresh

Never hand-assemble baseline custody. Import a finalized lock or run:

```sh
python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" start \
  --root /absolute/project \
  --profile incremental \
  --baseline-profile canon \
  --topology cross-model-cross-method \
  --prior-run /absolute/private/ari/runs/project/ARI-R-prior \
  --allow-action output_replace \
  --update-receipt "$ARI_UPDATE_RECEIPT" \
  --update-source https://github.com/sirouk/ari-skill.git \
  --update-ref main \
  --update-decision continue_without_update
```

The command verifies the prior finalizer lock, imports its baseline
snapshot/inventory and all eight hash-bound ledgers read-only, captures the
current inventory, and writes an independently recomputable semantic diff. It
also writes a conservative starting partition: every prior claim begins in
`stale_claim_ids`; the current ledger begins empty; all classification and
invalidation arrays are present, while `dependency_invalidation_complete` is
false workflow telemetry. Re-author the current ledgers and let validation
derive the exact reverse-transitive impact closure; never flip that boolean as
proof.

The final partition is exact and disjoint:

- prior claims: removed, changed, stale, disputed, or retained;
- current claims: added, changed, revived, disputed, or retained.

Retained claims require one non-empty `retention_reasons` entry each. Changed,
disputed, and retained IDs exist in both ledgers. Current-only claims are added
unless `revival_of_claim_id` proves custody-bound prior stale/removal history.
Prior-only claims remain stale unless every bound path is machine-removed or a
current superseding claim has current negative-search proof.

`invalidated_claim_ids`, `invalidated_section_ids`, and
`invalidated_edge_ids` must exactly equal validator-derived impact: semantic
claim changes (including assertion/subject class), disputes, invalid/expired
receipts, added/changed/removed paths, scope/omission/issue changes, and their
reverse dependency closure. Speculative extras fail too. Invalidated retained
claims need fresh current-snapshot evidence and freshly closed owning sections;
invalidated current sections/edges must be reclosed. A refresh resets the
partition conservatively because the closing snapshot changed.

## Render the terminal human briefing

Only after the ledgers and detailed canon surfaces are settled, render the six
compact blocks required by `CANON_CONTRACT.md`: TL;DR, one-page executive
brief, system heartbeat, memory palace plus literal reality bridge, one
grounded Mermaid diagram, and Grounding. This is the final human view of the
same claims and edges—not a new model or another investigation. Reuse claim,
disagreement, section, component, and edge IDs directly; preserve unknowns and
qualifications. If the ledgers cannot establish a representative flow or
topology, write the cited unknown instead of inventing one. Any later ledger
change invalidates this render and requires all six blocks to be regenerated
before `ready`. Keep the Mermaid view within the contract's page-width budget:
portrait-first, one altitude, short wrapped labels, and detail in adjacent
prose rather than a horizontally sprawling graph.

## Seal and validate

Before validation, recompute all report, packet, evidence-artifact, diff, and
receipt hashes from exact bytes. Run the validator; its live inventory and Git
checks verify that the bound snapshot still represents the subject. Treat every
reported gap as a ledger or evidence defect. Never respond by polishing prose
around the defect. Do not
call `refresh` merely to check freshness: it deliberately adopts a new snapshot
ID, after which affected examination and synthesis artifacts must be rescanned
or re-sealed.

Make the author-to-validator transition explicit, then validate:

```bash
python3 "$ARI_SKILL_ROOT/scripts/ari_run.py" ready --run "$ARI_RUN"
python3 "$ARI_SKILL_ROOT/scripts/ari_validate.py" --run "$ARI_RUN" --root "$PROJECT_ROOT" --strict
```

`ready` first verifies current scope/snapshot custody and live subject
freshness. It is only a submission marker, never evidence of closure. Every
`refresh` resets both lifecycle markers to `DRAFT`/`STALE_RESCAN_REQUIRED`, even
when the byte diff is empty, so re-seal and invoke `ready` again. Any correction
to a ledger, report, or `CANON.draft.md`—including copying first-pass coverage
counts—changes the submission digest; run `ready` again before each validation.
Publish only through `ari_finalize.py`, whose second validation,
destination checks, replacement authority, and lock publication are part of
the custody contract.
